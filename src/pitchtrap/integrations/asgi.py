"""Pure ASGI 3.0 middleware for FastAPI, Starlette, Litestar, and Quart."""

from __future__ import annotations

from typing import Any, Awaitable, Callable, Dict, List, Optional

from ..config import PitchTrapConfig
from ..engine import PitchTrapEngine, PreparedResponse
from ..models import RequestContext, TrapType

ASGIApp = Callable[[Dict[str, Any], Callable[[], Awaitable[Dict[str, Any]]], Callable[[Dict[str, Any]], Awaitable[None]]], Awaitable[None]]


class PitchTrapASGIMiddleware:
    """Non-blocking ASGI middleware supporting true async drip & petabyte bomb streaming."""

    def __init__(
        self,
        app: ASGIApp,
        config: Optional[PitchTrapConfig] = None,
        engine: Optional[PitchTrapEngine] = None,
    ) -> None:
        self.app = app
        self.engine = engine or PitchTrapEngine(config=config)

    async def __call__(
        self,
        scope: Dict[str, Any],
        receive: Callable[[], Awaitable[Dict[str, Any]]],
        send: Callable[[Dict[str, Any]], Awaitable[None]],
    ) -> None:
        if scope.get("type") != "http":
            await self.app(scope, receive, send)
            return

        method = str(scope.get("method", "GET")).upper()
        path = str(scope.get("path", "/"))
        raw_qs = scope.get("query_string", b"")
        query_string = raw_qs.decode("latin-1") if isinstance(raw_qs, (bytes, bytearray)) else str(raw_qs)

        headers: Dict[str, str] = {}
        for k, v in scope.get("headers", ()):
            hk = k.decode("latin-1").lower() if isinstance(k, (bytes, bytearray)) else str(k).lower()
            hv = v.decode("latin-1") if isinstance(v, (bytes, bytearray)) else str(v)
            if hk in headers:
                headers[hk] = f"{headers[hk]}, {hv}"
            else:
                headers[hk] = hv

        client = scope.get("client")
        raw_ip = str(client[0]) if client and len(client) > 0 else "0.0.0.0"
        client_ip = self.engine.extract_client_ip(raw_ip, headers)

        # Optionally inspect small POST/PUT/PATCH body for returning canary keys while preserving replay
        body_preview = b""
        buffered_messages: List[Dict[str, Any]] = []
        replay_needed = False

        if (
            self.engine.config.canary.enabled
            and method in ("POST", "PUT", "PATCH")
            and self.engine.config.canary.max_body_inspect_bytes > 0
        ):
            limit = self.engine.config.canary.max_body_inspect_bytes
            chunks: List[bytes] = []
            collected = 0
            while collected < limit:
                msg = await receive()
                buffered_messages.append(msg)
                replay_needed = True
                if msg.get("type") != "http.request":
                    break
                part = msg.get("body", b"")
                if part:
                    chunks.append(part)
                    collected += len(part)
                if not msg.get("more_body", False):
                    break
            body_preview = b"".join(chunks)[:limit]

        ctx = RequestContext(
            method=method,
            path=path,
            query_string=query_string,
            headers=headers,
            client_ip=client_ip,
            body_preview=body_preview,
        )
        decision = self.engine.evaluate(ctx)

        if decision.trap_type == TrapType.PASSTHROUGH:
            if not replay_needed:
                await self.app(scope, receive, send)
                return

            idx = 0

            async def _replay_receive() -> Dict[str, Any]:
                nonlocal idx
                if idx < len(buffered_messages):
                    m = buffered_messages[idx]
                    idx += 1
                    return m
                return await receive()

            await self.app(scope, _replay_receive, send)
            return

        response = self.engine.build_response(ctx, decision, use_async=True)
        await _send_asgi_response(response, send)


async def _send_asgi_response(
    response: PreparedResponse,
    send: Callable[[Dict[str, Any]], Awaitable[None]],
) -> None:
    raw_headers = [
        (k.lower().encode("latin-1"), v.encode("latin-1"))
        for k, v in response.headers
    ]
    if response.body is not None:
        raw_headers.append((b"content-length", str(len(response.body)).encode("latin-1")))
        await send(
            {
                "type": "http.response.start",
                "status": response.status_code,
                "headers": raw_headers,
            }
        )
        await send(
            {
                "type": "http.response.body",
                "body": response.body,
                "more_body": False,
            }
        )
        return

    await send(
        {
            "type": "http.response.start",
            "status": response.status_code,
            "headers": raw_headers,
        }
    )

    if response.async_stream is not None:
        try:
            async for chunk in response.async_stream:
                if not chunk:
                    continue
                await send(
                    {
                        "type": "http.response.body",
                        "body": chunk,
                        "more_body": True,
                    }
                )
        finally:
            aclose = getattr(response.async_stream, "aclose", None)
            if aclose:
                await aclose()

    await send({"type": "http.response.body", "body": b"", "more_body": False})
