"""Pure WSGI middleware for Flask, Django, Gunicorn, and uWSGI."""

from __future__ import annotations

import io
from http import HTTPStatus
from typing import Any, Callable, Dict, Iterable, List, Optional, Tuple

from ..config import PitchTrapConfig
from ..engine import PitchTrapEngine
from ..models import RequestContext, TrapType

WSGIApp = Callable[[Dict[str, Any], Callable[..., Any]], Iterable[bytes]]


class _ReplayStream:
    """Replays pre-read body preview bytes seamlessly before delegating to original wsgi.input."""

    def __init__(self, prefix: bytes, upstream: Any) -> None:
        self._buf = io.BytesIO(prefix)
        self._upstream = upstream

    def read(self, size: int = -1) -> bytes:
        if size is None or size < 0:
            head = self._buf.read()
            tail = self._upstream.read() if self._upstream else b""
            return head + (tail or b"")
        head = self._buf.read(size)
        if len(head) < size and self._upstream:
            rest = self._upstream.read(size - len(head))
            if rest:
                return head + rest
        return head

    def readline(self, size: int = -1) -> bytes:
        line = self._buf.readline(size) if size and size > 0 else self._buf.readline()
        if line.endswith(b"\n") or not self._upstream:
            return line
        if size and size > 0:
            rem = size - len(line)
            if rem <= 0:
                return line
            return line + self._upstream.readline(rem)
        return line + self._upstream.readline()

    def __iter__(self) -> "_ReplayStream":
        return self

    def __next__(self) -> bytes:
        line = self.readline()
        if not line:
            raise StopIteration
        return line


def _extract_wsgi_headers(environ: Dict[str, Any]) -> Dict[str, str]:
    headers: Dict[str, str] = {}
    for k, v in environ.items():
        if k.startswith("HTTP_"):
            name = k[5:].replace("_", "-").lower()
            headers[name] = str(v)
        elif k in ("CONTENT_TYPE", "CONTENT_LENGTH") and v:
            headers[k.replace("_", "-").lower()] = str(v)
    return headers


def _status_line(code: int) -> str:
    try:
        phrase = HTTPStatus(code).phrase
    except ValueError:
        phrase = "OK"
    return f"{code} {phrase}"


class PitchTrapWSGIMiddleware:
    """Thread-safe WSGI middleware compatible with Flask and any WSGI application."""

    def __init__(
        self,
        app: WSGIApp,
        config: Optional[PitchTrapConfig] = None,
        engine: Optional[PitchTrapEngine] = None,
    ) -> None:
        self.app = app
        self.engine = engine or PitchTrapEngine(config=config)

    def __call__(
        self,
        environ: Dict[str, Any],
        start_response: Callable[..., Any],
    ) -> Iterable[bytes]:
        method = str(environ.get("REQUEST_METHOD", "GET")).upper()
        path = str(environ.get("PATH_INFO", "/"))
        query_string = str(environ.get("QUERY_STRING", ""))
        headers = _extract_wsgi_headers(environ)
        raw_ip = str(environ.get("REMOTE_ADDR", "0.0.0.0"))
        client_ip = self.engine.extract_client_ip(raw_ip, headers)

        body_preview = b""
        if (
            self.engine.config.canary.enabled
            and method in ("POST", "PUT", "PATCH")
            and self.engine.config.canary.max_body_inspect_bytes > 0
        ):
            wsgi_in = environ.get("wsgi.input")
            if wsgi_in is not None:
                limit = self.engine.config.canary.max_body_inspect_bytes
                try:
                    content_length = int(environ.get("CONTENT_LENGTH") or 0)
                except ValueError:
                    content_length = 0
                to_read = min(limit, content_length) if content_length > 0 else limit
                if to_read > 0:
                    body_preview = wsgi_in.read(to_read) or b""
                    environ["wsgi.input"] = _ReplayStream(body_preview, wsgi_in)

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
            return self.app(environ, start_response)

        response = self.engine.build_response(ctx, decision, use_async=False)
        resp_headers: List[Tuple[str, str]] = list(response.headers)

        if response.body is not None:
            resp_headers.append(("Content-Length", str(len(response.body))))
            start_response(_status_line(response.status_code), resp_headers)
            return [response.body]

        start_response(_status_line(response.status_code), resp_headers)
        if response.sync_stream is not None:
            return response.sync_stream
        return [b""]
