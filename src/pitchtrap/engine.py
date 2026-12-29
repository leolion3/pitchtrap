"""Central PitchTrap orchestration engine shared by ASGI (FastAPI) and WSGI (Flask)."""

from __future__ import annotations

import hmac
import json
import logging
import threading
from dataclasses import dataclass
from typing import AsyncIterator, Callable, Iterator, List, Optional, Tuple
from urllib.parse import parse_qs

from .config import PitchTrapConfig
from .detector import RequestClassifier
from .models import CanaryTripEvent, RequestContext, TarpitReport, TrapDecision, TrapEvent, TrapType
from .reporting import format_markdown_report
from .storage import BaseStore, MemoryStore, SQLiteStore
from .traps import AIDeterrentEngine, CanaryVault, DripTarpit, InfiniteMaze, ZipBombEngine

logger = logging.getLogger("pitchtrap")


@dataclass
class PreparedResponse:
    """Normalized HTTP response returned by PitchTrapEngine (static or streaming)."""

    status_code: int
    headers: List[Tuple[str, str]]
    body: Optional[bytes] = None
    sync_stream: Optional[Iterator[bytes]] = None
    async_stream: Optional[AsyncIterator[bytes]] = None


class _ConcurrencyCounter:
    """Lightweight thread-safe slot limiter to prevent self-DoS."""

    def __init__(self, limit: int) -> None:
        self._limit = max(1, limit)
        self._lock = threading.Lock()
        self._active = 0

    @property
    def active(self) -> int:
        with self._lock:
            return self._active

    def try_acquire(self) -> bool:
        with self._lock:
            if self._active >= self._limit:
                return False
            self._active += 1
            return True

    def release(self) -> None:
        with self._lock:
            self._active = max(0, self._active - 1)


class PitchTrapEngine:
    """Framework-agnostic orchestration engine driving all 5 defensive traps."""

    def __init__(
        self,
        config: Optional[PitchTrapConfig] = None,
        store: Optional[BaseStore] = None,
    ) -> None:
        self.config = config or PitchTrapConfig.balanced()
        if store is not None:
            self.store = store
        elif self.config.sqlite_path:
            self.store = SQLiteStore(self.config.sqlite_path)
        else:
            self.store = MemoryStore(max_canaries=self.config.canary.max_records)

        self.canary = CanaryVault(self.config.canary, self.config.secret_key, self.store)
        self.ai_deterrent = AIDeterrentEngine(self.config.ai_deterrent)
        self.zip_bomb = ZipBombEngine(self.config.zip_bomb)
        self.drip = DripTarpit(self.config.drip)
        self.maze = InfiniteMaze(
            config=self.config.maze,
            secret_key=self.config.secret_key,
            canary_vault=self.canary if self.config.canary.enabled else None,
            ai_deterrent=self.ai_deterrent if self.config.ai_deterrent.enabled else None,
        )
        self.classifier = RequestClassifier(self.config, self.store, self.canary)

        self._drip_slots = _ConcurrencyCounter(self.config.drip.max_concurrent_connections)
        self._bomb_slots = _ConcurrencyCounter(self.config.zip_bomb.max_concurrent_streams)

    def extract_client_ip(self, raw_ip: str, headers: dict[str, str]) -> str:
        if self.config.trust_proxy_headers:
            cf_ip = headers.get("cf-connecting-ip", "").strip()
            if cf_ip:
                return cf_ip
            xff = headers.get("x-forwarded-for", "").strip()
            if xff:
                return xff.split(",")[0].strip()
            xri = headers.get("x-real-ip", "").strip()
            if xri:
                return xri
        return raw_ip or "0.0.0.0"

    def evaluate(self, ctx: RequestContext) -> TrapDecision:
        return self.classifier.classify(ctx)

    def _emit_trap_event(self, event: TrapEvent) -> None:
        self.store.record_trap_event(event)
        for hook in self.config.on_trap_event:
            try:
                hook(event)
            except Exception:
                logger.exception("PitchTrap on_trap_event callback failed")

    def _emit_canary_trip(self, event: CanaryTripEvent) -> None:
        self.store.record_canary_trip(event)
        if self.config.canary.auto_escalate_ip:
            self.store.flag_ip(event.attacker_ip)
            self.store.flag_ip(event.canary.source_ip)
        for hook in self.config.on_canary_trip:
            try:
                hook(event)
            except Exception:
                logger.exception("PitchTrap on_canary_trip callback failed")

    def _record_ip_pressure(self, client_ip: str) -> int:
        hits = self.store.increment_ip_hits(client_ip)
        if hits >= self.config.escalation_threshold:
            self.store.flag_ip(client_ip)
        return hits

    def _handle_report(self, ctx: RequestContext) -> PreparedResponse:
        expected = self.config.report.auth_token
        if expected:
            supplied = ctx.headers.get("x-pitchtrap-token", "").strip()
            if not supplied:
                auth = ctx.headers.get("authorization", "").strip()
                if auth.lower().startswith("bearer "):
                    supplied = auth[7:].strip()
            if not supplied or not hmac.compare_digest(supplied, expected):
                return PreparedResponse(
                    status_code=401,
                    headers=[("Content-Type", "application/json; charset=utf-8")],
                    body=b'{"error":"Unauthorized"}',
                )

        rep = self.report()
        qs = parse_qs(ctx.query_string)
        fmt = (qs.get("format", ["json"])[0] or "json").lower()
        if fmt in ("md", "markdown", "text"):
            return PreparedResponse(
                status_code=200,
                headers=[
                    ("Content-Type", "text/markdown; charset=utf-8"),
                    ("Cache-Control", "no-store"),
                ],
                body=format_markdown_report(rep).encode("utf-8"),
            )
        return PreparedResponse(
            status_code=200,
            headers=[
                ("Content-Type", "application/json; charset=utf-8"),
                ("Cache-Control", "no-store"),
            ],
            body=json.dumps(rep.to_dict(), indent=2).encode("utf-8"),
        )

    def _wrap_drip(
        self,
        payload: bytes,
        content_type: str,
        status_code: int,
        depth: int,
        repeat_hits: int,
        use_async: bool,
    ) -> PreparedResponse:
        headers = [
            ("Content-Type", content_type),
            ("Cache-Control", "no-store"),
            ("X-Content-Type-Options", "nosniff"),
        ]
        if not self._drip_slots.try_acquire():
            # Concurrency ceiling reached: return immediately to protect host workers
            self.store.add_stream_metrics(virtual_bytes=len(payload), wire_bytes=len(payload))
            return PreparedResponse(status_code=status_code, headers=headers, body=payload)

        def _done(sent: int, elapsed: float) -> None:
            self._drip_slots.release()
            self.store.add_stream_metrics(
                virtual_bytes=sent,
                wire_bytes=sent,
                seconds_wasted=elapsed,
            )

        if use_async:
            return PreparedResponse(
                status_code=status_code,
                headers=headers,
                async_stream=self.drip.drip_async(
                    payload=payload,
                    depth=depth,
                    repeat_hits=repeat_hits,
                    on_finish=_done,
                ),
            )
        return PreparedResponse(
            status_code=status_code,
            headers=headers,
            sync_stream=self.drip.drip_sync(
                payload=payload,
                depth=depth,
                repeat_hits=repeat_hits,
                on_finish=_done,
            ),
        )

    def build_response(
        self,
        ctx: RequestContext,
        decision: TrapDecision,
        use_async: bool,
    ) -> PreparedResponse:
        """Executes the chosen trap and produces a PreparedResponse (sync or async)."""
        if decision.trap_type == TrapType.REPORT:
            return self._handle_report(ctx)

        repeat_hits = self._record_ip_pressure(ctx.client_ip)

        # Trap 4: Returning Canary Key -> immediate attribution + escalation
        if decision.trap_type == TrapType.CANARY_TRIP:
            for rec, location in decision.matched_canaries:
                trip = CanaryTripEvent(
                    canary=rec,
                    attacker_ip=ctx.client_ip,
                    attacker_user_agent=ctx.user_agent,
                    target_path=ctx.normalized_path,
                    matched_location=location,
                )
                self._emit_canary_trip(trip)

            self._emit_trap_event(
                TrapEvent(
                    trap_type=TrapType.CANARY_TRIP,
                    client_ip=ctx.client_ip,
                    path=ctx.normalized_path,
                    user_agent=ctx.user_agent,
                    severity=decision.severity,
                    details={"matched_count": len(decision.matched_canaries)},
                )
            )

            mode = self.config.canary.trip_response_mode
            if mode == "maze":
                body, ctype = self.maze.render_directory("/_trap/session-verification/", depth=2)
                return PreparedResponse(
                    status_code=200,
                    headers=[("Content-Type", ctype), ("Cache-Control", "no-store")],
                    body=body,
                )

            payload = json.dumps(
                {
                    "status": "verifying_credentials",
                    "error": "authentication_pending",
                    "detail": "Token validation queued by security gateway.",
                }
            ).encode("utf-8")
            if decision.drip_enabled and mode == "drip":
                return self._wrap_drip(
                    payload=payload,
                    content_type="application/json; charset=utf-8",
                    status_code=401,
                    depth=max(3, repeat_hits),
                    repeat_hits=repeat_hits,
                    use_async=use_async,
                )
            return PreparedResponse(
                status_code=401,
                headers=[
                    ("Content-Type", "application/json; charset=utf-8"),
                    ("WWW-Authenticate", 'Bearer realm="api"'),
                ],
                body=payload,
            )

        # Trap 6 (Optional): Strict Route & Method Allowlist 403 block
        if decision.trap_type == TrapType.BLOCKED_403:
            body = self.config.allowlist.forbidden_body.encode("utf-8")
            self._emit_trap_event(
                TrapEvent(
                    trap_type=TrapType.BLOCKED_403,
                    client_ip=ctx.client_ip,
                    path=ctx.normalized_path,
                    user_agent=ctx.user_agent,
                    virtual_bytes=len(body),
                    wire_bytes=len(body),
                    severity=decision.severity,
                    details={"method": ctx.method, "reason": decision.reason},
                )
            )
            return PreparedResponse(
                status_code=self.config.allowlist.forbidden_status,
                headers=[
                    ("Content-Type", self.config.allowlist.forbidden_content_type),
                    ("Cache-Control", "no-store"),
                ],
                body=body,
            )

        # Trap 5: AI Agent Deterrent
        if decision.trap_type == TrapType.AI_DETERRENT:
            path_lower = ctx.normalized_path.lower()
            if path_lower == "/llms.txt":
                body, ctype = self.ai_deterrent.render_llms_txt()
            elif path_lower == "/robots.txt":
                pref = self.config.maze.prefixes[0] if self.config.maze.prefixes else "/_trap"
                body, ctype = self.ai_deterrent.render_robots_txt(maze_prefix=pref)
            else:
                body, ctype = self.ai_deterrent.render_agent_page(ctx.normalized_path)

            self._emit_trap_event(
                TrapEvent(
                    trap_type=TrapType.AI_DETERRENT,
                    client_ip=ctx.client_ip,
                    path=ctx.normalized_path,
                    user_agent=ctx.user_agent,
                    maze_depth=decision.maze_depth,
                    virtual_bytes=len(body),
                    wire_bytes=len(body),
                )
            )
            return PreparedResponse(
                status_code=200,
                headers=[("Content-Type", ctype), ("Cache-Control", "no-store")],
                body=body,
            )

        # Trap 1: Streaming Decompression Bomb (Gzip / ZIP64)
        if decision.trap_type == TrapType.ZIP_BOMB:
            self._emit_trap_event(
                TrapEvent(
                    trap_type=TrapType.ZIP_BOMB,
                    client_ip=ctx.client_ip,
                    path=ctx.normalized_path,
                    user_agent=ctx.user_agent,
                    maze_depth=decision.maze_depth,
                    details={"format": decision.bomb_format, "reason": decision.reason},
                )
            )
            if not self._bomb_slots.try_acquire():
                # Host bandwidth cap reached -> fall back cleanly to lightweight maze page
                body, ctype = self.maze.render_directory(ctx.normalized_path, depth=max(1, decision.maze_depth))
                return PreparedResponse(
                    status_code=200,
                    headers=[("Content-Type", ctype), ("Cache-Control", "no-store")],
                    body=body,
                )

            def _bomb_done(vbytes: int, wbytes: int, elapsed: float) -> None:
                self._bomb_slots.release()
                self.store.add_stream_metrics(
                    virtual_bytes=vbytes,
                    wire_bytes=wbytes,
                    seconds_wasted=elapsed,
                )

            leaf = ctx.normalized_path.rsplit("/", 1)[-1] or "backup.sql"
            headers = self.zip_bomb.headers_for(fmt=decision.bomb_format, filename=leaf)
            if decision.bomb_format == "zip":
                if use_async:
                    return PreparedResponse(
                        status_code=200,
                        headers=headers,
                        async_stream=self.zip_bomb.stream_zip_async(on_finish=_bomb_done),
                    )
                return PreparedResponse(
                    status_code=200,
                    headers=headers,
                    sync_stream=self.zip_bomb.stream_zip_sync(on_finish=_bomb_done),
                )
            if use_async:
                return PreparedResponse(
                    status_code=200,
                    headers=headers,
                    async_stream=self.zip_bomb.stream_gzip_async(on_finish=_bomb_done),
                )
            return PreparedResponse(
                status_code=200,
                headers=headers,
                sync_stream=self.zip_bomb.stream_gzip_sync(on_finish=_bomb_done),
            )

        # Trap 3b: Decoy Sensitive File (.env, .git/config, wp-config.php, aws/credentials...)
        if decision.trap_type == TrapType.DECOY_FILE:
            body, ctype = self.maze.render_decoy_file(ctx)
            self._emit_trap_event(
                TrapEvent(
                    trap_type=TrapType.DECOY_FILE,
                    client_ip=ctx.client_ip,
                    path=ctx.normalized_path,
                    user_agent=ctx.user_agent,
                    maze_depth=decision.maze_depth,
                    severity=decision.severity,
                )
            )
            if decision.drip_enabled:
                return self._wrap_drip(
                    payload=body,
                    content_type=ctype,
                    status_code=200,
                    depth=decision.maze_depth,
                    repeat_hits=repeat_hits,
                    use_async=use_async,
                )
            self.store.add_stream_metrics(virtual_bytes=len(body), wire_bytes=len(body))
            return PreparedResponse(
                status_code=200,
                headers=[("Content-Type", ctype), ("Cache-Control", "no-store")],
                body=body,
            )

        # Trap 3a + Trap 2: Infinite Deterministic Maze (+ Progressive Slow Drip)
        body, ctype = self.maze.render_directory(ctx.normalized_path, depth=max(1, decision.maze_depth))
        self._emit_trap_event(
            TrapEvent(
                trap_type=TrapType.DRIP if decision.drip_enabled else TrapType.MAZE,
                client_ip=ctx.client_ip,
                path=ctx.normalized_path,
                user_agent=ctx.user_agent,
                maze_depth=max(1, decision.maze_depth),
                severity=decision.severity,
            )
        )
        if decision.drip_enabled:
            return self._wrap_drip(
                payload=body,
                content_type=ctype,
                status_code=200,
                depth=max(1, decision.maze_depth),
                repeat_hits=repeat_hits,
                use_async=use_async,
            )
        self.store.add_stream_metrics(virtual_bytes=len(body), wire_bytes=len(body))
        return PreparedResponse(
            status_code=200,
            headers=[("Content-Type", ctype), ("Cache-Control", "no-store")],
            body=body,
        )

    def report(self) -> TarpitReport:
        return self.store.build_report(
            active_tarpits=self._drip_slots.active,
            active_bombs=self._bomb_slots.active,
        )

    def format_report(self) -> str:
        return format_markdown_report(self.report())
