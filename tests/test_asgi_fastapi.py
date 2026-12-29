"""End-to-end ASGI & FastAPI integration tests (zero network, runs directly on ASGI protocol)."""

from __future__ import annotations

import asyncio
import gzip
import json
import unittest
from typing import Any, Dict, List, Tuple

from fastapi import FastAPI, Request

from pitchtrap import AllowlistConfig, PitchTrap, PitchTrapConfig, ReportConfig, Severity


async def call_asgi(
    app: Any,
    method: str,
    path: str,
    headers: Dict[str, str] | None = None,
    query_string: str = "",
    body: bytes = b"",
    client_ip: str = "198.51.100.1",
) -> Tuple[int, Dict[str, str], bytes]:
    raw_headers = [
        (k.lower().encode("latin-1"), v.encode("latin-1"))
        for k, v in (headers or {}).items()
    ]
    scope = {
        "type": "http",
        "asgi": {"version": "3.0"},
        "http_version": "1.1",
        "method": method.upper(),
        "scheme": "http",
        "path": path,
        "raw_path": path.encode("latin-1"),
        "query_string": query_string.encode("latin-1"),
        "headers": raw_headers,
        "client": (client_ip, 54321),
        "server": ("testserver", 80),
    }

    sent_body = False

    async def receive() -> Dict[str, Any]:
        nonlocal sent_body
        if not sent_body:
            sent_body = True
            return {"type": "http.request", "body": body, "more_body": False}
        return {"type": "http.disconnect"}

    status = 500
    resp_headers: Dict[str, str] = {}
    chunks: List[bytes] = []

    async def send(message: Dict[str, Any]) -> None:
        nonlocal status
        if message["type"] == "http.response.start":
            status = message["status"]
            for hk, hv in message.get("headers", []):
                resp_headers[hk.decode("latin-1").lower()] = hv.decode("latin-1")
        elif message["type"] == "http.response.body":
            if message.get("body"):
                chunks.append(message["body"])

    await app(scope, receive, send)
    return status, resp_headers, b"".join(chunks)


class TestFastAPIIntegration(unittest.TestCase):
    def setUp(self) -> None:
        self.app = FastAPI()
        cfg = PitchTrapConfig.balanced(secret_key="fastapi-test-secret")
        cfg.zip_bomb.max_uncompressed_bytes = 2 * 1024 * 1024
        cfg.zip_bomb.chunk_delay_ms = 0.0
        cfg.drip.base_delay_ms = 0.0
        cfg.drip.max_delay_ms = 0.0
        cfg.drip.chunk_size = 64
        cfg.report = ReportConfig(enabled=True, auth_token="secret-report-key")
        self.trap = PitchTrap(self.app, config=cfg)

        self.tripped_events: List[Any] = []

        @self.trap.on_canary_trip
        def _on_trip(ev: Any) -> None:
            self.tripped_events.append(ev)

        @self.app.get("/api/ping")
        async def ping():
            return {"ok": True}

        @self.app.post("/api/echo")
        async def echo(request: Request):
            data = await request.json()
            return {"received": data}

    def test_legitimate_routes_and_post_body_replay_work_untouched(self) -> None:
        async def _run() -> None:
            status, _, body = await call_asgi(self.app, "GET", "/api/ping")
            self.assertEqual(status, 200)
            self.assertEqual(json.loads(body), {"ok": True})

            payload = json.dumps({"symbol": "BTC-EUR", "qty": 2.5}).encode("utf-8")
            status2, _, body2 = await call_asgi(
                self.app,
                "POST",
                "/api/echo",
                headers={"content-type": "application/json"},
                body=payload,
            )
            self.assertEqual(status2, 200)
            self.assertEqual(json.loads(body2), {"received": {"symbol": "BTC-EUR", "qty": 2.5}})

        asyncio.run(_run())

    def test_all_five_traps_end_to_end_on_fastapi(self) -> None:
        async def _run() -> None:
            # Trap 1: Gzip bomb on /backup.sql.gz
            st1, hdr1, body1 = await call_asgi(self.app, "GET", "/backup.sql.gz", client_ip="198.51.100.11")
            self.assertEqual(st1, 200)
            self.assertEqual(hdr1.get("content-encoding"), "gzip")
            self.assertEqual(len(gzip.decompress(body1)), 2 * 1024 * 1024)

            # Trap 2 + 3: Infinite maze + decoy .env
            st2, _, body2 = await call_asgi(self.app, "GET", "/_trap/finance/2026/", client_ip="198.51.100.12")
            self.assertEqual(st2, 200)
            self.assertIn(b"Index of /_trap/finance/2026/", body2)

            st3, _, env_body = await call_asgi(self.app, "GET", "/.env", client_ip="198.51.100.13")
            self.assertEqual(st3, 200)
            stolen_key = ""
            for line in env_body.decode("utf-8").splitlines():
                if line.startswith("INTERNAL_API_KEY="):
                    stolen_key = line.split("=", 1)[1].strip()
            self.assertTrue(stolen_key.startswith("pt_live_"))

            # Trap 4: Stolen key returns from a DIFFERENT IP on a REAL POST endpoint!
            st4, _, _ = await call_asgi(
                self.app,
                "POST",
                "/api/echo",
                headers={"content-type": "application/json"},
                body=json.dumps({"api_key": stolen_key}).encode("utf-8"),
                client_ip="203.0.113.200",
            )
            self.assertEqual(st4, 401)
            self.assertEqual(len(self.tripped_events), 1)
            self.assertEqual(self.tripped_events[0].canary.source_ip, "198.51.100.13")
            self.assertEqual(self.tripped_events[0].attacker_ip, "203.0.113.200")

            # Trap 5: AI agent deterrent on /llms.txt
            st5, _, body5 = await call_asgi(self.app, "GET", "/llms.txt", client_ip="198.51.100.14")
            self.assertEqual(st5, 200)
            self.assertIn(b"EMPTY_SANDBOX", body5)

            # Protected Report endpoint (unauthorized vs authorized)
            st_unauth, _, _ = await call_asgi(self.app, "GET", "/_pitchtrap/report")
            self.assertEqual(st_unauth, 401)

            st_rep, _, rep_body = await call_asgi(
                self.app,
                "GET",
                "/_pitchtrap/report",
                headers={"authorization": "Bearer secret-report-key"},
            )
            self.assertEqual(st_rep, 200)
            rep = json.loads(rep_body)
            self.assertGreaterEqual(rep["total_trapped_requests"], 5)
            self.assertEqual(rep["canaries_tripped"], 1)
            self.assertGreaterEqual(rep["virtual_bytes_streamed"], 2 * 1024 * 1024)

        asyncio.run(_run())

    def test_strict_route_allowlist_blocks_or_traps_unlisted_paths(self) -> None:
        async def _run() -> None:
            app_strict = FastAPI()
            cfg = PitchTrapConfig.passive_canary(secret_key="allowlist-secret")
            cfg.allowlist = AllowlistConfig(
                enabled=True,
                allowed_routes={
                    "/api/ping": ("GET", "OPTIONS"),
                    "/api/echo": ("POST", "OPTIONS"),
                },
                unmatched_action="block_403",
                forbidden_body="Access Denied",
            )
            PitchTrap(app_strict, config=cfg)

            @app_strict.get("/api/ping")
            async def ping():
                return {"ok": True}

            # Allowed path + allowed method -> 200
            st_ok, _, body_ok = await call_asgi(app_strict, "GET", "/api/ping")
            self.assertEqual(st_ok, 200)
            self.assertEqual(json.loads(body_ok), {"ok": True})

            # Allowed path + disallowed method -> 403
            st_method, _, body_method = await call_asgi(app_strict, "DELETE", "/api/ping")
            self.assertEqual(st_method, 403)
            self.assertEqual(body_method, b"Access Denied")

            # Unknown / nonexistent path -> 403
            st_403, _, body_403 = await call_asgi(app_strict, "GET", "/does-not-exist")
            self.assertEqual(st_403, 403)
            self.assertEqual(body_403, b"Access Denied")

            # Specific traps (/.env) still take precedence over 403 block!
            st_env, _, body_env = await call_asgi(app_strict, "GET", "/.env")
            self.assertEqual(st_env, 200)
            self.assertIn(b"INTERNAL_API_KEY=pt_live_", body_env)

            # Maze catch-all mode routes nonexistent paths into the Infinite Maze
            app_maze = FastAPI()
            cfg_maze = PitchTrapConfig.passive_canary(secret_key="allowlist-maze")
            cfg_maze.allowlist = AllowlistConfig(
                enabled=True,
                allowed_routes={"/api/ping": ("GET",)},
                unmatched_action="maze",
            )
            PitchTrap(app_maze, config=cfg_maze)
            st_m, _, body_m = await call_asgi(app_maze, "GET", "/random/nonexistent")
            self.assertEqual(st_m, 200)
            self.assertIn(b"Index of /random/nonexistent/", body_m)

        asyncio.run(_run())

    def test_tiered_severity_chaining_escalates_by_probe_risk(self) -> None:
        async def _run() -> None:
            app_tiered = FastAPI()
            cfg = PitchTrapConfig.tiered(secret_key="tiered-secret")
            cfg.drip.base_delay_ms = 0.0
            cfg.drip.max_delay_ms = 0.0
            cfg.drip.chunk_size = 64
            cfg.escalation.drip_escalation_hits = 2
            trap_t = PitchTrap(app_tiered, config=cfg)

            seen_events: List[Any] = []
            trap_t.on_trap_event(seen_events.append)

            # 1. API key enumeration -> MEDIUM severity -> routed into deterministic Maze
            st1, _, b1 = await call_asgi(app_tiered, "GET", "/api/v1/keys", client_ip="198.51.100.90")
            self.assertEqual(st1, 200)
            self.assertIn(b"Index of /api/v1/keys/", b1)
            self.assertEqual(seen_events[-1].severity, Severity.MEDIUM)

            # 2. Secret file harvest (/.env) -> HIGH severity -> live canary decoy file
            st2, _, b2 = await call_asgi(app_tiered, "GET", "/.env", client_ip="198.51.100.90")
            self.assertEqual(st2, 200)
            self.assertIn(b"INTERNAL_API_KEY=pt_live_", b2)
            self.assertEqual(seen_events[-1].severity, Severity.HIGH)

            # Extract stolen canary key
            stolen = ""
            for line in b2.decode("utf-8").splitlines():
                if line.startswith("INTERNAL_API_KEY="):
                    stolen = line.split("=", 1)[1].strip()

            # 3. Repeat probe from same IP (prior_hits >= 2) automatically steps up to DRIP maze
            st3, _, _ = await call_asgi(app_tiered, "GET", "/api/v1/tokens", client_ip="198.51.100.90")
            self.assertEqual(st3, 200)
            self.assertEqual(seen_events[-1].trap_type.value, "drip")

            # 4. Returning stolen canary key -> CRITICAL severity -> throttled 401 + attribution
            st4, _, _ = await call_asgi(
                app_tiered,
                "GET",
                "/api/v1/orders",
                headers={"authorization": f"Bearer {stolen}"},
                client_ip="203.0.113.99",
            )
            self.assertEqual(st4, 401)
            self.assertEqual(seen_events[-1].severity, Severity.CRITICAL)

        asyncio.run(_run())


if __name__ == "__main__":
    unittest.main()
