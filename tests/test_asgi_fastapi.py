"""End-to-end ASGI & FastAPI integration tests (zero network, runs directly on ASGI protocol)."""

from __future__ import annotations

import asyncio
import gzip
import json
import unittest
from typing import Any, Dict, List, Tuple

from fastapi import FastAPI, Request

from pitchtrap import PitchTrap, PitchTrapConfig, ReportConfig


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


if __name__ == "__main__":
    unittest.main()
