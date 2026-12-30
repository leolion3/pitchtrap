"""Tests for the live graphical demo app (demo/app.py)."""

from __future__ import annotations

import asyncio
import importlib
import json
import os
import tempfile
import unittest

from test_asgi_fastapi import call_asgi


class TestLiveDemoApp(unittest.TestCase):
    def test_demo_dashboard_stats_bomb_preview_and_canary_flow(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            os.environ["PITCHTRAP_DATA_DIR"] = td
            os.environ["PITCHTRAP_SECRET"] = "demo-test-secret"
            import demo.app as demo_mod

            importlib.reload(demo_mod)
            app = demo_mod.app
            # Zero drip delay for fast unit testing
            demo_mod.trap.config.drip.base_delay_ms = 0.0
            demo_mod.trap.config.drip.max_delay_ms = 0.0
            demo_mod.trap.config.drip.chunk_size = 64

            async def _run() -> None:
                # 1. Dashboard & embed mode + frame-ancestors CSP
                st, hdr, body = await call_asgi(app, "GET", "/")
                self.assertEqual(st, 200)
                self.assertIn("https://pitchtrap.com", hdr.get("content-security-policy", ""))
                self.assertIn(b"Interactive Trap Console", body)

                st_e, _, body_e = await call_asgi(app, "GET", "/", query_string="embed=1")
                self.assertEqual(st_e, 200)
                self.assertNotIn(b"LIVE INTERACTIVE SANDBOX &amp; TELEMETRY", body_e)

                # 2. Safe 4 MiB bomb ratio demo
                st_b, _, body_b = await call_asgi(app, "GET", "/api/demo/bomb")
                self.assertEqual(st_b, 200)
                b_json = json.loads(body_b)
                self.assertGreater(b_json["amplification_ratio"], 500.0)

                # 3. Scrape /.env -> replay stolen canary key -> verify IP masking in /api/live-stats
                st_env, _, env_body = await call_asgi(app, "GET", "/.env", client_ip="198.51.100.42")
                self.assertEqual(st_env, 200)
                key = [
                    l.split("=", 1)[1]
                    for l in env_body.decode().splitlines()
                    if l.startswith("INTERNAL_API_KEY=")
                ][0]

                st_trip, _, _ = await call_asgi(
                    app,
                    "POST",
                    "/api/v1/orders",
                    headers={"authorization": f"Bearer {key}", "content-type": "application/json"},
                    body=b'{"symbol":"BTC-EUR","qty":1}',
                    client_ip="203.0.113.77",
                )
                self.assertEqual(st_trip, 401)

                st_stats, _, stats_body = await call_asgi(app, "GET", "/api/live-stats")
                self.assertEqual(st_stats, 200)
                stats = json.loads(stats_body)
                self.assertEqual(stats["canaries_tripped"], 1)
                self.assertEqual(stats["recent_canary_trips"][0]["harvested_by"], "198.51.100.***")
                self.assertEqual(stats["recent_canary_trips"][0]["used_by"], "203.0.113.***")

            asyncio.run(_run())


if __name__ == "__main__":
    unittest.main()
