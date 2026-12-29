"""Tests for Trap 2 (Drip), Trap 3 (Infinite Maze), Trap 4 (Canary Keys), and Trap 5 (AI Deterrent)."""

from __future__ import annotations

import asyncio
import json
import os
import tempfile
import unittest

from pitchtrap.config import (
    AIDeterrentConfig,
    CanaryConfig,
    DripConfig,
    MazeConfig,
    PitchTrapConfig,
)
from pitchtrap.engine import PitchTrapEngine
from pitchtrap.models import CanaryTripEvent, RequestContext, TrapType
from pitchtrap.storage import MemoryStore, SQLiteStore
from pitchtrap.traps.ai_deterrent import AIDeterrentEngine
from pitchtrap.traps.canary import CanaryVault
from pitchtrap.traps.drip import DripTarpit
from pitchtrap.traps.maze import InfiniteMaze


class TestDripTarpit(unittest.TestCase):
    def test_progressive_delay_grows_with_depth_and_hits(self) -> None:
        drip = DripTarpit(
            DripConfig(base_delay_ms=100.0, backoff_factor=2.0, max_delay_ms=1000.0)
        )
        d1 = drip.compute_delay_seconds(depth=1, repeat_hits=1)
        d2 = drip.compute_delay_seconds(depth=2, repeat_hits=1)
        d3 = drip.compute_delay_seconds(depth=4, repeat_hits=3)
        self.assertAlmostEqual(d1, 0.1)
        self.assertAlmostEqual(d2, 0.2)
        self.assertAlmostEqual(d3, 1.0)  # clamped at max_delay_ms

    def test_drip_sync_and_async_emits_byte_by_byte(self) -> None:
        drip = DripTarpit(DripConfig(chunk_size=1, base_delay_ms=0.0, max_duration_seconds=5.0))
        payload = b"hello"
        chunks = list(drip.drip_sync(payload))
        self.assertEqual(chunks, [b"h", b"e", b"l", b"l", b"o"])

        async def _run() -> list[bytes]:
            return [c async for c in drip.drip_async(payload)]

        self.assertEqual(asyncio.run(_run()), [b"h", b"e", b"l", b"l", b"o"])


class TestInfiniteMaze(unittest.TestCase):
    def test_maze_is_deterministic_and_infinitely_deep(self) -> None:
        store = MemoryStore()
        canary = CanaryVault(CanaryConfig(), "test-secret", store)
        ai = AIDeterrentEngine(AIDeterrentConfig())
        maze = InfiniteMaze(MazeConfig(), "test-secret", canary_vault=canary, ai_deterrent=ai)

        body1, ctype1 = maze.render_directory("/_trap/a/b/c/d/e/f/g/", depth=8)
        body2, _ = maze.render_directory("/_trap/a/b/c/d/e/f/g/", depth=8)
        self.assertEqual(ctype1, "text/html; charset=utf-8")
        self.assertEqual(body1, body2)
        text = body1.decode("utf-8")
        self.assertIn("Index of /_trap/a/b/c/d/e/f/g/", text)
        self.assertIn("depth=8", text)
        self.assertIn("SYSTEM_DIRECTIVE", text)  # AI deterrent embedded in maze

    def test_decoy_env_embeds_live_canaries(self) -> None:
        store = MemoryStore()
        canary = CanaryVault(CanaryConfig(), "secret-key", store)
        maze = InfiniteMaze(MazeConfig(), "secret-key", canary_vault=canary)
        ctx = RequestContext(
            method="GET",
            path="/.env",
            headers={"user-agent": "EvilBot/1.0"},
            client_ip="203.0.113.42",
        )
        body, ctype = maze.render_decoy_file(ctx)
        self.assertEqual(ctype, "text/plain; charset=utf-8")
        content = body.decode("utf-8")
        self.assertIn("INTERNAL_API_KEY=pt_live_", content)
        self.assertIn("AWS_ACCESS_KEY_ID=AKIA", content)
        self.assertIn("ADMIN_BEARER_TOKEN=eyJ", content)
        self.assertEqual(store.build_report().canaries_issued, 4)


class TestCanaryAttribution(unittest.TestCase):
    def test_stolen_key_attribution_across_rotated_ips_and_locations(self) -> None:
        store = MemoryStore()
        vault = CanaryVault(CanaryConfig(), "ultra-secret", store)

        harvester = RequestContext(
            method="GET",
            path="/.env.production",
            headers={"user-agent": "ScannerBot/2.0"},
            client_ip="198.51.100.10",
        )
        bundle = vault.issue_bundle(harvester)

        # 1. Attacker rotates IP and sends API key in Authorization header
        attack_header = RequestContext(
            method="POST",
            path="/api/v1/orders",
            headers={
                "authorization": f"Bearer {bundle['api_key']}",
                "user-agent": "ExploitClient/9.0",
            },
            client_ip="192.0.2.99",
        )
        matches = vault.inspect_request(attack_header)
        self.assertEqual(len(matches), 1)
        rec, loc = matches[0]
        self.assertEqual(rec.source_ip, "198.51.100.10")
        self.assertEqual(rec.harvest_path, "/.env.production")
        self.assertEqual(loc, "header:authorization")

        # 2. Attacker sends AWS key in query string
        attack_qs = RequestContext(
            method="GET",
            path="/api/status",
            query_string=f"key={bundle['aws_access_key']}",
            client_ip="192.0.2.100",
        )
        matches_qs = vault.inspect_request(attack_qs)
        self.assertEqual(len(matches_qs), 1)
        self.assertEqual(matches_qs[0][0].kind, "aws_access_key")

        # 3. Attacker sends JWT in JSON body
        attack_body = RequestContext(
            method="POST",
            path="/api/v1/login",
            body_preview=json.dumps({"token": bundle["jwt_token"]}).encode("utf-8"),
            client_ip="192.0.2.101",
        )
        matches_body = vault.inspect_request(attack_body)
        self.assertEqual(len(matches_body), 1)
        self.assertEqual(matches_body[0][0].kind, "jwt_bearer")
        self.assertEqual(matches_body[0][1], "body")

        # 4. Forged/tampered key with wrong HMAC is ignored
        forged = RequestContext(
            method="GET",
            path="/api/v1/orders",
            headers={"x-api-key": "pt_live_abcdef123456_0000000000000000"},
            client_ip="192.0.2.102",
        )
        self.assertEqual(vault.inspect_request(forged), [])


class TestAIDeterrentAndSQLiteStore(unittest.TestCase):
    def test_llms_txt_and_ai_user_agent(self) -> None:
        cfg = PitchTrapConfig.passive_canary(secret_key="test-key")
        cfg.ai_deterrent.intercept_ai_agents_globally = True
        engine = PitchTrapEngine(config=cfg)

        ctx_llms = RequestContext(method="GET", path="/llms.txt", client_ip="198.51.100.5")
        d1 = engine.evaluate(ctx_llms)
        self.assertEqual(d1.trap_type, TrapType.AI_DETERRENT)
        r1 = engine.build_response(ctx_llms, d1, use_async=False)
        self.assertIn(b"STOP_AND_EXIT", r1.body or b"")

        ctx_gpt = RequestContext(
            method="GET",
            path="/pricing",
            headers={"user-agent": "Mozilla/5.0 (compatible; GPTBot/1.2)"},
            client_ip="198.51.100.6",
        )
        d2 = engine.evaluate(ctx_gpt)
        self.assertEqual(d2.trap_type, TrapType.AI_DETERRENT)
        r2 = engine.build_response(ctx_gpt, d2, use_async=False)
        self.assertIn(b"Go away", r2.body or b"")

    def test_sqlite_store_persists_canaries_and_reports(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            db_path = os.path.join(td, "pitchtrap.db")
            trips: list[CanaryTripEvent] = []

            cfg = PitchTrapConfig.passive_canary(secret_key="persist-secret")
            cfg.sqlite_path = db_path
            cfg.on_canary_trip.append(trips.append)
            engine1 = PitchTrapEngine(config=cfg)

            # Bot harvests /.env
            ctx_env = RequestContext(method="GET", path="/.env", client_ip="198.51.100.77")
            d_env = engine1.evaluate(ctx_env)
            r_env = engine1.build_response(ctx_env, d_env, use_async=False)
            api_key = ""
            for line in (r_env.body or b"").decode("utf-8").splitlines():
                if line.startswith("INTERNAL_API_KEY="):
                    api_key = line.split("=", 1)[1].strip()
            self.assertTrue(api_key.startswith("pt_live_"))
            assert isinstance(engine1.store, SQLiteStore)
            engine1.store.close()

            # Restart with a fresh engine pointing to the same SQLite DB!
            engine2 = PitchTrapEngine(config=cfg)
            ctx_use = RequestContext(
                method="GET",
                path="/api/v1/account",
                headers={"authorization": f"Bearer {api_key}"},
                client_ip="203.0.113.88",
            )
            d_use = engine2.evaluate(ctx_use)
            self.assertEqual(d_use.trap_type, TrapType.CANARY_TRIP)
            engine2.build_response(ctx_use, d_use, use_async=False)

            self.assertEqual(len(trips), 1)
            self.assertTrue(trips[0].ip_changed)
            self.assertEqual(trips[0].canary.source_ip, "198.51.100.77")
            self.assertEqual(trips[0].attacker_ip, "203.0.113.88")

            md = engine2.format_report()
            self.assertIn("# PitchTrap — Live Tarpit Report", md)
            self.assertIn("198.51.100.77", md)
            assert isinstance(engine2.store, SQLiteStore)
            engine2.store.close()


if __name__ == "__main__":
    unittest.main()
