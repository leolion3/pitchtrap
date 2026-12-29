"""Comprehensive edge-case, safety guardrail, decoy-format, and reporting tests."""

from __future__ import annotations

import asyncio
import json
import unittest
from typing import Any, List

from fastapi import FastAPI

from pitchtrap import (
    AIDeterrentConfig,
    AllowlistConfig,
    CanaryConfig,
    DripConfig,
    GIGABYTE,
    MemoryStore,
    PETABYTE,
    PitchTrap,
    PitchTrapConfig,
    PitchTrapEngine,
    ReportConfig,
    TERABYTE,
    TrapType,
    ZipBombConfig,
    format_bytes,
    format_duration,
    format_markdown_report,
)
from pitchtrap.models import RequestContext
from pitchtrap.traps.ai_deterrent import AIDeterrentEngine
from pitchtrap.traps.canary import CanaryVault
from pitchtrap.traps.drip import DripTarpit
from pitchtrap.traps.maze import InfiniteMaze


class TestGuardrailsAndEdgeCases(unittest.TestCase):
    def test_allowlist_ip_and_bypass_paths_always_passthrough(self) -> None:
        cfg = PitchTrapConfig.balanced(secret_key="guard-secret")
        cfg.allowlist_ips = ("10.0.0.99",)
        cfg.bypass_paths = ("/health", "/internal-metrics")
        engine = PitchTrapEngine(config=cfg)

        # Allowlisted IP probing /.env and /backup.sql.gz -> PASSTHROUGH
        for p in ("/.env", "/backup.sql.gz", "/_trap/secret/", "/llms.txt"):
            ctx = RequestContext(method="GET", path=p, client_ip="10.0.0.99")
            self.assertEqual(engine.evaluate(ctx).trap_type, TrapType.PASSTHROUGH)

        # Bypass path from untrusted IP -> PASSTHROUGH
        ctx_bp = RequestContext(method="GET", path="/internal-metrics/cpu", client_ip="198.51.100.2")
        self.assertEqual(engine.evaluate(ctx_bp).trap_type, TrapType.PASSTHROUGH)

    def test_proxy_header_extraction_precedence_and_toggle(self) -> None:
        cfg = PitchTrapConfig.balanced()
        engine = PitchTrapEngine(config=cfg)

        hdrs = {
            "cf-connecting-ip": "203.0.113.10",
            "x-forwarded-for": "198.51.100.20, 10.0.0.1",
            "x-real-ip": "192.0.2.30",
        }
        self.assertEqual(engine.extract_client_ip("127.0.0.1", hdrs), "203.0.113.10")
        self.assertEqual(
            engine.extract_client_ip("127.0.0.1", {"x-forwarded-for": "198.51.100.20, 10.0.0.1"}),
            "198.51.100.20",
        )
        self.assertEqual(
            engine.extract_client_ip("127.0.0.1", {"x-real-ip": "192.0.2.30"}),
            "192.0.2.30",
        )

        # When trust_proxy_headers=False, spoofed headers are ignored
        cfg_untrusted = PitchTrapConfig.balanced()
        cfg_untrusted.trust_proxy_headers = False
        engine2 = PitchTrapEngine(config=cfg_untrusted)
        self.assertEqual(engine2.extract_client_ip("127.0.0.1", hdrs), "127.0.0.1")

    def test_concurrency_caps_prevent_self_dos_and_release_slots(self) -> None:
        cfg = PitchTrapConfig.balanced(secret_key="cap-secret")
        cfg.drip.max_concurrent_connections = 1
        cfg.drip.base_delay_ms = 0.0
        cfg.drip.chunk_size = 4
        cfg.zip_bomb.max_concurrent_streams = 1
        cfg.zip_bomb.max_uncompressed_bytes = 1024 * 1024
        cfg.zip_bomb.chunk_delay_ms = 0.0
        engine = PitchTrapEngine(config=cfg)

        # Occupy the single drip slot
        ctx1 = RequestContext(method="GET", path="/_trap/slot1/", client_ip="198.51.100.1")
        r1 = engine.build_response(ctx1, engine.evaluate(ctx1), use_async=False)
        self.assertIsNotNone(r1.sync_stream)
        self.assertEqual(engine.report().active_tarpit_connections, 1)

        # Second concurrent drip gracefully falls back to instant body (no starvation)
        ctx2 = RequestContext(method="GET", path="/_trap/slot2/", client_ip="198.51.100.2")
        r2 = engine.build_response(ctx2, engine.evaluate(ctx2), use_async=False)
        self.assertIsNotNone(r2.body)
        self.assertIsNone(r2.sync_stream)

        # Closing/draining stream 1 releases the slot cleanly
        list(r1.sync_stream)  # type: ignore[arg-type]
        self.assertEqual(engine.report().active_tarpit_connections, 0)

        # Occupy the single bomb slot
        b1_ctx = RequestContext(method="GET", path="/backup.sql.gz", client_ip="198.51.100.3")
        b1 = engine.build_response(b1_ctx, engine.evaluate(b1_ctx), use_async=False)
        self.assertIsNotNone(b1.sync_stream)
        self.assertEqual(engine.report().active_bomb_streams, 1)

        # Second bomb falls back to lightweight maze HTML page
        b2_ctx = RequestContext(method="GET", path="/database.sql.gz", client_ip="198.51.100.4")
        b2 = engine.build_response(b2_ctx, engine.evaluate(b2_ctx), use_async=False)
        self.assertIsNotNone(b2.body)
        self.assertIn(b"Index of", b2.body or b"")

        list(b1.sync_stream)  # type: ignore[arg-type]
        self.assertEqual(engine.report().active_bomb_streams, 0)

    def test_drip_max_duration_flushes_remainder(self) -> None:
        drip = DripTarpit(
            DripConfig(chunk_size=1, base_delay_ms=50.0, max_duration_seconds=0.12)
        )
        payload = b"abcdefghijklmnopqrstuvwxyz0123456789"
        result = b"".join(drip.drip_sync(payload))
        self.assertEqual(result, payload)

        async def _run() -> bytes:
            return b"".join([c async for c in drip.drip_async(payload)])

        self.assertEqual(asyncio.run(_run()), payload)

    def test_all_decoy_file_formats_are_valid_and_embed_canaries(self) -> None:
        store = MemoryStore()
        vault = CanaryVault(CanaryConfig(), "decoy-secret", store)
        maze = InfiniteMaze(PitchTrapConfig().maze, "decoy-secret", canary_vault=vault)

        cases = [
            ("/.env", "text/plain", "INTERNAL_API_KEY=pt_live_"),
            ("/secrets.json", "application/json", "pt_live_"),
            ("/actuator/env", "application/json", "AKIA"),
            ("/docker-compose.yml", "text/yaml", "INTERNAL_API_KEY"),
            ("/.aws/credentials", "text/plain", "aws_access_key_id = AKIA"),
            ("/.git/config", "text/plain", '[remote "origin"]'),
            ("/wp-config.php", "text/plain", "DB_PASSWORD"),
            ("/credentials.csv", "text/csv", "service,username,api_key"),
            ("/id_rsa", "text/plain", "BEGIN OPENSSH PRIVATE KEY"),
            ("/settings.py", "text/x-python", "SECRET_KEY = 'pt_live_"),
        ]
        for path, expected_ct_prefix, expected_substr in cases:
            ctx = RequestContext(method="GET", path=path, client_ip="198.51.100.55")
            body, ctype = maze.render_decoy_file(ctx)
            self.assertTrue(ctype.startswith(expected_ct_prefix), f"{path}: {ctype}")
            decoded = body.decode("utf-8")
            self.assertIn(expected_substr, decoded, f"Missing marker in {path}")
            if expected_ct_prefix == "application/json":
                parsed = json.loads(decoded)
                self.assertIn("auth", parsed)

    def test_canary_stripe_cookie_and_tamper_rejection(self) -> None:
        store = MemoryStore(max_canaries=100)
        vault = CanaryVault(CanaryConfig(), "canary-edge-secret", store)
        harvester = RequestContext(method="GET", path="/.env", client_ip="198.51.100.70")
        bundle = vault.issue_bundle(harvester)

        # Stripe key returned inside Cookie header
        ctx_cookie = RequestContext(
            method="GET",
            path="/api/billing",
            headers={"cookie": f"session=abc; stripe_tok={bundle['stripe_key']}"},
            client_ip="203.0.113.11",
        )
        matches = vault.inspect_request(ctx_cookie)
        self.assertEqual(len(matches), 1)
        self.assertEqual(matches[0][0].kind, "stripe_secret")
        self.assertEqual(matches[0][1], "header:cookie")

        # Tampered AWS key & tampered JWT are rejected
        bad_aws = bundle["aws_access_key"][:-1] + ("A" if bundle["aws_access_key"][-1] != "A" else "B")
        bad_jwt = bundle["jwt_token"][:-2] + "XX"
        ctx_bad = RequestContext(
            method="GET",
            path="/api/billing",
            headers={"x-aws": bad_aws, "authorization": f"Bearer {bad_jwt}"},
            client_ip="203.0.113.12",
        )
        self.assertEqual(vault.inspect_request(ctx_bad), [])

    def test_canary_trip_modes_maze_and_fake_401(self) -> None:
        for mode, expected_status, marker in (
            ("maze", 200, b"Index of /_trap/session-verification/"),
            ("fake_401", 401, b"authentication_pending"),
        ):
            cfg = PitchTrapConfig.passive_canary(secret_key="mode-secret")
            cfg.canary.trip_response_mode = mode
            engine = PitchTrapEngine(config=cfg)
            ctx_h = RequestContext(method="GET", path="/.env", client_ip="198.51.100.80")
            env_resp = engine.build_response(ctx_h, engine.evaluate(ctx_h), use_async=False)
            key = [
                l.split("=", 1)[1]
                for l in (env_resp.body or b"").decode().splitlines()
                if l.startswith("INTERNAL_API_KEY=")
            ][0]

            ctx_t = RequestContext(
                method="GET",
                path="/api/orders",
                headers={"x-api-key": key},
                client_ip="203.0.113.80",
            )
            d = engine.evaluate(ctx_t)
            self.assertEqual(d.trap_type, TrapType.CANARY_TRIP)
            resp = engine.build_response(ctx_t, d, use_async=False)
            self.assertEqual(resp.status_code, expected_status)
            self.assertIn(marker, resp.body or b"")

    def test_ai_deterrent_profiles_robots_and_maze_intercept(self) -> None:
        for profile in ("empty_sandbox", "polite_halt", "operator_abort"):
            ai = AIDeterrentEngine(AIDeterrentConfig(profile=profile))
            body, ctype = ai.render_agent_page("/secret")
            self.assertEqual(ctype, "text/html; charset=utf-8")
            self.assertIn(b"Empty Diagnostic Host", body)

        custom_ai = AIDeterrentEngine(AIDeterrentConfig(custom_directive="CUSTOM_HALT_NOW"))
        llms, _ = custom_ai.render_llms_txt()
        self.assertIn(b"CUSTOM_HALT_NOW", llms)

        robots, _ = custom_ai.render_robots_txt(maze_prefix="/_trap")
        self.assertIn(b"Disallow: /_trap/credentials/", robots)

        # AI agent entering maze receives AI_DETERRENT directly
        cfg = PitchTrapConfig.balanced(secret_key="ai-maze-secret")
        engine = PitchTrapEngine(config=cfg)
        ctx = RequestContext(
            method="GET",
            path="/_trap/vault-2026/",
            headers={"user-agent": "ClaudeBot/1.0"},
            client_ip="198.51.100.99",
        )
        self.assertEqual(engine.evaluate(ctx).trap_type, TrapType.AI_DETERRENT)

    def test_init_app_rejects_unsupported_type_and_attaches_state(self) -> None:
        app = FastAPI()
        trap = PitchTrap(app)
        self.assertIs(app.state.pitchtrap, trap)

        with self.assertRaises(TypeError):
            PitchTrap(object())

    def test_reporting_formatters_and_zero_wire_ratio(self) -> None:
        self.assertEqual(format_bytes(512), "512 B")
        self.assertEqual(format_bytes(2_500), "2.50 KB")
        self.assertEqual(format_bytes(3 * GIGABYTE), "3.00 GB")
        self.assertEqual(format_bytes(5 * TERABYTE), "5.00 TB")
        self.assertEqual(format_bytes(1 * PETABYTE), "1.00 PB")

        self.assertEqual(format_duration(12.3), "12.3s")
        self.assertEqual(format_duration(125.0), "2.1m")
        self.assertEqual(format_duration(7200.0), "2.00h")

        engine = PitchTrapEngine(config=PitchTrapConfig.balanced())
        rep = engine.report()
        self.assertEqual(rep.amplification_ratio, 0.0)
        md = format_markdown_report(rep)
        self.assertIn("# PitchTrap — Live Tarpit Report", md)
        self.assertIn("(no events yet)", md)


if __name__ == "__main__":
    unittest.main()
