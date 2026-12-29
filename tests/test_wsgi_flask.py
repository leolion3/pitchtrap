"""End-to-end WSGI & Flask-style integration tests."""

from __future__ import annotations

import gzip
import io
import json
import unittest
from typing import Any, Dict, List, Tuple

from pitchtrap import PitchTrap, PitchTrapConfig, ReportConfig


class _MiniFlaskApp:
    """Minimal Flask-compatible WSGI app so WSGI integration tests run even without Flask installed."""

    def __init__(self) -> None:
        self.extensions: Dict[str, Any] = {}
        self.wsgi_app = self._dispatch

    def _dispatch(self, environ: Dict[str, Any], start_response: Any) -> List[bytes]:
        path = environ.get("PATH_INFO", "/")
        if path == "/api/health-app":
            payload = b'{"status":"ok"}'
            start_response("200 OK", [("Content-Type", "application/json")])
            return [payload]
        if path == "/api/submit" and environ.get("REQUEST_METHOD") == "POST":
            raw = environ["wsgi.input"].read()
            start_response("200 OK", [("Content-Type", "application/json")])
            return [json.dumps({"echo": json.loads(raw)}).encode("utf-8")]
        start_response("404 Not Found", [("Content-Type", "text/plain")])
        return [b"not found"]

    def __call__(self, environ: Dict[str, Any], start_response: Any) -> Any:
        return self.wsgi_app(environ, start_response)


def call_wsgi(
    app: Any,
    method: str,
    path: str,
    headers: Dict[str, str] | None = None,
    query_string: str = "",
    body: bytes = b"",
    client_ip: str = "198.51.100.50",
) -> Tuple[int, Dict[str, str], bytes]:
    environ: Dict[str, Any] = {
        "REQUEST_METHOD": method.upper(),
        "PATH_INFO": path,
        "QUERY_STRING": query_string,
        "REMOTE_ADDR": client_ip,
        "CONTENT_LENGTH": str(len(body)),
        "wsgi.input": io.BytesIO(body),
    }
    for k, v in (headers or {}).items():
        if k.lower() == "content-type":
            environ["CONTENT_TYPE"] = v
        else:
            environ["HTTP_" + k.upper().replace("-", "_")] = v

    captured_status = 500
    captured_headers: Dict[str, str] = {}

    def start_response(status_line: str, resp_headers: List[Tuple[str, str]]) -> None:
        nonlocal captured_status
        captured_status = int(status_line.split(" ", 1)[0])
        for hk, hv in resp_headers:
            captured_headers[hk.lower()] = hv

    chunks = list(app(environ, start_response))
    return captured_status, captured_headers, b"".join(chunks)


class TestWSGIFlaskIntegration(unittest.TestCase):
    def setUp(self) -> None:
        self.app = _MiniFlaskApp()
        cfg = PitchTrapConfig.balanced(secret_key="flask-test-secret")
        cfg.zip_bomb.max_uncompressed_bytes = 2 * 1024 * 1024
        cfg.zip_bomb.chunk_delay_ms = 0.0
        cfg.drip.base_delay_ms = 0.0
        cfg.drip.max_delay_ms = 0.0
        cfg.drip.chunk_size = 64
        cfg.report = ReportConfig(enabled=True, auth_token="flask-report-token")
        self.trap = PitchTrap()
        self.trap.engine = PitchTrap(config=cfg).engine
        self.trap.config = self.trap.engine.config
        self.trap.store = self.trap.engine.store
        self.trap.init_app(self.app)

    def test_passthrough_and_wsgi_body_replay(self) -> None:
        st, _, body = call_wsgi(self.app, "GET", "/api/health-app")
        self.assertEqual(st, 200)
        self.assertEqual(json.loads(body), {"status": "ok"})

        payload = json.dumps({"trade": "ETH-USD", "side": "buy"}).encode("utf-8")
        st2, _, body2 = call_wsgi(
            self.app,
            "POST",
            "/api/submit",
            headers={"Content-Type": "application/json"},
            body=payload,
        )
        self.assertEqual(st2, 200)
        self.assertEqual(json.loads(body2), {"echo": {"trade": "ETH-USD", "side": "buy"}})

    def test_all_traps_on_wsgi_flask(self) -> None:
        trips: List[Any] = []
        self.trap.on_canary_trip(trips.append)

        # Zip bomb
        st1, hdr1, body1 = call_wsgi(self.app, "GET", "/backup.sql.gz", client_ip="198.51.100.60")
        self.assertEqual(st1, 200)
        self.assertEqual(hdr1.get("content-encoding"), "gzip")
        self.assertEqual(len(gzip.decompress(body1)), 2 * 1024 * 1024)

        # Harvest decoy /.aws/credentials
        st2, _, creds_body = call_wsgi(self.app, "GET", "/.aws/credentials", client_ip="198.51.100.61")
        self.assertEqual(st2, 200)
        aws_key = ""
        for line in creds_body.decode("utf-8").splitlines():
            if line.startswith("aws_access_key_id"):
                aws_key = line.split("=", 1)[1].strip()
        self.assertTrue(aws_key.startswith("AKIA"))

        # Stolen AWS key returned on real POST endpoint
        st3, _, _ = call_wsgi(
            self.app,
            "POST",
            "/api/submit",
            headers={"X-API-Key": aws_key},
            body=b'{"a":1}',
            client_ip="203.0.113.77",
        )
        self.assertEqual(st3, 401)
        self.assertEqual(len(trips), 1)
        self.assertEqual(trips[0].canary.source_ip, "198.51.100.61")
        self.assertEqual(trips[0].attacker_ip, "203.0.113.77")

        # Markdown report endpoint
        st4, hdr4, md = call_wsgi(
            self.app,
            "GET",
            "/_pitchtrap/report",
            query_string="format=markdown",
            headers={"X-PitchTrap-Token": "flask-report-token"},
        )
        self.assertEqual(st4, 200)
        self.assertIn("text/markdown", hdr4.get("content-type", ""))
        self.assertIn("# PitchTrap — Live Tarpit Report", md.decode("utf-8"))
        self.assertIn("198.51.100.61", md.decode("utf-8"))


if __name__ == "__main__":
    unittest.main()
