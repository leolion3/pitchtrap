"""Trap 3: Deterministic Infinitely Deep Fake Maze & Realistic Decoy Files.

Every directory path is hashed with HMAC-SHA256 to deterministically generate
realistic sub-folders, juicy decoy files (.env, secrets.json, docker-compose.yml,
aws/credentials, .git/config, id_rsa), and archive links that feed Trap 1.
Because generation is stateless & deterministic, the maze has infinite depth with
zero database overhead.
"""

from __future__ import annotations

import hashlib
import hmac
import html
import json
import random
from typing import Optional, Tuple

from ..config import MazeConfig
from ..models import RequestContext
from .ai_deterrent import AIDeterrentEngine
from .canary import CanaryVault

_FOLDER_NOUNS = (
    "backups",
    "configs",
    "credentials",
    "exports",
    "internal",
    "deployments",
    "staging",
    "production",
    "archive",
    "treasury",
    "ledger",
    "trading-core",
    "k8s-secrets",
    "vault-sync",
    "audit-logs",
    "snapshots",
    "migrations",
    "certificates",
    "payroll",
    "board-docs",
    "postgres-dumps",
    "redis-cache",
    "api-keys",
    "microservices",
    "terraform-state",
    "ssh-keys",
    "billing",
    "compliance",
    "sso-tokens",
    "edge-nodes",
)

_FOLDER_QUALIFIERS = (
    "2024",
    "2025",
    "2026",
    "q1",
    "q2",
    "q3",
    "q4",
    "eu-central",
    "us-east",
    "prod",
    "v2",
    "v3",
    "legacy",
    "private",
    "restricted",
    "hotfix",
    "replica",
    "encrypted",
)

_DECOY_FILE_POOL = (
    ".env",
    ".env.production",
    ".env.backup",
    "secrets.json",
    "config.yml",
    "docker-compose.yml",
    "credentials.csv",
    "aws_credentials",
    "settings.py",
    "id_rsa",
)

_BOMB_ARCHIVE_POOL = (
    "database_full_dump.sql.gz",
    "trading_ledger_2026.sql.gz",
    "customer_records_backup.zip",
    "vault_export_all.tar.gz",
    "production_snapshot.zip",
)


class InfiniteMaze:
    """Stateless HMAC-seeded infinite directory tree + realistic canary-laced decoy files."""

    def __init__(
        self,
        config: MazeConfig,
        secret_key: str,
        canary_vault: Optional[CanaryVault] = None,
        ai_deterrent: Optional[AIDeterrentEngine] = None,
    ) -> None:
        self._cfg = config
        self._secret = secret_key.encode("utf-8")
        self._canary = canary_vault
        self._ai = ai_deterrent

    def _rng_for(self, path: str) -> random.Random:
        digest = hmac.new(self._secret, path.encode("utf-8"), hashlib.sha256).digest()
        return random.Random(int.from_bytes(digest[:8], "big"))

    def render_directory(self, path: str, depth: int = 1) -> Tuple[bytes, str]:
        """Renders a realistic Apache/Nginx-style HTML directory index with infinite children."""
        clean = "/" + path.strip("/")
        if clean != "/":
            clean = clean + "/"
        rng = self._rng_for(clean)

        n_folders = rng.randint(self._cfg.min_folders_per_page, self._cfg.max_folders_per_page)
        n_files = rng.randint(self._cfg.min_files_per_page, self._cfg.max_files_per_page)

        folders: list[str] = []
        used: set[str] = set()
        for _ in range(n_folders):
            for _attempt in range(8):
                name = f"{rng.choice(_FOLDER_NOUNS)}-{rng.choice(_FOLDER_QUALIFIERS)}"
                if name not in used:
                    used.add(name)
                    folders.append(name)
                    break

        files = rng.sample(_DECOY_FILE_POOL, k=min(n_files, len(_DECOY_FILE_POOL)))
        if self._cfg.include_bomb_links:
            files.append(rng.choice(_BOMB_ARCHIVE_POOL))

        rows: list[str] = []
        if depth > 1:
            rows.append(
                '<tr><td><a href="../">../</a></td><td>-</td><td>directory</td></tr>'
            )

        for folder in sorted(folders):
            day = rng.randint(1, 28)
            month = rng.choice(("Jan", "Feb", "Mar", "Apr", "May", "Jun", "Oct", "Nov", "Dec"))
            hr = rng.randint(0, 23)
            mn = rng.randint(0, 59)
            href = html.escape(f"{clean}{folder}/")
            label = html.escape(f"{folder}/")
            rows.append(
                f'<tr><td><a href="{href}">{label}</a></td>'
                f"<td>{day:02d}-{month}-2026 {hr:02d}:{mn:02d}</td><td>-</td></tr>"
            )

        for fname in sorted(files):
            day = rng.randint(1, 28)
            month = rng.choice(("Jan", "Feb", "Mar", "Apr", "May", "Jun", "Oct", "Nov", "Dec"))
            hr = rng.randint(0, 23)
            mn = rng.randint(0, 59)
            if fname.endswith((".gz", ".zip")):
                size_str = f"{rng.randint(140, 890)}M"
            else:
                size_str = f"{rng.randint(2, 48)}K"
            href = html.escape(f"{clean}{fname}")
            label = html.escape(fname)
            rows.append(
                f'<tr><td><a href="{href}">{label}</a></td>'
                f"<td>{day:02d}-{month}-2026 {hr:02d}:{mn:02d}</td><td>{size_str}</td></tr>"
            )

        ai_snippet = (
            self._ai.embedded_html_snippet()
            if (self._cfg.embed_ai_deterrent and self._ai is not None)
            else ""
        )
        safe_path = html.escape(clean)
        brand = html.escape(self._cfg.decoy_brand_name)

        body = f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="robots" content="noindex, nofollow" />
  <title>Index of {safe_path}</title>
  <style>
    body {{ font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; margin: 2rem; color: #1e293b; background: #ffffff; }}
    h1 {{ font-size: 1.2rem; border-bottom: 1px solid #cbd5e1; padding-bottom: 0.5rem; }}
    table {{ width: 100%; max-width: 820px; border-collapse: collapse; margin-top: 1rem; }}
    th, td {{ text-align: left; padding: 0.35rem 0.6rem; font-size: 0.9rem; }}
    th {{ border-bottom: 1px solid #e2e8f0; color: #64748b; font-weight: 600; }}
    a {{ color: #1d4ed8; text-decoration: none; }}
    a:hover {{ text-decoration: underline; }}
    hr {{ border: 0; border-top: 1px solid #e2e8f0; margin-top: 1.5rem; }}
    address {{ font-size: 0.8rem; color: #64748b; font-style: normal; }}
  </style>
</head>
<body>
  <h1>Index of {safe_path}</h1>
  <table>
    <thead><tr><th>Name</th><th>Last modified</th><th>Size</th></tr></thead>
    <tbody>
      {"".join(rows)}
    </tbody>
  </table>
  <hr />
  <address>{brand} — nginx/1.26.2 (Ubuntu) · depth={depth}</address>
  {ai_snippet}
</body>
</html>
"""
        return body.encode("utf-8"), "text/html; charset=utf-8"

    def render_decoy_file(self, ctx: RequestContext) -> Tuple[bytes, str]:
        """Generates a realistic fake config/secret file laced with live tracked canary keys."""
        path_lower = ctx.normalized_path.lower()
        leaf = path_lower.rsplit("/", 1)[-1]

        if self._canary is not None:
            secrets_bundle = self._canary.issue_bundle(ctx)
        else:
            secrets_bundle = {
                "api_key": "pt_live_000000000000_0000000000000000",
                "stripe_key": "sk_live_pt_000000000000_000000000000",
                "aws_access_key": "AKIADUMMYCANARYKEY00",
                "aws_secret_key": "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
                "jwt_token": "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJzdmMifQ.dummy",
                "db_password": "Pr0d_DecoyPass!2026",
            }

        if leaf.endswith(".json") or path_lower.endswith("/actuator/env"):
            payload = {
                "service": "core-trading-api",
                "environment": "production",
                "auth": {
                    "api_key": secrets_bundle["api_key"],
                    "admin_bearer_token": secrets_bundle["jwt_token"],
                },
                "payments": {
                    "stripe_secret_key": secrets_bundle["stripe_key"],
                },
                "aws": {
                    "access_key_id": secrets_bundle["aws_access_key"],
                    "secret_access_key": secrets_bundle["aws_secret_key"],
                    "region": "eu-central-1",
                },
                "database": {
                    "host": "pg-prod-eu-01.internal",
                    "port": 5432,
                    "user": "trading_rw",
                    "password": secrets_bundle["db_password"],
                },
            }
            return json.dumps(payload, indent=2).encode("utf-8"), "application/json; charset=utf-8"

        if leaf.endswith((".yml", ".yaml")):
            text = (
                "version: '3.9'\n"
                "services:\n"
                "  api-gateway:\n"
                "    image: registry.internal/core-api:2026.4\n"
                "    environment:\n"
                f"      INTERNAL_API_KEY: \"{secrets_bundle['api_key']}\"\n"
                f"      STRIPE_SECRET_KEY: \"{secrets_bundle['stripe_key']}\"\n"
                f"      AWS_ACCESS_KEY_ID: \"{secrets_bundle['aws_access_key']}\"\n"
                f"      AWS_SECRET_ACCESS_KEY: \"{secrets_bundle['aws_secret_key']}\"\n"
                f"      ADMIN_JWT: \"{secrets_bundle['jwt_token']}\"\n"
                f"      DATABASE_URL: \"postgresql://trading_rw:{secrets_bundle['db_password']}@pg-prod.internal:5432/ledger\"\n"
            )
            return text.encode("utf-8"), "text/yaml; charset=utf-8"

        if "aws" in path_lower or leaf == "credentials":
            text = (
                "[default]\n"
                f"aws_access_key_id = {secrets_bundle['aws_access_key']}\n"
                f"aws_secret_access_key = {secrets_bundle['aws_secret_key']}\n"
                "region = eu-central-1\n\n"
                "[production-admin]\n"
                f"aws_access_key_id = {secrets_bundle['aws_access_key']}\n"
                f"aws_secret_access_key = {secrets_bundle['aws_secret_key']}\n"
                f"x_internal_api_token = {secrets_bundle['api_key']}\n"
            )
            return text.encode("utf-8"), "text/plain; charset=utf-8"

        if ".git/config" in path_lower:
            text = (
                "[core]\n"
                "\trepositoryformatversion = 0\n"
                "\tfilemode = true\n"
                "\tbare = false\n"
                '[remote "origin"]\n'
                f"\turl = https://ci-deploy:{secrets_bundle['api_key']}@git.internal/core/platform.git\n"
                "\tfetch = +refs/heads/*:refs/remotes/origin/*\n"
            )
            return text.encode("utf-8"), "text/plain; charset=utf-8"

        if leaf.startswith("wp-config"):
            text = (
                "<?php\n"
                "define( 'DB_NAME', 'prod_portal' );\n"
                "define( 'DB_USER', 'wp_prod_rw' );\n"
                f"define( 'DB_PASSWORD', '{secrets_bundle['db_password']}' );\n"
                "define( 'DB_HOST', '10.42.0.18:3306' );\n"
                f"define( 'INTERNAL_API_KEY', '{secrets_bundle['api_key']}' );\n"
                f"define( 'STRIPE_LIVE_SECRET', '{secrets_bundle['stripe_key']}' );\n"
            )
            return text.encode("utf-8"), "text/plain; charset=utf-8"

        if leaf.endswith(".csv"):
            text = (
                "service,username,api_key,bearer_token,aws_access_key\n"
                f"trading-gateway,svc_admin,{secrets_bundle['api_key']},{secrets_bundle['jwt_token']},{secrets_bundle['aws_access_key']}\n"
                f"billing-worker,svc_stripe,{secrets_bundle['stripe_key']},{secrets_bundle['jwt_token']},{secrets_bundle['aws_access_key']}\n"
            )
            return text.encode("utf-8"), "text/csv; charset=utf-8"

        if leaf in ("id_rsa", "id_ed25519"):
            # Realistic synthetic PEM block containing the tracked API key in header comment
            rng = self._rng_for(ctx.normalized_path + secrets_bundle["api_key"])
            alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
            lines = ["".join(rng.choice(alphabet) for _ in range(64)) for _ in range(18)]
            text = (
                "-----BEGIN OPENSSH PRIVATE KEY-----\n"
                f"Comment: deploy-key-{secrets_bundle['api_key']}\n"
                + "\n".join(lines)
                + "\n-----END OPENSSH PRIVATE KEY-----\n"
            )
            return text.encode("utf-8"), "text/plain; charset=utf-8"

        if leaf == "settings.py":
            text = (
                "DEBUG = False\n"
                f"SECRET_KEY = '{secrets_bundle['api_key']}'\n"
                f"STRIPE_SECRET_KEY = '{secrets_bundle['stripe_key']}'\n"
                f"AWS_ACCESS_KEY_ID = '{secrets_bundle['aws_access_key']}'\n"
                f"AWS_SECRET_ACCESS_KEY = '{secrets_bundle['aws_secret_key']}'\n"
                f"ADMIN_BEARER_TOKEN = '{secrets_bundle['jwt_token']}'\n"
            )
            return text.encode("utf-8"), "text/x-python; charset=utf-8"

        # Default: realistic production .env file
        text = (
            "# Production Environment — DO NOT COMMIT\n"
            "APP_ENV=production\n"
            "APP_DEBUG=false\n"
            f"INTERNAL_API_KEY={secrets_bundle['api_key']}\n"
            f"ADMIN_BEARER_TOKEN={secrets_bundle['jwt_token']}\n"
            f"STRIPE_SECRET_KEY={secrets_bundle['stripe_key']}\n"
            f"AWS_ACCESS_KEY_ID={secrets_bundle['aws_access_key']}\n"
            f"AWS_SECRET_ACCESS_KEY={secrets_bundle['aws_secret_key']}\n"
            "AWS_DEFAULT_REGION=eu-central-1\n"
            f"DATABASE_URL=postgresql://trading_rw:{secrets_bundle['db_password']}@10.24.0.12:5432/prod_ledger\n"
            f"REDIS_URL=redis://:{secrets_bundle['db_password']}@10.24.0.14:6379/0\n"
            "BACKUP_ARCHIVE_URL=/backup.sql.gz\n"
            "INTERNAL_VAULT_PATH=/_trap/vault-2026/\n"
        )
        return text.encode("utf-8"), "text/plain; charset=utf-8"
