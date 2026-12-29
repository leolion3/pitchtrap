"""Trap 4: Live Canary Keys (Honey-Credentials) with instant cross-IP attribution.

Every fake .env, config.yml, aws/credentials, or secrets.json served by PitchTrap
contains cryptographically signed canary credentials linked to the exact bot IP,
User-Agent, path, and timestamp that harvested them. The moment ANY request brings
one of those keys back to the server, PitchTrap identifies the original thief.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import re
import secrets
from typing import Dict, List, Optional, Tuple
from urllib.parse import parse_qsl

from ..config import CanaryConfig
from ..models import CanaryRecord, RequestContext, utcnow
from ..storage import BaseStore

_B32_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"


class CanaryVault:
    """Issues, signs, stores, and detects returning honey-credentials."""

    def __init__(self, config: CanaryConfig, secret_key: str, store: BaseStore) -> None:
        self._cfg = config
        self._secret = secret_key.encode("utf-8")
        self._store = store

        escaped_prefix = re.escape(config.key_prefix)
        escaped_aws = re.escape(config.aws_prefix)

        # Matches: pt_live_<12hex>_<16hex>
        self._api_re = re.compile(rf"{escaped_prefix}([0-9a-f]{{12}})_([0-9a-f]{{16}})")
        # Matches: sk_live_pt_<12hex>_<12hex>
        self._stripe_re = re.compile(r"sk_live_pt_([0-9a-f]{12})_([0-9a-f]{12})")
        # Matches: AKIA + 16 uppercase alphanumeric chars
        self._aws_re = re.compile(rf"({escaped_aws}[A-Z2-7]{{16}})")
        # Matches JWT tokens (header.payload.sig)
        self._jwt_re = re.compile(r"(eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{16,})")

    def _sign(self, payload: str, length: int = 16) -> str:
        digest = hmac.new(self._secret, payload.encode("utf-8"), hashlib.sha256).hexdigest()
        return digest[:length]

    def _fingerprint(self, ctx: RequestContext) -> str:
        raw = f"{ctx.client_ip}|{ctx.user_agent}|{ctx.headers.get('accept-language', '')}"
        return hashlib.sha256(raw.encode("utf-8", errors="ignore")).hexdigest()[:16]

    def issue_api_key(self, ctx: RequestContext) -> CanaryRecord:
        token_id = secrets.token_hex(6)  # 12 hex chars
        sig = self._sign(f"api:{token_id}", 16)
        value = f"{self._cfg.key_prefix}{token_id}_{sig}"
        rec = CanaryRecord(
            token_id=token_id,
            token_value=value,
            kind="api_key",
            issued_at=utcnow(),
            source_ip=ctx.client_ip,
            user_agent=ctx.user_agent,
            harvest_path=ctx.normalized_path,
            fingerprint=self._fingerprint(ctx),
        )
        self._store.save_canary(rec)
        return rec

    def issue_stripe_key(self, ctx: RequestContext) -> CanaryRecord:
        token_id = secrets.token_hex(6)
        sig = self._sign(f"stripe:{token_id}", 12)
        value = f"sk_live_pt_{token_id}_{sig}"
        rec = CanaryRecord(
            token_id=token_id,
            token_value=value,
            kind="stripe_secret",
            issued_at=utcnow(),
            source_ip=ctx.client_ip,
            user_agent=ctx.user_agent,
            harvest_path=ctx.normalized_path,
            fingerprint=self._fingerprint(ctx),
        )
        self._store.save_canary(rec)
        return rec

    def issue_aws_access_key(self, ctx: RequestContext) -> Tuple[CanaryRecord, str]:
        # Encode 5 random bytes (8 base32 chars) + 5 HMAC bytes (8 base32 chars) = 16 chars
        raw_id = secrets.token_bytes(5)
        id_b32 = base64.b32encode(raw_id).decode("ascii").rstrip("=")[:8]
        sig_bytes = hmac.new(self._secret, b"aws:" + raw_id, hashlib.sha256).digest()[:5]
        sig_b32 = base64.b32encode(sig_bytes).decode("ascii").rstrip("=")[:8]
        access_key = f"{self._cfg.aws_prefix}{id_b32}{sig_b32}"
        secret_key = base64.b64encode(secrets.token_bytes(30)).decode("ascii")[:40]
        rec = CanaryRecord(
            token_id=access_key,
            token_value=access_key,
            kind="aws_access_key",
            issued_at=utcnow(),
            source_ip=ctx.client_ip,
            user_agent=ctx.user_agent,
            harvest_path=ctx.normalized_path,
            fingerprint=self._fingerprint(ctx),
        )
        self._store.save_canary(rec)
        return rec, secret_key

    def issue_jwt(self, ctx: RequestContext) -> CanaryRecord:
        token_id = secrets.token_hex(6)
        header = base64.urlsafe_b64encode(
            json.dumps({"alg": "HS256", "typ": "JWT"}, separators=(",", ":")).encode()
        ).decode().rstrip("=")
        payload = base64.urlsafe_b64encode(
            json.dumps(
                {
                    "sub": "svc_internal_admin",
                    "role": "superadmin",
                    "jti": f"pt_{token_id}",
                    "iat": int(utcnow().timestamp()),
                },
                separators=(",", ":"),
            ).encode()
        ).decode().rstrip("=")
        signing_input = f"{header}.{payload}".encode("ascii")
        sig = base64.urlsafe_b64encode(
            hmac.new(self._secret, signing_input, hashlib.sha256).digest()
        ).decode().rstrip("=")
        jwt_val = f"{header}.{payload}.{sig}"
        rec = CanaryRecord(
            token_id=token_id,
            token_value=jwt_val,
            kind="jwt_bearer",
            issued_at=utcnow(),
            source_ip=ctx.client_ip,
            user_agent=ctx.user_agent,
            harvest_path=ctx.normalized_path,
            fingerprint=self._fingerprint(ctx),
        )
        self._store.save_canary(rec)
        return rec

    def issue_bundle(self, ctx: RequestContext) -> Dict[str, str]:
        """Issues a coordinated set of realistic live canary secrets for decoy files."""
        api = self.issue_api_key(ctx)
        stripe = self.issue_stripe_key(ctx)
        aws_rec, aws_secret = self.issue_aws_access_key(ctx)
        jwt_rec = self.issue_jwt(ctx)
        return {
            "api_key": api.token_value,
            "stripe_key": stripe.token_value,
            "aws_access_key": aws_rec.token_value,
            "aws_secret_key": aws_secret,
            "jwt_token": jwt_rec.token_value,
            "db_password": f"Pr0d_{api.token_id}!9x",
        }

    def _scan_text(self, text: str) -> List[CanaryRecord]:
        found: List[CanaryRecord] = []
        seen_ids: set[str] = set()

        def _add(rec: Optional[CanaryRecord]) -> None:
            if rec is not None and rec.token_id not in seen_ids:
                seen_ids.add(rec.token_id)
                found.append(rec)

        for token_id, sig in self._api_re.findall(text):
            if hmac.compare_digest(sig, self._sign(f"api:{token_id}", 16)):
                _add(self._store.get_canary(token_id))

        for token_id, sig in self._stripe_re.findall(text):
            if hmac.compare_digest(sig, self._sign(f"stripe:{token_id}", 12)):
                _add(self._store.get_canary(token_id))

        for access_key in self._aws_re.findall(text):
            suffix = access_key[len(self._cfg.aws_prefix) :]
            if len(suffix) == 16:
                id_b32, sig_b32 = suffix[:8], suffix[8:]
                try:
                    raw_id = base64.b32decode(id_b32)
                    expected = base64.b32encode(
                        hmac.new(self._secret, b"aws:" + raw_id, hashlib.sha256).digest()[:5]
                    ).decode("ascii").rstrip("=")[:8]
                    if hmac.compare_digest(sig_b32, expected):
                        _add(self._store.get_canary(access_key))
                except Exception:
                    pass

        for jwt_val in self._jwt_re.findall(text):
            parts = jwt_val.split(".")
            if len(parts) != 3:
                continue
            signing_input = f"{parts[0]}.{parts[1]}".encode("ascii")
            expected_sig = base64.urlsafe_b64encode(
                hmac.new(self._secret, signing_input, hashlib.sha256).digest()
            ).decode().rstrip("=")
            if not hmac.compare_digest(parts[2], expected_sig):
                continue
            try:
                pad = "=" * (-len(parts[1]) % 4)
                claims = json.loads(base64.urlsafe_b64decode(parts[1] + pad))
                jti = str(claims.get("jti", ""))
                if jti.startswith("pt_"):
                    _add(self._store.get_canary(jti[3:]))
            except Exception:
                pass

        return found

    def inspect_request(self, ctx: RequestContext) -> List[Tuple[CanaryRecord, str]]:
        """Scans headers, query parameters, and request body for returning canary keys."""
        matches: List[Tuple[CanaryRecord, str]] = []
        seen: set[str] = set()

        def _collect(text: str, location: str) -> None:
            if not text:
                return
            for rec in self._scan_text(text):
                if rec.token_id not in seen:
                    seen.add(rec.token_id)
                    matches.append((rec, location))

        # 1. Inspect HTTP headers
        for k, v in ctx.headers.items():
            if v:
                _collect(v, f"header:{k.lower()}")

        # 2. Inspect query string
        if ctx.query_string:
            for qk, qv in parse_qsl(ctx.query_string, keep_blank_values=False):
                _collect(qv, f"query:{qk}")
            _collect(ctx.query_string, "query:raw")

        # 3. Inspect body preview (bounded to max_body_inspect_bytes)
        if ctx.body_preview:
            chunk = ctx.body_preview[: self._cfg.max_body_inspect_bytes]
            _collect(chunk.decode("utf-8", errors="ignore"), "body")

        return matches
