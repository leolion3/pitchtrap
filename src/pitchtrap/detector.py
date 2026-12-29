"""Fast, zero-false-positive request classifier for PitchTrap."""

from __future__ import annotations

import hashlib
from typing import Tuple

from .config import PitchTrapConfig
from .models import RequestContext, Severity, TrapDecision, TrapType
from .storage import BaseStore
from .traps.canary import CanaryVault

ARCHIVE_SUFFIXES: Tuple[str, ...] = (
    ".sql.gz",
    ".tar.gz",
    ".tgz",
    ".zip",
    ".gz",
    ".pack",
)

DECOY_FILENAMES: Tuple[str, ...] = (
    ".env",
    ".env.local",
    ".env.production",
    ".env.prod",
    ".env.staging",
    ".env.backup",
    ".env.bak",
    ".env.old",
    "wp-config.php",
    "secrets.json",
    "secrets.yml",
    "secrets.yaml",
    "config.yml",
    "config.yaml",
    "config.json",
    "credentials.csv",
    "credentials.json",
    "docker-compose.yml",
    "docker-compose.yaml",
    "settings.py",
    "id_rsa",
    "id_ed25519",
    "aws_credentials",
    "credentials",
)


def compute_fingerprint(ctx: RequestContext) -> str:
    """Computes a stable, lightweight client fingerprint from IP + key HTTP headers."""
    parts = [
        ctx.client_ip,
        ctx.user_agent,
        ctx.headers.get("accept-language", ""),
        ctx.headers.get("accept", ""),
    ]
    return hashlib.sha256("|".join(parts).encode("utf-8", errors="ignore")).hexdigest()[:16]


def is_ai_agent(user_agent: str, cfg: PitchTrapConfig) -> bool:
    ua = (user_agent or "").lower()
    if not ua:
        return False
    return any(sig in ua for sig in cfg.ai_deterrent.agent_user_agents)


def _path_matches_prefix(path: str, prefix: str) -> bool:
    p = path.lower().rstrip("/") or "/"
    pref = prefix.lower().rstrip("/")
    return p == pref or p.startswith(pref + "/")


def _maze_depth(path: str, prefixes: Tuple[str, ...]) -> int:
    clean = path.strip("/")
    if not clean:
        return 0
    for pref in prefixes:
        pref_clean = pref.strip("/").lower()
        if clean.lower() == pref_clean:
            return 1
        if clean.lower().startswith(pref_clean + "/"):
            remainder = clean[len(pref_clean) + 1 :]
            return 1 + len([seg for seg in remainder.split("/") if seg])
    return len([seg for seg in clean.split("/") if seg])


class RequestClassifier:
    """Routes incoming requests to either PASSTHROUGH or one of the 5 PitchTrap defenses."""

    def __init__(self, config: PitchTrapConfig, store: BaseStore, canary_vault: CanaryVault) -> None:
        self._cfg = config
        self._store = store
        self._canary = canary_vault
        self._decoy_set = {p.lower() for p in config.maze.decoy_paths}
        self._bomb_set = {p.lower() for p in config.zip_bomb.trigger_paths}
        self._allowed_routes = {
            (p.rstrip("/").lower() or "/"): {m.upper() for m in methods}
            for p, methods in config.allowlist.allowed_routes.items()
        }

    def classify(self, ctx: RequestContext) -> TrapDecision:
        path = ctx.normalized_path
        path_lower = path.lower()

        # 1. Explicit IP allowlist or bypass path -> immediate passthrough
        if ctx.client_ip in self._cfg.allowlist_ips:
            return TrapDecision(TrapType.PASSTHROUGH, reason="allowlist_ip")

        for bp in self._cfg.bypass_paths:
            if _path_matches_prefix(path, bp):
                return TrapDecision(TrapType.PASSTHROUGH, reason="bypass_path")

        # 2. Protected built-in Tarpit Report endpoint
        if self._cfg.report.enabled and path_lower.rstrip("/") == self._cfg.report.path.lower().rstrip("/"):
            return TrapDecision(TrapType.REPORT, reason="report_endpoint")

        # 3. Trap 4: Live Canary Key Detection (runs on ALL paths — catches stolen keys used on real APIs!)
        if self._cfg.canary.enabled:
            matched = self._canary.inspect_request(ctx)
            if matched:
                return TrapDecision(
                    TrapType.CANARY_TRIP,
                    reason="stolen_canary_credential",
                    severity=Severity.CRITICAL,
                    matched_canaries=matched,
                    drip_enabled=self._cfg.drip.enabled and self._cfg.canary.trip_response_mode == "drip",
                )

        # 3b. Tiered Severity-Based Chaining (when EscalationConfig is enabled)
        if self._cfg.escalation.enabled:
            tiered_decision = self._match_escalation_rules(ctx, path, path_lower)
            if tiered_decision is not None:
                return tiered_decision

        # 4. Trap 5: AI Agent Deterrent (/llms.txt, optional /robots.txt, or global AI agent intercept)
        if self._cfg.ai_deterrent.enabled:
            if self._cfg.ai_deterrent.serve_llms_txt and path_lower == "/llms.txt":
                return TrapDecision(TrapType.AI_DETERRENT, reason="llms_txt_directive")
            if self._cfg.ai_deterrent.serve_robots_txt and path_lower == "/robots.txt":
                return TrapDecision(TrapType.AI_DETERRENT, reason="robots_txt_honeypot")
            if self._cfg.ai_deterrent.intercept_ai_agents_globally and is_ai_agent(ctx.user_agent, self._cfg):
                return TrapDecision(TrapType.AI_DETERRENT, reason="ai_agent_user_agent")

        # Check if request is inside the infinite maze tree
        in_maze = self._cfg.maze.enabled and any(
            _path_matches_prefix(path, pref) for pref in self._cfg.maze.prefixes
        )
        depth = _maze_depth(path, self._cfg.maze.prefixes) if in_maze else 0

        # 5. Trap 1: Streaming Decompression Bomb (explicit bomb paths or archive links inside the maze)
        if self._cfg.zip_bomb.enabled:
            is_archive_in_maze = in_maze and path_lower.endswith(ARCHIVE_SUFFIXES)
            is_explicit_bomb = path_lower in self._bomb_set
            if is_explicit_bomb or is_archive_in_maze:
                fmt = "zip" if path_lower.endswith(".zip") else "gzip"
                return TrapDecision(
                    TrapType.ZIP_BOMB,
                    reason="archive_probe" if is_explicit_bomb else "maze_archive_lure",
                    maze_depth=depth,
                    bomb_format=fmt,
                )

            # Escalate flagged repeat bots requesting gzip inside the maze
            if (
                in_maze
                and depth >= 3
                and self._cfg.zip_bomb.escalate_flagged_bots
                and self._store.is_ip_flagged(ctx.client_ip)
                and "gzip" in ctx.accept_encoding.lower()
            ):
                return TrapDecision(
                    TrapType.ZIP_BOMB,
                    reason="flagged_bot_gzip_escalation",
                    maze_depth=depth,
                    bomb_format="gzip",
                )

        # 6. Trap 3b: Realistic Decoy Sensitive Files (.env, .git/config, wp-config.php, aws/credentials, etc.)
        if self._cfg.maze.enabled:
            leaf = path_lower.rsplit("/", 1)[-1]
            if path_lower in self._decoy_set or (in_maze and leaf in DECOY_FILENAMES):
                return TrapDecision(
                    TrapType.DECOY_FILE,
                    reason="sensitive_file_probe",
                    maze_depth=max(depth, 1),
                    drip_enabled=self._cfg.drip.enabled and self._cfg.drip.drip_maze_responses,
                )

        # 7. Trap 3a + Trap 2: Infinite Deterministic Maze (with optional progressive Drip!)
        if in_maze:
            # If an AI agent wanders into the maze, hit it with Trap 5 directly!
            if self._cfg.ai_deterrent.enabled and is_ai_agent(ctx.user_agent, self._cfg):
                return TrapDecision(
                    TrapType.AI_DETERRENT,
                    reason="ai_agent_in_maze",
                    maze_depth=depth,
                )
            return TrapDecision(
                TrapType.MAZE,
                reason="infinite_maze_traversal",
                maze_depth=depth,
                drip_enabled=self._cfg.drip.enabled and self._cfg.drip.drip_maze_responses,
            )

        # 8. Strict Route & Method Allowlist catch-all for all unlisted / nonexistent paths
        if self._cfg.allowlist.enabled:
            norm = path_lower.rstrip("/") or "/"
            allowed_methods = self._allowed_routes.get(norm)
            if not allowed_methods or ctx.method.upper() not in allowed_methods:
                action = self._cfg.allowlist.unmatched_action
                if action == "maze":
                    return TrapDecision(
                        TrapType.MAZE,
                        reason="unlisted_route_maze",
                        maze_depth=max(1, _maze_depth(path, self._cfg.maze.prefixes)),
                        drip_enabled=False,
                    )
                if action == "drip":
                    return TrapDecision(
                        TrapType.MAZE,
                        reason="unlisted_route_drip",
                        maze_depth=max(1, _maze_depth(path, self._cfg.maze.prefixes)),
                        drip_enabled=self._cfg.drip.enabled,
                    )
                return TrapDecision(
                    TrapType.BLOCKED_403,
                    reason="unlisted_route_blocked",
                )

        return TrapDecision(TrapType.PASSTHROUGH, reason="legitimate_route")

    def _match_escalation_rules(
        self,
        ctx: RequestContext,
        path: str,
        path_lower: str,
    ) -> TrapDecision | None:
        prior_hits = self._store.get_ip_hits(ctx.client_ip)
        step_up_drip = (
            self._cfg.escalation.progressive_ip_escalation
            and self._cfg.drip.enabled
            and prior_hits >= self._cfg.escalation.drip_escalation_hits
        )

        for rule in self._cfg.escalation.rules:
            if not any(_path_matches_prefix(path_lower, pat) for pat in rule.path_patterns):
                continue

            try:
                sev = Severity(rule.severity.lower())
            except ValueError:
                sev = Severity.MEDIUM

            depth = max(1, _maze_depth(path, self._cfg.maze.prefixes))
            act = rule.action.lower()

            if act == "decoy_canary":
                return TrapDecision(
                    TrapType.DECOY_FILE,
                    reason=f"tier:{rule.name}",
                    severity=sev,
                    maze_depth=depth,
                    drip_enabled=step_up_drip,
                )
            if act == "maze_drip":
                return TrapDecision(
                    TrapType.MAZE,
                    reason=f"tier:{rule.name}",
                    severity=sev,
                    maze_depth=depth,
                    drip_enabled=self._cfg.drip.enabled,
                )
            if act == "maze":
                return TrapDecision(
                    TrapType.MAZE,
                    reason=f"tier:{rule.name}",
                    severity=sev,
                    maze_depth=depth,
                    drip_enabled=step_up_drip,
                )
            if act == "ai_deterrent":
                return TrapDecision(
                    TrapType.AI_DETERRENT,
                    reason=f"tier:{rule.name}",
                    severity=sev,
                    maze_depth=depth,
                )
            if act == "block_403":
                return TrapDecision(
                    TrapType.BLOCKED_403,
                    reason=f"tier:{rule.name}",
                    severity=sev,
                )
        return None
