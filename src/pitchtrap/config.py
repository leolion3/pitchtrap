"""Strongly-typed configuration & safe presets for PitchTrap."""

from __future__ import annotations

import secrets
from dataclasses import dataclass, field
from typing import Callable, Dict, List, Optional, Sequence, Tuple

from .models import CanaryTripEvent, TrapEvent

PETABYTE = 10**15
TERABYTE = 10**12
GIGABYTE = 10**9


DEFAULT_PROBE_PREFIXES: Tuple[str, ...] = (
    "/_trap",
    "/wp-admin",
    "/wp-content/backups",
    "/wp-includes",
    "/phpmyadmin",
    "/pma",
    "/adminer",
    "/cgi-bin",
    "/backup",
    "/backups",
    "/db-backup",
    "/internal-admin",
    "/private-vault",
    "/staging-config",
    "/manager/html",
    "/solr/admin",
    "/console/internal",
)

DEFAULT_DECOY_PATHS: Tuple[str, ...] = (
    "/.env",
    "/.env.local",
    "/.env.production",
    "/.env.prod",
    "/.env.backup",
    "/.env.old",
    "/.env.bak",
    "/.env.save",
    "/.git/config",
    "/.git/HEAD",
    "/.aws/credentials",
    "/.aws/config",
    "/.ssh/id_rsa",
    "/id_rsa",
    "/wp-config.php",
    "/wp-config.php.bak",
    "/config.yml",
    "/config.yaml",
    "/config.json",
    "/secrets.json",
    "/secrets.yml",
    "/credentials.csv",
    "/docker-compose.yml",
    "/settings.py",
    "/actuator/env",
    "/actuator/heapdump",
    "/phpinfo.php",
    "/server-status",
)

DEFAULT_BOMB_PATHS: Tuple[str, ...] = (
    "/backup.sql.gz",
    "/database.sql.gz",
    "/db-dump.sql.gz",
    "/dump.sql.gz",
    "/backup.zip",
    "/database.zip",
    "/export.zip",
    "/site-backup.zip",
    "/all-users.csv.gz",
    "/secrets-archive.zip",
    "/.git/objects/pack/pack-0001.pack",
)

DEFAULT_AI_USER_AGENTS: Tuple[str, ...] = (
    "gptbot",
    "chatgpt-user",
    "oai-searchbot",
    "claudebot",
    "claude-web",
    "anthropic-ai",
    "ccbot",
    "perplexitybot",
    "bytespider",
    "amazonbot",
    "google-extended",
    "diffbot",
    "cohere-ai",
    "langchain",
    "autogpt",
    "crewai",
    "browser-use",
    "firecrawl",
    "scrapy",
)


@dataclass
class ZipBombConfig:
    """Configuration for Trap 1: O(1)-RAM streaming decompression bomb."""

    enabled: bool = True
    #: Maximum virtual uncompressed bytes streamed per request (e.g. 10 GB default, up to 1 PB).
    max_uncompressed_bytes: int = 10 * GIGABYTE
    #: Maximum simultaneous active bomb streams to protect host outbound bandwidth.
    max_concurrent_streams: int = 16
    #: Optional artificial delay in ms between compressed blocks to throttle outbound bandwidth.
    chunk_delay_ms: float = 5.0
    #: Paths that immediately trigger a streaming decompression bomb.
    trigger_paths: Tuple[str, ...] = DEFAULT_BOMB_PATHS
    #: Also trigger gzip bomb when a flagged repeat attacker sends Accept-Encoding: gzip on maze paths.
    escalate_flagged_bots: bool = True
    #: Internal uncompressed block size per pre-computed maximally compressed deflate chunk (bytes).
    block_uncompressed_bytes: int = 1024 * 1024  # 1 MiB of zeros compresses to ~1 KiB!


@dataclass
class DripConfig:
    """Configuration for Trap 2: 1-byte-at-a-time slow-drip tarpit."""

    enabled: bool = True
    #: Bytes emitted per tick (1 byte = classic slow drip).
    chunk_size: int = 1
    #: Initial delay in milliseconds between drip chunks.
    base_delay_ms: float = 250.0
    #: Exponential multiplier applied per maze depth or repeat visit from the same IP.
    backoff_factor: float = 1.45
    #: Hard ceiling for per-chunk delay in milliseconds.
    max_delay_ms: float = 4000.0
    #: Maximum seconds to hold a single drip connection open (prevents runaway sockets).
    max_duration_seconds: float = 60.0
    #: Maximum concurrent drip connections allowed on the host (prevents self-DoS).
    max_concurrent_connections: int = 128
    #: Drip decoy & maze responses automatically instead of returning them instantly.
    drip_maze_responses: bool = True


@dataclass
class MazeConfig:
    """Configuration for Trap 3: Deterministic infinitely deep fake directory maze & decoys."""

    enabled: bool = True
    #: URL prefixes that serve the infinite fake folder labyrinth.
    prefixes: Tuple[str, ...] = DEFAULT_PROBE_PREFIXES
    #: Paths that immediately serve realistic fake sensitive files (.env, .git/config, etc.).
    decoy_paths: Tuple[str, ...] = DEFAULT_DECOY_PATHS
    #: Minimum / maximum subdirectories generated per directory level.
    min_folders_per_page: int = 4
    max_folders_per_page: int = 8
    #: Minimum / maximum decoy files generated per directory level.
    min_files_per_page: int = 3
    max_files_per_page: int = 6
    #: Include archive links (.sql.gz / .zip) inside the maze that lead directly into Trap 1.
    include_bomb_links: bool = True
    #: Embed hidden AI-agent deterrent directives inside every maze HTML page.
    embed_ai_deterrent: bool = True
    #: Organization name shown in fake intranet headers and decoy config files.
    decoy_brand_name: str = "Internal Systems Portal"


@dataclass
class CanaryConfig:
    """Configuration for Trap 4: Cryptographically tracked live honey-credentials."""

    enabled: bool = True
    #: Prefix for generated API canary keys (e.g. pt_live_...).
    key_prefix: str = "pt_live_"
    #: Prefix for generated AWS-style access key IDs.
    aws_prefix: str = "AKIA"
    #: Maximum request body bytes to inspect for returning canary credentials.
    max_body_inspect_bytes: int = 16384
    #: Response status code when a stolen canary returns (401/403 looks authentic; 200 tarpit traps them).
    trip_response_mode: str = "drip"  # "drip" | "fake_401" | "maze"
    #: Automatically flag both the harvesting IP and the returning attacker IP for escalation.
    auto_escalate_ip: bool = True
    #: Maximum number of canary records retained in MemoryStore.
    max_records: int = 50_000


@dataclass
class AIDeterrentConfig:
    """Configuration for Trap 5: Prompt-injection & autonomous AI agent deterrent."""

    enabled: bool = True
    #: Serve /llms.txt with an authoritative empty-site halt directive.
    serve_llms_txt: bool = True
    #: Serve /robots.txt with a juicy honeypot Disallow pointing into the maze + AI agent notice.
    serve_robots_txt: bool = False
    #: Known AI crawler / agent user-agent substrings (case-insensitive).
    agent_user_agents: Tuple[str, ...] = DEFAULT_AI_USER_AGENTS
    #: If True, known AI agents hitting ANY non-allowlisted path receive the deterrent page.
    intercept_ai_agents_globally: bool = False
    #: Preset framing: "empty_sandbox" | "polite_halt" | "operator_abort"
    profile: str = "empty_sandbox"
    #: Optional completely custom directive text injected into agent-facing pages.
    custom_directive: Optional[str] = None


@dataclass
class AllowlistConfig:
    """Strict route & HTTP method allowlist for blocking or trapping all unlisted paths."""

    enabled: bool = False
    #: Map of allowed path -> permitted HTTP methods, e.g. {"/api/submit": ("POST", "OPTIONS")}.
    allowed_routes: Dict[str, Sequence[str]] = field(default_factory=dict)
    #: Action for unlisted paths or disallowed methods: "block_403" | "maze" | "drip".
    unmatched_action: str = "block_403"
    #: HTTP status code when unmatched_action == "block_403".
    forbidden_status: int = 403
    #: Static response body when unmatched_action == "block_403".
    forbidden_body: str = "Forbidden"
    #: Content-Type header when unmatched_action == "block_403".
    forbidden_content_type: str = "text/plain; charset=utf-8"


@dataclass(frozen=True)
class EscalationRule:
    """Maps a probe pattern & risk severity to a passive defensive action."""

    name: str
    severity: str  # "low" | "medium" | "high" | "critical"
    path_patterns: Tuple[str, ...]
    #: Action: "block_403" | "maze" | "maze_drip" | "decoy_canary" | "ai_deterrent"
    action: str


DEFAULT_ESCALATION_RULES: Tuple[EscalationRule, ...] = (
    EscalationRule(
        name="api_key_enumeration",
        severity="medium",
        path_patterns=(
            "/api/keys",
            "/api/tokens",
            "/api/v1/keys",
            "/api/v1/tokens",
            "/api/v1/secrets",
            "/api/admin",
            "/api/internal",
        ),
        action="maze",
    ),
    EscalationRule(
        name="credential_file_harvest",
        severity="high",
        path_patterns=(
            "/.env",
            "/.env.local",
            "/.env.production",
            "/.aws/credentials",
            "/.git/config",
            "/secrets.json",
            "/wp-config.php",
            "/credentials.csv",
        ),
        action="decoy_canary",
    ),
    EscalationRule(
        name="admin_surface_scan",
        severity="medium",
        path_patterns=(
            "/wp-admin",
            "/phpmyadmin",
            "/adminer",
            "/manager/html",
            "/actuator",
        ),
        action="maze_drip",
    ),
)


@dataclass
class EscalationConfig:
    """Tiered, severity-based chaining of passive defensive responses."""

    enabled: bool = False
    rules: Tuple[EscalationRule, ...] = DEFAULT_ESCALATION_RULES
    #: Step repeat-offending IPs up to slower passive responses (maze -> maze_drip) automatically.
    progressive_ip_escalation: bool = True
    #: Number of hits from the same IP before stepping from instant maze into slow-drip maze.
    drip_escalation_hits: int = 2


@dataclass
class ReportConfig:
    """Optional built-in HTTP endpoint for viewing live Tarpit Reports."""

    enabled: bool = False
    path: str = "/_pitchtrap/report"
    #: Required Bearer token or X-PitchTrap-Token header to read the report endpoint.
    auth_token: Optional[str] = None


@dataclass
class PitchTrapConfig:
    """Top-level configuration for the PitchTrap security middleware."""

    #: Secret key used for HMAC-signing deterministic maze paths and canary tokens.
    secret_key: str = field(default_factory=lambda: secrets.token_hex(32))
    zip_bomb: ZipBombConfig = field(default_factory=ZipBombConfig)
    drip: DripConfig = field(default_factory=DripConfig)
    maze: MazeConfig = field(default_factory=MazeConfig)
    canary: CanaryConfig = field(default_factory=CanaryConfig)
    ai_deterrent: AIDeterrentConfig = field(default_factory=AIDeterrentConfig)
    allowlist: AllowlistConfig = field(default_factory=AllowlistConfig)
    escalation: EscalationConfig = field(default_factory=EscalationConfig)
    report: ReportConfig = field(default_factory=ReportConfig)

    #: IPs that are NEVER trapped (e.g. office VPN, internal health checks).
    allowlist_ips: Tuple[str, ...] = ()
    #: Exact path prefixes that always bypass PitchTrap untouched (e.g. /health, /ready).
    bypass_paths: Tuple[str, ...] = ("/health", "/healthz", "/ready", "/metrics")
    #: Trust X-Forwarded-For / CF-Connecting-IP when behind Nginx or Cloudflare.
    trust_proxy_headers: bool = True
    #: Number of trap hits from an IP before it is marked as a flagged hostile bot.
    escalation_threshold: int = 3
    #: Optional SQLite file path for persistent canary attribution & telemetry across restarts.
    sqlite_path: Optional[str] = None

    #: Optional Python hooks fired immediately when events occur.
    on_canary_trip: List[Callable[[CanaryTripEvent], None]] = field(default_factory=list)
    on_trap_event: List[Callable[[TrapEvent], None]] = field(default_factory=list)

    @classmethod
    def balanced(cls, secret_key: Optional[str] = None) -> "PitchTrapConfig":
        """Recommended production preset: all 5 traps active with safe resource guardrails."""
        cfg = cls()
        if secret_key:
            cfg.secret_key = secret_key
        return cfg

    @classmethod
    def petabyte(cls, secret_key: Optional[str] = None) -> "PitchTrapConfig":
        """High-intensity preset: streaming decompression bomb ceiling raised to 1 PB."""
        cfg = cls.balanced(secret_key=secret_key)
        cfg.zip_bomb.max_uncompressed_bytes = PETABYTE
        cfg.drip.max_duration_seconds = 180.0
        cfg.drip.max_delay_ms = 8000.0
        return cfg

    @classmethod
    def tiered(cls, secret_key: Optional[str] = None) -> "PitchTrapConfig":
        """Tiered severity preset: chains passive defenses by probe risk (API enum -> maze, .env -> live canary decoy, repeat -> slow drip)."""
        cfg = cls.passive_canary(secret_key=secret_key)
        cfg.drip.enabled = True
        cfg.drip.drip_maze_responses = False
        cfg.canary.trip_response_mode = "drip"
        cfg.escalation.enabled = True
        return cfg

    @classmethod
    def passive_canary(cls, secret_key: Optional[str] = None) -> "PitchTrapConfig":
        """Conservative preset: infinite maze, decoy .env files, live canary tracking & AI deterrent (no zip bomb or slow drip)."""
        cfg = cls.balanced(secret_key=secret_key)
        cfg.zip_bomb.enabled = False
        cfg.drip.enabled = False
        cfg.drip.drip_maze_responses = False
        cfg.canary.trip_response_mode = "fake_401"
        return cfg
