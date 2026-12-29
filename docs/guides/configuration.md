# Configuration & Presets

PitchTrap ships with three curated presets plus granular dataclass configuration for every trap.

## Built-In Presets

| Preset | Zip Bomb | The Drip | Infinite Maze | Canary Keys | AI Deterrent | Best For |
|---|---|---|---|---|---|---|
| `PitchTrapConfig.balanced()` | 10 GB cap | 250ms–4s, 60s max | Enabled | Enabled | Enabled | Most FastAPI & Flask production apps |
| `PitchTrapConfig.tiered()` | Disabled | Escalated on repeat | Tiered (`MEDIUM`) | Tiered (`HIGH` / `CRITICAL`) | Enabled | Risk-tiered passive chaining without decompression bombs |
| `PitchTrapConfig.petabyte()` | **1 PB cap** | 250ms–8s, 180s max | Enabled | Enabled | Enabled | High-intensity ASGI deployments behind Nginx |
| `PitchTrapConfig.passive_canary()` | Disabled | Disabled | Enabled | Enabled (`401`) | Enabled | Conservative enterprise APIs & WSGI apps with tight thread pools |

## Full Custom Configuration Example

```python
import os
from pitchtrap import (
    PitchTrap,
    PitchTrapConfig,
    ReportConfig,
    TERABYTE,
)

config = PitchTrapConfig.balanced(
    secret_key=os.environ.get("PITCHTRAP_SECRET", "dev-secret")
)

# Persistence (survives container restarts)
config.sqlite_path = "./data/pitchtrap.db"

# Never trap your own health checks or office VPN
config.allowlist_ips = ("127.0.0.1", "10.0.0.5")
config.bypass_paths = ("/health", "/healthz", "/ready", "/metrics")
config.trust_proxy_headers = True  # Reads CF-Connecting-IP / X-Forwarded-For

# Tune Trap 1 (Zip Bomb)
config.zip_bomb.max_uncompressed_bytes = 1 * TERABYTE
config.zip_bomb.max_concurrent_streams = 12
config.zip_bomb.chunk_delay_ms = 5.0

# Tune Trap 2 (The Drip)
config.drip.chunk_size = 1
config.drip.base_delay_ms = 250.0
config.drip.backoff_factor = 1.45
config.drip.max_delay_ms = 4000.0
config.drip.max_duration_seconds = 60.0
config.drip.max_concurrent_connections = 128

# Tune Trap 3 (Infinite Maze)
config.maze.decoy_brand_name = "Production Ledger Internal"
config.maze.include_bomb_links = True

# Tune Trap 4 (Canary Keys)
config.canary.key_prefix = "pt_live_"
config.canary.trip_response_mode = "drip"  # "drip" | "fake_401" | "maze"

# Tune Trap 5 (AI Deterrent)
config.ai_deterrent.serve_llms_txt = True
config.ai_deterrent.serve_robots_txt = True

# Strict Route & Method Allowlist (blocks or mazes all unlisted/nonexistent paths)
from pitchtrap import AllowlistConfig, EscalationConfig, EscalationRule
config.allowlist = AllowlistConfig(
    enabled=True,
    allowed_routes={
        "/api/submit": ("POST", "OPTIONS"),
        "/api/config": ("GET", "OPTIONS"),
    },
    unmatched_action="block_403",  # "block_403" | "maze" | "drip"
    forbidden_status=403,
    forbidden_body="Forbidden",
)

# Severity-Based Tiered Chaining (escalates passive defenses by probe risk & repeat IP hits)
config.escalation = EscalationConfig(
    enabled=True,
    progressive_ip_escalation=True,
    drip_escalation_hits=2,
    rules=(
        EscalationRule("api_key_enum", "medium", ("/api/v1/keys", "/api/tokens"), "maze"),
        EscalationRule("secret_harvest", "high", ("/.env", "/.aws/credentials"), "decoy_canary"),
    ),
)

# Protected Tarpit Report Endpoint
config.report = ReportConfig(
    enabled=True,
    path="/_pitchtrap/report",
    auth_token=os.environ["PITCHTRAP_REPORT_TOKEN"],
)
```
