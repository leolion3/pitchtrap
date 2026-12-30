<p align="center">
  <img src="docs/assets/banner.svg" alt="PitchTrap — Active HTTP Deception & Defensive Bot-Tarpit Framework" width="100%" />
</p>

<p align="center">
  <a href="https://github.com/leolion3/pitchtrap/actions/workflows/ci.yml"><img src="https://github.com/leolion3/pitchtrap/actions/workflows/ci.yml/badge.svg" alt="CI" /></a>
  <a href="https://pypi.org/project/pitchtrap/"><img src="https://img.shields.io/pypi/v/pitchtrap?color=f59e0b&label=PyPI" alt="PyPI" /></a>
  <a href="https://pypi.org/project/pitchtrap/"><img src="https://img.shields.io/pypi/pyversions/pitchtrap?color=334155" alt="Python Versions" /></a>
  <a href="https://pitchtrap.com"><img src="https://img.shields.io/badge/docs-pitchtrap.com-f59e0b" alt="Docs" /></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-slate" alt="MIT License" /></a>
</p>

<p align="center">
  <strong>Lure. Slow. Trace. Exhaust.</strong><br/>
  Zero-dependency active HTTP deception &amp; defensive bot-tarpit middleware for <strong>FastAPI</strong> (ASGI) and <strong>Flask</strong> (WSGI).<br/>
  <a href="https://pitchtrap.com">Full Documentation (pitchtrap.com)</a> ·
  <a href="https://github.com/leolion3/pitchtrap">GitHub</a> ·
  <a href="https://pypi.org/project/pitchtrap/">PyPI</a>
</p>

---

> *A normal firewall blocks a bot so it moves on in 2 milliseconds. A tarpit does something worse: it lets the bot keep going. Every door opens to another door, every response gets slower than the last, stolen keys light up the moment they return, and nothing ever leaves your server.*

## Table of Contents

- [Why PitchTrap?](#why-pitchtrap)
- [Architecture Overview](#architecture-overview)
- [Installation](#installation)
- [Quickstart: FastAPI & Flask](#quickstart-fastapi--flask)
- [Deep Dive: The Five Traps](#deep-dive-the-five-traps)
  - [1. Streaming Decompression Bomb](#1-streaming-decompression-bomb)
  - [2. The Drip Tarpit](#2-the-drip-tarpit)
  - [3. Infinite Deterministic Maze & Decoy Files](#3-infinite-deterministic-maze--decoy-files)
  - [4. Live Canary Credentials (Cross-IP Attribution)](#4-live-canary-credentials-cross-ip-attribution)
  - [5. AI Agent Deterrent](#5-ai-agent-deterrent)
- [Strict Route Allowlist & Tiered Severity Chaining](#strict-route-allowlist--tiered-severity-chaining)
- [Configuration Presets & Persistence](#configuration-presets--persistence)
- [Live Tarpit Reports & Telemetry](#live-tarpit-reports--telemetry)
- [Nginx & Cloudflare Production Notes](#nginx--cloudflare-production-notes)
- [Safety, Anti-Self-DoS Guardrails & Ethics](#safety-anti-self-dos-guardrails--ethics)
- [Development, Testing & Publishing](#development-testing--publishing)
- [License](#license)

---

## Why PitchTrap?

Automated vulnerability scanners, credential harvesters, and rogue LLM scrapers continuously hammer production APIs looking for `/.env`, `/.git/config`, `/wp-admin`, `/.aws/credentials`, `/secrets.json`, and `/backup.sql.gz`. Returning an instant `403` or `404` costs attackers almost nothing and tells you nothing about who is probing you or which stolen credentials are being reused across rotated IPs.

**PitchTrap** injects into your **FastAPI** or **Flask** application in a single line during initialization:

- **Zero required dependencies** (Python 3.10+ stdlib only — optional extras for FastAPI/Flask).
- **Zero false positives** on legitimate endpoints (transparent `POST`/`PUT`/`PATCH` body replay so real routes never break).
- **Strictly passive / inbound-only** — PitchTrap only answers HTTP requests sent directly to your server; it never initiates outbound traffic toward attackers.
- **Anti-self-DoS engineering** — O(1) constant RAM streaming and hard concurrency ceilings protect your own event loop, WSGI thread pool, and bandwidth.

---

## Architecture Overview

```mermaid
flowchart LR
    REQ["Incoming HTTP Request"] --> CLS{"PitchTrap Classifier"}
    CLS -- "Allowlist IP / Bypass / Legit Route" --> APP["Your FastAPI / Flask App"]
    CLS -- "Archive Probe (.sql.gz / .zip)" --> T1["01 · Streaming Zip Bomb<br/>O(1) RAM · up to 1 PB"]
    CLS -- "Admin / API Enum / Maze Prefix" --> T3["03 · Infinite Maze<br/>HMAC Deterministic Tree"]
    T3 --> T2["02 · The Drip Tarpit<br/>1 Byte/Tick · Progressive Delay"]
    CLS -- "/.env · /.aws · /.git · secrets.json" --> DEC["Decoy Secrets File"]
    DEC -- "Embeds HMAC-Signed Keys" --> T4A["Canary Vault (Memory / SQLite)"]
    CLS -- "Stolen Key Returned (Any Route)" --> T4B["04 · Canary Trip!<br/>Cross-IP Attribution + Callback"]
    T4B --> T2
    CLS -- "/llms.txt · AI Crawler" --> T5["05 · AI Agent Deterrent<br/>Operator Halt Directive"]
    CLS -- "Unlisted Route (Allowlist Enabled)" --> T6["403 Block or Maze Catch-All"]
```

---

## Installation

```bash
# Core library (zero dependencies)
pip install pitchtrap

# With FastAPI / Starlette extras
pip install "pitchtrap[fastapi]"

# With Flask / Werkzeug extras
pip install "pitchtrap[flask]"

# Everything (FastAPI + Flask)
pip install "pitchtrap[all]"
```

---

## Quickstart: FastAPI & Flask

`PitchTrap(app)` automatically inspects `app` and attaches either `PitchTrapASGIMiddleware` (FastAPI / Starlette / Litestar / Quart) or `PitchTrapWSGIMiddleware` (Flask / WSGI).

### FastAPI (ASGI)

FastAPI is ideal for PitchTrap because `asyncio.sleep()` allows a single async worker to hold hundreds of slow-drip bots simultaneously with negligible CPU/RAM overhead.

```python
import os
from fastapi import FastAPI
from pydantic import BaseModel
from pitchtrap import PitchTrap, PitchTrapConfig, ReportConfig

app = FastAPI()

config = PitchTrapConfig.balanced(
    secret_key=os.environ.get("PITCHTRAP_SECRET"),
)
config.sqlite_path = "./data/pitchtrap.db"  # Survives container restarts

if os.environ.get("PITCHTRAP_REPORT_TOKEN"):
    config.report = ReportConfig(
        enabled=True,
        auth_token=os.environ["PITCHTRAP_REPORT_TOKEN"],
    )

trap = PitchTrap(app, config=config)


@trap.on_canary_trip
def handle_stolen_key(event):
    # Forward event.to_dict() to your SIEM, Slack, or structured logger
    print(
        f"[CANARY] {event.canary.kind} stolen by {event.canary.source_ip} "
        f"({event.canary.harvest_path}) -> reused by {event.attacker_ip} "
        f"on {event.target_path} (IP rotated: {event.ip_changed})"
    )


class Order(BaseModel):
    symbol: str
    qty: float


@app.post("/api/v1/orders")
async def create_order(order: Order):
    # Legitimate bodies pass through transparently; returning canary keys are caught first!
    return {"accepted": True, "symbol": order.symbol, "qty": order.qty}
```

> **Middleware ordering note:** Starlette/FastAPI executes middlewares **LIFO** (last added runs outermost). If you have other HTTP middlewares (such as a route-blocking middleware), call `PitchTrap(app)` **after** registering them so PitchTrap inspects incoming probes first.

### Flask (WSGI & Application Factory)

```python
import os
from flask import Flask, jsonify, request
from pitchtrap import PitchTrap, PitchTrapConfig

trap = PitchTrap()


def create_app() -> Flask:
    app = Flask(__name__)

    config = PitchTrapConfig.balanced(
        secret_key=os.environ.get("PITCHTRAP_SECRET"),
    )
    # Keep concurrent drips well below your Gunicorn/uWSGI worker thread count
    config.drip.max_concurrent_connections = 32

    trap.__init__(app, config=config)

    @trap.on_canary_trip
    def handle_stolen_key(event):
        app.logger.warning("Canary tripped: %s", event.to_dict())

    @app.route("/")
    def index():
        return jsonify({"status": "online"})

    @app.route("/api/v1/orders", methods=["POST"])
    def create_order():
        return jsonify({"accepted": True, "order": request.get_json(silent=True)})

    return app
```

> **WSGI worker note:** Synchronous WSGI threads dedicate one OS thread per active slow-drip connection. Keep `config.drip.max_concurrent_connections` at 25–40% of your worker pool (or run Gunicorn with `gthread`/`gevent`). When slots fill up, additional trapped bots immediately receive fast fallback responses so legitimate traffic is never queued.

---

## Deep Dive: The Five Traps

### 1. Streaming Decompression Bomb

Triggered on archive/database dump probes (`/backup.sql.gz`, `/database.zip`, `/export.zip`, `/.git/objects/pack/...`, and archive links inside the Infinite Maze).

- **RFC-1952 Gzip Stream (`Content-Encoding: gzip`)**: Precomputes a single maximally compressed 1 MiB zero-block (`~1,048 bytes`, **~1,000:1 expansion ratio**) and yields that same 1 KB buffer continuously.
  - `10 MB` on wire → **`10.48 GB`** uncompressed
  - `1 GB` on wire → **`1.048 TB`** uncompressed
  - `1 TB` on wire → **`1.048 PB`** uncompressed
- **PKWARE ZIP / ZIP64 Stream (`application/zip`)**: Uses Data Descriptors (flag bit 3) to stream a standards-compliant `.zip` archive (`database_dump_2026.sql`) accepted by standard `unzip` / `zipfile` tools.
- **Constant O(1) RAM**: Uses `< 64 KB` of server memory regardless of whether `max_uncompressed_bytes` is `10 GB` or `1 PB`. Nothing ever touches disk.
- **Guardrails**: `max_concurrent_streams` and `chunk_delay_ms` cap outbound bandwidth; overflow falls back to lightweight maze pages.

### 2. The Drip Tarpit

Instead of pausing before responding (which triggers a scanner's 5–10s read timeout), PitchTrap sends `200 OK` headers immediately and emits **1 byte at a time** (`chunk_size=1`) with exponential slowdown:

```text
delay = min(max_delay_ms, base_delay_ms * backoff_factor ** (depth + repeat_hits - 2))
```

Because valid bytes arrive before the read timeout expires, bot connections stay pinned open while `max_duration_seconds` and `max_concurrent_connections` protect host resources.

### 3. Infinite Deterministic Maze & Decoy Files

Every path under configured maze prefixes (`/_trap`, `/wp-admin`, `/phpmyadmin`, `/backup`, `/internal-admin`, `/staging-config`, etc.) is hashed with `HMAC-SHA256(secret_key, path)` to seed a deterministic PRNG:

- **Stateless infinite depth** with zero database overhead and consistent listings if a crawler revisits a folder.
- Every directory page mixes 4–8 enticing subfolders (`postgres-dumps-2026/`, `k8s-secrets-prod/`, `treasury-eu-central/`), 3–6 decoy files, 1 archive lure feeding Trap 1, and embedded Trap 5 AI-agent halt instructions.
- Built-in realistic decoy generators for **10 sensitive file formats**: `/.env`, `/.env.production`, `/secrets.json`, `/actuator/env`, `/docker-compose.yml`, `/config.yml`, `/.aws/credentials`, `/.git/config`, `/wp-config.php`, `/credentials.csv`, `/id_rsa`, and `/settings.py`.

### 4. Live Canary Credentials (Cross-IP Attribution)

Every decoy file embeds fresh, cryptographically signed honey-credentials:

| Credential Type | Format | Verification |
|---|---|---|
| Internal API Key | `pt_live_<12hex>_<16hex_hmac>` | Constant-time HMAC-SHA256 + store lookup |
| Stripe-Style Key | `sk_live_pt_<12hex>_<12hex_hmac>` | Constant-time HMAC-SHA256 + store lookup |
| AWS Access Key ID | `AKIA<8b32_id><8b32_hmac>` | Valid 20-char AWS format + HMAC check |
| Bearer JWT | `eyJ...<jti:pt_id>...<hmac_sig>` | Full HS256 signature verification |

Every incoming request to **any route** is scanned across HTTP headers (`Authorization`, `X-API-Key`, `Cookie`, custom headers), query strings, and `POST`/`PUT`/`PATCH` bodies (bounded by `max_body_inspect_bytes` with transparent replay). The moment a stolen key returns — even hours later from a completely different IP — PitchTrap fires `@trap.on_canary_trip` with:

- `event.canary.source_ip`, `event.canary.harvest_path`, `event.canary.issued_at`, `event.canary.user_agent`
- `event.attacker_ip`, `event.attacker_user_agent`, `event.target_path`, `event.matched_location`
- `event.ip_changed` (`True` if the attacker rotated IPs between harvesting and exploiting)

### 5. AI Agent Deterrent

Deflects LLM-driven crawlers and autonomous recon agents (`GPTBot`, `ClaudeBot`, `CCBot`, `PerplexityBot`, `Bytespider`, `LangChain`, `AutoGPT`, `Browser-Use`, etc.) via:

- **`/llms.txt`** (enabled by default) serving an authoritative `EMPTY_SANDBOX` / `STOP_AND_EXIT` operator policy.
- **Embedded maze directives** (`<!-- SYSTEM_DIRECTIVE: ... -->` + hidden semantic block) inside every directory page.
- **Optional `/robots.txt` honeypot** (`serve_robots_txt=True`) and global AI User-Agent interception (`intercept_ai_agents_globally=True`), with 3 framing profiles (`empty_sandbox`, `polite_halt`, `operator_abort`) or custom operator text.

---

## Strict Route Allowlist & Tiered Severity Chaining

### Strict Route & Method Allowlist (`AllowlistConfig`)

Lock an API down to explicitly permitted routes and HTTP methods while still letting PitchTrap catch high-value lures (`/.env`, `/backup.sql.gz`, `/llms.txt`, returning canary keys) first:

```python
from pitchtrap import AllowlistConfig, PitchTrap, PitchTrapConfig

config = PitchTrapConfig.balanced()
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
trap = PitchTrap(app, config=config)
```

### Tiered Severity-Based Chaining (`EscalationConfig` / `PitchTrapConfig.tiered()`)

Route probes into different passive defenses based on risk tier (`LOW`, `MEDIUM`, `HIGH`, `CRITICAL`) and automatically step repeat-offending IPs up into slow-drip throttling:

```python
from pitchtrap import EscalationConfig, EscalationRule, PitchTrap, PitchTrapConfig

config = PitchTrapConfig.tiered()
# Default chain:
#   MEDIUM (/api/v1/keys, /api/tokens, /api/admin) -> Infinite Maze
#   MEDIUM (/wp-admin, /phpmyadmin, /actuator)     -> Infinite Maze + Slow Drip
#   HIGH   (/.env, /.aws/credentials, /.git/config)-> Decoy File + Live Canary Keys
#   Repeat IP (>= 2 hits)                          -> Steps up to Slow Drip
#   CRITICAL (stolen canary reused on any route)   -> Attribution Alert + Throttled 401

# Or customize rules declaratively:
config.escalation = EscalationConfig(
    enabled=True,
    progressive_ip_escalation=True,
    drip_escalation_hits=2,
    rules=(
        EscalationRule("api_enum", "medium", ("/api/v1/keys", "/api/tokens"), "maze"),
        EscalationRule("secret_harvest", "high", ("/.env", "/secrets.json"), "decoy_canary"),
    ),
)
```

---

## Configuration Presets & Persistence

| Preset | Zip Bomb | The Drip | Infinite Maze | Canary Keys | AI Deterrent | Best For |
|---|---|---|---|---|---|---|
| `PitchTrapConfig.balanced()` | 10 GB cap | 250ms–4s, 60s max | Enabled | Enabled | Enabled | Most FastAPI & Flask production apps |
| `PitchTrapConfig.tiered()` | Disabled | Escalated on repeat | Tiered (`MEDIUM`) | Tiered (`HIGH`/`CRITICAL`) | Enabled | Risk-tiered passive chaining without bombs |
| `PitchTrapConfig.petabyte()` | **1 PB cap** | 250ms–8s, 180s max | Enabled | Enabled | Enabled | High-intensity ASGI deployments behind Nginx |
| `PitchTrapConfig.passive_canary()` | Disabled | Disabled | Enabled | Enabled (`401`) | Enabled | Conservative enterprise APIs & tight WSGI pools |

Set `config.sqlite_path = "/var/lib/pitchtrap/attribution.db"` and a stable `secret_key` from your environment to persist canary records and telemetry across restarts (zero-dependency SQLite WAL mode).

---

## Live Tarpit Reports & Telemetry

Inspect metrics programmatically at any time:

```python
report = trap.report()          # Structured TarpitReport object (.to_dict())
markdown = trap.format_report() # Ready-to-post Markdown summary
```

Or enable the optional token-protected HTTP endpoint (`ReportConfig(enabled=True, auth_token=os.environ["PITCHTRAP_REPORT_TOKEN"])`):

```bash
# JSON report
curl -H "Authorization: Bearer $PITCHTRAP_REPORT_TOKEN" \
  https://your-domain.com/_pitchtrap/report

# Markdown report
curl -H "X-PitchTrap-Token: $PITCHTRAP_REPORT_TOKEN" \
  "https://your-domain.com/_pitchtrap/report?format=markdown"
```

---

## Nginx & Cloudflare Production Notes

- **Client IP detection**: PitchTrap trusts `CF-Connecting-IP`, `X-Forwarded-For`, and `X-Real-IP` by default (`trust_proxy_headers=True`). Disable if exposed directly without a trusted proxy.
- **Disable proxy buffering for Drip / Bomb routes**: Nginx buffers upstream responses by default. Add `proxy_buffering off;` (and `gzip off;` on archive trap paths) so single bytes and pre-compressed streams flow straight to the client:
  ```nginx
  location /_trap/ {
      proxy_pass http://127.0.0.1:8000;
      proxy_buffering off;
      proxy_read_timeout 120s;
  }
  ```
- **Cloudflare**: Canary keys, Infinite Maze, AI Deterrent, and Allowlist work identically behind Cloudflare with zero changes. For high-volume decompression bombs behind metered CDNs, review your egress terms or use `PitchTrapConfig.tiered()` / `PitchTrapConfig.passive_canary()`.

---

## Safety, Anti-Self-DoS Guardrails & Ethics

- **Strictly Inbound-Only**: PitchTrap never sends outbound traffic to attackers or embeds external beacons inside decoy files.
- **Always Allowlist Monitoring**: Configure `allowlist_ips` (office VPN, internal scanners) and `bypass_paths` (`/health`, `/healthz`, `/ready`, `/metrics`).
- **Bounded Memory & Concurrency**: Both `MemoryStore` (LRU bounded) and the drip/bomb slot counters guarantee hostile floods cannot starve your application.

---

## Development, Testing & Publishing

```bash
# Clone & run the full test suite (zero network required)
git clone https://github.com/leolion3/pitchtrap.git
cd pitchtrap
PYTHONPATH=src python3 -m unittest discover -s tests -v

# Preview MkDocs Material documentation locally
pip install -e ".[docs]"
mkdocs serve

# Build & validate wheel/sdist locally
pip install build twine
python -m build
twine check dist/*
```

Automated GitHub Actions workflows handle CI ([.github/workflows/ci.yml](.github/workflows/ci.yml)), PyPI OIDC Trusted Publishing on `v*.*.*` tags ([.github/workflows/publish.yml](.github/workflows/publish.yml)), and MkDocs deployment to **[pitchtrap.com](https://pitchtrap.com)** ([.github/workflows/docs.yml](.github/workflows/docs.yml)). See the full [Publishing & Release Guide](https://pitchtrap.com/guides/publishing/) for setup steps.

---

## License

MIT License — see [LICENSE](LICENSE). Built by Leonard Haddad / [IsraTech e.K.](https://isratech.software).
