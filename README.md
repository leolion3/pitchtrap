![PitchTrap — Active HTTP Deception & Defensive Bot-Tarpit for FastAPI & Flask](https://raw.githubusercontent.com/leolion3/pitchtrap/main/docs/assets/banner.png)

[![CI](https://github.com/leolion3/pitchtrap/actions/workflows/ci.yml/badge.svg)](https://github.com/leolion3/pitchtrap/actions/workflows/ci.yml)
[![PyPI](https://img.shields.io/pypi/v/pitchtrap?color=f59e0b&label=PyPI)](https://pypi.org/project/pitchtrap/)
[![Python Versions](https://img.shields.io/pypi/pyversions/pitchtrap?color=334155)](https://pypi.org/project/pitchtrap/)
[![Documentation](https://img.shields.io/badge/docs-pitchtrap.com-f59e0b)](https://pitchtrap.com)
[![License: MIT](https://img.shields.io/badge/license-MIT-slate)](https://github.com/leolion3/pitchtrap/blob/main/LICENSE)

**PitchTrap** is a zero-dependency Python active HTTP deception and defensive bot-tarpit library for **FastAPI** (ASGI) and **Flask** (WSGI).

- **Documentation:** [https://pitchtrap.com](https://pitchtrap.com)
- **Source Code:** [https://github.com/leolion3/pitchtrap](https://github.com/leolion3/pitchtrap)
- **Package:** [https://pypi.org/project/pitchtrap/](https://pypi.org/project/pitchtrap/)

---

## Why PitchTrap?

Automated vulnerability scanners, credential harvesters, and rogue AI crawlers probe production APIs continuously for `/.env`, `/.git/config`, `/wp-admin`, `/.aws/credentials`, `/secrets.json`, and `/backup.sql.gz`. Returning an instant `403` or `404` costs attackers almost nothing and gives you zero attribution when stolen credentials are later reused from rotated IPs.

PitchTrap injects into your **FastAPI** or **Flask** application in a single line during initialization and answers malicious probes with five strictly **inbound-only** defensive mechanisms while leaving legitimate endpoints untouched:

- **Zero required dependencies** (Python 3.10+ standard library only; optional `[fastapi]` and `[flask]` extras).
- **Zero false positives** on legitimate routes (transparent `POST`/`PUT`/`PATCH` body replay preserves real API payloads).
- **Strictly passive / inbound-only** — PitchTrap only responds to requests sent directly to your server and never initiates outbound traffic toward external hosts.
- **Anti-self-DoS guardrails** — O(1) constant RAM streaming and hard concurrency ceilings prevent attackers from exhausting your event loop, WSGI threads, or bandwidth.

---

## Request Flow

```text
Incoming HTTP Request
  │
  ├─► Allowlisted IP / Bypass Path / Legitimate Route ──► Your FastAPI / Flask App
  │
  ├─► Stolen Canary Key (any route, header/query/body) ─► Trap 4: Cross-IP Attribution + Alert + Drip
  ├─► Archive Probe (/backup.sql.gz, /export.zip) ──────► Trap 1: Streaming Gzip / ZIP64 (O(1) RAM)
  ├─► Secret File Probe (/.env, /.aws, /.git) ──────────► Trap 3+4: Decoy File + Signed Canary Keys
  ├─► Admin / Maze Prefix (/_trap/, /wp-admin/) ────────► Trap 3+2: Deterministic Maze + 1-Byte Drip
  ├─► /llms.txt or AI Crawler ──────────────────────────► Trap 5: Operator Halt Directive
  └─► Unlisted Path (if AllowlistConfig enabled) ───────► 403 Forbidden or Maze Catch-All
```

---

## Installation

```bash
pip install pitchtrap
```

Optional framework extras:

```bash
pip install "pitchtrap[fastapi]"
pip install "pitchtrap[flask]"
pip install "pitchtrap[all]"
```

---

## Quickstart

`PitchTrap(app)` automatically detects **FastAPI / Starlette** (ASGI) and **Flask** (WSGI) applications.

### FastAPI (ASGI)

```python
import os
from fastapi import FastAPI
from pydantic import BaseModel
from pitchtrap import PitchTrap, PitchTrapConfig, ReportConfig

app = FastAPI()

config = PitchTrapConfig.balanced(
    secret_key=os.environ.get("PITCHTRAP_SECRET"),
)
config.sqlite_path = "./data/pitchtrap.db"  # Persist canary attribution across restarts

if os.environ.get("PITCHTRAP_REPORT_TOKEN"):
    config.report = ReportConfig(
        enabled=True,
        auth_token=os.environ["PITCHTRAP_REPORT_TOKEN"],
    )

trap = PitchTrap(app, config=config)


@trap.on_canary_trip
def handle_stolen_key(event):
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
    return {"accepted": True, "symbol": order.symbol, "qty": order.qty}
```

> **Middleware ordering:** Starlette/FastAPI executes middlewares LIFO (last added runs outermost). Call `PitchTrap(app)` **after** any custom HTTP middlewares so PitchTrap inspects incoming probes first.

### Flask (WSGI & App Factory)

```python
import os
from flask import Flask, jsonify, request
from pitchtrap import PitchTrap, PitchTrapConfig

app = Flask(__name__)

config = PitchTrapConfig.balanced(
    secret_key=os.environ.get("PITCHTRAP_SECRET"),
)
config.drip.max_concurrent_connections = 32  # Keep below your Gunicorn/uWSGI thread pool

trap = PitchTrap(app, config=config)


@trap.on_canary_trip
def handle_stolen_key(event):
    app.logger.warning("Canary tripped: %s", event.to_dict())


@app.route("/")
def index():
    return jsonify({"status": "online"})


@app.route("/api/v1/orders", methods=["POST"])
def create_order():
    return jsonify({"accepted": True, "order": request.get_json(silent=True)})
```

---

## The Five Traps

| # | Trap | Summary | Docs |
|---|---|---|---|
| **1** | **Streaming Decompression Bomb** | Streams valid RFC-1952 `gzip` or PKWARE `ZIP64` zero-blocks (~1,000:1 expansion, configurable up to 1 PB) in constant `< 64 KB` RAM with concurrency caps. | [Zip Bomb](https://pitchtrap.com/traps/zip-bomb/) |
| **2** | **The Drip Tarpit** | Responds immediately and emits 1 byte per tick with exponential backoff per depth and repeat visit so scanner read timeouts reset continuously. | [The Drip](https://pitchtrap.com/traps/drip-tarpit/) |
| **3** | **Infinite Maze & Decoys** | Stateless HMAC-seeded infinite directory tree plus 10 realistic decoy formats (`.env`, `.aws/credentials`, `.git/config`, `secrets.json`, `docker-compose.yml`, `wp-config.php`, `credentials.csv`, `id_rsa`, `settings.py`). | [Infinite Maze](https://pitchtrap.com/traps/infinite-maze/) |
| **4** | **Live Canary Credentials** | Embeds HMAC-signed API keys (`pt_live_...`), AWS IDs (`AKIA...`), Stripe-style secrets, and JWTs in decoys. Returning keys trigger instant cross-IP attribution across headers, query strings, and request bodies. | [Canary Keys](https://pitchtrap.com/traps/canary-keys/) |
| **5** | **AI Agent Deterrent** | Serves operator halt directives via `/llms.txt`, optional `/robots.txt` honeypots, and embedded maze instructions for autonomous LLM crawlers. | [AI Deterrent](https://pitchtrap.com/traps/ai-deterrent/) |

---

## Route Allowlisting & Tiered Chaining

### Strict Route & Method Allowlist (`AllowlistConfig`)

Restrict your API to explicitly allowed paths and HTTP methods while still letting high-value traps (`/.env`, `/backup.sql.gz`, `/llms.txt`, returning canaries) run first:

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

### Tiered Severity-Based Chaining (`PitchTrapConfig.tiered()`)

Route probes into different passive defenses based on risk tier (`LOW`, `MEDIUM`, `HIGH`, `CRITICAL`) and automatically step repeat-offending IPs into slow-drip throttling:

```python
from pitchtrap import PitchTrap, PitchTrapConfig

trap = PitchTrap(app, config=PitchTrapConfig.tiered())
```

---

## Presets Comparison

| Preset | Zip Bomb | The Drip | Infinite Maze | Canary Keys | AI Deterrent | Best For |
|---|---|---|---|---|---|---|
| `PitchTrapConfig.balanced()` | 10 GB cap | 250ms–4s, 60s max | Enabled | Enabled | Enabled | Most FastAPI & Flask apps |
| `PitchTrapConfig.tiered()` | Disabled | Escalated on repeat | Tiered (`MEDIUM`) | Tiered (`HIGH`/`CRITICAL`) | Enabled | Risk-tiered passive chaining |
| `PitchTrapConfig.petabyte()` | 1 PB cap | 250ms–8s, 180s max | Enabled | Enabled | Enabled | High-intensity ASGI behind Nginx |
| `PitchTrapConfig.passive_canary()` | Disabled | Disabled | Enabled | Enabled (`401`) | Enabled | Conservative APIs & tight WSGI pools |

---

## Live Tarpit Reports

```python
report = trap.report()           # TarpitReport object (.to_dict())
markdown = trap.format_report()  # Ready-to-share Markdown summary
```

When `ReportConfig(enabled=True, auth_token=os.environ["PITCHTRAP_REPORT_TOKEN"])` is set, fetch JSON or Markdown over HTTP:

```bash
curl -H "Authorization: Bearer $PITCHTRAP_REPORT_TOKEN" \
  "https://your-domain.com/_pitchtrap/report?format=markdown"
```

---

## Reverse Proxy Notes (Nginx & Cloudflare)

- PitchTrap reads `CF-Connecting-IP`, `X-Forwarded-For`, and `X-Real-IP` by default (`trust_proxy_headers=True`).
- Disable Nginx buffering on trapped routes (`proxy_buffering off;`) so single-byte drip chunks and pre-compressed streams reach the client immediately.
- Always add health checks (`/health`, `/metrics`) to `bypass_paths` and internal monitoring/office IPs to `allowlist_ips`.

---

## Documentation & Development

Full guides, configuration reference, and safety documentation are hosted at **[pitchtrap.com](https://pitchtrap.com)**.

```bash
git clone https://github.com/leolion3/pitchtrap.git
cd pitchtrap
PYTHONPATH=src python3 -m unittest discover -s tests -v
```

## License

MIT License — see [LICENSE](https://github.com/leolion3/pitchtrap/blob/main/LICENSE).
