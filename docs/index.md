![PitchTrap — Active HTTP Deception & Defensive Bot-Tarpit for FastAPI & Flask](assets/banner.png)

# PitchTrap

**PitchTrap** is a zero-dependency Python active HTTP deception and defensive bot-tarpit library for **FastAPI** (ASGI) and **Flask** (WSGI). Try the **[Live Interactive Sandbox](live-demo.md)** to test every trap in real time.

Instead of answering malicious vulnerability scanners (`/.env`, `/.git/config`, `/wp-admin`, `/backup.sql.gz`, `/.aws/credentials`) with an instant `403` or `404`, PitchTrap injects into your app during initialization and routes hostile probes into five strictly **inbound-only** defensive mechanisms while leaving legitimate routes untouched.

```bash
pip install pitchtrap
```

---

## Overview of the Five Traps

| # | Mechanism | Purpose | Deep Dive |
|---|---|---|---|
| **1** | **Streaming Decompression Bomb** | Streams valid RFC-1952 `gzip` or PKWARE `ZIP64` zero-blocks (~1,000:1 expansion, up to 1 PB) in constant `< 64 KB` RAM with concurrency caps. | [Zip Bomb](traps/zip-bomb.md) |
| **2** | **The Drip Tarpit** | Responds immediately and emits 1 byte per tick with exponential slowdown per depth and repeat visit so scanner read timeouts reset continuously. | [The Drip](traps/drip-tarpit.md) |
| **3** | **Infinite Maze & Decoys** | Stateless HMAC-seeded infinite directory tree plus 10 realistic decoy file formats (`.env`, `.aws/credentials`, `.git/config`, `secrets.json`, `id_rsa`). | [Infinite Maze](traps/infinite-maze.md) |
| **4** | **Live Canary Credentials** | Embeds HMAC-signed honey-keys (`pt_live_...`, `AKIA...`, JWTs, Stripe-style keys) in decoys and attributes the harvesting IP the instant a stolen key returns to any route. | [Canary Keys](traps/canary-keys.md) |
| **5** | **AI Agent Deterrent** | Serves operator halt directives via `/llms.txt`, optional `/robots.txt` honeypots, and embedded maze instructions for autonomous LLM crawlers. | [AI Deterrent](traps/ai-deterrent.md) |

Additional controls include **Strict Route & Method Allowlisting** (`AllowlistConfig`), **Tiered Severity-Based Chaining** (`PitchTrapConfig.tiered()`), and built-in **Tarpit Reports** (`trap.report()` / `trap.format_report()`).

---

## Request Flow

```mermaid
flowchart LR
    REQ["Incoming HTTP Request"] --> CLS{"PitchTrap Classifier"}
    CLS -- "Legitimate Route" --> APP["Your FastAPI / Flask App"]
    CLS -- "Archive Probe (.sql.gz / .zip)" --> T1["1. Streaming Zip Bomb"]
    CLS -- "Admin / API Enum / Maze" --> T3["3. Infinite Maze"]
    T3 --> T2["2. Slow Drip Tarpit"]
    CLS -- "/.env · /.aws · /.git" --> DEC["Decoy Secrets File"]
    DEC -- "Signed Keys" --> T4A["Canary Vault"]
    CLS -- "Stolen Key Returned" --> T4B["4. Canary Trip + Alert"]
    T4B --> T2
    CLS -- "/llms.txt · AI Crawler" --> T5["5. AI Agent Deterrent"]
```

---

## Quickstart

=== "FastAPI (ASGI)"

    ```python
    import os
    from fastapi import FastAPI
    from pitchtrap import PitchTrap, PitchTrapConfig

    app = FastAPI()
    trap = PitchTrap(
        app,
        config=PitchTrapConfig.balanced(secret_key=os.environ.get("PITCHTRAP_SECRET")),
    )

    @trap.on_canary_trip
    def alert(event):
        print(f"Canary tripped by {event.attacker_ip} (harvested by {event.canary.source_ip})")

    @app.get("/")
    async def root():
        return {"status": "online"}
    ```

=== "Flask (WSGI)"

    ```python
    import os
    from flask import Flask
    from pitchtrap import PitchTrap, PitchTrapConfig

    app = Flask(__name__)
    trap = PitchTrap(
        app,
        config=PitchTrapConfig.balanced(secret_key=os.environ.get("PITCHTRAP_SECRET")),
    )

    @trap.on_canary_trip
    def alert(event):
        print(f"Canary tripped by {event.attacker_ip} (harvested by {event.canary.source_ip})")

    @app.route("/")
    def root():
        return {"status": "online"}
    ```

=== "Tiered Allowlist Mode"

    ```python
    from fastapi import FastAPI
    from pitchtrap import AllowlistConfig, PitchTrap, PitchTrapConfig

    app = FastAPI()
    cfg = PitchTrapConfig.tiered()
    cfg.allowlist = AllowlistConfig(
        enabled=True,
        allowed_routes={"/api/health": ("GET",), "/api/orders": ("POST", "OPTIONS")},
        unmatched_action="block_403",
    )
    trap = PitchTrap(app, config=cfg)
    ```

!!! note "Strictly Inbound-Only"
    Every defense in PitchTrap runs exclusively inside your server process and only responds to incoming HTTP requests. Nothing is ever transmitted outbound to external hosts.
