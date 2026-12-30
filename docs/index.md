---
template: home.html
hide:
  - navigation
  - toc
title: Active HTTP Deception & Bot-Tarpit Framework
---

## How PitchTrap Routes Traffic

```mermaid
flowchart LR
    REQ["Incoming HTTP Request"] --> CLS{"PitchTrap Classifier"}
    CLS -- "Legitimate Route" --> APP["Your FastAPI / Flask App"]
    CLS -- "Archive Probe (.sql.gz / .zip)" --> T1["01 · Streaming Zip Bomb<br/>O(1) RAM · up to 1 PB"]
    CLS -- "Admin / API Enum / Maze" --> T3["03 · Infinite Maze<br/>HMAC Deterministic Tree"]
    T3 --> T2["02 · The Drip Tarpit<br/>1 Byte/Tick · Progressive Delay"]
    CLS -- "/.env · /.aws · /.git" --> DEC["Decoy Secrets File"]
    DEC -- "Embeds Live Signed Keys" --> T4A["Canary Vault (Memory / SQLite)"]
    CLS -- "Stolen Key Returned (Any Route)" --> T4B["04 · Canary Trip!<br/>Cross-IP Attribution + Alert"]
    T4B --> T2
    CLS -- "/llms.txt · AI Agent" --> T5["05 · AI Agent Deterrent<br/>Operator Halt Directive"]
```

---

## One-Line Initialization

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
        print(f"CANARY TRIPPED by {event.attacker_ip} (stolen by {event.canary.source_ip})")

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
        print(f"CANARY TRIPPED by {event.attacker_ip} (stolen by {event.canary.source_ip})")

    @app.route("/")
    def root():
        return {"status": "online"}
    ```

=== "Tiered Severity Chaining"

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

!!! tip "Strictly Inbound-Only"
    Every defense in PitchTrap runs exclusively inside your application process and **only answers HTTP requests sent directly to your server**. Nothing is ever sent out toward attackers.
