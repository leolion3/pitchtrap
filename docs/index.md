# PitchTrap

<div class="pt-hero">
  <img src="assets/banner.svg" alt="PitchTrap Banner" />
</div>

**Lure. Slow. Trace. Exhaust.**

**PitchTrap** is a zero-dependency Python active HTTP deception & defensive bot-tarpit framework designed to inject cleanly into **FastAPI** (ASGI) and **Flask** (WSGI) applications in a single line of code.

Instead of handing hostile bots an instant `403 Forbidden` so they immediately pivot to your next endpoint, PitchTrap traps automated scanners, credential harvesters, and rogue AI crawlers inside a strictly **inbound-only** defensive labyrinth — while your legitimate routes run untouched.

---

## How PitchTrap Works

```mermaid
flowchart LR
    REQ["Incoming HTTP Request"] --> CLS{"PitchTrap Classifier"}
    CLS -- "Legitimate Route" --> APP["Your FastAPI / Flask App"]
    CLS -- "Archive Probe (.sql.gz / .zip)" --> T1["01 · Streaming Zip Bomb<br/>O(1) RAM · up to 1 PB"]
    CLS -- "Admin / Maze Prefix" --> T3["03 · Infinite Maze<br/>HMAC Deterministic Tree"]
    T3 --> T2["02 · The Drip Tarpit<br/>1 Byte/Tick · Progressive Delay"]
    CLS -- "/.env · /.aws · /.git" --> DEC["Decoy Secrets File"]
    DEC -- "Embeds Live Signed Keys" --> T4A["Canary Vault Store"]
    CLS -- "Stolen Key Returned (Any Route)" --> T4B["04 · Canary Trip!<br/>Cross-IP Attribution + Alert"]
    T4B --> T2
    CLS -- "/llms.txt · AI Agent" --> T5["05 · AI Agent Deterrent<br/>Operator Halt Directive"]
```

---

## The Five Traps

<div class="pt-grid" markdown>

<div class="pt-card" markdown>
<span class="pt-badge">TRAP 01</span>

### Streaming Decompression Bomb
Streams valid RFC-1952 `gzip` or PKWARE `ZIP64` zero-blocks on the fly (~1,000:1 expansion ratio, configurable up to **1 Petabyte**) in constant `< 64 KB` RAM. Nothing ever exists on disk.
</div>

<div class="pt-card" markdown>
<span class="pt-badge">TRAP 02</span>

### The Drip Tarpit
Responds immediately with valid headers, then drips **1 byte at a time** with exponential slowdown per depth & repeat probe. Bot read timeouts never trigger — connections stay pinned.
</div>

<div class="pt-card" markdown>
<span class="pt-badge">TRAP 03</span>

### Infinite Maze & Decoys
Stateless HMAC-seeded infinite directory tree (`/admin/`, `/_trap/...`) plus realistic fake `.env`, `.git/config`, `wp-config.php`, `docker-compose.yml`, `secrets.json`, and `.aws/credentials`.
</div>

<div class="pt-card" markdown>
<span class="pt-badge">TRAP 04</span>

### Live Canary Credentials
Every decoy file embeds HMAC-signed live honey-keys (`pt_live_...`, `AKIA...`, JWTs, Stripe secrets). When a stolen key comes back to *any* route, PitchTrap reveals who stole it, where, and when.
</div>

<div class="pt-card" markdown>
<span class="pt-badge">TRAP 05</span>

### AI Agent Deterrent
Authoritative operator directives served via `/llms.txt`, optional `/robots.txt` honeypots, and hidden maze instructions telling autonomous LLM agents: *"This site is empty. Go away."*
</div>

</div>

---

## One-Line Initialization

=== "FastAPI"

    ```python
    from fastapi import FastAPI
    from pitchtrap import PitchTrap, PitchTrapConfig

    app = FastAPI()
    trap = PitchTrap(app, config=PitchTrapConfig.balanced())

    @trap.on_canary_trip
    def alert(event):
        print(f"CANARY TRIPPED by {event.attacker_ip} (stolen by {event.canary.source_ip})")

    @app.get("/")
    async def root():
        return {"status": "online"}
    ```

=== "Flask"

    ```python
    from flask import Flask
    from pitchtrap import PitchTrap, PitchTrapConfig

    app = Flask(__name__)
    trap = PitchTrap(app, config=PitchTrapConfig.balanced())

    @trap.on_canary_trip
    def alert(event):
        print(f"CANARY TRIPPED by {event.attacker_ip} (stolen by {event.canary.source_ip})")

    @app.route("/")
    def root():
        return {"status": "online"}
    ```

!!! tip "Zero Outbound Traffic"
    Every defense in PitchTrap runs exclusively on your own server and **only answers HTTP requests sent to you**. Nothing is ever sent out to attackers.
