<p align="center">
  <img src="docs/assets/banner.svg" alt="PitchTrap — Active HTTP Deception & Defensive Bot-Tarpit Framework" width="100%" />
</p>

<p align="center">
  <strong>Lure. Slow. Trace. Exhaust.</strong><br/>
  Zero-dependency active HTTP deception &amp; defensive bot-tarpit middleware for <strong>FastAPI</strong> and <strong>Flask</strong>.<br/>
  <a href="https://pitchtrap.com">Documentation (pitchtrap.com)</a> ·
  <a href="https://github.com/leolion3/pitchtrap">GitHub</a> ·
  <a href="https://pypi.org/project/pitchtrap/">PyPI</a>
</p>

---

> *A normal firewall blocks a bot so it moves on in 2 milliseconds. A tarpit does something worse: it lets the bot keep going. Every door opens to another door, every response gets slower than the last, stolen keys light up the moment they return, and nothing ever leaves your server.*

## Why PitchTrap?

Automated vulnerability scanners, credential harvesters, and rogue AI scrapers pound modern APIs nonstop (`/.env`, `/.git/config`, `/wp-admin`, `/backup.sql.gz`, `/.aws/credentials`). Standard `403`/`404` responses cost attackers nothing.

**PitchTrap** injects into your **FastAPI** or **Flask** application in **one line of code** during initialization and answers malicious probes with five coordinated, strictly inbound-only defensive traps — while leaving legitimate routes untouched:

| # | Trap | What Happens to the Bot |
|---|---|---|
| **01** | **Streaming Decompression Bomb** | Dynamically streams valid RFC-1952 `gzip` or PKWARE `ZIP64` archives (~1,000:1 expansion ratio, configurable up to **1 PB** virtual size) in **O(1) constant RAM (<64 KB)** — never written to disk. |
| **02** | **The Drip Tarpit** | Responds immediately, then emits **1 byte at a time** with exponential slowdown per depth & repeat visit. Client read timeouts keep resetting — connections stay pinned without exhausting your server thanks to hard concurrency caps. |
| **03** | **Infinite Deterministic Maze & Decoys** | Stateless HMAC-seeded infinitely deep fake directory tree (`/admin/`, `/backup/`, `/_trap/...`) plus realistic decoy `.env`, `.git/config`, `wp-config.php`, `docker-compose.yml`, `secrets.json`, and `.aws/credentials`. |
| **04** | **Live Canary Credentials** | Every decoy file embeds cryptographically signed **live honey-keys** (`pt_live_...`, `AKIA...`, JWTs, Stripe-style keys). The moment a stolen key comes back to *any* endpoint — even from a rotated IP — PitchTrap identifies exactly which bot stole it, from which path, and when. |
| **05** | **AI Agent Deterrent** | Serves authoritative operator directives via `/llms.txt`, optional `/robots.txt` honeypots, and embedded maze instructions telling LLM-powered crawlers & autonomous recon agents: *"This site is empty. Go away."* |

---

## One-Line Setup

### Installation

```bash
pip install pitchtrap
```

Zero required dependencies for the core library (Python 3.10+ stdlib only). Optional extras: `pip install "pitchtrap[fastapi]"` or `pip install "pitchtrap[flask]"`.

### FastAPI

```python
from fastapi import FastAPI
from pitchtrap import PitchTrap, PitchTrapConfig

app = FastAPI()
trap = PitchTrap(app, config=PitchTrapConfig.balanced())

@trap.on_canary_trip
def on_stolen_key(event):
    print(
        f"CANARY TRIPPED! Harvested by {event.canary.source_ip} "
        f"({event.canary.harvest_path}) -> reused by {event.attacker_ip} "
        f"on {event.target_path} (IP rotated: {event.ip_changed})"
    )

@app.get("/api/health")
async def health():
    return {"ok": True}
```

### Flask

```python
from flask import Flask
from pitchtrap import PitchTrap, PitchTrapConfig

app = Flask(__name__)
trap = PitchTrap(app, config=PitchTrapConfig.balanced())

@trap.on_canary_trip
def on_stolen_key(event):
    print(f"Stolen {event.canary.kind} returned from {event.attacker_ip}!")

@app.route("/")
def index():
    return {"status": "online"}
```

---

## Built-In Safety Guardrails

- **Strictly Passive / Inbound-Only**: PitchTrap only answers HTTP requests sent directly to your server. It never initiates outbound connections to attackers.
- **Zero False Positives on Legitimate Routes**: Real application endpoints pass through cleanly; traps only trigger on known scanner probes, configured maze prefixes, AI agent directives, or returning stolen canary credentials.
- **Anti-Self-DoS Concurrency Caps**: Hard limits (`max_concurrent_connections`, `max_concurrent_streams`, `max_duration_seconds`) guarantee that hostile floods can never starve your FastAPI event loop, Flask WSGI threads, or outbound bandwidth.
- **Built-In Tarpit Reports**: Inspect live stats programmatically via `trap.report()` / `trap.format_report()` or enable the token-protected `/_pitchtrap/report` endpoint.

---

## Documentation

Build or browse the full MkDocs Material documentation locally:

```bash
pip install "pitchtrap[docs]"
mkdocs serve
```

## License

MIT License — Built by [IsraTech e.K.](https://isratech.software).
