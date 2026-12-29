# Trap 4: Live Canary Credentials

> *"The fake keys stop being fake the moment someone uses them. Anytime a stolen key comes back to my server, I know exactly which bot took it and when."*

## Cryptographic Attribution Across Rotated IPs

Attackers rarely exploit credentials from the same IP that scraped `/.env`. Usually, one cheap scanner harvests secrets into a central database, and a second exploitation bot returns hours later from a completely different proxy to attack `/api/v1/login` or `/api/v1/orders`.

**PitchTrap's Canary Vault** solves cross-IP attribution with zero false positives:

1. When a bot scrapes `/.env`, `/.aws/credentials`, `/secrets.json`, or any decoy file inside the maze, PitchTrap issues fresh **HMAC-SHA256-signed** canary credentials:
   - **API Keys**: `pt_live_<12-hex-id>_<16-hex-hmac>`
   - **Stripe-style Secrets**: `sk_live_pt_<12-hex-id>_<12-hex-hmac>`
   - **AWS Access Key IDs**: `AKIA<8-b32-id><8-b32-hmac>` (valid 20-char AWS format!)
   - **Signed Bearer JWTs**: `eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.<payload_with_jti>.<hmac>`
2. Each token's `token_id` is stored alongside the harvester's **IP address**, **User-Agent**, **HTTP header fingerprint**, **harvest path**, and **exact UTC timestamp** (in `MemoryStore` or persistent `SQLiteStore`).
3. On **every** incoming request to **any** route on your server, PitchTrap scans:
   - HTTP headers (`Authorization`, `X-API-Key`, `Cookie`, custom headers)
   - Query parameters (`?api_key=...`, `?token=...`)
   - Request bodies on `POST`/`PUT`/`PATCH` (up to `max_body_inspect_bytes`, transparently replayed if clean!)
4. The instant a valid signed canary returns, PitchTrap:
   - Fires your `@trap.on_canary_trip` callbacks with a full `CanaryTripEvent` (including `event.ip_changed`)
   - Flags **both** the harvesting IP and the returning attacker IP for escalation
   - Traps the caller in a slow-drip `401` (or redirects them into the maze)

## Wiring Up Real-Time Alerts (Slack / SIEM / Logging)

```python
@trap.on_canary_trip
def alert_siem(event):
    payload = event.to_dict()
    # Send to your own internal Slack webhook, SIEM, or structured logger:
    print(
        f"STOLEN CANARY RETURNED!\n"
        f"  Kind:          {event.canary.kind}\n"
        f"  Harvested By:  {event.canary.source_ip} at {event.canary.issued_at.isoformat()}\n"
        f"  Harvest Path:  {event.canary.harvest_path}\n"
        f"  Reused By:     {event.attacker_ip} ({event.attacker_user_agent})\n"
        f"  Target Path:   {event.target_path} via {event.matched_location}\n"
        f"  IP Rotated?:   {event.ip_changed}"
    )
```

## Persistent Attribution Across Restarts

Pass `sqlite_path` and a stable `secret_key` so keys stolen yesterday still trigger alerts after a deployment or container restart:

```python
import os
from pitchtrap import PitchTrapConfig

config = PitchTrapConfig.balanced(secret_key=os.environ["PITCHTRAP_SECRET"])
config.sqlite_path = "/var/lib/pitchtrap/attribution.db"
```
