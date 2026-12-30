# FastAPI Quickstart

FastAPI runs on **ASGI**, making it the ideal runtime for PitchTrap: a single async worker can hold hundreds of slow-drip bots open simultaneously using `asyncio.sleep()` with negligible CPU and RAM overhead.

## 1. Initialize PitchTrap on Your App

```python
import os

from fastapi import FastAPI
from pydantic import BaseModel
from pitchtrap import PitchTrap, PitchTrapConfig, ReportConfig

app = FastAPI(title="My Trading API")

config = PitchTrapConfig.balanced(secret_key=os.environ.get("PITCHTRAP_SECRET"))
config.sqlite_path = "./pitchtrap.db"  # Persist canary attribution across restarts
if os.environ.get("PITCHTRAP_REPORT_TOKEN"):
    config.report = ReportConfig(
        enabled=True,
        auth_token=os.environ["PITCHTRAP_REPORT_TOKEN"],
    )

trap = PitchTrap(app, config=config)


@trap.on_canary_trip
def on_stolen_key(event):
    print(
        f"[ALERT] Canary {event.canary.kind} stolen from {event.canary.harvest_path} "
        f"by {event.canary.source_ip} was just used by {event.attacker_ip} "
        f"against {event.target_path} (IP rotated: {event.ip_changed})"
    )


class Order(BaseModel):
    symbol: str
    qty: float


@app.get("/api/v1/status")
async def status():
    return {"status": "ok"}


@app.post("/api/v1/orders")
async def create_order(order: Order):
    # Legitimate JSON bodies are transparently replayed to your endpoint.
    # Requests carrying a stolen canary key are intercepted before reaching here!
    return {"accepted": True, "symbol": order.symbol, "qty": order.qty}
```

## 2. Explicit Middleware Style (Alternative)

Prefer standard Starlette/FastAPI `add_middleware` syntax?

```python
from fastapi import FastAPI
from pitchtrap import PitchTrapASGIMiddleware, PitchTrapConfig

app = FastAPI()
app.add_middleware(PitchTrapASGIMiddleware, config=PitchTrapConfig.balanced())
```

## 3. Test All 5 Traps Locally

Run your app with Uvicorn (`uvicorn examples.fastapi_app:app --reload`) and probe it:

```bash
# 1. Legitimate route (untouched)
curl http://127.0.0.1:8000/

# 2. Trap 3 + Trap 4: Harvest a decoy .env file with live canary keys
curl http://127.0.0.1:8000/.env

# 3. Trap 4: Replay the stolen INTERNAL_API_KEY on a real endpoint -> instant attribution!
curl -X POST http://127.0.0.1:8000/api/v1/orders \
  -H "Authorization: Bearer pt_live_<stolen_key_here>" \
  -H "Content-Type: application/json" \
  -d '{"symbol":"BTC-EUR","qty":1}'

# 4. Trap 3 + Trap 2: Walk the infinite maze
curl http://127.0.0.1:8000/_trap/vault/2026/

# 5. Trap 5: Inspect the AI agent directive
curl http://127.0.0.1:8000/llms.txt

# 6. Read your live Tarpit Report (when PITCHTRAP_REPORT_TOKEN is set)
curl -H "Authorization: Bearer $PITCHTRAP_REPORT_TOKEN" \
  "http://127.0.0.1:8000/_pitchtrap/report?format=markdown"
```
