"""Runnable FastAPI demo showcasing all 5 PitchTrap defenses."""

from fastapi import FastAPI
from pydantic import BaseModel

from pitchtrap import PitchTrap, PitchTrapConfig, ReportConfig

app = FastAPI(title="PitchTrap FastAPI Demo")

config = PitchTrapConfig.balanced()
config.report = ReportConfig(enabled=True, auth_token="demo-secret-token")
config.ai_deterrent.serve_robots_txt = True

trap = PitchTrap(app, config=config)


@trap.on_canary_trip
def alert_security(event) -> None:
    print(
        f"[CANARY TRIP] kind={event.canary.kind} "
        f"harvested_by={event.canary.source_ip} ({event.canary.harvest_path}) -> "
        f"reused_by={event.attacker_ip} ({event.target_path}) "
        f"location={event.matched_location} ip_rotated={event.ip_changed}"
    )


class OrderPayload(BaseModel):
    symbol: str
    qty: float


@app.get("/")
async def index():
    return {
        "status": "online",
        "service": "trading-platform",
        "hint": "Try probing /.env, /_trap/, /backup.sql.gz, or /llms.txt",
    }


@app.post("/api/v1/orders")
async def create_order(order: OrderPayload):
    # If an attacker sends a stolen canary key in Authorization, X-API-Key,
    # query string, or JSON body, PitchTrap intercepts & attributes them BEFORE this runs!
    return {"accepted": True, "symbol": order.symbol, "qty": order.qty}
