"""Runnable FastAPI example showcasing PitchTrap with environment-driven secrets."""

import os

from fastapi import FastAPI
from pydantic import BaseModel

from pitchtrap import PitchTrap, PitchTrapConfig, ReportConfig

app = FastAPI(title="PitchTrap FastAPI Example")

config = PitchTrapConfig.balanced(
    secret_key=os.environ.get("PITCHTRAP_SECRET") or None,
)
config.sqlite_path = os.environ.get("PITCHTRAP_DB_PATH") or None
config.ai_deterrent.serve_robots_txt = True

report_token = os.environ.get("PITCHTRAP_REPORT_TOKEN")
if report_token:
    config.report = ReportConfig(enabled=True, auth_token=report_token)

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
        "service": "pitchtrap-fastapi-example",
    }


@app.post("/api/v1/orders")
async def create_order(order: OrderPayload):
    # Legitimate JSON bodies pass through untouched.
    # Returning stolen canary keys are intercepted & attributed before reaching this handler.
    return {"accepted": True, "symbol": order.symbol, "qty": order.qty}
