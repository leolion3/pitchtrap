"""Runnable Flask example showcasing PitchTrap with environment-driven secrets."""

import os

from flask import Flask, jsonify, request

from pitchtrap import PitchTrap, PitchTrapConfig, ReportConfig

app = Flask(__name__)

config = PitchTrapConfig.balanced(
    secret_key=os.environ.get("PITCHTRAP_SECRET") or None,
)
config.sqlite_path = os.environ.get("PITCHTRAP_DB_PATH") or None
config.drip.max_concurrent_connections = 32  # Keep below your WSGI worker pool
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


@app.route("/")
def index():
    return jsonify(
        {
            "status": "online",
            "service": "pitchtrap-flask-example",
        }
    )


@app.route("/api/v1/orders", methods=["POST"])
def create_order():
    data = request.get_json(silent=True) or {}
    return jsonify({"accepted": True, "order": data})


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, threaded=True)
