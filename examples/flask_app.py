"""Runnable Flask demo showcasing all 5 PitchTrap defenses."""

from flask import Flask, jsonify, request

from pitchtrap import PitchTrap, PitchTrapConfig, ReportConfig

app = Flask(__name__)

config = PitchTrapConfig.balanced()
config.report = ReportConfig(enabled=True, auth_token="demo-secret-token")
config.ai_deterrent.serve_robots_txt = True

trap = PitchTrap(app, config=config)


@trap.on_canary_trip
def alert_security(event) -> None:
    print(
        f"[CANARY TRIP] kind={event.canary.kind} "
        f"harvested_by={event.canary.source_ip} ({event.canary.harvest_path}) -> "
        f"reused_by={event.attacker_ip} ({event.target_path})"
    )


@app.route("/")
def index():
    return jsonify(
        {
            "status": "online",
            "service": "trading-platform-flask",
            "hint": "Try probing /.env, /_trap/, /backup.sql.gz, or /llms.txt",
        }
    )


@app.route("/api/v1/orders", methods=["POST"])
def create_order():
    data = request.get_json(silent=True) or {}
    return jsonify({"accepted": True, "order": data})


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, threaded=True)
