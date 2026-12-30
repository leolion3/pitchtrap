# Flask Quickstart

PitchTrap wraps Flask's `app.wsgi_app` cleanly during initialization — supporting both direct `PitchTrap(app)` and the classic Flask application-factory pattern (`trap.init_app(app)`).

## 1. Direct Initialization

```python
import os

from flask import Flask, jsonify, request
from pitchtrap import PitchTrap, PitchTrapConfig, ReportConfig

app = Flask(__name__)

config = PitchTrapConfig.balanced(secret_key=os.environ.get("PITCHTRAP_SECRET"))
config.drip.max_concurrent_connections = 32  # Keep below your WSGI worker thread pool!
if os.environ.get("PITCHTRAP_REPORT_TOKEN"):
    config.report = ReportConfig(
        enabled=True,
        auth_token=os.environ["PITCHTRAP_REPORT_TOKEN"],
    )

trap = PitchTrap(app, config=config)


@trap.on_canary_trip
def on_stolen_key(event):
    app.logger.warning(
        "CANARY TRIPPED: %s stolen by %s (%s) -> reused by %s (%s)",
        event.canary.kind,
        event.canary.source_ip,
        event.canary.harvest_path,
        event.attacker_ip,
        event.target_path,
    )


@app.route("/")
def index():
    return jsonify({"status": "online"})


@app.route("/api/v1/orders", methods=["POST"])
def create_order():
    return jsonify({"accepted": True, "order": request.get_json(silent=True)})
```

## 2. Application Factory Pattern

```python
from flask import Flask
from pitchtrap import PitchTrap, PitchTrapConfig

trap = PitchTrap(config=PitchTrapConfig.balanced())


def create_app() -> Flask:
    app = Flask(__name__)
    trap.init_app(app)
    return app
```

!!! warning "WSGI Thread Pool Sizing for Flask"
    Unlike ASGI (`FastAPI`), synchronous WSGI servers (Gunicorn sync workers or threaded Flask) dedicate one OS thread per active slow-drip connection. Always set `config.drip.max_concurrent_connections` to **at most 25–40% of your total Gunicorn/uWSGI thread pool** (or run Gunicorn with `gevent`/`gthread` workers). Once PitchTrap's drip cap is reached, additional trapped requests automatically fall back to instant responses so real users are never delayed.
