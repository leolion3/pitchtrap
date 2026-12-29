"""Unified one-line PitchTrap entry point for FastAPI, Starlette, and Flask."""

from __future__ import annotations

from typing import Any, Callable, Optional

from .config import PitchTrapConfig
from .engine import PitchTrapEngine
from .integrations.asgi import PitchTrapASGIMiddleware
from .integrations.wsgi import PitchTrapWSGIMiddleware
from .models import CanaryTripEvent, TarpitReport, TrapEvent
from .storage import BaseStore


def _is_asgi_app(app: Any) -> bool:
    """Detects FastAPI / Starlette / ASGI apps reliably without requiring them installed."""
    if hasattr(app, "add_middleware") and hasattr(app, "middleware_stack"):
        return True
    cls_mod = f"{type(app).__module__}.{type(app).__name__}".lower()
    if any(name in cls_mod for name in ("fastapi", "starlette", "litestar", "quart")):
        return True
    return False


def _is_flask_app(app: Any) -> bool:
    """Detects Flask (or Flask-like WSGI apps with wsgi_app attribute)."""
    if hasattr(app, "wsgi_app") and hasattr(app, "extensions"):
        return True
    cls_mod = f"{type(app).__module__}.{type(app).__name__}".lower()
    return "flask" in cls_mod


class PitchTrap:
    """One-line defensive tarpit & active deception framework for FastAPI and Flask.

    Usage (FastAPI):
        app = FastAPI()
        trap = PitchTrap(app)

    Usage (Flask):
        app = Flask(__name__)
        trap = PitchTrap(app)

    Usage (Flask app factory):
        trap = PitchTrap()
        trap.init_app(app)
    """

    def __init__(
        self,
        app: Optional[Any] = None,
        config: Optional[PitchTrapConfig] = None,
        store: Optional[BaseStore] = None,
    ) -> None:
        self.engine = PitchTrapEngine(config=config, store=store)
        self.config = self.engine.config
        self.store = self.engine.store
        if app is not None:
            self.init_app(app)

    def init_app(self, app: Any) -> Any:
        """Attaches PitchTrap to a FastAPI/Starlette (ASGI) or Flask (WSGI) application."""
        if _is_asgi_app(app):
            app.add_middleware(PitchTrapASGIMiddleware, engine=self.engine)
            if hasattr(app, "state"):
                setattr(app.state, "pitchtrap", self)
            return app

        if _is_flask_app(app):
            app.wsgi_app = PitchTrapWSGIMiddleware(app.wsgi_app, engine=self.engine)
            if isinstance(getattr(app, "extensions", None), dict):
                app.extensions["pitchtrap"] = self
            return app

        # Fallback: check for generic WSGI app wrapper attribute
        if hasattr(app, "wsgi_app"):
            app.wsgi_app = PitchTrapWSGIMiddleware(app.wsgi_app, engine=self.engine)
            return app

        raise TypeError(
            f"Unsupported app type {type(app).__name__!r}. "
            "Pass a FastAPI/Starlette or Flask app to PitchTrap(app), or wrap raw ASGI/WSGI "
            "callables directly with PitchTrapASGIMiddleware / PitchTrapWSGIMiddleware."
        )

    def on_canary_trip(
        self, fn: Callable[[CanaryTripEvent], None]
    ) -> Callable[[CanaryTripEvent], None]:
        """Decorator to register a callback fired immediately when a stolen canary key returns."""
        self.config.on_canary_trip.append(fn)
        return fn

    def on_trap_event(
        self, fn: Callable[[TrapEvent], None]
    ) -> Callable[[TrapEvent], None]:
        """Decorator to register a callback fired on every trap engagement."""
        self.config.on_trap_event.append(fn)
        return fn

    def report(self) -> TarpitReport:
        """Returns the current structured TarpitReport."""
        return self.engine.report()

    def format_report(self) -> str:
        """Returns a formatted Markdown Tarpit Report ready for logs, Slack, or CLI."""
        return self.engine.format_report()
