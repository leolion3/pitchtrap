"""PitchTrap — Active HTTP Deception & Defensive Bot-Tarpit Framework for FastAPI & Flask."""

from .config import (
    AIDeterrentConfig,
    AllowlistConfig,
    CanaryConfig,
    DripConfig,
    GIGABYTE,
    MazeConfig,
    PETABYTE,
    PitchTrapConfig,
    ReportConfig,
    TERABYTE,
    ZipBombConfig,
)
from .core import PitchTrap
from .engine import PitchTrapEngine
from .integrations.asgi import PitchTrapASGIMiddleware
from .integrations.wsgi import PitchTrapWSGIMiddleware
from .models import (
    CanaryRecord,
    CanaryTripEvent,
    RequestContext,
    TarpitReport,
    TrapDecision,
    TrapEvent,
    TrapType,
)
from .reporting import format_bytes, format_duration, format_markdown_report
from .storage import BaseStore, MemoryStore, SQLiteStore

__version__ = "0.1.0"

__all__ = [
    "__version__",
    "PitchTrap",
    "PitchTrapConfig",
    "PitchTrapEngine",
    "PitchTrapASGIMiddleware",
    "PitchTrapWSGIMiddleware",
    "ZipBombConfig",
    "DripConfig",
    "MazeConfig",
    "CanaryConfig",
    "AIDeterrentConfig",
    "AllowlistConfig",
    "ReportConfig",
    "GIGABYTE",
    "TERABYTE",
    "PETABYTE",
    "BaseStore",
    "MemoryStore",
    "SQLiteStore",
    "RequestContext",
    "CanaryRecord",
    "CanaryTripEvent",
    "TrapEvent",
    "TrapDecision",
    "TrapType",
    "TarpitReport",
    "format_bytes",
    "format_duration",
    "format_markdown_report",
]
