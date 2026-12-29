"""Core domain models and telemetry structures for PitchTrap."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Dict, List, Mapping, Optional


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


class Severity(str, Enum):
    """Risk tier assigned to an inbound probe for tiered defensive chaining."""

    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class TrapType(str, Enum):
    """Classification of how PitchTrap handles an incoming HTTP request."""

    PASSTHROUGH = "passthrough"
    ZIP_BOMB = "zip_bomb"
    DRIP = "drip"
    MAZE = "maze"
    DECOY_FILE = "decoy_file"
    CANARY_TRIP = "canary_trip"
    AI_DETERRENT = "ai_deterrent"
    BLOCKED_403 = "blocked_403"
    REPORT = "report"


@dataclass(frozen=True)
class RequestContext:
    """Framework-agnostic snapshot of an incoming HTTP request."""

    method: str
    path: str
    query_string: str = ""
    headers: Mapping[str, str] = field(default_factory=dict)
    client_ip: str = "0.0.0.0"
    body_preview: bytes = b""

    @property
    def user_agent(self) -> str:
        return self.headers.get("user-agent", "")

    @property
    def accept_encoding(self) -> str:
        return self.headers.get("accept-encoding", "")

    @property
    def host(self) -> str:
        return self.headers.get("host", "localhost")

    @property
    def normalized_path(self) -> str:
        p = self.path or "/"
        if not p.startswith("/"):
            p = "/" + p
        return p


@dataclass
class CanaryRecord:
    """A tracked honey-credential embedded in a decoy file or maze response."""

    token_id: str
    token_value: str
    kind: str
    issued_at: datetime
    source_ip: str
    user_agent: str
    harvest_path: str
    fingerprint: str
    trip_count: int = 0
    last_tripped_at: Optional[datetime] = None

    def to_dict(self) -> Dict[str, Any]:
        return {
            "token_id": self.token_id,
            "kind": self.kind,
            "token_preview": self.token_value[:10] + "..." + self.token_value[-4:]
            if len(self.token_value) > 16
            else "***",
            "issued_at": self.issued_at.isoformat(),
            "source_ip": self.source_ip,
            "user_agent": self.user_agent,
            "harvest_path": self.harvest_path,
            "fingerprint": self.fingerprint,
            "trip_count": self.trip_count,
            "last_tripped_at": self.last_tripped_at.isoformat() if self.last_tripped_at else None,
        }


@dataclass(frozen=True)
class CanaryTripEvent:
    """Emitted the instant a stolen canary credential returns to the server."""

    canary: CanaryRecord
    attacker_ip: str
    attacker_user_agent: str
    target_path: str
    matched_location: str
    tripped_at: datetime = field(default_factory=utcnow)

    @property
    def ip_changed(self) -> bool:
        return self.attacker_ip != self.canary.source_ip

    def to_dict(self) -> Dict[str, Any]:
        return {
            "token_id": self.canary.token_id,
            "kind": self.canary.kind,
            "harvested_by_ip": self.canary.source_ip,
            "harvested_at": self.canary.issued_at.isoformat(),
            "harvest_path": self.canary.harvest_path,
            "harvest_user_agent": self.canary.user_agent,
            "used_by_ip": self.attacker_ip,
            "used_by_user_agent": self.attacker_user_agent,
            "target_path": self.target_path,
            "matched_location": self.matched_location,
            "ip_changed": self.ip_changed,
            "tripped_at": self.tripped_at.isoformat(),
        }


@dataclass(frozen=True)
class TrapEvent:
    """Recorded telemetry event for every trapped request."""

    trap_type: TrapType
    client_ip: str
    path: str
    user_agent: str
    timestamp: datetime = field(default_factory=utcnow)
    maze_depth: int = 0
    virtual_bytes: int = 0
    wire_bytes: int = 0
    seconds_wasted: float = 0.0
    severity: Optional[Severity] = None
    details: Dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class TrapDecision:
    """Routing decision produced by PitchTrap's classifier."""

    trap_type: TrapType
    reason: str = ""
    severity: Optional[Severity] = None
    maze_depth: int = 0
    matched_canaries: List[tuple[CanaryRecord, str]] = field(default_factory=list)
    drip_enabled: bool = False
    bomb_format: str = "gzip"  # "gzip" | "zip"


@dataclass
class TarpitReport:
    """Aggregated operational telemetry ("Tarpit Report") for operators."""

    generated_at: datetime
    started_at: datetime
    total_trapped_requests: int
    unique_bot_ips: int
    active_tarpit_connections: int
    active_bomb_streams: int
    virtual_bytes_streamed: int
    wire_bytes_sent: int
    bot_seconds_wasted: float
    max_maze_depth: int
    canaries_issued: int
    canaries_tripped: int
    ai_agents_deflected: int
    trap_breakdown: Dict[str, int]
    top_paths: List[Dict[str, Any]]
    recent_canary_trips: List[Dict[str, Any]]

    @property
    def amplification_ratio(self) -> float:
        if self.wire_bytes_sent <= 0:
            return 0.0
        return round(self.virtual_bytes_streamed / self.wire_bytes_sent, 1)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "generated_at": self.generated_at.isoformat(),
            "started_at": self.started_at.isoformat(),
            "total_trapped_requests": self.total_trapped_requests,
            "unique_bot_ips": self.unique_bot_ips,
            "active_tarpit_connections": self.active_tarpit_connections,
            "active_bomb_streams": self.active_bomb_streams,
            "virtual_bytes_streamed": self.virtual_bytes_streamed,
            "wire_bytes_sent": self.wire_bytes_sent,
            "amplification_ratio": self.amplification_ratio,
            "bot_seconds_wasted": round(self.bot_seconds_wasted, 2),
            "max_maze_depth": self.max_maze_depth,
            "canaries_issued": self.canaries_issued,
            "canaries_tripped": self.canaries_tripped,
            "ai_agents_deflected": self.ai_agents_deflected,
            "trap_breakdown": dict(self.trap_breakdown),
            "top_paths": list(self.top_paths),
            "recent_canary_trips": list(self.recent_canary_trips),
        }
