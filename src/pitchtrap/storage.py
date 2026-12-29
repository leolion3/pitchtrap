"""Pluggable telemetry & canary attribution stores (MemoryStore & SQLiteStore)."""

from __future__ import annotations

import json
import sqlite3
import threading
from abc import ABC, abstractmethod
from collections import Counter, OrderedDict, deque
from datetime import datetime
from typing import Any, Deque, Dict, List, Optional, Set

from .models import CanaryRecord, CanaryTripEvent, TarpitReport, TrapEvent, TrapType, utcnow


class BaseStore(ABC):
    """Abstract persistence interface for PitchTrap canary records and telemetry."""

    @abstractmethod
    def save_canary(self, record: CanaryRecord) -> None:
        ...

    @abstractmethod
    def get_canary(self, token_id: str) -> Optional[CanaryRecord]:
        ...

    @abstractmethod
    def record_canary_trip(self, event: CanaryTripEvent) -> None:
        ...

    @abstractmethod
    def record_trap_event(self, event: TrapEvent) -> None:
        ...

    @abstractmethod
    def increment_ip_hits(self, client_ip: str) -> int:
        ...

    @abstractmethod
    def get_ip_hits(self, client_ip: str) -> int:
        ...

    @abstractmethod
    def flag_ip(self, client_ip: str) -> None:
        ...

    @abstractmethod
    def is_ip_flagged(self, client_ip: str) -> bool:
        ...

    @abstractmethod
    def add_stream_metrics(
        self,
        virtual_bytes: int = 0,
        wire_bytes: int = 0,
        seconds_wasted: float = 0.0,
    ) -> None:
        ...

    @abstractmethod
    def build_report(
        self,
        active_tarpits: int = 0,
        active_bombs: int = 0,
    ) -> TarpitReport:
        ...


class MemoryStore(BaseStore):
    """Thread-safe, bounded O(1)-memory store requiring zero external dependencies."""

    def __init__(self, max_canaries: int = 50_000, max_recent_trips: int = 200) -> None:
        self._lock = threading.RLock()
        self._started_at = utcnow()
        self._max_canaries = max(100, max_canaries)
        self._canaries: "OrderedDict[str, CanaryRecord]" = OrderedDict()
        self._recent_trips: Deque[Dict[str, Any]] = deque(maxlen=max_recent_trips)
        self._ip_hits: "OrderedDict[str, int]" = OrderedDict()
        self._flagged_ips: Set[str] = set()
        self._unique_ips: Set[str] = set()
        self._trap_counts: Counter[str] = Counter()
        self._path_counts: Counter[str] = Counter()
        self._total_trapped = 0
        self._virtual_bytes = 0
        self._wire_bytes = 0
        self._seconds_wasted = 0.0
        self._max_maze_depth = 0
        self._canaries_issued = 0
        self._canaries_tripped = 0
        self._ai_deflected = 0

    def save_canary(self, record: CanaryRecord) -> None:
        with self._lock:
            self._canaries[record.token_id] = record
            self._canaries.move_to_end(record.token_id)
            self._canaries_issued += 1
            while len(self._canaries) > self._max_canaries:
                self._canaries.popitem(last=False)

    def get_canary(self, token_id: str) -> Optional[CanaryRecord]:
        with self._lock:
            rec = self._canaries.get(token_id)
            if rec is not None:
                self._canaries.move_to_end(token_id)
            return rec

    def record_canary_trip(self, event: CanaryTripEvent) -> None:
        with self._lock:
            event.canary.trip_count += 1
            event.canary.last_tripped_at = event.tripped_at
            self._canaries_tripped += 1
            self._recent_trips.appendleft(event.to_dict())

    def record_trap_event(self, event: TrapEvent) -> None:
        with self._lock:
            self._total_trapped += 1
            if len(self._unique_ips) < 100_000:
                self._unique_ips.add(event.client_ip)
            self._trap_counts[event.trap_type.value] += 1
            if len(self._path_counts) < 20_000 or event.path in self._path_counts:
                self._path_counts[event.path] += 1
            if event.maze_depth > self._max_maze_depth:
                self._max_maze_depth = event.maze_depth
            self._virtual_bytes += max(0, event.virtual_bytes)
            self._wire_bytes += max(0, event.wire_bytes)
            self._seconds_wasted += max(0.0, event.seconds_wasted)
            if event.trap_type == TrapType.AI_DETERRENT:
                self._ai_deflected += 1

    def increment_ip_hits(self, client_ip: str) -> int:
        with self._lock:
            count = self._ip_hits.get(client_ip, 0) + 1
            self._ip_hits[client_ip] = count
            self._ip_hits.move_to_end(client_ip)
            while len(self._ip_hits) > 50_000:
                self._ip_hits.popitem(last=False)
            return count

    def get_ip_hits(self, client_ip: str) -> int:
        with self._lock:
            return self._ip_hits.get(client_ip, 0)

    def flag_ip(self, client_ip: str) -> None:
        with self._lock:
            if len(self._flagged_ips) < 50_000:
                self._flagged_ips.add(client_ip)

    def is_ip_flagged(self, client_ip: str) -> bool:
        with self._lock:
            return client_ip in self._flagged_ips

    def add_stream_metrics(
        self,
        virtual_bytes: int = 0,
        wire_bytes: int = 0,
        seconds_wasted: float = 0.0,
    ) -> None:
        with self._lock:
            self._virtual_bytes += max(0, virtual_bytes)
            self._wire_bytes += max(0, wire_bytes)
            self._seconds_wasted += max(0.0, seconds_wasted)

    def build_report(
        self,
        active_tarpits: int = 0,
        active_bombs: int = 0,
    ) -> TarpitReport:
        with self._lock:
            top_paths = [
                {"path": path, "hits": hits}
                for path, hits in self._path_counts.most_common(10)
            ]
            return TarpitReport(
                generated_at=utcnow(),
                started_at=self._started_at,
                total_trapped_requests=self._total_trapped,
                unique_bot_ips=len(self._unique_ips),
                active_tarpit_connections=active_tarpits,
                active_bomb_streams=active_bombs,
                virtual_bytes_streamed=self._virtual_bytes,
                wire_bytes_sent=self._wire_bytes,
                bot_seconds_wasted=self._seconds_wasted,
                max_maze_depth=self._max_maze_depth,
                canaries_issued=self._canaries_issued,
                canaries_tripped=self._canaries_tripped,
                ai_agents_deflected=self._ai_deflected,
                trap_breakdown=dict(self._trap_counts),
                top_paths=top_paths,
                recent_canary_trips=list(self._recent_trips)[:20],
            )


class SQLiteStore(BaseStore):
    """Zero-dependency persistent SQLite store (WAL mode) for canary attribution across restarts."""

    def __init__(self, db_path: str) -> None:
        self._db_path = db_path
        self._lock = threading.RLock()
        self._started_at = utcnow()
        self._conn = sqlite3.connect(db_path, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        with self._lock:
            self._conn.execute("PRAGMA journal_mode=WAL;")
            self._conn.execute("PRAGMA synchronous=NORMAL;")
            self._init_schema()

    def _init_schema(self) -> None:
        self._conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS canaries (
                token_id TEXT PRIMARY KEY,
                token_value TEXT NOT NULL,
                kind TEXT NOT NULL,
                issued_at TEXT NOT NULL,
                source_ip TEXT NOT NULL,
                user_agent TEXT NOT NULL,
                harvest_path TEXT NOT NULL,
                fingerprint TEXT NOT NULL,
                trip_count INTEGER NOT NULL DEFAULT 0,
                last_tripped_at TEXT
            );

            CREATE TABLE IF NOT EXISTS canary_trips (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                token_id TEXT NOT NULL,
                payload_json TEXT NOT NULL,
                tripped_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS trap_events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                trap_type TEXT NOT NULL,
                client_ip TEXT NOT NULL,
                path TEXT NOT NULL,
                user_agent TEXT NOT NULL,
                maze_depth INTEGER NOT NULL DEFAULT 0,
                virtual_bytes INTEGER NOT NULL DEFAULT 0,
                wire_bytes INTEGER NOT NULL DEFAULT 0,
                seconds_wasted REAL NOT NULL DEFAULT 0.0,
                timestamp TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS ip_state (
                client_ip TEXT PRIMARY KEY,
                hits INTEGER NOT NULL DEFAULT 0,
                flagged INTEGER NOT NULL DEFAULT 0
            );

            CREATE TABLE IF NOT EXISTS counters (
                key TEXT PRIMARY KEY,
                int_val INTEGER NOT NULL DEFAULT 0,
                float_val REAL NOT NULL DEFAULT 0.0
            );
            """
        )
        self._conn.commit()

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    def save_canary(self, record: CanaryRecord) -> None:
        with self._lock:
            self._conn.execute(
                """
                INSERT OR REPLACE INTO canaries
                (token_id, token_value, kind, issued_at, source_ip, user_agent,
                 harvest_path, fingerprint, trip_count, last_tripped_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    record.token_id,
                    record.token_value,
                    record.kind,
                    record.issued_at.isoformat(),
                    record.source_ip,
                    record.user_agent,
                    record.harvest_path,
                    record.fingerprint,
                    record.trip_count,
                    record.last_tripped_at.isoformat() if record.last_tripped_at else None,
                ),
            )
            self._conn.commit()

    def get_canary(self, token_id: str) -> Optional[CanaryRecord]:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM canaries WHERE token_id = ?", (token_id,)
            ).fetchone()
            if not row:
                return None
            return CanaryRecord(
                token_id=row["token_id"],
                token_value=row["token_value"],
                kind=row["kind"],
                issued_at=datetime.fromisoformat(row["issued_at"]),
                source_ip=row["source_ip"],
                user_agent=row["user_agent"],
                harvest_path=row["harvest_path"],
                fingerprint=row["fingerprint"],
                trip_count=row["trip_count"],
                last_tripped_at=datetime.fromisoformat(row["last_tripped_at"])
                if row["last_tripped_at"]
                else None,
            )

    def record_canary_trip(self, event: CanaryTripEvent) -> None:
        with self._lock:
            event.canary.trip_count += 1
            event.canary.last_tripped_at = event.tripped_at
            self._conn.execute(
                "UPDATE canaries SET trip_count = trip_count + 1, last_tripped_at = ? WHERE token_id = ?",
                (event.tripped_at.isoformat(), event.canary.token_id),
            )
            self._conn.execute(
                "INSERT INTO canary_trips (token_id, payload_json, tripped_at) VALUES (?, ?, ?)",
                (event.canary.token_id, json.dumps(event.to_dict()), event.tripped_at.isoformat()),
            )
            self._conn.commit()

    def record_trap_event(self, event: TrapEvent) -> None:
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO trap_events
                (trap_type, client_ip, path, user_agent, maze_depth,
                 virtual_bytes, wire_bytes, seconds_wasted, timestamp)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    event.trap_type.value,
                    event.client_ip,
                    event.path,
                    event.user_agent,
                    event.maze_depth,
                    event.virtual_bytes,
                    event.wire_bytes,
                    event.seconds_wasted,
                    event.timestamp.isoformat(),
                ),
            )
            self._conn.commit()

    def increment_ip_hits(self, client_ip: str) -> int:
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO ip_state (client_ip, hits, flagged) VALUES (?, 1, 0)
                ON CONFLICT(client_ip) DO UPDATE SET hits = hits + 1
                """,
                (client_ip,),
            )
            row = self._conn.execute(
                "SELECT hits FROM ip_state WHERE client_ip = ?", (client_ip,)
            ).fetchone()
            self._conn.commit()
            return int(row["hits"]) if row else 1

    def get_ip_hits(self, client_ip: str) -> int:
        with self._lock:
            row = self._conn.execute(
                "SELECT hits FROM ip_state WHERE client_ip = ?", (client_ip,)
            ).fetchone()
            return int(row["hits"]) if row else 0

    def flag_ip(self, client_ip: str) -> None:
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO ip_state (client_ip, hits, flagged) VALUES (?, 0, 1)
                ON CONFLICT(client_ip) DO UPDATE SET flagged = 1
                """,
                (client_ip,),
            )
            self._conn.commit()

    def is_ip_flagged(self, client_ip: str) -> bool:
        with self._lock:
            row = self._conn.execute(
                "SELECT flagged FROM ip_state WHERE client_ip = ?", (client_ip,)
            ).fetchone()
            return bool(row and row["flagged"])

    def add_stream_metrics(
        self,
        virtual_bytes: int = 0,
        wire_bytes: int = 0,
        seconds_wasted: float = 0.0,
    ) -> None:
        with self._lock:
            for key, iv, fv in (
                ("virtual_bytes", max(0, virtual_bytes), 0.0),
                ("wire_bytes", max(0, wire_bytes), 0.0),
                ("seconds_wasted", 0, max(0.0, seconds_wasted)),
            ):
                self._conn.execute(
                    """
                    INSERT INTO counters (key, int_val, float_val) VALUES (?, ?, ?)
                    ON CONFLICT(key) DO UPDATE SET int_val = int_val + ?, float_val = float_val + ?
                    """,
                    (key, iv, fv, iv, fv),
                )
            self._conn.commit()

    def build_report(
        self,
        active_tarpits: int = 0,
        active_bombs: int = 0,
    ) -> TarpitReport:
        with self._lock:
            agg = self._conn.execute(
                """
                SELECT
                    COUNT(*) AS total,
                    COUNT(DISTINCT client_ip) AS unique_ips,
                    COALESCE(SUM(virtual_bytes), 0) AS vbytes,
                    COALESCE(SUM(wire_bytes), 0) AS wbytes,
                    COALESCE(SUM(seconds_wasted), 0.0) AS swasted,
                    COALESCE(MAX(maze_depth), 0) AS max_depth,
                    SUM(CASE WHEN trap_type = ? THEN 1 ELSE 0 END) AS ai_deflected
                FROM trap_events
                """,
                (TrapType.AI_DETERRENT.value,),
            ).fetchone()

            ctrs = {
                row["key"]: (int(row["int_val"]), float(row["float_val"]))
                for row in self._conn.execute("SELECT key, int_val, float_val FROM counters")
            }

            breakdown = {
                row["trap_type"]: int(row["cnt"])
                for row in self._conn.execute(
                    "SELECT trap_type, COUNT(*) AS cnt FROM trap_events GROUP BY trap_type"
                )
            }
            top_paths = [
                {"path": row["path"], "hits": int(row["cnt"])}
                for row in self._conn.execute(
                    "SELECT path, COUNT(*) AS cnt FROM trap_events GROUP BY path ORDER BY cnt DESC LIMIT 10"
                )
            ]
            canaries_issued = int(
                self._conn.execute("SELECT COUNT(*) FROM canaries").fetchone()[0]
            )
            canaries_tripped = int(
                self._conn.execute("SELECT COUNT(*) FROM canary_trips").fetchone()[0]
            )
            recent_trips = [
                json.loads(row["payload_json"])
                for row in self._conn.execute(
                    "SELECT payload_json FROM canary_trips ORDER BY id DESC LIMIT 20"
                )
            ]

            return TarpitReport(
                generated_at=utcnow(),
                started_at=self._started_at,
                total_trapped_requests=int(agg["total"] or 0),
                unique_bot_ips=int(agg["unique_ips"] or 0),
                active_tarpit_connections=active_tarpits,
                active_bomb_streams=active_bombs,
                virtual_bytes_streamed=int(agg["vbytes"] or 0) + ctrs.get("virtual_bytes", (0, 0.0))[0],
                wire_bytes_sent=int(agg["wbytes"] or 0) + ctrs.get("wire_bytes", (0, 0.0))[0],
                bot_seconds_wasted=float(agg["swasted"] or 0.0) + ctrs.get("seconds_wasted", (0, 0.0))[1],
                max_maze_depth=int(agg["max_depth"] or 0),
                canaries_issued=canaries_issued,
                canaries_tripped=canaries_tripped,
                ai_agents_deflected=int(agg["ai_deflected"] or 0),
                trap_breakdown=breakdown,
                top_paths=top_paths,
                recent_canary_trips=recent_trips,
            )
