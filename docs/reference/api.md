# API Reference

## Entry Point

### `PitchTrap(app=None, config=None, store=None)`

Unified entry point that automatically detects **FastAPI / Starlette** (ASGI) and **Flask** (WSGI) applications.

| Method | Signature | Description |
|---|---|---|
| `init_app` | `init_app(app) -> app` | Injects PitchTrap middleware into an ASGI or WSGI application. |
| `on_canary_trip` | `@trap.on_canary_trip` | Registers a callback `(event: CanaryTripEvent) -> None` fired when a stolen canary returns. |
| `on_trap_event` | `@trap.on_trap_event` | Registers a callback `(event: TrapEvent) -> None` fired on every trapped request. |
| `report` | `report() -> TarpitReport` | Returns a structured `TarpitReport` snapshot. |
| `format_report` | `format_report() -> str` | Returns a formatted Markdown Tarpit Report string. |

---

## Middlewares

- **`PitchTrapASGIMiddleware(app, config=None, engine=None)`** — Pure ASGI 3.0 middleware for FastAPI, Starlette, Litestar, and Quart. Supports non-blocking async streaming and transparent `POST`/`PUT`/`PATCH` body replay.
- **`PitchTrapWSGIMiddleware(app, config=None, engine=None)`** — Thread-safe WSGI middleware for Flask, Django, Gunicorn, and uWSGI. Supports synchronous streaming and transparent `wsgi.input` body replay.

---

## Configuration Dataclasses

- **`PitchTrapConfig`** — Top-level config with presets: `.balanced()`, `.petabyte()`, `.passive_canary()`.
- **`ZipBombConfig`** — Controls Trap 1 (`max_uncompressed_bytes`, `max_concurrent_streams`, `chunk_delay_ms`, `trigger_paths`, `escalate_flagged_bots`).
- **`DripConfig`** — Controls Trap 2 (`chunk_size`, `base_delay_ms`, `backoff_factor`, `max_delay_ms`, `max_duration_seconds`, `max_concurrent_connections`).
- **`MazeConfig`** — Controls Trap 3 (`prefixes`, `decoy_paths`, `min_folders_per_page`, `max_folders_per_page`, `include_bomb_links`, `embed_ai_deterrent`, `decoy_brand_name`).
- **`CanaryConfig`** — Controls Trap 4 (`key_prefix`, `aws_prefix`, `max_body_inspect_bytes`, `trip_response_mode`, `auto_escalate_ip`, `max_records`).
- **`AIDeterrentConfig`** — Controls Trap 5 (`serve_llms_txt`, `serve_robots_txt`, `agent_user_agents`, `intercept_ai_agents_globally`, `profile`, `custom_directive`).
- **`AllowlistConfig`** — Optional strict route & HTTP method allowlist (`enabled`, `allowed_routes`, `unmatched_action` = `"block_403" | "maze" | "drip"`, `forbidden_status`, `forbidden_body`, `forbidden_content_type`). Specific PitchTrap lures (canaries, `/.env`, bombs, `/llms.txt`) still take precedence before the catch-all triggers.
- **`EscalationConfig` & `EscalationRule`** — Declarative severity-tiered chaining (`LOW`, `MEDIUM`, `HIGH`, `CRITICAL`) mapping probe patterns to passive defensive actions (`block_403`, `maze`, `maze_drip`, `decoy_canary`, `ai_deterrent`) with automatic repeat-IP step-up into slow-drip throttling. Enable quickly with `PitchTrapConfig.tiered()`.
- **`ReportConfig`** — Controls the optional HTTP report endpoint (`enabled`, `path`, `auth_token`).

---

## Stores

- **`MemoryStore(max_canaries=50_000, max_recent_trips=200)`** — Thread-safe bounded in-memory store (default).
- **`SQLiteStore(db_path: str)`** — Zero-dependency WAL-mode SQLite store for persistent canary attribution and telemetry across restarts.
- **`BaseStore`** — Abstract base class for implementing custom backends (e.g., Redis, PostgreSQL).

---

## Event & Report Models

- **`CanaryRecord`** — Issued honey-credential (`token_id`, `token_value`, `kind`, `issued_at`, `source_ip`, `user_agent`, `harvest_path`, `fingerprint`, `trip_count`).
- **`CanaryTripEvent`** — Attribution alert (`canary`, `attacker_ip`, `attacker_user_agent`, `target_path`, `matched_location`, `tripped_at`, `ip_changed`).
- **`TrapEvent`** — Per-request trap telemetry record.
- **`TarpitReport`** — Aggregated metrics (`total_trapped_requests`, `unique_bot_ips`, `virtual_bytes_streamed`, `wire_bytes_sent`, `amplification_ratio`, `bot_seconds_wasted`, `max_maze_depth`, `canaries_issued`, `canaries_tripped`, `ai_agents_deflected`, `top_paths`, `recent_canary_trips`).
