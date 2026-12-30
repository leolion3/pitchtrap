"""Live graphical interactive showcase & real-world honeypot for demo.pitchtrap.com.

Serves:
  - GET /                : Interactive graphical PitchTrap Live Sandbox & Real-Time Telemetry Dashboard
                           (supports ?embed=1 for compact iframe embedding inside pitchtrap.com MkDocs)
  - GET /api/live-stats  : Public JSON telemetry snapshot (IPs masked to /24 for privacy)
  - GET /api/demo/bomb   : Safe 4 MiB live gzip-bomb ratio demonstration for browser visitors
  - POST /api/v1/orders  : Legitimate API endpoint where replaying a stolen canary key trips Trap 4
  - All real PitchTrap traps (/.env, /.git/config, /_trap/*, /wp-admin/*, /backup.sql.gz, /llms.txt)
"""

from __future__ import annotations

import gzip
import os
import time
from pathlib import Path
from typing import Any, Dict, List

from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import HTMLResponse, JSONResponse
from pydantic import BaseModel

from pitchtrap import (
    GIGABYTE,
    PitchTrap,
    PitchTrapConfig,
    ReportConfig,
    format_bytes,
    format_duration,
)

app = FastAPI(title="PitchTrap Live Demo", docs_url=None, redoc_url=None)

app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        "https://pitchtrap.com",
        "https://www.pitchtrap.com",
        "https://demo.pitchtrap.com",
        "http://127.0.0.1:8000",
        "http://localhost:8000",
    ],
    allow_credentials=False,
    allow_methods=["GET", "POST", "OPTIONS"],
    allow_headers=["*"],
)

# Configure PitchTrap for safe public production showcase + live bot harvesting
DATA_DIR = Path(os.environ.get("PITCHTRAP_DATA_DIR", "/app/data"))
DATA_DIR.mkdir(parents=True, exist_ok=True)

cfg = PitchTrapConfig.balanced(
    secret_key=os.environ.get("PITCHTRAP_SECRET") or None,
)
cfg.sqlite_path = str(DATA_DIR / "pitchtrap_demo.db")
cfg.bypass_paths = ("/health", "/api/live-stats", "/api/demo/bomb")

# Safe public caps so bots get genuinely tarpitted while VPS bandwidth stays protected
cfg.zip_bomb.max_uncompressed_bytes = int(os.environ.get("PITCHTRAP_DEMO_BOMB_MB", "64")) * 1024 * 1024
cfg.zip_bomb.max_concurrent_streams = 8
cfg.zip_bomb.chunk_delay_ms = 10.0

cfg.drip.base_delay_ms = 45.0
cfg.drip.max_delay_ms = 450.0
cfg.drip.max_duration_seconds = 12.0
cfg.drip.max_concurrent_connections = 64

cfg.ai_deterrent.serve_robots_txt = True
cfg.maze.decoy_brand_name = "PitchTrap Live Honeypot"

report_token = os.environ.get("PITCHTRAP_REPORT_TOKEN")
if report_token:
    cfg.report = ReportConfig(enabled=True, auth_token=report_token)


@app.middleware("http")
async def allow_mkdocs_embedding(request: Request, call_next):
    response = await call_next(request)
    response.headers["Content-Security-Policy"] = (
        "frame-ancestors 'self' https://pitchtrap.com https://www.pitchtrap.com "
        "http://127.0.0.1:8000 http://localhost:8000;"
    )
    return response


# Register PitchTrap LAST so it runs outermost (LIFO) before any inner middleware
trap = PitchTrap(app, config=cfg)


def _mask_ip(ip: str) -> str:
    if not ip:
        return "unknown"
    if "." in ip:
        parts = ip.split(".")
        if len(parts) == 4:
            return f"{parts[0]}.{parts[1]}.{parts[2]}.***"
    if ":" in ip:
        parts = ip.split(":")
        return ":".join(parts[:3]) + ":****"
    return "***"


class DemoOrder(BaseModel):
    symbol: str = "BTC-EUR"
    qty: float = 1.0


@app.get("/health")
async def health():
    return {"status": "ok", "service": "pitchtrap-demo"}


@app.get("/api/live-stats")
async def live_stats():
    rep = trap.report()
    d = rep.to_dict()
    sanitized_trips: List[Dict[str, Any]] = []
    for trip in d["recent_canary_trips"][:8]:
        sanitized_trips.append(
            {
                "token_id": trip["token_id"][:10],
                "kind": trip["kind"],
                "harvested_by": _mask_ip(trip["harvested_by_ip"]),
                "harvest_path": trip["harvest_path"],
                "used_by": _mask_ip(trip["used_by_ip"]),
                "target_path": trip["target_path"],
                "ip_changed": trip["ip_changed"],
                "tripped_at": trip["tripped_at"],
            }
        )
    return JSONResponse(
        {
            "total_trapped_requests": rep.total_trapped_requests,
            "unique_bot_ips": rep.unique_bot_ips,
            "active_tarpit_connections": rep.active_tarpit_connections,
            "active_bomb_streams": rep.active_bomb_streams,
            "virtual_bytes_human": format_bytes(rep.virtual_bytes_streamed),
            "wire_bytes_human": format_bytes(rep.wire_bytes_sent),
            "amplification_ratio": rep.amplification_ratio,
            "bot_time_wasted_human": format_duration(rep.bot_seconds_wasted),
            "max_maze_depth": rep.max_maze_depth,
            "canaries_issued": rep.canaries_issued,
            "canaries_tripped": rep.canaries_tripped,
            "ai_agents_deflected": rep.ai_agents_deflected,
            "trap_breakdown": rep.trap_breakdown,
            "top_paths": rep.top_paths[:6],
            "recent_canary_trips": sanitized_trips,
        }
    )


@app.get("/api/demo/bomb")
async def safe_browser_bomb_demo():
    """Browser-safe 4 MiB decompression bomb benchmark (never freezes visitor's browser tab)."""
    t0 = time.monotonic()
    chunks = list(trap.engine.zip_bomb.stream_gzip_sync(max_uncompressed_bytes=4 * 1024 * 1024))
    wire = b"".join(chunks)
    uncompressed_len = len(gzip.decompress(wire))
    elapsed_ms = round((time.monotonic() - t0) * 1000, 2)
    trap.store.add_stream_metrics(
        virtual_bytes=uncompressed_len,
        wire_bytes=len(wire),
        seconds_wasted=elapsed_ms / 1000.0,
    )
    return {
        "format": "RFC-1952 gzip stream (O(1) RAM)",
        "wire_bytes": len(wire),
        "wire_human": format_bytes(len(wire)),
        "uncompressed_bytes": uncompressed_len,
        "uncompressed_human": format_bytes(uncompressed_len),
        "amplification_ratio": round(uncompressed_len / max(1, len(wire)), 1),
        "server_ram_used": "< 64 KB (constant O(1))",
        "elapsed_ms": elapsed_ms,
        "note": "Real bots hitting /backup.sql.gz or /export.zip receive the continuous stream up to the configured GB/TB/PB ceiling.",
    }


@app.post("/api/v1/orders")
async def create_order(order: DemoOrder):
    return {
        "accepted": True,
        "symbol": order.symbol,
        "qty": order.qty,
        "note": "Legitimate request passed through untouched. Send a harvested canary key in Authorization or JSON body to trip Trap 4.",
    }


@app.get("/", response_class=HTMLResponse)
async def dashboard(request: Request):
    embed = request.query_params.get("embed") == "1"
    return HTMLResponse(_render_dashboard_html(embed=embed))


def _render_dashboard_html(embed: bool = False) -> str:
    header_block = (
        ""
        if embed
        else """
    <header class="hdr">
      <div class="brand">
        <span class="dot"></span>
        <strong>PITCH<span>TRAP</span></strong>
        <span class="sub">LIVE INTERACTIVE SANDBOX &amp; TELEMETRY</span>
      </div>
      <div class="hdr-links">
        <a href="https://pitchtrap.com" target="_blank" rel="noopener">Docs</a>
        <a href="https://github.com/leolion3/pitchtrap" target="_blank" rel="noopener">GitHub</a>
        <a href="https://pypi.org/project/pitchtrap/" target="_blank" rel="noopener">PyPI</a>
      </div>
    </header>
    """
    )

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>PitchTrap — Live Interactive Sandbox &amp; Tarpit Telemetry</title>
  <link rel="preconnect" href="https://fonts.googleapis.com" />
  <link rel="preconnect" href="https://fonts.gstatic.com" crossorigin />
  <link href="https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700&family=JetBrains+Mono:wght@400;500;600&display=swap" rel="stylesheet" />
  <style>
    :root {{
      --bg: #0d1117;
      --surface: #161b22;
      --border: #2b3441;
      --text: #e6edf3;
      --muted: #8b949e;
      --amber: #f59e0b;
      --red: #ef4444;
      --green: #10b981;
    }}
    * {{ box-sizing: border-box; margin: 0; padding: 0; }}
    body {{
      font-family: "Inter", -apple-system, BlinkMacSystemFont, sans-serif;
      background: var(--bg);
      color: var(--text);
      padding: {"14px" if embed else "24px"};
      line-height: 1.5;
    }}
    .wrap {{ max-width: 1120px; margin: 0 auto; }}
    .hdr {{
      display: flex; justify-content: space-between; align-items: center;
      flex-wrap: wrap; gap: 12px;
      border-bottom: 1px solid var(--border); padding-bottom: 16px; margin-bottom: 20px;
    }}
    .brand {{ display: flex; align-items: center; gap: 10px; font-size: 16px; letter-spacing: 0.04em; }}
    .brand strong span {{ color: var(--amber); }}
    .dot {{ width: 9px; height: 9px; border-radius: 50%; background: var(--green); display: inline-block; }}
    .sub {{ font-family: "JetBrains Mono", monospace; font-size: 11px; color: var(--muted); }}
    .hdr-links {{ display: flex; gap: 16px; font-size: 13px; }}
    .hdr-links a {{ color: var(--amber); text-decoration: none; font-weight: 500; }}
    .hdr-links a:hover {{ text-decoration: underline; }}

    .kpis {{
      display: grid; grid-template-columns: repeat(auto-fit, minmax(160px, 1fr));
      gap: 12px; margin-bottom: 18px;
    }}
    .kpi {{
      background: var(--surface); border: 1px solid var(--border); border-radius: 8px;
      padding: 14px 16px;
    }}
    .kpi-lbl {{ font-size: 11px; text-transform: uppercase; letter-spacing: 0.06em; color: var(--muted); font-family: "JetBrains Mono", monospace; }}
    .kpi-val {{ font-size: 22px; font-weight: 700; margin-top: 4px; color: var(--text); font-family: "JetBrains Mono", monospace; }}
    .kpi-val.amber {{ color: var(--amber); }}
    .kpi-val.red {{ color: var(--red); }}
    .kpi-sub {{ font-size: 11px; color: var(--muted); margin-top: 2px; }}

    .grid-2 {{
      display: grid; grid-template-columns: 1.15fr 0.85fr; gap: 16px;
    }}
    @media (max-width: 860px) {{ .grid-2 {{ grid-template-columns: 1fr; }} }}

    .panel {{
      background: var(--surface); border: 1px solid var(--border); border-radius: 8px;
      padding: 16px;
    }}
    .panel h2 {{
      font-size: 13px; text-transform: uppercase; letter-spacing: 0.06em;
      color: var(--muted); margin-bottom: 12px; font-family: "JetBrains Mono", monospace;
      display: flex; justify-content: space-between; align-items: center;
    }}
    .btns {{
      display: grid; grid-template-columns: repeat(auto-fit, minmax(185px, 1fr));
      gap: 8px; margin-bottom: 12px;
    }}
    button {{
      font-family: "Inter", sans-serif; font-size: 13px; font-weight: 600;
      padding: 10px 12px; border-radius: 6px; cursor: pointer;
      border: 1px solid var(--border); background: #0d1117; color: var(--text);
      text-align: left; transition: border-color 0.15s, background 0.15s;
    }}
    button:hover {{ border-color: var(--amber); background: #1c2330; }}
    button.danger {{ border-color: rgba(239, 68, 68, 0.55); }}
    button.danger:hover {{ border-color: var(--red); }}
    button small {{ display: block; font-weight: 400; font-size: 11px; color: var(--muted); margin-top: 2px; font-family: "JetBrains Mono", monospace; }}

    .console {{
      background: #090d12; border: 1px solid var(--border); border-radius: 6px;
      padding: 12px; font-family: "JetBrains Mono", monospace; font-size: 12px;
      color: #c9d1d9; min-height: 210px; max-height: 290px; overflow: auto;
      white-space: pre-wrap; word-break: break-word;
    }}
    .console-meta {{
      font-family: "JetBrains Mono", monospace; font-size: 11px; color: var(--amber);
      margin-bottom: 6px; display: flex; justify-content: space-between;
    }}

    .bars {{ display: flex; flex-direction: column; gap: 10px; margin-bottom: 16px; }}
    .bar-row {{ font-size: 12px; }}
    .bar-top {{ display: flex; justify-content: space-between; font-family: "JetBrains Mono", monospace; margin-bottom: 4px; }}
    .bar-track {{ height: 7px; background: #0d1117; border-radius: 4px; overflow: hidden; }}
    .bar-fill {{ height: 100%; background: var(--amber); border-radius: 4px; transition: width 0.3s ease; }}
    .bar-fill.red {{ background: var(--red); }}

    table {{ width: 100%; border-collapse: collapse; font-size: 12px; font-family: "JetBrains Mono", monospace; }}
    th, td {{ text-align: left; padding: 6px 8px; border-bottom: 1px solid var(--border); }}
    th {{ color: var(--muted); font-size: 11px; font-weight: 600; }}
    .empty {{ color: var(--muted); font-size: 12px; padding: 8px 0; }}
  </style>
</head>
<body>
  <div class="wrap">
    {header_block}

    <div class="kpis">
      <div class="kpi">
        <div class="kpi-lbl">Trapped Requests</div>
        <div class="kpi-val" id="k-total">—</div>
        <div class="kpi-sub"><span id="k-ips">0</span> unique IPs</div>
      </div>
      <div class="kpi">
        <div class="kpi-lbl">Virtual Streamed</div>
        <div class="kpi-val amber" id="k-vbytes">—</div>
        <div class="kpi-sub">Wire: <span id="k-wbytes">0 B</span> (<span id="k-ratio">0</span>&times;)</div>
      </div>
      <div class="kpi">
        <div class="kpi-lbl">Canaries Tripped</div>
        <div class="kpi-val red" id="k-tripped">—</div>
        <div class="kpi-sub"><span id="k-issued">0</span> issued</div>
      </div>
      <div class="kpi">
        <div class="kpi-lbl">Bot Time Wasted</div>
        <div class="kpi-val" id="k-time">—</div>
        <div class="kpi-sub">Max maze depth: <span id="k-depth">0</span></div>
      </div>
      <div class="kpi">
        <div class="kpi-lbl">AI Agents Halted</div>
        <div class="kpi-val" id="k-ai">—</div>
        <div class="kpi-sub">Active drips: <span id="k-active">0</span></div>
      </div>
    </div>

    <div class="grid-2">
      <div class="panel">
        <h2>
          <span>Interactive Trap Console</span>
          <span id="status-pill" style="color:#10b981;">READY</span>
        </h2>
        <div class="btns">
          <button onclick="probeEnv()">
            1. Scrape Decoy .env
            <small>GET /.env (issues live canaries)</small>
          </button>
          <button class="danger" onclick="replayCanary()">
            2. Replay Stolen Key
            <small>POST /api/v1/orders (trips Trap 4)</small>
          </button>
          <button onclick="probeMaze()">
            3. Enter Infinite Maze
            <small>GET /_trap/vault-2026/ (slow drip)</small>
          </button>
          <button onclick="probeBomb()">
            4. Test Gzip Bomb Ratio
            <small>GET /api/demo/bomb (safe 4 MiB)</small>
          </button>
          <button onclick="probeAI()">
            5. Read AI Directive
            <small>GET /llms.txt (Trap 5)</small>
          </button>
          <button onclick="probeLegit()">
            6. Legitimate API Call
            <small>POST /api/v1/orders (passthrough)</small>
          </button>
        </div>
        <div class="console-meta">
          <span id="out-req">Click any trap above to run a live HTTP probe against this server</span>
          <span id="out-ms"></span>
        </div>
        <div class="console" id="out-body">Waiting for probe...</div>
      </div>

      <div class="panel">
        <h2>
          <span>Live Trap Breakdown</span>
          <span style="font-weight:400;">auto-refresh 5s</span>
        </h2>
        <div class="bars" id="trap-bars"><div class="empty">Loading telemetry...</div></div>

        <h2 style="margin-top:16px;"><span>Recent Canary Trips (Anonymized)</span></h2>
        <div id="canary-table"><div class="empty">No canary keys tripped yet. Try buttons 1 &rarr; 2.</div></div>
      </div>
    </div>
  </div>

  <script>
    let lastHarvestedKey = "";

    function setConsole(reqLabel, bodyText, elapsedMs, statusText) {{
      document.getElementById("out-req").textContent = reqLabel;
      document.getElementById("out-body").textContent = bodyText;
      document.getElementById("out-ms").textContent = elapsedMs ? elapsedMs + " ms" : "";
      document.getElementById("status-pill").textContent = statusText || "OK";
    }}

    async function probeEnv() {{
      setConsole("GET /.env", "Streaming decoy .env via Drip Tarpit...", "", "STREAMING");
      const t0 = performance.now();
      const res = await fetch("/.env");
      const txt = await res.text();
      const ms = Math.round(performance.now() - t0);
      const m = txt.match(/INTERNAL_API_KEY=(pt_live_[0-9a-f_]+)/);
      if (m) lastHarvestedKey = m[1];
      setConsole("GET /.env -> HTTP " + res.status + (lastHarvestedKey ? " (Canary captured!)" : ""), txt, ms, "HTTP " + res.status);
      refreshStats();
    }}

    async function replayCanary() {{
      if (!lastHarvestedKey) {{
        setConsole("POST /api/v1/orders", "Click '1. Scrape Decoy .env' first so you have a freshly issued live canary key to replay!", "", "NEED KEY");
        return;
      }}
      setConsole("POST /api/v1/orders (with stolen key)", "Sending stolen canary key in Authorization header...", "", "TESTING");
      const t0 = performance.now();
      const res = await fetch("/api/v1/orders", {{
        method: "POST",
        headers: {{
          "Content-Type": "application/json",
          "Authorization": "Bearer " + lastHarvestedKey
        }},
        body: JSON.stringify({{ symbol: "BTC-EUR", qty: 5 }})
      }});
      const txt = await res.text();
      const ms = Math.round(performance.now() - t0);
      setConsole("POST /api/v1/orders -> HTTP " + res.status + " (CANARY TRIPPED!)", "Sent stolen key: " + lastHarvestedKey + "\\n\\nServer response:\\n" + txt, ms, "CANARY TRIPPED");
      refreshStats();
    }}

    async function probeMaze() {{
      const depthPath = "/_trap/treasury-2026/k8s-secrets-prod/";
      setConsole("GET " + depthPath, "Dripping deterministic maze page byte-by-byte...", "", "DRIPPING");
      const t0 = performance.now();
      const res = await fetch(depthPath);
      const txt = await res.text();
      const ms = Math.round(performance.now() - t0);
      setConsole("GET " + depthPath + " -> HTTP " + res.status, txt.slice(0, 1800) + (txt.length > 1800 ? "\\n... [truncated]" : ""), ms, "MAZE + DRIP");
      refreshStats();
    }}

    async function probeBomb() {{
      setConsole("GET /api/demo/bomb", "Measuring live O(1)-RAM RFC-1952 gzip expansion...", "", "BENCHMARK");
      const t0 = performance.now();
      const res = await fetch("/api/demo/bomb");
      const data = await res.json();
      const ms = Math.round(performance.now() - t0);
      setConsole("GET /api/demo/bomb -> HTTP " + res.status, JSON.stringify(data, null, 2), ms, data.amplification_ratio + "x RATIO");
      refreshStats();
    }}

    async function probeAI() {{
      const t0 = performance.now();
      const res = await fetch("/llms.txt");
      const txt = await res.text();
      const ms = Math.round(performance.now() - t0);
      setConsole("GET /llms.txt -> HTTP " + res.status, txt, ms, "AI HALT");
      refreshStats();
    }}

    async function probeLegit() {{
      const t0 = performance.now();
      const res = await fetch("/api/v1/orders", {{
        method: "POST",
        headers: {{ "Content-Type": "application/json" }},
        body: JSON.stringify({{ symbol: "ETH-EUR", qty: 2.5 }})
      }});
      const data = await res.json();
      const ms = Math.round(performance.now() - t0);
      setConsole("POST /api/v1/orders (clean) -> HTTP " + res.status, JSON.stringify(data, null, 2), ms, "PASSTHROUGH");
    }}

    async function refreshStats() {{
      try {{
        const res = await fetch("/api/live-stats");
        const s = await res.json();
        document.getElementById("k-total").textContent = s.total_trapped_requests;
        document.getElementById("k-ips").textContent = s.unique_bot_ips;
        document.getElementById("k-vbytes").textContent = s.virtual_bytes_human;
        document.getElementById("k-wbytes").textContent = s.wire_bytes_human;
        document.getElementById("k-ratio").textContent = s.amplification_ratio;
        document.getElementById("k-tripped").textContent = s.canaries_tripped;
        document.getElementById("k-issued").textContent = s.canaries_issued;
        document.getElementById("k-time").textContent = s.bot_time_wasted_human;
        document.getElementById("k-depth").textContent = s.max_maze_depth;
        document.getElementById("k-ai").textContent = s.ai_agents_deflected;
        document.getElementById("k-active").textContent = s.active_tarpit_connections;

        const entries = Object.entries(s.trap_breakdown || {{}}).sort((a, b) => b[1] - a[1]);
        const maxVal = entries.length ? Math.max(...entries.map(e => e[1])) : 1;
        const barsEl = document.getElementById("trap-bars");
        if (!entries.length) {{
          barsEl.innerHTML = '<div class="empty">No trap hits yet. Click a probe on the left!</div>';
        }} else {{
          barsEl.innerHTML = entries.map(([k, v]) => {{
            const pct = Math.max(4, Math.round((v / maxVal) * 100));
            const cls = k === "canary_trip" ? "bar-fill red" : "bar-fill";
            return '<div class="bar-row"><div class="bar-top"><span>' + k + '</span><span>' + v + '</span></div><div class="bar-track"><div class="' + cls + '" style="width:' + pct + '%"></div></div></div>';
          }}).join("");
        }}

        const tblEl = document.getElementById("canary-table");
        if (!s.recent_canary_trips || !s.recent_canary_trips.length) {{
          tblEl.innerHTML = '<div class="empty">No canary keys tripped yet. Try buttons 1 &rarr; 2.</div>';
        }} else {{
          tblEl.innerHTML = '<table><thead><tr><th>Kind</th><th>Harvested</th><th>Reused On</th></tr></thead><tbody>' +
            s.recent_canary_trips.map(t =>
              '<tr><td>' + t.kind + '</td><td>' + t.harvest_path + ' (' + t.harvested_by + ')</td><td>' + t.target_path + '</td></tr>'
            ).join("") +
            '</tbody></table>';
        }}
      }} catch (e) {{}}
    }}

    refreshStats();
    setInterval(refreshStats, 5000);
  </script>
</body>
</html>
"""
