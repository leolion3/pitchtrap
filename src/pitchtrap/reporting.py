"""Human-readable & JSON Tarpit Report formatter."""

from __future__ import annotations

from .models import TarpitReport


def format_bytes(num: int) -> str:
    value = float(max(0, num))
    for unit in ("B", "KB", "MB", "GB", "TB", "PB", "EB"):
        if value < 1000.0 or unit == "EB":
            if unit == "B":
                return f"{int(value)} B"
            return f"{value:.2f} {unit}"
        value /= 1000.0
    return f"{num} B"


def format_duration(seconds: float) -> str:
    s = max(0.0, seconds)
    if s < 60:
        return f"{s:.1f}s"
    if s < 3600:
        return f"{s / 60:.1f}m"
    return f"{s / 3600:.2f}h"


def format_markdown_report(report: TarpitReport) -> str:
    """Formats a crisp operator-ready Markdown Tarpit Report."""
    lines = [
        "# PitchTrap — Live Tarpit Report",
        "",
        f"- **Window:** `{report.started_at.isoformat()}` → `{report.generated_at.isoformat()}`",
        f"- **Total Trapped Requests:** `{report.total_trapped_requests}` across `{report.unique_bot_ips}` unique IPs",
        f"- **Active Tarpit Connections:** `{report.active_tarpit_connections}` (Active Bomb Streams: `{report.active_bomb_streams}`)",
        f"- **Virtual Bytes Streamed:** `{format_bytes(report.virtual_bytes_streamed)}` "
        f"(Wire Cost: `{format_bytes(report.wire_bytes_sent)}` · Amplification: `{report.amplification_ratio}x`)",
        f"- **Bot Time Wasted:** `{format_duration(report.bot_seconds_wasted)}`",
        f"- **Deepest Maze Level Reached:** `{report.max_maze_depth}`",
        f"- **Canary Keys:** `{report.canaries_issued}` issued / `{report.canaries_tripped}` tripped",
        f"- **AI Agents Deflected:** `{report.ai_agents_deflected}`",
        "",
        "## Trap Breakdown",
        "",
        "| Trap | Hits |",
        "|---|---|",
    ]
    if report.trap_breakdown:
        for trap_name, count in sorted(report.trap_breakdown.items(), key=lambda x: -x[1]):
            lines.append(f"| `{trap_name}` | {count} |")
    else:
        lines.append("| *(no events yet)* | 0 |")

    if report.top_paths:
        lines.extend(["", "## Top Probed Paths", "", "| Path | Hits |", "|---|---|"])
        for item in report.top_paths:
            lines.append(f"| `{item['path']}` | {item['hits']} |")

    if report.recent_canary_trips:
        lines.extend(
            [
                "",
                "## Recent Canary Key Trips (Attribution)",
                "",
                "| Token ID | Kind | Harvested By | Harvest Path | Used By | Target Path | IP Rotated? |",
                "|---|---|---|---|---|---|---|",
            ]
        )
        for t in report.recent_canary_trips:
            lines.append(
                f"| `{t['token_id']}` | `{t['kind']}` | `{t['harvested_by_ip']}` "
                f"| `{t['harvest_path']}` | `{t['used_by_ip']}` | `{t['target_path']}` "
                f"| `{'YES' if t['ip_changed'] else 'no'}` |"
            )

    return "\n".join(lines) + "\n"
