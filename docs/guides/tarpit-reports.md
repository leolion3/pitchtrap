# Tarpit Reports & Telemetry

> *"Follow for the first tar pit report..."*

PitchTrap continuously aggregates real-time operational metrics so you can measure exactly how much attacker time, bandwidth, and credential theft activity your tarpit absorbed.

## Programmatic Access

```python
report = trap.report()
print(report.to_dict())

# Or generate a crisp Markdown report for Slack, Discord, email, or terminal:
print(trap.format_report())
```

### Sample Markdown Tarpit Report

```markdown
# PitchTrap — Live Tarpit Report

- **Window:** `2026-12-30T00:00:00+00:00` → `2026-12-30T06:00:00+00:00`
- **Total Trapped Requests:** `1,842` across `94` unique IPs
- **Active Tarpit Connections:** `11` (Active Bomb Streams: `2`)
- **Virtual Bytes Streamed:** `14.20 TB` (Wire Cost: `13.85 GB` · Amplification: `1025.3x`)
- **Bot Time Wasted:** `18.42h`
- **Deepest Maze Level Reached:** `47`
- **Canary Keys:** `312` issued / `7` tripped
- **AI Agents Deflected:** `29`
```

## Built-In Protected HTTP Report Endpoint

Enable `ReportConfig` to inspect live JSON or Markdown reports over HTTP:

```python
import os
from pitchtrap import PitchTrapConfig, ReportConfig

config = PitchTrapConfig.balanced()
config.report = ReportConfig(
    enabled=True,
    path="/_pitchtrap/report",
    auth_token=os.environ["PITCHTRAP_REPORT_TOKEN"],
)
```

Fetch JSON (default) or Markdown:

```bash
# JSON
curl -H "Authorization: Bearer $PITCHTRAP_REPORT_TOKEN" \
  https://your-domain.com/_pitchtrap/report

# Markdown
curl -H "X-PitchTrap-Token: $PITCHTRAP_REPORT_TOKEN" \
  "https://your-domain.com/_pitchtrap/report?format=markdown"
```
