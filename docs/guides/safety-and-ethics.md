# Safety, Guardrails & Ethics

PitchTrap is engineered around **strictly defensive, inbound-only security principles**.

## 1. Strictly Inbound-Only (Never Hack Back)

Every trap inside PitchTrap runs exclusively inside your own application process and **only responds to HTTP requests sent directly to your server**:

- No outbound scans
- No retaliatory requests
- No third-party beacon calls embedded inside decoy files (canary keys only trigger if an attacker sends them back to **your own server**)

## 2. Zero False Positives on Legitimate Users

Normal browsers and API clients never probe `/.env`, `/.git/config`, `/wp-config.php`, `/backup.sql.gz`, or `/_trap/...`. In addition:

- Always add internal health checks (`/health`, `/metrics`) to `bypass_paths`.
- Always add office/monitoring/pentest IPs to `allowlist_ips`.
- Keep `intercept_ai_agents_globally = False` unless you explicitly intend to deflect search/AI crawlers site-wide.

## 3. Anti-Self-DoS Engineering

A poorly designed tarpit can hurt the defender more than the attacker. PitchTrap enforces hard resource ceilings by default:

| Resource Risk | PitchTrap Guardrail |
|---|---|
| **Server RAM exhaustion (Zip Bomb)** | Precomputed 1 KB deflate zero-block streamed in O(1) constant memory (< 64 KB RAM even for a 1 PB virtual stream). |
| **Outbound bandwidth saturation** | `zip_bomb.max_concurrent_streams` + `zip_bomb.chunk_delay_ms` cap simultaneous streams and kbps. Overflow falls back to lightweight maze pages. |
| **Worker / thread starvation (The Drip)** | `drip.max_concurrent_connections` + `drip.max_duration_seconds` cap open tarpits. Overflow falls back to instant responses so legitimate traffic is never blocked. |
| **Unbounded telemetry memory** | `MemoryStore` uses bounded LRU caches (`OrderedDict` + `deque(maxlen=...)`); `SQLiteStore` uses WAL mode on disk. |

## 4. Legal & Compliance Notice

Before enabling high-volume decompression bombs (`zip_bomb`) in regulated environments or shared cloud infrastructure (e.g., behind metered CDN egress or strict ISP Acceptable Use Policies):

1. Check your cloud provider / CDN egress terms — while a 1,000:1 gzip stream uses minimal wire bandwidth, prolonged downloads still incur outbound transfer.
2. If you prefer **zero decompression bombs** while keeping full deception, decoy `.env` files, live canary attribution, infinite maze, and AI agent deterrence, use the **`PitchTrapConfig.passive_canary()`** preset.
