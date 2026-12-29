# Trap 2: The Drip Tarpit

> *"Instead of making the bot wait, then answering, I answer a single byte at a time. It never times out because something is always coming. It just never finishes."*

## Why Standard Delays Fail Against Modern Bots

Most HTTP scanners configure an aggressive **read timeout** (typically 5–10 seconds). If a server simply sleeps for 15 seconds before sending headers, the bot aborts and moves on.

**The Drip** defeats read timeouts completely:

1. PitchTrap immediately sends `HTTP/1.1 200 OK` headers and the **first byte**.
2. Every subsequent byte is streamed individually with an exponentially growing delay based on both **maze depth** and **repeat visits from that IP**:

$$
\text{delay} = \min\Big(\text{max\_delay\_ms},\ \text{base\_delay\_ms} \times \text{backoff\_factor}^{(\text{depth} + \text{repeat\_hits} - 2)}\Big)
$$

3. Because data arrives before the bot's read timeout expires, its socket stays open and its scanner worker stays pinned — burning the attacker's concurrency budget instead of yours.

## Configuration

```python
from pitchtrap import PitchTrapConfig

config = PitchTrapConfig.balanced()
config.drip.enabled = True
config.drip.chunk_size = 1                  # 1 byte per tick
config.drip.base_delay_ms = 250.0           # 250ms between bytes at depth 1
config.drip.backoff_factor = 1.45           # Every deeper door gets 45% slower
config.drip.max_delay_ms = 4000.0           # Cap below typical 5s read timeouts
config.drip.max_duration_seconds = 60.0     # Hard connection lifetime cap
config.drip.max_concurrent_connections = 128
```

## Reverse Proxy Tip (Nginx / Cloudflare)

To ensure Nginx streams single bytes immediately instead of buffering the full response, disable proxy buffering on your tarpit/probe locations or pass `X-Accel-Buffering: no`:

```nginx
location /_trap/ {
    proxy_pass http://127.0.0.1:8000;
    proxy_buffering off;
    proxy_read_timeout 120s;
}
```
