# Trap 1: Streaming Decompression Bomb

> *"Last time it unpacked to a gigabyte. Now it's a petabyte — a million gigabytes streamed, so it never has to exist on my server at all. The bot keeps reading and the file keeps going."*

## How It Works

When a vulnerability scanner probes juicy backup or database dump endpoints (`/backup.sql.gz`, `/database.zip`, `/.git/objects/pack/...`, or archive links inside the Infinite Maze), PitchTrap responds with a **dynamically streamed decompression bomb**:

1. **HTTP Gzip Stream (`Content-Encoding: gzip`)**:
   Per [RFC 1952](https://datatracker.ietf.org/doc/html/rfc1952), a gzip stream may consist of concatenated valid gzip members. At startup, PitchTrap precomputes **one** maximally compressed 1 MiB block of null bytes (`~1,048 bytes` compressed — a **~1,000:1 expansion ratio**). Every iteration yields that exact same 1 KB buffer:
   - **10 MB on the wire → 10.48 GB uncompressed**
   - **1 GB on the wire → 1.048 TB uncompressed**
   - **1 TB on the wire → 1.048 PB (Petabyte) uncompressed**
2. **Valid Streaming ZIP / ZIP64 Archive (`application/zip`)**:
   For `.zip` paths, PitchTrap streams a standards-compliant PKWARE ZIP/ZIP64 archive (using General Purpose Bit Flag 3 Data Descriptors) containing a live-compressed `database_dump_2026.sql` entry. Standard tools (`unzip`, Python `zipfile`) accept it as a legitimate archive and begin inflating gigabytes/petabytes continuously.

## Constant O(1) Server Memory

Because the uncompressed payload is never materialized in memory or written to disk, serving a 1 PB virtual stream requires **less than 64 KB of server RAM**.

## Configuration

```python
from pitchtrap import PitchTrapConfig, PETABYTE, TERABYTE

config = PitchTrapConfig.balanced()
config.zip_bomb.max_uncompressed_bytes = 1 * PETABYTE   # 1,000,000 GB ceiling
config.zip_bomb.max_concurrent_streams = 16             # Protect host bandwidth
config.zip_bomb.chunk_delay_ms = 5.0                    # Throttle outbound kbps
config.zip_bomb.escalate_flagged_bots = True            # Escalate repeat maze bots
```

Or use the built-in petabyte preset:

```python
config = PitchTrapConfig.petabyte()
```

!!! info "Self-DoS Protection"
    When `max_concurrent_streams` is full, new archive probes automatically fall back to a lightweight Infinite Maze page instead of consuming additional outbound bandwidth.
