"""Trap 2: The Drip — Progressive 1-byte-at-a-time HTTP tarpit.

Instead of pausing before responding (which triggers client read timeouts),
The Drip immediately starts sending valid bytes one tiny chunk at a time so
the attacker's timeout keeps resetting while their worker threads stay pinned.
"""

from __future__ import annotations

import asyncio
import time
from typing import AsyncIterator, Callable, Iterator, Optional

from ..config import DripConfig


class DripTarpit:
    """Streams HTTP payloads byte-by-byte with progressive slowdown per depth & repeat hits."""

    def __init__(self, config: DripConfig) -> None:
        self._cfg = config

    def compute_delay_seconds(self, depth: int = 1, repeat_hits: int = 1) -> float:
        """Computes per-chunk delay that grows exponentially with maze depth and repeat probes."""
        level = max(0, (depth - 1) + max(0, repeat_hits - 1))
        delay_ms = self._cfg.base_delay_ms * (self._cfg.backoff_factor ** min(level, 12))
        clamped_ms = min(self._cfg.max_delay_ms, max(0.0, delay_ms))
        return clamped_ms / 1000.0

    def drip_sync(
        self,
        payload: bytes,
        depth: int = 1,
        repeat_hits: int = 1,
        on_finish: Optional[Callable[[int, float], None]] = None,
    ) -> Iterator[bytes]:
        chunk_size = max(1, self._cfg.chunk_size)
        delay_s = self.compute_delay_seconds(depth=depth, repeat_hits=repeat_hits)
        deadline = time.monotonic() + max(0.1, self._cfg.max_duration_seconds)
        started = time.monotonic()
        sent = 0
        total = len(payload)

        try:
            pos = 0
            while pos < total:
                chunk = payload[pos : pos + chunk_size]
                pos += chunk_size
                sent += len(chunk)
                yield chunk

                if pos < total:
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        # Flush remainder immediately once max_duration_seconds is reached
                        rest = payload[pos:]
                        if rest:
                            sent += len(rest)
                            yield rest
                        break
                    if delay_s > 0:
                        time.sleep(min(delay_s, remaining))
        finally:
            if on_finish:
                on_finish(sent, time.monotonic() - started)

    async def drip_async(
        self,
        payload: bytes,
        depth: int = 1,
        repeat_hits: int = 1,
        on_finish: Optional[Callable[[int, float], None]] = None,
    ) -> AsyncIterator[bytes]:
        chunk_size = max(1, self._cfg.chunk_size)
        delay_s = self.compute_delay_seconds(depth=depth, repeat_hits=repeat_hits)
        deadline = time.monotonic() + max(0.1, self._cfg.max_duration_seconds)
        started = time.monotonic()
        sent = 0
        total = len(payload)

        try:
            pos = 0
            while pos < total:
                chunk = payload[pos : pos + chunk_size]
                pos += chunk_size
                sent += len(chunk)
                yield chunk

                if pos < total:
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        rest = payload[pos:]
                        if rest:
                            sent += len(rest)
                            yield rest
                        break
                    if delay_s > 0:
                        await asyncio.sleep(min(delay_s, remaining))
                    else:
                        await asyncio.sleep(0)
        finally:
            if on_finish:
                on_finish(sent, time.monotonic() - started)
