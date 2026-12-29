"""Tests for Trap 1: O(1)-RAM Streaming Decompression Bomb (Gzip & ZIP)."""

from __future__ import annotations

import asyncio
import gzip
import io
import unittest
import zipfile

from pitchtrap.config import PETABYTE, ZipBombConfig
from pitchtrap.traps.zip_bomb import ZipBombEngine


class TestZipBomb(unittest.TestCase):
    def test_gzip_stream_is_valid_and_high_ratio(self) -> None:
        cfg = ZipBombConfig(
            max_uncompressed_bytes=4 * 1024 * 1024,  # 4 MiB for fast test
            chunk_delay_ms=0.0,
            block_uncompressed_bytes=1024 * 1024,
        )
        engine = ZipBombEngine(cfg)
        self.assertGreater(engine.compression_ratio, 500.0)

        stats: list[tuple[int, int, float]] = []
        raw = b"".join(engine.stream_gzip_sync(on_finish=lambda v, w, t: stats.append((v, w, t))))
        self.assertLess(len(raw), 10_000)  # < 10 KB on wire for 4 MiB uncompressed!

        decompressed = gzip.decompress(raw)
        self.assertEqual(len(decompressed), 4 * 1024 * 1024)
        self.assertEqual(decompressed[:64], b"\x00" * 64)
        self.assertEqual(len(stats), 1)
        self.assertEqual(stats[0][0], 4 * 1024 * 1024)
        self.assertEqual(stats[0][1], len(raw))

    def test_zip_stream_is_valid_pkware_archive(self) -> None:
        cfg = ZipBombConfig(
            max_uncompressed_bytes=3 * 1024 * 1024,
            chunk_delay_ms=0.0,
            block_uncompressed_bytes=1024 * 1024,
        )
        engine = ZipBombEngine(cfg)
        raw = b"".join(engine.stream_zip_sync(inner_filename="dump.sql"))
        self.assertLess(len(raw), 12_000)

        with zipfile.ZipFile(io.BytesIO(raw), "r") as zf:
            self.assertEqual(zf.namelist(), ["dump.sql"])
            content = zf.read("dump.sql")
            self.assertEqual(len(content), 3 * 1024 * 1024)
            self.assertEqual(content[:32], b"\x00" * 32)

    def test_petabyte_ceiling_streams_in_constant_memory(self) -> None:
        """Verifies a 1 PB virtual stream starts streaming immediately with O(1) RAM."""
        cfg = ZipBombConfig(
            max_uncompressed_bytes=PETABYTE,
            chunk_delay_ms=0.0,
            block_uncompressed_bytes=1024 * 1024,
        )
        engine = ZipBombEngine(cfg)
        gen = engine.stream_gzip_sync()
        # Pull first 5 chunks (= 5 MiB virtual out of 1 PB stream) and close immediately
        chunks = [next(gen) for _ in range(5)]
        gen.close()
        raw = b"".join(chunks)
        self.assertEqual(len(gzip.decompress(raw)), 5 * 1024 * 1024)
        self.assertLess(len(raw), 8_000)

    def test_async_gzip_and_zip_streams(self) -> None:
        async def _run() -> None:
            cfg = ZipBombConfig(
                max_uncompressed_bytes=2 * 1024 * 1024,
                chunk_delay_ms=0.0,
                block_uncompressed_bytes=1024 * 1024,
            )
            engine = ZipBombEngine(cfg)

            gz_parts = [c async for c in engine.stream_gzip_async()]
            self.assertEqual(len(gzip.decompress(b"".join(gz_parts))), 2 * 1024 * 1024)

            zip_parts = [c async for c in engine.stream_zip_async(inner_filename="ledger.sql")]
            with zipfile.ZipFile(io.BytesIO(b"".join(zip_parts)), "r") as zf:
                self.assertEqual(len(zf.read("ledger.sql")), 2 * 1024 * 1024)

        asyncio.run(_run())


if __name__ == "__main__":
    unittest.main()
