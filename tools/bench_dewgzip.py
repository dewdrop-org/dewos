#!/usr/bin/env python3
"""Benchmark suite: DewGzip vs GNU gzip 1.15 on a 32 MiB realistic text/source corpus.

Measures decompression (-dc) and compression (-1, -6, -9) throughput (MB/s),
compression ratio, and speedup. Verifies FULL byte-for-byte / SHA-256 output
correctness against the corpus for BOTH dewgzip and GNU gzip outside timed runs.
"""

from __future__ import annotations

import gzip
import hashlib
import os
import pathlib
import statistics
import subprocess
import sys
import tempfile
import time

ROOT = pathlib.Path(__file__).resolve().parent.parent
DEWGZIP = ROOT / "build" / "dewgzip" / "dewgzip"
GZIP = "/usr/bin/gzip"
ENV_C = {**os.environ, "LC_ALL": "C"}


def make_corpus(path: pathlib.Path, target_mb: int = 32) -> tuple[int, str]:
    """Create a realistic ~32 MiB mixed kernel source code + structured log + JSON corpus."""
    parts: list[bytes] = []
    for i in range(400):
        parts.append(
            f"2027-01-01T12:{(i//60)%60:02d}:{i%60:02d}.{i*7%1000:03d}Z INFO  kernel::vmm: "
            f"mapped va=0xffff8000{i*4096:08x} pa=0x{0x100000 + i*4096:08x} flags=RW_NX asid={i%16}\n".encode()
        )
        parts.append(
            f"fn verify_frame_{i%37}(base: U64, len: USize, flags: U32) -> Bool {{ "
            f"let end = base + u64_from_usize(len); return end >= base && (flags & {0x100 + (i%15):d}u32) != 0u32; }}\n".encode()
        )
        parts.append(
            f'{{"ts":{1700000000 + i},"cpu":{i%8},"pid":{1000 + (i*13)%500},'
            f'"event":"page_fault","addr":"0x{0x7fff0000 + i*256:x}","latency_ns":{420 + (i*31)%900}}}\n'.encode()
        )
        parts.append(
            f"// Invariant #{i}: physical allocator buddy index {i%512} remains strictly disjoint from slab page {(i*7)%256}.\n".encode()
        )
    block = b"".join(parts)  # ~165 KiB varied realistic source/log block
    repeats = max(1, (target_mb * 1024 * 1024) // len(block))
    h = hashlib.sha256()
    with open(path, "wb") as f:
        for _ in range(repeats):
            f.write(block)
            h.update(block)
    return path.stat().st_size, h.hexdigest()


def bench_cmd(cmd: list[str], raw_sz: int, raw_sha256: str, is_comp: bool, runs: int = 5) -> tuple[float, int]:
    # Untimed warmup + FULL byte/SHA-256 verification!
    p0 = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, env=ENV_C)
    if p0.returncode != 0:
        raise RuntimeError(f"Command failed rc={p0.returncode}: {cmd}")
    out_bytes = p0.stdout
    out_len = len(out_bytes)
    if is_comp:
        dec = gzip.decompress(out_bytes)
        if len(dec) != raw_sz or hashlib.sha256(dec).hexdigest() != raw_sha256:
            raise RuntimeError(f"Compressed output round-trip SHA-256 mismatch for {cmd}")
    else:
        if out_len != raw_sz or hashlib.sha256(out_bytes).hexdigest() != raw_sha256:
            raise RuntimeError(f"Decompressed output SHA-256 mismatch for {cmd}")

    times: list[float] = []
    for _ in range(runs):
        t0 = time.perf_counter()
        p = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, env=ENV_C)
        t1 = time.perf_counter()
        if p.returncode != 0:
            raise RuntimeError(f"Command failed rc={p.returncode}: {cmd}")
        times.append(t1 - t0)
    return statistics.median(times), out_len


def main() -> None:
    if not DEWGZIP.exists():
        print(f"Missing binary: {DEWGZIP}", file=sys.stderr)
        sys.exit(1)

    with tempfile.TemporaryDirectory() as td:
        tdir = pathlib.Path(td)
        raw = tdir / "corpus_32mb.txt"
        raw_sz, raw_sha256 = make_corpus(raw, target_mb=32)
        raw_mb = raw_sz / (1024.0 * 1024.0)

        gz6 = tdir / "corpus_32mb.txt.gz"
        with open(gz6, "wb") as out_f:
            subprocess.run([GZIP, "-6", "-c", str(raw)], stdout=out_f, check=True, env=ENV_C)

        dg_gz6 = tdir / "corpus_32mb.dg.gz"
        with open(dg_gz6, "wb") as out_f:
            subprocess.run([str(DEWGZIP), "-6", "-c", str(raw)], stdout=out_f, check=True, env=ENV_C)

        cases = [
            ("Decompress (-dc, GNU .gz)", [str(DEWGZIP), "-dc", str(gz6)], [GZIP, "-dc", str(gz6)], False),
            ("Decompress (-dc, DG  .gz)", [str(DEWGZIP), "-dc", str(dg_gz6)], [GZIP, "-dc", str(dg_gz6)], False),
            ("Compress   (-1  --fast)", [str(DEWGZIP), "-1", "-c", str(raw)], [GZIP, "-1", "-c", str(raw)], True),
            ("Compress   (-6  default)", [str(DEWGZIP), "-6", "-c", str(raw)], [GZIP, "-6", "-c", str(raw)], True),
            ("Compress   (-9  --best)", [str(DEWGZIP), "-9", "-c", str(raw)], [GZIP, "-9", "-c", str(raw)], True),
        ]

        rows = []
        speedups = []
        for label, dg_cmd, gn_cmd, is_comp in cases:
            t_dg, o_dg = bench_cmd(dg_cmd, raw_sz, raw_sha256, is_comp, runs=5)
            t_gn, o_gn = bench_cmd(gn_cmd, raw_sz, raw_sha256, is_comp, runs=5)
            mbps_dg = raw_mb / t_dg
            mbps_gn = raw_mb / t_gn
            speedup = t_gn / t_dg
            speedups.append(speedup)
            ratio_dg = f"{100.0 * o_dg / raw_sz:5.2f}%" if is_comp else "  —   "
            ratio_gn = f"{100.0 * o_gn / raw_sz:5.2f}%" if is_comp else "  —   "
            rows.append((label, t_dg * 1000.0, mbps_dg, ratio_dg, t_gn * 1000.0, mbps_gn, ratio_gn, speedup))

        gm = 1.0
        for s in speedups:
            gm *= s
        gm **= 1.0 / len(speedups)
        pct = (gm - 1.0) * 100.0
        verdict = (
            f"DewGzip is {pct:.1f}% faster overall (geomean {gm:.2f}x) than GNU gzip 1.15 on the {raw_mb:.1f} MiB corpus."
            if gm >= 1.0
            else f"DewGzip is {(1.0 - gm)*100.0:.1f}% slower overall (geomean {gm:.2f}x) than GNU gzip 1.15."
        )
        print(verdict)
        print()
        print(f"Corpus: {raw_sz:,} bytes ({raw_mb:.2f} MiB, sha256={raw_sha256[:16]}...) | median of 5 runs (full SHA-256 verified)")
        hdr = f"{'Workload':<26} | {'DG ms':>8} | {'DG MB/s':>8} | {'DG Ratio':>8} | {'GNU ms':>8} | {'GNU MB/s':>8} | {'GNU Ratio':>9} | {'Speedup':>8}"
        print(hdr)
        print("-" * len(hdr))
        for label, ms_dg, mb_dg, r_dg, ms_gn, mb_gn, r_gn, sp in rows:
            print(f"{label:<26} | {ms_dg:8.1f} | {mb_dg:8.1f} | {r_dg:>8} | {ms_gn:8.1f} | {mb_gn:8.1f} | {r_gn:>9} | {sp:7.2f}x")
        print("-" * len(hdr))
        print(f"Geomean speedup vs GNU gzip 1.15: {gm:.2f}x")


if __name__ == "__main__":
    main()
