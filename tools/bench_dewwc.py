#!/usr/bin/env python3
"""128 MiB head-to-head benchmark suite: DewWC (AVX2+SWAR) vs GNU wc."""

from __future__ import annotations

import os
import pathlib
import statistics
import subprocess
import sys
import tempfile
import time

ROOT = pathlib.Path(__file__).resolve().parent.parent
DEWWC = ROOT / "build" / "dewwc" / "dewwc"
GNU_WC = "/usr/bin/wc"


def make_ascii_corpus(path: pathlib.Path, target_mb: int = 128) -> int:
    block = b"".join([
        b"2027-01-01T12:00:01Z INFO  kernel::vmm: mapped page table entry 0xffff800000100000 flags=RWX_NO\n",
        b"2027-01-01T12:00:02Z DEBUG sched::runq: context switch cpu=3 prev_tid=412 next_tid=419 prio=20\n",
        b"    let result = compute_checksum_u32(header_ptr, payload_len, seed_value);\n",
        b"    while idx < limit && status == OK { idx = idx + 1; acc = acc ^ table[idx]; }\n",
        b"static inline uint64_t fast_hash_step(uint64_t state, uint64_t word) { return (state ^ word) * 0x9e3779b97f4a7c15ULL; }\n",
        b"// Verification invariant: all physical frames remain disjoint across active address spaces.\n",
        b"2027-01-01T12:00:03Z WARN  net::tcp: retransmit timer armed seq=18472910 rtt_us=412 cwnd=10\n",
        b"struct VirtioRingDesc { addr: U64; len: U32; flags: U16; next: U16 } // 16-byte split vq entry\n",
        b"    if frame_count == 0u64 || align_mask == 0u64 { return ERR_INVALID_ARGUMENT; }\n",
        b"2027-01-01T12:00:04Z INFO  fs::ext2: mounted volume blocks=65536 inodes=16384 block_size=4096\n",
    ])
    chunk = block * 256  # ~238 KiB
    repeats = max(1, (target_mb * 1024 * 1024) // len(chunk))
    with open(path, "wb") as f:
        for _ in range(repeats):
            f.write(chunk)
    return path.stat().st_size


def make_utf8_corpus(path: pathlib.Path, target_mb: int = 128) -> int:
    block = (
        "2027-01-01 INFO café naïve résumé — überprüft 100% sicher\n"
        "日本語のテスト文字列：高速なAVX2とSWARの融合カーネル実装\n"
        "Привет мир! Проверка производительности UTF-8 подсчёта символов\n"
        "Greek: αβγδεζηθικλμνξοπρστυφχψω — ASCII mixed with 2/3-byte UTF-8\n"
        "    let count = dwc_count_chars_utf8_avx2(ptr, end, state); // café €100\n"
    ).encode("utf-8")
    chunk = block * 512
    repeats = max(1, (target_mb * 1024 * 1024) // len(chunk))
    with open(path, "wb") as f:
        for _ in range(repeats):
            f.write(chunk)
    return path.stat().st_size


def bench_cmd(cmd: list[str], env: dict[str, str], runs: int = 7) -> tuple[float, bytes]:
    p0 = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, env=env)
    if p0.returncode != 0:
        raise RuntimeError(f"Command failed rc={p0.returncode}: {cmd}")
    out = p0.stdout
    times: list[float] = []
    for _ in range(runs):
        t0 = time.perf_counter()
        p = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, env=env)
        t1 = time.perf_counter()
        if p.returncode != 0:
            raise RuntimeError(f"Command failed rc={p.returncode}: {cmd}")
        times.append(t1 - t0)
    return statistics.median(times), out


def main() -> None:
    if not DEWWC.exists():
        print(f"Missing binary: {DEWWC}", file=sys.stderr)
        sys.exit(1)

    env_c = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "LC_ALL": "C"}
    env_utf8 = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "LC_ALL": "C.UTF-8"}

    with tempfile.TemporaryDirectory() as td:
        tdir = pathlib.Path(td)
        ascii_path = tdir / "corpus_ascii_128mb.txt"
        utf8_path = tdir / "corpus_utf8_128mb.txt"
        sz_ascii = make_ascii_corpus(ascii_path, target_mb=128)
        sz_utf8 = make_utf8_corpus(utf8_path, target_mb=128)

        print(f"ASCII Corpus: {sz_ascii:,} bytes ({sz_ascii / (1024*1024):.1f} MiB)")
        print(f"UTF-8 Corpus: {sz_utf8:,} bytes ({sz_utf8 / (1024*1024):.1f} MiB)")
        print()

        cases = [
            ("1. -l  (lines, LC_ALL=C)",          ["-l", str(ascii_path)],   env_c,    sz_ascii),
            ("2. -w  (words, LC_ALL=C)",          ["-w", str(ascii_path)],   env_c,    sz_ascii),
            ("3. -c  (bytes O(1) fstat)",         ["-c", str(ascii_path)],   env_c,    sz_ascii),
            ("4. -lwc (default, LC_ALL=C)",       ["-lwc", str(ascii_path)], env_c,    sz_ascii),
            ("5. -m  (chars, LC_ALL=C.UTF-8, ASCII)", ["-m", str(ascii_path)], env_utf8, sz_ascii),
            ("6. -m  (chars, LC_ALL=C.UTF-8, UTF-8)", ["-m", str(utf8_path)],  env_utf8, sz_utf8),
            ("7. -L  (max-line, LC_ALL=C)",       ["-L", str(ascii_path)],   env_c,    sz_ascii),
            ("8. -lwc (default, LC_ALL=C.UTF-8, ASCII)", ["-lwc", str(ascii_path)], env_utf8, sz_ascii),
        ]

        header = f"{'Workload':<42} | {'DewWC':>10} | {'GNU wc':>10} | {'Speedup':>9} | {'DWC GB/s':>8} | {'GNU GB/s':>8}"
        print(header)
        print("-" * len(header))

        speedups: list[float] = []
        scan_speedups: list[float] = []
        for name, args, env, sz in cases:
            t_dwc, o_dwc = bench_cmd([str(DEWWC), *args], env)
            t_gnu, o_gnu = bench_cmd([GNU_WC, *args], env)
            if o_dwc != o_gnu:
                print(f"ERROR: output mismatch on {name}: dewwc={o_dwc!r} vs gnu={o_gnu!r}", file=sys.stderr)
                sys.exit(1)
            sp = t_gnu / t_dwc
            speedups.append(sp)
            if not name.startswith("3."):
                scan_speedups.append(sp)
            sz_gb = sz / (1024.0 * 1024.0 * 1024.0)
            print(
                f"{name:<42} | {t_dwc*1000:8.2f}ms | {t_gnu*1000:8.2f}ms | "
                f"{sp:8.2f}x | {sz_gb/t_dwc:8.2f} | {sz_gb/t_gnu:8.2f}"
            )

        gm_all = 1.0
        for s in speedups:
            gm_all *= s
        gm_all **= 1.0 / len(speedups)
        gm_scan = 1.0
        for s in scan_speedups:
            gm_scan *= s
        gm_scan **= 1.0 / len(scan_speedups)
        print("-" * len(header))
        print(f"Geomean speedup vs GNU wc: overall = {gm_all:.2f}x | scan workloads (excl. -c fstat) = {gm_scan:.2f}x")


if __name__ == "__main__":
    main()
