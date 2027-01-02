#!/usr/bin/env python3
"""Head-to-head benchmark suite: DewGrep vs ripgrep (rg -j1) vs GNU grep (LC_ALL=C)."""

from __future__ import annotations

import os
import pathlib
import statistics
import subprocess
import sys
import tempfile
import time

ROOT = pathlib.Path(__file__).resolve().parent.parent
DEWGREP = ROOT / "build" / "dewgrep" / "dewgrep"


def make_corpus(path: pathlib.Path, target_mb: int = 128) -> int:
    """Create a realistic ~128 MiB source-code/log corpus."""
    block_lines = [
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
    ]
    normal_block = b"".join(block_lines)  # ~930 bytes, 10 lines
    # Every 200 blocks (~186 KiB, 2000 lines), inject special marker lines:
    # - 1 rare literal ("DewGrepQuantumMarker")
    # - 1 mixed-case literal ("DeWgRePqUaNtUmMaRkEr")
    # - 1 prefiltered regex hit ("error: connection timeout code=9876")
    # - 1 multi-literal hit ("zirconium_packet_drop")
    # - 1 single-byte rare char ('@')
    special_block = (
        b"2027-01-01T12:00:05Z ALERT perf: DewGrepQuantumMarker observed at cycle 99887766\n"
        b"2027-01-01T12:00:06Z ALERT perf: DeWgRePqUaNtUmMaRkEr mixed case line\n"
        b"2027-01-01T12:00:07Z ERROR net: error: connection timeout code=9876 peer=10.0.2.2\n"
        b"2027-01-01T12:00:08Z TRACE drv: zirconium_packet_drop queue=0 budget=64\n"
        b"2027-01-01T12:00:09Z AUDIT sec: contact admin@dewos.local for capability audit\n"
    )
    super_block = normal_block * 200 + special_block  # ~186 KiB
    repeats = max(1, (target_mb * 1024 * 1024) // len(super_block))
    with open(path, "wb") as f:
        for _ in range(repeats):
            f.write(super_block)
    return path.stat().st_size


def bench_cmd(cmd: list[str], env: dict[str, str], runs: int = 7) -> tuple[float, int]:
    # Warmup (always use PIPE, never DEVNULL, because GNU grep short-circuits on /dev/null!)
    p0 = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, env=env)
    out_bytes = len(p0.stdout)
    times: list[float] = []
    for _ in range(runs):
        t0 = time.perf_counter()
        p = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, env=env)
        t1 = time.perf_counter()
        if p.returncode not in (0, 1):
            raise RuntimeError(f"Command failed rc={p.returncode}: {cmd}")
        times.append(t1 - t0)
    return statistics.median(times), out_bytes


def main() -> None:
    if not DEWGREP.exists():
        print(f"Missing binary: {DEWGREP}", file=sys.stderr)
        sys.exit(1)

    env_c = dict(os.environ)
    env_c["LC_ALL"] = "C"

    with tempfile.TemporaryDirectory() as td:
        corpus = pathlib.Path(td) / "corpus_128mb.log"
        size = make_corpus(corpus, target_mb=128)
        size_mb = size / (1024.0 * 1024.0)
        size_gb = size / (1024.0 * 1024.0 * 1024.0)
        print(f"Corpus: {size:,} bytes ({size_mb:.1f} MiB) in RAM tmpfs/page-cache")
        print()

        cases = [
            ("1. Rare literal (default)",
             [str(DEWGREP), "DewGrepQuantumMarker", str(corpus)],
             ["rg", "--no-config", "--no-ignore", "--no-line-number", "-j1", "-F", "DewGrepQuantumMarker", str(corpus)],
             ["grep", "-F", "DewGrepQuantumMarker", str(corpus)]),
            ("2. Rare literal (-c count)",
             [str(DEWGREP), "-c", "DewGrepQuantumMarker", str(corpus)],
             ["rg", "--no-config", "--no-ignore", "-j1", "-Fc", "DewGrepQuantumMarker", str(corpus)],
             ["grep", "-Fc", "DewGrepQuantumMarker", str(corpus)]),
            ("3. Rare literal (-n line numbers)",
             [str(DEWGREP), "-n", "DewGrepQuantumMarker", str(corpus)],
             ["rg", "--no-config", "--no-ignore", "-j1", "-Fn", "DewGrepQuantumMarker", str(corpus)],
             ["grep", "-Fn", "DewGrepQuantumMarker", str(corpus)]),
            ("4. Single-byte literal ('@')",
             [str(DEWGREP), "@", str(corpus)],
             ["rg", "--no-config", "--no-ignore", "--no-line-number", "-j1", "-F", "@", str(corpus)],
             ["grep", "-F", "@", str(corpus)]),
            ("5. Ignore-case literal (-i -c)",
             [str(DEWGREP), "-ic", "dewgrepquantummarker", str(corpus)],
             ["rg", "--no-config", "--no-ignore", "-j1", "-Fic", "dewgrepquantummarker", str(corpus)],
             ["grep", "-Fic", "dewgrepquantummarker", str(corpus)]),
            ("6. High-density literal (-c, 10% lines)",
             [str(DEWGREP), "-c", "retransmit timer", str(corpus)],
             ["rg", "--no-config", "--no-ignore", "-j1", "-Fc", "retransmit timer", str(corpus)],
             ["grep", "-Fc", "retransmit timer", str(corpus)]),
            ("7. High-density literal (emit, 10% lines)",
             [str(DEWGREP), "retransmit timer", str(corpus)],
             ["rg", "--no-config", "--no-ignore", "--no-line-number", "-j1", "-F", "retransmit timer", str(corpus)],
             ["grep", "-F", "retransmit timer", str(corpus)]),
            ("8. 3-branch literal alt (-c)",
             [str(DEWGREP), "-c", "zirconium_packet_drop|quasar_fault|xenon_trap", str(corpus)],
             ["rg", "--no-config", "--no-ignore", "-j1", "-c", "zirconium_packet_drop|quasar_fault|xenon_trap", str(corpus)],
             ["grep", "-Ec", "zirconium_packet_drop|quasar_fault|xenon_trap", str(corpus)]),
            ("9. Prefiltered regex (-c)",
             [str(DEWGREP), "-c", "error: .*timeout code=[0-9]+", str(corpus)],
             ["rg", "--no-config", "--no-ignore", "-j1", "-c", "error: .*timeout code=[0-9]+", str(corpus)],
             ["grep", "-Ec", "error: .*timeout code=[0-9]+", str(corpus)]),
            ("10. No-match literal (-c, full scan)",
             [str(DEWGREP), "-c", "DefinitelyNotInThisCorpus999", str(corpus)],
             ["rg", "--no-config", "--no-ignore", "-j1", "-Fc", "DefinitelyNotInThisCorpus999", str(corpus)],
             ["grep", "-Fc", "DefinitelyNotInThisCorpus999", str(corpus)]),
            ("11. 6-branch literal alt Teddy (-c)",
             [str(DEWGREP), "-c", "zirconium_packet_drop|quasar_fault|xenon_trap|krypton_panic|plutonium_err|cobalt_halt", str(corpus)],
             ["rg", "--no-config", "--no-ignore", "-j1", "-c", "zirconium_packet_drop|quasar_fault|xenon_trap|krypton_panic|plutonium_err|cobalt_halt", str(corpus)],
             ["grep", "-Ec", "zirconium_packet_drop|quasar_fault|xenon_trap|krypton_panic|plutonium_err|cobalt_halt", str(corpus)]),
        ]

        header = f"{'Workload':<42} | {'DewGrep':>10} | {'rg -j1':>10} | {'GNU grep':>10} | {'vs rg':>8} | {'vs grep':>8} | {'DG GB/s':>7}"
        print(header)
        print("-" * len(header))

        ratios_rg: list[float] = []
        ratios_grep: list[float] = []
        for name, dg_cmd, rg_cmd, gr_cmd in cases:
            t_dg, o_dg = bench_cmd(dg_cmd, env_c)
            t_rg, o_rg = bench_cmd(rg_cmd, env_c)
            t_gr, o_gr = bench_cmd(gr_cmd, env_c)
            if o_dg != o_gr:
                print(f"WARNING: output byte mismatch on {name}: dewgrep={o_dg} vs grep={o_gr}", file=sys.stderr)
            vs_rg = t_dg / t_rg
            vs_gr = t_dg / t_gr
            ratios_rg.append(vs_rg)
            ratios_grep.append(vs_gr)
            gbps = size_gb / t_dg
            print(
                f"{name:<42} | {t_dg*1000:8.2f}ms | {t_rg*1000:8.2f}ms | {t_gr*1000:8.2f}ms | "
                f"{vs_rg:7.2f}x | {vs_gr:7.2f}x | {gbps:6.2f}"
            )

        gm_rg = 1.0
        for r in ratios_rg:
            gm_rg *= r
        gm_rg **= 1.0 / len(ratios_rg)
        gm_gr = 1.0
        for r in ratios_grep:
            gm_gr *= r
        gm_gr **= 1.0 / len(ratios_grep)
        print("-" * len(header))
        print(f"Geomean ratio (lower is faster for DewGrep): vs rg -j1 = {gm_rg:.3f}x | vs GNU grep = {gm_gr:.3f}x")


if __name__ == "__main__":
    main()
