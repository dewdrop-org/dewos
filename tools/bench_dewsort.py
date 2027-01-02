#!/usr/bin/env python3
"""Head-to-head large-file benchmark suite:
  - dewsort vs LC_ALL=C /usr/bin/sort (and --parallel=1)
  - dewuniq vs LC_ALL=C /usr/bin/uniq
Verifies 100% byte-identical output on every benchmark workload before reporting timings."""

from __future__ import annotations

import hashlib
import os
import pathlib
import random
import statistics
import subprocess
import sys
import tempfile
import time

ROOT = pathlib.Path(__file__).resolve().parent.parent
DEWSORT = ROOT / "build" / "dewsort" / "dewsort"
DEWUNIQ = ROOT / "build" / "dewuniq" / "dewuniq"
GNU_SORT = "/usr/bin/sort"
GNU_UNIQ = "/usr/bin/uniq"

ENV_C = dict(os.environ)
ENV_C["LC_ALL"] = "C"


def sha256_bytes(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()[:16]


def bench_cmd(cmd: list[str], runs: int = 5) -> tuple[float, int, str, int]:
    p0 = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, env=ENV_C)
    if p0.returncode not in (0, 1):
        raise RuntimeError(f"Command failed rc={p0.returncode}: {cmd}")
    out_len = len(p0.stdout)
    digest = sha256_bytes(p0.stdout)
    times: list[float] = []
    for _ in range(runs):
        t0 = time.perf_counter()
        p = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, env=ENV_C)
        t1 = time.perf_counter()
        if p.returncode != p0.returncode:
            raise RuntimeError(f"Inconsistent rc: {cmd}")
        times.append(t1 - t0)
    return statistics.median(times), out_len, digest, p0.returncode


def generate_sort_corpora(tdir: pathlib.Path) -> dict[str, pathlib.Path]:
    rng = random.Random(42)

    # 1. 500,000 random 64-byte log/text lines (~32 MiB)
    words = [b"alpha", b"Bravo", b"charlie", b"Delta", b"echo", b"FOXTROT", b"golf", b"Hotel",
             b"india", b"Juliet", b"kilo", b"Lima", b"mike", b"November", b"oscar", b"Papa"]
    f_text = tdir / "sort_text_500k.txt"
    with open(f_text, "wb") as f:
        buf = bytearray()
        for i in range(500_000):
            tag = rng.randint(10000000, 99999999)
            w1 = words[rng.randrange(16)]
            w2 = words[rng.randrange(16)]
            buf += f"{tag:08d}_{i:06d} ".encode() + w1 + b"_" + w2 + b" payload=0xDEADBEEF12345678\n"
            if len(buf) >= 1_048_576:
                f.write(buf)
                buf.clear()
        if buf:
            f.write(buf)

    # 2. 500,000 lines with ~50% duplicates (~24 MiB) for -u
    f_dups = tdir / "sort_dups_500k.txt"
    pool = [f"key_{rng.randint(0, 999999):06d}_{words[rng.randrange(16)].decode()}_record_data_xyz\n".encode()
            for _ in range(250_000)]
    with open(f_dups, "wb") as f:
        buf = bytearray()
        for _ in range(500_000):
            buf += pool[rng.randrange(len(pool))]
            if len(buf) >= 1_048_576:
                f.write(buf)
                buf.clear()
        if buf:
            f.write(buf)

    # 3. 500,000 numeric lines (~8 MiB) for -n
    f_num = tdir / "sort_num_500k.txt"
    with open(f_num, "wb") as f:
        buf = bytearray()
        for _ in range(500_000):
            v = rng.randint(-10_000_000, 10_000_000)
            frac = rng.randint(0, 99)
            buf += f"{v}.{frac:02d}\n".encode()
            if len(buf) >= 1_048_576:
                f.write(buf)
                buf.clear()
        if buf:
            f.write(buf)

    # 4. 300,000 colon-delimited records (~14 MiB) for -t : -k 2,2 -k 1,1n
    f_kv = tdir / "sort_kv_300k.txt"
    with open(f_kv, "wb") as f:
        buf = bytearray()
        for i in range(300_000):
            k1 = rng.randint(0, 999_999)
            k2 = words[rng.randrange(16)]
            buf += f"{k1}:".encode() + k2 + f":val_{i:06d}\n".encode()
            if len(buf) >= 1_048_576:
                f.write(buf)
                buf.clear()
        if buf:
            f.write(buf)

    # 5. Pre-sorted 500k file for -c AND 4 pre-sorted shards for -m
    f_sorted = tdir / "sort_presorted_500k.txt"
    p = subprocess.run([GNU_SORT, str(f_text)], stdout=subprocess.PIPE, env=ENV_C, check=True)
    f_sorted.write_bytes(p.stdout)

    all_lines = f_text.read_bytes().splitlines(keepends=True)
    shard_paths = []
    chunk = len(all_lines) // 4
    for si in range(4):
        sp = tdir / f"shard_{si}.txt"
        part = b"".join(all_lines[si * chunk:(si + 1) * chunk if si < 3 else len(all_lines)])
        ps = subprocess.run([GNU_SORT], input=part, stdout=subprocess.PIPE, env=ENV_C, check=True)
        sp.write_bytes(ps.stdout)
        shard_paths.append(sp)

    return {
        "text": f_text,
        "dups": f_dups,
        "num": f_num,
        "kv": f_kv,
        "sorted": f_sorted,
        "shard0": shard_paths[0],
        "shard1": shard_paths[1],
        "shard2": shard_paths[2],
        "shard3": shard_paths[3],
    }


def generate_uniq_corpus(tdir: pathlib.Path, target_mb: int = 128) -> pathlib.Path:
    f_uniq = tdir / "uniq_corpus_128mb.txt"
    patterns = [
        b"2027-01-01T12:00:01Z INFO kernel::vmm mapped_page=0xffff800000100000 flags=RWX_NO\n",
        b"2027-01-01T12:00:01Z info kernel::vmm mapped_page=0xffff800000100000 flags=RWX_NO\n",
        b"2027-01-01T12:00:02Z DEBUG sched::runq context_switch cpu=3 prev=412 next=419 prio=20\n",
        b"2027-01-01T12:00:03Z WARN net::tcp retransmit_timer seq=18472910 rtt_us=412 cwnd=10\n",
        b"2027-01-01T12:00:04Z INFO fs::ext2 mounted blocks=65536 inodes=16384 block_size=4096\n",
    ]
    block = bytearray()
    for p in patterns:
        block += p * 3
    # Add some unique lines
    for i in range(5):
        block += f"2027-01-01T12:00:05Z TRACE unique_event_id_{i:04d} payload=abcdef0123456789\n".encode()
    repeats = max(1, (target_mb * 1024 * 1024) // len(block))
    with open(f_uniq, "wb") as f:
        for _ in range(repeats):
            f.write(block)
    return f_uniq


def main() -> None:
    for binp in (DEWSORT, DEWUNIQ):
        if not binp.exists():
            print(f"Missing binary: {binp}", file=sys.stderr)
            sys.exit(1)

    with tempfile.TemporaryDirectory() as td:
        tdir = pathlib.Path(td)
        print("Generating large benchmark corpora in RAM tmpfs/page-cache...")
        sc = generate_sort_corpora(tdir)
        uc = generate_uniq_corpus(tdir, target_mb=128)

        print("\n==================== DEWSORT vs GNU SORT (LC_ALL=C) ====================")
        sort_cases = [
            ("1. Default lex (500K lines, 32 MiB)", [str(sc["text"])], sc["text"].stat().st_size),
            ("2. Reverse -r (500K lines, 32 MiB)", ["-r", str(sc["text"])], sc["text"].stat().st_size),
            ("3. Ignore-case -f (500K lines, 32 MiB)", ["-f", str(sc["text"])], sc["text"].stat().st_size),
            ("4. Unique -u (500K lines, 50% dup)", ["-u", str(sc["dups"])], sc["dups"].stat().st_size),
            ("5. Numeric -n (500K lines, 8 MiB)", ["-n", str(sc["num"])], sc["num"].stat().st_size),
            ("6. Multi-key -t: -k2,2 -k1,1n (300K)", ["-t", ":", "-k", "2,2", "-k", "1,1n", str(sc["kv"])], sc["kv"].stat().st_size),
            ("7. Check -c (500K sorted, 32 MiB)", ["-c", str(sc["sorted"])], sc["sorted"].stat().st_size),
            ("8. 4-way Merge -m (500K lines, 32 MiB)", ["-m", str(sc["shard0"]), str(sc["shard1"]), str(sc["shard2"]), str(sc["shard3"])], sc["text"].stat().st_size),
        ]

        hdr = f"{'Workload':<40} | {'DewSort':>9} | {'GNU -j1':>9} | {'GNU def':>9} | {'vs -j1':>7} | {'vs def':>7} | {'MB/s':>7}"
        print(hdr)
        print("-" * len(hdr))
        ratios_s1: list[float] = []
        ratios_sd: list[float] = []
        for name, args, sz in sort_cases:
            t_d, l_d, h_d, rc_d = bench_cmd([str(DEWSORT), *args], runs=5)
            t_g1, l_g1, h_g1, rc_g1 = bench_cmd([GNU_SORT, "--parallel=1", *args], runs=5)
            t_gd, l_gd, h_gd, rc_gd = bench_cmd([GNU_SORT, *args], runs=5)
            if rc_d != rc_g1 or rc_d != rc_gd:
                raise RuntimeError(f"EXIT CODE MISMATCH on {name}: dew={rc_d} vs gnu_j1={rc_g1} gnu_def={rc_gd}")
            if l_d != l_g1 or h_d != h_g1 or l_d != l_gd or h_d != h_gd:
                raise RuntimeError(f"OUTPUT MISMATCH on {name}: dew=({l_d},{h_d}) vs gnu=({l_g1},{h_g1})")
            r1 = t_g1 / t_d  # > 1.0x means dewsort is faster!
            rd = t_gd / t_d
            ratios_s1.append(r1)
            ratios_sd.append(rd)
            mbps = (sz / (1024.0 * 1024.0)) / t_d
            print(f"{name:<40} | {t_d*1000:7.2f}ms | {t_g1*1000:7.2f}ms | {t_gd*1000:7.2f}ms | {r1:6.2f}x | {rd:6.2f}x | {mbps:7.1f}")

        gm_s1 = 1.0
        for r in ratios_s1: gm_s1 *= r
        gm_s1 **= 1.0 / len(ratios_s1)
        gm_sd = 1.0
        for r in ratios_sd: gm_sd *= r
        gm_sd **= 1.0 / len(ratios_sd)
        print("-" * len(hdr))
        print(f"DewSort geomean speedup (higher is faster): {gm_s1:.2f}x vs GNU sort --parallel=1 | {gm_sd:.2f}x vs GNU sort default")

        print("\n==================== DEWUNIQ vs GNU UNIQ (LC_ALL=C) ====================")
        usz = uc.stat().st_size
        uniq_cases = [
            ("1. Default uniq (128 MiB)", [str(uc)]),
            ("2. Count uniq -c (128 MiB)", ["-c", str(uc)]),
            ("3. Ignore-case uniq -i (128 MiB)", ["-i", str(uc)]),
            ("4. Repeated uniq -d (128 MiB)", ["-d", str(uc)]),
            ("5. Keyed uniq -f 1 -w 16 (128 MiB)", ["-f", "1", "-w", "16", str(uc)]),
        ]
        uhdr = f"{'Workload':<40} | {'DewUniq':>9} | {'GNU uniq':>9} | {'Speedup':>8} | {'GB/s':>7}"
        print(uhdr)
        print("-" * len(uhdr))
        ratios_u: list[float] = []
        for name, args in uniq_cases:
            t_d, l_d, h_d, rc_d = bench_cmd([str(DEWUNIQ), *args], runs=5)
            t_g, l_g, h_g, rc_g = bench_cmd([GNU_UNIQ, *args], runs=5)
            if rc_d != rc_g:
                raise RuntimeError(f"EXIT CODE MISMATCH on {name}: dew={rc_d} vs gnu={rc_g}")
            if l_d != l_g or h_d != h_g:
                raise RuntimeError(f"OUTPUT MISMATCH on {name}: dew=({l_d},{h_d}) vs gnu=({l_g},{h_g})")
            spd = t_g / t_d
            ratios_u.append(spd)
            gbps = (usz / (1024.0 * 1024.0 * 1024.0)) / t_d
            print(f"{name:<40} | {t_d*1000:7.2f}ms | {t_g*1000:7.2f}ms | {spd:7.2f}x | {gbps:6.2f}")

        gm_u = 1.0
        for r in ratios_u: gm_u *= r
        gm_u **= 1.0 / len(ratios_u)
        print("-" * len(uhdr))
        print(f"DewUniq geomean speedup (higher is faster): {gm_u:.2f}x vs GNU uniq")


if __name__ == "__main__":
    main()
