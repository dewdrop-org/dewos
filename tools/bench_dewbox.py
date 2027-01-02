#!/usr/bin/env python3
"""Head-to-head benchmark suite: DewBox (pure Dew, zero libc, AVX2+SWAR)
vs GNU coreutils 9.12 & GNU sed 4.10 (LC_ALL=C) on 64-128 MiB RAM corpora.

- Benchmarks raw `cat` through a real consuming pipe, NEVER using a
  zero-fault mmap -> /dev/null shortcut.
- Verifies exact SHA-256 parity between DewBox and GNU on ALL 13 benchmark outputs
  outside timing!
- Reports honest elapsed ms AND actual bytes processed/emitted (never dividing
  partial-read `head`/`tail` times by the full 128 MiB corpus size).
"""

from __future__ import annotations

import hashlib
import os
import pathlib
import statistics
import subprocess
import sys
import tempfile
import time

ROOT = pathlib.Path(__file__).resolve().parent.parent
DEWBOX = ROOT / "build" / "dewbox" / "dewbox"
ENV_C = dict(os.environ)
ENV_C["LC_ALL"] = "C"


def make_text_corpus(path: pathlib.Path, target_mb: int = 128) -> int:
    block = (
        b"2027-01-01T12:00:01Z:INFO:vmm:mapped_pte_0xffff800000100000:flags=RWX_NO:cpu=0:latency=142ns\n"
        b"2027-01-01T12:00:02Z:DEBUG:sched:context_switch_tid_412_to_419:prio=20:cpu=3:latency=89ns\n"
        b"2027-01-01T12:00:03Z:WARN:tcp:retransmit_timer_armed_seq_18472910:cwnd=10:cpu=1:latency=412ns\n"
        b"2027-01-01T12:00:04Z:INFO:ext2:mounted_volume_blocks_65536:inodes=16384:cpu=2:latency=305ns\n"
        b"2027-01-01T12:00:05Z:TRACE:virtio:split_vq_desc_processed:queue=0:cpu=0:latency=55ns\n"
    )
    chunk = block * 256  # ~112 KiB
    reps = max(1, (target_mb * 1024 * 1024) // len(chunk))
    with open(path, "wb") as f:
        for _ in range(reps):
            f.write(chunk)
    return path.stat().st_size


def sha256_cmd_stdout(cmd: list[str]) -> tuple[str, int]:
    h = hashlib.sha256()
    nbytes = 0
    p = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, env=ENV_C)
    assert p.stdout is not None
    while True:
        chunk = p.stdout.read(262144)
        if not chunk:
            break
        h.update(chunk)
        nbytes += len(chunk)
    rc = p.wait()
    if rc != 0:
        raise RuntimeError(f"Verify failed rc={rc}: {cmd}")
    return h.hexdigest(), nbytes


def sha256_file(path: pathlib.Path) -> tuple[str, int]:
    h = hashlib.sha256()
    nbytes = 0
    with open(path, "rb") as f:
        while True:
            chunk = f.read(262144)
            if not chunk:
                break
            h.update(chunk)
            nbytes += len(chunk)
    return h.hexdigest(), nbytes


def bench_pipe_drain(cmd: list[str], runs: int = 5) -> float:
    """Time command writing to a real OS pipe drained in 256 KiB reads."""
    # Warmup
    p0 = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, env=ENV_C)
    assert p0.stdout is not None
    while p0.stdout.read(262144):
        pass
    if p0.wait() != 0:
        raise RuntimeError(f"Warmup failed: {cmd}")

    times = []
    for _ in range(runs):
        t0 = time.perf_counter()
        p = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, env=ENV_C)
        assert p.stdout is not None
        while p.stdout.read(262144):
            pass
        rc = p.wait()
        t1 = time.perf_counter()
        if rc != 0:
            raise RuntimeError(f"Run failed rc={rc}: {cmd}")
        times.append(t1 - t0)
    return statistics.median(times)


def bench_devnull(cmd: list[str], runs: int = 5) -> float:
    with open("/dev/null", "wb") as dn:
        p0 = subprocess.run(cmd, stdout=dn, stderr=subprocess.DEVNULL, env=ENV_C)
        if p0.returncode != 0:
            raise RuntimeError(f"Warmup failed rc={p0.returncode}: {cmd}")
    times = []
    for _ in range(runs):
        with open("/dev/null", "wb") as dn:
            t0 = time.perf_counter()
            p = subprocess.run(cmd, stdout=dn, stderr=subprocess.DEVNULL, env=ENV_C)
            t1 = time.perf_counter()
            if p.returncode != 0:
                raise RuntimeError(f"Run failed rc={p.returncode}: {cmd}")
            times.append(t1 - t0)
    return statistics.median(times)


def main() -> None:
    bin_path = pathlib.Path(sys.argv[1]) if len(sys.argv) > 1 else DEWBOX
    if not bin_path.exists():
        print(f"Missing binary: {bin_path}", file=sys.stderr)
        sys.exit(1)

    with tempfile.TemporaryDirectory() as td:
        c128 = pathlib.Path(td) / "corpus_128mb.txt"
        c64 = pathlib.Path(td) / "corpus_64mb.txt"
        dd_out_g = pathlib.Path(td) / "dd_out_gnu.bin"
        dd_out_d = pathlib.Path(td) / "dd_out_dew.bin"

        sz128 = make_text_corpus(c128, target_mb=128)
        sz64 = make_text_corpus(c64, target_mb=64)

        # (name, mode, verify_file_pair, dew_cmd, gnu_cmd)
        # mode: "pipe" drains a real OS pipe; "devnull" sinks stdout (for CPU-bound text/sed/dd)
        cases = [
            ("1. cat raw (128 MiB -> pipe)", "pipe", None,
             [str(bin_path), "cat", str(c128)],
             ["cat", str(c128)]),
            ("2. cat -n (64 MiB -> /dev/null)", "devnull", None,
             [str(bin_path), "cat", "-n", str(c64)],
             ["cat", "-n", str(c64)]),
            ("3. cat -E (64 MiB -> /dev/null)", "devnull", None,
             [str(bin_path), "cat", "-E", str(c64)],
             ["cat", "-E", str(c64)]),
            ("4. head -n 500000 (partial read)", "devnull", None,
             [str(bin_path), "head", "-n", "500000", str(c128)],
             ["head", "-n", "500000", str(c128)]),
            ("5. head -n -1000 (128 MiB)", "devnull", None,
             [str(bin_path), "head", "-n", "-1000", str(c128)],
             ["head", "-n", "-1000", str(c128)]),
            ("6. tail -n 1000 (128 MiB seek)", "pipe", None,
             [str(bin_path), "tail", "-n", "1000", str(c128)],
             ["tail", "-n", "1000", str(c128)]),
            ("7. tail -n +1000000 (128 MiB scan)", "devnull", None,
             [str(bin_path), "tail", "-n", "+1000000", str(c128)],
             ["tail", "-n", "+1000000", str(c128)]),
            ("8. cut -d: -f1,4,6 (64 MiB)", "devnull", None,
             [str(bin_path), "cut", "-d:", "-f1,4,6", str(c64)],
             ["cut", "-d:", "-f1,4,6", str(c64)]),
            ("9. dd bs=1M copy (128 MiB file)", "devnull", (dd_out_d, dd_out_g),
             [str(bin_path), "dd", f"if={c128}", f"of={dd_out_d}", "bs=1M", "status=none"],
             ["dd", f"if={c128}", f"of={dd_out_g}", "bs=1M", "status=none"]),
            ("10. dd conv=ucase bs=256K (64 MiB)", "devnull", (dd_out_d, dd_out_g),
             [str(bin_path), "dd", f"if={c64}", f"of={dd_out_d}", "bs=256K", "conv=ucase", "status=none"],
             ["dd", f"if={c64}", f"of={dd_out_g}", "bs=256K", "conv=ucase", "status=none"]),
            ("11. dd conv=swab bs=256K (64 MiB)", "devnull", (dd_out_d, dd_out_g),
             [str(bin_path), "dd", f"if={c64}", f"of={dd_out_d}", "bs=256K", "conv=swab", "status=none"],
             ["dd", f"if={c64}", f"of={dd_out_g}", "bs=256K", "conv=swab", "status=none"]),
            ("12. sed s/WARN/ALERT/g (64 MiB)", "devnull", None,
             [str(bin_path), "sed", "s/WARN/ALERT/g", str(c64)],
             ["sed", "s/WARN/ALERT/g", str(c64)]),
            ("13. sed y/a-z/A-Z/ translit (64 MiB)", "devnull", None,
             [str(bin_path), "sed", "y/abcdefghijklmnopqrstuvwxyz/ABCDEFGHIJKLMNOPQRSTUVWXYZ/", str(c64)],
             ["sed", "y/abcdefghijklmnopqrstuvwxyz/ABCDEFGHIJKLMNOPQRSTUVWXYZ/", str(c64)]),
        ]

        results = []
        for name, mode, fpair, d_cmd, g_cmd in cases:
            # 1. Verify exact SHA-256 byte-for-byte parity OUTSIDE timing!
            if fpair is not None:
                for p in fpair:
                    if p.exists():
                        p.unlink()
                if subprocess.run(d_cmd, stderr=subprocess.DEVNULL, env=ENV_C).returncode != 0:
                    raise RuntimeError(f"Verify DewBox failed: {name}")
                if subprocess.run(g_cmd, stderr=subprocess.DEVNULL, env=ENV_C).returncode != 0:
                    raise RuntimeError(f"Verify GNU failed: {name}")
                hd, nd = sha256_file(fpair[0])
                hg, ng = sha256_file(fpair[1])
            else:
                hd, nd = sha256_cmd_stdout(d_cmd)
                hg, ng = sha256_cmd_stdout(g_cmd)
            if hd != hg or nd != ng:
                raise RuntimeError(f"SHA-256 MISMATCH on {name}: dew=({nd}, {hd[:12]}) gnu=({ng}, {hg[:12]})")

            # 2. Time both implementations cleanly
            if mode == "pipe":
                td_s = bench_pipe_drain(d_cmd, runs=5)
                tg_s = bench_pipe_drain(g_cmd, runs=5)
            else:
                td_s = bench_devnull(d_cmd, runs=5)
                tg_s = bench_devnull(g_cmd, runs=5)

            speedup = tg_s / td_s if td_s > 0 else 0.0
            out_mib = nd / (1024.0 * 1024.0)
            results.append((name, out_mib, td_s * 1000.0, tg_s * 1000.0, speedup))

        geo = 1.0
        for r in results:
            geo *= r[4]
        geo = geo ** (1.0 / len(results))
        pct = (geo - 1.0) * 100.0
        verdict = (
            f"DewBox is {pct:.1f}% faster overall (geomean {geo:.2f}x) than GNU coreutils 9.12 / GNU sed 4.10 across 13 SHA-256-verified workloads."
            if geo >= 1.0
            else f"DewBox is {-pct:.1f}% slower overall (geomean {geo:.2f}x) than GNU coreutils 9.12 / GNU sed 4.10 across 13 SHA-256-verified workloads."
        )
        print(verdict)
        print()
        print(f"{'Workload':<38s} {'Out MiB':>8s} {'DewBox':>9s} {'GNU':>9s} {'Speedup':>8s}  SHA-256")
        print("-" * 86)
        for name, out_mib, dm, gm, sp in results:
            print(f"{name:<38s} {out_mib:7.2f}  {dm:7.2f}ms {gm:7.2f}ms {sp:6.2f}x  MATCH")


if __name__ == "__main__":
    main()
