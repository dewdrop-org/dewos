#!/usr/bin/env python3
"""Head-to-head benchmark suite: DewDiff vs GNU diff 3.12 (LC_ALL=C, TZ=UTC)."""

from __future__ import annotations

import os
import pathlib
import statistics
import subprocess
import sys
import tempfile
import time

ROOT = pathlib.Path(__file__).resolve().parent.parent
DEWDIFF = ROOT / "build" / "dewdiff" / "dewdiff"
ENV_C = {**os.environ, "LC_ALL": "C", "TZ": "UTC"}


def make_lines_corpus(target_bytes: int) -> list[bytes]:
    template = [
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
    out: list[bytes] = []
    cur = 0
    idx = 0
    while cur < target_bytes:
        ln = f"{idx:07d} ".encode() + template[idx % len(template)]
        out.append(ln)
        cur += len(ln)
        idx += 1
    return out


def bench_cmd(cmd: list[str], runs: int = 7) -> tuple[float, int, bytes]:
    # Warmup (always PIPE so neither tool short-circuits on /dev/null)
    p0 = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, env=ENV_C)
    if p0.returncode not in (0, 1):
        raise RuntimeError(f"Command failed rc={p0.returncode}: {cmd}")
    times: list[float] = []
    for _ in range(runs):
        t0 = time.perf_counter()
        p = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, env=ENV_C)
        t1 = time.perf_counter()
        if p.returncode != p0.returncode:
            raise RuntimeError(f"Inconsistent rc: {p.returncode} vs {p0.returncode}")
        times.append(t1 - t0)
    return statistics.median(times), p0.returncode, p0.stdout


def verify_bench_parity(
    name: str,
    flags: list[str],
    operands: list[str],
    rc_dd: int,
    out_dd: bytes,
    rc_gd: int,
    out_gd: bytes,
    work_dir: pathlib.Path,
) -> str:
    if rc_dd != rc_gd:
        raise RuntimeError(f"RC mismatch on {name}: dewdiff={rc_dd} gnudiff={rc_gd}")
    if out_dd == out_gd:
        # Also verify GNU patch reconstructs file B on single-file exact diffs!
        if rc_dd == 1 and "-q" not in flags and "-r" not in flags and "-i" not in flags and "-w" not in flags:
            pf = work_dir / "bench.diff"
            of = work_dir / "bench.patched"
            pf.write_bytes(out_dd)
            if of.exists():
                of.unlink()
            pr = subprocess.run(
                ["patch", "--binary", "-s", "--batch", "--fuzz=0", "-o", str(of), operands[0], str(pf)],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                env=ENV_C,
            )
            if pr.returncode != 0 or of.read_bytes() != pathlib.Path(operands[1]).read_bytes():
                raise RuntimeError(f"GNU patch verification failed on {name} (rc={pr.returncode})")
            return "EXACT+PATCH"
        return "EXACT"
    # Fallback: if tie-breaking differs on non-exact flags, require clean GNU patch reconstruction
    if rc_dd == 1 and "-q" not in flags and "-r" not in flags:
        pf = work_dir / "bench.diff"
        of = work_dir / "bench.patched"
        pf.write_bytes(out_dd)
        if of.exists():
            of.unlink()
        pr = subprocess.run(
            ["patch", "--binary", "-s", "--batch", "--fuzz=0", "-o", str(of), operands[0], str(pf)],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env=ENV_C,
        )
        if pr.returncode != 0:
            raise RuntimeError(f"Output mismatch and patch failed on {name}: dd={len(out_dd)}B gd={len(out_gd)}B")
        chk = subprocess.run(["diff", *flags, str(of), operands[1]], stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=ENV_C)
        if chk.returncode != 0:
            raise RuntimeError(f"Patched output differs on {name}!")
        return "PATCH_OK"
    raise RuntimeError(f"Exact stdout mismatch on {name}: dewdiff={len(out_dd)}B gnudiff={len(out_gd)}B")


def main() -> None:
    if not DEWDIFF.exists():
        print(f"Missing binary: {DEWDIFF}", file=sys.stderr)
        sys.exit(1)

    with tempfile.TemporaryDirectory() as td:
        d = pathlib.Path(td)

        # 64 MiB corpus (two distinct files with different inodes so neither short-circuits on st_ino!)
        lines_64 = make_lines_corpus(64 * 1024 * 1024)
        f64_a = d / "file64_a.log"
        f64_same = d / "file64_same.log"
        f64_mid10 = d / "file64_mid10.log"
        f64_spread10 = d / "file64_spread10.log"

        raw64 = b"".join(lines_64)
        f64_a.write_bytes(raw64)
        f64_same.write_bytes(raw64)

        # 10 localized edits in the middle of 64 MiB
        mid_lines = list(lines_64)
        mid = len(mid_lines) // 2
        for k in range(10):
            mid_lines[mid + k * 20] = f"EDITED_MIDDLE_{k:02d} line modified in 64MiB corpus\n".encode()
        f64_mid10.write_bytes(b"".join(mid_lines))

        # 10 spread edits across 64 MiB
        spread_lines = list(lines_64)
        step = len(spread_lines) // 11
        for k in range(1, 11):
            spread_lines[k * step] = f"EDITED_SPREAD_{k:02d} line modified across 64MiB corpus\n".encode()
        f64_spread10.write_bytes(b"".join(spread_lines))

        # 8 MiB moderate edits (~80K lines, 400 scattered edits)
        lines_8 = make_lines_corpus(8 * 1024 * 1024)
        f8_a = d / "file8_a.log"
        f8_mod = d / "file8_mod.log"
        f8_ci = d / "file8_ci.log"
        f8_ws = d / "file8_ws.log"
        f8_a.write_bytes(b"".join(lines_8))

        mod_lines = list(lines_8)
        mstep = max(1, len(mod_lines) // 400)
        for k in range(0, len(mod_lines), mstep):
            if k % 3 == 0:
                mod_lines[k] = b"MODIFIED: " + mod_lines[k]
            elif k % 3 == 1:
                mod_lines[k] = b""
            else:
                mod_lines[k] = mod_lines[k] + b"INSERTED_EXTRA_LINE\n"
        f8_mod.write_bytes(b"".join(mod_lines))

        # 8 MiB case-flipped + 20 real diffs for -i -u
        ci_lines = [ln.upper() if (i % 5 == 0) else ln for i, ln in enumerate(lines_8)]
        for k in range(1, 21):
            ci_lines[k * (len(ci_lines) // 22)] = f"CASE_DIFF_MARKER_{k}\n".encode()
        f8_ci.write_bytes(b"".join(ci_lines))

        # 8 MiB whitespace-perturbed + 20 real diffs for -w -u
        ws_lines = [ln.replace(b" ", b"  ") if (i % 5 == 0) else ln for i, ln in enumerate(lines_8)]
        for k in range(1, 21):
            ws_lines[k * (len(ws_lines) // 22)] = f"SPACE_DIFF_MARKER_{k}\n".encode()
        f8_ws.write_bytes(b"".join(ws_lines))

        # Recursive directory tree: 200 files across 10 subdirs (~4 MiB total, 25 modified files)
        tree_a = d / "tree_a"
        tree_b = d / "tree_b"
        base_chunk = b"".join(lines_8[:200])
        for sd in range(10):
            (tree_a / f"pkg_{sd:02d}").mkdir(parents=True)
            (tree_b / f"pkg_{sd:02d}").mkdir(parents=True)
            for fn in range(20):
                p_a = tree_a / f"pkg_{sd:02d}" / f"mod_{fn:02d}.dew"
                p_b = tree_b / f"pkg_{sd:02d}" / f"mod_{fn:02d}.dew"
                p_a.write_bytes(base_chunk)
                if (sd * 20 + fn) % 8 == 0:
                    p_b.write_bytes(base_chunk[:1000] + b"// CHANGED LINE\n" + base_chunk[1000:])
                else:
                    p_b.write_bytes(base_chunk)

        size64_mb = f64_a.stat().st_size / (1024.0 * 1024.0)
        size8_mb = f8_a.stat().st_size / (1024.0 * 1024.0)
        print(f"Benchmarks in RAM tmpfs/page-cache (64MiB={size64_mb:.1f} MiB / {len(lines_64):,} lines; 8MiB={size8_mb:.1f} MiB / {len(lines_8):,} lines)")
        print()

        cases = [
            ("1. 64 MiB identical (default)", [], [str(f64_a), str(f64_same)]),
            ("2. 64 MiB identical (-q brief)", ["-q"], [str(f64_a), str(f64_same)]),
            ("3. 64 MiB 10 mid edits (-u)", ["-u"], [str(f64_a), str(f64_mid10)]),
            ("4. 64 MiB 10 spread edits (-u)", ["-u"], [str(f64_a), str(f64_spread10)]),
            ("5. 64 MiB 10 spread edits (-q)", ["-q"], [str(f64_a), str(f64_spread10)]),
            ("6. 8 MiB moderate 400 edits (-u)", ["-u"], [str(f8_a), str(f8_mod)]),
            ("7. 8 MiB moderate 400 edits (normal)", [], [str(f8_a), str(f8_mod)]),
            ("8. 8 MiB ignore-case (-i -u)", ["-i", "-u"], [str(f8_a), str(f8_ci)]),
            ("9. 8 MiB ignore-all-space (-w -u)", ["-w", "-u"], [str(f8_a), str(f8_ws)]),
            ("10. Recursive tree 200 files (-r -u)", ["-r", "-u"], [str(tree_a), str(tree_b)]),
        ]

        hdr = f"{'Workload':<38} | {'DewDiff':>10} | {'GNU diff':>10} | {'Speedup':>9} | {'RC':>2} | {'Out B':>8} | {'Parity':<11}"
        print(hdr)
        print("-" * len(hdr))

        speedups: list[float] = []
        for name, flags, operands in cases:
            t_dd, rc_dd, out_dd = bench_cmd([str(DEWDIFF), *flags, *operands])
            t_gd, rc_gd, out_gd = bench_cmd(["diff", *flags, *operands])
            parity = verify_bench_parity(name, flags, operands, rc_dd, out_dd, rc_gd, out_gd, d)
            sp = t_gd / t_dd
            speedups.append(sp)
            print(
                f"{name:<38} | {t_dd*1000:8.2f}ms | {t_gd*1000:8.2f}ms | {sp:8.2f}x | {rc_dd:2d} | {len(out_dd):8d} | {parity:<11}"
            )

        gm = 1.0
        for s in speedups:
            gm *= s
        gm **= 1.0 / len(speedups)
        print("-" * len(hdr))
        pct = (gm - 1.0) * 100.0
        if gm >= 1.0:
            print(f"Geomean: DewDiff is {gm:.2f}x faster ({pct:.1f}% faster overall) than GNU diff 3.12!")
        else:
            print(f"Geomean: DewDiff is {1.0/gm:.2f}x slower ({(1.0/gm - 1.0)*100.0:.1f}% slower overall) than GNU diff 3.12.")


if __name__ == "__main__":
    main()
