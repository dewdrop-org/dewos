#!/usr/bin/env python3
"""Head-to-head benchmark suite: DewFind vs GNU find vs fd on a 50,000+ file directory tree."""

from __future__ import annotations

import os
import pathlib
import shutil
import statistics
import subprocess
import sys
import tempfile
import time

ROOT = pathlib.Path(__file__).resolve().parent.parent
DEWFIND = ROOT / "build" / "dewfind" / "dewfind"
GNU_FIND = "/usr/bin/find"
FD_BIN = shutil.which("fd")


def create_synthetic_tree(root: pathlib.Path, n_top: int = 25, n_sub: int = 20, files_per_leaf: int = 100) -> tuple[int, int]:
    """Create a realistic 50,000+ file nested directory tree (25 * 20 = 500 dirs, 50,000+ files)."""
    exts = [".c", ".h", ".dew", ".rs", ".py", ".txt", ".log", ".md", ".json", ".toml"]
    prefixes = [
        "kernel_vmm_aspace",
        "sched_runq_worker",
        "net_tcp_retransmit",
        "fs_ext2_inode_cache",
        "drv_virtio_ring_desc",
        "sec_cap_audit_policy",
        "uabi_syscall_dispatch",
        "core_math_proof_lemma",
        "mm_slab_page_alloc",
        "arch_x86_64_trap_entry",
    ]
    n_dirs = 1
    n_files = 0
    for i in range(n_top):
        d1 = root / f"module_{i:02d}"
        d1.mkdir()
        n_dirs += 1
        for j in range(n_sub):
            d2 = d1 / f"subpkg_{j:02d}"
            d2.mkdir()
            n_dirs += 1
            for k in range(files_per_leaf):
                ext = exts[k % len(exts)]
                pref = prefixes[(i + j + k) % len(prefixes)]
                if (i * 1000 + j * 100 + k) % 250 == 0:
                    fname = f"{pref}_QuantumNeedleMarker_{i}_{j}_{k}{ext}"
                else:
                    fname = f"{pref}_{i:02d}_{j:02d}_{k:03d}{ext}"
                fp = d2 / fname
                # Touch file via os.open + os.close (fast creation; ensure half of .dew files are >1 KiB for workload 7!)
                fd = os.open(fp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o644)
                if k % 5 == 0 or (k % 20 == 2):
                    os.write(fd, b"x" * 2048)
                os.close(fd)
                n_files += 1
    return n_dirs, n_files


def bench_cmd(cmd: list[str], env: dict[str, str], runs: int = 7) -> tuple[float, int]:
    # Warmup
    p0 = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, env=env)
    if p0.returncode != 0:
        raise RuntimeError(f"Command failed rc={p0.returncode}: {cmd}")
    out_lines = p0.stdout.count(b"\n")
    times: list[float] = []
    for _ in range(runs):
        t0 = time.perf_counter()
        p = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, env=env)
        t1 = time.perf_counter()
        if p.returncode != 0:
            raise RuntimeError(f"Command failed rc={p.returncode}: {cmd}")
        times.append(t1 - t0)
    return statistics.median(times), out_lines


def main() -> None:
    if not DEWFIND.exists():
        print(f"Missing binary: {DEWFIND}", file=sys.stderr)
        sys.exit(1)

    env_c = dict(os.environ)
    env_c["LC_ALL"] = "C"

    with tempfile.TemporaryDirectory() as td:
        tree = pathlib.Path(td) / "bench_tree"
        tree.mkdir()
        t_gen0 = time.perf_counter()
        n_dirs, n_files = create_synthetic_tree(tree, n_top=25, n_sub=20, files_per_leaf=100)
        t_gen1 = time.perf_counter()
        total_entries = n_dirs + n_files
        r = str(tree)
        print(f"Synthetic tree: {n_files:,} files + {n_dirs:,} dirs = {total_entries:,} entries (created in {t_gen1 - t_gen0:.2f}s)")
        print()

        # Benchmark workloads: (name, dewfind_cmd, gnufind_cmd, fd_1t_cmd, fd_mt_cmd)
        cases = [
            (
                "1. Full tree walk (default print)",
                [str(DEWFIND), r],
                [GNU_FIND, r],
                [FD_BIN, "-H", "-I", "-j1", ".", r] if FD_BIN else None,
                [FD_BIN, "-H", "-I", ".", r] if FD_BIN else None,
            ),
            (
                "2. Suffix glob (-name '*.dew', 10%)",
                [str(DEWFIND), r, "-name", "*.dew"],
                [GNU_FIND, r, "-name", "*.dew"],
                [FD_BIN, "-H", "-I", "-j1", "-g", "*.dew", r] if FD_BIN else None,
                [FD_BIN, "-H", "-I", "-g", "*.dew", r] if FD_BIN else None,
            ),
            (
                "3. Rare substring (-name '*QuantumNeedle*')",
                [str(DEWFIND), r, "-name", "*QuantumNeedle*"],
                [GNU_FIND, r, "-name", "*QuantumNeedle*"],
                [FD_BIN, "-H", "-I", "-j1", "-g", "*QuantumNeedle*", r] if FD_BIN else None,
                [FD_BIN, "-H", "-I", "-g", "*QuantumNeedle*", r] if FD_BIN else None,
            ),
            (
                "4. Rare CI substr (-iname '*quantumneedle*')",
                [str(DEWFIND), r, "-iname", "*quantumneedle*"],
                [GNU_FIND, r, "-iname", "*quantumneedle*"],
                [FD_BIN, "-H", "-I", "-j1", "-i", "-g", "*quantumneedle*", r] if FD_BIN else None,
                [FD_BIN, "-H", "-I", "-i", "-g", "*quantumneedle*", r] if FD_BIN else None,
            ),
            (
                "5. Type filter (-type f)",
                [str(DEWFIND), r, "-type", "f"],
                [GNU_FIND, r, "-type", "f"],
                [FD_BIN, "-H", "-I", "-j1", "-t", "f", ".", r] if FD_BIN else None,
                [FD_BIN, "-H", "-I", "-t", "f", ".", r] if FD_BIN else None,
            ),
            (
                "6. Type + Suffix (-type f -name '*.dew')",
                [str(DEWFIND), r, "-type", "f", "-name", "*.dew"],
                [GNU_FIND, r, "-type", "f", "-name", "*.dew"],
                [FD_BIN, "-H", "-I", "-j1", "-t", "f", "-g", "*.dew", r] if FD_BIN else None,
                [FD_BIN, "-H", "-I", "-t", "f", "-g", "*.dew", r] if FD_BIN else None,
            ),
            (
                "7. Short-circuit lazy stat (-name '*.dew' -size +1k)",
                [str(DEWFIND), r, "-name", "*.dew", "-size", "+1k"],
                [GNU_FIND, r, "-name", "*.dew", "-size", "+1k"],
                [FD_BIN, "-H", "-I", "-j1", "-g", "*.dew", "-S", "+1k", r] if FD_BIN else None,
                [FD_BIN, "-H", "-I", "-g", "*.dew", "-S", "+1k", r] if FD_BIN else None,
            ),
            (
                "8. Boolean expr ((-name '*.dew' -o -name '*.rs') ! -name '*00*')",
                [str(DEWFIND), r, "(", "-name", "*.dew", "-o", "-name", "*.rs", ")", "!", "-name", "*00*"],
                [GNU_FIND, r, "(", "-name", "*.dew", "-o", "-name", "*.rs", ")", "!", "-name", "*00*"],
                None,
                None,
            ),
            (
                "9. Post-order traversal (-depth -name '*.dew')",
                [str(DEWFIND), r, "-depth", "-name", "*.dew"],
                [GNU_FIND, r, "-depth", "-name", "*.dew"],
                None,
                None,
            ),
        ]

        header = (
            f"{'Workload':<58} | {'DewFind':>9} | {'GNU find':>9} | {'vs find':>8} | "
            f"{'fd -j1':>9} | {'vs fd-j1':>8} | {'fd (MT)':>9}"
        )
        print(header)
        print("-" * len(header))

        ratios_find: list[float] = []
        ratios_fd1: list[float] = []
        for name, df_cmd, gf_cmd, fd1_cmd, fdmt_cmd in cases:
            t_df, n_df = bench_cmd(df_cmd, env_c)
            t_gf, n_gf = bench_cmd(gf_cmd, env_c)
            if n_df != n_gf:
                print(f"WARNING: line count mismatch on {name}: dewfind={n_df} vs find={n_gf}", file=sys.stderr)
            vs_find = t_df / t_gf
            ratios_find.append(vs_find)

            if fd1_cmd is not None and fdmt_cmd is not None:
                t_fd1, _ = bench_cmd(fd1_cmd, env_c)
                t_fdmt, _ = bench_cmd(fdmt_cmd, env_c)
                vs_fd1 = t_df / t_fd1
                ratios_fd1.append(vs_fd1)
                fd1_s = f"{t_fd1*1000:7.2f}ms"
                vs_fd1_s = f"{vs_fd1:7.2f}x"
                fdmt_s = f"{t_fdmt*1000:7.2f}ms"
            else:
                fd1_s = "      N/A"
                vs_fd1_s = "     N/A"
                fdmt_s = "      N/A"

            print(
                f"{name:<58} | {t_df*1000:7.2f}ms | {t_gf*1000:7.2f}ms | {vs_find:7.2f}x | "
                f"{fd1_s:>9} | {vs_fd1_s:>8} | {fdmt_s:>9}"
            )

        gm_find = 1.0
        for x in ratios_find:
            gm_find *= x
        gm_find **= 1.0 / len(ratios_find)

        gm_fd1 = 1.0
        for x in ratios_fd1:
            gm_fd1 *= x
        if ratios_fd1:
            gm_fd1 **= 1.0 / len(ratios_fd1)

        print("-" * len(header))
        pct_find = (1.0 - gm_find) * 100.0
        verdict_find = f"{pct_find:.1f}% faster" if gm_find < 1.0 else f"{(gm_find - 1.0)*100.0:.1f}% slower"
        print(f"Geomean ratio (lower is faster for DewFind): vs GNU find = {gm_find:.3f}x ({verdict_find}, {1.0/gm_find:.2f}x speedup)")
        if ratios_fd1:
            pct_fd1 = (1.0 - gm_fd1) * 100.0
            verdict_fd1 = f"{pct_fd1:.1f}% faster" if gm_fd1 < 1.0 else f"{(gm_fd1 - 1.0)*100.0:.1f}% slower"
            print(f"Geomean ratio vs fd -j1:                     {gm_fd1:.3f}x ({verdict_fd1}, {1.0/gm_fd1:.2f}x speedup)")


if __name__ == "__main__":
    main()
