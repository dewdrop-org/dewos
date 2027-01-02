#!/usr/bin/env python3
"""Head-to-head benchmark suite: DewTar vs GNU tar 1.35 on a ~64 MiB multi-thousand-file + large-binary tree."""

from __future__ import annotations

import os
import pathlib
import random
import shutil
import statistics
import subprocess
import sys
import tempfile
import time

ROOT = pathlib.Path(__file__).resolve().parent.parent
DEWTAR = ROOT / "build" / "dewtar" / "dewtar"
GNU_TAR = "/usr/bin/tar"
ENV_C = {**os.environ, "LC_ALL": "C", "TZ": "UTC"}


def build_bench_tree(root: pathlib.Path) -> tuple[int, int]:
    """Build a realistic ~64 MiB tree: 4,000 small/medium source files (32 MiB) + 8 x 4 MiB large binaries (32 MiB)."""
    root.mkdir(parents=True, exist_ok=True)
    rng = random.Random(1337)
    # 4,000 files across 80 subdirectories (~8 KiB each = ~32 MiB)
    src_chunk = (
        b"// DewOS verified kernel module benchmark source payload\n"
        b"pub fn bench_kernel_step(x: U64, y: U64) -> U64 { (x ^ (y << 7u64)) + 0x9E3779B97F4A7C15u64 }\n"
    ) * 54  # ~8,100 bytes
    total_bytes = 0
    file_count = 0
    for d in range(80):
        sub = root / f"pkg_{d:02d}" / f"mod_{d % 10}"
        sub.mkdir(parents=True, exist_ok=True)
        for f in range(50):
            p = sub / f"unit_{f:03d}.dew"
            p.write_bytes(src_chunk)
            total_bytes += len(src_chunk)
            file_count += 1
    # 8 x 4 MiB binary blobs (32 MiB)
    blobs = root / "assets"
    blobs.mkdir(parents=True, exist_ok=True)
    blob_data = rng.randbytes(4 * 1024 * 1024)
    for b in range(8):
        p = blobs / f"blob_{b}.bin"
        p.write_bytes(blob_data)
        total_bytes += len(blob_data)
        file_count += 1
    return file_count, total_bytes


def bench_runs(fn, setup=None, runs: int = 5) -> float:
    if setup is not None:
        setup()
    fn()  # warmup
    times: list[float] = []
    for _ in range(runs):
        if setup is not None:
            setup()
        t0 = time.perf_counter()
        fn()
        t1 = time.perf_counter()
        times.append(t1 - t0)
    return statistics.median(times)


def main() -> None:
    if not DEWTAR.exists():
        print(f"Missing binary: {DEWTAR}", file=sys.stderr)
        sys.exit(1)

    with tempfile.TemporaryDirectory() as td_str:
        td = pathlib.Path(td_str)
        src = td / "corpus_tree"
        nfiles, total_bytes = build_bench_tree(src)
        total_mb = total_bytes / (1024.0 * 1024.0)

        # Pre-create reference archive with GNU tar so -tf and -xf read the exact same archive!
        ref_arch = td / "reference.tar"
        subprocess.run([GNU_TAR, "-cf", str(ref_arch), "-C", str(src), "."], check=True, env=ENV_C)
        arch_size = ref_arch.stat().st_size
        arch_mb = arch_size / (1024.0 * 1024.0)

        out_dt = td / "out_dewtar.tar"
        out_gt = td / "out_gnutar.tar"
        ext_dir = td / "extract_target"

        def run_create(exe: str, out_path: pathlib.Path, extra: list[str] | None = None) -> None:
            cmd = [exe, "-cf", str(out_path), *(extra or []), "-C", str(src), "."]
            p = subprocess.run(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, env=ENV_C)
            if p.returncode != 0:
                raise RuntimeError(f"create failed rc={p.returncode}: {cmd}")

        def run_list(exe: str, verbose: bool = False) -> None:
            flag = "-tvf" if verbose else "-tf"
            cmd = [exe, flag, str(ref_arch)]
            p = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, env=ENV_C)
            if p.returncode != 0:
                raise RuntimeError(f"list failed rc={p.returncode}: {cmd}")

        def prep_extract_dir() -> None:
            if ext_dir.exists():
                shutil.rmtree(ext_dir)
            ext_dir.mkdir()

        def run_extract(exe: str) -> None:
            cmd = [exe, "-xf", str(ref_arch), "-C", str(ext_dir)]
            p = subprocess.run(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, env=ENV_C)
            if p.returncode != 0:
                raise RuntimeError(f"extract failed rc={p.returncode}: {cmd}")

        def count_tree_files(root: pathlib.Path) -> tuple[int, int]:
            fc = 0
            tb = 0
            for dp, _, fns in os.walk(root):
                for f in fns:
                    st = os.lstat(os.path.join(dp, f))
                    fc += 1
                    tb += st.st_size
            return fc, tb

        workloads = [
            ("1. Create archive (-cf)", lambda: run_create(str(DEWTAR), out_dt), lambda: run_create(GNU_TAR, out_gt), None),
            ("2. Create sorted (-cf --sort=name)", lambda: run_create(str(DEWTAR), out_dt, ["--sort=name"]), lambda: run_create(GNU_TAR, out_gt, ["--sort=name"]), None),
            ("3. List archive (-tf)", lambda: run_list(str(DEWTAR), False), lambda: run_list(GNU_TAR, False), None),
            ("4. List verbose (-tvf)", lambda: run_list(str(DEWTAR), True), lambda: run_list(GNU_TAR, True), None),
            ("5. Extract archive (-xf)", lambda: run_extract(str(DEWTAR)), lambda: run_extract(GNU_TAR), prep_extract_dir),
        ]

        results: list[tuple[str, float, float, float]] = []
        for name, fn_dt, fn_gt, setup_fn in workloads:
            t_dt = bench_runs(fn_dt, setup=setup_fn, runs=5)
            t_gt = bench_runs(fn_gt, setup=setup_fn, runs=5)
            speedup = t_gt / t_dt  # > 1.0 means DewTar is faster
            results.append((name, t_dt, t_gt, speedup))

        # Verify output & extracted-tree parity OUTSIDE timing
        p_dt_t = subprocess.run([str(DEWTAR), "-tf", str(out_dt)], stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=ENV_C, check=True)
        p_gt_t = subprocess.run([GNU_TAR, "-tf", str(out_gt)], stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=ENV_C, check=True)
        if p_dt_t.stdout != p_gt_t.stdout:
            raise RuntimeError("Sorted create (-cf --sort=name) parity mismatch between DewTar and GNU tar!")
        prep_extract_dir()
        run_extract(str(DEWTAR))
        dt_fc, dt_tb = count_tree_files(ext_dir)
        prep_extract_dir()
        run_extract(GNU_TAR)
        gt_fc, gt_tb = count_tree_files(ext_dir)
        if (dt_fc, dt_tb) != (gt_fc, gt_tb) or (dt_fc, dt_tb) != (nfiles, total_bytes):
            raise RuntimeError(f"Extract parity mismatch: dewtar={(dt_fc, dt_tb)} gnu={(gt_fc, gt_tb)} expected={(nfiles, total_bytes)}")

        gm_speedup = 1.0
        for _, _, _, sp in results:
            gm_speedup *= sp
        gm_speedup **= 1.0 / len(results)

        if gm_speedup >= 1.0:
            pct = (gm_speedup - 1.0) * 100.0
            verdict = f"DewTar is {pct:.1f}% faster overall than GNU tar 1.35 ({gm_speedup:.2f}x geometric mean speedup across {len(results)} workloads)."
        else:
            pct = (1.0 - gm_speedup) * 100.0
            verdict = f"DewTar is {pct:.1f}% slower overall than GNU tar 1.35 ({gm_speedup:.2f}x geometric mean)."

        print(verdict)
        print()
        print(f"Dataset: {nfiles:,} files ({total_mb:.1f} MiB data, {arch_mb:.1f} MiB tar archive) in tmpfs/page-cache")
        print()
        hdr = f"{'Workload':<36} | {'DewTar':>10} | {'GNU tar':>10} | {'Speedup':>9} | {'DT MiB/s':>10}"
        print(hdr)
        print("-" * len(hdr))
        for name, t_dt, t_gt, sp in results:
            mbps = arch_mb / t_dt
            print(f"{name:<36} | {t_dt*1000:8.2f}ms | {t_gt*1000:8.2f}ms | {sp:8.2f}x | {mbps:9.1f}")
        print("-" * len(hdr))
        print(f"Geometric mean speedup (higher is faster for DewTar): {gm_speedup:.2f}x")


if __name__ == "__main__":
    main()
