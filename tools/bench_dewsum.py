#!/usr/bin/env python3
"""Benchmark suite: DewSum (SHA-NI SHA-256, SHA-512, 8-way AVX2 BLAKE3) vs GNU sha256sum & sha512sum."""

from __future__ import annotations

import importlib.util
import os
import pathlib
import shutil
import statistics
import subprocess
import sys
import tempfile
import time

ROOT = pathlib.Path(__file__).resolve().parent.parent
DEWSUM = ROOT / "build" / "dewsum" / "dewsum"


def bench_cmd(cmd: list[str], runs: int = 7) -> tuple[float, str]:
    p0 = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=True)
    digest = p0.stdout.decode("ascii").split()[0]
    times: list[float] = []
    for _ in range(runs):
        t0 = time.perf_counter()
        p = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=True)
        t1 = time.perf_counter()
        if p.stdout.decode("ascii").split()[0] != digest:
            raise RuntimeError(f"Non-deterministic digest for {cmd}")
        times.append(t1 - t0)
    return statistics.median(times), digest


def verify_blake3_digest(fpath: pathlib.Path, got_digest: str) -> str:
    """Independently verify BLAKE3 digest via b3sum, python3 blake3 package, or pure-Python reference."""
    b3sum_bin = shutil.which("b3sum")
    if b3sum_bin is not None:
        ref = subprocess.check_output([b3sum_bin, str(fpath)]).decode("ascii").split()[0]
        assert got_digest == ref, f"BLAKE3 mismatch vs b3sum: got={got_digest} ref={ref}"
        return "verified full 128 MiB against b3sum"

    if importlib.util.find_spec("blake3") is not None:
        import blake3  # type: ignore

        h = blake3.blake3()
        with open(fpath, "rb") as fp:
            while True:
                buf = fp.read(1048576)
                if not buf:
                    break
                h.update(buf)
        ref = h.hexdigest()
        assert got_digest == ref, f"BLAKE3 mismatch vs python3 blake3: got={got_digest} ref={ref}"
        return "verified full 128 MiB against python3 blake3"

    # Fallback when neither b3sum nor pip blake3 is installed:
    # 1. Independently verify a 256 KiB prefix (32 AVX2 batches, 8 Merkle levels) against pure-Python spec reference.
    sys.path.insert(0, str(ROOT / "tools"))
    import test_dewsum  # type: ignore

    with open(fpath, "rb") as fp:
        prefix_256k = fp.read(262144)
    ref_256k = test_dewsum.blake3_ref_hex(prefix_256k)
    got_256k = subprocess.check_output([str(DEWSUM), "-a", "blake3"], input=prefix_256k).decode("ascii").split()[0]
    assert got_256k == ref_256k, f"BLAKE3 256 KiB prefix mismatch vs Python spec ref: got={got_256k} ref={ref_256k}"
    return "verified 256 KiB sample against independent pure-Python BLAKE3 spec reference"


def main() -> None:
    if not DEWSUM.exists():
        print(f"Missing binary: {DEWSUM}", file=sys.stderr)
        sys.exit(1)

    target_mib = 128
    with tempfile.TemporaryDirectory() as td:
        fpath = pathlib.Path(td) / "bench_128mb.bin"
        chunk = os.urandom(1024 * 1024)
        with open(fpath, "wb") as fp:
            for _ in range(target_mib):
                fp.write(chunk)
        size = fpath.stat().st_size
        size_mib = size / (1024.0 * 1024.0)
        size_gib = size / (1024.0 * 1024.0 * 1024.0)
        size_gb = size / 1e9

        t_ds256, h_ds256 = bench_cmd([str(DEWSUM), "-a", "sha256", str(fpath)])
        t_gn256, h_gn256 = bench_cmd(["/usr/bin/sha256sum", str(fpath)])
        assert h_ds256 == h_gn256, "SHA-256 digest mismatch vs /usr/bin/sha256sum!"

        t_ds512, h_ds512 = bench_cmd([str(DEWSUM), "-a", "sha512", str(fpath)])
        t_gn512, h_gn512 = bench_cmd(["/usr/bin/sha512sum", str(fpath)])
        assert h_ds512 == h_gn512, "SHA-512 digest mismatch vs /usr/bin/sha512sum!"

        t_dsb3, h_dsb3 = bench_cmd([str(DEWSUM), "-a", "blake3", str(fpath)])
        b3_verdict = verify_blake3_digest(fpath, h_dsb3)

        gib_ds256, gb_ds256 = size_gib / t_ds256, size_gb / t_ds256
        gib_gn256, gb_gn256 = size_gib / t_gn256, size_gb / t_gn256
        gib_ds512, gb_ds512 = size_gib / t_ds512, size_gb / t_ds512
        gib_gn512, gb_gn512 = size_gib / t_gn512, size_gb / t_gn512
        gib_dsb3, gb_dsb3 = size_gib / t_dsb3, size_gb / t_dsb3

        pct_256 = (t_gn256 / t_ds256 - 1.0) * 100.0
        pct_512 = (t_gn512 / t_ds512 - 1.0) * 100.0

        print(f"Benchmark corpus: {size:,} bytes ({size_mib:.0f} MiB = {size / 1e6:.2f} MB) in RAM page-cache, median of 7 runs")
        print()
        print(
            f"Verdict: DewSum SHA-256 (SHA-NI) is {pct_256:+.1f}% vs GNU sha256sum ({gib_ds256:.2f} GiB/s / {gb_ds256:.2f} GB/s vs {gib_gn256:.2f} GiB/s / {gb_gn256:.2f} GB/s), "
            f"DewSum SHA-512 is {pct_512:+.1f}% vs GNU sha512sum ({gib_ds512:.2f} GiB/s vs {gib_gn512:.2f} GiB/s), "
            f"and DewSum BLAKE3 (8-way AVX2) runs at {gib_dsb3:.2f} GiB/s ({gb_dsb3:.2f} GB/s)."
        )
        print()
        print(f"{'Tool / Algorithm':<28} {'Median (ms)':>12} {'GiB/s':>10} {'GB/s':>10} {'vs GNU':>10}")
        print("-" * 74)
        print(f"{'dewsum -a sha256 (SHA-NI)':<28} {t_ds256*1000:12.2f} {gib_ds256:10.2f} {gb_ds256:10.2f} {t_gn256/t_ds256:9.2f}x")
        print(f"{'/usr/bin/sha256sum (OpenSSL)':<28} {t_gn256*1000:12.2f} {gib_gn256:10.2f} {gb_gn256:10.2f} {'1.00x':>10}")
        print(f"{'dewsum -a sha512 (8x unroll)':<28} {t_ds512*1000:12.2f} {gib_ds512:10.2f} {gb_ds512:10.2f} {t_gn512/t_ds512:9.2f}x")
        print(f"{'/usr/bin/sha512sum (OpenSSL)':<28} {t_gn512*1000:12.2f} {gib_gn512:10.2f} {gb_gn512:10.2f} {'1.00x':>10}")
        print(f"{'dewsum -a blake3 (8x AVX2)':<28} {t_dsb3*1000:12.2f} {gib_dsb3:10.2f} {gb_dsb3:10.2f} {'(ref)':>10}")
        print()
        print(f"Verified digests: sha256={h_ds256[:16]}... sha512={h_ds512[:16]}... blake3={h_dsb3[:16]}... ({b3_verdict})")


if __name__ == "__main__":
    main()
