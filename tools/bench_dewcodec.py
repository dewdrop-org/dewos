#!/usr/bin/env python3
"""Throughput benchmark suite (64-128 MiB):
  - dewbase64 vs /usr/bin/base64
  - dewtr     vs LC_ALL=C /usr/bin/tr
  - dewxxd    throughput (normal dump, -p plain, -p -c 0, -r -p, -r normal)
"""

from __future__ import annotations

import os
import pathlib
import statistics
import subprocess
import sys
import tempfile
import time

ROOT = pathlib.Path(__file__).resolve().parent.parent
DEWBASE64 = ROOT / "build" / "dewbase64" / "dewbase64"
DEWTR = ROOT / "build" / "dewtr" / "dewtr"
DEWXXD = ROOT / "build" / "dewxxd" / "dewxxd"

ENV_C = dict(os.environ, LC_ALL="C")


def bench_file_cmd(cmd: list[str], stdin_path: pathlib.Path | None = None, runs: int = 5) -> tuple[float, int]:
    """Run command with output redirected to a temp file (avoids /dev/null short-circuits & pipe stalls)."""
    with tempfile.NamedTemporaryFile(delete=False) as out_f:
        out_path = pathlib.Path(out_f.name)
    try:
        # Warmup
        if stdin_path is not None:
            with open(stdin_path, "rb") as fin, open(out_path, "wb") as fout:
                p = subprocess.run(cmd, stdin=fin, stdout=fout, stderr=subprocess.DEVNULL, env=ENV_C)
        else:
            with open(out_path, "wb") as fout:
                p = subprocess.run(cmd, stdout=fout, stderr=subprocess.DEVNULL, env=ENV_C)
        if p.returncode != 0:
            raise RuntimeError(f"Command failed rc={p.returncode}: {cmd}")
        out_size = out_path.stat().st_size

        times: list[float] = []
        for _ in range(runs):
            t0 = time.perf_counter()
            if stdin_path is not None:
                with open(stdin_path, "rb") as fin, open(out_path, "wb") as fout:
                    p = subprocess.run(cmd, stdin=fin, stdout=fout, stderr=subprocess.DEVNULL, env=ENV_C)
            else:
                with open(out_path, "wb") as fout:
                    p = subprocess.run(cmd, stdout=fout, stderr=subprocess.DEVNULL, env=ENV_C)
            t1 = time.perf_counter()
            if p.returncode != 0:
                raise RuntimeError(f"Command failed rc={p.returncode}: {cmd}")
            times.append(t1 - t0)
        return statistics.median(times), out_size
    finally:
        out_path.unlink(missing_ok=True)


def main() -> None:
    for b in (DEWBASE64, DEWTR, DEWXXD):
        if not b.exists():
            print(f"Missing binary: {b}", file=sys.stderr)
            sys.exit(1)

    with tempfile.TemporaryDirectory() as td:
        tdir = pathlib.Path(td)

        # Create 64 MiB binary corpus (for base64/xxd) and 128 MiB mixed ASCII text corpus (for tr)
        bin_64m = tdir / "data_64m.bin"
        chunk_1m = os.urandom(1024 * 1024)
        with open(bin_64m, "wb") as f:
            for _ in range(64):
                f.write(chunk_1m)
        sz_64m = bin_64m.stat().st_size
        gb_64m = sz_64m / (1024.0 ** 3)

        # Pre-encode wrapped and unwrapped base64 files for decode benchmark
        b64_wrap_f = tdir / "data_64m_wrap.b64"
        b64_raw_f = tdir / "data_64m_raw.b64"
        with open(b64_wrap_f, "wb") as fout:
            subprocess.run([str(DEWBASE64), str(bin_64m)], stdout=fout, check=True)
        with open(b64_raw_f, "wb") as fout:
            subprocess.run([str(DEWBASE64), "-w0", str(bin_64m)], stdout=fout, check=True)
        gb_b64_w = b64_wrap_f.stat().st_size / (1024.0 ** 3)
        gb_b64_r = b64_raw_f.stat().st_size / (1024.0 ** 3)

        # 128 MiB realistic ASCII text corpus for dewtr vs GNU tr
        txt_128m = tdir / "text_128m.txt"
        sample_block = (
            b"2027-01-01T12:00:01Z INFO  kernel::vmm: mapped page 0xffff800000100000 flags=RWX_NO\r\n"
            b"The Quick Brown Fox Jumps Over The Lazy Dog 0123456789   extra   spaces  here!\r\n"
            b"    let res = compute_checksum_u32(hdr_ptr, payload_len, 0x9e3779b9u32);\r\n"
            b"static inline uint64_t fast_hash(uint64_t s, uint64_t w) { return (s ^ w) * 11400714819323198485ULL; }\r\n"
        ) * 256  # ~87 KiB
        reps = (128 * 1024 * 1024) // len(sample_block)
        with open(txt_128m, "wb") as f:
            for _ in range(reps):
                f.write(sample_block)
        sz_128m = txt_128m.stat().st_size
        gb_128m = sz_128m / (1024.0 ** 3)

        print(f"=== 1. dewbase64 vs /usr/bin/base64 (64 MiB binary input) ===")
        hdr = f"{'Workload':<34} | {'dewbase64':>10} | {'GNU base64':>10} | {'Speedup':>8} | {'Dew GB/s':>8}"
        print(hdr)
        print("-" * len(hdr))
        b64_cases = [
            ("encode default (-w 76)", [str(DEWBASE64), str(bin_64m)], ["/usr/bin/base64", str(bin_64m)], gb_64m),
            ("encode unwrapped (-w 0)", [str(DEWBASE64), "-w0", str(bin_64m)], ["/usr/bin/base64", "-w0", str(bin_64m)], gb_64m),
            ("decode wrapped (-d)", [str(DEWBASE64), "-d", str(b64_wrap_f)], ["/usr/bin/base64", "-d", str(b64_wrap_f)], gb_b64_w),
            ("decode unwrapped (-d)", [str(DEWBASE64), "-d", str(b64_raw_f)], ["/usr/bin/base64", "-d", str(b64_raw_f)], gb_b64_r),
        ]
        b64_speedups: list[float] = []
        for name, dcmd, gcmd, gbytes in b64_cases:
            td_s, od = bench_file_cmd(dcmd)
            tg_s, og = bench_file_cmd(gcmd)
            assert od == og, f"size mismatch on {name}: {od} vs {og}"
            sp = tg_s / td_s
            b64_speedups.append(sp)
            print(f"{name:<34} | {td_s*1000:8.2f}ms | {tg_s*1000:8.2f}ms | {sp:7.2f}x | {gbytes/td_s:7.2f}")
        gm_b64 = 1.0
        for s in b64_speedups:
            gm_b64 *= s
        gm_b64 **= 1.0 / len(b64_speedups)
        print(f"Geomean speedup vs GNU base64: {gm_b64:.2f}x\n")

        print(f"=== 2. dewtr vs LC_ALL=C /usr/bin/tr ({sz_128m/(1024*1024):.1f} MiB ASCII text input) ===")
        hdr2 = f"{'Workload':<34} | {'dewtr':>10} | {'GNU tr':>10} | {'Speedup':>8} | {'Dew GB/s':>8}"
        print(hdr2)
        print("-" * len(hdr2))
        tr_cases = [
            ("case-flip (a-z -> A-Z)", ["a-z", "A-Z"]),
            ("class case ([:lower:]->[:upper:])", ["[:lower:]", "[:upper:]"]),
            ("single swap (' ' -> '_')", [" ", "_"]),
            ("range const ('0-9' -> 'X')", ["0-9", "X"]),
            ("256B LUT (ROT13)", ["A-Za-z", "N-ZA-Mn-za-m"]),
            ("sparse delete (-d '\\r')", ["-d", "\r"]),
            ("few-byte delete (-d ' \\t\\r')", ["-d", " \t\r"]),
            ("single squeeze (-s ' ')", ["-s", " "]),
        ]
        tr_speedups: list[float] = []
        for name, args in tr_cases:
            td_s, od = bench_file_cmd([str(DEWTR), *args], stdin_path=txt_128m)
            tg_s, og = bench_file_cmd(["/usr/bin/tr", *args], stdin_path=txt_128m)
            assert od == og, f"size mismatch on {name}: {od} vs {og}"
            sp = tg_s / td_s
            tr_speedups.append(sp)
            print(f"{name:<34} | {td_s*1000:8.2f}ms | {tg_s*1000:8.2f}ms | {sp:7.2f}x | {gb_128m/td_s:7.2f}")
        gm_tr = 1.0
        for s in tr_speedups:
            gm_tr *= s
        gm_tr **= 1.0 / len(tr_speedups)
        print(f"Geomean speedup vs GNU tr: {gm_tr:.2f}x\n")

        print(f"=== 3. dewxxd throughput (64 MiB binary input) ===")
        xxd_plain_f = tdir / "data_64m.hex"
        xxd_norm_f = tdir / "data_64m.xxd"
        with open(xxd_plain_f, "wb") as fout:
            subprocess.run([str(DEWXXD), "-p", "-c", "0", str(bin_64m)], stdout=fout, check=True)
        with open(xxd_norm_f, "wb") as fout:
            subprocess.run([str(DEWXXD), str(bin_64m)], stdout=fout, check=True)
        gb_xp = xxd_plain_f.stat().st_size / (1024.0 ** 3)
        gb_xn = xxd_norm_f.stat().st_size / (1024.0 ** 3)

        hdr3 = f"{'Workload':<34} | {'dewxxd':>10} | {'Input GB/s':>10} | {'Out MiB':>9}"
        print(hdr3)
        print("-" * len(hdr3))
        for name, cmd, gbytes in [
            ("default 16B dump (SIMD+SWAR)", [str(DEWXXD), str(bin_64m)], gb_64m),
            ("plain hex -p (wrap 30)", [str(DEWXXD), "-p", str(bin_64m)], gb_64m),
            ("plain hex -p -c 0 (raw SIMD+SWAR)", [str(DEWXXD), "-p", "-c", "0", str(bin_64m)], gb_64m),
            ("revert plain -r -p (SIMD+SWAR)", [str(DEWXXD), "-r", "-p", str(xxd_plain_f)], gb_xp),
            ("revert normal -r", [str(DEWXXD), "-r", str(xxd_norm_f)], gb_xn),
        ]:
            td_s, od = bench_file_cmd(cmd)
            print(f"{name:<34} | {td_s*1000:8.2f}ms | {gbytes/td_s:9.2f} | {od/(1024*1024):8.1f}")


if __name__ == "__main__":
    main()
