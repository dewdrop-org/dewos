#!/usr/bin/env python3
"""Strict equal-work head-to-head benchmark suite: DewELF vs GNU Binutils 2.47 `readelf` & `nm`."""

from __future__ import annotations

import os
import pathlib
import shutil
import statistics
import subprocess
import sys
import time

ROOT = pathlib.Path(__file__).resolve().parent.parent
DEWELF = ROOT / "build" / "dewelf" / "dewelf"
ENV_C = {**os.environ, "LC_ALL": "C"}


def find_first(candidates: list[str]) -> str | None:
    for c in candidates:
        if c and os.path.isfile(c):
            return os.path.realpath(c)
    return None


def extract_section_headings(text: str) -> list[str]:
    """Extract major top-level readelf category headings to enforce exact category parity."""
    prefixes = (
        "ELF Header:",
        "Section Headers:",
        "Program Headers:",
        "Dynamic section",
        "Relocation section '",
        "No processor specific unwind",
        "Symbol table '",
        "Histogram for `",
        "Version symbols section '",
        "Version definition section '",
        "Version needs section '",
        "No version information",
        "Global Offset Table '",
        "There is no GOT section",
        "There are no section groups",
        "COMDAT group section",
        "Displaying notes found in:",
    )
    out: list[str] = []
    for ln in text.splitlines():
        for p in prefixes:
            if ln.startswith(p):
                out.append(ln.strip())
                break
    return out


def bench_cmd(cmd: list[str], runs: int = 7) -> tuple[float, int, bytes]:
    p0 = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, env=ENV_C)
    if p0.returncode != 0:
        raise RuntimeError(f"Command failed rc={p0.returncode}: {cmd}")
    out_bytes = len(p0.stdout)
    times: list[float] = []
    for _ in range(runs):
        t0 = time.perf_counter()
        p = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, env=ENV_C)
        t1 = time.perf_counter()
        if p.returncode != 0:
            raise RuntimeError(f"Command failed rc={p.returncode}: {cmd}")
        times.append(t1 - t0)
    return statistics.median(times), out_bytes, p0.stdout


def main() -> None:
    if not DEWELF.exists():
        print(f"Missing binary: {DEWELF}", file=sys.stderr)
        sys.exit(1)

    libc = find_first(["/usr/lib/libc.so.6", "/lib/x86_64-linux-gnu/libc.so.6"])
    libpy = find_first(["/usr/lib/libpython3.14.so.1.0", "/usr/lib/libpython3.13.so.1.0", "/usr/lib/libpython3.12.so.1.0", "/usr/bin/python3"])
    dewdrop = find_first([shutil.which("dewdrop") or "", "/home/dev/.dewdrop/dewdrop"])
    libllvm = find_first(["/usr/lib/libLLVM.so.23.1", "/usr/lib/libLLVM.so"])

    # (label, de_cmd, gnu_cmd, runs, mode) where mode is "exact", "lines", or "all"
    cases: list[tuple[str, list[str], list[str], int, str]] = []
    if libc:
        sz = os.path.getsize(libc)
        cases.append((f"readelf -aW libc.so.6 ({sz/1e6:.1f} MB)", [str(DEWELF), "-aW", libc], ["readelf", "-aW", libc], 9, "all"))
        cases.append((f"readelf -rW libc.so.6 (RELR+RELA)", [str(DEWELF), "-rW", libc], ["readelf", "-rW", libc], 9, "lines"))
        cases.append((f"readelf -sW libc.so.6 ({sz/1e6:.1f} MB)", [str(DEWELF), "-sW", libc], ["readelf", "-sW", libc], 9, "lines"))
        cases.append((f"readelf -VW libc.so.6 ({sz/1e6:.1f} MB)", [str(DEWELF), "-VW", libc], ["readelf", "-VW", libc], 9, "lines"))
        cases.append((f"readelf --got-contents libc.so.6", [str(DEWELF), "--got-contents", "-W", libc], ["readelf", "--got-contents", "-W", libc], 9, "lines"))
        cases.append((f"nm -D libc.so.6 ({sz/1e6:.1f} MB)", [str(DEWELF), "--nm", "-D", libc], ["nm", "-D", libc], 9, "exact"))
        cases.append((f"nm -Dn libc.so.6 ({sz/1e6:.1f} MB)", [str(DEWELF), "--nm", "-Dn", libc], ["nm", "-Dn", libc], 9, "exact"))
    if libpy:
        sz = os.path.getsize(libpy)
        name = os.path.basename(libpy)
        cases.append((f"readelf -aW {name} ({sz/1e6:.1f} MB)", [str(DEWELF), "-aW", libpy], ["readelf", "-aW", libpy], 9, "all"))
        cases.append((f"readelf -rW {name} (RELR+RELA)", [str(DEWELF), "-rW", libpy], ["readelf", "-rW", libpy], 9, "lines"))
        cases.append((f"readelf --got-contents {name}", [str(DEWELF), "--got-contents", "-W", libpy], ["readelf", "--got-contents", "-W", libpy], 9, "exact"))
        cases.append((f"nm -D {name} ({sz/1e6:.1f} MB)", [str(DEWELF), "--nm", "-D", libpy], ["nm", "-D", libpy], 9, "exact"))
    if dewdrop:
        sz = os.path.getsize(dewdrop)
        cases.append((f"readelf -aW dewdrop ({sz/1e6:.1f} MB)", [str(DEWELF), "-aW", dewdrop], ["readelf", "-aW", dewdrop], 9, "all"))
        cases.append((f"nm dewdrop ({sz/1e6:.1f} MB)", [str(DEWELF), "--nm", dewdrop], ["nm", dewdrop], 9, "exact"))
    if libllvm:
        sz = os.path.getsize(libllvm)
        cases.append((f"readelf -sW libLLVM ({sz/1e6:.0f} MB)", [str(DEWELF), "-sW", libllvm], ["readelf", "-sW", libllvm], 5, "lines"))
        cases.append((f"nm -D libLLVM ({sz/1e6:.0f} MB)", [str(DEWELF), "--nm", "-D", libllvm], ["nm", "-D", libllvm], 5, "exact"))

    header = f"{'Workload':<44} | {'DewELF':>10} | {'GNU':>10} | {'Speedup':>9} | {'Dew B':>10} | {'GNU B':>10} | {'Work':>6}"
    print(header)
    print("-" * len(header))

    speedups: list[float] = []
    re_speedups: list[float] = []
    nm_speedups: list[float] = []
    for label, de_cmd, gnu_cmd, runs, mode in cases:
        t_de, b_de, out_de = bench_cmd(de_cmd, runs=runs)
        t_gnu, b_gnu, out_gnu = bench_cmd(gnu_cmd, runs=runs)
        ratio = (b_de / b_gnu) if b_gnu > 0 else 1.0
        if mode == "exact":
            if out_de != out_gnu:
                raise RuntimeError(f"Output mismatch on exact benchmark {label}: dew={b_de:,}B vs gnu={b_gnu:,}B")
        elif mode == "lines":
            ld, lg = len(out_de.splitlines()), len(out_gnu.splitlines())
            hd, hg = extract_section_headings(out_de.decode(errors="replace")), extract_section_headings(out_gnu.decode(errors="replace"))
            if ld != lg or hd != hg or not (0.99 <= ratio <= 1.01):
                raise RuntimeError(f"Non-equal work on {label}: lines={ld}/{lg}, hdrs={len(hd)}/{len(hg)}, ratio={ratio*100:.2f}%")
        else:  # "all" (-aW): enforce IDENTICAL category headings + <=1.5% line parity + 98..102% byte parity!
            ld, lg = len(out_de.splitlines()), len(out_gnu.splitlines())
            line_ratio = (ld / lg) if lg > 0 else 1.0
            hd, hg = extract_section_headings(out_de.decode(errors="replace")), extract_section_headings(out_gnu.decode(errors="replace"))
            if hd != hg or not (0.985 <= line_ratio <= 1.015) or not (0.98 <= ratio <= 1.02):
                raise RuntimeError(f"Category/work mismatch on {label}: lines={ld}/{lg} ({line_ratio*100:.2f}%), hdrs dew={hd} vs gnu={hg}, bytes={ratio*100:.2f}%")
        sp = t_gnu / t_de
        speedups.append(sp)
        if label.startswith("readelf"):
            re_speedups.append(sp)
        else:
            nm_speedups.append(sp)
        print(f"{label:<44} | {t_de*1000:8.2f}ms | {t_gnu*1000:8.2f}ms | {sp:8.2f}x | {b_de:10,} | {b_gnu:10,} | {ratio*100:5.1f}%")

    def geomean(xs: list[float]) -> float:
        g = 1.0
        for x in xs:
            g *= x
        return g ** (1.0 / len(xs)) if xs else 1.0

    gm_all = geomean(speedups)
    gm_re = geomean(re_speedups)
    gm_nm = geomean(nm_speedups)
    print("-" * len(header))
    print(f"Geomean speedup (strict equal-work verified, higher is faster for DewELF): overall = {gm_all:.2f}x | readelf = {gm_re:.2f}x | nm = {gm_nm:.2f}x")


if __name__ == "__main__":
    main()
