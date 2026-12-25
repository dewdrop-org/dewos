#!/usr/bin/env python3
"""Benchmark DewOS (x86_64 QEMU-KVM -cpu host) vs Host Linux using the identical static ELF64 binary."""

from __future__ import annotations

import os
import pathlib
import shutil
import statistics
import subprocess
import sys
import time

ROOT = pathlib.Path(__file__).resolve().parent.parent
BENCH_SRC = ROOT / "userspace" / "bench" / "bench.c"
BUILD_BENCH = ROOT / "build" / "bench"
BUILD_X86 = ROOT / "build" / "x86_64"
MOTD_PATH = pathlib.Path("/dev/shm/dewos_motd")
MOTD_BYTES = b"DewOS initramfs ok\n"


def cpio_newc_entry(name: str, data: bytes, mode: int, ino: int) -> bytes:
    name_b = name.encode("ascii") + b"\x00"
    hdr = (
        "070701"
        f"{ino:08x}{mode:08x}{0:08x}{0:08x}{1:08x}{0:08x}"
        f"{len(data):08x}{0:08x}{0:08x}{0:08x}{0:08x}"
        f"{len(name_b):08x}{0:08x}"
    ).encode("ascii")
    out = hdr + name_b
    pad_n = (-len(out)) & 3
    if pad_n:
        out += b"\x00" * pad_n
    out += data
    pad_d = (-len(out)) & 3
    if pad_d:
        out += b"\x00" * pad_d
    return out


def build_bench_artifacts() -> tuple[pathlib.Path, pathlib.Path]:
    BUILD_BENCH.mkdir(parents=True, exist_ok=True)
    bench_obj = BUILD_BENCH / "bench.o"
    bench_elf = BUILD_BENCH / "bench_init.elf"
    cpio_path = BUILD_BENCH / "initramfs_bench.cpio"
    blob_asm = BUILD_BENCH / "initramfs_blob.S"
    blob_obj = BUILD_BENCH / "initramfs_blob.o"
    kern_elf = BUILD_BENCH / "dewos-x86_64-bench.elf"

    subprocess.run(
        [
            "clang",
            "--target=x86_64-linux-gnu",
            "-Os",
            "-ffreestanding",
            "-fno-pie",
            "-fno-pic",
            "-fno-stack-protector",
            "-fno-asynchronous-unwind-tables",
            "-fno-unwind-tables",
            "-mno-red-zone",
            "-c",
            str(BENCH_SRC),
            "-o",
            str(bench_obj),
        ],
        check=True,
    )
    bench_ld = BUILD_BENCH / "bench.ld"
    bench_ld.write_text(
        "ENTRY(_start)\n"
        "PHDRS {\n"
        "  text PT_LOAD FLAGS(5);\n"
        "  data PT_LOAD FLAGS(6);\n"
        "}\n"
        "SECTIONS {\n"
        "  . = 0x00401000;\n"
        "  .text : ALIGN(4096) { *(.text .text.*) *(.rodata .rodata.*) } :text\n"
        "  . = 0x00404000;\n"
        "  .data : ALIGN(4096) { *(.data .data.*) } :data\n"
        "  .bss : ALIGN(16) { *(.bss .bss.* COMMON) } :data\n"
        "  /DISCARD/ : { *(.comment) *(.eh_frame*) *(.note*) }\n"
        "}\n",
        encoding="utf-8",
    )
    subprocess.run(
        [
            "ld.lld",
            "--nostdlib",
            "-static",
            "-T",
            str(bench_ld),
            str(bench_obj),
            "-o",
            str(bench_elf),
        ],
        check=True,
    )
    elf_bytes = bench_elf.read_bytes()
    if len(elf_bytes) > 16384:
        raise RuntimeError(f"bench_init.elf too large for tmpfs ({len(elf_bytes)} > 16384)")

    cpio_bytes = (
        cpio_newc_entry("sbin/init", elf_bytes, 0o100755, 1)
        + cpio_newc_entry("dev/shm/dewos_motd", MOTD_BYTES, 0o100644, 2)
        + cpio_newc_entry("TRAILER!!!", b"", 0, 0)
    )
    cpio_path.write_bytes(cpio_bytes)

    blob_asm.write_text(
        '.section .rodata, "a"\n'
        ".balign 8\n"
        ".globl __initramfs_start\n"
        ".globl __initramfs_end\n"
        "__initramfs_start:\n"
        f'    .incbin "{cpio_path}"\n'
        "__initramfs_end:\n",
        encoding="utf-8",
    )
    subprocess.run(
        [
            "clang",
            "--target=x86_64-none-elf",
            "-ffreestanding",
            "-fno-pic",
            "-mcmodel=kernel",
            "-c",
            str(blob_asm),
            "-o",
            str(blob_obj),
        ],
        check=True,
    )

    for req in ("boot.o", "trap.o", "uaccess.o", "kernel_dew.o"):
        if not (BUILD_X86 / req).exists():
            raise RuntimeError(f"missing {BUILD_X86 / req}; run `just build-x86_64` first")

    subprocess.run(
        [
            "ld.lld",
            "-T",
            str(ROOT / "kernel/10_arch/x86_64/linker.ld"),
            "--nostdlib",
            "--gc-sections",
            str(BUILD_X86 / "boot.o"),
            str(BUILD_X86 / "trap.o"),
            str(BUILD_X86 / "uaccess.o"),
            str(blob_obj),
            str(BUILD_X86 / "kernel_dew.o"),
            "-o",
            str(kern_elf),
        ],
        check=True,
    )
    return bench_elf, kern_elf


def calibrate_tsc_ghz() -> float:
    probe_c = BUILD_BENCH / "tsc_cal.c"
    probe_bin = BUILD_BENCH / "tsc_cal"
    probe_c.write_text(
        "#include <stdio.h>\n"
        "#include <stdint.h>\n"
        "#include <time.h>\n"
        "static inline uint64_t rdtsc_ord(void) {\n"
        "  uint32_t lo, hi;\n"
        "  __asm__ volatile(\"lfence\\n\\trdtsc\" : \"=a\"(lo), \"=d\"(hi) :: \"memory\");\n"
        "  return ((uint64_t)hi << 32) | lo;\n"
        "}\n"
        "int main(void) {\n"
        "  struct timespec a, b, slp = {0, 100000000};\n"
        "  clock_gettime(CLOCK_MONOTONIC, &a);\n"
        "  uint64_t c0 = rdtsc_ord();\n"
        "  nanosleep(&slp, NULL);\n"
        "  uint64_t c1 = rdtsc_ord();\n"
        "  clock_gettime(CLOCK_MONOTONIC, &b);\n"
        "  double ns = (double)(b.tv_sec - a.tv_sec) * 1e9 + (double)(b.tv_nsec - a.tv_nsec);\n"
        "  printf(\"%.6f\\n\", (double)(c1 - c0) / ns);\n"
        "  return 0;\n"
        "}\n",
        encoding="utf-8",
    )
    subprocess.run(["clang", "-O2", str(probe_c), "-o", str(probe_bin)], check=True)
    out = subprocess.check_output([str(probe_bin)], text=True).strip()
    return float(out)


def parse_bench(output: str) -> dict[str, list[float]]:
    if "BENCH_FAIL" in output or "BENCH_DONE" not in output:
        raise RuntimeError(f"benchmark failed or incomplete:\n{output}")
    res: dict[str, list[float]] = {}
    for line in output.splitlines():
        parts = line.strip().split()
        if len(parts) == 4 and parts[0] == "BENCH":
            name, iters, cyc = parts[1], int(parts[2]), int(parts[3])
            res.setdefault(name, []).append(cyc / iters)
    return res


def main() -> int:
    bench_elf, kern_elf = build_bench_artifacts()
    tsc_ghz = calibrate_tsc_ghz()

    MOTD_PATH.write_bytes(MOTD_BYTES)
    try:
        linux_cmd = [str(bench_elf)]
        if shutil.which("taskset"):
            linux_cmd = ["taskset", "-c", "0"] + linux_cmd
        linux_res = subprocess.run(
            linux_cmd, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=30, check=True
        )
        linux_data = parse_bench(linux_res.stdout)

        kvm_cmd = [
            "qemu-system-x86_64",
            "-enable-kvm",
            "-machine", "q35",
            "-cpu", "host",
            "-smp", "1",
            "-m", "128M",
            "-nographic",
            "-monitor", "none",
            "-serial", "stdio",
            "-no-reboot",
            "-device", "isa-debug-exit,iobase=0xf4,iosize=0x04",
            "-kernel", str(kern_elf),
        ]
        if shutil.which("taskset"):
            kvm_cmd = ["taskset", "-c", "0"] + kvm_cmd
        dewos_res = subprocess.run(
            kvm_cmd, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=30
        )
        if dewos_res.returncode not in (0, 33):
            raise RuntimeError(f"DewOS KVM failed rc={dewos_res.returncode}:\n{dewos_res.stdout}\n{dewos_res.stderr}")
        dewos_data = parse_bench(dewos_res.stdout)
    finally:
        if MOTD_PATH.exists():
            MOTD_PATH.unlink()

    uname_host = " ".join(os.uname()[:3])
    print(f"\nIdentical ELF64 Syscall Benchmark ({bench_elf.stat().st_size} B binary, TSC={tsc_ghz:.3f} GHz)")
    print(f"  DewOS: x86_64 QEMU-KVM (-cpu host, -smp 1, SMEP+SMAP, live 4 KiB W^X PTEs + INVLPG)")
    print(f"  Linux: {uname_host} (native host, pinned CPU 0, default mitigations + SMP + LSM)")
    print()
    hdr = f"{'Benchmark':<18} {'DewOS cyc':>10} {'DewOS ns':>10} {'Linux cyc':>10} {'Linux ns':>10} {'Ratio (L/D)':>12}"
    print(hdr)
    print("-" * len(hdr))
    ratios = []
    for name in linux_data:
        d_cyc = statistics.median(dewos_data[name])
        l_cyc = statistics.median(linux_data[name])
        d_ns = d_cyc / tsc_ghz
        l_ns = l_cyc / tsc_ghz
        ratio = l_cyc / d_cyc
        ratios.append(ratio)
        print(f"{name:<18} {d_cyc:10.1f} {d_ns:10.1f} {l_cyc:10.1f} {l_ns:10.1f} {ratio:11.2f}x")
    geomean = 1.0
    for r in ratios:
        geomean *= r
    geomean **= 1.0 / len(ratios)
    print("-" * len(hdr))
    print(f"{'Geomean':<18} {'':>10} {'':>10} {'':>10} {'':>10} {geomean:11.2f}x")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
