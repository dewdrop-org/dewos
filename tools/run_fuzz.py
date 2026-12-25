#!/usr/bin/env python3
"""Build and run the DewOS Live Ring-3 Adversarial Syscall Fuzzer inside QEMU-KVM/TCG.

Enforces safety, correctness, memory conservation, and throughput/latency/RSS regression budgets.
"""

from __future__ import annotations

import os
import pathlib
import re
import resource
import subprocess
import sys
import time

ROOT = pathlib.Path(__file__).resolve().parent.parent
FUZZ_SRC = ROOT / "userspace" / "fuzz" / "fuzz_init.c"
BUILD_FUZZ = ROOT / "build" / "fuzz"
BUILD_X86 = ROOT / "build" / "x86_64"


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


def main() -> int:
    BUILD_FUZZ.mkdir(parents=True, exist_ok=True)
    obj = BUILD_FUZZ / "fuzz.o"
    ld = BUILD_FUZZ / "fuzz.ld"
    elf = BUILD_FUZZ / "fuzz_init.elf"
    cpio = BUILD_FUZZ / "initramfs_fuzz.cpio"
    blob_s = BUILD_FUZZ / "initramfs_blob.S"
    blob_o = BUILD_FUZZ / "initramfs_blob.o"
    kern = BUILD_FUZZ / "dewos-x86_64-fuzz.elf"

    use_kvm = os.path.exists("/dev/kvm") and os.access("/dev/kvm", os.R_OK | os.W_OK)
    if use_kvm:
        fuzz_iters = 2_000_000
        accel_args = ["-enable-kvm", "-cpu", "host"]
        mode_tag = "x86_64 KVM"
        timeout_s = 30
        max_wall_s = 20.0
        min_rate_sps = 100_000.0
    else:
        fuzz_iters = 200_000
        accel_args = ["-cpu", "qemu64,+smap,+smep"]
        mode_tag = "x86_64 TCG"
        timeout_s = 90
        max_wall_s = 60.0
        min_rate_sps = 3_000.0
    max_rss_mib = 512.0

    subprocess.run(
        [
            "clang", "--target=x86_64-linux-gnu", "-Oz", f"-DFUZZ_ITERS={fuzz_iters}",
            "-ffreestanding", "-fno-pie", "-fno-pic", "-fno-stack-protector",
            "-fno-asynchronous-unwind-tables", "-fno-unwind-tables", "-mno-red-zone",
            "-c", str(FUZZ_SRC), "-o", str(obj),
        ],
        check=True,
    )
    ld.write_text(
        "ENTRY(_start)\n"
        "PHDRS { text PT_LOAD FLAGS(5); data PT_LOAD FLAGS(6); }\n"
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
            "ld.lld", "--nostdlib", "-static", "--no-pie", "--strip-all",
            "-z", "max-page-size=4096", "-T", str(ld), str(obj), "-o", str(elf),
        ],
        check=True,
    )
    elf_bytes = elf.read_bytes()
    if len(elf_bytes) > 16384:
        raise RuntimeError(f"fuzz_init.elf too large ({len(elf_bytes)} > 16384)")

    cpio.write_bytes(
        cpio_newc_entry("sbin/init", elf_bytes, 0o100755, 1)
        + cpio_newc_entry("etc/motd", b"DewOS initramfs ok\n", 0o100644, 2)
        + cpio_newc_entry("TRAILER!!!", b"", 0, 0)
    )
    blob_s.write_text(
        '.section .rodata, "a"\n.balign 8\n.globl __initramfs_start\n.globl __initramfs_end\n'
        f'__initramfs_start:\n    .incbin "{cpio}"\n__initramfs_end:\n',
        encoding="utf-8",
    )
    subprocess.run(
        ["clang", "--target=x86_64-none-elf", "-ffreestanding", "-fno-pic", "-mcmodel=kernel",
         "-c", str(blob_s), "-o", str(blob_o)],
        check=True,
    )
    subprocess.run(
        [
            "ld.lld", "-T", str(ROOT / "kernel/10_arch/x86_64/linker.ld"), "--nostdlib", "--gc-sections",
            str(BUILD_X86 / "boot.o"), str(BUILD_X86 / "trap.o"), str(BUILD_X86 / "uaccess.o"),
            str(blob_o), str(BUILD_X86 / "kernel_dew.o"), "-o", str(kern),
        ],
        check=True,
    )

    cmd = [
        "qemu-system-x86_64", *accel_args, "-machine", "q35",
        "-smp", "1", "-m", "128M", "-nographic", "-monitor", "none", "-serial", "stdio",
        "-no-reboot", "-device", "isa-debug-exit,iobase=0xf4,iosize=0x04",
        "-kernel", str(kern),
    ]
    t0 = time.perf_counter()
    res = subprocess.run(cmd, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=timeout_s)
    wall_s = max(time.perf_counter() - t0, 1e-6)
    rss_mib = resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss / 1024.0

    combined = (res.stdout or "") + "\n" + (res.stderr or "")
    if res.returncode not in (0, 33) or "FUZZ_OK" not in combined or "FUZZ_FAIL" in combined:
        print(f"run_fuzz ({mode_tag}): FAILED rc={res.returncode}\n{combined}", file=sys.stderr)
        return 1

    ok_line = ""
    for line in combined.splitlines():
        if "FUZZ_OK" in line:
            ok_line = line.strip()
            break

    m_sc = re.search(r"syscalls=(\d+)", ok_line)
    m_ms = re.search(r"loop_ms=(\d+)", ok_line)
    syscalls = int(m_sc.group(1)) if m_sc else fuzz_iters
    loop_ms = int(m_ms.group(1)) if m_ms else 0
    wall_sps = syscalls / wall_s
    loop_info = f", guest_loop={loop_ms}ms ({syscalls * 1000.0 / loop_ms:,.0f}/s)" if loop_ms > 0 else ""

    print(
        f"run_fuzz ({mode_tag}): {ok_line} | "
        f"total={syscalls:,}, wall={wall_s:.2f}s, rate={wall_sps:,.0f} syscalls/s{loop_info}, "
        f"peak_rss={rss_mib:.1f} MiB (elf={len(elf_bytes)} B)"
    )

    if wall_s > max_wall_s:
        print(
            f"run_fuzz ({mode_tag}): PERF REGRESSION wall={wall_s:.2f}s > budget {max_wall_s:.1f}s",
            file=sys.stderr,
        )
        return 1
    if wall_sps < min_rate_sps:
        print(
            f"run_fuzz ({mode_tag}): PERF REGRESSION rate={wall_sps:.0f} syscalls/s < floor {min_rate_sps:.0f}",
            file=sys.stderr,
        )
        return 1
    if rss_mib > max_rss_mib:
        print(
            f"run_fuzz ({mode_tag}): RSS REGRESSION peak_rss={rss_mib:.1f} MiB > budget {max_rss_mib:.1f} MiB",
            file=sys.stderr,
        )
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
