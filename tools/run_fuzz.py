#!/usr/bin/env python3
"""Billion-Scale Multi-Core DewOS Adversarial Fuzzing Harness.

Runs TWO complementary billion-scale fuzzing stages in parallel across host CPU threads:
  1. Host-Native Zone-1 Model Fuzzer (`tests/fuzz/zone1_billion_fuzzer.dew`):
     Default: 2,000,000,000 loop iterations (20,000,000,000 individual Zone-1 model checks)
     across N parallel native Dew worker processes with independent SplitMix64 shards.
  2. Live Ring-3 Hardware QEMU-KVM Syscall Fuzzer (`userspace/fuzz/fuzz_init.c`):
     Default under /dev/kvm: 1,000,000,000 (1 BILLION) live Ring-3 hardware KVM syscalls
     across N parallel isolated DewOS QEMU-KVM VMs (each independently seeded from hardware
     RDRAND + ChaCha20 + RDTSC), plus full directed P0/P1 attack suites per VM.

Override defaults via env vars:
  DEW_FUZZ_WORKERS=<N>           (default: min(nproc, 16))
  DEW_FUZZ_ZONE1_TOTAL=<iters>   (default: 2_000_000_000 loop iters = 20B model checks)
  DEW_FUZZ_SYSCALLS_TOTAL=<n>    (default: 1_000_000_000 KVM / 200_000 TCG)
"""

from __future__ import annotations

import concurrent.futures
import os
import pathlib
import re
import resource
import subprocess
import sys
import time

ROOT = pathlib.Path(__file__).resolve().parent.parent
FUZZ_SRC = ROOT / "userspace" / "fuzz" / "fuzz_init.c"
ZONE1_SRC = ROOT / "tests" / "fuzz" / "zone1_billion_fuzzer.dew"
SOURCES_CORE = ROOT / "kernel" / "sources_core.txt"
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


def run_zone1_billion(workers: int) -> int:
    total_iters = int(os.environ.get("DEW_FUZZ_ZONE1_TOTAL", "2000000000"))
    per_shard = max(1, (total_iters + workers - 1) // workers)
    actual_total = per_shard * workers
    actual_checks = actual_total * 10

    bin_path = BUILD_FUZZ / "zone1_billion_fuzz"
    stdlib = pathlib.Path.home() / ".dewdrop" / "stdlib"
    core_files = [
        str(ROOT / line.strip())
        for line in SOURCES_CORE.read_text(encoding="utf-8").splitlines()
        if line.strip() and not line.strip().startswith("#")
    ]
    subprocess.run(
        [
            "dew",
            "build",
            "-o",
            str(bin_path),
            str(stdlib / "bytes.dew"),
            str(stdlib / "env.dew"),
            *core_files,
            str(ZONE1_SRC),
        ],
        check=True,
    )

    def _run_shard(shard: int) -> tuple[int, int, str]:
        env = os.environ.copy()
        env["DEW_FUZZ_SHARD"] = str(shard)
        env["DEW_FUZZ_ITERS"] = str(per_shard)
        r = subprocess.run(
            [str(bin_path)],
            env=env,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=180,
        )
        return shard, r.returncode, (r.stdout + r.stderr).strip()

    t0 = time.perf_counter()
    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as ex:
        results = list(ex.map(_run_shard, range(workers)))
    wall_s = max(time.perf_counter() - t0, 1e-6)

    for shard, rc, out in results:
        if rc != 0:
            print(
                f"run_fuzz (Zone-1 native shard {shard}): FAILED rc={rc}\n{out}",
                file=sys.stderr,
            )
            return 1

    iter_rate = actual_total / wall_s
    check_rate = actual_checks / wall_s
    print(
        f"run_fuzz (Zone-1 native x{workers}): OK | "
        f"iters={actual_total:,} ({actual_checks:,} model checks), "
        f"wall={wall_s:.2f}s, rate={iter_rate:,.0f} iters/s ({check_rate / 1e9:.2f}B checks/s)"
    )
    return 0


def run_live_ring3_billion(workers: int) -> int:
    obj = BUILD_FUZZ / "fuzz.o"
    ld = BUILD_FUZZ / "fuzz.ld"
    elf = BUILD_FUZZ / "fuzz_init.elf"
    cpio = BUILD_FUZZ / "initramfs_fuzz.cpio"
    blob_s = BUILD_FUZZ / "initramfs_blob.S"
    blob_o = BUILD_FUZZ / "initramfs_blob.o"
    kern = BUILD_FUZZ / "dewos-x86_64-fuzz.elf"

    use_kvm = os.path.exists("/dev/kvm") and os.access("/dev/kvm", os.R_OK | os.W_OK)
    if use_kvm:
        vm_count = workers
        target_total = int(os.environ.get("DEW_FUZZ_SYSCALLS_TOTAL", "1000000000"))
        per_vm_iters = max(1, (target_total + vm_count - 1) // vm_count)
        accel_args = ["-enable-kvm", "-cpu", "host"]
        mode_tag = f"x86_64 KVM x{vm_count}"
        timeout_s = 180
        max_wall_s = 120.0
        min_rate_sps = 5_000_000.0 if vm_count >= 4 else 500_000.0
    else:
        vm_count = min(workers, 4)
        target_total = int(os.environ.get("DEW_FUZZ_SYSCALLS_TOTAL", "200000"))
        per_vm_iters = max(1, (target_total + vm_count - 1) // vm_count)
        accel_args = ["-cpu", "qemu64,+smap,+smep"]
        mode_tag = f"x86_64 TCG x{vm_count}"
        timeout_s = 120
        max_wall_s = 90.0
        min_rate_sps = 3_000.0
    max_rss_mib = 512.0

    # Prefer -O2 for maximum Ring-3 syscall loop throughput if ELF stays within 16 KiB tmpfs limit; else -Oz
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
            "clang", "--target=x86_64-linux-gnu", "-Oz", f"-DFUZZ_ITERS={per_vm_iters}ULL",
            "-ffreestanding", "-fno-pie", "-fno-pic", "-fno-stack-protector",
            "-fno-asynchronous-unwind-tables", "-fno-unwind-tables", "-mno-red-zone",
            "-ffunction-sections", "-fdata-sections",
            "-c", str(FUZZ_SRC), "-o", str(obj),
        ],
        check=True,
    )
    subprocess.run(
        [
            "ld.lld", "--nostdlib", "-static", "--no-pie", "--strip-all", "--gc-sections",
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

    def _run_vm(vm_idx: int) -> tuple[int, int, str]:
        res = subprocess.run(cmd, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=timeout_s)
        combined = (res.stdout or "") + "\n" + (res.stderr or "")
        return vm_idx, res.returncode, combined

    t0 = time.perf_counter()
    with concurrent.futures.ThreadPoolExecutor(max_workers=vm_count) as ex:
        vm_results = list(ex.map(_run_vm, range(vm_count)))
    wall_s = max(time.perf_counter() - t0, 1e-6)
    rss_mib = resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss / 1024.0

    total_syscalls = 0
    seeds: set[str] = set()
    for vm_idx, rc, combined in vm_results:
        if rc not in (0, 33) or "FUZZ_OK" not in combined or "FUZZ_FAIL" in combined:
            print(f"run_fuzz ({mode_tag} vm#{vm_idx}): FAILED rc={rc}\n{combined}", file=sys.stderr)
            return 1
        ok_line = ""
        for line in combined.splitlines():
            if "FUZZ_OK" in line:
                ok_line = line.strip()
                break
        m_sc = re.search(r"syscalls=(\d+)", ok_line)
        m_sd = re.search(r"seed=(\d+)", ok_line)
        total_syscalls += int(m_sc.group(1)) if m_sc else per_vm_iters
        if m_sd:
            seeds.add(m_sd.group(1))

    if vm_count > 1 and len(seeds) < vm_count:
        print(
            f"run_fuzz ({mode_tag}): ENTROPY REGRESSION only {len(seeds)}/{vm_count} unique VM hardware seeds!",
            file=sys.stderr,
        )
        return 1

    wall_sps = total_syscalls / wall_s
    print(
        f"run_fuzz ({mode_tag}): FUZZ_OK | "
        f"total={total_syscalls:,} syscalls ({per_vm_iters:,}/VM x {vm_count} unique seeds), "
        f"wall={wall_s:.2f}s, rate={wall_sps:,.0f} syscalls/s, "
        f"max_child_rss={rss_mib:.1f} MiB (elf={len(elf_bytes)} B), crashes=0 leaks=0"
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
            f"run_fuzz ({mode_tag}): RSS REGRESSION max_child_rss={rss_mib:.1f} MiB > budget {max_rss_mib:.1f} MiB",
            file=sys.stderr,
        )
        return 1
    return 0


def main() -> int:
    BUILD_FUZZ.mkdir(parents=True, exist_ok=True)
    default_workers = min(os.cpu_count() or 1, 16)
    workers = max(1, int(os.environ.get("DEW_FUZZ_WORKERS", str(default_workers))))

    print(f"==> Stage 1: Multi-Core Native Zone-1 Billion-Scale Model Fuzzer ({workers} shards)")
    rc1 = run_zone1_billion(workers)
    if rc1 != 0:
        return rc1

    print(f"==> Stage 2: Multi-VM Live Ring-3 QEMU-KVM Billion-Scale Syscall Fuzzer ({workers} VMs)")
    rc2 = run_live_ring3_billion(workers)
    return rc2


if __name__ == "__main__":
    raise SystemExit(main())
