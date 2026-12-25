#!/usr/bin/env python3
"""Timeout-bounded QEMU runner for DewOS Stage 0+ boot and in-kernel self-tests."""

from __future__ import annotations

import argparse
import pathlib
import shutil
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent


def run_arch(arch: str, timeout_s: int) -> int:
    qemu = f"qemu-system-{arch}"
    if shutil.which(qemu) is None:
        print(f"run_qemu ({arch}): SKIP ({qemu} not installed on host PATH)", file=sys.stderr)
        return 2

    if arch == "x86_64":
        elf = ROOT / "build" / "dewos-x86_64.elf"
        cmd = [
            qemu,
            "-machine", "q35",
            "-cpu", "qemu64,+smap,+smep",
            "-m", "128M",
            "-nographic",
            "-monitor", "none",
            "-serial", "stdio",
            "-no-reboot",
            "-device", "isa-debug-exit,iobase=0xf4,iosize=0x04",
            "-kernel", str(elf),
        ]
        expected = ["DewOS x86_64", "selftest=ok", "init: elf64+cpio+auxv+syscalls=ok"]
        ok_codes = {0, 33}  # isa-debug-exit value 0x10 -> (0x10 << 1) | 1 = 33
    elif arch == "riscv64":
        elf = ROOT / "build" / "dewos-riscv64.elf"
        cmd = [
            qemu,
            "-machine", "virt",
            "-m", "128M",
            "-nographic",
            "-monitor", "none",
            "-serial", "stdio",
            "-bios", "default",
            "-kernel", str(elf),
        ]
        expected = ["DewOS RV64", "selftest=ok", "init: elf64+cpio+auxv+syscalls=ok"]
        ok_codes = {0}
    elif arch == "aarch64":
        elf = ROOT / "build" / "dewos-aarch64.elf"
        cmd = [
            qemu,
            "-machine", "virt",
            "-cpu", "cortex-a72",
            "-m", "128M",
            "-nographic",
            "-monitor", "none",
            "-serial", "stdio",
            "-kernel", str(elf),
        ]
        expected = ["DewOS ARM64", "selftest=ok", "init: elf64+cpio+auxv+syscalls=ok"]
        ok_codes = {0}
    else:
        print(f"run_qemu: unsupported arch {arch}", file=sys.stderr)
        return 1

    if not elf.exists():
        print(f"run_qemu ({arch}): missing kernel image {elf}", file=sys.stderr)
        return 1

    try:
        res = subprocess.run(cmd, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=timeout_s)
    except subprocess.TimeoutExpired as exc:
        print(f"run_qemu ({arch}): TIMEOUT after {timeout_s}s\n{exc.stdout or ''}", file=sys.stderr)
        return 1

    combined = (res.stdout or "") + "\n" + (res.stderr or "")
    missing = [s for s in expected if s not in combined]
    if res.returncode not in ok_codes or missing:
        print(
            f"run_qemu ({arch}): FAILED rc={res.returncode}, missing={missing}\n--- output ---\n{combined}",
            file=sys.stderr,
        )
        return 1

    print(f"run_qemu ({arch}): OK (rc={res.returncode}, matched {expected})")
    return 0


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--arch", default="all", choices=["all", "x86_64", "riscv64", "aarch64"])
    ap.add_argument("--timeout", type=int, default=20)
    args = ap.parse_args()

    arches = ["x86_64", "riscv64", "aarch64"] if args.arch == "all" else [args.arch]
    rc = 0
    for a in arches:
        r = run_arch(a, args.timeout)
        if r == 1:
            return 1
        if r == 2 and rc == 0:
            rc = 2
    return rc


if __name__ == "__main__":
    raise SystemExit(main())
