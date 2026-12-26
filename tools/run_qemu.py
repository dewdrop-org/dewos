#!/usr/bin/env python3
"""Timeout-bounded QEMU runner for DewOS Stage 0+ boot and in-kernel self-tests."""

from __future__ import annotations

import argparse
import pathlib
import shutil
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
EXT2_DISK = ROOT / "build" / "test_disk.ext2"


def ensure_ext2_disk() -> pathlib.Path:
    mk_script = ROOT / "tools" / "mk_ext2_disk.py"
    subprocess.run(
        [sys.executable, str(mk_script), "--out", str(EXT2_DISK)],
        check=True,
    )
    return EXT2_DISK


def run_arch(arch: str, timeout_s: int, disk: pathlib.Path | None = None) -> int:
    qemu = f"qemu-system-{arch}"
    if shutil.which(qemu) is None:
        print(f"run_qemu ({arch}): SKIP ({qemu} not installed on host PATH)", file=sys.stderr)
        return 2

    if disk is None:
        disk = ensure_ext2_disk()

    if arch == "x86_64":
        label = "x86_64"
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
            "-drive", f"if=none,file={disk},format=raw,readonly=on,id=hd0",
            "-device", "virtio-blk-pci,disable-legacy=off,drive=hd0",
            "-netdev", "user,id=net0",
            "-device", "virtio-net-pci,disable-legacy=off,netdev=net0",
            "-kernel", str(elf),
        ]
        ok_codes = {0, 33}  # isa-debug-exit value 0x10 -> (0x10 << 1) | 1 = 33
    elif arch == "riscv64":
        label = "RV64"
        elf = ROOT / "build" / "dewos-riscv64.elf"
        cmd = [
            qemu,
            "-machine", "virt",
            "-m", "128M",
            "-nographic",
            "-monitor", "none",
            "-serial", "stdio",
            "-bios", "default",
            "-drive", f"if=none,file={disk},format=raw,readonly=on,id=hd0",
            "-device", "virtio-blk-device,drive=hd0",
            "-netdev", "user,id=net0",
            "-device", "virtio-net-device,netdev=net0",
            "-kernel", str(elf),
        ]
        ok_codes = {0}
    elif arch == "aarch64":
        label = "ARM64"
        elf = ROOT / "build" / "dewos-aarch64.elf"
        cmd = [
            qemu,
            "-machine", "virt",
            "-cpu", "cortex-a72",
            "-m", "128M",
            "-nographic",
            "-monitor", "none",
            "-serial", "stdio",
            "-drive", f"if=none,file={disk},format=raw,readonly=on,id=hd0",
            "-device", "virtio-blk-device,drive=hd0",
            "-netdev", "user,id=net0",
            "-device", "virtio-net-device,netdev=net0",
            "-kernel", str(elf),
        ]
        ok_codes = {0}
    else:
        print(f"run_qemu: unsupported arch {arch}", file=sys.stderr)
        return 1

    expected = [
        f"DewOS {label}",
        "selftest=ok",
        "virtio-blk+ext2=ok",
        "virtio-net=ok",
        "init: ext2+fork+sockets+uio=ok",
        "init: elf64+cpio+auxv+syscalls=ok",
    ]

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

    disk = ensure_ext2_disk()
    arches = ["x86_64", "riscv64", "aarch64"] if args.arch == "all" else [args.arch]
    rc = 0
    for a in arches:
        r = run_arch(a, args.timeout, disk=disk)
        if r == 1:
            return 1
        if r == 2 and rc == 0:
            rc = 2
    return rc


if __name__ == "__main__":
    raise SystemExit(main())
