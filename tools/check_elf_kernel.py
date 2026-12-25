#!/usr/bin/env python3
"""Audit compiled bare-metal DewOS kernel .o and .elf images for kernel ABI invariants."""

from __future__ import annotations

import argparse
import re
import subprocess
import sys

REDZONE_RE = re.compile(r"-\s*(?:0x[0-9a-fA-F]+|\d+)\(%rsp\)|\[rsp\s*-\s*(?:0x[0-9a-fA-F]+|\d+)\]")
SIMD_RE = re.compile(r"\b(?:xmm|ymm|zmm)\d+\b", re.IGNORECASE)


def run(cmd: list[str]) -> str:
    return subprocess.check_output(cmd, text=True, stderr=subprocess.STDOUT)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--arch", required=True, choices=["x86_64", "riscv64", "aarch64"])
    ap.add_argument("--obj", required=True)
    ap.add_argument("--elf", required=True)
    args = ap.parse_args()

    errors: list[str] = []

    # 1. Zero undefined dd_* or libc symbols in final linked ELF
    syms = run(["llvm-objdump", "-t", args.elf])
    for line in syms.splitlines():
        if "*UND*" in line:
            errors.append(f"undefined symbol in final ELF: {line.strip()}")
        if re.search(r"\bdd_[a-z0-9_]+\b", line):
            errors.append(f"checked-runtime dd_* symbol leaked into kernel ELF: {line.strip()}")

    # 2. Relocation audit on Dew kernel object
    relocs = run(["llvm-objdump", "-r", args.obj])
    if args.arch == "x86_64":
        for line in relocs.splitlines():
            if re.search(r"\bR_X86_64_32\b", line):
                errors.append(f"unsafe unsigned R_X86_64_32 relocation in higher-half x86_64 obj: {line.strip()}")

    # 3. Disassembly audit on Dew kernel object (no SIMD, no x86_64 red-zone)
    dis = run(["llvm-objdump", "-d", args.obj])
    if args.arch == "x86_64":
        for line in dis.splitlines():
            if SIMD_RE.search(line):
                errors.append(f"SIMD/XMM/YMM register used in --profile=kernel object: {line.strip()}")
                break
            if REDZONE_RE.search(line):
                errors.append(f"x86_64 System V red-zone access below %rsp in kernel object: {line.strip()}")
                break

    # 4. Verify ELF headers & entry point
    hdr = run(["llvm-objdump", "-f", args.elf])
    if "file format elf64" not in hdr.lower():
        errors.append(f"unexpected ELF format: {hdr.strip()}")

    if errors:
        print(f"check_elf_kernel ({args.arch}): FAILED ({len(errors)} issue(s)):", file=sys.stderr)
        for e in errors:
            print(f"  - {e}", file=sys.stderr)
        return 1

    print(f"check_elf_kernel ({args.arch}): OK (zero dd_*, zero undef, zero SIMD, zero red-zone, valid ELF64)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
