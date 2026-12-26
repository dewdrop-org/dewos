#!/usr/bin/env python3
"""Build real static W^X ELF64 /sbin/init + CPIO newc initramfs for x86_64, riscv64, and aarch64."""

from __future__ import annotations

import argparse
import pathlib
import subprocess
import tempfile

ROOT = pathlib.Path(__file__).resolve().parent.parent.parent
INIT_C = ROOT / "userspace" / "init" / "init.c"

ARCH_CFG = {
    "x86_64": {
        "clang": ["--target=x86_64-none-elf", "-mno-sse", "-mno-sse2", "-mno-red-zone"],
        "text_base": 0x00401000,
        "data_base": 0x00404000,
    },
    "riscv64": {
        "clang": ["--target=riscv64-linux-gnu", "-march=rv64imac", "-mabi=lp64", "-mcmodel=medany"],
        "text_base": 0x80401000,
        "data_base": 0x80404000,
    },
    "aarch64": {
        "clang": ["--target=aarch64-none-elf", "-mgeneral-regs-only", "-mstrict-align"],
        "text_base": 0x40401000,
        "data_base": 0x40404000,
    },
}


def make_cpio_newc(entries: list[tuple[str, int, bytes]]) -> bytes:
    """Emit a standard SVR4 CPIO newc ('070701') archive with 4-byte padding and TRAILER!!!"""
    out = bytearray()
    ino = 1
    for name, mode, data in entries:
        name_b = name.encode("ascii") + b"\x00"
        hdr = (
            "070701"
            f"{ino:08x}"
            f"{mode:08x}"
            f"{0:08x}"  # uid
            f"{0:08x}"  # gid
            f"{1:08x}"  # nlink
            f"{0:08x}"  # mtime
            f"{len(data):08x}"
            f"{0:08x}"  # devmajor
            f"{0:08x}"  # devminor
            f"{0:08x}"  # rdevmajor
            f"{0:08x}"  # rdevminor
            f"{len(name_b):08x}"
            f"{0:08x}"  # check
        ).encode("ascii")
        assert len(hdr) == 110
        out.extend(hdr)
        out.extend(name_b)
        while len(out) % 4 != 0:
            out.append(0)
        out.extend(data)
        while len(out) % 4 != 0:
            out.append(0)
        ino += 1

    # Trailer
    t_name = b"TRAILER!!!\x00"
    t_hdr = ("070701" + "00000000" * 11 + f"{len(t_name):08x}" + "00000000").encode("ascii")
    out.extend(t_hdr)
    out.extend(t_name)
    while len(out) % 4 != 0:
        out.append(0)
    return bytes(out)


def build_arch(arch: str) -> None:
    cfg = ARCH_CFG[arch]
    out_dir = ROOT / "build" / arch
    out_dir.mkdir(parents=True, exist_ok=True)
    init_obj = out_dir / "init_user.o"
    init_elf = out_dir / "init_user.elf"
    init_ld = out_dir / "init_user.ld"
    cpio_path = out_dir / "initramfs.cpio"
    cpio_s = out_dir / "initramfs_blob.S"
    cpio_obj = out_dir / "initramfs_blob.o"

    # Strict W^X two-segment ELF64 linker script (RX code+rodata, RW data+bss)
    init_ld.write_text(
        f"""ENTRY(_start)
PHDRS {{
    text PT_LOAD FLAGS(5);
    data PT_LOAD FLAGS(6);
}}
SECTIONS {{
    . = 0x{cfg['text_base']:x};
    .text : {{ *(.text .text.*) }} :text
    .rodata : ALIGN(16) {{ *(.rodata .rodata.*) }} :text
    . = 0x{cfg['data_base']:x};
    .data : {{ *(.data .data.*) }} :data
    .bss : ALIGN(16) {{ *(.bss .bss.*) *(COMMON) }} :data
    /DISCARD/ : {{ *(.comment) *(.eh_frame*) *(.note*) *(.riscv.attributes) }}
}}
""",
        encoding="utf-8",
    )

    subprocess.check_call(
        [
            "clang",
            *cfg["clang"],
            "-ffreestanding",
            "-fno-builtin",
            "-fno-stack-protector",
            "-fno-pic",
            "-fno-pie",
            "-Os",
            "-c",
            str(INIT_C),
            "-o",
            str(init_obj),
        ]
    )
    subprocess.check_call(
        [
            "ld.lld",
            "--nostdlib",
            "--no-pie",
            "-z",
            "max-page-size=4096",
            "-T",
            str(init_ld),
            str(init_obj),
            "-o",
            str(init_elf),
        ]
    )

    elf_bytes = init_elf.read_bytes()
    motd_bytes = b"DewOS initramfs ok\n"
    cpio_bytes = make_cpio_newc(
        [
            ("sbin/init", 0o100755, elf_bytes),
            ("etc/motd", 0o100644, motd_bytes),
        ]
    )
    cpio_path.write_bytes(cpio_bytes)

    cpio_s.write_text(
        f""".section .rodata, "a"
.balign 8
.globl __initramfs_start
.globl __initramfs_end
__initramfs_start:
    .incbin "{cpio_path}"
__initramfs_end:
""",
        encoding="utf-8",
    )
    subprocess.check_call(["clang", *cfg["clang"], "-c", str(cpio_s), "-o", str(cpio_obj)])
    print(f"build_initramfs ({arch}): OK (init={len(elf_bytes)} B, cpio={len(cpio_bytes)} B)")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--arch", required=True, choices=["x86_64", "riscv64", "aarch64"])
    args = ap.parse_args()
    build_arch(args.arch)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
