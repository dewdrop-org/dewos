#!/usr/bin/env python3
"""Build real static W^X ELF64 userspace binaries (/sbin/init, /bin/sh, /bin/cat, /bin/wc, /bin/doom)
+ CPIO newc initramfs for x86_64, riscv64, and aarch64.
"""

from __future__ import annotations

import argparse
import pathlib
import subprocess

ROOT = pathlib.Path(__file__).resolve().parent.parent.parent
INIT_DIR = ROOT / "userspace" / "init"
TMPFS_MAX_FILE_BYTES = 16384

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

# (source_path, obj_stem, cpio_path, strict_warnings)
USER_BINS = [
    (INIT_DIR / "init.c", "init_user", "sbin/init", True),
    (INIT_DIR / "sh.c", "sh_user", "bin/sh", True),
    (INIT_DIR / "cat.c", "cat_user", "bin/cat", True),
    (INIT_DIR / "wc.c", "wc_user", "bin/wc", True),
    (ROOT / "userspace" / "doom" / "doom.c", "doom_user", "bin/doom", True),
]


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


def compile_user_elf(
    arch: str,
    src_path: pathlib.Path,
    obj_path: pathlib.Path,
    elf_path: pathlib.Path,
    ld_path: pathlib.Path,
    strict_warnings: bool,
    compact: bool = False,
) -> bytes:
    cfg = ARCH_CFG[arch]
    warn_flags = ["-Wall", "-Wextra", "-Werror"] if strict_warnings else []
    subprocess.check_call(
        [
            "clang",
            *cfg["clang"],
            *warn_flags,
            "-ffreestanding",
            "-fno-builtin",
            "-fno-stack-protector",
            "-fno-pic",
            "-fno-pie",
            # Test init has three pages for its text, rodata and ELF headers.
            "-Oz" if compact else "-Os",
            "-c",
            str(src_path),
            "-o",
            str(obj_path),
        ]
    )
    subprocess.check_call(
        [
            "ld.lld",
            "--nostdlib",
            "--no-pie",
            "--strip-all",
            "-z",
            "max-page-size=4096",
            "-T",
            str(ld_path),
            str(obj_path),
            "-o",
            str(elf_path),
        ]
    )
    elf_bytes = elf_path.read_bytes()
    if len(elf_bytes) >= TMPFS_MAX_FILE_BYTES:
        raise RuntimeError(
            f"{elf_path.name} ({arch}) is {len(elf_bytes)} B >= tmpfs limit {TMPFS_MAX_FILE_BYTES} B"
        )
    return elf_bytes


def _resolve_path(raw: str) -> pathlib.Path:
    p = pathlib.Path(raw)
    if p.is_absolute():
        return p
    if p.exists():
        return p.resolve()
    return (ROOT / p).resolve()


def build_arch(
    arch: str,
    init_src: pathlib.Path | None = None,
    out_dir: pathlib.Path | None = None,
    init_only: bool = False,
) -> None:
    cfg = ARCH_CFG[arch]
    if out_dir is None:
        out_dir = ROOT / "build" / arch
    out_dir.mkdir(parents=True, exist_ok=True)
    init_ld = out_dir / "init_user.ld"
    cpio_path = out_dir / "initramfs.cpio"
    cpio_s = out_dir / "initramfs_blob.S"
    cpio_obj = out_dir / "initramfs_blob.o"

    # Strict W^X two-segment ELF64 linker script (RX text+rodata with ELF headers, RW data+bss)
    init_ld.write_text(
        f"""ENTRY(_start)
PHDRS {{
    text PT_LOAD FLAGS(5) FILEHDR PHDRS;
    data PT_LOAD FLAGS(6);
}}
SECTIONS {{
    . = 0x{cfg['text_base']:x} + SIZEOF_HEADERS;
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

    cpio_entries: list[tuple[str, int, bytes]] = []
    size_parts: list[str] = []
    for default_src, stem, cpio_name, strict_warn in USER_BINS:
        if init_only and cpio_name != "sbin/init":
            continue
        src_path = init_src if (cpio_name == "sbin/init" and init_src is not None) else default_src
        elf_bytes = compile_user_elf(
            arch,
            src_path,
            out_dir / f"{stem}.o",
            out_dir / f"{stem}.elf",
            init_ld,
            strict_warn,
            compact=init_only,
        )
        cpio_entries.append((cpio_name, 0o100755, elf_bytes))
        size_parts.append(f"{cpio_name.split('/')[-1]}={len(elf_bytes)} B")

    motd_bytes = b"DewOS initramfs ok\n"
    cpio_entries.append(("etc/motd", 0o100644, motd_bytes))
    cpio_bytes = make_cpio_newc(cpio_entries)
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
    summary = ", ".join(size_parts)
    print(f"build_initramfs ({arch}): OK ({summary}, cpio={len(cpio_bytes)} B)")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--arch", required=True, choices=["x86_64", "riscv64", "aarch64"])
    ap.add_argument(
        "--init-src",
        default=None,
        help="Optional C source path to compile as /sbin/init (default: userspace/init/init.c)",
    )
    ap.add_argument(
        "--out-dir",
        default=None,
        help="Optional output directory for build artifacts (default: build/<arch>)",
    )
    ap.add_argument("--init-only", action="store_true", help="Only package /sbin/init and /etc/motd")
    args = ap.parse_args()
    init_src = _resolve_path(args.init_src) if args.init_src else None
    out_dir = _resolve_path(args.out_dir) if args.out_dir else None
    build_arch(args.arch, init_src=init_src, out_dir=out_dir, init_only=args.init_only)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
