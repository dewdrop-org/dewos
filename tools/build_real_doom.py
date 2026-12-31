#!/usr/bin/env python3
"""Reproducible upstream ozkl/doomgeneric + Freedoom Phase 1 builder for DewOS.

Fetches (into gitignored build/):
  - https://github.com/ozkl/doomgeneric.git -> build/doomgeneric_src/
  - Freedoom v0.13.0 freedoom1.wad          -> build/doom_wad/freedoom1.wad

Compiles all upstream portable Doom core C files (~80 files) + DewOS's minimal
freestanding POSIX/Linux-syscall libc shim (`userspace/doomgeneric_dewos/`) into
a strict W^X static Linux x86_64 ELF64 (`build/real_doom/doom.elf`), verifies
ELF64 headers & 0 undefined symbols, and packs `doom` + `freedoom1.wad` into an
e2fsck-clean 48 MiB ext2 disk image (`build/real_doom/doom_disk.ext2`).
"""

from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor, as_completed
import os
import pathlib
import re
import select
import shutil
import socket
import struct
import subprocess
import sys
import time
import zipfile
import zlib

ROOT = pathlib.Path(__file__).resolve().parent.parent
BUILD_DIR = ROOT / "build"
DG_REPO_DIR = BUILD_DIR / "doomgeneric_src"
DG_SRC_DIR = DG_REPO_DIR / "doomgeneric"
WAD_DIR = BUILD_DIR / "doom_wad"
WAD_ZIP = WAD_DIR / "freedoom-0.13.0.zip"
WAD_FILE = WAD_DIR / "freedoom1.wad"

OUT_DIR = BUILD_DIR / "real_doom"
OBJ_DIR = OUT_DIR / "obj"
STAGING_DIR = OUT_DIR / "staging"
DOOM_ELF = OUT_DIR / "doom.elf"
INIT_ELF = OUT_DIR / "real_doom_init.elf"
DISK_IMG = OUT_DIR / "doom_disk.ext2"

DEWOS_DG_DIR = ROOT / "userspace" / "doomgeneric_dewos"
DEWOS_INC_DIR = DEWOS_DG_DIR / "include"

DOOMGENERIC_GIT_URL = "https://github.com/ozkl/doomgeneric.git"
FREEDOOM_ZIP_URL = (
    "https://github.com/freedoom/freedoom/releases/download/v0.13.0/freedoom-0.13.0.zip"
)

DISK_SIZE_MIB = 48

# Platform backends & external audio backends to exclude from upstream doomgeneric
EXCLUDED_UPSTREAM_SRCS = {
    "doomgeneric_allegro.c",
    "doomgeneric_ascii.c",
    "doomgeneric_emscripten.c",
    "doomgeneric_linuxvt.c",
    "doomgeneric_sdl.c",
    "doomgeneric_soso.c",
    "doomgeneric_sosox.c",
    "doomgeneric_win.c",
    "doomgeneric_xlib.c",
    "i_allegromusic.c",
    "i_allegrosound.c",
    "i_sdlmusic.c",
    "i_sdlsound.c",
}


def run_cmd(cmd: list[str], *, capture: bool = False) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        cmd,
        check=True,
        text=True,
        capture_output=capture,
    )


def fetch_sources() -> None:
    if not (DG_SRC_DIR / "doomgeneric.c").is_file():
        if DG_REPO_DIR.exists():
            shutil.rmtree(DG_REPO_DIR)
        DG_REPO_DIR.parent.mkdir(parents=True, exist_ok=True)
        print(f"[fetch] Cloning {DOOMGENERIC_GIT_URL} -> {DG_REPO_DIR}")
        run_cmd(["git", "clone", "--depth", "1", DOOMGENERIC_GIT_URL, str(DG_REPO_DIR)])
    else:
        print(f"[fetch] Using cached {DG_REPO_DIR}")

    WAD_DIR.mkdir(parents=True, exist_ok=True)
    if not WAD_FILE.is_file():
        if not WAD_ZIP.is_file():
            print(f"[fetch] Downloading {FREEDOOM_ZIP_URL} -> {WAD_ZIP}")
            run_cmd(["curl", "-fL", "--retry", "3", "-o", str(WAD_ZIP), FREEDOOM_ZIP_URL])
        print(f"[fetch] Extracting freedoom1.wad -> {WAD_FILE}")
        with zipfile.ZipFile(WAD_ZIP, "r") as zf:
            target_member = None
            for name in zf.namelist():
                if name.endswith("/freedoom1.wad") or name == "freedoom1.wad":
                    target_member = name
                    break
            if target_member is None:
                raise RuntimeError("freedoom1.wad not found inside freedoom-0.13.0.zip")
            with zf.open(target_member) as src_f, open(WAD_FILE, "wb") as dst_f:
                shutil.copyfileobj(src_f, dst_f)
    else:
        print(f"[fetch] Using cached {WAD_FILE} ({WAD_FILE.stat().st_size:,} B)")


def discover_upstream_sources() -> list[pathlib.Path]:
    mk_text = (DG_SRC_DIR / "Makefile").read_text(encoding="utf-8", errors="replace")
    m = re.search(r"^SRC_DOOM\s*=\s*(.+)$", mk_text, re.MULTILINE)
    if not m:
        raise RuntimeError(f"Could not find SRC_DOOM in {DG_SRC_DIR / 'Makefile'}")
    sources: list[pathlib.Path] = []
    for tok in m.group(1).split():
        if not tok.endswith(".o"):
            continue
        cname = tok[:-2] + ".c"
        if cname in EXCLUDED_UPSTREAM_SRCS:
            continue
        cpath = DG_SRC_DIR / cname
        if not cpath.is_file():
            raise RuntimeError(f"Missing upstream source listed in Makefile: {cpath}")
        sources.append(cpath)
    return sources


def compile_one(
    src: pathlib.Path,
    obj: pathlib.Path,
    *,
    strict: bool,
    extra_defs: list[str] | None = None,
) -> pathlib.Path:
    cmd = [
        "clang",
        "--target=x86_64-none-elf",
        "-ffreestanding",
        "-nostdinc",
        "-fno-builtin",
        "-fno-stack-protector",
        "-fno-pic",
        "-fno-pie",
        "-mno-red-zone",
        "-Os",
        "-ffunction-sections",
        "-fdata-sections",
        f"-I{DEWOS_INC_DIR}",
        f"-I{DG_SRC_DIR}",
        "-DNORMALUNIX",
        "-DLINUX",
        "-DDOOMGENERIC_RESX=320",
        "-DDOOMGENERIC_RESY=200",
    ]
    if strict:
        cmd += ["-Wall", "-Wextra", "-Werror"]
    else:
        cmd += ["-w"]
    if extra_defs:
        cmd += extra_defs
    cmd += ["-c", str(src), "-o", str(obj)]
    run_cmd(cmd)
    return obj


def build_doom_elf() -> list[pathlib.Path]:
    OBJ_DIR.mkdir(parents=True, exist_ok=True)
    upstream_srcs = discover_upstream_sources()
    dewos_srcs = [
        DEWOS_DG_DIR / "dg_libc.c",
        DEWOS_DG_DIR / "doomgeneric_dewos.c",
    ]
    print(
        f"[build] Compiling {len(upstream_srcs)} upstream doomgeneric C files + "
        f"{len(dewos_srcs)} DewOS runtime files..."
    )

    jobs: list[tuple[pathlib.Path, pathlib.Path, bool]] = []
    for s in upstream_srcs:
        jobs.append((s, OBJ_DIR / f"up_{s.stem}.o", False))
    for s in dewos_srcs:
        jobs.append((s, OBJ_DIR / f"dewos_{s.stem}.o", True))

    objs: list[pathlib.Path] = []
    max_workers = max(2, min(16, os.cpu_count() or 4))
    with ThreadPoolExecutor(max_workers=max_workers) as pool:
        futs = {
            pool.submit(compile_one, src, obj, strict=strict): (src, obj)
            for src, obj, strict in jobs
        }
        for fut in as_completed(futs):
            objs.append(fut.result())

    # Deterministic link order
    objs.sort(key=lambda p: p.name)

    doom_ld = OUT_DIR / "doom.ld"
    doom_ld.write_text(
        """ENTRY(_start)
PHDRS {
    text   PT_LOAD FLAGS(5) FILEHDR PHDRS;
    rodata PT_LOAD FLAGS(4);
    data   PT_LOAD FLAGS(6);
}
SECTIONS {
    . = 0x00401000 + SIZEOF_HEADERS;
    .text : {
        *(.text._start)
        *(.text .text.*)
    } :text
    . = ALIGN(4096);
    .rodata : {
        *(.rodata .rodata.*)
    } :rodata
    . = ALIGN(4096);
    .data : {
        *(.data .data.*)
    } :data
    .bss : ALIGN(16) {
        *(.bss .bss.*)
        *(COMMON)
    } :data
    /DISCARD/ : { *(.comment) *(.eh_frame*) *(.note*) }
}
""",
        encoding="utf-8",
    )

    print(f"[link] Linking static W^X ELF64 -> {DOOM_ELF}")
    run_cmd(
        [
            "ld.lld",
            "--nostdlib",
            "--no-pie",
            "--gc-sections",
            "-z",
            "max-page-size=4096",
            "-T",
            str(doom_ld),
            *[str(o) for o in objs],
            "-o",
            str(DOOM_ELF),
        ]
    )
    return upstream_srcs


def build_init_elf(extra_arg: str | None = None) -> None:
    init_src = DEWOS_DG_DIR / "real_doom_init.c"
    init_obj = OBJ_DIR / "real_doom_init.o"
    extra_defs = [f'-DREAL_DOOM_EXTRA_ARG="{extra_arg}"'] if extra_arg else []
    run_cmd(
        [
            "clang",
            "--target=x86_64-none-elf",
            "-ffreestanding",
            "-nostdinc",
            "-fno-builtin",
            "-fno-stack-protector",
            "-fno-pic",
            "-fno-pie",
            "-mno-sse",
            "-mno-sse2",
            "-mno-red-zone",
            "-Os",
            "-Wall",
            "-Wextra",
            "-Werror",
            *extra_defs,
            "-c",
            str(init_src),
            "-o",
            str(init_obj),
        ]
    )
    init_ld = OUT_DIR / "real_doom_init.ld"
    init_ld.write_text(
        """ENTRY(_start)
PHDRS {
    text PT_LOAD FLAGS(5) FILEHDR PHDRS;
    data PT_LOAD FLAGS(6);
}
SECTIONS {
    . = 0x00401000 + SIZEOF_HEADERS;
    .text : { *(.text .text.*) } :text
    .rodata : ALIGN(16) { *(.rodata .rodata.*) } :text
    . = 0x00404000;
    .data : { *(.data .data.*) } :data
    .bss : ALIGN(16) { *(.bss .bss.*) *(COMMON) } :data
    /DISCARD/ : { *(.comment) *(.eh_frame*) *(.note*) }
}
""",
        encoding="utf-8",
    )
    run_cmd(
        [
            "ld.lld",
            "--nostdlib",
            "--no-pie",
            "--strip-all",
            "-z",
            "max-page-size=4096",
            "-T",
            str(init_ld),
            str(init_obj),
            "-o",
            str(INIT_ELF),
        ]
    )
    print(f"[build] real_doom_init.elf: {INIT_ELF.stat().st_size:,} B")


def verify_elf64_wx(elf_path: pathlib.Path) -> list[dict[str, int]]:
    data = elf_path.read_bytes()
    if len(data) < 64 or data[:4] != b"\x7fELF":
        raise RuntimeError(f"{elf_path}: not an ELF binary")
    ei_class, ei_data = data[4], data[5]
    if ei_class != 2 or ei_data != 1:
        raise RuntimeError(f"{elf_path}: expected 64-bit little-endian ELF")
    e_type, e_machine, _e_ver, e_entry, e_phoff, _e_shoff, _e_flags, _e_ehsize, e_phentsize, e_phnum = (
        struct.unpack_from("<HHIQQQIHHH", data, 16)
    )
    if e_type != 2:
        raise RuntimeError(f"{elf_path}: expected ET_EXEC (2), got {e_type}")
    if e_machine != 62:
        raise RuntimeError(f"{elf_path}: expected EM_X86_64 (62), got {e_machine}")
    if e_entry < 0x00401000:
        raise RuntimeError(f"{elf_path}: e_entry 0x{e_entry:x} < 0x401000")

    loads: list[dict[str, int]] = []
    entry_in_exec = False
    for i in range(e_phnum):
        off = e_phoff + i * e_phentsize
        p_type, p_flags, p_offset, p_vaddr, p_paddr, p_filesz, p_memsz, p_align = struct.unpack_from(
            "<IIQQQQQQ", data, off
        )
        if p_type != 1:  # PT_LOAD
            continue
        is_w = bool(p_flags & 2)
        is_x = bool(p_flags & 1)
        if is_w and is_x:
            raise RuntimeError(
                f"{elf_path}: W^X VIOLATION in PT_LOAD at vaddr=0x{p_vaddr:x} flags={p_flags}"
            )
        if p_vaddr < 0x00400000 or (p_vaddr + p_memsz) >= 0x03F80000:
            raise RuntimeError(
                f"{elf_path}: PT_LOAD [0x{p_vaddr:x}, 0x{p_vaddr + p_memsz:x}) outside DewOS user window"
            )
        if (p_offset & 0xFFF) != (p_vaddr & 0xFFF):
            raise RuntimeError(
                f"{elf_path}: PT_LOAD page offset mismatch offset=0x{p_offset:x} vaddr=0x{p_vaddr:x}"
            )
        if is_x and p_vaddr <= e_entry < p_vaddr + p_filesz:
            entry_in_exec = True
        loads.append(
            {
                "flags": p_flags,
                "offset": p_offset,
                "vaddr": p_vaddr,
                "filesz": p_filesz,
                "memsz": p_memsz,
                "align": p_align,
            }
        )

    if not loads:
        raise RuntimeError(f"{elf_path}: zero PT_LOAD segments")
    if not entry_in_exec:
        raise RuntimeError(f"{elf_path}: e_entry 0x{e_entry:x} not inside executable PT_LOAD filesz")

    # Verify pairwise disjoint page ranges
    page_ranges = []
    for seg in loads:
        lo = seg["vaddr"] & ~0xFFF
        hi = (seg["vaddr"] + seg["memsz"] + 0xFFF) & ~0xFFF
        page_ranges.append((lo, hi, seg["vaddr"]))
    page_ranges.sort()
    for a, b in zip(page_ranges, page_ranges[1:]):
        if a[1] > b[0]:
            raise RuntimeError(
                f"{elf_path}: overlapping PT_LOAD page ranges "
                f"[0x{a[0]:x}, 0x{a[1]:x}) vs [0x{b[0]:x}, 0x{b[1]:x})"
            )

    # Verify 0 undefined symbols via llvm-readelf -s
    sym_out = run_cmd(["llvm-readelf", "-s", str(elf_path)], capture=True).stdout
    und_syms = []
    for line in sym_out.splitlines():
        parts = line.split()
        if len(parts) >= 8 and parts[6] == "UND" and parts[7] != "":
            # Skip null symbol 0
            if parts[0] != "0:":
                und_syms.append(parts[7])
    if und_syms:
        raise RuntimeError(f"{elf_path}: undefined symbols found: {und_syms}")

    readelf_l = run_cmd(["llvm-readelf", "-l", str(elf_path)], capture=True).stdout
    print(f"[verify] {elf_path.name}: ET_EXEC, entry=0x{e_entry:x}, 0 UND, W^X & disjoint PT_LOAD OK")
    print(readelf_l.strip())
    return loads


def build_ext2_disk() -> None:
    if STAGING_DIR.exists():
        shutil.rmtree(STAGING_DIR)
    STAGING_DIR.mkdir(parents=True, exist_ok=True)

    dst_doom = STAGING_DIR / "doom"
    dst_wad = STAGING_DIR / "freedoom1.wad"
    shutil.copy2(DOOM_ELF, dst_doom)
    shutil.copy2(WAD_FILE, dst_wad)
    os.chmod(dst_doom, 0o755)
    os.chmod(dst_wad, 0o644)

    if DISK_IMG.exists():
        DISK_IMG.unlink()

    disk_bytes = DISK_SIZE_MIB * 1024 * 1024
    with open(DISK_IMG, "wb") as f:
        f.truncate(disk_bytes)

    print(f"[disk] Formatting {DISK_SIZE_MIB} MiB ext2 disk image -> {DISK_IMG}")
    run_cmd(
        [
            "mke2fs",
            "-F",
            "-q",
            "-t",
            "ext2",
            "-b",
            "4096",
            "-r",
            "1",
            "-L",
            "dewos-doom",
            "-O",
            "^metadata_csum,^64bit,^dir_index,^extent",
            "-d",
            str(STAGING_DIR),
            str(DISK_IMG),
        ]
    )

    print(f"[disk] Verifying with e2fsck -fn {DISK_IMG}")
    ck = subprocess.run(["e2fsck", "-fn", str(DISK_IMG)], text=True, capture_output=True)
    if ck.returncode != 0:
        raise RuntimeError(
            f"e2fsck -fn failed (rc={ck.returncode}):\n{ck.stdout}\n{ck.stderr}"
        )
    print(f"[disk] e2fsck -fn PASSED (rc=0): {ck.stdout.strip()}")


def run_host_smoke() -> None:
    print("[smoke] Executing static build/real_doom/doom.elf natively on host Linux...")
    res = subprocess.run(
        [
            "timeout",
            "15s",
            str(DOOM_ELF),
            "-smoke",
            "-iwad",
            str(WAD_FILE),
            "-warp",
            "1",
            "1",
        ],
        text=True,
        capture_output=True,
    )
    if res.returncode != 0:
        raise RuntimeError(
            f"Host smoke failed (rc={res.returncode}):\nSTDOUT:\n{res.stdout}\nSTDERR:\n{res.stderr}"
        )
    if "REAL_DOOM_FRAME_OK" not in res.stdout or "real-doom: doomgeneric+freedoom+fb0=ok" not in res.stdout:
        raise RuntimeError(
            f"Host smoke missing expected markers!\nSTDOUT:\n{res.stdout}\nSTDERR:\n{res.stderr}"
        )
    print("[smoke] Host native execution PASSED:")
    for line in res.stdout.splitlines():
        if any(k in line for k in ("DOOM", "Freedoom", "REAL_DOOM", "real-doom", "zone", "I_Init")):
            print(f"  {line}")


def _make_cpio_newc(entries: list[tuple[str, int, bytes]]) -> bytes:
    out = bytearray()
    ino = 1
    for name, mode, data in entries:
        name_b = name.encode("ascii") + b"\x00"
        hdr = (
            "070701"
            f"{ino:08x}{mode:08x}{0:08x}{0:08x}{1:08x}{0:08x}"
            f"{len(data):08x}{0:08x}{0:08x}{0:08x}{0:08x}"
            f"{len(name_b):08x}{0:08x}"
        ).encode("ascii")
        out.extend(hdr)
        out.extend(name_b)
        while len(out) % 4 != 0:
            out.append(0)
        out.extend(data)
        while len(out) % 4 != 0:
            out.append(0)
        ino += 1
    t_name = b"TRAILER!!!\x00"
    t_hdr = ("070701" + "00000000" * 11 + f"{len(t_name):08x}" + "00000000").encode("ascii")
    out.extend(t_hdr)
    out.extend(t_name)
    while len(out) % 4 != 0:
        out.append(0)
    return bytes(out)


def build_dewos_kernel_elf(out_elf: pathlib.Path) -> None:
    x86_dir = BUILD_DIR / "x86_64"
    for req in ("boot.o", "trap.o", "uaccess.o", "kernel_dew.o"):
        if not (x86_dir / req).exists():
            raise RuntimeError(f"Missing {x86_dir / req}; run `just build-x86_64` first")

    init_bytes = INIT_ELF.read_bytes()
    cpio_bytes = _make_cpio_newc(
        [
            ("sbin/init", 0o100755, init_bytes),
            ("etc/hostname", 0o100644, b"dewos-doom\n"),
        ]
    )
    cpio_path = OUT_DIR / "real_doom_initramfs.cpio"
    cpio_path.write_bytes(cpio_bytes)

    blob_s = OUT_DIR / "real_doom_initramfs_blob.S"
    blob_s.write_text(
        '.section .rodata.initramfs, "a"\n'
        ".balign 16\n"
        ".globl __initramfs_start\n"
        "__initramfs_start:\n"
        f'  .incbin "{cpio_path}"\n'
        ".globl __initramfs_end\n"
        "__initramfs_end:\n",
        encoding="utf-8",
    )
    blob_o = OUT_DIR / "real_doom_initramfs_blob.o"
    run_cmd(
        [
            "clang",
            "--target=x86_64-none-elf",
            "-ffreestanding",
            "-fno-pic",
            "-mcmodel=kernel",
            "-c",
            str(blob_s),
            "-o",
            str(blob_o),
        ]
    )
    run_cmd(
        [
            "ld.lld",
            "-T",
            str(ROOT / "kernel" / "10_arch" / "x86_64" / "linker.ld"),
            "--nostdlib",
            "--gc-sections",
            str(x86_dir / "boot.o"),
            str(x86_dir / "trap.o"),
            str(x86_dir / "uaccess.o"),
            str(blob_o),
            str(x86_dir / "kernel_dew.o"),
            "-o",
            str(out_elf),
        ]
    )
    print(f"[kernel] Linked {out_elf} ({out_elf.stat().st_size:,} B)")


def _ppm_to_png(ppm_path: pathlib.Path, png_path: pathlib.Path) -> tuple[int, int, int, int]:
    raw = ppm_path.read_bytes()
    idx = 0
    tokens: list[bytes] = []
    while len(tokens) < 4:
        while idx < len(raw) and raw[idx] in b" \t\r\n":
            idx += 1
        if raw[idx : idx + 1] == b"#":
            while idx < len(raw) and raw[idx] != 10:
                idx += 1
            continue
        start = idx
        while idx < len(raw) and raw[idx] not in b" \t\r\n":
            idx += 1
        tokens.append(raw[start:idx])
    if tokens[0] != b"P6":
        raise RuntimeError(f"Expected binary P6 PPM, got {tokens[0]!r}")
    w, h, maxv = int(tokens[1]), int(tokens[2]), int(tokens[3])
    if maxv != 255:
        raise RuntimeError(f"Unsupported PPM maxval {maxv}")
    idx += 1
    pixels = raw[idx : idx + w * h * 3]
    if len(pixels) != w * h * 3:
        raise RuntimeError(f"Truncated PPM pixels: got {len(pixels)}, expected {w * h * 3}")

    nonzero = 0
    colors: set[tuple[int, int, int]] = set()
    for p in range(0, len(pixels), 3):
        r, g, b = pixels[p], pixels[p + 1], pixels[p + 2]
        if r or g or b:
            nonzero += 1
            if len(colors) < 512:
                colors.add((r, g, b))

    def _chunk(ctype: bytes, data: bytes) -> bytes:
        crc = zlib.crc32(ctype + data) & 0xFFFFFFFF
        return struct.pack(">I", len(data)) + ctype + data + struct.pack(">I", crc)

    scanlines = bytearray()
    stride = w * 3
    for y in range(h):
        scanlines.append(0)
        scanlines.extend(pixels[y * stride : (y + 1) * stride])

    ihdr = struct.pack(">IIBBBBB", w, h, 8, 2, 0, 0, 0)
    png_data = (
        b"\x89PNG\r\n\x1a\n"
        + _chunk(b"IHDR", ihdr)
        + _chunk(b"IDAT", zlib.compress(bytes(scanlines), 6))
        + _chunk(b"IEND", b"")
    )
    png_path.parent.mkdir(parents=True, exist_ok=True)
    png_path.write_bytes(png_data)
    return w, h, nonzero, len(colors)


def run_qemu_smoke(screenshot_png: pathlib.Path | None) -> None:
    build_init_elf("-smoke")
    verify_elf64_wx(INIT_ELF)
    kern_elf = OUT_DIR / "dewos-real-doom-smoke-x86_64.elf"
    build_dewos_kernel_elf(kern_elf)

    mon_sock = OUT_DIR / "qemu_real_doom_mon.sock"
    if mon_sock.exists():
        mon_sock.unlink()
    ppm_path = OUT_DIR / "real_doom_fb0.ppm"
    if ppm_path.exists():
        ppm_path.unlink()

    use_kvm = os.path.exists("/dev/kvm") and os.access("/dev/kvm", os.R_OK | os.W_OK)
    cpu_args = ["-enable-kvm", "-cpu", "host"] if use_kvm else ["-cpu", "qemu64,+smap,+smep"]
    cmd = [
        "qemu-system-x86_64",
        "-machine",
        "q35",
        *cpu_args,
        "-m",
        "256M",
        "-display",
        "none",
        "-vga",
        "std",
        "-monitor",
        f"unix:{mon_sock},server=on,wait=off",
        "-serial",
        "stdio",
        "-no-reboot",
        "-device",
        "isa-debug-exit,iobase=0xf4,iosize=0x04",
        "-drive",
        f"if=none,file={DISK_IMG},format=raw,id=hd0",
        "-device",
        "virtio-blk-pci,disable-legacy=off,drive=hd0",
        "-kernel",
        str(kern_elf),
    ]
    print(f"[qemu-smoke] Booting DewOS x86_64 + doomgeneric + Freedoom ({'KVM' if use_kvm else 'TCG'})...")
    proc = subprocess.Popen(
        cmd,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        bufsize=0,
    )
    assert proc.stdout is not None
    out_chunks: list[bytes] = []
    dumped = False
    deadline = time.monotonic() + 60.0

    try:
        while time.monotonic() < deadline:
            rlist, _, _ = select.select([proc.stdout], [], [], 0.25)
            if rlist:
                chunk = os.read(proc.stdout.fileno(), 4096)
                if not chunk:
                    break
                out_chunks.append(chunk)
                text_so_far = b"".join(out_chunks).decode("utf-8", errors="replace")
                if not dumped and "REAL_DOOM_FRAME_OK" in text_so_far and mon_sock.exists():
                    try:
                        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
                            s.settimeout(2.0)
                            s.connect(str(mon_sock))
                            s.sendall(f"screendump {ppm_path}\n".encode("ascii"))
                            time.sleep(0.25)
                        dumped = ppm_path.exists() and ppm_path.stat().st_size > 1024
                    except OSError:
                        pass
            if proc.poll() is not None:
                while True:
                    r2, _, _ = select.select([proc.stdout], [], [], 0.05)
                    if not r2:
                        break
                    c2 = os.read(proc.stdout.fileno(), 4096)
                    if not c2:
                        break
                    out_chunks.append(c2)
                break
        else:
            proc.kill()
            raise RuntimeError("QEMU Real-Doom smoke timed out after 60s")
    finally:
        if proc.poll() is None:
            proc.kill()
        proc.wait(timeout=5)
        if mon_sock.exists():
            mon_sock.unlink()

    rc = proc.returncode
    serial_out = b"".join(out_chunks).decode("utf-8", errors="replace")
    print("[qemu-smoke] Serial output:")
    for line in serial_out.splitlines():
        print(f"  {line}")

    if rc not in (0, 33):
        raise RuntimeError(f"QEMU Real-Doom exited with unexpected rc={rc}")
    for marker in (
        "DewOS x86_64",
        "selftest=ok",
        "virtio-blk+ext2-stream=ok",
        "fb0=ok",
        "REAL_DOOM_FRAME_OK",
        "real-doom: doomgeneric+freedoom+fb0=ok",
    ):
        if marker not in serial_out:
            raise RuntimeError(f"QEMU Real-Doom missing expected marker: {marker!r}")

    if screenshot_png is not None:
        if not ppm_path.exists() or ppm_path.stat().st_size <= 1024:
            raise RuntimeError("Failed to capture Bochs VGA screendump from QEMU monitor")
        w, h, nonzero, uniq = _ppm_to_png(ppm_path, screenshot_png)
        print(
            f"[qemu-smoke] Captured live Bochs VGA screenshot -> {screenshot_png} "
            f"({w}x{h}, nonzero_px={nonzero:,}, unique_colors={uniq})"
        )
        if w != 320 or h != 200 or nonzero < 5000 or uniq < 16:
            raise RuntimeError(
                f"Screenshot verification failed: {w}x{h}, nonzero={nonzero}, uniq={uniq}"
            )
    print("[qemu-smoke] ACTUAL UPSTREAM DOOM + FREEDOOM ON DEWOS PASSED!")


def main() -> int:
    ap = argparse.ArgumentParser(description="Build upstream doomgeneric + Freedoom ext2 disk for DewOS")
    ap.add_argument("--extra-init-arg", default=None, help="Optional extra arg baked into real_doom_init.elf")
    ap.add_argument("--host-smoke", action="store_true", help="Also run native host Linux smoke test on doom.elf")
    ap.add_argument("--build-kernel", default=None, help="Also link a bootable DewOS x86_64 kernel ELF at this path")
    ap.add_argument("--test-smoke", action="store_true", help="Boot actual doomgeneric + Freedoom on DewOS in QEMU")
    ap.add_argument("--screenshot", default=None, help="Save live QEMU Bochs VGA screendump PNG to this path")
    args = ap.parse_args()

    fetch_sources()
    upstream_srcs = build_doom_elf()
    build_init_elf(args.extra_init_arg)
    verify_elf64_wx(DOOM_ELF)
    verify_elf64_wx(INIT_ELF)
    build_ext2_disk()
    if args.host_smoke:
        run_host_smoke()
    if args.build_kernel:
        build_dewos_kernel_elf(pathlib.Path(args.build_kernel))
    if args.test_smoke:
        shot = pathlib.Path(args.screenshot) if args.screenshot else OUT_DIR / "dewos_real_doom_fb0.png"
        run_qemu_smoke(shot)

    print("\n=== Real-Doom Build Summary ===")
    print(f"  Upstream Doom C files : {len(upstream_srcs)}")
    print(f"  doom.elf              : {DOOM_ELF} ({DOOM_ELF.stat().st_size:,} B)")
    print(f"  real_doom_init.elf    : {INIT_ELF} ({INIT_ELF.stat().st_size:,} B)")
    print(f"  freedoom1.wad         : {WAD_FILE} ({WAD_FILE.stat().st_size:,} B)")
    print(f"  doom_disk.ext2        : {DISK_IMG} ({DISK_IMG.stat().st_size:,} B)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
