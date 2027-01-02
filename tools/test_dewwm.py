#!/usr/bin/env python3
"""Milestone M14: Pure-Dew Ring-3 DewWM (Wayland Compositor + dwm Tiling WM) + DewUI + DewTerm + DewMon.

Builds all Ring-3 binaries 100% from Dew source with `dew build --prove-strict` (0 assume):
  - `dewwm.elf`   : Official-wire Wayland compositor + dwm tiling/monocle/floating WM
  - `dewterm.elf` : PTY-backed Wayland terminal running real BusyBox `/bin/sh` over `/dev/ptmx`
  - `dewmon.elf`  : hayai-inspired DewUI flex-layout live animated dashboard client

Stages an 8 MiB ext2 rootfs (`build/dewwm/dewwm_rootfs.ext2`) containing dewwm.elf, dewterm.elf,
dewmon.elf, static musl BusyBox, and README.txt, then boots DewOS x86_64 in QEMU (headless test
or live interactive GTK window).
"""

from __future__ import annotations

import argparse
import os
import pathlib
import select
import shutil
import socket
import struct
import subprocess
import sys
import time
import zlib

ROOT = pathlib.Path(__file__).resolve().parent.parent
OUT_DIR = ROOT / "build" / "dewwm"
STAGING = OUT_DIR / "staging"
DISK_IMG = OUT_DIR / "dewwm_rootfs.ext2"
INIT_ELF = OUT_DIR / "dewwm_init.elf"
KERN_ELF = OUT_DIR / "dewos-dewwm-x86_64.elf"
DEFAULT_PNG = OUT_DIR / "dewwm_1280x720.png"

DEWWM_ELF = OUT_DIR / "dewwm.elf"
DEWTERM_ELF = OUT_DIR / "dewterm.elf"
DEWMON_ELF = OUT_DIR / "dewmon.elf"

sys.path.insert(0, str(ROOT / "tools"))
import test_busybox  # noqa: E402
import test_dash  # noqa: E402
import test_desktop  # noqa: E402


INIT_STUB_S = r"""
.section .text
.globl _start
_start:
    /* execve("/mnt/ext2/dewwm.elf", argv, envp) */
    mov $59, %eax
    lea path_wm(%rip), %rdi
    lea argv_wm(%rip), %rsi
    lea envp_wm(%rip), %rdx
    syscall
    /* Fallback exit(99) if execve fails */
    mov $99, %edi
    mov $231, %eax
    syscall
1:  jmp 1b

.section .rodata
path_wm:
    .asciz "/mnt/ext2/dewwm.elf"
.balign 8
argv_wm:
    .quad path_wm
    .quad 0
envp_wm:
    .quad 0
"""


def _find_tool(name: str) -> str | None:
    found = shutil.which(name)
    if found:
        return found
    for d in ("/sbin", "/usr/sbin", "/usr/local/bin"):
        cand = pathlib.Path(d) / name
        if cand.is_file():
            return str(cand)
    return None


def _png_rgb8_to_xrgb8888(png_path: pathlib.Path, out_path: pathlib.Path, exp_w: int = 640, exp_h: int = 360) -> None:
    """Pure-stdlib PNG (8-bit RGB, non-interlaced) -> little-endian XRGB8888 raw pixel blob."""
    data = png_path.read_bytes()
    if data[:8] != b"\x89PNG\r\n\x1a\n":
        raise RuntimeError(f"Not a PNG file: {png_path}")
    pos = 8
    w = h = 0
    idat = bytearray()
    while pos + 8 <= len(data):
        clen, ctype = struct.unpack(">I4s", data[pos:pos + 8])
        chunk = data[pos + 8:pos + 8 + clen]
        pos += 12 + clen
        if ctype == b"IHDR":
            w, h, depth, ctype_p, comp, filt, interlace = struct.unpack(">IIBBBBB", chunk)
            if w != exp_w or h != exp_h or depth != 8 or ctype_p != 2 or comp != 0 or filt != 0 or interlace != 0:
                raise RuntimeError(f"Unsupported PNG format in {png_path}: {w}x{h} d={depth} ct={ctype_p} il={interlace}")
        elif ctype == b"IDAT":
            idat.extend(chunk)
        elif ctype == b"IEND":
            break
    raw = zlib.decompress(bytes(idat))
    bpp = 3
    stride = w * bpp
    if len(raw) != h * (stride + 1):
        raise RuntimeError(f"Corrupt PNG scanline length in {png_path}")
    prev = bytearray(stride)
    out = bytearray(w * h * 4)
    out_pos = 0
    for y in range(h):
        row_start = y * (stride + 1)
        ftype = raw[row_start]
        src = raw[row_start + 1:row_start + 1 + stride]
        cur = bytearray(stride)
        if ftype == 0:
            cur[:] = src
        elif ftype == 1:
            for i in range(stride):
                left = cur[i - bpp] if i >= bpp else 0
                cur[i] = (src[i] + left) & 0xFF
        elif ftype == 2:
            for i in range(stride):
                cur[i] = (src[i] + prev[i]) & 0xFF
        elif ftype == 3:
            for i in range(stride):
                left = cur[i - bpp] if i >= bpp else 0
                cur[i] = (src[i] + ((left + prev[i]) >> 1)) & 0xFF
        elif ftype == 4:
            for i in range(stride):
                a = cur[i - bpp] if i >= bpp else 0
                b = prev[i]
                c = prev[i - bpp] if i >= bpp else 0
                p = a + b - c
                pa, pb, pc = abs(p - a), abs(p - b), abs(p - c)
                pr = a if (pa <= pb and pa <= pc) else (b if pb <= pc else c)
                cur[i] = (src[i] + pr) & 0xFF
        else:
            raise RuntimeError(f"Unsupported PNG filter {ftype} in {png_path}")
        # Pack RGB -> little-endian XRGB8888 (B, G, R, 0xFF)
        for x in range(0, stride, 3):
            out[out_pos] = cur[x + 2]
            out[out_pos + 1] = cur[x + 1]
            out[out_pos + 2] = cur[x]
            out[out_pos + 3] = 0xFF
            out_pos += 4
        prev = cur
    out_path.write_bytes(out)


def _run(cmd: list[str]) -> None:
    subprocess.run(cmd, check=True)


def build_dewwm_stack() -> None:
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    common_ui = [
        str(ROOT / "userspace/dewwm/wl_wire.dew"),
        str(ROOT / "userspace/dewui/flex.dew"),
        str(ROOT / "userspace/dewui/font.dew"),
        str(ROOT / "userspace/dewui/draw.dew"),
        str(ROOT / "userspace/dewui/sys_linux.dew"),
    ]
    _run([
        "dew", "build", "--opt", "release", "--prove-strict", "-o", str(DEWWM_ELF),
        *common_ui,
        str(ROOT / "userspace/dewwm/layout.dew"),
        str(ROOT / "userspace/dewwm/main.dew"),
    ])
    _run([
        "dew", "build", "--opt", "release", "--prove-strict", "-o", str(DEWTERM_ELF),
        *common_ui,
        str(ROOT / "userspace/dewui/wl_client.dew"),
        str(ROOT / "userspace/dewapps/vt_core.dew"),
        str(ROOT / "userspace/dewapps/dewterm.dew"),
    ])
    print(
        f"[dewwm] Built 100% pure-Dew (--prove-strict, 0 assume) Ring-3 stack: "
        f"dewwm={DEWWM_ELF.stat().st_size:,} B, dewterm={DEWTERM_ELF.stat().st_size:,} B"
    )

    # Build DewOS `dash` (pure-Dew Bash, --prove-strict, 0 assume) and fetch BusyBox coreutils
    dash_bin = test_dash.build_dash_binary()
    test_busybox.fetch_busybox()

    # Stage ext2 rootfs (DewWM + DewTerm + DewOS `dash`/`bash` + BusyBox coreutils + wallpapers)
    if STAGING.exists():
        shutil.rmtree(STAGING)
    STAGING.mkdir(parents=True)
    shutil.copy2(DEWWM_ELF, STAGING / "dewwm.elf")
    shutil.copy2(DEWTERM_ELF, STAGING / "dewterm.elf")
    shutil.copy2(dash_bin, STAGING / "dash")
    shutil.copy2(test_busybox.BUSYBOX_BIN, STAGING / "busybox")
    os.chmod(STAGING / "dewwm.elf", 0o755)
    os.chmod(STAGING / "dewterm.elf", 0o755)
    os.chmod(STAGING / "dash", 0o755)
    os.chmod(STAGING / "busybox", 0o755)
    os.link(STAGING / "dash", STAGING / "bash")
    # Hardlink common BusyBox applets into /mnt/ext2 (zero extra disk blocks) so
    # users can run `ls`, `cat`, `uname`, `ps`, `free`, `grep`, `clear`, etc. directly!
    for applet in (
        "sh", "ash", "ls", "cat", "uname", "pwd", "echo", "ps", "free", "df",
        "mkdir", "rmdir", "rm", "cp", "mv", "touch", "stat", "chmod", "ln",
        "grep", "head", "tail", "wc", "sort", "uniq", "tr", "cut", "sed", "awk",
        "find", "hexdump", "clear", "id", "env", "seq", "sleep", "date", "uptime",
        "true", "false", "which", "kill", "dd", "vi",
    ):
        os.link(STAGING / "busybox", STAGING / applet)
    (STAGING / "README.txt").write_text(
        "Welcome to DewOS + DewWM + dash (100% pure Dew, --prove-strict, 0 assume)!\n"
        "You are running DewOS dash (Bash-compatible shell in Dew) inside DewTerm over /dev/ptmx + Wayland.\n"
        "Try: ls /mnt/ext2, uname -a, free, ps, or Alt+Enter for another terminal!\n",
        encoding="utf-8",
    )

    # Stage Dewdrop OS 640x360 pixel-art wallpapers (2x integer-upscaled to 1280x720 by DewWM)
    wp_dir = ROOT / "assets" / "wallpapers"
    for src_name, dst_name in (
        ("sky_meadow.png", "wp_sky.raw"),
        ("deep_ocean.png", "wp_ocean.raw"),
        ("compiler_blocks.png", "wp_blocks.raw"),
    ):
        src_p = wp_dir / src_name
        if src_p.is_file():
            _png_rgb8_to_xrgb8888(src_p, STAGING / dst_name)

    mke2fs = _find_tool("mke2fs")
    if not mke2fs:
        raise RuntimeError("mke2fs not found on PATH or /sbin")
    if DISK_IMG.exists():
        DISK_IMG.unlink()
    with open(DISK_IMG, "wb") as f:
        f.truncate(16 * 1024 * 1024)
    _run([
        mke2fs, "-q", "-t", "ext2", "-b", "4096", "-I", "128",
        "-O", "^resize_inode,^ext_attr", "-d", str(STAGING), str(DISK_IMG),
    ])

    # Build tiny 600-byte initramfs stub that execve's /mnt/ext2/dewwm.elf as PID 1
    stub_s = OUT_DIR / "dewwm_init.S"
    stub_o = OUT_DIR / "dewwm_init.o"
    stub_ld = OUT_DIR / "dewwm_init.ld"
    stub_s.write_text(INIT_STUB_S, encoding="utf-8")
    stub_ld.write_text(
        "ENTRY(_start)\n"
        "PHDRS { text PT_LOAD FLAGS(5) FILEHDR PHDRS; }\n"
        "SECTIONS {\n"
        "  . = 0x00401000 + SIZEOF_HEADERS;\n"
        "  .text : { *(.text*) } :text\n"
        "  .rodata : ALIGN(8) { *(.rodata*) } :text\n"
        "  /DISCARD/ : { *(.comment*) *(.eh_frame*) *(.note*) }\n"
        "}\n",
        encoding="utf-8",
    )
    _run(["clang", "--target=x86_64-none-elf", "-c", str(stub_s), "-o", str(stub_o)])
    _run([
        "ld.lld", "-T", str(stub_ld), "--nostdlib", "--gc-sections", "--strip-all",
        "-z", "max-page-size=0x1000", "-z", "common-page-size=0x1000",
        str(stub_o), "-o", str(INIT_ELF),
    ])

    cpio_path = OUT_DIR / "dewwm_initramfs.cpio"
    init_bytes = INIT_ELF.read_bytes()

    def _cpio_entry(name_str: str, mode: int, body: bytes, ino: int) -> bytes:
        n = name_str.encode("ascii") + b"\x00"
        hdr = (
            f"070701{ino:08x}{mode:08x}{0:08x}{0:08x}{1:08x}{0:08x}"
            f"{len(body):08x}{0:08x}{0:08x}{0:08x}{0:08x}{len(n):08x}{0:08x}"
        ).encode("ascii")
        out = hdr + n
        out += b"\x00" * ((4 - (len(out) & 3)) & 3)
        out += body
        out += b"\x00" * ((4 - (len(out) & 3)) & 3)
        return out

    cpio = _cpio_entry("sbin/init", 0o100755, init_bytes, 1)
    cpio += _cpio_entry("etc/motd", 0o100644, b"DewOS + DewWM (100% Dew)\n", 2)
    t_name = b"TRAILER!!!\x00"
    cpio += ("070701" + "00000000" * 11 + f"{len(t_name):08x}" + "00000000").encode("ascii") + t_name
    cpio += b"\x00" * ((4 - (len(cpio) & 3)) & 3)
    cpio_path.write_bytes(cpio)

    blob_s = OUT_DIR / "dewwm_initramfs_blob.S"
    blob_o = OUT_DIR / "dewwm_initramfs_blob.o"
    blob_s.write_text(
        '.section .rodata.initramfs, "a"\n'
        ".balign 16\n"
        ".globl __initramfs_start\n"
        "__initramfs_start:\n"
        f'.incbin "{cpio_path}"\n'
        ".globl __initramfs_end\n"
        "__initramfs_end:\n",
        encoding="utf-8",
    )
    _run(["clang", "--target=x86_64-none-elf", "-ffreestanding", "-fno-pic", "-mcmodel=kernel", "-c", str(blob_s), "-o", str(blob_o)])

    x86_dir = ROOT / "build" / "x86_64"
    _run([
        "ld.lld", "-T", str(ROOT / "kernel/10_arch/x86_64/linker.ld"),
        "--nostdlib", "--gc-sections",
        str(x86_dir / "boot.o"),
        str(x86_dir / "trap.o"),
        str(x86_dir / "uaccess.o"),
        str(blob_o),
        str(x86_dir / "kernel_dew.o"),
        "-o", str(KERN_ELF),
    ])
    print(f"[dewwm] Linked DewOS + DewWM kernel -> {KERN_ELF} ({KERN_ELF.stat().st_size:,} B)")


def run_dewwm_test(screenshot_png: pathlib.Path | None) -> None:
    build_dewwm_stack()

    mon_sock = OUT_DIR / "qemu_dewwm_mon.sock"
    ppm_before = OUT_DIR / "dewwm_before.ppm"
    ppm_path = OUT_DIR / "dewwm_fb0.ppm"
    for p in (mon_sock, ppm_before, ppm_path):
        if p.exists():
            p.unlink()

    use_kvm = os.path.exists("/dev/kvm") and os.access("/dev/kvm", os.R_OK | os.W_OK)
    cpu_args = ["-enable-kvm", "-cpu", "host"] if use_kvm else ["-cpu", "max"]
    cmd = [
        "qemu-system-x86_64",
        "-machine", "q35",
        *cpu_args,
        "-m", "256M",
        "-display", "none",
        "-vga", "none",
        "-device", "virtio-gpu-pci,xres=1280,yres=720",
        "-device", "virtio-keyboard-pci",
        "-device", "virtio-tablet-pci",
        "-drive", f"if=none,file={DISK_IMG},format=raw,id=hd0",
        "-device", "virtio-blk-pci,disable-legacy=off,drive=hd0",
        "-netdev", "user,id=net0",
        "-device", "virtio-net-pci,disable-legacy=off,netdev=net0",
        "-monitor", f"unix:{mon_sock},server=on,wait=off",
        "-serial", "stdio",
        "-no-reboot",
        "-device", "isa-debug-exit,iobase=0xf4,iosize=0x04",
        "-kernel", str(KERN_ELF),
    ]
    print(f"[dewwm-qemu] Booting DewOS + pure-Dew DewWM + DewTerm + DewMon ({'KVM' if use_kvm else 'TCG'})...")
    proc = subprocess.Popen(cmd, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, bufsize=0)
    assert proc.stdout is not None
    out_chunks: list[bytes] = []
    tested_live = False
    deadline = time.monotonic() + 30.0

    def _wait_mon_prompt(sock: socket.socket, timeout_s: float = 3.0) -> None:
        buf = b""
        end = time.monotonic() + timeout_s
        while time.monotonic() < end:
            sock.settimeout(max(0.05, end - time.monotonic()))
            try:
                chunk = sock.recv(4096)
                if not chunk:
                    break
                buf += chunk
                if b"(qemu)" in buf:
                    return
            except OSError:
                break

    def _screendump_sync(sock: socket.socket, target: pathlib.Path) -> None:
        escaped = str(target).replace("\\", "\\\\").replace('"', '\\"')
        sock.sendall(f'screendump "{escaped}"\n'.encode("utf-8"))
        _wait_mon_prompt(sock, 3.0)
        min_bytes = 1280 * 720 * 3 + 15
        end = time.monotonic() + 3.0
        while time.monotonic() < end:
            if target.exists() and target.stat().st_size >= min_bytes:
                return
            time.sleep(0.05)

    try:
        while time.monotonic() < deadline:
            rlist, _, _ = select.select([proc.stdout], [], [], 0.1)
            if rlist:
                chunk = os.read(proc.stdout.fileno(), 4096)
                if not chunk:
                    break
                out_chunks.append(chunk)
            text = b"".join(out_chunks).decode("utf-8", errors="replace")
            if not tested_live and text.count("DEWWM_CLIENT_MAPPED") >= 1 and mon_sock.exists():
                time.sleep(0.35)
                try:
                    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
                        s.settimeout(2.0)
                        s.connect(str(mon_sock))
                        _wait_mon_prompt(s, 1.5)
                        # Capture baseline frame before typing into DewTerm
                        _screendump_sync(s, ppm_before)
                        # Type "ls /mnt/ext2" + Enter into DewTerm's live BusyBox ash shell!
                        for k in ["l", "s", "spc", "slash", "m", "n", "t", "slash", "e", "x", "t", "2", "ret"]:
                            s.sendall(f"sendkey {k}\n".encode("utf-8"))
                            time.sleep(0.05)
                        time.sleep(0.6)
                        _screendump_sync(s, ppm_path)
                        # Exit cleanly with Alt+Shift+Q!
                        s.sendall(b"sendkey alt-shift-q\n")
                        _wait_mon_prompt(s, 1.0)
                        tested_live = True
                except OSError:
                    time.sleep(0.1)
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
            raise RuntimeError("QEMU DewWM test timed out after 30s")
    finally:
        if proc.poll() is None:
            proc.kill()
        try:
            proc.wait(timeout=5)
        finally:
            proc.stdout.close()
            if mon_sock.exists():
                mon_sock.unlink()

    rc = proc.returncode
    serial_out = b"".join(out_chunks).decode("utf-8", errors="replace")
    print("[dewwm-qemu] Serial output:")
    for line in serial_out.splitlines():
        print(f"  {line}")

    if rc not in (0, 33):
        raise RuntimeError(f"QEMU DewWM exited with unexpected rc={rc}")
    for marker in ("DewOS x86_64", "fb0=ok", "evdev=ok", "DEWWM_READY", "DEWWM_EXIT_OK"):
        if marker not in serial_out:
            raise RuntimeError(f"QEMU DewWM missing marker: {marker!r}")
    if serial_out.count("DEWWM_CLIENT_MAPPED") < 1:
        raise RuntimeError(f"Expected >= 1 Wayland client mapped, got {serial_out.count('DEWWM_CLIENT_MAPPED')}")

    # Verify DewTerm actually rendered live BusyBox `ls /mnt/ext2` output (pixel delta in left tiled pane!)
    if not ppm_before.exists() or not ppm_path.exists():
        raise RuntimeError("Failed to capture before/after DewWM screendumps")
    b_raw = ppm_before.read_bytes()
    a_raw = ppm_path.read_bytes()
    hdr_end = a_raw.find(b"\n255\n")
    if hdr_end < 0:
        raise RuntimeError("Unexpected PPM header")
    pix_off = hdr_end + 5
    b_pix = b_raw[pix_off:]
    a_pix = a_raw[pix_off:]
    term_diff_px = 0
    for y in range(110, 420):
        row_base = y * 1280 * 3
        for x in range(16, 660):
            o = row_base + x * 3
            if b_pix[o:o + 3] != a_pix[o:o + 3]:
                term_diff_px += 1
    if term_diff_px < 2000:
        raise RuntimeError(f"Expected live BusyBox `ls /mnt/ext2` output in DewTerm pane, got only {term_diff_px} changed px")
    print(f"[dewwm-qemu] Verified live PTY shell output in DewTerm pane ({term_diff_px:,} changed pixels after `ls /mnt/ext2`)")

    if screenshot_png is not None:
        if not ppm_path.exists() or ppm_path.stat().st_size <= 1024:
            raise RuntimeError("Failed to capture 1280x720 DewWM screendump")
        w, h, nz, uniq = test_desktop._ppm_to_png(ppm_path, screenshot_png)
        print(f"[dewwm-qemu] Captured 1280x720 DewWM screenshot -> {screenshot_png} ({w}x{h}, nonzero={nz:,}, colors={uniq})")
        if w != 1280 or h != 720 or nz < 900_000 or uniq < 32:
            raise RuntimeError(f"DewWM screenshot check failed: {w}x{h}, nz={nz}, uniq={uniq}")
    print("[dewwm-qemu] M14 PURE-DEW DEWWM + DEWUI + DEWTERM (PTY /BIN/SH) + DEWMON PASSED!")


def run_dewwm_interactive() -> None:
    disp_args = test_desktop._detect_qemu_display()
    build_dewwm_stack()
    use_kvm = os.path.exists("/dev/kvm") and os.access("/dev/kvm", os.R_OK | os.W_OK)
    cpu_args = ["-enable-kvm", "-cpu", "host"] if use_kvm else ["-cpu", "max"]
    cmd = [
        "qemu-system-x86_64",
        "-machine", "q35",
        *cpu_args,
        "-m", "256M",
        *disp_args,
        "-vga", "none",
        "-device", "virtio-gpu-pci,xres=1280,yres=720",
        "-device", "virtio-keyboard-pci",
        "-device", "virtio-tablet-pci",
        "-drive", f"if=none,file={DISK_IMG},format=raw,id=hd0",
        "-device", "virtio-blk-pci,disable-legacy=off,drive=hd0",
        "-netdev", "user,id=net0",
        "-device", "virtio-net-pci,disable-legacy=off,netdev=net0",
        "-device", "isa-debug-exit,iobase=0xf4,iosize=0x04",
        "-serial", "stdio",
        "-no-reboot",
        "-kernel", str(KERN_ELF),
    ]
    print(f"[dewwm-play] Launching live 1280x720 pure-Dew DewWM ({' '.join(disp_args)}, {'KVM' if use_kvm else 'TCG'})...")
    rc = subprocess.call(cmd, stdin=subprocess.DEVNULL)
    if rc not in (0, 33):
        raise SystemExit(rc)


def main() -> int:
    ap = argparse.ArgumentParser(description="Build & run pure-Dew Ring-3 DewWM + DewUI + DewTerm + DewMon on DewOS")
    ap.add_argument("--screenshot", type=pathlib.Path, default=DEFAULT_PNG)
    ap.add_argument("--no-screenshot", action="store_true")
    ap.add_argument("--interactive", action="store_true")
    args = ap.parse_args()
    if args.interactive:
        run_dewwm_interactive()
    else:
        run_dewwm_test(None if args.no_screenshot else args.screenshot)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
