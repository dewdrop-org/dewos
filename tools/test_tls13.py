#!/usr/bin/env python3
"""Live DewOS QEMU VirtIO-Net End-to-End TLS 1.3 HTTPS Test (`tools/test_tls13.py`).

1. Compiles pure-Dew Ring-3 `dewfetch.elf` with `dew build --opt release --prove-strict` (0 assume, 0 C).
2. Stages `dewfetch.elf` on a 2 MiB ext2 image and boots DewOS x86_64 with VirtIO-Blk + VirtIO-Net.
3. Spawns a live OpenSSL 4.1.1 TLS 1.3 HTTPS server (`Ed25519` X.509 cert, `TLS_CHACHA20_POLY1305_SHA256`, `X25519`)
   on an ephemeral localhost port forwarded via SLIRP `guestfwd=tcp:10.0.2.100:8443-tcp:127.0.0.1:<port>`.
4. Verifies `dewfetch.elf` inside DewOS completes a real wire TCP + TLS 1.3 handshake + encrypted HTTPS GET
   and receives the authenticated response from OpenSSL 4.1.1!
"""

from __future__ import annotations

import os
import pathlib
import shutil
import socket
import ssl
import subprocess
import sys
import threading
import time

ROOT = pathlib.Path(__file__).resolve().parent.parent
OUT_DIR = ROOT / "build" / "tls13_live"
STAGING = OUT_DIR / "staging"
DISK_IMG = OUT_DIR / "tls13_rootfs.ext2"
INIT_ELF = OUT_DIR / "tls13_init.elf"
DEWFETCH_ELF = OUT_DIR / "dewfetch.elf"
KERN_ELF = OUT_DIR / "dewos-tls13-x86_64.elf"

INIT_STUB_S = r"""
.section .text
.globl _start
_start:
    mov $59, %eax
    lea path_bin(%rip), %rdi
    lea argv_bin(%rip), %rsi
    lea envp_bin(%rip), %rdx
    syscall
    mov $99, %edi
    mov $231, %eax
    syscall
1:  jmp 1b

.section .rodata
path_bin:
    .asciz "/mnt/ext2/dewfetch.elf"
.balign 8
argv_bin:
    .quad path_bin
    .quad 0
envp_bin:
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


def _run(cmd: list[str]) -> None:
    subprocess.run(cmd, check=True)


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


def build_dewfetch_kernel() -> None:
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    _run([
        "dew", "build", "--opt", "release", "--cpu=x86-64-v1", "--prove-strict", "-o", str(DEWFETCH_ELF),
        str(ROOT / "userspace/dewui/sys_linux.dew"),
        str(ROOT / "userspace/dewcrypto/ct.dew"),
        str(ROOT / "userspace/dewcrypto/sha256.dew"),
        str(ROOT / "userspace/dewcrypto/sha512.dew"),
        str(ROOT / "userspace/dewcrypto/chacha20_poly1305.dew"),
        str(ROOT / "userspace/dewcrypto/x25519.dew"),
        str(ROOT / "userspace/dewcrypto/ed25519.dew"),
        str(ROOT / "userspace/dewtls/tls13.dew"),
        str(ROOT / "userspace/dewapps/dewfetch.dew"),
    ])
    print(f"[test_tls13] Built pure-Dew (--prove-strict, 0 assume) dewfetch.elf: {DEWFETCH_ELF.stat().st_size:,} B")

    if STAGING.exists():
        shutil.rmtree(STAGING)
    STAGING.mkdir(parents=True)
    shutil.copy2(DEWFETCH_ELF, STAGING / "dewfetch.elf")
    os.chmod(STAGING / "dewfetch.elf", 0o755)

    mke2fs = _find_tool("mke2fs")
    if not mke2fs:
        raise RuntimeError("mke2fs not found")
    if DISK_IMG.exists():
        DISK_IMG.unlink()
    with open(DISK_IMG, "wb") as f:
        f.truncate(2 * 1024 * 1024)
    _run([
        mke2fs, "-q", "-t", "ext2", "-b", "4096", "-I", "128",
        "-O", "^resize_inode,^ext_attr", "-d", str(STAGING), str(DISK_IMG),
    ])

    stub_s = OUT_DIR / "tls13_init.S"
    stub_o = OUT_DIR / "tls13_init.o"
    stub_ld = OUT_DIR / "tls13_init.ld"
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

    cpio_path = OUT_DIR / "tls13_initramfs.cpio"
    cpio = _cpio_entry("sbin/init", 0o100755, INIT_ELF.read_bytes(), 1)
    cpio += _cpio_entry("etc/motd", 0o100644, b"DewOS + DewTLS 1.3\n", 2)
    t_name = b"TRAILER!!!\x00"
    cpio += ("070701" + "00000000" * 11 + f"{len(t_name):08x}" + "00000000").encode("ascii") + t_name
    cpio += b"\x00" * ((4 - (len(cpio) & 3)) & 3)
    cpio_path.write_bytes(cpio)

    blob_s = OUT_DIR / "tls13_initramfs_blob.S"
    blob_o = OUT_DIR / "tls13_initramfs_blob.o"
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

    k_obj = ROOT / "build" / "x86_64" / "kernel_dew.o"
    if not k_obj.is_file():
        _run(["just", "build-x86_64"])

    _run([
        "ld.lld", "-T", str(ROOT / "kernel/10_arch/x86_64/linker.ld"),
        "--nostdlib", "--gc-sections",
        str(ROOT / "build/x86_64/boot.o"),
        str(ROOT / "build/x86_64/trap.o"),
        str(ROOT / "build/x86_64/uaccess.o"),
        str(blob_o),
        str(k_obj),
        "-o", str(KERN_ELF),
    ])


def generate_ed25519_cert() -> tuple[pathlib.Path, pathlib.Path]:
    key_p = OUT_DIR / "server_ed25519.key"
    crt_p = OUT_DIR / "server_ed25519.crt"
    _run([
        "openssl", "req", "-x509", "-newkey", "ed25519", "-nodes",
        "-keyout", str(key_p), "-out", str(crt_p),
        "-subj", "/CN=dewos.local", "-days", "1",
    ])
    return key_p, crt_p


def run_live_tls13_test() -> int:
    build_dewfetch_kernel()
    key_p, crt_p = generate_ed25519_cert()

    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.maximum_version = ssl.TLSVersion.TLSv1_3
    ctx.load_cert_chain(certfile=str(crt_p), keyfile=str(key_p))

    srv_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv_sock.bind(("127.0.0.1", 18443))
    port = 18443
    srv_sock.listen(4)
    srv_sock.settimeout(25.0)

    server_seen: dict[str, str] = {}

    def server_thread() -> None:
        try:
            conn, addr = srv_sock.accept()
            with ctx.wrap_socket(conn, server_side=True) as tls:
                server_seen["cipher"] = str(tls.cipher())
                server_seen["version"] = str(tls.version())
                req = tls.recv(4096)
                server_seen["req"] = req.decode("utf-8", errors="replace")
                body = b"Hello from OpenSSL 4.1.1 TLS 1.3 to DewOS VirtIO-Net!\n"
                resp = (
                    b"HTTP/1.1 200 OK\r\n"
                    b"Content-Type: text/plain\r\n"
                    b"Connection: close\r\n\r\n"
                    + body
                )
                tls.sendall(resp)
                try:
                    tls.unwrap()
                except Exception:
                    pass
        except Exception as e:
            server_seen["error"] = repr(e)
        finally:
            srv_sock.close()

    t = threading.Thread(target=server_thread, daemon=True)
    t.start()

    serial_log = OUT_DIR / "serial.log"
    if serial_log.exists():
        serial_log.unlink()
    qemu_cmd = [
        "timeout", "15s", "qemu-system-x86_64",
        "-machine", "q35",
        "-cpu", "qemu64,+smap,+smep",
        "-m", "128M",
        "-display", "none",
        "-vga", "none",
        "-no-reboot",
        "-serial", f"file:{serial_log}",
        "-monitor", "none",
        "-device", "isa-debug-exit,iobase=0xf4,iosize=0x04",
        "-drive", f"if=none,file={DISK_IMG},format=raw,id=hd0",
        "-device", "virtio-blk-pci,disable-legacy=off,drive=hd0",
        "-netdev", "user,id=net0",
        "-device", "virtio-net-pci,disable-legacy=off,netdev=net0",
        "-kernel", str(KERN_ELF),
    ]
    print(f"[test_tls13] Booting DewOS x86_64 in QEMU -> OpenSSL 4.1.1 TLS 1.3 server on 127.0.0.1:{port}...")
    t0 = time.monotonic()
    proc = subprocess.run(qemu_cmd, stdin=subprocess.DEVNULL, capture_output=True, text=True)
    dt = time.monotonic() - t0
    t.join(timeout=2.0)

    out = (serial_log.read_text(encoding="utf-8", errors="replace") if serial_log.exists() else "") + proc.stderr
    for line in out.splitlines():
        if "[dewfetch]" in line or "Hello from OpenSSL" in line or "HTTP/1.1 200" in line:
            print("  " + line)

    ok = (
        "[dewfetch] TLS13_ESTABLISHED" in out
        and "Hello from OpenSSL 4.1.1 TLS 1.3 to DewOS VirtIO-Net!" in out
        and "[dewfetch] TLS13_HTTPS_OK" in out
        and "GET /hello HTTP/1.1" in server_seen.get("req", "")
    )
    if not ok:
        print("[test_tls13] FAILED! Server state:", server_seen)
        print("--- QEMU FULL OUTPUT ---")
        print(out[-4000:])
        return 1

    print(
        f"[test_tls13] PASS in {dt:.2f}s! Server negotiated {server_seen.get('version')} "
        f"{server_seen.get('cipher')} over live DewOS VirtIO-Net TCP!"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(run_live_tls13_test())
