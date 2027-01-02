#!/usr/bin/env python3
"""Timeout-bounded QEMU runner for DewOS Stage 0+ boot, wire TCP HTTP, writable ext2, and upstream UABI."""

from __future__ import annotations

import argparse
import contextlib
import http.server
import pathlib
import shutil
import socket
import subprocess
import sys
import threading
from typing import Iterator

ROOT = pathlib.Path(__file__).resolve().parent.parent
EXT2_DISK = ROOT / "build" / "test_disk.ext2"

WIRE_HTTP_HOST = "127.0.0.1"
WIRE_HTTP_PORT = 18080
WIRE_UDP_HOST = "127.0.0.1"
WIRE_UDP_PORT = 18081
WIRE_HTTP_RESPONSE = (
    b"HTTP/1.0 200 OK\r\n"
    b"Content-Type: text/plain\r\n"
    b"Content-Length: 15\r\n"
    b"\r\n"
    b"DewOS-Wire-TCP\n"
)
PERSIST_PAYLOAD = b"DewOS persistent ext2 write!\n"


class _WireTCPHandler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.0"
    timeout = 5.0

    def do_GET(self) -> None:
        self.close_connection = True
        try:
            if self.path == "/":
                self.wfile.write(WIRE_HTTP_RESPONSE)
                self.wfile.flush()
            else:
                self.send_error(404)
        except (BrokenPipeError, ConnectionResetError):
            return

    def log_message(self, format: str, *args: object) -> None:
        # Suppress per-request stderr spam during automated QEMU runs.
        return


class _ReuseThreadingHTTPServer(http.server.ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True


@contextlib.contextmanager
def wire_http_server() -> Iterator[_ReuseThreadingHTTPServer]:
    srv = _ReuseThreadingHTTPServer((WIRE_HTTP_HOST, WIRE_HTTP_PORT), _WireTCPHandler)
    th = threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
    th.start()

    udp_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    udp_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    udp_sock.bind((WIRE_UDP_HOST, WIRE_UDP_PORT))
    udp_sock.settimeout(0.1)
    udp_stop = threading.Event()

    def _udp_echo_loop() -> None:
        while not udp_stop.is_set():
            try:
                data, addr = udp_sock.recvfrom(2048)
            except socket.timeout:
                continue
            except OSError:
                break
            try:
                udp_sock.sendto(data, addr)
            except OSError:
                break

    udp_th = threading.Thread(target=_udp_echo_loop, daemon=True)
    udp_th.start()
    try:
        yield srv
    finally:
        udp_stop.set()
        udp_sock.close()
        udp_th.join(timeout=2.0)
        srv.shutdown()
        srv.server_close()
        th.join(timeout=2.0)


def _find_tool(name: str) -> str | None:
    found = shutil.which(name)
    if found:
        return found
    for candidate in (f"/sbin/{name}", f"/usr/sbin/{name}"):
        if pathlib.Path(candidate).is_file():
            return candidate
    return None


def ensure_ext2_disk(path: pathlib.Path = EXT2_DISK) -> pathlib.Path:
    mk_script = ROOT / "tools" / "mk_ext2_disk.py"
    subprocess.run(
        [sys.executable, str(mk_script), "--out", str(path)],
        check=True,
    )
    return path


def verify_persisted_ext2(arch: str, arch_disk: pathlib.Path) -> tuple[bool, str]:
    raw = arch_disk.read_bytes()
    if PERSIST_PAYLOAD not in raw:
        return False, f"persisted payload {PERSIST_PAYLOAD!r} not found in {arch_disk}"

    debugfs = _find_tool("debugfs")
    if debugfs:
        dbg = subprocess.run(
            [debugfs, "-R", "cat /persist.txt", str(arch_disk)],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            timeout=10,
        )
        if dbg.returncode != 0 or dbg.stdout != PERSIST_PAYLOAD:
            return (
                False,
                f"debugfs cat /persist.txt failed (rc={dbg.returncode}, stdout={dbg.stdout!r}, "
                f"stderr={dbg.stderr.decode('utf-8', errors='replace')!r})",
            )

    e2fsck = _find_tool("e2fsck")
    if e2fsck:
        fsck = subprocess.run(
            [e2fsck, "-fn", str(arch_disk)],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=10,
        )
        if fsck.returncode != 0:
            return (
                False,
                f"e2fsck -fn {arch_disk} failed (rc={fsck.returncode})\n"
                f"{fsck.stdout}\n{fsck.stderr}",
            )
        return True, f"persist.txt=ok, e2fsck=ok ({arch})"

    return True, f"persist.txt=ok, e2fsck=not-installed ({arch})"


def boot_command(
    arch: str, arch_disk: pathlib.Path, elf_override: pathlib.Path | None, smp: int, *,
    network: bool = True,
) -> tuple[list[str], set[int], pathlib.Path, str]:
    qemu = f"qemu-system-{arch}"
    if arch == "x86_64":
        label = "x86_64"
        elf = elf_override if elf_override is not None else (ROOT / "build" / "dewos-x86_64.elf")
        cmd = [
            qemu,
            "-machine", "q35",
            "-cpu", "qemu64,+smap,+smep",
            "-smp", str(smp),
            "-m", "128M",
            "-nographic",
            "-vga", "std",
            "-monitor", "none",
            "-serial", "stdio",
            "-no-reboot",
            "-device", "isa-debug-exit,iobase=0xf4,iosize=0x04",
            "-drive", f"if=none,file={arch_disk},format=raw,id=hd0",
            "-device", "virtio-blk-pci,disable-legacy=off,drive=hd0",
            "-kernel", str(elf),
        ]
        ok_codes = {0, 33}  # isa-debug-exit value 0x10 -> (0x10 << 1) | 1 = 33
    elif arch == "riscv64":
        label = "RV64"
        elf = elf_override if elf_override is not None else (ROOT / "build" / "dewos-riscv64.elf")
        cmd = [
            qemu,
            "-machine", "virt",
            "-smp", str(smp),
            "-m", "128M",
            "-nographic",
            "-vga", "std",
            "-monitor", "none",
            "-serial", "stdio",
            "-bios", "default",
            "-drive", f"if=none,file={arch_disk},format=raw,id=hd0",
            "-device", "virtio-blk-device,drive=hd0",
            "-kernel", str(elf),
        ]
        ok_codes = {0}
    elif arch == "aarch64":
        label = "ARM64"
        elf = elf_override if elf_override is not None else (ROOT / "build" / "dewos-aarch64.elf")
        arm_dtb = ROOT / "build" / "aarch64" / "virt.dtb"
        arm_dtb.parent.mkdir(parents=True, exist_ok=True)
        subprocess.run(
            [
                qemu,
                "-machine", f"virt,dumpdtb={arm_dtb}",
                "-cpu", "cortex-a72",
                "-m", "128M",
                "-nographic",
                "-monitor", "none",
            ],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            check=True,
            timeout=10,
        )
        cmd = [
            qemu,
            "-machine", "virt",
            "-cpu", "cortex-a72",
            "-smp", str(smp),
            "-m", "128M",
            "-nographic",
            "-vga", "std",
            "-monitor", "none",
            "-serial", "stdio",
            "-drive", f"if=none,file={arch_disk},format=raw,id=hd0",
            "-device", "virtio-blk-device,drive=hd0",
            "-device", f"loader,file={arm_dtb},addr=0x44000000,force-raw=on",
            "-kernel", str(elf),
        ]
        ok_codes = {0}
    else:
        raise ValueError(arch)

    if network:
        device = "virtio-net-pci,disable-legacy=off" if arch == "x86_64" else "virtio-net-device"
        cmd.extend(["-netdev", "user,id=net0", "-device", f"{device},netdev=net0"])
    else:
        cmd.extend(["-nic", "none"])
    return cmd, ok_codes, elf, label


def run_arch(
    arch: str,
    timeout_s: int,
    disk: pathlib.Path | None = None,
    *,
    upstream: bool = False,
    elf_override: pathlib.Path | None = None,
    smp: int = 1,
) -> int:
    qemu = f"qemu-system-{arch}"
    if shutil.which(qemu) is None:
        print(f"run_qemu ({arch}): SKIP ({qemu} not installed on host PATH)", file=sys.stderr)
        return 2

    if disk is None:
        disk = ensure_ext2_disk()

    arch_disk = ROOT / "build" / f"test_disk_{arch}.ext2"
    shutil.copyfile(disk, arch_disk)

    cmd, ok_codes, elf, label = boot_command(arch, arch_disk, elf_override, smp)

    expected = [
        f"DewOS {label}",
        "selftest=ok",
        "virtio-blk+ext2=ok",
        "virtio-net=ok",
        "wire-arp=ok",
        "wire-tcp-http=ok",
    ]
    if arch in ("riscv64", "aarch64"):
        expected.append("dtb-walk=ok")
    if arch == "riscv64":
        expected.append("dtb-uart+plic=ok")
    if smp > 1:
        expected.append("smp-online=ok")
        expected.append("smp-dispatch=ok")
    if upstream:
        expected.append("upstream_conformance: PASS (12/12)")
    else:
        expected.extend(
            [
                "fb0=ok",
                "init: user-wire-tcp=ok",
                "init: real-fork-cow=ok",
                "init: full-sockets+posix=ok",
                "init: ext2+fork+sockets+uio=ok",
                "init: elf64+cpio+auxv+syscalls=ok",
                "wc: bytes=39 lines=1",
                "sh: pipeline=ok",
                "doom: fb0+320x200+udp=ok",
                "sh: posix-shell=ok",
            ]
        )

    if not elf.exists():
        print(f"run_qemu ({arch}): missing kernel image {elf}", file=sys.stderr)
        return 1

    try:
        res = subprocess.run(
            cmd,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=timeout_s,
        )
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

    wire_icmp = "ok" if "wire-icmp=ok" in combined else "unavailable"
    if not upstream:
        ext2_ok, ext2_info = verify_persisted_ext2(arch, arch_disk)
        if not ext2_ok:
            print(f"run_qemu ({arch}): FAILED ext2 persistence check: {ext2_info}", file=sys.stderr)
            return 1
        print(
            f"run_qemu ({arch}): OK (rc={res.returncode}, wire-icmp={wire_icmp}, {ext2_info}, "
            f"matched {len(expected)} markers)"
        )
    else:
        print(
            f"run_qemu ({arch} upstream): OK (rc={res.returncode}, wire-icmp={wire_icmp}, "
            f"matched {len(expected)} markers)"
        )
    return 0


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--arch", default="all", choices=["all", "x86_64", "riscv64", "aarch64"])
    ap.add_argument("--timeout", type=int, default=20)
    ap.add_argument("--smp", type=int, default=1, help="Number of virtual CPUs/harts (>= 2 exercises SMP bring-up).")
    ap.add_argument(
        "--upstream",
        action="store_true",
        help="Validate upstream Linux UABI conformance suite output instead of init/sh markers.",
    )
    ap.add_argument(
        "--elf",
        type=pathlib.Path,
        default=None,
        help="Optional override path to kernel ELF image (requires single --arch).",
    )
    args = ap.parse_args()

    if args.elf is not None and args.arch == "all":
        print("run_qemu: --elf requires a specific --arch (not 'all')", file=sys.stderr)
        return 1

    disk = ensure_ext2_disk()
    arches = ["x86_64", "riscv64", "aarch64"] if args.arch == "all" else [args.arch]
    rc = 0
    with wire_http_server():
        for a in arches:
            r = run_arch(
                a,
                args.timeout,
                disk=disk,
                upstream=args.upstream,
                elf_override=args.elf,
                smp=args.smp,
            )
            if r == 1:
                return 1
            if r == 2 and rc == 0:
                rc = 2
    return rc


if __name__ == "__main__":
    raise SystemExit(main())
