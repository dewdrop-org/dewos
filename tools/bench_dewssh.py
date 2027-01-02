#!/usr/bin/env python3
"""Benchmark DewSSH vs OpenSSH /usr/bin/ssh (both using chacha20-poly1305@openssh.com + curve25519-sha256 + ssh-ed25519).

Uses blocking Popen.wait() with a separate watchdog timer thread (no subprocess.run(timeout=...)
polling quantization distortion) and verifies exact 32 MiB (33,554,432 bytes) transferred on
every download and upload measurement.
"""

from __future__ import annotations

import getpass
import hashlib
import os
import pathlib
import socket
import statistics
import subprocess
import sys
import tempfile
import threading
import time

ROOT = pathlib.Path(__file__).resolve().parent.parent
DEWSSH = ROOT / "build" / "dewssh" / "dewssh"
SSHD_BIN = "/usr/bin/sshd"
SSH_BIN = "/usr/bin/ssh"
SSH_KEYGEN = "/usr/bin/ssh-keygen"
TRANSFER_BYTES = 32 * 1024 * 1024  # 33,554,432 bytes (32 MiB)


def find_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def wait_port(port: int, timeout_s: float = 5.0) -> None:
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.2):
                return
        except OSError:
            time.sleep(0.02)
    raise RuntimeError(f"sshd failed to listen on 127.0.0.1:{port}")


def run_blocking_wait(cmd: list[str], stdin, stdout, stderr, watchdog_s: float = 30.0) -> tuple[int, float]:
    """Run cmd and time with blocking proc.wait() (zero Python polling quantization).
    A background watchdog timer kills proc only if watchdog_s is exceeded."""
    timed_out = False
    t0 = time.perf_counter()
    proc = subprocess.Popen(cmd, stdin=stdin, stdout=stdout, stderr=stderr)

    def kill_on_timeout() -> None:
        nonlocal timed_out
        timed_out = True
        try:
            proc.kill()
        except OSError:
            pass

    timer = threading.Timer(watchdog_s, kill_on_timeout)
    timer.daemon = True
    timer.start()
    try:
        rc = proc.wait()
        elapsed = time.perf_counter() - t0
    finally:
        timer.cancel()
    if timed_out:
        raise TimeoutError(f"Command exceeded {watchdog_s}s watchdog: {cmd[0]}")
    return rc, elapsed


def run_verified_download(cmd: list[str], watchdog_s: float = 30.0) -> float:
    """Measure 32 MiB download while verifying exact 33,554,432 bytes received on stdout."""
    timed_out = False
    t0 = time.perf_counter()
    proc = subprocess.Popen(cmd, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
    assert proc.stdout is not None

    def kill_on_timeout() -> None:
        nonlocal timed_out
        timed_out = True
        try:
            proc.kill()
        except OSError:
            pass

    timer = threading.Timer(watchdog_s, kill_on_timeout)
    timer.daemon = True
    timer.start()
    total = 0
    try:
        fd = proc.stdout.fileno()
        while True:
            chunk = os.read(fd, 262144)
            if not chunk:
                break
            total += len(chunk)
        rc = proc.wait()
        elapsed = time.perf_counter() - t0
    finally:
        timer.cancel()
        proc.stdout.close()
    if timed_out:
        raise TimeoutError(f"Download exceeded {watchdog_s}s watchdog: {cmd[0]}")
    if rc != 0 or total != TRANSFER_BYTES:
        raise RuntimeError(f"Download failed for {cmd[0]}: rc={rc}, bytes={total} (expected {TRANSFER_BYTES})")
    return elapsed


def run_verified_upload(cmd: list[str], upload_file: pathlib.Path, watchdog_s: float = 30.0) -> float:
    """Measure 32 MiB upload while verifying remote `wc -c` received exact 33,554,432 bytes."""
    timed_out = False
    with open(upload_file, "rb") as fin:
        t0 = time.perf_counter()
        proc = subprocess.Popen(cmd, stdin=fin, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
        assert proc.stdout is not None

        def kill_on_timeout() -> None:
            nonlocal timed_out
            timed_out = True
            try:
                proc.kill()
            except OSError:
                pass

        timer = threading.Timer(watchdog_s, kill_on_timeout)
        timer.daemon = True
        timer.start()
        try:
            out = proc.stdout.read()
            rc = proc.wait()
            elapsed = time.perf_counter() - t0
        finally:
            timer.cancel()
            proc.stdout.close()
    if timed_out:
        raise TimeoutError(f"Upload exceeded {watchdog_s}s watchdog: {cmd[0]}")
    got = out.strip()
    if rc != 0 or got != str(TRANSFER_BYTES).encode("ascii"):
        raise RuntimeError(f"Upload failed for {cmd[0]}: rc={rc}, remote wc -c={got!r} (expected {TRANSFER_BYTES})")
    return elapsed


def bench_samples(fn, warmups: int, iters: int) -> list[float]:
    for _ in range(warmups):
        fn()
    return [fn() for _ in range(iters)]


def main() -> None:
    if not DEWSSH.exists():
        print(f"Missing binary: {DEWSSH}", file=sys.stderr)
        sys.exit(1)

    user = getpass.getuser()
    with tempfile.TemporaryDirectory(prefix="dewssh_bench_") as td:
        tdir = pathlib.Path(td)
        os.chmod(tdir, 0o700)

        host_key = tdir / "host_ed25519"
        client_key = tdir / "client_ed25519"
        subprocess.run([SSH_KEYGEN, "-q", "-t", "ed25519", "-N", "", "-f", str(host_key)], check=True)
        subprocess.run([SSH_KEYGEN, "-q", "-t", "ed25519", "-N", "", "-f", str(client_key)], check=True)
        auth_keys = tdir / "authorized_keys"
        auth_keys.write_bytes(client_key.with_suffix(".pub").read_bytes())
        os.chmod(auth_keys, 0o600)

        port = find_free_port()
        cfg = tdir / "sshd_config"
        cfg.write_text(
            f"Port {port}\n"
            f"ListenAddress 127.0.0.1\n"
            f"HostKey {host_key}\n"
            f"AuthorizedKeysFile {auth_keys}\n"
            f"PidFile {tdir}/sshd.pid\n"
            f"UsePAM no\n"
            f"StrictModes no\n"
            f"PubkeyAuthentication yes\n"
            f"PasswordAuthentication no\n"
            f"KbdInteractiveAuthentication no\n"
            f"AllowUsers {user}\n"
            f"Ciphers chacha20-poly1305@openssh.com\n"
            f"KexAlgorithms curve25519-sha256\n"
            f"HostKeyAlgorithms ssh-ed25519\n"
            f"LogLevel ERROR\n",
            encoding="utf-8",
        )
        host_pub_parts = host_key.with_suffix(".pub").read_text(encoding="utf-8").strip().split()
        kh = tdir / "known_hosts"
        kh.write_text(f"[127.0.0.1]:{port} {host_pub_parts[0]} {host_pub_parts[1]}\n", encoding="utf-8")

        # 32 MiB deterministic upload payload on disk
        upload_file = tdir / "payload_32m.bin"
        chunk = bytes((i * 73 + 19) & 0xFF for i in range(65536))
        h = hashlib.sha256()
        with open(upload_file, "wb") as f:
            for _ in range(TRANSFER_BYTES // len(chunk)):
                f.write(chunk)
                h.update(chunk)
        expected_ul_sha = h.hexdigest().encode("ascii")

        sshd_proc = subprocess.Popen([SSHD_BIN, "-D", "-e", "-f", str(cfg)], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        try:
            wait_port(port)

            dew_base = [
                str(DEWSSH), "-p", str(port), "-i", str(client_key),
                "-o", "StrictHostKeyChecking=yes", "-o", f"UserKnownHostsFile={kh}", "-T",
                f"{user}@127.0.0.1",
            ]
            ssh_base = [
                SSH_BIN, "-p", str(port), "-i", str(client_key),
                "-o", "IdentitiesOnly=yes", "-o", "StrictHostKeyChecking=yes",
                "-o", f"UserKnownHostsFile={kh}", "-o", "Ciphers=chacha20-poly1305@openssh.com",
                "-o", "KexAlgorithms=curve25519-sha256", "-o", "LogLevel=ERROR",
                "-o", "BatchMode=yes", "-T",
                f"{user}@127.0.0.1",
            ]

            # Integrity pre-check: verify SHA-256 of 32 MiB upload through dewssh
            with open(upload_file, "rb") as fin:
                p_chk = subprocess.run([*dew_base, "sha256sum"], stdin=fin, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=30)
            if p_chk.returncode != 0 or not p_chk.stdout.startswith(expected_ul_sha):
                raise RuntimeError(f"32 MiB SHA-256 pre-check failed: rc={p_chk.returncode} out={p_chk.stdout!r}")

            # 1. Handshake + exec true latency (blocking proc.wait(), zero polling quantization)
            def run_exec(cmd_base: list[str]) -> float:
                rc, el = run_blocking_wait([*cmd_base, "true"], subprocess.DEVNULL, subprocess.DEVNULL, subprocess.DEVNULL, 15.0)
                if rc != 0:
                    raise RuntimeError(f"exec failed rc={rc}: {cmd_base[0]}")
                return el

            dew_lat = statistics.median(bench_samples(lambda: run_exec(dew_base), warmups=2, iters=15)) * 1000.0
            ssh_lat = statistics.median(bench_samples(lambda: run_exec(ssh_base), warmups=2, iters=15)) * 1000.0

            # 2. 32 MiB binary download (remote dd -> local verified byte counter, exact 33,554,432 bytes!)
            dl_cmd = "dd if=/dev/zero bs=65536 count=512 status=none"
            dew_dl_s = statistics.median(bench_samples(lambda: run_verified_download([*dew_base, dl_cmd]), warmups=1, iters=7))
            ssh_dl_s = statistics.median(bench_samples(lambda: run_verified_download([*ssh_base, dl_cmd]), warmups=1, iters=7))
            dew_dl_mbs = 32.0 / dew_dl_s
            ssh_dl_mbs = 32.0 / ssh_dl_s

            # 3. 32 MiB binary upload (local file -> remote wc -c, verified exact 33,554,432 bytes!)
            dew_ul_s = statistics.median(bench_samples(lambda: run_verified_upload([*dew_base, "wc -c"], upload_file), warmups=1, iters=7))
            ssh_ul_s = statistics.median(bench_samples(lambda: run_verified_upload([*ssh_base, "wc -c"], upload_file), warmups=1, iters=7))
            dew_ul_mbs = 32.0 / dew_ul_s
            ssh_ul_mbs = 32.0 / ssh_ul_s

            lat_ratio = ssh_lat / dew_lat
            dl_ratio = dew_dl_mbs / ssh_dl_mbs
            ul_ratio = dew_ul_mbs / ssh_ul_mbs
            geomean = (lat_ratio * dl_ratio * ul_ratio) ** (1.0 / 3.0)
            pct = (geomean - 1.0) * 100.0
            verdict = f"dewssh is {pct:.1f}% faster overall than /usr/bin/ssh" if pct >= 0 else f"dewssh is {-pct:.1f}% slower overall than /usr/bin/ssh"
            print(f"VERDICT: {verdict} (geomean {geomean:.2f}x across handshake, verified 32 MiB download, and verified 32 MiB upload).\n")
            print(f"{'Benchmark':<34} {'dewssh':>14} {'/usr/bin/ssh':>14} {'Speedup':>10}")
            print("-" * 76)
            print(f"{'Handshake + exec true (ms)':<34} {dew_lat:>11.2f} ms {ssh_lat:>11.2f} ms {lat_ratio:>9.2f}x")
            print(f"{'32 MiB Download verified (MiB/s)':<34} {dew_dl_mbs:>8.1f} MiB/s {ssh_dl_mbs:>8.1f} MiB/s {dl_ratio:>9.2f}x")
            print(f"{'32 MiB Upload verified (MiB/s)':<34} {dew_ul_mbs:>8.1f} MiB/s {ssh_ul_mbs:>8.1f} MiB/s {ul_ratio:>9.2f}x")
        finally:
            if sshd_proc.poll() is None:
                sshd_proc.terminate()
                try:
                    sshd_proc.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    sshd_proc.kill()
                    sshd_proc.wait(timeout=3)


if __name__ == "__main__":
    main()
