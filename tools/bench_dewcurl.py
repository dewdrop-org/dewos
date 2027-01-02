#!/usr/bin/env python3
"""Loopback 32 MiB Benchmark Suite: DewCurl (`build/dewcurl/dewcurl`) vs `/usr/bin/curl`.

Measures median wall time and throughput (MiB/s) across:
  1. HTTP/1.1 Content-Length (32 MiB)
  2. HTTP/1.1 Transfer-Encoding: chunked (32 MiB, 64 KiB chunks)
  3. HTTPS TLS 1.3 (32 MiB, Ed25519 + X25519 + TLS_CHACHA20_POLY1305_SHA256)
"""

from __future__ import annotations

import os
import pathlib
import socket
import ssl
import statistics
import subprocess
import sys
import tempfile
import threading
import time

ROOT = pathlib.Path(__file__).resolve().parent.parent
DEWCURL = ROOT / "build" / "dewcurl" / "dewcurl"
CURL = "/usr/bin/curl"

SIZE_MB = 32
SIZE_BYTES = SIZE_MB * 1024 * 1024
PAYLOAD_CHUNK = b"DewCurlLoopbackBenchmarkPayload!" * 2048  # 64 KiB
NUM_CHUNKS = SIZE_BYTES // len(PAYLOAD_CHUNK)
CHUNK_HDR = f"{len(PAYLOAD_CHUNK):x}\r\n".encode("ascii")


class BenchServer:
    def __init__(self, ssl_ctx: ssl.SSLContext | None = None):
        self.ssl_ctx = ssl_ctx
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", 0))
        self.port = self.sock.getsockname()[1]
        self.sock.listen(16)
        self.sock.settimeout(0.5)
        self.stop_ev = threading.Event()
        self.thread = threading.Thread(target=self._serve, daemon=True)
        self.thread.start()

    def _serve(self) -> None:
        while not self.stop_ev.is_set():
            try:
                conn, _ = self.sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            threading.Thread(target=self._handle, args=(conn,), daemon=True).start()

    def _handle(self, raw_conn: socket.socket) -> None:
        conn: socket.socket = raw_conn
        try:
            conn.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            if self.ssl_ctx is not None:
                conn = self.ssl_ctx.wrap_socket(raw_conn, server_side=True)
            req = conn.recv(4096)
            if not req:
                return
            first_line = req.split(b"\r\n", 1)[0]
            parts = first_line.split(b" ")
            path = parts[1] if len(parts) >= 2 else b"/cl"
            if path == b"/chunked":
                conn.sendall(
                    b"HTTP/1.1 200 OK\r\n"
                    b"Content-Type: application/octet-stream\r\n"
                    b"Transfer-Encoding: chunked\r\n"
                    b"Connection: close\r\n\r\n"
                )
                frame = CHUNK_HDR + PAYLOAD_CHUNK + b"\r\n"
                for _ in range(NUM_CHUNKS):
                    conn.sendall(frame)
                conn.sendall(b"0\r\n\r\n")
            else:
                conn.sendall(
                    f"HTTP/1.1 200 OK\r\n"
                    f"Content-Type: application/octet-stream\r\n"
                    f"Content-Length: {SIZE_BYTES}\r\n"
                    f"Connection: close\r\n\r\n".encode("ascii")
                )
                for _ in range(NUM_CHUNKS):
                    conn.sendall(PAYLOAD_CHUNK)
        except Exception:
            pass
        finally:
            try:
                conn.close()
            except Exception:
                pass

    def close(self) -> None:
        self.stop_ev.set()
        try:
            self.sock.close()
        except Exception:
            pass
        self.thread.join(timeout=2.0)


def bench_cmd(cmd: list[str], runs: int = 5, warmup: int = 1) -> tuple[float, int]:
    for _ in range(warmup):
        p = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=True, timeout=30.0)
        assert len(p.stdout) == SIZE_BYTES, f"expected {SIZE_BYTES}B, got {len(p.stdout)}B"

    times: list[float] = []
    for _ in range(runs):
        t0 = time.perf_counter()
        p = subprocess.run(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, check=True, timeout=30.0)
        dt = time.perf_counter() - t0
        times.append(dt)
    return statistics.median(times), SIZE_BYTES


def main() -> int:
    if not DEWCURL.is_file():
        print(f"ERROR: {DEWCURL} not built!", file=sys.stderr)
        return 1

    with tempfile.TemporaryDirectory() as td:
        tdir = pathlib.Path(td)
        key_p = tdir / "srv.key"
        crt_p = tdir / "srv.crt"
        subprocess.run(
            [
                "openssl", "req", "-x509", "-newkey", "ed25519", "-nodes",
                "-keyout", str(key_p), "-out", str(crt_p),
                "-subj", "/CN=localhost", "-days", "1",
            ],
            check=True,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=15.0,
        )
        tls_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        tls_ctx.minimum_version = ssl.TLSVersion.TLSv1_3
        tls_ctx.maximum_version = ssl.TLSVersion.TLSv1_3
        tls_ctx.load_cert_chain(certfile=str(crt_p), keyfile=str(key_p))

        http_srv = BenchServer()
        tls_srv = BenchServer(ssl_ctx=tls_ctx)
        try:
            cases = [
                (
                    "HTTP/1.1 Content-Length (32 MiB)",
                    [str(DEWCURL), "-s", f"http://127.0.0.1:{http_srv.port}/cl"],
                    [CURL, "-s", f"http://127.0.0.1:{http_srv.port}/cl"],
                ),
                (
                    "HTTP/1.1 Chunked (32 MiB)",
                    [str(DEWCURL), "-s", f"http://127.0.0.1:{http_srv.port}/chunked"],
                    [CURL, "-s", f"http://127.0.0.1:{http_srv.port}/chunked"],
                ),
                (
                    "HTTPS TLS 1.3 Content-Length (32 MiB)",
                    [str(DEWCURL), "-s", "-k", f"https://127.0.0.1:{tls_srv.port}/cl"],
                    [CURL, "-s", "-k", "--tls13-ciphers", "TLS_CHACHA20_POLY1305_SHA256", f"https://127.0.0.1:{tls_srv.port}/cl"],
                ),
            ]

            results: list[tuple[str, float, float, float, float]] = []
            for name, d_cmd, c_cmd in cases:
                t_dew, _ = bench_cmd(d_cmd)
                t_curl, _ = bench_cmd(c_cmd)
                mbps_dew = SIZE_MB / t_dew
                mbps_curl = SIZE_MB / t_curl
                results.append((name, t_dew, t_curl, mbps_dew, mbps_curl))

            ratios = [r[2] / r[1] for r in results]
            geomean = 1.0
            for x in ratios:
                geomean *= x
            geomean **= 1.0 / len(ratios)
            if geomean >= 1.0:
                verdict = f"DewCurl is {(geomean - 1.0) * 100:.1f}% faster overall (geomean {geomean:.2f}x) than /usr/bin/curl."
            else:
                verdict = f"DewCurl is {(1.0 - geomean) * 100:.1f}% slower overall (geomean {geomean:.2f}x) than /usr/bin/curl."

            print(verdict)
            print()
            print(f"{'Benchmark (32 MiB loopback)':<38} | {'dewcurl':>9} | {'curl':>9} | {'dew MiB/s':>10} | {'curl MiB/s':>10} | {'speedup':>8}")
            print("-" * 98)
            for name, t_dew, t_curl, mbps_dew, mbps_curl in results:
                spd = t_curl / t_dew
                print(
                    f"{name:<38} | {t_dew*1000:7.2f}ms | {t_curl*1000:7.2f}ms | "
                    f"{mbps_dew:10.1f} | {mbps_curl:10.1f} | {spd:7.2f}x"
                )
        finally:
            http_srv.close()
            tls_srv.close()

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
