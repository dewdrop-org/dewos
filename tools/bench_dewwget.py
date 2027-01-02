#!/usr/bin/env python3
"""Honest, SHA-256-Verified Equal-Work Loopback Benchmark:
`dewwget` vs `/usr/bin/curl` vs Python `urllib` (`tools/bench_dewwget.py`).

Workloads (all SHA-256 verified on every run, blocking Popen.wait() timing):
  1. 32 MiB HTTP/1.1 Content-Length download
  2. 32 MiB HTTP/1.1 Transfer-Encoding: chunked download
  3. 32 MiB HTTPS TLS 1.3 (TLS_CHACHA20_POLY1305_SHA256, Ed25519 CA-verified) download
  4. Multi-file batch download (50 x 64 KiB files = 3.2 MiB total, `-i` vs curl multi-URL vs urllib)
"""

from __future__ import annotations

import hashlib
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
DEWWGET = ROOT / "build" / "dewwget" / "dewwget"
CURL = "/usr/bin/curl"

SIZE_32M = 32 * 1024 * 1024
BATCH_FILES = 50
BATCH_FILE_SIZE = 65536


def _make_payload(size: int, seed: bytes) -> tuple[bytes, str]:
    block = hashlib.sha256(seed).digest() * 2048  # 64 KiB
    reps = (size + len(block) - 1) // len(block)
    data = (block * reps)[:size]
    return data, hashlib.sha256(data).hexdigest()


def _make_chunked(data: bytes, chunk_size: int = 65536) -> bytes:
    parts: list[bytes] = []
    for off in range(0, len(data), chunk_size):
        ch = data[off : off + chunk_size]
        parts.append(f"{len(ch):x}\r\n".encode("ascii") + ch + b"\r\n")
    parts.append(b"0\r\n\r\n")
    return b"".join(parts)


class BenchServer:
    def __init__(self, payload_32m: bytes, chunked_32m: bytes, batch_items: list[bytes], ssl_ctx: ssl.SSLContext | None = None) -> None:
        self.payload_32m = payload_32m
        self.chunked_32m = chunked_32m
        self.batch_items = batch_items
        self.ssl_ctx = ssl_ctx
        self.hdr_cl = f"HTTP/1.1 200 OK\r\nContent-Length: {len(payload_32m)}\r\nConnection: close\r\n\r\n".encode("ascii")
        self.hdr_ch = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n"

        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", 0))
        self.port = int(self.sock.getsockname()[1])
        self.sock.listen(32)
        self.sock.settimeout(0.2)
        self.stop_ev = threading.Event()
        self.tls_lock = threading.Lock()
        self.tls_ciphers: list[str] = []
        self.thread = threading.Thread(target=self._serve, daemon=True)
        self.thread.start()

    def close(self) -> None:
        self.stop_ev.set()
        try:
            self.sock.close()
        except OSError:
            pass
        self.thread.join(timeout=2.0)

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
            conn.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 1048576)
            conn.settimeout(10.0)
            if self.ssl_ctx is not None:
                conn = self.ssl_ctx.wrap_socket(raw_conn, server_side=True)
                cip = conn.cipher()
                cname = cip[0] if cip else "NONE"
                with self.tls_lock:
                    self.tls_ciphers.append(cname)
                if cname != "TLS_CHACHA20_POLY1305_SHA256":
                    raise RuntimeError(f"Unexpected TLS 1.3 cipher: {cname}")
            while not self.stop_ev.is_set():
                buf = b""
                while b"\r\n\r\n" not in buf and len(buf) < 16384:
                    c = conn.recv(4096)
                    if not c:
                        return
                    buf += c
                if b"\r\n\r\n" not in buf:
                    return
                first = buf.split(b"\r\n", 1)[0].decode("latin1")
                parts = first.split(" ")
                if len(parts) < 2:
                    return
                target = parts[1]
                if target == "/cl32m":
                    conn.sendall(self.hdr_cl)
                    conn.sendall(self.payload_32m)
                    return
                if target == "/chunked32m":
                    conn.sendall(self.hdr_ch)
                    conn.sendall(self.chunked_32m)
                    return
                if target.startswith("/batch/"):
                    idx = int(target[7:])
                    item = self.batch_items[idx]
                    # RFC 9112 §9.3: HTTP/1.1 connections are persistent by default unless `Connection: close`
                    ka = b"connection: close" not in buf.lower()
                    chdr = b"keep-alive" if ka else b"close"
                    hdr = f"HTTP/1.1 200 OK\r\nContent-Length: {len(item)}\r\nConnection: ".encode("ascii") + chdr + b"\r\n\r\n"
                    conn.sendall(hdr)
                    conn.sendall(item)
                    if not ka:
                        return
                else:
                    conn.sendall(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                    return
        except Exception:
            pass
        finally:
            try:
                conn.close()
            except OSError:
                pass


def _gen_ed25519_cert(d: pathlib.Path) -> tuple[pathlib.Path, pathlib.Path]:
    key = d / "bench.key"
    crt = d / "bench.crt"
    ext = d / "bench.ext"
    ext.write_text("basicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign,digitalSignature\nsubjectAltName=IP:127.0.0.1,DNS:localhost\n", encoding="utf-8")
    subprocess.run(["openssl", "genpkey", "-algorithm", "ED25519", "-out", str(key)], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    subprocess.run([
        "openssl", "req", "-x509", "-new", "-key", str(key), "-out", str(crt),
        "-subj", "/CN=localhost", "-days", "365",
        "-addext", "basicConstraints=critical,CA:TRUE",
        "-addext", "keyUsage=critical,keyCertSign,digitalSignature",
        "-addext", "subjectAltName=IP:127.0.0.1,DNS:localhost",
    ], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    return crt, key


def _run_timed(cmd: list[str], cwd: pathlib.Path, watchdog_s: float = 30.0, env: dict[str, str] | None = None) -> float:
    timed_out = False
    run_env = os.environ.copy()
    if env:
        run_env.update(env)
    t0 = time.perf_counter()
    proc = subprocess.Popen(cmd, cwd=str(cwd), env=run_env, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    def kill() -> None:
        nonlocal timed_out
        timed_out = True
        try:
            proc.kill()
        except OSError:
            pass

    timer = threading.Timer(watchdog_s, kill)
    timer.daemon = True
    timer.start()
    try:
        rc = proc.wait()
        dt = time.perf_counter() - t0
    finally:
        timer.cancel()
    if timed_out:
        raise TimeoutError(f"Timeout running {cmd[0]}")
    if rc != 0:
        raise RuntimeError(f"Command failed (rc={rc}): {cmd}")
    return dt


def _sha256_file(p: pathlib.Path) -> str:
    h = hashlib.sha256()
    with open(p, "rb") as f:
        while True:
            b = f.read(262144)
            if not b:
                break
            h.update(b)
    return h.hexdigest()


def _verify_sha256(p: pathlib.Path, want: str, label: str) -> None:
    if not p.is_file():
        raise RuntimeError(f"{label}: expected output file missing: {p}")
    got = _sha256_file(p)
    if got != want:
        raise RuntimeError(f"{label}: SHA-256 mismatch (got {got}, want {want})")


def bench(fn, warmups: int = 1, iters: int = 5) -> float:
    for _ in range(warmups):
        fn()
    samples = [fn() for _ in range(iters)]
    return statistics.median(samples)


def main() -> int:
    if not DEWWGET.is_file():
        print(f"ERROR: missing {DEWWGET}", file=sys.stderr)
        return 1

    payload_32m, want_sha32 = _make_payload(SIZE_32M, b"bench-32m-seed")
    chunked_32m = _make_chunked(payload_32m, 65536)
    batch_items = [_make_payload(BATCH_FILE_SIZE, f"batch-{i}".encode("ascii"))[0] for i in range(BATCH_FILES)]
    want_batch_shas = [hashlib.sha256(b).hexdigest() for b in batch_items]

    with tempfile.TemporaryDirectory(prefix="dewwget_bench_") as td_str:
        td = pathlib.Path(td_str)
        # Force identical TLS 1.3 ChaCha20-Poly1305 cipher suite via OPENSSL_CONF for Python urllib as well!
        ossl_cnf = td / "openssl_chacha20.cnf"
        ossl_cnf.write_text(
            "openssl_conf = openssl_init\n"
            "[openssl_init]\n"
            "ssl_conf = ssl_sect\n"
            "[ssl_sect]\n"
            "system_default = system_default_sect\n"
            "[system_default_sect]\n"
            "Ciphersuites = TLS_CHACHA20_POLY1305_SHA256\n",
            encoding="utf-8",
        )
        chacha_env = {"OPENSSL_CONF": str(ossl_cnf)}

        crt, key = _gen_ed25519_cert(td)
        ssl_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ssl_ctx.minimum_version = ssl.TLSVersion.TLSv1_3
        ssl_ctx.maximum_version = ssl.TLSVersion.TLSv1_3
        ssl_ctx.load_cert_chain(certfile=str(crt), keyfile=str(key))

        srv_http = BenchServer(payload_32m, chunked_32m, batch_items, ssl_ctx=None)
        srv_https = BenchServer(payload_32m, chunked_32m, batch_items, ssl_ctx=ssl_ctx)

        urllib_dl = td / "urllib_dl.py"
        urllib_dl.write_text(
            "import ssl, sys, urllib.request\n"
            "url, out, ca = sys.argv[1], sys.argv[2], sys.argv[3]\n"
            "ctx = None\n"
            "if ca:\n"
            "    ctx = ssl.create_default_context(cafile=ca)\n"
            "    ctx.minimum_version = ssl.TLSVersion.TLSv1_3\n"
            "    ctx.maximum_version = ssl.TLSVersion.TLSv1_3\n"
            "with urllib.request.urlopen(url, context=ctx) as r, open(out, 'wb') as f:\n"
            "    if ca:\n"
            "        raw_sock = getattr(getattr(r, 'fp', None), 'raw', None)\n"
            "        ssock = getattr(raw_sock, '_sock', None)\n"
            "        if ssock is not None and hasattr(ssock, 'cipher'):\n"
            "            c = ssock.cipher()\n"
            "            if not c or c[0] != 'TLS_CHACHA20_POLY1305_SHA256':\n"
            "                raise RuntimeError(f'urllib cipher mismatch: {c}')\n"
            "    while True:\n"
            "        b = r.read(262144)\n"
            "        if not b: break\n"
            "        f.write(b)\n",
            encoding="utf-8",
        )
        urllib_batch = td / "urllib_batch.py"
        urllib_batch.write_text(
            "import http.client, os, sys\n"
            "host, port, outdir, n = sys.argv[1], int(sys.argv[2]), sys.argv[3], int(sys.argv[4])\n"
            "conn = http.client.HTTPConnection(host, port)\n"
            "for i in range(n):\n"
            "    conn.request('GET', f'/batch/{i}')\n"
            "    r = conn.getresponse()\n"
            "    data = r.read()\n"
            "    if r.status != 200:\n"
            "        raise RuntimeError(f'HTTP {r.status}')\n"
            "    with open(os.path.join(outdir, str(i)), 'wb') as f:\n"
            "        f.write(data)\n"
            "conn.close()\n",
            encoding="utf-8",
        )

        out_f = td / "out.bin"
        results: list[tuple[str, float, float, float, float]] = []

        try:
            # 1. 32 MiB HTTP/1.1 Content-Length
            url_cl = f"http://127.0.0.1:{srv_http.port}/cl32m"
            def run_wg_cl() -> float:
                out_f.unlink(missing_ok=True)
                dt = _run_timed([str(DEWWGET), "-q", "-O", str(out_f), url_cl], td)
                _verify_sha256(out_f, want_sha32, "dewwget/cl32m")
                return dt
            def run_curl_cl() -> float:
                out_f.unlink(missing_ok=True)
                dt = _run_timed([CURL, "-fsS", "--http1.1", "-o", str(out_f), url_cl], td)
                _verify_sha256(out_f, want_sha32, "curl/cl32m")
                return dt
            def run_py_cl() -> float:
                out_f.unlink(missing_ok=True)
                dt = _run_timed([sys.executable, str(urllib_dl), url_cl, str(out_f), ""], td)
                _verify_sha256(out_f, want_sha32, "urllib/cl32m")
                return dt
            results.append(("32 MiB HTTP/1.1 Content-Length", 32.0, bench(run_wg_cl), bench(run_curl_cl), bench(run_py_cl)))

            # 2. 32 MiB HTTP/1.1 Chunked
            url_ch = f"http://127.0.0.1:{srv_http.port}/chunked32m"
            def run_wg_ch() -> float:
                out_f.unlink(missing_ok=True)
                dt = _run_timed([str(DEWWGET), "-q", "-O", str(out_f), url_ch], td)
                _verify_sha256(out_f, want_sha32, "dewwget/chunked32m")
                return dt
            def run_curl_ch() -> float:
                out_f.unlink(missing_ok=True)
                dt = _run_timed([CURL, "-fsS", "--http1.1", "-o", str(out_f), url_ch], td)
                _verify_sha256(out_f, want_sha32, "curl/chunked32m")
                return dt
            def run_py_ch() -> float:
                out_f.unlink(missing_ok=True)
                dt = _run_timed([sys.executable, str(urllib_dl), url_ch, str(out_f), ""], td)
                _verify_sha256(out_f, want_sha32, "urllib/chunked32m")
                return dt
            results.append(("32 MiB HTTP/1.1 Chunked", 32.0, bench(run_wg_ch), bench(run_curl_ch), bench(run_py_ch)))

            # 3. 32 MiB HTTPS TLS 1.3 (ChaCha20-Poly1305 + Ed25519)
            url_tls = f"https://127.0.0.1:{srv_https.port}/cl32m"
            def run_wg_tls() -> float:
                out_f.unlink(missing_ok=True)
                dt = _run_timed([str(DEWWGET), "-q", f"--ca-certificate={crt}", "-O", str(out_f), url_tls], td)
                _verify_sha256(out_f, want_sha32, "dewwget/tls32m")
                return dt
            def run_curl_tls() -> float:
                out_f.unlink(missing_ok=True)
                dt = _run_timed([
                    CURL, "-fsS", "--http1.1", "--tlsv1.3", "--tls13-ciphers", "TLS_CHACHA20_POLY1305_SHA256",
                    "--cacert", str(crt), "-o", str(out_f), url_tls,
                ], td)
                _verify_sha256(out_f, want_sha32, "curl/tls32m")
                return dt
            def run_py_tls() -> float:
                out_f.unlink(missing_ok=True)
                dt = _run_timed([sys.executable, str(urllib_dl), url_tls, str(out_f), str(crt)], td, env=chacha_env)
                _verify_sha256(out_f, want_sha32, "urllib/tls32m")
                return dt
            results.append(("32 MiB HTTPS TLS 1.3 (ChaCha20)", 32.0, bench(run_wg_tls), bench(run_curl_tls), bench(run_py_tls)))
            if len(srv_https.tls_ciphers) < 18 or any(c != "TLS_CHACHA20_POLY1305_SHA256" for c in srv_https.tls_ciphers):
                raise RuntimeError(f"TLS 1.3 cipher parity check failed: {srv_https.tls_ciphers}")

            # 4. Multi-file -i batch (50 x 64 KiB = 3.125 MiB, HTTP/1.1 persistent keep-alive for ALL 3 clients!)
            b_urls = td / "batch_urls.txt"
            b_urls.write_text("\n".join(f"http://127.0.0.1:{srv_http.port}/batch/{i}" for i in range(BATCH_FILES)) + "\n", encoding="utf-8")
            b_wg = td / "b_wg"
            b_curl = td / "b_curl"
            b_py = td / "b_py"
            b_wg.mkdir(); b_curl.mkdir(); b_py.mkdir()

            def _verify_batch(d: pathlib.Path, label: str) -> None:
                for i in range(BATCH_FILES):
                    _verify_sha256(d / str(i), want_batch_shas[i], f"{label}/batch/{i}")

            def run_wg_batch() -> float:
                for p in b_wg.iterdir():
                    p.unlink()
                dt = _run_timed([str(DEWWGET), "-q", "-i", str(b_urls), "-P", str(b_wg)], td)
                _verify_batch(b_wg, "dewwget")
                return dt

            curl_batch_args = [CURL, "-fsS", "--http1.1"]
            for i in range(BATCH_FILES):
                curl_batch_args += ["-o", str(b_curl / str(i)), f"http://127.0.0.1:{srv_http.port}/batch/{i}"]

            def run_curl_batch() -> float:
                for p in b_curl.iterdir():
                    p.unlink()
                dt = _run_timed(curl_batch_args, td)
                _verify_batch(b_curl, "curl")
                return dt

            def run_py_batch() -> float:
                for p in b_py.iterdir():
                    p.unlink()
                dt = _run_timed([sys.executable, str(urllib_batch), "127.0.0.1", str(srv_http.port), str(b_py), str(BATCH_FILES)], td)
                _verify_batch(b_py, "python")
                return dt

            mb_batch = (BATCH_FILES * BATCH_FILE_SIZE) / (1024.0 * 1024.0)
            results.append((f"Batch {BATCH_FILES}x64 KiB (-i keep-alive)", mb_batch, bench(run_wg_batch), bench(run_curl_batch), bench(run_py_batch)))
        finally:
            srv_http.close()
            srv_https.close()

    # Compute geomean speedup vs curl and vs urllib
    ratios_curl = [c / w for _, _, w, c, _ in results]
    ratios_py = [p / w for _, _, w, _, p in results]
    geo_curl = 1.0
    for r in ratios_curl:
        geo_curl *= r
    geo_curl = geo_curl ** (1.0 / len(ratios_curl))
    geo_py = 1.0
    for r in ratios_py:
        geo_py *= r
    geo_py = geo_py ** (1.0 / len(ratios_py))

    if geo_curl >= 1.0:
        verdict = f"dewwget is {(geo_curl - 1.0) * 100.0:.1f}% faster than curl ({geo_curl:.2f}x) and {geo_py:.2f}x faster than Python urllib overall (geometric mean across 4 SHA-256-verified workloads)."
    else:
        verdict = f"dewwget is {(1.0 - geo_curl) * 100.0:.1f}% slower than curl ({geo_curl:.2f}x) and {geo_py:.2f}x vs Python urllib overall (geometric mean across 4 SHA-256-verified workloads)."

    print(verdict)
    print()
    print(f"{'Workload':<34} | {'dewwget (ms / MiB/s)':>22} | {'curl (ms / MiB/s)':>20} | {'urllib (ms / MiB/s)':>20} | {'vs curl':>8} | {'vs urllib':>9}")
    print("-" * 126)
    for name, mb, tw, tc, tp in results:
        sw = mb / tw
        sc = mb / tc
        sp = mb / tp
        print(
            f"{name:<34} | {tw*1000:7.2f} ms ({sw:7.1f}) | "
            f"{tc*1000:6.2f} ms ({sc:6.1f}) | "
            f"{tp*1000:6.2f} ms ({sp:6.1f}) | "
            f"{tc/tw:7.2f}x | {tp/tw:8.2f}x"
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
