#!/usr/bin/env python3
"""Comprehensive End-to-End, Differential, X.509 PKI, Live UDP DNS, & >=2,500 Fuzz Test Suite
for `dewwget` (`tools/test_dewwget.py`).

Tests BOTH strict (`build/dewwget/dewwget`) and ordinary (`build/dewwget/dewwget_ord`) builds:
  - Every GNU wget CLI flag & exit code (0, 2, 3, 4, 5, 6, 7, 8)
  - -c resume (206 append / 416 already-complete / 200 fallback)
  - -N timestamping (304 Not Modified / 200 + utimensat mtime)
  - -nc, auto-numbering (.1, .2), -P, -O -, --spider, -S, --content-disposition
  - --post-data, --post-file, --method, --body-data, --body-file, Basic Auth & cross-origin strip
  - Redirects 301/302/303/307/308, method rewrite rules, --max-redirect
  - -t retries on 503 / reset, --retry-connrefused, -T / --read-timeout
  - -i file & stdin URL lists with -B base URL, IPv4 (-4) & IPv6 (-6)
  - Live RFC 1035 UDP DNS multi-answer A/AAAA & candidate failover
  - Live OpenSSL TLS 1.3 Ed25519 X.509 PKI (fail-closed, valid 2-cert & 3-cert PEM/DER chains,
    expired, wrong SAN, wildcard SAN, IP SAN, cA=FALSE, pathLenConstraint=0/1, missing keyCertSign,
    and --no-check-certificate)
  - /dev/full sticky write error (exit 3) & tight ulimit -v (64 MiB)
  - >= 2,500 live malformed HTTP / chunked / URL / DNS / date fuzz cases (0 crashes!)
"""

from __future__ import annotations

import base64
import hashlib
import os
import pathlib
import random
import resource
import shutil
import socket
import ssl
import struct
import subprocess
import sys
import tempfile
import threading
import time

ROOT = pathlib.Path(__file__).resolve().parent.parent
BIN_STRICT = ROOT / "build" / "dewwget" / "dewwget"
BIN_ORD = ROOT / "build" / "dewwget" / "dewwget_ord"


def run_cmd(
    bin_path: pathlib.Path,
    args: list[str],
    *,
    cwd: pathlib.Path,
    stdin_bytes: bytes | None = None,
    env: dict[str, str] | None = None,
    timeout: float = 10.0,
    ulimit_as: int | None = None,
) -> subprocess.CompletedProcess[bytes]:
    run_env = os.environ.copy()
    if env:
        run_env.update(env)

    def preexec() -> None:
        if ulimit_as is not None:
            resource.setrlimit(resource.RLIMIT_AS, (ulimit_as, ulimit_as))

    return subprocess.run(
        [str(bin_path), *args],
        cwd=str(cwd),
        input=stdin_bytes,
        env=run_env,
        capture_output=True,
        timeout=timeout,
        preexec_fn=preexec if ulimit_as is not None else None,
    )


def _encode_chunked(data: bytes, chunk_size: int = 1024) -> bytes:
    parts = []
    for i in range(0, len(data), chunk_size):
        chunk = data[i : i + chunk_size]
        parts.append(f"{len(chunk):x}\r\n".encode("ascii") + chunk + b"\r\n")
    parts.append(b"0\r\n\r\n")
    return b"".join(parts)


# ============================================================================
# Programmable Multi-Threaded HTTP/1.1 & HTTPS Test Server
# ============================================================================

class MockHttpServer:
    def __init__(self, host: str = "127.0.0.1", family: int = socket.AF_INET, ssl_ctx: ssl.SSLContext | None = None) -> None:
        self.host = host
        self.family = family
        self.ssl_ctx = ssl_ctx
        self.sock = socket.socket(family, socket.SOCK_STREAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind((host, 0))
        self.port = int(self.sock.getsockname()[1])
        self.sock.listen(64)
        self.sock.settimeout(0.2)
        self.stop_ev = threading.Event()
        self.requests: list[dict] = []
        self.lock = threading.Lock()
        self.retry_counts: dict[str, int] = {}
        self.fuzz_payloads: dict[str, bytes] = {}
        self.large_blob = hashlib.sha256(b"dewwget-test-seed").digest() * 4096  # 128 KiB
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
            t = threading.Thread(target=self._handle_conn, args=(conn,), daemon=True)
            t.start()

    def _handle_conn(self, raw_conn: socket.socket) -> None:
        conn: socket.socket = raw_conn
        try:
            conn.settimeout(3.0)
            if self.ssl_ctx is not None:
                conn = self.ssl_ctx.wrap_socket(raw_conn, server_side=True)
            while not self.stop_ev.is_set():
                buf = b""
                while b"\r\n\r\n" not in buf and len(buf) < 65536:
                    try:
                        chunk = conn.recv(4096)
                    except OSError:
                        return
                    if not chunk:
                        return
                    buf += chunk
                if b"\r\n\r\n" not in buf:
                    return
                hdr_raw, rest = buf.split(b"\r\n\r\n", 1)
                lines = hdr_raw.split(b"\r\n")
                parts = lines[0].decode("latin1").split(" ")
                if len(parts) < 2:
                    return
                method, target = parts[0], parts[1]
                hdrs: dict[str, str] = {}
                for ln in lines[1:]:
                    if b":" in ln:
                        k, v = ln.split(b":", 1)
                        hdrs[k.decode("latin1").strip().lower()] = v.decode("latin1").strip()
                cl = int(hdrs.get("content-length", "0"))
                body = rest
                while len(body) < cl:
                    chunk = conn.recv(min(65536, cl - len(body)))
                    if not chunk:
                        break
                    body += chunk
                body = body[:cl]

                with self.lock:
                    self.requests.append({"method": method, "target": target, "headers": hdrs, "body": body})

                keep_alive = hdrs.get("connection", "").lower() == "keep-alive"
                close_after = self._dispatch(conn, method, target, hdrs, body, keep_alive)
                if close_after or not keep_alive:
                    return
        except Exception:
            pass
        finally:
            try:
                conn.close()
            except OSError:
                pass

    def _send_resp(self, conn: socket.socket, status: str, hdrs: list[tuple[str, str]], body: bytes, head: bool = False) -> None:
        out = [f"HTTP/1.1 {status}\r\n".encode("ascii")]
        for k, v in hdrs:
            out.append(f"{k}: {v}\r\n".encode("latin1"))
        out.append(b"\r\n")
        if not head and body:
            out.append(body)
        conn.sendall(b"".join(out))

    def _dispatch(self, conn: socket.socket, method: str, target: str, hdrs: dict[str, str], body: bytes, keep_alive: bool) -> bool:
        is_head = method.upper() == "HEAD"
        conn_hdr = ("Connection", "keep-alive" if keep_alive else "close")

        if target.startswith("/fuzz/"):
            fid = target[6:]
            payload = self.fuzz_payloads.get(fid, b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
            conn.sendall(payload)
            return True

        if target == "/hello.txt":
            data = b"Hello DewWget World!\n"
            self._send_resp(conn, "200 OK", [("Content-Length", str(len(data))), conn_hdr], data, is_head)
            return False

        if target == "/":
            data = b"root index page"
            self._send_resp(conn, "200 OK", [("Content-Length", str(len(data))), conn_hdr], data, is_head)
            return False

        if target == "/chunked.bin":
            raw = _encode_chunked(self.large_blob, 3000)
            self._send_resp(conn, "200 OK", [("Transfer-Encoding", "chunked"), conn_hdr], raw, is_head)
            return False

        if target == "/eof.txt":
            data = b"EOF delimited body without Content-Length!"
            self._send_resp(conn, "200 OK", [("Connection", "close")], data, is_head)
            return True

        if target == "/interim":
            conn.sendall(b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 103 Early Hints\r\nLink: </a.css>\r\n\r\n")
            data = b"after interim 1xx"
            self._send_resp(conn, "200 OK", [("Content-Length", str(len(data))), conn_hdr], data, is_head)
            return False

        if target == "/resume.bin":
            full = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ"
            rng = hdrs.get("range", "")
            if rng.startswith("bytes=") and rng.endswith("-"):
                start = int(rng[6:-1])
                if start >= len(full):
                    self._send_resp(conn, "416 Range Not Satisfiable", [
                        ("Content-Range", f"bytes */{len(full)}"),
                        ("Content-Length", "0"),
                        conn_hdr,
                    ], b"", is_head)
                    return False
                part = full[start:]
                self._send_resp(conn, "206 Partial Content", [
                    ("Content-Range", f"bytes {start}-{len(full)-1}/{len(full)}"),
                    ("Content-Length", str(len(part))),
                    conn_hdr,
                ], part, is_head)
                return False
            self._send_resp(conn, "200 OK", [("Content-Length", str(len(full))), conn_hdr], full, is_head)
            return False

        if target == "/resume_ignore.bin":
            full = b"FULL_OVERWRITE_200_BODY"
            self._send_resp(conn, "200 OK", [("Content-Length", str(len(full))), conn_hdr], full, is_head)
            return False

        if target == "/timestamp.txt":
            lm = "Sun, 06 Nov 1994 08:49:37 GMT"  # epoch 784111777
            ims = hdrs.get("if-modified-since", "")
            if ims == lm:
                self._send_resp(conn, "304 Not Modified", [("Last-Modified", lm), conn_hdr], b"", True)
                return False
            data = b"timestamped payload v1"
            self._send_resp(conn, "200 OK", [
                ("Last-Modified", lm),
                ("Content-Length", str(len(data))),
                conn_hdr,
            ], data, is_head)
            return False

        if target == "/cd_safe":
            data = b"content disposition safe"
            self._send_resp(conn, "200 OK", [
                ("Content-Disposition", 'attachment; filename="saved_cd.txt"'),
                ("Content-Length", str(len(data))),
                conn_hdr,
            ], data, is_head)
            return False

        if target == "/cd_traversal":
            data = b"traversal sanitized"
            self._send_resp(conn, "200 OK", [
                ("Content-Disposition", 'attachment; filename="../../evil/sanitized_name.txt"'),
                ("Content-Length", str(len(data))),
                conn_hdr,
            ], data, is_head)
            return False

        if target == "/echo":
            info = (
                f"METHOD={method}\n"
                f"UA={hdrs.get('user-agent', '')}\n"
                f"REF={hdrs.get('referer', '')}\n"
                f"X1={hdrs.get('x-one', '')}\n"
                f"X2={hdrs.get('x-two', '')}\n"
                f"CT={hdrs.get('content-type', '')}\n"
                f"AUTH={hdrs.get('authorization', '')}\n"
                f"PAUTH={hdrs.get('proxy-authorization', '')}\n"
                f"BODY={body.decode('latin1')}"
            ).encode("latin1")
            self._send_resp(conn, "200 OK", [("Content-Length", str(len(info))), conn_hdr], info, is_head)
            return False

        if target == "/break_200":
            with self.lock:
                c = self.retry_counts.get("break_200", 0)
                self.retry_counts["break_200"] = c + 1
            if c == 0:
                conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 6\r\nConnection: close\r\n\r\nabc")
                return True
            self._send_resp(conn, "200 OK", [("Content-Length", "6"), ("Connection", "close")], b"abc123", is_head)
            return True

        if target == "/break_206":
            with self.lock:
                c = self.retry_counts.get("break_206", 0)
                self.retry_counts["break_206"] = c + 1
            if c == 0:
                conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 6\r\nConnection: close\r\n\r\nabc")
                return True
            if hdrs.get("range") == "bytes=3-":
                self._send_resp(conn, "206 Partial Content", [
                    ("Content-Range", "bytes 3-5/6"),
                    ("Content-Length", "3"),
                    ("Connection", "close"),
                ], b"123", is_head)
                return True
            self._send_resp(conn, "200 OK", [("Content-Length", "6"), ("Connection", "close")], b"abc123", is_head)
            return True

        if target == "/bad206_nocr":
            self._send_resp(conn, "206 Partial Content", [("Content-Length", "3"), conn_hdr], b"123", is_head)
            return False

        if target == "/bad206_short_body":
            self._send_resp(conn, "206 Partial Content", [
                ("Content-Range", "bytes 3-8/9"),
                ("Content-Length", "3"),
                conn_hdr,
            ], b"123", is_head)
            return False

        if target == "/bad206_partial_span":
            self._send_resp(conn, "206 Partial Content", [
                ("Content-Range", "bytes 3-5/9"),
                ("Content-Length", "3"),
                conn_hdr,
            ], b"123", is_head)
            return False

        if target == "/bad206_eof_trunc":
            self._send_resp(conn, "206 Partial Content", [
                ("Content-Range", "bytes 3-8/9"),
                ("Connection", "close"),
            ], b"123", is_head)
            return True

        if target == "/good206_exact":
            self._send_resp(conn, "206 Partial Content", [
                ("Content-Range", "bytes 3-5/6"),
                ("Content-Length", "3"),
                conn_hdr,
            ], b"123", is_head)
            return False

        if target == "/post_ka1":
            self._send_resp(conn, "200 OK", [("Content-Length", "2"), ("Connection", "keep-alive")], b"p1", is_head)
            return True  # Deliberately close socket right after replying to test stale keep-alive!

        if target == "/post_ka_drop":
            # Read POST request bytes completely, then drop socket without replying (must NOT replay POST!)
            return True

        if target == "/chunks100k":
            wire = b"1\r\nA\r\n" * 100000 + b"0\r\n\r\n"
            self._send_resp(conn, "200 OK", [("Transfer-Encoding", "chunked"), ("Connection", "close")], wire, is_head)
            return True

        if target == "/hdr520":
            raw = b"HTTP/1.1 200 OK\r\n" + (b"X-Pad: 1\r\n" * 520) + b"Transfer-Encoding: chunked\r\n\r\n1\r\na\r\n0\r\n\r\n"
            conn.sendall(raw)
            return True

        if target == "/hdr512_ok":
            # Exactly 512 headers (511 X-Pad + 1 Content-Length) + terminating blank line -> MUST PASS!
            raw = b"HTTP/1.1 200 OK\r\n" + (b"X-Pad: 1\r\n" * 511) + b"Content-Length: 2\r\n\r\nok"
            conn.sendall(raw)
            return True

        if target == "/hdr513_fail":
            # 513 headers (512 X-Pad + 1 Content-Length) -> MUST FAIL (exit 7)!
            raw = b"HTTP/1.1 200 OK\r\n" + (b"X-Pad: 1\r\n" * 512) + b"Content-Length: 2\r\n\r\nok"
            conn.sendall(raw)
            return True

        if target == "/dup_cr":
            raw = (
                b"HTTP/1.1 206 Partial Content\r\n"
                b"Content-Range: bytes 3-5/6\r\n"
                b"Content-Range: bytes 3-5/6\r\n"
                b"Content-Length: 3\r\n\r\n123"
            )
            conn.sendall(raw)
            return True

        if target == "/excess_chunked_206":
            # Claims bytes 3-5/6 (3 bytes) but sends 4 chunked bytes -> MUST reject BEFORE writing excess & leave file uncorrupted!
            raw = (
                b"HTTP/1.1 206 Partial Content\r\n"
                b"Content-Range: bytes 3-5/6\r\n"
                b"Transfer-Encoding: chunked\r\n"
                b"Connection: close\r\n\r\n"
                b"2\r\n12\r\n2\r\n34\r\n0\r\n\r\n"
            )
            conn.sendall(raw)
            return True

        if target == "/multi_u1":
            self._send_resp(conn, "200 OK", [("Content-Length", "5"), conn_hdr], b"hello", is_head)
            return False

        if target == "/multi_u2_200":
            with self.lock:
                c = self.retry_counts.get("multi_u2_200", 0)
                self.retry_counts["multi_u2_200"] = c + 1
            if c == 0:
                conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 6\r\nConnection: close\r\n\r\nwor")
                return True
            self._send_resp(conn, "200 OK", [("Content-Length", "6"), ("Connection", "close")], b"world!", is_head)
            return True

        if target == "/multi_u2_206":
            with self.lock:
                c = self.retry_counts.get("multi_u2_206", 0)
                self.retry_counts["multi_u2_206"] = c + 1
            if c == 0:
                conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 6\r\nConnection: close\r\n\r\nwor")
                return True
            if hdrs.get("range") == "bytes=3-":
                self._send_resp(conn, "206 Partial Content", [
                    ("Content-Range", "bytes 3-5/6"),
                    ("Content-Length", "3"),
                    ("Connection", "close"),
                ], b"ld!", is_head)
                return True
            self._send_resp(conn, "500 Internal Server Error", [("Content-Length", "0"), ("Connection", "close")], b"", is_head)
            return True

        if target == "/c_200_then_206":
            # Attempt 1: ignores Range (sends 200 with first 3 bytes "012" of 10, then breaks)
            # Attempt 2: MUST receive Range: bytes=3- (NOT bytes=13-!) -> returns 206 "3456789"
            with self.lock:
                c = self.retry_counts.get("c_200_then_206", 0)
                self.retry_counts["c_200_then_206"] = c + 1
            if c == 0:
                conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\nConnection: close\r\n\r\n012")
                return True
            if hdrs.get("range") == "bytes=3-":
                self._send_resp(conn, "206 Partial Content", [
                    ("Content-Range", "bytes 3-9/10"),
                    ("Content-Length", "7"),
                    ("Connection", "close"),
                ], b"3456789", is_head)
                return True
            self._send_resp(conn, "500 Internal Server Error", [("Content-Length", "0"), ("Connection", "close")], b"", is_head)
            return True

        if target == "/coe_503_retry":
            with self.lock:
                c = self.retry_counts.get("coe_503_retry", 0)
                self.retry_counts["coe_503_retry"] = c + 1
            if c == 0:
                self._send_resp(conn, "503 Service Unavailable", [("Content-Length", "3"), ("Connection", "close")], b"err", is_head)
                return True
            # Attempt 2 MUST NOT send Range: bytes=3-!
            if "range" in hdrs:
                self._send_resp(conn, "500 Internal Server Error", [("Content-Length", "0"), ("Connection", "close")], b"", is_head)
                return True
            self._send_resp(conn, "200 OK", [("Content-Length", "10"), ("Connection", "close")], b"abcdefghij", is_head)
            return True

        if target == "/nc_hdr_drop":
            with self.lock:
                c = self.retry_counts.get("nc_hdr_drop", 0)
                self.retry_counts["nc_hdr_drop"] = c + 1
            if c == 0:
                # Send headers claiming 8 bytes, then drop immediately with 0 body bytes
                conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 8\r\nConnection: close\r\n\r\n")
                return True
            self._send_resp(conn, "200 OK", [("Content-Length", "8"), ("Connection", "close")], b"FULLDATA", is_head)
            return True

        if target == "/c_hdr206_drop":
            # Attempt 1: 206 headers + 0 body bytes disconnect
            # Attempt 2: MUST still receive Range: bytes=3- -> returns 206 "def"
            with self.lock:
                c = self.retry_counts.get("c_hdr206_drop", 0)
                self.retry_counts["c_hdr206_drop"] = c + 1
            if c == 0:
                conn.sendall(b"HTTP/1.1 206 Partial Content\r\nContent-Range: bytes 3-5/6\r\nContent-Length: 3\r\nConnection: close\r\n\r\n")
                return True
            if hdrs.get("range") == "bytes=3-":
                self._send_resp(conn, "206 Partial Content", [
                    ("Content-Range", "bytes 3-5/6"),
                    ("Content-Length", "3"),
                    ("Connection", "close"),
                ], b"def", is_head)
                return True
            self._send_resp(conn, "200 OK", [("Content-Length", "6"), ("Connection", "close")], b"abcdef", is_head)
            return True

        if target == "/partial_503_206":
            # Attempt 1: partial 200 ("abc" of 6) then disconnect
            # Attempt 2: 503 "ERR!" (retryable -> MUST NOT overwrite "abc" or emit to stdout!)
            # Attempt 3: valid 206 ("def") for Range: bytes=3-
            with self.lock:
                c = self.retry_counts.get("partial_503_206", 0)
                self.retry_counts["partial_503_206"] = c + 1
            if c == 0:
                conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 6\r\nConnection: close\r\n\r\nabc")
                return True
            if c == 1:
                self._send_resp(conn, "503 Service Unavailable", [("Content-Length", "4"), ("Connection", "close")], b"ERR!", is_head)
                return True
            if hdrs.get("range") == "bytes=3-":
                self._send_resp(conn, "206 Partial Content", [
                    ("Content-Range", "bytes 3-5/6"),
                    ("Content-Length", "3"),
                    ("Connection", "close"),
                ], b"def", is_head)
                return True
            self._send_resp(conn, "200 OK", [("Content-Length", "6"), ("Connection", "close")], b"abcdef", is_head)
            return True

        if target == "/always_503":
            self._send_resp(conn, "503 Service Unavailable", [("Content-Length", "4"), ("Connection", "close")], b"ERR!", is_head)
            return True

        if target == "/err404_oops":
            self._send_resp(conn, "404 Not Found", [("Content-Length", "4"), ("Connection", "close")], b"oops", is_head)
            return True

        if target == "/err407":
            self._send_resp(conn, "407 Proxy Authentication Required", [("Content-Length", "9"), ("Connection", "close")], b"proxy-err", is_head)
            return True

        if target == "/err500":
            self._send_resp(conn, "500 Internal Server Error", [("Content-Length", "5"), ("Connection", "close")], b"ise50", is_head)
            return True

        if target == "/spider_head500_get200":
            if is_head:
                self._send_resp(conn, "500 Internal Server Error", [("Content-Length", "5"), ("Connection", "close")], b"ise50", True)
                return True
            self._send_resp(conn, "200 OK", [("Content-Length", "7"), ("Connection", "close")], b"get-ok!", False)
            return True

        if target == "/spider_h500_g500_g200":
            with self.lock:
                log = self.retry_counts.setdefault("spider_h500_g500_g200_log", [])
                log.append(method)
                n = len(log)
            if is_head:
                self._send_resp(conn, "500 Internal Server Error", [("Content-Length", "5"), ("Connection", "close")], b"ise50", True)
                return True
            if n <= 2:
                self._send_resp(conn, "500 Internal Server Error", [("Content-Length", "5"), ("Connection", "close")], b"ise50", False)
                return True
            self._send_resp(conn, "200 OK", [("Content-Length", "7"), ("Connection", "close")], b"get-ok!", False)
            return True

        if target == "/spider_redir_500":
            with self.lock:
                self.retry_counts.setdefault("spider_redir_log", []).append(f"{method} {target}")
            self._send_resp(conn, "302 Found", [("Location", "/spider_redir_target"), ("Content-Length", "0"), ("Connection", "close")], b"", is_head)
            return True

        if target == "/spider_redir_target":
            with self.lock:
                self.retry_counts.setdefault("spider_redir_log", []).append(f"{method} {target}")
            if is_head:
                self._send_resp(conn, "500 Internal Server Error", [("Content-Length", "5"), ("Connection", "close")], b"ise50", True)
                return True
            self._send_resp(conn, "200 OK", [("Content-Length", "7"), ("Connection", "close")], b"get-ok!", False)
            return True

        if target == "/spider_method_check":
            with self.lock:
                self.retry_counts.setdefault("spider_method_log", []).append(method)
            if is_head:
                self._send_resp(conn, "500 Internal Server Error", [("Content-Length", "5"), ("Connection", "close")], b"ise50", True)
                return True
            self._send_resp(conn, "200 OK", [("Content-Length", "7"), ("Connection", "close")], b"get-ok!", False)
            return True

        if target == "/spider_h500_gdrop_g200":
            with self.lock:
                log = self.retry_counts.setdefault("spider_h500_gdrop_log", [])
                log.append(method)
                n = len(log)
            if is_head:
                self._send_resp(conn, "500 Internal Server Error", [("Content-Length", "5"), ("Connection", "close")], b"ise50", True)
                return True
            if n == 2:
                # Drop connection on first GET fallback without sending a response
                return False
            self._send_resp(conn, "200 OK", [("Content-Length", "7"), ("Connection", "close")], b"get-ok!", False)
            return True

        if target == "/spider_explicit_head_only":
            with self.lock:
                log = self.retry_counts.setdefault("spider_exp_head_log", [])
                log.append(method)
                n = len(log)
            if not is_head:
                self._send_resp(conn, "405 Method Not Allowed", [("Content-Length", "3"), ("Connection", "close")], b"405", False)
                return True
            if n == 1:
                self._send_resp(conn, "500 Internal Server Error", [("Content-Length", "5"), ("Connection", "close")], b"ise50", True)
                return True
            self._send_resp(conn, "200 OK", [("Content-Length", "0"), ("Connection", "close")], b"", True)
            return True

        if target == "/spider_get_redir_src":
            with self.lock:
                self.retry_counts.setdefault("spider_get_redir_log", []).append(f"{method} {target}")
            if is_head:
                self._send_resp(conn, "500 Internal Server Error", [("Content-Length", "5"), ("Connection", "close")], b"ise50", True)
                return True
            self._send_resp(conn, "302 Found", [("Location", "/spider_get_redir_dst"), ("Content-Length", "0"), ("Connection", "close")], b"", False)
            return True

        if target == "/spider_get_redir_dst":
            with self.lock:
                self.retry_counts.setdefault("spider_get_redir_log", []).append(f"{method} {target}")
            self._send_resp(conn, "200 OK", [("Content-Length", "2"), ("Connection", "close")], b"ok", is_head)
            return True

        if target == "/spider_501_fallback":
            with self.lock:
                self.retry_counts.setdefault("spider_501_log", []).append(method)
            if is_head:
                self._send_resp(conn, "501 Not Implemented", [("Content-Length", "3"), ("Connection", "close")], b"501", True)
                return True
            self._send_resp(conn, "200 OK", [("Content-Length", "7"), ("Connection", "close")], b"get-ok!", False)
            return True

        if target == "/spider_head500_500_200":
            with self.lock:
                log = self.retry_counts.setdefault("spider_head500_500_200_log", [])
                log.append(method)
                n = len(log)
            if n <= 2:
                self._send_resp(conn, "500 Internal Server Error", [("Content-Length", "5"), ("Connection", "close")], b"ise50", is_head)
                return True
            self._send_resp(conn, "200 OK", [("Content-Length", "0"), ("Connection", "close")], b"", is_head)
            return True

        if target == "/spider_mhead_redir":
            with self.lock:
                self.retry_counts.setdefault("spider_mhead_redir_log", []).append(f"{method} {target}")
            self._send_resp(conn, "302 Found", [("Location", "/spider_mhead_target"), ("Content-Length", "0"), ("Connection", "close")], b"", is_head)
            return True

        if target == "/spider_mhead_target":
            with self.lock:
                log = self.retry_counts.setdefault("spider_mhead_redir_log", [])
                log.append(f"{method} {target}")
                t_hits = sum(1 for x in log if x.endswith(" /spider_mhead_target"))
            if t_hits == 1:
                self._send_resp(conn, "500 Internal Server Error", [("Content-Length", "5"), ("Connection", "close")], b"ise50", is_head)
                return True
            self._send_resp(conn, "200 OK", [("Content-Length", "0"), ("Connection", "close")], b"", is_head)
            return True

        if target == "/spider_r11_chain_a":
            with self.lock:
                self.retry_counts.setdefault("spider_r11_chain_log", []).append(f"{method} {target}")
            if is_head:
                self._send_resp(conn, "500 Internal Server Error", [("Content-Length", "5"), ("Connection", "close")], b"ise50", True)
                return True
            self._send_resp(conn, "302 Found", [("Location", "/spider_r11_chain_b"), ("Content-Length", "0"), ("Connection", "close")], b"", False)
            return True

        if target == "/spider_r11_chain_b":
            with self.lock:
                self.retry_counts.setdefault("spider_r11_chain_log", []).append(f"{method} {target}")
            if is_head:
                self._send_resp(conn, "500 Internal Server Error", [("Content-Length", "5"), ("Connection", "close")], b"ise50", True)
                return True
            self._send_resp(conn, "200 OK", [("Content-Length", "2"), ("Connection", "close")], b"ok", False)
            return True

        if target == "/spider_r11_maxr_a":
            with self.lock:
                self.retry_counts.setdefault("spider_r11_maxr_log", []).append(f"{method} {target}")
            self._send_resp(conn, "302 Found", [("Location", "/spider_r11_maxr_b"), ("Content-Length", "0"), ("Connection", "close")], b"", is_head)
            return True

        if target == "/spider_r11_maxr_b":
            with self.lock:
                log = self.retry_counts.setdefault("spider_r11_maxr_log", [])
                log.append(f"{method} {target}")
                g_hits = sum(1 for x in log if x == "GET /spider_r11_maxr_b")
            if is_head:
                self._send_resp(conn, "500 Internal Server Error", [("Content-Length", "5"), ("Connection", "close")], b"ise50", True)
                return True
            if g_hits == 1:
                return False
            self._send_resp(conn, "302 Found", [("Location", "/spider_r11_maxr_c"), ("Content-Length", "0"), ("Connection", "close")], b"", False)
            return True

        if target == "/spider_r11_maxr_c":
            with self.lock:
                self.retry_counts.setdefault("spider_r11_maxr_log", []).append(f"{method} {target}")
            self._send_resp(conn, "200 OK", [("Content-Length", "2"), ("Connection", "close")], b"ok", is_head)
            return True

        if target == "/spider_303_a":
            with self.lock:
                self.retry_counts.setdefault("spider_303_log", []).append(f"{method} {target}")
            self._send_resp(conn, "303 See Other", [("Location", "/spider_303_b"), ("Content-Length", "0"), ("Connection", "close")], b"", is_head)
            return True

        if target == "/spider_303_b":
            with self.lock:
                self.retry_counts.setdefault("spider_303_log", []).append(f"{method} {target}")
            if is_head:
                self._send_resp(conn, "500 Internal Server Error", [("Content-Length", "5"), ("Connection", "close")], b"ise50", True)
                return True
            self._send_resp(conn, "200 OK", [("Content-Length", "2"), ("Connection", "close")], b"ok", False)
            return True

        if target == "/trunc_404_then_200":
            with self.lock:
                c = self.retry_counts.get("trunc_404_then_200", 0)
                self.retry_counts["trunc_404_then_200"] = c + 1
            if c == 0:
                conn.sendall(b"HTTP/1.1 404 Not Found\r\nContent-Length: 10\r\nConnection: close\r\n\r\noops")
                return True
            self._send_resp(conn, "200 OK", [("Content-Length", "6"), ("Connection", "close")], b"abcdef", is_head)
            return True

        if target == "/partial_200_trunc_404_206":
            with self.lock:
                c = self.retry_counts.get("partial_200_trunc_404_206", 0)
                self.retry_counts["partial_200_trunc_404_206"] = c + 1
            if c == 0:
                conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 6\r\nConnection: close\r\n\r\nabc")
                return True
            if c == 1:
                conn.sendall(b"HTTP/1.1 404 Not Found\r\nContent-Length: 10\r\nConnection: close\r\n\r\noops")
                return True
            self._send_resp(conn, "206 Partial Content", [
                ("Content-Range", "bytes 3-5/6"),
                ("Content-Length", "3"),
                ("Connection", "close"),
            ], b"def", is_head)
            return True

        if target == "/te_gzip_chunked":
            raw = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip, chunked\r\n\r\n0\r\n\r\n"
            conn.sendall(raw)
            return True

        if target.startswith("/longbase/"):
            rel_big = "b" * 1200
            self._send_resp(conn, "302 Found", [("Location", rel_big), ("Content-Length", "0"), ("Connection", "close")], b"", is_head)
            return True

        if target == "/redir/to_resume":
            self._send_resp(conn, "302 Found", [("Location", "/resume.bin"), ("Content-Length", "0"), conn_hdr], b"", is_head)
            return False

        if target == "/auth":
            want = "Basic " + base64.b64encode(b"alice:secret").decode("ascii")
            if hdrs.get("authorization") != want:
                err = b"denied"
                self._send_resp(conn, "401 Unauthorized", [
                    ("WWW-Authenticate", 'Basic realm="test"'),
                    ("Content-Length", str(len(err))),
                    conn_hdr,
                ], err, is_head)
                return False
            ok = b"auth ok!"
            self._send_resp(conn, "200 OK", [("Content-Length", str(len(ok))), conn_hdr], ok, is_head)
            return False

        if target.startswith("/redir/"):
            code_part = target.split("/")[2]
            if code_part in ("301", "302", "303", "307", "308"):
                self._send_resp(conn, f"{code_part} Redirect", [
                    ("Location", "/echo"),
                    ("Content-Length", "0"),
                    conn_hdr,
                ], b"", is_head)
                return False
            if code_part == "loop":
                self._send_resp(conn, "302 Found", [
                    ("Location", "/redir/loop"),
                    ("Content-Length", "0"),
                    conn_hdr,
                ], b"", is_head)
                return False
            if code_part == "chain1":
                self._send_resp(conn, "302 Found", [("Location", "chain2"), ("Content-Length", "0"), conn_hdr], b"", is_head)
                return False
            if code_part == "chain2":
                self._send_resp(conn, "301 Moved Permanently", [("Location", "../hello.txt"), ("Content-Length", "0"), conn_hdr], b"", is_head)
                return False

        if target == "/retry503":
            with self.lock:
                c = self.retry_counts.get("503", 0)
                self.retry_counts["503"] = c + 1
            if c < 2:
                msg = b"busy"
                self._send_resp(conn, "503 Service Unavailable", [("Content-Length", str(len(msg))), ("Connection", "close")], msg, is_head)
                return True
            ok = b"recovered after retries!"
            self._send_resp(conn, "200 OK", [("Content-Length", str(len(ok))), conn_hdr], ok, is_head)
            return False

        if target == "/slow":
            time.sleep(1.5)
            data = b"too slow"
            self._send_resp(conn, "200 OK", [("Content-Length", str(len(data))), ("Connection", "close")], data, is_head)
            return True

        if target == "/err404":
            data = b"custom 404 body"
            self._send_resp(conn, "404 Not Found", [("Content-Length", str(len(data))), conn_hdr], data, is_head)
            return False

        if target.startswith("/batch/"):
            name = target[7:]
            data = f"batch-item:{name}:".encode("ascii") + (b"X" * 1024)
            self._send_resp(conn, "200 OK", [("Content-Length", str(len(data))), conn_hdr], data, is_head)
            return False

        if target.startswith("/xorigin/"):
            dest_port = target.split("/")[2]
            self._send_resp(conn, "302 Found", [
                ("Location", f"http://127.0.0.1:{dest_port}/echo"),
                ("Content-Length", "0"),
                ("Connection", "close"),
            ], b"", is_head)
            return True

        data = b"not found"
        self._send_resp(conn, "404 Not Found", [("Content-Length", str(len(data))), conn_hdr], data, is_head)
        return False


# ============================================================================
# Live RFC 1035 UDP DNS Server (Multi-Answer A/AAAA + Malformed Fuzz Mode)
# ============================================================================

class MockDnsServer:
    def __init__(self) -> None:
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind(("127.0.0.1", 0))
        self.port = int(self.sock.getsockname()[1])
        self.sock.settimeout(0.2)
        # TCP listener on the SAME port for RFC 1035 §4.2.2 TC=1 fallback tests
        self.tcp_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.tcp_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.tcp_sock.bind(("127.0.0.1", self.port))
        self.tcp_sock.listen(16)
        self.tcp_sock.settimeout(0.2)
        self.stop_ev = threading.Event()
        self.records: dict[str, tuple[list[bytes], list[bytes]]] = {}
        self.fuzz_raw: dict[str, bytes] = {}
        self.tc_hosts: set[str] = set()
        self.tc_drop_tcp_hosts: set[str] = set()
        self.tcp_queries: list[str] = []
        self.thread = threading.Thread(target=self._serve, daemon=True)
        self.tcp_thread = threading.Thread(target=self._serve_tcp, daemon=True)
        self.thread.start()
        self.tcp_thread.start()

    def close(self) -> None:
        self.stop_ev.set()
        try:
            self.sock.close()
        except OSError:
            pass
        try:
            self.tcp_sock.close()
        except OSError:
            pass
        self.thread.join(timeout=2.0)
        self.tcp_thread.join(timeout=2.0)

    def _parse_qname(self, pkt: bytes) -> tuple[str, int, int]:
        pos = 12
        labels = []
        while pos < len(pkt):
            ln = pkt[pos]
            pos += 1
            if ln == 0:
                break
            labels.append(pkt[pos : pos + ln].decode("ascii", errors="replace"))
            pos += ln
        qtype = struct.unpack("!H", pkt[pos : pos + 2])[0] if pos + 2 <= len(pkt) else 0
        return ".".join(labels).lower(), qtype, pos + 4

    def _build_reply(self, data: bytes, qname: str, qtype: int, qend: int, truncated: bool = False) -> bytes:
        txid = data[:2]
        rec = self.records.get(qname)
        if rec is None:
            return txid + b"\x81\x83" + data[4:6] + b"\x00\x00\x00\x00\x00\x00" + data[12:qend]
        a_list, aaaa_list = rec
        ans_list = a_list if qtype == 1 else (aaaa_list if qtype == 28 else [])
        fl0 = 0x83 if truncated else 0x81  # bit 1 = TC
        hdr = txid + bytes([fl0, 0x80]) + b"\x00\x01" + struct.pack("!H", len(ans_list)) + b"\x00\x00\x00\x00"
        body = bytearray(hdr + data[12:qend])
        for ipb in ans_list:
            body += b"\xC0\x0C" + struct.pack("!HHIH", qtype, 1, 60, len(ipb)) + ipb
        return bytes(body)

    def _serve(self) -> None:
        while not self.stop_ev.is_set():
            try:
                data, addr = self.sock.recvfrom(2048)
            except socket.timeout:
                continue
            except OSError:
                break
            if len(data) < 12:
                continue
            txid = data[:2]
            qname, qtype, qend = self._parse_qname(data)
            if qname in self.fuzz_raw:
                raw = self.fuzz_raw[qname]
                if len(raw) >= 2 and raw[:2] == b"\xFE\xED":
                    raw = txid + raw[2:]
                self.sock.sendto(raw, addr)
                continue
            is_tc = (qname in self.tc_hosts) or (qname in self.tc_drop_tcp_hosts)
            self.sock.sendto(self._build_reply(data, qname, qtype, qend, truncated=is_tc), addr)

    def _serve_tcp(self) -> None:
        while not self.stop_ev.is_set():
            try:
                conn, _ = self.tcp_sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            try:
                conn.settimeout(2.0)
                lh = b""
                while len(lh) < 2:
                    c = conn.recv(2 - len(lh))
                    if not c:
                        break
                    lh += c
                if len(lh) == 2:
                    qlen = struct.unpack("!H", lh)[0]
                    qdata = b""
                    while len(qdata) < qlen:
                        c = conn.recv(qlen - len(qdata))
                        if not c:
                            break
                        qdata += c
                    if len(qdata) == qlen and qlen >= 12:
                        qname, qtype, qend = self._parse_qname(qdata)
                        self.tcp_queries.append(qname)
                        if qname not in self.tc_drop_tcp_hosts:
                            resp = self._build_reply(qdata, qname, qtype, qend, truncated=False)
                            conn.sendall(struct.pack("!H", len(resp)) + resp)
            except OSError:
                pass
            finally:
                try:
                    conn.close()
                except OSError:
                    pass


# ============================================================================
# Ed25519 X.509 PKI Generator (via system OpenSSL)
# ============================================================================

def _openssl(args: list[str], cwd: pathlib.Path) -> None:
    subprocess.run(["openssl", *args], cwd=str(cwd), check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def build_ed25519_pki(pki_dir: pathlib.Path) -> dict[str, pathlib.Path]:
    pki_dir.mkdir(parents=True, exist_ok=True)
    out: dict[str, pathlib.Path] = {}

    def gen_key(name: str) -> pathlib.Path:
        kp = pki_dir / f"{name}.key"
        _openssl(["genpkey", "-algorithm", "ED25519", "-out", str(kp)], pki_dir)
        return kp

    def make_ext(name: str, text: str) -> pathlib.Path:
        ep = pki_dir / f"{name}.ext"
        ep.write_text(text, encoding="utf-8")
        return ep

    def sign_cert(
        name: str,
        key: pathlib.Path,
        subj: str,
        ext_file: pathlib.Path,
        ca_cert: pathlib.Path | None,
        ca_key: pathlib.Path | None,
        not_before: str = "20200101000000Z",
        not_after: str = "20350101000000Z",
    ) -> pathlib.Path:
        csr = pki_dir / f"{name}.csr"
        crt = pki_dir / f"{name}.crt"
        _openssl(["req", "-new", "-key", str(key), "-subj", subj, "-out", str(csr)], pki_dir)
        cmd = [
            "x509", "-req", "-in", str(csr), "-out", str(crt),
            "-extfile", str(ext_file),
            "-not_before", not_before, "-not_after", not_after,
            "-set_serial", str(random.randint(1000, 999999999)),
        ]
        if ca_cert is None:
            cmd += ["-signkey", str(key)]
        else:
            cmd += ["-CA", str(ca_cert), "-CAkey", str(ca_key)]
        _openssl(cmd, pki_dir)
        return crt

    # 1. Valid Root CA (CA:TRUE, keyCertSign)
    root_k = gen_key("root")
    root_ext = make_ext("root", "basicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign,cRLSign\n")
    root_c = sign_cert("root", root_k, "/CN=DewWget Test Root CA", root_ext, None, None)
    out["root_crt"] = root_c
    # Also DER format of root_c
    root_der = pki_dir / "root.der"
    _openssl(["x509", "-in", str(root_c), "-outform", "DER", "-out", str(root_der)], pki_dir)
    out["root_der"] = root_der

    # 2. Valid Intermediate CA (CA:TRUE, pathlen:0, keyCertSign)
    inter_k = gen_key("inter")
    inter_ext = make_ext("inter", "basicConstraints=critical,CA:TRUE,pathlen:0\nkeyUsage=critical,keyCertSign\n")
    inter_c = sign_cert("inter", inter_k, "/CN=DewWget Test Inter CA", inter_ext, root_c, root_k)

    # 3. Valid Leaf signed by Root directly (SAN: DNS:localhost, DNS:*.local.test, IP:127.0.0.1)
    leaf_k = gen_key("leaf")
    leaf_ext = make_ext("leaf", "basicConstraints=CA:FALSE\nsubjectAltName=DNS:localhost,DNS:*.local.test,IP:127.0.0.1\n")
    leaf_c = sign_cert("leaf", leaf_k, "/CN=localhost", leaf_ext, root_c, root_k)
    out["leaf_key"] = leaf_k
    out["leaf_crt"] = leaf_c

    # 4. Valid 3-cert chain (Leaf -> Inter -> Root)
    chain_leaf_k = gen_key("chain_leaf")
    chain_leaf_c = sign_cert("chain_leaf", chain_leaf_k, "/CN=chain.local.test", leaf_ext, inter_c, inter_k)
    chain_pem = pki_dir / "chain3.pem"
    chain_pem.write_bytes(chain_leaf_c.read_bytes() + inter_c.read_bytes())
    out["chain3_key"] = chain_leaf_k
    out["chain3_crt"] = chain_pem

    # 5. Expired leaf cert
    exp_k = gen_key("exp")
    exp_c = sign_cert("exp", exp_k, "/CN=localhost", leaf_ext, root_c, root_k, not_before="20180101000000Z", not_after="20200101000000Z")
    out["exp_key"] = exp_k
    out["exp_crt"] = exp_c

    # 6. Wrong SAN leaf cert (only DNS:other.example)
    wsan_k = gen_key("wsan")
    wsan_ext = make_ext("wsan", "basicConstraints=CA:FALSE\nsubjectAltName=DNS:other.example\n")
    wsan_c = sign_cert("wsan", wsan_k, "/CN=localhost", wsan_ext, root_c, root_k)
    out["wsan_key"] = wsan_k
    out["wsan_crt"] = wsan_c

    # 7. Intermediate with BasicConstraints CA:FALSE signing a leaf (MUST BE REJECTED!)
    badca_k = gen_key("badca")
    badca_ext = make_ext("badca", "basicConstraints=critical,CA:FALSE\n")
    badca_c = sign_cert("badca", badca_k, "/CN=Fake Non-CA", badca_ext, root_c, root_k)
    badca_leaf_k = gen_key("badca_leaf")
    badca_leaf_c = sign_cert("badca_leaf", badca_leaf_k, "/CN=localhost", leaf_ext, badca_c, badca_k)
    badca_chain = pki_dir / "badca_chain.pem"
    badca_chain.write_bytes(badca_leaf_c.read_bytes() + badca_c.read_bytes())
    out["badca_key"] = badca_leaf_k
    out["badca_crt"] = badca_chain

    # 8. Root with pathLenConstraint=0 signing Intermediate signing Leaf (depth 1 > pathlen 0 -> MUST BE REJECTED!)
    pl0_root_k = gen_key("pl0_root")
    pl0_root_ext = make_ext("pl0_root", "basicConstraints=critical,CA:TRUE,pathlen:0\nkeyUsage=critical,keyCertSign\n")
    pl0_root_c = sign_cert("pl0_root", pl0_root_k, "/CN=Pathlen0 Root", pl0_root_ext, None, None)
    pl0_inter_k = gen_key("pl0_inter")
    pl0_inter_c = sign_cert("pl0_inter", pl0_inter_k, "/CN=Pathlen0 Inter", inter_ext, pl0_root_c, pl0_root_k)
    pl0_leaf_k = gen_key("pl0_leaf")
    pl0_leaf_c = sign_cert("pl0_leaf", pl0_leaf_k, "/CN=localhost", leaf_ext, pl0_inter_c, pl0_inter_k)
    pl0_chain = pki_dir / "pl0_chain.pem"
    pl0_chain.write_bytes(pl0_leaf_c.read_bytes() + pl0_inter_c.read_bytes())
    out["pl0_root"] = pl0_root_c
    out["pl0_key"] = pl0_leaf_k
    out["pl0_crt"] = pl0_chain

    # 8b. Root with pathLenConstraint=1 signing Intermediate signing Leaf (depth 1 <= pathlen 1 -> MUST PASS!)
    pl1_root_k = gen_key("pl1_root")
    pl1_root_ext = make_ext("pl1_root", "basicConstraints=critical,CA:TRUE,pathlen:1\nkeyUsage=critical,keyCertSign\n")
    pl1_root_c = sign_cert("pl1_root", pl1_root_k, "/CN=Pathlen1 Root", pl1_root_ext, None, None)
    pl1_inter_k = gen_key("pl1_inter")
    pl1_inter_c = sign_cert("pl1_inter", pl1_inter_k, "/CN=Pathlen1 Inter", inter_ext, pl1_root_c, pl1_root_k)
    pl1_leaf_k = gen_key("pl1_leaf")
    pl1_leaf_c = sign_cert("pl1_leaf", pl1_leaf_k, "/CN=localhost", leaf_ext, pl1_inter_c, pl1_inter_k)
    pl1_chain = pki_dir / "pl1_chain.pem"
    pl1_chain.write_bytes(pl1_leaf_c.read_bytes() + pl1_inter_c.read_bytes())
    out["pl1_root"] = pl1_root_c
    out["pl1_key"] = pl1_leaf_k
    out["pl1_crt"] = pl1_chain

    # 9. Intermediate with KeyUsage present WITHOUT keyCertSign (digitalSignature only -> MUST BE REJECTED!)
    noku_k = gen_key("noku")
    noku_ext = make_ext("noku", "basicConstraints=critical,CA:TRUE\nkeyUsage=critical,digitalSignature\n")
    noku_c = sign_cert("noku", noku_k, "/CN=NoCertSign Inter", noku_ext, root_c, root_k)
    noku_leaf_k = gen_key("noku_leaf")
    noku_leaf_c = sign_cert("noku_leaf", noku_leaf_k, "/CN=localhost", leaf_ext, noku_c, noku_k)
    noku_chain = pki_dir / "noku_chain.pem"
    noku_chain.write_bytes(noku_leaf_c.read_bytes() + noku_c.read_bytes())
    out["noku_key"] = noku_leaf_k
    out["noku_crt"] = noku_chain

    # 10. Leaf cert restricted to EKU clientAuth ONLY (MUST BE REJECTED with exit 5!)
    cli_eku_k = gen_key("cli_eku")
    cli_eku_ext = make_ext("cli_eku", "basicConstraints=CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=clientAuth\nsubjectAltName=IP:127.0.0.1,DNS:localhost\n")
    cli_eku_c = sign_cert("cli_eku", cli_eku_k, "/CN=localhost", cli_eku_ext, root_c, root_k)
    out["cli_eku_key"] = cli_eku_k
    out["cli_eku_crt"] = cli_eku_c

    # 11. Leaf cert with EKU serverAuth + KeyUsage digitalSignature (MUST PASS!)
    srv_eku_k = gen_key("srv_eku")
    srv_eku_ext = make_ext("srv_eku", "basicConstraints=CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\nsubjectAltName=IP:127.0.0.1,DNS:localhost\n")
    srv_eku_c = sign_cert("srv_eku", srv_eku_k, "/CN=localhost", srv_eku_ext, root_c, root_k)
    out["srv_eku_key"] = srv_eku_k
    out["srv_eku_crt"] = srv_eku_c

    # 12. Leaf cert with KeyUsage present WITHOUT digitalSignature (MUST BE REJECTED with exit 5!)
    nodigsig_k = gen_key("nodigsig")
    nodigsig_ext = make_ext("nodigsig", "basicConstraints=CA:FALSE\nkeyUsage=critical,keyEncipherment\nsubjectAltName=IP:127.0.0.1,DNS:localhost\n")
    nodigsig_c = sign_cert("nodigsig", nodigsig_k, "/CN=localhost", nodigsig_ext, root_c, root_k)
    out["nodigsig_key"] = nodigsig_k
    out["nodigsig_crt"] = nodigsig_c

    # 13. Leaf cert with unrecognized CRITICAL extension (RFC 5280 §4.2 -> MUST BE REJECTED with exit 5!)
    unkcrit_k = gen_key("unkcrit")
    unkcrit_ext = make_ext("unkcrit", "basicConstraints=CA:FALSE\nsubjectAltName=IP:127.0.0.1,DNS:localhost\n1.2.3.4.5.6.7.8.9=critical,ASN1:UTF8String:unknown\n")
    unkcrit_c = sign_cert("unkcrit", unkcrit_k, "/CN=localhost", unkcrit_ext, root_c, root_k)
    out["unkcrit_key"] = unkcrit_k
    out["unkcrit_crt"] = unkcrit_c

    # 14. Intermediate CA restricted to EKU clientAuth ONLY signing a serverAuth leaf (MUST BE REJECTED with exit 5!)
    inter_clieku_k = gen_key("inter_clieku")
    inter_clieku_ext = make_ext("inter_clieku", "basicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign\nextendedKeyUsage=clientAuth\n")
    inter_clieku_c = sign_cert("inter_clieku", inter_clieku_k, "/CN=ClientAuth Only Inter CA", inter_clieku_ext, root_c, root_k)
    inter_clieku_leaf_k = gen_key("inter_clieku_leaf")
    inter_clieku_leaf_c = sign_cert("inter_clieku_leaf", inter_clieku_leaf_k, "/CN=localhost", srv_eku_ext, inter_clieku_c, inter_clieku_k)
    inter_clieku_chain = pki_dir / "inter_clieku_chain.pem"
    inter_clieku_chain.write_bytes(inter_clieku_leaf_c.read_bytes() + inter_clieku_c.read_bytes())
    out["inter_clieku_key"] = inter_clieku_leaf_k
    out["inter_clieku_crt"] = inter_clieku_chain

    return out


def make_tls13_ctx(crt: pathlib.Path, key: pathlib.Path) -> ssl.SSLContext:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.maximum_version = ssl.TLSVersion.TLSv1_3
    ctx.load_cert_chain(certfile=str(crt), keyfile=str(key))
    return ctx


# ============================================================================
# Functional + Differential + X.509 + DNS + Fuzz Suite Runner
# ============================================================================

def run_suite_for_binary(bin_path: pathlib.Path, label: str, pki: dict[str, pathlib.Path]) -> tuple[int, int]:
    passed = 0
    fuzz_count = 0

    def check(cond: bool, msg: str) -> None:
        nonlocal passed
        if not cond:
            raise AssertionError(f"[{label}] FAILED: {msg}")
        passed += 1

    srv = MockHttpServer()
    srv2 = MockHttpServer()
    dns = MockDnsServer()

    # Optional IPv6 loopback server
    srv6: MockHttpServer | None = None
    try:
        srv6 = MockHttpServer(host="::1", family=socket.AF_INET6)
    except OSError:
        srv6 = None

    base = f"http://127.0.0.1:{srv.port}"

    with tempfile.TemporaryDirectory(prefix="dewwget_test_") as td_str:
        td = pathlib.Path(td_str)

        # --- 1. CLI Help / Version / Parse Errors ---
        r = run_cmd(bin_path, ["--help"], cwd=td)
        check(
            r.returncode == 0
            and b"Usage: dewwget" in r.stderr
            and r.stderr.endswith(b"-V, --version / -h, --help\n"),
            "--help exit 0 and complete untruncated output",
        )
        r = run_cmd(bin_path, ["-V"], cwd=td)
        check(r.returncode == 0 and b"dewwget" in r.stderr, "-V exit 0")
        r = run_cmd(bin_path, [], cwd=td)
        check(r.returncode == 2, "missing URL -> exit 2")
        r = run_cmd(bin_path, ["--unknown-flag", f"{base}/hello.txt"], cwd=td)
        check(r.returncode == 2, "unknown flag -> exit 2")
        r = run_cmd(bin_path, ["--max-redirect=abc", f"{base}/hello.txt"], cwd=td)
        check(r.returncode == 2, "invalid numeric arg -> exit 2")
        r = run_cmd(bin_path, ["-q", "ftp://127.0.0.1/file"], cwd=td)
        check(r.returncode == 7, "unsupported ftp scheme -> exit 7")

        # --- 2. Basic HTTP GET, -O -, -O file, root index.html, chunked, EOF, 1xx interim ---
        r = run_cmd(bin_path, ["-qO-", f"{base}/hello.txt"], cwd=td)
        check(r.returncode == 0 and r.stdout == b"Hello DewWget World!\n", "-qO- basic GET")

        # Differential check vs /usr/bin/curl
        rc_curl = subprocess.run(["/usr/bin/curl", "-fsS", f"{base}/chunked.bin"], capture_output=True, check=True)
        r = run_cmd(bin_path, ["-q", "-O", "-", f"{base}/chunked.bin"], cwd=td)
        check(r.returncode == 0 and r.stdout == rc_curl.stdout and len(r.stdout) == len(srv.large_blob), "chunked differential vs curl")

        r = run_cmd(bin_path, ["-q", "-O", "-", f"{base}/eof.txt"], cwd=td)
        check(r.returncode == 0 and r.stdout == b"EOF delimited body without Content-Length!", "EOF-delimited HTTP body")

        r = run_cmd(bin_path, ["-q", "-O", "-", f"{base}/interim"], cwd=td)
        check(r.returncode == 0 and r.stdout == b"after interim 1xx", "1xx interim responses (100 + 103)")

        # Root URL saves to index.html + automatic numbering (.1, .2)
        d_auto = td / "auto"
        d_auto.mkdir()
        r1 = run_cmd(bin_path, ["-q", f"{base}/"], cwd=d_auto)
        r2 = run_cmd(bin_path, ["-q", f"{base}/"], cwd=d_auto)
        r3 = run_cmd(bin_path, ["-q", f"{base}/"], cwd=d_auto)
        check(r1.returncode == 0 and r2.returncode == 0 and r3.returncode == 0, "auto-numbered downloads exit 0")
        check((d_auto / "index.html").read_bytes() == b"root index page", "index.html saved")
        check((d_auto / "index.html.1").read_bytes() == b"root index page", "index.html.1 saved")
        check((d_auto / "index.html.2").read_bytes() == b"root index page", "index.html.2 saved")

        # --- 3. -P directory prefix & -nc no-clobber ---
        d_pref = td / "nested" / "out"
        r = run_cmd(bin_path, ["-q", "-P", str(d_pref), f"{base}/hello.txt"], cwd=td)
        check(r.returncode == 0 and (d_pref / "hello.txt").read_bytes() == b"Hello DewWget World!\n", "-P creates nested dir & saves")
        (d_pref / "hello.txt").write_bytes(b"KEEP_ME")
        r = run_cmd(bin_path, ["-q", "-nc", "-P", str(d_pref), f"{base}/hello.txt"], cwd=td)
        check(r.returncode == 0 and (d_pref / "hello.txt").read_bytes() == b"KEEP_ME", "-nc skips existing file")

        # --- 4. -c continue (206 append, 416 already-complete, 200 fallback overwrite) ---
        d_res = td / "resume"
        d_res.mkdir()
        (d_res / "resume.bin").write_bytes(b"0123456789")
        r = run_cmd(bin_path, ["-q", "-c", f"{base}/resume.bin"], cwd=d_res)
        check(r.returncode == 0 and (d_res / "resume.bin").read_bytes() == b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ", "-c 206 partial append")
        # Already complete -> 416 -> exit 0, unchanged
        r = run_cmd(bin_path, ["-q", "-c", f"{base}/resume.bin"], cwd=d_res)
        check(r.returncode == 0 and (d_res / "resume.bin").read_bytes() == b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ", "-c 416 already-complete")
        # Server ignores Range and sends 200 -> overwrite
        (d_res / "resume_ignore.bin").write_bytes(b"OLD_PARTIAL")
        r = run_cmd(bin_path, ["-q", "-c", f"{base}/resume_ignore.bin"], cwd=d_res)
        check(r.returncode == 0 and (d_res / "resume_ignore.bin").read_bytes() == b"FULL_OVERWRITE_200_BODY", "-c 200 fallback overwrite")

        # --- 5. -N timestamping (200 + utimensat mtime, then 304 Not Modified) ---
        d_ts = td / "ts"
        d_ts.mkdir()
        r = run_cmd(bin_path, ["-q", "-N", f"{base}/timestamp.txt"], cwd=d_ts)
        ts_file = d_ts / "timestamp.txt"
        check(r.returncode == 0 and ts_file.read_bytes() == b"timestamped payload v1", "-N initial download")
        check(int(ts_file.stat().st_mtime) == 784111777, "-N sets utimensat mtime from Last-Modified")
        ts_file.write_bytes(b"LOCAL_UNTOUCHED")
        os.utime(ts_file, (784111777, 784111777))
        r = run_cmd(bin_path, ["-q", "-N", f"{base}/timestamp.txt"], cwd=d_ts)
        check(r.returncode == 0 and ts_file.read_bytes() == b"LOCAL_UNTOUCHED", "-N 304 Not Modified preserves file")

        # --- 6. --content-disposition (safe & traversal sanitization) ---
        d_cd = td / "cd"
        d_cd.mkdir()
        r = run_cmd(bin_path, ["-q", "--content-disposition", f"{base}/cd_safe"], cwd=d_cd)
        check(r.returncode == 0 and (d_cd / "saved_cd.txt").read_bytes() == b"content disposition safe", "--content-disposition normal")
        r = run_cmd(bin_path, ["-q", "--content-disposition", f"{base}/cd_traversal"], cwd=d_cd)
        check(r.returncode == 0 and (d_cd / "sanitized_name.txt").read_bytes() == b"traversal sanitized", "--content-disposition strips ../../ traversal")

        # --- 7. --spider, -S, --header (repeatable), -U, --referer ---
        r = run_cmd(bin_path, ["--spider", "-S", f"{base}/hello.txt"], cwd=td)
        check(r.returncode == 0 and b"HTTP/1.1 200 OK" in r.stderr and not (td / "hello.txt").exists(), "--spider -S sends HEAD & does not save")
        r = run_cmd(bin_path, ["--spider", "-q", f"{base}/err404"], cwd=td)
        check(r.returncode == 8, "--spider 404 -> exit 8")

        r = run_cmd(bin_path, [
            "-qO-", "-U", "CustomUA/2.0", "--referer=http://ref.test/p",
            "--header=X-One: alpha", "--header", "X-Two: beta",
            f"{base}/echo",
        ], cwd=td)
        check(
            r.returncode == 0
            and b"UA=CustomUA/2.0\n" in r.stdout
            and b"REF=http://ref.test/p\n" in r.stdout
            and b"X1=alpha\n" in r.stdout
            and b"X2=beta\n" in r.stdout,
            "-U, --referer, repeatable --header",
        )

        # --- 8. --post-data, --post-file, --method, --body-data, --body-file ---
        r = run_cmd(bin_path, ["-qO-", "--post-data=a=1&b=2", f"{base}/echo"], cwd=td)
        check(r.returncode == 0 and b"METHOD=POST\n" in r.stdout and b"CT=application/x-www-form-urlencoded\n" in r.stdout and b"BODY=a=1&b=2" in r.stdout, "--post-data")

        pfile = td / "post.dat"
        pfile.write_bytes(b"from_post_file=yes")
        r = run_cmd(bin_path, ["-qO-", f"--post-file={pfile}", f"{base}/echo"], cwd=td)
        check(r.returncode == 0 and b"METHOD=POST\n" in r.stdout and b"BODY=from_post_file=yes" in r.stdout, "--post-file")

        r = run_cmd(bin_path, ["-qO-", "--method=PUT", "--body-data=putpayload", "--header=Content-Type: text/plain", f"{base}/echo"], cwd=td)
        check(r.returncode == 0 and b"METHOD=PUT\n" in r.stdout and b"CT=text/plain\n" in r.stdout and b"BODY=putpayload" in r.stdout, "--method + --body-data")

        bfile = td / "body.dat"
        bfile.write_bytes(b"patch-body-file")
        r = run_cmd(bin_path, ["-qO-", "--method=PATCH", f"--body-file={bfile}", f"{base}/echo"], cwd=td)
        check(r.returncode == 0 and b"METHOD=PATCH\n" in r.stdout and b"BODY=patch-body-file" in r.stdout, "--method + --body-file")

        r = run_cmd(bin_path, ["-qO-", "--post-file=/nonexistent/no_such_file_xyz", f"{base}/echo"], cwd=td)
        check(r.returncode == 3, "missing --post-file -> exit 3")

        # --- 9. Basic Auth (--user/--password, --http-user/--http-password, 401 -> exit 6, cross-origin strip) ---
        r = run_cmd(bin_path, ["-qO-", f"{base}/auth"], cwd=td)
        check(r.returncode == 6, "401 without creds -> exit 6")
        r = run_cmd(bin_path, ["-qO-", "--user=alice", "--password=secret", f"{base}/auth"], cwd=td)
        check(r.returncode == 0 and r.stdout == b"auth ok!", "--user/--password Basic Auth")
        r = run_cmd(bin_path, ["-qO-", "--http-user=alice", "--http-password=secret", f"{base}/auth"], cwd=td)
        check(r.returncode == 0 and r.stdout == b"auth ok!", "--http-user/--http-password Basic Auth")
        # Cross-origin redirect MUST strip Authorization header!
        r = run_cmd(bin_path, ["-qO-", "--user=alice", "--password=secret", f"{base}/xorigin/{srv2.port}"], cwd=td)
        check(r.returncode == 0 and b"AUTH=\n" in r.stdout, "cross-origin redirect strips Authorization header")

        # --- 10. Redirects 301/302/303/307/308, relative chain, & --max-redirect ---
        r = run_cmd(bin_path, ["-qO-", f"{base}/redir/chain1"], cwd=td)
        check(r.returncode == 0 and r.stdout == b"Hello DewWget World!\n", "relative redirect chain 302 -> 301")
        r = run_cmd(bin_path, ["-qO-", "--post-data=keep=1", f"{base}/redir/303"], cwd=td)
        check(r.returncode == 0 and b"METHOD=GET\n" in r.stdout and b"BODY=" in r.stdout and b"keep=1" not in r.stdout, "303 rewrites POST->GET & drops body")
        r = run_cmd(bin_path, ["-qO-", "--post-data=keep=1", f"{base}/redir/307"], cwd=td)
        check(r.returncode == 0 and b"METHOD=POST\n" in r.stdout and b"BODY=keep=1" in r.stdout, "307 preserves POST & body")
        r = run_cmd(bin_path, ["-qO-", "--post-data=keep=2", f"{base}/redir/308"], cwd=td)
        check(r.returncode == 0 and b"METHOD=POST\n" in r.stdout and b"BODY=keep=2" in r.stdout, "308 preserves POST & body")
        r = run_cmd(bin_path, ["-qO-", "--max-redirect=2", f"{base}/redir/loop"], cwd=td)
        check(r.returncode == 8, f"--max-redirect exceeded -> exit 8 (got {r.returncode})")
        r = run_cmd(bin_path, ["-qO-", "--max-redirect=0", f"{base}/redir/chain1"], cwd=td)
        check(r.returncode == 8, f"--max-redirect=0 rejects redirect -> exit 8 (got {r.returncode})")

        # --- 11. --content-on-error, -t retries, -T read-timeout, --retry-connrefused ---
        r = run_cmd(bin_path, ["-qO-", f"{base}/err404"], cwd=td)
        check(r.returncode == 8 and r.stdout == b"", "404 without --content-on-error -> exit 8, empty output")
        r = run_cmd(bin_path, ["-qO-", "--content-on-error", f"{base}/err404"], cwd=td)
        check(r.returncode == 8 and r.stdout == b"custom 404 body", "404 with --content-on-error -> exit 8 + body")

        srv.retry_counts["503"] = 0
        r = run_cmd(bin_path, ["-qO-", "-t", "4", f"{base}/retry503"], cwd=td)
        check(r.returncode == 0 and r.stdout == b"recovered after retries!", "-t retries 503 -> 200")

        r = run_cmd(bin_path, ["-qO-", "-t", "1", "--read-timeout=0.25", f"{base}/slow"], cwd=td)
        check(r.returncode == 4, "--read-timeout -> exit 4")

        # Closed port -> exit 4
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s_closed:
            s_closed.bind(("127.0.0.1", 0))
            closed_port = s_closed.getsockname()[1]
        r = run_cmd(bin_path, ["-qO-", "-t", "2", "--retry-connrefused", f"http://127.0.0.1:{closed_port}/x"], cwd=td)
        check(r.returncode == 4, "connrefused with --retry-connrefused -> exit 4")

        # --- 12. -i input file, -i - stdin, -B base URL, keep-alive multi-file batch ---
        d_batch = td / "batch"
        d_batch.mkdir()
        ulist = td / "urls.txt"
        ulist.write_text("# comment\n\nbatch/f1\nbatch/f2\nbatch/f3\n", encoding="utf-8")
        r = run_cmd(bin_path, ["-q", "-i", str(ulist), "-B", f"{base}/", "-P", str(d_batch)], cwd=td)
        check(r.returncode == 0 and (d_batch / "f1").exists() and (d_batch / "f2").exists() and (d_batch / "f3").exists(), "-i file + -B base + -P")

        r = run_cmd(bin_path, ["-qO-", "-i", "-", "-B", f"{base}/"], cwd=td, stdin_bytes=b"hello.txt\n")
        check(r.returncode == 0 and r.stdout == b"Hello DewWget World!\n", "-i - stdin URL list + -B")

        # --- 13. IPv4 (-4) & IPv6 (-6) ---
        r = run_cmd(bin_path, ["-qO-", "-4", f"{base}/hello.txt"], cwd=td)
        check(r.returncode == 0 and r.stdout == b"Hello DewWget World!\n", "-4 IPv4 download")
        r = run_cmd(bin_path, ["-qO-", "-6", f"{base}/hello.txt"], cwd=td)
        check(r.returncode == 4, "-6 rejects IPv4 literal -> exit 4")
        if srv6 is not None:
            r = run_cmd(bin_path, ["-qO-", "-6", f"http://[::1]:{srv6.port}/hello.txt"], cwd=td)
            check(r.returncode == 0 and r.stdout == b"Hello DewWget World!\n", "-6 IPv6 [::1] download")
            r = run_cmd(bin_path, ["-qO-", "-4", f"http://[::1]:{srv6.port}/hello.txt"], cwd=td)
            check(r.returncode == 4, "-4 rejects IPv6 literal -> exit 4")

        # --- 14. Live RFC 1035 UDP DNS multi-answer A/AAAA + candidate failover + -4/-6 ---
        resolv_f = td / "resolv.conf"
        resolv_f.write_text(f"nameserver 127.0.0.1:{dns.port}\n", encoding="utf-8")
        hosts_empty = td / "hosts.empty"
        hosts_empty.write_text("", encoding="utf-8")
        dns_env = {"DEWWGET_RESOLV_CONF": str(resolv_f), "DEWWGET_HOSTS_FILE": str(hosts_empty)}

        # Multi-answer: 127.0.0.1 (A) + ::1 (AAAA)
        dns.records["multi.dns.test"] = ([socket.inet_aton("127.0.0.1")], [socket.inet_pton(socket.AF_INET6, "::1")])
        r = run_cmd(bin_path, ["-qO-", "-4", f"http://multi.dns.test:{srv.port}/hello.txt"], cwd=td, env=dns_env)
        check(r.returncode == 0 and r.stdout == b"Hello DewWget World!\n", "Live UDP DNS A record (-4)")
        if srv6 is not None:
            r = run_cmd(bin_path, ["-qO-", "-6", f"http://multi.dns.test:{srv6.port}/hello.txt"], cwd=td, env=dns_env)
            check(r.returncode == 0 and r.stdout == b"Hello DewWget World!\n", "Live UDP DNS AAAA record (-6)")
        # Multi-answer failover: 127.0.0.2 (nothing listening on srv.port -> ECONNREFUSED) then 127.0.0.1 (srv listening)
        dns.records["failover.dns.test"] = ([socket.inet_aton("127.0.0.2"), socket.inet_aton("127.0.0.1")], [])
        r = run_cmd(bin_path, ["-qO-", "-4", "-t", "1", f"http://failover.dns.test:{srv.port}/hello.txt"], cwd=td, env=dns_env)
        check(r.returncode == 0 and r.stdout == b"Hello DewWget World!\n", "Live UDP DNS multi-answer failover (127.0.0.2 -> 127.0.0.1)")
        r = run_cmd(bin_path, ["-qO-", "-t", "1", f"http://nxdomain.dns.test:{srv.port}/hello.txt"], cwd=td, env=dns_env)
        check(r.returncode == 4, "Live UDP DNS NXDOMAIN -> exit 4")

        # --- 15. Live OpenSSL TLS 1.3 Ed25519 X.509 Verification Matrix ---
        # 15a. Valid 2-cert (Root -> Leaf)
        tls_ok = MockHttpServer(ssl_ctx=make_tls13_ctx(pki["leaf_crt"], pki["leaf_key"]))
        try:
            # Fail-closed without --ca-certificate!
            r = run_cmd(bin_path, ["-qO-", "-t", "1", f"https://127.0.0.1:{tls_ok.port}/hello.txt"], cwd=td)
            check(r.returncode == 5, "HTTPS fail-closed without CA -> exit 5")
            # Valid PEM CA + IP SAN 127.0.0.1
            r = run_cmd(bin_path, ["-qO-", f"--ca-certificate={pki['root_crt']}", f"https://127.0.0.1:{tls_ok.port}/hello.txt"], cwd=td)
            check(r.returncode == 0 and r.stdout == b"Hello DewWget World!\n", "HTTPS valid PEM CA + IP SAN")
            # Valid DER CA + DNS SAN localhost
            r = run_cmd(bin_path, ["-qO-", "-4", f"--ca-certificate={pki['root_der']}", f"https://localhost:{tls_ok.port}/hello.txt"], cwd=td)
            check(r.returncode == 0 and r.stdout == b"Hello DewWget World!\n", "HTTPS valid DER CA + DNS SAN")
            # Wildcard SAN (*.local.test) via live DNS!
            dns.records["api.local.test"] = ([socket.inet_aton("127.0.0.1")], [])
            dns.records["a.b.local.test"] = ([socket.inet_aton("127.0.0.1")], [])
            r = run_cmd(bin_path, ["-qO-", "-4", f"--ca-certificate={pki['root_crt']}", f"https://api.local.test:{tls_ok.port}/hello.txt"], cwd=td, env=dns_env)
            check(r.returncode == 0 and r.stdout == b"Hello DewWget World!\n", "HTTPS wildcard SAN *.local.test matches api.local.test")
            r = run_cmd(bin_path, ["-qO-", "-4", "-t", "1", f"--ca-certificate={pki['root_crt']}", f"https://a.b.local.test:{tls_ok.port}/hello.txt"], cwd=td, env=dns_env)
            check(r.returncode == 5, "HTTPS wildcard SAN *.local.test rejects multi-label a.b.local.test -> exit 5")
            # Explicit --no-check-certificate opt-out
            r = run_cmd(bin_path, ["-qO-", "--no-check-certificate", f"https://127.0.0.1:{tls_ok.port}/chunked.bin"], cwd=td)
            check(r.returncode == 0 and r.stdout == srv.large_blob, "HTTPS --no-check-certificate 128 KiB chunked")
        finally:
            tls_ok.close()

        # 15b. Valid 3-cert chain (Root -> Inter -> Leaf)
        tls_c3 = MockHttpServer(ssl_ctx=make_tls13_ctx(pki["chain3_crt"], pki["chain3_key"]))
        try:
            dns.records["chain.local.test"] = ([socket.inet_aton("127.0.0.1")], [])
            r = run_cmd(bin_path, ["-qO-", "-4", f"--ca-certificate={pki['root_crt']}", f"https://chain.local.test:{tls_c3.port}/hello.txt"], cwd=td, env=dns_env)
            check(r.returncode == 0 and r.stdout == b"Hello DewWget World!\n", "HTTPS valid 3-cert Ed25519 chain")
        finally:
            tls_c3.close()

        # 15c. Expired certificate -> exit 5
        tls_exp = MockHttpServer(ssl_ctx=make_tls13_ctx(pki["exp_crt"], pki["exp_key"]))
        try:
            r = run_cmd(bin_path, ["-qO-", "-t", "1", f"--ca-certificate={pki['root_crt']}", f"https://127.0.0.1:{tls_exp.port}/hello.txt"], cwd=td)
            check(r.returncode == 5, "HTTPS expired cert -> exit 5")
        finally:
            tls_exp.close()

        # 15d. Wrong SAN (even when CN=localhost, SAN overrides CN!) -> exit 5
        tls_wsan = MockHttpServer(ssl_ctx=make_tls13_ctx(pki["wsan_crt"], pki["wsan_key"]))
        try:
            r = run_cmd(bin_path, ["-qO-", "-4", "-t", "1", f"--ca-certificate={pki['root_crt']}", f"https://localhost:{tls_wsan.port}/hello.txt"], cwd=td)
            check(r.returncode == 5, "HTTPS wrong SAN rejects even with matching CN -> exit 5")
        finally:
            tls_wsan.close()

        # 15e. Intermediate with cA=FALSE -> exit 5
        tls_badca = MockHttpServer(ssl_ctx=make_tls13_ctx(pki["badca_crt"], pki["badca_key"]))
        try:
            r = run_cmd(bin_path, ["-qO-", "-t", "1", f"--ca-certificate={pki['root_crt']}", f"https://127.0.0.1:{tls_badca.port}/hello.txt"], cwd=td)
            check(r.returncode == 5, "HTTPS intermediate cA=FALSE -> exit 5")
        finally:
            tls_badca.close()

        # 15f. Root with pathLenConstraint=0 signing intermediate -> exit 5
        tls_pl0 = MockHttpServer(ssl_ctx=make_tls13_ctx(pki["pl0_crt"], pki["pl0_key"]))
        try:
            r = run_cmd(bin_path, ["-qO-", "-t", "1", f"--ca-certificate={pki['pl0_root']}", f"https://127.0.0.1:{tls_pl0.port}/hello.txt"], cwd=td)
            check(r.returncode == 5, "HTTPS pathLenConstraint=0 exceeded -> exit 5")
        finally:
            tls_pl0.close()

        # 15f2. Root with pathLenConstraint=1 signing intermediate -> exit 0
        tls_pl1 = MockHttpServer(ssl_ctx=make_tls13_ctx(pki["pl1_crt"], pki["pl1_key"]))
        try:
            r = run_cmd(bin_path, ["-qO-", f"--ca-certificate={pki['pl1_root']}", f"https://127.0.0.1:{tls_pl1.port}/hello.txt"], cwd=td)
            check(r.returncode == 0 and r.stdout == b"Hello DewWget World!\n", "HTTPS pathLenConstraint=1 allows 1 intermediate -> exit 0")
        finally:
            tls_pl1.close()

        # 15g. Intermediate missing KeyUsage keyCertSign -> exit 5
        tls_noku = MockHttpServer(ssl_ctx=make_tls13_ctx(pki["noku_crt"], pki["noku_key"]))
        try:
            r = run_cmd(bin_path, ["-qO-", "-t", "1", f"--ca-certificate={pki['root_crt']}", f"https://127.0.0.1:{tls_noku.port}/hello.txt"], cwd=td)
            check(r.returncode == 5, "HTTPS intermediate missing keyCertSign -> exit 5")
        finally:
            tls_noku.close()

        # --- 16. /dev/full sticky write error & tight ulimit -v (64 MiB) ---
        if os.path.exists("/dev/full"):
            r = run_cmd(bin_path, ["-q", "-O", "/dev/full", f"{base}/hello.txt"], cwd=td)
            check(r.returncode == 3, "/dev/full write error -> exit 3")

        r = run_cmd(bin_path, ["-qO-", f"{base}/chunked.bin"], cwd=td, ulimit_as=64 * 1024 * 1024)
        check(r.returncode == 0 and r.stdout == srv.large_blob, "tight 64 MiB ulimit -v passes cleanly")

        # --- 16b. Round-1 Regression Matrix (ALL 21 P1/P2/P3 Review Items) ---
        # R1: Retries must NEVER corrupt output (-O file, default naming, -O -, 200 vs 206)
        d_ret = td / "retry_reg"
        d_ret.mkdir()
        srv.retry_counts["break_200"] = 0
        r = run_cmd(bin_path, ["-q", "-t", "2", "-O", str(d_ret / "save200"), f"{base}/break_200"], cwd=d_ret)
        check(r.returncode == 0 and (d_ret / "save200").read_bytes() == b"abc123", "R1: -t2 -O save truncates partial on 200 retry")

        srv.retry_counts["break_200"] = 0
        r = run_cmd(bin_path, ["-q", "-t", "2", f"{base}/break_200"], cwd=d_ret)
        check(
            r.returncode == 0
            and (d_ret / "break_200").read_bytes() == b"abc123"
            and not (d_ret / "break_200.1").exists(),
            "R1: -t2 default naming reuses same file on retry (no .1, no corruption)",
        )

        srv.retry_counts["break_200"] = 0
        r = run_cmd(bin_path, ["-q", "-t", "2", "-O", "-", f"{base}/break_200"], cwd=d_ret)
        check(r.returncode == 4 and r.stdout != b"abcabc123", "R1: -t2 -O- refuses duplicate 200 emission after partial stdout")

        srv.retry_counts["break_206"] = 0
        r = run_cmd(bin_path, ["-q", "-t", "2", "-O", "-", f"{base}/break_206"], cwd=d_ret)
        check(r.returncode == 0 and r.stdout == b"abc123", "R1: -t2 -O- resumes cleanly on valid 206")

        srv.retry_counts["break_206"] = 0
        r = run_cmd(bin_path, ["-q", "-t", "2", "-O", str(d_ret / "save206"), f"{base}/break_206"], cwd=d_ret)
        check(r.returncode == 0 and (d_ret / "save206").read_bytes() == b"abc123", "R1: -t2 -O save resumes cleanly on valid 206")

        # R2: -nc -O preserves existing file untouched & exits 1; -nc -N exits 1 (GNU Wget 1.25.0)
        nc_out = d_ret / "keep_me.txt"
        nc_out.write_bytes(b"ORIGINAL_KEEP")
        r = run_cmd(bin_path, ["-q", "-nc", "-O", str(nc_out), f"{base}/hello.txt"], cwd=d_ret)
        check(r.returncode == 1 and nc_out.read_bytes() == b"ORIGINAL_KEEP", f"R2: -nc -O preserves existing file untouched & exits 1 (got {r.returncode})")
        r = run_cmd(bin_path, ["-q", "-nc", "-N", f"{base}/hello.txt"], cwd=d_ret)
        check(r.returncode == 1, f"R2: mutually exclusive -nc -N -> exit 1 (got {r.returncode})")

        # R3: Strict 206 Partial Content / Content-Range validation
        for ep in ("bad206_nocr", "bad206_short_body", "bad206_partial_span", "bad206_eof_trunc"):
            f206 = d_ret / ep
            f206.write_bytes(b"abc")
            r = run_cmd(bin_path, ["-q", "-t", "1", "-c", f"{base}/{ep}"], cwd=d_ret)
            check(r.returncode == 7, f"R3: -c rejects invalid 206 /{ep} -> exit 7 (got {r.returncode})")
        f206_ok = d_ret / "good206_exact"
        f206_ok.write_bytes(b"abc")
        r = run_cmd(bin_path, ["-q", "-t", "1", "-c", f"{base}/good206_exact"], cwd=d_ret)
        check(r.returncode == 0 and f206_ok.read_bytes() == b"abc123", "R3: -c accepts exact matching 206 bytes 3-5/6")

        # R4: Never auto-replay non-idempotent POST on stale or dropped keep-alive
        srv.requests.clear()
        r = run_cmd(bin_path, ["-qO-", "-t", "1", "--post-data=x", f"{base}/post_ka1", f"{base}/echo"], cwd=d_ret)
        echo_posts = [q for q in srv.requests if q["target"] == "/echo"]
        check(r.returncode == 0 and len(echo_posts) == 1, f"R4a: stale keep-alive detected before POST #2 (sent once, got {len(echo_posts)})")

        srv.requests.clear()
        r = run_cmd(bin_path, ["-qO-", "-t", "3", "--post-data=x", f"{base}/post_ka_drop"], cwd=d_ret)
        drop_posts = [q for q in srv.requests if q["target"] == "/post_ka_drop"]
        check(r.returncode == 4 and len(drop_posts) == 1, f"R4b: dropped POST never replayed even with -t3 (sent once, got {len(drop_posts)})")

        # R5: X.509 EKU clientAuth, leaf KU without digitalSignature, and unknown critical extension
        for key_name, desc in [
            ("cli_eku", "R5a: EKU clientAuth-only rejected -> exit 5"),
            ("nodigsig", "R5b: leaf KU missing digitalSignature rejected -> exit 5"),
            ("unkcrit", "R5c: unknown critical extension rejected -> exit 5"),
        ]:
            tsrv = MockHttpServer(ssl_ctx=make_tls13_ctx(pki[f"{key_name}_crt"], pki[f"{key_name}_key"]))
            try:
                r = run_cmd(bin_path, ["-qO-", "-t", "1", f"--ca-certificate={pki['root_crt']}", f"https://127.0.0.1:{tsrv.port}/hello.txt"], cwd=td)
                check(r.returncode == 5, f"{desc} (got {r.returncode})")
            finally:
                tsrv.close()
        tsrv_ok = MockHttpServer(ssl_ctx=make_tls13_ctx(pki["srv_eku_crt"], pki["srv_eku_key"]))
        try:
            r = run_cmd(bin_path, ["-qO-", f"--ca-certificate={pki['root_crt']}", f"https://127.0.0.1:{tsrv_ok.port}/hello.txt"], cwd=td)
            check(r.returncode == 0 and r.stdout == b"Hello DewWget World!\n", "R5d: EKU serverAuth + KU digitalSignature accepted")
        finally:
            tsrv_ok.close()

        # R6: Unclean close-delimited TLS EOF without close_notify rejected (exit 4) vs clean close_notify (exit 0)
        def _run_unclean_tls_eof(send_close_notify: bool) -> int:
            s_ctx = make_tls13_ctx(pki["leaf_crt"], pki["leaf_key"])
            lsock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            lsock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            lsock.bind(("127.0.0.1", 0))
            lport = int(lsock.getsockname()[1])
            lsock.listen(4)
            lsock.settimeout(3.0)
            def _srv_one() -> None:
                try:
                    raw_c, _ = lsock.accept()
                    raw_c.settimeout(3.0)
                    sc = s_ctx.wrap_socket(raw_c, server_side=True)
                    _ = sc.recv(4096)
                    sc.sendall(b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\npartial_tls_eof")
                    if send_close_notify:
                        sc.unwrap()
                        raw_c.close()
                    else:
                        # Close raw fd WITHOUT sending TLS close_notify!
                        os.close(sc.fileno())
                except Exception:
                    pass
                finally:
                    try:
                        lsock.close()
                    except OSError:
                        pass
            th = threading.Thread(target=_srv_one, daemon=True)
            th.start()
            res = run_cmd(bin_path, ["-qO-", "-t", "1", f"--ca-certificate={pki['root_crt']}", f"https://127.0.0.1:{lport}/eof"], cwd=td)
            th.join(timeout=3.0)
            return res.returncode

        check(_run_unclean_tls_eof(False) == 4, "R6a: close-delimited HTTPS without TLS close_notify -> exit 4")
        check(_run_unclean_tls_eof(True) == 0, "R6b: close-delimited HTTPS with TLS close_notify -> exit 0")

        # R7: Custom Authorization & Proxy-Authorization stripped on cross-origin redirect
        r = run_cmd(bin_path, [
            "-qO-",
            "--header=Authorization: Bearer supersecret",
            "--header=Proxy-Authorization: Basic c2VjcmV0",
            f"{base}/xorigin/{srv2.port}",
        ], cwd=td)
        check(r.returncode == 0 and b"AUTH=\n" in r.stdout and b"PAUTH=\n" in r.stdout, "R7: custom Authorization & Proxy-Authorization stripped cross-origin")

        # R8: 100,000 one-byte chunks decode completely
        r = run_cmd(bin_path, ["-qO-", f"{base}/chunks100k"], cwd=td, timeout=15.0)
        check(r.returncode == 0 and len(r.stdout) == 100000 and r.stdout == b"A" * 100000, f"R8: 100,000 1-byte chunks succeed (rc={r.returncode}, len={len(r.stdout)})")

        # R9: >512 headers rejected & Transfer-Encoding: gzip, chunked rejected
        r = run_cmd(bin_path, ["-qO-", "-t", "1", f"{base}/hdr520"], cwd=td)
        check(r.returncode == 7, "R9a: >512 response headers rejected -> exit 7")
        r = run_cmd(bin_path, ["-qO-", "-t", "1", f"{base}/te_gzip_chunked"], cwd=td)
        check(r.returncode == 7, "R9b: Transfer-Encoding: gzip, chunked rejected -> exit 7")

        # R10: GNU Wget redirect method rules (301/302/303/307/308 for POST & PUT)
        for code in ("301", "302", "303"):
            r = run_cmd(bin_path, ["-qO-", "--post-data=p=1", f"{base}/redir/{code}"], cwd=td)
            check(r.returncode == 0 and b"METHOD=GET\n" in r.stdout and b"p=1" not in r.stdout, f"R10: {code} switches POST -> GET and drops body")
        for code in ("301", "302", "307", "308"):
            r = run_cmd(bin_path, ["-qO-", "--method=PUT", "--body-data=put_keep", f"{base}/redir/{code}"], cwd=td)
            check(r.returncode == 0 and b"METHOD=PUT\n" in r.stdout and b"BODY=put_keep" in r.stdout, f"R10: {code} preserves PUT + body")
        r = run_cmd(bin_path, ["-qO-", "--method=PUT", "--body-data=put_drop", f"{base}/redir/303"], cwd=td)
        check(r.returncode == 0 and b"METHOD=GET\n" in r.stdout and b"put_drop" not in r.stdout, "R10: 303 switches PUT -> GET and drops body")

        # R11: Redirect local filename & -c resume use original URL
        d_rfn = td / "redir_fn"
        d_rfn.mkdir()
        r = run_cmd(bin_path, ["-q", f"{base}/redir/chain1"], cwd=d_rfn)
        check(r.returncode == 0 and (d_rfn / "chain1").read_bytes() == b"Hello DewWget World!\n" and not (d_rfn / "hello.txt").exists(), "R11a: redirect default filename derived from original URL")
        (d_rfn / "to_resume").write_bytes(b"0123456789")
        r = run_cmd(bin_path, ["-q", "-c", f"{base}/redir/to_resume"], cwd=d_rfn)
        check(r.returncode == 0 and (d_rfn / "to_resume").read_bytes() == b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ", "R11b: -c across redirect uses original URL filename")

        # R12: -i oversized URL line fails explicitly (never silently dropped with exit 0)
        bad_list = ("http://127.0.0.1/" + "a" * 5000 + "\n").encode("ascii")
        r = run_cmd(bin_path, ["-q", "-i", "-"], cwd=td, stdin_bytes=bad_list)
        check(r.returncode == 2, "R12: -i oversized >4096B URL line returns exit 2 (no silent drop)")

        # R13: Relative URL resolution overflow rejected cleanly (exit 7, never truncated)
        long_url = f"{base}/longbase/" + ("a" * 1200) + "/"
        r = run_cmd(bin_path, ["-qO-", "-t", "1", long_url], cwd=td)
        check(r.returncode == 7, "R13: relative redirect path overflow >2047B -> exit 7")

        # R14: Batch exit code precedence (earlier 6 Auth not overwritten by later 8 Server)
        r = run_cmd(bin_path, ["-qO-", "-t", "1", f"{base}/auth", f"{base}/err404"], cwd=td)
        check(r.returncode == 6, f"R14: batch exit precedence keeps 6 Auth over later 8 Server (got {r.returncode})")

        # R15: TLS handshake timeout classified as network error (exit 4, retryable under -t2)
        def _run_tls_hs_timeout(tries: int) -> int:
            s_ctx = make_tls13_ctx(pki["leaf_crt"], pki["leaf_key"])
            lsock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            lsock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            lsock.bind(("127.0.0.1", 0))
            lport = int(lsock.getsockname()[1])
            lsock.listen(4)
            lsock.settimeout(3.0)
            def _srv() -> None:
                try:
                    # Attempt 1: accept and stall silently on a helper thread so attempt 2 is accepted immediately!
                    c1, _ = lsock.accept()
                    def _stall(s: socket.socket) -> None:
                        time.sleep(0.6)
                        try:
                            s.close()
                        except OSError:
                            pass
                    threading.Thread(target=_stall, args=(c1,), daemon=True).start()
                    if tries >= 2:
                        # Attempt 2: complete real TLS 1.3 handshake + HTTP 200
                        c2, _ = lsock.accept()
                        c2.settimeout(3.0)
                        sc2 = s_ctx.wrap_socket(c2, server_side=True)
                        _ = sc2.recv(4096)
                        sc2.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
                        sc2.unwrap()
                        c2.close()
                except Exception:
                    pass
                finally:
                    try:
                        lsock.close()
                    except OSError:
                        pass
            th = threading.Thread(target=_srv, daemon=True)
            th.start()
            res = run_cmd(bin_path, ["-qO-", "-t", str(tries), "--connect-timeout=0.2", f"--ca-certificate={pki['root_crt']}", f"https://127.0.0.1:{lport}/"], cwd=td)
            th.join(timeout=3.0)
            return res.returncode

        check(_run_tls_hs_timeout(1) == 4, "R15a: TLS handshake timeout -> exit 4 (not 5)")
        check(_run_tls_hs_timeout(2) == 0, "R15b: TLS handshake timeout retries cleanly with -t2 -> exit 0")

        # R16: Verbosity -q vs -nv vs -v distinct stderr output
        r_q = run_cmd(bin_path, ["-q", "-O", "-", f"{base}/hello.txt"], cwd=td)
        r_nv = run_cmd(bin_path, ["-nv", "-O", "-", f"{base}/hello.txt"], cwd=td)
        r_v = run_cmd(bin_path, ["-v", "-O", "-", f"{base}/hello.txt"], cwd=td)
        check(r_q.returncode == 0 and r_q.stderr == b"", "R16a: -q emits 0 stderr bytes")
        check(r_nv.returncode == 0 and b"200 ->" in r_nv.stderr and b"Connecting to" not in r_nv.stderr, "R16b: -nv emits concise single-line summary")
        check(
            r_v.returncode == 0
            and b"Connecting to " in r_v.stderr
            and b"HTTP request sent, awaiting response... 200" in r_v.stderr
            and b"Saving to:" in r_v.stderr,
            "R16c: -v emits detailed progress trace",
        )

        # R17: DNS TC=1 truncated UDP reply triggers TCP DNS fallback (and rejects if TCP unavailable)
        dns.records["tc.dns.test"] = ([socket.inet_aton("127.0.0.1")], [])
        dns.tc_hosts.add("tc.dns.test")
        dns.tcp_queries.clear()
        r = run_cmd(bin_path, ["-qO-", "-4", "-t", "1", f"http://tc.dns.test:{srv.port}/hello.txt"], cwd=td, env=dns_env)
        check(r.returncode == 0 and r.stdout == b"Hello DewWget World!\n" and "tc.dns.test" in dns.tcp_queries, "R17a: DNS TC=1 falls back to RFC 1035 TCP DNS")

        dns.records["tc_notcp.dns.test"] = ([socket.inet_aton("127.0.0.1")], [])
        dns.tc_drop_tcp_hosts.add("tc_notcp.dns.test")
        r = run_cmd(bin_path, ["-qO-", "-4", "-t", "1", f"http://tc_notcp.dns.test:{srv.port}/hello.txt"], cwd=td, env=dns_env)
        check(r.returncode == 4, "R17b: DNS TC=1 without working TCP fails cleanly (does not accept truncated UDP)")

        # --- 16c. Round-2 Regression Matrix (All 10 Round-2 Findings) ---
        d_r2 = td / "round2_reg"
        d_r2.mkdir()

        # R2-1a: Multi-URL `-O save` retry on URL #2 (both 200 truncate-to-base AND 206 relative-offset resume!)
        srv.retry_counts["multi_u2_200"] = 0
        m200 = d_r2 / "multi200.bin"
        r = run_cmd(bin_path, ["-q", "-t", "2", "-O", str(m200), f"{base}/multi_u1", f"{base}/multi_u2_200"], cwd=d_r2)
        check(r.returncode == 0 and m200.read_bytes() == b"helloworld!", f"R2-1a: multi-URL -O 200 retry preserves URL#1 & fixes URL#2 (got {m200.read_bytes()!r})")

        srv.retry_counts["multi_u2_206"] = 0
        m206 = d_r2 / "multi206.bin"
        r = run_cmd(bin_path, ["-q", "-t", "2", "-O", str(m206), f"{base}/multi_u1", f"{base}/multi_u2_206"], cwd=d_r2)
        check(r.returncode == 0 and m206.read_bytes() == b"helloworld!", f"R2-1b: multi-URL -O 206 retry requests Range: bytes=3- & appends cleanly (got {m206.read_bytes()!r})")

        # R2-1c: Interrupted `-c` after `200` fallback resets base_offset=0 (so retry sends bytes=3-, NOT bytes=13-!)
        srv.retry_counts["c_200_then_206"] = 0
        c_fb = d_r2 / "c_200_then_206"
        c_fb.write_bytes(b"OLD_10BYTE")
        r = run_cmd(bin_path, ["-q", "-t", "2", "-c", f"{base}/c_200_then_206"], cwd=d_r2)
        check(r.returncode == 0 and c_fb.read_bytes() == b"0123456789", f"R2-1c: interrupted -c after 200 fallback resumes at bytes=3- (got rc={r.returncode}, data={c_fb.read_bytes()!r})")

        # R2-2: `--content-on-error` 503 body does NOT pollute resume offset or final file on retry (default & -O)
        srv.retry_counts["coe_503_retry"] = 0
        r = run_cmd(bin_path, ["-q", "-t", "2", "--content-on-error", f"{base}/coe_503_retry"], cwd=d_r2)
        check(r.returncode == 0 and (d_r2 / "coe_503_retry").read_bytes() == b"abcdefghij", "R2-2a: --content-on-error 503 retry default file uncorrupted")

        srv.retry_counts["coe_503_retry"] = 0
        coe_o = d_r2 / "coe_out.bin"
        r = run_cmd(bin_path, ["-q", "-t", "2", "--content-on-error", "-O", str(coe_o), f"{base}/coe_503_retry"], cwd=d_r2)
        check(r.returncode == 0 and coe_o.read_bytes() == b"abcdefghij", f"R2-2b: --content-on-error 503 retry -O file uncorrupted (got {coe_o.read_bytes()!r})")

        # R2-3: `-nc` does NOT skip retrying its own newly created empty file after header-only drop
        srv.retry_counts["nc_hdr_drop"] = 0
        r = run_cmd(bin_path, ["-q", "-t", "2", "-nc", f"{base}/nc_hdr_drop"], cwd=d_r2)
        check(r.returncode == 0 and (d_r2 / "nc_hdr_drop").read_bytes() == b"FULLDATA", f"R2-3: -nc retries own newly created empty file cleanly (got {(d_r2 / 'nc_hdr_drop').read_bytes()!r})")

        # R2-4: Duplicate Content-Range headers rejected with exit 7
        dup_f = d_r2 / "dup_cr"
        dup_f.write_bytes(b"abc")
        r = run_cmd(bin_path, ["-q", "-t", "1", "-c", f"{base}/dup_cr"], cwd=d_r2)
        check(r.returncode == 7, f"R2-4: duplicate Content-Range rejected -> exit 7 (got {r.returncode})")

        # R2-5: Intermediate CA restricted to EKU clientAuth rejected with exit 5
        tsrv_ieku = MockHttpServer(ssl_ctx=make_tls13_ctx(pki["inter_clieku_crt"], pki["inter_clieku_key"]))
        try:
            r = run_cmd(bin_path, ["-qO-", "-t", "1", f"--ca-certificate={pki['root_crt']}", f"https://127.0.0.1:{tsrv_ieku.port}/hello.txt"], cwd=td)
            check(r.returncode == 5, f"R2-5: intermediate CA with clientAuth-only EKU rejected -> exit 5 (got {r.returncode})")
        finally:
            tsrv_ieku.close()

        # R2-6: Excess chunked 206 bytes rejected BEFORE writing excess; destination file uncorrupted!
        ex_f = d_r2 / "excess_chunked_206"
        ex_f.write_bytes(b"abc")
        r = run_cmd(bin_path, ["-q", "-t", "1", "-c", f"{base}/excess_chunked_206"], cwd=d_r2)
        check(r.returncode == 7 and ex_f.read_bytes() == b"abc", f"R2-6: excess chunked 206 rejected & original file uncorrupted (rc={r.returncode}, data={ex_f.read_bytes()!r})")

        # R2-7: GNU Wget 1.25.0 exit-code precedence: Net (4) beats Auth (6) in EITHER order!
        r_a_n = run_cmd(bin_path, ["-qO-", "-t", "1", f"{base}/auth", f"http://127.0.0.1:{closed_port}/x"], cwd=td)
        r_n_a = run_cmd(bin_path, ["-qO-", "-t", "1", f"http://127.0.0.1:{closed_port}/x", f"{base}/auth"], cwd=td)
        check(r_a_n.returncode == 4 and r_n_a.returncode == 4, f"R2-7: Net (4) beats Auth (6) in either order (got {r_a_n.returncode}, {r_n_a.returncode})")

        # R2-10: Exactly 512 headers accepted (exit 0); 513 headers rejected (exit 7)!
        r_512 = run_cmd(bin_path, ["-qO-", "-t", "1", f"{base}/hdr512_ok"], cwd=td)
        r_513 = run_cmd(bin_path, ["-qO-", "-t", "1", f"{base}/hdr513_fail"], cwd=td)
        check(r_512.returncode == 0 and r_512.stdout == b"ok", f"R2-10a: exactly 512 headers accepted (rc={r_512.returncode})")
        check(r_513.returncode == 7, f"R2-10b: 513 headers rejected -> exit 7 (rc={r_513.returncode})")

        # --- 16d. Round-3 Regression Matrix (All 3 Round-3 P1 Retry Fixes) ---
        d_r3 = td / "round3_reg"
        d_r3.mkdir()

        # R3-1a & R3-1b: `-c` and `-c -O file` preserve base_offset/is_c_resume across header-only 206 disconnect
        srv.retry_counts["c_hdr206_drop"] = 0
        f_ch = d_r3 / "c_hdr206_drop"
        f_ch.write_bytes(b"abc")
        r = run_cmd(bin_path, ["-q", "-t", "2", "-c", f"{base}/c_hdr206_drop"], cwd=d_r3)
        check(r.returncode == 0 and f_ch.read_bytes() == b"abcdef", f"R3-1a: -c preserves resume across header-only 206 drop (rc={r.returncode}, data={f_ch.read_bytes()!r})")

        srv.retry_counts["c_hdr206_drop"] = 0
        f_cho = d_r3 / "c_hdr206_out"
        f_cho.write_bytes(b"abc")
        r = run_cmd(bin_path, ["-q", "-t", "2", "-c", "-O", str(f_cho), f"{base}/c_hdr206_drop"], cwd=d_r3)
        check(r.returncode == 0 and f_cho.read_bytes() == b"abcdef", f"R3-1b: -c -O file preserves resume across header-only 206 drop (rc={r.returncode}, data={f_cho.read_bytes()!r})")

        # R3-2a & R3-2b: `--content-on-error` does NOT overwrite partial 200 bytes on retryable 503 (default & -O file)
        srv.retry_counts["partial_503_206"] = 0
        r = run_cmd(bin_path, ["-q", "-t", "3", "--content-on-error", f"{base}/partial_503_206"], cwd=d_r3)
        check(r.returncode == 0 and (d_r3 / "partial_503_206").read_bytes() == b"abcdef", f"R3-2a: default --content-on-error preserves partial 200 across retryable 503 (data={(d_r3 / 'partial_503_206').read_bytes()!r})")

        srv.retry_counts["partial_503_206"] = 0
        f_po = d_r3 / "partial_503_out"
        r = run_cmd(bin_path, ["-q", "-t", "3", "--content-on-error", "-O", str(f_po), f"{base}/partial_503_206"], cwd=d_r3)
        check(r.returncode == 0 and f_po.read_bytes() == b"abcdef", f"R3-2b: -O file --content-on-error preserves partial 200 across retryable 503 (data={f_po.read_bytes()!r})")

        # R3-3a & R3-3b: `--content-on-error -O -` does NOT emit retryable 503 body to stdout, DOES emit on final failure
        srv.retry_counts["coe_503_retry"] = 0
        r = run_cmd(bin_path, ["-q", "-t", "2", "--content-on-error", "-O", "-", f"{base}/coe_503_retry"], cwd=d_r3)
        check(r.returncode == 0 and r.stdout == b"abcdefghij", f"R3-3a: --content-on-error -O - suppresses retryable 503 body (rc={r.returncode}, out={r.stdout!r})")

        r = run_cmd(bin_path, ["-q", "-t", "2", "--content-on-error", "-O", "-", f"{base}/always_503"], cwd=d_r3)
        check(r.returncode == 8 and r.stdout == b"ERR!", f"R3-3b: --content-on-error -O - emits final exhausted 503 body (rc={r.returncode}, out={r.stdout!r})")

        # --- 16e. Round-4 Regression Matrix (Terminal 4xx with Truncated Body Must Not Retry) ---
        srv.retry_counts["trunc_404_then_200"] = 0
        f_t404 = d_r3 / "trunc_404.out"
        r = run_cmd(bin_path, ["-q", "-t", "2", "--content-on-error", "-O", str(f_t404), f"{base}/trunc_404_then_200"], cwd=d_r3)
        check(
            r.returncode == 8 and srv.retry_counts["trunc_404_then_200"] == 1 and f_t404.read_bytes() == b"oops",
            f"R4-1a: truncated 404 stops with exit 8 without retry (rc={r.returncode}, tries={srv.retry_counts['trunc_404_then_200']}, data={f_t404.read_bytes()!r})",
        )

        srv.retry_counts["partial_200_trunc_404_206"] = 0
        f_p404 = d_r3 / "partial_404.out"
        r = run_cmd(bin_path, ["-q", "-t", "3", "--content-on-error", "-O", str(f_p404), f"{base}/partial_200_trunc_404_206"], cwd=d_r3)
        check(
            r.returncode == 8 and srv.retry_counts["partial_200_trunc_404_206"] == 2 and f_p404.read_bytes() == b"abcs",
            f"R4-1b / R5-2a: -O file partial 200 -> truncated 404 skips 3B & appends 's' -> 'abcs', stops with exit 8 (rc={r.returncode}, tries={srv.retry_counts['partial_200_trunc_404_206']}, data={f_p404.read_bytes()!r})",
        )

        # --- 16f. Round-5 Regression Matrix (All 3 Round-5 --content-on-error Fixes) ---
        # R5-1: `--content-on-error -O -` partial 200 -> truncated 404 -> 206 stops on 404 with exit 8 & stdout b"abcs"
        srv.retry_counts["partial_200_trunc_404_206"] = 0
        r = run_cmd(bin_path, ["-q", "-t", "3", "--content-on-error", "-O", "-", f"{base}/partial_200_trunc_404_206"], cwd=d_r3)
        check(
            r.returncode == 8 and srv.retry_counts["partial_200_trunc_404_206"] == 2 and r.stdout == b"abcs",
            f"R5-1: -O - partial 200 -> truncated 404 stops on 404 with exit 8 & 'abcs' (rc={r.returncode}, tries={srv.retry_counts['partial_200_trunc_404_206']}, out={r.stdout!r})",
        )

        # R5-2b: default output partial 200 -> truncated 404 produces identical b"abcs" & stops with exit 8
        srv.retry_counts["partial_200_trunc_404_206"] = 0
        r = run_cmd(bin_path, ["-q", "-t", "3", "--content-on-error", f"{base}/partial_200_trunc_404_206"], cwd=d_r3)
        f_def404 = d_r3 / "partial_200_trunc_404_206"
        check(
            r.returncode == 8 and srv.retry_counts["partial_200_trunc_404_206"] == 2 and f_def404.read_bytes() == b"abcs",
            f"R5-2b: default file partial 200 -> truncated 404 skips 3B -> 'abcs', stops with exit 8 (rc={r.returncode}, data={f_def404.read_bytes()!r})",
        )

        # R5-3: `--content-on-error` discards 401 Unauthorized response body while returning exit 6 (GNU Wget 1.25.0)
        r = run_cmd(bin_path, ["-q", "-t", "1", "--content-on-error", "-O", "-", f"{base}/auth"], cwd=d_r3)
        check(r.returncode == 6 and r.stdout == b"", f"R5-3: --content-on-error discards 401 body & returns exit 6 (rc={r.returncode}, out={r.stdout!r})")

        # --- 16g. Round-6 Regression Matrix (All 3 Round-6 P2/P3 Fixes) ---
        # R6-1: `-c --content-on-error` honors existing `-c` resume offset (`res_base`) in both default & `-O file`
        f_c404_def = d_r3 / "err404_oops"
        f_c404_def.write_bytes(b"abc")
        r = run_cmd(bin_path, ["-q", "-t", "1", "-c", "--content-on-error", f"{base}/err404_oops"], cwd=d_r3)
        check(r.returncode == 8 and f_c404_def.read_bytes() == b"abcs", f"R6-1a: -c --content-on-error default skips 3B -> 'abcs' (rc={r.returncode}, data={f_c404_def.read_bytes()!r})")

        f_c404_o = d_r3 / "c404_out.bin"
        f_c404_o.write_bytes(b"abc")
        r = run_cmd(bin_path, ["-q", "-t", "1", "-c", "--content-on-error", "-O", str(f_c404_o), f"{base}/err404_oops"], cwd=d_r3)
        check(r.returncode == 8 and f_c404_o.read_bytes() == b"abcs", f"R6-1b: -c --content-on-error -O file skips 3B -> 'abcs' (rc={r.returncode}, data={f_c404_o.read_bytes()!r})")

        # R6-2: HTTP 407 saves `--content-on-error` body and returns exit 8 (GNU Wget 1.25.0)
        r = run_cmd(bin_path, ["-q", "-t", "1", "--content-on-error", "-O", "-", f"{base}/err407"], cwd=d_r3)
        check(r.returncode == 8 and r.stdout == b"proxy-err", f"R6-2: 407 saves --content-on-error body & returns exit 8 (rc={r.returncode}, out={r.stdout!r})")

        # R6-3: HTTP 401 with `-O file` (without `-c`/`-nc`) creates/truncates `file` to 0 bytes while returning exit 6
        f_401_new = d_r3 / "auth401_new.bin"
        r = run_cmd(bin_path, ["-q", "-t", "1", "-O", str(f_401_new), f"{base}/auth"], cwd=d_r3)
        check(r.returncode == 6 and f_401_new.exists() and f_401_new.read_bytes() == b"", f"R6-3a: 401 -O new_file creates 0-byte file & exits 6 (rc={r.returncode})")

        f_401_old = d_r3 / "auth401_old.bin"
        f_401_old.write_bytes(b"STALE_DATA")
        r = run_cmd(bin_path, ["-q", "-t", "1", "-O", str(f_401_old), f"{base}/auth"], cwd=d_r3)
        check(r.returncode == 6 and f_401_old.read_bytes() == b"", f"R6-3b: 401 -O existing_file truncates to 0 bytes & exits 6 (rc={r.returncode}, data={f_401_old.read_bytes()!r})")

        # --- 16h. Round-7 Regression Matrix (2 P3 GNU Wget 1.25.0 Parity Fixes) ---
        # R7-1: Without --content-on-error, `-O file` creates/truncates to 0 bytes on 404 & 407 too
        f_404_trunc = d_r3 / "err404_trunc.bin"
        f_404_trunc.write_bytes(b"STALE_404")
        r = run_cmd(bin_path, ["-q", "-t", "1", "-O", str(f_404_trunc), f"{base}/err404"], cwd=d_r3)
        check(r.returncode == 8 and f_404_trunc.read_bytes() == b"", f"R7-1a: 404 -O file truncates to 0 bytes & exits 8 (rc={r.returncode}, data={f_404_trunc.read_bytes()!r})")

        f_407_new = d_r3 / "err407_new.bin"
        r = run_cmd(bin_path, ["-q", "-t", "1", "-O", str(f_407_new), f"{base}/err407"], cwd=d_r3)
        check(r.returncode == 8 and f_407_new.exists() and f_407_new.read_bytes() == b"", f"R7-1b: 407 -O new_file creates 0-byte file & exits 8 (rc={r.returncode})")

        # R7-2 / R8-1: `--spider` HTTP 500 behavior:
        #   -t 1 (HEAD 500, no retries) -> exit 4
        #   -t 2 (HEAD 500 -> GET 500) -> exit 8
        #   -t 2 (HEAD 500 -> GET 200) -> exit 0 (without writing any file)
        r = run_cmd(bin_path, ["-q", "--spider", "-t", "1", f"{base}/err500"], cwd=d_r3)
        check(r.returncode == 4, f"R8-1a: --spider -t 1 on HTTP 500 exits 4 (got {r.returncode})")

        r = run_cmd(bin_path, ["-q", "--spider", "-t", "2", f"{base}/err500"], cwd=d_r3)
        check(r.returncode == 8, f"R8-1b: --spider -t 2 on persistent HTTP 500 (HEAD->GET 500) exits 8 (got {r.returncode})")

        r = run_cmd(bin_path, ["-q", "--spider", "-t", "2", f"{base}/spider_head500_get200"], cwd=d_r3)
        check(
            r.returncode == 0 and not (d_r3 / "spider_head500_get200").exists(),
            f"R8-1c: --spider -t 2 HEAD 500 -> GET 200 exits 0 without saving file (rc={r.returncode})",
        )

        # R9-1: `--spider -t 3`: HEAD 500 -> GET 500 -> (would be GET 200) stops at GET 500 with exit 8
        srv.retry_counts["spider_h500_g500_g200_log"] = []
        r = run_cmd(bin_path, ["-q", "--spider", "-t", "3", f"{base}/spider_h500_g500_g200"], cwd=d_r3)
        r9_1_log = list(srv.retry_counts.get("spider_h500_g500_g200_log", []))
        check(
            r.returncode == 8 and r9_1_log == ["HEAD", "GET"],
            f"R9-1: --spider -t 3 stops after HEAD 500 -> GET 500 with exit 8 (rc={r.returncode}, log={r9_1_log})",
        )

        # R9-2: Redirected `--spider -t 2` HEAD 500 falls back to GET on the redirect destination (not original URL)
        srv.retry_counts["spider_redir_log"] = []
        r = run_cmd(bin_path, ["-q", "--spider", "-t", "2", f"{base}/spider_redir_500"], cwd=d_r3)
        r9_2_log = list(srv.retry_counts.get("spider_redir_log", []))
        check(
            r.returncode == 0
            and r9_2_log == ["HEAD /spider_redir_500", "HEAD /spider_redir_target", "GET /spider_redir_target"]
            and not (d_r3 / "spider_redir_500").exists()
            and not (d_r3 / "spider_redir_target").exists(),
            f"R9-2: redirected --spider -t 2 GETs redirect target (rc={r.returncode}, log={r9_2_log})",
        )

        # R9-3: `--spider --method=GET -t 1` still sends HEAD and exits 4 on HTTP 500
        srv.retry_counts["spider_method_log"] = []
        r = run_cmd(bin_path, ["-q", "--spider", "--method=GET", "-t", "1", f"{base}/spider_method_check"], cwd=d_r3)
        r9_3_log = list(srv.retry_counts.get("spider_method_log", []))
        check(
            r.returncode == 4 and r9_3_log == ["HEAD"],
            f"R9-3: --spider --method=GET -t 1 sends HEAD and exits 4 on 500 (rc={r.returncode}, log={r9_3_log})",
        )

        # R10-1a: `--spider -t 2` HEAD 500 -> disconnected GET consumes try 2 and stops with exit 4 (2 reqs total)
        srv.retry_counts["spider_h500_gdrop_log"] = []
        r = run_cmd(bin_path, ["-q", "--spider", "-t", "2", f"{base}/spider_h500_gdrop_g200"], cwd=d_r3)
        r10_1a_log = list(srv.retry_counts.get("spider_h500_gdrop_log", []))
        check(
            r.returncode == 4 and r10_1a_log == ["HEAD", "GET"],
            f"R10-1a: --spider -t 2 HEAD 500 -> GET disconnect stops with exit 4 (rc={r.returncode}, log={r10_1a_log})",
        )

        # R10-1b: `--spider -t 3` HEAD 500 -> disconnected GET -> retry #3 stays GET and succeeds (exit 0)
        srv.retry_counts["spider_h500_gdrop_log"] = []
        r = run_cmd(bin_path, ["-q", "--spider", "-t", "3", f"{base}/spider_h500_gdrop_g200"], cwd=d_r3)
        r10_1b_log = list(srv.retry_counts.get("spider_h500_gdrop_log", []))
        check(
            r.returncode == 0 and r10_1b_log == ["HEAD", "GET", "GET"],
            f"R10-1b: --spider -t 3 HEAD 500 -> GET disconnect -> GET 200 exits 0 (rc={r.returncode}, log={r10_1b_log})",
        )

        # R10-2: `--spider --method=HEAD -t 2` does NOT fall back to GET on 500; retries HEAD and exits 0
        srv.retry_counts["spider_exp_head_log"] = []
        r = run_cmd(bin_path, ["-q", "--spider", "--method=HEAD", "-t", "2", f"{base}/spider_explicit_head_only"], cwd=d_r3)
        r10_2_log = list(srv.retry_counts.get("spider_exp_head_log", []))
        check(
            r.returncode == 0 and r10_2_log == ["HEAD", "HEAD"],
            f"R10-2: --spider --method=HEAD -t 2 retries HEAD without GET fallback (rc={r.returncode}, log={r10_2_log})",
        )

        # R10-3: `--spider` fallback GET receiving 3xx redirect resets back to HEAD for redirect target
        srv.retry_counts["spider_get_redir_log"] = []
        r = run_cmd(bin_path, ["-q", "--spider", "-t", "2", f"{base}/spider_get_redir_src"], cwd=d_r3)
        r10_3_log = list(srv.retry_counts.get("spider_get_redir_log", []))
        check(
            r.returncode == 0
            and r10_3_log == ["HEAD /spider_get_redir_src", "GET /spider_get_redir_src", "HEAD /spider_get_redir_dst"],
            f"R10-3: --spider fallback GET redirect resets to HEAD (rc={r.returncode}, log={r10_3_log})",
        )

        # R10-4: `--spider` HTTP 501 triggers HEAD -> GET fallback (-t 1 exits 4; -t 2 exits 0)
        srv.retry_counts["spider_501_log"] = []
        r1 = run_cmd(bin_path, ["-q", "--spider", "-t", "1", f"{base}/spider_501_fallback"], cwd=d_r3)
        log1 = list(srv.retry_counts.get("spider_501_log", []))
        srv.retry_counts["spider_501_log"] = []
        r2 = run_cmd(bin_path, ["-q", "--spider", "-t", "2", f"{base}/spider_501_fallback"], cwd=d_r3)
        log2 = list(srv.retry_counts.get("spider_501_log", []))
        check(
            r1.returncode == 4 and log1 == ["HEAD"] and r2.returncode == 0 and log2 == ["HEAD", "GET"],
            f"R10-4: --spider 501 fallback (-t1 rc={r1.returncode} {log1}; -t2 rc={r2.returncode} {log2})",
        )

        # R11-1a: `--spider --method=HEAD -t 1` on 500 exits 4
        r = run_cmd(bin_path, ["-q", "--spider", "--method=HEAD", "-t", "1", f"{base}/err500"], cwd=d_r3)
        check(r.returncode == 4, f"R11-1a: --spider --method=HEAD -t 1 on 500 exits 4 (got {r.returncode})")

        # R11-1b: `--spider --method=HEAD -t 3` on 500 -> 500 -> (200) stops after 2nd HEAD 500 with exit 8
        srv.retry_counts["spider_head500_500_200_log"] = []
        r = run_cmd(bin_path, ["-q", "--spider", "--method=HEAD", "-t", "3", f"{base}/spider_head500_500_200"], cwd=d_r3)
        r11_1b_log = list(srv.retry_counts.get("spider_head500_500_200_log", []))
        check(
            r.returncode == 8 and r11_1b_log == ["HEAD", "HEAD"],
            f"R11-1b: --spider --method=HEAD -t 3 stops after 2nd HEAD 500 with exit 8 (rc={r.returncode}, log={r11_1b_log})",
        )

        # R11-1c: Redirected `--spider --method=HEAD -t 2` retries HEAD directly on redirect target
        srv.retry_counts["spider_mhead_redir_log"] = []
        r = run_cmd(bin_path, ["-q", "--spider", "--method=HEAD", "-t", "2", f"{base}/spider_mhead_redir"], cwd=d_r3)
        r11_1c_log = list(srv.retry_counts.get("spider_mhead_redir_log", []))
        check(
            r.returncode == 0
            and r11_1c_log == ["HEAD /spider_mhead_redir", "HEAD /spider_mhead_target", "HEAD /spider_mhead_target"],
            f"R11-1c: redirected --spider --method=HEAD -t 2 retries on target (rc={r.returncode}, log={r11_1c_log})",
        )

        # R11-2: Redirect resets try budget for new destination URL (`-t 2`: HEAD 500 -> GET 302 -> HEAD 500 -> GET 200 -> 0)
        srv.retry_counts["spider_r11_chain_log"] = []
        r = run_cmd(bin_path, ["-q", "--spider", "-t", "2", f"{base}/spider_r11_chain_a"], cwd=d_r3)
        r11_2_log = list(srv.retry_counts.get("spider_r11_chain_log", []))
        check(
            r.returncode == 0
            and r11_2_log == [
                "HEAD /spider_r11_chain_a",
                "GET /spider_r11_chain_a",
                "HEAD /spider_r11_chain_b",
                "GET /spider_r11_chain_b",
            ],
            f"R11-2: redirect resets tries_rem for destination URL (rc={r.returncode}, log={r11_2_log})",
        )

        # R11-3: Persisted `redirs_used` enforces `--max-redirect=1` across disconnect retry on redirected fallback
        srv.retry_counts["spider_r11_maxr_log"] = []
        r = run_cmd(bin_path, ["-q", "--spider", "--max-redirect=1", "-t", "3", f"{base}/spider_r11_maxr_a"], cwd=d_r3)
        r11_3_log = list(srv.retry_counts.get("spider_r11_maxr_log", []))
        check(
            r.returncode == 8
            and r11_3_log == [
                "HEAD /spider_r11_maxr_a",
                "HEAD /spider_r11_maxr_b",
                "GET /spider_r11_maxr_b",
                "GET /spider_r11_maxr_b",
            ],
            f"R11-3: persisted redirs_used blocks 2nd redirect after retry with exit 8 (rc={r.returncode}, log={r11_3_log})",
        )

        # R12-1: HTTP 303 See Other clears explicit `--method=HEAD` so subsequent HEAD 500 falls back to GET
        srv.retry_counts["spider_303_log"] = []
        r = run_cmd(bin_path, ["-q", "--spider", "--method=HEAD", "-t", "2", f"{base}/spider_303_a"], cwd=d_r3)
        r12_1_log = list(srv.retry_counts.get("spider_303_log", []))
        check(
            r.returncode == 0
            and r12_1_log == ["HEAD /spider_303_a", "HEAD /spider_303_b", "GET /spider_303_b"],
            f"R12-1: 303 clears explicit --method=HEAD allowing GET fallback on 500 (rc={r.returncode}, log={r12_1_log})",
        )

        # --- 17. >= 2,500 Live Malformed HTTP / Chunked / URL / DNS / Date Fuzz Cases ---
        rng = random.Random(0xDE005EED)

        # 17a. 1,000 malformed HTTP / chunked / date / header responses via live TCP batches
        http_fuzz_urls: list[str] = []
        base_malformed_http = [
            b"",
            b"NOT_HTTP\r\n\r\n",
            b"HTTP/1.1 999 Weird\r\n\r\n",
            b"HTTP/2.0 200 OK\r\n\r\n",
            b"HTTP/1.1 200 OK\r\nBad Header Space: 1\r\n\r\n",
            b"HTTP/1.1 200 OK\r\nNoColonHeader\r\n\r\n",
            b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nContent-Length: 9\r\n\r\n12345",
            b"HTTP/1.1 200 OK\r\nContent-Length: -5\r\n\r\n",
            b"HTTP/1.1 200 OK\r\nContent-Length: 9999999999999999999999999\r\n\r\n",
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Length: 5\r\n\r\n0\r\n\r\n",
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: bogus\r\n\r\n",
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nZZ\r\nhello\r\n",
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhelloXX0\r\n\r\n",
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nFFFFFFFFFFFFFFFF\r\nabc\r\n",
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhi",
            b"HTTP/1.1 200 OK\r\nX-Nul: a\x00b\r\n\r\n",
            b"HTTP/1.1 200 OK\r\nX-BareCR: a\rb\r\n\r\n",
            b"HTTP/1.1 302 Found\r\nLocation: http://bad\r\n\x00host\r\n\r\n",
            b"HTTP/1.1 302 Found\r\n\r\n",
            b"HTTP/1.1 200 OK\r\nLast-Modified: NotADateAtAll!!!\r\nContent-Length: 0\r\n\r\n",
            b"HTTP/1.1 200 OK\r\nLast-Modified: Wed, 29 Feb 2023 99:99:99 GMT\r\nContent-Length: 0\r\n\r\n",
            b"HTTP/1.1 200 OK\r\nContent-Disposition: attachment; filename=\"../../..\"\r\nContent-Length: 0\r\n\r\n",
            b"HTTP/1.1 206 Partial Content\r\nContent-Range: bytes 999-1000/2000\r\nContent-Length: 2\r\n\r\nab",
        ]
        for idx in range(1000):
            fid = f"h{idx}"
            if idx < len(base_malformed_http):
                payload = base_malformed_http[idx]
            elif idx % 4 == 0:
                # Random mutated chunked body
                sz = rng.choice([b"0", b"5", b"FFFFFFFFFFFFFFFFFF", b"-1", b";ext", b"a;b=c", b"1\n"])
                tail = bytes(rng.getrandbits(8) for _ in range(rng.randint(0, 48)))
                payload = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n" + sz + b"\r\n" + tail
            elif idx % 4 == 1:
                # Random mutated HTTP status/headers
                noise = bytes(rng.getrandbits(8) for _ in range(rng.randint(1, 96)))
                payload = b"HTTP/1." + rng.choice([b"0", b"1", b"9", b"x"]) + b" " + noise + b"\r\n\r\n"
            elif idx % 4 == 2:
                # Random malformed Last-Modified / Content-Disposition / Content-Range dates & headers
                dmut = bytes(rng.randint(32, 126) for _ in range(rng.randint(1, 50)))
                payload = (
                    b"HTTP/1.1 200 OK\r\n"
                    b"Last-Modified: " + dmut + b"\r\n"
                    b"Content-Disposition: attachment; filename=" + dmut + b"\r\n"
                    b"Content-Range: " + dmut + b"\r\n"
                    b"Content-Length: 0\r\n\r\n"
                )
            else:
                payload = bytes(rng.getrandbits(8) for _ in range(rng.randint(1, 80)))
            srv.fuzz_payloads[fid] = payload
            http_fuzz_urls.append(f"{base}/fuzz/{fid}")

        # Execute in batches of 100 URLs via -i (fast & exercises live socket+parser!)
        for bi in range(0, len(http_fuzz_urls), 100):
            batch_txt = ("\n".join(http_fuzz_urls[bi : bi + 100]) + "\n").encode("ascii")
            r = run_cmd(bin_path, ["-q", "-t", "1", "--read-timeout=0.3", "--content-disposition", "-O", "/dev/null", "-i", "-"], cwd=td, stdin_bytes=batch_txt, timeout=15.0)
            check(r.returncode >= 0 and r.returncode <= 8, f"HTTP/chunked/date fuzz batch {bi} did not crash (rc={r.returncode})")
        fuzz_count += len(http_fuzz_urls)

        # 17b. 1,000 malformed URL fuzz cases via -i -
        url_fuzz_lines: list[bytes] = []
        bad_url_seeds = [
            b"://", b"http://", b"https://", b"http://:80/", b"http://[::1", b"http://[zz::1]/",
            b"http://host:99999/", b"http://host:0/", b"http://host:abc/", b"http://a b/c",
            b"ftp://127.0.0.1/x", b"file:///etc/passwd", b"javascript:alert(1)", b"http://user:pass@/",
            b"http://127.0.0.1/" + b"../" * 100, b"http://" + b"a" * 300 + b"/",
        ]
        for idx in range(1000):
            if idx < len(bad_url_seeds):
                url_fuzz_lines.append(bad_url_seeds[idx])
            else:
                prefix = rng.choice([b"http://", b"https://", b"//", b"", b"ftp://", b"http://["])
                body = bytes(rng.choice(b"abc0123:/?#[]@.%\\-_\t ") for _ in range(rng.randint(1, 64)))
                url_fuzz_lines.append(prefix + body)
        for bi in range(0, len(url_fuzz_lines), 250):
            batch = b"\n".join(url_fuzz_lines[bi : bi + 250]) + b"\n"
            r = run_cmd(bin_path, ["-q", "-t", "1", "--connect-timeout=0.1", "-O", "/dev/null", "-i", "-"], cwd=td, stdin_bytes=batch, env=dns_env, timeout=15.0)
            check(r.returncode >= 0 and r.returncode <= 8, f"URL fuzz batch {bi} did not crash (rc={r.returncode})")
        fuzz_count += len(url_fuzz_lines)

        # 17c. 600 malformed RFC 1035 DNS packet fuzz cases via live UDP DNS server!
        dns_fuzz_urls: list[str] = []
        for idx in range(600):
            host = f"f{idx}.fuzz.dns"
            if idx == 0:
                raw = b"\xFE\xED\x81\x80\x00\x01\x00\x01\x00\x00\x00\x00\xC0\x0C\x00\x01\x00\x01"  # self-ptr cycle
            elif idx == 1:
                raw = b"\xFE\xED\x81\x80\x00\x01\xFF\xFF\x00\x00\x00\x00\x00\x00\x01\x00\x01"  # huge ANCOUNT truncated
            elif idx == 2:
                raw = b"\xFE\xED\x81\x80\x00\x01\x00\x01\x00\x00\x00\x00\x40\x00"  # reserved label bits 0x40
            else:
                raw = b"\xFE\xED" + bytes(rng.getrandbits(8) for _ in range(rng.randint(2, 96)))
            dns.fuzz_raw[host] = raw
            dns_fuzz_urls.append(f"http://{host}:{srv.port}/hello.txt")

        for bi in range(0, len(dns_fuzz_urls), 100):
            batch_txt = ("\n".join(dns_fuzz_urls[bi : bi + 100]) + "\n").encode("ascii")
            r = run_cmd(bin_path, ["-q", "-4", "-t", "1", "--connect-timeout=0.15", "-O", "/dev/null", "-i", "-"], cwd=td, stdin_bytes=batch_txt, env=dns_env, timeout=15.0)
            check(r.returncode >= 0 and r.returncode <= 8, f"DNS fuzz batch {bi} did not crash (rc={r.returncode})")
        fuzz_count += len(dns_fuzz_urls)

    srv.close()
    srv2.close()
    dns.close()
    if srv6 is not None:
        srv6.close()

    return passed, fuzz_count


def main() -> int:
    for b in (BIN_STRICT, BIN_ORD):
        if not b.is_file():
            print(f"ERROR: missing binary {b}", file=sys.stderr)
            return 1

    with tempfile.TemporaryDirectory(prefix="dewwget_pki_") as pki_str:
        pki = build_ed25519_pki(pathlib.Path(pki_str))
        t0 = time.monotonic()
        p_strict, f_strict = run_suite_for_binary(BIN_STRICT, "strict", pki)
        p_ord, f_ord = run_suite_for_binary(BIN_ORD, "ordinary", pki)
        dt = time.monotonic() - t0

    print(
        f"[test_dewwget] ALL PASS in {dt:.2f}s! "
        f"strict: {p_strict} checks + {f_strict} fuzz cases; "
        f"ordinary: {p_ord} checks + {f_ord} fuzz cases "
        f"(total={p_strict + p_ord} checks, {f_strict + f_ord} fuzz executions, 0 crashes)."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
