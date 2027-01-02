#!/usr/bin/env python3
"""End-to-End Differential (HTTP/1.1 + Real TLS 1.3 HTTPS) & 2,100+ Fuzz Suite for DewCurl.

Compares `build/dewcurl/dewcurl` against `/usr/bin/curl` across HTTP/1.1 and real TLS 1.3
(OpenSSL/Python ssl with Ed25519 X.509 cert + SAN/CN verification), covering all P0/P1/P2/P3
regression tests, then runs 2,100+ malformed HTTP response, chunked-stream, URL, and DNS
wire-packet fuzz cases verifying zero crashes, zero hangs, and zero Dew runtime traps (rc=70).
"""

from __future__ import annotations

import base64
import concurrent.futures
import os
import pathlib
import random
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time

ROOT = pathlib.Path(__file__).resolve().parent.parent
DEWCURL = pathlib.Path(os.environ.get("DEWCURL_BIN", str(ROOT / "build" / "dewcurl" / "dewcurl"))).resolve()
CURL = "/usr/bin/curl"

ALLOWED_FUZZ_RCS = {0, 2, 3, 6, 7, 18, 22, 23, 26, 28, 35, 47, 52, 56, 60, 61, 65}
PASS_COUNT = 0


def run_bin(cmd: list[str], stdin_bytes: bytes | None = None, cwd: str | None = None, timeout: float = 10.0) -> tuple[int, bytes, bytes]:
    p = subprocess.run(
        cmd,
        input=stdin_bytes,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        cwd=cwd,
        timeout=timeout,
    )
    return p.returncode, p.stdout, p.stderr


def assert_diff(
    desc: str,
    args: list[str],
    stdin_bytes: bytes | None = None,
    cwd: str | None = None,
    compare_rc: bool = True,
    compare_stdout: bool = True,
    exact_rc: int | None = None,
    check_stdout_fn=None,
    check_stderr_fn=None,
) -> None:
    global PASS_COUNT
    d_rc, d_out, d_err = run_bin([str(DEWCURL), *args], stdin_bytes=stdin_bytes, cwd=cwd)
    if d_rc == 70 or d_rc < 0:
        raise AssertionError(f"[{desc}] dewcurl crashed/trapped rc={d_rc}; stderr={d_err!r}")
    if exact_rc is not None and d_rc != exact_rc:
        raise AssertionError(f"[{desc}] dewcurl rc={d_rc}, expected {exact_rc}; stderr={d_err!r}")
    if check_stdout_fn is not None:
        check_stdout_fn(d_out)
    if check_stderr_fn is not None:
        check_stderr_fn(d_err)
    if compare_rc or compare_stdout:
        c_cmd = [CURL, "-s", *args] if ("-v" not in args and "-s" not in args and "-sS" not in args) else [CURL, *args]
        c_rc, c_out, c_err = run_bin(c_cmd, stdin_bytes=stdin_bytes, cwd=cwd)
        if compare_rc and d_rc != c_rc:
            raise AssertionError(
                f"[{desc}] rc mismatch: dewcurl={d_rc} vs curl={c_rc}\n"
                f"  args={args}\n  dewcurl stderr={d_err!r}\n  curl stderr={c_err!r}"
            )
        if compare_stdout and d_out != c_out:
            raise AssertionError(
                f"[{desc}] stdout mismatch (dew={len(d_out)}B vs curl={len(c_out)}B)\n"
                f"  args={args}\n  dew[:300]={d_out[:300]!r}\n  curl[:300]={c_out[:300]!r}"
            )
    PASS_COUNT += 1


# ============================================================================
# Raw Socket HTTP/1.1 & TLS 1.3 Test Server
# ============================================================================

LARGE_4M = bytes(((i * 131 + 17) & 0xFF) for i in range(4 * 1024 * 1024))


def decode_chunked_bytes(raw: bytes) -> tuple[bool, bytes]:
    pos = 0
    out = bytearray()
    while True:
        nl = raw.find(b"\r\n", pos)
        if nl < 0:
            return False, bytes(out)
        sz_s = raw[pos:nl].split(b";", 1)[0].strip()
        try:
            sz = int(sz_s, 16)
        except ValueError:
            return False, bytes(out)
        pos = nl + 2
        if sz == 0:
            if raw[pos:pos + 2] == b"\r\n":
                return True, bytes(out)
            return False, bytes(out)
        if pos + sz + 2 > len(raw) or raw[pos + sz:pos + sz + 2] != b"\r\n":
            return False, bytes(out)
        out.extend(raw[pos:pos + sz])
        pos += sz + 2


def recv_http_request(conn: socket.socket) -> tuple[str, str, dict[str, str], bytes, bytes]:
    conn.settimeout(5.0)
    data = b""
    while b"\r\n\r\n" not in data and len(data) < 262144:
        chunk = conn.recv(65536)
        if not chunk:
            break
        data += chunk
    if b"\r\n\r\n" not in data:
        return "", "", {}, b"", b""
    head, rest = data.split(b"\r\n\r\n", 1)
    lines = head.decode("latin-1").split("\r\n")
    parts = lines[0].split(" ")
    method = parts[0] if len(parts) >= 1 else ""
    path = parts[1] if len(parts) >= 2 else "/"
    hdrs: dict[str, str] = {}
    for ln in lines[1:]:
        if ":" in ln:
            k, v = ln.split(":", 1)
            hdrs[k.strip().lower()] = v.strip()

    # Early-413 & early-redirect endpoints reply immediately after headers without waiting for upload body/EOF!
    if path == "/early-413" or path in ("/early-redir-301", "/early-redir-302", "/early-redir-307", "/early-64x-103-307"):
        return method, path, hdrs, rest, rest

    # R3 P1 #1 & R4 P2 #3: Send interim 1xx headers BEFORE reading chunked upload body!
    if path == "/upload-100-continue":
        conn.sendall(b"HTTP/1.1 100 Continue\r\n\r\n")
    elif path == "/upload-103-early-hints":
        conn.sendall(b"HTTP/1.1 103 Early Hints\r\nLink: </app.css>; rel=preload\r\n\r\n")
        conn.sendall(b"HTTP/1.1 100 Continue\r\n\r\n")
    elif path == "/upload-16x-1xx":
        for idx in range(15):
            conn.sendall(f"HTTP/1.1 103 Early Hints\r\nLink: </r{idx}.css>; rel=preload\r\n\r\n".encode())
        conn.sendall(b"HTTP/1.1 100 Continue\r\n\r\n")

    if "chunked" in hdrs.get("transfer-encoding", "").lower():
        raw_body = rest
        while not raw_body.endswith(b"0\r\n\r\n") and len(raw_body) < 8 * 1024 * 1024:
            try:
                chunk = conn.recv(65536)
            except socket.timeout:
                break
            if not chunk:
                break
            raw_body += chunk
        ok, decoded = decode_chunked_bytes(raw_body)
        return method, path, hdrs, decoded if ok else b"BAD_CHUNKED", raw_body

    cl = int(hdrs.get("content-length", "0"))
    body = rest
    while len(body) < cl:
        chunk = conn.recv(min(65536, cl - len(body)))
        if not chunk:
            break
        body += chunk
    return method, path, hdrs, body[:cl], body[:cl]


class RawTestServer:
    def __init__(
        self,
        ssl_ctx: ssl.SSLContext | None = None,
        ipv6: bool = False,
        other_port_ref: list[int] | None = None,
        handshake_delay: float = 0.0,
    ):
        self.ssl_ctx = ssl_ctx
        self.ipv6 = ipv6
        self.other_port_ref = other_port_ref or [0]
        self.handshake_delay = handshake_delay
        self.seen_paths: list[str] = []
        fam = socket.AF_INET6 if ipv6 else socket.AF_INET
        self.sock = socket.socket(fam, socket.SOCK_STREAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        if ipv6:
            self.sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
        self.sock.bind(("::1" if ipv6 else "127.0.0.1", 0))
        self.port = self.sock.getsockname()[1]
        self.sock.listen(64)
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
            threading.Thread(target=self._handle_conn, args=(conn,), daemon=True).start()

    def _handle_conn(self, raw_conn: socket.socket) -> None:
        conn: socket.socket = raw_conn
        skip_tls_shutdown = False
        try:
            if self.handshake_delay > 0.0:
                time.sleep(self.handshake_delay)
            if self.ssl_ctx is not None:
                conn = self.ssl_ctx.wrap_socket(raw_conn, server_side=True)
            method, path, hdrs, body, raw_body = recv_http_request(conn)
            if not method:
                return
            self.seen_paths.append(path)
            skip_tls_shutdown = self._dispatch(conn, raw_conn, method, path, hdrs, body, raw_body)
        except Exception:
            pass
        finally:
            try:
                if self.ssl_ctx is not None and not skip_tls_shutdown and isinstance(conn, ssl.SSLSocket):
                    try:
                        conn.unwrap()
                    except Exception:
                        pass
                conn.close()
            except Exception:
                pass

    def _send(self, conn: socket.socket, payload: bytes) -> None:
        conn.sendall(payload)

    def _dispatch(
        self,
        conn: socket.socket,
        raw_conn: socket.socket,
        method: str,
        path: str,
        hdrs: dict[str, str],
        body: bytes,
        raw_body: bytes,
    ) -> bool:
        if path == "/" or path.startswith("/?"):
            if method == "PUT":
                info = f"METHOD={method}\nPATH={path}\nBODY_LEN={len(body)}\nBODY={body.decode('latin-1')}\n".encode("latin-1")
                self._send(conn, f"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {len(info)}\r\nConnection: close\r\n\r\n".encode() + info)
                return False
            out = b"ROOT_INDEX_OK\n"
            resp = (
                f"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {len(out)}\r\nConnection: close\r\n\r\n"
            ).encode()
            self._send(conn, resp if method == "HEAD" else resp + out)
            return False

        if path in ("/upload-100-continue", "/upload-103-early-hints", "/upload-16x-1xx"):
            info = f"METHOD={method}\nPATH={path}\nBODY={body.decode('latin-1')}\n".encode("latin-1")
            resp = (
                f"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {len(info)}\r\nConnection: close\r\n\r\n"
            ).encode()
            self._send(conn, resp + info)
            return False

        if path in ("/early-redir-301", "/early-redir-302", "/early-redir-307"):
            code = int(path.rsplit("-", 1)[1])
            self._send(conn, f"HTTP/1.1 {code} Redirect\r\nLocation: /echo-no-ua\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".encode())
            return False

        if path == "/early-64x-103-307":
            blob = b"".join(f"HTTP/1.1 103 Early Hints\r\nLink: </h{i}.css>; rel=preload\r\n\r\n".encode() for i in range(64))
            blob += b"HTTP/1.1 307 Temporary Redirect\r\nLocation: /echo-no-ua\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            self._send(conn, blob)
            return False

        if path == "/get-64x-103":
            blob = b"".join(f"HTTP/1.1 103 Early Hints\r\nLink: </g{i}.css>; rel=preload\r\n\r\n".encode() for i in range(64))
            out = b"AFTER_64X_103_200_OK\n"
            blob += f"HTTP/1.1 200 OK\r\nContent-Length: {len(out)}\r\nConnection: close\r\n\r\n".encode() + out
            self._send(conn, blob)
            return False

        if path == "/103-eof":
            self._send(conn, b"HTTP/1.1 103 Early Hints\r\nLink: </a.css>; rel=preload\r\n\r\n")
            return False

        if path == "/103-timeout":
            self._send(conn, b"HTTP/1.1 103 Early Hints\r\nLink: </b.css>; rel=preload\r\n\r\n")
            time.sleep(1.0)
            return False

        if path == "/partial-8192-eof":
            self._send(conn, b"HTTP/1.1 200 OK\r\nContent-Length: 8193\r\nConnection: close\r\n\r\n" + (b"X" * 8192))
            return False

        if path == "/partial-8192-stall":
            self._send(conn, b"HTTP/1.1 200 OK\r\nContent-Length: 8193\r\nConnection: close\r\n\r\n" + (b"X" * 8192))
            time.sleep(1.0)
            return False

        if path == "/partial-1b-eof":
            self._send(conn, b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nX")
            return False

        if path == "/partial-1b-stall":
            self._send(conn, b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nX")
            time.sleep(1.0)
            return False

        if path == "/partial-chk0-eof":
            self._send(conn, b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n1\r\n")
            return False

        if path == "/partial-chk0-stall":
            self._send(conn, b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n1\r\n")
            time.sleep(1.0)
            return False

        if path == "/one-byte-cl":
            self._send(conn, b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\nConnection: close\r\n\r\nZ")
            return False

        if path == "/one-byte-eof":
            self._send(conn, b"HTTP/1.0 200 OK\r\n\r\nZ")
            return False

        if path == "/partial-4096-eof":
            self._send(conn, b"HTTP/1.1 200 OK\r\nContent-Length: 4097\r\nConnection: close\r\n\r\n" + (b"Y" * 4096))
            return False

        if path == "/partial-5000-eof":
            self._send(conn, b"HTTP/1.1 200 OK\r\nContent-Length: 5001\r\nConnection: close\r\n\r\n" + (b"P" * 5000))
            return False

        if path == "/exact-8192-cl":
            self._send(conn, b"HTTP/1.1 200 OK\r\nContent-Length: 8192\r\nConnection: close\r\n\r\n" + (b"Q" * 8192))
            return False

        # Exact 60-byte headers + 4036-byte body = 4096 bytes total (exact fill of partially occupied 4096B buffer!)
        if path == "/r10-60h-4036b-eof":
            self._send(conn, b"HTTP/1.1 200 OK\r\nContent-Length: 4097\r\nConnection: close\r\n\r\n" + (b"M" * 4036))
            return False

        if path == "/r10-60h-4036b-stall":
            self._send(conn, b"HTTP/1.1 200 OK\r\nContent-Length: 4097\r\nConnection: close\r\n\r\n" + (b"M" * 4036))
            time.sleep(1.0)
            return False

        if path == "/r10-60h-4036b-complete":
            self._send(conn, b"HTTP/1.1 200 OK\r\nContent-Length: 4036\r\nConnection: close\r\n\r\n" + (b"M" * 4036))
            return False

        if path == "/103-then-200-gzip":
            self._send(conn, b"HTTP/1.1 103 Early Hints\r\nLink: </g.css>; rel=preload\r\n\r\nHTTP/1.1 200 OK\r\nTransfer-Encoding: gzip\r\nContent-Length: 1\r\nConnection: close\r\n\r\nx")
            return False

        if path == "/103-then-302-gzip":
            self._send(conn, b"HTTP/1.1 103 Early Hints\r\nLink: </g.css>; rel=preload\r\n\r\nHTTP/1.1 302 Found\r\nLocation: /hello\r\nTransfer-Encoding: gzip\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            return False

        if path == "/redir-abs-empty-path":
            self._send(conn, f"HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:{self.port}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".encode())
            return False

        if path.startswith("/redir-refused?port="):
            rport = int(path.split("=", 1)[1])
            self._send(conn, f"HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:{rport}/unreachable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".encode())
            return False

        if path == "/early-413":
            out = b"TOO_LARGE"
            resp = (
                f"HTTP/1.1 413 Payload Too Large\r\nContent-Length: {len(out)}\r\nConnection: close\r\n\r\n"
            ).encode()
            self._send(conn, resp + out)
            # Half-close / brief drain so Linux TCP doesn't emit RST over our own 413 response
            try:
                conn.settimeout(0.05)
                while conn.recv(4096):
                    pass
            except Exception:
                pass
            return False

        if path == "/hello":
            out = b"Hello from DewCurl test server!\n"
            resp = (
                f"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {len(out)}\r\nConnection: close\r\n\r\n"
            ).encode()
            self._send(conn, resp if method == "HEAD" else resp + out)
            return False

        if path == "/tls-no-close-notify":
            # Send connection-delimited HTTP body over TLS and close TCP WITHOUT TLS close_notify!
            self._send(conn, b"HTTP/1.1 200 OK\r\n\r\nabc")
            return True

        if path == "/tls-with-close-notify":
            self._send(conn, b"HTTP/1.1 200 OK\r\n\r\nabc")
            return False

        if path == "/echo":
            info = (
                f"METHOD={method}\n"
                f"PATH={path}\n"
                f"CT={hdrs.get('content-type', '')}\n"
                f"XFOO={hdrs.get('x-foo', '')}\n"
                f"XBAR={hdrs.get('x-bar', '')}\n"
                f"XEMPTY={'YES' if 'x-empty' in hdrs else 'NO'}\n"
                f"ACCEPT={hdrs.get('accept', '')}\n"
                f"REFERER={hdrs.get('referer', '')}\n"
                f"UA={hdrs.get('user-agent', '')}\n"
                f"AUTH={hdrs.get('authorization', '')}\n"
                f"COOKIE={hdrs.get('cookie', '')}\n"
                f"BODY={body.decode('latin-1')}\n"
            ).encode("latin-1")
            resp = (
                f"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {len(info)}\r\nConnection: close\r\n\r\n"
            ).encode()
            self._send(conn, resp + info)
            return False

        if path == "/echo-no-ua" or path.startswith("/dir/"):
            info = (
                f"METHOD={method}\n"
                f"PATH={path}\n"
                f"CT={hdrs.get('content-type', '')}\n"
                f"CL={hdrs.get('content-length', '')}\n"
                f"TE={hdrs.get('transfer-encoding', '')}\n"
                f"XFOO={hdrs.get('x-foo', '')}\n"
                f"XBAR={hdrs.get('x-bar', '')}\n"
                f"XEMPTY={'YES' if 'x-empty' in hdrs else 'NO'}\n"
                f"ACCEPT={hdrs.get('accept', '')}\n"
                f"REFERER={hdrs.get('referer', '')}\n"
                f"AUTH={hdrs.get('authorization', '')}\n"
                f"COOKIE={hdrs.get('cookie', '')}\n"
                f"BODY_LEN={len(body)}\n"
                f"BODY={body.decode('latin-1')}\n"
            ).encode("latin-1")
            if path == "/dir/download.bin?ver=2":
                out = b"REMOTE_NAME_PAYLOAD_12345\n"
                self._send(conn, f"HTTP/1.1 200 OK\r\nContent-Length: {len(out)}\r\nConnection: close\r\n\r\n".encode() + out)
                return False
            if path == "/dir/" and method == "GET":
                out = b"DIR_INDEX_CONTENT\n"
                self._send(conn, f"HTTP/1.1 200 OK\r\nContent-Length: {len(out)}\r\nConnection: close\r\n\r\n".encode() + out)
                return False
            resp = (
                f"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {len(info)}\r\nConnection: close\r\n\r\n"
            ).encode()
            self._send(conn, resp + info)
            return False

        if path == "/chunked-upload":
            has_cl = "content-length" in hdrs
            te = hdrs.get("transfer-encoding", "").lower()
            info = (
                f"METHOD={method}\n"
                f"HAS_CL={'YES' if has_cl else 'NO'}\n"
                f"TE={te}\n"
                f"BODY={body.decode('latin-1')}\n"
            ).encode("latin-1")
            self._send(conn, f"HTTP/1.1 200 OK\r\nContent-Length: {len(info)}\r\nConnection: close\r\n\r\n".encode() + info)
            return False

        if path == "/auth":
            want = "Basic " + base64.b64encode(b"alice:secret").decode("ascii")
            if hdrs.get("authorization") == want:
                out = b"AUTH_OK\n"
                self._send(conn, f"HTTP/1.1 200 OK\r\nContent-Length: {len(out)}\r\nConnection: close\r\n\r\n".encode() + out)
            else:
                out = b"UNAUTHORIZED\n"
                self._send(conn, f"HTTP/1.1 401 Unauthorized\r\nContent-Length: {len(out)}\r\nConnection: close\r\n\r\n".encode() + out)
            return False

        if path == "/redir-same-auth":
            self._send(conn, b"HTTP/1.1 302 Found\r\nLocation: /auth\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            return False

        if path == "/chunked":
            resp = (
                b"HTTP/1.1 200 OK\r\n"
                b"Content-Type: application/octet-stream\r\n"
                b"Transfer-Encoding: chunked\r\n"
                b"Connection: close\r\n\r\n"
                b"5;ext=alpha\r\nHello\r\n"
                b"2\r\n, \r\n"
                b"8;foo=bar\r\nChunked!\r\n"
                b"0\r\nX-Trailer: done\r\n\r\n"
            )
            self._send(conn, resp)
            return False

        if path == "/chunked-trickle":
            resp = (
                b"HTTP/1.1 200 OK\r\n"
                b"Transfer-Encoding: chunked\r\n"
                b"Connection: close\r\n\r\n"
                b"4;k=v\r\nDEW!\r\n"
                b"6\r\nSTREAM\r\n"
                b"0\r\nX-End: 1\r\n\r\n"
            )
            for b in resp:
                conn.sendall(bytes([b]))
            return False

        if path == "/chunked-4m":
            self._send(conn, b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n")
            off = 0
            while off < len(LARGE_4M):
                sz = min(32768, len(LARGE_4M) - off)
                self._send(conn, f"{sz:x}\r\n".encode() + LARGE_4M[off:off + sz] + b"\r\n")
                off += sz
            self._send(conn, b"0\r\n\r\n")
            return False

        if path == "/cl-4m":
            hdr = f"HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: {len(LARGE_4M)}\r\nConnection: close\r\n\r\n".encode()
            self._send(conn, hdr)
            off = 0
            while off < len(LARGE_4M):
                sz = min(65536, len(LARGE_4M) - off)
                self._send(conn, LARGE_4M[off:off + sz])
                off += sz
            return False

        if path == "/te-gzip":
            self._send(conn, b"HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip\r\nContent-Length: 1\r\nConnection: close\r\n\r\nx")
            return False

        if path == "/te-chunked-gzip":
            self._send(conn, b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked, gzip\r\nConnection: close\r\n\r\n0\r\n\r\n")
            return False

        if path == "/100-continue":
            self._send(conn, b"HTTP/1.1 100 Continue\r\n\r\n")
            out = b"AFTER_100_OK\n"
            self._send(conn, f"HTTP/1.1 200 OK\r\nContent-Length: {len(out)}\r\nConnection: close\r\n\r\n".encode() + out)
            return False

        if path == "/204":
            self._send(conn, b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")
            return False

        if path == "/eof-10":
            self._send(conn, b"HTTP/1.0 200 OK\r\nContent-Type: text/plain\r\n\r\nEOF_FRAMED_BODY_OK\n")
            return False

        if path == "/404":
            out = b"NOT FOUND BODY"
            resp = f"HTTP/1.1 404 Not Found\r\nContent-Length: {len(out)}\r\nConnection: close\r\n\r\n".encode()
            self._send(conn, resp if method == "HEAD" else resp + out)
            return False

        if path == "/500":
            out = b"INTERNAL ERROR BODY"
            self._send(conn, f"HTTP/1.1 500 Internal Server Error\r\nContent-Length: {len(out)}\r\nConnection: close\r\n\r\n".encode() + out)
            return False

        if path == "/redir-301":
            self._send(conn, b"HTTP/1.1 301 Moved Permanently\r\nLocation: /echo-no-ua\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            return False
        if path == "/redir-302":
            self._send(conn, b"HTTP/1.1 302 Found\r\nLocation: /echo-no-ua\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            return False
        if path == "/redir-303":
            self._send(conn, b"HTTP/1.1 303 See Other\r\nLocation: /echo-no-ua\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            return False
        if path == "/redir-307":
            self._send(conn, b"HTTP/1.1 307 Temporary Redirect\r\nLocation: /echo-no-ua\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            return False
        if path == "/redir-308":
            self._send(conn, b"HTTP/1.1 308 Permanent Redirect\r\nLocation: /echo-no-ua\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            return False

        if path == "/redir-dotnorm":
            self._send(conn, b"HTTP/1.1 302 Found\r\nLocation: /dir/../echo-no-ua\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            return False
        if path == "/redir-dblslash":
            self._send(conn, b"HTTP/1.1 302 Found\r\nLocation: dir//a\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            return False
        if path == "/redir-frag":
            # Redirect to fragment-only "#here" -> loops back to /redir-frag (hits max-redirs 1 -> exit 47, NOT exit 3!)
            self._send(conn, b"HTTP/1.1 302 Found\r\nLocation: #here\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            return False

        if path == "/redir-abs-dot":
            self._send(conn, f"HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:{self.port}/dir/../echo-no-ua\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".encode())
            return False
        if path == "/redir-proto-dot":
            self._send(conn, f"HTTP/1.1 302 Found\r\nLocation: //127.0.0.1:{self.port}/dir/../echo-no-ua\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".encode())
            return False
        if path == "/redir-to-dir" or path.startswith("/redir-dir-from-slash/"):
            self._send(conn, b"HTTP/1.1 307 Temporary Redirect\r\nLocation: /dir/\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            return False

        if path == "/a/b/rel1":
            self._send(conn, b"HTTP/1.1 302 Found\r\nLocation: ../c/rel2\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            return False
        if path == "/a/c/rel2":
            self._send(conn, f"HTTP/1.1 302 Found\r\nLocation: //127.0.0.1:{self.port}/a/c/final?done=1\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".encode())
            return False
        if path == "/a/c/final?done=1":
            out = b"REL_CHAIN_OK\n"
            resp = f"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {len(out)}\r\nConnection: close\r\n\r\n".encode()
            self._send(conn, resp if method == "HEAD" else resp + out)
            return False

        if path == "/redir-cross-origin":
            other = self.other_port_ref[0]
            self._send(conn, f"HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:{other}/echo-no-ua\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".encode())
            return False

        if path == "/redir-aba-start":
            other = self.other_port_ref[0]
            self._send(conn, f"HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:{other}/redir-aba-bounce?back={self.port}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".encode())
            return False

        if path.startswith("/redir-aba-bounce?back="):
            # Bounce back to origin A only if B did NOT receive Authorization or Cookie!
            if hdrs.get("authorization") or hdrs.get("cookie"):
                out = b"LEAKED_TO_B\n"
                self._send(conn, f"HTTP/1.1 200 OK\r\nContent-Length: {len(out)}\r\nConnection: close\r\n\r\n".encode() + out)
                return False
            back_port = int(path.split("=", 1)[1])
            self._send(conn, f"HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:{back_port}/echo-no-ua\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".encode())
            return False

        if path == "/loop":
            self._send(conn, b"HTTP/1.1 302 Found\r\nLocation: /loop\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            return False

        if path == "/slow":
            time.sleep(1.5)
            self._send(conn, b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\nSLOW")
            return False

        if path == "/premature-eof":
            self._send(conn, b"HTTP/1.1 200 OK\r\nContent-Length: 1000\r\nConnection: close\r\n\r\n0123456789")
            return False

        self._send(conn, b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
        return False

    def close(self) -> None:
        self.stop_ev.set()
        try:
            self.sock.close()
        except Exception:
            pass
        self.thread.join(timeout=2.0)


# ============================================================================
# Raw Fuzz Server (serves indexed malformed HTTP/chunked payloads by request path)
# ============================================================================

class FuzzRawServer:
    def __init__(self, payloads: list[bytes]):
        self.payloads = payloads
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", 0))
        self.port = self.sock.getsockname()[1]
        self.sock.listen(128)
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

    def _handle(self, conn: socket.socket) -> None:
        try:
            conn.settimeout(2.0)
            req = conn.recv(4096)
            idx = 0
            try:
                first = req.split(b"\r\n", 1)[0].split(b" ")[1]
                idx = int(first.lstrip(b"/"))
            except Exception:
                idx = 0
            payload = self.payloads[idx % len(self.payloads)]
            if payload:
                conn.sendall(payload)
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


def generate_ed25519_cert(
    tdir: pathlib.Path,
    name: str,
    san: str,
    cn: str = "localhost",
    not_before: str | None = None,
    not_after: str | None = None,
    is_ca: bool = False,
) -> tuple[pathlib.Path, pathlib.Path]:
    key_p = tdir / f"{name}.key"
    crt_p = tdir / f"{name}.crt"
    cmd = [
        "openssl", "req", "-x509", "-newkey", "ed25519", "-nodes",
        "-keyout", str(key_p), "-out", str(crt_p),
        "-subj", f"/CN={cn}",
    ]
    if is_ca:
        cmd += ["-addext", "basicConstraints=critical,CA:TRUE"]
    else:
        cmd += ["-addext", f"subjectAltName={san}"]
    if not_before and not_after:
        cmd += ["-not_before", not_before, "-not_after", not_after]
    else:
        cmd += ["-days", "2"]
    subprocess.run(cmd, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    return key_p, crt_p


def generate_ca_signed_leaf(
    tdir: pathlib.Path,
    name: str,
    ca_key: pathlib.Path,
    ca_crt: pathlib.Path,
    san: str,
    cn: str = "localhost",
    is_ca: bool = False,
    not_before: str | None = None,
    not_after: str | None = None,
    custom_ext: str | None = None,
) -> tuple[pathlib.Path, pathlib.Path]:
    key_p = tdir / f"{name}.key"
    csr_p = tdir / f"{name}.csr"
    crt_p = tdir / f"{name}.crt"
    ext_p = tdir / f"{name}.ext"
    if custom_ext is not None:
        ext_p.write_text(custom_ext, encoding="utf-8")
    elif is_ca:
        ext_p.write_text("basicConstraints=critical,CA:TRUE\n", encoding="utf-8")
    else:
        ext_p.write_text(f"subjectAltName={san}\nbasicConstraints=CA:FALSE\n", encoding="utf-8")
    subprocess.run(
        ["openssl", "req", "-new", "-newkey", "ed25519", "-nodes", "-keyout", str(key_p), "-out", str(csr_p), "-subj", f"/CN={cn}"],
        check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )
    cmd = [
        "openssl", "x509", "-req", "-in", str(csr_p),
        "-CA", str(ca_crt), "-CAkey", str(ca_key), "-CAcreateserial",
        "-out", str(crt_p), "-extfile", str(ext_p),
    ]
    if not_before and not_after:
        cmd += ["-not_before", not_before, "-not_after", not_after]
    else:
        cmd += ["-days", "2"]
    subprocess.run(cmd, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    return key_p, crt_p


def _eq(a: bytes, b: bytes) -> None:
    if a != b:
        raise AssertionError(f"Expected {b!r}, got {a!r}")


def _assert(cond: bool, msg: str) -> None:
    if not cond:
        raise AssertionError(msg)


def run_differential_tests(tdir: pathlib.Path) -> int:
    global PASS_COUNT
    other_ref = [0]
    srv1 = RawTestServer(other_port_ref=other_ref)
    srv2 = RawTestServer()
    other_ref[0] = srv2.port

    # Real TLS 1.3 HTTPS servers:
    # 1. Self-signed Ed25519 cert + SAN=IP:127.0.0.1,DNS:localhost
    key_p, crt_p = generate_ed25519_cert(tdir, "srv_ok", "IP:127.0.0.1,DNS:localhost", cn="localhost")
    _, wrong_key_crt = generate_ed25519_cert(tdir, "srv_other_key", "IP:127.0.0.1,DNS:localhost", cn="localhost")
    _, wrong_host_crt = generate_ed25519_cert(tdir, "srv_wrong_host", "DNS:other.example.com", cn="other.example.com")
    # 2. Expired & future Ed25519 certs (Round 2 P1 #1)
    exp_key, exp_crt = generate_ed25519_cert(
        tdir, "srv_expired", "IP:127.0.0.1,DNS:localhost", cn="localhost",
        not_before="20200101000000Z", not_after="20200102000000Z",
    )
    fut_key, fut_crt = generate_ed25519_cert(
        tdir, "srv_future", "IP:127.0.0.1,DNS:localhost", cn="localhost",
        not_before="20990101000000Z", not_after="20990102000000Z",
    )
    # 3. Root CA -> CA-signed Ed25519 leaf cert + multi-cert PEM bundle (Round 2 P2 #5)
    ca_key, ca_crt = generate_ed25519_cert(tdir, "root_ca", "", cn="DewTestRootCA", is_ca=True)
    _, other_ca_crt = generate_ed25519_cert(tdir, "other_ca", "", cn="OtherUntrustedCA", is_ca=True)
    exp_ca_key, exp_ca_crt = generate_ed25519_cert(
        tdir, "exp_ca", "", cn="ExpiredRootCA", is_ca=True,
        not_before="20200101000000Z", not_after="20200102000000Z",
    )
    leaf_key, leaf_crt = generate_ca_signed_leaf(tdir, "ca_leaf", ca_key, ca_crt, "IP:127.0.0.1,DNS:localhost")
    exp_ca_leaf_key, exp_ca_leaf_crt = generate_ca_signed_leaf(tdir, "exp_ca_leaf", exp_ca_key, exp_ca_crt, "IP:127.0.0.1,DNS:localhost")

    # Multi-cert PEM bundle with dash comments + wrong certs BEFORE valid cert/CA
    bundle_self = tdir / "bundle_self.pem"
    bundle_self.write_text(
        "# --- comment with dashes ---\n"
        + wrong_host_crt.read_text() + "\n"
        + wrong_key_crt.read_text() + "\n"
        + crt_p.read_text(),
        encoding="utf-8",
    )
    bundle_ca = tdir / "bundle_ca.pem"
    bundle_ca.write_text(
        "# --- multi-CA bundle ---\n"
        + wrong_host_crt.read_text() + "\n"
        + other_ca_crt.read_text() + "\n"
        + ca_crt.read_text(),
        encoding="utf-8",
    )

    def make_tls_srv(cert_f: pathlib.Path, key_f: pathlib.Path, delay: float = 0.0) -> RawTestServer:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_3
        ctx.maximum_version = ssl.TLSVersion.TLSv1_3
        ctx.load_cert_chain(certfile=str(cert_f), keyfile=str(key_f))
        return RawTestServer(ssl_ctx=ctx, handshake_delay=delay)

    # 4. 3-cert chain: root_ca -> inter_ca -> leaf3 (and expired intermediate negative case) (R3 P2 #6)
    inter_key, inter_crt = generate_ca_signed_leaf(tdir, "inter_ca", ca_key, ca_crt, "", cn="DewTestInterCA", is_ca=True)
    leaf3_key, leaf3_crt = generate_ca_signed_leaf(tdir, "chain3_leaf", inter_key, inter_crt, "IP:127.0.0.1,DNS:localhost", cn="localhost")
    chain3_pem = tdir / "chain3_full.pem"
    chain3_pem.write_text(leaf3_crt.read_text() + "\n" + inter_crt.read_text(), encoding="utf-8")

    exp_inter_key, exp_inter_crt = generate_ca_signed_leaf(
        tdir, "exp_inter_ca", ca_key, ca_crt, "", cn="ExpiredInterCA", is_ca=True,
        not_before="20200101000000Z", not_after="20200102000000Z",
    )
    leaf_ei_key, leaf_ei_crt = generate_ca_signed_leaf(tdir, "exp_inter_leaf", exp_inter_key, exp_inter_crt, "IP:127.0.0.1,DNS:localhost", cn="localhost")
    chain_ei_pem = tdir / "chain_exp_inter.pem"
    chain_ei_pem.write_text(leaf_ei_crt.read_text() + "\n" + exp_inter_crt.read_text(), encoding="utf-8")

    # 5. R4 P1 #2: X.509 v3 BasicConstraints (cA=FALSE, pathlen:0) & KeyUsage (missing keyCertSign) tests!
    # (a) Non-CA intermediate (cA=FALSE) signs a leaf
    nonca_key, nonca_crt = generate_ca_signed_leaf(
        tdir, "nonca_inter", ca_key, ca_crt, "DNS:fake-ca", cn="NonCAInter",
        custom_ext="basicConstraints=critical,CA:FALSE\n",
    )
    leaf_nonca_key, leaf_nonca_crt = generate_ca_signed_leaf(tdir, "leaf_nonca", nonca_key, nonca_crt, "IP:127.0.0.1,DNS:localhost", cn="localhost")
    chain_nonca_pem = tdir / "chain_nonca.pem"
    chain_nonca_pem.write_text(leaf_nonca_crt.read_text() + "\n" + nonca_crt.read_text(), encoding="utf-8")

    # (b) pathLenConstraint=0 on inter1: valid for 3-cert (leaf -> inter1 -> root), REJECTED for 4-cert (leaf -> inter2 -> inter1(pathlen:0) -> root)!
    pl0_key, pl0_crt = generate_ca_signed_leaf(
        tdir, "inter_pl0", ca_key, ca_crt, "", cn="PathLen0InterCA",
        custom_ext="basicConstraints=critical,CA:TRUE,pathlen:0\nkeyUsage=critical,keyCertSign,cRLSign\n",
    )
    leaf_pl0_ok_key, leaf_pl0_ok_crt = generate_ca_signed_leaf(tdir, "leaf_pl0_ok", pl0_key, pl0_crt, "IP:127.0.0.1,DNS:localhost", cn="localhost")
    chain_pl0_ok_pem = tdir / "chain_pl0_ok.pem"
    chain_pl0_ok_pem.write_text(leaf_pl0_ok_crt.read_text() + "\n" + pl0_crt.read_text(), encoding="utf-8")

    inter2_key, inter2_crt = generate_ca_signed_leaf(
        tdir, "inter2_under_pl0", pl0_key, pl0_crt, "", cn="SubInterUnderPL0",
        custom_ext="basicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign\n",
    )
    leaf_pl0_bad_key, leaf_pl0_bad_crt = generate_ca_signed_leaf(tdir, "leaf_pl0_bad", inter2_key, inter2_crt, "IP:127.0.0.1,DNS:localhost", cn="localhost")
    chain_pl0_bad_pem = tdir / "chain_pl0_bad.pem"
    chain_pl0_bad_pem.write_text(leaf_pl0_bad_crt.read_text() + "\n" + inter2_crt.read_text() + "\n" + pl0_crt.read_text(), encoding="utf-8")

    # (c) CA intermediate with KeyUsage present but MISSING keyCertSign
    noku_key, noku_crt = generate_ca_signed_leaf(
        tdir, "inter_noku", ca_key, ca_crt, "", cn="NoKeyCertSignCA",
        custom_ext="basicConstraints=critical,CA:TRUE\nkeyUsage=critical,digitalSignature\n",
    )
    leaf_noku_key, leaf_noku_crt = generate_ca_signed_leaf(tdir, "leaf_noku", noku_key, noku_crt, "IP:127.0.0.1,DNS:localhost", cn="localhost")
    chain_noku_pem = tdir / "chain_noku.pem"
    chain_noku_pem.write_text(leaf_noku_crt.read_text() + "\n" + noku_crt.read_text(), encoding="utf-8")

    srv_tls = make_tls_srv(crt_p, key_p)
    srv_tls_slow = make_tls_srv(crt_p, key_p, delay=0.55)
    srv_tls_exp = make_tls_srv(exp_crt, exp_key)
    srv_tls_fut = make_tls_srv(fut_crt, fut_key)
    srv_tls_ca_leaf = make_tls_srv(leaf_crt, leaf_key)
    srv_tls_exp_ca_leaf = make_tls_srv(exp_ca_leaf_crt, exp_ca_leaf_key)
    srv_tls_chain3 = make_tls_srv(chain3_pem, leaf3_key)
    srv_tls_exp_inter = make_tls_srv(chain_ei_pem, leaf_ei_key)
    srv_tls_nonca = make_tls_srv(chain_nonca_pem, leaf_nonca_key)
    srv_tls_pl0_ok = make_tls_srv(chain_pl0_ok_pem, leaf_pl0_ok_key)
    srv_tls_pl0_bad = make_tls_srv(chain_pl0_bad_pem, leaf_pl0_bad_key)
    srv_tls_noku = make_tls_srv(chain_noku_pem, leaf_noku_key)

    # IPv6-only loopback server
    srv_v6 = None
    try:
        srv_v6 = RawTestServer(ipv6=True)
    except OSError:
        srv_v6 = None

    # Reserved refused port
    closed_s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    closed_s.bind(("127.0.0.1", 0))
    refused_port = closed_s.getsockname()[1]
    closed_s.close()

    base = f"http://127.0.0.1:{srv1.port}"
    sbase = f"https://127.0.0.1:{srv_tls.port}"

    try:
        # 1. Basic GET & default http:// scheme
        assert_diff("GET /hello", [f"{base}/hello"])
        assert_diff("GET omitted scheme", [f"127.0.0.1:{srv1.port}/hello"])
        assert_diff("GET localhost fast-path", [f"http://localhost:{srv1.port}/hello"])
        assert_diff("GET with #fragment stripped", [f"{base}/hello#ignored-frag"])

        # 2. HEAD (-I)
        assert_diff("HEAD -I", ["-I", f"{base}/hello"])

        # 3. POST (-d, multiple -d, empty -d '' -d b, --data-raw, @file, --data-binary, @- stdin with CR/LF/NUL)
        assert_diff("POST -d single", ["-d", "alpha=1", f"{base}/echo-no-ua"])
        assert_diff("POST multiple -d joined with &", ["-d", "a=1", "-d", "b=2", "-d", "c=3", f"{base}/echo-no-ua"])
        assert_diff("P3#21: POST -d '' -d b (no leading &)", ["-d", "", "-d", "b", f"{base}/echo-no-ua"])
        assert_diff("POST --data-raw literal @", ["--data-raw", "@not-a-file", f"{base}/echo-no-ua"])

        data_file = tdir / "post_data.txt"
        data_file.write_bytes(b"line1=one\r\nline2=two\n")
        assert_diff("POST -d @file strips CRLF", ["-d", f"@{data_file}", f"{base}/echo-no-ua"])
        assert_diff("POST --data-binary @file preserves CRLF", ["--data-binary", f"@{data_file}", f"{base}/echo-no-ua"])
        assert_diff("P3#21: POST -d @- strips CR/LF/NUL", ["-d", "@-", f"{base}/echo-no-ua"], stdin_bytes=b"k1=v1\r\nk2=\x00v2\n")

        # 4. P1 #6: Custom -H 'Transfer-Encoding: chunked' upload framing (no Content-Length!)
        assert_diff(
            "P1#6: Custom -H Transfer-Encoding: chunked -d abc",
            ["-H", "Transfer-Encoding: chunked", "-d", "abc", f"{base}/chunked-upload"],
        )

        # 5. PUT (-T regular file, -T to trailing-slash dir, DELETE, PATCH, OPTIONS)
        up_file = tdir / "sample.bin"
        up_file.write_bytes(b"PUT_UPLOAD_PAYLOAD\x00\x01\x02XYZ")
        assert_diff("PUT -T file", ["-T", str(up_file), f"{base}/echo-no-ua"])
        assert_diff("P3#22: PUT -T sample.bin to /dir/ appends basename", ["-T", str(up_file), f"{base}/dir/"])
        assert_diff("DELETE -X DELETE", ["-X", "DELETE", f"{base}/echo-no-ua"])
        assert_diff("PATCH -X PATCH -d", ["-X", "PATCH", "-d", "p=1", f"{base}/echo-no-ua"])
        assert_diff("OPTIONS -X OPTIONS", ["-X", "OPTIONS", f"{base}/echo-no-ua"])

        # 6. P2 #10: Streaming `-T -` stdin upload with `-m 0.15` timeout (connects immediately, times out 28!)
        t0_up = time.monotonic()
        p_up = subprocess.Popen(
            [str(DEWCURL), "-sS", "-m", "0.15", "-T", "-", f"{base}/chunked-upload"],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        assert p_up.stdin is not None
        p_up.stdin.write(b"1234")
        p_up.stdin.flush()
        # Keep stdin open -> must time out in ~150ms with exit 28 and non-empty stderr!
        rc_up = p_up.wait(timeout=2.0)
        p_up.stdin.close()
        assert p_up.stderr is not None and p_up.stdout is not None
        up_out = p_up.stdout.read()
        up_err = p_up.stderr.read()
        dt_up = time.monotonic() - t0_up
        _assert(rc_up == 28, f"P2#10: -T - -m 0.15 expected exit 28, got {rc_up} err={up_err!r}")
        _assert(len(up_err) > 0, "P2#10: -sS -m 0.15 -T - missing stderr diagnostic")
        _assert(dt_up < 1.0, f"P2#10: -T - -m 0.15 took too long ({dt_up:.2f}s)")
        PASS_COUNT += 1

        # Also verify `-T -` normal EOF streams chunked upload cleanly vs curl
        assert_diff("P2#10: Streaming -T - normal EOF", ["-T", "-", f"{base}/chunked-upload"], stdin_bytes=b"STREAMED_STDIN_OK")

        # 7. Custom headers (-H, remove default, empty value, -A, -e)
        assert_diff(
            "Custom -H, -A, -e, remove Accept",
            [
                "-H", "X-Foo: hello-world",
                "-H", "X-Bar: 42",
                "-H", "Accept:",
                "-H", "X-Empty;",
                "-A", "MyAgent/9.9",
                "-e", "http://ref.example/page",
                f"{base}/echo",
            ],
        )

        # 8. Basic Auth (-u, URL userinfo, P3#20 percent-decoded URL userinfo)
        assert_diff("Basic Auth -u", ["-u", "alice:secret", f"{base}/auth"])
        assert_diff("Basic Auth URL user:pass@", [f"http://alice:secret@127.0.0.1:{srv1.port}/auth"])
        assert_diff("Basic Auth wrong pass -> 401", ["-u", "alice:wrong", f"{base}/auth"])
        assert_diff("P3#20: Percent-decoded URL userinfo a:b%40c@", [f"http://a:b%40c@127.0.0.1:{srv1.port}/echo-no-ua"])

        # 9. P3 #18: -i output completeness (headers, 100 Continue, -iL redirects, chunked trailers)
        assert_diff("Include response headers -i", ["-i", f"{base}/hello"])
        assert_diff("P3#18: -i with 100 Continue", ["-i", f"{base}/100-continue"])
        assert_diff("P3#18: -iL with redirects", ["-i", "-L", f"{base}/a/b/rel1"])
        assert_diff("P3#18: -i with chunked trailers", ["-i", f"{base}/chunked"])

        # 10. P1 #3: Positional multi-URL -o/-O & last-URL exit semantics
        out_d1, out_d2 = tdir / "dew_one", tdir / "dew_two"
        out_c1, out_c2 = tdir / "curl_one", tdir / "curl_two"
        d_rc, d_out, d_err = run_bin([str(DEWCURL), "-s", "-o", str(out_d1), f"{base}/hello", "-o", str(out_d2), f"{base}/echo-no-ua"])
        c_rc, c_out, _ = run_bin([CURL, "-s", "-o", str(out_c1), f"{base}/hello", "-o", str(out_c2), f"{base}/echo-no-ua"])
        _assert(d_rc == c_rc == 0, f"P1#3 multi -o rc: dew={d_rc} curl={c_rc} err={d_err!r}")
        _assert(out_d1.read_bytes() == out_c1.read_bytes() and out_d2.read_bytes() == out_c2.read_bytes(), "P1#3 multi -o file mismatch")
        PASS_COUNT += 1

        out_single_d, out_single_c = tdir / "dew_single", tdir / "curl_single"
        d_rc, d_out, _ = run_bin([str(DEWCURL), "-s", "-o", str(out_single_d), f"{base}/hello", f"{base}/eof-10"])
        c_rc, c_out, _ = run_bin([CURL, "-s", "-o", str(out_single_c), f"{base}/hello", f"{base}/eof-10"])
        _assert(d_rc == c_rc == 0 and out_single_d.read_bytes() == out_single_c.read_bytes() and d_out == c_out, "P1#3 single -o + 2nd URL stdout mismatch")
        PASS_COUNT += 1

        assert_diff("P1#3: Multi-URL -f 404 then 200 -> last-URL exit 0", ["-f", f"{base}/404", f"{base}/hello"], exact_rc=0)

        # -O remote-name (normal file AND P3#22 trailing-slash /dir/ -> `dir`)
        for sub, url_path, expect_name in [
            ("rem_file", "/dir/download.bin?ver=2", "download.bin"),
            ("rem_dir", "/dir/", "dir"),
        ]:
            rd_d = tdir / f"{sub}_dew"
            rd_c = tdir / f"{sub}_curl"
            rd_d.mkdir()
            rd_c.mkdir()
            d_rc, _, d_err = run_bin([str(DEWCURL), "-s", "-O", f"{base}{url_path}"], cwd=str(rd_d))
            c_rc, _, _ = run_bin([CURL, "-s", "-O", f"{base}{url_path}"], cwd=str(rd_c))
            _assert(d_rc == c_rc == 0, f"-O {url_path} rc mismatch: d={d_rc} c={c_rc} err={d_err!r}")
            _assert((rd_d / expect_name).read_bytes() == (rd_c / expect_name).read_bytes(), f"-O {url_path} content mismatch")
            PASS_COUNT += 1

        # 11. Redirects (-L, 301/302/303/307/308, P2#14 explicit -X POST, P1#4/P2#12/P2#13 Auth+Cookie & A->B->A, P3#19 dot/dblslash/frag)
        assert_diff("Redirect 301 implicit POST->GET", ["-L", "-d", "x=1", f"{base}/redir-301"])
        assert_diff("Redirect 302 implicit POST->GET", ["-L", "-d", "x=1", f"{base}/redir-302"])
        assert_diff("Redirect 303 implicit POST->GET", ["-L", "-d", "x=1", f"{base}/redir-303"])
        assert_diff("P2#14: Redirect 301 explicit -X POST preserves method, drops body", ["-L", "-X", "POST", "-d", "x=1", f"{base}/redir-301"])
        assert_diff("P2#14: Redirect 302 explicit -X POST preserves method, drops body", ["-L", "-X", "POST", "-d", "x=1", f"{base}/redir-302"])
        assert_diff("P2#14: Redirect 303 explicit -X POST preserves method, drops body", ["-L", "-X", "POST", "-d", "x=1", f"{base}/redir-303"])
        assert_diff("Redirect 307 preserves POST+body", ["-L", "-d", "keep=yes", f"{base}/redir-307"])
        assert_diff("Redirect 308 preserves POST+body", ["-L", "-d", "keep=308", f"{base}/redir-308"])
        assert_diff("Redirect relative + protocol-relative chain", ["-L", f"{base}/a/b/rel1"])
        assert_diff("P3#19: Redirect root-relative /dir/../echo-no-ua", ["-L", f"{base}/redir-dotnorm"])
        assert_diff("P3#19: Redirect preserves empty segment dir//a", ["-L", f"{base}/redir-dblslash"])
        assert_diff("P3#19: Redirect fragment-only Location: #here -> max-redirs 47 (not 3)", ["-L", "--max-redirs", "1", f"{base}/redir-frag"], exact_rc=47)
        assert_diff("P2#12: Same-origin redirect preserves URL credentials", ["-L", f"http://alice:secret@127.0.0.1:{srv1.port}/redir-same-auth"])
        assert_diff("P1#4: Cross-origin redirect strips Authorization AND Cookie", ["-L", "-u", "alice:secret", "-H", "Cookie: example=1", f"{base}/redir-cross-origin"])
        assert_diff("P2#13: A->B->A redirect strips on B, restores Auth+Cookie on A", ["-L", "-u", "alice:secret", "-H", "Cookie: example=1", f"{base}/redir-aba-start"])
        assert_diff("Redirect loop --max-redirs 3 -> exit 47", ["-L", "--max-redirs", "3", f"{base}/loop"], exact_rc=47)

        # 12. -f / --fail (exit 22, empty stdout)
        assert_diff("-f on 404 -> exit 22 empty body", ["-f", f"{base}/404"], exact_rc=22, check_stdout_fn=lambda b: _eq(b, b""))
        assert_diff("-f on 500 -> exit 22 empty body", ["-f", f"{base}/500"], exact_rc=22, check_stdout_fn=lambda b: _eq(b, b""))

        # 13. -w / --write-out (normal + P3#23 partial download size_download!)
        assert_diff(
            "-w format variables",
            ["-o", os.devnull, "-L", "-w", "%{http_code} %{size_download} %{num_redirects} %{content_type} %{url_effective}\n", f"{base}/a/b/rel1"],
        )
        assert_diff(
            "P3#23: Partial download -w %{size_download} reports 10 bytes on premature EOF",
            ["-o", os.devnull, "-w", "%{http_code} %{size_download}\n", f"{base}/premature-eof"],
            exact_rc=18,
            check_stderr_fn=lambda e: _assert(b"\x00" not in e, f"P2#16: NUL byte in stderr: {e!r}"),
        )

        # 14. -v / --verbose
        assert_diff(
            "-v verbose request/response logging",
            ["-v", f"{base}/hello"],
            check_stderr_fn=lambda e: _assert(b"> GET /hello HTTP/1.1" in e and b"< HTTP/1.1 200 OK" in e, f"bad -v stderr: {e!r}"),
        )

        # 15. Chunked, 1-byte trickled, 4 MiB chunked, 4 MiB CL, P2#9 bad Transfer-Encoding -> exit 61
        assert_diff("Chunked with extensions & trailers", [f"{base}/chunked"])
        assert_diff("Chunked 1-byte trickled TCP", [f"{base}/chunked-trickle"])
        assert_diff("Chunked 4 MiB streamed", [f"{base}/chunked-4m"])
        assert_diff("Content-Length 4 MiB", [f"{base}/cl-4m"])
        assert_diff("P2#9: Unsupported Transfer-Encoding: gzip -> exit 61", [f"{base}/te-gzip"], exact_rc=61)
        assert_diff("P2#9: Unsupported Transfer-Encoding: chunked, gzip -> exit 61", [f"{base}/te-chunked-gzip"], exact_rc=61)

        # 16. 100 Continue, 204 No Content, HTTP/1.0 EOF framing
        assert_diff("100 Continue + 200 OK", [f"{base}/100-continue"])
        assert_diff("204 No Content", [f"{base}/204"])
        assert_diff("HTTP/1.0 connection-close EOF", [f"{base}/eof-10"])

        # 17. Multiple URLs + -- separator
        assert_diff("Multiple URLs", ["-sS", "--", f"{base}/hello", f"{base}/chunked"])

        # 18. IPv6 loopback AND P2#15 IPv6-only `localhost` resolution!
        if srv_v6 is not None:
            assert_diff("IPv6 [::1] GET", [f"http://[::1]:{srv_v6.port}/hello"])
            assert_diff("P2#15: IPv6-only localhost resolution", [f"http://localhost:{srv_v6.port}/hello"])

        # 19. P0 #1: REAL HTTPS TLS 1.3 Certificate Verification (fail-closed exit 60 without -k, --cacert pass/fail, -k pass!)
        before_n = len(srv_tls.seen_paths)
        assert_diff(
            "P0#1: Self-signed HTTPS WITHOUT -k fails closed with exit 60",
            [f"{sbase}/hello"],
            exact_rc=60,
            check_stdout_fn=lambda b: _eq(b, b""),
            check_stderr_fn=lambda e: _assert(b"(60)" in e, f"expected (60) stderr, got {e!r}"),
        )
        _assert(len(srv_tls.seen_paths) == before_n, "P0#1: HTTP request leaked over untrusted TLS connection!")
        assert_diff("P0#1: HTTPS WITH matching --cacert (IP SAN 127.0.0.1) -> exit 0", ["--cacert", str(crt_p), f"{sbase}/hello"], exact_rc=0)
        assert_diff("P0#1: HTTPS WITH matching --cacert (DNS SAN localhost) -> exit 0", ["--cacert", str(crt_p), f"https://localhost:{srv_tls.port}/hello"], exact_rc=0)
        assert_diff("P0#1: HTTPS WITH wrong-key --cacert -> exit 60", ["--cacert", str(wrong_key_crt), f"{sbase}/hello"], exact_rc=60)
        assert_diff("P0#1: HTTPS WITH wrong-host --cacert -> exit 60", ["--cacert", str(wrong_host_crt), f"{sbase}/hello"], exact_rc=60)

        # 20. REAL HTTPS TLS 1.3 (-k) differential tests + P1#2 missing close_notify + P1#5 TLS handshake connect-timeout!
        assert_diff("HTTPS TLS 1.3 GET (-k)", ["-k", f"{sbase}/hello"])
        assert_diff("HTTPS TLS 1.3 POST (-k -d)", ["-k", "-d", "tls=13&cipher=chacha20", f"{sbase}/echo-no-ua"])
        assert_diff("HTTPS TLS 1.3 chunked (-k)", ["-k", f"{sbase}/chunked"])
        assert_diff("HTTPS TLS 1.3 chunked 1-byte trickled (-k)", ["-k", f"{sbase}/chunked-trickle"])
        assert_diff("HTTPS TLS 1.3 4 MiB download (-k)", ["-k", f"{sbase}/cl-4m"])
        assert_diff("HTTPS TLS 1.3 4 MiB chunked (-k)", ["-k", f"{sbase}/chunked-4m"])
        assert_diff("HTTPS TLS 1.3 -L redirect (-kL)", ["-kL", f"{sbase}/a/b/rel1"])
        assert_diff("HTTPS TLS 1.3 -w metrics (-k)", ["-k", "-o", os.devnull, "-w", "%{http_code} %{size_download}\n", f"{sbase}/hello"])
        assert_diff("P1#2: HTTPS EOF WITH close_notify -> exit 0", ["-k", f"{sbase}/tls-with-close-notify"], exact_rc=0)
        assert_diff("P1#2: HTTPS EOF WITHOUT close_notify -> exit 56", ["-k", f"{sbase}/tls-no-close-notify"], exact_rc=56, compare_stdout=False)

        t0_hs = time.monotonic()
        assert_diff(
            "P1#5: --connect-timeout 0.1 covers slow TLS handshake -> exit 28",
            ["-k", "--connect-timeout", "0.1", "-m", "1", f"https://127.0.0.1:{srv_tls_slow.port}/hello"],
            exact_rc=28,
            check_stderr_fn=lambda e: _assert(len(e) > 0, "P1#5: missing stderr on handshake timeout"),
        )
        _assert(time.monotonic() - t0_hs < 0.8, "P1#5: --connect-timeout 0.1 waited too long")

        # HTTPS against plaintext HTTP server -> exit 35 (both with and without -k!)
        assert_diff("HTTPS to plaintext server -> exit 35", ["-k", f"https://127.0.0.1:{srv1.port}/hello"], exact_rc=35, compare_stdout=False)

        # 21. Exact error exit codes & P2#11 SIGPIPE + P2#17 -sS stderr + P3#24 exit 26 & -I -d conflict
        assert_diff("P2#17: -sS -o /dev/full -> exit 23 with stderr", ["-sS", "-o", "/dev/full", f"{base}/hello"], exact_rc=23, check_stderr_fn=lambda e: _assert(len(e) > 0, "missing -sS /dev/full stderr"))
        assert_diff("P2#17: -sS -m 0.2 slow -> exit 28 with stderr", ["-sS", "-m", "0.2", f"{base}/slow"], exact_rc=28, check_stderr_fn=lambda e: _assert(len(e) > 0, "missing -sS timeout stderr"))

        with open("/dev/full", "wb") as dfull:
            p_full = subprocess.run([str(DEWCURL), "-sS", f"{base}/hello"], stdout=dfull, stderr=subprocess.PIPE)
            _assert(p_full.returncode == 23 and len(p_full.stderr) > 0, f"stdout=/dev/full expected exit 23 + stderr, got {p_full.returncode} {p_full.stderr!r}")
            PASS_COUNT += 1

        # P2 #11: Broken stdout pipe MUST return exit 23 (NOT -13 SIGPIPE!)
        p_pipe = subprocess.Popen([str(DEWCURL), "-sS", f"{base}/cl-4m"], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        assert p_pipe.stdout is not None
        _ = p_pipe.stdout.read(1)
        p_pipe.stdout.close()
        _, pipe_err = p_pipe.communicate(timeout=5.0)
        _assert(p_pipe.returncode == 23, f"P2#11: broken stdout pipe expected exit 23, got {p_pipe.returncode} err={pipe_err!r}")
        PASS_COUNT += 1

        assert_diff("Connect refused -> exit 7", [f"http://127.0.0.1:{refused_port}/"], exact_rc=7)
        assert_diff("Malformed URL (bad port) -> exit 3", ["http://127.0.0.1:99999/"], exact_rc=3)
        assert_diff("Malformed URL (CRLF injection) -> exit 3", ["http://127.0.0.1/a\r\nX: 1"], exact_rc=3)
        assert_diff("P3#24: Missing -d @file -> exit 26", ["-d", "@/nonexistent_dewcurl_file_xyz", f"{base}/hello"], exact_rc=26)
        assert_diff("P3#24: Missing -T file -> exit 26", ["-T", "/nonexistent_dewcurl_file_xyz", f"{base}/hello"], exact_rc=26)
        assert_diff("P3#24: Conflicting -I -d abc -> exit 2", ["-I", "-d", "abc", f"{base}/hello"], exact_rc=2)
        assert_diff("Bad CLI flag -> exit 2", ["--no-such-option-xyz"], exact_rc=2)
        assert_diff("Missing URL -> exit 2", [], exact_rc=2)

        # ====================================================================
        # Round 2 Permanent Regression Suite (ALL 13 Astra Findings: P1#1-4, P2#5-10, P3#11-13)
        # ====================================================================

        # R2 P1 #1: X.509 notBefore / notAfter validity (expired cert, future cert, expired CA) -> exit 60
        before_exp = len(srv_tls_exp.seen_paths)
        assert_diff(
            "R2 P1#1: Expired Ed25519 cert with matching --cacert -> exit 60",
            ["--cacert", str(exp_crt), f"https://127.0.0.1:{srv_tls_exp.port}/hello"],
            exact_rc=60,
            check_stdout_fn=lambda b: _eq(b, b""),
        )
        _assert(len(srv_tls_exp.seen_paths) == before_exp, "R2 P1#1: leaked HTTP over expired cert!")
        assert_diff(
            "R2 P1#1: Not-yet-valid future Ed25519 cert with matching --cacert -> exit 60",
            ["--cacert", str(fut_crt), f"https://127.0.0.1:{srv_tls_fut.port}/hello"],
            exact_rc=60,
        )
        assert_diff(
            "R2 P1#1: Valid leaf signed by EXPIRED CA -> exit 60",
            ["--cacert", str(exp_ca_crt), f"https://127.0.0.1:{srv_tls_exp_ca_leaf.port}/hello"],
            exact_rc=60,
        )

        # R2 P1 #2: /etc/resolv.conf NUL-terminated path literal check
        dns_src = (ROOT / "userspace/dewcurl/dns.dew").read_text(encoding="utf-8")
        _assert('b"/etc/resolv.conf\\0"' in dns_src and 'b"/etc/hosts\\0"' in dns_src, "R2 P1#2: missing NUL terminator on /etc/resolv.conf or /etc/hosts")
        PASS_COUNT += 1

        # R2 P1 #3: Redirecting non-rewindable `-T -` stdin -> exit 65 on 301/302/307/308 (only 1 request!), exit 0 on 303
        for rcode in (301, 302, 307, 308):
            before_r = len(srv1.seen_paths)
            assert_diff(
                f"R2 P1#3: -L -T - across {rcode} -> exit 65 (no 2nd request)",
                ["-L", "-T", "-", f"{base}/redir-{rcode}"],
                stdin_bytes=b"stdin-upload-body",
                exact_rc=65,
                compare_stdout=False,
            )
            # dewcurl ran once + curl ran once = exactly 2 total server requests (1 each, never a 2nd PUT!)
            _assert(len(srv1.seen_paths) == before_r + 2, f"R2 P1#3: expected 1 request per client on {rcode}, got {len(srv1.seen_paths) - before_r}")
        assert_diff(
            "R2 P1#3: -L -T - across 303 -> switches to GET, exit 0",
            ["-L", "-T", "-", f"{base}/redir-303"],
            stdin_bytes=b"stdin-303",
            exact_rc=0,
        )

        # R2 P1 #4: Positional per-URL `-T` pairing
        up_a = tdir / "up_a.txt"
        up_b = tdir / "up_b.txt"
        up_a.write_bytes(b"UPLOAD_A_111")
        up_b.write_bytes(b"UPLOAD_B_222")
        assert_diff(
            "R2 P1#4: Positional -T a -T b URL1 URL2",
            ["-T", str(up_a), "-T", str(up_b), f"{base}/echo-no-ua", f"{base}/dir/second"],
        )
        assert_diff(
            "R2 P1#4: Single -T a URL1 URL2 -> PUT a to URL1, GET to URL2",
            ["-T", str(up_a), f"{base}/echo-no-ua", f"{base}/hello"],
        )

        # R2 P2 #5: Multi-cert PEM bundles & CA-signed Ed25519 leaf verification
        assert_diff(
            "R2 P2#5: Multi-cert PEM bundle (wrong certs + valid self-signed) -> exit 0",
            ["--cacert", str(bundle_self), f"{sbase}/hello"],
            exact_rc=0,
        )
        assert_diff(
            "R2 P2#5: CA-signed Ed25519 leaf verified via root CA --cacert (IP SAN) -> exit 0",
            ["--cacert", str(ca_crt), f"https://127.0.0.1:{srv_tls_ca_leaf.port}/hello"],
            exact_rc=0,
        )
        assert_diff(
            "R2 P2#5: CA-signed Ed25519 leaf verified via root CA --cacert (DNS SAN) -> exit 0",
            ["--cacert", str(ca_crt), f"https://localhost:{srv_tls_ca_leaf.port}/hello"],
            exact_rc=0,
        )
        assert_diff(
            "R2 P2#5: CA-signed Ed25519 leaf verified via multi-cert CA bundle -> exit 0",
            ["--cacert", str(bundle_ca), f"https://127.0.0.1:{srv_tls_ca_leaf.port}/hello"],
            exact_rc=0,
        )
        assert_diff(
            "R2 P2#5: CA-signed Ed25519 leaf rejected with untrusted CA -> exit 60",
            ["--cacert", str(other_ca_crt), f"https://127.0.0.1:{srv_tls_ca_leaf.port}/hello"],
            exact_rc=60,
        )

        # R2 P2 #6: Early HTTP 413 response during `-T -` streaming upload (HTTP & HTTPS!)
        for label, extra, url in [
            ("HTTP", [], f"{base}/early-413"),
            ("HTTPS", ["-k"], f"{sbase}/early-413"),
        ]:
            t0_413 = time.monotonic()
            p413 = subprocess.Popen(
                [str(DEWCURL), "-sS", "-f", "-m", "1.5", *extra, "-T", "-", url],
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
            )
            assert p413.stdin is not None
            try:
                p413.stdin.write(b"1234")
                p413.stdin.flush()
            except BrokenPipeError:
                pass
            rc_413 = p413.wait(timeout=3.0)
            try:
                p413.stdin.close()
            except OSError:
                pass
            assert p413.stderr is not None
            err_413 = p413.stderr.read()
            dt_413 = time.monotonic() - t0_413
            _assert(rc_413 == 22, f"R2 P2#6 ({label}): expected immediate exit 22 on early 413, got {rc_413} err={err_413!r}")
            _assert(dt_413 < 0.8, f"R2 P2#6 ({label}): early 413 waited too long ({dt_413:.2f}s)")
            PASS_COUNT += 1

        # Also verify normal HTTPS `-T -` streaming upload succeeds cleanly (despite TLS 1.3 NewSessionTicket)
        assert_diff(
            "R2 P2#6: HTTPS TLS 1.3 normal -T - streaming upload",
            ["-k", "-T", "-", f"{sbase}/chunked-upload"],
            stdin_bytes=b"TLS13_STDIN_STREAM_OK",
        )

        # R2 P2 #7: Redirect body handling with explicit `-X` vs `-d`/`-T`
        for rcode in (301, 302, 303, 307, 308):
            assert_diff(
                f"R2 P2#7: -L -X PATCH -d abc across {rcode}",
                ["-L", "-X", "PATCH", "-d", "abc", f"{base}/redir-{rcode}"],
            )
        assert_diff(
            "R2 P2#7: -X POST -T file sends uploaded body",
            ["-X", "POST", "-T", str(up_a), f"{base}/echo-no-ua"],
        )

        # R2 P2 #8: Live multi-AAAA DNS response (2 AAAA answers: 1st unreachable, 2nd reachable ::1)
        if srv_v6 is not None:
            multi_aaaa_src = f"""
#align(16)
static mut MA_PKT: [U8; 512] = zeroed

local fn wb(p: USize, off: USize, v: U8) -> Unit {{
    returns(_ => true)
    if p == 0usize {{ return; }}
    prove p != 0usize;
    // SAFETY:
    // Validity/Bounds: Caller writes within 512-byte MA_PKT buffer.
    // Alignment: 1-byte U8 store.
    // Aliasing: Single-threaded test harness.
    // Context: Constructing synthetic 2-answer AAAA DNS packet.
    // Proof: p != 0usize proved above.
    unsafe {{ raw_write::<U8>(p + off, v); }}
}}

pub fn main() -> I32 {{
    returns(_ => true)
    let pkt = addr_of_mut(MA_PKT);
    let qlen = dc_dns_build_query(bytes_ptr(b"dual6.test"), 10usize, 0xBEEFu32, DC_DNS_QTYPE_AAAA, pkt, 512usize);
    if qlen != 28usize {{ return 1i32; }}
    wb(pkt, 2usize, 0x81u8);
    wb(pkt, 3usize, 0x80u8);
    wb(pkt, 7usize, 2u8); // ANCOUNT=2
    // Answer 1 at 28: unreachable ::ffff:127.0.0.2 (Wait: use ::ffff:127.0.0.1? No, use 127.0.0.1 refused or ::2? Use unroutable/refused IPv6 ::ffff:127.0.0.2 which fails connect immediately!)
    // Actually use ::1 on wrong port? No, dc_connect_addr_list uses same port! On Linux loopback, ::2 is EADDRNOTAVAIL/ENETUNREACH immediately!
    wb(pkt, 28usize, 0xC0u8); wb(pkt, 29usize, 0x0Cu8);
    wb(pkt, 30usize, 0u8); wb(pkt, 31usize, 28u8); // TYPE=AAAA
    wb(pkt, 32usize, 0u8); wb(pkt, 33usize, 1u8);  // CLASS=IN
    wb(pkt, 34usize, 0u8); wb(pkt, 35usize, 0u8); wb(pkt, 36usize, 0u8); wb(pkt, 37usize, 60u8);
    wb(pkt, 38usize, 0u8); wb(pkt, 39usize, 16u8); // RDLEN=16
    wb(pkt, 55usize, 2u8); // ::2 (unreachable -> fails immediately)
    // Answer 2 at 56: reachable ::1
    wb(pkt, 56usize, 0xC0u8); wb(pkt, 57usize, 0x0Cu8);
    wb(pkt, 58usize, 0u8); wb(pkt, 59usize, 28u8);
    wb(pkt, 60usize, 0u8); wb(pkt, 61usize, 1u8);
    wb(pkt, 62usize, 0u8); wb(pkt, 63usize, 0u8); wb(pkt, 64usize, 0u8); wb(pkt, 65usize, 60u8);
    wb(pkt, 66usize, 0u8); wb(pkt, 67usize, 16u8);
    wb(pkt, 83usize, 1u8); // ::1 (reachable srv_v6!)

    var list328: [U8; 328] = zeroed;
    let lp = addr_of_mut(list328);
    if !dc_dns_parse_response_all(pkt, 84usize, 0xBEEFu32, DC_DNS_QTYPE_AAAA, lp) {{ return 2i32; }}
    if dc_addrlist_count(lp) != 2u64 {{ return 3i32; }}
    let fd = dc_connect_addr_list(lp, {srv_v6.port}u16, dc_now_ms() + 1000u64);
    if fd < 0i64 {{ return 4i32; }}
    let _ = dc_close(fd);
    0i32
}}
"""
            msrc = tdir / "multi_aaaa.dew"
            mbin = tdir / "multi_aaaa"
            msrc.write_text(multi_aaaa_src, encoding="utf-8")
            subprocess.run(
                [
                    "dew", "build", "--opt", "release", "--cpu=x86-64-v3", "--prove-strict",
                    "-o", str(mbin),
                    str(ROOT / "userspace/dewcurl/sys.dew"),
                    str(ROOT / "userspace/dewcurl/dns.dew"),
                    str(msrc),
                ],
                check=True,
                timeout=30.0,
            )
            subprocess.run([str(mbin)], check=True, timeout=5.0)
            PASS_COUNT += 1

        # R2 P2 #9: Percent-encode appended `-T` basename & never double-append on redirect
        special_up = tdir / "file #1?.bin"
        special_up.write_bytes(b"SPECIAL_NAME_BODY")
        assert_diff(
            "R2 P2#9: -T 'file #1?.bin' to /dir/ percent-encodes basename & updates url_effective",
            ["-T", str(special_up), "-w", "\nEFF=%{url_effective}", f"{base}/dir/"],
        )
        assert_diff(
            "R2 P2#9: -L -T file redirected to /dir/ does NOT append filename on redirect",
            ["-L", "-T", str(up_a), f"{base}/redir-to-dir"],
        )
        assert_diff(
            "R2 P2#9: -L -T file from trailing-slash URL redirected to /dir/ does NOT double-append",
            ["-L", "-T", str(up_a), f"{base}/redir-dir-from-slash/"],
        )

        # R2 P2 #10: Normalize dot-segments on absolute & protocol-relative redirects
        assert_diff("R2 P2#10: Absolute redirect dot-segment normalization", ["-L", f"{base}/redir-abs-dot"])
        assert_diff("R2 P2#10: Protocol-relative redirect dot-segment normalization", ["-L", f"{base}/redir-proto-dot"])

        # R2 P3 #11: `-i` / `-I` header completeness (-IL, -iL max-redirs, -if 404, -If 404)
        assert_diff("R2 P3#11: -IL emits redirect + final HEAD headers", ["-I", "-L", f"{base}/a/b/rel1"])
        assert_diff("R2 P3#11: -iL --max-redirs 1 emits collected headers + exit 47", ["-i", "-L", "--max-redirs", "1", f"{base}/loop"], exact_rc=47)
        assert_diff("R2 P3#11: -if on 404 emits error headers only + exit 22", ["-i", "-f", f"{base}/404"], exact_rc=22)
        assert_diff("R2 P3#11: -If on 404 emits error headers only + exit 22", ["-I", "-f", f"{base}/404"], exact_rc=22)

        # R2 P3 #12: `-O URL/` and `-O URL` derive `curl_response`
        for sub, suffix in [("root_slash", "/"), ("root_noslash", "")]:
            rd_d = tdir / f"{sub}_dew"
            rd_c = tdir / f"{sub}_curl"
            rd_d.mkdir()
            rd_c.mkdir()
            d_rc, _, d_err = run_bin([str(DEWCURL), "-s", "-O", f"{base}{suffix}"], cwd=str(rd_d))
            c_rc, _, _ = run_bin([CURL, "-s", "-O", f"{base}{suffix}"], cwd=str(rd_c))
            _assert(d_rc == c_rc == 0, f"R2 P3#12 -O {suffix!r} rc: d={d_rc} c={c_rc} err={d_err!r}")
            _assert((rd_d / "curl_response").read_bytes() == (rd_c / "curl_response").read_bytes(), f"R2 P3#12 -O {suffix!r} content mismatch")
            PASS_COUNT += 1

        # R2 P3 #13: Missing `--cacert` exits 2 (matching curl on HTTP & HTTPS)
        assert_diff("R2 P3#13: Missing --cacert (HTTP) -> exit 2", ["--cacert", "/nonexistent_dewcurl_ca_xyz", f"{base}/hello"], exact_rc=2)
        assert_diff("R2 P3#13: Missing --cacert (HTTPS) -> exit 2", ["--cacert", "/nonexistent_dewcurl_ca_xyz", f"{sbase}/hello"], exact_rc=2)

        # ====================================================================
        # Round 3 Permanent Regression Suite (ALL 9 Astra Findings: P1#1-2, P2#3-6, P3#7-9)
        # ====================================================================

        # R3 P1 #1: Interim 100 Continue & 103 Early Hints must NOT interrupt delayed `-T -` uploads (HTTP & HTTPS!)
        for proto_lbl, extra_flags, base_u in [("HTTP", [], base), ("HTTPS", ["-k"], sbase)]:
            for ep_path, expect_hdr in [
                ("/upload-100-continue", b"HTTP/1.1 100 Continue"),
                ("/upload-103-early-hints", b"HTTP/1.1 103 Early Hints"),
            ]:
                p1xx = subprocess.Popen(
                    [str(DEWCURL), "-sS", "-i", "-m", "2.0", *extra_flags, "-H", "Expect: 100-continue", "-T", "-", f"{base_u}{ep_path}"],
                    stdin=subprocess.PIPE,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                )
                assert p1xx.stdin is not None
                # Delay stdin so the server's 100/103 interim headers arrive BEFORE any stdin bytes!
                time.sleep(0.08)
                p1xx.stdin.write(b"DELAYED_1XX_UPLOAD_OK")
                p1xx.stdin.flush()
                p1xx.stdin.close()
                out_1xx, err_1xx = p1xx.communicate(timeout=3.0)
                _assert(
                    p1xx.returncode == 0,
                    f"R3 P1#1 ({proto_lbl} {ep_path}): expected rc=0, got {p1xx.returncode} out={out_1xx!r} err={err_1xx!r}",
                )
                _assert(
                    expect_hdr in out_1xx and b"BODY=DELAYED_1XX_UPLOAD_OK\n" in out_1xx,
                    f"R3 P1#1 ({proto_lbl} {ep_path}): bad output {out_1xx!r}",
                )
                PASS_COUNT += 1

        # R3 P1 #2: `-X POST -T` preserves upload body on 301/302 (and exits 65 for piped stdin!)
        for rcode in (301, 302, 303, 307, 308):
            assert_diff(
                f"R3 P1#2: -L -X POST -T file across {rcode}",
                ["-L", "-X", "POST", "-T", str(up_a), f"{base}/redir-{rcode}"],
            )
        for rcode in (301, 302):
            assert_diff(
                f"R3 P1#2: -L -X POST -T - (piped) across {rcode} -> exit 65",
                ["-L", "-X", "POST", "-T", "-", f"{base}/redir-{rcode}"],
                stdin_bytes=b"post-piped-upload",
                exact_rc=65,
                compare_stdout=False,
            )

        # R3 P2 #3: Seekable stdin (`-L -T - URL < regular-file`) rewinds via lseek and succeeds on 301/302/307/308!
        seek_f = tdir / "seekable_stdin.txt"
        seek_f.write_bytes(b"SEEKABLE_STDIN_FILE_OK")
        for rcode in (301, 302, 307, 308):
            with open(seek_f, "rb") as fp:
                p_sk = subprocess.run(
                    [str(DEWCURL), "-sS", "-L", "-T", "-", f"{base}/redir-{rcode}"],
                    stdin=fp,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    timeout=5.0,
                )
            _assert(
                p_sk.returncode == 0 and b"BODY=SEEKABLE_STDIN_FILE_OK\n" in p_sk.stdout,
                f"R3 P2#3: seekable stdin on {rcode} failed: rc={p_sk.returncode} out={p_sk.stdout!r} err={p_sk.stderr!r}",
            )
            PASS_COUNT += 1

        # R3 P2 #4: `-T` must NOT append basename when URL contains a query string (`?`)
        assert_diff("R3 P2#4: -T file to /dir/?foo does NOT append basename", ["-T", str(up_a), f"{base}/dir/?foo"])
        assert_diff("R3 P2#4: -T file to host?x=1 sends /?x=1", ["-T", str(up_a), f"{base}?x=1"])

        # R3 P2 #5: Empty positional `-T ''` placeholder performs GET for URL1, PUT for URL2
        assert_diff(
            "R3 P2#5: -T '' -T file URL1 URL2 -> GET URL1, PUT URL2",
            ["-T", "", "-T", str(up_a), f"{base}/hello", f"{base}/echo-no-ua"],
        )

        # R3 P2 #6: 3-cert chain (leaf -> intermediate -> root) AND direct pinned CA-signed leaf!
        assert_diff(
            "R3 P2#6: 3-cert Ed25519 chain (leaf->inter->root) verified via --cacert root_ca -> exit 0",
            ["--cacert", str(ca_crt), f"https://127.0.0.1:{srv_tls_chain3.port}/hello"],
            exact_rc=0,
        )
        assert_diff(
            "R3 P2#6: 3-cert chain with EXPIRED intermediate rejected -> exit 60",
            ["--cacert", str(ca_crt), f"https://127.0.0.1:{srv_tls_exp_inter.port}/hello"],
            exact_rc=60,
        )
        assert_diff(
            "R3 P2#6: 3-cert chain rejected with untrusted CA -> exit 60",
            ["--cacert", str(other_ca_crt), f"https://127.0.0.1:{srv_tls_chain3.port}/hello"],
            exact_rc=60,
        )
        # Direct pinned CA-signed leaf passed via `--cacert leaf.crt` (leaf.issuer != leaf.subject)
        d_rc, d_out, d_err = run_bin([str(DEWCURL), "-sS", "--cacert", str(leaf_crt), f"https://127.0.0.1:{srv_tls_ca_leaf.port}/hello"])
        _assert(d_rc == 0 and d_out == b"Hello from DewCurl test server!\n", f"R3 P2#6: direct pinned CA-signed leaf failed: rc={d_rc} out={d_out!r} err={d_err!r}")
        PASS_COUNT += 1

        # R3 P3 #7 & #8: Preserve redirect headers under `-iL`/`-IL` on subsequent error + `-w` metadata on exit 65
        assert_diff(
            "R3 P3#7+8: -iL -T - 307 piped emits 307 headers & updates -w num_redirects/url_effective on exit 65",
            ["-i", "-L", "-T", "-", "-w", "\nR=%{num_redirects} U=%{url_effective}", f"{base}/redir-307"],
            stdin_bytes=b"abc",
            exact_rc=65,
        )
        assert_diff(
            "R3 P3#7: -IL redirect to refused port emits received 302 headers before exit 7",
            ["-I", "-L", f"{base}/redir-refused?port={refused_port}"],
            exact_rc=7,
        )

        # R3 P3 #9: Header-only `-o missing/file` returns exit 23 under `-if` on 404 & `-IL --max-redirs 0`
        missing_out = str(tdir / "no_such_subdir" / "out.txt")
        assert_diff(
            "R3 P3#9: -if -o missing/file on 404 -> exit 23",
            ["-i", "-f", "-o", missing_out, f"{base}/404"],
            exact_rc=23,
        )
        assert_diff(
            "R3 P3#9: -IL --max-redirs 0 -o missing/file -> exit 23",
            ["-I", "-L", "--max-redirs", "0", "-o", missing_out, f"{base}/redir-302"],
            exact_rc=23,
        )

        # ====================================================================
        # Round 4 Permanent Regression Suite (ALL 7 Astra Findings: P1#1-2, P2#3-5, P3#6-7)
        # ====================================================================

        # R4 P1 #1: Early redirect (301/302/307) before any stdin bytes read must NOT fail with exit 65!
        for rcode in (301, 302, 307):
            p_er = subprocess.Popen(
                [str(DEWCURL), "-sS", "-L", "-m", "2.0", "-T", "-", f"{base}/early-redir-{rcode}"],
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
            )
            assert p_er.stdin is not None
            time.sleep(0.08)
            p_er.stdin.write(b"DELAYED_EARLY_REDIR_OK")
            p_er.stdin.flush()
            p_er.stdin.close()
            out_er, err_er = p_er.communicate(timeout=3.0)
            _assert(
                p_er.returncode == 0 and b"BODY=DELAYED_EARLY_REDIR_OK\n" in out_er,
                f"R4 P1#1: early redirect {rcode} with delayed stdin failed: rc={p_er.returncode} out={out_er!r} err={err_er!r}",
            )
            PASS_COUNT += 1

        # R4 P1 #2: X.509 v3 BasicConstraints (`cA=FALSE`, `pathlen:0`) & KeyUsage (`keyCertSign`) enforcement!
        assert_diff(
            "R4 P1#2: Non-CA intermediate (cA=FALSE) rejected -> exit 60",
            ["--cacert", str(ca_crt), f"https://127.0.0.1:{srv_tls_nonca.port}/hello"],
            exact_rc=60,
        )
        assert_diff(
            "R4 P1#2: Valid 3-cert chain with pathlen:0 (0 intermediates below) -> exit 0",
            ["--cacert", str(ca_crt), f"https://127.0.0.1:{srv_tls_pl0_ok.port}/hello"],
            exact_rc=0,
        )
        assert_diff(
            "R4 P1#2: 4-cert chain violating pathLenConstraint=0 rejected -> exit 60",
            ["--cacert", str(ca_crt), f"https://127.0.0.1:{srv_tls_pl0_bad.port}/hello"],
            exact_rc=60,
        )
        assert_diff(
            "R4 P1#2: CA intermediate missing keyCertSign in KeyUsage rejected -> exit 60",
            ["--cacert", str(ca_crt), f"https://127.0.0.1:{srv_tls_noku.port}/hello"],
            exact_rc=60,
        )

        # R4 P2 #3: 15x 103 Early Hints + 100 Continue (16 interim responses!) must NOT abort upload (HTTP & HTTPS!)
        for proto_lbl, extra_flags, base_u in [("HTTP", [], base), ("HTTPS", ["-k"], sbase)]:
            p16 = subprocess.Popen(
                [str(DEWCURL), "-sS", "-m", "2.0", *extra_flags, "-H", "Expect: 100-continue", "-T", "-", f"{base_u}/upload-16x-1xx"],
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
            )
            assert p16.stdin is not None
            time.sleep(0.08)
            p16.stdin.write(b"AFTER_16X_1XX_OK")
            p16.stdin.flush()
            p16.stdin.close()
            out_16, err_16 = p16.communicate(timeout=3.0)
            _assert(
                p16.returncode == 0 and b"BODY=AFTER_16X_1XX_OK\n" in out_16,
                f"R4 P2#3 ({proto_lbl}): 16x 1xx upload failed: rc={p16.returncode} out={out_16!r} err={err_16!r}",
            )
            PASS_COUNT += 1

        # R4 P2 #4 & R4 P3 #7: Empty query (`URL/dir/?`, `URL?`) appends basename & `%{url_effective}` normalizes `/`!
        space_up = tdir / "file name.txt"
        space_up.write_bytes(b"SPACE_FILE_OK")
        assert_diff(
            "R4 P2#4: -T 'file name.txt' URL/dir/? appends basename & strips empty '?'",
            ["-T", str(space_up), "-w", "\nEFF=%{url_effective}", f"{base}/dir/?"],
        )
        assert_diff(
            "R4 P2#4: -T 'file name.txt' URL? appends /file%20name.txt",
            ["-T", str(space_up), "-w", "\nEFF=%{url_effective}", f"{base}?"],
        )
        assert_diff(
            "R4 P3#7: -T file http://host?x=1 normalizes %{url_effective} to http://host/?x=1",
            ["-T", str(up_a), "-w", "\nEFF=%{url_effective}", f"{base}?x=1"],
        )
        assert_diff(
            "R4 P3#7: GET http://host?x=1 normalizes %{url_effective} to http://host/?x=1",
            ["-w", "\nEFF=%{url_effective}", f"{base}?x=1"],
        )

        # R4 P2 #5: `-iL -o missing/file -X POST -T file` fails immediately after hop 1 (ONLY 1 request sent!)
        before_m = len(srv1.seen_paths)
        assert_diff(
            "R4 P2#5: -iL -o missing/file -X POST -T file on 302 -> exit 23 after 1 request",
            ["-i", "-L", "-o", missing_out, "-X", "POST", "-T", str(up_a), f"{base}/redir-302"],
            exact_rc=23,
        )
        _assert(
            len(srv1.seen_paths) == before_m + 2,
            f"R4 P2#5: expected 1 request per client (2 total), got {len(srv1.seen_paths) - before_m}",
        )

        # R4 P3 #6: Seekable stdin starting at nonzero offset (byte 4) rewinds to byte 0 on 307!
        off_f = tdir / "seek_off4.txt"
        off_f.write_bytes(b"0123ABCD")
        with open(off_f, "rb") as fp:
            fp.seek(4)
            p_off = subprocess.run(
                [str(DEWCURL), "-sS", "-L", "-T", "-", f"{base}/redir-307"],
                stdin=fp,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                timeout=5.0,
            )
        _assert(
            p_off.returncode == 0 and b"BODY=0123ABCD\n" in p_off.stdout,
            f"R4 P3#6: seekable stdin at offset 4 expected full 0123ABCD after rewind, got rc={p_off.returncode} out={p_off.stdout!r}",
        )
        PASS_COUNT += 1

        # ====================================================================
        # Round 5 Permanent Regression Suite (ALL 4 Astra Findings: P2#1-3, P3#4)
        # ====================================================================

        # R5 P2 #1: 64x 103 Early Hints + 307 in one write with delayed piped stdin -> exit 0!
        p64 = subprocess.Popen(
            [str(DEWCURL), "-sS", "-L", "-m", "2.0", "-T", "-", f"{base}/early-64x-103-307"],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        assert p64.stdin is not None
        time.sleep(0.08)
        p64.stdin.write(b"AFTER_64X_103_307_OK")
        p64.stdin.flush()
        p64.stdin.close()
        out_64, err_64 = p64.communicate(timeout=3.0)
        _assert(
            p64.returncode == 0 and b"BODY=AFTER_64X_103_307_OK\n" in out_64,
            f"R5 P2#1: 64x 103 + 307 failed: rc={p64.returncode} out={out_64!r} err={err_64!r}",
        )
        PASS_COUNT += 1

        # R5 P2 #2: 64x 103 Early Hints + 200 OK -> exit 0 matching /usr/bin/curl!
        assert_diff("R5 P2#2: 64x 103 Early Hints + 200 OK", [f"{base}/get-64x-103"])

        # R5 P2 #3: 103 Early Hints followed by EOF or timeout under -i/-I preserves 103 headers & -o missing/file -> exit 23!
        assert_diff(
            "R5 P2#3: -i 103 Early Hints followed by EOF preserves 103 headers + exit 52",
            ["-i", f"{base}/103-eof"],
            exact_rc=52,
        )
        assert_diff(
            "R5 P2#3: -I 103 Early Hints followed by EOF preserves 103 headers + exit 52",
            ["-I", f"{base}/103-eof"],
            exact_rc=52,
        )
        assert_diff(
            "R5 P2#3: -i -m 0.25 103 Early Hints followed by timeout preserves 103 headers + exit 28",
            ["-i", "-m", "0.25", f"{base}/103-timeout"],
            exact_rc=28,
        )
        assert_diff(
            "R5 P2#3: -i -o missing/file on 103+EOF -> exit 23 precedence",
            ["-i", "-o", missing_out, f"{base}/103-eof"],
            exact_rc=23,
        )
        assert_diff(
            "R5 P2#3: -i -m 0.5 -o missing/file on 103+timeout -> immediate exit 23 precedence",
            ["-i", "-m", "0.5", "-o", missing_out, f"{base}/103-timeout"],
            exact_rc=23,
        )

        # R5 P3 #4: Absolute redirect to empty-path `http://127.0.0.1:PORT` normalizes `%{url_effective}` to trailing `/`!
        assert_diff(
            "R5 P3#4: Absolute redirect http://host:port normalizes %{url_effective} to trailing /",
            ["-L", "-w", "\nEFF=%{url_effective}", f"{base}/redir-abs-empty-path"],
        )

        # ====================================================================
        # Round 6 Permanent Regression Suite (P2 #1 & P3 #2)
        # ====================================================================

        # R6 P2 #1: Deferred cleanup flush to `-o /dev/full` MUST NOT override existing transfer error (52/28)!
        assert_diff(
            "R6 P2#1: -i -o /dev/full on 103->EOF returns 52 (not 23)",
            ["-i", "-o", "/dev/full", f"{base}/103-eof"],
            exact_rc=52,
        )
        assert_diff(
            "R6 P2#1: -I -o /dev/full on 103->EOF returns 52 (not 23)",
            ["-I", "-o", "/dev/full", f"{base}/103-eof"],
            exact_rc=52,
        )
        assert_diff(
            "R6 P2#1: -i -m 0.25 -o /dev/full on 103->timeout returns 28 (not 23)",
            ["-i", "-m", "0.25", "-o", "/dev/full", f"{base}/103-timeout"],
            exact_rc=28,
        )

        # R6 P3 #2: Latest parsed 1xx status code reported in `%{http_code}` on EOF, timeout, and `-o missing/file`!
        assert_diff(
            "R6 P3#2: -w %{http_code} on 103->EOF reports 103",
            ["-w", "%{http_code}", f"{base}/103-eof"],
            exact_rc=52,
        )
        assert_diff(
            "R6 P3#2: -w %{http_code} on 103->timeout reports 103",
            ["-m", "0.25", "-w", "%{http_code}", f"{base}/103-timeout"],
            exact_rc=28,
        )
        assert_diff(
            "R6 P3#2: -i -o missing/file -w %{http_code} on 103->EOF reports 103 + exit 23",
            ["-i", "-o", missing_out, "-w", "%{http_code}", f"{base}/103-eof"],
            exact_rc=23,
        )
        # R7 P3 #3: Keep stdin write-end OPEN until after child exits to genuinely test delayed piped stdin on 103 + `-o missing/file`!
        p103_up = subprocess.Popen(
            [str(DEWCURL), "-sS", "-i", "-o", missing_out, "-m", "1.0", "-w", "%{http_code}", "-T", "-", f"{base}/upload-103-early-hints"],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        assert p103_up.stdin is not None and p103_up.stdout is not None and p103_up.stderr is not None
        rc_103u = p103_up.wait(timeout=3.0)
        try:
            p103_up.stdin.close()
        except OSError:
            pass
        out_103u = p103_up.stdout.read()
        err_103u = p103_up.stderr.read()
        _assert(
            rc_103u == 23 and out_103u == b"103",
            f"R6/R7 P3: delayed -T - 103 + -o missing/file expected rc=23 out=b'103', got rc={rc_103u} out={out_103u!r} err={err_103u!r}",
        )
        PASS_COUNT += 1

        # ====================================================================
        # Round 7 Permanent Regression Suite (P2 #1 & P3 #2)
        # ====================================================================

        # R7 P2 #1: Immediate body flush detects `/dev/full` ENOSPC (exit 23) before partial EOF (18) or stall timeout (28)!
        assert_diff(
            "R7 P2#1: -i -o /dev/full on CL=8193 + 8192B + EOF returns 23 (not 18)",
            ["-i", "-o", "/dev/full", f"{base}/partial-8192-eof"],
            exact_rc=23,
        )
        assert_diff(
            "R7 P2#1: -i -m 0.3 -o /dev/full on CL=8193 + 8192B + stall returns 23 (not 28)",
            ["-i", "-m", "0.3", "-o", "/dev/full", f"{base}/partial-8192-stall"],
            exact_rc=23,
        )

        # R7 P3 #2: Final parsed HTTP status recorded in `%{http_code}` BEFORE `DC_RESP_TE_BAD` (exit 61)!
        assert_diff(
            "R7 P3#2: 103 + 200 OK Transfer-Encoding: gzip -> exit 61 with %{http_code}=200",
            ["-w", "%{http_code}", f"{base}/103-then-200-gzip"],
            exact_rc=61,
        )
        assert_diff(
            "R7 P3#2: 103 + 302 Found Transfer-Encoding: gzip -> exit 61 with %{http_code}=302",
            ["-w", "%{http_code}", f"{base}/103-then-302-gzip"],
            exact_rc=61,
        )

        # ====================================================================
        # Round 8 Permanent Regression Suite (P2 #1 glibc-matching flush threshold & P3 #2 size_download)
        # ====================================================================

        assert_diff(
            "R8 P2#1: -i -o /dev/full on CL=2 + 1B + EOF returns 18 (not 23)",
            ["-i", "-o", "/dev/full", f"{base}/partial-1b-eof"],
            exact_rc=18,
        )
        assert_diff(
            "R8 P2#1: -i -m 0.25 -o /dev/full on CL=2 + 1B + stall returns 28 (not 23)",
            ["-i", "-m", "0.25", "-o", "/dev/full", f"{base}/partial-1b-stall"],
            exact_rc=28,
        )
        assert_diff(
            "R8 P2#1: -i -o /dev/full on chunked 1\\r\\n + 0B + EOF returns 18 (not 23)",
            ["-i", "-o", "/dev/full", f"{base}/partial-chk0-eof"],
            exact_rc=18,
        )
        assert_diff(
            "R8 P2#1: -i -m 0.25 -o /dev/full on chunked 1\\r\\n + 0B + stall returns 28 (not 23)",
            ["-i", "-m", "0.25", "-o", "/dev/full", f"{base}/partial-chk0-stall"],
            exact_rc=28,
        )
        assert_diff(
            "R8 P3#2: -i -o /dev/full -w %{size_download} on complete 1B CL reports 1 + exit 23",
            ["-i", "-o", "/dev/full", "-w", "%{size_download}", f"{base}/one-byte-cl"],
            exact_rc=23,
        )
        assert_diff(
            "R8 P3#2: -i -o /dev/full -w %{size_download} on complete 1B EOF reports 1 + exit 23",
            ["-i", "-o", "/dev/full", "-w", "%{size_download}", f"{base}/one-byte-eof"],
            exact_rc=23,
        )

        # ====================================================================
        # Round 9 Permanent Regression Suite (P2 #1 exact 4096 flush, P2 #2 pipe st_blksize, P3 #3 size_download 8192->0)
        # ====================================================================

        assert_diff(
            "R9 P2#1: -o /dev/full on CL=4097 + exact 4096B + EOF returns 23 (not 18)",
            ["-o", "/dev/full", f"{base}/partial-4096-eof"],
            exact_rc=23,
        )
        # R9 P2 #2: Closed pipe stdout (st_blksize=4096) with CL=5001 + 5000B returns 23 (not 18)!
        r_fd, w_fd = os.pipe()
        os.close(r_fd)
        try:
            p_cpipe_d = subprocess.run([str(DEWCURL), "-sS", f"{base}/partial-5000-eof"], stdout=w_fd, stderr=subprocess.PIPE, timeout=5.0)
            p_cpipe_c = subprocess.run([CURL, "-sS", f"{base}/partial-5000-eof"], stdout=w_fd, stderr=subprocess.PIPE, timeout=5.0)
        finally:
            os.close(w_fd)
        _assert(
            p_cpipe_d.returncode == p_cpipe_c.returncode == 23,
            f"R9 P2#2: closed pipe CL=5001 + 5000B expected rc=23, dew={p_cpipe_d.returncode} curl={p_cpipe_c.returncode}",
        )
        PASS_COUNT += 1

        # R9 P3 #3: -i -o /dev/full -w %{size_download} on 8192B fails during write -> reports 0 (while 1B reports 1)!
        assert_diff(
            "R9 P3#3: -i -o /dev/full -w %{size_download} on 8192B reports 0 + exit 23",
            ["-i", "-o", "/dev/full", "-w", "%{size_download}", f"{base}/exact-8192-cl"],
            exact_rc=23,
        )

        # ====================================================================
        # Round 10 Permanent Regression Suite (60B headers + 4036B body exact-fill buffering)
        # ====================================================================

        assert_diff(
            "R10 P2: -i -o /dev/full -w %{size_download} 60B hdr + 4036B body (CL=4097 EOF) -> 18 / 4036",
            ["-i", "-o", "/dev/full", "-w", "%{size_download}", f"{base}/r10-60h-4036b-eof"],
            exact_rc=18,
        )
        assert_diff(
            "R10 P2: -i -m 0.25 -o /dev/full -w %{size_download} 60B hdr + 4036B body (CL=4097 stall) -> 28 / 4036",
            ["-i", "-m", "0.25", "-o", "/dev/full", "-w", "%{size_download}", f"{base}/r10-60h-4036b-stall"],
            exact_rc=28,
        )
        assert_diff(
            "R10 P2: -i -o /dev/full -w %{size_download} 60B hdr + 4036B body (CL=4036 complete) -> 23 / 4036",
            ["-i", "-o", "/dev/full", "-w", "%{size_download}", f"{base}/r10-60h-4036b-complete"],
            exact_rc=23,
        )

    finally:
        srv1.close()
        srv2.close()
        srv_tls.close()
        srv_tls_slow.close()
        srv_tls_exp.close()
        srv_tls_fut.close()
        srv_tls_ca_leaf.close()
        srv_tls_exp_ca_leaf.close()
        srv_tls_chain3.close()
        srv_tls_exp_inter.close()
        srv_tls_nonca.close()
        srv_tls_pl0_ok.close()
        srv_tls_pl0_bad.close()
        srv_tls_noku.close()
        if srv_v6 is not None:
            srv_v6.close()

    return PASS_COUNT


# ============================================================================
# 2,100+ Fuzz Suite (Rejecting signals AND Dew runtime trap exit code 70!)
# ============================================================================

def run_fuzz_suite() -> int:
    rng = random.Random(0xDEADC0DE)
    fuzz_count = 0

    wire_payloads: list[bytes] = [
        b"",
        b"\r\n\r\n",
        b"GARBAGE",
        b"HTTP/1.1\r\n\r\n",
        b"HTTP/1.1 999 Bad\r\n\r\n",
        b"HTTP/1.1 099 Low\r\n\r\n",
        b"HTTP/2.0 200 OK\r\n\r\n",
        b"HTTP/1.1 200 OK\r\nContent-Length: -5\r\n\r\nhi",
        b"HTTP/1.1 200 OK\r\nContent-Length: 99999999999999999999999999\r\n\r\nhi",
        b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nContent-Length: 6\r\n\r\nhello",
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip\r\nContent-Length: 1\r\n\r\nx",
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked, gzip\r\n\r\n0\r\n\r\n",
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n",
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nZZZZ\r\n",
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nFFFFFFFFFFFFFFFFF\r\n",
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nabc",
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nabcdeXX0\r\n\r\n",
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n0\r\nBad-Trailer: 1",
        b"HTTP/1.1 100 Continue\r\n\r\n" * 20,
        b"HTTP/1.1 302 Found\r\nLocation: #here\r\n\r\n",
        b"HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1/\r\nX-Evil: 1\r\n\r\n",
        b"HTTP/1.1 302 Found\r\nLocation: ftp://bad/x\r\n\r\n",
        b"HTTP/1.1 200 OK\r\n" + (b"X-Pad: " + b"A" * 500 + b"\r\n") * 50 + b"\r\nOK",
        b"HTTP/1.1 200 OK\x00\r\nContent-Length: 0\r\n\r\n",
    ]
    while len(wire_payloads) < 700:
        kind = rng.randrange(5)
        if kind == 0:
            n = rng.randint(0, 256)
            wire_payloads.append(bytes(rng.getrandbits(8) for _ in range(n)))
        elif kind == 1:
            chunk_part = bytes(rng.choice(b"0123456789abcdefABCDEF;\r\n \tXYZ\x00") for _ in range(rng.randint(1, 128)))
            wire_payloads.append(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n" + chunk_part)
        elif kind == 2:
            cl_str = bytes(rng.choice(b"0123456789-+abcdef \t\x00") for _ in range(rng.randint(0, 30)))
            body_part = b"A" * rng.randint(0, 64)
            wire_payloads.append(b"HTTP/1.1 200 OK\r\nContent-Length: " + cl_str + b"\r\n\r\n" + body_part)
        elif kind == 3:
            st_line = bytes(rng.choice(b"HTTP/1.0123456789 \r\n\t\x00OK") for _ in range(rng.randint(1, 32)))
            wire_payloads.append(st_line + b"\r\n\r\nBODY")
        else:
            loc = bytes(rng.choice(b"http://127.0.0.1:80/a/b/../?x=1#f\r\n\x00 []") for _ in range(rng.randint(0, 40)))
            wire_payloads.append(b"HTTP/1.1 302 Found\r\nLocation: " + loc + b"\r\nContent-Length: 0\r\n\r\n")

    fsrv = FuzzRawServer(wire_payloads)
    try:
        def run_wire_case(i: int) -> None:
            p = subprocess.run(
                [str(DEWCURL), "-s", "-L", "--max-redirs", "2", "-m", "1", f"http://127.0.0.1:{fsrv.port}/{i}"],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=3.0,
            )
            if p.returncode not in ALLOWED_FUZZ_RCS:
                raise AssertionError(f"UNEXPECTED/TRAP rc={p.returncode} on wire fuzz case {i}")

        with concurrent.futures.ThreadPoolExecutor(max_workers=12) as ex:
            list(ex.map(run_wire_case, range(len(wire_payloads))))
        fuzz_count += len(wire_payloads)
    finally:
        fsrv.close()

    # 800 Malformed URL & CLI Fuzz Cases
    url_cases: list[list[str]] = []
    bad_urls = [
        "", ":", "://", "http://", "https://", "ftp://a.b/c", "http:///a",
        "http://[::1", "http://[]/", "http://[::1]:0/", "http://[::1]:65536/",
        "http://a:b/", "http://a:/", "http://user@/", "http://@host/",
        "http://127.0.0.1/a\r\nEvil: 1", "http://127.0.0.1/a\nB", "http://127.0.0.1/a b",
        "http://a" + ("b" * 10000) + ":0/",
    ]
    for u in bad_urls:
        url_cases.append(["-s", u])
    alphabet = ":/?#@[]0123456789abcdef.:-\r\n\t xyz%"
    while len(url_cases) < 800:
        u = "".join(rng.choice(alphabet) for _ in range(rng.randint(1, 60)))
        if "://" not in u and ":" not in u:
            u = "badscheme://" + u
        else:
            u = "http://[::1]:99999/" + u
        url_cases.append(["-s", u])

    def run_url_case(args: list[str]) -> None:
        p = subprocess.run(
            [str(DEWCURL), *args],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=2.0,
        )
        if p.returncode not in ALLOWED_FUZZ_RCS:
            raise AssertionError(f"UNEXPECTED/TRAP rc={p.returncode} on URL fuzz case {args!r}")

    with concurrent.futures.ThreadPoolExecutor(max_workers=12) as ex:
        list(ex.map(run_url_case, url_cases))
    fuzz_count += len(url_cases)

    # 600 Malformed DNS Wire Packet Fuzz Cases via pure-Dew compiled test binary
    dns_fuzz_src = r"""
#align(16)
static mut DFZ_PKT: [U8; 512] = zeroed

pub fn main() -> I32 {
    returns(_ => true)
    let pkt = addr_of_mut(DFZ_PKT);
    var addr20: [U8; 20] = zeroed;
    let ap = addr_of_mut(addr20);
    var state = 0x9E37_79B9_7F4A_7C15u64;
    var iter = 0u32;
    while iter < 600u32 {
        invariant iter <= 600u32
        decreases 600u32 - iter
        state = state * 6364136223846793005u64 + 1442695040888963407u64;
        let plen = usize_from_u64((state >> 32u64) % 256u64);
        var j = 0usize;
        while j < plen && j < 512usize {
            invariant j <= plen && j <= 512usize
            decreases 512usize - j
            state = state * 6364136223846793005u64 + 1442695040888963407u64;
            let b = u8_from_u32_trunc(u32_from_u64_trunc(state >> 48u64));
            if pkt != 0usize {
                prove pkt != 0usize && j < 512usize;
                // SAFETY:
                // Validity/Bounds: j < 512 == DFZ_PKT.len.
                // Alignment: 1-byte U8 store.
                // Aliasing: Single-threaded fuzzer buffer.
                // Context: Generating pseudo-random DNS fuzz packet.
                // Proof: j < 512 proved above.
                unsafe { raw_write::<U8>(pkt + j, b); }
            }
            j = j + 1usize;
        }
        if (iter & 1u32) == 0u32 && plen >= 14usize && pkt != 0usize {
            prove pkt != 0usize;
            // SAFETY:
            // Validity/Bounds: plen >= 14, offsets 0..14 < 512 == DFZ_PKT.len.
            // Alignment: 1-byte U8 stores.
            // Aliasing: Single-threaded fuzzer buffer.
            // Context: Injecting valid TXID/QR/QD/AN header to stress pointer-compression parser.
            // Proof: pkt != 0usize proved above.
            unsafe {
                raw_write::<U8>(pkt + 0usize, 0x12u8);
                raw_write::<U8>(pkt + 1usize, 0x34u8);
                raw_write::<U8>(pkt + 2usize, 0x81u8);
                raw_write::<U8>(pkt + 3usize, 0x80u8);
                raw_write::<U8>(pkt + 4usize, 0u8);
                raw_write::<U8>(pkt + 5usize, 1u8);
                raw_write::<U8>(pkt + 6usize, 0u8);
                raw_write::<U8>(pkt + 7usize, 3u8);
                raw_write::<U8>(pkt + 12usize, 0xC0u8);
                raw_write::<U8>(pkt + 13usize, u8_from_u32_trunc(iter & 31u32));
            }
        }
        let _ = dc_dns_parse_response(pkt, plen, 0x1234u32, DC_DNS_QTYPE_A, ap);
        let _ = dc_dns_parse_response(pkt, plen, 0x1234u32, DC_DNS_QTYPE_AAAA, ap);
        var mlist: [U8; 328] = zeroed;
        let _ = dc_dns_parse_response_all(pkt, plen, 0x1234u32, DC_DNS_QTYPE_A, addr_of_mut(mlist));
        let _ = dc_dns_parse_response_all(pkt, plen, 0x1234u32, DC_DNS_QTYPE_AAAA, addr_of_mut(mlist));
        let _ = dc_dns_skip_name(pkt, plen, 12usize);
        iter = iter + 1u32;
    }
    0i32
}
"""
    with tempfile.TemporaryDirectory() as td:
        tdir = pathlib.Path(td)
        fsrc = tdir / "dns_fuzz.dew"
        fbin = tdir / "dns_fuzz"
        fsrc.write_text(dns_fuzz_src, encoding="utf-8")
        subprocess.run(
            [
                "dew", "build", "--opt", "release", "--cpu=x86-64-v3", "--prove-strict",
                "-o", str(fbin),
                str(ROOT / "userspace/dewcurl/sys.dew"),
                str(ROOT / "userspace/dewcurl/dns.dew"),
                str(fsrc),
            ],
            check=True,
            timeout=30.0,
        )
        subprocess.run([str(fbin)], check=True, timeout=5.0)
    fuzz_count += 600

    return fuzz_count


def main() -> int:
    if not DEWCURL.is_file():
        print(f"ERROR: {DEWCURL} not built!", file=sys.stderr)
        return 1

    with tempfile.TemporaryDirectory() as td:
        tdir = pathlib.Path(td)
        t0 = time.monotonic()
        diff_n = run_differential_tests(tdir)
        t1 = time.monotonic()
        print(f"[test_dewcurl] PASS: {diff_n}/{diff_n} HTTP/1.1 + HTTPS TLS 1.3 differential & regression tests matched /usr/bin/curl ({t1 - t0:.2f}s)")

    t2 = time.monotonic()
    fuzz_n = run_fuzz_suite()
    t3 = time.monotonic()
    print(f"[test_dewcurl] PASS: {fuzz_n}/{fuzz_n} malformed HTTP/chunked/URL/DNS fuzz cases survived with 0 crashes, 0 hangs & 0 traps ({t3 - t2:.2f}s)")
    print(f"[test_dewcurl] TOTAL: {diff_n + fuzz_n} tests passed!")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
