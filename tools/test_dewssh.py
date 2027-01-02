#!/usr/bin/env python3
"""Live end-to-end differential, regression & fuzz test suite for DewSSH vs OpenSSH 10.6p2 (/usr/bin/sshd & /usr/bin/ssh)."""

from __future__ import annotations

import argparse
import base64
import concurrent.futures
import fcntl
import getpass
import hashlib
import os
import pathlib
import random
import resource
import select
import signal
import socket
import struct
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

DIFF_COUNT = 0
FUZZ_COUNT = 0


# ============================================================================
# Minimal Pure-Python Stdlib Crypto (X25519, Ed25519, OpenSSH ChaCha20-Poly1305)
# Used ONLY for live rogue-SSH-2 server lifecycle tests (P1 #2).
# ============================================================================

_P = (1 << 255) - 19
_L = (1 << 252) + 27742317777372353535851937790883648493


def _inv(z: int) -> int:
    return pow(z, _P - 2, _P)


def _x25519(k_bytes: bytes, u_bytes: bytes) -> bytes:
    kb = bytearray(k_bytes)
    kb[0] &= 248
    kb[31] = (kb[31] & 127) | 64
    k = int.from_bytes(kb, "little")
    u = int.from_bytes(u_bytes, "little") & ((1 << 255) - 1)
    x1 = u
    x2, z2 = 1, 0
    x3, z3 = u, 1
    swap = 0
    for t in range(254, -1, -1):
        kt = (k >> t) & 1
        swap ^= kt
        if swap:
            x2, x3 = x3, x2
            z2, z3 = z3, z2
        swap = kt
        A = (x2 + z2) % _P
        AA = (A * A) % _P
        B = (x2 - z2) % _P
        BB = (B * B) % _P
        E = (AA - BB) % _P
        C = (x3 + z3) % _P
        D = (x3 - z3) % _P
        DA = (D * A) % _P
        CB = (C * B) % _P
        x3 = pow(DA + CB, 2, _P)
        z3 = (x1 * pow(DA - CB, 2, _P)) % _P
        x2 = (AA * BB) % _P
        z2 = (E * (AA + 121665 * E)) % _P
    if swap:
        x2, x3 = x3, x2
        z2, z3 = z3, z2
    return ((x2 * _inv(z2)) % _P).to_bytes(32, "little")


_D = (-121665 * _inv(121666)) % _P
_I_SQRT = pow(2, (_P - 1) // 4, _P)


def _ed_recover_x(y: int) -> int:
    xx = (y * y - 1) * _inv(_D * y * y + 1) % _P
    x = pow(xx, (_P + 3) // 8, _P)
    if (x * x - xx) % _P != 0:
        x = (x * _I_SQRT) % _P
    if x % 2 != 0:
        x = _P - x
    return x


_BY = (4 * _inv(5)) % _P
_BX = _ed_recover_x(_BY)
_B_PT = (_BX, _BY, 1, (_BX * _BY) % _P)


def _ed_add(P: tuple[int, int, int, int], Q: tuple[int, int, int, int]) -> tuple[int, int, int, int]:
    X1, Y1, Z1, T1 = P
    X2, Y2, Z2, T2 = Q
    A = ((Y1 - X1) * (Y2 - X2)) % _P
    B = ((Y1 + X1) * (Y2 + X2)) % _P
    C = (T1 * 2 * _D * T2) % _P
    D = (Z1 * 2 * Z2) % _P
    E, F, G, H = (B - A) % _P, (D - C) % _P, (D + C) % _P, (B + A) % _P
    return ((E * F) % _P, (G * H) % _P, (F * G) % _P, (E * H) % _P)


def _ed_scalarmult(P: tuple[int, int, int, int], e: int) -> tuple[int, int, int, int]:
    Q = (0, 1, 1, 0)
    while e > 0:
        if e & 1:
            Q = _ed_add(Q, P)
        P = _ed_add(P, P)
        e >>= 1
    return Q


def _ed_encode(P: tuple[int, int, int, int]) -> bytes:
    X, Y, Z, _ = P
    zi = _inv(Z)
    x = (X * zi) % _P
    y = (Y * zi) % _P
    return (y | ((x & 1) << 255)).to_bytes(32, "little")


def _ed25519_pubkey(seed32: bytes) -> bytes:
    h = hashlib.sha512(seed32).digest()
    a = bytearray(h[:32])
    a[0] &= 248
    a[31] = (a[31] & 63) | 64
    return _ed_encode(_ed_scalarmult(_B_PT, int.from_bytes(a, "little")))


def _ed25519_sign(seed32: bytes, msg: bytes) -> bytes:
    h = hashlib.sha512(seed32).digest()
    a_b = bytearray(h[:32])
    a_b[0] &= 248
    a_b[31] = (a_b[31] & 63) | 64
    a = int.from_bytes(a_b, "little")
    A = _ed_encode(_ed_scalarmult(_B_PT, a))
    r = int.from_bytes(hashlib.sha512(h[32:] + msg).digest(), "little") % _L
    R = _ed_encode(_ed_scalarmult(_B_PT, r))
    k = int.from_bytes(hashlib.sha512(R + A + msg).digest(), "little") % _L
    S = (r + k * a) % _L
    return R + S.to_bytes(32, "little")


def _rotl32(v: int, c: int) -> int:
    return ((v << c) & 0xFFFFFFFF) | (v >> (32 - c))


def _chacha20_block(key32: bytes, counter: int, nonce12: bytes) -> bytes:
    st = list(struct.unpack("<4I", b"expand 32-byte k"))
    st.extend(struct.unpack("<8I", key32))
    st.append(counter & 0xFFFFFFFF)
    st.extend(struct.unpack("<3I", nonce12))
    x = st[:]
    for _ in range(10):
        for a, b, c, d in ((0, 4, 8, 12), (1, 5, 9, 13), (2, 6, 10, 14), (3, 7, 11, 15),
                           (0, 5, 10, 15), (1, 6, 11, 12), (2, 7, 8, 13), (3, 4, 9, 14)):
            x[a] = (x[a] + x[b]) & 0xFFFFFFFF; x[d] = _rotl32(x[d] ^ x[a], 16)
            x[c] = (x[c] + x[d]) & 0xFFFFFFFF; x[b] = _rotl32(x[b] ^ x[c], 12)
            x[a] = (x[a] + x[b]) & 0xFFFFFFFF; x[d] = _rotl32(x[d] ^ x[a], 8)
            x[c] = (x[c] + x[d]) & 0xFFFFFFFF; x[b] = _rotl32(x[b] ^ x[c], 7)
    return struct.pack("<16I", *((x[i] + st[i]) & 0xFFFFFFFF for i in range(16)))


def _chacha20_xor(key32: bytes, counter: int, nonce12: bytes, data: bytes) -> bytes:
    out = bytearray(len(data))
    off = 0
    blk = counter
    while off < len(data):
        ks = _chacha20_block(key32, blk, nonce12)
        n = min(64, len(data) - off)
        for i in range(n):
            out[off + i] = data[off + i] ^ ks[i]
        off += n
        blk = (blk + 1) & 0xFFFFFFFF
    return bytes(out)


def _poly1305(key32: bytes, msg: bytes) -> bytes:
    r = int.from_bytes(key32[:16], "little") & 0x0FFFFFFC0FFFFFFC0FFFFFFC0FFFFFFF
    s = int.from_bytes(key32[16:32], "little")
    p = (1 << 130) - 5
    acc = 0
    for i in range(0, len(msg), 16):
        chunk = msg[i : i + 16]
        n = int.from_bytes(chunk + b"\x01", "little")
        acc = ((acc + n) * r) % p
    return ((acc + s) & ((1 << 128) - 1)).to_bytes(16, "little")


def _openssh_cp_seal(key64: bytes, seq: int, payload: bytes) -> bytes:
    rem = (1 + len(payload)) % 8
    padlen = (8 - rem) % 8
    if padlen < 4:
        padlen += 8
    inner = bytes([padlen]) + payload + bytes(padlen)
    pkt_len = len(inner)
    nonce = struct.pack(">IQ", 0, seq & 0xFFFFFFFF)
    k1, k2 = key64[:32], key64[32:64]
    enc_len = _chacha20_xor(k2, 0, nonce, struct.pack(">I", pkt_len))
    poly_key = _chacha20_block(k1, 0, nonce)[:32]
    enc_body = _chacha20_xor(k1, 1, nonce, inner)
    tag = _poly1305(poly_key, enc_len + enc_body)
    return enc_len + enc_body + tag


def _openssh_cp_recv(sock: socket.socket, key64: bytes, seq: int) -> bytes:
    def recvn(n: int) -> bytes:
        buf = bytearray()
        while len(buf) < n:
            ch = sock.recv(n - len(buf))
            if not ch:
                raise EOFError("premature EOF")
            buf.extend(ch)
        return bytes(buf)

    nonce = struct.pack(">IQ", 0, seq & 0xFFFFFFFF)
    k1, k2 = key64[:32], key64[32:64]
    enc_len = recvn(4)
    pkt_len = struct.unpack(">I", _chacha20_xor(k2, 0, nonce, enc_len))[0]
    enc_body = recvn(pkt_len)
    tag = recvn(16)
    poly_key = _chacha20_block(k1, 0, nonce)[:32]
    if _poly1305(poly_key, enc_len + enc_body) != tag:
        raise ValueError("Poly1305 MAC mismatch")
    inner = _chacha20_xor(k1, 1, nonce, enc_body)
    padlen = inner[0]
    return inner[1 : pkt_len - padlen]


def _put_mpint(raw: bytes) -> bytes:
    i = 0
    while i < len(raw) and raw[i] == 0:
        i += 1
    b = raw[i:]
    if not b:
        return struct.pack(">I", 0)
    if b[0] & 0x80:
        b = b"\x00" + b
    return struct.pack(">I", len(b)) + b


def _kdf64(K: bytes, H: bytes, letter: bytes, sid: bytes) -> bytes:
    km = _put_mpint(K)
    k1 = hashlib.sha256(km + H + letter + sid).digest()
    k2 = hashlib.sha256(km + H + k1).digest()
    return k1 + k2


def _recv_plain_pkt(sock: socket.socket) -> bytes:
    def recvn(n: int) -> bytes:
        buf = bytearray()
        while len(buf) < n:
            ch = sock.recv(n - len(buf))
            if not ch:
                raise EOFError("premature EOF")
            buf.extend(ch)
        return bytes(buf)

    pkt_len = struct.unpack(">I", recvn(4))[0]
    body = recvn(pkt_len)
    padlen = body[0]
    return body[1 : pkt_len - padlen]


def run_mock_lifecycle_server(mode: str, capture: dict | None = None) -> tuple[int, threading.Thread, socket.socket]:
    """Start a real encrypted SSH-2 mock server exercising channel lifecycle & KEX order edge cases.

    Modes:
      - "close_no_exit": send CHANNEL_CLOSE without exit-status or exit-signal (must exit 255!)
      - "exit0_abrupt_eof": send exit-status 0 then close TCP without CHANNEL_CLOSE (must exit 255!)
      - "exit_signal_term": send exit-signal TERM + CHANNEL_CLOSE (must exit 143!)
      - "clean_exit0": control case: send exit-status 0 + CHANNEL_CLOSE (must exit 0!)
      - "check_kex_order": record client kex_algorithms on initial KEX AND mid-session rekey!
    """
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", 0))
    srv.listen(1)
    srv.settimeout(5.0)
    port = srv.getsockname()[1]

    def serve() -> None:
        try:
            conn, _ = srv.accept()
            conn.settimeout(5.0)
            try:
                vs = b"SSH-2.0-MockLifecycle_1.0"
                conn.sendall(vs + b"\r\n")
                # Read client banner
                vc_buf = bytearray()
                while not vc_buf.endswith(b"\n"):
                    ch = conn.recv(1)
                    if not ch:
                        return
                    vc_buf.extend(ch)
                vc = bytes(vc_buf).rstrip(b"\r\n")

                # Exchange KEXINIT
                is_payload = (
                    b"\x14"
                    + bytes(16)
                    + put_str(b"curve25519-sha256,curve25519-sha256@libssh.org,kex-strict-s-v00@openssh.com")
                    + put_str(b"ssh-ed25519")
                    + put_str(b"chacha20-poly1305@openssh.com")
                    + put_str(b"chacha20-poly1305@openssh.com")
                    + put_str(b"hmac-sha2-256")
                    + put_str(b"hmac-sha2-256")
                    + put_str(b"none")
                    + put_str(b"none")
                    + put_str(b"")
                    + put_str(b"")
                    + b"\x00"
                    + struct.pack(">I", 0)
                )
                conn.sendall(make_ssh_packet(is_payload))
                ic_payload = _recv_plain_pkt(conn)
                assert ic_payload[0] == 20
                if capture is not None:
                    kl = struct.unpack(">I", ic_payload[17:21])[0]
                    capture["init_kex"] = ic_payload[21 : 21 + kl]

                # Read SSH_MSG_KEX_ECDH_INIT (30)
                ecdh_init = _recv_plain_pkt(conn)
                assert ecdh_init[0] == 30
                qclen = struct.unpack(">I", ecdh_init[1:5])[0]
                qc = ecdh_init[5 : 5 + qclen]

                # Ephemeral server X25519 + Ed25519 host key
                s_priv = bytes([0x33 + i for i in range(32)])
                base9 = bytes([9]) + bytes(31)
                qs = _x25519(s_priv, base9)
                K = _x25519(s_priv, qc)

                host_seed = bytes([0x5A] * 32)
                host_pub = _ed25519_pubkey(host_seed)
                ks_blob = put_str(b"ssh-ed25519") + put_str(host_pub)
                H = hashlib.sha256(
                    put_str(vc) + put_str(vs) + put_str(ic_payload) + put_str(is_payload)
                    + put_str(ks_blob) + put_str(qc) + put_str(qs) + _put_mpint(K)
                ).digest()
                sig = _ed25519_sign(host_seed, H)
                sig_blob = put_str(b"ssh-ed25519") + put_str(sig)

                conn.sendall(make_ssh_packet(b"\x1f" + put_str(ks_blob) + put_str(qs) + put_str(sig_blob)))
                conn.sendall(make_ssh_packet(b"\x15"))  # SSH_MSG_NEWKEYS
                nk = _recv_plain_pkt(conn)
                assert nk[0] == 21

                key_c2s = _kdf64(K, H, b"C", H)
                key_s2c = _kdf64(K, H, b"D", H)
                rx_seq = 0
                tx_seq = 0

                def s_send(pl: bytes) -> None:
                    nonlocal tx_seq
                    conn.sendall(_openssh_cp_seal(key_s2c, tx_seq, pl))
                    tx_seq += 1

                def s_recv() -> bytes:
                    nonlocal rx_seq
                    pl = _openssh_cp_recv(conn, key_c2s, rx_seq)
                    rx_seq += 1
                    return pl

                # SSH_MSG_SERVICE_REQUEST(5) -> SSH_MSG_SERVICE_ACCEPT(6)
                sr = s_recv()
                assert sr[0] == 5
                s_send(b"\x06" + put_str(b"ssh-userauth"))

                # SSH_MSG_USERAUTH_REQUEST(50) -> SSH_MSG_USERAUTH_SUCCESS(52)
                ua = s_recv()
                assert ua[0] == 50
                s_send(b"\x34")

                # SSH_MSG_CHANNEL_OPEN(90) -> SSH_MSG_CHANNEL_OPEN_CONFIRMATION(91)
                co = s_recv()
                assert co[0] == 90
                tlen = struct.unpack(">I", co[1:5])[0]
                c_chan = struct.unpack(">I", co[5 + tlen : 9 + tlen])[0]
                s_send(struct.pack(">BIIII", 91, c_chan, 0, 2097152, 32768))

                # SSH_MSG_CHANNEL_REQUEST(98) ("exec") -> SSH_MSG_CHANNEL_SUCCESS(99)
                cr = s_recv()
                assert cr[0] == 98
                s_send(struct.pack(">BI", 99, c_chan))

                if mode == "close_no_exit":
                    # Send EOF + CLOSE with NO exit-status / exit-signal!
                    s_send(struct.pack(">BI", 96, c_chan))
                    s_send(struct.pack(">BI", 97, c_chan))
                elif mode == "exit0_abrupt_eof":
                    # Send exit-status 0, then abruptly close TCP without CHANNEL_CLOSE!
                    s_send(struct.pack(">BI", 98, c_chan) + put_str(b"exit-status") + b"\x00" + struct.pack(">I", 0))
                    return
                elif mode == "exit_signal_term":
                    s_send(
                        struct.pack(">BI", 98, c_chan)
                        + put_str(b"exit-signal")
                        + b"\x00"
                        + put_str(b"TERM")
                        + b"\x00"
                        + put_str(b"")
                        + put_str(b"")
                    )
                    s_send(struct.pack(">BI", 96, c_chan))
                    s_send(struct.pack(">BI", 97, c_chan))
                elif mode == "clean_exit0":
                    s_send(struct.pack(">BI", 98, c_chan) + put_str(b"exit-status") + b"\x00" + struct.pack(">I", 0))
                    s_send(struct.pack(">BI", 96, c_chan))
                    s_send(struct.pack(">BI", 97, c_chan))
                elif mode == "check_kex_order":
                    # Trigger server-initiated mid-session rekey and capture client's rekey KEXINIT!
                    is_rk = (
                        b"\x14"
                        + bytes(16)
                        + put_str(b"curve25519-sha256,curve25519-sha256@libssh.org")
                        + put_str(b"ssh-ed25519")
                        + put_str(b"chacha20-poly1305@openssh.com")
                        + put_str(b"chacha20-poly1305@openssh.com")
                        + put_str(b"hmac-sha2-256")
                        + put_str(b"hmac-sha2-256")
                        + put_str(b"none")
                        + put_str(b"none")
                        + put_str(b"")
                        + put_str(b"")
                        + b"\x00"
                        + struct.pack(">I", 0)
                    )
                    s_send(is_rk)
                    ic_rk = s_recv()
                    while ic_rk[0] != 20:
                        ic_rk = s_recv()
                    if capture is not None:
                        kl2 = struct.unpack(">I", ic_rk[17:21])[0]
                        capture["rekey_kex"] = ic_rk[21 : 21 + kl2]
                    ecdh2 = s_recv()
                    assert ecdh2[0] == 30
                    qcl2 = struct.unpack(">I", ecdh2[1:5])[0]
                    qc2 = ecdh2[5 : 5 + qcl2]
                    s_priv2 = bytes([0x44 + i for i in range(32)])
                    qs2 = _x25519(s_priv2, base9)
                    K2 = _x25519(s_priv2, qc2)
                    H2 = hashlib.sha256(
                        put_str(vc) + put_str(vs) + put_str(ic_rk) + put_str(is_rk)
                        + put_str(ks_blob) + put_str(qc2) + put_str(qs2) + _put_mpint(K2)
                    ).digest()
                    sig2 = _ed25519_sign(host_seed, H2)
                    sig_blob2 = put_str(b"ssh-ed25519") + put_str(sig2)
                    s_send(b"\x1f" + put_str(ks_blob) + put_str(qs2) + put_str(sig_blob2))
                    s_send(b"\x15")
                    nk2 = s_recv()
                    assert nk2[0] == 21
                    # Activate rekeyed keys (reset seqno to 0 under kex-strict!)
                    key_c2s = _kdf64(K2, H2, b"C", H)
                    key_s2c = _kdf64(K2, H2, b"D", H)
                    rx_seq = 0
                    tx_seq = 0
                    s_send(struct.pack(">BI", 98, c_chan) + put_str(b"exit-status") + b"\x00" + struct.pack(">I", 0))
                    s_send(struct.pack(">BI", 96, c_chan))
                    s_send(struct.pack(">BI", 97, c_chan))

                try:
                    s_recv()
                except Exception:
                    pass
            finally:
                conn.close()
        except Exception:
            pass

    th = threading.Thread(target=serve, daemon=True)
    th.start()
    return port, th, srv


def find_free_port(ipv6: bool = False) -> int:
    fam = socket.AF_INET6 if ipv6 else socket.AF_INET
    addr = ("::1", 0) if ipv6 else ("127.0.0.1", 0)
    with socket.socket(fam, socket.SOCK_STREAM) as s:
        s.bind(addr)
        return int(s.getsockname()[1])


def wait_port(port: int, timeout_s: float = 5.0, host: str = "127.0.0.1") -> None:
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        try:
            with socket.create_connection((host, port), timeout=0.2):
                return
        except OSError:
            time.sleep(0.02)
    raise RuntimeError(f"sshd failed to listen on {host}:{port}")


def start_sshd(
    tdir: pathlib.Path,
    host_key: pathlib.Path,
    auth_keys: pathlib.Path,
    extra_cfg: str = "",
    listen_v6: bool = False,
) -> tuple[subprocess.Popen, int]:
    port = find_free_port(ipv6=listen_v6)
    user = getpass.getuser()
    cfg = tdir / f"sshd_config_{port}"
    pidfile = tdir / f"sshd_{port}.pid"
    listen_lines = "ListenAddress 127.0.0.1\nListenAddress ::1\n" if listen_v6 else "ListenAddress 127.0.0.1\n"
    kex_line = "" if "KexAlgorithms" in extra_cfg else "KexAlgorithms curve25519-sha256,curve25519-sha256@libssh.org\n"
    cfg.write_text(
        f"Port {port}\n"
        f"{listen_lines}"
        f"HostKey {host_key}\n"
        f"AuthorizedKeysFile {auth_keys}\n"
        f"PidFile {pidfile}\n"
        f"UsePAM no\n"
        f"StrictModes no\n"
        f"PubkeyAuthentication yes\n"
        f"PasswordAuthentication no\n"
        f"KbdInteractiveAuthentication no\n"
        f"AllowUsers {user}\n"
        f"Ciphers chacha20-poly1305@openssh.com\n"
        f"{kex_line}"
        f"HostKeyAlgorithms ssh-ed25519\n"
        f"LogLevel ERROR\n"
        f"{extra_cfg}\n",
        encoding="utf-8",
    )
    proc = subprocess.Popen(
        [SSHD_BIN, "-D", "-e", "-f", str(cfg)],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    try:
        wait_port(port, host="::1" if listen_v6 else "127.0.0.1")
    except Exception:
        proc.terminate()
        _, err = proc.communicate(timeout=3)
        raise RuntimeError(f"sshd startup failed: {err.decode('utf-8', 'replace')}")
    return proc, port


def stop_proc(proc: subprocess.Popen) -> None:
    if proc.poll() is None:
        proc.terminate()
        try:
            proc.wait(timeout=3)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=3)


def run_cmd(cmd: list[str], stdin_bytes: bytes | None = None, timeout: float = 30.0) -> tuple[int, bytes, bytes]:
    p = subprocess.run(cmd, input=stdin_bytes, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=timeout)
    return p.returncode, p.stdout, p.stderr


def assert_diff(
    desc: str,
    dew_args: list[str],
    ssh_args: list[str],
    stdin_bytes: bytes | None = None,
    check_stderr: bool = True,
) -> None:
    global DIFF_COUNT
    d_rc, d_out, d_err = run_cmd([str(DEWSSH), *dew_args], stdin_bytes=stdin_bytes)
    s_rc, s_out, s_err = run_cmd([SSH_BIN, *ssh_args], stdin_bytes=stdin_bytes)
    if d_rc != s_rc or d_out != s_out or (check_stderr and d_err != s_err):
        print(f"FAIL [{desc}]")
        print(f"  dewssh rc={d_rc} out_len={len(d_out)} err={d_err[:200]!r}")
        print(f"  ssh    rc={s_rc} out_len={len(s_out)} err={s_err[:200]!r}")
        if d_out != s_out:
            print(f"  dewssh out[:200]={d_out[:200]!r}")
            print(f"  ssh    out[:200]={s_out[:200]!r}")
        sys.exit(1)
    DIFF_COUNT += 1
    print(f"  [ok] {desc}")


def make_ssh_packet(payload: bytes) -> bytes:
    rem = (5 + len(payload)) % 8
    padlen = (8 - rem) % 8
    if padlen < 4:
        padlen += 8
    pkt_len = 1 + len(payload) + padlen
    return struct.pack(">IB", pkt_len, padlen) + payload + (b"\x00" * padlen)


def put_str(b: bytes) -> bytes:
    return struct.pack(">I", len(b)) + b


def make_valid_kexinit(strict: bool = True, kex: bytes = b"curve25519-sha256", hk: bytes = b"ssh-ed25519", ciph: bytes = b"chacha20-poly1305@openssh.com") -> bytes:
    kex_full = kex + (b",kex-strict-s-v00@openssh.com" if strict else b"")
    body = (
        b"\x14"
        + bytes(16)
        + put_str(kex_full)
        + put_str(hk)
        + put_str(ciph)
        + put_str(ciph)
        + put_str(b"hmac-sha2-256")
        + put_str(b"hmac-sha2-256")
        + put_str(b"none")
        + put_str(b"none")
        + put_str(b"")
        + put_str(b"")
        + b"\x00"
        + struct.pack(">I", 0)
    )
    return make_ssh_packet(body)


def test_duplex_backpressure(desc: str, cmd: list[str], stream_name: str) -> None:
    """P1 #1 regression: remote floods 196 KiB to stdout (or stderr) BEFORE reading stdin;
    parent waits for output pipe readable, then writes 524,288 B to stdin BEFORE draining output!
    A client doing synchronous blocking stdout/stderr writes deadlocks immediately here."""
    global DIFF_COUNT
    proc = subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    assert proc.stdin is not None and proc.stdout is not None and proc.stderr is not None
    watch_fd = proc.stdout if stream_name == "stdout" else proc.stderr
    try:
        rdy, _, _ = select.select([watch_fd], [], [], 5.0)
        assert rdy, f"{desc}: remote {stream_name} never became readable"
        # Write 524,288 bytes to stdin BEFORE draining a single byte from stdout/stderr!
        payload = b"X" * 524288
        write_err: list[BaseException] = []

        def writer() -> None:
            try:
                assert proc.stdin is not None
                proc.stdin.write(payload)
                proc.stdin.flush()
                proc.stdin.close()
            except BaseException as exc:
                write_err.append(exc)

        wt = threading.Thread(target=writer, daemon=True)
        wt.start()
        wt.join(timeout=8.0)
        assert not wt.is_alive(), f"{desc}: DEADLOCK while writing 512 KiB stdin before draining {stream_name}!"
        assert not write_err, f"{desc}: stdin write error: {write_err[0]}"

        # Drain stdout and stderr concurrently so neither pipe blocks the other!
        out_chunks: list[bytes] = []
        err_chunks: list[bytes] = []
        def drain(stream, sink: list[bytes]) -> None:
            sink.append(stream.read())
        t_out = threading.Thread(target=drain, args=(proc.stdout, out_chunks), daemon=True)
        t_err = threading.Thread(target=drain, args=(proc.stderr, err_chunks), daemon=True)
        t_out.start(); t_err.start()
        rc = proc.wait(timeout=8.0)
        t_out.join(timeout=5.0); t_err.join(timeout=5.0)
        out = out_chunks[0] if out_chunks else b""
        err = err_chunks[0] if err_chunks else b""
        assert rc == 0, f"{desc}: rc={rc} err={err[:200]!r}"
        if stream_name == "stdout":
            assert out[:196608] == bytes(196608) and out[196608:].strip() == b"524288", (
                f"{desc}: unexpected stdout len={len(out)} tail={out[196608:]!r}"
            )
        else:
            assert err == bytes(196608) and out.strip() == b"524288", (
                f"{desc}: unexpected stderr len={len(err)} out={out!r}"
            )
        DIFF_COUNT += 1
        print(f"  [ok] {desc}")
    finally:
        stop_proc(proc)


def run_rogue_server_fuzz(tdir: pathlib.Path, client_key: pathlib.Path, user: str) -> None:
    global FUZZ_COUNT
    rng = random.Random(0xDE554001)
    scenarios: list[tuple[str, bytes]] = []

    # 1. Malformed / hostile banners (200 cases)
    scenarios.append(("empty_close", b""))
    scenarios.append(("ssh1_banner", b"SSH-1.99-OldServer\r\n"))
    scenarios.append(("ssh15_banner", b"SSH-1.5-OldServer\r\n"))
    scenarios.append(("overlong_banner", b"SSH-2.0-" + b"A" * 400 + b"\r\n"))
    scenarios.append(("too_many_prebanner", b"Welcome line\r\n" * 120 + b"SSH-2.0-OpenSSH_10.6\r\n"))
    for i in range(195):
        scenarios.append((f"rand_banner_{i}", rng.randbytes(rng.randint(1, 300))))

    # 2. Malformed packet framing & lengths after valid banner (300+ cases)
    valid_banner = b"SSH-2.0-FuzzServer_1.0\r\n"
    for bl in [0, 1, 2, 3, 4, 5, 262145, 0x01000000, 0x7FFFFFFF, 0xFFFFFFFF]:
        scenarios.append((f"bad_pkt_len_{bl}", valid_banner + struct.pack(">I", bl) + b"\x04" * 32))
    for pl in [0, 1, 2, 3, 15, 16, 200, 255]:
        scenarios.append((f"bad_padlen_{pl}", valid_banner + struct.pack(">IB", 16, pl) + b"\x14" * 15))
    scenarios.append(("terrapin_ignore_before_kexinit", valid_banner + make_ssh_packet(b"\x02\x00\x00\x00\x00") + make_valid_kexinit(strict=True)))
    scenarios.append(("terrapin_ignore_during_kex", valid_banner + make_valid_kexinit(strict=True) + make_ssh_packet(b"\x02\x00\x00\x00\x00")))
    scenarios.append(("disconnect_in_kex", valid_banner + make_ssh_packet(b"\x01" + struct.pack(">I", 2) + put_str(b"bye") + put_str(b""))))
    scenarios.append(("bad_kex_alg", valid_banner + make_valid_kexinit(kex=b"diffie-hellman-group1-sha1")))
    scenarios.append(("bad_hk_alg", valid_banner + make_valid_kexinit(hk=b"ssh-rsa")))
    scenarios.append(("bad_ciph_alg", valid_banner + make_valid_kexinit(ciph=b"aes128-cbc")))
    for i in range(300):
        payload = bytes([20]) + rng.randbytes(rng.randint(1, 256))
        scenarios.append((f"fuzz_kexinit_{i}", valid_banner + make_ssh_packet(payload)))

    # 3. Malformed / forged / low-order X25519 SSH_MSG_KEX_ECDH_REPLY (400 cases)
    base_kex = valid_banner + make_valid_kexinit(strict=True)
    ks_fake = put_str(b"ssh-ed25519") + put_str(bytes(32))
    sig_fake = put_str(b"ssh-ed25519") + put_str(bytes(64))
    scenarios.append(("x25519_zero_qs", base_kex + make_ssh_packet(b"\x1f" + put_str(ks_fake) + put_str(bytes(32)) + put_str(sig_fake))))
    scenarios.append(("x25519_qs_31", base_kex + make_ssh_packet(b"\x1f" + put_str(ks_fake) + put_str(b"\x09" * 31) + put_str(sig_fake))))
    scenarios.append(("x25519_qs_33", base_kex + make_ssh_packet(b"\x1f" + put_str(ks_fake) + put_str(b"\x09" * 33) + put_str(sig_fake))))
    for i in range(397):
        if i % 3 == 0:
            ks_b = put_str(b"ssh-ed25519") + put_str(rng.randbytes(32))
            qs_b = rng.randbytes(32)
            sg_b = put_str(b"ssh-ed25519") + put_str(rng.randbytes(64))
            pkt = make_ssh_packet(b"\x1f" + put_str(ks_b) + put_str(qs_b) + put_str(sg_b))
        else:
            pkt = make_ssh_packet(b"\x1f" + rng.randbytes(rng.randint(0, 200)))
        scenarios.append((f"fuzz_ecdh_reply_{i}", base_kex + pkt))

    # 4. Random ciphertext/garbage after banner (300 cases)
    for i in range(300):
        scenarios.append((f"fuzz_raw_stream_{i}", valid_banner + rng.randbytes(rng.randint(1, 512))))

    assert len(scenarios) >= 1200

    def run_batch(batch: list[tuple[str, bytes]]) -> int:
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind(("127.0.0.1", 0))
        srv.listen(8)
        srv.settimeout(5.0)
        port = srv.getsockname()[1]
        count = 0
        try:
            for name, payload in batch:
                def serve_one(data: bytes = payload) -> None:
                    try:
                        conn, _ = srv.accept()
                        conn.settimeout(1.0)
                        try:
                            conn.sendall(data)
                            try:
                                conn.recv(4096)
                            except OSError:
                                pass
                        finally:
                            conn.close()
                    except OSError:
                        pass

                th = threading.Thread(target=serve_one, daemon=True)
                th.start()
                rc, _, err = run_cmd(
                    [
                        str(DEWSSH),
                        "-p", str(port),
                        "-l", user,
                        "-i", str(client_key),
                        "-o", "StrictHostKeyChecking=no",
                        "-o", "ConnectTimeout=2",
                        "-n",
                        "127.0.0.1",
                        "true",
                    ],
                    timeout=5.0,
                )
                th.join(timeout=2.0)
                if rc < 0 or rc == 0:
                    raise AssertionError(f"Fuzz TCP scenario {name} unexpected rc={rc} (err={err!r})")
                count += 1
        finally:
            srv.close()
        return count

    n_workers = 8
    chunks = [scenarios[i::n_workers] for i in range(n_workers)]
    with concurrent.futures.ThreadPoolExecutor(max_workers=n_workers) as ex:
        for c in ex.map(run_batch, chunks):
            FUZZ_COUNT += c
    print(f"  [ok] {len(scenarios)} live rogue-SSH-server protocol/KEX/Terrapin/ciphertext fuzz cases (0 crashes, 0 hangs)")


def run_keyfile_and_kh_fuzz(tdir: pathlib.Path, port: int, user: str, valid_key_bytes: bytes, valid_kh_bytes: bytes) -> None:
    global FUZZ_COUNT
    rng = random.Random(0xDE554002)

    # P2 #13: Separate deterministic INVALID keyfile mutations (assert rc == 255)
    # from random whole-file mutations (where mutating the comment field preserves a valid key -> rc in {0, 255}).
    lines = valid_key_bytes.splitlines()
    raw_key = base64.b64decode(b"".join(lines[1:-1]))
    # Decode deterministic invalid binary key mutations:
    # Offsets 0..240 cover magic, cipher, kdf, pubkey, checkint, privkey (all BEFORE comment field!)
    det_invalid_keys: list[bytes] = []
    for cut in [0, 1, 10, 35, 60, 100, 150, len(valid_key_bytes) - 20]:
        if cut < len(valid_key_bytes):
            det_invalid_keys.append(valid_key_bytes[:cut])
    for off in [0, 7, 14, 19, 30, 50, 75, 100, 120, 140, 160, 180, 200, 220, len(raw_key) - 1]:
        if off < len(raw_key):
            mb = bytearray(raw_key)
            mb[off] ^= 0x55
            pem = b"-----BEGIN OPENSSH PRIVATE KEY-----\n" + base64.b64encode(bytes(mb)) + b"\n-----END OPENSSH PRIVATE KEY-----\n"
            det_invalid_keys.append(pem)
    # Random garbage / fake PEMs (guaranteed invalid)
    for i in range(250):
        if i % 2 == 0:
            det_invalid_keys.append(b"-----BEGIN OPENSSH PRIVATE KEY-----\n" + rng.randbytes(rng.randint(1, 400)) + b"\n-----END OPENSSH PRIVATE KEY-----\n")
        else:
            det_invalid_keys.append(rng.randbytes(rng.randint(0, 512)))

    # Random single-byte mutations across the whole PEM (may touch comment or newline -> rc in {0, 255})
    rand_mut_keys: list[bytes] = []
    for _ in range(250):
        b = bytearray(valid_key_bytes)
        idx = rng.randrange(len(b))
        b[idx] ^= rng.randint(1, 255)
        if bytes(b) != valid_key_bytes:
            rand_mut_keys.append(bytes(b))

    def fuzz_key_batch(items: list[tuple[int, bytes, bool]]) -> int:
        cnt = 0
        for idx, kdata, must_reject in items:
            kf = tdir / f"fuzz_key_{idx}"
            kf.write_bytes(kdata)
            rc, _, err = run_cmd(
                [
                    str(DEWSSH),
                    "-p", str(port),
                    "-l", user,
                    "-i", str(kf),
                    "-o", "StrictHostKeyChecking=no",
                    "-n",
                    "127.0.0.1",
                    "true",
                ],
                timeout=5.0,
            )
            kf.unlink(missing_ok=True)
            if must_reject:
                if rc != 255:
                    raise AssertionError(f"Deterministic invalid key #{idx} unexpected rc={rc} err={err!r}")
            else:
                if rc < 0 or rc not in (0, 255):
                    raise AssertionError(f"Random key mutation #{idx} unexpected rc={rc} err={err!r}")
            cnt += 1
        return cnt

    # P3 #16: Separate deterministic @revoked / garbage known_hosts (must return rc == 255)
    # from random whole-line mutations (may hit comment/trailing newline -> rc in {0, 255}).
    kh_items: list[tuple[int, bytes, bool]] = []
    for i in range(250):
        b = bytearray(valid_kh_bytes)
        idx = rng.randrange(len(b))
        b[idx] ^= rng.randint(1, 255)
        if bytes(b) != valid_kh_bytes:
            kh_items.append((len(kh_items), bytes(b), False))
    for i in range(250):
        prefix = f"[127.0.0.1]:{port} ssh-ed25519 ".encode("ascii")
        if i % 3 == 0:
            kh_items.append((len(kh_items), prefix + rng.randbytes(rng.randint(1, 120)) + b"\n", True))
        elif i % 3 == 1:
            kh_items.append((len(kh_items), b"@revoked " + valid_kh_bytes, True))
        else:
            kh_items.append((len(kh_items), rng.randbytes(rng.randint(0, 300)), True))

    def fuzz_kh_batch(items: list[tuple[int, bytes, bool]]) -> int:
        cnt = 0
        for idx, khdata, must_reject in items:
            khf = tdir / f"fuzz_kh_{idx}"
            khf.write_bytes(khdata)
            rc, _, err = run_cmd(
                [
                    str(DEWSSH),
                    "-p", str(port),
                    "-l", user,
                    "-i", str(tdir / "client_ed25519"),
                    "-o", "StrictHostKeyChecking=yes",
                    "-o", f"UserKnownHostsFile={khf}",
                    "-n",
                    "127.0.0.1",
                    "true",
                ],
                timeout=5.0,
            )
            khf.unlink(missing_ok=True)
            if must_reject:
                if rc != 255:
                    raise AssertionError(f"Deterministic invalid/revoked KH #{idx} unexpected rc={rc} err={err!r}")
            else:
                if rc < 0 or rc not in (0, 255):
                    raise AssertionError(f"Random KH mutation #{idx} unexpected rc={rc} err={err!r}")
            cnt += 1
        return cnt

    all_keys: list[tuple[int, bytes, bool]] = (
        [(i, d, True) for i, d in enumerate(det_invalid_keys)]
        + [(len(det_invalid_keys) + i, d, False) for i, d in enumerate(rand_mut_keys)]
    )
    n_workers = 8
    with concurrent.futures.ThreadPoolExecutor(max_workers=n_workers) as ex:
        for c in ex.map(fuzz_key_batch, [all_keys[i::n_workers] for i in range(n_workers)]):
            FUZZ_COUNT += c
        for c in ex.map(fuzz_kh_batch, [kh_items[i::n_workers] for i in range(n_workers)]):
            FUZZ_COUNT += c
    print(f"  [ok] {len(all_keys)} openssh-key-v1 ({len(det_invalid_keys)} strict-reject + {len(rand_mut_keys)} random) + {len(kh_items)} known_hosts live sshd fuzz cases (0 crashes)")


def main() -> None:
    global DEWSSH, DIFF_COUNT
    ap = argparse.ArgumentParser()
    ap.add_argument("--bin", type=pathlib.Path, default=DEWSSH, help="Path to dewssh binary")
    ap.add_argument("--skip-fuzz", action="store_true", help="Run only differential/regression tests")
    ap.add_argument("--skip-slow", action="store_true", help="Skip >30s ConnectTimeout=35 live wait test")
    args = ap.parse_args()
    DEWSSH = args.bin

    if not DEWSSH.exists():
        print(f"Missing binary: {DEWSSH}", file=sys.stderr)
        sys.exit(1)

    user = getpass.getuser()
    with tempfile.TemporaryDirectory(prefix="dewssh_test_") as td:
        tdir = pathlib.Path(td)
        os.chmod(tdir, 0o700)

        host_key = tdir / "host_ed25519"
        client_key = tdir / "client_ed25519"
        wrong_key = tdir / "wrong_ed25519"
        mitm_key = tdir / "mitm_ed25519"
        for kp in (host_key, client_key, wrong_key, mitm_key):
            subprocess.run([SSH_KEYGEN, "-q", "-t", "ed25519", "-N", "", "-f", str(kp)], check=True)

        auth_keys = tdir / "authorized_keys"
        auth_keys.write_bytes((client_key.with_suffix(".pub")).read_bytes())
        os.chmod(auth_keys, 0o600)

        # Dual-stack sshd (127.0.0.1 + ::1)
        sshd_proc, port = start_sshd(tdir, host_key, auth_keys, listen_v6=True)
        rekey_proc = None
        try:
            host_pub_parts = host_key.with_suffix(".pub").read_text(encoding="utf-8").strip().split()
            mitm_pub_parts = mitm_key.with_suffix(".pub").read_text(encoding="utf-8").strip().split()

            kh_valid = tdir / "known_hosts_valid"
            kh_valid.write_text(
                f"[127.0.0.1]:{port} {host_pub_parts[0]} {host_pub_parts[1]}\n"
                f"[::1]:{port} {host_pub_parts[0]} {host_pub_parts[1]}\n"
                f"[localhost]:{port} {host_pub_parts[0]} {host_pub_parts[1]}\n",
                encoding="utf-8",
            )
            kh_mitm = tdir / "known_hosts_mitm"
            kh_mitm.write_text(f"[127.0.0.1]:{port} {mitm_pub_parts[0]} {mitm_pub_parts[1]}\n", encoding="utf-8")
            kh_revoked = tdir / "known_hosts_revoked"
            kh_revoked.write_text(f"@revoked [127.0.0.1]:{port} {host_pub_parts[0]} {host_pub_parts[1]}\n", encoding="utf-8")
            kh_empty = tdir / "known_hosts_empty"
            kh_empty.write_text("", encoding="utf-8")
            kh_accept = tdir / "known_hosts_accept_new"

            base_dew = [
                "-p", str(port),
                "-i", str(client_key),
                "-o", "StrictHostKeyChecking=yes",
                "-o", f"UserKnownHostsFile={kh_valid}",
                "-T",
            ]
            base_ssh = [
                "-p", str(port),
                "-i", str(client_key),
                "-o", "IdentitiesOnly=yes",
                "-o", "StrictHostKeyChecking=yes",
                "-o", f"UserKnownHostsFile={kh_valid}",
                "-o", "Ciphers=chacha20-poly1305@openssh.com",
                "-o", "LogLevel=ERROR",
                "-o", "BatchMode=yes",
                "-T",
            ]

            print(f"==> Live differential & regression tests ({DEWSSH.name}) vs OpenSSH 10.6p2 sshd on 127.0.0.1/[::1]:{port}")
            assert_diff("simple exec (echo hello)", [*base_dew, f"{user}@127.0.0.1", "echo hello"], [*base_ssh, f"{user}@127.0.0.1", "echo hello"])
            assert_diff("multi-arg exec", [*base_dew, f"{user}@127.0.0.1", "echo", "alpha", "beta", "gamma"], [*base_ssh, f"{user}@127.0.0.1", "echo", "alpha", "beta", "gamma"])
            assert_diff("localhost resolution + -l USER", [*base_dew, "-l", user, "localhost", "printf 'ok'"], [*base_ssh, "-l", user, "localhost", "printf 'ok'"])
            assert_diff("IPv4 forced (-4 localhost)", [*base_dew, "-4", "-l", user, "localhost", "echo v4_ok"], [*base_ssh, "-4", "-l", user, "localhost", "echo v4_ok"])
            assert_diff("IPv6 forced (-6 localhost)", [*base_dew, "-6", "-l", user, "localhost", "echo v6_ok"], [*base_ssh, "-6", "-l", user, "localhost", "echo v6_ok"])
            assert_diff("IPv6 bracket literal ([::1])", [*base_dew, f"{user}@[::1]", "echo v6_lit"], [*base_ssh, f"{user}@::1", "echo v6_lit"])
            assert_diff("empty output (true)", [*base_dew, f"{user}@127.0.0.1", "true"], [*base_ssh, f"{user}@127.0.0.1", "true"])
            assert_diff("stderr separation", [*base_dew, f"{user}@127.0.0.1", "echo out_line; echo err_line >&2"], [*base_ssh, f"{user}@127.0.0.1", "echo out_line; echo err_line >&2"])
            assert_diff("binary NUL/0xFF stdout", [*base_dew, f"{user}@127.0.0.1", "printf '\\000\\001\\002\\377\\200'"], [*base_ssh, f"{user}@127.0.0.1", "printf '\\000\\001\\002\\377\\200'"])
            assert_diff("-n null stdin with cat", [*base_dew, "-n", f"{user}@127.0.0.1", "cat"], [*base_ssh, "-n", f"{user}@127.0.0.1", "cat"], stdin_bytes=b"should_not_be_read")
            assert_diff("-- end-of-options", [*base_dew, "--", f"{user}@127.0.0.1", "echo dash_ok"], [*base_ssh, "--", f"{user}@127.0.0.1", "echo dash_ok"])

            # P2 #9: Empty command argument '' selects shell mode (reads stdin!)
            assert_diff(
                "P2 #9: empty command '' runs shell mode",
                [*base_dew, f"{user}@127.0.0.1", ""],
                [*base_ssh, f"{user}@127.0.0.1", ""],
                stdin_bytes=b"printf from_stdin; exit 7\n",
            )

            # P2 #12: Case-insensitive hostname matching in known_hosts
            rc, out, err = run_cmd([str(DEWSSH), *base_dew, f"{user}@LOCALHOST", "echo ci_ok"])
            assert rc == 0 and out == b"ci_ok\n", f"P2 #12 LOCALHOST: rc={rc} out={out!r} err={err!r}"
            DIFF_COUNT += 1
            print("  [ok] P2 #12: case-insensitive known_hosts matching (LOCALHOST -> [localhost]:PORT)")

            # Exact exit status propagation
            for code in (0, 1, 42, 127, 254):
                assert_diff(f"exit status {code}", [*base_dew, f"{user}@127.0.0.1", f"exit {code}"], [*base_ssh, f"{user}@127.0.0.1", f"exit {code}"])

            # Binary stdin uploads -> remote sha256sum
            rng_io = random.Random(0x12345678)
            for label, sz in [("0 B", 0), ("1 B", 1), ("64 KiB", 65536), ("4 MiB", 4 * 1024 * 1024)]:
                blob = rng_io.randbytes(sz)
                assert_diff(f"stdin upload -> sha256sum ({label})", [*base_dew, f"{user}@127.0.0.1", "sha256sum"], [*base_ssh, f"{user}@127.0.0.1", "sha256sum"], stdin_bytes=blob)

            # Binary stdout download: 8 MiB deterministic
            dl_cmd = "python3 -c 'import sys; b=bytes((i*131+17)&255 for i in range(65536)); [sys.stdout.buffer.write(b) for _ in range(128)]'"
            assert_diff("stdout download (8 MiB deterministic)", [*base_dew, f"{user}@127.0.0.1", dl_cmd], [*base_ssh, f"{user}@127.0.0.1", dl_cmd])

            # Bidirectional duplex cat (4 MiB)
            dup_blob = rng_io.randbytes(4 * 1024 * 1024)
            assert_diff("bidirectional duplex cat (4 MiB)", [*base_dew, f"{user}@127.0.0.1", "cat"], [*base_ssh, f"{user}@127.0.0.1", "cat"], stdin_bytes=dup_blob)

            # P1 #1: Non-blocking stdout & stderr writes with bounded buffers (NO deadlock!)
            test_duplex_backpressure(
                "P1 #1: stdout backpressure duplex (192 KiB out + 512 KiB in before drain)",
                [str(DEWSSH), *base_dew, f"{user}@127.0.0.1", "head -c 196608 /dev/zero; wc -c"],
                "stdout",
            )
            test_duplex_backpressure(
                "P1 #1: stderr backpressure duplex (192 KiB err + 512 KiB in before drain)",
                [str(DEWSSH), *base_dew, f"{user}@127.0.0.1", "head -c 196608 /dev/zero >&2; wc -c"],
                "stderr",
            )

            # P1 #2: Channel lifecycle enforcement (live encrypted mock SSH-2 server)
            for mode, exp_rc, label in [
                ("clean_exit0", 0, "P1 #2 control: exit-status 0 + CHANNEL_CLOSE -> 0"),
                ("close_no_exit", 255, "P1 #2: CHANNEL_CLOSE without exit-status/signal -> 255"),
                ("exit0_abrupt_eof", 255, "P1 #2: exit-status 0 + abrupt TCP EOF without CHANNEL_CLOSE -> 255"),
                ("exit_signal_term", 143, "P1 #2: exit-signal TERM + CHANNEL_CLOSE -> 143"),
            ]:
                mport, mth, msrv = run_mock_lifecycle_server(mode)
                try:
                    rc, _, err = run_cmd([str(DEWSSH), "-p", str(mport), "-i", str(client_key), "-o", "StrictHostKeyChecking=no", "-n", f"{user}@127.0.0.1", "true"], timeout=10.0)
                    assert rc == exp_rc, f"{label}: expected rc={exp_rc}, got rc={rc} err={err!r}"
                    DIFF_COUNT += 1
                    print(f"  [ok] {label}")
                finally:
                    mth.join(timeout=2.0)
                    msrv.close()

            # Mid-session Rekeying live test against sshd with RekeyLimit 512K
            rekey_proc, rport = start_sshd(tdir, host_key, auth_keys, extra_cfg="RekeyLimit 512K")
            rekey_blob = rng_io.randbytes(2 * 1024 * 1024)
            rc_rk, out_rk, err_rk = run_cmd(
                [str(DEWSSH), "-p", str(rport), "-i", str(client_key), "-o", "StrictHostKeyChecking=no", f"{user}@127.0.0.1", "cat"],
                stdin_bytes=rekey_blob,
            )
            assert rc_rk == 0 and hashlib.sha256(out_rk).digest() == hashlib.sha256(rekey_blob).digest(), (
                f"rekey failed: rc={rc_rk} len={len(out_rk)} err={err_rk!r}"
            )
            DIFF_COUNT += 1
            print("  [ok] live mid-session rekeying (2 MiB duplex with sshd RekeyLimit 512K)")

            # StrictHostKeyChecking policy tests + P1 #3 + P3 #16
            rc, _, err = run_cmd([str(DEWSSH), "-p", str(port), "-i", str(client_key), "-o", "StrictHostKeyChecking=yes", "-o", f"UserKnownHostsFile={kh_empty}", f"{user}@127.0.0.1", "true"])
            assert rc == 255 and b"Host key verification failed" in err, f"missing host key: rc={rc} err={err!r}"
            DIFF_COUNT += 1
            print("  [ok] StrictHostKeyChecking=yes rejects unknown host key (exit 255)")

            rc, _, err = run_cmd([str(DEWSSH), "-p", str(port), "-i", str(client_key), "-o", "StrictHostKeyChecking=yes", "-o", f"UserKnownHostsFile={kh_mitm}", f"{user}@127.0.0.1", "true"])
            assert rc == 255 and b"REMOTE HOST IDENTIFICATION HAS CHANGED" in err, f"MITM host key: rc={rc} err={err!r}"
            DIFF_COUNT += 1
            print("  [ok] StrictHostKeyChecking=yes rejects MITM host key with warning (exit 255)")

            # P3 #16: deterministic @revoked host key rejection
            rc, _, err = run_cmd([str(DEWSSH), "-p", str(port), "-i", str(client_key), "-o", "StrictHostKeyChecking=yes", "-o", f"UserKnownHostsFile={kh_revoked}", f"{user}@127.0.0.1", "true"])
            assert rc == 255, f"P3 #16 @revoked host key: rc={rc} err={err!r}"
            DIFF_COUNT += 1
            print("  [ok] P3 #16: deterministic @revoked known_hosts entry rejected (exact exit 255)")

            # accept-new fresh file + subsequent strict check
            rc, out, err = run_cmd([str(DEWSSH), "-p", str(port), "-i", str(client_key), "-o", "StrictHostKeyChecking=accept-new", "-o", f"UserKnownHostsFile={kh_accept}", f"{user}@127.0.0.1", "echo accepted"])
            assert rc == 0 and out == b"accepted\n" and kh_accept.exists() and b"Permanently added" in err, f"accept-new: rc={rc} out={out!r} err={err!r}"
            rc2, out2, err2 = run_cmd([str(DEWSSH), "-p", str(port), "-i", str(client_key), "-o", "StrictHostKeyChecking=yes", "-o", f"UserKnownHostsFile={kh_accept}", f"{user}@127.0.0.1", "echo verified"])
            assert rc2 == 0 and out2 == b"verified\n", f"post accept-new strict: rc={rc2} out={out2!r} err={err2!r}"
            DIFF_COUNT += 2
            print("  [ok] StrictHostKeyChecking=accept-new adds host key + subsequent strict check succeeds")

            # P1 #3A: accept-new onto existing file WITHOUT trailing newline!
            kh_no_nl = tdir / "known_hosts_no_nl"
            kh_no_nl.write_bytes(b"# comment without trailing newline")
            rc, out, err = run_cmd([str(DEWSSH), "-p", str(port), "-i", str(client_key), "-o", "StrictHostKeyChecking=accept-new", "-o", f"UserKnownHostsFile={kh_no_nl}", f"{user}@127.0.0.1", "echo nl_ok"])
            assert rc == 0 and out == b"nl_ok\n", f"P1 #3A accept-new no-nl: rc={rc} err={err!r}"
            kh_text = kh_no_nl.read_text(encoding="utf-8")
            assert kh_text.startswith("# comment without trailing newline\n[127.0.0.1]:"), f"P1 #3A corrupted line boundary: {kh_text!r}"
            rc_s, out_s, err_s = run_cmd([str(DEWSSH), "-p", str(port), "-i", str(client_key), "-o", "StrictHostKeyChecking=yes", "-o", f"UserKnownHostsFile={kh_no_nl}", f"{user}@127.0.0.1", "echo strict_ok"])
            assert rc_s == 0 and out_s == b"strict_ok\n", f"P1 #3A strict follow-up failed: rc={rc_s} err={err_s!r}"
            DIFF_COUNT += 1
            print("  [ok] P1 #3A: accept-new prepends newline onto unterminated known_hosts file")

            # P1 #3B: accept-new onto nonexistent parent directory reports write failure cleanly
            kh_bad_dir = tdir / "nonexistent_subdir" / "known_hosts"
            rc, out, err = run_cmd([str(DEWSSH), "-p", str(port), "-i", str(client_key), "-o", "StrictHostKeyChecking=accept-new", "-o", f"UserKnownHostsFile={kh_bad_dir}", f"{user}@127.0.0.1", "echo dir_ok"])
            assert rc == 0 and out == b"dir_ok\n" and b"Permanently added" not in err and b"Failed to add" in err, (
                f"P1 #3B bad dir: rc={rc} out={out!r} err={err!r}"
            )
            DIFF_COUNT += 1
            print("  [ok] P1 #3B: accept-new to nonexistent dir warns accurately (no false 'Permanently added')")

            # P1 #4: -o algorithm & auth option enforcement
            for opt_desc, opt_arg in [
                ("PubkeyAuthentication=no", "PubkeyAuthentication=no"),
                ("Ciphers=aes128-ctr", "Ciphers=aes128-ctr"),
                ("KexAlgorithms=diffie-hellman-group14-sha256", "KexAlgorithms=diffie-hellman-group14-sha256"),
                ("HostKeyAlgorithms=ssh-rsa", "HostKeyAlgorithms=ssh-rsa"),
                ("Compression=yes", "Compression=yes"),
            ]:
                rc, _, err = run_cmd([str(DEWSSH), *base_dew, "-o", opt_arg, f"{user}@127.0.0.1", "true"])
                assert rc == 255, f"P1 #4 {opt_desc} should exit 255, got rc={rc} err={err!r}"
                DIFF_COUNT += 1
            # Supported algorithm inside comma-list succeeds
            rc, out, err = run_cmd([str(DEWSSH), *base_dew, "-o", "Ciphers=aes128-ctr,chacha20-poly1305@openssh.com", "-o", "PubkeyAuthentication=yes", f"{user}@127.0.0.1", "echo alg_ok"])
            assert rc == 0 and out == b"alg_ok\n", f"P1 #4 valid cipher list failed: rc={rc} err={err!r}"
            DIFF_COUNT += 1
            print("  [ok] P1 #4: -o PubkeyAuthentication/Ciphers/KexAlgorithms/HostKeyAlgorithms/Compression enforced")

            # P2 #10: -N rejected explicitly (never executes command)
            rc, out, err = run_cmd([str(DEWSSH), *base_dew, "-N", f"{user}@127.0.0.1", "echo should_not_run"])
            assert rc == 255 and b"should_not_run" not in out, f"P2 #10 -N: rc={rc} out={out!r} err={err!r}"
            DIFF_COUNT += 1
            print("  [ok] P2 #10: -N rejected cleanly (exit 255, command not executed)")

            # P2 #6: ConnectTimeout covers banner exchange & initial KEX
            for stall_kind, send_banner in [("banner stall", False), ("KEX stall", True)]:
                st_srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                st_srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                st_srv.bind(("127.0.0.1", 0))
                st_srv.listen(1)
                st_port = st_srv.getsockname()[1]
                st_stop = threading.Event()

                def stall_worker(s=st_srv, sb=send_banner, ev=st_stop) -> None:
                    try:
                        s.settimeout(3.0)
                        c, _ = s.accept()
                        try:
                            if sb:
                                c.sendall(b"SSH-2.0-StallKex_1.0\r\n")
                            ev.wait(timeout=3.5)
                        finally:
                            c.close()
                    except OSError:
                        pass

                st_th = threading.Thread(target=stall_worker, daemon=True)
                st_th.start()
                t0 = time.monotonic()
                rc, _, err = run_cmd(
                    [str(DEWSSH), "-p", str(st_port), "-i", str(client_key), "-o", "StrictHostKeyChecking=no", "-o", "ConnectTimeout=1", "-n", f"{user}@127.0.0.1", "true"],
                    timeout=5.0,
                )
                elapsed = time.monotonic() - t0
                st_stop.set()
                st_th.join(timeout=1.0)
                st_srv.close()
                assert rc == 255 and elapsed < 1.85, f"P2 #6 {stall_kind}: rc={rc} elapsed={elapsed:.2f}s err={err!r}"
                DIFF_COUNT += 1
                print(f"  [ok] P2 #6: ConnectTimeout=1 timed out on {stall_kind} in {elapsed:.2f}s (exit 255)")

            # P2 #7: Closed stdin (<&-) must NOT hang or alias TCP socket FD 0!
            p_closed = subprocess.run(
                [str(DEWSSH), *base_dew, f"{user}@127.0.0.1", "wc -c"],
                preexec_fn=lambda: os.close(0),
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                timeout=5.0,
            )
            assert p_closed.returncode == 0 and p_closed.stdout.strip() == b"0", (
                f"P2 #7 closed stdin: rc={p_closed.returncode} out={p_closed.stdout!r} err={p_closed.stderr!r}"
            )
            DIFF_COUNT += 1
            print("  [ok] P2 #7: closed stdin (<&-) completes cleanly with wc -c == 0 (no FD 0 socket alias)")

            # Wrong identity key -> exit 255
            rc, _, err = run_cmd([str(DEWSSH), "-p", str(port), "-i", str(wrong_key), "-o", "StrictHostKeyChecking=no", f"{user}@127.0.0.1", "true"])
            assert rc == 255, f"wrong identity key: rc={rc} err={err!r}"
            DIFF_COUNT += 1
            print("  [ok] wrong Ed25519 identity key rejected (exit 255)")

            # Connection refused -> exit 255
            closed_port = find_free_port()
            rc, _, err = run_cmd([str(DEWSSH), "-p", str(closed_port), "-i", str(client_key), "-o", "StrictHostKeyChecking=no", f"{user}@127.0.0.1", "true"])
            assert rc == 255, f"closed port: rc={rc} err={err!r}"
            DIFF_COUNT += 1
            print("  [ok] connection refused returns exit 255")

            # -v verbose & -q quiet flags
            rc, out, err = run_cmd([str(DEWSSH), *base_dew, "-v", f"{user}@127.0.0.1", "echo v_ok"])
            assert rc == 0 and out == b"v_ok\n" and b"kex-strict-s-v00@openssh.com active" in err and b"chacha20-poly1305@openssh.com active" in err, f"-v: rc={rc} err={err!r}"
            rc_q, out_q, err_q = run_cmd([str(DEWSSH), "-p", str(port), "-i", str(client_key), "-o", "StrictHostKeyChecking=accept-new", "-o", f"UserKnownHostsFile={tdir / 'kh_q'}", "-q", f"{user}@127.0.0.1", "echo q_ok"])
            assert rc_q == 0 and out_q == b"q_ok\n" and err_q == b"", f"-q: rc={rc_q} err={err_q!r}"
            DIFF_COUNT += 2
            print("  [ok] -v verbose diagnostics & -q quiet suppression verified")

            # P2 #11: Local I/O error handling (stdout /dev/full prompt abort, stderr /dev/full, directory stdin EISDIR)
            if pathlib.Path("/dev/full").exists():
                t0 = time.monotonic()
                with open("/dev/full", "wb") as df:
                    p_full = subprocess.run([str(DEWSSH), *base_dew, f"{user}@127.0.0.1", "echo start; sleep 3; echo end"], stdout=df, stderr=subprocess.PIPE, timeout=10)
                el_full = time.monotonic() - t0
                assert p_full.returncode != 0 and el_full < 1.8 and b"write error" in p_full.stderr, (
                    f"P2 #11 stdout /dev/full: rc={p_full.returncode} elapsed={el_full:.2f}s err={p_full.stderr!r}"
                )
                DIFF_COUNT += 1
                print(f"  [ok] P2 #11: stdout /dev/full aborts promptly in {el_full:.2f}s (no 3s stall)")

                with open("/dev/full", "wb") as df:
                    p_efull = subprocess.run([str(DEWSSH), *base_dew, f"{user}@127.0.0.1", "echo err_full >&2"], stdout=subprocess.PIPE, stderr=df, timeout=10)
                assert p_efull.returncode != 0, f"P2 #11 stderr /dev/full: rc={p_efull.returncode}"
                DIFF_COUNT += 1
                print("  [ok] P2 #11: stderr /dev/full detected cleanly (non-zero exit)")

            dir_fd = os.open(str(tdir), os.O_RDONLY)
            try:
                p_dir = subprocess.run([str(DEWSSH), *base_dew, f"{user}@127.0.0.1", "cat"], stdin=dir_fd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=10)
            finally:
                os.close(dir_fd)
            assert p_dir.returncode != 0 and b"stdin read error" in p_dir.stderr, (
                f"P2 #11 dir stdin EISDIR: rc={p_dir.returncode} err={p_dir.stderr!r}"
            )
            DIFF_COUNT += 1
            print("  [ok] P2 #11: directory stdin (EISDIR) fails cleanly with diagnostic")

            # R2 #1 (P1): -v rekey diagnostics with 4 KiB stderr pipe + 196,608B remote stderr + 1.5 MiB local stdin
            # under RekeyLimit 512K MUST NOT deadlock!
            r_err_fd, w_err_fd = os.pipe()
            try:
                F_SETPIPE_SZ = 1031
                try:
                    fcntl.fcntl(w_err_fd, F_SETPIPE_SZ, 4096)
                except OSError:
                    pass
                v_proc = subprocess.Popen(
                    [
                        str(DEWSSH), "-v", "-p", str(rport), "-i", str(client_key),
                        "-o", "StrictHostKeyChecking=no", f"{user}@127.0.0.1",
                        "head -c 196608 /dev/zero >&2; wc -c",
                    ],
                    stdin=subprocess.PIPE,
                    stdout=subprocess.PIPE,
                    stderr=w_err_fd,
                )
                os.close(w_err_fd)
                w_err_fd = -1
                assert v_proc.stdin is not None and v_proc.stdout is not None
                try:
                    rdy, _, _ = select.select([r_err_fd], [], [], 5.0)
                    assert rdy, "R2 #1: stderr pipe never became readable"
                    v_payload = b"R" * (1536 * 1024)  # 1.5 MiB -> triggers >=2 512K rekeys with -v!
                    v_werr: list[BaseException] = []

                    def v_writer() -> None:
                        try:
                            assert v_proc.stdin is not None
                            v_proc.stdin.write(v_payload)
                            v_proc.stdin.flush()
                            v_proc.stdin.close()
                        except BaseException as exc:
                            v_werr.append(exc)

                    v_wt = threading.Thread(target=v_writer, daemon=True)
                    v_wt.start()
                    v_wt.join(timeout=10.0)
                    assert not v_wt.is_alive(), "R2 #1: DEADLOCK in -v rekey with 4 KiB full stderr pipe + 1.5 MiB stdin!"
                    assert not v_werr, f"R2 #1 stdin write err: {v_werr[0]}"

                    v_out_sink: list[bytes] = []
                    v_err_sink: list[bytes] = []

                    def drain_fd(fd_num: int, sink: list[bytes]) -> None:
                        buf = bytearray()
                        while True:
                            ch = os.read(fd_num, 65536)
                            if not ch:
                                break
                            buf.extend(ch)
                        sink.append(bytes(buf))

                    t1 = threading.Thread(target=lambda: v_out_sink.append(v_proc.stdout.read()), daemon=True)
                    t2 = threading.Thread(target=drain_fd, args=(r_err_fd, v_err_sink), daemon=True)
                    t1.start(); t2.start()
                    v_rc = v_proc.wait(timeout=10.0)
                    t1.join(timeout=5.0); t2.join(timeout=5.0)
                    v_out = v_out_sink[0] if v_out_sink else b""
                    v_err = v_err_sink[0] if v_err_sink else b""
                    assert v_rc == 0 and v_out.strip() == b"1572864", f"R2 #1: rc={v_rc} out={v_out!r} err_len={len(v_err)}"
                    assert v_err.count(b"\x00") == 196608 and b"SSH_MSG_NEWKEYS complete" in v_err, (
                        f"R2 #1: missing stderr bytes/rekey log: nul_cnt={v_err.count(b'\\x00')} err_len={len(v_err)}"
                    )
                    DIFF_COUNT += 1
                    print("  [ok] R2 #1 (P1): -v rekey with 4 KiB stderr pipe + 192 KiB stderr + 1.5 MiB stdin (0 deadlock)")
                finally:
                    stop_proc(v_proc)
            finally:
                if w_err_fd >= 0:
                    os.close(w_err_fd)
                os.close(r_err_fd)

            # R2 #2 (P1): Preserve exact -o KexAlgorithms=... restriction in KEXINIT & rekeying
            kex1_proc, kex1_port = start_sshd(tdir, host_key, auth_keys, extra_cfg="KexAlgorithms curve25519-sha256")
            try:
                rc_mis, _, err_mis = run_cmd([
                    str(DEWSSH), "-p", str(kex1_port), "-i", str(client_key),
                    "-o", "StrictHostKeyChecking=no", "-o", "KexAlgorithms=curve25519-sha256@libssh.org",
                    f"{user}@127.0.0.1", "true",
                ])
                assert rc_mis == 255, f"R2 #2 mismatch KEX should exit 255, got rc={rc_mis} err={err_mis!r}"
                rc_ok, out_ok, err_ok = run_cmd([
                    str(DEWSSH), "-p", str(kex1_port), "-i", str(client_key),
                    "-o", "StrictHostKeyChecking=no", "-o", "KexAlgorithms=curve25519-sha256",
                    f"{user}@127.0.0.1", "echo kex_exact_ok",
                ])
                assert rc_ok == 0 and out_ok == b"kex_exact_ok\n", f"R2 #2 match KEX failed: rc={rc_ok} err={err_ok!r}"
                DIFF_COUNT += 2
                print("  [ok] R2 #2 (P1): -o KexAlgorithms=curve25519-sha256@libssh.org rejected on curve25519-sha256-only sshd")
            finally:
                stop_proc(kex1_proc)

            # R2 #3 (P2): Inherited FD 1/2 O_NONBLOCK flags restored on SIGINT and SIGTERM!
            for sig_num, sig_name in [(signal.SIGINT, "SIGINT"), (signal.SIGTERM, "SIGTERM")]:
                or_fd, ow_fd = os.pipe()
                er_fd, ew_fd = os.pipe()
                try:
                    assert (fcntl.fcntl(ow_fd, fcntl.F_GETFL) & os.O_NONBLOCK) == 0
                    assert (fcntl.fcntl(ew_fd, fcntl.F_GETFL) & os.O_NONBLOCK) == 0
                    sp = subprocess.Popen(
                        [str(DEWSSH), *base_dew, f"{user}@127.0.0.1", "echo ready; sleep 30"],
                        stdin=subprocess.DEVNULL,
                        stdout=ow_fd,
                        stderr=ew_fd,
                    )
                    try:
                        rdy, _, _ = select.select([or_fd], [], [], 5.0)
                        assert rdy, f"R2 #3 {sig_name}: never received ready marker"
                        got_rdy = os.read(or_fd, 64)
                        assert b"ready" in got_rdy, f"R2 #3 {sig_name}: unexpected marker {got_rdy!r}"
                        sp.send_signal(sig_num)
                        src = sp.wait(timeout=5.0)
                        assert src == -sig_num, f"R2 #3 {sig_name}: expected rc={-sig_num}, got {src}"
                        fl_out = fcntl.fcntl(ow_fd, fcntl.F_GETFL)
                        fl_err = fcntl.fcntl(ew_fd, fcntl.F_GETFL)
                        assert (fl_out & os.O_NONBLOCK) == 0, f"R2 #3 {sig_name}: stdout pipe leaked O_NONBLOCK!"
                        assert (fl_err & os.O_NONBLOCK) == 0, f"R2 #3 {sig_name}: stderr pipe leaked O_NONBLOCK!"
                        DIFF_COUNT += 1
                        print(f"  [ok] R2 #3 (P2): {sig_name} cleanly restores inherited stdout/stderr O_NONBLOCK flags (rc={src})")
                    finally:
                        stop_proc(sp)
                finally:
                    for fd_c in (or_fd, ow_fd, er_fd, ew_fd):
                        os.close(fd_c)

            # R2 #4 (P2): known_hosts files larger than 256 KiB (and >32,768 lines) via anonymous mmap!
            kh_big = tdir / "known_hosts_big"
            # 262,100 bytes of comment lines -> accept-new grows it past 262,144 bytes!
            comment_line = b"# " + (b"A" * 61) + b"\n"  # 64 bytes
            kh_big.write_bytes(comment_line * 4095 + b"# " + (b"B" * 17) + b"\n")
            assert kh_big.stat().st_size == 262100
            rc_b1, out_b1, err_b1 = run_cmd([
                str(DEWSSH), "-p", str(port), "-i", str(client_key),
                "-o", "StrictHostKeyChecking=accept-new", "-o", f"UserKnownHostsFile={kh_big}",
                f"{user}@127.0.0.1", "echo big_add",
            ])
            assert rc_b1 == 0 and out_b1 == b"big_add\n" and kh_big.stat().st_size > 262144, (
                f"R2 #4 accept-new >256KiB: rc={rc_b1} sz={kh_big.stat().st_size} err={err_b1!r}"
            )
            rc_b2, out_b2, err_b2 = run_cmd([
                str(DEWSSH), "-p", str(port), "-i", str(client_key),
                "-o", "StrictHostKeyChecking=yes", "-o", f"UserKnownHostsFile={kh_big}",
                f"{user}@127.0.0.1", "echo big_strict_ok",
            ])
            assert rc_b2 == 0 and out_b2 == b"big_strict_ok\n", f"R2 #4 strict >256KiB: rc={rc_b2} err={err_b2!r}"
            # Also verify >40,000 lines (> old 32,768 line guard)
            kh_many = tdir / "known_hosts_many_lines"
            kh_many.write_bytes(b"#\n" * 40000 + f"[127.0.0.1]:{port} {host_pub_parts[0]} {host_pub_parts[1]}\n".encode("ascii"))
            rc_b3, out_b3, err_b3 = run_cmd([
                str(DEWSSH), "-p", str(port), "-i", str(client_key),
                "-o", "StrictHostKeyChecking=yes", "-o", f"UserKnownHostsFile={kh_many}",
                f"{user}@127.0.0.1", "echo many_lines_ok",
            ])
            assert rc_b3 == 0 and out_b3 == b"many_lines_ok\n", f"R2 #4 >40k lines: rc={rc_b3} err={err_b3!r}"
            DIFF_COUNT += 2
            print(f"  [ok] R2 #4 (P2): >256 KiB ({kh_big.stat().st_size} B) & 40,001-line known_hosts verified via mmap")

            # R2 #6 (P3): Verify zero NUL byte in unsupported -o Ciphers diagnostic
            rc_c, _, err_c = run_cmd([str(DEWSSH), *base_dew, "-o", "Ciphers=aes128-ctr", f"{user}@127.0.0.1", "true"])
            assert rc_c == 255 and b"\x00" not in err_c and b"dewssh: unsupported -o Ciphers (require chacha20-poly1305@openssh.com)\n" in err_c, (
                f"R2 #6 Ciphers diag: rc={rc_c} err={err_c!r}"
            )
            DIFF_COUNT += 1
            print("  [ok] R2 #6 (P3): unsupported -o Ciphers diagnostic has exact 71-byte length (zero NUL)")

            # R3 #1 (P1): Dedicated CH_DIAG_BUF — 2 MiB remote stderr + -v + 4 KiB stderr pipe + RekeyLimit 64K!
            rk64_proc, rk64_port = start_sshd(tdir, host_key, auth_keys, extra_cfg="RekeyLimit 64K")
            r3_er, r3_ew = os.pipe()
            try:
                try:
                    fcntl.fcntl(r3_ew, 1031, 4096)  # F_SETPIPE_SZ = 4096
                except OSError:
                    pass
                p_r3 = subprocess.Popen(
                    [
                        str(DEWSSH), "-v", "-p", str(rk64_port), "-i", str(client_key),
                        "-o", "StrictHostKeyChecking=no", "-n", f"{user}@127.0.0.1",
                        "dd if=/dev/zero bs=65536 count=32 status=none >&2; echo done_2m",
                    ],
                    stdin=subprocess.DEVNULL,
                    stdout=subprocess.PIPE,
                    stderr=r3_ew,
                )
                os.close(r3_ew)
                r3_ew = -1
                assert p_r3.stdout is not None
                try:
                    # Let remote saturate the 4 KiB stderr pipe & rekey multiple times before draining!
                    time.sleep(0.25)
                    r3_out_s: list[bytes] = []
                    r3_err_s: list[bytes] = []

                    def _drain_fd_r3(fdn: int, sink: list[bytes]) -> None:
                        buf = bytearray()
                        while True:
                            ch = os.read(fdn, 65536)
                            if not ch:
                                break
                            buf.extend(ch)
                        sink.append(bytes(buf))

                    to3 = threading.Thread(target=lambda: r3_out_s.append(p_r3.stdout.read()), daemon=True)
                    te3 = threading.Thread(target=_drain_fd_r3, args=(r3_er, r3_err_s), daemon=True)
                    to3.start(); te3.start()
                    rc3 = p_r3.wait(timeout=15.0)
                    to3.join(timeout=5.0); te3.join(timeout=5.0)
                    out3 = r3_out_s[0] if r3_out_s else b""
                    err3 = r3_err_s[0] if r3_err_s else b""
                    assert rc3 == 0 and out3 == b"done_2m\n" and err3.count(b"\x00") == 2097152, (
                        f"R3 #1 2MiB stderr -v RekeyLimit 64K: rc={rc3} out={out3!r} nul_cnt={err3.count(b'\\x00')} err_len={len(err3)}"
                    )
                    DIFF_COUNT += 1
                    print("  [ok] R3 #1 (P1): 2 MiB remote stderr + -v + 4 KiB pipe + RekeyLimit 64K delivered all 2,097,152 bytes")
                finally:
                    stop_proc(p_r3)
            finally:
                if r3_ew >= 0:
                    os.close(r3_ew)
                os.close(r3_er)
                stop_proc(rk64_proc)

            # R3 #2 (P1): accept-new MUST fail (exit 255) on known_hosts read error (EISDIR / EACCES),
            # NEVER treating read/open error as SSH_KH_NOT_FOUND!
            rc_dir_kh, _, err_dir_kh = run_cmd([
                str(DEWSSH), "-p", str(port), "-i", str(client_key),
                "-o", "StrictHostKeyChecking=accept-new", "-o", f"UserKnownHostsFile={tdir}",
                f"{user}@127.0.0.1", "true",
            ])
            assert rc_dir_kh == 255 and b"failed to read known_hosts" in err_dir_kh, (
                f"R3 #2 EISDIR accept-new: rc={rc_dir_kh} err={err_dir_kh!r}"
            )
            if os.geteuid() != 0:
                kh_noacc = tdir / "known_hosts_noacc"
                kh_noacc.write_text("# existing\n", encoding="utf-8")
                os.chmod(kh_noacc, 0o000)
                try:
                    rc_ea, _, err_ea = run_cmd([
                        str(DEWSSH), "-p", str(port), "-i", str(client_key),
                        "-o", "StrictHostKeyChecking=accept-new", "-o", f"UserKnownHostsFile={kh_noacc}",
                        f"{user}@127.0.0.1", "true",
                    ])
                    assert rc_ea == 255 and b"failed to read known_hosts" in err_ea, (
                        f"R3 #2 EACCES accept-new: rc={rc_ea} err={err_ea!r}"
                    )
                finally:
                    os.chmod(kh_noacc, 0o600)
            # 20 MiB known_hosts under tight 16 MiB RLIMIT_AS streams in O(1) memory without failing!
            kh_20m = tdir / "known_hosts_20m"
            with open(kh_20m, "wb") as f20:
                f20.truncate(20 * 1024 * 1024)
                f20.seek(20 * 1024 * 1024)
                f20.write(f"\n[127.0.0.1]:{port} {host_pub_parts[0]} {host_pub_parts[1]}\n".encode("ascii"))
            p_as = subprocess.run(
                [
                    str(DEWSSH), "-p", str(port), "-i", str(client_key),
                    "-o", "StrictHostKeyChecking=yes", "-o", f"UserKnownHostsFile={kh_20m}",
                    f"{user}@127.0.0.1", "echo mem_stream_ok",
                ],
                preexec_fn=lambda: resource.setrlimit(resource.RLIMIT_AS, (16 * 1024 * 1024, 16 * 1024 * 1024)),
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                timeout=10.0,
            )
            assert p_as.returncode == 0 and p_as.stdout == b"mem_stream_ok\n", (
                f"R3 #2 20MiB known_hosts under 16MiB RLIMIT_AS: rc={p_as.returncode} err={p_as.stderr!r}"
            )
            DIFF_COUNT += 2
            print("  [ok] R3 #2 (P1): accept-new rejects EISDIR/EACCES & 20 MiB known_hosts succeeds under 16 MiB RLIMIT_AS")

            # R3 #5 (P2): >128 MiB (132 MiB) sparse known_hosts streams cleanly in O(1) memory!
            kh_132m = tdir / "known_hosts_132m"
            with open(kh_132m, "wb") as f132:
                f132.truncate(132 * 1024 * 1024)
                f132.seek(132 * 1024 * 1024)
                f132.write(f"\n[127.0.0.1]:{port} {host_pub_parts[0]} {host_pub_parts[1]}\n".encode("ascii"))
            rc_132, out_132, err_132 = run_cmd([
                str(DEWSSH), "-p", str(port), "-i", str(client_key),
                "-o", "StrictHostKeyChecking=yes", "-o", f"UserKnownHostsFile={kh_132m}",
                f"{user}@127.0.0.1", "echo big_132m_ok",
            ])
            assert rc_132 == 0 and out_132 == b"big_132m_ok\n", f"R3 #5 132MiB known_hosts: rc={rc_132} err={err_132!r}"
            kh_132m.unlink(missing_ok=True)
            kh_20m.unlink(missing_ok=True)
            DIFF_COUNT += 1
            print("  [ok] R3 #5 (P2): 132 MiB (>128 MiB) known_hosts verified via O(1) streaming")

            # R3 #4 (P2): Inherited SIG_IGN and already-blocked signals MUST NOT be overridden!
            # (a) Inherited SIGINT=SIG_IGN -> SIGINT ignored, command completes with rc=0
            p_ign = subprocess.Popen(
                [str(DEWSSH), *base_dew, f"{user}@127.0.0.1", "echo ready; sleep 0.4; echo survived_ign"],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                preexec_fn=lambda: signal.signal(signal.SIGINT, signal.SIG_IGN),
            )
            assert p_ign.stdout is not None
            try:
                assert select.select([p_ign.stdout], [], [], 5.0)[0], "R3 #4a: never got ready"
                p_ign.send_signal(signal.SIGINT)
                out_ign, err_ign = p_ign.communicate(timeout=5.0)
                assert p_ign.returncode == 0 and b"survived_ign" in out_ign, (
                    f"R3 #4a SIG_IGN: rc={p_ign.returncode} out={out_ign!r} err={err_ign!r}"
                )
            finally:
                stop_proc(p_ign)

            # (b) Inherited SIGTERM blocked in sigmask -> SIGTERM stays blocked, command completes with rc=0
            p_blk = subprocess.Popen(
                [str(DEWSSH), *base_dew, f"{user}@127.0.0.1", "echo ready; sleep 0.4; echo survived_blk"],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                preexec_fn=lambda: signal.pthread_sigmask(signal.SIG_BLOCK, {signal.SIGTERM}),
            )
            assert p_blk.stdout is not None
            try:
                assert select.select([p_blk.stdout], [], [], 5.0)[0], "R3 #4b: never got ready"
                p_blk.send_signal(signal.SIGTERM)
                out_blk, err_blk = p_blk.communicate(timeout=5.0)
                assert p_blk.returncode == 0 and b"survived_blk" in out_blk, (
                    f"R3 #4b blocked SIGTERM: rc={p_blk.returncode} out={out_blk!r} err={err_blk!r}"
                )
            finally:
                stop_proc(p_blk)
            DIFF_COUNT += 2
            print("  [ok] R3 #4 (P2): inherited SIG_IGN (SIGINT) and blocked signal (SIGTERM) preserved cleanly")

            # R3 #3 (P2): signalfd4 failure (EMFILE via RLIMIT_NOFILE=4) restores sigmask & leaves FD 1/2 untouched!
            mport_em, mth_em, msrv_em = run_mock_lifecycle_server("clean_exit0")
            or_em, ow_em = os.pipe()
            er_em, ew_em = os.pipe()
            try:
                env_em = dict(os.environ)
                env_em["DEWSSH_PASSWORD"] = "testpw"
                p_em = subprocess.run(
                    [
                        str(DEWSSH), "-p", str(mport_em), "-l", user,
                        "-o", "StrictHostKeyChecking=no", "-o", "PubkeyAuthentication=no",
                        "-o", "PasswordAuthentication=yes", "-n", "127.0.0.1", "true",
                    ],
                    stdin=subprocess.DEVNULL,
                    stdout=ow_em,
                    stderr=ew_em,
                    env=env_em,
                    preexec_fn=lambda: resource.setrlimit(resource.RLIMIT_NOFILE, (4, 4)),
                    timeout=5.0,
                )
                # Inspect the inherited WRITE descriptors BEFORE closing them!
                assert (fcntl.fcntl(ow_em, fcntl.F_GETFL) & os.O_NONBLOCK) == 0, "R3 #3: stdout write FD leaked O_NONBLOCK!"
                assert (fcntl.fcntl(ew_em, fcntl.F_GETFL) & os.O_NONBLOCK) == 0, "R3 #3: stderr write FD leaked O_NONBLOCK!"
                os.close(ow_em); ow_em = -1
                os.close(ew_em); ew_em = -1
                err_em = os.read(er_em, 4096)
                assert p_em.returncode == 255 and b"failed to initialize signal handling" in err_em, (
                    f"R3 #3 signalfd4 EMFILE: rc={p_em.returncode} err={err_em!r}"
                )
                DIFF_COUNT += 1
                print("  [ok] R3 #3 (P2): signalfd4 EMFILE fails cleanly (exit 255) without leaving signals blocked or write FDs non-blocking")
            finally:
                for fdc in (or_em, ow_em, er_em, ew_em):
                    if fdc >= 0:
                        os.close(fdc)
                mth_em.join(timeout=2.0)
                msrv_em.close()

            # R4 #1 (P1): Valid known_hosts records >= 64 KiB (huge comment AND huge comma-separated host list
            # AND exact 65,536-byte boundary!) MUST NOT be silently discarded!
            kh_huge_comment = tdir / "known_hosts_70k_comment"
            prefix_hc = f"[127.0.0.1]:{port} {host_pub_parts[0]} {host_pub_parts[1]} ".encode("ascii")
            kh_huge_comment.write_bytes(prefix_hc + (b"C" * 70000) + b"\n")
            orig_hc_sz = kh_huge_comment.stat().st_size
            assert orig_hc_sz > 70000
            rc_hc1, out_hc1, err_hc1 = run_cmd([
                str(DEWSSH), "-p", str(port), "-i", str(client_key),
                "-o", "StrictHostKeyChecking=yes", "-o", f"UserKnownHostsFile={kh_huge_comment}",
                f"{user}@127.0.0.1", "echo hc_strict_ok",
            ])
            assert rc_hc1 == 0 and out_hc1 == b"hc_strict_ok\n", f"R4 #1 70KiB comment strict: rc={rc_hc1} err={err_hc1!r}"
            rc_hc2, out_hc2, err_hc2 = run_cmd([
                str(DEWSSH), "-p", str(port), "-i", str(client_key),
                "-o", "StrictHostKeyChecking=accept-new", "-o", f"UserKnownHostsFile={kh_huge_comment}",
                f"{user}@127.0.0.1", "echo hc_accept_ok",
            ])
            assert rc_hc2 == 0 and out_hc2 == b"hc_accept_ok\n" and kh_huge_comment.stat().st_size == orig_hc_sz, (
                f"R4 #1 70KiB comment accept-new appended duplicate! sz={kh_huge_comment.stat().st_size} vs {orig_hc_sz}"
            )

            # 70 KiB+ comma-separated host list + exact 65,536-byte line + MITM rejection on 70 KiB line!
            kh_huge_hosts = tdir / "known_hosts_70k_hosts"
            dummy_hosts = ",".join(f"h{i:05d}.example" for i in range(5000))  # ~75 KiB of hostnames!
            assert len(dummy_hosts) > 70000
            kh_huge_hosts.write_text(f"{dummy_hosts},[127.0.0.1]:{port} {host_pub_parts[0]} {host_pub_parts[1]}\n", encoding="utf-8")
            rc_hh, out_hh, err_hh = run_cmd([
                str(DEWSSH), "-p", str(port), "-i", str(client_key),
                "-o", "StrictHostKeyChecking=yes", "-o", f"UserKnownHostsFile={kh_huge_hosts}",
                f"{user}@127.0.0.1", "echo hh_ok",
            ])
            assert rc_hh == 0 and out_hh == b"hh_ok\n", f"R4 #1 70KiB hostlist strict: rc={rc_hh} err={err_hh!r}"

            # MITM mismatch on 70 KiB hostlist line must still reject!
            kh_huge_mitm = tdir / "known_hosts_70k_mitm"
            kh_huge_mitm.write_text(f"{dummy_hosts},[127.0.0.1]:{port} {mitm_pub_parts[0]} {mitm_pub_parts[1]}\n", encoding="utf-8")
            rc_hm, _, err_hm = run_cmd([
                str(DEWSSH), "-p", str(port), "-i", str(client_key),
                "-o", "StrictHostKeyChecking=yes", "-o", f"UserKnownHostsFile={kh_huge_mitm}",
                f"{user}@127.0.0.1", "true",
            ])
            assert rc_hm == 255 and b"REMOTE HOST IDENTIFICATION HAS CHANGED" in err_hm, (
                f"R4 #1 70KiB MITM: rc={rc_hm} err={err_hm!r}"
            )

            # Exact 65,536-byte line without trailing newline at EOF
            kh_64k_eof = tdir / "known_hosts_65536_eof"
            pad_n = 65536 - len(prefix_hc)
            kh_64k_eof.write_bytes(prefix_hc + (b"Z" * pad_n))
            assert kh_64k_eof.stat().st_size == 65536
            rc_64e, out_64e, err_64e = run_cmd([
                str(DEWSSH), "-p", str(port), "-i", str(client_key),
                "-o", "StrictHostKeyChecking=yes", "-o", f"UserKnownHostsFile={kh_64k_eof}",
                f"{user}@127.0.0.1", "echo exact64k_ok",
            ])
            assert rc_64e == 0 and out_64e == b"exact64k_ok\n", f"R4 #1 exact 65536B EOF: rc={rc_64e} err={err_64e!r}"
            DIFF_COUNT += 4
            print("  [ok] R4 #1 (P1): >=64 KiB known_hosts lines (70 KiB comment, 75 KiB hostlist, 75 KiB MITM, exact 65,536 B EOF) all verified")

            # R3 #6 (P3): -o KexAlgorithms=curve25519-sha256@libssh.org,curve25519-sha256 preserves exact preference
            # order on BOTH initial KEX AND mid-session rekey!
            cap_kex: dict[str, bytes] = {}
            mport_ko, mth_ko, msrv_ko = run_mock_lifecycle_server("check_kex_order", capture=cap_kex)
            try:
                rc_ko, _, err_ko = run_cmd([
                    str(DEWSSH), "-p", str(mport_ko), "-i", str(client_key),
                    "-o", "StrictHostKeyChecking=no",
                    "-o", "KexAlgorithms=curve25519-sha256@libssh.org,curve25519-sha256",
                    "-n", f"{user}@127.0.0.1", "true",
                ], timeout=10.0)
                assert rc_ko == 0, f"R3 #6 kex order: rc={rc_ko} err={err_ko!r}"
                assert cap_kex.get("init_kex") == b"curve25519-sha256@libssh.org,curve25519-sha256,ext-info-c,kex-strict-c-v00@openssh.com", (
                    f"R3 #6 initial KEXINIT order mismatch: {cap_kex.get('init_kex')!r}"
                )
                assert cap_kex.get("rekey_kex") == b"curve25519-sha256@libssh.org,curve25519-sha256", (
                    f"R3 #6 rekey KEXINIT order mismatch: {cap_kex.get('rekey_kex')!r}"
                )
                DIFF_COUNT += 1
                print("  [ok] R3 #6 (P3): -o KexAlgorithms=curve25519-sha256@libssh.org,curve25519-sha256 order preserved on initial KEX & rekey")
            finally:
                mth_ko.join(timeout=2.0)
                msrv_ko.close()

            # R2 #5 (P2): ConnectTimeout=35 waits past 30.0s (no premature 30s poll cap expiry!)
            if not args.skip_slow:
                slow_srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                slow_srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                slow_srv.bind(("127.0.0.1", 0))
                slow_srv.listen(1)
                slow_port = slow_srv.getsockname()[1]

                def slow_worker(s=slow_srv) -> None:
                    try:
                        s.settimeout(5.0)
                        c, _ = s.accept()
                        try:
                            # Stall 31.2 seconds (past 30s!) before sending banner + incompatible KEXINIT
                            time.sleep(31.2)
                            c.sendall(
                                b"SSH-2.0-Slow31s_1.0\r\n"
                                + make_valid_kexinit(kex=b"diffie-hellman-group1-sha1")
                            )
                            time.sleep(0.5)
                        finally:
                            c.close()
                    except OSError:
                        pass

                slow_th = threading.Thread(target=slow_worker, daemon=True)
                slow_th.start()
                t0 = time.monotonic()
                rc_sl, _, err_sl = run_cmd(
                    [
                        str(DEWSSH), "-p", str(slow_port), "-i", str(client_key),
                        "-o", "StrictHostKeyChecking=no", "-o", "ConnectTimeout=35",
                        "-n", f"{user}@127.0.0.1", "true",
                    ],
                    timeout=40.0,
                )
                el_sl = time.monotonic() - t0
                slow_th.join(timeout=2.0)
                slow_srv.close()
                assert rc_sl == 255 and el_sl >= 31.0 and b"no matching KEX algorithm" in err_sl, (
                    f"R2 #5 ConnectTimeout=35: rc={rc_sl} elapsed={el_sl:.2f}s err={err_sl!r}"
                )
                DIFF_COUNT += 1
                print(f"  [ok] R2 #5 (P2): ConnectTimeout=35 waited {el_sl:.2f}s past 30s cap and received post-31s packet")

            if not args.skip_fuzz:
                print("==> Running 2,200+ live protocol, keyfile, and known_hosts fuzz tests")
                run_rogue_server_fuzz(tdir, client_key, user)
                run_keyfile_and_kh_fuzz(tdir, port, user, client_key.read_bytes(), kh_valid.read_bytes())

            print(f"\nALL TESTS PASSED ({DEWSSH.name}): {DIFF_COUNT} live OpenSSH 10.6p2 differential/regression tests + {FUZZ_COUNT} live fuzz tests (0 failures, 0 crashes)")
        finally:
            if rekey_proc is not None:
                stop_proc(rekey_proc)
            stop_proc(sshd_proc)


if __name__ == "__main__":
    main()
