#!/usr/bin/env python3
"""Exhaustive differential correctness, regression & fuzz suite for DewSum vs GNU sha256sum/sha512sum + BLAKE3 reference."""

from __future__ import annotations

import itertools
import os
import pathlib
import random
import resource
import shutil
import stat
import struct
import subprocess
import sys
import tempfile

ROOT = pathlib.Path(__file__).resolve().parent.parent
DEWSUM = ROOT / "build" / "dewsum" / "dewsum"
DEWSUM_NOPROOF = ROOT / "build" / "dewsum" / "dewsum_noproof"
ENV_C = {**os.environ, "LC_ALL": "C"}

COUNTS = {
    "sha_diff": 0,
    "check_matrix": 0,
    "astra_regressions": 0,
    "sha_fuzz": 0,
    "b3_vectors": 0,
    "b3_fuzz": 0,
    "check_fuzz": 0,
}

SOURCES = [
    "userspace/dewcrypto/ct.dew",
    "userspace/dewcrypto/sha512.dew",
    "userspace/dewsum/sys.dew",
    "userspace/dewsum/sha256_shani.dew",
    "userspace/dewsum/blake3.dew",
    "userspace/dewsum/main.dew",
]


# ============================================================================
# Independent Pure-Python BLAKE3 Reference Implementation (Official Spec)
# ============================================================================
B3_IV = [
    0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A,
    0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19,
]
B3_MSG_PERM = [2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8]
B3_CHUNK_START = 1
B3_CHUNK_END = 2
B3_PARENT = 4
B3_ROOT = 8


def _rotr32(x: int, n: int) -> int:
    return ((x >> n) | ((x << (32 - n)) & 0xFFFFFFFF)) & 0xFFFFFFFF


def _b3_g(s: list[int], a: int, b: int, c: int, d: int, mx: int, my: int) -> None:
    s[a] = (s[a] + s[b] + mx) & 0xFFFFFFFF
    s[d] = _rotr32(s[d] ^ s[a], 16)
    s[c] = (s[c] + s[d]) & 0xFFFFFFFF
    s[b] = _rotr32(s[b] ^ s[c], 12)
    s[a] = (s[a] + s[b] + my) & 0xFFFFFFFF
    s[d] = _rotr32(s[d] ^ s[a], 8)
    s[c] = (s[c] + s[d]) & 0xFFFFFFFF
    s[b] = _rotr32(s[b] ^ s[c], 7)


def _b3_compress(cv: list[int], block: bytes, counter: int, blen: int, flags: int) -> list[int]:
    m = list(struct.unpack("<16I", block))
    s = list(cv) + B3_IV[:4] + [counter & 0xFFFFFFFF, (counter >> 32) & 0xFFFFFFFF, blen, flags]
    for r in range(7):
        _b3_g(s, 0, 4, 8, 12, m[0], m[1])
        _b3_g(s, 1, 5, 9, 13, m[2], m[3])
        _b3_g(s, 2, 6, 10, 14, m[4], m[5])
        _b3_g(s, 3, 7, 11, 15, m[6], m[7])
        _b3_g(s, 0, 5, 10, 15, m[8], m[9])
        _b3_g(s, 1, 6, 11, 12, m[10], m[11])
        _b3_g(s, 2, 7, 8, 13, m[12], m[13])
        _b3_g(s, 3, 4, 9, 14, m[14], m[15])
        if r < 6:
            m = [m[i] for i in B3_MSG_PERM]
    for i in range(8):
        s[i] ^= s[i + 8]
        s[i + 8] ^= cv[i]
    return s


def blake3_ref_hex(data: bytes, out_len: int = 32) -> str:
    cv_stack: list[list[int]] = []
    pos = 0
    chunk_ctr = 0
    n = len(data)
    while True:
        chunk = data[pos : pos + 1024]
        pos += len(chunk)
        cv = list(B3_IV)
        bcomp = 0
        rem = chunk
        while len(rem) > 64:
            fl = B3_CHUNK_START if bcomp == 0 else 0
            cv = _b3_compress(cv, rem[:64], chunk_ctr, 64, fl)[:8]
            bcomp += 1
            rem = rem[64:]
        fl = (B3_CHUNK_START if bcomp == 0 else 0) | B3_CHUNK_END
        pad = rem + b"\x00" * (64 - len(rem))
        if pos < n:
            cv = _b3_compress(cv, pad, chunk_ctr, len(rem), fl)[:8]
            chunk_ctr += 1
            tc = chunk_ctr
            while (tc & 1) == 0:
                left = cv_stack.pop()
                blk = struct.pack("<8I8I", *left, *cv)
                cv = _b3_compress(B3_IV, blk, 0, 64, B3_PARENT)[:8]
                tc >>= 1
            cv_stack.append(cv)
        else:
            if not cv_stack:
                root_cv, root_blk, root_blen, root_flags = cv, pad, len(rem), fl | B3_ROOT
            else:
                cur = _b3_compress(cv, pad, chunk_ctr, len(rem), fl)[:8]
                while len(cv_stack) > 1:
                    left = cv_stack.pop()
                    blk = struct.pack("<8I8I", *left, *cur)
                    cur = _b3_compress(B3_IV, blk, 0, 64, B3_PARENT)[:8]
                left0 = cv_stack.pop()
                root_cv = B3_IV
                root_blk = struct.pack("<8I8I", *left0, *cur)
                root_blen = 64
                root_flags = B3_PARENT | B3_ROOT
            out = bytearray()
            oc = 0
            while len(out) < out_len:
                words = _b3_compress(root_cv, root_blk, oc, root_blen, root_flags)
                out.extend(struct.pack("<16I", *words))
                oc += 1
            return bytes(out[:out_len]).hex()


def ensure_binaries() -> None:
    DEWSUM.parent.mkdir(parents=True, exist_ok=True)
    # Always rebuild BOTH strict and non-strict release binaries so neither can ever be stale!
    subprocess.run(
        ["dew", "build", "--opt", "release", "--cpu=x86-64-v3", "--prove-strict", "-o", str(DEWSUM), *SOURCES],
        cwd=ROOT,
        check=True,
    )
    subprocess.run(
        ["dew", "build", "--opt", "release", "--cpu=x86-64-v3", "-o", str(DEWSUM_NOPROOF), *SOURCES],
        cwd=ROOT,
        check=True,
    )


def run_cmd(
    cmd: list[str],
    stdin_bytes: bytes | None = None,
    stdout_file=None,
    timeout: float = 15.0,
    cwd: pathlib.Path | None = None,
) -> tuple[int, bytes, bytes]:
    p = subprocess.run(
        cmd,
        input=stdin_bytes,
        stdout=stdout_file if stdout_file is not None else subprocess.PIPE,
        stderr=subprocess.PIPE,
        env=ENV_C,
        timeout=timeout,
        cwd=cwd,
    )
    return p.returncode, (b"" if stdout_file is not None else p.stdout), p.stderr


def norm_err(err: bytes, prog_from: bytes, prog_to: bytes) -> bytes:
    lines = []
    for ln in err.splitlines(keepends=True):
        if ln.startswith(prog_from + b": "):
            ln = prog_to + b": " + ln[len(prog_from) + 2 :]
        if b"Try '" in ln:
            continue
        lines.append(ln)
    return b"".join(lines)


def assert_diff_gnu(
    desc: str,
    alg: str,
    ds_args: list[str],
    gnu_args: list[str],
    stdin_bytes: bytes | None = None,
    check_err_exact: bool = True,
    bucket: str = "sha_diff",
    quiet: bool = False,
    ds_bin: pathlib.Path | None = None,
    cwd: pathlib.Path | None = None,
) -> None:
    gnu_bin = "/usr/bin/sha512sum" if alg == "sha512" else "/usr/bin/sha256sum"
    gnu_name = b"sha512sum" if alg == "sha512" else b"sha256sum"
    bin_path = ds_bin if ds_bin is not None else DEWSUM
    ds_prog = bin_path.name.encode("ascii")

    d_rc, d_out, d_err = run_cmd([str(bin_path), *ds_args], stdin_bytes, cwd=cwd)
    g_rc, g_out, g_err = run_cmd([gnu_bin, *gnu_args], stdin_bytes, cwd=cwd)

    d_err_n = norm_err(d_err, ds_prog, gnu_name)
    g_err_n = norm_err(g_err, gnu_name, gnu_name)

    err_bad = (d_err_n != g_err_n) if check_err_exact else ((len(d_err) > 0) != (len(g_err) > 0))
    if d_rc != g_rc or d_out != g_out or err_bad:
        print(f"FAIL [{desc}]")
        print(f"  dewsum ({alg}): rc={d_rc} out={d_out[:240]!r} err={d_err[:240]!r}")
        print(f"  gnu    ({alg}): rc={g_rc} out={g_out[:240]!r} err={g_err[:240]!r}")
        sys.exit(1)
    COUNTS[bucket] += 1
    if not quiet:
        print(f"  [ok] {desc}")


def main() -> None:
    ensure_binaries()

    with tempfile.TemporaryDirectory() as td:
        d = pathlib.Path(td)

        # Create argv[0] symlinks for auto-detection tests
        sym_sha256 = d / "sha256sum"
        sym_sha512 = d / "sha512sum"
        sym_b3sum = d / "b3sum"
        sym_sha256.symlink_to(DEWSUM)
        sym_sha512.symlink_to(DEWSUM)
        sym_b3sum.symlink_to(DEWSUM)

        # Test files across critical boundaries
        f_empty = d / "empty.bin"; f_empty.write_bytes(b"")
        f_1b = d / "one.bin"; f_1b.write_bytes(b"A")
        f_55b = d / "b55.bin"; f_55b.write_bytes(bytes(i % 251 for i in range(55)))
        f_56b = d / "b56.bin"; f_56b.write_bytes(bytes(i % 251 for i in range(56)))
        f_64b = d / "b64.bin"; f_64b.write_bytes(bytes(i % 251 for i in range(64)))
        f_128b = d / "b128.bin"; f_128b.write_bytes(bytes(i % 251 for i in range(128)))
        f_64k = d / "f64k.bin"; f_64k.write_bytes(bytes((i * 131 + 7) & 0xFF for i in range(65536)))
        f_1m = d / "f1m.bin"; f_1m.write_bytes(bytes((i * 73 + 19) & 0xFF for i in range(1048576)))

        # Special filenames
        f_space = d / "hello world.txt"; f_space.write_bytes(b"hello world\n")
        f_bs = d / "back\\slash.txt"; f_bs.write_bytes(b"bs\n")
        f_nl = d / "line\nbreak\\and\rcr.txt"; f_nl.write_bytes(b"weird name\n")
        f_sq = d / "single'quote.txt"; f_sq.write_bytes(b"sq\n")
        f_dq = d / 'double"quote.txt'; f_dq.write_bytes(b"dq\n")
        f_colon = d / "has:colon.txt"; f_colon.write_bytes(b"colon\n")
        f_parens = d / "a(b)c.txt"; f_parens.write_bytes(b"parens\n")
        f_dashname = d / "-weird-dash.txt"; f_dashname.write_bytes(b"dash\n")

        f_unreadable = d / "noperm.txt"
        f_unreadable.write_bytes(b"secret")
        f_unreadable.chmod(0)

        print("==> 1. SHA-256 & SHA-512 Differential Tests vs GNU coreutils 9.12")
        for alg, flag in [("sha256", ["-a", "sha256"]), ("sha512", ["-a", "sha512"])]:
            for f in [f_empty, f_1b, f_55b, f_56b, f_64b, f_128b, f_64k, f_1m]:
                assert_diff_gnu(f"{alg}: file {f.name}", alg, [*flag, str(f)], [str(f)], quiet=True)
            sym = sym_sha512 if alg == "sha512" else sym_sha256
            assert_diff_gnu(f"{alg}: argv[0] auto-detect", alg, [str(f_1m)], [str(f_1m)], ds_bin=sym)
            assert_diff_gnu(f"{alg}: stdin empty", alg, [*flag], [], stdin_bytes=b"")
            assert_diff_gnu(f"{alg}: stdin explicit -", alg, [*flag, "-"], ["-"], stdin_bytes=b"streaming data\n" * 5000)
            if pathlib.Path("/proc/version").exists():
                assert_diff_gnu(f"{alg}: /proc/version", alg, [*flag, "/proc/version"], ["/proc/version"])
            assert_diff_gnu(f"{alg}: -b binary", alg, [*flag, "-b", str(f_64b)], ["-b", str(f_64b)])
            assert_diff_gnu(f"{alg}: -t text", alg, [*flag, "-t", str(f_64b)], ["-t", str(f_64b)])
            assert_diff_gnu(f"{alg}: --tag", alg, [*flag, "--tag", str(f_64b)], ["--tag", str(f_64b)])
            assert_diff_gnu(f"{alg}: --tag -b", alg, [*flag, "--tag", "-b", str(f_64b)], ["--tag", "-b", str(f_64b)])
            assert_diff_gnu(f"{alg}: -z zero", alg, [*flag, "-z", str(f_nl)], ["-z", str(f_nl)])
            assert_diff_gnu(f"{alg}: -- end of options", alg, [*flag, "--", str(f_dashname)], ["--", str(f_dashname)])
            for sf in [f_space, f_bs, f_nl, f_sq, f_dq, f_colon, f_parens]:
                assert_diff_gnu(f"{alg}: special {sf.name!r}", alg, [*flag, str(sf)], [str(sf)], quiet=True)
                assert_diff_gnu(f"{alg}: --tag special {sf.name!r}", alg, [*flag, "--tag", str(sf)], ["--tag", str(sf)], quiet=True)
                assert_diff_gnu(f"{alg}: -b special {sf.name!r}", alg, [*flag, "-b", str(sf)], ["-b", str(sf)], quiet=True)
                assert_diff_gnu(f"{alg}: -z special {sf.name!r}", alg, [*flag, "-z", str(sf)], ["-z", str(sf)], quiet=True)
            many_files = [str(f_64b), str(d / "no_such"), str(d), str(f_1b), str(f_empty)] + [str(f_1b)] * 45
            assert_diff_gnu(f"{alg}: 50+ operands with missing & dir", alg, [*flag, *many_files], many_files)
            long_path = str(d) + "/" + ("a" * 5000)
            assert_diff_gnu(f"{alg}: >4095B path ENAMETOOLONG", alg, [*flag, long_path], [long_path])
            if os.geteuid() != 0:
                assert_diff_gnu(f"{alg}: unreadable file", alg, [*flag, str(f_unreadable)], [str(f_unreadable)])
            for bad_opts in [
                ["-c", "--tag"], ["-c", "-z"], ["-c", "-b"], ["-c", "-t"], ["--tag", "-t"],
                ["--quiet"], ["--status"], ["-w"], ["--strict"], ["--ignore-missing"], ["-w", "--status"],
            ]:
                assert_diff_gnu(f"{alg}: conflict {bad_opts}", alg, [*flag, *bad_opts], bad_opts, stdin_bytes=b"", quiet=True)

        print("==> 2. Permanent Astra Round-1 P1 & P2 Regression Suite")
        # P1 #1: Both --prove-strict AND ordinary --opt release binaries match official BLAKE3 XOF vectors!
        for bin_label, bin_path in [("strict", DEWSUM), ("noproof", DEWSUM_NOPROOF)]:
            for xlen in [1, 16, 32, 45, 48, 64, 65, 131]:
                for payload in [b"", bytes(i % 251 for i in range(102400))]:
                    ref = blake3_ref_hex(payload, xlen)
                    rc, out, err = run_cmd([str(bin_path), "-a", "blake3", "-l", str(xlen)], stdin_bytes=payload)
                    assert rc == 0 and err == b"" and out.decode() == f"{ref}  -\n", (
                        f"P1 #1 FAIL ({bin_label} xlen={xlen} in={len(payload)}): out={out!r} ref={ref!r}"
                    )
                    COUNTS["astra_regressions"] += 1
        print("  [ok] P1 #1: strict & non-strict release binaries match official BLAKE3 XOF (1..131B)")

        # P1 #2: Embedded NUL rejected in BOTH escaped and unescaped GNU & BSD --tag checkfile records
        h_64b = subprocess.check_output(["/usr/bin/sha256sum", str(f_64b)], env=ENV_C).decode().split()[0]
        for desc_nul, nul_payload in [
            ("escaped GNU NUL", f"\\{h_64b}  {f_64b}\x00suffix\n".encode()),
            ("unescaped GNU NUL", f"{h_64b}  {f_64b}\x00suffix\n".encode()),
            ("BSD tag NUL", f"SHA256 ({f_64b}\x00suffix) = {h_64b}\n".encode()),
            ("escaped BSD tag NUL", f"\\SHA256 ({f_64b}\x00suffix) = {h_64b}\n".encode()),
        ]:
            rc, out, err = run_cmd([str(DEWSUM), "-c", "--strict"], stdin_bytes=nul_payload)
            assert rc == 1 and out == b"" and b"no properly formatted" in err, (
                f"P1 #2 FAIL ({desc_nul}): rc={rc} out={out!r} err={err!r}"
            )
            COUNTS["astra_regressions"] += 1
        print("  [ok] P1 #2: embedded NUL rejected across GNU & BSD checkfile formats")

        # P1 #3: GNU coreutils 9.12 exact whitespace grammar (BSD optional spaces + GNU tab-star / tab-space)
        zh256 = "0" * 64
        for desc_ws, payload_ws in [
            ("BSD no spaces mismatch", f"{h_64b}  {f_64b}\nSHA256({f_64b})={zh256}\n".encode()),
            ("BSD optional space before (", f"SHA256 ({f_64b})={h_64b}\n".encode()),
            ("BSD optional space after =", f"SHA256({f_64b})= {h_64b}\n".encode()),
            ("BSD optional space before =", f"SHA256({f_64b}) ={h_64b}\n".encode()),
            ("BSD double spaces before ( rejected", f"SHA256  ({f_64b})  =  {h_64b}\n".encode()),
            ("BSD tab before ( rejected", f"SHA256\t({f_64b}) = {h_64b}\n".encode()),
            ("BSD multi-space after = mismatch", f"{h_64b}  {f_64b}\nSHA256({f_64b})=  {zh256}\n".encode()),
            ("BSD tabs and spaces around =", f"SHA256({f_64b}) \t = \t {h_64b}\n".encode()),
            ("BSD multi-space before and after =", f"SHA256 ({f_64b})   =   {h_64b}\n".encode()),
            ("BSD empty filename with spaces", f"SHA256 () = {h_64b}\n".encode()),
            ("BSD empty filename no spaces", f"SHA256()={h_64b}\n".encode()),
            ("GNU 2sp then tab-star mismatch", f"{h_64b}  {f_64b}\n{zh256}\t*{f_64b}\n".encode()),
            ("GNU 2sp then tab-space mismatch", f"{h_64b}  {f_64b}\n{zh256}\t {f_64b}\n".encode()),
            ("GNU tab-star then 2sp mismatch", f"{h_64b}\t*{f_64b}\n{zh256}  {f_64b}\n".encode()),
        ]:
            assert_diff_gnu(
                f"P1 #3: {desc_ws}",
                "sha256",
                ["-a", "sha256", "-c"],
                ["-c"],
                stdin_bytes=payload_ws,
                bucket="astra_regressions",
                quiet=True,
            )
        print("  [ok] P1 #3: BSD optional spaces & GNU tab-star/tab-space match GNU 100%")

        # P1 #4: Immediate exit on stdout write error (/dev/full stops before /dev/zero; --help/--version write error)
        with open("/dev/full", "wb") as dfull:
            rc, _, err = run_cmd([str(DEWSUM), "-a", "blake3", "-l65536", "/dev/null", "/dev/zero"], stdout_file=dfull, timeout=2.0)
            assert rc == 1 and b"write error:" in err, f"P1 #4 FAIL (/dev/null /dev/zero): rc={rc} err={err!r}"
            COUNTS["astra_regressions"] += 1
            for flag_info in ["--help", "--version"]:
                rc_h, _, err_h = run_cmd([str(DEWSUM), flag_info], stdout_file=dfull, timeout=2.0)
                assert rc_h == 1 and b"write error:" in err_h, f"P1 #4 FAIL ({flag_info}): rc={rc_h} err={err_h!r}"
                COUNTS["astra_regressions"] += 1
        print("  [ok] P1 #4: immediate stop + stderr diagnostic on /dev/full write error")

        # P2 #5: Runtime CPUID SHA-NI fallback under qemu-x86_64-static -cpu max,-sha-ni (both strict & noproof!)
        qemu_bin = shutil.which("qemu-x86_64-static")
        if qemu_bin is not None:
            for bin_label, bin_path in [("strict", DEWSUM), ("noproof", DEWSUM_NOPROOF)]:
                for tf in [f_empty, f_64b, f_1m]:
                    gnu_out = subprocess.check_output(["/usr/bin/sha256sum", str(tf)], env=ENV_C)
                    rc_q, out_q, err_q = run_cmd([qemu_bin, "-cpu", "max,-sha-ni", str(bin_path), str(tf)])
                    assert rc_q == 0 and err_q == b"" and out_q == gnu_out, (
                        f"P2 #5 FAIL ({bin_label} {tf.name}): rc={rc_q} out={out_q!r} err={err_q!r}"
                    )
                    COUNTS["astra_regressions"] += 1
            print("  [ok] P2 #5: qemu-x86_64-static -cpu max,-sha-ni software SHA-256 fallback 100% clean")

        # P2 #8: Overlong -l / --length= / --length (>8192 digits never truncated!)
        long_123 = ("0" * 8190) + "123"
        ref_123 = blake3_ref_hex(b"", 123)
        for l_args in [
            ["-ab3", "-l", long_123],
            ["-ab3", f"-l{long_123}"],
            ["-ab3", f"--length={long_123}"],
            ["-ab3", "--length", long_123],
        ]:
            rc_l, out_l, err_l = run_cmd([str(DEWSUM), *l_args], stdin_bytes=b"")
            assert rc_l == 0 and err_l == b"" and out_l.decode() == f"{ref_123}  -\n", f"P2 #8 FAIL {l_args[:2]}: rc={rc_l} len={len(out_l)}"
            COUNTS["astra_regressions"] += 1
        for bad_l_args in [
            ["-ab3", "-l", long_123 + "x"],
            ["-ab3", f"--length={long_123}x"],
            ["-ab3", "-l0"],
            ["-ab3", "-l65537"],
        ]:
            rc_bl, _, err_bl = run_cmd([str(DEWSUM), *bad_l_args], stdin_bytes=b"")
            assert rc_bl == 1 and len(err_bl) > 0, f"P2 #8 bad length should fail: {bad_l_args[:2]}"
            COUNTS["astra_regressions"] += 1
        print("  [ok] P2 #8: overlong -l/--length (8193+ bytes) parsed without truncation")

        # Round-2 Item 2: GNU 1-char filenames ('*', ' ') & separator locking before unescape/stdin-dash
        r2_dir = d / "r2_sep"
        r2_dir.mkdir()
        (r2_dir / "f").write_bytes(b"abc")
        (r2_dir / "*").write_bytes(b"xyz")
        (r2_dir / " ").write_bytes(b"xyz")
        h_r2_f = subprocess.check_output(["/usr/bin/sha256sum", "f"], cwd=r2_dir, env=ENV_C).decode().split()[0]
        for desc_sep, sep_payload in [
            ("1-char '*' with tab separator", f"{h_r2_f}\t*\n{h_r2_f} f\n".encode()),
            ("1-char '*' with space separator", f"{h_r2_f} *\n{h_r2_f} f\n".encode()),
            ("1-char ' ' with space separator", f"{h_r2_f}  \n{h_r2_f} f\n".encode()),
            ("bad escape locks 2-char mode (then 1sp)", f"\\{h_r2_f}  \\x\n{h_r2_f} f\n".encode()),
            ("bad escape locks 2-char mode (then 2sp)", f"\\{h_r2_f}  \\x\n{h_r2_f}  f\n".encode()),
            ("stdin dash locks 2-char mode (then 1sp)", f"{h_r2_f}  -\n{h_r2_f} f\n".encode()),
            ("stdin dash locks 1-char mode (then 2sp)", f"{h_r2_f} -\n{h_r2_f}  f\n".encode()),
        ]:
            assert_diff_gnu(
                f"R2 #2: {desc_sep}",
                "sha256",
                ["-a", "sha256", "-c", "-w"],
                ["-c", "-w"],
                stdin_bytes=sep_payload,
                bucket="astra_regressions",
                quiet=True,
                cwd=r2_dir,
            )
        print("  [ok] R2 #2: 1-char '*'/' ' filenames & GNU separator-mode locking match GNU 100%")

        # Round-2 Item 3: Exhaustive 84-combination ordered precedence matrix for --quiet, --status, -w, --warn
        prec_payload = f"bad\n{h_64b}  {f_64b}\n{zh256}  {f_64b}\n".encode()
        flag_pool = ["--quiet", "--status", "-w", "--warn"]
        combo_count = 0
        for rlen in (1, 2, 3):
            for combo in itertools.product(flag_pool, repeat=rlen):
                prec_opts = ["-c", *combo]
                assert_diff_gnu(
                    f"R2 #3: precedence {prec_opts}",
                    "sha256",
                    ["-a", "sha256", *prec_opts],
                    prec_opts,
                    stdin_bytes=prec_payload,
                    bucket="astra_regressions",
                    quiet=True,
                )
                combo_count += 1
        assert combo_count == 84, f"Expected 84 combos, got {combo_count}"
        print(f"  [ok] R2 #3: all {combo_count}/84 ordered (--quiet/--status/-w/--warn) combinations match GNU 100%")

        # Round-2 Item 4: Overlong (>8192B) short-option bundles with inline & next-arg -l / -z
        ref_45 = blake3_ref_hex(b"", 45)
        bundle_inline = "-" + ("b" * 8190) + "l45"
        rc_bi, out_bi, err_bi = run_cmd([str(DEWSUM), "-ab3", bundle_inline], stdin_bytes=b"")
        assert rc_bi == 0 and err_bi == b"" and out_bi.decode() == f"{ref_45} *-\n", (
            f"R2 #4 inline bundle FAIL: rc={rc_bi} len={len(out_bi)} err={err_bi!r}"
        )
        COUNTS["astra_regressions"] += 1

        bundle_next = "-" + ("b" * 8195) + "l"
        ref_45_f = blake3_ref_hex(f_64b.read_bytes(), 45)
        rc_bn, out_bn, err_bn = run_cmd([str(DEWSUM), "-ab3", bundle_next, "45", str(f_64b)])
        assert rc_bn == 0 and err_bn == b"" and out_bn.decode() == f"{ref_45_f} *{f_64b}\n", (
            f"R2 #4 next-arg bundle FAIL: rc={rc_bn} out={out_bn!r} err={err_bn!r}"
        )
        COUNTS["astra_regressions"] += 1

        bundle_z = "-" + ("b" * 8195) + "z"
        assert_diff_gnu(
            "R2 #4: >8192B short bundle ending in -z",
            "sha256",
            ["-a", "sha256", bundle_z, str(f_64b)],
            [bundle_z, str(f_64b)],
            bucket="astra_regressions",
            quiet=True,
        )
        print("  [ok] R2 #4: overlong (>8192B) short-option bundles parsed without truncation in Pass 1 & Pass 2")

        # Round-3 P2: >8192B short-option bundle ending in -a (Pass 2) + OOM propagation under tight RLIMIT_AS
        bundle_a = "-" + ("b" * 8195) + "a"
        gnu_b_out = subprocess.check_output(["/usr/bin/sha256sum", "-b", str(f_64b)], env=ENV_C)
        rc_ba, out_ba, err_ba = run_cmd([str(DEWSUM), bundle_a, "sha256", str(f_64b)])
        assert rc_ba == 0 and err_ba == b"" and out_ba == gnu_b_out, (
            f"R3 -a bundle FAIL: rc={rc_ba} out={out_ba!r} err={err_ba!r}"
        )
        COUNTS["astra_regressions"] += 1

        chk_oom = d / "chk_oom.txt"
        chk_oom.write_bytes(f"{h_64b}  {f_64b}\n".encode() + (b"#" + b"x" * 99 + b"\n") * 1000)
        bundle_wa = "-" + ("w" * 65536) + "a"
        saw_oom_pass2 = False
        for lim_kb in range(2048, 2800, 32):
            def _set_as(lim=lim_kb * 1024):
                resource.setrlimit(resource.RLIMIT_AS, (lim, lim))

            p_oom = subprocess.run(
                [str(DEWSUM), "-c", str(chk_oom), bundle_wa, "sha256"],
                preexec_fn=_set_as,
                capture_output=True,
                env=ENV_C,
                timeout=10.0,
            )
            # Must NEVER misparse "sha256" as a filename when mmap fails in Pass 2!
            assert b"sha256: No such file" not in p_oom.stderr, (
                f"R3 OOM FAIL at {lim_kb}KB: misparsed 'sha256' as filename! err={p_oom.stderr!r}"
            )
            if p_oom.returncode == 1 and b"Cannot allocate memory" in p_oom.stderr and p_oom.stdout.endswith(b": OK\n"):
                saw_oom_pass2 = True
        assert saw_oom_pass2, "R3 OOM test did not trigger Pass-2 short_bundle_takes_next_mmap OOM path"
        COUNTS["astra_regressions"] += 1
        print("  [ok] R3 P2: Pass-2 short_bundle_takes_next_mmap OOM propagates cleanly (Cannot allocate memory, exit 1)")

        # Round-2 Item 6: Exact GNU coreutils 9.12 combined option conflict diagnostic order
        for conflict_opts in [
            ["-c", "--tag", "-b"],
            ["-c", "-b", "--tag"],
            ["-c", "-t", "-z"],
            ["-c", "--tag", "-z"],
            ["-c", "-t", "-b"],
            ["-c", "-b", "-t"],
            ["--tag", "-t", "-b"],
            ["--tag", "-b", "-t"],
            ["--quiet", "--status"],
            ["--status", "--quiet"],
            ["-w", "--quiet"],
            ["--quiet", "-w"],
            ["--strict", "--quiet"],
            ["--strict", "--status"],
            ["--strict", "-w"],
            ["--strict", "--ignore-missing"],
            ["--tag", "-t", "--quiet"],
            ["--tag", "-t", "--status"],
        ]:
            assert_diff_gnu(
                f"R2 #6: conflict order {conflict_opts}",
                "sha256",
                ["-a", "sha256", *conflict_opts],
                conflict_opts,
                stdin_bytes=b"",
                bucket="astra_regressions",
                quiet=True,
            )
        print(f"  [ok] R2 #6: combined option conflict order matches GNU 100% ({COUNTS['astra_regressions']} total regressions)")

        print("==> 3. Exhaustive -c / --check Compatibility Matrix vs GNU")
        for alg, flag in [("sha256", ["-a", "sha256"]), ("sha512", ["-a", "sha512"])]:
            gnu_bin = "/usr/bin/sha512sum" if alg == "sha512" else "/usr/bin/sha256sum"
            h_len = 128 if alg == "sha512" else 64
            zero_h = "0" * h_len

            all_sf = [str(f_64b), str(f_1m), str(f_space), str(f_bs), str(f_nl), str(f_sq), str(f_dq), str(f_colon), str(f_parens)]
            chk_gnu = subprocess.check_output([gnu_bin, *all_sf], env=ENV_C)
            chk_bin = subprocess.check_output([gnu_bin, "-b", *all_sf], env=ENV_C)
            chk_tag = subprocess.check_output([gnu_bin, "--tag", *all_sf], env=ENV_C)

            assert_diff_gnu(f"{alg} -c: GNU format all special files", alg, [*flag, "-c"], ["-c"], stdin_bytes=chk_gnu, bucket="check_matrix", quiet=True)
            assert_diff_gnu(f"{alg} -c: GNU binary format", alg, [*flag, "-c"], ["-c"], stdin_bytes=chk_bin, bucket="check_matrix", quiet=True)
            assert_diff_gnu(f"{alg} -c: BSD --tag format all special files", alg, [*flag, "-c"], ["-c"], stdin_bytes=chk_tag, bucket="check_matrix", quiet=True)
            assert_diff_gnu(f"{alg} -c --quiet: all OK", alg, [*flag, "-c", "--quiet"], ["-c", "--quiet"], stdin_bytes=chk_gnu, bucket="check_matrix", quiet=True)
            assert_diff_gnu(f"{alg} -c --status: all OK", alg, [*flag, "-c", "--status"], ["-c", "--status"], stdin_bytes=chk_gnu, bucket="check_matrix", quiet=True)

            h1 = subprocess.check_output([gnu_bin, str(f_64b)], env=ENV_C).decode().split()[0]
            mixed_ok = (
                f"# leading comment\n"
                f"   # indented comment\n"
                f"{h1.upper()}  {f_64b}\r\n"
                f"  {h1}  {f_64b}\n"
                f"{h1} {f_64b}\n"
                f"{h1}\t{f_64b}\n"
            ).encode()
            assert_diff_gnu(f"{alg} -c: comments+uppercase+CRLF+1sp+tab", alg, [*flag, "-c"], ["-c"], stdin_bytes=mixed_ok, bucket="check_matrix", quiet=True)

            miss1 = d / "missing_one.txt"
            miss2 = d / "missing_two.txt"
            cases_chk = [
                ("1 mismatch", f"{zero_h}  {f_64b}\n".encode(), ["-c"]),
                ("2 mismatches", f"{zero_h}  {f_64b}\n{zero_h}  {f_1b}\n".encode(), ["-c"]),
                ("1 missing", f"{h1}  {miss1}\n".encode(), ["-c"]),
                ("2 missing", f"{h1}  {miss1}\n{h1}  {miss2}\n".encode(), ["-c"]),
                ("1 malformed + 1 OK", f"badline\n{h1}  {f_64b}\n".encode(), ["-c"]),
                ("2 malformed + 1 OK", f"bad1\nbad2\n{h1}  {f_64b}\n".encode(), ["-c"]),
                ("1 malformed + 1 OK --strict", f"badline\n{h1}  {f_64b}\n".encode(), ["-c", "--strict"]),
                ("malformed + -w", f"badline\n{h1}  {f_64b}\n".encode(), ["-c", "-w"]),
                ("all 3 warnings", f"bad\n{h1}  {f_64b}\n{zero_h}  {f_64b}\n{h1}  {miss1}\n".encode(), ["-c"]),
                ("all 3 --quiet", f"bad\n{h1}  {f_64b}\n{zero_h}  {f_64b}\n{h1}  {miss1}\n".encode(), ["-c", "--quiet"]),
                ("all 3 --status", f"bad\n{h1}  {f_64b}\n{zero_h}  {f_64b}\n{h1}  {miss1}\n".encode(), ["-c", "--status"]),
                ("ignore-missing mixed", f"{h1}  {f_64b}\n{h1}  {miss1}\n".encode(), ["-c", "--ignore-missing"]),
                ("ignore-missing all missing", f"{h1}  {miss1}\n".encode(), ["-c", "--ignore-missing"]),
                ("ignore-missing all missing --status", f"{h1}  {miss1}\n".encode(), ["-c", "--ignore-missing", "--status"]),
                ("empty checkfile", b"", ["-c"]),
                ("only bad lines -w", b"nope\nstill nope\n", ["-c", "-w"]),
                ("dash inside stdin checkfile", f"{h1}  -\n".encode(), ["-c"]),
                ("long >8192B line in checkfile", (f"{h1}  " + str(d) + "/" + ("x" * 9000) + "\n").encode(), ["-c"]),
            ]
            for label, payload, opts in cases_chk:
                assert_diff_gnu(f"{alg} -c: {label}", alg, [*flag, *opts], opts, stdin_bytes=payload, bucket="check_matrix", quiet=True)

            chk_path = d / f"sums_{alg}.txt"
            chk_path.write_bytes(f"badline\n{h1}  {f_64b}\n".encode())
            assert_diff_gnu(f"{alg} -c -w <file>", alg, [*flag, "-c", "-w", str(chk_path)], ["-c", "-w", str(chk_path)], bucket="check_matrix", quiet=True)

        print(f"  [ok] Check matrix passed ({COUNTS['check_matrix']} tests)")

        print("==> 4. Official BLAKE3 Test Vectors (0..131072) + XOF + CLI + Check Round-Trip")
        official_known = {
            0: "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262",
            1: "2d3adedff11b61f14c886e35afa036736dcd87a74d27b5c1510225d0f592e213",
            64: "4eed7141ea4a5cd4b788606bd23f46e212af9cacebacdc7d1f4c6dc7f2511b98",
            1024: "42214739f095a406f3fc83deb889744ac00df831c10daa55189b5d121c855af7",
            1025: "d00278ae47eb27b34faecf67b4fe263f82d5412916c1ffd97c8cb7fb814b8444",
            8192: "aae792484c8efe4f19e2ca7d371d8c467ffb10748d8a5a1ae579948f718a2a63",
            102400: "bc3e3d41a1146b069abffad3c0d44860cf664390afce4d9661f7902e7943e085",
        }
        for n, exp_h in official_known.items():
            assert blake3_ref_hex(bytes(i % 251 for i in range(n))) == exp_h

        b3_lens = [
            0, 1, 2, 3, 4, 63, 64, 65, 127, 128, 1023, 1024, 1025,
            2048, 2049, 3072, 4096, 8192, 8193, 16384, 16385, 31744, 65536, 102400, 131072,
        ]
        for n in b3_lens:
            inp = bytes(i % 251 for i in range(n))
            ref = blake3_ref_hex(inp)
            rc, out, err = run_cmd([str(DEWSUM), "-a", "blake3"], stdin_bytes=inp)
            assert rc == 0 and err == b"" and out.decode() == f"{ref}  -\n", f"BLAKE3 len={n} failed: {out!r}"
            COUNTS["b3_vectors"] += 1

        for xof_len in [1, 16, 32, 48, 64, 65, 131]:
            inp = bytes(i % 251 for i in range(25000))
            ref = blake3_ref_hex(inp, xof_len)
            rc, out, err = run_cmd([str(sym_b3sum), "-l", str(xof_len)], stdin_bytes=inp)
            assert rc == 0 and err == b"" and out.decode() == f"{ref}  -\n", f"BLAKE3 XOF len={xof_len} failed"
            COUNTS["b3_vectors"] += 1

        b3_big = d / "b3_300k.bin"
        b3_big_bytes = bytes((i * 19 + 3) % 251 for i in range(300000))
        b3_big.write_bytes(b3_big_bytes)
        ref_big = blake3_ref_hex(b3_big_bytes)
        rc, out_b3, err = run_cmd([str(DEWSUM), "-a", "b3", "--tag", str(b3_big)])
        assert rc == 0 and out_b3.decode() == f"BLAKE3 ({b3_big}) = {ref_big}\n"
        rc2, out_chk, err2 = run_cmd([str(sym_b3sum), "-c"], stdin_bytes=out_b3)
        assert rc2 == 0 and err2 == b"" and out_chk.decode() == f"{b3_big}: OK\n"
        COUNTS["b3_vectors"] += 2
        print(f"  [ok] BLAKE3 official vectors + XOF + mmap + --tag/-c passed ({COUNTS['b3_vectors']} tests)")

        print("==> 5. Randomized Differential Fuzzing: 1,000 SHA-256/SHA-512 vs GNU")
        rng = random.Random(20270101)
        f_tmp = d / "fuzz_target.bin"
        for i in range(1000):
            alg = "sha256" if (i % 2 == 0) else "sha512"
            flag = ["-a", alg]
            r = rng.randrange(10)
            if r < 4:
                sz = rng.choice([0, 1, 2, 54, 55, 56, 57, 63, 64, 65, 111, 112, 113, 127, 128, 129, 255, 256])
            elif r < 8:
                sz = rng.randint(0, 4096)
            else:
                sz = rng.randint(4097, 16384)
            data = rng.randbytes(sz)
            mode_opts = rng.choice([[], ["-b"], ["-t"], ["--tag"], ["-z"], ["-b", "-z"]])
            if i % 3 == 0:
                f_tmp.write_bytes(data)
                assert_diff_gnu(f"sha_fuzz#{i}", alg, [*flag, *mode_opts, str(f_tmp)], [*mode_opts, str(f_tmp)], bucket="sha_fuzz", quiet=True)
            else:
                assert_diff_gnu(f"sha_fuzz#{i}", alg, [*flag, *mode_opts], mode_opts, stdin_bytes=data, bucket="sha_fuzz", quiet=True)
        print("  [ok] 1,000/1,000 SHA-256 & SHA-512 differential fuzz cases matched GNU 100%")

        print("==> 6. Randomized Cross-Check Fuzzing: 1,000 BLAKE3 vs Pure-Python Reference")
        for i in range(1000):
            r = rng.randrange(10)
            if r < 4:
                sz = rng.choice([0, 1, 63, 64, 65, 1023, 1024, 1025, 2048, 2049, 8191, 8192, 8193, 16384, 16385])
            elif r < 8:
                sz = rng.randint(0, 4096)
            else:
                sz = rng.randint(8193, 25000)
            data = rng.randbytes(sz)
            xof_len = 32 if (i % 4 != 0) else rng.choice([1, 7, 16, 31, 33, 45, 48, 64, 65, 96, 128])
            ref = blake3_ref_hex(data, xof_len)
            args = ["-a", "blake3"]
            if xof_len != 32:
                args += ["-l", str(xof_len)]
            bin_use = DEWSUM if (i % 2 == 0) else DEWSUM_NOPROOF
            if i % 5 == 0:
                f_tmp.write_bytes(data)
                rc, out, err = run_cmd([str(bin_use), *args, str(f_tmp)])
                exp = f"{ref}  {f_tmp}\n".encode()
            else:
                rc, out, err = run_cmd([str(bin_use), *args], stdin_bytes=data)
                exp = f"{ref}  -\n".encode()
            if rc != 0 or err != b"" or out != exp:
                print(f"FAIL [b3_fuzz#{i}] bin={bin_use.name} sz={sz} xof={xof_len}: rc={rc} out={out!r} exp={exp!r} err={err!r}")
                sys.exit(1)
            COUNTS["b3_fuzz"] += 1
        print("  [ok] 1,000/1,000 BLAKE3 randomized fuzz cases (strict + noproof) matched reference 100%")

        print("==> 7. Randomized Malformed -c Checkfile Fuzzing: 1,000 Cases vs GNU sha256sum -c")
        valid_h = h_64b
        bad_h = "f" * 64
        alphabet = b"0123456789abcdefABCDEF \t\r\\()=#*xyzSHA256-/"
        for i in range(1000):
            nlines = rng.randint(1, 6)
            lines = []
            for _ in range(nlines):
                kind = rng.randrange(12)
                if kind == 0:
                    lines.append(f"{valid_h}  {f_64b}".encode())
                elif kind == 1:
                    lines.append(f"{bad_h}  {f_64b}".encode())
                elif kind == 2:
                    lines.append(f"SHA256 ({f_64b}) = {valid_h}".encode())
                elif kind == 3:
                    lines.append(f"SHA256({f_64b})={bad_h}".encode())
                elif kind == 4:
                    lines.append(f"{bad_h}\t*{f_64b}".encode())
                elif kind == 5:
                    lines.append(b"# comment " + bytes(rng.choice(alphabet) for _ in range(rng.randint(0, 20))))
                elif kind == 6:
                    cut = rng.randint(0, 63)
                    lines.append(valid_h[:cut].encode() + b"  " + str(f_64b).encode())
                elif kind == 7:
                    lines.append(b"\\" + valid_h.encode() + b"  " + str(d).encode() + b"/\\z")
                elif kind == 8:
                    lines.append(b"")
                else:
                    lines.append(bytes(rng.choice(alphabet) for _ in range(rng.randint(1, 90))))
            payload = b"\n".join(lines) + (b"\n" if rng.randrange(2) == 0 else b"")
            opts = rng.choice([["-c"], ["-c", "-w"], ["-c", "--strict"], ["-c", "--quiet"], ["-c", "--status"], ["-c", "--status", "-w"], ["-c", "-w", "--status"]])
            assert_diff_gnu(
                f"check_fuzz#{i}",
                "sha256",
                ["-a", "sha256", *opts],
                opts,
                stdin_bytes=payload,
                check_err_exact=True,
                bucket="check_fuzz",
                quiet=True,
            )
        print("  [ok] 1,000/1,000 malformed -c checkfile fuzz cases matched GNU 100%")

        f_unreadable.chmod(stat.S_IRUSR | stat.S_IWUSR)

    total = sum(COUNTS.values())
    print()
    print(
        f"ALL {total} DEWSUM DIFFERENTIAL + REGRESSION + FUZZ TESTS PASSED 100%! "
        f"(sha_diff={COUNTS['sha_diff']}, astra_regressions={COUNTS['astra_regressions']}, "
        f"check_matrix={COUNTS['check_matrix']}, b3_vectors={COUNTS['b3_vectors']}, "
        f"sha_fuzz={COUNTS['sha_fuzz']}, b3_fuzz={COUNTS['b3_fuzz']}, check_fuzz={COUNTS['check_fuzz']})"
    )


if __name__ == "__main__":
    main()
