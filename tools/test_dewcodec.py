#!/usr/bin/env python3
"""Differential correctness & fuzz suite for dewbase64, dewtr, and dewxxd.

Tests:
  - dewbase64: edge cases + 2,200+ random fuzz tests byte-for-byte vs /usr/bin/base64
  - dewtr:     edge cases + 2,200+ random fuzz tests byte-for-byte vs LC_ALL=C /usr/bin/tr
  - dewxxd:    edge cases + 2,200+ random fuzz tests vs exact Python xxd oracle,
               round-trip encode -> -r identity, and /usr/bin/od + /usr/bin/hexdump consistency
"""

from __future__ import annotations

import os
import pathlib
import random
import select
import subprocess
import sys
import tempfile
import time

ROOT = pathlib.Path(__file__).resolve().parent.parent
DEWBASE64 = ROOT / "build" / "dewbase64" / "dewbase64"
DEWTR = ROOT / "build" / "dewtr" / "dewtr"
DEWXXD = ROOT / "build" / "dewxxd" / "dewxxd"

ENV_C = dict(os.environ, LC_ALL="C")


def run_cmd(cmd: list[str], inp: bytes | None = None, env: dict[str, str] | None = None) -> tuple[int, bytes, bytes]:
    p = subprocess.run(cmd, input=inp, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env)
    return p.returncode, p.stdout, p.stderr


def run_cmd_bounded(
    cmd: list[str],
    inp: bytes,
    max_out: int = 64,
    timeout: float = 5.0,
) -> tuple[int, bytes, bytes]:
    """Run subprocess with select()-enforced deadline and non-blocking stdin/stdout/stderr I/O."""
    proc = subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    assert proc.stdin is not None and proc.stdout is not None and proc.stderr is not None
    deadline = time.monotonic() + timeout
    in_fd = proc.stdin.fileno()
    out_fd = proc.stdout.fileno()
    err_fd = proc.stderr.fileno()
    out_buf = bytearray()
    err_buf = bytearray()
    in_pos = 0
    stdin_open = True
    try:
        os.set_blocking(in_fd, False)
        os.set_blocking(out_fd, False)
        os.set_blocking(err_fd, False)
        if not inp:
            proc.stdin.close()
            stdin_open = False

        open_r = [out_fd, err_fd]
        open_w = [in_fd] if stdin_open else []
        overflowed = False

        while open_r or open_w:
            rem = deadline - time.monotonic()
            if rem <= 0.0:
                proc.kill()
                proc.wait()
                raise subprocess.TimeoutExpired(cmd, timeout, bytes(out_buf), bytes(err_buf))
            rready, wready, _ = select.select(open_r, open_w, [], rem)
            if not rready and not wready:
                proc.kill()
                proc.wait()
                raise subprocess.TimeoutExpired(cmd, timeout, bytes(out_buf), bytes(err_buf))
            if in_fd in wready:
                try:
                    written = os.write(in_fd, inp[in_pos : in_pos + 65536])
                    in_pos += written
                    if in_pos >= len(inp):
                        open_w.remove(in_fd)
                        proc.stdin.close()
                        stdin_open = False
                except BrokenPipeError:
                    open_w.remove(in_fd)
                    proc.stdin.close()
                    stdin_open = False
                except BlockingIOError:
                    pass
            for fd in rready:
                try:
                    chunk = os.read(fd, 4096)
                except BlockingIOError:
                    continue
                if not chunk:
                    open_r.remove(fd)
                    continue
                if fd == out_fd:
                    out_buf.extend(chunk)
                    if len(out_buf) > max_out:
                        del out_buf[max_out:]
                        overflowed = True
                        proc.kill()
                        break
                else:
                    if len(err_buf) < 4096:
                        err_buf.extend(chunk[: 4096 - len(err_buf)])
            if overflowed:
                break

        rem = max(0.05, deadline - time.monotonic())
        rc = proc.wait(timeout=rem)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait()
        raise
    finally:
        if stdin_open:
            proc.stdin.close()
        proc.stdout.close()
        proc.stderr.close()
    return rc, bytes(out_buf), bytes(err_buf)


# ============================================================================
# 1. dewbase64 Differential & Fuzz Suite vs /usr/bin/base64
# ============================================================================
def test_dewbase64() -> int:
    print("==> [1/3] Testing dewbase64 vs /usr/bin/base64")
    checks = 0

    def check(desc: str, args: list[str], inp: bytes | None = None) -> None:
        nonlocal checks
        d_rc, d_out, d_err = run_cmd([str(DEWBASE64), *args], inp)
        g_rc, g_out, g_err = run_cmd(["/usr/bin/base64", *args], inp)
        if d_rc != g_rc or d_out != g_out or (d_rc != 0 and len(d_err) == 0):
            print(f"FAIL [dewbase64: {desc}] args={args}")
            print(f"  dewbase64: rc={d_rc} len={len(d_out)} out[:120]={d_out[:120]!r} err={d_err!r}")
            print(f"  base64:    rc={g_rc} len={len(g_out)} out[:120]={g_out[:120]!r} err={g_err!r}")
            sys.exit(1)
        checks += 1

    # Deterministic edge cases
    edge_cases: list[tuple[str, list[str], bytes]] = [
        ("empty enc", [], b""),
        ("empty dec", ["-d"], b""),
        ("empty wrap0", ["-w", "0"], b""),
        ("1 byte", [], b"f"),
        ("2 bytes", [], b"fo"),
        ("3 bytes", [], b"foo"),
        ("4 bytes", [], b"foob"),
        ("5 bytes", [], b"fooba"),
        ("6 bytes", [], b"foobar"),
        ("exact 57B wrap76", ["-w76"], b"A" * 57),
        ("58B wrap76", ["--wrap=76"], b"A" * 58),
        ("wrap 0", ["--wrap=0"], b"Hello World 0123456789!"),
        ("wrap 1", ["-w", "1"], b"Hello!"),
        ("wrap 4", ["-w", "4"], b"Hello World!"),
        ("wrap 19", ["-w", "19"], bytes(range(256))),
        ("wrap 100", ["-w", "100"], bytes(range(256)) * 3),
        ("dec newlines only", ["--decode"], b"\n\n\n\n"),
        ("dec CR invalid", ["-d"], b"AAAA\r\n"),
        ("dec space invalid", ["-d"], b"AA AA"),
        ("dec space -di", ["-di"], b"AA AA"),
        ("dec --ignore-garbage", ["--decode", "--ignore-garbage"], b"S!G@V#s$b%G^8&="),
        ("dec partial before bad 1", ["-d"], b"SGVsbG8=!!!"),
        ("dec partial before bad 2", ["-d"], b"SGVsbG8h!!!"),
        ("dec partial AA!AA", ["-d"], b"AA!AA"),
        ("dec partial AAA!A", ["-d"], b"AAA!A"),
        ("dec partial A!AAA", ["-d"], b"A!AAA"),
        ("dec concat pad ==", ["-d"], b"Zg==Zg=="),
        ("dec concat pad =", ["-d"], b"Zm8=Zm8="),
        ("dec trailing 1 char", ["-d"], b"A"),
        ("dec trailing 1 char -di", ["-di"], b"A"),
        ("dec trailing 2 no pad", ["-d"], b"Zg"),
        ("dec trailing 3 no pad", ["-d"], b"Zm8"),
        ("dec trailing 2 bad bits", ["-d"], b"Zh"),
        ("dec trailing 3 bad bits", ["-d"], b"Zm9"),
        ("dec bad pad bits ==", ["-d"], b"Zh=="),
        ("dec bad pad bits =", ["-d"], b"Zm9="),
        ("dec bad pad bits == -di", ["-di"], b"Zh=="),
        ("dec bad pad bits = -di", ["-di"], b"Zm9="),
        ("dec single pad of 2", ["-d"], b"Zg="),
        ("dec pad + char", ["-d"], b"Zg=A"),
        ("dec pad + garbage no 2nd =", ["-di"], b"Zg=!"),
        ("dec pad + garbage + 2nd =", ["-di"], b"Zg=!= "),
        ("dec pad with newline", ["-d"], b"Z\ng\n=\n=\n"),
        ("dec extra pad", ["-d"], b"Zg==="),
        ("dec pad only", ["-d"], b"===="),
        ("dec =AAA", ["-d"], b"=AAA"),
        ("dec =AAA -di", ["-di"], b"=AAA"),
        ("dec 1 char + ==", ["-d"], b"A=="),
        ("bad wrap neg", ["-w", "-1"], b"hi"),
        ("bad wrap abc", ["-w", "abc"], b"hi"),
        # P2 #10 & R2 #6: -w overflow, leading '+', '-0', and leading whitespace (\n/\v/\f/\r)
        ("wrap u64+1 overflow", ["-w", "18446744073709551617"], b"hello world"),
        ("wrap i64+1 overflow", ["--wrap=9223372036854775808"], b"hello world"),
        ("wrap plus 2", ["-w", "+2"], b"hello"),
        ("wrap plus 0", ["-w", "+0"], b"hello"),
        ("wrap eq plus 4", ["--wrap=+4"], b"hello world"),
        ("wrap plus space invalid", ["-w", "+ 4"], b"hello"),
        ("wrap neg zero", ["-w", "-0"], b"hello world"),
        ("wrap neg zero padded", ["-w", " -00"], b"hello world"),
        ("wrap leading newline", ["-w", "\n4"], b"hello world"),
        ("wrap leading vtab", ["-w", "\x0b4"], b"hello world"),
        ("wrap leading formfeed", ["-w", "\x0c4"], b"hello world"),
        ("wrap leading cr", ["-w", "\r4"], b"hello world"),
        ("stdin dash", ["-"], b"hello dash stdin"),
        ("double dash", ["--", "-"], b"hello double dash"),
    ]
    for desc, args, inp in edge_cases:
        check(desc, args, inp)

    # P1 #4: zero-size pseudo-file (/proc/version) must stream via read()
    if os.path.exists("/proc/version"):
        check("procfs zero-size /proc/version", ["/proc/version"])

    # P1 #5: write errors abort streaming quickly & emit diagnostic on stderr
    if os.path.exists("/dev/full"):
        with open("/dev/full", "wb") as df:
            p_inf = subprocess.run([str(DEWBASE64), "/dev/zero"], stdout=df, stderr=subprocess.PIPE, timeout=2)
        assert p_inf.returncode != 0 and b"write error" in p_inf.stderr, (p_inf.returncode, p_inf.stderr)
        with open("/dev/full", "wb") as df:
            p_fin = subprocess.run([str(DEWBASE64)], input=b"hello", stdout=df, stderr=subprocess.PIPE, timeout=2)
        assert p_fin.returncode != 0 and b"write error" in p_fin.stderr, (p_fin.returncode, p_fin.stderr)
        with open("/dev/full", "wb") as df:
            p_dec = subprocess.run([str(DEWBASE64), "-d"], input=b"SGVsbG8=\n", stdout=df, stderr=subprocess.PIPE, timeout=2)
        assert p_dec.returncode != 0 and b"write error" in p_dec.stderr, (p_dec.returncode, p_dec.stderr)
        checks += 3

    # File input + mmap (> 256 KiB) + P1 #2 oversized path tests
    with tempfile.TemporaryDirectory() as td:
        tdir = pathlib.Path(td)
        # P1 #2: oversized path (>4095B) must NEVER truncate and open sibling 'foo'
        (tdir / "foo").write_bytes(b"SECRET_DO_NOT_READ")
        long_path = "./" * 2046 + "foox"
        p_long = subprocess.run([str(DEWBASE64), long_path], cwd=td, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        assert p_long.returncode != 0 and p_long.stdout == b"" and b"File name too long" in p_long.stderr, (
            p_long.returncode, p_long.stdout, p_long.stderr
        )
        checks += 1
        f_small = tdir / "small.bin"
        f_small.write_bytes(os.urandom(1234))
        check("file small enc", [str(f_small)])
        check("file small enc -w0", ["-w0", str(f_small)])

        f_large = tdir / "large.bin"
        large_data = os.urandom(350_000)
        f_large.write_bytes(large_data)
        check("file mmap enc default", [str(f_large)])
        check("file mmap enc -w0", ["-w", "0", str(f_large)])
        check("file mmap enc -w19", ["-w", "19", str(f_large)])

        _, enc_wrap, _ = run_cmd(["/usr/bin/base64", str(f_large)])
        f_enc_wrap = tdir / "large.b64"
        f_enc_wrap.write_bytes(enc_wrap)
        check("file mmap dec wrapped", ["-d", str(f_enc_wrap)])

        _, enc_raw, _ = run_cmd(["/usr/bin/base64", "-w0", str(f_large)])
        f_enc_raw = tdir / "large_raw.b64"
        f_enc_raw.write_bytes(enc_raw)
        check("file mmap dec unwrapped", ["-d", str(f_enc_raw)])

        # Missing file error
        d_rc, _, _ = run_cmd([str(DEWBASE64), str(tdir / "nonexistent.bin")])
        assert d_rc == 1, f"expected rc=1 on missing file, got {d_rc}"
        checks += 1

    # 2,200+ randomized fuzz cases (lengths 0..65536, wraps, valid/corrupted decode)
    rng = random.Random(0xB64F00D)
    wraps = [0, 1, 4, 19, 76, 100]
    boundary_lens = list(range(0, 130)) + [255, 256, 511, 512, 1023, 1024, 4095, 4096, 65535, 65536]

    # Encode + clean decode fuzz (1,200 cases)
    for idx in range(1200):
        if idx < len(boundary_lens):
            n = boundary_lens[idx]
        else:
            r = rng.random()
            if r < 0.5:
                n = rng.randint(0, 512)
            elif r < 0.85:
                n = rng.randint(513, 8192)
            else:
                n = rng.randint(8193, 65536)
        data = rng.randbytes(n)
        w = wraps[idx % len(wraps)]
        args = ["-w", str(w)]
        d_rc, d_out, _ = run_cmd([str(DEWBASE64), *args], data)
        g_rc, g_out, _ = run_cmd(["/usr/bin/base64", *args], data)
        if d_rc != g_rc or d_out != g_out:
            print(f"FAIL [dewbase64 fuzz enc #{idx}] n={n} w={w}")
            sys.exit(1)
        checks += 1

        # Decode back
        d2_rc, d2_out, _ = run_cmd([str(DEWBASE64), "-d"], g_out)
        if d2_rc != 0 or d2_out != data:
            print(f"FAIL [dewbase64 fuzz dec #{idx}] n={n} w={w} rc={d2_rc} out_len={len(d2_out)}")
            sys.exit(1)
        checks += 1

    # Corrupted / garbage / whitespace / padding decode fuzz (1,000 cases)
    alphabet = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
    for idx in range(1000):
        mode = idx % 5
        if mode == 0:
            # Valid base64 with random byte corrupted
            raw = rng.randbytes(rng.randint(1, 300))
            _, b64, _ = run_cmd(["/usr/bin/base64", "-w", str(rng.choice([0, 19, 76]))], raw)
            buf = bytearray(b64)
            if buf:
                pos = rng.randint(0, len(buf) - 1)
                buf[pos] = rng.choice([0, 9, 13, 32, 33, 61, 64, 91, 96, 123, 127, 128, 255])
            inp = bytes(buf)
        elif mode == 1:
            # Random valid base64 chars + random newlines + optional padding
            k = rng.randint(0, 120)
            parts = [bytes([rng.choice(alphabet)]) for _ in range(k)]
            for _ in range(rng.randint(0, 8)):
                parts.insert(rng.randint(0, len(parts)), b"\n")
            if rng.random() < 0.5:
                parts.append(b"=" * rng.randint(1, 3))
            inp = b"".join(parts)
        elif mode == 2:
            # Valid base64 with random garbage injected (tested both with -d and -di)
            raw = rng.randbytes(rng.randint(0, 200))
            _, b64, _ = run_cmd(["/usr/bin/base64", "-w0"], raw)
            buf = bytearray(b64)
            for _ in range(rng.randint(1, 10)):
                buf.insert(rng.randint(0, len(buf)), rng.choice([b" "[0], b"\t"[0], b"!"[0], b"\r"[0], 0x80, 0xFF]))
            inp = bytes(buf)
        elif mode == 3:
            # Concatenated padded streams
            r1 = rng.randbytes(rng.randint(1, 40))
            r2 = rng.randbytes(rng.randint(1, 40))
            _, b1, _ = run_cmd(["/usr/bin/base64", "-w0"], r1)
            _, b2, _ = run_cmd(["/usr/bin/base64", "-w0"], r2)
            inp = b1 + rng.choice([b"", b"\n", b"\n\n", b"!"]) + b2
        else:
            # Pure random binary bytes fed to -d / -di
            inp = rng.randbytes(rng.randint(0, 64))

        for dec_args in (["-d"], ["-di"]):
            check(f"fuzz corrupt #{idx} {dec_args}", dec_args, inp)

    print(f"  [ok] dewbase64: {checks:,} differential & fuzz checks passed 100% identical to /usr/bin/base64!")
    return checks


# ============================================================================
# 2. dewtr Differential & Fuzz Suite vs LC_ALL=C /usr/bin/tr
# ============================================================================
def test_dewtr() -> int:
    print("==> [2/3] Testing dewtr vs LC_ALL=C /usr/bin/tr")
    checks = 0

    def check(desc: str, args: list[str], inp: bytes) -> None:
        nonlocal checks
        d_rc, d_out, d_err = run_cmd([str(DEWTR), *args], inp, env=ENV_C)
        g_rc, g_out, g_err = run_cmd(["/usr/bin/tr", *args], inp, env=ENV_C)
        if d_rc != g_rc or d_out != g_out or (d_rc != 0 and len(d_err) == 0):
            print(f"FAIL [dewtr: {desc}] args={args}")
            print(f"  dewtr: rc={d_rc} len={len(d_out)} out[:120]={d_out[:120]!r} err={d_err!r}")
            print(f"  tr:    rc={g_rc} len={len(g_out)} out[:120]={g_out[:120]!r} err={g_err!r}")
            sys.exit(1)
        checks += 1

    all_bytes = bytes(range(256)) * 4 + b"Hello World 0123456789 \t\r\n  aaabbbccc!!!\n"
    edge_specs: list[tuple[str, list[str]]] = [
        ("lower->upper range", ["a-z", "A-Z"]),
        ("upper->lower range", ["A-Z", "a-z"]),
        ("class lower->upper", ["[:lower:]", "[:upper:]"]),
        ("class upper->lower", ["[:upper:]", "[:lower:]"]),
        ("class lower->lower", ["[:lower:]", "[:lower:]"]),
        ("aligned prefix+class", ["0-9[:lower:]", "0-9[:upper:]"]),
        ("misaligned class err", ["a[:lower:]", "[:upper:]"]),
        ("set2 non-case class err", ["[:lower:]", "[:digit:]"]),
        ("single swap", [" ", "_"]),
        ("range to const", ["0-9", "X"]),
        ("rot13 LUT", ["A-Za-z", "N-ZA-Mn-za-m"]),
        ("extend last", ["abcd", "XY"]),
        ("truncate -t", ["-t", "abcd", "XY"]),
        ("truncate --truncate-set1", ["--truncate-set1", "a-z", "ABC"]),
        ("empty set2 err", ["abc", ""]),
        ("empty set2 with -t", ["-t", "abc", ""]),
        ("empty set1", ["", "abc"]),
        ("repeat finite", ["a-e", "[x*3]yz"]),
        ("repeat indef", ["a-z", "A[x*]Z"]),
        ("repeat 0 = indef", ["a-e", "[x*0]Z"]),
        ("repeat octal", ["a-j", "[x*010]Z"]),
        ("repeat set1 finite", ["[a*3]b", "XYZw"]),
        ("repeat set1 indef err", ["[a*]b", "XY"]),
        ("equiv [=a=]", ["[=a=]", "Q"]),
        ("escapes", [r"\a\b\f\n\r\t\v\\", "ABCDEFGH"]),
        ("octal range", [r"\101-\106", r"\141-\146"]),
        ("octal overflow \\400", [r"\400", "XY"]),
        ("trailing backslash", ["a\\", "XY"]),
        ("dash at end", ["a-", "XY"]),
        ("dash with --", ["--", "-a", "XY"]),
        ("range with dash", ["a-c-e", "12345"]),
        ("reverse range err", ["z-a", "X"]),
        ("duplicate set1 last wins", ["aa", "XY"]),
        ("bracket literal", ["[abc]", "12345"]),
        ("complement -c", ["-c", "a-z", "X"]),
        ("complement -C", ["-C", "a-z", "X"]),
        ("complement --complement", ["--complement", "[:alnum:]", "_"]),
        ("delete 1", ["-d", "\r"]),
        ("delete 2", ["-d", "\r\n"]),
        ("delete 3", ["-d", " \t\n"]),
        ("delete --delete", ["--delete", "aeiouAEIOU"]),
        ("delete -cd", ["-cd", "[:alnum:]\n"]),
        ("squeeze 1", ["-s", " "]),
        ("squeeze --squeeze-repeats", ["--squeeze-repeats", "a-z"]),
        ("squeeze + complement -cs 1arg", ["-cs", "a-z"]),
        ("squeeze + complement -cs 2arg", ["-cs", "a-z", "\n"]),
        ("translate + squeeze -s 2arg", ["-s", "a-z", "A-Z"]),
        ("delete + squeeze -ds", ["-ds", "0-9", "a-z"]),
        ("delete + squeeze + comp -cds", ["-cds", "a-z0-9", "a-z"]),
        ("class alnum", ["-cd", "[:alnum:]"]),
        ("class alpha", ["-cd", "[:alpha:]"]),
        ("class blank", ["-cd", "[:blank:]"]),
        ("class cntrl", ["-cd", "[:cntrl:]"]),
        ("class digit", ["-cd", "[:digit:]"]),
        ("class graph", ["-cd", "[:graph:]"]),
        ("class print", ["-cd", "[:print:]"]),
        ("class punct", ["-cd", "[:punct:]"]),
        ("class space", ["-cd", "[:space:]"]),
        ("class xdigit", ["-cd", "[:xdigit:]"]),
        ("err no args", []),
        ("err 1 arg translate", ["abc"]),
        ("err -d 2 args", ["-d", "a", "b"]),
        ("err -ds 1 arg", ["-ds", "a"]),
        ("err 3 args", ["a", "b", "c"]),
        # P2 #6: invalid octal/hex repeats and equivalence classes rejected
        ("err invalid octal repeat [x*09]", ["-d", "[x*09]"]),
        ("err invalid octal repeat translate", ["a", "[x*09]"]),
        ("err invalid hex repeat [x*0x10]", ["-d", "[x*0x10]"]),
        ("err invalid equiv [=ab=]", ["-d", "[=ab=]"]),
        ("err empty equiv [==]", ["-d", "[==]"]),
        # P2 #7: empty sets & complemented class mapping
        ("empty set1 and set2 passthrough", ["", ""]),
        ("err -ct complemented digit incomplete", ["-ct", "[:digit:]", "x"]),
        ("ok -ct complemented digit exact 246", ["-ct", "[:digit:]", "[x*246]"]),
        ("ok -ct complemented digit indef", ["-ct", "[:digit:]", "[x*]"]),
        # P2 #8: misaligned [:lower:]/[:upper:] class validation
        ("err misaligned lower+upper -> x+upper+y", ["[:lower:][:upper:]", "x[:upper:]y"]),
        ("err misaligned a+lower -> upper+b", ["a[:lower:]", "[:upper:]b"]),
        ("ok aligned lower+upper swap", ["[:lower:][:upper:]", "[:upper:][:lower:]"]),
        # P2 #9: huge symbolic repeats (>65536) in O(1) memory
        ("huge repeat delete 65537", ["-d", "[x*65537]"]),
        ("huge repeat delete 1e9", ["-d", "[x*1000000000]"]),
        ("huge repeat translate 65537", ["[x*65537]", "[y*65537]"]),
        ("huge repeat translate 1e9+tail", ["[a*1000000000]b", "[c*1000000000]d"]),
        # R2 #3: zero-length indefinite repeat in -s squeeze bitmap
        ("zero-len indef repeat -s a b[x*]", ["-s", "a", "b[x*]"]),
        ("zero-len indef repeat -s '' b[x*]", ["-s", "", "b[x*]"]),
        ("nonzero indef repeat -s ab c[x*]", ["-s", "ab", "c[x*]"]),
        # R2 #5: complemented class length > domain, empty '' '[:upper:]', [x*+3] / [x* 3]
        ("err -ct complemented digit overlong 247", ["-ct", "[:digit:]", "[x*247]"]),
        ("err -c complemented digit overlong 247", ["-c", "[:digit:]", "[x*247]"]),
        ("err empty set1 to [:upper:]", ["", "[:upper:]"]),
        ("err empty set1 to [:lower:]", ["", "[:lower:]"]),
        ("ok repeat plus [x*+3]", ["-d", "[x*+3]"]),
        ("ok repeat space [x* 3]", ["-d", "[x* 3]"]),
        ("ok repeat tab [x*\\t3]", ["-d", "[x*\t3]"]),
        ("ok repeat plus-zero decimal [x*+08]", ["-d", "[x*+08]"]),
        ("ok repeat plus translate", ["a-e", "[x*+3]yz"]),
        ("ok repeat space translate", ["a-e", "[x* 3]yz"]),
        # R3 bonus: empty complemented domain with char class rejected (matching GNU tr)
        ("err -c empty complemented class domain", ["-c", r"[:digit:]\000-\377", "x"]),
        ("err -ct empty complemented class domain", ["-ct", r"[:digit:]\000-\377", "x"]),
        ("ok -c empty complemented non-class domain", ["-c", r"\000-\377", "x"]),
    ]
    for desc, args in edge_specs:
        check(desc, args, all_bytes)

    # R2 #3 explicit targeted check on b"xxaa"
    check("R2 #3 exact xxaa -s a b[x*]", ["-s", "a", "b[x*]"], b"xxaa")

    # R2 #4: >65,536 literal tokens dynamic mmap growth!
    lit_65537_s1 = "a" * 65536 + "Z"
    lit_65537_s2 = "b" * 65536 + "Q"
    check("R2 #4 65537-token literal SET1/SET2 translate", [lit_65537_s1, lit_65537_s2], b"aZ0123")
    check("R2 #4 65537-token literal SET1 delete", ["-d", lit_65537_s1], b"aZ0123")

    # P1 #2: oversized SET1/SET2 operands (>4095 bytes) must NOT be truncated
    big_s1 = "a" * 5000 + "Z"
    big_s2 = "b" * 5000 + "Q"
    check("oversized >4095B SET1/SET2 translate", [big_s1, big_s2], b"aZ0123")
    check("oversized >4095B SET1 delete", ["-d", big_s1], b"aZ0123")

    # P1 #5: write errors abort streaming quickly & emit diagnostic on stderr
    if os.path.exists("/dev/full"):
        with open("/dev/full", "wb") as df:
            p_fin = subprocess.run([str(DEWTR), "a", "b"], input=b"aaa", stdout=df, stderr=subprocess.PIPE, timeout=2)
        assert p_fin.returncode != 0 and b"write error" in p_fin.stderr, (p_fin.returncode, p_fin.stderr)
        with open("/dev/zero", "rb") as dz, open("/dev/full", "wb") as df:
            p_inf = subprocess.run([str(DEWTR), "a", "b"], stdin=dz, stdout=df, stderr=subprocess.PIPE, timeout=2)
        assert p_inf.returncode != 0 and b"write error" in p_inf.stderr, (p_inf.returncode, p_inf.stderr)
        checks += 2

    # Multi-chunk (> 256 KiB) streaming squeeze & delete boundary test
    big_stream = (b"aaaa" + b"b" * 200 + b"    \r\n" + os.urandom(300)) * 600  # ~305 KiB
    for args in [["-s", "a"], ["-s", " "], ["-s", "a-z", "A-Z"], ["-ds", "\r", " "], ["a-z", "A-Z"], [" ", "_"]]:
        check(f"stream 300KiB {args}", args, big_stream)

    # 2,200+ randomized fuzz cases (random binary/ASCII streams & SET1/SET2/flag combos)
    rng = random.Random(0x72F00D)
    classes = [
        "[:alnum:]", "[:alpha:]", "[:blank:]", "[:cntrl:]", "[:digit:]",
        "[:graph:]", "[:lower:]", "[:print:]", "[:punct:]", "[:space:]",
        "[:upper:]", "[:xdigit:]",
    ]
    safe_chars = list("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789 .,;:!@#%^&()_+=~")

    def rand_spec(allow_indef: bool = False, for_set2_translate: bool = False) -> str:
        parts: list[str] = []
        used_indef = False
        n_parts = rng.randint(1, 5)
        for _ in range(n_parts):
            kind = rng.randint(0, 6)
            if kind == 0:
                c = rng.choice(safe_chars)
                parts.append(c)
            elif kind == 1:
                a = rng.randint(33, 120)
                b = rng.randint(a, min(126, a + 20))
                ca, cb = chr(a), chr(b)
                if ca in "\\-[" or cb in "\\-[":
                    parts.append(f"\\{a:03o}-\\{b:03o}")
                else:
                    parts.append(f"{ca}-{cb}")
            elif kind == 2:
                parts.append(rng.choice([r"\n", r"\r", r"\t", r"\a", r"\b", r"\f", r"\v", r"\\", r"\000", r"\040", r"\177", r"\377"]))
            elif kind == 3 and not for_set2_translate:
                parts.append(rng.choice(classes))
            elif kind == 4:
                c = rng.choice(safe_chars)
                parts.append(f"[={c}=]")
            elif kind == 5:
                c = rng.choice(safe_chars)
                if allow_indef and not used_indef and rng.random() < 0.4:
                    parts.append(f"[{c}*]")
                    used_indef = True
                else:
                    parts.append(f"[{c}*{rng.randint(1, 10)}]")
            else:
                parts.append("".join(rng.choices(safe_chars, k=rng.randint(1, 6))))
        return "".join(parts)

    for idx in range(2200):
        # Random input size covering 0..65536 (heavy weight on SIMD/SWAR boundary sizes 0..300)
        r = rng.random()
        if idx < 160:
            n = idx
        elif r < 0.6:
            n = rng.randint(0, 512)
        elif r < 0.9:
            n = rng.randint(513, 4096)
        else:
            n = rng.randint(4097, 65536)

        if rng.random() < 0.5:
            inp = rng.randbytes(n)
        else:
            # Repetitive ASCII stream (stresses squeeze & case-flip & delete heavily!)
            alphabet = b"aaabbbcccAAABBBCCC000111   \t\r\n!!??"
            inp = bytes(rng.choices(alphabet, k=n))

        mode = idx % 8
        if mode == 0:
            args = ["--", rand_spec(), rand_spec(allow_indef=True, for_set2_translate=True)]
        elif mode == 1:
            args = ["-t", "--", rand_spec(), rand_spec(allow_indef=False, for_set2_translate=True)]
        elif mode == 2:
            args = ["-c", "--", rand_spec(), rand_spec(allow_indef=True, for_set2_translate=True)]
        elif mode == 3:
            args = ["-d", "--", rand_spec()]
        elif mode == 4:
            args = ["-cd", "--", rand_spec()]
        elif mode == 5:
            args = ["-s", "--", rand_spec()]
        elif mode == 6:
            args = ["-s", "--", rand_spec(), rand_spec(allow_indef=True, for_set2_translate=True)]
        else:
            flg = rng.choice(["-ds", "-cds"])
            args = [flg, "--", rand_spec(), rand_spec()]

        check(f"fuzz #{idx}", args, inp)

    print(f"  [ok] dewtr: {checks:,} differential & fuzz checks passed 100% identical to LC_ALL=C /usr/bin/tr!")
    return checks


# ============================================================================
# 3. dewxxd Differential (Exact Python Oracle + od/hexdump) & Round-Trip Fuzz Suite
# ============================================================================
def xxd_oracle(
    data: bytes,
    *,
    plain: bool = False,
    include: bool = False,
    bits: bool = False,
    upper: bool = False,
    autoskip: bool = False,
    le: bool = False,
    cols: int | None = None,
    group: int | None = None,
    seek: int = 0,
    length: int | None = None,
    offset: int = 0,
    filename: str | None = None,
) -> bytes:
    """Exact reference oracle matching Vim xxd specification."""
    if seek < 0:
        start = max(0, len(data) + seek)
    else:
        start = seek
    sliced = data[start:] if start <= len(data) else b""
    if length is not None:
        sliced = sliced[:length]

    if cols is None:
        cols = 30 if plain else (12 if include else (6 if bits else 16))
    elif cols == 0 and not plain:
        cols = 12 if include else (6 if bits else 16)

    if group is None:
        group = 1 if bits else (4 if le else 2)

    hx = (lambda b: f"{b:02X}") if upper else (lambda b: f"{b:02x}")

    if plain:
        if not sliced:
            return b""
        h = "".join(hx(b) for b in sliced)
        if cols == 0:
            return (h + "\n").encode("ascii")
        w = cols * 2
        lines = [h[i:i + w] for i in range(0, len(h), w)]
        return ("\n".join(lines) + "\n").encode("ascii")

    if include:
        out: list[str] = []
        cname = ""
        pfx = "0X" if upper else "0x"
        if filename is not None:
            cname = ("__" if filename and filename[0].isdigit() else "") + "".join(
                c if c.isalnum() else "_" for c in filename
            )
            out.append(f"unsigned char {cname}[] = {{\n")
        for i in range(0, len(sliced), cols):
            chunk = sliced[i:i + cols]
            elems = ", ".join(f"{pfx}{hx(b)}" for b in chunk)
            sep = "," if (i + cols < len(sliced)) else ""
            out.append(f"  {elems}{sep}\n")
        if filename is not None:
            out.append(f"}};\nunsigned int {cname}_len = {len(sliced)};\n")
        return "".join(out).encode("ascii")

    out_lines: list[str] = []
    addr = start + offset
    nul_cnt = 0
    second_zero_addr = 0
    last_zero_addr = 0

    def fmt_line(chunk: bytes, line_addr: int) -> str:
        prefix = f"{line_addr:08x}: "
        parts: list[str] = []
        if bits:
            for i in range(cols):
                parts.append(f"{chunk[i]:08b}" if i < len(chunk) else "        ")
                if group > 0 and (i + 1) % group == 0 and (i + 1) < cols:
                    parts.append(" ")
        elif le:
            eff_grp = group if group > 0 else cols
            for gs in range(0, cols, eff_grp):
                for j in range(eff_grp - 1, -1, -1):
                    idx = gs + j
                    parts.append(hx(chunk[idx]) if (idx < len(chunk) and idx < cols) else "  ")
                if gs + eff_grp < cols:
                    parts.append(" ")
        else:
            for i in range(cols):
                parts.append(hx(chunk[i]) if i < len(chunk) else "  ")
                if group > 0 and (i + 1) % group == 0 and (i + 1) < cols:
                    parts.append(" ")
        asc = "".join(chr(b) if 0x20 <= b <= 0x7E else "." for b in chunk)
        return prefix + "".join(parts) + "  " + asc + "\n"

    for i in range(0, len(sliced), cols):
        chunk = sliced[i:i + cols]
        if autoskip and len(chunk) == cols and all(b == 0 for b in chunk):
            nul_cnt += 1
            last_zero_addr = addr
            if nul_cnt == 1:
                out_lines.append(fmt_line(chunk, addr))
            elif nul_cnt == 2:
                second_zero_addr = addr
        else:
            if autoskip and nul_cnt == 2:
                out_lines.append(fmt_line(bytes(cols), second_zero_addr))
            elif autoskip and nul_cnt > 2:
                out_lines.append("*\n")
            nul_cnt = 0
            out_lines.append(fmt_line(chunk, addr))
        addr += len(chunk)

    if autoskip and nul_cnt >= 2 and (len(sliced) % cols == 0):
        if nul_cnt == 3:
            out_lines.append(fmt_line(bytes(cols), second_zero_addr))
        elif nul_cnt > 3:
            out_lines.append("*\n")
        out_lines.append(fmt_line(bytes(cols), last_zero_addr))

    return "".join(out_lines).encode("ascii")


def test_dewxxd() -> int:
    print("==> [3/3] Testing dewxxd vs exact xxd oracle, round-trip -r, and od/hexdump")
    checks = 0

    def check_oracle(desc: str, args: list[str], data: bytes, **okw) -> bytes:
        nonlocal checks
        rc, out, err = run_cmd([str(DEWXXD), *args], data)
        exp = xxd_oracle(data, **okw)
        if rc != 0 or out != exp:
            print(f"FAIL [dewxxd: {desc}] args={args} rc={rc} err={err!r}")
            print(f"  got[:240]={out[:240]!r}")
            print(f"  exp[:240]={exp[:240]!r}")
            sys.exit(1)
        checks += 1
        return out

    # 1. Cross-validate hex bytes against /usr/bin/od and /usr/bin/hexdump
    sample = bytes(range(256)) + os.urandom(173)
    rc_p, out_p, _ = run_cmd([str(DEWXXD), "-p", "-c", "0"], sample)
    assert rc_p == 0 and out_p.endswith(b"\n")
    rc_od, out_od, _ = run_cmd(["/usr/bin/od", "-An", "-tx1", "-v"], sample)
    assert rc_od == 0
    od_hex = b"".join(out_od.split())
    assert out_p[:-1] == od_hex, "dewxxd -p -c 0 mismatch vs /usr/bin/od -An -tx1!"
    rc_hd, out_hd, _ = run_cmd(["/usr/bin/hexdump", "-ve", '1/1 "%02x"'], sample)
    assert rc_hd == 0
    assert out_p[:-1] == out_hd, "dewxxd -p -c 0 mismatch vs /usr/bin/hexdump!"
    checks += 2

    # 2. Deterministic edge cases across ALL flags
    edge_data = b"Hello, DewOS!\x00\x01\x02\x1f\x20\x7e\x7f\x80\xff" + bytes(range(32))
    check_oracle("default", [], edge_data)
    check_oracle("uppercase -u", ["-u"], edge_data, upper=True)
    check_oracle("plain -p", ["-p"], edge_data, plain=True)
    check_oracle("plain -ps", ["-ps"], edge_data, plain=True)
    check_oracle("plain -plain", ["-plain"], edge_data, plain=True)
    check_oracle("plain -p -c 0", ["-p", "-c", "0"], edge_data, plain=True, cols=0)
    check_oracle("plain -p -c 8 -u", ["-p", "-c", "8", "-u"], edge_data, plain=True, cols=8, upper=True)
    check_oracle("cols 8 g 1", ["-c", "8", "-g", "1"], edge_data, cols=8, group=1)
    check_oracle("cols 16 g 0", ["-c", "16", "-g", "0"], edge_data, cols=16, group=0)
    check_oracle("cols 16 g 4", ["-c", "16", "-g", "4"], edge_data, cols=16, group=4)
    check_oracle("cols 13 g 3", ["-c", "13", "-g", "3"], edge_data, cols=13, group=3)
    check_oracle("bits -b", ["-b"], edge_data, bits=True)
    check_oracle("bits -b -c 4 -g 2", ["-b", "-c", "4", "-g", "2"], edge_data, bits=True, cols=4, group=2)
    check_oracle("little-endian -e", ["-e"], edge_data, le=True)
    check_oracle("little-endian -e -g 2", ["-e", "-g", "2"], edge_data, le=True, group=2)
    check_oracle("little-endian -e -g 8", ["-e", "-g", "8"], edge_data, le=True, group=8)
    check_oracle("include stdin -i", ["-i"], edge_data, include=True)
    check_oracle("include stdin -i -c 8 -u", ["-i", "-c", "8", "-u"], edge_data, include=True, cols=8, upper=True)
    check_oracle("offset -o 0x1000", ["-o", "0x1000"], edge_data, offset=0x1000)
    check_oracle("offset >4GiB", ["-o", "0x100000000"], edge_data[:16], offset=0x100000000)
    check_oracle("len -l 10", ["-l", "10"], edge_data, length=10)
    check_oracle("seek stdin -s 7 -l 12", ["-s", "7", "-l", "12"], edge_data, seek=7, length=12)
    check_oracle("empty default", [], b"")
    check_oracle("empty plain", ["-p"], b"", plain=True)
    check_oracle("empty include", ["-i"], b"", include=True)

    # Autoskip -a cases
    for zdesc, zdata in [
        ("autoskip 1 zero line", b"\x00" * 16 + b"abc"),
        ("autoskip 2 zero lines + data", b"\x00" * 32 + b"abc"),
        ("autoskip 5 zero lines + data", b"\x00" * 80 + b"abc"),
        ("autoskip 4 zero lines exact EOF", b"\x00" * 64),
        ("autoskip middle zeros", b"A" * 16 + b"\x00" * 48 + b"B" * 16),
    ]:
        dump = check_oracle(zdesc, ["-a"], zdata, autoskip=True)
        r_rc, r_out, _ = run_cmd([str(DEWXXD), "-r"], dump)
        assert r_rc == 0 and r_out == zdata, f"autoskip revert mismatch on {zdesc}: {len(r_out)} vs {len(zdata)}"
        checks += 1

    # File input/output, -i with filename, -s negative seek from EOF, -r to output file
    with tempfile.TemporaryDirectory() as td:
        tdir = pathlib.Path(td)
        fin = tdir / "123-test.bin"
        fout = tdir / "out.txt"
        frev = tdir / "reverted.bin"
        fdata = os.urandom(500)
        fin.write_bytes(fdata)

        # -i with file name (tests leading digit '__' + non-alnum '_' sanitization!)
        rc, out, _ = run_cmd([str(DEWXXD), "-i", str(fin)])
        assert rc == 0 and out == xxd_oracle(fdata, include=True, filename=str(fin))
        checks += 1

        # Negative seek from EOF on regular file
        rc, out, _ = run_cmd([str(DEWXXD), "-s", "-32", str(fin)])
        assert rc == 0 and out == xxd_oracle(fdata, seek=-32)
        checks += 1

        # File -> file dump -> file revert round-trip
        rc, _, _ = run_cmd([str(DEWXXD), str(fin), str(fout)])
        assert rc == 0 and fout.read_bytes() == xxd_oracle(fdata)
        rc, _, _ = run_cmd([str(DEWXXD), "-r", str(fout), str(frev)])
        assert rc == 0 and frev.read_bytes() == fdata
        checks += 2

        # -r with -s offset shift on fresh output file
        frev_s = tdir / "reverted_shift.bin"
        rc, _, _ = run_cmd([str(DEWXXD), "-r", "-s", "16", str(fout), str(frev_s)])
        assert rc == 0 and frev_s.read_bytes() == b"\x00" * 16 + fdata
        checks += 1

        # P1 #1: -r preserves untouched bytes of existing output file (NO O_TRUNC!)
        fpatch = tdir / "patch.bin"
        fpatch.write_bytes(b"abc")
        rc, _, err = run_cmd([str(DEWXXD), "-r", "-", str(fpatch)], b"1: 58\n")
        assert rc == 0 and fpatch.read_bytes() == b"aXc", (rc, fpatch.read_bytes(), err)
        checks += 1

        # P1 #2: oversized path (>4095B) rejected without truncating to sibling 'foo'
        (tdir / "foo").write_bytes(b"SECRET_XXD")
        long_path = "./" * 2046 + "foox"
        p_long = subprocess.run([str(DEWXXD), long_path], cwd=td, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        assert p_long.returncode != 0 and p_long.stdout == b"" and b"File name too long" in p_long.stderr, (
            p_long.returncode, p_long.stdout, p_long.stderr
        )
        assert (tdir / "foo").read_bytes() == b"SECRET_XXD"
        checks += 1

        # P1 #3 & R2 P1 #1: seekable stdout (> out) respects nonzero base offset; non-seekable pipe exits 5
        fseek_out = tdir / "seek_stdout.bin"
        with open(fseek_out, "wb") as f:
            p_sk = subprocess.run([str(DEWXXD), "-r"], input=b"0: 41\n0: 42\n", stdout=f, stderr=subprocess.PIPE)
        assert p_sk.returncode == 0 and fseek_out.read_bytes() == b"B", (p_sk.returncode, fseek_out.read_bytes(), p_sk.stderr)
        # R2 P1 #1: pre-existing stdout prefix (`HEAD`) must be preserved when -r seeks to offset 1!
        fhead_out = tdir / "head_stdout.bin"
        with open(fhead_out, "wb") as f:
            f.write(b"HEAD")
            f.flush()
            p_hd = subprocess.run([str(DEWXXD), "-r"], input=b"1: 58\n", stdout=f, stderr=subprocess.PIPE)
        assert p_hd.returncode == 0 and fhead_out.read_bytes() == b"HEAD\x00X", (p_hd.returncode, fhead_out.read_bytes(), p_hd.stderr)
        fhead_plain = tdir / "head_plain.bin"
        with open(fhead_plain, "wb") as f:
            f.write(b"HEAD")
            f.flush()
            p_hp = subprocess.run([str(DEWXXD), "-r", "-p", "-s", "1"], input=b"58\n", stdout=f, stderr=subprocess.PIPE)
        assert p_hp.returncode == 0 and fhead_plain.read_bytes() == b"HEAD\x00X", (p_hp.returncode, fhead_plain.read_bytes(), p_hp.stderr)
        # R2 P1 #2: -r -s -1 on negative target offset must fail exit 5 and leave output untouched!
        fneg_patch = tdir / "neg_patch.bin"
        fneg_patch.write_bytes(b"abc")
        rc_np, _, err_np = run_cmd([str(DEWXXD), "-r", "-s", "-1", "-", str(fneg_patch)], b"0: 41\n1: 58\n")
        assert rc_np == 5 and len(err_np) > 0 and fneg_patch.read_bytes() == b"abc", (rc_np, err_np, fneg_patch.read_bytes())
        rc_bk, out_bk, err_bk = run_cmd([str(DEWXXD), "-r"], b"0: 41\n0: 42\n")
        assert rc_bk == 5 and out_bk == b"A" and len(err_bk) > 0, (rc_bk, out_bk, err_bk)
        checks += 5

        # P1 #5: /dev/zero >/dev/full aborts quickly & finite >/dev/full emits stderr + rc!=0
        if os.path.exists("/dev/full"):
            with open("/dev/full", "wb") as df:
                p_inf = subprocess.run([str(DEWXXD), "/dev/zero"], stdout=df, stderr=subprocess.PIPE, timeout=2)
            assert p_inf.returncode != 0 and b"write error" in p_inf.stderr, (p_inf.returncode, p_inf.stderr)
            with open("/dev/full", "wb") as df:
                p_fin = subprocess.run([str(DEWXXD)], input=b"hello", stdout=df, stderr=subprocess.PIPE, timeout=2)
            assert p_fin.returncode != 0 and b"write error" in p_fin.stderr, (p_fin.returncode, p_fin.stderr)
            checks += 2

        # P2 #11: -c overflow rejected (never wraps to 1)
        rc_ov, _, err_ov = run_cmd([str(DEWXXD), "-c", "18446744073709551617"], b"hello")
        assert rc_ov != 0 and len(err_ov) > 0, (rc_ov, err_ov)
        checks += 1

        # P2 #12: -s +N relative to pre-positioned stdin; stdin past EOF error; -s -8 on 6B file error
        f6 = tdir / "six.bin"
        f6.write_bytes(b"abcdef")
        with open(f6, "rb") as f:
            f.seek(2)
            p_rel = subprocess.run([str(DEWXXD), "-p", "-s", "+1"], stdin=f, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        assert p_rel.returncode == 0 and p_rel.stdout == b"646566\n", (p_rel.returncode, p_rel.stdout, p_rel.stderr)
        rc_eof, _, err_eof = run_cmd([str(DEWXXD), "-s", "9"], b"abc")
        assert rc_eof != 0 and len(err_eof) > 0, (rc_eof, err_eof)
        rc_neg, _, err_neg = run_cmd([str(DEWXXD), "-s", "-8", str(f6)])
        assert rc_neg != 0 and len(err_neg) > 0, (rc_neg, err_neg)
        checks += 3

        # P2 #13 & R2 #7: -r -e / -r -i rejected with stderr; -r -b binary revert supported; -r -p -s N honored & empty emits 0B
        for fl in ("-e", "-i"):
            rc_rm, _, err_rm = run_cmd([str(DEWXXD), "-r", fl], b"4142\n")
            assert rc_rm != 0 and len(err_rm) > 0, (fl, rc_rm, err_rm)
            checks += 1
        rc_b_enc, b_dump, _ = run_cmd([str(DEWXXD), "-b"], edge_data)
        rc_b_rev, b_rev, err_b_rev = run_cmd([str(DEWXXD), "-r", "-b"], b_dump)
        assert rc_b_enc == 0 and rc_b_rev == 0 and b_rev == edge_data, (rc_b_rev, len(b_rev), err_b_rev)
        rc_ps, out_ps, err_ps = run_cmd([str(DEWXXD), "-r", "-p", "-s", "3"], b"4142\n")
        assert rc_ps == 0 and out_ps == b"\x00\x00\x00AB", (rc_ps, out_ps, err_ps)
        rc_ps_empty, out_ps_empty, err_ps_empty = run_cmd([str(DEWXXD), "-r", "-p", "-s", "3"], b"")
        assert rc_ps_empty == 0 and out_ps_empty == b"", (rc_ps_empty, out_ps_empty, err_ps_empty)
        checks += 3

        # P2 #14 & R2 #7 & R3 #1/#2/#3/#4: malformed hex, trailing comments, huge offsets on pipes, -r -b separated bits, single-nibble -r -p -s
        rc_m1, out_m1, _ = run_cmd([str(DEWXXD), "-r", "-p"], b"4!1")
        assert rc_m1 == 0 and out_m1 == b"", (rc_m1, out_m1)
        rc_m2, out_m2, _ = run_cmd([str(DEWXXD), "-r"], b"00000000: 4142 4344 4546 4748 494a 4b4c 4d4e 4f50 5152\n")
        assert rc_m2 == 0 and out_m2 == b"ABCDEFGHIJKLMNOP", (rc_m2, out_m2)
        rc_m3, out_m3, _ = run_cmd([str(DEWXXD), "-r"], b"00000000: 41!42\n")
        assert rc_m3 == 0 and out_m3 == b"AB", (rc_m3, out_m3)
        rc_m4, out_m4, _ = run_cmd([str(DEWXXD), "-r"], b"00000000: 4 1\n")
        assert rc_m4 == 0 and out_m4 == b"", (rc_m4, out_m4)
        # R3 P1 #1 & R4 P1 #1 & R4 P2 #2: comments after ':', inline comments, and incomplete pair `4, 42`
        fcmt = tdir / "cmt_patch.bin"
        fcmt.write_bytes(b"1234567")
        rc_cmt, _, err_cmt = run_cmd([str(DEWXXD), "-r", "-", str(fcmt)], b"0: 41 # deadbeef\n")
        assert rc_cmt == 0 and fcmt.read_bytes() == b"A234567", (rc_cmt, fcmt.read_bytes(), err_cmt)
        fcmt2 = tdir / "cmt_only.bin"
        fcmt2.write_bytes(b"1234567")
        rc_cmt2, _, err_cmt2 = run_cmd([str(DEWXXD), "-r", "-", str(fcmt2)], b"0: #deadbeef\n")
        assert rc_cmt2 == 0 and fcmt2.read_bytes() == b"1234567", (rc_cmt2, fcmt2.read_bytes(), err_cmt2)
        rc_inc, out_inc, _ = run_cmd([str(DEWXXD), "-r"], b"0: 41 4, 42\n")
        assert rc_inc == 0 and out_inc == b"AB", (rc_inc, out_inc)
        # R3 P1 #2 & R4 P3 #4: huge/overflowing offset on non-seekable pipe (bounded stdout + timeout!)
        rc_hg1, out_hg1, err_hg1 = run_cmd_bounded([str(DEWXXD), "-r"], b"ffffffffffffffff: 41\n")
        assert rc_hg1 == 5 and out_hg1 == b"" and len(err_hg1) > 0, (rc_hg1, out_hg1, err_hg1)
        rc_hg2, out_hg2, err_hg2 = run_cmd_bounded([str(DEWXXD), "-r", "-b"], b"ffffffffffffffff: 01000001\n")
        assert rc_hg2 == 5 and out_hg2 == b"" and len(err_hg2) > 0, (rc_hg2, out_hg2, err_hg2)
        rc_hg3, out_hg3, err_hg3 = run_cmd_bounded([str(DEWXXD), "-r"], b"10000000000000000: 41\n")
        assert rc_hg3 == 5 and out_hg3 == b"" and len(err_hg3) > 0, (rc_hg3, out_hg3, err_hg3)
        # R3 P2 #3 & R4 P2 #3: -r -b separated bits (1..4 spaces, '!', plus short-line ASCII with '0'/'1'!)
        rc_b1, out_b1, _ = run_cmd([str(DEWXXD), "-r", "-b"], b"0: 0100 0001\n")
        assert rc_b1 == 0 and out_b1 == b"A", (rc_b1, out_b1)
        rc_b2, out_b2, _ = run_cmd([str(DEWXXD), "-r", "-b"], b"0: 01000001  01000010\n")
        assert rc_b2 == 0 and out_b2 == b"AB", (rc_b2, out_b2)
        rc_b3, out_b3, _ = run_cmd([str(DEWXXD), "-r", "-b"], b"0: 01000001!01000010\n")
        assert rc_b3 == 0 and out_b3 == b"AB", (rc_b3, out_b3)
        rc_b4, out_b4, _ = run_cmd([str(DEWXXD), "-r", "-b"], b"0: 01000001   01000010\n")
        assert rc_b4 == 0 and out_b4 == b"AB", (rc_b4, out_b4)
        rc_b5, out_b5, _ = run_cmd([str(DEWXXD), "-r", "-b"], b"0: 0100    0001\n")
        assert rc_b5 == 0 and out_b5 == b"A", (rc_b5, out_b5)
        # R5 P2 #1 & #2 & R6 P2 #1: leading 10+ spaces after '0:', mixed ' !', and spaces split by '!'
        rc_b6, out_b6, _ = run_cmd([str(DEWXXD), "-r", "-b"], b"0:          01000001\n")
        assert rc_b6 == 0 and out_b6 == b"A", (rc_b6, out_b6)
        rc_b7, out_b7, _ = run_cmd([str(DEWXXD), "-r", "-b"], b"0: 01000001 !01000010\n")
        assert rc_b7 == 0 and out_b7 == b"AB", (rc_b7, out_b7)
        rc_b8, out_b8, _ = run_cmd([str(DEWXXD), "-r", "-b"], b"0: 01000001     !     01000010\n")
        assert rc_b8 == 0 and out_b8 == b"AB", (rc_b8, out_b8)
        # R5 P3 #3 & R6 P3 #2 & R7 P3: verify run_cmd_bounded enforces deadline quickly on 1 MiB stdin writes
        timed_out = False
        t_start = time.monotonic()
        try:
            run_cmd_bounded([sys.executable, "-c", "import time; time.sleep(5)"], b"x" * (1024 * 1024), max_out=64, timeout=0.15)
        except subprocess.TimeoutExpired:
            timed_out = True
        elapsed_to = time.monotonic() - t_start
        assert timed_out and elapsed_to < 1.0, (
            f"run_cmd_bounded failed to enforce timeout quickly: timed_out={timed_out} elapsed={elapsed_to:.3f}s"
        )
        # Short -b last line whose ASCII column itself contains 8+ '0'/'1' digits must round-trip cleanly!
        bin_ascii_zeros = b"01010101"
        rc_ba_e, ba_dump, _ = run_cmd([str(DEWXXD), "-b", "-c", "12"], bin_ascii_zeros)
        rc_ba_r, ba_rev, _ = run_cmd([str(DEWXXD), "-r", "-b", "-c", "12"], ba_dump)
        assert rc_ba_e == 0 and rc_ba_r == 0 and ba_rev == bin_ascii_zeros, (rc_ba_r, ba_rev)
        # R3 P3 #4: deferred -r -p -s N triggers on first valid hex digit (even incomplete single nibble!)
        rc_sn1, out_sn1, err_sn1 = run_cmd([str(DEWXXD), "-r", "-p", "-s", "3"], b"F")
        assert rc_sn1 == 0 and out_sn1 == b"\x00\x00\x00", (rc_sn1, out_sn1, err_sn1)
        rc_sn2, out_sn2, err_sn2 = run_cmd([str(DEWXXD), "-r", "-p", "-s", "-1"], b"F")
        assert rc_sn2 == 5 and out_sn2 == b"" and len(err_sn2) > 0, (rc_sn2, out_sn2, err_sn2)
        checks += 22

        # P2 #15 & R2 #7: exact Vim xxdline -a autoskip (32B=2 lines no '*', 48B=3 lines no '*', 64B=has '*')
        out_a32 = check_oracle("autoskip 32B no star", ["-a"], b"\x00" * 32, autoskip=True)
        assert b"*\n" not in out_a32 and out_a32.count(b"\n") == 2
        out_a48 = check_oracle("autoskip 48B 3 lines no star", ["-a"], b"\x00" * 48, autoskip=True)
        assert b"*\n" not in out_a48 and out_a48.count(b"\n") == 3
        out_a64 = check_oracle("autoskip 64B has star", ["-a"], b"\x00" * 64, autoskip=True)
        assert b"*\n" in out_a64 and out_a64.count(b"\n") == 3
        out_a48_tail = check_oracle("autoskip 48B+abc has star", ["-a"], b"\x00" * 48 + b"abc", autoskip=True)
        assert b"*\n" in out_a48_tail
        cross_256k = b"A" * (262144 - 16) + b"\x00" * 32 + b"B" * 16
        out_cross = check_oracle("autoskip 256KiB boundary 2 zero lines", ["-a"], cross_256k, autoskip=True)
        assert b"*\n" not in out_cross

        # P2 #16: -e -c 6, -e -g 0, -p -c 0 terminal newline, -i -u 0X prefix
        out_e6 = check_oracle("le -e -c 6 partial group alignment", ["-e", "-c", "6"], b"abcdef", le=True, cols=6)
        assert out_e6 == b"00000000: 64636261     6665  abcdef\n"
        out_eg0 = check_oracle("le -e -g 0 full line group", ["-e", "-g", "0", "-c", "4"], b"\x01\x02\x03\x04", le=True, group=0, cols=4)
        assert out_eg0 == b"00000000: 04030201  ....\n"
        out_pc0 = check_oracle("plain -p -c 0 terminal newline", ["-p", "-c", "0"], b"AB", plain=True, cols=0)
        assert out_pc0 == b"4142\n"
        out_iu = check_oracle("include -i -u 0X prefix", ["-i", "-u"], b"\xab\xcd", include=True, upper=True)
        assert b"0XAB, 0XCD" in out_iu

        # Invalid -e non-power-of-2 group size must exit nonzero with stderr
        rc_bad, _, err_bad = run_cmd([str(DEWXXD), "-e", "-g", "3"], b"123456")
        assert rc_bad == 1 and len(err_bad) > 0
        checks += 1

    # 2,200+ randomized fuzz tests: oracle match + encode -> -r round-trip identity!
    rng = random.Random(0x88DF00D)
    for idx in range(2200):
        if idx < 100:
            n = idx
        elif idx % 20 == 0:
            n = rng.randint(4096, 65536)
        else:
            n = rng.randint(0, 1024)

        if idx % 7 == 0 and n >= 48:
            # Sparse zero-heavy buffer to exercise -a autoskip
            data = b"\x00" * (n // 2) + rng.randbytes(n - n // 2)
        else:
            data = rng.randbytes(n)

        mode = idx % 6
        upper = (idx % 2 == 1)
        if mode == 0:
            # Default / custom cols & group + round-trip -r!
            cols = rng.choice([1, 4, 8, 12, 16, 20, 32, 64])
            grp = rng.choice([0, 1, 2, 4, 8])
            autoskip = (idx % 12 == 0)
            args = ["-c", str(cols), "-g", str(grp)]
            if upper:
                args.append("-u")
            if autoskip:
                args.append("-a")
            dump = check_oracle(f"fuzz normal #{idx}", args, data, cols=cols, group=grp, upper=upper, autoskip=autoskip)
            # Round-trip revert (pass -c when non-default cols, matching Vim xxd -r)!
            rev_args = ["-r"] if cols == 16 else ["-r", "-c", str(cols)]
            r_rc, r_out, _ = run_cmd([str(DEWXXD), *rev_args], dump)
            if r_rc != 0 or r_out != data:
                print(f"FAIL [dewxxd fuzz normal -r #{idx}] cols={cols} grp={grp} auto={autoskip} n={n} got={len(r_out)}")
                sys.exit(1)
            checks += 1
        elif mode == 1:
            # Plain -p + round-trip -r -p!
            cols = rng.choice([0, 1, 7, 16, 30, 64])
            args = ["-p", "-c", str(cols)]
            if upper:
                args.append("-u")
            dump = check_oracle(f"fuzz plain #{idx}", args, data, plain=True, cols=cols, upper=upper)
            r_rc, r_out, _ = run_cmd([str(DEWXXD), "-r", "-p"], dump)
            if r_rc != 0 or r_out != data:
                print(f"FAIL [dewxxd fuzz plain -r -p #{idx}] cols={cols} n={n} got={len(r_out)}")
                sys.exit(1)
            checks += 1
        elif mode == 2:
            # Seek + len + display offset
            seek = rng.randint(0, min(n, 200))
            length = rng.randint(0, max(0, n - seek))
            off = rng.choice([0, 16, 0x1000, 0xDEAD00])
            args = ["-s", str(seek), "-l", str(length), "-o", hex(off)]
            if upper:
                args.append("-u")
            check_oracle(f"fuzz seek/len/off #{idx}", args, data, seek=seek, length=length, offset=off, upper=upper)
        elif mode == 3:
            # Little-endian -e
            grp = rng.choice([1, 2, 4, 8])
            cols = rng.choice([8, 12, 16, 24])
            args = ["-e", "-c", str(cols), "-g", str(grp)]
            if upper:
                args.append("-u")
            check_oracle(f"fuzz le #{idx}", args, data, le=True, cols=cols, group=grp, upper=upper)
        elif mode == 4:
            # Bits -b + round-trip -r -b!
            cols = rng.choice([1, 4, 6, 8])
            grp = rng.choice([0, 1, 2, 4])
            args = ["-b", "-c", str(cols), "-g", str(grp)]
            bdump = check_oracle(f"fuzz bits #{idx}", args, data[:256], bits=True, cols=cols, group=grp)
            brevs = ["-r", "-b"] if cols == 6 else ["-r", "-b", "-c", str(cols)]
            rb_rc, rb_out, _ = run_cmd([str(DEWXXD), *brevs], bdump)
            if rb_rc != 0 or rb_out != data[:256]:
                print(f"FAIL [dewxxd fuzz bits -r -b #{idx}] cols={cols} grp={grp} n={len(data[:256])} got={len(rb_out)}")
                sys.exit(1)
            checks += 1
        else:
            # C include -i
            cols = rng.choice([1, 8, 12, 16])
            args = ["-i", "-c", str(cols)]
            if upper:
                args.append("-u")
            check_oracle(f"fuzz include #{idx}", args, data[:512], include=True, cols=cols, upper=upper)

    print(f"  [ok] dewxxd: {checks:,} oracle, round-trip, od/hexdump & fuzz checks passed 100%!")
    return checks


def main() -> None:
    for bin_path in (DEWBASE64, DEWTR, DEWXXD):
        if not bin_path.exists():
            print(f"Missing binary: {bin_path}", file=sys.stderr)
            sys.exit(1)

    c1 = test_dewbase64()
    c2 = test_dewtr()
    c3 = test_dewxxd()
    total = c1 + c2 + c3
    print(f"\nALL {total:,} DIFFERENTIAL & FUZZ CHECKS PASSED ACROSS dewbase64 ({c1:,}), dewtr ({c2:,}), AND dewxxd ({c3:,})!")


if __name__ == "__main__":
    main()
