#!/usr/bin/env python3
"""Differential correctness & fuzz test suite for DewGrep vs GNU grep (LC_ALL=C)."""

from __future__ import annotations

import os
import pathlib
import random
import subprocess
import sys
import tempfile

ROOT = pathlib.Path(__file__).resolve().parent.parent
DEWGREP = ROOT / "build" / "dewgrep" / "dewgrep"
ENV_C = {**os.environ, "LC_ALL": "C"}
TEST_COUNT = 0


def run_cmd(cmd: list[str], stdin_bytes: bytes | None = None) -> tuple[int, bytes, bytes]:
    p = subprocess.run(cmd, input=stdin_bytes, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=ENV_C)
    return p.returncode, p.stdout, p.stderr


def assert_same(
    desc: str,
    dg_args: list[str],
    grep_args: list[str],
    stdin_bytes: bytes | None = None,
    fixed: bool = False,
    quiet: bool = False,
    check_err_nonempty_on_2: bool = True,
) -> None:
    global TEST_COUNT
    d_rc, d_out, d_err = run_cmd([str(DEWGREP), *dg_args], stdin_bytes)
    g_cmd = ["grep", "-F", *grep_args] if fixed else ["grep", "-E", *grep_args]
    g_rc, g_out, g_err = run_cmd(g_cmd, stdin_bytes)
    if d_rc != g_rc or d_out != g_out or (check_err_nonempty_on_2 and d_rc == 2 and len(d_err) == 0):
        print(f"FAIL [{desc}]")
        print(f"  dewgrep args: {dg_args} -> rc={d_rc}, out_len={len(d_out)}, err={d_err!r}")
        print(f"  grep    args: {grep_args} -> rc={g_rc}, out_len={len(g_out)}, err={g_err!r}")
        if d_out != g_out:
            print(f"  dewgrep out[:300]: {d_out[:300]!r}")
            print(f"  grep    out[:300]: {g_out[:300]!r}")
        sys.exit(1)
    TEST_COUNT += 1
    if not quiet:
        print(f"  [ok] {desc}")


def main() -> None:
    if not DEWGREP.exists():
        print(f"Missing binary: {DEWGREP}", file=sys.stderr)
        sys.exit(1)

    with tempfile.TemporaryDirectory() as td:
        tdir = pathlib.Path(td)

        # 1. Exhaustive boundary-offset test file (matches at every offset 0..200)
        lines: list[bytes] = []
        for off in range(200):
            pad = b"a" * off
            lines.append(pad + b"NeedleXYZ" + b"b" * (off % 17) + b"\n")
            lines.append(pad + b"no_hit_here_" + bytes(str(off), "ascii") + b"\n")
        lines.extend([
            b"\n",
            b"X\n",
            b"needleXYZ\n",
            b"NEEDLExyz\n",
            b"prefix_NeedleXYZ_suffix\n",
            b"aaaa bbbb aaaaaaaa\n",
            "café Naïve NeedleXYZ Übung\n".encode("utf-8"),
            b"fn foo_bar(x: U32) -> U32\n",
            b"fn baz123() -> Unit\n",
            b"error: connection timeout at 12345\n",
            b"warning: slow response\n",
            b"alpha one\nbeta two\ngamma three\ndelta four\nepsilon five\n",
            b"123456\nabc123\n999\n",
            b"no trailing newline NeedleXYZ",
        ])
        f_small = tdir / "small.txt"
        f_small.write_bytes(b"".join(lines))

        # 2. Large (> 512 KiB) file to exercise zero-copy mmap path + multi-chunk stdin path
        big_chunk = b"".join(lines)
        f_large = tdir / "large.txt"
        f_large.write_bytes(big_chunk * 25)  # ~1.3 MiB

        # 3. No-match file
        f_none = tdir / "none.txt"
        f_none.write_bytes(b"nothing interesting here\n" * 500)

        print("==> Running differential tests vs GNU grep -E/-F (LC_ALL=C)")
        for label, fpath in [("small/read", str(f_small)), ("large/mmap", str(f_large))]:
            assert_same(f"{label}: multi-byte literal", ["NeedleXYZ", fpath], ["NeedleXYZ", fpath])
            assert_same(f"{label}: -F literal", ["-F", "NeedleXYZ", fpath], ["NeedleXYZ", fpath], fixed=True)
            assert_same(f"{label}: single-byte literal", ["X", fpath], ["X", fpath])
            assert_same(f"{label}: repeated-byte literal", ["aaaaa", fpath], ["aaaaa", fpath])
            assert_same(f"{label}: 2-byte literal", ["YZ", fpath], ["YZ", fpath])
            assert_same(f"{label}: 4-byte literal", ["eXYZ", fpath], ["eXYZ", fpath])
            assert_same(f"{label}: -c count", ["-c", "NeedleXYZ", fpath], ["-c", "NeedleXYZ", fpath])
            assert_same(f"{label}: -n line numbers", ["-n", "NeedleXYZ", fpath], ["-n", "NeedleXYZ", fpath])
            assert_same(f"{label}: -i ignore case (SIMD+SWAR)", ["-i", "needlexyz", fpath], ["-i", "needlexyz", fpath])
            assert_same(f"{label}: -i -c short needle", ["-ic", "xyz", fpath], ["-ic", "xyz", fpath])
            assert_same(f"{label}: -w word regexp", ["-w", "NeedleXYZ", fpath], ["-w", "NeedleXYZ", fpath])
            assert_same(f"{label}: -v invert match", ["-v", "NeedleXYZ", fpath], ["-v", "NeedleXYZ", fpath])
            assert_same(f"{label}: -o only matching", ["-o", "NeedleXYZ", fpath], ["-o", "NeedleXYZ", fpath])
            assert_same(f"{label}: -m 5 max count", ["-m", "5", "NeedleXYZ", fpath], ["-m", "5", "NeedleXYZ", fpath])
            assert_same(f"{label}: -l files with matches", ["-l", "NeedleXYZ", fpath], ["-l", "NeedleXYZ", fpath])
            assert_same(f"{label}: -q quiet hit", ["-q", "NeedleXYZ", fpath], ["-q", "NeedleXYZ", fpath])
            assert_same(f"{label}: -q quiet miss", ["-q", "ZZZZ_NOT_FOUND", fpath], ["-q", "ZZZZ_NOT_FOUND", fpath])
            assert_same(f"{label}: 3-branch multi-lit (AVX2+SWAR)", ["alpha|beta|gamma", fpath], ["alpha|beta|gamma", fpath])
            assert_same(f"{label}: 5-branch multi-lit (Teddy)", ["alpha|beta|gamma|delta|epsilon", fpath], ["alpha|beta|gamma|delta|epsilon", fpath])
            assert_same(f"{label}: prefiltered regex", ["fn [a-z_]+", fpath], ["fn [a-z_]+", fpath])
            assert_same(f"{label}: prefiltered regex .*", ["error: .*timeout", fpath], ["error: .*timeout", fpath])
            assert_same(f"{label}: anchored digits regex", ["^[0-9]+$", fpath], ["^[0-9]+$", fpath])

        # Multi-file tests
        assert_same("multi-file default -H", ["NeedleXYZ", str(f_small), str(f_none)], ["NeedleXYZ", str(f_small), str(f_none)])
        assert_same("multi-file -h", ["-h", "NeedleXYZ", str(f_small), str(f_none)], ["-h", "NeedleXYZ", str(f_small), str(f_none)])
        assert_same("multi-file -c", ["-c", "NeedleXYZ", str(f_small), str(f_none)], ["-c", "NeedleXYZ", str(f_small), str(f_none)])
        assert_same("multi-file -l", ["-l", "NeedleXYZ", str(f_small), str(f_none)], ["-l", "NeedleXYZ", str(f_small), str(f_none)])

        # Streaming stdin > 256 KiB test (chunk boundary carry-over)
        large_bytes = f_large.read_bytes()
        assert_same("stdin stream 1.3 MiB -n", ["-n", "NeedleXYZ"], ["-n", "NeedleXYZ"], stdin_bytes=large_bytes)
        assert_same("stdin stream 1.3 MiB -c", ["-c", "NeedleXYZ"], ["-c", "NeedleXYZ"], stdin_bytes=large_bytes)

        # === Permanent Astra Review Regressions ===
        print("==> Running Astra P1/P2 regression tests")
        # P1 #1: SWAR borrow on adjacent '\n' (0x0A) + '\v' (0x0B)
        assert_same("SWAR zero-borrow: -n with \\n\\v", ["-n", "x"], ["-n", "x"], stdin_bytes=b"\n\v12345\nx\n")
        assert_same("SWAR zero-borrow: line-start with \\n\\v", ["x"], ["x"], stdin_bytes=b"\n\v123456x\n")
        assert_same("SWAR zero-borrow: 17KB \\n\\v count", ["-n", "END"], ["-n", "END"],
                    stdin_bytes=(b"\n\v" * 8500) + b"END\n")

        # P1 #2: Streaming logical lines > 256 KiB (must NOT split at 262144!)
        long_line_ab = b"a" * 262144 + b"b\n"
        assert_same("stream >256KiB line: -c ab", ["-c", "ab"], ["-c", "ab"], stdin_bytes=long_line_ab)
        assert_same("stream >256KiB line: -c a", ["-c", "a"], ["-c", "a"], stdin_bytes=long_line_ab)
        long_line_a = b"a" * 262145 + b"\n"
        assert_same("stream >256KiB line: -c a (262145)", ["-c", "a"], ["-c", "a"], stdin_bytes=long_line_a)
        assert_same("stream >256KiB line: ^a$ no false match", ["^a$"], ["^a$"], stdin_bytes=long_line_a)

        # P1 #3: -o on regex, zero-length, empty, and -v
        assert_same("-o regex a+", ["-o", "a+"], ["-o", "a+"], stdin_bytes=b"baacaa\n")
        assert_same("-o zero-length ^", ["-o", "^"], ["-o", "^"], stdin_bytes=b"x\n")
        assert_same("-o empty pattern", ["-o", ""], ["-o", ""], stdin_bytes=b"foo\n")
        assert_same("-vo inverted only-matching", ["-vo", "a"], ["-vo", "a"], stdin_bytes=b"b\n")

        # P1 #4: -w word boundaries + leftmost-longest alternation
        assert_same("-w regex oo+ on foo", ["-w", "oo+"], ["-w", "oo+"], stdin_bytes=b"foo\n")
        assert_same("-w multi-lit f|foo on foo", ["-w", "f|foo"], ["-w", "f|foo"], stdin_bytes=b"foo\n")
        assert_same("-o longest alt a|aa on aa", ["-o", "a|aa"], ["-o", "a|aa"], stdin_bytes=b"aa\n")
        assert_same("-wi FOO|BAR on foobar", ["-wi", "FOO|BAR"], ["-wi", "FOO|BAR"], stdin_bytes=b"foobar\n")
        assert_same("-wi FOO|BAR on BAR!", ["-wi", "FOO|BAR"], ["-wi", "FOO|BAR"], stdin_bytes=b"bar!\n")

        # P1 #5: Multiple -e patterns, 4096B pattern, >4096 file operands
        assert_same("multiple -e regex", ["-e", "one", "-e", "two"], ["-e", "one", "-e", "two"], stdin_bytes=b"one\nthree\ntwo\n")
        assert_same("multiple -F -e fixed", ["-F", "-e", "one", "-e", "two"], ["-e", "one", "-e", "two"], stdin_bytes=b"one\nthree\ntwo\n", fixed=True)
        assert_same("newline-separated pattern", ["one\ntwo"], ["one\ntwo"], stdin_bytes=b"one\nthree\ntwo\n")
        p4096 = "x" * 4096
        assert_same("4096-byte fixed pat no false match on 4095", ["-F", p4096], [p4096], stdin_bytes=(b"x" * 4095 + b"\n"), fixed=True)
        assert_same("4096-byte fixed pat exact match", ["-F", p4096], [p4096], stdin_bytes=(b"x" * 4096 + b"\n"), fixed=True)
        # > 4096 file operands
        f_hit = tdir / "hit_last.txt"
        f_hit.write_bytes(b"FOUND_4097\n")
        many_args = ["-l", "FOUND_4097", *([str(f_none)] * 4096), str(f_hit)]
        assert_same(">4096 file operands", many_args, many_args)

        # P1 #6: Strict ERE parser, POSIX classes, {m,n}, []a], 255-char anchored regex
        assert_same("malformed ERE unclosed (", ["(foo"], ["(foo"], stdin_bytes=b"foo\n")
        assert_same("malformed ERE trailing \\", ["foo\\"], ["foo\\"], stdin_bytes=b"foo\n")
        assert_same("malformed ERE reversed [z-a]", ["[z-a]"], ["[z-a]"], stdin_bytes=b"a\n")
        assert_same("malformed ERE {3,1}", ["a{3,1}"], ["a{3,1}"], stdin_bytes=b"aa\n")
        assert_same("POSIX class [[:digit:]]", ["[[:digit:]]+"], ["[[:digit:]]+"], stdin_bytes=b"d]\n123\n")
        assert_same("interval quantifier a{2}", ["a{2}"], ["a{2}"], stdin_bytes=b"a{2}\naa\n")
        assert_same("interval quantifier a{2,3}", ["^a{2,3}$"], ["^a{2,3}$"], stdin_bytes=b"a\naa\naaa\naaaa\n")
        assert_same("bracket class []a] matches ]", ["[]a]"], ["[]a]"], stdin_bytes=b"]\nb\n")
        assert_same("255-char anchored ^a...a$ rejects 256", ["^" + ("a" * 255) + "$"], ["^" + ("a" * 255) + "$"],
                    stdin_bytes=(b"a" * 256 + b"\n"))
        assert_same("255-char anchored ^a...a$ accepts 255", ["^" + ("a" * 255) + "$"], ["^" + ("a" * 255) + "$"],
                    stdin_bytes=(b"a" * 255 + b"\n"))

        # P2 regressions: -m0, invalid -m, seekable stdin, /proc/version, direct dir, -r single file, -R symlink
        assert_same("-m0 matches nothing", ["-m0", "a"], ["-m0", "a"], stdin_bytes=b"a\na\n")
        assert_same("invalid -m 3abc -> exit 2", ["-m", "3abc", "a"], ["-m", "3abc", "a"], stdin_bytes=b"a\n")
        assert_same("overflow -m saturates (no wrap to 1)", ["-m", "18446744073709551617", "a"], ["-m", "18446744073709551617", "a"], stdin_bytes=b"a\na\n")
        assert_same("missing trailing -m -> exit 2", ["a", "-m"], ["a", "-m"], stdin_bytes=b"a\n")
        assert_same("/proc/version zero-size pseudo-file", ["-c", "Linux", "/proc/version"], ["-c", "Linux", "/proc/version"])
        assert_same("direct dir without -r -> exit 2", ["a", str(tdir)], ["a", str(tdir)])
        assert_same("-r on single regular file omits prefix", ["-r", "NeedleXYZ", str(f_small)], ["-r", "NeedleXYZ", str(f_small)])

        # Seekable stdin position check after -m1
        f_seek = tdir / "seek.txt"
        f_seek.write_bytes(b"one\ntwo\nthree\n")
        with open(f_seek, "rb") as sf:
            p_seek = subprocess.run([str(DEWGREP), "-m1", "one"], stdin=sf, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=ENV_C)
            pos_after = os.lseek(sf.fileno(), 0, os.SEEK_CUR)
            assert p_seek.returncode == 0 and p_seek.stdout == b"one\n", f"seek -m1 bad output: {p_seek.stdout!r}"
            assert pos_after == 4, f"seekable stdin offset after -m1 was {pos_after}, expected 4"
        global TEST_COUNT
        TEST_COUNT += 1
        print("  [ok] seekable stdin offset restored after -m1")

        # -R follows symlinks
        sym_dir = tdir / "symtree"
        sym_dir.mkdir()
        target_f = tdir / "symlink_target.txt"
        target_f.write_bytes(b"SYMLINK_HIT_99\n")
        os.symlink(target_f, sym_dir / "link.txt")
        d_rc, d_out, _ = run_cmd([str(DEWGREP), "-R", "SYMLINK_HIT_99", str(sym_dir)])
        g_rc, g_out, _ = run_cmd(["grep", "-ER", "SYMLINK_HIT_99", str(sym_dir)])
        assert d_rc == g_rc == 0 and d_out == g_out, f"-R symlink mismatch: {d_out!r} vs {g_out!r}"
        TEST_COUNT += 1
        print("  [ok] -R follows symlinks")

        # === Astra Round 2 P1/P2 Regression Tests ===
        print("==> Running Astra Round 2 P1/P2 regression tests")
        # P1.1: empty -e does not discard non-empty alternatives or bypass syntax checks
        assert_same("R2 P1.1: -o -e '' -e foo", ["-o", "-e", "", "-e", "foo"], ["-o", "-e", "", "-e", "foo"], stdin_bytes=b"foo\n")
        assert_same("R2 P1.1: -w -e '' -e foo", ["-w", "-e", "", "-e", "foo"], ["-w", "-e", "", "-e", "foo"], stdin_bytes=b"foo\n")
        assert_same("R2 P1.1: -w -e '' -e bar", ["-w", "-e", "", "-e", "bar"], ["-w", "-e", "", "-e", "bar"], stdin_bytes=b"foo\n")
        assert_same("R2 P1.1: -e '' -e bad(", ["-e", "", "-e", "("], ["-e", "", "-e", "("], stdin_bytes=b"foo\n")
        # P1.2: -vw multi-literal checks shorter valid word alternatives
        assert_same("R2 P1.2: -vw a|a-b on a-bc", ["-vw", "a|a-b"], ["-vw", "a|a-b"], stdin_bytes=b"a-bc\n")
        assert_same("R2 P1.2: -w a|a-b on a-bc", ["-w", "a|a-b"], ["-w", "a|a-b"], stdin_bytes=b"a-bc\n")
        # P1.3: repeated leading caret [^^] in regex prefilter
        assert_same("R2 P1.3: x[^^]|z on z", ["x[^^]|z"], ["x[^^]|z"], stdin_bytes=b"z\n")
        assert_same("R2 P1.3: x[^^]|z on x^", ["x[^^]|z"], ["x[^^]|z"], stdin_bytes=b"x^\n")
        assert_same("R2 P1.3: x[^^]|z on xa", ["x[^^]|z"], ["x[^^]|z"], stdin_bytes=b"xa\n")
        # P1.5: independent ERE validation across multiple -e patterns
        assert_same("R2 P1.5: -e ( -e )", ["-e", "(", "-e", ")"], ["-e", "(", "-e", ")"], stdin_bytes=b"foo\n")
        # P2.2: -cm0 and -m0 with missing file
        assert_same("R2 P2.2: -cm0 foo", ["-cm0", "foo"], ["-cm0", "foo"], stdin_bytes=b"foo\n")
        assert_same("R2 P2.2: -m0 nonexistent", ["-m0", "foo", str(tdir / "does_not_exist_m0")], ["-m0", "foo", str(tdir / "does_not_exist_m0")])
        # P2.3: 4096-byte literal combined with -e foo in ERE, -F, and -Fi
        p4096 = "a" * 4096
        assert_same("R2 P2.3: 4096B + foo ERE", ["-e", p4096, "-e", "foo"], ["-e", p4096, "-e", "foo"], stdin_bytes=b"foo\n")
        assert_same("R2 P2.3: 4096B + foo -Fi", ["-Fi", "-e", p4096, "-e", "foo"], ["-i", "-e", p4096, "-e", "foo"], stdin_bytes=b"FOO\n", fixed=True)
        assert_same("R2 P2.3: 4096B match -Fi", ["-Fi", "-e", p4096, "-e", "foo"], ["-i", "-e", p4096, "-e", "foo"], stdin_bytes=(b"A" * 4096) + b"\n", fixed=True)

        # P1.4: linear-time O(N*M) NFA span matching on 16 KiB adversarial input
        import time
        t0 = time.perf_counter()
        d_rc, d_out, _ = run_cmd([str(DEWGREP), "-o", "a+b"], stdin_bytes=(b"a" * 16384) + b"\n")
        dt_ms = (time.perf_counter() - t0) * 1000.0
        assert d_rc == 1 and d_out == b"" and dt_ms < 250.0, f"-o a+b 16KiB failed or slow: rc={d_rc}, {dt_ms:.1f}ms"
        TEST_COUNT += 1
        print(f"  [ok] R2 P1.4: -o a+b 16 KiB linear O(N*M) ({dt_ms:.2f} ms)")

        # P2.1: -R symlink cycle and dangling symlink
        loop_dir = tdir / "loopdir"
        loop_dir.mkdir()
        (loop_dir / "hit.txt").write_bytes(b"LOOP_MATCH\n")
        os.symlink(".", loop_dir / "self")
        d_rc, d_out, d_err = run_cmd([str(DEWGREP), "-R", "LOOP_MATCH", str(loop_dir)])
        g_rc, g_out, _ = run_cmd(["grep", "-ER", "LOOP_MATCH", str(loop_dir)])
        assert d_rc == g_rc == 0 and d_out == g_out and b"loop" in d_err, f"-R loop mismatch: rc={d_rc}, out={d_out!r}, err={d_err!r}"
        TEST_COUNT += 1
        print("  [ok] R2 P2.1: -R recursive symlink loop detected")

        dang_dir = tdir / "dangdir"
        dang_dir.mkdir()
        os.symlink("/nonexistent_target_dewgrep_r2", dang_dir / "broken")
        d_rc, d_out, d_err = run_cmd([str(DEWGREP), "-R", "LOOP_MATCH", str(dang_dir)])
        g_rc, g_out, _ = run_cmd(["grep", "-ER", "LOOP_MATCH", str(dang_dir)])
        assert d_rc == g_rc == 2 and d_out == g_out == b"" and len(d_err) > 0, f"-R dangling mismatch: rc={d_rc}, err={d_err!r}"
        TEST_COUNT += 1
        print("  [ok] R2 P2.1: -R dangling symlink reports error + exit 2")

        # === Astra Round 3 P1/P2 Regression Tests ===
        print("==> Running Astra Round 3 P1/P2 regression tests")
        # R3 P1.1: repeated -o 'a|a+b', -o -e '' -e 'a+b', -co, -qo linear time on 16 KiB
        data16k = (b"a" * 16384) + b"\n"
        for lbl, r3_args in [
            ("R3 P1.1: 16KiB -o a|a+b", ["-o", "a|a+b"]),
            ("R3 P1.1: 16KiB -o -e '' -e a+b", ["-o", "-e", "", "-e", "a+b"]),
            ("R3 P1.1: 16KiB -co a|a+b", ["-co", "a|a+b"]),
            ("R3 P1.1: 16KiB -qo a|a+b", ["-qo", "a|a+b"]),
        ]:
            t0 = time.perf_counter()
            d_rc, d_out, _ = run_cmd([str(DEWGREP), *r3_args], stdin_bytes=data16k)
            dt_ms = (time.perf_counter() - t0) * 1000.0
            g_rc, g_out, _ = run_cmd(["grep", "-E", *r3_args], stdin_bytes=data16k)
            assert d_rc == g_rc and d_out == g_out and dt_ms < 250.0, f"{lbl} fail: rc={d_rc}/{g_rc}, {dt_ms:.1f}ms"
            TEST_COUNT += 1
            print(f"  [ok] {lbl} ({dt_ms:.2f} ms)")
        # R3 P1.2: literal brace prefilter x{[0-9]+}
        assert_same("R3 P1.2: x{[0-9]+} match", ["x{[0-9]+}"], ["x{[0-9]+}"], stdin_bytes=b"x{3}\n")
        assert_same("R3 P1.2: x{[0-9]+} miss", ["x{[0-9]+}"], ["x{[0-9]+}"], stdin_bytes=b"x3\n")
        # R3 P2.1: -R sibling directory alias prints both paths without loop warning
        alias_dir = tdir / "aliasdir"
        (alias_dir / "real").mkdir(parents=True)
        (alias_dir / "real" / "data").write_bytes(b"ALIAS_HIT\n")
        os.symlink("real", alias_dir / "link")
        d_rc, d_out, d_err = run_cmd([str(DEWGREP), "-R", "ALIAS_HIT", str(alias_dir)])
        g_rc, g_out, _ = run_cmd(["grep", "-ER", "ALIAS_HIT", str(alias_dir)])
        assert d_rc == g_rc == 0 and sorted(d_out.splitlines()) == sorted(g_out.splitlines()) and d_err == b"", (
            f"-R alias mismatch: {d_out!r} vs {g_out!r}, err={d_err!r}"
        )
        TEST_COUNT += 1
        print("  [ok] R3 P2.1: -R sibling directory alias visited cleanly without false loop warning")
        # R3 P2.2: 4096B + empty in -Fio / -Fo / ERE + 33 distinct 64B literals
        assert_same("R3 P2.2: -Fio -e '' -e 4096B", ["-Fio", "-e", "", "-e", p4096], ["-io", "-e", "", "-e", p4096], stdin_bytes=(p4096 + "\n").encode(), fixed=True)
        assert_same("R3 P2.2: -o -e '' -e 4096B ERE", ["-o", "-e", "", "-e", p4096], ["-o", "-e", "", "-e", p4096], stdin_bytes=(p4096 + "\n").encode())
        args33 = [x for i in range(33) for x in ("-e", f"PAT_{i:02d}_" + "x" * 57)]
        assert_same("R3 P2.2: 33x64B literals", ["-F", *args33], args33, stdin_bytes=(f"PAT_32_" + "x" * 57 + "\n").encode(), fixed=True)
        # R3 P2.3: -Fiow and -Eiow adjacent punctuation
        assert_same("R3 P2.3: -Fiow -e a -e - on A-", ["-Fiow", "-e", "a", "-e", "-"], ["-iow", "-e", "a", "-e", "-"], stdin_bytes=b"A-\n", fixed=True)
        assert_same("R3 P2.3: -Eiow a|- on A-", ["-Eiow", "a|-"], ["-iow", "a|-"], stdin_bytes=b"A-\n")

        # === Astra Round 4 P1/P2 Regression Tests ===
        print("==> Running Astra Round 4 P1/P2 regression tests")
        # R4 P1.1: mixed empty + literal on blank line
        for lbl, r4_args, g_args, is_f in [
            ("R4 P1.1: -F -e '' -e a on blank line", ["-F", "-e", "", "-e", "a"], ["-e", "", "-e", "a"], True),
            ("R4 P1.1: -Fc -e '' -e a on blank line", ["-Fc", "-e", "", "-e", "a"], ["-c", "-e", "", "-e", "a"], True),
            ("R4 P1.1: -Fv -e '' -e a on blank line", ["-Fv", "-e", "", "-e", "a"], ["-v", "-e", "", "-e", "a"], True),
            ("R4 P1.1: -Fo -e '' -e a on blank line", ["-Fo", "-e", "", "-e", "a"], ["-o", "-e", "", "-e", "a"], True),
            ("R4 P1.1: -Fw -e '' -e a on blank line", ["-Fw", "-e", "", "-e", "a"], ["-w", "-e", "", "-e", "a"], True),
        ]:
            assert_same(lbl, r4_args, g_args, stdin_bytes=b"\n", fixed=is_f)
        # R4 P1.2: 256 KiB single-line -o 'a|a+b' strictly linear O(N*M)
        big_a = tdir / "big_a_256k.txt"
        big_a.write_bytes((b"a" * 262144) + b"\n")
        t0 = time.perf_counter()
        d_rc, d_out, d_err = run_cmd([str(DEWGREP), "-o", "a|a+b", str(big_a)])
        dt_ms = (time.perf_counter() - t0) * 1000.0
        assert d_rc == 0 and len(d_out) == 262144 * 2 and d_err == b"" and dt_ms < 500.0, f"R4 P1.2 256KiB fail: rc={d_rc} len={len(d_out)} {dt_ms:.1f}ms"
        TEST_COUNT += 1
        print(f"  [ok] R4 P1.2: 256 KiB -o a|a+b linear O(N*M) ({dt_ms:.2f} ms)")
        # R4 P1.3: 14 nested sibling aliases -> 16,384 paths
        nest_root = tdir / "nest14"
        nest_root.mkdir()
        cur_d = nest_root
        for _ in range(14):
            nxt_d = cur_d / "d"
            nxt_d.mkdir()
            os.symlink("d", cur_d / "s")
            cur_d = nxt_d
        leaf_d = cur_d / "leaf"
        leaf_d.mkdir()
        (leaf_d / "hit.txt").write_bytes(b"NEST14_HIT\n")
        d_rc, d_out, d_err = run_cmd([str(DEWGREP), "-R", "NEST14_HIT", str(nest_root)])
        assert d_rc == 0 and len(d_out.splitlines()) == 16384 and d_err == b"", f"R4 P1.3 fail: rc={d_rc} lines={len(d_out.splitlines())}"
        TEST_COUNT += 1
        print("  [ok] R4 P1.3: 14 nested sibling aliases found all 16,384 matching paths")
        # R4 P2.1: 1,025 newline-separated -F literals
        pat1025 = "\n".join(f"a{i}" for i in range(1025))
        assert_same("R4 P2.1: 1,025 newline-separated -F literals", ["-F", pat1025], [pat1025], stdin_bytes=b"zzz a1024 yyy\nzzz b999\n", fixed=True)
        # R4 P2.2: -Eiow -e a -e - on A-
        assert_same("R4 P2.2: -Eiow -e a -e - on A-", ["-Eiow", "-e", "a", "-e", "-"], ["-iow", "-e", "a", "-e", "-"], stdin_bytes=b"A-\n")

        # === Astra Round 5 P1/P2 Regression Tests ===
        print("==> Running Astra Round 5 P1/P2 regression tests")
        # R5 P1: alternating short/long (>16 KiB) lines must not reuse stale static dead-cache gen!
        alt_lines = b"x\nx\n" + (b"x" * 16385) + b"\na\n" + (b"y" * 20000) + b"\naa\n"
        assert_same("R5 P1: alternating short/long -Eno a+", ["-Eno", "a+"], ["-no", "a+"], stdin_bytes=alt_lines)
        # R5 P2.2: 4,020B and >4,096B (exceeding Linux PATH_MAX!) directory paths under -r (byte-length safe for multibyte TMPDIR!)
        long_root = tdir / "long_dir_root"
        cur_ld = long_root
        while len(os.fsencode(str(cur_ld))) + 201 < 4020:
            cur_ld = cur_ld / ("d" * 200)
        rem_len = max(1, 4020 - len(os.fsencode(str(cur_ld))) - 1)
        cur_ld = cur_ld / ("e" * min(rem_len, 200))
        cur_ld.mkdir(parents=True)
        (cur_ld / "hit.txt").write_bytes(b"LONG_DIR_MATCH_4020\n")
        d_rc, d_out, d_err = run_cmd([str(DEWGREP), "-r", "LONG_DIR_MATCH_4020", str(long_root)])
        g_rc, g_out, _ = run_cmd(["grep", "-Er", "LONG_DIR_MATCH_4020", str(long_root)])
        assert d_rc == g_rc == 0 and d_out == g_out and d_err == b"", f"R5 P2.2 long dir mismatch: rc={d_rc}/{g_rc}, err={d_err!r}"
        TEST_COUNT += 1
        print("  [ok] R5 P2.2: 4,020-byte directory path searched cleanly under -r")

        # R6/R7 P2: >4,096B path (past PATH_MAX) through 0111 execute-only ancestor, trailing-slash file error, & 4096-component cap
        pfd = os.open(str(cur_ld), os.O_RDONLY | os.O_DIRECTORY)
        try:
            for seg in ["p" * 150, "q" * 150]:
                os.mkdir(seg, dir_fd=pfd)
                nfd = os.open(seg, os.O_RDONLY | os.O_DIRECTORY, dir_fd=pfd)
                os.close(pfd)
                pfd = nfd
            ffd = os.open("deep.txt", os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o644, dir_fd=pfd)
            os.write(ffd, b"DEEP_PATH_MAX_4320\n")
            os.close(ffd)
        finally:
            os.close(pfd)
        d_rc, d_out, d_err = run_cmd([str(DEWGREP), "-rh", "DEEP_PATH_MAX_4320", str(long_root)])
        g_rc, g_out, _ = run_cmd(["grep", "-Erh", "DEEP_PATH_MAX_4320", str(long_root)])
        assert d_rc == g_rc == 0 and d_out == g_out and d_err == b"", f"R6 P2.1 >4096B dir mismatch: rc={d_rc}/{g_rc}, out={d_out!r}, err={d_err!r}"
        TEST_COUNT += 1
        print("  [ok] R6 P2.1: >4,096-byte (past PATH_MAX) directory path matched cleanly via openat")

        # R7 P2.1: execute-only 0111 ancestor above >4096B descendant
        os.chmod(str(long_root), 0o111)
        try:
            sub_start = long_root / ("d" * 200)
            d_rc, d_out, d_err = run_cmd([str(DEWGREP), "-rh", "DEEP_PATH_MAX_4320", str(sub_start)])
            g_rc, g_out, _ = run_cmd(["grep", "-Erh", "DEEP_PATH_MAX_4320", str(sub_start)])
            assert d_rc == g_rc == 0 and d_out == g_out and d_err == b"", f"R7 P2.1 0111 ancestor mismatch: rc={d_rc}/{g_rc}, err={d_err!r}"
            TEST_COUNT += 1
            print("  [ok] R7 P2.1: execute-only (0111) ancestor traversal past PATH_MAX")
        finally:
            os.chmod(str(long_root), 0o755)

        # R7 P2.2 & P2.3: >4096 components error + trailing slash on regular file error
        reg_ex = tdir / "example_reg.txt"
        reg_ex.write_bytes(b"REGULAR_FILE_DATA\n")
        long_slash_path = ("./" * 2048) + str(reg_ex.relative_to(tdir)) + "/"
        p_slash = subprocess.run([str(DEWGREP), "REGULAR", long_slash_path], cwd=str(tdir), capture_output=True, env=ENV_C)
        assert p_slash.returncode == 2 and p_slash.stdout == b"" and len(p_slash.stderr) > 0, f"R7 P2.3 trailing slash fail: rc={p_slash.returncode}"
        TEST_COUNT += 1
        long_comp_path = ("./" * 4096) + "no_such_path"
        p_comp = subprocess.run([str(DEWGREP), "x", long_comp_path], cwd=str(tdir), capture_output=True, env=ENV_C)
        assert p_comp.returncode == 2 and p_comp.stdout == b"" and b"dewgrep: cannot open:" in p_comp.stderr, f"R7 P2.2 4096-comp fail: rc={p_comp.returncode}, err={p_comp.stderr!r}"
        TEST_COUNT += 1
        print("  [ok] R7 P2.2/P2.3: trailing-slash regular file & 4096-component exhaustion reject cleanly with exit 2")

        # Recursive directory walk test (compare sorted output lines vs grep -rn)
        d_rc, d_out, _ = run_cmd([str(DEWGREP), "-rn", "dg_memmem_avx2", str(ROOT / "userspace" / "dewgrep")])
        g_rc, g_out, _ = run_cmd(["grep", "-Ern", "dg_memmem_avx2", str(ROOT / "userspace" / "dewgrep")])
        assert d_rc == g_rc == 0, f"recursive rc mismatch: {d_rc} vs {g_rc}"
        assert sorted(d_out.splitlines()) == sorted(g_out.splitlines()), "recursive output mismatch!"
        TEST_COUNT += 1
        print("  [ok] recursive -rn directory walk")

        # === Randomized Differential Fuzzing (1,000 cases vs GNU grep LC_ALL=C) ===
        print("==> Running 1,000 randomized differential fuzz cases vs GNU grep (LC_ALL=C)")
        rng = random.Random(20270101)
        alphabet = [b"a", b"b", b"c", b"A", b"B", b"1", b"2", b"_", b" ", b"\t", b"\v", b"\r", b":", b"-", b"^"]
        pats_ere = [
            "ab", "a+", "a|aa", "a|a-b", "ab|ba|abc", "a|b|c|1|2", "a{2,3}", "[[:digit:]]+",
            "^[a-c]+$", "ab.*12", "[]a]", "x[^^]|z", "A|b", "", "(ab|ba)+", "\\ba+\\b", "a+b|c",
        ]
        flag_sets = [
            [], ["-c"], ["-n"], ["-i"], ["-ic"], ["-w"], ["-wi"], ["-v"], ["-vc"], ["-vw"],
            ["-o"], ["-oi"], ["-ow"], ["-vo"], ["-m", "2"], ["-m", "0"], ["-cm0"], ["-q"],
        ]
        for idx in range(1000):
            nlines = rng.randint(0, 25)
            buf_parts: list[bytes] = []
            for _ in range(nlines):
                llen = rng.randint(0, 48)
                buf_parts.append(b"".join(rng.choice(alphabet) for _ in range(llen)))
                if rng.random() < 0.9:
                    buf_parts.append(b"\n")
            data = b"".join(buf_parts)
            flags = rng.choice(flag_sets)
            mode_r = rng.random()
            if mode_r < 0.30:
                p1 = b"".join(rng.choice(alphabet[:8]) for _ in range(rng.randint(1, 5))).decode("ascii")
                if rng.random() < 0.45:
                    p2 = b"".join(rng.choice(alphabet[:8]) for _ in range(rng.randint(0, 5))).decode("ascii")
                    args = ["-F", *flags, "-e", p1, "-e", p2]
                    gargs = [*flags, "-e", p1, "-e", p2]
                    assert_same(f"fuzz#{idx}", args, gargs, stdin_bytes=data, fixed=True, quiet=True)
                else:
                    args = ["-F", *flags, "--", p1]
                    gargs = [*flags, "--", p1]
                    assert_same(f"fuzz#{idx}", args, gargs, stdin_bytes=data, fixed=True, quiet=True)
            elif mode_r < 0.45:
                p1 = rng.choice(pats_ere)
                p2 = rng.choice(pats_ere)
                args = [*flags, "-e", p1, "-e", p2]
                assert_same(f"fuzz#{idx}", args, args, stdin_bytes=data, fixed=False, quiet=True)
            else:
                pat = rng.choice(pats_ere)
                args = [*flags, "--", pat]
                assert_same(f"fuzz#{idx}", args, args, stdin_bytes=data, fixed=False, quiet=True)
        print("  [ok] 1,000/1,000 randomized differential fuzz cases matched GNU grep byte-for-byte!")

    print(f"ALL {TEST_COUNT} DIFFERENTIAL & FUZZ TESTS PASSED 100% IDENTICAL TO GNU GREP!")


if __name__ == "__main__":
    main()
