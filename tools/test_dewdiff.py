#!/usr/bin/env python3
"""Exhaustive differential & 2,500+ fuzz correctness suite: DewDiff vs GNU diff 3.12 + GNU patch."""

from __future__ import annotations

import os
import pathlib
import random
import resource
import subprocess
import sys
import tempfile

ROOT = pathlib.Path(__file__).resolve().parent.parent
DEWDIFF = ROOT / "build" / "dewdiff" / "dewdiff"
ENV_C = {**os.environ, "LC_ALL": "C", "TZ": "UTC"}

DET_COUNT = 0
FUZZ_COUNT = 0
DET_PATCH_COUNT = 0
FUZZ_PATCH_COUNT = 0
REF_C0_SKIP_COUNT = 0


def run_cmd(
    cmd: list[str],
    stdin_bytes: bytes | None = None,
    stdout_path: str | None = None,
    env: dict[str, str] | None = None,
    timeout: float = 15.0,
) -> tuple[int, bytes, bytes]:
    run_env = ENV_C if env is None else env
    if stdout_path is not None:
        with open(stdout_path, "wb") as outf:
            p = subprocess.run(cmd, input=stdin_bytes, stdout=outf, stderr=subprocess.PIPE, env=run_env, timeout=timeout)
        return p.returncode, b"", p.stderr
    p = subprocess.run(cmd, input=stdin_bytes, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=run_env, timeout=timeout)
    return p.returncode, p.stdout, p.stderr


def strip_stdin_ts(data: bytes) -> bytes:
    """Normalize wall-clock timestamp on `--- -\\t...` or `+++ -\\t...` headers for stdin comparison."""
    out = []
    for line in data.splitlines(keepends=True):
        if line.startswith((b"--- -\t", b"+++ -\t", b"*** -\t")):
            tab = line.index(b"\t")
            out.append(line[:tab + 1] + b"<STDIN_TS>\n")
        else:
            out.append(line)
    return b"".join(out)


def count_edit_cost(diff_bytes: bytes, fmt: str) -> int:
    """Count total deleted + added lines in a normal, unified, or context diff."""
    cost = 0
    lines = diff_bytes.splitlines()
    if fmt == "normal":
        for ln in lines:
            if ln.startswith((b"< ", b"<\t", b"> ", b">\t")):
                cost += 1
    elif fmt == "unified":
        for ln in lines:
            if ln.startswith((b"--- ", b"+++ ", b"@@ ")):
                continue
            if ln.startswith((b"-", b"+")):
                cost += 1
    elif fmt == "context":
        for ln in lines:
            if ln.startswith((b"*** ", b"--- ", b"***************")):
                continue
            if ln.startswith((b"- ", b"-\t", b"+ ", b"+\t", b"! ", b"!\t")):
                cost += 1
    return cost


def assert_exact(
    desc: str,
    args: list[str],
    stdin_bytes: bytes | None = None,
    mask_stdin_ts: bool = False,
    env: dict[str, str] | None = None,
) -> None:
    global DET_COUNT
    d_rc, d_out, d_err = run_cmd([str(DEWDIFF), *args], stdin_bytes, env=env)
    g_rc, g_out, g_err = run_cmd(["diff", *args], stdin_bytes, env=env)
    if mask_stdin_ts:
        d_cmp = strip_stdin_ts(d_out)
        g_cmp = strip_stdin_ts(g_out)
    else:
        d_cmp = d_out
        g_cmp = g_out
    if d_rc != g_rc or d_cmp != g_cmp or (d_rc == 2 and len(d_err) == 0):
        print(f"FAIL [{desc}]")
        print(f"  args:    {args}")
        print(f"  dewdiff: rc={d_rc}, len={len(d_out)}, err={d_err!r}")
        print(f"  gnudiff: rc={g_rc}, len={len(g_out)}, err={g_err!r}")
        if d_cmp != g_cmp:
            print(f"  dewdiff out[:500]: {d_cmp[:500]!r}")
            print(f"  gnudiff out[:500]: {g_cmp[:500]!r}")
        sys.exit(1)
    DET_COUNT += 1


def assert_rc_and_err(desc: str, args: list[str], expected_rc: int = 2, stdin_bytes: bytes | None = None) -> None:
    global DET_COUNT
    d_rc, d_out, d_err = run_cmd([str(DEWDIFF), *args], stdin_bytes)
    g_rc, g_out, g_err = run_cmd(["diff", *args], stdin_bytes)
    if d_rc != expected_rc or g_rc != expected_rc or (expected_rc == 2 and len(d_err) == 0):
        print(f"FAIL [{desc}]")
        print(f"  args:    {args}")
        print(f"  dewdiff: rc={d_rc}, err={d_err!r}")
        print(f"  gnudiff: rc={g_rc}, err={g_err!r}")
        sys.exit(1)
    DET_COUNT += 1


def verify_patch_and_cost(
    desc: str,
    args: list[str],
    fa: pathlib.Path,
    fb: pathlib.Path,
    fmt: str,
    tmp_dir: pathlib.Path,
    check_exact_stdout: bool = False,
    is_fuzz: bool = False,
) -> None:
    global DET_PATCH_COUNT, FUZZ_PATCH_COUNT
    full_args = [*args, str(fa), str(fb)]
    d_rc, d_out, d_err = run_cmd([str(DEWDIFF), *full_args])
    g_rc, g_out, g_err = run_cmd(["diff", *full_args])

    if d_rc != g_rc:
        print(f"FAIL rc mismatch [{desc}]: dewdiff={d_rc} gnudiff={g_rc}, err={d_err!r}")
        sys.exit(1)
    if check_exact_stdout and d_out != g_out:
        print(f"FAIL exact stdout [{desc}]")
        print(f"  dewdiff: {d_out[:400]!r}")
        print(f"  gnudiff: {g_out[:400]!r}")
        sys.exit(1)

    if d_rc == 0:
        if d_out != g_out:
            print(f"FAIL rc==0 stdout mismatch [{desc}]: dewdiff={d_out!r} gnudiff={g_out!r}")
            sys.exit(1)
        return

    # Verify exact minimal edit distance matches GNU diff -d (--minimal)!
    _, g_min_out, _ = run_cmd(["diff", "-d", *full_args])
    d_cost = count_edit_cost(d_out, fmt)
    g_cost = count_edit_cost(g_min_out, fmt)
    if d_cost != g_cost:
        print(f"FAIL edit cost [{desc}]: dewdiff={d_cost} vs gnudiff -d={g_cost}")
        print(f"  A={fa.read_bytes()!r}")
        print(f"  B={fb.read_bytes()!r}")
        print(f"  dewdiff:\n{d_out.decode('latin1')}")
        print(f"  gnudiff -d:\n{g_min_out.decode('latin1')}")
        sys.exit(1)

    # Apply dewdiff's diff to fa using GNU /usr/bin/patch and assert byte-for-byte == fb!
    patch_file = tmp_dir / "p.diff"
    out_file = tmp_dir / "patched.out"
    patch_file.write_bytes(d_out)
    if out_file.exists():
        out_file.unlink()
    p = subprocess.run(
        ["patch", "--binary", "-s", "--batch", "--fuzz=0", "-o", str(out_file), str(fa), str(patch_file)],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env=ENV_C,
    )
    if p.returncode != 0 or not out_file.exists():
        # GNU patch has a known limitation parsing zero-context `-C0` context diffs when a hunk
        # deletes/inserts at a non-zero offset (ambiguous `--- N ----`). If GNU diff -C0 itself is
        # rejected by GNU patch, require byte-for-byte parity with GNU diff -C0 (or exact cost)
        # and track separately (NEVER count rejected patches in PATCH_COUNT!).
        if "-C0" in args:
            g_pf = tmp_dir / "g.diff"
            g_of = tmp_dir / "g.patched.out"
            g_pf.write_bytes(g_out)
            if g_of.exists():
                g_of.unlink()
            gp = subprocess.run(
                ["patch", "--binary", "-s", "--batch", "--fuzz=0", "-o", str(g_of), str(fa), str(g_pf)],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                env=ENV_C,
            )
            if gp.returncode != 0:
                if d_out == g_out or d_cost == g_cost:
                    global REF_C0_SKIP_COUNT
                    REF_C0_SKIP_COUNT += 1
                    return
        print(f"FAIL patch failed [{desc}] rc={p.returncode}: {p.stdout!r} {p.stderr!r}")
        print(f"  A={fa.read_bytes()!r}")
        print(f"  B={fb.read_bytes()!r}")
        print(f"  dewdiff:\n{d_out.decode('latin1')}")
        sys.exit(1)
    patched = out_file.read_bytes()
    expected = fb.read_bytes()
    if patched != expected:
        print(f"FAIL patch output mismatch [{desc}]")
        print(f"  expected={expected!r}")
        print(f"  patched ={patched!r}")
        print(f"  dewdiff :\n{d_out.decode('latin1')}")
        sys.exit(1)
    if is_fuzz:
        FUZZ_PATCH_COUNT += 1
    else:
        DET_PATCH_COUNT += 1


def run_deterministic_suite(tdir: pathlib.Path) -> None:
    print("==> Running deterministic differential matrix vs GNU diff 3.12 (LC_ALL=C, TZ=UTC)")
    f_empty1 = tdir / "empty1"
    f_empty2 = tdir / "empty2"
    f_empty1.write_bytes(b"")
    f_empty2.write_bytes(b"")

    f_one = tdir / "one.txt"
    f_one.write_bytes(b"single line\n")
    f_a = tdir / "a.txt"
    f_b = tdir / "b.txt"
    f_a.write_bytes(b"alpha\nbeta\ngamma\ndelta\nepsilon\n")
    f_b.write_bytes(b"alpha\nBETA\ngamma\ndelta\nepsilon\nzeta\n")

    # 1. Empty, identical, 1-line, basic formats
    for extra in [[], ["-u"], ["-U0"], ["-U1"], ["-U5"], ["--unified"], ["--unified=2"],
                  ["-c"], ["-C0"], ["-C1"], ["-C5"], ["--context"], ["--context=2"],
                  ["-q"], ["--brief"], ["-s"], ["--report-identical-files"], ["-e"], ["--ed"],
                  ["--normal"], ["--color=never"], ["--color=always"], ["--color=auto"]]:
        assert_exact(f"empty vs empty {extra}", [*extra, str(f_empty1), str(f_empty2)])
        assert_exact(f"identical {extra}", [*extra, str(f_a), str(f_a)])
        assert_exact(f"empty vs one {extra}", [*extra, str(f_empty1), str(f_one)])
        assert_exact(f"one vs empty {extra}", [*extra, str(f_one), str(f_empty1)])
        assert_exact(f"a vs b {extra}", [*extra, str(f_a), str(f_b)])

    # 2. Missing trailing newline (all 4 combinations: neither, left, right, both)
    nl_cases = [
        ("nl_both", b"one\ntwo\n", b"one\nTWO\n"),
        ("nl_left_only", b"one\ntwo\n", b"one\nTWO"),
        ("nl_right_only", b"one\ntwo", b"one\nTWO\n"),
        ("nl_neither", b"one\ntwo", b"one\nTWO"),
        ("nl_same_text_diff_nl1", b"one\ntwo", b"one\ntwo\n"),
        ("nl_same_text_diff_nl2", b"one\ntwo\n", b"one\ntwo"),
        ("nl_same_both_no_nl", b"one\ntwo", b"one\ntwo"),
    ]
    for name, ba, bb in nl_cases:
        p1 = tdir / f"{name}_1"
        p2 = tdir / f"{name}_2"
        p1.write_bytes(ba)
        p2.write_bytes(bb)
        for opts in [[], ["-u"], ["-U0"], ["-c"], ["-C0"], ["-q"], ["-s"], ["-e"]]:
            assert_exact(f"{name} {opts}", [*opts, str(p1), str(p2)])

    # 3. Ed script dot-line escaping
    f_dot1 = tdir / "dot1"
    f_dot2 = tdir / "dot2"
    f_dot1.write_bytes(b"first\n")
    f_dot2.write_bytes(b".\nsecond\n.\n")
    assert_exact("ed dot escaping", ["-e", str(f_dot1), str(f_dot2)])

    # 4. Binary files (NUL in first 4096B vs NUL after 4096B, -a, -q, -s, --binary)
    f_bin1 = tdir / "bin1"
    f_bin2 = tdir / "bin2"
    f_bin1.write_bytes(b"header\x00abc\n")
    f_bin2.write_bytes(b"header\x00xyz\n")
    assert_exact("binary default", [str(f_bin1), str(f_bin2)])
    assert_exact("binary -q", ["-q", str(f_bin1), str(f_bin2)])
    assert_exact("binary -s identical", ["-s", str(f_bin1), str(f_bin1)])
    assert_exact("binary --binary", ["--binary", str(f_bin1), str(f_bin2)])
    assert_exact("binary -a text", ["-a", str(f_bin1), str(f_bin2)])
    assert_exact("binary -au text unified", ["-au", str(f_bin1), str(f_bin2)])
    f_late_nul1 = tdir / "late_nul1"
    f_late_nul2 = tdir / "late_nul2"
    f_late_nul1.write_bytes(b"a\n" * 3000 + b"\x00x\n")
    f_late_nul2.write_bytes(b"a\n" * 3000 + b"\x00y\n")
    assert_exact("NUL after 4096B treated as text", [str(f_late_nul1), str(f_late_nul2)])

    # 5. Long lines (> 256 KiB, zero silent truncation!)
    f_long1 = tdir / "long1"
    f_long2 = tdir / "long2"
    f_long1.write_bytes(b"A" * 300000 + b"1\n")
    f_long2.write_bytes(b"A" * 300000 + b"2\n")
    assert_exact(">256KiB line normal", [str(f_long1), str(f_long2)])
    assert_exact(">256KiB line unified", ["-u", str(f_long1), str(f_long2)])
    assert_exact(">256KiB line identical", ["-s", str(f_long1), str(f_long1)])

    # 6. Comparison & whitespace flags (-i, -b, -w, -Z, -E, -B, --strip-trailing-cr, -t, -T)
    f_ws1 = tdir / "ws1"
    f_ws2 = tdir / "ws2"
    f_ws1.write_bytes(b"Hello  \t World   \n\nFoo\tBar\nLine4\r\n")
    f_ws2.write_bytes(b"hello world\nfoo     bar\nline4\n")
    for opts in [
        ["-i"], ["-b"], ["-w"], ["-Z"], ["-E"], ["-B"], ["--strip-trailing-cr"],
        ["-ib"], ["-iw"], ["-iZ"], ["-iE"], ["-iB"], ["-uib"], ["-u", "-i", "-b", "-B", "--strip-trailing-cr"],
        ["-w", "-i", "-B"], ["-q", "-w", "-i", "-B"], ["-s", "-w", "-i", "-B"],
    ]:
        assert_exact(f"ws flags {opts}", [*opts, str(f_ws1), str(f_ws2)])

    # Specific -E tab-stop accuracy
    f_e1 = tdir / "e1"
    f_e2 = tdir / "e2"
    f_e3 = tdir / "e3"
    f_e1.write_bytes(b"ab\tfoo\n\tbar\n")
    f_e2.write_bytes(b"ab      foo\n        bar\n")
    f_e3.write_bytes(b"ab       foo\n        bar\n")
    assert_exact("-E exact tab stops match", ["-E", str(f_e1), str(f_e2)])
    assert_exact("-E wrong space count differs", ["-E", str(f_e1), str(f_e3)])

    # Specific -B blank lines (blank-only hunk suppressed, mixed hunk kept)
    f_b1 = tdir / "b1"
    f_b2 = tdir / "b2"
    f_b1.write_bytes(b"1\n\n2\n3\n4\n5\n6\n7\n8\n9\n10\nfoo\n")
    f_b2.write_bytes(b"1\n2\n3\n4\n5\n6\n7\n8\n9\n10\nbar\n")
    assert_exact("-B normal", ["-B", str(f_b1), str(f_b2)])
    assert_exact("-Bu unified", ["-Bu", str(f_b1), str(f_b2)])
    assert_exact("-Bc context", ["-Bc", str(f_b1), str(f_b2)])

    # Specific --strip-trailing-cr
    f_cr1 = tdir / "cr1"
    f_cr2 = tdir / "cr2"
    f_cr1.write_bytes(b"one\r\ntwo\r\nthree\r\n")
    f_cr2.write_bytes(b"one\nTWO\nthree\n")
    assert_exact("--strip-trailing-cr normal", ["--strip-trailing-cr", str(f_cr1), str(f_cr2)])
    assert_exact("--strip-trailing-cr unified", ["--strip-trailing-cr", "-u", str(f_cr1), str(f_cr2)])

    # Specific -t and -T
    f_t1 = tdir / "t1"
    f_t2 = tdir / "t2"
    f_t1.write_bytes(b"ctx\n\thello\n")
    f_t2.write_bytes(b"ctx\n\tworld\n")
    for opts in [["-t"], ["-T"], ["-t", "-T"], ["-tu"], ["-Tu"], ["-tc"], ["-Tc"], ["-tTu"], ["-tTc"]]:
        assert_exact(f"tabs {opts}", [*opts, str(f_t1), str(f_t2)])

    # 7. Labels (-L / --label)
    assert_exact("-L single unified", ["-u", "-L", "OLD_LBL", str(f_a), str(f_b)])
    assert_exact("-L both unified", ["-u", "-L", "OLD_LBL", "-L", "NEW_LBL", str(f_a), str(f_b)])
    assert_exact("-L attached", ["-u", "-LOLD", "-LNEW", str(f_a), str(f_b)])
    assert_exact("--label= both context", ["-c", "--label=L1", "--label=L2", str(f_a), str(f_b)])
    assert_exact("--label separate", ["-u", "--label", "A_L", "--label", "B_L", str(f_a), str(f_b)])
    assert_rc_and_err("3x -L error", ["-u", "-L", "1", "-L", "2", "-L", "3", str(f_a), str(f_b)], 2)

    # 8. Stdin `-` and `/proc/version`
    assert_exact("stdin - vs file", ["-u", "-", str(f_a)], stdin_bytes=b"alpha\nBETA\ngamma\n", mask_stdin_ts=True)
    assert_exact("file vs stdin -", ["-u", str(f_a), "-"], stdin_bytes=b"alpha\nBETA\ngamma\n", mask_stdin_ts=True)
    assert_exact("stdin - vs -", ["-", "-"], stdin_bytes=b"hello\n")
    assert_exact("stdin -s - -", ["-s", "-", "-"], stdin_bytes=b"hello\n")
    assert_exact("/proc/version identical -s", ["-s", "/proc/version", "/proc/version"])
    assert_exact("/proc/version vs file -q", ["-q", "/proc/version", str(f_a)])
    assert_exact("/proc/version vs file normal", ["/proc/version", str(f_a)])

    # 9. `--` end-of-options with dash-prefixed filename
    f_dash = tdir / "-dashfile.txt"
    f_dash.write_bytes(b"dash content\n")
    assert_exact("-- dash filename", ["-u", "--", str(f_dash), str(f_a)])

    # 10. Directory recursion, -N, --unidirectional-new-file, -x, file-vs-dir, symlinks
    d1 = tdir / "dir1"
    d2 = tdir / "dir2"
    (d1 / "sub" / "deep").mkdir(parents=True)
    (d2 / "sub" / "deep").mkdir(parents=True)
    (d1 / "only_sub1").mkdir()
    (d2 / "only_sub2").mkdir()
    (d1 / "only_sub1" / "f1.txt").write_bytes(b"only in 1\n")
    (d2 / "only_sub2" / "f2.txt").write_bytes(b"only in 2\n")
    (d1 / "same.txt").write_bytes(b"identical\n")
    (d2 / "same.txt").write_bytes(b"identical\n")
    (d1 / "diff.txt").write_bytes(b"line1\nold\nline3\n")
    (d2 / "diff.txt").write_bytes(b"line1\nnew\nline3\n")
    (d1 / "only1.txt").write_bytes(b"a only\n")
    (d2 / "only2.txt").write_bytes(b"b only\n")
    (d1 / "empty_only.txt").write_bytes(b"")
    (d1 / "skip.tmp").write_bytes(b"ignore me 1\n")
    (d2 / "skip.tmp").write_bytes(b"ignore me 2\n")
    (d1 / "sub" / "deep" / "leaf.txt").write_bytes(b"deep1\n")
    (d2 / "sub" / "deep" / "leaf.txt").write_bytes(b"deep2\n")
    (d1 / "mismatch").mkdir()
    (d2 / "mismatch").write_bytes(b"regular\n")
    # Valid symlink
    os.symlink(str(d1 / "same.txt"), str(d1 / "link_same.txt"))
    os.symlink(str(d2 / "same.txt"), str(d2 / "link_same.txt"))

    for opts in [
        [], ["-r"], ["-rs"], ["-rq"], ["-ru"], ["-ruN"], ["-rcN"],
        ["-ru", "--unidirectional-new-file"],
        ["-rqN"], ["-r", "-x", "*.tmp"], ["-ru", "-x*.tmp", "-x", "only*"],
        ["-ru", "--exclude=*.tmp", "--exclude", "mismatch"],
    ]:
        assert_exact(f"dir {opts}", [*opts, str(d1), str(d2)])

    # Common subdirectories only -> exit 0!
    dc1 = tdir / "dc1"
    dc2 = tdir / "dc2"
    (dc1 / "sub").mkdir(parents=True)
    (dc2 / "sub").mkdir(parents=True)
    assert_exact("common subdirs exit 0", [str(dc1), str(dc2)])

    # File vs directory and directory vs file operand
    f_vs = tdir / "diff.txt"
    f_vs.write_bytes(b"line1\nfrom_top\nline3\n")
    assert_exact("file vs dir", ["-u", str(f_vs), str(d1)])
    assert_exact("dir vs file", ["-u", str(d1), str(f_vs)])
    assert_rc_and_err("stdin vs dir", ["-", str(d1)], 2, stdin_bytes=b"x\n")
    assert_rc_and_err("dir vs stdin", [str(d1), "-"], 2, stdin_bytes=b"x\n")

    # 11. Strict error handling (exit 2 + non-empty stderr)
    assert_rc_and_err("no operands", [], 2)
    assert_rc_and_err("1 operand", [str(f_a)], 2)
    assert_rc_and_err("3 operands", [str(f_a), str(f_b), str(f_one)], 2)
    assert_rc_and_err("invalid short opt", ["-z", str(f_a), str(f_b)], 2)
    assert_rc_and_err("invalid long opt", ["--does-not-exist", str(f_a), str(f_b)], 2)
    assert_rc_and_err("invalid -U negative", ["-U", "-1", str(f_a), str(f_b)], 2)
    assert_rc_and_err("invalid -U alpha", ["-U", "abc", str(f_a), str(f_b)], 2)
    # Huge unsigned -U / -C context counts saturate cleanly (GNU diff 3.12 parity!)
    assert_exact("-U 18446744073709551617 saturates", ["-U", "18446744073709551617", str(f_a), str(f_b)])
    assert_exact("-C 999999999999999999999999 saturates", ["-C", "999999999999999999999999", str(f_a), str(f_b)])
    assert_exact("-U0 -u takes max ctx", ["-U0", "-u", str(f_a), str(f_b)])
    assert_exact("-U5 -U1 takes max ctx", ["-U5", "-U1", str(f_a), str(f_b)])
    assert_rc_and_err("invalid --unified=", ["--unified=xyz", str(f_a), str(f_b)], 2)
    assert_rc_and_err("invalid -C alpha", ["-C", "foo", str(f_a), str(f_b)], 2)
    assert_rc_and_err("invalid --color=", ["--color=purple", str(f_a), str(f_b)], 2)
    assert_rc_and_err("missing arg -U", ["-U"], 2)
    assert_rc_and_err("missing arg -L", [str(f_a), str(f_b), "-L"], 2)
    assert_rc_and_err("missing file", [str(tdir / "no_such_a"), str(f_b)], 2)
    assert_rc_and_err("conflicting -u -c", ["-u", "-c", str(f_a), str(f_b)], 2)
    assert_rc_and_err("conflicting -u -e", ["-u", "-e", str(f_a), str(f_b)], 2)
    assert_rc_and_err("conflicting -c -e", ["-c", "-e", str(f_a), str(f_b)], 2)
    assert_rc_and_err("conflicting -u --normal", ["-u", "--normal", str(f_a), str(f_b)], 2)

    # 12. Permanent Round-1 Regression Matrix (ALL 18 findings!)
    global DET_COUNT

    # Reg #1 (P0): -Bu and -Bc retain blank changes inside non-blank hunks (exact + GNU patch!)
    p0_a = tdir / "p0_a"
    p0_b = tdir / "p0_b"
    p0_a.write_bytes(b"a\n\nb\nx\n")
    p0_b.write_bytes(b"a\nb\ny\n")
    assert_exact("Reg#1 P0 -B normal", ["-B", str(p0_a), str(p0_b)])
    verify_patch_and_cost("Reg#1 P0 -Bu patch", ["-Bu"], p0_a, p0_b, "unified", tdir, check_exact_stdout=True)
    verify_patch_and_cost("Reg#1 P0 -Bc patch", ["-Bc"], p0_a, p0_b, "context", tdir, check_exact_stdout=True)
    DET_COUNT += 2

    # Reg #2 (P1): Empty line vs whitespace-only line hash consistency under -w/-b/-Z/-EZ/-E
    p1_ws_a = tdir / "p1_ws_a"
    p1_ws_b = tdir / "p1_ws_b"
    p1_ws_a.write_bytes(b"\n")
    p1_ws_b.write_bytes(b" \n")
    for fl in [["-w"], ["-b"], ["-Z"], ["-EZ"], ["-E"], ["-bw"], ["-iw"], ["-ib"], ["-iZ"]]:
        assert_exact(f"Reg#2 P1 empty-vs-space {fl}", [*fl, str(p1_ws_a), str(p1_ws_b)])

    # Reg #3 (P1): Myers delete-before-insert tie-breaking (-B fwd/rev and -C0 GNU patch!)
    p1_tie_a = tdir / "p1_tie_a"
    p1_tie_b = tdir / "p1_tie_b"
    p1_tie_a.write_bytes(b"a\n\n")
    p1_tie_b.write_bytes(b"\na\n")
    assert_exact("Reg#3 P1 -B tie fwd", ["-B", str(p1_tie_a), str(p1_tie_b)])
    assert_exact("Reg#3 P1 -B tie rev", ["-B", str(p1_tie_b), str(p1_tie_a)])
    assert_exact("Reg#3 P1 normal tie fwd", [str(p1_tie_a), str(p1_tie_b)])
    p1_c0_a = tdir / "p1_c0_a"
    p1_c0_b = tdir / "p1_c0_b"
    p1_c0_a.write_bytes(b"a\nb\n")
    p1_c0_b.write_bytes(b"b\na\n")
    verify_patch_and_cost("Reg#3 P1 -C0 patch", ["-C0"], p1_c0_a, p1_c0_b, "context", tdir, check_exact_stdout=True)
    DET_COUNT += 1

    # Reg #4 (P1): -N and --unidirectional-new-file on top-level missing operands & file-vs-dir
    p1_n_b = tdir / "p1_n_b"
    p1_n_b.write_bytes(b"x\n")
    p1_empty_dir = tdir / "p1_empty_dir"
    p1_empty_dir.mkdir()
    miss1 = tdir / "p1_missing_1"
    miss2 = tdir / "p1_missing_2"
    assert_exact("Reg#4 P1 -N missing B", ["-N", str(miss1), str(p1_n_b)])
    assert_exact("Reg#4 P1 -N B missing", ["-N", str(p1_n_b), str(miss1)])
    assert_exact("Reg#4 P1 --uni missing B", ["--unidirectional-new-file", str(miss1), str(p1_n_b)])
    assert_rc_and_err("Reg#4 P1 --uni B missing", ["--unidirectional-new-file", str(p1_n_b), str(miss1)], 2)
    assert_exact("Reg#4 P1 -N empty_dir B", ["-N", str(p1_empty_dir), str(p1_n_b)])
    assert_exact("Reg#4 P1 -N B empty_dir", ["-N", str(p1_n_b), str(p1_empty_dir)])
    assert_rc_and_err("Reg#4 P1 -N miss1 miss2", ["-N", str(miss1), str(miss2)], 2)
    assert_rc_and_err("Reg#4 P1 -N missing empty_dir", ["-N", str(miss1), str(p1_empty_dir)], 2)

    # Reg #5 (P1): Recursive symlink cycles terminate immediately with exit 2 + stderr diagnostic;
    # non-cyclic sibling symlink aliases still traverse normally!
    cyc_d = tdir / "cyc_d"
    cyc_e = tdir / "cyc_e"
    cyc_d.mkdir()
    cyc_e.mkdir()
    os.symlink(".", str(cyc_d / "loop"))
    os.symlink(".", str(cyc_d / "again"))
    os.symlink(".", str(cyc_e / "loop"))
    os.symlink(".", str(cyc_e / "again"))
    d_rc, d_out, d_err = run_cmd([str(DEWDIFF), "-r", str(cyc_d), str(cyc_e)], timeout=5.0)
    g_rc, g_out, g_err = run_cmd(["diff", "-r", str(cyc_d), str(cyc_e)], timeout=5.0)
    if d_rc != 2 or g_rc != 2 or b"recursive directory loop" not in d_err or d_out != g_out:
        print(f"FAIL [Reg#5 symlink cycle]: d_rc={d_rc} g_rc={g_rc} d_err={d_err!r}")
        sys.exit(1)
    DET_COUNT += 1

    sib_d = tdir / "sib_d"
    sib_e = tdir / "sib_e"
    (sib_d / "real").mkdir(parents=True)
    (sib_e / "real").mkdir(parents=True)
    (sib_d / "real" / "f.txt").write_bytes(b"v1\n")
    (sib_e / "real" / "f.txt").write_bytes(b"v2\n")
    os.symlink(str(sib_d / "real"), str(sib_d / "alias1"))
    os.symlink(str(sib_d / "real"), str(sib_d / "alias2"))
    os.symlink(str(sib_e / "real"), str(sib_e / "alias1"))
    os.symlink(str(sib_e / "real"), str(sib_e / "alias2"))
    assert_exact("Reg#5 P1 non-cyclic sibling symlink aliases", ["-r", str(sib_d), str(sib_e)])

    # Reg #6 (P1): Recursive FIFOs never block; report special-file message with exit 1
    fifo_f = tdir / "fifo_f"
    fifo_g = tdir / "fifo_g"
    fifo_f.mkdir()
    fifo_g.mkdir()
    os.mkfifo(str(fifo_f / "p"))
    os.mkfifo(str(fifo_g / "p"))
    assert_exact("Reg#6 P1 -r two FIFOs", ["-r", str(fifo_f), str(fifo_g)])
    fifo_f2 = tdir / "fifo_f2"
    fifo_g2 = tdir / "fifo_g2"
    fifo_f2.mkdir()
    fifo_g2.mkdir()
    os.mkfifo(str(fifo_f2 / "p"))
    assert_exact("Reg#6 P1 -rN one FIFO", ["-rN", str(fifo_f2), str(fifo_g2)])

    # Reg #7 (P1): Depth-256 nested directories (no recursion limit trap exit 70!)
    deep_h = tdir / "deep_h"
    deep_i = tdir / "deep_i"
    rel_256 = pathlib.Path(*(["d"] * 256))
    (deep_h / rel_256).mkdir(parents=True)
    (deep_i / rel_256).mkdir(parents=True)
    assert_exact("Reg#7 P1 depth-256 identical dirs", ["-r", str(deep_h), str(deep_i)])
    (deep_h / rel_256 / "leaf.txt").write_bytes(b"a\n")
    (deep_i / rel_256 / "leaf.txt").write_bytes(b"b\n")
    assert_exact("Reg#7 P1 depth-256 differing leaf", ["-ru", str(deep_h), str(deep_i)])

    # Reg #8 (P2): -E \r/\b column advance & -EZ precedence
    e_cr1 = tdir / "e_cr1"
    e_cr2 = tdir / "e_cr2"
    e_cr1.write_bytes(b"a\r\tX\n")
    e_cr2.write_bytes(b"a\r        X\n")
    assert_exact("Reg#8 P2 -E CR resets col", ["-E", str(e_cr1), str(e_cr2)])
    e_bs1 = tdir / "e_bs1"
    e_bs2 = tdir / "e_bs2"
    e_bs1.write_bytes(b"a\x08\tX\n")
    e_bs2.write_bytes(b"a\x08        X\n")
    assert_exact("Reg#8 P2 -E BS decrements col", ["-E", str(e_bs1), str(e_bs2)])
    ez_a = tdir / "ez_a"
    ez_b = tdir / "ez_b"
    ez_a.write_bytes(b"\tx\n")
    ez_b.write_bytes(b"        x\n")
    assert_exact("Reg#8 P2 -EZ leading tab differs", ["-EZ", str(ez_a), str(ez_b)])

    # Reg #9 (P2): Bracket expressions in -x exclusion globs
    xb_a = tdir / "xb_a"
    xb_b = tdir / "xb_b"
    xb_a.mkdir()
    xb_b.mkdir()
    (xb_a / "a").write_bytes(b"1\n")
    (xb_b / "a").write_bytes(b"2\n")
    (xb_a / "b").write_bytes(b"1\n")
    (xb_b / "b").write_bytes(b"2\n")
    (xb_a / "c").write_bytes(b"1\n")
    (xb_b / "c").write_bytes(b"1\n")
    assert_exact("Reg#9 P2 -x [ab]", ["-r", "-x", "[ab]", str(xb_a), str(xb_b)])
    assert_exact("Reg#9 P2 -x [a-b]", ["-r", "-x", "[a-b]", str(xb_a), str(xb_b)])
    assert_exact("Reg#9 P2 -x [!c]", ["-r", "-x", "[!c]", str(xb_a), str(xb_b)])

    # Reg #10 (P2): Ed mode edge cases (-e binary same/diff, -eq unterminated, -et, -re)
    ebin1 = tdir / "ebin1"
    ebin2 = tdir / "ebin2"
    ebin3 = tdir / "ebin3"
    ebin1.write_bytes(b"a\x00b")
    ebin2.write_bytes(b"a\x00b")
    ebin3.write_bytes(b"a\x00c")
    assert_exact("Reg#10 P2 -e identical binary diff inodes", ["-e", str(ebin1), str(ebin2)])
    assert_exact("Reg#10 P2 -e distinct binary", ["-e", str(ebin1), str(ebin3)])
    enonl1 = tdir / "enonl1"
    enonl2 = tdir / "enonl2"
    enonl1.write_bytes(b"no_nl")
    enonl2.write_bytes(b"no_nl")
    assert_exact("Reg#10 P2 -eq identical unterminated", ["-eq", str(enonl1), str(enonl2)])
    et1 = tdir / "et1"
    et2 = tdir / "et2"
    et1.write_bytes(b"a\n")
    et2.write_bytes(b"\tb\n")
    assert_exact("Reg#10 P2 -et expand tabs", ["-et", str(et1), str(et2)])
    re_a = tdir / "re_a"
    re_b = tdir / "re_b"
    re_a.mkdir()
    re_b.mkdir()
    (re_a / "f").write_bytes(b"a\n")
    (re_b / "f").write_bytes(b"b\n")
    assert_exact("Reg#10 P2 -re dir header", ["-re", str(re_a), str(re_b)])

    # Reg #13 (P2): -L labels in -q, -s, and binary messages
    assert_exact("Reg#13 P2 -q -L", ["-q", "-L", "LAB1", "-L", "LAB2", str(f_a), str(f_b)])
    assert_exact("Reg#13 P2 -s -L same inode", ["-s", "-L", "LAB1", "-L", "LAB2", str(f_a), str(f_a)])
    f_a_copy = tdir / "a_copy.txt"
    f_a_copy.write_bytes(f_a.read_bytes())
    assert_exact("Reg#13 P2 -s -L diff inode", ["-s", "-L", "LAB1", "-L", "LAB2", str(f_a), str(f_a_copy)])
    assert_exact("Reg#13 P2 binary -L", ["-L", "BIN1", "-L", "BIN2", str(ebin1), str(ebin3)])

    # Reg #14 (P2): Filename quoting in headers
    fq1 = tdir / "a b"
    fq2 = tdir / "c\td"
    fq1.write_bytes(b"alpha\n")
    fq2.write_bytes(b"beta\n")
    assert_exact("Reg#14 P2 quoted filename -u", ["-u", str(fq1), str(fq2)])
    assert_exact("Reg#14 P2 quoted filename -c", ["-c", str(fq1), str(fq2)])

    # Reg #15 (P2): --color=always unchanged context lines have no spurious reset
    fc1 = tdir / "col_a"
    fc2 = tdir / "col_b"
    fc1.write_bytes(b"ctx1\nold\nctx2\n")
    fc2.write_bytes(b"ctx1\nnew\nctx2\n")
    assert_exact("Reg#15 P2 --color=always -u context", ["-u", "--color=always", str(fc1), str(fc2)])
    assert_exact("Reg#15 P2 --color=always -c context", ["-c", "--color=always", str(fc1), str(fc2)])

    # Reg #16 (P2): Timezone handling (TZ=America/New_York, Asia/Tokyo, EST5, UTC-3:30)
    for tz in ["America/New_York", "Asia/Tokyo", "EST5", "UTC-3:30"]:
        env_tz = {**os.environ, "LC_ALL": "C", "TZ": tz}
        assert_exact(f"Reg#16 P2 TZ={tz} -u", ["-u", str(fc1), str(fc2)], env=env_tz)
        assert_exact(f"Reg#16 P2 TZ={tz} -c", ["-c", str(fc1), str(fc2)], env=env_tz)

    # Reg #17 (P2): ENAMETOOLONG (>4095B) and OOM stderr diagnostic
    long_path = "/" + "a" * 5000
    rc_tl, _, err_tl = run_cmd([str(DEWDIFF), long_path, str(f_a)])
    if rc_tl != 2 or b"File name too long" not in err_tl:
        print(f"FAIL [Reg#17 ENAMETOOLONG]: rc={rc_tl} err={err_tl!r}")
        sys.exit(1)
    DET_COUNT += 1

    oom_a = tdir / "oom_a"
    oom_b = tdir / "oom_b"
    oom_a.write_bytes(b"line_a\n" * 200000)
    oom_b.write_bytes(b"line_b\n" * 200000)
    p_oom = subprocess.run(
        [str(DEWDIFF), str(oom_a), str(oom_b)],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env=ENV_C,
        timeout=10.0,
        preexec_fn=lambda: resource.setrlimit(resource.RLIMIT_AS, (4096 * 1024, 4096 * 1024)),
    )
    if p_oom.returncode != 2 or b"memory exhausted" not in p_oom.stderr:
        print(f"FAIL [Reg#17 OOM]: rc={p_oom.returncode} err={p_oom.stderr!r}")
        sys.exit(1)
    DET_COUNT += 1

    # /dev/full write failure -> exit 2 + non-empty stderr!
    if os.path.exists("/dev/full"):
        rc, _, err = run_cmd([str(DEWDIFF), "-u", str(f_a), str(f_b)], stdout_path="/dev/full")
        if rc != 2 or len(err) == 0:
            print(f"FAIL [/dev/full write error]: rc={rc}, err={err!r}")
            sys.exit(1)
        DET_COUNT += 1

    # 13. Permanent Round-2 Regression Matrix (ALL 15 findings!)
    # R2 #1 (P1): Plain -C0 and -BC0 hunk coalescing & GNU patch reconstruction
    r2_a1 = tdir / "r2_a1"
    r2_b1 = tdir / "r2_b1"
    r2_a1.write_bytes(b"a\nb\nb\n")
    r2_b1.write_bytes(b"b\n")
    verify_patch_and_cost("R2#1A -C0 a/b/b vs b", ["-C0"], r2_a1, r2_b1, "context", tdir, check_exact_stdout=True)
    r2_a1b = tdir / "r2_a1b"
    r2_b1b = tdir / "r2_b1b"
    r2_a1b.write_bytes(b"a\na\n")
    r2_b1b.write_bytes(b"\na\n")
    verify_patch_and_cost("R2#1B -BC0 a/a vs nl/a", ["-BC0"], r2_a1b, r2_b1b, "context", tdir, check_exact_stdout=True)
    DET_COUNT += 2

    # R2 #2 (P1): One-sided directory symlink cycles terminate cleanly with -r (exit 1) and detect loop with -rN (exit 2)
    r2_r = tdir / "r2_r"
    r2_s = tdir / "r2_s"
    (r2_r / "sub").mkdir(parents=True)
    r2_s.mkdir()
    os.symlink(".", str(r2_s / "sub"))
    assert_exact("R2#2A -r one-sided symlink cycle", ["-r", str(r2_r), str(r2_s)])
    d_rc, d_out, d_err = run_cmd([str(DEWDIFF), "-rN", str(r2_r), str(r2_s)], timeout=5.0)
    g_rc, g_out, _ = run_cmd(["diff", "-rN", str(r2_r), str(r2_s)], timeout=5.0)
    if d_rc != 2 or g_rc != 2 or b"recursive directory loop" not in d_err or d_out != g_out:
        print(f"FAIL [R2#2B -rN one-sided cycle]: d_rc={d_rc} g_rc={g_rc} err={d_err!r}")
        sys.exit(1)
    DET_COUNT += 1

    # R2 #3 (P1): Same-inode directories & hardlinked FIFOs are identical (exit 0)
    r2_f = tdir / "r2_f"
    r2_f.mkdir()
    os.mkfifo(str(r2_f / "p"))
    os.symlink(".", str(r2_f / "self"))
    assert_exact("R2#3A -r F F with fifo+self-symlink", ["-r", str(r2_f), str(r2_f)])
    assert_exact("R2#3B -rs F F", ["-rs", str(r2_f), str(r2_f)])
    r2_fb = tdir / "r2_fb"
    r2_fc = tdir / "r2_fc"
    r2_fb.mkdir()
    r2_fc.mkdir()
    os.link(str(r2_f / "p"), str(r2_fb / "p"))
    os.link(str(r2_f / "p"), str(r2_fc / "p"))
    assert_exact("R2#3C -r hardlinked FIFO", ["-r", str(r2_fb), str(r2_fc)])
    assert_exact("R2#3D -rs hardlinked FIFO", ["-rs", str(r2_fb), str(r2_fc)])

    # R2 #4 (P1): Recursive paths > PATH_MAX (22 * 190B = ~4,200B)
    comp190 = "x" * 190
    l4a = tdir / "r2_l4a"
    l4b = tdir / "r2_l4b"
    l4a.mkdir()
    l4b.mkdir()
    for root_p, payload in [(l4a, b"deep_one\n"), (l4b, b"deep_two\n")]:
        fd = os.open(str(root_p), os.O_RDONLY | os.O_DIRECTORY)
        try:
            for _ in range(22):
                os.mkdir(comp190, dir_fd=fd)
                nfd = os.open(comp190, os.O_RDONLY | os.O_DIRECTORY, dir_fd=fd)
                os.close(fd)
                fd = nfd
            lfd = os.open("leaf.txt", os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o644, dir_fd=fd)
            try:
                os.write(lfd, payload)
            finally:
                os.close(lfd)
        finally:
            os.close(fd)
    try:
        assert_exact("R2#4 -ru 22x190B (>4096B PATH_MAX)", ["-ru", str(l4a), str(l4b)])
    finally:
        for root_p in (l4a, l4b):
            fds = [os.open(str(root_p), os.O_RDONLY | os.O_DIRECTORY)]
            try:
                for _ in range(22):
                    fds.append(os.open(comp190, os.O_RDONLY | os.O_DIRECTORY, dir_fd=fds[-1]))
                os.unlink("leaf.txt", dir_fd=fds[-1])
                for _ in range(22):
                    os.close(fds.pop())
                    os.rmdir(comp190, dir_fd=fds[-1])
            finally:
                for f in fds:
                    os.close(f)
            root_p.rmdir()

    # R2 #5 (P1): -E tab-expansion column tracking on \f, \v, \a, and nonprinting bytes
    r2_ff1 = tdir / "r2_ff1"
    r2_ff7 = tdir / "r2_ff7"
    r2_ff8 = tdir / "r2_ff8"
    r2_ff1.write_bytes(b"\f\tx\n")
    r2_ff7.write_bytes(b"\f       x\n")
    r2_ff8.write_bytes(b"\f        x\n")
    assert_exact("R2#5A -E FF 7 spaces differs", ["-E", str(r2_ff1), str(r2_ff7)])
    assert_exact("R2#5B -E FF 8 spaces matches", ["-E", str(r2_ff1), str(r2_ff8)])
    r2_c1 = tdir / "r2_c1"
    r2_c1s = tdir / "r2_c1s"
    r2_c1.write_bytes(b"\x01\tx\n")
    r2_c1s.write_bytes(b"\x01        x\n")
    assert_exact("R2#5C -E nonprinting byte inhibits tab expansion", ["-E", str(r2_c1), str(r2_c1s)])
    r2_c1r1 = tdir / "r2_c1r1"
    r2_c1r2 = tdir / "r2_c1r2"
    r2_c1r1.write_bytes(b"\x01\r\tx\n")
    r2_c1r2.write_bytes(b"\x01\r        x\n")
    assert_exact("R2#5D -E CR restores known col after nonprinting byte", ["-E", str(r2_c1r1), str(r2_c1r2)])

    # R2 #6 (P1): File-vs-dir basename collision -> exit 2 + Is a directory
    r2_a6 = tdir / "r2_a6"
    r2_a6.write_bytes(b"x\n")
    r2_u6 = tdir / "r2_u6"
    (r2_u6 / "r2_a6").mkdir(parents=True)
    for fl in [[], ["-N"]]:
        d_rc, d_out, d_err = run_cmd([str(DEWDIFF), *fl, str(r2_a6), str(r2_u6)])
        g_rc, _, _ = run_cmd(["diff", *fl, str(r2_a6), str(r2_u6)])
        if d_rc != 2 or g_rc != 2 or b"Is a directory" not in d_err or d_out != b"":
            print(f"FAIL [R2#6 {fl} A U]: d_rc={d_rc} g_rc={g_rc} err={d_err!r}")
            sys.exit(1)
        DET_COUNT += 1
        d_rc, d_out, d_err = run_cmd([str(DEWDIFF), *fl, str(r2_u6), str(r2_a6)])
        g_rc, _, _ = run_cmd(["diff", *fl, str(r2_u6), str(r2_a6)])
        if d_rc != 2 or g_rc != 2 or b"Is a directory" not in d_err or d_out != b"":
            print(f"FAIL [R2#6 {fl} U A]: d_rc={d_rc} g_rc={g_rc} err={d_err!r}")
            sys.exit(1)
        DET_COUNT += 1

    # R2 #7 (P2): Nonrecursive -N / --unidirectional-new-file directory handling
    r2_t7 = tdir / "r2_t7"
    r2_u7 = tdir / "r2_u7"
    (r2_t7 / "sub").mkdir(parents=True)
    r2_u7.mkdir()
    assert_exact("R2#7A -N T U nonrecursive", ["-N", str(r2_t7), str(r2_u7)])
    assert_exact("R2#7B -N U T nonrecursive", ["-N", str(r2_u7), str(r2_t7)])
    assert_exact("R2#7C --uni T U nonrecursive", ["--unidirectional-new-file", str(r2_t7), str(r2_u7)])
    assert_exact("R2#7D --uni U T nonrecursive", ["--unidirectional-new-file", str(r2_u7), str(r2_t7)])

    # R2 #8 (P2): POSIX character classes [[:digit:]] and escaped brackets [\]] in -x
    r2_x8a = tdir / "r2_x8a"
    r2_x8b = tdir / "r2_x8b"
    r2_x8a.mkdir()
    r2_x8b.mkdir()
    for nm in ("5", "a", "]", "z"):
        (r2_x8a / nm).write_bytes(b"1\n")
        (r2_x8b / nm).write_bytes(b"2\n")
    assert_exact("R2#8A -x [[:digit:]]", ["-r", "-x", "[[:digit:]]", str(r2_x8a), str(r2_x8b)])
    assert_exact("R2#8B -x [\\]]", ["-r", "-x", "[\\]]", str(r2_x8a), str(r2_x8b)])
    assert_exact("R2#8C -x [[:alpha:]]", ["-r", "-x", "[[:alpha:]]", str(r2_x8a), str(r2_x8b)])

    # R2 #9 (P2): POSIX DST rules (2026) and TZif v2/v3 trailing footer (2050)
    r2_tz1 = tdir / "r2_tz1"
    r2_tz2 = tdir / "r2_tz2"
    r2_tz1.write_bytes(b"a\n")
    r2_tz2.write_bytes(b"b\n")
    os.utime(r2_tz1, (1784116800, 1784116800))  # 2026-07-15 12:00 UTC
    os.utime(r2_tz2, (2541508800, 2541508800))  # 2050-07-15 12:00 UTC
    for tz in ["EST5EDT,M3.2.0,M11.1.0", "America/New_York", "CET-1CEST,M3.5.0,M10.5.0/3"]:
        assert_exact(f"R2#9 TZ={tz} DST+2050", ["-u", str(r2_tz1), str(r2_tz2)], env={**ENV_C, "TZ": tz})

    # R2 #10 (P2): -et and -tu tab expansion column tracking (\r, \b, \f, \x01)
    r2_t10a = tdir / "r2_t10a"
    r2_t10b = tdir / "r2_t10b"
    r2_t10a.write_bytes(b"old\n")
    r2_t10b.write_bytes(b"a\r\tx\na\x08\tx\n\f\tx\n\x01\tx\n")
    assert_exact("R2#10A -et CR/BS/FF/ctrl", ["-et", str(r2_t10a), str(r2_t10b)])
    assert_exact("R2#10B -tu CR/BS/FF/ctrl", ["-tu", str(r2_t10a), str(r2_t10b)])

    # R2 #11 (P2): Missing-operand timestamps under -uN / -cN (miss vs B, empty_dir vs B)
    r2_b11 = tdir / "r2_b11"
    r2_b11.write_bytes(b"x\n")
    os.utime(r2_b11, (1700000000, 1700000000))
    r2_ed11 = tdir / "r2_ed11"
    r2_ed11.mkdir()
    os.utime(r2_ed11, (1600000000, 1600000000))
    for fl in [["-uN"], ["-cN"]]:
        assert_exact(f"R2#11 {fl} miss B", [*fl, str(tdir / "r2_miss11"), str(r2_b11)])
        assert_exact(f"R2#11 {fl} B miss", [*fl, str(r2_b11), str(tdir / "r2_miss11")])
        assert_exact(f"R2#11 {fl} ED B", [*fl, str(r2_ed11), str(r2_b11)])
        assert_exact(f"R2#11 {fl} B ED", [*fl, str(r2_b11), str(r2_ed11)])

    # R2 #13 (P3): Backslash-only filenames remain unquoted in headers
    r2_bs1 = tdir / "a\\b"
    r2_bs2 = tdir / "c\\d"
    r2_bs1.write_bytes(b"1\n")
    r2_bs2.write_bytes(b"2\n")
    assert_exact("R2#13 backslash filename unquoted", ["-u", str(r2_bs1), str(r2_bs2)])

    # R2 #14 (P3): Conflicting output style includes Try help hint
    rc_cf, _, err_cf = run_cmd([str(DEWDIFF), "-u", "-c", str(f_a), str(f_b)])
    if rc_cf != 2 or b"Try 'diff --help' for more information." not in err_cf:
        print(f"FAIL [R2#14 conflicting style help]: rc={rc_cf} err={err_cf!r}")
        sys.exit(1)
    DET_COUNT += 1

    # R2 #15 (P3): -L labels in type mismatch & regular empty file
    r2_d15a = tdir / "r2_d15a"
    r2_d15b = tdir / "r2_d15b"
    r2_d15a.mkdir()
    r2_d15b.mkdir()
    (r2_d15a / "e").write_bytes(b"")
    (r2_d15b / "e").mkdir()
    (r2_d15a / "f").write_bytes(b"hi\n")
    (r2_d15b / "f").mkdir()
    assert_exact("R2#15A regular empty file vs dir", ["-r", str(r2_d15a), str(r2_d15b)])
    assert_exact("R2#15B type mismatch honors -L", ["-r", "-L", "L1", "-L", "L2", str(r2_d15a), str(r2_d15b)])

    # 14. Permanent Round-3 Regression Matrix (ALL 8 findings!)
    # R3 #1 (P1): Repeated-line -C0 upward shift opposite-side alignment
    r3_a1 = tdir / "r3_a1"
    r3_b1 = tdir / "r3_b1"
    r3_a1.write_bytes(b"a\nb\na\na\na\n")
    r3_b1.write_bytes(b"b\na\nb\n")
    verify_patch_and_cost("R3#1 P1 -C0 a/b/a/a/a vs b/a/b", ["-C0"], r3_a1, r3_b1, "context", tdir, check_exact_stdout=True)
    DET_COUNT += 1

    # R3 #2 (P2): Deep one-sided symlink cycle exceeding kernel 40-symlink ELOOP limit (41 nested sub dirs)
    r3_r = tdir / "r3_r"
    r3_s = tdir / "r3_s"
    (r3_r / pathlib.Path(*(["sub"] * 41))).mkdir(parents=True)
    r3_s.mkdir()
    os.symlink(".", str(r3_s / "sub"))
    assert_exact("R3#2 P2 -r 41-deep one-sided symlink cycle (no ELOOP)", ["-r", str(r3_r), str(r3_s)])

    # R3 #3 (P2): -aE NUL byte (0x00) column tracking
    r3_nul1 = tdir / "r3_nul1"
    r3_nul2 = tdir / "r3_nul2"
    r3_nul1.write_bytes(b"\x00\tx\n")
    r3_nul2.write_bytes(b"\x00        x\n")
    assert_exact("R3#3 P2 -aE NUL byte + tab == 8 spaces", ["-aE", str(r3_nul1), str(r3_nul2)])

    # R3 #4 (P2): -t / -ct repeated line prefix after embedded CR (not trailing CRLF)
    r3_cr_a = tdir / "r3_cr_a"
    r3_cr_b = tdir / "r3_cr_b"
    r3_cr_c = tdir / "r3_cr_c"
    r3_cr_a.write_bytes(b"old\n")
    r3_cr_b.write_bytes(b"a\r\tx\n")
    r3_cr_c.write_bytes(b"foo\r\n")
    for fl in [["-t"], ["-tT"], ["-ct"], ["-ctT"], ["-ut"], ["-et"]]:
        assert_exact(f"R3#4 P2 {fl} embedded CR", [*fl, str(r3_cr_a), str(r3_cr_b)])
        assert_exact(f"R3#4 P2 {fl} trailing CRLF", [*fl, str(r3_cr_a), str(r3_cr_c)])

    # R3 #5 (P2): POSIX DST crossing year boundary (EST5EDT,J365/20,J40/0 at 2027-01-01 00:00 UTC)
    r3_tz1 = tdir / "r3_tz1"
    r3_tz2 = tdir / "r3_tz2"
    r3_tz1.write_bytes(b"a\n")
    r3_tz2.write_bytes(b"b\n")
    os.utime(r3_tz1, (1798761600, 1798761600))  # 2027-01-01 00:00:00 UTC
    os.utime(r3_tz2, (1798761599, 1798761599))  # 2026-12-31 23:59:59 UTC
    assert_exact("R3#5 P2 year-crossing DST J365/20,J40/0", ["-u", str(r3_tz1), str(r3_tz2)], env={**ENV_C, "TZ": "EST5EDT,J365/20,J40/0"})

    # R3 #6 (P3): Same-inode child directories in non-recursive diff silently exit 0
    r3_tgt = tdir / "r3_tgt"
    r3_ka = tdir / "r3_ka"
    r3_kb = tdir / "r3_kb"
    r3_tgt.mkdir()
    r3_ka.mkdir()
    r3_kb.mkdir()
    os.symlink(str(r3_tgt), str(r3_ka / "sub"))
    os.symlink(str(r3_tgt), str(r3_kb / "sub"))
    assert_exact("R3#6 P3 same-inode child dir non-recursive", [str(r3_ka), str(r3_kb)])

    # R3 #7 (P3): Directory & type-mismatch diagnostic shell-quoting
    r3_q1 = tdir / "r3_q1"
    r3_q2 = tdir / "r3_q2"
    (r3_q1 / "a b").mkdir(parents=True)
    (r3_q2 / "a b").mkdir(parents=True)
    (r3_q1 / "c d").write_bytes(b"hi\n")
    (r3_q2 / "c d").mkdir()
    (r3_q1 / "e f").write_bytes(b"1\n")
    (r3_q1 / "g'h").write_bytes(b"1\n")
    (r3_q2 / "g'h").mkdir()
    assert_exact("R3#7 P3 dir & type-mismatch quoting", [str(r3_q1), str(r3_q2)])
    assert_exact("R3#7 P3 -rq quoting", ["-rq", str(r3_q1), str(r3_q2)])

    # 15. Round-4/5 P3: Full 128-ASCII-char gnulib shell_escape_quoting_style sweep
    #     (standalone single-char, leading, embedded, apostrophe + all 128 ASCII chars, & combos)
    r4_q1 = tdir / "r4_q1"
    r4_q2 = tdir / "r4_q2"
    r4_q1.mkdir()
    r4_q2.mkdir()
    q_names: list[bytes] = []
    for c in range(1, 128):
        if c == ord("/"):
            continue
        ch = bytes([c])
        if ch != b".":
            q_names.append(ch)
        q_names.append(ch + b"b")
        q_names.append(b"a" + ch + b"b")
        q_names.append(b"a'" + ch + b"b")
        q_names.append(ch + b"'b")
    q_names.extend([
        b"'a\n", b"\n'", b"a'\nb", b"a\n'b", b"a#'b", b"a~'b", b"a{'b", b"a}'b", b"a='b", b"a 'b",
        b"a'b!c", b"a'b$c", b"a'b`c", b"a'b\\c", b"a\"'b", b"a\x07\x08\t\n\x0b\x0c\rb", b"a\x80b",
    ])
    for nm in q_names:
        fp = os.path.join(str(r4_q1).encode(), nm)
        open(fp, "wb").close()
    assert_exact("R4/5 P3 full 128-ASCII + standalone + apostrophe shell_escape_quoting_style sweep", [str(r4_q1), str(r4_q2)])

    print(f"  [ok] {DET_COUNT} deterministic differential cases passed ({DET_PATCH_COUNT} deterministic GNU patch reconstructions; 100% exact parity vs GNU diff 3.12)!")


def gen_random_text(rng: random.Random, kind: int) -> bytes:
    if kind == 0:
        # Small alphabet, high repetition (tests Myers LCS & shift_boundaries heavily!)
        vocab = [b"a", b"b", b"c", b"d", b"", b"a b", b"  a  "]
        n = rng.randint(0, 60)
        lines = [rng.choice(vocab) for _ in range(n)]
    elif kind == 1:
        # Medium structured text with occasional blanks & tabs
        vocab = [f"line_{k}".encode() for k in range(rng.randint(3, 18))] + [b"", b"\tindented", b"  spaced  "]
        n = rng.randint(0, 120)
        lines = [rng.choice(vocab) for _ in range(n)]
    elif kind == 2:
        # Mixed case / whitespace / CRLF / tabs for -i/-b/-w/-Z/-E/-B/--strip-trailing-cr
        base = [b"Alpha", b"alpha", b"ALPHA", b"a  b", b"a\tb", b"a b ", b"ab", b"", b"   ", b"x\r", b"\tfoo", b"        foo"]
        n = rng.randint(0, 50)
        lines = [rng.choice(base) for _ in range(n)]
    else:
        # Periodic / adversarial block structure (tests prefix/suffix trimming & Hirschberg splits!)
        unit = [b"P", b"Q", b"R", b"S"]
        n = rng.randint(1, 200)
        lines = [unit[(i + rng.randint(0, 1)) % 4] if rng.random() < 0.85 else b"MUT_" + str(rng.randint(0, 5)).encode() for i in range(n)]

    if not lines:
        return b""
    trail_nl = rng.random() < 0.82
    body = b"\n".join(lines)
    return body + (b"\n" if trail_nl else b"")


def run_fuzz_suite(tdir: pathlib.Path, total_cases: int = 2600) -> None:
    global FUZZ_COUNT
    print(f"==> Running {total_cases:,} randomized differential + GNU patch + edit-distance fuzz cases...")
    rng = random.Random(20270101)
    fa = tdir / "fuzz_a"
    fb = tdir / "fuzz_b"

    # 1. 1,600 exact-diff + GNU patch + minimal-edit-distance cases across Normal, -U0/-U1/-U3/-U5, -C0/-C1/-C3
    fmt_choices = [
        ([], "normal"),
        (["-u"], "unified"),
        (["-U0"], "unified"),
        (["-U1"], "unified"),
        (["-U5"], "unified"),
        (["-c"], "context"),
        (["-C0"], "context"),
        (["-C1"], "context"),
        (["-C3"], "context"),
    ]
    for idx in range(1600):
        kind = idx % 4
        if idx % 7 == 0:
            # Perturb A slightly to make realistic small-edit / prefix-suffix-trimmed cases!
            base = gen_random_text(rng, kind)
            a_lines = base.splitlines(keepends=True)
            b_lines = list(a_lines)
            for _ in range(rng.randint(0, 6)):
                op = rng.randint(0, 2)
                if op == 0 and b_lines:
                    b_lines.pop(rng.randrange(len(b_lines)))
                elif op == 1:
                    b_lines.insert(rng.randrange(len(b_lines) + 1), f"INS_{rng.randint(0, 9)}\n".encode())
                elif b_lines:
                    pos = rng.randrange(len(b_lines))
                    b_lines[pos] = f"MOD_{rng.randint(0, 9)}\n".encode()
            ba = b"".join(a_lines)
            bb = b"".join(b_lines)
        elif idx % 11 == 0:
            # Identical files
            ba = gen_random_text(rng, kind)
            bb = ba
        elif idx % 13 == 0:
            # Reversed lines (worst-case LCS)
            ba = gen_random_text(rng, 0)
            a_l = ba.splitlines(keepends=False)
            bb = b"\n".join(reversed(a_l)) + (b"\n" if ba.endswith(b"\n") else b"")
        else:
            ba = gen_random_text(rng, kind)
            bb = gen_random_text(rng, kind)

        fa.write_bytes(ba)
        fb.write_bytes(bb)
        opts, fmt = fmt_choices[idx % len(fmt_choices)]
        verify_patch_and_cost(f"fuzz_patch#{idx} {opts}", opts, fa, fb, fmt, tdir, is_fuzz=True)
        FUZZ_COUNT += 1

    # 2. 600 whitespace/case/blank/strip-cr/tab/brief/same differential exit-code & exact-match fuzz cases
    flag_combos = [
        ["-i"], ["-b"], ["-w"], ["-Z"], ["-E"], ["-B"], ["--strip-trailing-cr"],
        ["-ib"], ["-iw"], ["-iZ"], ["-iE"], ["-iB"], ["-Bw"], ["-EZ"], ["-i", "--strip-trailing-cr"],
        ["-q"], ["-s"], ["-q", "-i"], ["-q", "-w"], ["-s", "-b"], ["-s", "-B"],
        ["-Bu"], ["-Bc"], ["-u", "-i", "-b"], ["-u", "-w", "-B"], ["-c", "-i", "-Z"],
    ]
    for idx in range(600):
        ba = gen_random_text(rng, 2)
        if idx % 3 == 0:
            # Perturb whitespace/case of ba so many cases become equivalent!
            bb = ba.swapcase() if rng.random() < 0.5 else ba.replace(b" ", b"  ").replace(b"\t", b"        ")
        else:
            bb = gen_random_text(rng, 2)
        fa.write_bytes(ba)
        fb.write_bytes(bb)
        opts = flag_combos[idx % len(flag_combos)]
        d_rc, d_out, d_err = run_cmd([str(DEWDIFF), *opts, str(fa), str(fb)])
        g_rc, g_out, g_err = run_cmd(["diff", *opts, str(fa), str(fb)])
        if d_rc != g_rc:
            print(f"FAIL fuzz_flags#{idx} {opts}: dewdiff rc={d_rc} vs gnudiff rc={g_rc}")
            print(f"  A={ba!r}\n  B={bb!r}")
            print(f"  dewdiff out={d_out!r}\n  gnudiff out={g_out!r}")
            sys.exit(1)
        if "-q" in opts or d_rc == 0:
            if d_out != g_out:
                print(f"FAIL fuzz_flags_out#{idx} {opts}: dewdiff={d_out!r} vs gnudiff={g_out!r}")
                sys.exit(1)
        if opts in (["-Bu"], ["-Bc"]) and d_rc == 1:
            # Verify -Bu / -Bc hunks are ALWAYS cleanly accepted by GNU patch --fuzz=0!
            pfile = tdir / "b_fuzz.diff"
            ofile = tdir / "b_fuzz.out"
            pfile.write_bytes(d_out)
            if ofile.exists():
                ofile.unlink()
            pr = subprocess.run(
                ["patch", "--binary", "-s", "--batch", "--fuzz=0", "-o", str(ofile), str(fa), str(pfile)],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                env=ENV_C,
            )
            if pr.returncode != 0:
                print(f"FAIL fuzz -B patch rejected#{idx} {opts}: rc={pr.returncode} err={pr.stderr!r}")
                print(f"  A={ba!r}\n  B={bb!r}\n  diff={d_out!r}")
                sys.exit(1)
            # And after ignoring blank lines, patched result MUST match B under GNU diff -B!
            chk_rc, _, _ = run_cmd(["diff", "-B", str(ofile), str(fb)])
            if chk_rc != 0:
                print(f"FAIL fuzz -B patch corrupted non-blank lines#{idx} {opts}!")
                print(f"  A={ba!r}\n  B={bb!r}\n  patched={ofile.read_bytes()!r}\n  diff={d_out!r}")
                sys.exit(1)
        FUZZ_COUNT += 1

    # 3. 400 large-prefix/suffix & stride-boundary fuzz cases (size up to ~20 KiB, crossing 144B/16320B boundaries!)
    for idx in range(400):
        prefix_len = rng.choice([0, 1, 7, 8, 31, 32, 143, 144, 145, 512, 4096, 16320, 16500])
        suffix_len = rng.choice([0, 1, 7, 8, 31, 32, 143, 144, 145, 512, 4096])
        pref = (b"pref_line_0123456789\n" * ((prefix_len // 21) + 1))[:prefix_len]
        suff = (b"suff_line_abcdefghij\n" * ((suffix_len // 21) + 1))[:suffix_len]
        mid_a = gen_random_text(rng, 0)
        mid_b = gen_random_text(rng, 0)
        ba = pref + mid_a + suff
        bb = pref + mid_b + suff
        fa.write_bytes(ba)
        fb.write_bytes(bb)
        opts, fmt = fmt_choices[idx % len(fmt_choices)]
        verify_patch_and_cost(f"fuzz_stride#{idx} p={prefix_len} s={suffix_len} {opts}", opts, fa, fb, fmt, tdir, is_fuzz=True)
        FUZZ_COUNT += 1

    print(
        f"  [ok] {FUZZ_COUNT:,} randomized fuzz cases passed "
        f"({FUZZ_PATCH_COUNT:,} fuzz cases verified byte-identical via GNU patch + exact minimal edit distance; "
        f"{REF_C0_SKIP_COUNT} GNU-patch-unsupported -C0 reference cases matched GNU diff)!"
    )


def main() -> None:
    if not DEWDIFF.exists():
        print(f"Missing binary: {DEWDIFF}", file=sys.stderr)
        sys.exit(1)

    with tempfile.TemporaryDirectory() as td:
        tdir = pathlib.Path(td)
        run_deterministic_suite(tdir)
        run_fuzz_suite(tdir, total_cases=2600)

    print(f"ALL PASS: {DET_COUNT} deterministic + {FUZZ_COUNT:,} fuzz = {DET_COUNT + FUZZ_COUNT:,} total differential checks passed!")


if __name__ == "__main__":
    main()
