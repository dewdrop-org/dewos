#!/usr/bin/env python3
"""Comprehensive differential correctness & fuzz test suite for dewsort and dewuniq
vs LC_ALL=C /usr/bin/sort and LC_ALL=C /usr/bin/uniq (2,000+ randomized tests EACH)."""

from __future__ import annotations

import os
import pathlib
import random
import resource
import subprocess
import sys
import tempfile
import threading

ROOT = pathlib.Path(__file__).resolve().parent.parent
DEWSORT = ROOT / "build" / "dewsort" / "dewsort"
DEWUNIQ = ROOT / "build" / "dewuniq" / "dewuniq"
GNU_SORT = "/usr/bin/sort"
GNU_UNIQ = "/usr/bin/uniq"

ENV_C = dict(os.environ)
ENV_C["LC_ALL"] = "C"


def run_cmd(cmd: list[str], stdin_bytes: bytes | None = None) -> tuple[int, bytes, bytes]:
    p = subprocess.run(cmd, input=stdin_bytes, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=ENV_C)
    return p.returncode, p.stdout, p.stderr


def assert_sort_eq(desc: str, args: list[str], stdin_bytes: bytes | None = None, check_stderr_empty: bool = False) -> None:
    d_rc, d_out, d_err = run_cmd([str(DEWSORT), *args], stdin_bytes)
    g_rc, g_out, g_err = run_cmd([GNU_SORT, *args], stdin_bytes)
    if d_rc != g_rc or d_out != g_out or (check_stderr_empty and (bool(d_err) != bool(g_err))):
        print(f"FAIL [dewsort: {desc}]")
        print(f"  args: {args}")
        if stdin_bytes is not None:
            print(f"  stdin[:300]: {stdin_bytes[:300]!r}")
        print(f"  dewsort: rc={d_rc}, out_len={len(d_out)}, err={d_err[:200]!r}")
        print(f"  gnu    : rc={g_rc}, out_len={len(g_out)}, err={g_err[:200]!r}")
        if d_out != g_out:
            # Find first differing byte/line
            for idx, (b1, b2) in enumerate(zip(d_out, g_out)):
                if b1 != b2:
                    print(f"  first diff at byte {idx}:")
                    print(f"    dew: {d_out[max(0, idx-40):idx+80]!r}")
                    print(f"    gnu: {g_out[max(0, idx-40):idx+80]!r}")
                    break
            else:
                print(f"  length mismatch: dew={d_out[:200]!r} vs gnu={g_out[:200]!r}")
        sys.exit(1)


def assert_uniq_eq(desc: str, args: list[str], stdin_bytes: bytes | None = None) -> None:
    d_rc, d_out, d_err = run_cmd([str(DEWUNIQ), *args], stdin_bytes)
    g_rc, g_out, g_err = run_cmd([GNU_UNIQ, *args], stdin_bytes)
    if d_rc != g_rc or d_out != g_out:
        print(f"FAIL [dewuniq: {desc}]")
        print(f"  args: {args}")
        if stdin_bytes is not None:
            print(f"  stdin[:300]: {stdin_bytes[:300]!r}")
        print(f"  dewuniq: rc={d_rc}, out_len={len(d_out)}, err={d_err[:200]!r}")
        print(f"  gnu    : rc={g_rc}, out_len={len(g_out)}, err={g_err[:200]!r}")
        if d_out != g_out:
            print(f"  dew out[:300]: {d_out[:300]!r}")
            print(f"  gnu out[:300]: {g_out[:300]!r}")
        sys.exit(1)


# ============================================================================
# Targeted Edge-Case Suites
# ============================================================================
def run_targeted_sort_tests(tdir: pathlib.Path) -> int:
    count = 0

    def chk(desc: str, args: list[str], inp: bytes | None = None, chk_err: bool = False) -> None:
        nonlocal count
        assert_sort_eq(desc, args, inp, check_stderr_empty=chk_err)
        count += 1

    # Empty, single line, missing trailing newline, binary/NUL bytes
    chk("empty", [], b"")
    chk("empty -u", ["-u"], b"")
    chk("empty -c", ["-c"], b"")
    chk("single line no nl", [], b"hello")
    chk("missing trailing nl", [], b"b\na")
    chk("empty lines only", [], b"\n\n\n")
    chk("empty lines -u", ["-u"], b"\n\n\n")
    chk("embedded NUL bytes", [], b"a\x00b\na\na\x00a\na\x00\n")
    chk("embedded NUL -r", ["-r"], b"a\x00b\na\na\x00a\na\x00\n")
    chk("high bytes 0x80..0xFF", [], bytes([255, 10, 128, 10, 0, 10, 127, 10, 1, 10]))
    chk("zero-terminated -z", ["-z"], b"z\nz\x00a\na\x00m\x00a\na")
    chk("zero-terminated -zr", ["-zr"], b"b\x00a\x00a\x00c\x00")
    chk("zero-terminated -zu", ["-zu"], b"b\x00a\x00a\x00c")

    # Numeric -n
    num_inp = b"10\n2\n-1\n0\n-0\n+5\n  3\n\t-2.5\n-2.50\nfoo\n1.5\n1.50\n.5\n-.5\n-0.0\n0.0\n99999999999999999999999\n99999999999999999999998\n-99999999999999999999999\n1,000\n"
    for fl in [["-n"], ["-nr"], ["-nu"], ["-ns"], ["-n", "-r"], ["-n", "-u"], ["--numeric-sort"]]:
        chk(f"numeric {fl}", fl, num_inp)

    # General numeric -g
    gen_inp = b"1e10\n2e5\n-inf\n-infinity\ninf\ninfinity\n+inf\nnan\n-nan\n+nan\nNaN\nNAN\n-0\n0\n0x10\n0x1p4\n0x1.8p3\n12\n16\n+1.5e-2\nabc\nxyz\n-1.5e2\n1e500\n-1e500\n1e-500\n1e5000\n-1e5000\n1e-5000\n  \t\v\f\r3.14\n"
    for fl in [["-g"], ["-gr"], ["-gu"], ["-gs"], ["--general-numeric-sort"]]:
        chk(f"general {fl}", fl, gen_inp)

    # Human numeric -h
    hum_inp = b"1K\n1k\n1000\n1024\n1M\n1m\n2G\n-1K\n-2K\n-1024\n0K\n-0K\n0M\n0\n-0\n1.5K\n1.50K\n1Ki\n1T\n1P\n1E\n1Z\n1Y\n1R\n1Q\nK\n-K\n.K\n+1K\nfoo\n"
    for fl in [["-h"], ["-hr"], ["-hu"], ["-hs"], ["--human-numeric-sort"]]:
        chk(f"human {fl}", fl, hum_inp)

    # Version sort -V
    ver_inp = b".\n..\n...\n.a\n..a\n...a\n.1\n..1\na\na~\na~1\na~beta\na~rc1\na0\na1\na2\na10\na1.0\na1.0.0\na01\na-1\na_1\na.1\nfoo\nfoo.\nfoo..\nfoo.a\nfoo.1\nfoo.1a\nfoo.tar\nfoo.tar.gz\nfoo-1.0.tar.gz\nfoo-1.0.1.tar.gz\nfoo-1.0~rc1.tar.gz\n"
    for fl in [["-V"], ["-Vr"], ["-Vu"], ["-Vs"], ["--version-sort"]]:
        chk(f"version {fl}", fl, ver_inp)

    # -f, -b, -d, -i combinations
    text_inp = b"  b\n\tA\na\n[\n_\n`\na-b\na_b\na b\nab\na1\na\x01b\na\x7fb\nA-B\n  a-1\n\tA 1\n"
    for fl in [
        ["-f"], ["-fr"], ["-fu"], ["-fs"],
        ["-b"], ["-br"], ["-bf"], ["-bfr"],
        ["-d"], ["-dr"], ["-df"], ["-di"], ["-dfi"], ["-du"],
        ["-i"], ["-ir"], ["-if"], ["-iu"],
        ["--ignore-case", "--dictionary-order"],
        ["--ignore-nonprinting", "--ignore-leading-blanks"],
    ]:
        chk(f"text {fl}", fl, text_inp)

    # Multi-key -k and -t
    kv_inp = b"b:2:10\na:10:2\na:2:20\na:2:3\nb:1:1\nc::5\n:1:1\na: 2:1\na:  2:0\n"
    for fl in [
        ["-t", ":", "-k", "1,1"],
        ["-t", ":", "-k", "1,1", "-k", "2,2n"],
        ["-t", ":", "-k", "1,1", "-k", "2,2nr", "-k", "3,3n"],
        ["-t", ":", "-k", "1,1r", "-k", "2,2n"],
        ["-t", ":", "-k", "1,1", "-r"],
        ["-t", ":", "-k", "1,1", "-s"],
        ["-t", ":", "-k", "1,1", "-u"],
        ["-t", ":", "-k", "2.1,2.5"],
        ["-t", ":", "-k", "2.1b,2.3b"],
        ["-t", ":", "-k", "2b,2"],
        ["-t", ":", "-k", "2,2b"],
        ["--field-separator=:", "--key=2,2n", "--key=3,3nr"],
    ]:
        chk(f"key {fl}", fl, kv_inp)

    # Default blank-separator keys
    ws_inp = b"  alpha   10  b\nalpha\t2\ta\nbeta 2 c\n  alpha  2  A\ngamma  1  z\n"
    for fl in [
        ["-k", "1,1"],
        ["-k", "1,1", "-b"],
        ["-k", "2,2n"],
        ["-k", "2,2"],
        ["-k", "2,2", "-b"],
        ["-k", "1b,1", "-k", "2,2n", "-k", "3,3f"],
        ["-k", "2.1,2.2"],
        ["-k", "2.1b,2.2b"],
        ["-b", "-k", "2.1,2.2"],
        ["-n", "-k", "2,2"],
        ["-r", "-k", "1,1"],
        ["-r", "-k", "1,1b"],
    ]:
        chk(f"ws-key {fl}", fl, ws_inp)

    # Check mode -c / -C
    chk("-c sorted", ["-c"], b"a\nb\nc\n", chk_err=True)
    chk("-c unsorted", ["-c"], b"a\nc\nb\n")
    chk("-C unsorted quiet", ["-C"], b"a\nc\nb\n", chk_err=True)
    chk("-c -u dup", ["-c", "-u"], b"a\na\n")
    chk("-C -u dup quiet", ["-C", "-u"], b"a\na\n", chk_err=True)
    chk("--check=quiet sorted", ["--check=quiet"], b"1\n2\n10\n", chk_err=True)
    chk("-c -n sorted", ["-c", "-n"], b"-5\n0\n2\n10\n", chk_err=True)
    chk("-c -n unsorted", ["-c", "-n"], b"2\n10\n3\n")

    # Multi-file, stdin '-', '--', -m merge, and -o OUTPUT (including in-place OUTPUT == INPUT!)
    f1 = tdir / "f1.txt"
    f2 = tdir / "f2.txt"
    f3 = tdir / "f3.txt"
    f1.write_bytes(b"a 1\nc 3\ne 5\n")
    f2.write_bytes(b"b 2\nc 2\nd 4\n")
    f3.write_bytes(b"a 0\nf 6\n")
    chk("multi-file sort", [str(f1), str(f2), str(f3)])
    chk("multi-file -m merge", ["-m", str(f1), str(f2), str(f3)])
    chk("multi-file -m -u merge", ["-m", "-u", "-k", "1,1", str(f1), str(f2), str(f3)])
    chk("multi-file -m -s merge", ["-m", "-s", "-k", "1,1", str(f1), str(f2), str(f3)])
    chk("stdin '-' + file", ["-", str(f1)], b"b 9\n")

    # In-place -o OUTPUT == INPUT (regular path AND symlink!)
    finp = tdir / "inplace.txt"
    orig_data = b"".join(f"line_{i:05d}\n".encode() for i in range(5000, 0, -1))
    finp.write_bytes(orig_data)
    rc, out, err = run_cmd([str(DEWSORT), "-o", str(finp), str(finp)])
    assert rc == 0 and out == b"", f"in-place -o failed: rc={rc} err={err!r}"
    _, exp_out, _ = run_cmd([GNU_SORT], orig_data)
    assert finp.read_bytes() == exp_out, "in-place -o content mismatch!"
    count += 1

    # Symlink in-place -o
    fsym_target = tdir / "sym_target.txt"
    fsym_link = tdir / "sym_link.txt"
    fsym_target.write_bytes(orig_data)
    os.symlink(fsym_target, fsym_link)
    rc, out, err = run_cmd([str(DEWSORT), "-o", str(fsym_link), str(fsym_target)])
    assert rc == 0 and out == b"", f"symlink in-place -o failed: rc={rc} err={err!r}"
    assert fsym_target.read_bytes() == exp_out, "symlink in-place -o content mismatch!"
    count += 1

    # Large file > 1 MiB to exercise mmap + multi-level MSB radix + mergesort
    big_rng = random.Random(1337)
    big_lines = [f"{big_rng.randint(0, 999999):06d}:{big_rng.choice(['alpha', 'Beta', 'GAMMA', 'delta'])}:{i}\n".encode()
                 for i in range(25000)]
    fbig = tdir / "big_sort.txt"
    fbig.write_bytes(b"".join(big_lines))
    for fl in [[], ["-r"], ["-f"], ["-u"], ["-t", ":", "-k", "2,2f", "-k", "1,1nr"]]:
        chk(f"large 25k lines {fl}", [*fl, str(fbig)])

    return count


def run_targeted_uniq_tests(tdir: pathlib.Path) -> int:
    count = 0

    def chk(desc: str, args: list[str], inp: bytes | None = None) -> None:
        nonlocal count
        assert_uniq_eq(desc, args, inp)
        count += 1

    basic = b"a\na\nb\nc\nc\nc\nd\ne\ne\n"
    for fl in [
        [], ["-c"], ["-d"], ["-u"], ["-D"],
        ["--all-repeated"], ["--all-repeated=none"], ["--all-repeated=prepend"], ["--all-repeated=separate"],
        ["-c", "-d"], ["-c", "-u"], ["-d", "-u"], ["-u", "-d"], ["-D", "-u"], ["-u", "-D"], ["-D", "-d"],
        ["-c", "-D"], ["-D", "-c"],
    ]:
        chk(f"basic {fl}", fl, basic)

    chk("empty", [], b"")
    chk("empty -c", ["-c"], b"")
    chk("empty -D", ["-D"], b"")
    chk("single no nl", [], b"solo")
    chk("missing trailing nl dup", ["-c"], b"x\nx\ny")
    chk("all unique -D prepend", ["--all-repeated=prepend"], b"a\nb\nc\n")
    chk("all unique -D separate", ["--all-repeated=separate"], b"a\nb\nc\n")
    chk("ignore case -i", ["-i"], b"Hello\nhello\nHELLO\nWorld\nworld\n")
    chk("ignore case -i -c", ["-ic"], b"Hello\nhello\nHELLO\nWorld\n")
    chk("ignore case -i -D", ["-iD"], b"Hello\nhello\nWorld\n")
    chk("skip fields -f 1", ["-f", "1"], b"1 foo\n2 foo\n3 bar\n")
    chk("skip fields whitespace", ["-f", "1"], b"  1   foo\n2\tfoo\n3\tfoo\n")
    chk("skip chars -s 2", ["-s", "2"], b"xxabc\nyyabc\nzzabd\n")
    chk("check chars -w 3", ["-w", "3"], b"abc111\nabc222\nabd111\n")
    chk("check chars -w 0", ["-w", "0"], b"foo\nbar\nbaz\n")
    chk("combo -f 1 -s 1 -w 3 -i", ["-f", "1", "-s", "1", "-w", "3", "-i"], b"1 aXYZ1\n2 bxyz2\n3 cxyw3\n")
    chk("zero terminated -z", ["-z"], b"a\x00a\x00b\x00b\x00c")
    chk("zero terminated -zc", ["-zc"], b"a\x00a\x00b\x00")
    chk("binary NUL bytes in -z=0", [], b"a\x001\na\x001\na\x002\n")

    # File input + file output + '-' args
    fin = tdir / "uniq_in.txt"
    fout_d = tdir / "uniq_out_d.txt"
    fout_g = tdir / "uniq_out_g.txt"
    fin.write_bytes(basic * 100)
    run_cmd([str(DEWUNIQ), "-c", str(fin), str(fout_d)])
    run_cmd([GNU_UNIQ, "-c", str(fin), str(fout_g)])
    assert fout_d.read_bytes() == fout_g.read_bytes(), "uniq file output mismatch!"
    count += 1

    # Streaming stdin > 512 KiB AND single line > 300 KiB (exercises dynamic anon mmap!)
    huge_line_a = b"A" * 310000 + b"1\n"
    huge_line_b = b"A" * 310000 + b"1\n"
    huge_line_c = b"A" * 310000 + b"2\n"
    huge_stream = huge_line_a + huge_line_b + huge_line_c + b"short\nshort\n"
    chk("stdin >300KiB single line -c", ["-c"], huge_stream)
    chk("stdin >300KiB single line -i", ["-i"], huge_line_a + huge_line_b.lower() + huge_line_c)

    # Regular file > 512 KiB (exercises zero-copy mmap path!)
    fbig = tdir / "uniq_big.txt"
    fbig.write_bytes(b"line_alpha_00000000000000000000000000000000000\n" * 5000 +
                     b"line_beta_111111111111111111111111111111111111\n" * 5000 +
                     b"LINE_BETA_111111111111111111111111111111111111\n" * 3000)
    for fl in [[], ["-c"], ["-d"], ["-u"], ["-D"], ["-i", "-c"], ["-w", "10", "-c"]]:
        chk(f"large mmap {fl}", [*fl, str(fbig)])

    return count


# ============================================================================
# Permanent Regression Suite for All P0/P1/P2 Review Findings
# ============================================================================
def run_review_regression_tests(tdir: pathlib.Path) -> int:
    count = 0

    def chk_sort(desc: str, args: list[str], inp: bytes | None = None, chk_err: bool = False) -> None:
        nonlocal count
        assert_sort_eq(desc, args, inp, check_stderr_empty=chk_err)
        count += 1

    def chk_uniq(desc: str, args: list[str], inp: bytes | None = None) -> None:
        nonlocal count
        assert_uniq_eq(desc, args, inp)
        count += 1

    # --- P0 #1: Overlong output paths (>4095B) must NOT truncate & overwrite wrong file ---
    overlong_dir = tdir / "p0_overlong"
    overlong_dir.mkdir()
    sentinel = overlong_dir / "short"
    sentinel.write_bytes(b"DO_NOT_OVERWRITE\n")
    long_path = "./" * 2045 + "shortZ"  # 4096 bytes -> truncated to 4095 would be "...short"!
    p_ds = subprocess.run([str(DEWSORT), "-o", long_path], input=b"new\n",
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=ENV_C, cwd=overlong_dir)
    assert p_ds.returncode == 2 and p_ds.stderr, f"P0#1 dewsort overlong failed: rc={p_ds.returncode} err={p_ds.stderr!r}"
    assert sentinel.read_bytes() == b"DO_NOT_OVERWRITE\n", "P0#1 dewsort overwrote truncated path!"
    count += 1

    p_du = subprocess.run([str(DEWUNIQ), "-", long_path], input=b"new\n",
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=ENV_C, cwd=overlong_dir)
    assert p_du.returncode == 1 and p_du.stderr, f"P0#1 dewuniq overlong failed: rc={p_du.returncode} err={p_du.stderr!r}"
    assert sentinel.read_bytes() == b"DO_NOT_OVERWRITE\n", "P0#1 dewuniq overwrote truncated path!"
    count += 1

    # --- P0 #2: In-place `dewsort -o input input` must NOT truncate/destroy input on OOM ---
    oom_file = tdir / "p0_oom_inplace.txt"
    # 150,000 lines (~1.5 MiB file) -> arr + aux requires ~7.2 MiB virtual memory; cap RLIMIT_AS to 5 MiB!
    oom_data = b"".join(f"L{i:07d}\n".encode() for i in range(150_000, 0, -1))
    oom_file.write_bytes(oom_data)
    def _cap_as() -> None:
        resource.setrlimit(resource.RLIMIT_AS, (5_000_000, 5_000_000))
    p_oom = subprocess.run([str(DEWSORT), "-o", str(oom_file), str(oom_file)],
                           stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=ENV_C, preexec_fn=_cap_as)
    assert p_oom.returncode == 2, f"P0#2 expected OOM rc=2, got rc={p_oom.returncode} err={p_oom.stderr!r}"
    assert oom_file.read_bytes() == oom_data, "P0#2 DATA LOSS: in-place file was truncated/corrupted on OOM!"
    count += 1

    # --- P1 #3: SWAR inter-byte borrow bug on `\n\v` (0x0A, 0x0B) & `\x00\x01` ---
    for label, blob in [
        ("nl+vt 8B", b"a\n\x0b12345"),
        ("nl+vt 9B", b"a\n\x0b12345\n"),
        ("nl+vt after 128B", b"x" * 128 + b"a\n\x0b12345\n"),
        ("nl+vt repeated", b"a\n\x0b12345\na\n\x0b12345\n"),
    ]:
        chk_sort(f"P1#3 swar {label}", [], blob)
        chk_uniq(f"P1#3 swar {label}", [], blob)
        chk_uniq(f"P1#3 swar -c {label}", ["-c"], blob)
    chk_sort("P1#3 swar -z nul+soh", ["-z"], b"a\x00\x0112345")
    chk_uniq("P1#3 swar -z nul+soh", ["-z"], b"a\x00\x0112345")

    # --- P1 #4: >1,024 input files for both default `dewsort` and `dewsort -m` ---
    single_f = tdir / "p1_single.txt"
    single_f.write_bytes(b"single_line\n")
    many_files = [str(single_f)] * 2050
    chk_sort("P1#4 2050 input files default", many_files)
    chk_sort("P1#4 2050 input files -m", ["-m", *many_files])

    # --- P1 #5: `dewsort -c`/`-C` last-resort whole-line tie-breaking ---
    tie_inp = b"1 z\n1 a\n"
    for fl in [
        ["-cn"], ["-Cn"], ["-cns"], ["-cnr"], ["-cnu"],
        ["-C", "-k1,1"], ["-C", "-k1,1", "-s"], ["-C", "-k1,1", "-u"], ["-C", "-k1,1", "-r"],
        ["-c", "-k1,1"], ["-c", "-k1,1", "-s"],
    ]:
        chk_sort(f"P1#5 check tie-break {fl}", fl, tie_inp)

    # --- P1 #6: `/proc/version` (zero-size regular file), seeked stdin, and repeated `- -` ---
    proc_ver = pathlib.Path("/proc/version")
    if proc_ver.exists():
        chk_sort("P1#6 /proc/version", [str(proc_ver)])
        chk_uniq("P1#6 /proc/version", [str(proc_ver)])
        chk_uniq("P1#6 /proc/version -c", ["-c", str(proc_ver)])

    seek_f = tdir / "p1_seek_stdin.txt"
    seek_f.write_bytes(b"skip1\nc\na\na\nb\n")
    for tool_name, dew_bin, gnu_bin, args in [
        ("dewsort seeked stdin", DEWSORT, GNU_SORT, []),
        ("dewuniq seeked stdin", DEWUNIQ, GNU_UNIQ, ["-c"]),
    ]:
        fd1 = os.open(str(seek_f), os.O_RDONLY)
        os.lseek(fd1, 6, os.SEEK_SET)
        p1 = subprocess.run([str(dew_bin), *args], stdin=fd1, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=ENV_C)
        os.close(fd1)
        fd2 = os.open(str(seek_f), os.O_RDONLY)
        os.lseek(fd2, 6, os.SEEK_SET)
        p2 = subprocess.run([gnu_bin, *args], stdin=fd2, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=ENV_C)
        os.close(fd2)
        assert p1.returncode == p2.returncode and p1.stdout == p2.stdout, (
            f"P1#6 {tool_name} mismatch: dew=({p1.returncode},{p1.stdout!r}) vs gnu=({p2.returncode},{p2.stdout!r})"
        )
        count += 1

    chk_sort("P1#6 repeated stdin - -", ["-", "-"], b"b\na\n")
    chk_sort("P1#6 stdin + file + stdin", ["-", str(single_f), "-"], b"z\na\n")

    # --- P1 #7: `-g` unified x87 80-bit long double precision & transitivity ---
    g_cases = [
        ("0x1p0 vs 1+1e-16", b"0x1p0\n1.0000000000000001\n"),
        ("1+1e-16 vs 0x1p0", b"1.0000000000000001\n0x1p0\n"),
        ("1 vs 1+1e-19 (64-bit sig)", b"1.0000000000000000001\n1\n"),
        ("subnormal underflow", b"0\n0x1p-16446\n0x1p-16445\n0x1.0000000000000002p-16446\n-0x1p-16446\n-0x1p-16445\n"),
        ("huge 2^1200 vs 10^361", b"0x1p1200\n1e361\n1.7218479456385750617e361\n1.7218479456385750619e361\n1.7218479456385750620e361\n"),
        ("leading frac zeros", b"0.0005\n5e-4\n0.00049999999999999999999\n0.00050000000000000000001\n0x1.0624dd2f1a9fbe77p-11\n"),
        ("mixed transitivity", b"0x1p0\n1\n1.0\n1.00000000000000000001\n1.0000000000000000001\n1.0000000000000001\n0x1.0000000000000002p0\n0x1p1200\n1e361\n-0x1p1200\n-1e361\n0x1p-16446\n0\n-0\n"),
    ]
    for label, blob in g_cases:
        for fl in [["-g"], ["-gr"], ["-gu"], ["-gs"]]:
            chk_sort(f"P1#7 {label} {fl}", fl, blob)

    # --- P1 #8: `dewsort -o <fifo>` must not deadlock ---
    fifo_p = tdir / "p1_out.fifo"
    os.mkfifo(str(fifo_p))
    fifo_res: list[bytes] = []
    def _fifo_reader() -> None:
        with open(fifo_p, "rb") as rf:
            fifo_res.append(rf.read())
    rt = threading.Thread(target=_fifo_reader, daemon=True)
    rt.start()
    p_fifo = subprocess.run([str(DEWSORT), "-o", str(fifo_p)], input=b"c\na\nb\n",
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=ENV_C, timeout=5)
    rt.join(timeout=5)
    assert p_fifo.returncode == 0 and fifo_res == [b"a\nb\nc\n"], (
        f"P1#8 fifo failed: rc={p_fifo.returncode} err={p_fifo.stderr!r} data={fifo_res!r}"
    )
    count += 1

    # --- P1 #9: `dewuniq` negative read() error on write-only stdin (`0>>file`) ---
    wo_f = tdir / "p1_wo.txt"
    wo_f.write_bytes(b"hello\n")
    wfd1 = os.open(str(wo_f), os.O_WRONLY | os.O_APPEND)
    p_u_err = subprocess.run([str(DEWUNIQ)], stdin=wfd1, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=ENV_C)
    os.close(wfd1)
    wfd2 = os.open(str(wo_f), os.O_WRONLY | os.O_APPEND)
    p_g_err = subprocess.run([GNU_UNIQ], stdin=wfd2, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=ENV_C)
    os.close(wfd2)
    assert p_u_err.returncode == p_g_err.returncode == 1 and bool(p_u_err.stderr), (
        f"P1#9 dewuniq read error: dew=({p_u_err.returncode},{p_u_err.stderr!r}) gnu=({p_g_err.returncode},{p_g_err.stderr!r})"
    )
    count += 1

    # --- P2 #10: Combined `-f`/`-d`/`-i` modifiers with `-V` and `-h` ---
    vf_inp = b"B\nb\nA-1.2\na_1.10\na\x011.2\nA1.2\n"
    for fl in [["-Vf"], ["-Vfu"], ["-Vd"], ["-Vi"], ["-Vfi"], ["-Vdfu"], ["-Vfr"]]:
        chk_sort(f"P2#10 {fl}", fl, vf_inp)
    hf_inp = b"1m\n1M\n2k\n2K\n1g\n1G\n-1m\n-1M\n"
    for fl in [["-hf"], ["-hfu"], ["-hfr"]]:
        chk_sort(f"P2#10 {fl}", fl, hf_inp)

    # --- P2 #11: Incompatible `dewsort` option combinations -> exit 2 ---
    out_a = str(tdir / "p2_out_a.txt")
    out_b = str(tdir / "p2_out_b.txt")
    for fl in [
        ["-ng"], ["-nh"], ["-nV"], ["-gh"], ["-gV"], ["-hV"],
        ["-k1ng"], ["-k1,1nV"], ["-nd"], ["-ni"], ["-gd"], ["-gi"], ["-hd"], ["-hi"],
        ["-cC"], ["-Cc"], ["-c", "-o", out_a], ["-C", "-o", out_a],
        ["-t:", "-t,"], ["-o", out_a, "-o", out_b],
    ]:
        chk_sort(f"P2#11 reject {fl}", fl, b"1\n2\n")
    # Identical repeated -t or -o are allowed by GNU sort!
    chk_sort("P2#11 same -t: -t:", ["-t:", "-t:", "-k1,1"], b"b:1\na:2\n")
    p_oo = subprocess.run([str(DEWSORT), "-o", out_a, "-o", out_a], input=b"b\na\n",
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=ENV_C)
    assert p_oo.returncode == 0 and pathlib.Path(out_a).read_bytes() == b"a\nb\n"
    count += 1

    # --- P2 #12: `dewuniq` numeric argument grammar & `--group` ---
    num_u_inp = b"1 foo\n2 foo\n3 bar\n"
    for fl in [
        ["-f", " +1"], ["-f", "  1"], ["-f", "-0"], ["-f", "-00"],
        ["-s", "+2"], ["-s", " -0"], ["-w", "+3"], ["-w", "-0"],
        ["-f", "-1"], ["-s", "1x"],
    ]:
        chk_uniq(f"P2#12 numeric arg {fl}", fl, num_u_inp)

    grp_inp = b"a\na\nb\nc\nc\nd\n"
    for fl in [
        ["--group"], ["--group=separate"], ["--group=prepend"],
        ["--group=append"], ["--group=both"],
        ["--group=separate", "-i"], ["--group=both", "-z"],
        ["--group", "-c"], ["--group", "-d"], ["--group", "-D"], ["--group", "-u"],
    ]:
        inp = b"a\x00a\x00b\x00b\x00" if "-z" in fl else grp_inp
        chk_uniq(f"P2#12 {fl}", fl, inp)
    for fl in [["--group"], ["--group=prepend"], ["--group=append"], ["--group=both"]]:
        chk_uniq(f"P2#12 empty {fl}", fl, b"")

    # --- P2 #13: >64 `-k` keys, `-k +1`, and `-cz` NUL diagnostic ---
    keys_80: list[str] = ["-t", ":"]
    for ki in range(1, 81):
        keys_80.extend(["-k", f"{ki},{ki}"])
    chk_sort("P2#13 80 -k keys", keys_80, b"b:1:2\na:1:2\na:1:1\n")
    chk_sort("P2#13 -k +1,+1", ["-k", "+1,+1"], b"b 2\na 1\na 0\n")
    chk_sort("P2#13 -k +2.1,+2.2n", ["-t:", "-k", "+2.1,+2.2n"], b"a:10\nb:2\nc:1\n")

    d_rc, d_out, d_err = run_cmd([str(DEWSORT), "-cz"], b"b\x00a\x00")
    g_rc, g_out, g_err = run_cmd([GNU_SORT, "-cz"], b"b\x00a\x00")
    assert d_rc == g_rc == 1 and d_out == g_out == b"", f"P2#13 -cz rc/out mismatch"
    assert d_err.endswith(b"\x00") and g_err.endswith(b"\x00"), (
        f"P2#13 -cz stderr must end with NUL: dew={d_err!r} gnu={g_err!r}"
    )
    count += 1

    # --- Round 2 P0 #1 + Round 3 P3: Failed `newfstatat` (non-ENOENT) must abort safely with exit 2 ---
    # Deterministic ENOTDIR check (works identically as root OR non-root!)
    reg_not_dir = tdir / "r3_not_a_dir"
    reg_not_dir.write_bytes(b"PROTECTED_REG\n")
    p_enotdir = subprocess.run([str(DEWSORT), "-o", f"{reg_not_dir}/child"], input=b"x\n",
                               stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=ENV_C)
    assert p_enotdir.returncode == 2 and b"stat" in p_enotdir.stderr, (
        f"R3 P3 stat ENOTDIR failed: rc={p_enotdir.returncode} err={p_enotdir.stderr!r}"
    )
    assert reg_not_dir.read_bytes() == b"PROTECTED_REG\n"
    count += 1

    # Also test EACCES via chmod(000) when running as non-root
    if os.geteuid() != 0:
        noexec_dir = tdir / "r2_noexec"
        noexec_dir.mkdir()
        locked_out = noexec_dir / "out.txt"
        locked_out.write_bytes(b"PROTECTED\n")
        os.chmod(noexec_dir, 0o000)
        try:
            p_stat = subprocess.run([str(DEWSORT), "-o", str(locked_out)], input=b"x\n",
                                    stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=ENV_C)
            assert p_stat.returncode == 2 and b"stat" in p_stat.stderr, (
                f"R2 P0#1 stat EACCES failed: rc={p_stat.returncode} err={p_stat.stderr!r}"
            )
        finally:
            os.chmod(noexec_dir, 0o700)
        assert locked_out.read_bytes() == b"PROTECTED\n"
        count += 1

    # --- Round 2 P1 #2: Allocation-free filtered `-V` on multi-KiB lines (even under tight RLIMIT_AS & `-m`) ---
    long_v_a = b"a" * 4096 + b"-1.2.tar.gz\n"
    long_v_B = b"A" * 4096 + b"-1.10.tar.gz\n"
    long_v_c = b"\x01" + b"a" * 4096 + b"-1.2\x02.tar.gz\n"
    for fl in [["-Vf"], ["-Vfu"], ["-Vfi"], ["-Vd"], ["-Vdfu"]]:
        chk_sort(f"R2 P1#2 long filtered {fl}", fl, long_v_B + long_v_c + long_v_a)
    vf_f1 = tdir / "r2_vf1.txt"
    vf_f2 = tdir / "r2_vf2.txt"
    vf_f1.write_bytes(long_v_B)
    vf_f2.write_bytes(long_v_a)
    chk_sort("R2 P1#2 long -mVf", ["-mVf", str(vf_f1), str(vf_f2)])
    # Also verify under tight RLIMIT_AS (4 MiB) that -Vf and -mVf still sort identically (no OOM fallback!)
    def _cap_4m() -> None:
        resource.setrlimit(resource.RLIMIT_AS, (4_000_000, 4_000_000))
    p_vf_lim = subprocess.run([str(DEWSORT), "-mVf", str(vf_f1), str(vf_f2)],
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=ENV_C, preexec_fn=_cap_4m)
    _, exp_vf, _ = run_cmd([GNU_SORT, "-mVf", str(vf_f1), str(vf_f2)])
    assert p_vf_lim.returncode == 0 and p_vf_lim.stdout == exp_vf, (
        f"R2 P1#2 tight RLIMIT_AS -mVf mismatch: rc={p_vf_lim.returncode} err={p_vf_lim.stderr!r}"
    )
    count += 1

    # --- Round 2 P1 #3: Exact arbitrary-precision decimal midpoint tie-breaker for `-g` ---
    sys.set_int_max_str_digits(20000)
    sub_mid = str(5 ** 16446)
    sub_exp = 16446 - (len(sub_mid) - 1)
    sub_exact = f"{sub_mid[0]}.{sub_mid[1:]}e-{sub_exp}".encode()
    sub_above = f"{sub_mid[0]}.{sub_mid[1:]}0000001e-{sub_exp}".encode()
    for label, blob in [
        ("Astra 37-digit midpoint", b"1\n1.000000000000000000054210108624275222\n"),
        ("exact even midpoint 1+2^-64", b"1\n1.0000000000000000000542101086242752217003726400434970855712890625\n"),
        ("exact even midpoint + 1e-80", b"1\n1.00000000000000000005421010862427522170037264004349708557128906250000000000000001\n"),
        ("odd midpoint ties-to-even UP", b"0x1.0000000000000004p0\n1.0000000000000000001626303258728256651011179201304912567138671875\n"),
        ("odd midpoint - eps stays DOWN", b"0x1.0000000000000002p0\n1.000000000000000000162630325872825665101117920130491256713867187499999\n"),
        ("11496-digit subnormal 2^-16446 == 0", b"0\n" + sub_exact + b"\n"),
        ("11496-digit subnormal 2^-16446 + eps > 0", b"0\n" + sub_above + b"\n"),
        # Round 3 P2: Huge mantissa + compensating large negative exponent (>1,000,000!)
        ("R3 P2 1M-digit mantissa + e-10000000", b"1.0000000000000000001\n" + b"1000000000000000000054210108624275222" + b"0" * 999964 + b"e-10000000\n"),
        ("R3 P2 1M-digit mantissa + e-1000000 midpoint", b"1\n" + b"1000000000000000000054210108624275222" + b"0" * 999964 + b"e-1000000\n"),
    ]:
        for fl in [["-gu"], ["-g"], ["-gr"]]:
            chk_sort(f"R2 P1#3 {label} {fl}", fl, blob)

    # --- Round 2 P2 #4: Global option conflicts overridden by per-key modifiers ---
    for fl in [
        ["-ng", "-k1n", "-k2g"],
        ["-ng", "-k1b"],
        ["-ng", "-k1r"],
        ["-nd", "-k1n"],
        ["-ng", "-k1n", "-k2"],       # key 2 inherits conflicting -ng -> exit 2!
        ["-ng", "-k1n", "-k2,2"],     # key 2 inherits conflicting -ng -> exit 2!
    ]:
        chk_sort(f"R2 P2#4 {fl}", fl, b"2 1e2\n1 2e1\n")

    # --- Round 2 P2 #5: 4,095-byte attached `-oPATH` / `--output=PATH` accepted; 4,096-byte rejected ---
    out4095 = tdir / "r2_out4095.txt"
    path_4095 = "/" * (4095 - len(str(out4095))) + str(out4095)
    assert len(path_4095) == 4095
    for flag in [f"-o{path_4095}", f"--output={path_4095}"]:
        p_ok = subprocess.run([str(DEWSORT), flag], input=b"b\na\n",
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=ENV_C)
        assert p_ok.returncode == 0 and out4095.read_bytes() == b"a\nb\n", (
            f"R2 P2#5 {flag[:12]} failed: rc={p_ok.returncode} err={p_ok.stderr!r}"
        )
        count += 1
    path_4096 = "/" + path_4095
    assert len(path_4096) == 4096
    for flag in [f"-o{path_4096}", f"--output={path_4096}"]:
        p_rej = subprocess.run([str(DEWSORT), flag], input=b"b\na\n",
                               stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=ENV_C)
        assert p_rej.returncode == 2 and p_rej.stderr, (
            f"R2 P2#5 4096B should reject: rc={p_rej.returncode}"
        )
        count += 1

    # --- Round 2 P2 #6: Leading whitespace in `-k` key positions ---
    for fl in [
        ["-k", " +1"],
        ["-k", "1, 2"],
        ["-k", "\t+1, \t+2"],
        ["-k", "1. 1"],
        ["-k", "1 .1"],  # stray space before '.' -> exit 2!
    ]:
        chk_sort(f"R2 P2#6 {fl}", fl, b"b 1\na 2\n")

    # --- Round 2 P2 #7: `dewuniq` `--group=` and `--all-repeated=` unambiguous prefix abbreviations ---
    for fl in [
        ["--group=a"], ["--group=ap"], ["--group=bo"], ["--group=p"], ["--group=s"],
        ["--group="], ["--group=x"],
        ["--all-repeated=n"], ["--all-repeated=p"], ["--all-repeated=s"], ["--all-repeated="],
    ]:
        chk_uniq(f"R2 P2#7 {fl}", fl, b"a\na\nb\n")

    return count


# ============================================================================
# 2,000+ Randomized Fuzz Suite for dewsort
# ============================================================================
def rand_sort_input(rng: random.Random, mode: str, zero_term: bool) -> bytes:
    delim = b"\x00" if zero_term else b"\n"
    nlines = rng.randint(0, 60)
    lines: list[bytes] = []

    for _ in range(nlines):
        if mode == "numeric":
            pool = [
                b"", b"0", b"-0", b"0.0", b"-0.00", b"+5", b"-5", b"  42", b"\t-0007.500",
                b".5", b"-.5", b"foo", b"-", b".", b"1,000", b"10", b"2", b"-10", b"-2",
                f"{rng.randint(-100000, 100000)}".encode(),
                f"{rng.choice(['', ' ', '\t', '  '])}{rng.choice(['', '-'])}{rng.randint(0, 999)}.{rng.randint(0, 9999)}".encode(),
                f"{rng.choice(['', '-'])}{rng.randint(10**20, 10**25)}".encode(),
            ]
            lines.append(rng.choice(pool))
        elif mode == "general":
            pool = [
                b"", b"abc", b"xyz", b"0", b"-0", b"+0", b"inf", b"-inf", b"+inf", b"INF",
                b"infinity", b"-infinity", b"nan", b"-nan", b"+nan", b"NaN", b"NAN",
                b"0x10", b"0X10", b"-0x1p4", b"0x1.8p3", b"16", b"12", b"0x0", b"0x",
                b"1e500", b"-1e500", b"1e-500", b"1e5000", b"-1e5000", b"1e-5000",
                b" \t\v\f\r3.5", b"+1.5e-2", b"-1.5E+2", b".25e2", b"-.25e-2",
                f"{rng.choice(['', '+', '-'])}{rng.randint(0, 9999)}.{rng.randint(0, 999)}e{rng.randint(-20, 20)}".encode(),
                f"{rng.choice(['', '-'])}0x{rng.randint(0, 255):x}p{rng.randint(-8, 8)}".encode(),
            ]
            lines.append(rng.choice(pool))
        elif mode == "human":
            suf = rng.choice([b"", b"k", b"K", b"m", b"M", b"G", b"T", b"P", b"E", b"Z", b"Y", b"R", b"Q", b"Ki", b"B", b"x"])
            pre = rng.choice([b"", b" ", b"\t", b"-", b" -", b"+"])
            val = rng.choice([b"0", b"0.0", b"1", b"2", b"10", b"100", b"1024", b"1.5", b"1.50", b".5", b"", b"foo"])
            lines.append(pre + val + suf)
        elif mode == "version":
            pool = [
                b"", b".", b"..", b"...", b".a", b"..a", b"...a", b".1", b"..1",
                b"a", b"a~", b"a~1", b"a~beta", b"a~rc1", b"a0", b"a1", b"a01", b"a2", b"a10",
                b"a-1", b"a_1", b"a.1", b"a+1", b"foo.tar", b"foo.tar.gz", b"foo.1", b"foo.",
                f"pkg-{rng.randint(0, 3)}.{rng.randint(0, 12)}{rng.choice(['', '~rc1', '~beta', '.0', '-1', '.tar.gz', '.deb'])}".encode(),
            ]
            lines.append(rng.choice(pool))
        elif mode == "keys":
            sep = rng.choice([b":", b",", b" ", b"\t"]) if rng.random() < 0.2 else b":"
            cols = []
            for _ in range(rng.randint(1, 5)):
                cols.append(rng.choice([
                    b"", b" ", b"  a", b"A", b"a", b"b", b"B", b"0", b"-1", b"2", b"10",
                    b"1K", b"2M", b"v1.2", b"v1.10", b"a-b", b"ab", b"  10", b"\t2",
                    f"{rng.choice(['a', 'A', 'b', 'B', ' '])}{rng.randint(0, 20)}".encode(),
                ]))
            lines.append(sep.join(cols))
        elif mode == "binary":
            length = rng.randint(0, 48)
            bs = bytearray()
            for _ in range(length):
                c = rng.randint(0, 255)
                if c == delim[0]:
                    c = (c + 1) & 0xFF
                bs.append(c)
            lines.append(bytes(bs))
        else:  # text / ascii / mixed
            alphabet = b"abcABC0129 \t-_./~[]`!@#\x01\x1f\x7f"
            if not zero_term and rng.random() < 0.25:
                alphabet += b"\x00"
            length = rng.randint(0, 45)
            lines.append(bytes(rng.choice(alphabet) for _ in range(length)))
            # Inject occasional duplicate lines / shared prefixes
            if lines and rng.random() < 0.25:
                lines.append(lines[-1])

    out = delim.join(lines)
    if lines and rng.random() < 0.8:
        out += delim
    return out


def rand_sort_args(rng: random.Random) -> tuple[list[str], str, bool]:
    zero_term = rng.random() < 0.12
    args: list[str] = []
    if zero_term:
        args.append("-z")

    kind = rng.choice(["plain", "numeric", "general", "human", "version", "textflags", "keys", "binary", "check"])
    if kind == "plain":
        if rng.random() < 0.5: args.append("-r")
        if rng.random() < 0.4: args.append("-f")
        if rng.random() < 0.35: args.append("-b")
        if rng.random() < 0.3: args.append("-u")
        if rng.random() < 0.3: args.append("-s")
        return args, "text", zero_term
    if kind == "binary":
        if rng.random() < 0.5: args.append("-r")
        if rng.random() < 0.3: args.append("-u")
        if rng.random() < 0.3: args.append("-f")
        if rng.random() < 0.3: args.append("-i")
        return args, "binary", zero_term
    if kind == "numeric":
        args.append("-n")
        if rng.random() < 0.5: args.append("-r")
        if rng.random() < 0.3: args.append("-u")
        if rng.random() < 0.3: args.append("-s")
        return args, "numeric", zero_term
    if kind == "general":
        args.append("-g")
        if rng.random() < 0.5: args.append("-r")
        if rng.random() < 0.3: args.append("-u")
        if rng.random() < 0.3: args.append("-s")
        return args, "general", zero_term
    if kind == "human":
        args.append("-h")
        if rng.random() < 0.5: args.append("-r")
        if rng.random() < 0.3: args.append("-u")
        if rng.random() < 0.3: args.append("-s")
        return args, "human", zero_term
    if kind == "version":
        args.append("-V")
        if rng.random() < 0.5: args.append("-r")
        if rng.random() < 0.3: args.append("-u")
        if rng.random() < 0.3: args.append("-s")
        return args, "version", zero_term
    if kind == "textflags":
        fl = rng.sample(["-d", "-i", "-f", "-b", "-r", "-u", "-s"], k=rng.randint(1, 4))
        args.extend(fl)
        return args, "text", zero_term
    if kind == "check":
        args.append(rng.choice(["-c", "-C"]))
        if rng.random() < 0.4: args.append("-u")
        if rng.random() < 0.3: args.append("-r")
        sub = rng.choice(["plain", "numeric", "version", "human"])
        if sub == "numeric": args.append("-n")
        elif sub == "version": args.append("-V")
        elif sub == "human": args.append("-h")
        return args, sub if sub != "plain" else "text", zero_term

    # Multi-key `-k`
    use_sep = rng.random() < 0.6
    if use_sep:
        args.extend(["-t", ":"])
    if rng.random() < 0.35: args.append("-r")
    if rng.random() < 0.35: args.append("-b")
    if rng.random() < 0.3: args.append("-u")
    if rng.random() < 0.3: args.append("-s")

    nkeys = rng.randint(1, 3)
    for _ in range(nkeys):
        f1 = rng.randint(1, 4)
        c1 = f".{rng.randint(1, 3)}" if rng.random() < 0.35 else ""
        # Pick compatible key modifiers (GNU rejects combining incompatible numeric modes like -n -g)
        opt_pool = ["", "b", "r", "f", "d", "i", "n", "nr", "h", "hr", "V", "Vr", "bf", "fr", "dr", "ir"]
        o1 = rng.choice(opt_pool) if rng.random() < 0.65 else ""
        if rng.random() < 0.75:
            f2 = rng.randint(f1, 4)
            c2 = f".{rng.randint(0, 4)}" if rng.random() < 0.4 else ""
            o2 = rng.choice(["", "b", "r"]) if (not o1 and rng.random() < 0.3) else ""
            kd = f"{f1}{c1}{o1},{f2}{c2}{o2}"
        else:
            kd = f"{f1}{c1}{o1}"
        args.extend(["-k", kd])
    return args, "keys" if use_sep else "text", zero_term


def run_fuzz_sort(num_cases: int = 2100) -> int:
    rng = random.Random(20270101)
    for i in range(num_cases):
        args, mode, zero_term = rand_sort_args(rng)
        inp = rand_sort_input(rng, mode, zero_term)
        # For check mode, sometimes pre-sort input so we test BOTH sorted and unsorted paths!
        if ("-c" in args or "-C" in args) and rng.random() < 0.5:
            sort_only = [a for a in args if a not in ("-c", "-C")]
            _, inp, _ = run_cmd([GNU_SORT, *sort_only], inp)
        assert_sort_eq(f"fuzz#{i}", args, inp)
        if (i + 1) % 500 == 0:
            print(f"  [dewsort fuzz] {i + 1}/{num_cases} passed...")
    return num_cases


# ============================================================================
# 2,000+ Randomized Fuzz Suite for dewuniq
# ============================================================================
def rand_uniq_input(rng: random.Random, zero_term: bool) -> bytes:
    delim = b"\x00" if zero_term else b"\n"
    n_groups = rng.randint(0, 25)
    alphabet = b"abAB01 \t-_"
    if not zero_term and rng.random() < 0.15:
        alphabet += b"\x00"
    lines: list[bytes] = []
    for _ in range(n_groups):
        # Create a base line and repeat it with optional case/field/suffix variations
        nfields = rng.randint(1, 4)
        base_fields = [bytes(rng.choice(alphabet) for _ in range(rng.randint(0, 12))) for _ in range(nfields)]
        base = rng.choice([b" ", b"\t", b"  "]).join(base_fields)
        reps = rng.choices([1, 2, 3, 4], weights=[40, 35, 15, 10])[0]
        for r in range(reps):
            if r == 0 or rng.random() < 0.5:
                lines.append(base)
            else:
                v = bytearray(base)
                # Mutate case or prefix/suffix to stress -i, -f, -s, -w
                mut = rng.randint(0, 3)
                if mut == 0 and v:
                    idx = rng.randint(0, len(v) - 1)
                    if 65 <= v[idx] <= 90: v[idx] += 32
                    elif 97 <= v[idx] <= 122: v[idx] -= 32
                elif mut == 1:
                    v = bytearray(b"X ") + v
                elif mut == 2:
                    v.extend(bytes(rng.choice(b"xyz123") for _ in range(rng.randint(1, 4))))
                lines.append(bytes(v))
    out = delim.join(lines)
    if lines and rng.random() < 0.85:
        out += delim
    return out


def rand_uniq_args(rng: random.Random) -> tuple[list[str], bool]:
    zero_term = rng.random() < 0.15
    args: list[str] = []
    if zero_term:
        args.append("-z")

    mode = rng.choice(["default", "count", "repeated", "unique", "all_rep", "group", "combo"])
    if mode == "count":
        args.append("-c")
        if rng.random() < 0.25: args.append("-d")
        if rng.random() < 0.25: args.append("-u")
    elif mode == "repeated":
        args.append("-d")
    elif mode == "unique":
        args.append("-u")
    elif mode == "all_rep":
        args.append(rng.choice(["-D", "--all-repeated=none", "--all-repeated=prepend", "--all-repeated=separate"]))
        if rng.random() < 0.2: args.append("-u")
    elif mode == "group":
        args.append(rng.choice(["--group", "--group=separate", "--group=prepend", "--group=append", "--group=both"]))
    elif mode == "combo":
        if rng.random() < 0.5: args.append("-d")
        if rng.random() < 0.5: args.append("-u")
        if rng.random() < 0.4: args.append("-c")

    if rng.random() < 0.45: args.append("-i")
    if rng.random() < 0.35: args.extend(["-f", str(rng.randint(0, 3))])
    if rng.random() < 0.35: args.extend(["-s", str(rng.randint(0, 5))])
    if rng.random() < 0.35: args.extend(["-w", str(rng.randint(0, 12))])
    return args, zero_term


def run_fuzz_uniq(num_cases: int = 2100) -> int:
    rng = random.Random(20270102)
    for i in range(num_cases):
        args, zero_term = rand_uniq_args(rng)
        inp = rand_uniq_input(rng, zero_term)
        assert_uniq_eq(f"fuzz#{i}", args, inp)
        if (i + 1) % 500 == 0:
            print(f"  [dewuniq fuzz] {i + 1}/{num_cases} passed...")
    return num_cases


def main() -> None:
    for binp in (DEWSORT, DEWUNIQ):
        if not binp.exists():
            print(f"Missing binary: {binp}", file=sys.stderr)
            sys.exit(1)

    with tempfile.TemporaryDirectory() as td:
        tdir = pathlib.Path(td)
        print("==> Running targeted differential tests for dewsort vs GNU sort (LC_ALL=C)")
        n_sort_t = run_targeted_sort_tests(tdir)
        print(f"  [ok] {n_sort_t} targeted dewsort tests passed!")

        print("==> Running targeted differential tests for dewuniq vs GNU uniq (LC_ALL=C)")
        n_uniq_t = run_targeted_uniq_tests(tdir)
        print(f"  [ok] {n_uniq_t} targeted dewuniq tests passed!")

        print("==> Running permanent P0/P1/P2 review regression tests")
        n_reg = run_review_regression_tests(tdir)
        print(f"  [ok] {n_reg} review regression tests passed!")

        print("==> Running 2,100 randomized fuzz tests for dewsort vs GNU sort (LC_ALL=C)")
        n_sort_f = run_fuzz_sort(2100)
        print(f"  [ok] {n_sort_f} randomized dewsort fuzz tests passed!")

        print("==> Running 2,100 randomized fuzz tests for dewuniq vs GNU uniq (LC_ALL=C)")
        n_uniq_f = run_fuzz_uniq(2100)
        print(f"  [ok] {n_uniq_f} randomized dewuniq fuzz tests passed!")

    total = n_sort_t + n_uniq_t + n_reg + n_sort_f + n_uniq_f
    print(f"\nALL {total} DIFFERENTIAL + FUZZ TESTS PASSED 100% BYTE-FOR-BYTE IDENTICAL TO GNU SORT & UNIQ!")


if __name__ == "__main__":
    main()
