#!/usr/bin/env python3
"""Exhaustive differential test + 2,500-case randomized fuzz suite: dewwc vs GNU wc."""

from __future__ import annotations

import itertools
import os
import pathlib
import random
import subprocess
import sys
import tempfile

ROOT = pathlib.Path(__file__).resolve().parent.parent
DEWWC = ROOT / "build" / "dewwc" / "dewwc"
GNU_WC = "/usr/bin/wc"

ENV_C = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "LC_ALL": "C"}
ENV_C_POSIX = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "LC_ALL": "C", "POSIXLY_CORRECT": "1"}
ENV_UTF8 = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "LC_ALL": "C.UTF-8"}


def run_cmd(
    cmd: list[str],
    stdin_bytes: bytes | None = None,
    env: dict[str, str] | None = None,
    stdin_fh=None,
    cwd: pathlib.Path | None = None,
) -> tuple[int, bytes, bytes]:
    if stdin_fh is not None:
        p = subprocess.run(cmd, stdin=stdin_fh, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env, cwd=cwd)
    else:
        p = subprocess.run(cmd, input=stdin_bytes, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env, cwd=cwd)
    return p.returncode, p.stdout, p.stderr


def assert_same(
    desc: str,
    args: list[str],
    stdin_bytes: bytes | None = None,
    env: dict[str, str] = ENV_C,
    check_err_nonempty: bool = False,
    err_substr: bytes | None = None,
    cwd: pathlib.Path | None = None,
) -> None:
    d_rc, d_out, d_err = run_cmd([str(DEWWC), *args], stdin_bytes=stdin_bytes, env=env, cwd=cwd)
    g_rc, g_out, g_err = run_cmd([GNU_WC, *args], stdin_bytes=stdin_bytes, env=env, cwd=cwd)
    if (
        d_rc != g_rc
        or d_out != g_out
        or (check_err_nonempty and bool(d_err) != bool(g_err))
        or (err_substr is not None and err_substr not in d_err)
    ):
        print(f"FAIL [{desc}]")
        print(f"  args  : {args[:10]}{'...' if len(args) > 10 else ''}")
        print(f"  dewwc : rc={d_rc} out={d_out!r} err={d_err!r}")
        print(f"  gnu wc: rc={g_rc} out={g_out!r} err={g_err!r}")
        if stdin_bytes is not None:
            print(f"  stdin (len={len(stdin_bytes)})[:120]: {stdin_bytes[:120]!r}")
        sys.exit(1)


def make_rand_c_bytes(rng: random.Random, length: int) -> bytes:
    mode = rng.randrange(6)
    if mode == 0:
        alphabet = b"abcXYZ0123456789 !?\t\n\r\x0b\x0c"
        return bytes(rng.choice(alphabet) for _ in range(length))
    if mode == 1:
        alphabet = b"a \t\n\x0b\x0c\r!\"#\xa0"
        return bytes(rng.choice(alphabet) for _ in range(length))
    if mode == 2:
        return rng.randbytes(length)
    if mode == 3:
        alphabet = b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789 .,;:_-=+/()\n\t"
        return bytes(rng.choice(alphabet) for _ in range(length))
    if mode == 4:
        alphabet = b" \t\n\x0b\x0c\r\xa0"
        return bytes(rng.choice(alphabet) for _ in range(length))
    alphabet = b"abcdefghij0123456789!@#$"
    return bytes(rng.choice(alphabet) for _ in range(length))


UTF8_POOL = [
    b"a", b"Z", b" ", b"\t", b"\n", b"\r", b"\x0b", b"\x0c", b"!", b"0",
    "é".encode("utf-8"),
    "ü".encode("utf-8"),
    "Ω".encode("utf-8"),
    "Ж".encode("utf-8"),
    "€".encode("utf-8"),
    "中".encode("utf-8"),
    "日".encode("utf-8"),
    "한".encode("utf-8"),
    "😀".encode("utf-8"),
    "🚀".encode("utf-8"),
    "\u0301".encode("utf-8"),   # combining acute (width 0)
    "\u094d".encode("utf-8"),   # DEVANAGARI SIGN VIRAMA (width 0)
    "\u2028".encode("utf-8"),   # LINE SEPARATOR (width 0, ws)
    "\u2029".encode("utf-8"),   # PARAGRAPH SEPARATOR (width 0, ws)
    "\u00a0".encode("utf-8"),   # NBSP
    "\u2003".encode("utf-8"),   # EM SPACE
    "\u200d".encode("utf-8"),   # ZWJ (width 0)
    "\u3000".encode("utf-8"),   # ideographic space (width 2 + ws)
    "\uff21".encode("utf-8"),   # fullwidth A (width 2)
    "\U0001f3f3".encode("utf-8"),  # WHITE FLAG (width 1)
    "\U00040000".encode("utf-8"),  # unassigned astral plane 4 (width 0)
    b"\x00",
    b"\x7f",
]


def make_rand_utf8_bytes(rng: random.Random, approx_items: int, allow_invalid: bool) -> bytes:
    out = bytearray()
    for _ in range(approx_items):
        if allow_invalid and rng.randrange(12) == 0:
            out.extend(rng.choice([b"\x80", b"\xff", b"\xc0\xaf", b"\xc3", b"\xe0\x80\x80", b"\xed\xa0\x80", b"\xf4\x90\x80\x80", b"\xe2\x82"]))
        else:
            out.extend(rng.choice(UTF8_POOL))
    return bytes(out)


def main() -> None:
    if not DEWWC.exists():
        print(f"Missing binary: {DEWWC}", file=sys.stderr)
        sys.exit(1)

    det_count = 0
    with tempfile.TemporaryDirectory() as td:
        tdir = pathlib.Path(td)

        # Create fixture files
        f_empty = tdir / "empty.txt"
        f_empty.write_bytes(b"")

        f_1b = tdir / "one.txt"
        f_1b.write_bytes(b"x")

        f_abc = tdir / "x"
        f_abc.write_bytes(b"abc")

        f_small = tdir / "small.txt"
        f_small.write_bytes(
            b"hello world!\n"
            b"\tleading tab\tand\ttabs\n"
            b"a\x0bb\x0cc\rd\x00e\x7ff\n"
            b"adjacent\n\x0b ! ! !\n"
            b"nbsp\xa0split\xa0here\n"
            b"no trailing newline"
        )

        f_big1100 = tdir / "big1100.txt"
        f_big1100.write_bytes(b"0123456789\n" * 100)  # 1100 bytes

        f_utf8 = tdir / "utf8.txt"
        f_utf8.write_bytes(
            ("café naïve résumé\n"
             "日本語 テスト 中文 한국어\n"
             "emoji 😀 🚀 🌟 🏳 combining e\u0301 a\u0300\n"
             "virama क\u094dष ls A\u2028B ps C\u2029D astral \U00040000\n"
             "spaces\u00a0nbsp\u2003em\u3000ideo\u200dzwj\n"
             "trailing without newline").encode("utf-8")
        )

        f_utf8_inv = tdir / "utf8_inv.txt"
        f_utf8_inv.write_bytes(b"ok \xc3\xa9 \x80 \xff \xc0\xaf \xe0\x80\x80 \xed\xa0\x80 \xf4\x90\x80\x80 \xe2\x82 a \xc3")

        # Large (> 256 KiB -> exercises zero-copy mmap + MAP_POPULATE!)
        f_large = tdir / "large.txt"
        f_large.write_bytes((f_small.read_bytes() + b"\n") * 4500)  # ~400 KiB

        # Large UTF-8 (> 256 KiB -> exercises mmap + streaming 256 KiB split!)
        f_large_utf8 = tdir / "large_utf8.txt"
        f_large_utf8.write_bytes(b"a" * 262143 + "é中😀\n".encode("utf-8") * 5000)

        # Filename starting with '-' (tests `--` option terminator!)
        f_dashname = tdir / "-dashfile.txt"
        f_dashname.write_bytes(b"file starting with dash\nsecond line\n")

        # Unreadable file (skip if running as root)
        f_unreadable = tdir / "no_perm.txt"
        f_unreadable.write_bytes(b"secret\n")
        os.chmod(f_unreadable, 0o000)

        f_missing = tdir / "does_not_exist.txt"

        print("==> 1. Exhaustive flag combinations (all 32 subsets + long flags & abbrevs)")
        flag_bits = ["l", "w", "c", "m", "L"]
        for r in range(0, len(flag_bits) + 1):
            for combo in itertools.combinations(flag_bits, r):
                flags = [] if not combo else ["-" + "".join(combo)]
                assert_same(f"C small flags={flags}", [*flags, str(f_small)], env=ENV_C)
                assert_same(f"C large/mmap flags={flags}", [*flags, str(f_large)], env=ENV_C)
                assert_same(f"UTF8 flags={flags}", [*flags, str(f_utf8)], env=ENV_UTF8)
                assert_same(f"UTF8-inv flags={flags}", [*flags, str(f_utf8_inv)], env=ENV_UTF8)
                det_count += 4

        for extra in [
            ["--lines"], ["--words"], ["--bytes"], ["--chars"], ["--max-line-length"],
            ["--lines", "--words", "--bytes", "--chars", "--max-line-length"],
            ["-Lcmwl"], ["-c", "-m"], ["-m", "-c"], ["-l", "-w"],
            # P2 #9: unambiguous GNU long-option prefix abbreviations
            ["--l"], ["--li"], ["--w"], ["--wo"], ["--b"], ["--by"], ["--c"], ["--ch"], ["--m"], ["--ma"],
            ["--total=au"], ["--total=al"], ["--total=o"], ["--total=n"],
            ["--t", "al"], ["--to=o"],
        ]:
            assert_same(f"long/abbrev {extra}", [*extra, str(f_small)], env=ENV_C)
            assert_same(f"long/abbrev UTF8 {extra}", [*extra, str(f_utf8)], env=ENV_UTF8)
            det_count += 2

        # P2 #9 + Round 2 P2 #2: --help and --version exit 0, exact byte length (no NULs, complete tail)
        for opt in ["--help", "--h"]:
            rc, out, err = run_cmd([str(DEWWC), opt], env=ENV_C)
            assert rc == 0 and err == b"" and b"\x00" not in out and out.endswith(b"exit\n"), f"{opt} failed: rc={rc} out={out!r}"
            det_count += 1
        for opt in ["--version", "--v"]:
            rc, out, err = run_cmd([str(DEWWC), opt], env=ENV_C)
            assert rc == 0 and err == b"" and b"\x00" not in out and out.endswith(b"assume)\n"), f"{opt} failed: rc={rc} out={out!r}"
            det_count += 1
        assert_same("P2#9 ambiguous --total=a", ["--total=a", str(f_abc)], env=ENV_C, check_err_nonempty=True)
        assert_same("P2#9 POSIXLY_CORRECT stops opts at first file", [str(f_abc), "-l"], env=ENV_C_POSIX, check_err_nonempty=True, err_substr=b"No such file or directory")
        assert_same("P2#9 normal permutes opts after file", [str(f_abc), "-l"], env=ENV_C)
        det_count += 3

        # Option terminator `--` with `-dashfile.txt`
        assert_same("-- terminator", ["-lwc", "--", str(f_dashname)], env=ENV_C)
        assert_same("-- relative", ["--", "-dashfile.txt"], env=ENV_C, cwd=tdir)
        det_count += 2

        print("==> 2. Multi-file column widths, --total modes, errors, dirs, and stdin")
        for total_arg in [[], ["--total=auto"], ["--total=always"], ["--total=only"], ["--total=never"], ["--total", "always"], ["--total", "only"]]:
            for flags in [[], ["-l"], ["-w"], ["-c"], ["-L"], ["-lc"], ["-lwcmL"]]:
                for files in [
                    [str(f_empty)],
                    [str(f_small)],
                    [str(f_large)],
                    [str(f_empty), str(f_1b)],
                    [str(f_small), str(f_large)],
                    [str(f_empty), str(f_small), str(f_large)],
                ]:
                    assert_same(f"multi {total_arg} {flags} n={len(files)}", [*total_arg, *flags, *files], env=ENV_C)
                    det_count += 1

        # P1 #1: -c / C-locale -m shortcut MUST consume seekable stdin!
        for flags, env in [
            (["-c", "-", "-"], ENV_C),
            (["-m", "-", "-"], ENV_C),
            (["-c", "-", "-", str(f_abc)], ENV_C),
            (["-m", "-", "-"], ENV_UTF8),
        ]:
            with open(f_abc, "rb") as fh1, open(f_abc, "rb") as fh2:
                d_rc, d_out, d_err = run_cmd([str(DEWWC), *flags], env=env, stdin_fh=fh1)
                g_rc, g_out, g_err = run_cmd([GNU_WC, *flags], env=env, stdin_fh=fh2)
                assert d_rc == g_rc == 0 and d_out == g_out, f"P1#1 {flags}: {d_out!r} vs {g_out!r}"
                det_count += 1

        # P2 #8: Seeked stdin column width (GNU uses total st_size, not remaining!)
        for seek_pos in [0, 50, 1050]:
            for flags in [[], ["-l"], ["-c"], ["-lc"], ["-"], ["-c", "-"]]:
                with open(f_big1100, "rb") as fh1, open(f_big1100, "rb") as fh2:
                    fh1.seek(seek_pos)
                    fh2.seek(seek_pos)
                    d_rc, d_out, _ = run_cmd([str(DEWWC), *flags], env=ENV_C, stdin_fh=fh1)
                    g_rc, g_out, _ = run_cmd([GNU_WC, *flags], env=ENV_C, stdin_fh=fh2)
                    assert d_rc == g_rc == 0 and d_out == g_out, f"P2#8 seek={seek_pos} {flags}: {d_out!r} vs {g_out!r}"
                    det_count += 1

        # Round 2 P2 #5: Seeked stdin already past EOF must output 0 AND preserve file offset!
        with open(f_abc, "rb") as fh1, open(f_abc, "rb") as fh2:
            fh1.seek(100)
            fh2.seek(100)
            d_rc, d_out, _ = run_cmd([str(DEWWC), "-c"], env=ENV_C, stdin_fh=fh1)
            g_rc, g_out, _ = run_cmd([GNU_WC, "-c"], env=ENV_C, stdin_fh=fh2)
            assert d_rc == g_rc == 0 and d_out == g_out == b"0\n", f"P2#5 past-EOF: {d_out!r} vs {g_out!r}"
            assert fh1.tell() == fh2.tell() == 100, f"P2#5 offset rewound: {fh1.tell()} vs {fh2.tell()}"
            det_count += 1

        # P2 #8 + Round 2 P2 #6: Filename quoting (shell-escape ONLY when '\n' in filename, incl. relative '\n...' & UTF-8!)
        for label, name in [
            ("nl", "q_a\nb"),
            ("nl+sq", "q_a\n'b"),
            ("nl+tab", "q_a\n\tb"),
            ("nl+ctrl", "q_a\n\x01b"),
            ("nl+bs", "q_a\n\\b"),
            ("nl+sp", "q_a\n b"),
            ("nl_end", "q_ab\n"),
            ("nl_start", "\nq_ab"),
            ("nl_only", "\n"),
            # Round 3 P2 #3: ALL apostrophe + newline combinations
            ("nl_sq", "\n'"),
            ("sq_nl", "'\n"),
            ("a_sq_nl_b", "a'\nb"),
            ("a_nl_sq_b", "a\n'b"),
            ("sq_a_nl_b_sq", "'a\nb'"),
            ("sq_sq_nl", "''\n"),
            ("nl_sq_sq", "\n''"),
            ("sq_nl_sq", "'\n'"),
            # Round 3 P2 #2: Combining marks, ZWJ, VS16 (printable w=0) vs U+2028/C1/unassigned (non-printable)
            ("utf8_nl", "café\nb"),
            ("cjk_nl", "中\nb"),
            ("comb_nl", "a\u0301\nb"),
            ("zwj_nl", "a\u200d\nb"),
            ("vs16_nl", "a\ufe0f\nb"),
            ("ls_nl", "a\u2028\nb"),
            ("c1_nl", "a\u0085\nb"),
            ("unass_nl", "a\U00040000\nb"),
            ("tab_only", "q_a\tb"),
            ("sq_only", "q_a'b"),
            ("sp_only", "q_a b"),
            ("ctrl_only", "q_a\x01b"),
            ("cr_only", "q_a\rb"),
            ("bs_only", "q_a\\b"),
        ]:
            fn = tdir / name
            fn.write_bytes(b"hi\n")
            assert_same(f"P2#8 quote abs {label}", ["-l", str(fn)], env=ENV_C)
            assert_same(f"P2#8 quote rel C {label}", ["-l", name], env=ENV_C, cwd=tdir)
            assert_same(f"P2#8 quote rel UTF8 {label}", ["-l", name], env=ENV_UTF8, cwd=tdir)
            det_count += 3
        # Raw invalid UTF-8 byte in filename containing '\n' under C.UTF-8
        raw_inv_name = b"q_inv\n\x80b"
        raw_fd = os.open(os.path.join(td.encode(), raw_inv_name), os.O_CREAT | os.O_WRONLY, 0o644)
        os.write(raw_fd, b"hi\n")
        os.close(raw_fd)
        p_d = subprocess.run([str(DEWWC).encode(), b"-l", raw_inv_name], cwd=td.encode(), stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=ENV_UTF8)
        p_g = subprocess.run([GNU_WC.encode(), b"-l", raw_inv_name], cwd=td.encode(), stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=ENV_UTF8)
        assert p_d.returncode == p_g.returncode == 0 and p_d.stdout == p_g.stdout, f"P2#6 raw inv utf8 quote: {p_d.stdout!r} vs {p_g.stdout!r}"
        det_count += 1

        # P1 #3: Long paths (>= 4,096 bytes) MUST NOT silently truncate and open `x`!
        long_path_4096 = "./" * 2047 + "xy"  # len == 4096; truncated 4095 would be ".../x" which EXISTS!
        assert_same("P1#3 4096B CLI path", ["-c", long_path_4096], env=ENV_C, check_err_nonempty=True, err_substr=b"File name too long", cwd=tdir)
        long_path_70k = "./" * 35000 + "xy"  # len == 70002 (> 64 KiB static buffer -> exercises dynamic mmap arg loader!)
        assert_same("P1#3 70KB CLI path", ["-c", long_path_70k], env=ENV_C, check_err_nonempty=True, err_substr=b"File name too long", cwd=tdir)
        assert_same("P1#3 4096B --files0-from=path", [f"--files0-from={long_path_4096}"], env=ENV_C, check_err_nonempty=True, err_substr=b"File name too long", cwd=tdir)
        assert_same("P1#3 70KB streamed files0-from=-", ["-c", "--files0-from=-"], stdin_bytes=(long_path_70k + "\0x\0").encode(), env=ENV_C, check_err_nonempty=True, err_substr=b"File name too long", cwd=tdir)
        det_count += 4

        # P1 #2: > 16,384 inputs via preloaded regular --files0-from, streaming --files0-from=-, AND >16,384 CLI args!
        n_many = 16500
        f_list_many = tdir / "list_16500.z"
        f_list_many.write_bytes(b"x\0" * n_many)
        assert_same("P1#2 16,500 entries preloaded --files0-from=file", ["-c", "--total=only", f"--files0-from={f_list_many}"], env=ENV_C, cwd=tdir)
        assert_same("P1#2 16,500 entries streamed --files0-from=-", ["-c", "--total=only", "--files0-from=-"], stdin_bytes=(b"x\0" * n_many), env=ENV_C, cwd=tdir)
        assert_same("P1#2 16,500 CLI positional args", ["-c", "--total=only", *(["x"] * n_many)], env=ENV_C, cwd=tdir)
        det_count += 3

        # P1 #4: Exact Unicode wcwidth under LC_ALL=C.UTF-8 (all Astra reproducers + 17-plane sweep!)
        for label, s in [
            ("U+2028 LINE SEP", "A\u2028B"),
            ("U+2029 PARA SEP", "A\u2029B"),
            ("U+094D VIRAMA", "क\u094dष"),
            ("U+1F3F3 WHITE FLAG", "A\U0001f3f3B"),
            ("U+40000 unassigned", "A\U00040000B"),
            ("U+10FFFD plane 16", "A\U0010fffdB"),
            ("mixed planes", "a\u0301\u094d\u1100\u2028\u3000\u4e00\U0001f3f3\U0001f600\U00020000\U00040000z"),
        ]:
            assert_same(f"P1#4 C.UTF-8 -Lw {label}", ["-lwmL"], stdin_bytes=s.encode("utf-8"), env=ENV_UTF8)
            det_count += 1
        # Sample 200 codepoints across all 17 Unicode planes (every 5570th codepoint)
        plane_sample = "".join(chr(cp) for cp in range(0x80, 0x110000, 5570) if not (0xD800 <= cp <= 0xDFFF))
        assert_same("P1#4 17-plane sweep -lwmL", ["-lwmL"], stdin_bytes=(plane_sample + "\n").encode("utf-8"), env=ENV_UTF8)
        det_count += 1

        # P1 #5 + Round 2 P2 #3: Preloaded --files0-from read error (write-only fd 0) -> exit 1 + empty stdout even with --total=only/--total=always!
        f_wonly = tdir / "wonly"
        f_wonly.write_bytes(b"")
        for extra_t in [[], ["--total=only"], ["--total=always"]]:
            with open(f_wonly, "wb") as wf1, open(f_wonly, "wb") as wf2:
                d_rc, d_out, d_err = run_cmd([str(DEWWC), *extra_t, "--files0-from=-"], env=ENV_C, stdin_fh=wf1)
                g_rc, g_out, g_err = run_cmd([GNU_WC, *extra_t, "--files0-from=-"], env=ENV_C, stdin_fh=wf2)
                assert d_rc == g_rc == 1 and d_out == g_out == b"" and len(d_err) > 0, (
                    f"P1#5/P2#3 write-only files0-from=- {extra_t}: dewwc=({d_rc},{d_out!r},{d_err!r}) gnu=({g_rc},{g_out!r},{g_err!r})"
                )
                det_count += 1

        # Round 2 P1 #1: Zero-size procfs --files0-from=/proc/self/environ > 4,096 bytes MUST NOT truncate!
        if os.path.exists("/proc/self/environ"):
            proc_env = {"LC_ALL": "C"}
            for ei in range(25):
                k = f"E{ei:02d}"
                v = "p" * 200
                (tdir / f"{k}={v}").write_bytes(b"ab\n")
                proc_env[k] = v
            # Total /proc/self/environ > 5,100 bytes (> 4,096 initial buffer!) -> all 25 files must be counted!
            assert_same("Round2 P1#1 --files0-from=/proc/self/environ >4KiB", ["-c", "--total=only", "--files0-from=/proc/self/environ"], env=proc_env, cwd=tdir, check_err_nonempty=True)
            det_count += 1

        # P2 #10: /dev/full write error -> exit 1 + "No space left on device" on stderr!
        if os.path.exists("/dev/full"):
            with open("/dev/full", "wb") as df:
                pr = subprocess.run([str(DEWWC), str(f_abc)], stdout=df, stderr=subprocess.PIPE, env=ENV_C)
                assert pr.returncode == 1 and b"No space left on device" in pr.stderr, (
                    f"P2#10 /dev/full failed: rc={pr.returncode} err={pr.stderr!r}"
                )
                det_count += 1

        # P2 #11: Huge > 80 KiB environment BEFORE LC_ALL=C.UTF-8 & POSIXLY_CORRECT=1!
        huge_env = dict(ENV_C)
        huge_env["AAA_HUGE_PAD_0"] = "X" * 45000
        huge_env["AAA_HUGE_PAD_1"] = "Y" * 45000
        huge_env["LC_ALL"] = "C.UTF-8"
        huge_env["POSIXLY_CORRECT"] = "1"
        assert_same("P2#11 >90KB environ LC_ALL=C.UTF-8 -m", ["-m"], stdin_bytes="café\n".encode("utf-8"), env=huge_env)
        assert_same("P2#11 >90KB environ POSIXLY_CORRECT", [str(f_abc), "-l"], env=huge_env, check_err_nonempty=True)
        det_count += 2

        # Stdin pipes, `-` operand, mixed `-` + files, duplicate `- -`
        pipe_payload = f_small.read_bytes()
        for args in [
            [], ["-l"], ["-w"], ["-c"], ["-m"], ["-L"], ["-lwc"], ["-lwcmL"],
            ["-"], ["-l", "-"], ["-c", "-"], ["--total=always"], ["--total=only"],
            ["-", str(f_small)], [str(f_small), "-"], ["-l", "-", str(f_large)],
            ["-c", "-", str(f_large)], ["-", "-"], ["-l", "-", "-"],
        ]:
            assert_same(f"stdin {args}", args, stdin_bytes=pipe_payload, env=ENV_C)
            det_count += 1

        # Empty stdin
        for args in [[], ["-l"], ["-w"], ["-c"], ["-m"], ["-L"], ["-lwc"], ["--total=always"], ["--total=only"]]:
            assert_same(f"empty stdin {args}", args, stdin_bytes=b"", env=ENV_C)
            det_count += 1

        # Streaming > 256 KiB via stdin pipe (including UTF-8 sequence split right at byte 262144!)
        large_utf8_bytes = f_large_utf8.read_bytes()
        for args in [[], ["-l"], ["-w"], ["-c"], ["-m"], ["-L"], ["-lwcmL"]]:
            assert_same(f"pipe >256KiB C {args}", args, stdin_bytes=f_large.read_bytes(), env=ENV_C)
            assert_same(f"pipe >256KiB UTF8 split@262144 {args}", args, stdin_bytes=large_utf8_bytes, env=ENV_UTF8)
            det_count += 2

        # Virtual procfs file (/proc/version has st_size=0, st_blocks=0!)
        if os.path.exists("/proc/version"):
            for flags in [[], ["-c"], ["-l"], ["-w"], ["-lwc"]]:
                assert_same(f"/proc/version {flags}", [*flags, "/proc/version"], env=ENV_C)
                det_count += 1

        # POSIXLY_CORRECT (0xA0 must NOT split words!)
        assert_same("POSIXLY_CORRECT C -lwc", ["-lwc", str(f_small)], env=ENV_C_POSIX)
        assert_same("POSIXLY_CORRECT C -w", ["-w", str(f_small)], env=ENV_C_POSIX)
        assert_same("POSIXLY_CORRECT UTF8 -w", ["-w", str(f_utf8)], env=ENV_UTF8 | {"POSIXLY_CORRECT": "1"})
        det_count += 3

        # Error handling + exact errno strings (P2 #10)
        error_cases: list[tuple[list[str], bytes | None]] = [
            ([str(f_missing)], b"No such file or directory"),
            ([str(f_missing), str(f_small)], b"No such file or directory"),
            ([str(f_small), str(f_missing)], b"No such file or directory"),
            ([str(f_missing), str(tdir / "missing2")], b"No such file or directory"),
            ([str(tdir)], b"Is a directory"),
            (["-l", str(tdir)], b"Is a directory"),
            (["-c", str(tdir)], b"Is a directory"),
            ([str(tdir), str(f_small)], b"Is a directory"),
            ([str(f_large), str(tdir)], b"Is a directory"),
            (["--total=only", str(f_missing)], b"No such file or directory"),
            (["--total=always", str(f_missing)], b"No such file or directory"),
            (["--total=always", str(tdir)], b"Is a directory"),
            (["--total=bad", str(f_small)], b"invalid argument"),
            (["-z", str(f_small)], b"invalid option"),
            (["--unknown-flag", str(f_small)], b"unrecognized option"),
        ]
        if os.geteuid() != 0:
            error_cases.append(([str(f_unreadable), str(f_small)], b"Permission denied"))
        for args, substr in error_cases:
            assert_same(f"error {args}", args, env=ENV_C, check_err_nonempty=True, err_substr=substr)
            det_count += 1

        print("==> 3. --files0-from=F (regular, pipe, empty, trailing, zero-len totals, open failure)")
        fl_reg = tdir / "list_reg.z"
        fl_reg.write_bytes(f"{f_small}\0{f_large}\0".encode())
        fl_one = tdir / "list_one.z"
        fl_one.write_bytes(f"{f_large}\0".encode())
        fl_empty = tdir / "list_empty.z"
        fl_empty.write_bytes(b"")
        fl_nonul = tdir / "list_nonul.z"
        fl_nonul.write_bytes(f"{f_1b}\0{f_small}".encode())
        fl_zero = tdir / "list_zero.z"
        fl_zero.write_bytes(f"{f_1b}\0\0{f_small}\0".encode())
        fl_x_zero = tdir / "list_x_zero.z"
        fl_x_zero.write_bytes(f"{f_abc}\0\0".encode())
        fl_two_zero = tdir / "list_two_zero.z"
        fl_two_zero.write_bytes(b"\0\0")

        for fl in [fl_reg, fl_one, fl_empty, fl_nonul]:
            for extra in [[], ["-l"], ["-c"], ["-lwcmL"], ["--total=always"], ["--total=only"], ["--total=never"]]:
                assert_same(f"files0-from={fl.name} {extra}", [*extra, f"--files0-from={fl}"], env=ENV_C)
                assert_same(f"files0-from space {fl.name} {extra}", [*extra, "--files0-from", str(fl)], env=ENV_C)
                det_count += 2

        for label, payload in [
            ("pipe 2 files", f"{f_small}\0{f_large}\0".encode()),
            ("pipe 1 file", f"{f_large}\0".encode()),
            ("pipe empty", b""),
            ("pipe no trailing nul", f"{f_1b}\0{f_small}".encode()),
        ]:
            for extra in [[], ["-l"], ["-c"], ["--total=always"], ["--total=only"], ["--total=never"]]:
                assert_same(f"files0-from=- {label} {extra}", [*extra, "--files0-from=-"], stdin_bytes=payload, env=ENV_C)
                det_count += 1

        # P2 #7: empty filenames count toward auto-total; failed open suppresses --total=only/--total=always!
        assert_same("P2#7 x\\0\\0 pipe", ["-c", "--files0-from=-"], stdin_bytes=f"{f_abc}\0\0".encode(), env=ENV_C, check_err_nonempty=True)
        assert_same("P2#7 x\\0\\0 reg", ["-c", f"--files0-from={fl_x_zero}"], env=ENV_C, check_err_nonempty=True)
        assert_same("P2#7 \\0 pipe", ["-c", "--files0-from=-"], stdin_bytes=b"\0", env=ENV_C, check_err_nonempty=True)
        assert_same("P2#7 \\0\\0 pipe", ["-c", "--files0-from=-"], stdin_bytes=b"\0\0", env=ENV_C, check_err_nonempty=True)
        assert_same("P2#7 \\0\\0 reg", ["-c", f"--files0-from={fl_two_zero}"], env=ENV_C, check_err_nonempty=True)
        assert_same("P2#7 missing files0 --total=only", ["--total=only", f"--files0-from={f_missing}"], env=ENV_C, check_err_nonempty=True, err_substr=b"No such file or directory")
        assert_same("P2#7 missing files0 --total=always", ["--total=always", f"--files0-from={f_missing}"], env=ENV_C, check_err_nonempty=True, err_substr=b"No such file or directory")
        assert_same("P2#7 dir files0 --total=only", ["--total=only", f"--files0-from={tdir}"], env=ENV_C, check_err_nonempty=True, err_substr=b"Is a directory")
        assert_same("files0-from zero-len reg", [f"--files0-from={fl_zero}"], env=ENV_C, check_err_nonempty=True)
        assert_same("files0-from zero-len pipe", ["--files0-from=-"], stdin_bytes=fl_zero.read_bytes(), env=ENV_C, check_err_nonempty=True)
        assert_same("files0-from - contains -", ["--files0-from=-"], stdin_bytes=f"{f_small}\0-\0".encode(), env=ENV_C, check_err_nonempty=True)
        assert_same("files0-from missing", [f"--files0-from={f_missing}"], env=ENV_C, check_err_nonempty=True)
        assert_same("files0-from dir", [f"--files0-from={tdir}"], env=ENV_C, check_err_nonempty=True)
        assert_same("files0-from + operand", [f"--files0-from={fl_reg}", str(f_small)], env=ENV_C, check_err_nonempty=True)
        det_count += 14

        print(f"  [ok] {det_count} deterministic differential tests passed 100%!")

        print("==> 4. Running 2,500 randomized differential fuzz cases vs GNU wc...")
        rng = random.Random(20270101)
        fuzz_file_a = tdir / "fuzz_a.bin"
        fuzz_file_b = tdir / "fuzz_b.bin"
        all_flag_sets = [
            [], ["-l"], ["-w"], ["-c"], ["-m"], ["-L"],
            ["-lw"], ["-lc"], ["-wc"], ["-lwc"], ["-lm"], ["-wm"], ["-cm"],
            ["-lL"], ["-wL"], ["-cL"], ["-mL"], ["-lwL"], ["-lwcL"], ["-lwcmL"],
        ]
        total_opts = [[], ["--total=auto"], ["--total=always"], ["--total=only"], ["--total=never"]]
        critical_lens = [0, 1, 2, 3, 7, 8, 9, 15, 16, 31, 32, 33, 63, 64, 71, 72, 73, 127, 128, 143, 144, 145, 271, 272, 273, 512, 1024, 8639, 8640, 8641, 16319, 16320, 16321]

        fuzz_count = 2500
        for idx in range(fuzz_count):
            is_utf8 = (idx % 3 == 0)
            env = ENV_UTF8 if is_utf8 else (ENV_C_POSIX if idx % 17 == 0 else ENV_C)
            flags = rng.choice(all_flag_sets)
            topt = rng.choice(total_opts) if idx % 4 == 0 else []

            if idx % 3 == 0:
                n = rng.choice(critical_lens)
            elif idx % 25 == 0:
                n = rng.randint(16320, 20000)
            else:
                n = rng.randint(0, 600)

            if is_utf8:
                data_a = make_rand_utf8_bytes(rng, max(0, n // 2 if n > 60 else n), allow_invalid=(idx % 2 == 0))
            else:
                data_a = make_rand_c_bytes(rng, n)

            dispatch = idx % 5
            if dispatch == 0:
                assert_same(f"fuzz#{idx} pipe {'UTF8' if is_utf8 else 'C'} len={len(data_a)}", [*topt, *flags], stdin_bytes=data_a, env=env)
            elif dispatch == 1:
                fuzz_file_a.write_bytes(data_a)
                assert_same(f"fuzz#{idx} 1file {'UTF8' if is_utf8 else 'C'} len={len(data_a)}", [*topt, *flags, str(fuzz_file_a)], env=env)
            elif dispatch == 2:
                n2 = rng.choice(critical_lens[:15]) if rng.randrange(2) == 0 else rng.randint(0, 300)
                data_b = make_rand_utf8_bytes(rng, n2, allow_invalid=True) if is_utf8 else make_rand_c_bytes(rng, n2)
                fuzz_file_a.write_bytes(data_a)
                fuzz_file_b.write_bytes(data_b)
                assert_same(f"fuzz#{idx} 2files {'UTF8' if is_utf8 else 'C'}", [*topt, *flags, str(fuzz_file_a), str(fuzz_file_b)], env=env)
            elif dispatch == 3:
                n2 = rng.randint(0, 200)
                data_b = make_rand_utf8_bytes(rng, n2, allow_invalid=True) if is_utf8 else make_rand_c_bytes(rng, n2)
                fuzz_file_a.write_bytes(data_a)
                assert_same(f"fuzz#{idx} file+stdin {'UTF8' if is_utf8 else 'C'}", [*topt, *flags, str(fuzz_file_a), "-"], stdin_bytes=data_b, env=env)
            else:
                n2 = rng.randint(0, 200)
                data_b = make_rand_utf8_bytes(rng, n2, allow_invalid=False) if is_utf8 else make_rand_c_bytes(rng, n2)
                fuzz_file_a.write_bytes(data_a)
                fuzz_file_b.write_bytes(data_b)
                f0_in = f"{fuzz_file_a}\0{fuzz_file_b}\0".encode()
                assert_same(f"fuzz#{idx} files0-pipe {'UTF8' if is_utf8 else 'C'}", [*topt, *flags, "--files0-from=-"], stdin_bytes=f0_in, env=env)

            if (idx + 1) % 500 == 0:
                print(f"  [ok] {idx + 1}/{fuzz_count} fuzz cases passed...")

        os.chmod(f_unreadable, 0o644)

    print(f"ALL {det_count} DETERMINISTIC + {fuzz_count} FUZZ TESTS ({det_count + fuzz_count} TOTAL) PASSED 100% BYTE-FOR-BYTE IDENTICAL TO GNU WC!")


if __name__ == "__main__":
    main()
