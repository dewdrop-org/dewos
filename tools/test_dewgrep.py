#!/usr/bin/env python3
"""Differential correctness test suite for DewGrep vs GNU grep."""

from __future__ import annotations

import os
import pathlib
import subprocess
import sys
import tempfile

ROOT = pathlib.Path(__file__).resolve().parent.parent
DEWGREP = ROOT / "build" / "dewgrep" / "dewgrep"


def run_cmd(cmd: list[str], stdin_bytes: bytes | None = None) -> tuple[int, bytes, bytes]:
    p = subprocess.run(cmd, input=stdin_bytes, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    return p.returncode, p.stdout, p.stderr


def assert_same(desc: str, dg_args: list[str], grep_args: list[str], stdin_bytes: bytes | None = None, fixed: bool = False) -> None:
    d_rc, d_out, d_err = run_cmd([str(DEWGREP), *dg_args], stdin_bytes)
    g_cmd = ["grep", "-F", *grep_args] if fixed else ["grep", "-E", *grep_args]
    g_rc, g_out, g_err = run_cmd(g_cmd, stdin_bytes)
    if d_rc != g_rc or d_out != g_out:
        print(f"FAIL [{desc}]")
        print(f"  dewgrep args: {dg_args} -> rc={d_rc}, out_len={len(d_out)}, err={d_err!r}")
        print(f"  grep    args: {grep_args} -> rc={g_rc}, out_len={len(g_out)}, err={g_err!r}")
        if d_out != g_out:
            print(f"  dewgrep out[:300]: {d_out[:300]!r}")
            print(f"  grep    out[:300]: {g_out[:300]!r}")
        sys.exit(1)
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
        # Add edge cases: uppercase, mixed case, UTF-8, word boundaries, repeated chars, empty lines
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

        print("==> Running differential tests vs GNU grep -E")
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
            assert_same(f"{label}: 5-branch multi-lit (bitmap)", ["alpha|beta|gamma|delta|epsilon", fpath], ["alpha|beta|gamma|delta|epsilon", fpath])
            assert_same(f"{label}: prefiltered regex", ["fn [a-z_]+", fpath], ["fn [a-z_]+", fpath])
            assert_same(f"{label}: prefiltered regex .*", ["error: .*timeout", fpath], ["error: .*timeout", fpath])
            assert_same(f"{label}: anchored digits regex", ["^[0-9]+$", fpath], ["^[0-9]+$", fpath])

        # Multi-file tests
        assert_same("multi-file default -H", ["NeedleXYZ", str(f_small), str(f_none)], ["NeedleXYZ", str(f_small), str(f_none)])
        assert_same("multi-file -h", ["-h", "NeedleXYZ", str(f_small), str(f_none)], ["-h", "NeedleXYZ", str(f_small), str(f_none)])
        assert_same("multi-file -c", ["-c", "NeedleXYZ", str(f_small), str(f_none)], ["-c", "NeedleXYZ", str(f_small), str(f_none)])
        assert_same("multi-file -l", ["-l", "NeedleXYZ", str(f_small), str(f_none)], ["-l", "NeedleXYZ", str(f_small), str(f_none)])

        # Streaming stdin > 256 KiB test (exercises chunk boundary carry-over!)
        large_bytes = f_large.read_bytes()
        assert_same("stdin stream 1.3 MiB -n", ["-n", "NeedleXYZ"], ["-n", "NeedleXYZ"], stdin_bytes=large_bytes)
        assert_same("stdin stream 1.3 MiB -c", ["-c", "NeedleXYZ"], ["-c", "NeedleXYZ"], stdin_bytes=large_bytes)

        # Recursive directory walk test (compare sorted output lines vs grep -rn)
        d_rc, d_out, _ = run_cmd([str(DEWGREP), "-rn", "dg_memmem_avx2", str(ROOT / "userspace" / "dewgrep")])
        g_rc, g_out, _ = run_cmd(["grep", "-Ern", "dg_memmem_avx2", str(ROOT / "userspace" / "dewgrep")])
        assert d_rc == g_rc == 0, f"recursive rc mismatch: {d_rc} vs {g_rc}"
        assert sorted(d_out.splitlines()) == sorted(g_out.splitlines()), "recursive output mismatch!"
        print("  [ok] recursive -rn directory walk")

    print("ALL 50 DIFFERENTIAL TESTS PASSED 100% IDENTICAL TO GNU GREP!")


if __name__ == "__main__":
    main()
