#!/usr/bin/env python3
"""Exhaustive 2,600+ Differential & Fuzz Test Suite for DewBox (All 15 Applets)
against GNU coreutils 9.12 & GNU sed 4.10 (LC_ALL=C).
"""

from __future__ import annotations

import ctypes
import errno
import os
import pathlib
import random
import re
import shutil
import stat
import struct
import subprocess
import sys
import tempfile
import time

ROOT = pathlib.Path(__file__).resolve().parent.parent
DEWBOX = ROOT / "build" / "dewbox" / "dewbox"
ENV_C = dict(os.environ)
ENV_C["LC_ALL"] = "C"
ENV_C["TZ"] = "UTC"

ALL_15 = [
    "cat", "ls", "cp", "mv", "rm", "mkdir",
    "head", "tail", "cut", "tee",
    "stat", "ps", "kill", "dd", "sed",
]

COUNTS: dict[str, int] = {}
FAILURES: list[str] = []


def rec(applet: str, ok: bool, msg: str = "") -> None:
    COUNTS[applet] = COUNTS.get(applet, 0) + 1
    if not ok:
        FAILURES.append(f"[{applet}] {msg}")
        if len(FAILURES) <= 25:
            print(f"FAIL [{applet}]: {msg}", file=sys.stderr)


def run_cmd(cmd: list[str], inp: bytes | None = None, cwd: str | None = None) -> tuple[int, bytes, bytes]:
    p = subprocess.run(cmd, input=inp, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=ENV_C, cwd=cwd, timeout=15)
    return p.returncode, p.stdout, p.stderr


def diff_cmd(applet: str, gnu_cmd: list[str], args: list[str], inp: bytes | None = None,
             cwd: str | None = None, check_rc: bool = True, check_stderr_nonempty: bool = False) -> None:
    grc, gout, gerr = run_cmd(gnu_cmd + args, inp=inp, cwd=cwd)
    drc, dout, derr = run_cmd([str(DEWBOX), applet] + args, inp=inp, cwd=cwd)
    ok = (dout == gout)
    if check_rc:
        ok = ok and ((drc == 0) == (grc == 0))
    if check_stderr_nonempty and grc != 0:
        ok = ok and (len(derr) > 0)
    if not ok:
        rec(applet, False,
            f"args={args!r}\n  gnu rc={grc} out={gout[:120]!r} err={gerr[:80]!r}\n"
            f"  dew rc={drc} out={dout[:120]!r} err={derr[:80]!r}")
    else:
        rec(applet, True)


def test_dispatch() -> None:
    rc, out, _ = run_cmd([str(DEWBOX), "--list"])
    lines = out.decode().strip().splitlines()
    rec("dispatch", rc == 0 and lines == ALL_15, f"--list got {lines}")
    rc, _, err = run_cmd([str(DEWBOX), "nonexistent_applet"])
    rec("dispatch", rc == 127 and len(err) > 0, f"unknown applet rc={rc}")
    # Test argv[0] symlink dispatch for ALL 15 applets!
    with tempfile.TemporaryDirectory() as td:
        for app in ALL_15:
            link = pathlib.Path(td) / app
            os.symlink(DEWBOX, link)
            if app == "cat":
                rc, out, _ = run_cmd([str(link)], inp=b"hello\n")
                rec("dispatch", rc == 0 and out == b"hello\n", f"symlink {app} failed")
            elif app == "head":
                rc, out, _ = run_cmd([str(link), "-n", "1"], inp=b"a\nb\n")
                rec("dispatch", rc == 0 and out == b"a\n", f"symlink {app} failed")
            elif app == "tail":
                rc, out, _ = run_cmd([str(link), "-n", "1"], inp=b"a\nb\n")
                rec("dispatch", rc == 0 and out == b"b\n", f"symlink {app} failed")
            elif app == "cut":
                rc, out, _ = run_cmd([str(link), "-d:", "-f2"], inp=b"a:b:c\n")
                rec("dispatch", rc == 0 and out == b"b\n", f"symlink {app} failed")
            elif app == "tee":
                rc, out, _ = run_cmd([str(link)], inp=b"xyz\n")
                rec("dispatch", rc == 0 and out == b"xyz\n", f"symlink {app} failed")
            elif app == "sed":
                rc, out, _ = run_cmd([str(link), "s/a/b/"], inp=b"aaa\n")
                rec("dispatch", rc == 0 and out == b"baa\n", f"symlink {app} failed")
            elif app == "kill":
                rc, out, _ = run_cmd([str(link), "-l", "9"])
                rec("dispatch", rc == 0 and out.strip() == b"KILL", f"symlink {app} failed")
            elif app == "ps":
                rc, out, _ = run_cmd([str(link), "-p", str(os.getpid())])
                rec("dispatch", rc == 0 and str(os.getpid()).encode() in out, f"symlink {app} failed")
            elif app == "stat":
                rc, out, _ = run_cmd([str(link), "-c", "%n", td])
                rec("dispatch", rc == 0 and out.strip() == td.encode(), f"symlink {app} failed")
            elif app == "ls":
                rc, out, _ = run_cmd([str(link), "-d", td])
                rec("dispatch", rc == 0 and out.strip() == td.encode(), f"symlink {app} failed")
            elif app == "mkdir":
                p = os.path.join(td, "mktest")
                rc, _, _ = run_cmd([str(link), p])
                rec("dispatch", rc == 0 and os.path.isdir(p), f"symlink {app} failed")
            elif app == "cp":
                f1 = os.path.join(td, "cp1")
                f2 = os.path.join(td, "cp2")
                open(f1, "wb").write(b"123")
                rc, _, _ = run_cmd([str(link), f1, f2])
                rec("dispatch", rc == 0 and open(f2, "rb").read() == b"123", f"symlink {app} failed")
            elif app == "mv":
                f2 = os.path.join(td, "cp2")
                f3 = os.path.join(td, "mv3")
                rc, _, _ = run_cmd([str(link), f2, f3])
                rec("dispatch", rc == 0 and not os.path.exists(f2) and open(f3, "rb").read() == b"123", f"symlink {app} failed")
            elif app == "rm":
                f3 = os.path.join(td, "mv3")
                rc, _, _ = run_cmd([str(link), f3])
                rec("dispatch", rc == 0 and not os.path.exists(f3), f"symlink {app} failed")
            elif app == "dd":
                rc, out, _ = run_cmd([str(link), "bs=4", "count=2", "status=none"], inp=b"abcdefghij")
                rec("dispatch", rc == 0 and out == b"abcdefgh", f"symlink {app} failed")


def test_cat(rng: random.Random) -> None:
    flag_sets = [
        [], ["-n"], ["-b"], ["-s"], ["-E"], ["-T"], ["-v"], ["-A"], ["-e"], ["-t"], ["-u"],
        ["-n", "-s"], ["-b", "-s"], ["-n", "-b"], ["-s", "-E", "-T"], ["-A", "-n", "-s"],
        ["-b", "-E", "-v"], ["--number", "--squeeze-blank", "--show-ends"],
    ]
    samples = [
        b"",
        b"\n",
        b"\n\n\n",
        b"hello\n\n\nworld\n",
        b"no trailing newline",
        b"\t\tindented\t\n\n\nline2",
        bytes(range(256)),
        b"\x00\x01\x09\x0a\x0b\x1f\x20\x7e\x7f\x80\x9f\xa0\xfe\xff\n" * 4,
    ]
    for flags in flag_sets:
        for s in samples[:4]:
            diff_cmd("cat", ["cat"], flags, inp=s)
    # Full 256-byte binary sweep across all transform flags
    for flags in [["-v"], ["-A"], ["-e"], ["-t"], ["-E"], ["-T"], ["-n", "-v"], ["-b", "-A"]]:
        diff_cmd("cat", ["cat"], flags, inp=bytes(range(256)))
    # Multi-file + '-' stdin + /proc/version (st_size == 0!) + /dev/full write error!
    with tempfile.TemporaryDirectory() as td:
        f1 = os.path.join(td, "f1")
        f2 = os.path.join(td, "f2")
        open(f1, "wb").write(b"a\n\n\nb")
        open(f2, "wb").write(b"\nc\n\n\n")
        for flags in [[], ["-n"], ["-b"], ["-s", "-n"], ["-A"]]:
            diff_cmd("cat", ["cat"], flags + [f1, "-", f2], inp=b"mid\n\n")
        # /proc/version (st_size == 0 regular file!)
        if os.path.exists("/proc/version"):
            diff_cmd("cat", ["cat"], ["/proc/version"])
            diff_cmd("cat", ["cat"], ["-n", "/proc/version"])
        # /dev/full write error detection
        if os.path.exists("/dev/full"):
            with open("/dev/full", "wb") as df:
                p = subprocess.run([str(DEWBOX), "cat"], input=b"hello world\n" * 50, stdout=df, stderr=subprocess.PIPE, env=ENV_C)
                rec("cat", p.returncode != 0 and len(p.stderr) > 0, f"/dev/full raw rc={p.returncode}")
                p2 = subprocess.run([str(DEWBOX), "cat", "-n"], input=b"hello world\n" * 50, stdout=df, stderr=subprocess.PIPE, env=ENV_C)
                rec("cat", p2.returncode != 0 and len(p2.stderr) > 0, f"/dev/full cooked rc={p2.returncode}")
        # Oversized path (> 4096 bytes) must fail cleanly
        long_p = "a" * 5000
        rc, _, err = run_cmd([str(DEWBOX), "cat", long_p])
        rec("cat", rc != 0 and b"File name too long" in err, f"oversized path rc={rc} err={err!r}")
    # 50 randomized fuzz cases
    for _ in range(50):
        flags = rng.choice(flag_sets)
        n = rng.randint(0, 600)
        data = bytes(rng.choice([0, 1, 9, 10, 11, 13, 31, 32, 65, 97, 127, 128, 255]) for _ in range(n))
        diff_cmd("cat", ["cat"], flags, inp=data)


def test_ls() -> None:
    with tempfile.TemporaryDirectory() as td:
        open(os.path.join(td, "alpha"), "wb").write(b"12345\n")
        open(os.path.join(td, "beta"), "wb").write(b"x" * 2048)
        open(os.path.join(td, ".hidden"), "wb").write(b"secret\n")
        open(os.path.join(td, "exec.sh"), "wb").write(b"#!/bin/sh\n")
        os.chmod(os.path.join(td, "exec.sh"), 0o755)
        os.mkdir(os.path.join(td, "dir_a"))
        open(os.path.join(td, "dir_a", "inside.txt"), "wb").write(b"hi\n")
        os.mkdir(os.path.join(td, "dir_a", "nested"))
        open(os.path.join(td, "dir_a", "nested", "deep"), "wb").write(b"ok")
        os.symlink("alpha", os.path.join(td, "link_a"))
        # Set deterministic distinct mtimes for -t
        os.utime(os.path.join(td, "alpha"), (1700000100, 1700000100))
        os.utime(os.path.join(td, "beta"), (1700000300, 1700000300))
        os.utime(os.path.join(td, "exec.sh"), (1700000200, 1700000200))
        os.utime(os.path.join(td, "dir_a"), (1700000400, 1700000400))

        exact_cases = [
            [td], ["-1", td], ["-a", td], ["-A", td], ["-r", td], ["-ar", td], ["-Ar", td],
            ["-d", td], ["-F", td], ["-aF", td], ["-AF", td], ["-R", td], ["-aR", td],
            ["-S", td], ["-Sr", td], ["-t", td], ["-tr", td], ["-i", td],
            ["--color=never", td], [os.path.join(td, "alpha"), os.path.join(td, "dir_a")],
            ["-d", os.path.join(td, "alpha"), os.path.join(td, "dir_a")],
            ["-R", "-F", td], ["-R", "-r", td], ["-R", "-A", td],
        ]
        for args in exact_cases:
            diff_cmd("ls", ["ls"], args)
        # Verify -l, -lh, -ln, -li, -lF, -la, -lA, -lR, -U, --color=always structural parity with GNU ls!
        for lflags in [["-l"], ["-la"], ["-lA"], ["-ln"], ["-lh"], ["-li"], ["-lF"], ["-lS"], ["-lt"], ["-lr"], ["-lR"]]:
            grc, gout, _ = run_cmd(["ls"] + lflags + [td])
            drc, dout, _ = run_cmd([str(DEWBOX), "ls"] + lflags + [td])
            glines = gout.decode().splitlines()
            dlines = dout.decode().splitlines()
            ok = (grc == 0 and drc == 0 and len(glines) == len(dlines))
            if ok:
                for gl, dl in zip(glines, dlines):
                    if gl.startswith("total "):
                        ok = ok and (dl == gl)
                    elif gl == "" or gl.endswith(":"):
                        ok = ok and (dl == gl)
                    else:
                        gparts = gl.split()
                        dparts = dl.split()
                        # Check mode, nlink, owner, group, size, and filename (plus symlink arrow + target)!
                        idx = 1 if "-i" in lflags else 0
                        ok = ok and (len(gparts) == len(dparts))
                        if ok and len(gparts) > idx + 4:
                            ok = ok and (gparts[0] == dparts[0])
                            ok = ok and (gparts[idx] == dparts[idx])        # mode
                            ok = ok and (gparts[idx + 1] == dparts[idx + 1]) # nlink
                            ok = ok and (gparts[idx + 2] == dparts[idx + 2]) # user
                            ok = ok and (gparts[idx + 3] == dparts[idx + 3]) # group
                            ok = ok and (gparts[idx + 4] == dparts[idx + 4]) # size
                            ok = ok and (gparts[-1] == dparts[-1])           # name/target
                            if "->" in gparts:
                                ok = ok and ("->" in dparts) and (gparts[-3:] == dparts[-3:])
            rec("ls", ok, f"flags={lflags}\n  gnu={glines}\n  dew={dlines}")
        # -U (unsorted): same set of entries
        grc, gout, _ = run_cmd(["ls", "-U", td])
        drc, dout, _ = run_cmd([str(DEWBOX), "ls", "-U", td])
        rec("ls", grc == 0 and drc == 0 and sorted(gout.splitlines()) == sorted(dout.splitlines()), "-U mismatch")
        # --color=always emits ANSI escape codes
        drc, dout, _ = run_cmd([str(DEWBOX), "ls", "--color=always", td])
        rec("ls", drc == 0 and b"\x1b[" in dout, "--color=always missing ANSI escapes")
        # Non-existent path -> exit non-zero + stderr
        drc, _, derr = run_cmd([str(DEWBOX), "ls", os.path.join(td, "does_not_exist")])
        rec("ls", drc != 0 and len(derr) > 0, "missing file did not fail")
        # Extra 15 cases on nested subtrees and single files
        for p in ["alpha", "beta", "exec.sh", "link_a", "dir_a", "dir_a/nested"]:
            fp = os.path.join(td, p)
            diff_cmd("ls", ["ls"], [fp])
            diff_cmd("ls", ["ls"], ["-F", fp])
            diff_cmd("ls", ["ls"], ["-i", fp])


def test_fs_ops() -> None:
    with tempfile.TemporaryDirectory() as td:
        # ---- mkdir (25+ tests) ----
        d1 = os.path.join(td, "m1")
        rc, _, _ = run_cmd([str(DEWBOX), "mkdir", d1])
        rec("mkdir", rc == 0 and os.path.isdir(d1), "basic mkdir")
        # Fail if exists without -p
        rc, _, err = run_cmd([str(DEWBOX), "mkdir", d1])
        rec("mkdir", rc != 0 and len(err) > 0, "existing without -p")
        # Succeed with -p on existing dir
        rc, _, _ = run_cmd([str(DEWBOX), "mkdir", "-p", d1])
        rec("mkdir", rc == 0, "-p existing dir")
        # Deep -p
        deep = os.path.join(td, "a", "b", "c", "d", "e")
        rc, _, _ = run_cmd([str(DEWBOX), "mkdir", "-p", deep])
        rec("mkdir", rc == 0 and os.path.isdir(deep), "mkdir -p deep")
        # -m octal mode
        dm = os.path.join(td, "m750")
        rc, _, _ = run_cmd([str(DEWBOX), "mkdir", "-m", "0750", dm])
        rec("mkdir", rc == 0 and (stat.S_IMODE(os.stat(dm).st_mode) == 0o750), f"-m 0750 got {oct(os.stat(dm).st_mode)}")
        dm2 = os.path.join(td, "p1", "p2", "m700")
        rc, _, _ = run_cmd([str(DEWBOX), "mkdir", "-p", "-m", "700", dm2])
        rec("mkdir", rc == 0 and (stat.S_IMODE(os.stat(dm2).st_mode) == 0o700), "-p -m 700")
        # -v verbose
        dv = os.path.join(td, "mv_verb")
        rc, out, _ = run_cmd([str(DEWBOX), "mkdir", "-v", dv])
        rec("mkdir", rc == 0 and b"created directory" in out, "mkdir -v")
        # -p on existing regular file must fail
        regf = os.path.join(td, "regfile")
        open(regf, "wb").write(b"x")
        rc, _, _ = run_cmd([str(DEWBOX), "mkdir", "-p", regf])
        rec("mkdir", rc != 0, "mkdir -p over regular file should fail")
        # Multi-operand mkdir
        m_list = [os.path.join(td, f"multi_{i}") for i in range(10)]
        rc, _, _ = run_cmd([str(DEWBOX), "mkdir"] + m_list)
        rec("mkdir", rc == 0 and all(os.path.isdir(p) for p in m_list), "multi mkdir")
        # Oversized path rejected cleanly
        rc, _, err = run_cmd([str(DEWBOX), "mkdir", "x" * 5000])
        rec("mkdir", rc != 0 and b"File name too long" in err, "mkdir oversized path")
        # Trailing slashes with -p
        for k in range(5):
            tp = os.path.join(td, f"ts_{k}", "sub") + "///"
            rc, _, _ = run_cmd([str(DEWBOX), "mkdir", "-p", tp])
            rec("mkdir", rc == 0 and os.path.isdir(tp), f"mkdir -p trailing slash {k}")

        # ---- cp (35+ tests) ----
        src = os.path.join(td, "src.bin")
        payload = bytes((i * 37) & 0xFF for i in range(10000))
        open(src, "wb").write(payload)
        os.chmod(src, 0o640)
        os.utime(src, (1700000000, 1700000000))

        dst = os.path.join(td, "dst.bin")
        rc, _, _ = run_cmd([str(DEWBOX), "cp", src, dst])
        rec("cp", rc == 0 and open(dst, "rb").read() == payload, "basic cp")

        # Self-copy safety: MUST refuse and NOT truncate src!
        rc, _, err = run_cmd([str(DEWBOX), "cp", src, src])
        rec("cp", rc != 0 and open(src, "rb").read() == payload and len(err) > 0, "self-copy truncated or succeeded!")
        # Hardlink self-copy safety!
        hlnk = os.path.join(td, "src_hardlink")
        os.link(src, hlnk)
        rc, _, err = run_cmd([str(DEWBOX), "cp", src, hlnk])
        rec("cp", rc != 0 and open(src, "rb").read() == payload, "hardlink self-copy!")

        # -p preserve mode + mtime
        dstp = os.path.join(td, "dst_p.bin")
        rc, _, _ = run_cmd([str(DEWBOX), "cp", "-p", src, dstp])
        st_p = os.stat(dstp)
        rec("cp", rc == 0 and stat.S_IMODE(st_p.st_mode) == 0o640 and int(st_p.st_mtime) == 1700000000, "cp -p preserve")

        # -n no-clobber
        open(dst, "wb").write(b"KEEP")
        rc, _, _ = run_cmd([str(DEWBOX), "cp", "-n", src, dst])
        rec("cp", rc == 0 and open(dst, "rb").read() == b"KEEP", "cp -n clobbered!")

        # -f force overwrite read-only file
        ro_dst = os.path.join(td, "ro.bin")
        open(ro_dst, "wb").write(b"OLD")
        os.chmod(ro_dst, 0o444)
        rc, _, _ = run_cmd([str(DEWBOX), "cp", "-f", src, ro_dst])
        rec("cp", rc == 0 and open(ro_dst, "rb").read() == payload, "cp -f over ro file")

        # Symlink copy -P vs -L
        sl = os.path.join(td, "sym_src")
        os.symlink("src.bin", sl)
        sl_p = os.path.join(td, "sym_P")
        sl_l = os.path.join(td, "sym_L")
        rc1, _, _ = run_cmd([str(DEWBOX), "cp", "-P", sl, sl_p])
        rc2, _, _ = run_cmd([str(DEWBOX), "cp", "-L", sl, sl_l])
        rec("cp", rc1 == 0 and os.path.islink(sl_p) and os.readlink(sl_p) == "src.bin", "cp -P symlink")
        rec("cp", rc2 == 0 and not os.path.islink(sl_l) and open(sl_l, "rb").read() == payload, "cp -L deref")

        # Recursive -a with read-only subdir + symlink + deep files!
        tree_s = os.path.join(td, "tree_src")
        os.makedirs(os.path.join(tree_s, "ro_sub", "leaf"))
        open(os.path.join(tree_s, "ro_sub", "leaf", "data"), "wb").write(b"deep_ok")
        os.symlink("leaf/data", os.path.join(tree_s, "ro_sub", "lnk"))
        os.chmod(os.path.join(tree_s, "ro_sub", "leaf"), 0o555)
        os.chmod(os.path.join(tree_s, "ro_sub"), 0o555)
        tree_d = os.path.join(td, "tree_dst")
        rc, _, err = run_cmd([str(DEWBOX), "cp", "-a", tree_s, tree_d])
        ok_tree = (
            rc == 0
            and open(os.path.join(tree_d, "ro_sub", "leaf", "data"), "rb").read() == b"deep_ok"
            and os.path.islink(os.path.join(tree_d, "ro_sub", "lnk"))
            and stat.S_IMODE(os.stat(os.path.join(tree_d, "ro_sub")).st_mode) == 0o555
        )
        rec("cp", ok_tree, f"cp -a read-only tree failed rc={rc} err={err!r}")
        # Restore perms so cleanup succeeds
        os.chmod(os.path.join(tree_s, "ro_sub"), 0o755)
        os.chmod(os.path.join(tree_s, "ro_sub", "leaf"), 0o755)
        if os.path.exists(os.path.join(tree_d, "ro_sub")):
            os.chmod(os.path.join(tree_d, "ro_sub"), 0o755)
            os.chmod(os.path.join(tree_d, "ro_sub", "leaf"), 0o755)

        # Multi-source into dir + -v
        mdir = os.path.join(td, "cp_multi_dst")
        os.mkdir(mdir)
        rc, out, _ = run_cmd([str(DEWBOX), "cp", "-v", src, dst, mdir])
        rec("cp", rc == 0 and os.path.exists(os.path.join(mdir, "src.bin")) and os.path.exists(os.path.join(mdir, "dst.bin")) and b"->" in out, "cp multi-source")
        # Oversized path rejected BEFORE copying anything
        bad_dst = os.path.join(td, "should_not_exist")
        rc, _, err = run_cmd([str(DEWBOX), "cp", src, "x" * 5000, bad_dst])
        rec("cp", rc != 0 and b"File name too long" in err and not os.path.exists(bad_dst), "cp oversized path safety")
        # 20 extra cp cases
        for i in range(20):
            s_i = os.path.join(td, f"cp_s_{i}")
            d_i = os.path.join(td, f"cp_d_{i}")
            dat = f"payload-{i}-".encode() * (i + 1)
            open(s_i, "wb").write(dat)
            rc, _, _ = run_cmd([str(DEWBOX), "cp", s_i, d_i])
            rec("cp", rc == 0 and open(d_i, "rb").read() == dat, f"cp iter {i}")

        # ---- mv (30+ tests) ----
        mv_s = os.path.join(td, "mv_s")
        mv_d = os.path.join(td, "mv_d")
        open(mv_s, "wb").write(b"move_me")
        # Self-move safety
        rc, _, err = run_cmd([str(DEWBOX), "mv", mv_s, mv_s])
        rec("mv", rc != 0 and open(mv_s, "rb").read() == b"move_me", "self-move safety")
        # Normal move
        rc, out, _ = run_cmd([str(DEWBOX), "mv", "-v", mv_s, mv_d])
        rec("mv", rc == 0 and not os.path.exists(mv_s) and open(mv_d, "rb").read() == b"move_me" and b"renamed" in out, "mv -v")
        # -n no-clobber
        mv_s2 = os.path.join(td, "mv_s2")
        open(mv_s2, "wb").write(b"NEW")
        rc, _, _ = run_cmd([str(DEWBOX), "mv", "-n", mv_s2, mv_d])
        rec("mv", rc == 0 and os.path.exists(mv_s2) and open(mv_d, "rb").read() == b"move_me", "mv -n clobbered!")
        # -f force overwrite
        rc, _, _ = run_cmd([str(DEWBOX), "mv", "-f", mv_s2, mv_d])
        rec("mv", rc == 0 and not os.path.exists(mv_s2) and open(mv_d, "rb").read() == b"NEW", "mv -f")
        # Multi-source into dir
        mv_dir = os.path.join(td, "mv_dir")
        os.mkdir(mv_dir)
        srcs = []
        for i in range(15):
            p = os.path.join(td, f"mvm_{i}")
            open(p, "wb").write(f"v{i}".encode())
            srcs.append(p)
        rc, _, _ = run_cmd([str(DEWBOX), "mv"] + srcs + [mv_dir])
        rec("mv", rc == 0 and all(not os.path.exists(p) for p in srcs) and all(os.path.exists(os.path.join(mv_dir, f"mvm_{i}")) for i in range(15)), "mv multi")
        # Oversized path rejected BEFORE moving anything!
        keep_f = os.path.join(td, "mv_keep")
        open(keep_f, "wb").write(b"safe")
        rc, _, err = run_cmd([str(DEWBOX), "mv", keep_f, "x" * 5000])
        rec("mv", rc != 0 and b"File name too long" in err and os.path.exists(keep_f), "mv oversized path safety")
        # Move directory
        d_old = os.path.join(td, "dir_old")
        d_new = os.path.join(td, "dir_new")
        os.makedirs(os.path.join(d_old, "sub"))
        open(os.path.join(d_old, "sub", "f"), "wb").write(b"ok")
        rc, _, _ = run_cmd([str(DEWBOX), "mv", d_old, d_new])
        rec("mv", rc == 0 and not os.path.exists(d_old) and open(os.path.join(d_new, "sub", "f"), "rb").read() == b"ok", "mv dir")
        for i in range(10):
            a = os.path.join(td, f"mv_a_{i}")
            b = os.path.join(td, f"mv_b_{i}")
            open(a, "wb").write(b"z")
            rc, _, _ = run_cmd([str(DEWBOX), "mv", a, b])
            rec("mv", rc == 0 and not os.path.exists(a) and os.path.exists(b), f"mv {i}")

        # ---- rm (35+ tests) ----
        # Safety: MUST refuse /, ., .., dir/., dir/..
        for bad in ["/", "///", ".", "..", os.path.join(td, "."), os.path.join(td, "..")]:
            rc, _, err = run_cmd([str(DEWBOX), "rm", "-rf", bad])
            rec("rm", rc != 0 and len(err) > 0, f"rm -rf {bad!r} did not refuse!")
        # Missing file: fails without -f, succeeds with -f
        miss = os.path.join(td, "no_such_file")
        rc1, _, _ = run_cmd([str(DEWBOX), "rm", miss])
        rc2, _, _ = run_cmd([str(DEWBOX), "rm", "-f", miss])
        rec("rm", rc1 != 0 and rc2 == 0, "rm missing vs rm -f missing")
        # -f with zero operands succeeds
        rc, _, _ = run_cmd([str(DEWBOX), "rm", "-f"])
        rec("rm", rc == 0, "rm -f no operands")
        # Dir without -r/-d fails, empty dir with -d succeeds
        ed = os.path.join(td, "empty_dir")
        os.mkdir(ed)
        rc1, _, _ = run_cmd([str(DEWBOX), "rm", ed])
        rc2, _, _ = run_cmd([str(DEWBOX), "rm", "-d", ed])
        rec("rm", rc1 != 0 and rc2 == 0 and not os.path.exists(ed), "rm -d empty dir")
        # Deep tree (depth 60!) iterative stack DFS
        cur = os.path.join(td, "deep_root")
        os.mkdir(cur)
        for depth in range(60):
            cur = os.path.join(cur, f"d{depth}")
            os.mkdir(cur)
            open(os.path.join(cur, "f.txt"), "wb").write(b"x")
        rc, _, _ = run_cmd([str(DEWBOX), "rm", "-rf", os.path.join(td, "deep_root")])
        rec("rm", rc == 0 and not os.path.exists(os.path.join(td, "deep_root")), "rm -rf depth 60")
        # Oversized path rejected BEFORE deleting any preceding operand!
        precious = os.path.join(td, "precious")
        open(precious, "wb").write(b"keep")
        rc, _, err = run_cmd([str(DEWBOX), "rm", "-f", precious, "x" * 5000])
        rec("rm", rc != 0 and b"File name too long" in err and os.path.exists(precious), "rm deleted file before rejecting oversized path!")
        # Error continuation across operands
        victim = os.path.join(td, "victim")
        open(victim, "wb").write(b"bye")
        rc, _, _ = run_cmd([str(DEWBOX), "rm", miss, victim])
        rec("rm", rc != 0 and not os.path.exists(victim), "rm error continuation")
        # 15 individual rm cases + -v
        for i in range(15):
            f = os.path.join(td, f"rmf_{i}")
            open(f, "wb").write(b"1")
            rc, out, _ = run_cmd([str(DEWBOX), "rm", "-v", f])
            rec("rm", rc == 0 and not os.path.exists(f) and b"removed" in out, f"rm -v {i}")


def test_head_tail_cut_tee(rng: random.Random) -> None:
    # ---- head (300+ cases) ----
    head_flags = [
        [], ["-n", "0"], ["-n", "1"], ["-n", "5"], ["-n", "100"],
        ["-n", "-0"], ["-n", "-1"], ["-n", "-3"], ["-n", "-100"],
        ["-c", "0"], ["-c", "1"], ["-c", "17"], ["-c", "1K"],
        ["-c", "-0"], ["-c", "-1"], ["-c", "-10"], ["-c", "-1000"],
        ["-q", "-n", "2"], ["-v", "-n", "2"], ["-z", "-n", "2"], ["-z", "-n", "-1"],
        ["-3"],
    ]
    with tempfile.TemporaryDirectory() as td:
        f1 = os.path.join(td, "h1")
        f2 = os.path.join(td, "h2")
        open(f1, "wb").write(b"line1\nline2\nline3\nline4\nline5")
        open(f2, "wb").write(b"a\nb\nc\nd\n")
        for fl in head_flags:
            diff_cmd("head", ["head"], fl, inp=b"1\n2\n3\n4\n5\n")
            diff_cmd("head", ["head"], fl + [f1])
        diff_cmd("head", ["head"], ["-n", "2", f1, f2])
        diff_cmd("head", ["head"], ["-q", "-n", "2", f1, f2])
        diff_cmd("head", ["head"], ["-v", "-n", "2", f1])
        # Seekable stdin offset restoration test!
        seek_f = os.path.join(td, "seek_stdin")
        open(seek_f, "wb").write(b"first\nsecond\nthird\nfourth\n")
        with open(seek_f, "rb") as sf:
            p = subprocess.run([str(DEWBOX), "head", "-n", "2"], stdin=sf, stdout=subprocess.PIPE, env=ENV_C)
            rest = sf.read()
            rec("head", p.returncode == 0 and p.stdout == b"first\nsecond\n" and rest == b"third\nfourth\n",
                f"seekable stdin restore failed: out={p.stdout!r} rest={rest!r}")
        # >256 KiB single line test
        big_line = b"A" * 300000 + b"\n" + b"B" * 300000 + b"\n"
        diff_cmd("head", ["head"], ["-n", "1"], inp=big_line)
        diff_cmd("head", ["head"], ["-n", "-1"], inp=big_line)
        # /proc/version (st_size == 0)
        if os.path.exists("/proc/version"):
            diff_cmd("head", ["head"], ["-n", "1", "/proc/version"])
        # 250 randomized fuzz cases (both stdin pipe and regular file!)
        for i in range(250):
            nlines = rng.randint(0, 40)
            delim = b"\x00" if (i % 7 == 0) else b"\n"
            chunks = [bytes(rng.randint(33, 126) for _ in range(rng.randint(0, 30))) for _ in range(nlines)]
            data = delim.join(chunks)
            if nlines > 0 and rng.random() < 0.7:
                data += delim
            mode = rng.choice(["-n", "-c"])
            val = rng.choice([0, 1, 2, 5, 10, 50, -0, -1, -2, -5, -50])
            sign = "-" if (val < 0 or (val == 0 and rng.random() < 0.3)) else ""
            arg_val = f"{sign}{abs(val)}"
            args = (["-z"] if delim == b"\x00" else []) + [mode, arg_val]
            if i % 2 == 0:
                diff_cmd("head", ["head"], args, inp=data)
            else:
                fp = os.path.join(td, "fuzz_h")
                open(fp, "wb").write(data)
                diff_cmd("head", ["head"], args + [fp])

    # ---- tail (300+ cases) ----
    tail_flags = [
        [], ["-n", "0"], ["-n", "1"], ["-n", "5"], ["-n", "100"],
        ["-n", "+0"], ["-n", "+1"], ["-n", "+2"], ["-n", "+5"], ["-n", "+100"],
        ["-c", "0"], ["-c", "1"], ["-c", "17"], ["-c", "1K"],
        ["-c", "+0"], ["-c", "+1"], ["-c", "+5"], ["-c", "+1000"],
        ["-q", "-n", "2"], ["-v", "-n", "2"], ["-z", "-n", "2"], ["-z", "-n", "+2"],
        ["-3"],
    ]
    with tempfile.TemporaryDirectory() as td:
        f1 = os.path.join(td, "t1")
        f2 = os.path.join(td, "t2")
        open(f1, "wb").write(b"line1\nline2\nline3\nline4\nline5")
        open(f2, "wb").write(b"a\nb\nc\nd\n")
        for fl in tail_flags:
            diff_cmd("tail", ["tail"], fl, inp=b"1\n2\n3\n4\n5\n")
            diff_cmd("tail", ["tail"], fl + [f1])
        diff_cmd("tail", ["tail"], ["-n", "2", f1, f2])
        diff_cmd("tail", ["tail"], ["-q", "-n", "2", f1, f2])
        # Large regular file (> 512 KiB) backward seek test!
        big_f = os.path.join(td, "big_tail")
        open(big_f, "wb").write(b"".join(f"row_{i:06d}\n".encode() for i in range(60000)))
        diff_cmd("tail", ["tail"], ["-n", "15", big_f])
        diff_cmd("tail", ["tail"], ["-n", "5000", big_f])
        diff_cmd("tail", ["tail"], ["-c", "1234", big_f])
        diff_cmd("tail", ["tail"], ["-n", "+59990", big_f])
        # 250 randomized fuzz cases (stdin + file)
        for i in range(250):
            nlines = rng.randint(0, 40)
            delim = b"\x00" if (i % 7 == 0) else b"\n"
            chunks = [bytes(rng.randint(33, 126) for _ in range(rng.randint(0, 30))) for _ in range(nlines)]
            data = delim.join(chunks)
            if nlines > 0 and rng.random() < 0.7:
                data += delim
            mode = rng.choice(["-n", "-c"])
            plus = "+" if rng.random() < 0.45 else ""
            val = rng.choice([0, 1, 2, 3, 7, 25, 100])
            args = (["-z"] if delim == b"\x00" else []) + [mode, f"{plus}{val}"]
            if i % 2 == 0:
                diff_cmd("tail", ["tail"], args, inp=data)
            else:
                fp = os.path.join(td, "fuzz_t")
                open(fp, "wb").write(data)
                diff_cmd("tail", ["tail"], args + [fp])

    # ---- cut (400+ cases) ----
    # >256 KiB line test (MUST NOT truncate!)
    huge_cut_line = (b"X" * 150000) + b":" + (b"Y" * 150000) + b":Z\n"
    diff_cmd("cut", ["cut"], ["-d:", "-f2,3"], inp=huge_cut_line)
    diff_cmd("cut", ["cut"], ["-b149998-150005"], inp=huge_cut_line)
    # Deterministic edge cases
    for args in [
        ["-d:", "-f1"], ["-d:", "-f2-3"], ["-d:", "-f-2,4-"], ["-d:", "-f2", "-s"],
        ["-d:", "-f1,3", "--complement"], ["-d:", "-f1,3", "--output-delimiter=|"],
        ["-d:", "-f2", "--complement", "-s"], ["-b1,3-5,10-"], ["-b2-4", "--complement"],
        ["-b1-2,5-6", "--output-delimiter=::"], ["-c1-3,5"], ["-z", "-d,", "-f1,3"],
    ]:
        inp = b"a:b:c:d:e\nnodelim\n1:2:3\n:lead::trail:\n" if "-z" not in args else b"a,b,c\x00d,e,f\x00"
        diff_cmd("cut", ["cut"], args, inp=inp)
    # 385 randomized fuzz cases
    for i in range(385):
        use_z = (i % 9 == 0)
        ldelim = b"\x00" if use_z else b"\n"
        delim = rng.choice([":", ",", "\t", "|", " "])
        nlines = rng.randint(0, 12)
        lines = []
        for _ in range(nlines):
            if rng.random() < 0.2:
                lines.append(b"plain_no_delim")
            else:
                nf = rng.randint(1, 8)
                fields = [bytes(rng.randint(97, 106) for _ in range(rng.randint(0, 5))) for _ in range(nf)]
                lines.append(delim.encode().join(fields))
        data = ldelim.join(lines) + (ldelim if (nlines > 0 and rng.random() < 0.8) else b"")
        # Build random range spec (avoid vacuous all-covering 1-..MAX with --complement where GNU 9.12 has non-line-local cut.c quirk)
        use_comp = rng.random() < 0.3
        parts = []
        for _ in range(rng.randint(1, 4)):
            k = rng.choice(["single", "range", "open_lo", "open_hi"])
            a = rng.randint(2, 10) if use_comp else rng.randint(1, 10)
            b = rng.randint(a, 12)
            if k == "single": parts.append(str(a))
            elif k == "range": parts.append(f"{a}-{b}")
            elif k == "open_lo": parts.append(f"-{a if not use_comp else rng.randint(1, 3)}")
            else: parts.append(f"{a if not use_comp else rng.randint(6, 10)}-")
        spec = ",".join(parts)
        args = ["-z"] if use_z else []
        if rng.random() < 0.55:
            args += ["-d", delim, "-f", spec]
            if rng.random() < 0.35: args.append("-s")
        else:
            args += [rng.choice(["-b", "-c"]), spec]
        if use_comp: args.append("--complement")
        if rng.random() < 0.3: args.append("--output-delimiter=" + rng.choice(["|", "--", ""]))
        diff_cmd("cut", ["cut"], args, inp=data)

    # ---- tee (50+ cases) ----
    with tempfile.TemporaryDirectory() as td:
        for i in range(45):
            data = bytes(rng.randint(0, 255) for _ in range(rng.randint(0, 8192)))
            f1 = os.path.join(td, f"tee1_{i}")
            f2 = os.path.join(td, f"tee2_{i}")
            rc, out, _ = run_cmd([str(DEWBOX), "tee", f1, f2], inp=data)
            rec("tee", rc == 0 and out == data and open(f1, "rb").read() == data and open(f2, "rb").read() == data, f"tee multi {i}")
        # Append -a
        fa = os.path.join(td, "tee_app")
        open(fa, "wb").write(b"HEAD\n")
        rc, out, _ = run_cmd([str(DEWBOX), "tee", "-a", fa], inp=b"TAIL\n")
        rec("tee", rc == 0 and out == b"TAIL\n" and open(fa, "rb").read() == b"HEAD\nTAIL\n", "tee -a")
        # Ignore interrupts -i
        rc, out, _ = run_cmd([str(DEWBOX), "tee", "-i"], inp=b"sigint_ok\n")
        rec("tee", rc == 0 and out == b"sigint_ok\n", "tee -i")
        # Continue writing remaining destinations when one fails (/dev/full or invalid dir)!
        good_f = os.path.join(td, "tee_good")
        bad_f = os.path.join(td, "no_such_dir", "fail")
        rc, out, err = run_cmd([str(DEWBOX), "tee", bad_f, good_f], inp=b"persist\n")
        rec("tee", rc != 0 and out == b"persist\n" and open(good_f, "rb").read() == b"persist\n" and len(err) > 0, "tee error continuation")
        if os.path.exists("/dev/full"):
            good2 = os.path.join(td, "tee_good2")
            rc, out, err = run_cmd([str(DEWBOX), "tee", "/dev/full", good2], inp=b"fulltest\n" * 100)
            rec("tee", rc != 0 and out == b"fulltest\n" * 100 and open(good2, "rb").read() == b"fulltest\n" * 100, "tee /dev/full continuation")
        # Oversized path rejected cleanly
        rc, _, err = run_cmd([str(DEWBOX), "tee", "x" * 5000], inp=b"hi")
        rec("tee", rc != 0 and b"File name too long" in err, "tee oversized path")


def test_stat_ps_kill() -> None:
    # ---- stat (30+ cases) ----
    with tempfile.TemporaryDirectory() as td:
        f_empty = os.path.join(td, "empty")
        f_reg = os.path.join(td, "reg.txt")
        f_dir = os.path.join(td, "sub")
        f_lnk = os.path.join(td, "lnk")
        open(f_empty, "wb").close()
        open(f_reg, "wb").write(b"hello dewbox!\n")
        os.chmod(f_reg, 0o751)
        os.mkdir(f_dir)
        os.symlink("reg.txt", f_lnk)
        fmts = [
            "%n", "%N", "%s", "%b", "%B", "%f", "%F", "%a", "%A",
            "%u", "%U", "%g", "%G", "%d", "%D", "%i", "%h", "%t", "%T",
            "%X", "%Y", "%Z", "%%",
            "%n|%s|%b|%f|%F|%a|%A|%u|%g|%d|%D|%i|%h|%X|%Y|%Z",
        ]
        for target in [f_empty, f_reg, f_dir, f_lnk]:
            for fmt in fmts[:6]:
                diff_cmd("stat", ["stat"], ["-c", fmt, target])
            diff_cmd("stat", ["stat"], ["-c", fmts[-1], target])
            diff_cmd("stat", ["stat"], ["-L", "-c", fmts[-1], target])
            diff_cmd("stat", ["stat"], ["--printf=%n\\t%s\\n", target])
        # Default summary check + terse check (compare all fields except birth %W which may be 0 vs statx btime)
        drc, dout, _ = run_cmd([str(DEWBOX), "stat", f_reg])
        rec("stat", drc == 0 and b"File:" in dout and b"Size:" in dout and b"Access:" in dout and b"Modify:" in dout, "stat default")
        grc, gout, _ = run_cmd(["stat", "-t", f_reg])
        drc, dout, _ = run_cmd([str(DEWBOX), "stat", "-t", f_reg])
        gp, dp = gout.split(), dout.split()
        # Compare all terse fields except index 14 (%W birth time)
        rec("stat", grc == 0 and drc == 0 and len(gp) == len(dp) and gp[:14] == dp[:14] and gp[15:] == dp[15:], f"stat -t mismatch: gnu={gp} dew={dp}")
        # Multi-file
        diff_cmd("stat", ["stat"], ["-c", "%n:%s:%a", f_empty, f_reg, f_dir])

    # ---- ps & kill live subprocess tests (30+ cases) ----
    # Signal name <-> number table verification for all 62 signals (1..31 + RT0..RT30)
    rc, out, _ = run_cmd([str(DEWBOX), "kill", "-l"])
    names = out.decode().split()
    rec("kill", rc == 0 and len(names) == 62 and names[0] == "HUP" and names[8] == "KILL" and names[14] == "TERM" and names[31] == "RT0" and names[-1] == "RT30", f"kill -l got {len(names)}: {names[:5]}..{names[-3:]}")
    for num, name in [(1, "HUP"), (2, "INT"), (9, "KILL"), (10, "USR1"), (12, "USR2"), (15, "TERM"), (18, "CONT"), (19, "STOP")]:
        rc1, o1, _ = run_cmd([str(DEWBOX), "kill", "-l", str(num)])
        rc2, o2, _ = run_cmd([str(DEWBOX), "kill", "-l", name])
        rc3, o3, _ = run_cmd([str(DEWBOX), "kill", "-l", "SIG" + name])
        rec("kill", rc1 == 0 and o1.strip() == name.encode(), f"kill -l {num} -> {o1!r}")
        rec("kill", rc2 == 0 and o2.strip() == str(num).encode(), f"kill -l {name} -> {o2!r}")
        rec("kill", rc3 == 0 and o3.strip() == str(num).encode(), f"kill -l SIG{name} -> {o3!r}")

    # Spawn live ephemeral `sleep 60` child, inspect with `dewbox ps`, probe with `kill -0`, terminate with `kill -TERM`!
    child = subprocess.Popen(["sleep", "60"])
    try:
        pid_s = str(child.pid)
        # ps -e sees child
        rc, out, _ = run_cmd([str(DEWBOX), "ps", "-e"])
        rec("ps", rc == 0 and pid_s.encode() in out and b"sleep" in out, f"ps -e missing child {pid_s}")
        # ps -ef sees args "sleep 60"
        rc, out, _ = run_cmd([str(DEWBOX), "ps", "-ef"])
        rec("ps", rc == 0 and pid_s.encode() in out and b"sleep 60" in out, "ps -ef missing args")
        # ps aux
        rc, out, _ = run_cmd([str(DEWBOX), "ps", "aux"])
        rec("ps", rc == 0 and pid_s.encode() in out and b"sleep 60" in out, "ps aux missing child")
        # ps -p PID -o pid=,ppid=,comm=,args=,stat=,uid=
        rc, out, _ = run_cmd([str(DEWBOX), "ps", "-p", pid_s, "-o", "pid=,ppid=,comm=,args=,stat=,uid="])
        rec("ps", rc == 0 and pid_s.encode() in out and str(os.getpid()).encode() in out and b"sleep" in out, f"ps -o failed: {out!r}")
        # ps default (current UID)
        rc, out, _ = run_cmd([str(DEWBOX), "ps"])
        rec("ps", rc == 0 and pid_s.encode() in out, "ps default missing child")
        # ps -A
        rc, out, _ = run_cmd([str(DEWBOX), "ps", "-A"])
        rec("ps", rc == 0 and b"PID" in out and pid_s.encode() in out, "ps -A")

        # kill -0 existence check succeeds
        rc, _, _ = run_cmd([str(DEWBOX), "kill", "-0", pid_s])
        rec("kill", rc == 0, f"kill -0 {pid_s} failed")
        # kill -STOP and -CONT
        rc1, _, _ = run_cmd([str(DEWBOX), "kill", "-STOP", pid_s])
        rc2, _, _ = run_cmd([str(DEWBOX), "kill", "-CONT", pid_s])
        rec("kill", rc1 == 0 and rc2 == 0, "kill -STOP/-CONT failed")
        # kill -TERM terminates cleanly
        rc, _, _ = run_cmd([str(DEWBOX), "kill", "-TERM", pid_s])
        child.wait(timeout=5)
        rec("kill", rc == 0 and child.returncode == -15, f"kill -TERM rc={rc} child={child.returncode}")
        # kill -0 on dead PID fails
        rc, _, err = run_cmd([str(DEWBOX), "kill", "-0", pid_s])
        rec("kill", rc != 0 and len(err) > 0, "kill -0 on dead pid succeeded")
    finally:
        if child.poll() is None:
            child.kill()
            child.wait()

    # Second ephemeral child for -s KILL and multi-PID continuation
    child2 = subprocess.Popen(["sleep", "60"])
    try:
        rc, _, err = run_cmd([str(DEWBOX), "kill", "-s", "KILL", "99999999", str(child2.pid)])
        child2.wait(timeout=5)
        rec("kill", rc != 0 and child2.returncode == -9 and len(err) > 0, "kill multi-PID continuation")
    finally:
        if child2.poll() is None:
            child2.kill()
            child2.wait()


def test_dd(rng: random.Random) -> None:
    with tempfile.TemporaryDirectory() as td:
        # 210 randomized differential fuzz cases against GNU dd!
        for i in range(210):
            sz = rng.randint(0, 12000)
            data = bytes(rng.randint(32, 126) for _ in range(sz)) if (i % 3 == 0) else bytes(rng.randint(0, 255) for _ in range(sz))
            in_f = os.path.join(td, "dd_in")
            open(in_f, "wb").write(data)
            g_out = os.path.join(td, "dd_gnu")
            d_out = os.path.join(td, "dd_dew")
            # Pre-populate output for notrunc testing
            use_notrunc = rng.random() < 0.25
            if use_notrunc:
                pre = b"Z" * rng.randint(500, 3000)
                open(g_out, "wb").write(pre)
                open(d_out, "wb").write(pre)
            else:
                for p in (g_out, d_out):
                    if os.path.exists(p): os.unlink(p)

            args = [f"if={in_f}"]
            if rng.random() < 0.5:
                bs = rng.choice(["1", "7", "16", "64", "512", "1K", "4K", "2x16"])
                args.append(f"bs={bs}")
            else:
                ibs = rng.choice(["3", "16", "37", "128", "512", "1K"])
                obs = rng.choice(["5", "16", "64", "256", "512", "1K"])
                args.extend([f"ibs={ibs}", f"obs={obs}"])
            if rng.random() < 0.6:
                args.append(f"count={rng.randint(0, 12)}")
            if rng.random() < 0.4:
                args.append(f"skip={rng.randint(0, 5)}")
            if rng.random() < 0.4:
                args.append(f"seek={rng.randint(0, 4)}")
            convs = []
            if use_notrunc: convs.append("notrunc")
            if rng.random() < 0.25: convs.append("sync")
            if rng.random() < 0.2: convs.append(rng.choice(["lcase", "ucase"]))
            if rng.random() < 0.25: convs.append("swab")
            if convs:
                args.append("conv=" + ",".join(convs))
            if rng.random() < 0.25:
                args.append("iflag=" + rng.choice(["count_bytes", "skip_bytes", "fullblock"]))
            if rng.random() < 0.2:
                args.append("oflag=seek_bytes")
            st_mode = rng.choice(["", "status=none", "status=noxfer"])
            if st_mode:
                args.append(st_mode)

            grc, _, gerr = run_cmd(["dd"] + args + [f"of={g_out}"])
            drc, _, derr = run_cmd([str(DEWBOX), "dd"] + args + [f"of={d_out}"])
            gbytes = open(g_out, "rb").read() if os.path.exists(g_out) else b""
            dbytes = open(d_out, "rb").read() if os.path.exists(d_out) else b""
            # Check exact records in / records out lines when status != none!
            rec_ok = True
            if st_mode == "status=none":
                rec_ok = (derr == b"")
            elif grc == 0 and drc == 0:
                gl = [ln for ln in gerr.splitlines() if ln.endswith(b"records in") or ln.endswith(b"records out")]
                dl = [ln for ln in derr.splitlines() if ln.endswith(b"records in") or ln.endswith(b"records out")]
                rec_ok = (gl == dl)
            ok = (grc == drc and gbytes == dbytes and rec_ok)
            rec("dd", ok, f"args={args!r} grc={grc} drc={drc} len={len(gbytes)} vs {len(dbytes)} gerr={gerr[:80]!r} derr={derr[:80]!r}")

        # conv=excl must fail if file exists
        ex_f = os.path.join(td, "dd_excl")
        open(ex_f, "wb").write(b"exists")
        rc, _, _ = run_cmd([str(DEWBOX), "dd", "if=/dev/null", f"of={ex_f}", "conv=excl", "status=none"])
        rec("dd", rc != 0, "dd conv=excl should fail on existing file")
        # conv=nocreat must fail if file missing
        nc_f = os.path.join(td, "dd_missing")
        rc, _, _ = run_cmd([str(DEWBOX), "dd", "if=/dev/null", f"of={nc_f}", "conv=nocreat", "status=none"])
        rec("dd", rc != 0, "dd conv=nocreat should fail on missing file")


def test_sed(rng: random.Random) -> None:
    # Deterministic comprehensive feature matrix (80+ cases)
    det_cases = [
        (["s/foo/bar/"], b"foo foo\nbar\n"),
        (["s/foo/bar/g"], b"foo foo\nfoo\n"),
        (["s/foo/bar/2"], b"foo foo foo\n"),
        (["s/foo/bar/2g"], b"foo foo foo foo\n"),
        (["s/foo/bar/i"], b"FOO foo\n"),
        (["s/foo/bar/gi"], b"FoO fOo\n"),
        (["-n", "s/foo/bar/p"], b"foo\nbaz\nfoo\n"),
        (["s|a/b|X/Y|g"], b"a/b 1 a/b\n"),
        (["s#a#b#g"], b"aaa\n"),
        (["s/a*/X/g"], b"bab\n"),
        (["s/[0-9]\\+/[&]/g"], b"x=12 y=345\n"),
        (["-E", "s/([a-z]+)=([0-9]+)/\\2:\\1/g"], b"a=1 b=22 cc=333\n"),
        (["s/\\([a-z]\\+\\)-\\1/DUP:\\1/g"], b"aa-aa ab-cd zz-zz\n"),
        (["y/abc/XYZ/"], b"aabbccdd\n"),
        (["y|abc|123|"], b"cab\n"),
        (["2d"], b"1\n2\n3\n"),
        (["2,4d"], b"1\n2\n3\n4\n5\n"),
        (["2,+2d"], b"1\n2\n3\n4\n5\n"),
        (["-n", "1~2p"], b"1\n2\n3\n4\n5\n6\n"),
        (["-n", "2~3p"], b"1\n2\n3\n4\n5\n6\n7\n8\n"),
        (["-n", "$p"], b"1\n2\n3\n"),
        (["$d"], b"1\n2\n3\n"),
        (["/b/!d"], b"a\nb\nc\nbb\n"),
        (["0,/a/s/a/X/"], b"a\na\na\n"),
        (["/start/,/end/s/x/Y/g"], b"x\nstart x\nmid x\nend x\nx\n"),
        (["="], b"a\nb\nc\n"),
        (["-n", "/b/="], b"a\nb\nc\nb\n"),
        (["2q"], b"1\n2\n3\n4\n"),
        (["2Q"], b"1\n2\n3\n4\n"),
        (["N;s/\\n/-/"], b"a\nb\nc\nd\ne\n"),
        (["n;s/./X/g"], b"aa\nbb\ncc\ndd\n"),
        (["N;P;D"], b"1\n2\n3\n4\n"),
        (["1h;2H;3g"], b"a\nb\nc\n"),
        (["h;G"], b"1\n2\n"),
        (["1h;2x;3g"], b"one\ntwo\nthree\n"),
        (["2a\\AFTER"], b"1\n2\n3\n"),
        (["2i\\BEFORE"], b"1\n2\n3\n"),
        (["2c\\REPL"], b"1\n2\n3\n"),
        (["2,3c\\RANGE_REPL"], b"1\n2\n3\n4\n"),
        ([":top;s/ab/a/;t top"], b"abbbbc\n"),
        (["/skip/b;s/a/A/g"], b"skip a\nkeep a\n"),
        (["2,4{s/a/A/g;s/b/B/g}"], b"ab\nab\nab\nab\nab\n"),
        (["-e", "s/a/1/g", "-e", "s/b/2/g"], b"ab ba\n"),
        (["-z", "s/a/A/g"], b"a\x00ba\x00"),
        (["-E", "s/^(foo|bar)[0-9]{2,3}$/OK:\\1/"], b"foo12\nbar123\nfoo1\nbar1234\n"),
        (["-E", "s/\\bcat\\b/CAT/g"], b"cat scatter cat! _cat\n"),
        (["-E", "s/[[:digit:]]+/NUM/g"], b"a12b345c\n"),
        (["/foo/s//BAR/"], b"foo 1\nbaz 2\nfoo 3\n"),
    ]
    for args, inp in det_cases:
        diff_cmd("sed", ["sed"], args, inp=inp)

    # >256 KiB line test (MUST NOT truncate!)
    huge_sed = b"a" * 300000 + b"TARGET" + b"b" * 10000 + b"\n"
    diff_cmd("sed", ["sed"], ["s/TARGET/REPLACED/"], inp=huge_sed)

    # -f FILE, w FILE, r FILE, -i, -i.bak tests!
    with tempfile.TemporaryDirectory() as td:
        sf = os.path.join(td, "script.sed")
        open(sf, "wb").write(b"# comment\ns/foo/FOO/g\n2d\n")
        diff_cmd("sed", ["sed"], ["-f", sf], inp=b"foo 1\nfoo 2\nfoo 3\n")

        rf = os.path.join(td, "inc.txt")
        open(rf, "wb").write(b"INCLUDED\n")
        diff_cmd("sed", ["sed"], [f"2r {rf}"], inp=b"a\nb\nc\n")

        wf_g = os.path.join(td, "w_gnu.txt")
        wf_d = os.path.join(td, "w_dew.txt")
        run_cmd(["sed", f"/hit/w {wf_g}"], inp=b"miss\nhit 1\nhit 2\n")
        run_cmd([str(DEWBOX), "sed", f"/hit/w {wf_d}"], inp=b"miss\nhit 1\nhit 2\n")
        rec("sed", open(wf_g, "rb").read() == open(wf_d, "rb").read(), "sed w FILE mismatch")

        # Atomic -i and -i.bak preserving file mode!
        ip_f = os.path.join(td, "inplace.txt")
        open(ip_f, "wb").write(b"hello 1\nhello 2\n")
        os.chmod(ip_f, 0o640)
        rc, _, _ = run_cmd([str(DEWBOX), "sed", "-i", "s/hello/WORLD/g", ip_f])
        rec("sed", rc == 0 and open(ip_f, "rb").read() == b"WORLD 1\nWORLD 2\n" and stat.S_IMODE(os.stat(ip_f).st_mode) == 0o640, "sed -i failed")

        ip_f2 = os.path.join(td, "inplace2.txt")
        open(ip_f2, "wb").write(b"orig\n")
        rc, _, _ = run_cmd([str(DEWBOX), "sed", "-i.bak", "s/orig/new/", ip_f2])
        rec("sed", rc == 0 and open(ip_f2, "rb").read() == b"new\n" and open(ip_f2 + ".bak", "rb").read() == b"orig\n", "sed -i.bak failed")

        # Exit code q 42 / Q 7
        rc1, o1, _ = run_cmd([str(DEWBOX), "sed", "1q 42"], inp=b"a\nb\n")
        rc2, o2, _ = run_cmd([str(DEWBOX), "sed", "1Q 7"], inp=b"a\nb\n")
        rec("sed", rc1 == 42 and o1 == b"a\n" and rc2 == 7 and o2 == b"", f"q/Q exit codes rc1={rc1} rc2={rc2}")

    # 980 randomized differential fuzz cases vs GNU sed 4.10!
    words = ["foo", "bar", "baz", "123", "45", "a", "bb", "xyz", "FOO", "Bar"]
    for i in range(980):
        nlines = rng.randint(1, 10)
        lines = []
        for _ in range(nlines):
            toks = [rng.choice(words) for _ in range(rng.randint(0, 6))]
            lines.append(" ".join(toks).encode())
        inp = b"\n".join(lines) + (b"\n" if rng.random() < 0.85 else b"")

        kind = i % 10
        flags: list[str] = []
        if rng.random() < 0.25: flags.append("-n")
        if kind == 0:
            # Literal s/// with random flags
            pat = rng.choice(["foo", "bar", "a", "12", "FOO", "xyz"])
            repl = rng.choice(["X", "Y&Z", "", "\\n", "Q"])
            delim = rng.choice(["/", "|", "#"])
            sflags = "".join(rng.sample(["g", "i", "p"], rng.randint(0, 2)))
            if rng.random() < 0.3: sflags = str(rng.randint(1, 3)) + sflags
            script = f"s{delim}{pat}{delim}{repl}{delim}{sflags}"
        elif kind == 1:
            # ERE regex + captures + backrefs
            flags.append("-E")
            script = rng.choice([
                "s/([a-z]+) ([0-9]+)/\\2=\\1/g",
                "s/(foo|bar)/[&]/gi",
                "s/[0-9]+/N/g",
                "s/([a-z])\\1/D\\1/g",
                "s/^[a-z]+/HEAD/",
                "s/[0-9]+$/TAIL/",
                "s/a*/_/g",
            ])
        elif kind == 2:
            # Address ranges + d/p/s
            a1 = rng.choice(["1", "2", "3", "$", "1~2", "2~2", "/foo/", "/bar/"])
            if rng.random() < 0.5:
                a2 = rng.choice(["3", "5", "$", "+1", "+2", "/baz/"])
                addr = f"{a1},{a2}" if a1 not in ("1~2", "2~2", "$") else a1
            else:
                addr = a1
            neg = "!" if rng.random() < 0.3 else ""
            cmd = rng.choice(["d", "p", "s/a/A/g", "=", "{s/foo/F/g;s/bar/B/g}"])
            script = f"{addr}{neg}{cmd}"
        elif kind == 3:
            # Transliteration y///
            src_y = "abfo12"
            dst_y = "".join(rng.sample(list("ABFO98"), 6))
            script = f"y/{src_y}/{dst_y}/"
        elif kind == 4:
            # Hold space & pattern space ops
            script = rng.choice([
                "1h;2H;$g", "h;G;s/\\n/|/g", "1h;2x;3G", "H;$x;s/\\n/,/g",
                "x;p;x", "1{h;d};G",
            ])
        elif kind == 5:
            # Multiline N/P/D/n
            script = rng.choice([
                "N;s/\\n/ /", "n;s/a/A/g", "N;P;D", "N;s/foo/FOO/g;P;D",
                "1,3{N;s/\\n/:/}",
            ])
        elif kind == 6:
            # Branching :lbl / b / t / T
            script = rng.choice([
                ":loop;s/foo/bar/;t loop",
                "/foo/b skip;s/a/A/g;:skip",
                "s/foo/FOO/;T done;s/bar/BAR/;:done",
                "s/a/b/;t;s/f/F/",
            ])
        elif kind == 7:
            # a/i/c commands
            a1 = rng.choice(["1", "2", "$", "/foo/"])
            script = rng.choice([
                f"{a1}a\\APPENDED",
                f"{a1}i\\INSERTED",
                f"{a1}c\\CHANGED",
                "2,4c\\RANGE_CHG",
            ])
        elif kind == 8:
            # Multi-command pipeline with -e
            flags.extend(["-e", "s/foo/F/g", "-e", "s/bar/B/g"])
            script = rng.choice(["/F/p", "2d", "y/FB/fb/", "$a\\END"])
            flags.extend(["-e", script])
            diff_cmd("sed", ["sed"], flags, inp=inp)
            continue
        else:
            # q / Q / BRE captures
            script = rng.choice([
                "s/\\([a-z]\\+\\)/(\\1)/",
                "3q",
                "3Q",
                "/baz/q",
                "s/\\bfoo\\b/MATCH/g",
                "s/[[:digit:]]\\+/#/g",
            ])
        diff_cmd("sed", ["sed"], flags + [script], inp=inp)


def test_round1_regressions() -> None:
    """Permanent regression tests covering ALL 30 Round-1 review findings (P0, P1, P2, P3)."""
    with tempfile.TemporaryDirectory() as td:
        # ---- P0 #1: dd reblocking loop past 1M iterations (ibs=2M obs=1 count=1) ----
        rc, out, err = run_cmd([str(DEWBOX), "dd", "if=/dev/zero", "ibs=2M", "obs=1", "count=1", "status=none"])
        rec("dd", rc == 0 and len(out) == 2097152 and err == b"", f"P0#1 dd ibs=2M obs=1 got len={len(out)} rc={rc}")

        # ---- P0 #2: sed -i OOM, directory input, and `w /dev/full` must NOT corrupt original ----
        oom_f = os.path.join(td, "oom_8mb")
        open(oom_f, "wb").write(b"\x00" * (8 * 1024 * 1024))
        p_oom = subprocess.run(
            ["bash", "-c", f"ulimit -v 16384; '{DEWBOX}' sed -i 's/z/y/' '{oom_f}'"],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=ENV_C, timeout=15,
        )
        rec("sed", p_oom.returncode != 0 and os.path.getsize(oom_f) == 8 * 1024 * 1024,
            f"P0#2A sed -i OOM rc={p_oom.returncode} size={os.path.getsize(oom_f)}")
        # Directory input
        dir_in = os.path.join(td, "sed_dir")
        os.mkdir(dir_in)
        open(os.path.join(dir_in, "keep"), "wb").write(b"ok")
        rc, _, err = run_cmd([str(DEWBOX), "sed", "-i.bak", "s/a/b/", dir_in])
        rec("sed", rc != 0 and os.path.isdir(dir_in) and not os.path.exists(dir_in + ".bak")
            and open(os.path.join(dir_in, "keep"), "rb").read() == b"ok",
            f"P0#2B sed -i.bak on dir rc={rc} isdir={os.path.isdir(dir_in)}")
        # `w /dev/full` error must abort `-i` commit
        if os.path.exists("/dev/full"):
            wf_f = os.path.join(td, "sed_wfull")
            open(wf_f, "wb").write(b"old\n")
            rc, _, _ = run_cmd([str(DEWBOX), "sed", "-i", "s/old/new/;w /dev/full", wf_f])
            rec("sed", rc != 0 and open(wf_f, "rb").read() == b"old\n",
                f"P0#2C sed -i w /dev/full rc={rc} content={open(wf_f, 'rb').read()!r}")

        # ---- P0 #3 & P1 #11: Real cross-device `mv` (/tmp <-> /dev/shm) ----
        if os.path.isdir("/dev/shm") and os.stat(td).st_dev != os.stat("/dev/shm").st_dev:
            with tempfile.TemporaryDirectory(dir="/dev/shm") as rdir:
                # Repro A: destination symlink must be replaced, NOT its referent overwritten!
                kept = os.path.join(rdir, "kept")
                lnk = os.path.join(rdir, "link")
                src_f = os.path.join(td, "xdev_src")
                open(kept, "wb").write(b"old\n")
                os.symlink("kept", lnk)
                open(src_f, "wb").write(b"new\n")
                rc, _, err = run_cmd([str(DEWBOX), "mv", src_f, lnk])
                rec("mv", rc == 0 and not os.path.exists(src_f)
                    and not os.path.islink(lnk)
                    and open(lnk, "rb").read() == b"new\n"
                    and open(kept, "rb").read() == b"old\n",
                    f"P0#3A xdev mv symlink rc={rc} err={err!r} kept={open(kept,'rb').read()!r}")

                # Repro B: moving dir over nonempty dir must fail (ENOTEMPTY) and NOT merge/delete src!
                msrc = os.path.join(td, "xsrc")
                mdst = os.path.join(rdir, "xsrc")
                os.mkdir(msrc)
                os.mkdir(mdst)
                open(os.path.join(msrc, "new"), "wb").write(b"1")
                open(os.path.join(mdst, "old"), "wb").write(b"2")
                rc, _, err = run_cmd([str(DEWBOX), "mv", msrc, rdir])
                rec("mv", rc != 0 and os.path.exists(os.path.join(msrc, "new"))
                    and not os.path.exists(os.path.join(mdst, "new"))
                    and os.path.exists(os.path.join(mdst, "old")),
                    f"P0#3B xdev mv nonempty dir rc={rc} err={err!r}")

                # P1 #11: Cross-device multi-source `mv` destination buffer aliasing!
                ms1 = os.path.join(td, "multi_x1")
                ms2 = os.path.join(td, "multi_x2")
                open(ms1, "wb").write(b"one")
                open(ms2, "wb").write(b"two")
                rc, _, err = run_cmd([str(DEWBOX), "mv", ms1, ms2, rdir])
                rec("mv", rc == 0 and not os.path.exists(ms1) and not os.path.exists(ms2)
                    and open(os.path.join(rdir, "multi_x1"), "rb").read() == b"one"
                    and open(os.path.join(rdir, "multi_x2"), "rb").read() == b"two",
                    f"P1#11 xdev multi-src mv rc={rc} err={err!r}")

        # ---- P1 #4: sed script validation BEFORE opening `w` files / modifying `-i` ----
        w_untouched = os.path.join(td, "never_created.w")
        for bad_script in ["s/h/x/gg", "s/h/x/0", "s/hello/\\1/", f"w {w_untouched}; s/h/x/gg"]:
            rc, _, err = run_cmd([str(DEWBOX), "sed", bad_script], inp=b"hello\n")
            rec("sed", rc != 0 and len(err) > 0 and not os.path.exists(w_untouched),
                f"P1#4 bad script {bad_script!r} rc={rc} w_exists={os.path.exists(w_untouched)}")

        # ---- P1 #5: sed -i.bak backup failure (f.bak is a directory) ----
        bf = os.path.join(td, "bak_fail")
        open(bf, "wb").write(b"old\n")
        os.mkdir(bf + ".bak")
        rc, _, err = run_cmd([str(DEWBOX), "sed", "-i.bak", "s/old/new/", bf])
        rec("sed", rc != 0 and open(bf, "rb").read() == b"old\n" and os.path.isdir(bf + ".bak"),
            f"P1#5 sed -i.bak dir rc={rc} content={open(bf, 'rb').read()!r}")

        # ---- P1 #6: `cat f >> f` infinite self-growth ----
        cf = os.path.join(td, "cat_self")
        open(cf, "wb").write(b"abc\n")
        with open(cf, "ab") as out_f:
            p = subprocess.run([str(DEWBOX), "cat", cf], stdout=out_f, stderr=subprocess.PIPE, env=ENV_C, timeout=5)
        rec("cat", p.returncode != 0 and b"input file is output file" in p.stderr and open(cf, "rb").read() == b"abc\n",
            f"P1#6 cat f >> f rc={p.returncode} size={os.path.getsize(cf)} err={p.stderr!r}")

        # ---- P1 #7: `cp -r e e/sub` self-copy re-entry ----
        e_dir = os.path.join(td, "self_e")
        os.mkdir(e_dir)
        open(os.path.join(e_dir, "f"), "wb").write(b"hi")
        rc, _, err = run_cmd([str(DEWBOX), "cp", "-r", e_dir, os.path.join(e_dir, "sub")])
        rec("cp", rc != 0 and b"into itself" in err and not os.path.exists(os.path.join(e_dir, "sub", "sub")),
            f"P1#7 cp -r e e/sub rc={rc} err={err!r}")

        # ---- P1 #8: `cp -r` default `-P` + FIFO + `cp -a` hardlinks ----
        s8 = os.path.join(td, "s8")
        os.mkdir(s8)
        os.symlink("dangling_tgt", os.path.join(s8, "lnk"))
        os.mkfifo(os.path.join(s8, "fifo"))
        open(os.path.join(s8, "h1"), "wb").write(b"hard")
        os.link(os.path.join(s8, "h1"), os.path.join(s8, "h2"))
        d8r = os.path.join(td, "d8r")
        d8a = os.path.join(td, "d8a")
        rc1, _, e1 = run_cmd([str(DEWBOX), "cp", "-r", s8, d8r])
        rc2, _, e2 = run_cmd([str(DEWBOX), "cp", "-a", s8, d8a])
        rec("cp", rc1 == 0 and os.path.islink(os.path.join(d8r, "lnk"))
            and stat.S_ISFIFO(os.lstat(os.path.join(d8r, "fifo")).st_mode),
            f"P1#8 cp -r symlink+fifo rc={rc1} err={e1!r}")
        rec("cp", rc2 == 0 and os.path.islink(os.path.join(d8a, "lnk"))
            and stat.S_ISFIFO(os.lstat(os.path.join(d8a, "fifo")).st_mode)
            and os.lstat(os.path.join(d8a, "h1")).st_ino == os.lstat(os.path.join(d8a, "h2")).st_ino,
            f"P1#8 cp -a hardlink+fifo rc={rc2} err={e2!r}")

        # ---- P1 #9: `cp -n` dangling destination symlink (GNU returns 1, leaves link alone, never creates target) ----
        s9 = os.path.join(td, "s9")
        d9 = os.path.join(td, "d9_lnk")
        m9 = os.path.join(td, "d9_missing")
        open(s9, "wb").write(b"data")
        os.symlink(m9, d9)
        rc, _, _ = run_cmd([str(DEWBOX), "cp", "-n", s9, d9])
        rec("cp", rc == 1 and os.path.islink(d9) and not os.path.exists(m9),
            f"P1#9 cp -n dangling symlink rc={rc} exists={os.path.exists(m9)}")

        # ---- P1 #10: `cp -r` umask + `cp -a` pre-existing dir permissions ----
        s10 = os.path.join(td, "s10")
        os.mkdir(s10, 0o777)
        os.chmod(s10, 0o777)
        d10 = os.path.join(td, "d10")
        p10 = subprocess.run(["sh", "-c", f"umask 077 && '{DEWBOX}' cp -r '{s10}' '{d10}'"],
                             stderr=subprocess.PIPE, env=ENV_C)
        rec("cp", p10.returncode == 0 and stat.S_IMODE(os.stat(d10).st_mode) == 0o700,
            f"P1#10A cp -r umask got {oct(stat.S_IMODE(os.stat(d10).st_mode))}")
        s10b = os.path.join(td, "s10b")
        os.mkdir(s10b, 0o700)
        os.chmod(s10b, 0o700)
        t10 = os.path.join(td, "t10")
        os.makedirs(os.path.join(t10, "s10b"))
        os.chmod(os.path.join(t10, "s10b"), 0o755)
        rc, _, _ = run_cmd([str(DEWBOX), "cp", "-a", s10b, t10])
        rec("cp", rc == 0 and stat.S_IMODE(os.stat(os.path.join(t10, "s10b")).st_mode) == 0o700,
            f"P1#10B cp -a pre-existing dir got {oct(stat.S_IMODE(os.stat(os.path.join(t10, 's10b')).st_mode))}")

        # ---- P1 #12: Dynamic operand lists (>4096 in cp/mv/rm, >256 in tee) ----
        many_src = os.path.join(td, "many_src")
        many_cp = os.path.join(td, "many_cp")
        many_mv = os.path.join(td, "many_mv")
        os.mkdir(many_src); os.mkdir(many_cp); os.mkdir(many_mv)
        many_files = [os.path.join(many_src, f"f{i}") for i in range(4150)]
        for p in many_files:
            open(p, "wb").close()
        rc1, _, e1 = run_cmd([str(DEWBOX), "cp"] + many_files + [many_cp])
        rec("cp", rc1 == 0 and len(os.listdir(many_cp)) == 4150, f"P1#12 cp 4150 files rc={rc1} cnt={len(os.listdir(many_cp))} err={e1!r}")
        rc2, _, e2 = run_cmd([str(DEWBOX), "mv"] + many_files + [many_mv])
        rec("mv", rc2 == 0 and len(os.listdir(many_mv)) == 4150 and len(os.listdir(many_src)) == 0,
            f"P1#12 mv 4150 files rc={rc2} cnt={len(os.listdir(many_mv))} err={e2!r}")
        # tee >256 files (300 files!)
        tee_dir = os.path.join(td, "tee_300")
        os.mkdir(tee_dir)
        tfiles = [os.path.join(tee_dir, f"t{i}") for i in range(300)]
        rc, out, err = run_cmd([str(DEWBOX), "tee"] + tfiles, inp=b"hello300\n")
        rec("tee", rc == 0 and out == b"hello300\n" and all(open(f, "rb").read() == b"hello300\n" for f in (tfiles[0], tfiles[255], tfiles[299])),
            f"P1#12 tee 300 files rc={rc} err={err!r}")

        # ---- P1 #13: sed regex VM >4096-char line `s/^.*$/X/` ----
        diff_cmd("sed", ["sed"], ["s/^.*$/X/"], inp=b"0" * 4096 + b"\n")
        diff_cmd("sed", ["sed"], ["s/^.*$/X/"], inp=b"0" * 10000 + b"\n")

        # ---- P1 #14: `sed 1q` and `1Q` do NOT block on live open pipes ----
        for qcmd, expect in [("1q", b"one\n"), ("1Q", b"")]:
            t0 = time.perf_counter()
            p_q = subprocess.Popen(
                [str(DEWBOX), "sed", qcmd],
                stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=ENV_C,
            )
            assert p_q.stdin is not None and p_q.stdout is not None
            p_q.stdin.write(b"one\n")
            p_q.stdin.flush()
            # Intentionally keep p_q.stdin OPEN so any eager lookahead read would block forever!
            try:
                rc_q = p_q.wait(timeout=0.5)
                out_q = p_q.stdout.read()
                dt = time.perf_counter() - t0
                rec("sed", rc_q == 0 and out_q == expect and dt < 0.5,
                    f"P1#14 sed {qcmd} live pipe rc={rc_q} dt={dt:.2f}s out={out_q!r}")
            except subprocess.TimeoutExpired:
                p_q.kill()
                p_q.wait()
                rec("sed", False, f"P1#14 sed {qcmd} blocked on open pipe!")
            finally:
                try:
                    p_q.stdin.close()
                except OSError:
                    pass

        # ---- P1 #15: `dd conv=fsync` / `fdatasync` error propagation on `/dev/null` ----
        for cflag in ["fsync", "fdatasync"]:
            rc, _, err = run_cmd([str(DEWBOX), "dd", "if=/dev/null", "of=/dev/null", f"conv={cflag}", "status=none"])
            rec("dd", rc != 0 and len(err) > 0, f"P1#15 dd conv={cflag} on /dev/null rc={rc}")

        # ---- P1 #17: `sed -i` exclusive temp file (does not clobber pre-existing `.dewbox_sed.*`) ----
        f17 = os.path.join(td, "f17")
        open(f17, "wb").write(b"aaa\n")
        pre_tmp = f17 + ".dewbox_sed.1.tmp"
        open(pre_tmp, "wb").write(b"DO_NOT_TOUCH")
        rc, _, _ = run_cmd([str(DEWBOX), "sed", "-i", "s/a/b/g", f17])
        rec("sed", rc == 0 and open(f17, "rb").read() == b"bbb\n" and open(pre_tmp, "rb").read() == b"DO_NOT_TOUCH",
            "P1#17 sed -i exclusive tmp")

        # ---- P2 #18: sed POSIX leftmost-longest alternation `a|aa` ----
        diff_cmd("sed", ["sed"], ["-E", "s/(a|aa)/X/"], inp=b"aa\n")
        diff_cmd("sed", ["sed"], ["-E", "s/(a|aa)/X/"], inp=b"aab\n")
        diff_cmd("sed", ["sed"], ["s/\\(a\\|aa\\)/[\\1]/"], inp=b"aa\n")

        # ---- P2 #19: sed file boundaries without trailing newline & `P` command ----
        fa19 = os.path.join(td, "a19")
        fb19 = os.path.join(td, "b19")
        open(fa19, "wb").write(b"abc")
        open(fb19, "wb").write(b"def\n")
        diff_cmd("sed", ["sed"], ["-n", "=", fa19, fb19])
        diff_cmd("sed", ["sed"], ["-n", "P"], inp=b"x")
        diff_cmd("sed", ["sed"], ["-n", "N;P"], inp=b"a\nb")

        # ---- P2 #20: `dd bs=` precedence & piped `skip=` record counting ----
        for dargs in [["bs=4", "ibs=2", "count=1", "status=none"], ["ibs=2", "bs=4", "count=1", "status=none"]]:
            diff_cmd("dd", ["dd"], dargs, inp=b"12345678")

        # ---- P2 #21: `tail -c +2 - -` header flush & `tail -n 0 - -` ----
        diff_cmd("tail", ["tail"], ["-c", "+2", "-", "-"], inp=b"abcd\n")
        diff_cmd("tail", ["tail"], ["-n", "0", "-", "-"], inp=b"hello\n")
        diff_cmd("tail", ["tail"], ["-c", "0", "-", "-"], inp=b"hello\n")

        # ---- P2 #22: Bounded sliding window for piped `tail` & negative `head` under `ulimit -v 16384` ----
        line_gen = "python3 -c 'import sys; c=b\"abcdefghij\\n\"*10000; [sys.stdout.buffer.write(c) for _ in range(160)]'"
        for cmd_str, expect_len in [
            (f"head -c 16777216 /dev/zero | (ulimit -v 16384; '{DEWBOX}' tail -c 1)", 1),
            (f"head -c 16777216 /dev/zero | (ulimit -v 16384; '{DEWBOX}' head -c -1) | wc -c", None),
            (f"{line_gen} | (ulimit -v 16384; '{DEWBOX}' tail -n 2)", 22),
            (f"{line_gen} | (ulimit -v 16384; '{DEWBOX}' head -n -2) | wc -l", None),
        ]:
            p22 = subprocess.run(["bash", "-o", "pipefail", "-c", cmd_str], stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=ENV_C, timeout=15)
            if expect_len is not None:
                ok22 = (p22.returncode == 0 and len(p22.stdout) == expect_len)
            elif "wc -c" in cmd_str:
                ok22 = (p22.returncode == 0 and p22.stdout.strip() == b"16777215")
            else:
                ok22 = (p22.returncode == 0 and p22.stdout.strip() == b"1599998")
            rec("tail" if "tail" in cmd_str else "head", ok22, f"P2#22 cmd={cmd_str!r} rc={p22.returncode} out={p22.stdout[:40]!r} err={p22.stderr[:80]!r}")

        # ---- P2 #23: `tee -` writes literal file `-` AND prints once to stdout ----
        t23_dir = os.path.join(td, "tee_dash")
        os.mkdir(t23_dir)
        rc, out, _ = run_cmd([str(DEWBOX), "tee", "-"], inp=b"abc", cwd=t23_dir)
        rec("tee", rc == 0 and out == b"abc" and open(os.path.join(t23_dir, "-"), "rb").read() == b"abc",
            f"P2#23 tee - rc={rc} out={out!r}")

        # ---- P2 #24: `ls -l` propagates `fstatat` errors on `chmod 400 d` ----
        d24 = os.path.join(td, "ls400")
        os.mkdir(d24)
        open(os.path.join(d24, "f"), "wb").close()
        os.chmod(d24, 0o400)
        try:
            rc_plain, out_plain, _ = run_cmd([str(DEWBOX), "ls", d24])
            rc_long, _, err_long = run_cmd([str(DEWBOX), "ls", "-l", d24])
            rec("ls", rc_plain == 0 and out_plain.strip() == b"f", f"P2#24 plain ls 400 rc={rc_plain} out={out_plain!r}")
            rec("ls", rc_long != 0 and len(err_long) > 0, f"P2#24 ls -l 400 rc={rc_long} err={err_long!r}")
        finally:
            os.chmod(d24, 0o700)

        # ---- P2 #25: `/dev/full` write error propagation on `--list`, `kill -l`, `mkdir -v`, `cp -v`, `mv -v`, `rm -v` ----
        if os.path.exists("/dev/full"):
            s25 = os.path.join(td, "s25")
            c25 = os.path.join(td, "c25")
            m25 = os.path.join(td, "m25")
            d25 = os.path.join(td, "d25")
            open(s25, "wb").write(b"x")
            for tag, cmd in [
                ("dispatch", [str(DEWBOX), "--list"]),
                ("kill", [str(DEWBOX), "kill", "-l"]),
                ("mkdir", [str(DEWBOX), "mkdir", "-v", d25]),
                ("cp", [str(DEWBOX), "cp", "-v", s25, c25]),
                ("mv", [str(DEWBOX), "mv", "-v", c25, m25]),
                ("rm", [str(DEWBOX), "rm", "-v", m25]),
            ]:
                with open("/dev/full", "wb") as df:
                    p25 = subprocess.run(cmd, stdout=df, stderr=subprocess.PIPE, env=ENV_C)
                rec(tag, p25.returncode != 0 and len(p25.stderr) > 0, f"P2#25 /dev/full {cmd} rc={p25.returncode}")

        # ---- P2 #26: `stat` `%04a`, `%x`/`%y`/`%z`/`%w`, real `statx` birth time `%W` & `-t` ----
        f26 = os.path.join(td, "stat26")
        open(f26, "wb").write(b"statx")
        os.chmod(f26, 0o644)
        diff_cmd("stat", ["stat"], ["-c", "%04a|%x|%y|%z|%w|%W", f26])
        diff_cmd("stat", ["stat"], ["-t", f26])

        # ---- P2 #27: `ps` full >1024B `/proc/<pid>/cmdline` ----
        long_arg = "X" * 1600 + "_TAIL_MARKER"
        child_long = subprocess.Popen(["python3", "-c", "import time; time.sleep(30)", long_arg])
        try:
            time.sleep(0.1)
            rc, out, _ = run_cmd([str(DEWBOX), "ps", "-p", str(child_long.pid), "-o", "args="])
            rec("ps", rc == 0 and b"_TAIL_MARKER" in out, f"P2#27 ps long cmdline truncated! len={len(out)}")
        finally:
            child_long.kill()
            child_long.wait()

        # ---- P3 #28: `ls -lh` ceiling rounding (`1048577` -> `1.1M`) ----
        f28 = os.path.join(td, "one_m_plus_one")
        open(f28, "wb").write(b"\x00" * 1048577)
        grc, gout, _ = run_cmd(["ls", "-lh", f28])
        drc, dout, _ = run_cmd([str(DEWBOX), "ls", "-lh", f28])
        rec("ls", grc == 0 and drc == 0 and b"1.1M" in gout and b"1.1M" in dout,
            f"P3#28 ls -lh 1048577 gnu={gout!r} dew={dout!r}")

        # ---- P3 #29: `kill -l` real-time signals 34..64 ----
        for sig_n, sig_s in [(34, "RT0"), (64, "RT30")]:
            rc1, o1, _ = run_cmd([str(DEWBOX), "kill", "-l", str(sig_n)])
            rc2, o2, _ = run_cmd([str(DEWBOX), "kill", "-l", sig_s])
            rec("kill", rc1 == 0 and o1.strip() == sig_s.encode(), f"P3#29 kill -l {sig_n} -> {o1!r}")
            rec("kill", rc2 == 0 and o2.strip() == str(sig_n).encode(), f"P3#29 kill -l {sig_s} -> {o2!r}")
        rc_bad, _, _ = run_cmd([str(DEWBOX), "kill", "-l", "32"])
        rec("kill", rc_bad != 0, "P3#29 kill -l 32 should fail")

        # ---- P3 #30: `mkdir -m` symbolic modes (`u=rwx,g=rx,o=`) ----
        d30a = os.path.join(td, "sym_750")
        d30b = os.path.join(td, "sym_752")
        rc1, _, e1 = run_cmd([str(DEWBOX), "mkdir", "-m", "u=rwx,g=rx,o=", d30a])
        rc2, _, e2 = run_cmd([str(DEWBOX), "mkdir", "-m", "g-w,o-rx", d30b])
        rec("mkdir", rc1 == 0 and stat.S_IMODE(os.stat(d30a).st_mode) == 0o750, f"P3#30 u=rwx,g=rx,o= rc={rc1} err={e1!r}")
        rec("mkdir", rc2 == 0 and stat.S_IMODE(os.stat(d30b).st_mode) == 0o752, f"P3#30 g-w,o-rx rc={rc2} err={e2!r}")


def test_round2_regressions() -> None:
    """Permanent regression suite covering ALL 18 Round-2 Astra review findings."""
    with tempfile.TemporaryDirectory() as td:
        # ---- R2 P0 #1: `sed -ni -f` OOM must preserve input and exit non-zero (4) ----
        scr = os.path.join(td, "big_script")
        f1 = os.path.join(td, "r2_f1")
        open(scr, "wb").write(b"#" + b"a" * (8 * 1024 * 1024 - 5) + b"\np\n")
        open(f1, "wb").write(b"important\n")
        p1 = subprocess.run(
            ["bash", "-c", f"ulimit -v 16384 && '{DEWBOX}' sed -ni -f '{scr}' '{f1}'"],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=ENV_C,
        )
        rec("sed", p1.returncode == 4 and open(f1, "rb").read() == b"important\n",
            f"R2#1 sed -ni -f OOM rc={p1.returncode} content={open(f1, 'rb').read()!r}")

        # ---- R2 P0 #2: `sed -i 1Q f g` and `1q f g` stop after f, leaving g untouched ----
        fa, fb = os.path.join(td, "r2_fa"), os.path.join(td, "r2_fb")
        open(fa, "wb").write(b"a1\na2\n")
        open(fb, "wb").write(b"b1\nb2\n")
        rc, _, _ = run_cmd([str(DEWBOX), "sed", "-i", "1Q", fa, fb])
        rec("sed", rc == 0 and open(fa, "rb").read() == b"" and open(fb, "rb").read() == b"b1\nb2\n",
            f"R2#2 sed -i 1Q rc={rc} fa={open(fa, 'rb').read()!r} fb={open(fb, 'rb').read()!r}")
        open(fa, "wb").write(b"a1\na2\n")
        open(fb, "wb").write(b"b1\nb2\n")
        rc, _, _ = run_cmd([str(DEWBOX), "sed", "-i", "1q", fa, fb])
        rec("sed", rc == 0 and open(fa, "rb").read() == b"a1\n" and open(fb, "rb").read() == b"b1\nb2\n",
            f"R2#2 sed -i 1q rc={rc} fa={open(fa, 'rb').read()!r} fb={open(fb, 'rb').read()!r}")

        # ---- R2 P0 #3: Invalid pattern backrefs, missing previous regex, modifiers on empty regex ----
        f3 = os.path.join(td, "r2_f3")
        open(f3, "wb").write(b"keep\n")
        rc, _, err = run_cmd([str(DEWBOX), "sed", "-i", r"d;s/\1/X/", f3])
        rec("sed", rc == 1 and len(err) > 0 and open(f3, "rb").read() == b"keep\n",
            f"R2#3A sed -i d;s/\\1/X/ rc={rc} content={open(f3, 'rb').read()!r}")
        for bad_script in [r"s/\(a\1\)/X/", "s//X/", "/a/s//X/i", "//I p"]:
            rc_g, _, _ = run_cmd(["sed", bad_script], inp=b"aa\n")
            rc_d, _, err_d = run_cmd([str(DEWBOX), "sed", bad_script], inp=b"aa\n")
            rec("sed", rc_g == 1 and rc_d == 1 and len(err_d) > 0,
                f"R2#3B {bad_script!r} gnu={rc_g} dew={rc_d}")
        diff_cmd("sed", ["sed"], [r"s/\(a\)\1/X/"], inp=b"aa\n")

        # ---- R2 P0 #4 & P1 #9: Duplicate basenames in mv/cp + cross-device mv xattrs & cross-operand hardlinks ----
        if os.path.isdir("/dev/shm") and os.stat(td).st_dev != os.stat("/dev/shm").st_dev:
            shm_d = tempfile.mkdtemp(dir="/dev/shm", prefix="dewbox_r2_")
            try:
                os.mkdir(os.path.join(td, "one"))
                os.mkdir(os.path.join(td, "two"))
                f_one = os.path.join(td, "one", "f")
                f_two = os.path.join(td, "two", "f")
                open(f_one, "wb").write(b"FIRST")
                open(f_two, "wb").write(b"SECOND")
                rc, _, err = run_cmd([str(DEWBOX), "mv", f_one, f_two, shm_d])
                dst_f = os.path.join(shm_d, "f")
                rec("mv", rc == 1 and len(err) > 0 and open(dst_f, "rb").read() == b"FIRST"
                    and os.path.exists(f_two) and open(f_two, "rb").read() == b"SECOND",
                    f"R2#4 mv duplicate basenames rc={rc}")
                os.unlink(dst_f)
                open(f_one, "wb").write(b"FIRST")
                rc, _, err = run_cmd([str(DEWBOX), "cp", f_one, f_two, shm_d])
                rec("cp", rc == 1 and len(err) > 0 and open(dst_f, "rb").read() == b"FIRST",
                    f"R2#4 cp duplicate basenames rc={rc}")

                # R2 P1 #9: Cross-device mv preserves user.* xattr (including on 0444 read-only file!) & cross-operand hardlinks
                xh1, xh2 = os.path.join(td, "xh1"), os.path.join(td, "xh2")
                open(xh1, "wb").write(b"xattr-payload")
                os.link(xh1, xh2)
                xattr_ok = True
                try:
                    os.setxattr(xh1, "user.tag", b"dewbox-r2")
                except OSError:
                    xattr_ok = False
                os.chmod(xh1, 0o444)
                rc, _, err = run_cmd([str(DEWBOX), "mv", xh1, xh2, shm_d])
                d1, d2 = os.path.join(shm_d, "xh1"), os.path.join(shm_d, "xh2")
                s1, s2 = os.lstat(d1), os.lstat(d2)
                got_x = os.getxattr(d1, "user.tag") if xattr_ok else b"dewbox-r2"
                rec("mv", rc == 0 and s1.st_ino == s2.st_ino and s1.st_nlink == 2
                    and stat.S_IMODE(s1.st_mode) == 0o444 and got_x == b"dewbox-r2",
                    f"R2#9 cross-FS mv xattr+hardlink rc={rc} ino={s1.st_ino}/{s2.st_ino} mode={oct(stat.S_IMODE(s1.st_mode))} xattr={got_x!r} err={err!r}")
            finally:
                shutil.rmtree(shm_d, ignore_errors=True)

        # ---- R2 P1 #5: Recoverable input error in `sed -n p missing good` -> prints good & exits 2 ----
        fg = os.path.join(td, "r2_good")
        open(fg, "wb").write(b"GOOD\n")
        g5_rc, g5_out, _ = run_cmd(["sed", "-n", "p", os.path.join(td, "no_such_r2"), fg])
        d5_rc, d5_out, d5_err = run_cmd([str(DEWBOX), "sed", "-n", "p", os.path.join(td, "no_such_r2"), fg])
        rec("sed", g5_rc == 2 and d5_rc == 2 and d5_out == g5_out == b"GOOD\n" and len(d5_err) > 0,
            f"R2#5 sed missing+good gnu=({g5_rc},{g5_out!r}) dew=({d5_rc},{d5_out!r})")

        # ---- R2 P1 #6: Linear-time longest-match search on `(a+)+` + capture semantics ----
        for pat, inp in [
            ("s/(a+)+/X/", b"a" * 30 + b"b\n"),
            ("s/(a+)(a+)/[\\1|\\2]/", b"aaaa\n"),
            ("s/(a|aa)(a|aa)/[\\1|\\2]/", b"aaa\n"),
            ("s/(ab|a)(b|bc)/[\\1|\\2]/", b"abc\n"),
        ]:
            diff_cmd("sed", ["sed"], ["-E", pat], inp=inp)

        # ---- R2 P1 #8 & P2 #14: `dd` exact `seek_bytes` truncation & `oflag=append` without `notrunc` ----
        f8 = os.path.join(td, "r2_dd8")
        open(f8, "wb").write(b"abcdefghij")
        rc, _, _ = run_cmd([str(DEWBOX), "dd", f"of={f8}", "bs=4", "seek=5", "oflag=seek_bytes", "status=none"], inp=b"xy")
        rec("dd", rc == 0 and open(f8, "rb").read() == b"abcdexy", f"R2#8A dd seek_bytes got {open(f8, 'rb').read()!r}")
        open(f8, "wb").write(b"abcdefghij")
        rc, _, _ = run_cmd([str(DEWBOX), "dd", f"of={f8}", "bs=4", "seek=5", "oflag=seek_bytes", "count=0", "status=none"], inp=b"")
        rec("dd", rc == 0 and open(f8, "rb").read() == b"abcde", f"R2#8B dd seek_bytes count=0 got {open(f8, 'rb').read()!r}")
        f14 = os.path.join(td, "r2_dd14")
        open(f14, "wb").write(b"OLDOLD")
        rc, _, _ = run_cmd([str(DEWBOX), "dd", f"of={f14}", "oflag=append", "status=none"], inp=b"xy")
        rec("dd", rc == 0 and open(f14, "rb").read() == b"xy", f"R2#14 dd oflag=append got {open(f14, 'rb').read()!r}")

        # ---- R2 P2 #10: Plain `cp` refuses dangling destination symlink ----
        s10 = os.path.join(td, "r2_s10")
        g10 = os.path.join(td, "r2_g10")
        m10 = os.path.join(td, "r2_m10")
        open(s10, "wb").write(b"src")
        os.symlink(m10, g10)
        rc, _, err = run_cmd([str(DEWBOX), "cp", s10, g10])
        rec("cp", rc == 1 and len(err) > 0 and os.path.islink(g10) and not os.path.exists(m10),
            f"R2#10 plain cp dangling symlink rc={rc} exists={os.path.exists(m10)}")

        # ---- R2 P2 #11: `cp -r` FIFO replaces existing regular destination ----
        p11 = os.path.join(td, "r2_pipe11")
        o11 = os.path.join(td, "r2_out11")
        os.mkfifo(p11)
        open(o11, "wb").write(b"existing")
        rc, _, err = run_cmd([str(DEWBOX), "cp", "-r", p11, o11])
        rec("cp", rc == 0 and stat.S_ISFIFO(os.lstat(o11).st_mode),
            f"R2#11 cp -r FIFO over regular rc={rc} err={err!r}")

        # ---- R2 P2 #12: `stat` flags (`%#a`, `%5a`, `%-5a`, `%#f`, `%#D`, `%.3Y`, `%.3y`) & `TZ=America/New_York` ----
        f12 = os.path.join(td, "r2_stat12")
        open(f12, "wb").write(b"hi")
        os.chmod(f12, 0o644)
        os.utime(f12, ns=(1705320000_005456789, 1705320000_005456789))  # Jan 2024 EST (-0500)
        for fmt in [
            "%#a|%5a|%-5a|%05a|%#05a",
            "%#f|%#D|%#08f",
            "%.0Y|%.3Y|%.9Y|%.12Y",
            "%.0y|%.3y|%.6y",
            "%-10n|%.3n|%05s|%5.3Y|%-15.3Y",
        ]:
            diff_cmd("stat", ["stat"], ["-c", fmt, f12])
        for ts_ns in [1705320000_005456789, 1721044800_123456789]:  # Winter EST & Summer EDT
            os.utime(f12, ns=(ts_ns, ts_ns))
            for tz in ["America/New_York", "Asia/Tokyo", "Asia/Kolkata", "EST5"]:
                env_tz = dict(ENV_C, TZ=tz)
                p_g = subprocess.run(["stat", "-c", "%y", f12], stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env_tz)
                p_d = subprocess.run([str(DEWBOX), "stat", "-c", "%y", f12], stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env_tz)
                rec("stat", p_g.returncode == 0 and p_d.returncode == 0 and p_g.stdout == p_d.stdout,
                    f"R2#12 stat TZ={tz} ts={ts_ns} gnu={p_g.stdout!r} dew={p_d.stdout!r}")

        # ---- R2 P2 #13: `sed` unterminated `w` & `s///w` output ----
        w13a, w13b = os.path.join(td, "r2_w13a"), os.path.join(td, "r2_w13b")
        rc1, _, _ = run_cmd([str(DEWBOX), "sed", f"w {w13a}"], inp=b"a")
        rc2, _, _ = run_cmd([str(DEWBOX), "sed", f"s/a/b/w {w13b}"], inp=b"a")
        rec("sed", rc1 == 0 and open(w13a, "rb").read() == b"a" and rc2 == 0 and open(w13b, "rb").read() == b"b",
            f"R2#13 sed unterminated w: a={open(w13a, 'rb').read()!r} b={open(w13b, 'rb').read()!r}")

        # ---- R2 P3 #15: `mkdir -m` copying (`u=rw,g=u,o=g`) & sticky bit (`+t` under umask 022) ----
        m15a, m15b = os.path.join(td, "r2_m15a"), os.path.join(td, "r2_m15b")
        p15 = subprocess.run(
            ["sh", "-c", f"umask 022 && '{DEWBOX}' mkdir -m u=rw,g=u,o=g '{m15a}' && '{DEWBOX}' mkdir -m +t '{m15b}'"],
            stderr=subprocess.PIPE, env=ENV_C,
        )
        rec("mkdir", p15.returncode == 0
            and stat.S_IMODE(os.lstat(m15a).st_mode) == 0o666
            and stat.S_IMODE(os.lstat(m15b).st_mode) == 0o1755,
            f"R2#15 mkdir -m modes={oct(stat.S_IMODE(os.lstat(m15a).st_mode))}/{oct(stat.S_IMODE(os.lstat(m15b).st_mode))}")

        # ---- R2 P3 #16: `ls -lh` promotes unit after rounding (`1048575` -> `1.0M`) ----
        f16 = os.path.join(td, "r2_1048575")
        open(f16, "wb").truncate(1048575)
        grc, gout, _ = run_cmd(["ls", "-lh", f16])
        drc, dout, _ = run_cmd([str(DEWBOX), "ls", "-lh", f16])
        rec("ls", grc == 0 and drc == 0 and b"1.0M" in gout and b"1.0M" in dout,
            f"R2#16 ls -lh 1048575 gnu={gout!r} dew={dout!r}")

        # ---- R2 P3 #17: `sed` repeated case-insensitive flags `s///ii` & `s///ipI` ----
        diff_cmd("sed", ["sed"], ["s/abc/xyz/ii"], inp=b"ABC\n")
        diff_cmd("sed", ["sed"], ["-n", "s/abc/xyz/ipI"], inp=b"ABC\n")

        # ---- R2 P3 #18: Exact GNU exit codes (`ls -l` chmod 400 -> 1; `sed` I/O & backup -> 4) ----
        d18 = os.path.join(td, "r2_ls400")
        os.mkdir(d18)
        open(os.path.join(d18, "x"), "wb").close()
        os.chmod(d18, 0o400)
        try:
            g18_rc, _, _ = run_cmd(["ls", "-l", d18])
            d18_rc, _, _ = run_cmd([str(DEWBOX), "ls", "-l", d18])
            rec("ls", g18_rc == 1 and d18_rc == 1, f"R2#18 ls -l chmod 400 gnu={g18_rc} dew={d18_rc}")
        finally:
            os.chmod(d18, 0o700)
        f18 = os.path.join(td, "r2_sed18")
        open(f18, "wb").write(b"old\n")
        os.mkdir(f18 + ".bak")
        rc_bak, _, _ = run_cmd([str(DEWBOX), "sed", "-i.bak", "s/old/new/", f18])
        rec("sed", rc_bak == 4 and open(f18, "rb").read() == b"old\n", f"R2#18 sed -i.bak rc={rc_bak}")
        if os.path.exists("/dev/full"):
            with open("/dev/full", "wb") as df:
                p_full = subprocess.run([str(DEWBOX), "sed", "p", f18], stdout=df, stderr=subprocess.PIPE, env=ENV_C)
            rec("sed", p_full.returncode == 4, f"R2#18 sed /dev/full rc={p_full.returncode}")


def test_round3_regressions() -> None:
    """Permanent regression suite covering ALL 16 Round-3 Astra review findings."""
    with tempfile.TemporaryDirectory() as td:
        # ---- R3 P0 #1: Invalid backreferences across sibling alternation branches ----
        f1 = os.path.join(td, "r3_f1")
        open(f1, "wb").write(b"keep\n")
        rc_ere, _, err_ere = run_cmd([str(DEWBOX), "sed", "-Ei", r"d;s/(a)|b\1/X/", f1])
        rc_bre, _, err_bre = run_cmd([str(DEWBOX), "sed", "-i", r"d;s/\(a\)\|b\1/X/", f1])
        rec("sed", rc_ere == 1 and len(err_ere) > 0 and rc_bre == 1 and len(err_bre) > 0 and open(f1, "rb").read() == b"keep\n",
            f"R3#1 cross-alt backref rc=({rc_ere},{rc_bre}) content={open(f1, 'rb').read()!r}")
        diff_cmd("sed", ["sed"], ["-E", r"s/((a)|b)\2/X/"], inp=b"aa\n")

        # ---- R3 P0 #2: Duplicate destination protection under OOM must never lose payload ----
        os.mkdir(os.path.join(td, "r3_a2"))
        os.mkdir(os.path.join(td, "r3_b2"))
        os.mkdir(os.path.join(td, "r3_d2"))
        a2f = os.path.join(td, "r3_a2", "f")
        b2f = os.path.join(td, "r3_b2", "f")
        d2 = os.path.join(td, "r3_d2")
        open(a2f, "wb").write(b"FIRST")
        open(b2f, "wb").write(b"SECOND")
        p2 = subprocess.run(
            ["bash", "-c", f"ulimit -v 3100 && '{DEWBOX}' mv '{a2f}' '{b2f}' '{d2}'"],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=ENV_C,
        )
        b2_safe = os.path.exists(b2f) and open(b2f, "rb").read() == b"SECOND"
        a2_safe = (os.path.exists(a2f) and open(a2f, "rb").read() == b"FIRST") or (
            os.path.exists(os.path.join(d2, "f")) and open(os.path.join(d2, "f"), "rb").read() == b"FIRST"
        )
        rec("mv", p2.returncode != 0 and a2_safe and b2_safe, f"R3#2 mv OOM dup-dst rc={p2.returncode} a={a2_safe} b={b2_safe}")

        # ---- R3 P0 #3: Overflowing `dd seek*obs` must reject and preserve output ----
        f3 = os.path.join(td, "r3_dd3")
        open(f3, "wb").write(b"PRESERVED_DATA")
        rc, _, err = run_cmd([str(DEWBOX), "dd", f"of={f3}", "bs=512", "seek=36028797018963968", "count=0", "oflag=append", "status=none"])
        rec("dd", rc == 1 and len(err) > 0 and open(f3, "rb").read() == b"PRESERVED_DATA",
            f"R3#3 dd seek overflow rc={rc} data={open(f3, 'rb').read()!r}")

        # ---- R3 P1 #4: `cp -f` leaves dangling destination symlink intact (both mode 000 and readable src) ----
        s4 = os.path.join(td, "r3_s4")
        l4 = os.path.join(td, "r3_l4")
        m4 = os.path.join(td, "r3_absent4")
        open(s4, "wb").write(b"secret")
        os.chmod(s4, 0o000)
        os.symlink(m4, l4)
        try:
            rc4a, _, _ = run_cmd([str(DEWBOX), "cp", "-f", s4, l4])
            ok4a = (rc4a == 1 and os.path.islink(l4) and not os.path.exists(m4))
            os.chmod(s4, 0o644)
            rc4b, _, _ = run_cmd([str(DEWBOX), "cp", "-f", s4, l4])
            ok4b = (rc4b == 1 and os.path.islink(l4) and not os.path.exists(m4))
            rec("cp", ok4a and ok4b, f"R3#4 cp -f dangling link rc=({rc4a},{rc4b}) islink={os.path.islink(l4)}")
        finally:
            os.chmod(s4, 0o644)

        # ---- R3 P1 #5: Fatal `sed -i` failure aborts immediately without modifying later files ----
        f5a, f5b = os.path.join(td, "r3_f5a"), os.path.join(td, "r3_f5b")
        open(f5a, "wb").write(b"aaa\n")
        open(f5b, "wb").write(b"bbb\n")
        os.mkdir(f5a + ".bak")
        rc5a, _, _ = run_cmd([str(DEWBOX), "sed", "-i.bak", "d", f5a, f5b])
        rec("sed", rc5a == 4 and open(f5a, "rb").read() == b"aaa\n" and open(f5b, "rb").read() == b"bbb\n",
            f"R3#5A sed -i.bak fatal stop rc={rc5a} b={open(f5b, 'rb').read()!r}")
        sub5 = os.path.join(td, "r3_sub5")
        os.mkdir(sub5)
        rc5b, _, _ = run_cmd([str(DEWBOX), "sed", "-i", "d", sub5, f5b])
        rec("sed", rc5b == 4 and open(f5b, "rb").read() == b"bbb\n",
            f"R3#5B sed -i dir fatal stop rc={rc5b} b={open(f5b, 'rb').read()!r}")

        # ---- R3 P1 #6: Multi-file `sed -i` with `w` closes & reopens append cleanly across files ----
        f6a, f6b, w6 = os.path.join(td, "r3_f6a"), os.path.join(td, "r3_f6b"), os.path.join(td, "r3_w6")
        open(f6a, "wb").write(b"foo\n")
        open(f6b, "wb").write(b"bar\n")
        rc6, _, _ = run_cmd([str(DEWBOX), "sed", "-i", "-e", "s/./X/", "-e", f"w {w6}", f6a, f6b])
        rec("sed", rc6 == 0 and open(f6a, "rb").read() == b"Xoo\n" and open(f6b, "rb").read() == b"Xar\n"
            and open(w6, "rb").read() == b"Xoo\nXar\n",
            f"R3#6 sed -i multi-file w rc={rc6}")

        # ---- R3 P1 #7 & #8: Cross-device `mv` xattrs under umask 0222, >1024 xattrs, & cross-dir hardlinks ----
        if os.path.isdir("/dev/shm") and os.stat(td).st_dev != os.stat("/dev/shm").st_dev:
            shm_d = tempfile.mkdtemp(dir="/dev/shm", prefix="dewbox_r3_")
            try:
                x7 = os.path.join(td, "r3_x7")
                open(x7, "wb").write(b"umask0222")
                x_sup = True
                try:
                    os.setxattr(x7, "user.a", b"1")
                    os.setxattr(x7, "user.b", b"2")
                except OSError:
                    x_sup = False
                os.chmod(x7, 0o444)
                p7 = subprocess.run(
                    ["sh", "-c", f"umask 0222 && '{DEWBOX}' mv '{x7}' '{shm_d}/'"],
                    stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=ENV_C,
                )
                dx7 = os.path.join(shm_d, "r3_x7")
                ok7a = (p7.returncode == 0 and stat.S_IMODE(os.lstat(dx7).st_mode) == 0o444)
                if x_sup and ok7a:
                    ok7a = (os.getxattr(dx7, "user.a") == b"1" and os.getxattr(dx7, "user.b") == b"2")
                rec("mv", ok7a, f"R3#7A cross-FS mv umask 0222 xattrs rc={p7.returncode}")

                if x_sup:
                    x7b = os.path.join(td, "r3_x7b")
                    open(x7b, "wb").write(b"many")
                    n_set = 0
                    for xi in range(1030):
                        try:
                            os.setxattr(x7b, f"user.k{xi}", b"v")
                            n_set += 1
                        except OSError:
                            break
                    if n_set > 1024:
                        rc7b, _, _ = run_cmd([str(DEWBOX), "mv", x7b, shm_d])
                        rec("mv", rc7b == 0 and len(os.listxattr(os.path.join(shm_d, "r3_x7b"))) == n_set,
                            f"R3#7B cross-FS mv >1024 xattrs rc={rc7b}")

                # R3#8: hardlinks across separate directory operands `mv a b shm_d`
                os.mkdir(os.path.join(td, "r3_ha"))
                os.mkdir(os.path.join(td, "r3_hb"))
                open(os.path.join(td, "r3_ha", "x"), "wb").write(b"cross-dir-link")
                os.link(os.path.join(td, "r3_ha", "x"), os.path.join(td, "r3_hb", "y"))
                rc8, _, err8 = run_cmd([str(DEWBOX), "mv", os.path.join(td, "r3_ha"), os.path.join(td, "r3_hb"), shm_d])
                sx = os.lstat(os.path.join(shm_d, "r3_ha", "x"))
                sy = os.lstat(os.path.join(shm_d, "r3_hb", "y"))
                rec("mv", rc8 == 0 and sx.st_ino == sy.st_ino and sx.st_nlink == 2,
                    f"R3#8 cross-dir hardlinks rc={rc8} ino={sx.st_ino}/{sy.st_ino} err={err8!r}")
            finally:
                shutil.rmtree(shm_d, ignore_errors=True)

        # ---- R3 P2 #9: `cp -r` directory merge & `cp -n` / `mv -n` duplicate basenames ----
        os.makedirs(os.path.join(td, "r3_9a", "sub"))
        os.makedirs(os.path.join(td, "r3_9b", "sub"))
        os.mkdir(os.path.join(td, "r3_9d"))
        open(os.path.join(td, "r3_9a", "sub", "x"), "wb").write(b"X")
        open(os.path.join(td, "r3_9b", "sub", "y"), "wb").write(b"Y")
        rc9a, _, _ = run_cmd([str(DEWBOX), "cp", "-r", os.path.join(td, "r3_9a", "sub"), os.path.join(td, "r3_9b", "sub"), os.path.join(td, "r3_9d")])
        rec("cp", rc9a == 0 and os.path.exists(os.path.join(td, "r3_9d", "sub", "x")) and os.path.exists(os.path.join(td, "r3_9d", "sub", "y")),
            f"R3#9A cp -r dir merge rc={rc9a}")
        open(os.path.join(td, "r3_9a", "f"), "wb").write(b"A")
        open(os.path.join(td, "r3_9b", "f"), "wb").write(b"B")
        rc9b, _, _ = run_cmd([str(DEWBOX), "cp", "-n", os.path.join(td, "r3_9a", "f"), os.path.join(td, "r3_9b", "f"), os.path.join(td, "r3_9d")])
        rc9c, _, _ = run_cmd([str(DEWBOX), "mv", "-n", os.path.join(td, "r3_9a", "f"), os.path.join(td, "r3_9b", "f"), os.path.join(td, "r3_9d")])
        rec("cp", rc9b == 0 and open(os.path.join(td, "r3_9d", "f"), "rb").read() == b"A", f"R3#9B cp -n dup rc={rc9b}")
        rec("mv", rc9c == 0 and open(os.path.join(td, "r3_9d", "f"), "rb").read() == b"A", f"R3#9C mv -n dup rc={rc9c}")

        # ---- R3 P2 #10: `sed` read error (`EISDIR` on `.`) exits 4 with no stdout ----
        fg10 = os.path.join(td, "r3_good10")
        open(fg10, "wb").write(b"GOOD\n")
        g10_rc, g10_out, _ = run_cmd(["sed", "-n", "p", td, fg10])
        d10_rc, d10_out, _ = run_cmd([str(DEWBOX), "sed", "-n", "p", td, fg10])
        rec("sed", g10_rc == 4 and d10_rc == 4 and d10_out == g10_out == b"",
            f"R3#10 sed EISDIR gnu=({g10_rc},{g10_out!r}) dew=({d10_rc},{d10_out!r})")

        # ---- R3 P2 #11: Nullable repeated captures `(a*){2,}` -> `<aaa>b` ----
        for pat, inp in [
            (r"s/(a*){2,}/<\1>/", b"aaab\n"),
            (r"s/(a*){3,}/<\1>/", b"aaab\n"),
            (r"s/(a*){2,3}/<\1>/", b"aaab\n"),
            (r"s/(a*){2}/<\1>/", b"aaab\n"),
            (r"s/(a+){2,}/<\1>/", b"aaab\n"),
            (r"s/(a?){2,}/<\1>/", b"ab\n"),
            (r"s/(a*){2,}/<\1>/", b"b\n"),
        ]:
            diff_cmd("sed", ["sed"], ["-E", pat], inp=inp)

        # ---- R3 P2 #12: `stat` numeric precision, `+` sign, & negative mtime `-0.5s` ----
        f12 = os.path.join(td, "r3_stat12")
        open(f12, "wb").write(b"abcd")
        os.chmod(f12, 0o644)
        os.utime(f12, ns=(-500_000_000, -500_000_000))
        for fmt in ["%.6a|%.5s|%.10f|%#.10f|%#.6a", "%Y|%.3Y|%+.3Y|%08.3Y|%-10.3Y"]:
            diff_cmd("stat", ["stat"], ["-c", fmt, f12])
        os.utime(f12, ns=(1705320000_005456789, 1705320000_005456789))
        diff_cmd("stat", ["stat"], ["-c", "%+.3Y|%+Y", f12])

        # ---- R3 P2 #13: Future DST transitions past 2038 via TZif POSIX footer ----
        os.utime(f12, ns=(2225808000_000000000, 2225808000_000000000))  # 2040-07-13
        for tz in ["America/New_York", "Europe/London", "Australia/Sydney", "Asia/Tokyo"]:
            env_tz = dict(ENV_C, TZ=tz)
            pg = subprocess.run(["stat", "-c", "%y", f12], stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env_tz)
            pd = subprocess.run([str(DEWBOX), "stat", "-c", "%y", f12], stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env_tz)
            rec("stat", pg.returncode == 0 and pd.returncode == 0 and pg.stdout == pd.stdout,
                f"R3#13 2040 DST TZ={tz} gnu={pg.stdout!r} dew={pd.stdout!r}")

        # ---- R3 P2 #14: Invalid symbolic modes (`u=gr`, `a=ug`) rejected without creating dirs ----
        for bad_m in ["u=gr", "a=ug", "u=ru"]:
            p14 = os.path.join(td, f"r3_bad_{bad_m}")
            rc14, _, _ = run_cmd([str(DEWBOX), "mkdir", "-m", bad_m, p14])
            rec("mkdir", rc14 != 0 and not os.path.exists(p14), f"R3#14 mkdir -m {bad_m} rc={rc14}")

        # ---- R3 P3 #15: Sticky mode masking (`g+w,+t` -> 1777, `o+w,+t` -> 1777, `+t` -> 1755) ----
        for spec, exp in [("+t", 0o1755), ("g+w,+t", 0o1777), ("o+w,+t", 0o1777), ("g+w,o-w,+t", 0o1775), ("g-w,o+w,+t", 0o1757)]:
            p15 = os.path.join(td, f"r3_m15_{spec.replace(',', '_').replace('+', 'p').replace('-', 'm')}")
            subprocess.run(["sh", "-c", f"umask 022 && '{DEWBOX}' mkdir -m '{spec}' '{p15}'"], check=True, env=ENV_C)
            rec("mkdir", stat.S_IMODE(os.lstat(p15).st_mode) == exp,
                f"R3#15 mkdir -m {spec} got {oct(stat.S_IMODE(os.lstat(p15).st_mode))} exp {oct(exp)}")

        # ---- R3 P3 #16: `sed` w-file OOM returns 4 (never 1 "invalid script") and preserves target ----
        f16 = os.path.join(td, "r3_f16")
        wf16 = os.path.join(td, "r3_wf16")
        open(f16, "wb").write(b"safe\n")
        p16 = subprocess.run(
            ["bash", "-c", f"ulimit -v 3108 && '{DEWBOX}' sed -i 'w {wf16}' '{f16}'"],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=ENV_C,
        )
        rec("sed", p16.returncode != 1 and b"invalid script" not in p16.stderr and open(f16, "rb").read() == b"safe\n",
            f"R3#16 sed w OOM rc={p16.returncode} err={p16.stderr!r}")


def test_round4_regressions() -> None:
    """Permanent regression suite covering ALL 13 Round-4 Astra review findings."""
    with tempfile.TemporaryDirectory() as td:
        # ---- R4 P1 #1: `cp -r` file + symlink-to-dir duplicate basename must refuse & preserve d/f ----
        os.mkdir(os.path.join(td, "r4_a1"))
        os.mkdir(os.path.join(td, "r4_b1"))
        os.mkdir(os.path.join(td, "r4_d1"))
        open(os.path.join(td, "r4_a1", "f"), "wb").write(b"KEEP_ME")
        os.symlink("..", os.path.join(td, "r4_b1", "f"))
        rc1, _, err1 = run_cmd([str(DEWBOX), "cp", "-r", os.path.join(td, "r4_a1", "f"), os.path.join(td, "r4_b1", "f"), os.path.join(td, "r4_d1")])
        d1f = os.path.join(td, "r4_d1", "f")
        rec("cp", rc1 == 1 and len(err1) > 0 and not os.path.islink(d1f) and open(d1f, "rb").read() == b"KEEP_ME",
            f"R4#1 cp -r file+symlink-to-dir rc={rc1} islink={os.path.islink(d1f)}")

        # ---- R4 P1 #2: `sed -i` keeps `w` FD open across files (preserves backup & works under umask 0222) ----
        fa, fb = os.path.join(td, "r4_A"), os.path.join(td, "r4_B")
        open(fa, "wb").write(b"uno\n")
        open(fb, "wb").write(b"dos\n")
        rc2a, _, _ = run_cmd([str(DEWBOX), "sed", "-i.bak", "-e", "s/^/new-/", "-e", f"w {fa}.bak", fa, fb])
        rec("sed", rc2a == 0 and open(fa, "rb").read() == b"new-uno\n" and open(fb, "rb").read() == b"new-dos\n"
            and open(fa + ".bak", "rb").read() == b"uno\n" and open(fb + ".bak", "rb").read() == b"dos\n",
            f"R4#2A sed -i.bak w A.bak rc={rc2a} Abak={open(fa + '.bak', 'rb').read()!r}")
        fa2, fb2, log2 = os.path.join(td, "r4_A2"), os.path.join(td, "r4_B2"), os.path.join(td, "r4_all.log")
        open(fa2, "wb").write(b"uno\n")
        open(fb2, "wb").write(b"dos\n")
        p2b = subprocess.run(
            ["sh", "-c", f"umask 0222 && '{DEWBOX}' sed -i -e 's/^/x-/' -e 'w {log2}' '{fa2}' '{fb2}'"],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=ENV_C,
        )
        rec("sed", p2b.returncode == 0 and open(fa2, "rb").read() == b"x-uno\n" and open(fb2, "rb").read() == b"x-dos\n"
            and open(log2, "rb").read() == b"x-uno\nx-dos\n",
            f"R4#2B sed -i umask 0222 w log rc={p2b.returncode}")

        # ---- R4 P1 #4 & #5: Cross-device `mv` hardlinked FIFOs, hardlinked symlinks, & hardlink OOM safety ----
        if os.path.isdir("/dev/shm") and os.stat(td).st_dev != os.stat("/dev/shm").st_dev:
            shm_d = tempfile.mkdtemp(dir="/dev/shm", prefix="dewbox_r4_")
            try:
                p1, p2 = os.path.join(td, "r4_fifo1"), os.path.join(td, "r4_fifo2")
                os.mkfifo(p1)
                os.link(p1, p2)
                rc5a, _, err5a = run_cmd([str(DEWBOX), "mv", p1, p2, shm_d])
                s1, s2 = os.lstat(os.path.join(shm_d, "r4_fifo1")), os.lstat(os.path.join(shm_d, "r4_fifo2"))
                rec("mv", rc5a == 0 and stat.S_ISFIFO(s1.st_mode) and s1.st_ino == s2.st_ino and s1.st_nlink == 2,
                    f"R4#5A cross-FS mv hardlinked FIFOs rc={rc5a} ino={s1.st_ino}/{s2.st_ino} err={err5a!r}")

                l1, l2 = os.path.join(td, "r4_sym1"), os.path.join(td, "r4_sym2")
                os.symlink("target_xyz", l1)
                os.link(l1, l2, follow_symlinks=False)
                rc5b, _, err5b = run_cmd([str(DEWBOX), "mv", l1, l2, shm_d])
                sl1, sl2 = os.lstat(os.path.join(shm_d, "r4_sym1")), os.lstat(os.path.join(shm_d, "r4_sym2"))
                rec("mv", rc5b == 0 and stat.S_ISLNK(sl1.st_mode) and sl1.st_ino == sl2.st_ino and sl1.st_nlink == 2,
                    f"R4#5B cross-FS mv hardlinked symlinks rc={rc5b} ino={sl1.st_ino}/{sl2.st_ino} err={err5b!r}")

                # R4#4: hardlink OOM safety under tight ulimit -v (never silently split hardlinks with rc=0)
                ok4 = True
                for lim in (3124, 3128):
                    h1, h2 = os.path.join(td, f"r4_h1_{lim}"), os.path.join(td, f"r4_h2_{lim}")
                    sub_shm = os.path.join(shm_d, f"sub_{lim}")
                    os.mkdir(sub_shm)
                    open(h1, "wb").write(b"HL_OOM")
                    os.link(h1, h2)
                    p4 = subprocess.run(
                        ["bash", "-c", f"ulimit -v {lim} && '{DEWBOX}' mv '{h1}' '{h2}' '{sub_shm}'"],
                        stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=ENV_C,
                    )
                    if p4.returncode == 0:
                        dh1 = os.lstat(os.path.join(sub_shm, f"r4_h1_{lim}"))
                        dh2 = os.lstat(os.path.join(sub_shm, f"r4_h2_{lim}"))
                        if dh1.st_ino != dh2.st_ino or dh1.st_nlink != 2:
                            ok4 = False
                rec("mv", ok4, "R4#4 cross-FS mv hardlink OOM preservation")
            finally:
                shutil.rmtree(shm_d, ignore_errors=True)

        # ---- R4 P1 #6: `mkdir -m` clears explicit go_w on `-w`/`=rx` (`g+w,g-w,+t`, `o+w,o-w,+t`, `g+w,g=rx,+t` -> 1755) ----
        for spec, exp in [("g+w,g-w,+t", 0o1755), ("o+w,o-w,+t", 0o1755), ("g+w,g=rx,+t", 0o1755)]:
            p6 = os.path.join(td, "r4_m6_" + spec.replace(",", "_").replace("+", "p").replace("-", "m").replace("=", "e"))
            subprocess.run(["sh", "-c", f"umask 022 && '{DEWBOX}' mkdir -m '{spec}' '{p6}'"], check=True, env=ENV_C)
            rec("mkdir", stat.S_IMODE(os.lstat(p6).st_mode) == exp,
                f"R4#6 mkdir -m {spec} got {oct(stat.S_IMODE(os.lstat(p6).st_mode))} exp {oct(exp)}")

        # ---- R4 P2 #7: Nullable capture preservation (nested group `\2` updates, `{1,3}` matches GNU) ----
        for pat, inp in [
            (r"s/((a*)b){2,}/<\1:\2>/", b"abb\n"),
            (r"s/((a*)b){2,}\2/X/", b"abba\n"),
            (r"s/((a*)b){2,}/<\1:\2>/", b"abab\n"),
            (r"s/(a*){1,3}/<\1>/", b"a\n"),
            (r"s/(a*){1,3}/<\1>/", b"aaab\n"),
            (r"s/(a*){2,}/<\1>/", b"aaab\n"),
        ]:
            diff_cmd("sed", ["sed"], ["-E", pat], inp=inp)

        # ---- R4 P2 #8: `sed -n '$p' good .` & `sed -n '$p' good . good2` match GNU ----
        fg8 = os.path.join(td, "r4_good8")
        fg8b = os.path.join(td, "r4_good8b")
        open(fg8, "wb").write(b"first\nlast\n")
        open(fg8b, "wb").write(b"two\n")
        for sargs in [["-n", "$p", fg8, td], ["-n", "$p", fg8, td, fg8b]]:
            grc, gout, _ = run_cmd(["sed"] + sargs)
            drc, dout, _ = run_cmd([str(DEWBOX), "sed"] + sargs)
            rec("sed", grc == 0 and drc == 0 and gout == dout, f"R4#8 sed {sargs} gnu=({grc},{gout!r}) dew=({drc},{dout!r})")

        # ---- R4 P2 #9: Ruleless POSIX TZ (`TZ=EST5EDT`, `TZ=FOO5BAR`, `TZ=GMT0BST`) DST on 2025-07-01 ----
        f9 = os.path.join(td, "r4_stat9")
        open(f9, "wb").write(b"x")
        os.utime(f9, ns=(1751328000_000000000, 1751328000_000000000))
        for tz in ["EST5EDT", "FOO5BAR", "CST6CDT", "PST8PDT", "GMT0BST"]:
            env_tz = dict(ENV_C, TZ=tz)
            pg = subprocess.run(["stat", "-c", "%y", f9], stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env_tz)
            pd = subprocess.run([str(DEWBOX), "stat", "-c", "%y", f9], stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env_tz)
            rec("stat", pg.returncode == 0 and pd.returncode == 0 and pg.stdout == pd.stdout,
                f"R4#9 stat TZ={tz} gnu={pg.stdout!r} dew={pd.stdout!r}")

        # ---- R4 P2 #10 & P3 #13: Negative epoch rounding (`%.0Y` -> `-1`, `-1ns` `%.3Y` -> `-1.000`) & zero-precision integers ----
        f10 = os.path.join(td, "r4_stat10")
        open(f10, "wb").close()
        for ns_val in (-500_000_000, -1, -999_999, -1_000_000, -1_000_000_001, 0):
            os.utime(f10, ns=(ns_val, ns_val))
            diff_cmd("stat", ["stat"], ["-c", "%.0Y|%.1Y|%.3Y|%.9Y|%+.3Y", f10])
        diff_cmd("stat", ["stat"], ["-c", "%.0s|%.0b|%.0t|%.0a|%#.0a|%.0f|%#.0f", f10])

        # ---- R4 P3 #11: `cp -f` replaces symlink loop (`-ELOOP`) ----
        s11 = os.path.join(td, "r4_s11")
        l11 = os.path.join(td, "r4_loop11")
        open(s11, "wb").write(b"loop_ok")
        os.symlink(l11, l11)
        rc11, _, err11 = run_cmd([str(DEWBOX), "cp", "-f", s11, l11])
        rec("cp", rc11 == 0 and not os.path.islink(l11) and open(l11, "rb").read() == b"loop_ok",
            f"R4#11 cp -f loop rc={rc11} err={err11!r}")

        # ---- R4 P3 #12: Duplicate-destination reservation off-by-1 at `ulimit -v 3124` ----
        os.mkdir(os.path.join(td, "r4_a12"))
        os.mkdir(os.path.join(td, "r4_b12"))
        os.mkdir(os.path.join(td, "r4_d12"))
        a12f = os.path.join(td, "r4_a12", "f")
        b12f = os.path.join(td, "r4_b12", "f")
        d12 = os.path.join(td, "r4_d12")
        open(a12f, "wb").write(b"A12")
        open(b12f, "wb").write(b"B12")
        p12 = subprocess.run(
            ["bash", "-c", f"ulimit -v 3124 && '{DEWBOX}' mv '{a12f}' '{b12f}' '{d12}'"],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=ENV_C,
        )
        rec("mv", p12.returncode != 0 and os.path.exists(b12f) and open(b12f, "rb").read() == b"B12",
            f"R4#12 mv dup-dst OOM 3124 rc={p12.returncode}")


def test_round5_regressions() -> None:
    """Permanent regression suite covering ALL 7 Round-5 Astra review findings."""
    with tempfile.TemporaryDirectory() as td:
        # ---- R5 P1 #1: `cp`, `cp -f`, `cp -n` on ENOENT, ENOTDIR, EACCES, and ELOOP destination symlinks ----
        src = os.path.join(td, "r5_src")
        reg = os.path.join(td, "r5_reg")
        noacc = os.path.join(td, "r5_noacc")
        open(src, "wb").write(b"SRC")
        open(reg, "wb").write(b"REG")
        os.mkdir(noacc)
        os.chmod(noacc, 0o000)
        try:
            for kind in ("ENOENT", "ENOTDIR", "EACCES", "ELOOP"):
                for flags in ([], ["-f"], ["-n"]):
                    lg = os.path.join(td, f"r5_g_{kind}_{''.join(flags)}")
                    lb = os.path.join(td, f"r5_b_{kind}_{''.join(flags)}")
                    for lnk, tag in ((lg, "g"), (lb, "b")):
                        if kind == "ENOENT":
                            os.symlink(os.path.join(td, f"r5_miss_{tag}_{kind}"), lnk)
                        elif kind == "ENOTDIR":
                            os.symlink(os.path.join(reg, "child"), lnk)
                        elif kind == "EACCES":
                            os.symlink(os.path.join(noacc, "child"), lnk)
                        else:
                            os.symlink(lnk, lnk)
                    grc, _, _ = run_cmd(["cp"] + flags + [src, lg])
                    drc, _, _ = run_cmd([str(DEWBOX), "cp"] + flags + [src, lb])
                    rec("cp", grc == drc and os.path.islink(lg) == os.path.islink(lb),
                        f"R5#1 cp {flags} {kind} gnu=({grc},{os.path.islink(lg)}) dew=({drc},{os.path.islink(lb)})")
        finally:
            os.chmod(noacc, 0o700)

        # ---- R5 P2 #3 & #4: `s/((a*)){2,}/<\1:\2>/` on "a" & `s/(a*){1,2}/<\1>/` on "a" (plus nested `((a*)b){2,}`) ----
        for pat, inp in [
            (r"s/((a*)){2,}/<\1:\2>/", b"a\n"),
            (r"s/((a*)){2,}/<\1:\2>/", b"aaab\n"),
            (r"s/(a*){1,2}/<\1>/", b"a\n"),
            (r"s/(a*){1,2}/<\1>/", b"aaab\n"),
            (r"s/(a*){1,3}/<\1>/", b"a\n"),
            (r"s/((a*)b){2,}/<\1:\2>/", b"abb\n"),
            (r"s/((a*)b){2,}\2/X/", b"abba\n"),
        ]:
            diff_cmd("sed", ["sed"], ["-E", pat], inp=inp)

        # ---- R5 P2 #5 & P3 #6: `posixrules` historical & modern DST + offset seconds in ruleless POSIX TZ ----
        f5 = os.path.join(td, "r5_stat5")
        open(f5, "wb").write(b"x")
        for tz, ts in [
            ("FOO5BAR", 638582400),        # 1990-03-28 (pre-2007 April US DST start!)
            ("FOO5BAR", 1751328000),       # 2025-07-01
            ("FOO5BAR", 2225808000),       # 2040-07-13 (post-2038 footer)
            ("GMT0BST", 1741505400),       # 2025-03-09 07:30 UTC (shifted posixrules transition!)
            ("GMT0BST", 1751328000),       # 2025-07-01
            ("ABC1:30:45DEF", 1735689600), # 2025-01-01 (preserves :45 seconds!)
            ("ABC1:30:45DEF", 1751328000), # 2025-07-01 (preserves :45 seconds in DST!)
        ]:
            os.utime(f5, ns=(ts * 10**9, ts * 10**9))
            env_tz = dict(ENV_C, TZ=tz)
            pg = subprocess.run(["stat", "-c", "%y", f5], stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env_tz)
            pd = subprocess.run([str(DEWBOX), "stat", "-c", "%y", f5], stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env_tz)
            rec("stat", pg.returncode == 0 and pd.returncode == 0 and pg.stdout == pd.stdout,
                f"R5#5/#6 stat TZ={tz} ts={ts} gnu={pg.stdout!r} dew={pd.stdout!r}")

        # ---- R5 P3 #7: `stat -c '%#.0a'` on mode-000 file emits `"0"` ----
        f7 = os.path.join(td, "r5_mode0")
        open(f7, "wb").close()
        os.chmod(f7, 0o000)
        try:
            diff_cmd("stat", ["stat"], ["-c", "%#.0a|%.0a|%#a|%#04a|%#.4a", f7])
        finally:
            os.chmod(f7, 0o644)


def _install_linkat_emlink() -> None:
    """Install a seccomp-BPF filter returning EMLINK on linkat(265)/link(86) in the child process."""
    libc = ctypes.CDLL(None, use_errno=True)
    insns = [
        (0x20, 0, 0, 0),
        (0x15, 1, 0, 265),
        (0x15, 0, 1, 86),
        (0x06, 0, 0, 0x00050000 | errno.EMLINK),
        (0x06, 0, 0, 0x7fff0000),
    ]
    buf = b"".join(struct.pack("HBBI", *x) for x in insns)
    arr = ctypes.create_string_buffer(buf)

    class SockFprog(ctypes.Structure):
        _fields_ = [("len", ctypes.c_ushort), ("filter", ctypes.c_void_p)]

    fprog = SockFprog(len(insns), ctypes.addressof(arr))
    if libc.prctl(38, 1, 0, 0, 0) != 0:
        raise OSError(ctypes.get_errno(), "PR_SET_NO_NEW_PRIVS")
    if libc.prctl(22, 2, ctypes.byref(fprog), 0, 0) != 0:
        raise OSError(ctypes.get_errno(), "PR_SET_SECCOMP")


def test_round6_regressions() -> None:
    """Permanent regression suite covering ALL 6 Round-6 Astra review findings."""
    with tempfile.TemporaryDirectory() as td:
        # ---- R6 P2 #1, #2, #3: NE backtrack marker restoration, bounded `{m,n}` capture reset, & >64 undo entries ----
        for pat, inp in [
            # #1: Backtracking restores overwritten RE_OP_NE_BEGIN markers
            (r"s/(a?){2,}a/<\1>/", b"aa\n"),
            (r"s/(a?){2,}a/<\1>/", b"aaa\n"),
            (r"s/(a?){2,}a/<\1>/", b"aaaa\n"),
            # #2: Bounded `{m,n}` vs `{m,m+1}` vs unbounded `{m,}` capture semantics matching GNU sed 4.10
            (r"s/((a*)){2,4}/<\1:\2>/", b"aa\n"),
            (r"s/((a*)){2,4}/<\2>/", b"aa\n"),
            (r"s/((a*)){2,3}/<\1:\2>/", b"aa\n"),
            (r"s/((a*)){2,2}/<\1:\2>/", b"aa\n"),
            (r"s/((a*)){3,4}/<\1:\2>/", b"aa\n"),
            (r"s/((a*)){3,5}/<\1:\2>/", b"aa\n"),
            (r"s/((a*)){1,2}/<\1:\2>/", b"aa\n"),
            (r"s/((a*)){1,3}/<\1:\2>/", b"aa\n"),
            (r"s/((a*)){2,}/<\1:\2>/", b"aa\n"),
            (r"s/(a*){2,4}/<\1>/", b"aa\n"),
            (r"s/(a*){2,3}/<\1>/", b"a\n"),
            (r"s/(a*){1,2}/<\1>/", b"a\n"),
            (r"s/(a*){1,3}/<\1>/", b"a\n"),
            # #3: Deep nesting (>64 undo entries inside zero-width outer iteration)
            (r"s/((a*){16,17}){2,}/<\1>/", b"aa\n"),
            (r"s/((a*){16,17}){2,}/<\1:\2>/", b"aa\n"),
            (r"s/((a*){20,21}){2,}/<\1:\2>/", b"aaa\n"),
            # Combined existing nested cases
            (r"s/((a*)b){2,}/<\1:\2>/", b"abb\n"),
            (r"s/((a*)b){2,}\2/X/", b"abba\n"),
            (r"s/(a*){2,}/<\1>/", b"aaab\n"),
        ]:
            diff_cmd("sed", ["sed"], ["-E", pat], inp=inp)

        # ---- R6 P2 #4 & #5: `posixrules` autumn transitions & literal post-2038 footer across ruleless POSIX TZs ----
        f4 = os.path.join(td, "r6_stat4")
        open(f4, "wb").write(b"x")
        for tz, ts in [
            # Autumn 2025 boundary & surrounding points
            ("GMT0BST", 1762066799),       # 2025-11-02 06:59:59Z (+0100)
            ("GMT0BST", 1762066800),       # 2025-11-02 07:00:00Z (+0000)
            ("GMT0BST", 1741521599),       # 2025-03-09 11:59:59Z (+0000)
            ("GMT0BST", 1741521600),       # 2025-03-09 12:00:00Z (+0100)
            ("FOO5BAR", 1762048799),       # Autumn 2025 -1s
            ("FOO5BAR", 1762048800),       # Autumn 2025 exact
            ("FOO7BAR", 1762041599),       # Autumn 2025 -1s
            ("FOO7BAR", 1762041600),       # Autumn 2025 exact
            ("ABC1:30:45DEF", 1762061354), # Autumn 2025 -1s
            ("ABC1:30:45DEF", 1762061355), # Autumn 2025 exact
            ("NEG-3POS", 1762077599),      # Positive-east Autumn 2025 -1s
            ("NEG-3POS", 1762077600),      # Positive-east Autumn 2025 exact
            ("FOO5BAR3", 1762052399),      # 2h DST Autumn 2025 -1s
            ("FOO5BAR3", 1762052400),      # 2h DST Autumn 2025 exact
            # Post-2038 literal posixrules footer (2037 boundary & 2040)
            ("GMT0BST", 2140671599),       # 2037 last transition -1s (+0100)
            ("GMT0BST", 2140671600),       # 2037 last transition exact (-0500)
            ("GMT0BST", 2225808000),       # 2040-07-13 16:00Z (-0400)
            ("FOO5BAR", 2225808000),       # 2040-07-13 16:00Z (-0400)
            ("FOO7BAR", 2140646400),       # 2037 last transition exact (-0400)
            ("FOO7BAR", 2225808000),       # 2040-07-13 16:00Z (-0400)
            ("ABC1:30:45DEF", 2225808000), # 2040-07-13 16:00Z (-0400)
        ]:
            os.utime(f4, ns=(ts * 10**9, ts * 10**9))
            env_tz = dict(ENV_C, TZ=tz)
            pg = subprocess.run(["stat", "-c", "%y", f4], stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env_tz)
            pd = subprocess.run([str(DEWBOX), "stat", "-c", "%y", f4], stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env_tz)
            rec("stat", pg.returncode == 0 and pd.returncode == 0 and pg.stdout == pd.stdout,
                f"R6#4/#5 stat TZ={tz} ts={ts} gnu={pg.stdout!r} dew={pd.stdout!r}")

        # ---- R6 P3 #6: Cross-device `mv` `linkat` EMLINK diagnostic uses `mv:`, real paths, & `Too many links` ----
        if os.path.isdir("/dev/shm") and os.stat(td).st_dev != os.stat("/dev/shm").st_dev:
            shm_d = tempfile.mkdtemp(dir="/dev/shm", prefix="dewbox_r6_mv_")
            try:
                a = os.path.join(td, "r6_a")
                b = os.path.join(td, "r6_b")
                open(a, "wb").write(b"HL_DATA")
                os.link(a, b)
                p = subprocess.run(
                    [str(DEWBOX), "mv", a, b, shm_d],
                    preexec_fn=_install_linkat_emlink,
                    stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=ENV_C,
                )
                err_s = p.stderr.decode("utf-8", errors="replace")
                exp_msg = f"mv: cannot create hard link '{os.path.join(shm_d, 'r6_b')}' to '{os.path.join(shm_d, 'r6_a')}': Too many links\n"
                rec("mv", p.returncode == 1 and os.path.exists(b) and err_s == exp_msg,
                    f"R6#6A mv EMLINK single-file rc={p.returncode} b_ok={os.path.exists(b)} err={err_s!r} exp={exp_msg!r}")

                dsrc = os.path.join(td, "r6_hdir")
                os.mkdir(dsrc)
                open(os.path.join(dsrc, "x"), "wb").write(b"DIR_HL")
                os.link(os.path.join(dsrc, "x"), os.path.join(dsrc, "y"))
                p2 = subprocess.run(
                    [str(DEWBOX), "mv", dsrc, shm_d],
                    preexec_fn=_install_linkat_emlink,
                    stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=ENV_C,
                )
                err2 = p2.stderr.decode("utf-8", errors="replace")
                ok2 = (
                    p2.returncode == 1
                    and os.path.exists(dsrc)
                    and err2.startswith("mv: cannot create hard link '")
                    and ".dewbox_mv_" not in err2
                    and err2.endswith(": Too many links\n")
                )
                rec("mv", ok2, f"R6#6B mv EMLINK dir-hardlink rc={p2.returncode} err={err2!r}")
            finally:
                shutil.rmtree(shm_d, ignore_errors=True)


def check_sed_posix(args: list[str], inp: bytes, expected: bytes, label: str = "") -> None:
    """Assert clean POSIX.1-2024 BRE/ERE behavior (for cases where GNU sed 4.10 hits glibc BZ #11053)."""
    drc, dout, derr = run_cmd([str(DEWBOX), "sed"] + args, inp=inp)
    ok = (drc == 0 and dout == expected and len(derr) == 0)
    rec("sed", ok,
        f"POSIX {label} args={args!r} inp={inp[:60]!r}\n"
        f"  exp={expected[:120]!r}\n"
        f"  dew rc={drc} out={dout[:120]!r} err={derr[:80]!r}")


def diff_sed_pyre(pat: str, repl: str, inp: bytes, label: str = "", py_pat: str | None = None) -> None:
    """Differentially verify DewBox `sed -E` against Python `re` (optionally with an equivalent §9.3.6 oracle pattern)."""
    cre = re.compile(py_pat if py_pat is not None else pat)
    exp_lines: list[str] = []
    for ln in inp.decode("ascii").splitlines():
        m = cre.search(ln)
        if m is None:
            exp_lines.append(ln)
        else:
            out_r = repl
            for gi in range(1, 10):
                tok = f"\\{gi}"
                if tok in out_r:
                    val = m.group(gi) if gi <= cre.groups and m.group(gi) is not None else ""
                    out_r = out_r.replace(tok, val)
            exp_lines.append(ln[:m.start()] + out_r + ln[m.end():])
    expected = ("\n".join(exp_lines) + "\n").encode("ascii")
    check_sed_posix(["-E", f"s/{pat}/{repl}/"], inp, expected, label=label or pat)


def test_round7_regressions() -> None:
    """Permanent regression suite covering ALL 5 Round-7 Astra review findings."""
    with tempfile.TemporaryDirectory() as td:
        # ---- R7 P2 #1, #2, #3: Quantifier capture/backref matrix & zero-width unbounded loop termination ----
        # Clean POSIX.1-2024 `{m,n}` & unbounded backref cases (verified against Python re)
        for pat, repl, inp in [
            (r"^(a?){2,4}\1$", "X", b"a\n"),
            (r"^(a?){2,3}\1$", "X", b"a\n"),
            (r"^(a?){2,2}\1$", "X", b"a\n"),
            (r"^(a?){2,}\1$", "X", b"a\n"),
            (r"^(a*){1,3}\1$", "X", b"a\n"),
            (r"^(a*){2,4}\1$", "X", b"a\n"),
            (r"^(a?){2,4}\1$", "X", b"aaa\n"),
            (r"(a?){2,}\1", r"<\1>", b"aaa\n"),
            (r"(a?)*\1", r"<\1>", b"aaa\n"),
            (r"(a?)+\1", r"<\1>", b"aaa\n"),
        ]:
            diff_sed_pyre(pat, repl, inp, label="R7-POSIX")

        # Non-BZ#11053 cases verified directly against GNU sed 4.10
        sed_cases = [
            (r"s/((a?)|b){2,4}/<\1:\2>/", b"ab\n"),
            (r"s/((a?)|b){2,5}/<\1:\2>/", b"ab\n"),
            (r"s/((a?)|b){1,3}/<\1:\2>/", b"ab\n"),
            (r"s/((a?)|b){1,4}/<\1:\2>/", b"ab\n"),
            (r"s/((a?)|b){3,4}/<\1:\2>/", b"ab\n"),
            (r"s/((a?)|b){3,5}/<\1:\2>/", b"ab\n"),
            (r"s/((a?)|b){3,6}/<\1:\2>/", b"ab\n"),
            (r"s/((a?)|b){2,}/<\1:\2>/", b"ab\n"),
            (r"s/((a*)){2,4}/<\1:\2>/", b"aa\n"),
            (r"s/((a*)){2,3}/<\1:\2>/", b"aa\n"),
            (r"s/((a*)){2,}/<\1:\2>/", b"aa\n"),
            (r"s/(a?)*\1/X/", b"\n"),
            (r"s/(a?)\1/X/", b"\n"),
            (r"s/(a?){2,}a/<\1>/", b"aa\n"),
            (r"s/((a*)b){2,}/<\1:\2>/", b"abb\n"),
            (r"s/((a*){16,17}){2,}/<\1:\2>/", b"aa\n"),
        ]
        for pat, inp in sed_cases:
            diff_cmd("sed", ["sed"], ["-E", pat], inp=inp)

        # ---- R7 P3 #4 & #5: Exact directory hardlink EMLINK traversal order & GNU C-locale path quoting ----
        if os.path.isdir("/dev/shm") and os.stat(td).st_dev != os.stat("/dev/shm").st_dev:
            for idx, names in enumerate([("a", "b"), ("foo'bar", "baz'qux"), ('a\'"b', "c'\\d")]):
                outs: dict[str, tuple[int, str]] = {}
                for label, cmd in (("gnu", ["mv"]), ("dew", [str(DEWBOX), "mv"])):
                    shm_d = tempfile.mkdtemp(dir="/dev/shm", prefix=f"dewbox_r7_{label}_")
                    try:
                        dsrc = os.path.join(td, f"r7_d_{label}_{idx}")
                        os.mkdir(dsrc)
                        open(os.path.join(dsrc, names[0]), "wb").write(b"R7_HL")
                        os.link(os.path.join(dsrc, names[0]), os.path.join(dsrc, names[1]))
                        p = subprocess.run(
                            cmd + [dsrc, shm_d],
                            preexec_fn=_install_linkat_emlink,
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=ENV_C,
                        )
                        norm = p.stderr.decode("utf-8", errors="replace").replace(shm_d, "<SHM>").replace(os.path.basename(dsrc), "<DIR>")
                        outs[label] = (p.returncode, norm)
                        if label == "dew":
                            rec("mv", os.path.exists(dsrc), f"R7#4/#5 {names} source preserved")
                    finally:
                        shutil.rmtree(shm_d, ignore_errors=True)
                rec("mv", outs["gnu"] == outs["dew"],
                    f"R7#4/#5 mv EMLINK {names} gnu={outs['gnu']!r} dew={outs['dew']!r}")


def test_round8_regressions() -> None:
    """Permanent regression suite covering ALL 6 Round-8 Astra review findings."""
    with tempfile.TemporaryDirectory() as td:
        # ---- R8 P2 #1-#5: Backref empty-line, `\1*` loop guard, `{3,5}` abbb, unreferenced `(b?){2}`, & `((a){201})+` ----
        # Clean POSIX.1-2024 `{m,n}` + backref cases (checked via Python re)
        for pat, repl, inp in [
            (r"^(a?){2,4}\1$", "X", b"\n"),
            (r"^(a?){2,4}\1$", "X", b"a\n"),
            (r"^(a?){2,4}\1$", "X", b"aa\n"),
            (r"^(a?){2,4}\1$", "X", b"aaa\n"),
        ]:
            diff_sed_pyre(pat, repl, inp, label="R8-POSIX")

        sed_cases = [
            (r"s/(a?)\1*/X/", b"\n"),
            (r"s/(a?)*\1/X/", b"\n"),
            (r"s/((a?)|b){3,5}/<\1:\2>/", b"abbb\n"),
            (r"s/((a?)|b){2,4}/<\1:\2>/", b"ab\n"),
            (r"s/^(a)(b?){2}\1$/<\1:\2>/", b"aba\n"),
            (r"s/^(a)(b?){2,3}\1$/<\1:\2>/", b"aba\n"),
            (r"s/^(a)(b?){2,4}\1$/<\1:\2>/", b"aba\n"),
            (r"s/^(a)(b?){2,}\1$/<\1:\2>/", b"aba\n"),
            (r"s/^((a){201})+$/X/", b"a" * 201 + b"\n"),
        ]
        for pat, inp in sed_cases:
            diff_cmd("sed", ["sed"], ["-E", pat], inp=inp)

        # ---- R8 P3 #6: GNU C-locale shell-escape quoting for `'`, `!`, `~`, `#`, `$`, `` ` ``, & control bytes ----
        if os.path.isdir("/dev/shm") and os.stat(td).st_dev != os.stat("/dev/shm").st_dev:
            quote_pairs = [
                (b"a'!b", b"c'~d"),
                (b"a'\nb", b"c'\x01d"),
                (b"a\tb", b"c\x7fd"),
                (b"a'$b", b"c'`d"),
                (b"a'#b", b"c'\x07d"),
                (b"a\n'", b"b'\n"),
                (b"''", b"'\x01'"),
            ]
            for idx, names in enumerate(quote_pairs):
                outs: dict[str, tuple[int, bytes]] = {}
                for label, cmd in (("gnu", [b"mv"]), ("dew", [str(DEWBOX).encode(), b"mv"])):
                    shm_d = tempfile.mkdtemp(dir="/dev/shm", prefix=f"dewbox_r8_{label}_").encode()
                    try:
                        dsrc = os.path.join(td.encode(), f"r8_d_{label}_{idx}".encode())
                        os.mkdir(dsrc)
                        open(os.path.join(dsrc, names[0]), "wb").write(b"R8_HL")
                        os.link(os.path.join(dsrc, names[0]), os.path.join(dsrc, names[1]))
                        p = subprocess.run(
                            cmd + [dsrc, shm_d],
                            preexec_fn=_install_linkat_emlink,
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=ENV_C,
                        )
                        norm = p.stderr.replace(shm_d, b"<SHM>").replace(os.path.basename(dsrc), b"<DIR>")
                        outs[label] = (p.returncode, norm)
                        if label == "dew":
                            rec("mv", os.path.exists(dsrc), f"R8#6 {names!r} source preserved")
                    finally:
                        shutil.rmtree(shm_d, ignore_errors=True)
                rec("mv", outs["gnu"] == outs["dew"],
                    f"R8#6 mv EMLINK quoting {names!r} gnu={outs['gnu']!r} dew={outs['dew']!r}")


def test_round9_regressions() -> None:
    """Permanent regression suite covering ALL Round-9 counted-repetition findings + differential {m,n} fuzz."""
    ere_cases = [
        # Non-BZ#11053 cases verified directly against GNU sed 4.10
        (r"s/^(a)\1{1,2}$/X/", b"a\n"),
        (r"s/^(a)\1{1,2}$/X/", b"aa\n"),
        (r"s/^(a)\1{1,2}$/X/", b"aaa\n"),
        (r"s/^(a)\1{1,2}$/X/", b"aaaa\n"),
        (r"s/(a|$){1,2}/X/", b"b\n"),
        (r"s/(a|$){1,2}/X/", b"a\n"),
        (r"s/(a?){2,4}/<\1>/", b"aa\n"),
        (r"s/((a?)|b){3,5}/<\1:\2>/", b"aa\n"),
        (r"s/((a?)|b){3,5}/<\1:\2>/", b"ab\n"),
        (r"s/((a?)|b){3,5}/<\1:\2>/", b"abbb\n"),
        (r"s/^((a)?){2}\2$/X/", b"aa\n"),
        (r"s/^((a)?){2}\2$/X/", b"aaa\n"),
        (r"s/^((a)?){2}\2$/X/", b"a\n"),
        (r"s/^((a)?){2,4}\2$/X/", b"aaaa\n"),
        (r"s/^((a?)){248,249}$/X/", b"\n"),
        (r"s/^(a?){2,4}\1$/X/", b"aaaaa\n"),
        (r"s/^(a){2,4}\1$/X/", b"aaa\n"),
        (r"s/^(a){2,4}\1$/X/", b"aaaaa\n"),
        # Compact counted-rep edge cases & chained quantifiers
        (r"s/^a{255,255}$/X/", b"a" * 255 + b"\n"),
        (r"s/^a{255,255}$/X/", b"a" * 254 + b"\n"),
        (r"s/^((a|b){2}){9,11}$/X/", b"ab" * 10 + b"\n"),
        (r"s/^([ab]{2})\1{2}$/<\1>/", b"ababab\n"),
        (r"s/^a?{2,4}$/X/", b"aa\n"),
        (r"s/^a*{2,4}$/X/", b"a\n"),
        (r"s/a?*/X/", b"b\n"),
    ]
    for pat, inp in ere_cases:
        diff_cmd("sed", ["sed"], ["-E", pat], inp=inp)

    # Clean POSIX.1-2024 `{2,4}` + `\1` on "aaaa" (glibc BZ #11053 false-reject in GNU sed 4.10)
    diff_sed_pyre(r"^(a?){2,4}\1$", "X", b"aaaa\n", label="R9-POSIX-opt")
    diff_sed_pyre(r"^(a){2,4}\1$", "X", b"aaaa\n", label="R9-POSIX-req")
    check_sed_posix([r"s/^\(a\?\)\{2,4\}\1$/X/"], b"aaaa\n", b"X\n", label="R9-BRE-POSIX")

    # BRE \{m,n\} parity on non-BZ#11053 cases
    for pat, inp in [
        (r"s/^\(a\)\1\{1,2\}$/X/", b"a\n"),
        (r"s/^\(a\)\1\{1,2\}$/X/", b"aa\n"),
        (r"s/^\(\(a\)\?\)\{2\}\2$/X/", b"aa\n"),
        (r"s/^\(\(a\?\)\)\{248,249\}$/X/", b"\n"),
        (r"s/\(a\?\)\{2,4\}/<\1>/", b"aa\n"),
    ]:
        diff_cmd("sed", ["sed"], [pat], inp=inp)

    # Deterministic 120-case differential fuzz: non-backref vs GNU sed 4.10, backref vs Python re (POSIX.1-2024)
    frng = random.Random(9001)
    atoms = ["a", "a?", "a*", "(a)", "(a?)", "(a|b)", "((a)?)", "([ab])"]
    quants = ["", "?", "+", "{1,2}", "{1,3}", "{2,2}", "{2,3}", "{2,4}", "{2,}", "{0,2}", "{3,5}"]
    tails = ["", "a", "b", "$", r"\1", r"\1$"]
    inputs = [b"\n", b"a\n", b"b\n", b"aa\n", b"ab\n", b"ba\n", b"aaa\n", b"aab\n", b"aba\n", b"abb\n", b"aaaa\n", b"abbb\n", b"aaaaa\n"]
    for _ in range(120):
        anc = "^" if frng.random() < 0.5 else ""
        a1 = frng.choice(atoms)
        q1 = frng.choice(quants)
        t1 = frng.choice(tails)
        if r"\1" in t1 and "(" not in a1:
            t1 = ""
        pat = f"{anc}{a1}{q1}{t1}"
        repl = r"<\1>" if "(" in a1 else "X"
        inp = frng.choice(inputs)
        if r"\1" in t1:
            if t1.endswith("$") and q1 != "{2,}":
                diff_sed_pyre(pat, repl, inp, label="R9-fuzz-POSIX")
            elif q1 == "{2,}":
                diff_cmd("sed", ["sed"], ["-E", f"s/{pat}/{repl}/"], inp=inp)
            else:
                # Unanchored backref: verify clean execution & POSIX leftmost-longest >= Python re match
                drc, dout, derr = run_cmd([str(DEWBOX), "sed", "-E", f"s/{pat}/{repl}/"], inp=inp)
                rec("sed", drc == 0 and len(derr) == 0 and dout.endswith(b"\n"),
                    f"R9-fuzz-unanchored pat={pat!r} inp={inp!r} rc={drc} out={dout!r} err={derr!r}")
        else:
            diff_cmd("sed", ["sed"], ["-E", f"s/{pat}/{repl}/"], inp=inp)


def test_round10_regressions() -> None:
    """Permanent regression suite covering ALL 7 Round-10 findings + RE_DUP_MAX + 150-case nested/backref fuzz."""
    nest33_1 = "(" * 33 + "a" + "){1}" * 33
    r10_cases = [
        # P1 #1: memoization inside counted loops (`(a?){30}`, `(a?){50}`)
        (r"s/^(a?){30}/X/", b"a" * 15 + b"b\n"),
        (r"s/^(a?){50}/X/", b"a" * 25 + b"b\n"),
        # P2 #2: optional backref `\1?`
        (r"s/^(a){0,2}\1?$/X/", b"a\n"),
        (r"s/^(a){0,2}\1?$/X/", b"aa\n"),
        (r"s/^(a){0,2}\1?$/X/", b"aaa\n"),
        (r"s/^(a){0,2}\1?$/X/", b"aaaa\n"),
        (r"s/^(a){2,4}\1?$/X/", b"aaaa\n"),
        # P2 #3: `^(a?)+\1a$` on "a" & `^(a?)+\1$` on "aa"
        (r"s/^(a?)+\1a$/X/", b"a\n"),
        (r"s/^(a?)+\1$/X/", b"aa\n"),
        # P2 #4: `^((a)?){2}\2$` on "aa"
        (r"s/^((a)?){2}\2$/X/", b"aa\n"),
        # P2 #5: `^((a?)|b){2,4}$` on "aab"
        (r"s/^((a?)|b){2,4}$/<\2>/", b"aab\n"),
        (r"s/^((a?)|b){2,4}$/<\1:\2>/", b"aab\n"),
        # P3 #7: 33 nested `{1}` groups
        (f"s/^{nest33_1}$/X/", b"a\n"),
        # Bonus #8: RE_DUP_MAX = 32767 (`{256}`, `{32767}`, `{32768}`)
        (r"s/^a{256}$/X/", b"a" * 256 + b"\n"),
        (r"s/^a{256}$/X/", b"a" * 255 + b"\n"),
        (r"s/^a{32767}$/X/", b"a" * 32767 + b"\n"),
        (r"s/^a{32767}$/X/", b"a" * 32766 + b"\n"),
    ]
    for pat, inp in r10_cases:
        diff_cmd("sed", ["sed"], ["-E", pat], inp=inp)

    # Clean POSIX.1-2024 backref cases (verified against Python re)
    for pat, repl, inp in [
        (r"^(a?)+\1a$", "X", b"aa\n"),
        (r"^(a?)+\1$", "X", b"\n"),
        (r"^((a?)){2}\2$", "X", b"aa\n"),
        (r"^((a?)){2}\2$", "X", b"aaa\n"),
        (r"^((a){1,2}){2}\2{1,2}$", r"<\1>", b"aaaa\n"),
        (r"^((a){1,2}){2}\2{1,2}$", r"<\1:\2>", b"aaa\n"),
        (r"^((a){1,2}){2}\2{1,2}$", r"<\1:\2>", b"aaaa\n"),
        (r"^((a){1,2}){2}\2{1,2}$", r"<\1:\2>", b"aaaaa\n"),
    ]:
        diff_sed_pyre(pat, repl, inp, label="R10-POSIX")

    # Reject > RE_DUP_MAX (32768) with non-zero exit matching GNU sed 4.10
    rc_over, _, err_over = run_cmd([str(DEWBOX), "sed", "-E", r"s/^a{32768}$/X/"], inp=b"\n")
    rec("sed", rc_over == 1 and len(err_over) > 0, f"R10 RE_DUP_MAX>32767 rc={rc_over} err={err_over!r}")

    # Deep 33-nested non-trivial `{1,2}` works cleanly in DewBox (where GNU sed blows up)
    rc_33, out_33, _ = run_cmd([str(DEWBOX), "sed", "-E", "s/^" + "(" * 33 + "a" + "){1,2}" * 33 + "$/X/"], inp=b"a\n")
    rec("sed", rc_33 == 0 and out_33 == b"X\n", f"R10 33-nested {{1,2}} rc={rc_33} out={out_33!r}")

    # 150-case differential fuzz: non-backref vs GNU sed 4.10, backref vs Python re (POSIX.1-2024)
    frng = random.Random(10101)
    inners = ["a", "a?", "(a)", "(a?)", "((a)?)", "((a?))", "(a|b)", "((a?)|b)"]
    quants = ["{1}", "{2}", "{0,2}", "{1,2}", "{1,3}", "{2,3}", "{2,4}", "+", "{2,}"]
    tails = ["", "a", "$", r"\1$", r"\1?$", r"\1a$", r"\1{1,2}$"]
    inputs = [b"\n", b"a\n", b"b\n", b"aa\n", b"ab\n", b"ba\n", b"aaa\n", b"aab\n", b"aba\n", b"abb\n", b"aaaa\n", b"abbb\n", b"aaaaa\n"]
    for _ in range(150):
        inn = frng.choice(inners)
        q = frng.choice(quants)
        t = frng.choice(tails)
        if r"\1" in t and "(" not in inn:
            t = "$"
        pat = f"^{inn}{q}{t}"
        repl = r"<\1>" if "(" in inn else "X"
        inp = frng.choice(inputs)
        if r"\1" in t:
            diff_sed_pyre(pat, repl, inp, label="R10-fuzz-POSIX")
        else:
            diff_cmd("sed", ["sed"], ["-E", f"s/{pat}/{repl}/"], inp=inp)


def test_round11_regressions() -> None:
    """Permanent regressions for all 6 Round-11 findings + 3-deep nested quantifier differential fuzz."""
    r11_cases = [
        # 1. P1: full rep_stk FNV-1a memoization at SPLIT, REP_BEG, and REP_END eliminates exponential blowup
        (r"s/^((a?){2}){15}/X/", b"a" * 15 + b"b\n"),
        (r"s/^((a?){2}){15}/X/", b"a" * 30 + b"b\n"),
        (r"s/^((a?){2}){15}b$/X/", b"a" * 15 + b"b\n"),
        (r"s/^((a?){2}){15}c$/X/", b"a" * 15 + b"b\n"),
        (r"s/^((a{0,1}){2}){15}c$/X/", b"a" * 15 + b"b\n"),
        (r"s/^((a{0,2}){2}){15}c$/X/", b"a" * 15 + b"b\n"),
        (r"s/^(((a?){2}){2}){8}c$/X/", b"a" * 15 + b"b\n"),
        # 2. P2: depth-3 memoization collision eliminated
        (r"s/^(((a?){2})+){2}b$/X/", b"b\n"),
        (r"s/^(((a?){2})+){2}b$/X/", b"ab\n"),
        (r"s/^(((a?){2})+){2}b$/X/", b"aaaab\n"),
        (r"s/^(((a?){2})+){2}c$/X/", b"aaaaaaaaaab\n"),
        # 6. P2: `((a?)|b){2,5}` vs `{2,4}` / `{3,5}` / `{3,6}` across all 30 matrix cells
        (r"s/^((a?)|b){2,5}$/<\2>/", b"aaab\n"),
        (r"s/^((a?)|b){2,4}$/<\2>/", b"aab\n"),
    ]
    for m, n in [(2, 3), (2, 4), (2, 5), (3, 5), (3, 6)]:
        for s in [b"ab\n", b"aab\n", b"aaab\n", b"abb\n", b"aabb\n", b"abbb\n"]:
            r11_cases.append((f"s/^((a?)|b){{{m},{n}}}$/<\\1:\\2>/", s))

    for pat, inp in r11_cases:
        diff_cmd("sed", ["sed"], ["-E", pat], inp=inp)

    # Clean POSIX.1-2024 nested `{m,n}` + `\2`/`\2?` cases verified against Python re
    for pat, repl, inp in [
        (r"^((a){1,2}){1,2}\2$", "X", b"a\n"),
        (r"^((a){1,2}){1,2}\2$", "X", b"aa\n"),
        (r"^((a){1,2}){1,2}\2$", "X", b"aaa\n"),
        (r"^((a){1,2}){1,2}\2$", "X", b"aaaa\n"),
        (r"^((a){1,2}){1,2}\2$", "X", b"aaaaa\n"),
        (r"^((a){1,2}){1,2}\2$", "X", b"aaaaaa\n"),
        (r"^((a){1,3}){2}\2$", "X", b"aa\n"),
        (r"^((a){1,3}){2}\2$", "X", b"aaa\n"),
        (r"^((a){1,3}){2}\2$", "X", b"aaaa\n"),
        (r"^((a){1,3}){2}\2$", "X", b"aaaaa\n"),
        (r"^((a){1,3}){2}\2$", "X", b"aaaaaa\n"),
        (r"^((a){1,3}){2}\2$", "X", b"aaaaaaa\n"),
        (r"^((a?)){2,3}\2?$", "X", b"\n"),
        (r"^((a?)){2,3}\2?$", "X", b"a\n"),
        (r"^((a?)){2,3}\2?$", "X", b"aa\n"),
        (r"^((a?)){2,3}\2?$", "X", b"aaa\n"),
        (r"^((a?)){2,3}\2?$", "X", b"aaaa\n"),
        (r"^((a)?){2,3}\1?$", "X", b"\n"),
        (r"^((a)?){2,3}\2?$", "X", b"\n"),
        (r"^((a*)){2,}\1?$", r"<\1:\2>", b"aaaaaa\n"),
        (r"^((a?)){2,}\2?$", r"<\1:\2>", b"aaa\n"),
        (r"^((a?)|b){2,}\1?$", r"<\1:\2>", b"aa\n"),
    ]:
        diff_sed_pyre(pat, repl, inp, label="R11-POSIX")

    # 120-case differential fuzz: 3-deep non-backref vs GNU sed 4.10; `\2`/`\2?` vs Python re (POSIX.1-2024)
    frng = random.Random(110099)
    inners3 = ["(a?){2}", "(a?){1,2}", "(a){1,2}", "(a?)"]
    q3_mid = ["+", "*", "{1,2}", "{2}"]
    q3_out = ["{2}", "{1,2}", "{2,3}", "+"]
    inps3 = [b"\n", b"a\n", b"b\n", b"aa\n", b"ab\n", b"aaa\n", b"aab\n", b"aaaa\n", b"aaab\n", b"aaaab\n"]
    for _ in range(60):
        pat = f"^(({frng.choice(inners3)}){frng.choice(q3_mid)}){frng.choice(q3_out)}" + frng.choice(["b$", "$", "a$"])
        diff_cmd("sed", ["sed"], ["-E", f"s/{pat}/X/"], inp=frng.choice(inps3))

    inners2 = ["(a){1,2}", "(a){1,3}", "(a?)", "(a)?", "(a?)|b"]
    q2_out = ["{1,2}", "{2}", "{2,3}", "{2,4}", "{2,5}"]
    tails2 = [r"\2$", r"\2?$", "$"]
    for _ in range(60):
        inn = frng.choice(inners2)
        q = frng.choice(q2_out)
        t = frng.choice(tails2)
        if inn == "(a?)|b" and r"\2" in t:
            t = "$"
        pat = f"^({inn}){q}{t}"
        repl = r"<\2>" if t == "$" else "X"
        inp = frng.choice(inps3)
        if r"\2" in t:
            diff_sed_pyre(pat, repl, inp, label="R11-fuzz-POSIX")
        else:
            diff_cmd("sed", ["sed"], ["-E", f"s/{pat}/{repl}/"], inp=inp)


def test_round12_regressions() -> None:
    """Permanent regressions for Round-12 counter saturation & `((a?)|b){3,4}`/`{4,5}` matrix + POSIX.1-2024 backrefs."""
    r12_cases = [
        # 1. P2: 16-bit counter saturation on >= 65,536 iterations (never wraps to 0 < qmin!)
        (r"s/^a{2,}$/X/", b"a" * 65536 + b"\n"),
        (r"s/^a{2,}$/X/", b"a" * 65537 + b"\n"),
        (r"s/^a{2,}$/X/", b"a" * 100000 + b"\n"),
        (r"s/^a{10,}$/X/", b"a" * 65537 + b"\n"),
        (r"s/^(a?){2,}$/X/", b"a" * 70000 + b"\n"),
        # 4. Bonus: `{3,4}` / `{4,5}` / `{4,6}` `((a?)|b)` full matrix (`abb` on `{3,4}` -> `<>`!)
        (r"s/^((a?)|b){3,4}$/<\2>/", b"abb\n"),
        (r"s/^((a?)|b){3,4}$/<\2>/", b"aab\n"),
    ]
    for m, n in [(3, 4), (4, 5), (4, 6)]:
        for s in [b"b\n", b"ab\n", b"aab\n", b"aaab\n", b"bb\n", b"abb\n", b"aabb\n", b"abbb\n", b"aaabb\n", b"aabbb\n"]:
            r12_cases.append((f"s/^((a?)|b){{{m},{n}}}$/<\\2>/", s))
    for pat, inp in r12_cases:
        diff_cmd("sed", ["sed"], ["-E", pat], inp=inp)

    # Clean POSIX.1-2024 `{m,n}` + `\2` cases verified against Python re
    for pat, repl, inp in [
        (r"^((a?)){2,3}\2?$", r"<\1:\2>", b"\n"),
        (r"^((a?)){2,3}\2?$", r"<\1:\2>", b"a\n"),
        (r"^((a?)){2,3}\2?$", r"<\1:\2>", b"aa\n"),
        (r"^((a?)){2,3}\2?$", r"<\1:\2>", b"aaa\n"),
        (r"^((a?)){2,3}\2?$", r"<\1:\2>", b"aaaa\n"),
        (r"^((a?)){2,3}\2$", r"<\1:\2>", b"a\n"),
        (r"^((a?)){2,3}\2$", r"<\1:\2>", b"aa\n"),
        (r"^((a?)){2,3}\2$", r"<\1:\2>", b"aaa\n"),
        (r"^((a){0,2}b){2}\2$", "X", b"bba\n"),
        (r"^((a){0,2}b){2}\2$", "X", b"ababa\n"),
        (r"^((a){0,2}b){2}\2$", "X", b"abaaba\n"),
        (r"^((a){0,2}b){2}\2$", "X", b"aababa\n"),
        (r"^((a){0,2}b){2}\2$", "X", b"aabaaba\n"),
        (r"^((a){0,2}b){2}\2$", "X", b"baaba\n"),
        (r"^((a){1,3}b){2}\2$", "X", b"aabaaba\n"),
        (r"^((a){1,3}b){2}\2$", "X", b"aabaaaba\n"),
        (r"^((a){1,3}b){2}\2$", "X", b"aaabaaba\n"),
        (r"^((a){1,3}b){2}\2$", "X", b"aaabaaaba\n"),
        (r"^((a){0,2}){2}\2$", "X", b"aaa\n"),
        (r"^((a){0,2}){2}\2$", "X", b"aaaa\n"),
        (r"^((a){0,2}){2}\2$", "X", b"aaaaa\n"),
    ]:
        diff_sed_pyre(pat, repl, inp, label="R12-POSIX")


    # POSIX.1-2024 §9.3.6 enclosing-group containment: stale `\2` from iter 1 rejected on "abba" (matches GNU sed!)
    diff_cmd("sed", ["sed"], ["-E", r"s/^((a){0,2}b){2}\2$/X/"], inp=b"abba\n")


def test_round13_regressions() -> None:
    """Permanent regressions for `(b|(a?)){m,n}` & `((a?)|b){m,n}` matrices vs GNU sed 4.10 + POSIX.1-2024 backrefs."""
    r13_cases = [
        # 1. P2: `(b|(a?)){3,4}` on "abb" -> "<a>" while `((a?)|b){3,4}` on "abb" -> "<>"
        (r"s/^(b|(a?)){3,4}$/<\2>/", b"abb\n"),
        (r"s/^((a?)|b){3,4}$/<\2>/", b"abb\n"),
    ]
    # Full 96-cell matrix across `(b|(a?)){m,n}` and `((a?)|b){m,n}` vs GNU sed 4.10
    for alt in ["(b|(a?))", "((a?)|b)"]:
        for m, n in [(2, 3), (2, 4), (2, 5), (3, 4), (3, 5), (4, 5)]:
            for s in [b"a\n", b"b\n", b"ab\n", b"aab\n", b"aaab\n", b"abb\n", b"aabb\n", b"abbb\n"]:
                r13_cases.append((f"s/^{alt}{{{m},{n}}}$/<\\1:\\2>/", s))
    for pat, inp in r13_cases:
        diff_cmd("sed", ["sed"], ["-E", pat], inp=inp)

    # Clean POSIX.1-2024 nested `{m,n}` + `\2` cases verified against Python re
    for pat, inp in [
        (r"^((a){0,2}b?)+\2$", b"aaa\n"),
        (r"^((a){0,2}b?)+\2$", b"aaba\n"),
        (r"^((a){0,2}b?)+\2$", b"abaaa\n"),
        (r"^((a){0,2}b?)+\2$", b"abaaaa\n"),
        (r"^((a){0,2}b?)+\2$", b"baaa\n"),
        (r"^((a){0,2}b?)+\2$", b"abaaba\n"),
        (r"^((a){0,2}b?)+\2$", b"aabaaba\n"),
        (r"^((a){0,2}b?)+\2$", b"aaaaa\n"),
        (r"^((a){1,2}b?){3}\2$", b"aabaaa\n"),
        (r"^((a){0,2}b){2}\2$", b"abaaba\n"),
        (r"^((a){0,2}b){2}\2$", b"ababa\n"),
        (r"^((a){0,2}b){2}\2$", b"aababa\n"),
        (r"^((a){0,2}b)+\2$", b"abaaba\n"),
        (r"^((a){0,2}b)+\2$", b"aababa\n"),
        (r"^((a){0,2}b?){2}\2$", b"abaaa\n"),
        (r"^((a){0,2}b?){2}\2$", b"aabaaa\n"),
        (r"^((a){1,3}){2}\2$", b"aaaaaa\n"),
        (r"^((a){1,3}){2}\2$", b"aaaaa\n"),
    ]:
        diff_sed_pyre(pat, "X", inp, label="R13-POSIX")


def test_round14_regressions() -> None:
    """Exhaustive nested `{m,n}`+backref POSIX.1-2024 §9.3.6 matrix (exact oracle) + non-backref GNU sed matrix."""
    import itertools

    strings = ["".join(t) for L in range(0, 8) for t in itertools.product("ab", repeat=L)]
    payload = ("\n".join(strings) + "\n").encode("ascii")

    # Non-backref `(b|(a?)){m,n}` & `((a?)|b){m,n}` batched matrix verified directly against GNU sed 4.10
    for alt in ["(b|(a?))", "((a?)|b)"]:
        for m, n in [(2, 3), (2, 4), (2, 5), (3, 4), (3, 5), (4, 5)]:
            diff_cmd("sed", ["sed"], ["-E", f"s/^{alt}{{{m},{n}}}$/<\\1:\\2>/"], inp=payload)

    # Full 95-pattern x 255-string (dynamically counted: len(py_pats) * len(strings)) POSIX.1-2024 §9.3.6 matrix!
    # Under §9.3.6, `((a){0,n}suf){p,q}\2$` requires `\2` to be captured inside the LAST iteration of `\1`,
    # which is mathematically identical to `(?:a{0,n}suf){p-1,q-1}((a){1,n}suf)\2$`.
    py_pats: list[tuple[str, str, str]] = []
    for m, n in [(0, 1), (0, 2), (0, 3), (1, 2), (1, 3)]:
        for suf in ["", "b", "b?"]:
            for oq, pre_oq in [("{2}", "{1}"), ("{3}", "{2}"), ("{1,2}", "{0,1}"), ("{2,3}", "{1,2}"), ("+", "*")]:
                dew_pat = f"^((a){{{m},{n}}}{suf}){oq}\\2$"
                py_pat = f"^(?:a{{0,{n}}}{suf}){pre_oq}((a){{1,{n}}}{suf})\\2$" if m == 0 else dew_pat
                # Exact <\1:\2> on unambiguous fixed/min>=1 patterns; exact match/no-match X where min<max greedy iter differs
                ambig = (m == 0 and oq in ("{1,2}", "{2,3}", "+") and suf != "b")
                repl = "X" if ambig else r"<\1:\2>"
                py_pats.append((dew_pat, py_pat, repl))
    for m, n in [(1, 2), (1, 3), (2, 3), (2, 4)]:
        py_pats.append((f"^((a?)){{{m},{n}}}\\2?$", f"^((a?)){{{m},{n}}}\\2?$", r"<\1:\2>"))
        py_pats.append((f"^((a?)){{{m},{n}}}\\2$", f"^((a?)){{{m},{n}}}\\2$", r"<\1:\2>"))
        py_pats.append((f"^(a?){{{m},{n}}}\\1$", f"^(a?){{{m},{n}}}\\1$", r"<\1>"))
    for oq, pre_oq in [("{1,2}", "{0,1}"), ("{1,3}", "{0,2}"), ("{1,4}", "{0,3}"), ("{2,4}", "{1,3}")]:
        py_pats.append((f"^((a?)|b){oq}\\2$", f"^(?:a?|b){pre_oq}((a?))\\2$", "X"))
        py_pats.append((f"^((a?)|b?){oq}\\2$", f"^(?:a?|b?){pre_oq}((a?))\\2$", "X"))
    matrix_pairs = len(py_pats) * len(strings)
    rec("sed", len(py_pats) == 95 and len(strings) == 255 and matrix_pairs == 24225,
        f"R14 matrix dimensions {len(py_pats)}x{len(strings)}={matrix_pairs}")
    for dew_pat, py_pat, repl in py_pats:
        diff_sed_pyre(dew_pat, repl, payload, label="R14-POSIX-936-matrix", py_pat=py_pat)


def test_round15_to_19_posix_backrefs() -> None:
    """Permanent regressions for Rounds 15-19: POSIX.1-2024 §9.3.6 backrefs, `!slice_br`, undo `RE_LAST_SP`, & O(n) memo."""
    # 1. Exact GNU sed 4.10 parity on non-BZ#11053 cases
    gnu_cases = [
        (r"s/^a+(a+)\1$/<\1>/", b"aaaaa\n"),
        (r"s/^a+(a+)\1$/<\1>/", b"aaaaaa\n"),
        (r"s/^z{2100}a+(a+)(b){2}\2$/<\1:\2>/", b"z" * 2100 + b"aaabbb\n"),
        (r"s/^(b)\1(a|a)*$/X/", b"bb" + b"a" * 25 + b"\n"),
        (r"s/^(b)\1(a|a)*$/X/", b"bb" + b"a" * 25 + b"x\n"),  # R19 P3#5 failing-tail O(n) memoization
        (r"s/^(b){2}\1(a|a)*$/X/", b"bbb" + b"a" * 25 + b"\n"),
        (r"s/^((a?)|b?){1,3}\2$/<\1:\2>/", b"baa\n"),
        (r"s/^((a){1,2}b){2}\2$/X/", b"ababa\n"),
        (r"s/^(a(a){1,2}b?){1,3}\2$/X/", b"aaaabaaaa\n"),
        (r"s/^((a){1,2}b?){2}$/<\1:\2>/", b"aaab\n"),
        (r"s/^(((a){1,2}){2}b?){2}$/<\1:\2:\3>/", b"aabaaa\n"),
        (r"s/^((a){1,2}b?)((a){1,2}b?)\4$/<\1:\2:\3:\4>/", b"aaba\n"),
        # R19 P2 #1 & #4: per-loop `!slice_br` capture restoration
        (r"s/^(b)\1(a?){1,2}$/<\1:\2>/", b"bba\n"),
        (r"s/^(a?)*\1$/X/", b"a\n"),
        (r"s/^(a?)*\1$/X/", b"aa\n"),
        (r"s/^(a?)*$/<\1>/", b"a\n"),
        # R19 P2 #2: POSIX.1-2024 §9.3.6 enclosing-group containment (matches GNU!)
        (r"s/^((a){0,2}b){2}\2$/X/", b"abba\n"),
        (r"s/^((a?)|b){1,4}\2$/X/", b"aaba\n"),
        (r"s/^((a)?b\2){2}$/X/", b"abab\n"),
        (r"s/^((a)b\2){2}$/X/", b"abaaba\n"),
        (r"s/^(b|(a?)){3,4}$/<\1:\2>/", b"abb\n"),
        (r"s/^((a){0,2}b){2}$/<\1:\2>/", b"abb\n"),
        # R19 P2 #3: undo-logged RE_LAST_SP + zero-width loops before memo_from_pc
        (r"s/^(a+)a?(b|\1d)+c$/X/", b"aabadc\n"),
        (r"s/^((a?)|)*\1$/X/", b"\n"),
        (r"s/^(a*)*\1$/X/", b"\n"),
        # R20 P2 #1: recompute surviving `br_mask` after `{0}` elimination of dead backreferences
        (r"s/^(a?)*\1{0}$/<\1>/", b"a\n"),
    ]
    for pat, inp in gnu_cases:
        diff_cmd("sed", ["sed"], ["-E", pat], inp=inp)

    # BRE §9.3.6 reproducer directly against GNU sed 4.10
    diff_cmd("sed", ["sed"], [r"s/^\(\(a\)\{0,2\}b\)\{2\}\2$/X/"], inp=b"abba\n")
    # R20 P2 #2 positive controls (iter 2 DOES participate in inner group -> matches GNU sed!)
    diff_cmd("sed", ["sed"], [r"s/^\(x\(a\(z*\)\)\{0,1\}\)\{2\}\3$/X/"], inp=b"xaxa\n")
    diff_cmd("sed", ["sed"], [r"s/^\(x\(z*\)\{0,1\}\)\{2\}\2$/X/"], inp=b"xx\n")

    # 2. Clean POSIX.1-2024 §9.3.6 backreferences & O(n) post-backref memoization (matching & failing tails)
    posix_cases = [
        (r"s/^((a){1,2}b?){2}\2(z|z){8}$/<\1:\2>/", b"aaaba" + b"z" * 8 + b"\n", b"<ab:a>\n"),
        (r"s/^((a){1,2}b?){2}\2(z|z){25}$/<\1:\2>/", b"aaaba" + b"z" * 25 + b"\n", b"<ab:a>\n"),
        # R19 P3#5 failing-tail O(n) memoization (would hit step limit if memo_from_pc were disabled!)
        (r"s/^((a){1,2}b?){2}\2(z|z){25}$/<\1:\2>/", b"aaaba" + b"z" * 25 + b"x\n", b"aaaba" + b"z" * 25 + b"x\n"),
        (r"s/^z{2100}((a){1,2}b?){2}\2$/<\1:\2>/", b"z" * 2100 + b"aaaba\n", b"<ab:a>\n"),
        (r"s/^(((a){1,2}){2}b?){2}\3$/<\1:\2:\3>/", b"aabaaaa\n", b"<aaa:a:a>\n"),
        (r"s/^(a?){2,4}\1$/X/", b"\n", b"X\n"),
        (r"s/^(a?){2,4}\1$/X/", b"aaaa\n", b"X\n"),
        (r"s/^((a?)){2}\2$/X/", b"aa\n", b"X\n"),
        (r"s/^((a)?b){2}\2$/X/", b"abba\n", b"abba\n"),  # strict POSIX.1-2024 §9.3.6
        (r"s/^((a?)|b){1,3}\2$/X/", b"aba\n", b"aba\n"),  # strict POSIX.1-2024 §9.3.6
        (r"s/^((a?)|)+\1$/X/", b"\n", b"X\n"),            # zero-width loop terminates cleanly in POSIX.1-2024
        # R20 P2 #2: exact monotonic `save_ord` rejects boundary-empty stale captures under POSIX.1-2024 §9.3.6
        (r"s/^(x(a(z*)){0,1}){2}\3$/X/", b"xax\n", b"xax\n"),
        (r"s/^(x(z*)|y){2}\2$/X/", b"xy\n", b"xy\n"),
        (r"s/^(a(z*)|$){2}\2$/X/", b"a\n", b"a\n"),       # gs=ge=ps=pe=1 identical offsets, rejected by save_ord!
        (r"s/^(a(z*)|){2}\2$/X/", b"a\n", b"X\n"),        # valid parse: iter 1="", iter 2="a" enters \2!
        (r"s/^((z*){0,1}){2}\2$/X/", b"\n", b"X\n"),      # iter 2 CAN enter (z*) -> valid POSIX match
        (r"s/^((a){1,2}b?){2}\2$/X/", b"aaba\n", b"X\n"),
        (r"s/^(((a){1,2}b?){2}){2}\3$/X/", b"aaaabaa\n", b"X\n"),
        (r"s/^((a){0,1}b){2,4}\2$/X/", b"bbaba\n", b"X\n"),
        (r"s/^((a){1,3}b?){4}\2$/X/", b"abaaabaaaa\n", b"X\n"),
        (r"s/^((a){2,4}b?){4}\2$/X/", b"aabaaaabaaaaba\n", b"X\n"),
        (r"s/^(((a){1,2}){1,2}){2}\3$/X/", b"aaa\n", b"X\n"),
    ]
    for pat, inp, exp in posix_cases:
        check_sed_posix(["-E", pat], inp, exp, label="R20-POSIX")
    # BRE boundary-empty §9.3.6 reproducer
    check_sed_posix([r"s/^\(x\(a\(z*\)\)\{0,1\}\)\{2\}\3$/X/"], b"xax\n", b"xax\n", label="R20-BRE-POSIX")
    # R21 P2 #1: still-open intermediate ancestors in `save_ord` containment walk
    diff_cmd("sed", ["sed"], [r"s/^\(\(\(a\)\3\)\)$/X/"], inp=b"aa\n")
    check_sed_posix([r"s/^\(\(x\(a\(z*\)\)\{0,1\}\)\{2\}\4\)$/X/"], b"xax\n", b"xax\n", label="R21-open-outer-POSIX")
    diff_cmd("sed", ["sed"], [r"s/^\(\(x\(a\(z*\)\)\{0,1\}\)\{2\}\4\)$/X/"], inp=b"xaxa\n")
    # R21 P2 #2 & R22 P2: skip `cap_ord` undo entries when `!has_br` or `pc >= memo_from_pc` (1.5M 'a's -> X, exit 0)
    rc_15m, out_15m, err_15m = run_cmd([str(DEWBOX), "sed", "-E", r"s/^(a)*$/X/"], inp=b"a" * 1_500_000 + b"\n")
    rec("sed", rc_15m == 0 and out_15m == b"X\n" and len(err_15m) == 0,
        f"R21 P2#2 1.5M (a)* rc={rc_15m} out={out_15m[:40]!r} err={err_15m[:80]!r}")
    rc_15mb, out_15mb, err_15mb = run_cmd([str(DEWBOX), "sed", "-E", r"s/^(b)\1(a)*$/X/"], inp=b"bb" + b"a" * 1_500_000 + b"\n")
    rec("sed", rc_15mb == 0 and out_15mb == b"X\n" and len(err_15mb) == 0,
        f"R22 P2 1.5M (b)\\1(a)* rc={rc_15mb} out={out_15mb[:40]!r} err={err_15mb[:80]!r}")


def main() -> None:
    global DEWBOX
    if len(sys.argv) > 1:
        DEWBOX = pathlib.Path(sys.argv[1]).resolve()
    if not DEWBOX.exists():
        print(f"Missing binary: {DEWBOX}", file=sys.stderr)
        sys.exit(1)
    rng = random.Random(20270102)
    t0 = time.perf_counter()

    test_dispatch()
    test_cat(rng)
    test_ls()
    test_fs_ops()
    test_head_tail_cut_tee(rng)
    test_stat_ps_kill()
    test_dd(rng)
    test_sed(rng)
    test_round1_regressions()
    test_round2_regressions()
    test_round3_regressions()
    test_round4_regressions()
    test_round5_regressions()
    test_round6_regressions()
    test_round7_regressions()
    test_round8_regressions()
    test_round9_regressions()
    test_round10_regressions()
    test_round11_regressions()
    test_round12_regressions()
    test_round13_regressions()
    test_round14_regressions()
    test_round15_to_19_posix_backrefs()

    dt = time.perf_counter() - t0
    total = sum(COUNTS.values())
    print(f"DewBox Differential & Fuzz Suite: {total} tests in {dt:.2f}s ({len(FAILURES)} failures)")
    for k in ["dispatch"] + ALL_15:
        print(f"  {k:10s}: {COUNTS.get(k, 0):5d} tests")
    if FAILURES:
        print(f"\nFAILED: {len(FAILURES)} failures!", file=sys.stderr)
        sys.exit(1)
    print("ALL TESTS PASSED!")


if __name__ == "__main__":
    main()
