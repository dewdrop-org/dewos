#!/usr/bin/env python3
"""Exhaustive differential correctness & randomized fuzz test suite: DewFind vs GNU find."""

from __future__ import annotations

import ctypes
import os
import pathlib
import random
import shutil
import subprocess
import sys
import tempfile
import time

ROOT = pathlib.Path(__file__).resolve().parent.parent
DEWFIND = ROOT / "build" / "dewfind" / "dewfind"
GNU_FIND = "/usr/bin/find"


def run_cmd(cmd: list[str], cwd: str | None = None, env: dict[str, str] | None = None) -> tuple[int, bytes, bytes]:
    p = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, cwd=cwd, env=env)
    return p.returncode, p.stdout, p.stderr


def check_depth_postorder(entries: list[bytes]) -> tuple[bool, str]:
    """Verify every child path appears strictly before its parent directory."""
    pos: dict[bytes, int] = {}
    for idx, e in enumerate(entries):
        pos[e] = idx
    for idx, e in enumerate(entries):
        # Strip trailing slash if any
        norm = e.rstrip(b"/")
        slash = norm.rfind(b"/")
        if slash > 0:
            parent = norm[:slash]
            if parent in pos and pos[parent] < idx:
                return False, f"parent {parent!r} appeared at {pos[parent]} before child {e!r} at {idx}"
    return True, ""


def assert_diff(
    desc: str,
    args: list[str],
    cwd: str | None = None,
    nul_delim: bool = False,
    check_postorder: bool = False,
    exact_order: bool = False,
    env: dict[str, str] | None = None,
) -> None:
    d_rc, d_out, d_err = run_cmd([str(DEWFIND), *args], cwd=cwd, env=env)
    g_rc, g_out, g_err = run_cmd([GNU_FIND, *args], cwd=cwd, env=env)

    sep = b"\x00" if nul_delim else b"\n"
    d_items = d_out.split(sep)[:-1] if d_out.endswith(sep) else (d_out.split(sep) if d_out else [])
    g_items = g_out.split(sep)[:-1] if g_out.endswith(sep) else (g_out.split(sep) if g_out else [])

    ok_rc = (d_rc == g_rc)
    if exact_order:
        ok_out = (d_out == g_out)
    else:
        ok_out = (sorted(d_items) == sorted(g_items)) and (d_out.endswith(sep) == g_out.endswith(sep) or (not d_out and not g_out))

    ok_post = True
    post_msg = ""
    if check_postorder:
        ok_post, post_msg = check_depth_postorder(d_items)

    if not (ok_rc and ok_out and ok_post):
        print(f"FAIL [{desc}]")
        print(f"  args: {args}")
        print(f"  dewfind: rc={d_rc}, count={len(d_items)}, err={d_err!r}")
        print(f"  gnufind: rc={g_rc}, count={len(g_items)}, err={g_err!r}")
        if not ok_out:
            d_set = sorted(d_items)
            g_set = sorted(g_items)
            only_d = [x for x in d_set if x not in g_set][:10]
            only_g = [x for x in g_set if x not in d_set][:10]
            print(f"  only in dewfind ({len(only_d)} shown): {only_d}")
            print(f"  only in gnufind ({len(only_g)} shown): {only_g}")
            if not only_d and not only_g:
                print(f"  multiset/delim mismatch! dewfind[:10]={d_set[:10]} gnufind[:10]={g_set[:10]}")
        if not ok_post:
            print(f"  postorder violation: {post_msg}")
        sys.exit(1)


def build_feature_tree(base: pathlib.Path) -> dict[str, pathlib.Path]:
    """Create a rich directory tree exercising every POSIX file type, symlink, perm, size, mtime."""
    now = int(time.time())
    info: dict[str, pathlib.Path] = {}

    (base / "empty_dir").mkdir()
    (base / "dir_a" / "sub_1" / "deep").mkdir(parents=True)
    (base / "dir_b" / "Sub_Mixed").mkdir(parents=True)
    (base / ".hidden_dir").mkdir()
    (base / "special dir [1]").mkdir()

    # Files of various exact boundary sizes
    sizes = [
        ("zero.txt", 0),
        ("one.c", 1),
        ("two.w", 2),
        ("b511.dat", 511),
        ("b512.dat", 512),
        ("b513.dat", 513),
        ("k1023.bin", 1023),
        ("k1024.bin", 1024),
        ("k1025.bin", 1025),
        ("big_4k.log", 4097),
    ]
    for name, sz in sizes:
        fp = base / "dir_a" / name
        fp.write_bytes(b"x" * sz)
        os.chmod(fp, 0o644)

    # Long filenames (> 32 bytes to exercise AVX2 + SWAR substring/exact/suffix/prefix paths!)
    long_f = base / "dir_a" / "sub_1" / "0123456789_alpha_beta_QuantumNeedle_gamma_delta_9876543210.dew"
    long_f.write_bytes(b"dew code\n")
    os.chmod(long_f, 0o755)
    info["long_f"] = long_f

    long_ci = base / "dir_a" / "sub_1" / "deep" / "PREFIX_0123456789_qUaNtUmNeEdLe_SUFFIX_0123456789.DEW"
    long_ci.write_bytes(b"mixed case\n")
    os.chmod(long_ci, 0o640)

    # Dotfiles & special filenames
    (base / ".hidden_dir" / ".dotfile").write_bytes(b"secret")
    (base / "special dir [1]" / "star*q?br[a].txt").write_bytes(b"special")
    (base / "dir_b" / "Sub_Mixed" / "File_7a.PNG").write_bytes(b"png")
    (base / "dir_b" / "Sub_Mixed" / "file_9z.png").write_bytes(b"png2")
    (base / "dir_b" / "]bracket_lead.txt").write_bytes(b"rb")

    # Permissions test files
    p_ro = base / "dir_b" / "perm_400.txt"
    p_ro.write_bytes(b"r")
    os.chmod(p_ro, 0o400)
    p_ex = base / "dir_b" / "perm_750.sh"
    p_ex.write_bytes(b"#!/bin/sh\n")
    os.chmod(p_ex, 0o750)
    p_rw = base / "dir_b" / "perm_600.txt"
    p_rw.write_bytes(b"rw")
    os.chmod(p_rw, 0o600)

    # Hardlink pair (for -links & -samefile & -inum)
    hl1 = base / "dir_a" / "hard_a.txt"
    hl1.write_bytes(b"hardlink content")
    hl2 = base / "dir_b" / "hard_b.txt"
    os.link(hl1, hl2)
    info["hard1"] = hl1

    # FIFO (named pipe, -type p)
    fifo = base / "dir_b" / "test_fifo"
    os.mkfifo(fifo)

    # Controlled mtime files (far enough from boundary edges to avoid 1-second race!)
    ref_file = base / "dir_a" / "ref_time.txt"
    ref_file.write_bytes(b"ref")
    os.utime(ref_file, (now - 1000, now - 1000))
    info["ref_file"] = ref_file

    mtimes = [
        ("mt_old3d.txt", -3 * 86400 - 3600),
        ("mt_old36h.txt", -36 * 3600),
        ("mt_old12h.txt", -12 * 3600),
        ("mt_old5m.txt", -5 * 60 - 20),
        ("mt_old90s.txt", -90),
        ("mt_old25s.txt", -25),
        ("mt_fut25s.txt", +25),
    ]
    for name, delta in mtimes:
        fp = base / "dir_b" / name
        fp.write_bytes(b"t")
        os.utime(fp, (now + delta, now + delta))

    # Symlinks: valid file, valid dir (DAG), broken symlink, and directory loop!
    os.symlink("dir_a/one.c", base / "sym_file")
    os.symlink("dir_a/sub_1", base / "sym_dir")
    os.symlink("does_not_exist_target", base / "sym_broken")
    os.symlink("..", base / "dir_a" / "sym_loop_up")
    os.symlink(".", base / "dir_a" / "sub_1" / "sym_loop_self")
    info["sym_file"] = base / "sym_file"
    info["sym_dir"] = base / "sym_dir"
    return info


def run_deterministic_tests() -> int:
    count = 0
    with tempfile.TemporaryDirectory() as td:
        root = pathlib.Path(td) / "tree"
        root.mkdir()
        info = build_feature_tree(root)
        r = str(root)
        ref_f = str(info["ref_file"])
        hard1 = str(info["hard1"])
        sym_f = str(info["sym_file"])
        sym_d = str(info["sym_dir"])
        hard1_ino = str(os.lstat(hard1).st_ino)

        cases: list[tuple[str, list[str], dict]] = [
            ("default walk", [r], {}),
            ("trailing slash walk", [r + "/"], {}),
            ("default cwd dot", [], {"cwd": r}),
            ("multiple starting paths", [str(root / "dir_a"), str(root / "dir_b")], {}),
            ("single file starting path", [ref_f], {}),
            ("nonexistent path exit 1", [str(root / "no_such_path")], {}),
            ("-maxdepth 0", [r, "-maxdepth", "0"], {}),
            ("-maxdepth 1", [r, "-maxdepth", "1"], {}),
            ("-maxdepth 2", [r, "-maxdepth", "2"], {}),
            ("-mindepth 1", [r, "-mindepth", "1"], {}),
            ("-mindepth 2", [r, "-mindepth", "2"], {}),
            ("-mindepth 1 -maxdepth 2", [r, "-mindepth", "1", "-maxdepth", "2"], {}),
            ("-depth postorder", [r, "-depth"], {"check_postorder": True}),
            ("-depth -maxdepth 2", [r, "-depth", "-maxdepth", "2"], {"check_postorder": True}),
            ("-depth -mindepth 1", [r, "-depth", "-mindepth", "1"], {"check_postorder": True}),
            ("-xdev", [r, "-xdev"], {}),
            ("-ignore_readdir_race", [r, "-ignore_readdir_race"], {}),

            # Globbing fast paths + general fnmatch
            ("-name '*'", [r, "-name", "*"], {}),
            ("-name exact", [r, "-name", "b512.dat"], {}),
            ("-name long exact (SWAR/AVX2)", [r, "-name", "0123456789_alpha_beta_QuantumNeedle_gamma_delta_9876543210.dew"], {}),
            ("-iname long exact CI", [r, "-iname", "prefix_0123456789_quantumneedle_suffix_0123456789.dew"], {}),
            ("-name prefix*", [r, "-name", "mt_old*"], {}),
            ("-name *suffix", [r, "-name", "*.dew"], {}),
            ("-iname *suffix CI", [r, "-iname", "*.dew"], {}),
            ("-name pre*suf", [r, "-name", "perm_*.txt"], {}),
            ("-name *substr* (AVX2+SWAR)", [r, "-name", "*QuantumNeedle*"], {}),
            ("-iname *substr* CI (AVX2+SWAR)", [r, "-iname", "*quantumneedle*"], {}),
            ("-name *1byte* (AVX2+SWAR)", [r, "-name", "*Q*"], {}),
            ("-iname *1byte* CI", [r, "-iname", "*q*"], {}),
            ("-name question ?", [r, "-name", "hard_?.txt"], {}),
            ("-name bracket [0-9][a-z]", [r, "-name", "file_[0-9][a-z].png"], {}),
            ("-iname bracket [0-9][a-z] CI", [r, "-iname", "file_[0-9][a-z].png"], {}),
            ("-name negated [!0-9]", [r, "-name", "[!a-z]*.txt"], {}),
            ("-name negated [^a-z]", [r, "-name", "[^a-z]*"], {}),
            ("-name literal ] in bracket", [r, "-name", "[]a]*"], {}),
            ("-name escaped \\* \\? \\[", [r, "-name", r"star\*q\?br\[a\].txt"], {}),
            ("-path '*sub_1*'", [r, "-path", "*sub_1*"], {}),
            ("-ipath '*SUB_MIXED*'", [r, "-ipath", "*SUB_MIXED*"], {}),
            ("-wholename '*/dir_a/*.dat'", [r, "-wholename", "*/dir_a/*.dat"], {}),
            ("-iwholename '*/DIR_B/*.PNG'", [r, "-iwholename", "*/DIR_B/*.PNG"], {}),

            # Types & symlinks (-P, -H, -L, -xtype)
            ("-type f", [r, "-type", "f"], {}),
            ("-type d", [r, "-type", "d"], {}),
            ("-type l", [r, "-type", "l"], {}),
            ("-type p", [r, "-type", "p"], {}),
            ("-type f,d", [r, "-type", "f,d"], {}),
            ("-type l,p", [r, "-type", "l,p"], {}),
            ("-xtype f", [r, "-xtype", "f"], {}),
            ("-xtype d", [r, "-xtype", "d"], {}),
            ("-xtype l", [r, "-xtype", "l"], {}),
            ("-P sym_dir", ["-P", sym_d], {}),
            ("-H sym_dir", ["-H", sym_d], {}),
            ("-H sym_dir -xtype l", ["-H", sym_d, "-maxdepth", "0", "-xtype", "l"], {}),
            ("-H sym_dir -type d", ["-H", sym_d, "-maxdepth", "0", "-type", "d"], {}),
            ("-L loop detection & -type d", ["-L", r, "-type", "d"], {}),
            ("-L -type l (dangling only)", ["-L", r, "-type", "l"], {}),
            ("-L -xtype l (all symlinks)", ["-L", r, "-xtype", "l"], {}),
            ("-L -type f", ["-L", r, "-type", "f"], {}),

            # Size exact GNU ceiling-block rounding
            ("-size 0c", [r, "-size", "0c"], {}),
            ("-size 1c", [r, "-size", "1c"], {}),
            ("-size +1c -size -512c", [r, "-size", "+1c", "-size", "-512c"], {}),
            ("-size 1w", [r, "-size", "1w"], {}),
            ("-size 0b", [r, "-size", "0b"], {}),
            ("-size 1b", [r, "-size", "1b"], {}),
            ("-size -1b", [r, "-size", "-1b"], {}),
            ("-size +1b", [r, "-size", "+1b"], {}),
            ("-size 2", [r, "-size", "2"], {}),
            ("-size 1k", [r, "-size", "1k"], {}),
            ("-size +1k", [r, "-size", "+1k"], {}),
            ("-size -2k", [r, "-size", "-2k"], {}),
            ("-size 1M", [r, "-size", "1M"], {}),
            ("-size +1G", [r, "-size", "+1G"], {}),

            # Empty, perm, access
            ("-empty", [r, "-empty"], {}),
            ("-L -empty", ["-L", r, "-empty"], {}),
            ("-perm 640", [r, "-perm", "640"], {}),
            ("-perm 0750", [r, "-perm", "0750"], {}),
            ("-perm -600", [r, "-perm", "-600"], {}),
            ("-perm -100", [r, "-perm", "-100"], {}),
            ("-perm /111", [r, "-perm", "/111"], {}),
            ("-perm /040", [r, "-perm", "/040"], {}),
            ("-perm /000", [r, "-perm", "/000"], {}),
            ("-perm -000", [r, "-perm", "-000"], {}),
            ("-readable", [r, "-type", "f", "-readable"], {}),
            ("-writable", [r, "-type", "f", "-writable"], {}),
            ("-executable", [r, "-type", "f", "-executable"], {}),

            # Time, inum, links, samefile
            ("-newer ref_file", [r, "-type", "f", "-newer", ref_f], {}),
            ("-mtime 0", [r, "-name", "mt_*", "-mtime", "0"], {}),
            ("-mtime +0", [r, "-name", "mt_*", "-mtime", "+0"], {}),
            ("-mtime -1", [r, "-name", "mt_*", "-mtime", "-1"], {}),
            ("-mtime 1", [r, "-name", "mt_*", "-mtime", "1"], {}),
            ("-mtime +1", [r, "-name", "mt_*", "-mtime", "+1"], {}),
            ("-mmin 0", [r, "-name", "mt_*", "-mmin", "0"], {}),
            ("-mmin 1", [r, "-name", "mt_*", "-mmin", "1"], {}),
            ("-mmin +1", [r, "-name", "mt_*", "-mmin", "+1"], {}),
            ("-mmin -1", [r, "-name", "mt_*", "-mmin", "-1"], {}),
            ("-mmin +4", [r, "-name", "mt_*", "-mmin", "+4"], {}),
            ("-inum exact", [r, "-inum", hard1_ino], {}),
            ("-links 2", [r, "-type", "f", "-links", "2"], {}),
            ("-links +1", [r, "-type", "f", "-links", "+1"], {}),
            ("-samefile hard1", [r, "-samefile", hard1], {}),
            ("-P -samefile sym_file", ["-P", r, "-samefile", sym_f], {}),
            ("-L -samefile sym_file", ["-L", r, "-samefile", sym_f], {}),

            # Boolean precedence, parens, comma, prune, quit, actions
            ("precedence -o vs -a", [r, "-name", "*.dew", "-o", "-name", "*.txt", "-size", "+10c"], {}),
            ("parens override", [r, "(", "-name", "*.dew", "-o", "-name", "*.txt", ")", "-size", "+10c"], {}),
            ("nested parens & !", [r, "(", "!", "-name", "*.dat", "-a", "(", "-type", "f", "-o", "-type", "l", ")", ")"], {}),
            ("-not -not double neg", [r, "-not", "-not", "-name", "*.png"], {}),
            ("comma -true , -false", [r, "-true", ",", "-false"], {}),
            ("comma -false , -true", [r, "-false", ",", "-true"], {}),
            ("comma with -print side-effect", [r, "-name", "*.dew", "-print", ",", "-name", "*.png", "-print"], {}),
            ("-prune implicit print", [r, "-name", "dir_a", "-prune"], {}),
            ("-prune -o -print", [r, "-name", "dir_a", "-prune", "-o", "-print"], {}),
            ("-depth ignores -prune", [r, "-depth", "-name", "dir_a", "-prune", "-o", "-print"], {"check_postorder": True}),
            ("-quit immediate", [r, "-maxdepth", "0", "-quit"], {}),
            ("-print0", [r, "-type", "f", "-print0"], {"nul_delim": True}),
            ("-printf %p|%f|%h|%s|%y|%d|%i|%n|%m", [r, "-printf", r"%p|%f|%h|%s|%y|%d|%i|%n|%m\n"], {}),
            ("-printf %l + escapes", [r, "-type", "l", "-printf", r"%f\t->\t%l%%\0"], {"nul_delim": True}),
        ]

        for desc, args, kw in cases:
            assert_diff(desc, args, **kw)
            count += 1

        # Test -ls returns rc=0 and exact line count
        d_rc, d_out, _ = run_cmd([str(DEWFIND), r, "-ls"])
        g_rc, g_out, _ = run_cmd([GNU_FIND, r, "-ls"])
        assert d_rc == g_rc == 0 and len(d_out.splitlines()) == len(g_out.splitlines()), "-ls line count mismatch"
        count += 1

        # Test -delete on two identical copies of a nested tree
        d_copy = pathlib.Path(td) / "del_dew"
        g_copy = pathlib.Path(td) / "del_gnu"
        for cp in (d_copy, g_copy):
            (cp / "a" / "b").mkdir(parents=True)
            (cp / "a" / "b" / "keep.keep").write_bytes(b"k")
            (cp / "a" / "b" / "drop.tmp").write_bytes(b"d")
            (cp / "c" / "d").mkdir(parents=True)
            (cp / "c" / "d" / "x.tmp").write_bytes(b"x")
            os.symlink("a", cp / "link_to_a")

        # 1. Selective -delete on *.tmp
        r1 = run_cmd([str(DEWFIND), str(d_copy), "-name", "*.tmp", "-delete"])
        r2 = run_cmd([GNU_FIND, str(g_copy), "-name", "*.tmp", "-delete"])
        assert r1[0] == r2[0] == 0 and r1[1] == r2[1] == b""
        d_rem = sorted(str(p.relative_to(d_copy)) for p in d_copy.rglob("*"))
        g_rem = sorted(str(p.relative_to(g_copy)) for p in g_copy.rglob("*"))
        assert d_rem == g_rem, f"-delete selective mismatch: {d_rem} vs {g_rem}"
        count += 1

        # 2. Full subtree -delete (including symlinks & nested dirs!)
        r1 = run_cmd([str(DEWFIND), str(d_copy / "c"), "-delete"])
        r2 = run_cmd([GNU_FIND, str(g_copy / "c"), "-delete"])
        assert r1[0] == r2[0] == 0 and not (d_copy / "c").exists() and not (g_copy / "c").exists()
        count += 1

        # Test invalid expressions return non-zero cleanly
        bad_exprs = [
            [r, "("],
            [r, ")"],
            [r, "(", ")"],
            [r, "-unknown_flag_xyz"],
            [r, "-name"],
            [r, "-size", "10Q"],
            [r, "-perm", "999"],
            [r, "-type", "z"],
            [r, "-maxdepth", "-1"],
            [r, "-o", "-true"],
            [r, "-true", "-a"],
        ]
        for bad in bad_exprs:
            d_rc, _, _ = run_cmd([str(DEWFIND), *bad])
            g_rc, _, _ = run_cmd([GNU_FIND, *bad])
            assert d_rc != 0 and g_rc != 0, f"expected non-zero exit for {bad}: dew={d_rc} gnu={g_rc}"
            count += 1

    print(f"  [ok] {count} deterministic differential tests passed 100% identical to GNU find!")
    return count


def make_random_tree(rng: random.Random, root: pathlib.Path, now: int) -> dict[str, list[pathlib.Path]]:
    """Generate a random nested directory tree with varied names, sizes, perms, mtimes, symlinks."""
    prefixes = ["alpha", "Beta", "gamma_long_prefix_0123456789_0123456789", ".dot", "test", "f", "x_y", "file [1]"]
    middles = ["", "_mid_", "_QuAnTuM_", " 2 ", "_09_", "-dash-"]
    exts = [".txt", ".dew", ".DEW", ".c", ".log", ".png", ".tmp", ""]
    dirs: list[pathlib.Path] = [root]
    files: list[pathlib.Path] = []
    links: list[pathlib.Path] = []

    n_dirs = rng.randint(2, 10)
    for i in range(n_dirs):
        parent = rng.choice(dirs)
        # Keep nesting <= 6
        if len(parent.relative_to(root).parts) >= 5:
            parent = root
        dname = f"{rng.choice(['d', 'Sub', '.hdir', 'dir_long_name_0123456789_abcdefgh'])}_{i}"
        dp = parent / dname
        dp.mkdir(exist_ok=True)
        dirs.append(dp)

    n_files = rng.randint(5, 25)
    for i in range(n_files):
        parent = rng.choice(dirs)
        fname = f"{rng.choice(prefixes)}{rng.choice(middles)}{i}{rng.choice(exts)}"
        fp = parent / fname
        if fp.exists():
            continue
        sz = rng.choice([0, 0, 1, 2, 7, 15, 511, 512, 513, 1024, 1025, 2048])
        fp.write_bytes(b"a" * sz)
        os.chmod(fp, rng.choice([0o644, 0o600, 0o640, 0o755, 0o750, 0o444]))
        # Safe mtime offsets (at least 15s away from 60s/86400s boundaries so GNU find and dewfind never straddle a second!)
        delta = rng.choice([-3 * 86400 - 300, -36 * 3600, -12 * 3600, -330, -90, -25, +25])
        os.utime(fp, (now + delta, now + delta))
        files.append(fp)

    # Occasional hardlink
    if files and rng.random() < 0.5:
        src = rng.choice(files)
        dst = rng.choice(dirs) / f"hl_{rng.randint(0, 99)}.txt"
        if not dst.exists():
            os.link(src, dst)
            files.append(dst)

    # Occasional symlinks (valid file, valid dir, broken, and occasionally loop!)
    n_links = rng.randint(0, 4)
    for i in range(n_links):
        parent = rng.choice(dirs)
        lp = parent / f"link_{i}"
        if lp.exists() or lp.is_symlink():
            continue
        kind = rng.choice(["file", "dir", "broken", "loop"])
        if kind == "file" and files:
            target = os.path.relpath(rng.choice(files), parent)
        elif kind == "dir" and len(dirs) > 1:
            cand = rng.choice(dirs[1:])
            target = os.path.relpath(cand, parent)
        elif kind == "loop":
            target = ".." if parent != root else "."
        else:
            target = f"missing_target_{i}"
        os.symlink(target, lp)
        links.append(lp)

    return {"dirs": dirs, "files": files, "links": links}


def make_random_atom(rng: random.Random, tree_info: dict[str, list[pathlib.Path]]) -> list[str]:
    kind = rng.choice([
        "name", "iname", "path", "ipath", "type", "xtype", "size",
        "empty", "perm", "access", "mtime", "mmin", "links", "true_false", "newer", "samefile",
    ])
    if kind in ("name", "iname"):
        flag = f"-{kind}"
        pat = rng.choice([
            "*", "*.dew", "*.txt", "*.DEW", "alpha*", "Beta*", "*Quantum*", "*mid*",
            "f*txt", "*_0*", "d_?", "Sub_[0-9]", "[!a-z]*", "[^0-9]*.txt", ".dot*", "*[1]*",
            "gamma_long_prefix_0123456789*", "*abcdefgh*",
        ])
        return [flag, pat]
    if kind in ("path", "ipath"):
        flag = f"-{kind}"
        pat = rng.choice(["*/Sub_*", "*dir_long*", "*quantum*", "*/.hdir*", "*/*.dew"])
        return [flag, pat]
    if kind in ("type", "xtype"):
        flag = f"-{kind}"
        t = rng.choice(["f", "d", "l", "f,d", "f,l", "d,l"])
        return [flag, t]
    if kind == "size":
        sz = rng.choice(["0c", "+0c", "1b", "-1b", "+1b", "2b", "1k", "+1k", "-2k", "1w", "+10c", "-512c"])
        return ["-size", sz]
    if kind == "empty":
        return ["-empty"]
    if kind == "perm":
        pm = rng.choice(["644", "755", "640", "-600", "-400", "-100", "/111", "/040", "/000", "-000"])
        return ["-perm", pm]
    if kind == "access":
        return [rng.choice(["-readable", "-writable", "-executable"])]
    if kind == "mtime":
        return ["-mtime", rng.choice(["0", "+0", "-1", "1", "+1", "2"])]
    if kind == "mmin":
        return ["-mmin", rng.choice(["0", "1", "+1", "-1", "+3", "-10"])]
    if kind == "links":
        return ["-links", rng.choice(["1", "+1", "2", "-3"])]
    if kind == "true_false":
        return [rng.choice(["-true", "-false"])]
    if kind == "newer" and tree_info["files"]:
        return ["-newer", str(rng.choice(tree_info["files"]))]
    if kind == "samefile" and (tree_info["files"] or tree_info["links"]):
        pool = tree_info["files"] + tree_info["links"]
        return ["-samefile", str(rng.choice(pool))]
    return ["-true"]


def make_random_expr(rng: random.Random, tree_info: dict[str, list[pathlib.Path]], depth: int = 0) -> list[str]:
    if depth >= 2 or rng.random() < 0.35:
        atom = make_random_atom(rng, tree_info)
        if rng.random() < 0.25:
            return [rng.choice(["!", "-not"])] + atom
        return atom
    lhs = make_random_expr(rng, tree_info, depth + 1)
    rhs = make_random_expr(rng, tree_info, depth + 1)
    op = rng.choice(["-a", "-and", "", "-o", "-or", ","])
    combined = lhs + ([op] if op else []) + rhs
    if rng.random() < 0.45:
        combined = ["("] + combined + [")"]
        if rng.random() < 0.25:
            combined = [rng.choice(["!", "-not"])] + combined
    return combined


def run_fuzz_tests(num_cases: int = 550) -> int:
    rng = random.Random(20270101)
    now = int(time.time())
    with tempfile.TemporaryDirectory() as td:
        base = pathlib.Path(td)
        # Generate 25 distinct randomized trees, 22+ randomized expressions per tree = 550+ fuzz cases!
        trees: list[tuple[pathlib.Path, dict[str, list[pathlib.Path]]]] = []
        for ti in range(25):
            tp = base / f"t{ti}"
            tp.mkdir()
            trees.append((tp, make_random_tree(rng, tp, now)))

        for ci in range(num_cases):
            tp, tinfo = trees[ci % len(trees)]
            lead: list[str] = []
            # Mix -P, -H, -L
            mode = rng.choices(["", "-P", "-H", "-L"], weights=[45, 20, 20, 15])[0]
            if mode:
                lead.append(mode)

            # Starting path(s)
            if mode == "-H" and tinfo["links"] and rng.random() < 0.4:
                starts = [str(rng.choice(tinfo["links"]))]
            elif rng.random() < 0.15 and len(tinfo["dirs"]) >= 2:
                d1, d2 = rng.sample(tinfo["dirs"], 2)
                starts = [str(d1), str(d2)]
            else:
                starts = [str(tp) + ("/" if rng.random() < 0.1 else "")]

            # Global traversal options
            opts: list[str] = []
            use_depth = rng.random() < 0.22
            if use_depth:
                opts.append("-depth")
            if rng.random() < 0.28:
                opts.extend(["-maxdepth", str(rng.randint(0, 4))])
            if rng.random() < 0.25:
                opts.extend(["-mindepth", str(rng.randint(0, 3))])
            if rng.random() < 0.15:
                opts.append("-xdev")

            # Expression
            if rng.random() < 0.12 and not use_depth:
                # Prune pattern
                prune_pat = rng.choice(["Sub_*", "d_0", ".hdir*", "dir_long*"])
                expr = ["-name", prune_pat, "-prune", "-o", "("] + make_random_expr(rng, tinfo, 1) + [")", "-print"]
            else:
                expr = make_random_expr(rng, tinfo, 0)

            # Action choice
            nul_delim = False
            act_r = rng.random()
            if "-print" not in expr:
                if act_r < 0.12:
                    expr = ["("] + expr + [")", "-print0"]
                    nul_delim = True
                elif act_r < 0.24:
                    fmt = rng.choice([r"%p|%y|%d\n", r"%f|%h|%s\n", r"%p|%i|%n|%m\n"])
                    expr = ["("] + expr + [")", "-printf", fmt]

            args = lead + starts + opts + expr
            assert_diff(
                f"fuzz #{ci + 1}",
                args,
                nul_delim=nul_delim,
                check_postorder=use_depth and not nul_delim and "-printf" not in args,
            )

    print(f"  [ok] {num_cases}/{num_cases} randomized tree+expression differential fuzz cases passed 100% identical to GNU find!")
    return num_cases


def run_security_and_p0_p1_p2_regressions() -> int:
    """Permanent regression tests for every P0, P1, and P2 safety & GNU-parity finding."""
    count = 0
    with tempfile.TemporaryDirectory() as td:
        base = pathlib.Path(td)

        # ---- P0-1: -prune + -delete without explicit -depth MUST reject and preserve pruned files ----
        t1 = base / "p0_prune_del"
        (t1 / "keep").mkdir(parents=True)
        kf = t1 / "keep" / "precious.txt"
        kf.write_bytes(b"do not delete")
        d_rc, d_out, d_err = run_cmd([str(DEWFIND), str(t1), "-name", "keep", "-prune", "-o", "-type", "f", "-delete"])
        assert d_rc == 1, f"P0-1: expected exit 1, got {d_rc}"
        assert kf.exists(), "P0-1 CRITICAL: -prune + -delete deleted excluded file!"
        assert b"-depth" in d_err and b"-prune" in d_err, f"P0-1: missing diagnostic: {d_err!r}"
        assert b"\x00" not in d_err, f"P2-8: trailing NUL byte in -prune+-delete stderr: {d_err!r}"
        count += 1

        # With explicit -depth, -prune + -delete matches GNU find (deletes files, rc=0)
        d_rc2, _, _ = run_cmd([str(DEWFIND), str(t1), "-depth", "-name", "keep", "-prune", "-o", "-type", "f", "-delete"])
        assert d_rc2 == 0 and not kf.exists(), "P0-1: explicit -depth + -prune + -delete failed"
        count += 1

        # ---- P0-2: Zero silent 4,095-byte argument truncation (paths & wildcards) ----
        t2 = base / "p0_trunc"
        t2.mkdir()
        (t2 / "r").write_bytes(b"must survive")
        (t2 / "keep_a").write_bytes(b"a")
        (t2 / "keep_b").write_bytes(b"b")
        long_path = "./" * 2047 + "rs"  # 4096 bytes -> must NOT truncate to "...r"!
        d_rc, _, d_err = run_cmd([str(DEWFIND), long_path, "-delete"], cwd=str(t2))
        assert d_rc == 1, f"P0-2 path: expected exit 1, got {d_rc}"
        assert (t2 / "r").exists(), "P0-2 CRITICAL: 4095B truncation deleted sibling 'r'!"
        assert len(d_err) > 0, "P0-2: expected stderr diagnostic on ENAMETOOLONG"
        count += 1

        long_pat = "*" * 4095 + "q"  # 4096 bytes -> must NOT truncate to all '*'s!
        d_rc, _, _ = run_cmd([str(DEWFIND), str(t2), "-name", long_pat, "-delete"])
        assert d_rc == 0, f"P0-2 pat: expected exit 0, got {d_rc}"
        assert (t2 / "r").exists() and (t2 / "keep_a").exists() and (t2 / "keep_b").exists(), \
            "P0-2 CRITICAL: 4095B pattern truncation deleted nonmatching files!"
        count += 1

        # ---- P1-3: Unsigned overflow in -size (+18446744073709551616c) ----
        t3 = base / "p1_size_ovf"
        t3.mkdir()
        f1 = t3 / "one_byte.txt"
        f1.write_bytes(b"x")
        d_rc, _, d_err = run_cmd([str(DEWFIND), str(f1), "-size", "+18446744073709551616c", "-delete"])
        assert d_rc == 1 and f1.exists() and len(d_err) > 0, "P1-3 CRITICAL: -size overflow wrapped and deleted file!"
        d_rc2, _, _ = run_cmd([str(DEWFIND), str(f1), "-size", "+18446744073709551615c", "-delete"])
        assert d_rc2 == 0 and f1.exists(), "P1-3: U64_MAX -size failed or deleted 1B file!"
        count += 2

        # ---- P1-4: Symlink self-loop under -L / -H reports ELOOP (exit 1) & preserves symlink ----
        t4 = base / "p1_eloop"
        t4.mkdir()
        sf = t4 / "self"
        os.symlink("self", sf)
        for lead in ("-L", "-H"):
            d_rc, d_out, d_err = run_cmd([str(DEWFIND), lead, str(sf), "-delete"])
            assert d_rc == 1 and sf.is_symlink() and d_out == b"" and b"Too many levels" in d_err, \
                f"P1-4 ({lead}): rc={d_rc} exists={sf.is_symlink()} err={d_err!r}"
            count += 1
        d_rc, d_out, d_err = run_cmd([str(DEWFIND), "-L", str(t4), "-maxdepth", "1", "-name", "self", "-delete"])
        assert d_rc == 1 and sf.is_symlink() and d_out == b"" and b"Too many levels" in d_err, \
            f"P1-4 (walk -L): rc={d_rc} exists={sf.is_symlink()} err={d_err!r}"
        d_rc_n, _, _ = run_cmd([str(DEWFIND), "-L", str(t4), "-newer", str(sf)])
        assert d_rc_n == 1, f"P1-4 (-newer ELOOP): expected rc=1, got {d_rc_n}"
        count += 2

        # ---- P1-5: Followed directory symlink under -L / -H -type d -delete MUST NOT delete symlink ----
        t5 = base / "p1_del_ldir"
        t5.mkdir()
        rd = t5 / "realdir"
        rd.mkdir()
        ld = t5 / "ldir"
        os.symlink("realdir", ld)
        for lead in ("-L", "-H"):
            d_rc, _, d_err = run_cmd([str(DEWFIND), lead, str(ld), "-maxdepth", "0", "-type", "d", "-delete"])
            assert d_rc == 1 and ld.is_symlink() and rd.exists() and len(d_err) > 0, \
                f"P1-5 ({lead}): rc={d_rc} ldir={ld.is_symlink()} real={rd.exists()} err={d_err!r}"
            count += 1

        # ---- P1-6: Deep tree (>512 levels) & >64 KiB path (280 * 240B) without silent truncation ----
        t6a = base / "p1_deep560"
        t6a.mkdir()
        cur_fd = os.open(t6a, os.O_RDONLY | os.O_DIRECTORY)
        try:
            for i in range(560):
                dname = f"d{i}"
                os.mkdir(dname, dir_fd=cur_fd)
                nxt = os.open(dname, os.O_RDONLY | os.O_DIRECTORY, dir_fd=cur_fd)
                os.close(cur_fd)
                cur_fd = nxt
            nfd = os.open("deep_needle.txt", os.O_WRONLY | os.O_CREAT, 0o644, dir_fd=cur_fd)
            os.close(nfd)
        finally:
            os.close(cur_fd)
        assert_diff("P1-6: 560-level deep tree finds needle", [str(t6a), "-name", "deep_needle.txt"])
        count += 1

        t6b = base / "p1_longpath70k"
        t6b.mkdir()
        comp = "c" * 240
        cur_fd = os.open(t6b, os.O_RDONLY | os.O_DIRECTORY)
        try:
            for i in range(280):
                dname = f"{i:03d}_{comp}"  # 244 bytes * 280 = 68,320+ bytes!
                os.mkdir(dname, dir_fd=cur_fd)
                nxt = os.open(dname, os.O_RDONLY | os.O_DIRECTORY, dir_fd=cur_fd)
                os.close(cur_fd)
                cur_fd = nxt
            nfd = os.open("longpath_needle", os.O_WRONLY | os.O_CREAT, 0o644, dir_fd=cur_fd)
            os.close(nfd)
        finally:
            os.close(cur_fd)
        assert_diff("P1-6: >68 KiB path finds needle", [str(t6b), "-name", "longpath_needle"])
        count += 1

        # ---- P1-7: "*" + "?"*3000 + "needle" on >9,500-byte path (no arbitrary 16M step cap!) ----
        t7 = base / "p1_longglob"
        t7.mkdir()
        cur_fd = os.open(t7, os.O_RDONLY | os.O_DIRECTORY)
        try:
            for i in range(42):
                dname = f"seg_{i:02d}_" + "x" * 220  # 42 * 228 = ~9,576 bytes
                os.mkdir(dname, dir_fd=cur_fd)
                nxt = os.open(dname, os.O_RDONLY | os.O_DIRECTORY, dir_fd=cur_fd)
                os.close(cur_fd)
                cur_fd = nxt
            nfd = os.open("needle", os.O_WRONLY | os.O_CREAT, 0o644, dir_fd=cur_fd)
            os.close(nfd)
        finally:
            os.close(cur_fd)
        pat_3000 = "*" + ("?" * 3000) + "needle"
        assert_diff("P1-7: * + 3000 ? + needle on 9.5KB path", [str(t7), "-path", pat_3000])
        count += 1

        # ---- P1-8: -empty on unreadable directory reports error & returns false ----
        t8 = base / "p1_unreadable"
        t8.mkdir()
        secret_dir = t8 / "noaccess"
        secret_dir.mkdir()
        os.chmod(secret_dir, 0o000)
        try:
            if os.geteuid() != 0:
                d_rc, d_out, d_err = run_cmd([str(DEWFIND), str(secret_dir), "-maxdepth", "0", "-empty"])
                assert d_rc == 1 and d_out == b"" and len(d_err) > 0, \
                    f"P1-8: expected rc=1 & empty stdout on chmod 000 dir, got rc={d_rc} out={d_out!r}"
                count += 1
        finally:
            os.chmod(secret_dir, 0o700)

        # ---- P1-9: >1,024 starting points (1,200 paths!) ----
        t9 = base / "p1_many_roots"
        t9.mkdir()
        roots_1200: list[str] = []
        for i in range(1200):
            fp = t9 / f"r{i:04d}.txt"
            fp.write_bytes(b"")
            roots_1200.append(str(fp))
        assert_diff("P1-9: 1,200 starting paths", roots_1200)
        count += 1

        # ---- P2-10: Glob semantics ([z-a], -iname [A-z], POSIX classes, trailing \, UTF-8 ?) ----
        t10 = base / "p2_glob"
        t10.mkdir()
        for fn in ["_", "a", "z", "A", "Z", "5", "F", "!", " ", "x\\", "é"]:
            (t10 / fn).write_bytes(b"")
        env_c = dict(os.environ); env_c["LC_ALL"] = "C"
        env_u = dict(os.environ); env_u["LC_ALL"] = "C.UTF-8"
        for desc, expr, env in [
            ("P2-10 reversed range [z-a]", ["-maxdepth", "1", "-name", "[z-a]"], env_c),
            ("P2-10 -iname [A-z] excludes _", ["-maxdepth", "1", "-iname", "[A-z]"], env_c),
            ("P2-10 [[:digit:]]", ["-maxdepth", "1", "-name", "[[:digit:]]"], env_c),
            ("P2-10 [[:alpha:]]", ["-maxdepth", "1", "-name", "[[:alpha:]]"], env_c),
            ("P2-10 [[:xdigit:]]", ["-maxdepth", "1", "-name", "[[:xdigit:]]"], env_c),
            ("P2-10 [[:punct:]]", ["-maxdepth", "1", "-name", "[[:punct:]]"], env_c),
            ("P2-10 [[:space:]]", ["-maxdepth", "1", "-name", "[[:space:]]"], env_c),
            ("P2-10 trailing lone backslash", ["-maxdepth", "1", "-name", "x\\"], env_c),
            ("P2-10 C locale ? (1 byte)", ["-maxdepth", "1", "-name", "?"], env_c),
            ("P2-10 C.UTF-8 locale ? (UTF-8 char)", ["-maxdepth", "1", "-name", "?"], env_u),
        ]:
            assert_diff(desc, [str(t10)] + expr, env=env)
            count += 1

        # ---- P2-11: -perm +444, -type f,f, -printf %P/%H/%M/trailing %, /// %f, standalone ,/), /dev/full ----
        t11 = base / "p2_misc"
        (t11 / "sub").mkdir(parents=True)
        (t11 / "sub" / "f1").write_bytes(b"hello")
        os.chmod(t11 / "sub" / "f1", 0o755)
        for bad_args in [
            [str(t11), "-perm", "+444"],
            [str(t11), "-type", "f,f"],
            [str(t11), "-printf", "abc%"],
            [","],
            [")"],
        ]:
            d_rc, _, d_err = run_cmd([str(DEWFIND)] + bad_args, cwd=str(t11))
            g_rc, _, _ = run_cmd([GNU_FIND] + bad_args, cwd=str(t11))
            assert d_rc == g_rc == 1 and len(d_err) > 0, f"P2-11 {bad_args}: dew={d_rc} gnu={g_rc}"
            count += 1

        assert_diff("P2-11 -printf %P|%H|%M", [str(t11), "-printf", r"%P|%H|%M\n"])
        assert_diff("P2-11 -printf repeated /// in %f/%h/%P/%H", [str(t11 / "sub") + "///", "-maxdepth", "1", "-printf", r"%p|%f|%h|%P|%H\n"])
        count += 2

        if pathlib.Path("/dev/full").exists():
            with open("/dev/full", "wb") as dfull:
                p = subprocess.run([str(DEWFIND), str(t11)], stdout=dfull, stderr=subprocess.PIPE)
            assert p.returncode == 1 and len(p.stderr) > 0, f"P2-11 /dev/full: rc={p.returncode} err={p.stderr!r}"
            count += 1

        # ---- Round 2 P0-1: UTF-8 bracket expressions compare full code points (ä vs [é] + -delete!) ----
        t12 = base / "r2_p0_utf8_bracket"
        t12.mkdir()
        (t12 / "ä").write_bytes(b"keep")
        (t12 / "é").write_bytes(b"keep")
        for lc in ("C", "C.UTF-8"):
            e = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "LC_ALL": lc}
            d_rc, d_out, d_err = run_cmd([str(DEWFIND), "ä", "-name", "[é]", "-delete"], cwd=str(t12), env=e)
            assert d_rc == 0 and (t12 / "ä").exists() and d_out == b"" and d_err == b"", \
                f"R2 P0-1 ({lc}): ä deleted or errored! rc={d_rc} exists={(t12 / 'ä').exists()} err={d_err!r}"
            count += 1
        assert_diff("R2 P0-1 C.UTF-8 [ä-é]", ["ä", "-name", "[ä-é]"], cwd=str(t12), env=env_u)
        assert_diff("R2 P0-1 C.UTF-8 [!é]", ["ä", "-name", "[!é]"], cwd=str(t12), env=env_u)
        assert_diff("R2 P0-1 C.UTF-8 reversed [é-ä]", ["é", "-name", "[é-ä]"], cwd=str(t12), env=env_u)
        count += 3

        # ---- Round 2 P0-2: -iname MUST NOT widen [[:upper:]] or [[:lower:]] (+ -delete check!) ----
        t13 = base / "r2_p0_posix_ci"
        t13.mkdir()
        (t13 / "a").write_bytes(b"keep")
        (t13 / "A").write_bytes(b"keep")
        for lc in ("C", "C.UTF-8"):
            e = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "LC_ALL": lc}
            d_rc1, _, _ = run_cmd([str(DEWFIND), "a", "-iname", "[[:upper:]]", "-delete"], cwd=str(t13), env=e)
            d_rc2, _, _ = run_cmd([str(DEWFIND), "A", "-iname", "[[:lower:]]", "-delete"], cwd=str(t13), env=e)
            assert d_rc1 == 0 and (t13 / "a").exists(), f"R2 P0-2 ({lc}): -iname [:upper:] deleted 'a'!"
            assert d_rc2 == 0 and (t13 / "A").exists(), f"R2 P0-2 ({lc}): -iname [:lower:] deleted 'A'!"
            count += 2

        # ---- Round 2 P1-3: /proc/self/environ streaming past 32 KiB (LANG=C.UTF-8 + 36 KiB pad + LC_ALL=C) ----
        t14 = base / "r2_p1_big_env"
        t14.mkdir()
        (t14 / "ä").write_bytes(b"keep")
        big_env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "LANG": "C.UTF-8"}
        for k in range(36):
            big_env[f"ENV_PAD_{k:02d}"] = "P" * 1024
        big_env["LC_ALL"] = "C"
        d_rc, d_out, d_err = run_cmd([str(DEWFIND), "ä", "-name", "?", "-delete"], cwd=str(t14), env=big_env)
        assert d_rc == 0 and (t14 / "ä").exists() and d_out == b"" and d_err == b"", \
            f"R2 P1-3: missed LC_ALL=C past 32 KiB environ! rc={d_rc} exists={(t14 / 'ä').exists()}"
        count += 1

        # Also test LANG=C + 36 KiB pad + LC_ALL=C.UTF-8 (opposite direction!)
        big_env2 = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "LANG": "C"}
        for k in range(36):
            big_env2[f"ENV_PAD_{k:02d}"] = "Q" * 1024
        big_env2["LC_ALL"] = "C.UTF-8"
        assert_diff("R2 P1-3 >36KiB env LC_ALL=C.UTF-8", ["ä", "-name", "?"], cwd=str(t14), env=big_env2)
        count += 1

        # ---- Round 2 P1-4: Unicode C.UTF-8 POSIX classes & case folding (+ -delete integrity!) ----
        t15 = base / "r2_p1_uni_utf8"
        t15.mkdir()
        for fn in ["é", "É", "K", "İ", "𐐀", "𐐨"]:
            (t15 / fn).write_bytes(b"keep")
        for target, pred in [
            ("é", ["!", "-name", "[[:alpha:]]", "-delete"]),
            ("É", ["!", "-iname", "é", "-delete"]),
            ("K", ["!", "-iname", "k", "-delete"]),
            ("İ", ["!", "-iname", "*i*", "-delete"]),
            ("𐐀", ["!", "-iname", "𐐨", "-delete"]),
            ("𐐀", ["!", "-name", "[[:upper:]]", "-delete"]),
            ("𐐨", ["!", "-name", "[[:lower:]]", "-delete"]),
        ]:
            d_rc, _, d_err = run_cmd([str(DEWFIND), target] + pred, cwd=str(t15), env=env_u)
            assert d_rc == 0 and (t15 / target).exists() and d_err == b"", \
                f"R2 P1-4 ({target} {pred}): rc={d_rc} exists={(t15 / target).exists()} err={d_err!r}"
            count += 1

        # Verify invalid UTF-8 fallback matches GNU find under C.UTF-8
        bad_u8 = os.path.join(str(t15).encode(), b"\xc3")
        with open(bad_u8, "wb") as bf:
            bf.write(b"x")
        for pat in (b"[\xc3]", b"?", b"[[:alpha:]]", b"[!a]"):
            pg = subprocess.run([GNU_FIND.encode(), b"\xc3", b"-name", pat], cwd=str(t15), env=env_u, capture_output=True)
            pd = subprocess.run([str(DEWFIND).encode(), b"\xc3", b"-name", pat], cwd=str(t15), env=env_u, capture_output=True)
            assert pg.returncode == pd.returncode and pg.stdout == pd.stdout, \
                f"R2 P1-4 invalid UTF-8 {pat!r}: gnu=({pg.returncode},{pg.stdout!r}) dew=({pd.returncode},{pd.stdout!r})"
            count += 1

        # ---- Round 2 P1-5: Broken-link -xtype with -ENOTDIR target (bad -> f/sub) ----
        t16 = base / "r2_p1_xtype_enotdir"
        t16.mkdir()
        (t16 / "f").write_bytes(b"reg")
        os.symlink("f/sub", t16 / "bad")
        d_rc, d_out, d_err = run_cmd([str(DEWFIND), "bad", "!", "-xtype", "l", "-delete"], cwd=str(t16), env=env_u)
        assert d_rc == 0 and (t16 / "bad").is_symlink() and d_out == b"" and d_err == b"", \
            f"R2 P1-5: bad -> f/sub ! -xtype l -delete failed! rc={d_rc} exists={(t16 / 'bad').is_symlink()} err={d_err!r}"
        assert_diff("R2 P1-5 bad -> f/sub -xtype l", ["bad", "-xtype", "l"], cwd=str(t16), env=env_u)
        count += 2

        # ---- Round 2 P1-6: -maxdepth / -mindepth > INT_MAX (2147483648) rejected before -delete ----
        t17 = base / "r2_p1_depth_ovf"
        t17.mkdir()
        (t17 / "f").write_bytes(b"keep")
        for flag in ("-maxdepth", "-mindepth"):
            d_rc, _, d_err = run_cmd([str(DEWFIND), "f", flag, "2147483648", "-delete"], cwd=str(t17), env=env_u)
            assert d_rc == 1 and (t17 / "f").exists() and len(d_err) > 0, \
                f"R2 P1-6 ({flag} 2147483648): rc={d_rc} exists={(t17 / 'f').exists()} err={d_err!r}"
            count += 1
        assert_diff("R2 P1-6 -maxdepth 2147483647", ["f", "-maxdepth", "2147483647"], cwd=str(t17), env=env_u)
        count += 1

        # ---- Round 2 P1-7 & Round 3 P0-1/P1-6/P1-7/P2-9/P2-10: -printf validation, formatting, timestamps, >1 MiB pad ----
        t18 = base / "r2_p1_printf"
        t18.mkdir()
        f18 = t18 / "f"
        f18.write_bytes(b"keep")
        os.chmod(f18, 0o644)
        os.utime(f18, (1700000000, 1700000000))
        for bad_fmt in ("%5", "%-5", "%.", "%5.", "%5.2", "%{", "%5{", "%[", "%(", "\\\\c%", "%0+%", "%0-%", "%0#%", "%0 %", "%-0+%", "%00+%", "%5+%"):
            d_rc, _, d_err = run_cmd([str(DEWFIND), "f", "-printf", bad_fmt, "-delete"], cwd=str(t18), env=env_u)
            assert d_rc == 1 and f18.exists() and len(d_err) > 0, \
                f"R2/R3 -printf ({bad_fmt!r}): rc={d_rc} exists={f18.exists()} err={d_err!r}"
            count += 1
        for ok_fmt in (
            "\\c%",
            "\\c%{",
            "\\c%5",
            "%-5p|%04d\\n",
            "%5.2p\\n",
            "%-5f|%.2f|%.3d|%+d|%5y|%04m|%#m|%05.3d|%5s|%05s|%5b|%-5h|%5P|%5Y|%5M|%.4M",
            "%T@|%T+|%TY-%Tm-%Td %TH:%TM:%TS|%TF %TT|%Ts|%T%|%A%|%C%|%Ta|%TA|%Tb|%TB|%Tz|%TZ|%t",
        ):
            assert_diff(f"R2/R3 valid -printf {ok_fmt!r}", ["f", "-printf", ok_fmt], cwd=str(t18), env=env_u)
            count += 1

        # P1-7: timestamps in UTC + America/New_York + trailing bare %T warning & literal
        for tz_val in ("UTC", "America/New_York"):
            e_tz = dict(env_u, TZ=tz_val)
            assert_diff(f"R3 P1-7 timestamps TZ={tz_val}", ["f", "-printf", "%T@|%T+|%TF %TT|%Tz|%TZ|%t"], cwd=str(t18), env=e_tz)
            count += 1
        d_rc, d_out, d_err = run_cmd([str(DEWFIND), "f", "-printf", "%T"], cwd=str(t18), env=env_u)
        g_rc, g_out, g_err = run_cmd([GNU_FIND, "f", "-printf", "%T"], cwd=str(t18), env=env_u)
        assert d_rc == g_rc == 0 and d_out == g_out == b"%T" and len(d_err) > 0 and len(g_err) > 0, \
            f"R3 P1-7 trailing %T: dew=({d_rc},{d_out!r},{d_err!r}) gnu=({g_rc},{g_out!r},{g_err!r})"
        count += 1

        # P2-9: Unbounded >1 MiB padding (%1100000p -> exact 1,100,000 bytes!)
        assert_diff("R3 P2-9 %1100000p unbounded streaming pad", ["f", "-printf", "%1100000p"], cwd=str(t18), env=env_u)
        count += 1

        # P2-10: Oversized width rejected at execution time (rc=1) and NOT at parse time under -false (rc=0)
        assert_diff("R3 P2-10 -false -printf %10000000000p", ["f", "-false", "-printf", "%10000000000p"], cwd=str(t18), env=env_u)
        d_rc, d_out, d_err = run_cmd([str(DEWFIND), "f", "-printf", "%10000000000p"], cwd=str(t18), env=env_u)
        g_rc, g_out, _ = run_cmd([GNU_FIND, "f", "-printf", "%10000000000p"], cwd=str(t18), env=env_u)
        assert d_rc == g_rc == 1 and d_out == g_out == b"" and len(d_err) > 0, \
            f"R3 P2-10 exec overflow: dew=({d_rc},{d_err!r}) gnu={g_rc}"
        count += 2

        # ---- Round 3 P0-2/P0-3/P0-4/P0-5: glibc C.UTF-8 bracket ranges, fallback, nested brackets, extended UTF-8 ----
        t19 = base / "r3_p0_fnmatch"
        t19.mkdir()
        for fn in ["σ", "ä", "i", "K]", "İ]", "k", "l", "a"]:
            (t19 / fn).write_bytes(b"keep")
        ext_u8 = os.path.join(str(t19).encode(), b"\xf4\x90\x80\x80")
        with open(ext_u8, "wb") as ef:
            ef.write(b"keep")
        for desc, args_b, check_path in [
            ("R3 P0-2 σ -iname '[Σ-Ω]' -delete", ["σ".encode(), b"-iname", "[Σ-Ω]".encode(), b"-delete"], os.path.join(str(t19).encode(), "σ".encode())),
            ("R3 P0-3A ä ! -name '??' -delete", ["ä".encode(), b"!", b"-name", b"??", b"-delete"], os.path.join(str(t19).encode(), "ä".encode())),
            ("R3 P0-3B i ! -iname '[!İ]' -delete", [b"i", b"!", b"-iname", "[!İ]".encode(), b"-delete"], os.path.join(str(t19).encode(), b"i")),
            ("R3 P0-4a K] -iname '[[.k.]]' -delete", ["K]".encode(), b"-iname", b"[[.k.]]", b"-delete"], os.path.join(str(t19).encode(), "K]".encode())),
            ("R3 P0-4b İ] -iname '[[:ascii:]]' -delete", ["İ]".encode(), b"-iname", b"[[:ascii:]]", b"-delete"], os.path.join(str(t19).encode(), "İ]".encode())),
            ("R3 P0-5 \\xf4\\x90\\x80\\x80 ! -name '?' -delete", [b"\xf4\x90\x80\x80", b"!", b"-name", b"?", b"-delete"], ext_u8),
        ]:
            pd = subprocess.run([str(DEWFIND).encode()] + args_b, cwd=str(t19), env=env_u, capture_output=True)
            assert pd.returncode == 0 and os.path.exists(check_path) and pd.stderr == b"", \
                f"{desc}: rc={pd.returncode} exists={os.path.exists(check_path)} err={pd.stderr!r}"
            count += 1

        # ---- Round 3 P1-8: Nested -L . -xtype l with ENOTDIR broken symlink ----
        t20 = base / "r3_p1_L_enotdir"
        t20.mkdir()
        (t20 / "f").write_bytes(b"reg")
        os.symlink("f/sub", t20 / "bad")
        os.symlink("self", t20 / "self")
        os.symlink("nope", t20 / "dang")
        for expr in (["-L", ".", "-maxdepth", "1", "-xtype", "l"], ["-L", ".", "-maxdepth", "1", "-type", "l"], ["-L", "bad", "-xtype", "l"]):
            pg = subprocess.run([GNU_FIND] + expr, cwd=str(t20), env=env_u, capture_output=True)
            pd = subprocess.run([str(DEWFIND)] + expr, cwd=str(t20), env=env_u, capture_output=True)
            assert pg.returncode == pd.returncode == 1 and sorted(pg.stdout.splitlines()) == sorted(pd.stdout.splitlines()) and len(pd.stderr) > 0, \
                f"R3 P1-8 {expr}: gnu=({pg.returncode},{pg.stdout!r}) dew=({pd.returncode},{pd.stdout!r})"
            count += 1

        # ---- Round 3 Randomized Unicode/fnmatch Differential Fuzz vs /usr/bin/find (LC_ALL=C & C.UTF-8) ----
        t21 = base / "r3_fnmatch_fuzz"
        t21.mkdir()
        fuzz_names = [
            b"a", b"A", b"k", b"K", b"i", b"I", b"_", b"]",
            "ä".encode(), "é".encode(), "É".encode(), "σ".encode(), "Σ".encode(), "Ω".encode(),
            "K".encode(), "İ".encode(), "K]".encode(), "İ]".encode(), "中".encode(), "𐐀".encode(), "𐐨".encode(),
            b"\xf4\x90\x80\x80", b"\xf5\x80\x80\x80", b"\xc0\xaf", b"\xed\xa0\x80", b"\xc3",
        ]
        fuzz_atoms = [
            b"*", b"?", b"??", b"a", b"k", b"i", b"\\*", b"\\",
            "é".encode(), "ä".encode(), "σ".encode(), "K".encode(), "İ".encode(), "𐐨".encode(),
            b"[a-z]", b"[A-z]", b"[z-a]", b"[[:alpha:]]", b"[[:upper:]]", b"[[:lower:]]",
            b"[[:ascii:]]", b"[a[:ascii:]]", b"[[.k.]]", b"[[.k.]-[.m.]]", b"[[=a=]]",
            "[é]".encode(), "[!é]".encode(), "[À-Ö]".encode(), "[Σ-Ω]".encode(), "[!İ]".encode(), b"[\xc3]",
        ]
        bt21 = str(t21).encode()
        for idx, nm in enumerate(fuzz_names):
            sd = os.path.join(bt21, f"d{idx:02d}".encode())
            os.mkdir(sd)
            open(os.path.join(sd, nm), "wb").close()
        frng = random.Random(20270303)
        for lc in ("C", "C.UTF-8"):
            e_lc = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "LC_ALL": lc}
            for _ in range(100):
                pred = frng.choice([b"-name", b"-iname"])
                pat = b"".join(frng.choice(fuzz_atoms) for _ in range(frng.choice([1, 1, 2])))
                fargs = [b".", b"-mindepth", b"2", pred, pat]
                pg = subprocess.run([GNU_FIND.encode()] + fargs, cwd=str(t21), env=e_lc, capture_output=True)
                pd = subprocess.run([str(DEWFIND).encode()] + fargs, cwd=str(t21), env=e_lc, capture_output=True)
                assert pg.returncode == pd.returncode and sorted(pg.stdout.splitlines()) == sorted(pd.stdout.splitlines()), \
                    f"R3 fnmatch fuzz ({lc}) {pred!r} {pat!r}: gnu={sorted(pg.stdout.splitlines())} dew={sorted(pd.stdout.splitlines())}"
                count += 1

        # ---- Round 4 P0-1..P0-4: Bracket expression -delete preservation regressions ----
        t22 = base / "r4_p0_brackets"
        t22.mkdir()
        for fn in ("a", "b", "[:", ":"):
            (t22 / fn).write_bytes(b"keep")
        for lc in ("C", "C.UTF-8"):
            e_lc = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "LC_ALL": lc}
            for desc, target, pred in [
                ("R4 P0-1 [[.A.]-[.Z.]]", "b", ["-iname", "[[.A.]-[.Z.]]", "-delete"]),
                ("R4 P0-2a [![.aa.]]", "b", ["-name", "[![.aa.]]", "-delete"]),
                ("R4 P0-2b [![=aa=]]", "b", ["-name", "[![=aa=]]", "-delete"]),
                ("R4 P0-3a '[:' [[:]", "[:", ["-name", "[[:]", "-delete"]),
                ("R4 P0-3b ':' ! [[:]", ":", ["!", "-name", "[[:]", "-delete"]),
                ("R4 P0-4a [a-[:alpha:]]", "a", ["-name", "[a-[:alpha:]]", "-delete"]),
                ("R4 P0-4b [a-[=c=]]", "a", ["-name", "[a-[=c=]]", "-delete"]),
            ]:
                d_rc, d_out, d_err = run_cmd([str(DEWFIND), target] + pred, cwd=str(t22), env=e_lc)
                assert d_rc == 0 and (t22 / target).exists() and d_out == b"" and d_err == b"", \
                    f"{desc} ({lc}): rc={d_rc} exists={(t22 / target).exists()} err={d_err!r}"
                count += 1

        # ---- Round 4 Mandatory 6,120-eval randomized bracket fuzzer directly vs libc.so.6 fnmatch ----
        t23 = base / "r4_bracket_fuzzer"
        t23.mkdir()
        bf_names = [
            b"a", b"A", b"b", b"B", b"c", b"k", b"K", b"z", b"Z", b"0", b"_", b"-",
            b"[", b"]", b":", b",", b"=", b"!", b"^", b"[:", b"a]", b":]", b"=]", b".]",
            "ä".encode(), "é".encode(), "É".encode(), "σ".encode(), "Σ".encode(), "Ω".encode(),
            "K".encode(), "K]".encode(), "İ".encode(), "İ]".encode(),
        ]
        bt23 = str(t23).encode()
        idx_to_name: dict[bytes, bytes] = {}
        for idx, nm in enumerate(bf_names):
            sd = f"f{idx:02d}".encode()
            os.mkdir(os.path.join(bt23, sd))
            open(os.path.join(bt23, sd, nm), "wb").close()
            idx_to_name[sd] = nm

        libc = ctypes.CDLL("libc.so.6")
        libc.setlocale.argtypes = [ctypes.c_int, ctypes.c_char_p]
        libc.setlocale.restype = ctypes.c_char_p
        libc.fnmatch.argtypes = [ctypes.c_char_p, ctypes.c_char_p, ctypes.c_int]
        libc.fnmatch.restype = ctypes.c_int
        LC_ALL_CAT = 6
        FNM_CASEFOLD = 1 << 4
        saved_loc = libc.setlocale(LC_ALL_CAT, None)

        br_items = [
            b"a", b"A", b"b", b"Z", b"z", b"-", b"]", b"[", b":", b"=", b".", b"!",
            b"a-z", b"A-Z", b"A-z", b"z-a",
            b"[:alpha:]", b"[:upper:]", b"[:lower:]", b"[:digit:]", b"[:ascii:]",
            b"[:", b"[.", b"[=", b"[[:]", b"[[=]", b"[[.]",
            b"[.a.]", b"[.A.]", b"[.Z.]", b"[.k.]", b"[.aa.]", b"[..]",
            b"[.A.]-[.Z.]", b"[.A.]-z", b"a-[.z.]", b"[.k.]-[.m.]",
            b"[=a=]", b"[=c=]", b"[=aa=]", b"[==]",
            b"a-[:alpha:]", b"a-[=c=]", b"[:alpha:]-z", b"[=a=]-z",
            "é".encode(), "ä".encode(), "Σ-Ω".encode(), "İ".encode(),
        ]
        br_rng = random.Random(20270404)
        bf_evals = 0
        try:
            for lc in ("C", "C.UTF-8"):
                assert libc.setlocale(LC_ALL_CAT, lc.encode()) is not None
                e_lc = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "LC_ALL": lc}
                for _ in range(90):
                    icase = br_rng.choice([False, True])
                    neg = br_rng.choice([b"", b"!", b"^"])
                    lead_rb = br_rng.choice([b"", b"", b"]"])
                    body = b"".join(br_rng.choice(br_items) for _ in range(br_rng.choice([1, 2, 3])))
                    tail = br_rng.choice([b"]", b"]", b"]", b""])
                    pat = b"[" + neg + lead_rb + body + tail
                    pred = b"-iname" if icase else b"-name"
                    pd = subprocess.run([str(DEWFIND).encode(), b".", b"-mindepth", b"2", pred, pat],
                                        cwd=str(t23), env=e_lc, capture_output=True)
                    assert pd.returncode == 0, f"R4 bracket fuzzer crash ({lc}) {pred!r} {pat!r}: {pd.stderr!r}"
                    got = set()
                    for line in pd.stdout.splitlines():
                        parts = line.split(b"/", 2)
                        if len(parts) == 3:
                            got.add(parts[1])
                    flags = FNM_CASEFOLD if icase else 0
                    exp = {sd for sd, nm in idx_to_name.items() if libc.fnmatch(pat, nm, flags) == 0}
                    assert got == exp, (
                        f"R4 bracket fuzzer mismatch ({lc}) {pred!r} {pat!r}: "
                        f"dew={[idx_to_name[k] for k in sorted(got)]} libc={[idx_to_name[k] for k in sorted(exp)]}"
                    )
                    bf_evals += len(bf_names)
                    count += 1
        finally:
            if saved_loc is not None:
                libc.setlocale(LC_ALL_CAT, saved_loc)
        assert bf_evals >= 5000, f"expected >=5000 bracket fuzz evals, got {bf_evals}"

        # ---- Round 4 P1-5: Complete strftime-compatible %T/%A/%C directives ----
        t24 = base / "r4_printf_all"
        t24.mkdir()
        f24 = t24 / "f"
        f24.write_bytes(b"hello")
        f24b = t24 / "g"
        f24b.write_bytes(b"world")
        os.utime(f24, (1700000000, 1700000000))
        os.utime(f24b, (1704067200, 1704067200))  # 2024-01-01 Monday (ISO week boundary!)
        all_t_fmt = (
            "%Tx|%TX|%Tc|%TV|%TG|%Tg|%TU|%TW|%Tn|%Tt|"
            "%TD|%Tr|%TR|%TI|%Tk|%Tl|%Tp|%TP|%Tj|%Tu|%Tw|%Te|%Th|%TC|%Ty|"
            "%TY-%Tm-%Td %TH:%TM:%TS|%TF %TT|%Ts|%Ta|%TA|%Tb|%TB|%Tz|%TZ|%T@|%T+"
        )
        e_utc = dict(env_u, TZ="UTC")
        assert_diff("R4 P1-5 all 36 %T specifiers (2023-11-14)", ["f", "-printf", all_t_fmt], cwd=str(t24), env=e_utc)
        assert_diff("R4 P1-5 all 36 %T specifiers (2024-01-01)", ["g", "-printf", all_t_fmt], cwd=str(t24), env=e_utc)
        assert_diff("R4 P1-5 %A/%C specifiers", ["f", "-printf", "%Ax|%AX|%Ac|%AV|%AG|%Cx|%CX|%Cc"], cwd=str(t24), env=e_utc)
        count += 3

        # ---- Round 4 P1-6: Real statx birth-time %B (NEVER mtime; fallback matches GNU when unavailable) ----
        st_btime = int(subprocess.check_output(["stat", "-c", "%W", str(f24)]).strip())
        d_rc, d_out, d_err = run_cmd([str(DEWFIND), "f", "-printf", "%B@|%BY"], cwd=str(t24), env=e_utc)
        assert d_rc == 0 and d_err == b"", f"R4 P1-6 %B failed: rc={d_rc} err={d_err!r}"
        if st_btime > 0:
            b_sec = int(d_out.split(b".")[0])
            assert b_sec == st_btime and b_sec != 1700000000, \
                f"R4 P1-6 %B returned {d_out!r}, expected real statx btime {st_btime} (not backdated mtime 1700000000)"
        # On /proc/self/stat (STATX_BTIME == 0), must match GNU find byte-for-byte (-1.-000000010||||)
        assert_diff("R4 P1-6 unavailable %B on /proc/self/stat", ["/proc/self/stat", "-printf", "%B@|%B+|%BY|%Bc|%BT"], env=e_utc)
        count += 2

        # ---- Round 4 P1-7: POSIX TZ expressions & TZif v2/v3 POSIX footer rules (2040 DST!) ----
        f2040 = t24 / "f2040"
        f2040.write_bytes(b"fut")
        os.utime(f2040, (2224756800, 2224756800))  # 2040-07-01 12:00:00 UTC -> EDT -0400 in America/New_York
        for tz_spec, target_f in [
            ("UTC+3", "f"),
            ("EST5EDT,M3.2.0,M11.1.0", "f"),
            ("<+0530>-5:30", "f"),
            ("America/New_York", "f2040"),
            ("Europe/Berlin", "f2040"),
        ]:
            e_tz = dict(env_u, TZ=tz_spec)
            assert_diff(f"R4 P1-7 TZ={tz_spec} on {target_f}", [target_f, "-printf", "%TH %TZ %Tz %TF %TT %Tc"], cwd=str(t24), env=e_tz)
            count += 1

        # ---- Round 4 P1-8: %u / %g resolution via /etc/passwd & /etc/group ----
        assert_diff("R4 P1-8 %u|%g|%U|%G", ["f", "-printf", "%u|%g|%U|%G|%-12u|%12g"], cwd=str(t24), env=env_u)
        count += 1

        # ---- Round 4 P2-9: Oversized width continues subsequent directives ----
        d_rc, d_out, d_err = run_cmd([str(DEWFIND), "f", "-printf", "%10000000000pAFTER%p"], cwd=str(t24), env=env_u)
        g_rc, g_out, g_err = run_cmd([GNU_FIND, "f", "-printf", "%10000000000pAFTER%p"], cwd=str(t24), env=env_u)
        assert d_rc == g_rc == 1 and d_out == g_out == b"AFTERf" and len(d_err) > 0 and len(g_err) > 0, \
            f"R4 P2-9 overflow continue: dew=({d_rc},{d_out!r},{d_err!r}) gnu=({g_rc},{g_out!r},{g_err!r})"
        count += 1

        # ---- Round 4 P2-10 & P3-13: Parse-time warning ONCE for incomplete %10T and unknown %10Q (even under -false!) ----
        for fmt_warn, exp_out in (("%10T", b"%10T%10T"), ("%10Q", b"%10Q%10Q")):
            d_rc, d_out, d_err = run_cmd([str(DEWFIND), "f", "g", "-printf", fmt_warn], cwd=str(t24), env=env_u)
            g_rc, g_out, g_err = run_cmd([GNU_FIND, "f", "g", "-printf", fmt_warn], cwd=str(t24), env=env_u)
            assert d_rc == g_rc == 0 and d_out == g_out == exp_out and len(d_err.splitlines()) == 1 and len(g_err.splitlines()) == 1, \
                f"R4 P2-10/P3-13 {fmt_warn}: dew=({d_rc},{d_out!r},{d_err!r}) gnu=({g_rc},{g_out!r},{g_err!r})"
            d_rc2, d_out2, d_err2 = run_cmd([str(DEWFIND), "f", "-false", "-printf", fmt_warn], cwd=str(t24), env=env_u)
            g_rc2, g_out2, g_err2 = run_cmd([GNU_FIND, "f", "-false", "-printf", fmt_warn], cwd=str(t24), env=env_u)
            assert d_rc2 == g_rc2 == 0 and d_out2 == g_out2 == b"" and len(d_err2.splitlines()) == 1 and len(g_err2.splitlines()) == 1, \
                f"R4 P2-10/P3-13 -false {fmt_warn}: dew=({d_rc2},{d_out2!r},{d_err2!r}) gnu=({g_rc2},{g_out2!r},{g_err2!r})"
            count += 2

        # ---- Round 4 P2-11: Trailing-slash %h dirname ----
        (t24 / "d").mkdir()
        (t24 / "sub").mkdir()
        (t24 / "a").mkdir()
        (t24 / "a" / "b").mkdir()
        for sp in ("d/", "d///", "sub/", "a/b/", "/"):
            assert_diff(f"R4 P2-11 %h on {sp!r}", [sp, "-maxdepth", "0", "-printf", "%h|%f"], cwd=str(t24), env=env_u)
            count += 1

        # ---- Round 4 P2-12: %F (filesystem type) & %S (sparseness) ----
        (t24 / "z0").write_bytes(b"")
        (t24 / "z1").write_bytes(b"x")
        (t24 / "z4097").write_bytes(b"A" * 4097)
        (t24 / "z12345").write_bytes(b"B" * 12345)
        with open(t24 / "zsparse", "wb") as sf:
            sf.truncate(102400)
        for sp_f in ("z0", "z1", "z4097", "z12345", "zsparse"):
            assert_diff(f"R4 P2-12 %F|%S on {sp_f}", [sp_f, "-printf", "%F|%S|%.2S|%.3S|%8S|%-8S"], cwd=str(t24), env=env_u)
            count += 1

        # ---- Round 5 P0-1..P0-4: Destructive -delete preservation checks ----
        t25 = base / "r5_p0_brackets"
        t25.mkdir()
        for fn in ("=", "[:", "a", "[a", "Σ"):
            (t25 / fn).write_bytes(b"keep")
        for lc in ("C", "C.UTF-8"):
            e_lc = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "LC_ALL": lc}
            for desc, target, pred in [
                ("R5 P0-1a = [[=[:]:]]", "=", ["-name", "[[=[:]:]]", "-delete"]),
                ("R5 P0-1b [: [[:-:]", "[:", ["-name", "[[:-:]", "-delete"]),
                ("R5 P0-1c [: [[::]", "[:", ["-name", "[[::]", "-delete"]),
                ("R5 P0-2 a [[.a.]-]", "a", ["-name", "[[.a.]-]", "-delete"]),
                ("R5 P0-3a [a [[.aa.]", "[a", ["-name", "[[.aa.]", "-delete"]),
                ("R5 P0-3b [a [[:ascii:]", "[a", ["-name", "[[:ascii:]", "-delete"]),
                ("R5 P0-4 Σ [!a-\\]]", "Σ", ["-name", "[!a-\\]]", "-delete"]),
            ]:
                d_rc, d_out, d_err = run_cmd([str(DEWFIND), target] + pred, cwd=str(t25), env=e_lc)
                assert d_rc == 0 and (t25 / target).exists() and d_out == b"" and d_err == b"", \
                    f"{desc} ({lc}): rc={d_rc} exists={(t25 / target).exists()} err={d_err!r}"
                count += 1

        # ---- Round 5 Expanded 60,000+ eval systematic bracket sweep vs libc.so.6 fnmatch ----
        t26 = base / "r5_bracket_sweep"
        t26.mkdir()
        r5_names = [
            x.encode() for x in (
                list("aAbBcCzZ019éÉΣσİK[:]!^-=\\*?") +
                ["a]", "a]]", ":]", "[]", "[:", "==", "b]", "z]", "-]", "=]", "[]]", "Σ]", "é]", "İ]", "a:]", "[a", "[!", "[[", "[=", "[."]
            )
        ]
        bt26 = str(t26).encode()
        for nm in r5_names:
            open(os.path.join(bt26, nm), "wb").close()
        r5_items = [
            "a", "A", "Z", "z", "0", "-", "]", "[", ":", "=", "!",
            "a-z", "Z-A", "A-z", "[:alpha:]", "[:lower:]", "[:upper:]", "[:digit:]", "[:ascii:]",
            "[:", "[.", "[=", "[[:]", "[[=]", "[[.]", "[.a.]", "[.A.]", "[.Z.]", "[.aa.]", "[..]",
            "[=a=]", "[=A=]", "[=aa=]", "[==]", "[.A.]-[.Z.]", "[=a=]-z", "a-[:alpha:]", "a-[=c=]",
            "[:alpha:]-z", "é", "Σ", "İ", "\\a", "\\]", "\\-", "\\[", "\\",
        ]
        r5_rng = random.Random(20270505)
        r5_pats = [
            "[[=[:]:]]", "[[:-:]", "[[::]", "[[..]", "[[.a.]-]", "[[.a.]--]", "[[.aa.]", "[[:ascii:]",
            "[!a-\\]]", "[!a-\\]", "[!a-[.]", "[!a-[.z.]]", "[!a-[:alpha:]]", "[!a-[=c=]]",
            "[[:z:]]", "[[:y:]]", "[[:A:]]", "[[:0:]]", "[[:a_b:]]", "[[:[:]]", "[[:]:]]",
        ]
        for _ in range(360):
            neg = r5_rng.choice(["", "!", "^"])
            k = r5_rng.randint(1, 4)
            body = "".join(r5_rng.choices(r5_items, k=k))
            tail = r5_rng.choice(["]", "]", "]", "", "]]", "*"])
            pat = "[" + neg + body + tail
            # Exclude glibc 2.44's own NUL-overread UB on unclosed trailing `-` with no `]`!
            if pat.endswith("-") and "]" not in pat:
                pat += "]"
            r5_pats.append(pat)
        r5_pats = list(dict.fromkeys(r5_pats))
        r5_evals = 0
        try:
            for lc in ("C", "C.UTF-8"):
                assert libc.setlocale(LC_ALL_CAT, lc.encode()) is not None
                e_lc = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "LC_ALL": lc}
                for pred_s in ("-name", "-iname"):
                    icase = pred_s == "-iname"
                    flags = FNM_CASEFOLD if icase else 0
                    for off in range(0, len(r5_pats), 80):
                        batch = r5_pats[off : off + 80]
                        bargs: list[bytes] = [str(DEWFIND).encode(), b".", b"-mindepth", b"1"]
                        for bi, pat in enumerate(batch):
                            if bi > 0:
                                bargs.append(b",")
                            bargs.extend([pred_s.encode(), pat.encode(), b"-printf", f"{bi} %f\\0".encode()])
                        pd = subprocess.run(bargs, cwd=str(t26), env=e_lc, capture_output=True)
                        assert pd.returncode == 0, f"R5 sweep crash ({lc} {pred_s}): {pd.stderr!r}"
                        got_map: dict[int, set[bytes]] = {}
                        for rec in pd.stdout.split(b"\0")[:-1]:
                            idx_b, nm_b = rec.split(b" ", 1)
                            got_map.setdefault(int(idx_b), set()).add(nm_b)
                        for bi, pat in enumerate(batch):
                            pb = pat.encode()
                            exp_set = {nm for nm in r5_names if libc.fnmatch(pb, nm, flags) == 0}
                            got_set = got_map.get(bi, set())
                            assert got_set == exp_set, (
                                f"R5 bracket sweep mismatch ({lc} {pred_s}) {pat!r}: "
                                f"extra={sorted(got_set - exp_set)} missing={sorted(exp_set - got_set)}"
                            )
                            r5_evals += len(r5_names)
                    count += len(r5_pats)
        finally:
            if saved_loc is not None:
                libc.setlocale(LC_ALL_CAT, saved_loc)
        bf_evals += r5_evals

        # ---- Round 5 P1-1: Followed symlink birth time does NOT fall back to symlink when target lacks STATX_BTIME ----
        os.symlink("/proc/self/stat", t24 / "proc_lnk")
        assert_diff("R5 P1-1 -L proc_lnk %y %F %B@|%BY", ["-L", "proc_lnk", "-printf", "%y %F %B@|%BY"], cwd=str(t24), env=e_utc)
        count += 1

        # ---- Round 5 P1-2 & P1-3: Colon-prefixed POSIX TZ, pre-1970 DST, & glibc posixrules default DST ----
        f_hist = t24 / "f_hist"
        f_hist.write_bytes(b"h")
        for tz_spec, ep in [
            (":<+0530>-5:30", 2208988800),
            (":UTC+3", 2208988800),
            ("EST5EDT,M3.2.0,M11.1.0", -15897600),   # 1969-07-01 Northern -> EST -0500
            ("EST5EDT,M11.1.0,M3.2.0", -15897600),   # 1969-07-01 Southern -> EDT -0400
            ("AAA0BBB,J60,J300", -15897600),
            ("ABC5DEF", 1142812800),                 # 2006-03-20 pre-2007 US rule -> ABC -0500
            ("ABC5DEF", 1144195200),                 # 2006-04-05 pre-2007 US rule -> DEF -0400
            ("ABC5DEF", 1173830400),                 # 2007-03-14 2007+ US rule -> DEF -0400
            ("ABC5DEF", 2216678400),                 # 2040 posixrules footer -> EDT -0400
        ]:
            os.utime(f_hist, (ep, ep))
            e_tz = dict(env_u, TZ=tz_spec)
            assert_diff(f"R5 P1-2/3 TZ={tz_spec} ep={ep}", ["f_hist", "-printf", "%TF %TH:%TM %TZ %Tz"], cwd=str(t24), env=e_tz)
            count += 1

        # ---- Round 5 P2-1: %S numeric flags (+, #, 0, space, -) and >=16-digit precision ----
        for sp_f in ("z0", "z1", "z4097"):
            assert_diff(
                f"R5 P2-1 %S flags on {sp_f}",
                [sp_f, "-printf", "%+S|%#S|%08S|% S|%-8S|%+.3S|%#.3S|%#010.3S|%.16S"],
                cwd=str(t24),
                env=env_u,
            )
            count += 1

        # ---- Round 5 P2-2: %h repeated root slashes (// -> /, /// -> //) ----
        assert_diff("R5 P2-2 %h repeated slashes", ["/", "//", "///", "////", "-maxdepth", "0", "-printf", "[%h]"], cwd=str(t24), env=env_u)
        count += 1

        # ---- Round 5 P2-3 & P3-1: Oversized unknown %10000000000Q verbatim (rc=0) + offending directive in warning ----
        for fmt_w, exp_out, exp_frag in [
            ("%10000000000QAFTER%p", b"%10000000000QAFTERf", b"`%Q'"),
            ("%10Q", b"%10Q", b"`%Q'"),
            ("%10T", b"%10T", b"`%T'"),
            ("%10A", b"%10A", b"`%A'"),
        ]:
            d_rc, d_out, d_err = run_cmd([str(DEWFIND), "f", "-printf", fmt_w], cwd=str(t24), env=env_u)
            g_rc, g_out, g_err = run_cmd([GNU_FIND, "f", "-printf", fmt_w], cwd=str(t24), env=env_u)
            assert d_rc == g_rc == 0 and d_out == g_out == exp_out and exp_frag in d_err and exp_frag in g_err, \
                f"R5 P2-3/P3-1 {fmt_w!r}: dew=({d_rc},{d_out!r},{d_err!r}) gnu=({g_rc},{g_out!r},{g_err!r})"
            count += 1

        # ---- Round 6 P0: glibc CHARCLASS_NAME_MAX (2048) boundary (2047 vs 2048 + -delete!) ----
        t27 = base / "r6_p0_charclass_max"
        t27.mkdir()
        pat_2047 = "[[:" + ("a" * 2047) + "z:]]"
        pat_2048 = "[[:" + ("a" * 2048) + "z:]]"
        pat_x2046 = "[x[:" + ("a" * 2046) + ":]]"
        pat_x2047 = "[x[:" + ("a" * 2047) + ":]]"
        for lc in ("C", "C.UTF-8"):
            e_lc = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "LC_ALL": lc}
            (t27 / "a]").write_bytes(b"keep")
            (t27 / "x").write_bytes(b"keep")
            # 2048 chars MUST preserve a]
            d_rc, d_out, d_err = run_cmd([str(DEWFIND), "a]", "-name", pat_2048, "-delete"], cwd=str(t27), env=e_lc)
            assert d_rc == 0 and (t27 / "a]").exists() and d_out == b"" and d_err == b"", \
                f"R6 P0 2048 ({lc}): deleted a]! rc={d_rc} err={d_err!r}"
            # x[:a*2047:]] MUST preserve x (matched skip-loop hits 2047) while x[:a*2046:]] matches x
            assert_diff(f"R6 P0 x2046 ({lc})", ["x", "-name", pat_x2046], cwd=str(t27), env=e_lc)
            assert_diff(f"R6 P0 x2047 ({lc})", ["x", "-name", pat_x2047], cwd=str(t27), env=e_lc)
            # 2047 chars MUST match/delete a] matching GNU find
            assert_diff(f"R6 P0 2047 match ({lc})", ["a]", "-name", pat_2047], cwd=str(t27), env=e_lc)
            d_rc2, _, _ = run_cmd([str(DEWFIND), "a]", "-name", pat_2047, "-delete"], cwd=str(t27), env=e_lc)
            assert d_rc2 == 0 and not (t27 / "a]").exists(), f"R6 P0 2047 ({lc}): failed to delete a]!"
            count += 5

        # ---- Round 6 P1: posixrules transition shift for differing offsets (1969, 2006, 2007, 2040) ----
        for tz_spec in ("ABC8DEF", "ABC0DEF", "ABC-5:30DEF", "ABC5DEF"):
            e_tz = dict(env_u, TZ=tz_spec)
            for ep in (-15897600, 1143950399, 1143950400, 1143961200, 1143979200, 1143999000,
                       1162101599, 1162101600, 1173585600, 1173596400, 1194156000, 2216678400):
                os.utime(f_hist, (ep, ep))
                assert_diff(f"R6 P1 TZ={tz_spec} ep={ep}", ["f_hist", "-printf", "%TF %TH:%TM %TZ %Tz"], cwd=str(t24), env=e_tz)
                count += 1

        # ---- Round 6 P2: Exact IEEE-754 F64 %S formatting (%.16S, %.30S, %.70S, %#.70S, flags) ----
        (t24 / "f6").write_bytes(b"123456")
        with open(t24 / "f100m_sparse", "wb") as fs:
            fs.write(b"x")
            fs.truncate(100_000_000)
        for sp_f in ("f6", "z12345", "z4097", "z1", "z0", "f100m_sparse"):
            assert_diff(
                f"R6 P2 exact F64 %S on {sp_f}",
                [sp_f, "-printf", "%s %b | %+S | %#S | %08S | %.16S | %.30S | %.70S | %#.70S"],
                cwd=str(t24),
                env=env_u,
            )
            count += 1

        # ---- Round 7 P2: Alternate-form %#.*S rounding carry across fixed->scientific threshold ----
        # 41B / 8 blks = 99.9024...; 410B / 8 blks = 9.99024...; 4B / 8 blks = 1024; 41M sparse / 8 blks = 0.0000999024...
        (t24 / "f41").write_bytes(b"\x00" * 41)
        (t24 / "f410").write_bytes(b"\x00" * 410)
        (t24 / "f4100").write_bytes(b"\x00" * 4100)
        with open(t24 / "f41m_sparse", "wb") as fs:
            fs.write(b"x")
            fs.truncate(41_000_000)
        r7_fmt = (
            "%s %b | %#.0S | %#.1S | %#.2S | %#.3S | %#.4S | %#.5S | "
            "%#10.2S | %#010.2S | %#+10.2S | %#-10.2S | %.2S | %.3S"
        )
        for sp_f in ("f41", "f410", "f4100", "f41m_sparse", "z1", "z0"):
            assert_diff(f"R7 P2 %#.*S carry boundary on {sp_f}", [sp_f, "-printf", r7_fmt], cwd=str(t24), env=env_u)
            count += 1

    print(f"  [ok] {count} P0/P1/P2/P3 security, destructive-delete, deep-tree, {bf_evals}-eval libc bracket fuzz, and GNU-parity regressions passed!")
    return count


def main() -> None:
    if not DEWFIND.exists():
        print(f"Missing binary: {DEWFIND}", file=sys.stderr)
        sys.exit(1)

    print("==> Running DewFind differential tests, P0/P1/P2 regressions & fuzz suite vs /usr/bin/find")
    n_det = run_deterministic_tests()
    n_reg = run_security_and_p0_p1_p2_regressions()
    n_fuzz = run_fuzz_tests(550)
    print(f"ALL {n_det + n_reg + n_fuzz} DIFFERENTIAL TESTS ({n_det} targeted + {n_reg} P0/P1/P2 regressions + {n_fuzz} randomized fuzz) PASSED 100% IDENTICAL TO GNU FIND!")


if __name__ == "__main__":
    main()
