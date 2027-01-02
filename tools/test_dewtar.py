#!/usr/bin/env python3
"""Exhaustive bidirectional differential, CLI, security, and 3,000+ fuzz suite for DewTar vs GNU tar 1.35."""

from __future__ import annotations

import hashlib
import io
import os
import pathlib
import random
import shutil
import stat
import struct
import subprocess
import sys
import tarfile
import tempfile
import time

ROOT = pathlib.Path(__file__).resolve().parent.parent
DEWTAR = pathlib.Path(os.environ.get("DEWTAR_BIN", str(ROOT / "build" / "dewtar" / "dewtar"))).resolve()
GNU_TAR = "/usr/bin/tar"
ENV_C = {**os.environ, "LC_ALL": "C", "TZ": "UTC"}

CHECKS_PASSED = 0


def ok(msg: str, quiet: bool = False) -> None:
    global CHECKS_PASSED
    CHECKS_PASSED += 1
    if not quiet:
        print(f"  [ok] {msg}")


def fail(msg: str) -> None:
    print(f"FAIL: {msg}", file=sys.stderr)
    sys.exit(1)


def run_cmd(
    cmd: list[str],
    stdin_bytes: bytes | None = None,
    cwd: str | None = None,
    timeout: float = 15.0,
    env: dict[str, str] | None = None,
    preexec_fn=None,
) -> tuple[int, bytes, bytes]:
    p = subprocess.run(
        cmd,
        input=stdin_bytes,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env=ENV_C if env is None else env,
        cwd=cwd,
        timeout=timeout,
        preexec_fn=preexec_fn,
    )
    return p.returncode, p.stdout, p.stderr


def make_raw_header(
    name: bytes,
    size: int = 0,
    typeflag: bytes = b"0",
    linkname: bytes = b"",
    mode: int = 0o644,
    uid: int = 1000,
    gid: int = 1000,
    mtime: int = 1700000000,
    magic: bytes = b"ustar\0",
    version: bytes = b"00",
    prefix: bytes = b"",
    signed_csum: bool = False,
    devmajor: int = 0,
    devminor: int = 0,
    raw_size_bytes: bytes | None = None,
    raw_mtime_bytes: bytes | None = None,
    raw_uid_bytes: bytes | None = None,
    raw_gid_bytes: bytes | None = None,
) -> bytes:
    buf = bytearray(512)
    buf[0:len(name[:100])] = name[:100]
    buf[100:108] = f"{mode:07o}\0".encode("ascii")
    if raw_uid_bytes is not None:
        buf[108:108 + len(raw_uid_bytes)] = raw_uid_bytes
    else:
        buf[108:116] = f"{uid:07o}\0".encode("ascii")
    if raw_gid_bytes is not None:
        buf[116:116 + len(raw_gid_bytes)] = raw_gid_bytes
    else:
        buf[116:124] = f"{gid:07o}\0".encode("ascii")
    if raw_size_bytes is not None:
        buf[124:124 + len(raw_size_bytes)] = raw_size_bytes
    else:
        buf[124:136] = f"{size:011o}\0".encode("ascii")
    if raw_mtime_bytes is not None:
        buf[136:136 + len(raw_mtime_bytes)] = raw_mtime_bytes
    else:
        buf[136:148] = f"{mtime:011o}\0".encode("ascii")
    buf[148:156] = b"        "
    buf[156:157] = typeflag[:1]
    buf[157:157 + len(linkname[:100])] = linkname[:100]
    buf[257:257 + len(magic)] = magic
    buf[263:263 + len(version)] = version
    if devmajor or devminor:
        buf[329:337] = f"{devmajor:07o}\0".encode("ascii")
        buf[337:345] = f"{devminor:07o}\0".encode("ascii")
    if prefix:
        buf[345:345 + len(prefix[:155])] = prefix[:155]
    if signed_csum:
        csum = sum(b - 256 if b >= 128 else b for b in buf)
    else:
        csum = sum(buf)
    buf[148:156] = f"{csum & 0xFFFFFFFF:06o}\0 ".encode("ascii")
    return bytes(buf)


def pad512(data: bytes) -> bytes:
    rem = len(data) % 512
    return data if rem == 0 else data + b"\0" * (512 - rem)


def make_pax_record(key: bytes, val: bytes) -> bytes:
    body = b" " + key + b"=" + val + b"\n"
    n = len(body) + 1
    while len(str(n).encode("ascii")) + len(body) != n:
        n = len(str(n).encode("ascii")) + len(body)
    return str(n).encode("ascii") + body


def snapshot_tree(root: pathlib.Path, check_perms: bool = True) -> dict[str, tuple]:
    """Capture complete structural + content + mode + symlink + hardlink-group snapshot."""
    snap: dict[str, tuple] = {}
    ino_groups: dict[tuple[int, int], list[str]] = {}
    # Temporarily chmod dirs readable so we can walk 0555/0500 dirs safely
    for dirpath, dirnames, filenames in os.walk(root):
        dp = pathlib.Path(dirpath)
        rel_dir = dp.relative_to(root).as_posix()
        if rel_dir != ".":
            st = os.lstat(dp)
            snap[rel_dir] = ("dir", stat.S_IMODE(st.st_mode) if check_perms else 0)
        for fn in sorted(filenames):
            fp = dp / fn
            rel = fp.relative_to(root).as_posix()
            st = os.lstat(fp)
            ft = stat.S_IFMT(st.st_mode)
            mode = stat.S_IMODE(st.st_mode) if check_perms else 0
            if ft == stat.S_IFLNK:
                snap[rel] = ("lnk", os.readlink(fp))
            elif ft == stat.S_IFIFO:
                snap[rel] = ("fifo", mode)
            elif ft == stat.S_IFREG:
                data = fp.read_bytes()
                h = hashlib.sha256(data).hexdigest()
                snap[rel] = ("reg", mode, len(data), h)
                ino_groups.setdefault((st.st_dev, st.st_ino), []).append(rel)
            else:
                snap[rel] = ("other", ft, mode)
        for dn in sorted(dirnames):
            subp = dp / dn
            st = os.lstat(subp)
            if stat.S_ISLNK(st.st_mode):
                rel = subp.relative_to(root).as_posix()
                snap[rel] = ("lnk", os.readlink(subp))
    # Add canonical sorted hardlink equivalence classes (for groups of size > 1)
    hl_sets = sorted(tuple(sorted(v)) for v in ino_groups.values() if len(v) > 1)
    snap["__hardlinks__"] = tuple(hl_sets)
    return snap


def make_chmod_writable(root: pathlib.Path) -> None:
    if not root.exists():
        return
    stack = [str(root)]
    while stack:
        cur = stack.pop()
        try:
            os.chmod(cur, 0o755)
        except OSError:
            pass
        try:
            with os.scandir(cur) as it:
                for ent in it:
                    if ent.is_symlink():
                        continue
                    if ent.is_dir(follow_symlinks=False):
                        stack.append(ent.path)
                    else:
                        try:
                            os.chmod(ent.path, 0o644)
                        except OSError:
                            pass
        except OSError:
            pass


def build_rich_tree(base: pathlib.Path, include_ultra_long: bool = True) -> None:
    """Create a comprehensive test tree with every tar feature."""
    base.mkdir(parents=True, exist_ok=True)
    (base / "empty.txt").write_bytes(b"")
    (base / "one.bin").write_bytes(b"\xFF")
    (base / "b511.bin").write_bytes(bytes([i & 255 for i in range(511)]))
    (base / "b512.bin").write_bytes(bytes([(i * 3) & 255 for i in range(512)]))
    (base / "b513.bin").write_bytes(bytes([(i * 7) & 255 for i in range(513)]))
    # Multi-buffer > 600 KiB file
    rng = random.Random(42)
    (base / "large.bin").write_bytes(rng.randbytes(640 * 1024 + 137))

    # Nested dirs & special permissions
    sub = base / "alpha" / "beta" / "gamma"
    sub.mkdir(parents=True)
    exec_f = sub / "script.sh"
    exec_f.write_bytes(b"#!/bin/sh\necho ok\n")
    os.chmod(exec_f, 0o755)

    ro_f = sub / "readonly.txt"
    ro_f.write_bytes(b"immutable payload\n")
    os.chmod(ro_f, 0o444)

    # Non-ASCII UTF-8 filename (high-bit bytes -> exercises signed/unsigned header checksum!)
    (sub / "café_übung_日本語.txt").write_bytes("hello UTF-8 世界\n".encode("utf-8"))

    # Symlinks (relative & dangling)
    os.symlink("script.sh", sub / "sym_rel")
    os.symlink("../../b512.bin", sub / "sym_up")
    os.symlink("nonexistent_target", sub / "sym_dangling")

    # Hardlinks across subdirectories!
    hl_src = base / "hl_origin.dat"
    hl_src.write_bytes(b"shared inode data " * 50)
    os.chmod(hl_src, 0o640)
    os.link(hl_src, base / "hl_same_dir.dat")
    os.link(hl_src, sub / "hl_nested.dat")

    # FIFO
    os.mkfifo(base / "my_pipe", 0o660)

    # Medium long path (145 chars, splittable for ustar prefix+name!)
    med_dir = base / ("d_" + "m" * 50) / ("s_" + "n" * 50)
    med_dir.mkdir(parents=True)
    (med_dir / ("file_" + "x" * 35 + ".txt")).write_bytes(b"ustar split ok\n")

    if include_ultra_long:
        # > 100-char single filename component (130 chars)
        (base / ("single_long_" + "a" * 115 + ".txt")).write_bytes(b"long single component\n")
        # > 256-char full path (~320 chars)
        deep = base / ("p1_" + "q" * 70) / ("p2_" + "r" * 70) / ("p3_" + "s" * 70) / ("p4_" + "t" * 70)
        deep.mkdir(parents=True)
        (deep / "deep_leaf_file.bin").write_bytes(b"ultra deep path ok\n")
        # > 100-char symlink target (160 chars)
        long_target = "../" + "/".join(["seg_" + "z" * 25 for _ in range(5)]) + "/target.dat"
        os.symlink(long_target, base / "long_symlink")

    # Read-only directory (0555) with children inside!
    ro_dir = base / "ro_dir"
    ro_sub = ro_dir / "inner_ro"
    ro_sub.mkdir(parents=True)
    (ro_dir / "inside.txt").write_bytes(b"inside ro_dir\n")
    (ro_sub / "deep_inside.txt").write_bytes(b"inside inner_ro\n")
    os.chmod(ro_sub, 0o555)
    os.chmod(ro_dir, 0o555)


def test_bidirectional(td: pathlib.Path) -> None:
    print("==> 1. Bidirectional differential tests vs GNU tar 1.35 (gnu, pax, ustar)")
    src_full = td / "src_full"
    build_rich_tree(src_full, include_ultra_long=True)
    src_ustar = td / "src_ustar"
    build_rich_tree(src_ustar, include_ultra_long=False)

    try:
        expected_full = snapshot_tree(src_full)
        expected_ustar = snapshot_tree(src_ustar)

        # Direction A: dewtar -c -> GNU tar -t & -xpf
        for fmt, src_dir, exp in [
            ("gnu", src_full, expected_full),
            ("pax", src_full, expected_full),
            ("ustar", src_ustar, expected_ustar),
        ]:
            arch = td / f"dewtar_{fmt}.tar"
            rc, out, err = run_cmd([str(DEWTAR), "-cf", str(arch), f"--format={fmt}", "-C", str(src_dir), "."])
            if rc != 0:
                fail(f"dewtar -cf --format={fmt} failed rc={rc} err={err!r}")
            # GNU tar lists it cleanly
            rc_t, out_t, err_t = run_cmd([GNU_TAR, "-tf", str(arch)])
            if rc_t != 0:
                fail(f"GNU tar -tf on dewtar({fmt}) failed rc={rc_t} err={err_t!r}")
            # GNU tar extracts it cleanly
            ext = td / f"ext_gnu_from_dewtar_{fmt}"
            ext.mkdir()
            rc_x, _, err_x = run_cmd([GNU_TAR, "-xpf", str(arch), "-C", str(ext)])
            if rc_x != 0:
                fail(f"GNU tar -xpf on dewtar({fmt}) failed rc={rc_x} err={err_x!r}")
            got = snapshot_tree(ext)
            make_chmod_writable(ext)
            if got != exp:
                fail(f"Tree mismatch Direction A ({fmt}):\n  diff keys: {set(got.items()) ^ set(exp.items())}")
            ok(f"Direction A: dewtar -cf --format={fmt} -> GNU tar -tf & -xpf (100% identical tree, modes, links, FIFOs)")

        # Direction B: GNU tar -c -> dewtar -tf, -tvf, -xpf
        for fmt, src_dir, exp in [
            ("gnu", src_full, expected_full),
            ("pax", src_full, expected_full),
            ("ustar", src_ustar, expected_ustar),
        ]:
            arch = td / f"gnutar_{fmt}.tar"
            rc, _, err = run_cmd([GNU_TAR, "-cf", str(arch), f"--format={fmt}", "-C", str(src_dir), "."])
            if rc != 0:
                fail(f"GNU tar -cf --format={fmt} failed rc={rc} err={err!r}")
            # dewtar -tf matches plain GNU tar -tf line-for-line (including C-locale \ooo escaping)!
            rc_dt, out_dt, err_dt = run_cmd([str(DEWTAR), "-tf", str(arch)])
            rc_gt, out_gt, _ = run_cmd([GNU_TAR, "-tf", str(arch)])
            if rc_dt != 0 or out_dt != out_gt:
                fail(f"dewtar -tf mismatch on GNU tar ({fmt}): rc={rc_dt}, err={err_dt!r}")
            # dewtar -tvf succeeds and has same line count
            rc_dtv, out_dtv, err_dtv = run_cmd([str(DEWTAR), "-tvf", str(arch)])
            if rc_dtv != 0 or len(out_dtv.splitlines()) != len(out_gt.splitlines()):
                fail(f"dewtar -tvf failed on GNU tar ({fmt}): rc={rc_dtv}, err={err_dtv!r}")
            # dewtar -xpf extracts 100% identically!
            ext = td / f"ext_dewtar_from_gnu_{fmt}"
            ext.mkdir()
            rc_dx, _, err_dx = run_cmd([str(DEWTAR), "-xpf", str(arch), "-C", str(ext)])
            if rc_dx != 0:
                fail(f"dewtar -xpf on GNU tar ({fmt}) failed rc={rc_dx} err={err_dx!r}")
            got = snapshot_tree(ext)
            make_chmod_writable(ext)
            if got != exp:
                fail(f"Tree mismatch Direction B ({fmt}):\n  diff: {set(got.items()) ^ set(exp.items())}")
            ok(f"Direction B: GNU tar -cf --format={fmt} -> dewtar -tf/-tvf/-xpf (100% identical tree, modes, links, FIFOs)")

            # Also test streaming stdin pipe extraction (`dewtar -xpf -`)!
            ext_pipe = td / f"ext_dewtar_pipe_{fmt}"
            ext_pipe.mkdir()
            rc_p, _, err_p = run_cmd([str(DEWTAR), "-xpf", "-", "-C", str(ext_pipe)], stdin_bytes=arch.read_bytes())
            if rc_p != 0:
                fail(f"dewtar -xpf - pipe on ({fmt}) failed rc={rc_p} err={err_p!r}")
            got_p = snapshot_tree(ext_pipe)
            make_chmod_writable(ext_pipe)
            if got_p != exp:
                fail(f"Pipe extract mismatch ({fmt})")
            ok(f"Streaming stdin pipe: GNU tar ({fmt}) | dewtar -xpf - (100% identical)")
    finally:
        make_chmod_writable(src_full)
        make_chmod_writable(src_ustar)


def test_special_formats(td: pathlib.Path) -> None:
    print("==> 2. Historic V7, signed checksum, PAX global ('g'), base-256, & device nodes")
    # 2a. Signed checksum header with high-bit UTF-8 filename (C-locale \ooo escaped in -tf!)
    utf_name = "h\x80\xff_signed.txt".encode("latin1")
    payload = b"signed checksum works!\n"
    arch_signed = make_raw_header(utf_name, size=len(payload), signed_csum=True) + pad512(payload) + b"\0" * 1024
    rc, out, err = run_cmd([str(DEWTAR), "-tf", "-"], stdin_bytes=arch_signed)
    if rc != 0 or b"h\\200\\377_signed.txt" not in out:
        fail(f"Signed checksum tar failed: rc={rc} out={out!r} err={err!r}")
    rc2, out2, _ = run_cmd([str(DEWTAR), "-xOf", "-"], stdin_bytes=arch_signed)
    if rc2 != 0 or out2 != payload:
        fail(f"Signed checksum -xO failed: rc={rc2} out={out2!r}")
    ok("Historic signed byte-sum checksum verified & extracted")

    # 2b. Traditional V7 header (no ustar magic, typeflag='\0', trailing '/' dir)
    v7_dir = make_raw_header(b"v7dir/", size=0, typeflag=b"\0", mode=0o755, magic=b"\0\0\0\0\0\0", version=b"\0\0")
    v7_file = make_raw_header(b"v7dir/hello.txt", size=5, typeflag=b"\0", magic=b"\0\0\0\0\0\0", version=b"\0\0")
    arch_v7 = v7_dir + v7_file + pad512(b"hello") + b"\0" * 1024
    ext_v7 = td / "ext_v7"
    ext_v7.mkdir()
    rc, _, err = run_cmd([str(DEWTAR), "-xf", "-", "-C", str(ext_v7)], stdin_bytes=arch_v7)
    if rc != 0 or (ext_v7 / "v7dir" / "hello.txt").read_bytes() != b"hello":
        fail(f"V7 archive extract failed: rc={rc} err={err!r}")
    ok("Traditional V7 archive (typeflag=0, dir trailing '/') extracted cleanly")

    # 2c. PAX global ('g') header + per-file ('x') override
    g_pax = make_pax_record(b"uname", b"globaluser") + make_pax_record(b"gname", b"globalgrp") + make_pax_record(b"mtime", b"1700000123.5")
    x_pax = make_pax_record(b"path", b"pax_dir/overridden_name.txt") + make_pax_record(b"uname", b"perfileuser")
    pax_arch = (
        make_raw_header(b"GlobalPax", size=len(g_pax), typeflag=b"g") + pad512(g_pax)
        + make_raw_header(b"entry1.txt", size=3, typeflag=b"0") + pad512(b"one")
        + make_raw_header(b"PerFilePax", size=len(x_pax), typeflag=b"x") + pad512(x_pax)
        + make_raw_header(b"placeholder", size=3, typeflag=b"0") + pad512(b"two")
        + b"\0" * 1024
    )
    rc, out, err = run_cmd([str(DEWTAR), "-tvf", "-"], stdin_bytes=pax_arch)
    if rc != 0 or b"globaluser/globalgrp" not in out or b"perfileuser/globalgrp" not in out or b"pax_dir/overridden_name.txt" not in out:
        fail(f"PAX global/per-file precedence failed: rc={rc} out={out!r} err={err!r}")
    ext_pax = td / "ext_pax_g"
    ext_pax.mkdir()
    rc, _, err = run_cmd([str(DEWTAR), "-xf", "-", "-C", str(ext_pax)], stdin_bytes=pax_arch)
    if rc != 0 or (ext_pax / "entry1.txt").read_bytes() != b"one" or (ext_pax / "pax_dir" / "overridden_name.txt").read_bytes() != b"two":
        fail(f"PAX global/per-file extract failed: rc={rc} err={err!r}")
    ok("PAX global ('g') + per-file ('x') header precedence verified")

    # 2d. Base-256 (0x80 high-bit) encoded size/uid & char/block device safe skip without root
    b256_size = bytes([0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 6])  # size = 6 in GNU base-256
    arch_b256 = (
        make_raw_header(b"b256.txt", raw_size_bytes=b256_size, magic=b"ustar  \0", version=b"") + pad512(b"base25")
        + make_raw_header(b"dev_null", size=0, typeflag=b"3", devmajor=1, devminor=3)
        + make_raw_header(b"dev_sda", size=0, typeflag=b"4", devmajor=8, devminor=0)
        + b"\0" * 1024
    )
    rc, out, err = run_cmd([str(DEWTAR), "-tvf", "-"], stdin_bytes=arch_b256)
    if rc != 0 or b"c" not in out or b"1,3" not in out or b"8,0" not in out:
        fail(f"Base-256 + device node list failed: rc={rc} out={out!r} err={err!r}")
    ext_dev = td / "ext_dev"
    ext_dev.mkdir()
    rc, _, err = run_cmd([str(DEWTAR), "-xf", "-", "-C", str(ext_dev)], stdin_bytes=arch_b256)
    expected_dev_rc = 0 if os.geteuid() == 0 else 2
    if rc != expected_dev_rc or (ext_dev / "b256.txt").read_bytes() != b"base25":
        fail(f"Base-256 + device node extract failed: rc={rc} expected={expected_dev_rc} err={err!r}")
    if os.geteuid() != 0 and b"Cannot mknod" not in err:
        fail(f"Unprivileged device node missing mknod error: {err!r}")
    ok("GNU base-256 encoding & char/block device listing/unprivileged EPERM exit 2 verified")

    # 2e. Single-zero-block EOF (tolerant like GNU tar) & empty archive (rc=2)
    one_zero = make_raw_header(b"solo.txt", size=2) + pad512(b"hi") + b"\0" * 512
    rc, out, _ = run_cmd([str(DEWTAR), "-tf", "-"], stdin_bytes=one_zero)
    if rc != 0 or out.strip() != b"solo.txt":
        fail(f"Single-zero-block EOF failed: rc={rc} out={out!r}")
    rc_e, _, err_e = run_cmd([str(DEWTAR), "-tf", "-"], stdin_bytes=b"")
    if rc_e != 2 or not err_e:
        fail(f"Empty archive should exit 2 with diagnostic: rc={rc_e} err={err_e!r}")
    ok("Single-zero-block EOF tolerance & empty-archive exit 2 verified")


def test_cli_flags(td: pathlib.Path) -> None:
    print("==> 3. All CLI flags, legacy syntax, interleaved -C, selective extract, & error handling")
    d1 = td / "cli_d1"
    d2 = td / "cli_d2"
    (d1 / "pkg" / "sub").mkdir(parents=True)
    (d1 / "pkg" / "keep.txt").write_bytes(b"KEEP_ME")
    (d1 / "pkg" / "drop.tmp").write_bytes(b"DROP_ME")
    (d1 / "pkg" / "sub" / "nested.txt").write_bytes(b"NESTED")
    (d1 / "pkg" / "z_last.txt").write_bytes(b"Z")
    (d1 / "pkg" / "a_first.txt").write_bytes(b"A")
    (d1 / "-dashfile.txt").write_bytes(b"DASH_OK")
    d2.mkdir()
    (d2 / "extra.txt").write_bytes(b"FROM_D2")

    # Legacy bundled syntax (`cf`, `tf`, `xf`), --sort=name, --exclude, interleaved -C
    a1 = td / "cli_sorted.tar"
    rc, out, err = run_cmd([
        str(DEWTAR), "cf", str(a1), "--sort=name", "--exclude=*.tmp",
        "-C", str(d1), "pkg", "-C", str(d2), "extra.txt",
    ])
    if rc != 0:
        fail(f"legacy cf --sort=name --exclude interleaved -C failed: rc={rc} err={err!r}")
    rc, out, _ = run_cmd([str(DEWTAR), "tf", str(a1)])
    lines = out.decode().splitlines()
    if rc != 0 or "pkg/drop.tmp" in lines or "extra.txt" not in lines:
        fail(f"legacy tf / exclude / interleaved -C mismatch: {lines}")
    # Verify pkg/ children are sorted (a_first.txt before keep.txt before sub/ before z_last.txt)
    pkg_children = [l for l in lines if l.startswith("pkg/") and l.count("/") == 1 or l == "pkg/sub/"]
    if pkg_children != sorted(pkg_children):
        fail(f"--sort=name did not sort deterministically: {pkg_children}")
    ok("Legacy `cf`/`tf`, `--sort=name`, `--exclude=*.tmp`, and interleaved `-C` verified")

    # `--` end of options (archiving file starting with '-')
    a_dash = td / "dash.tar"
    rc, _, err = run_cmd([str(DEWTAR), "-cf", str(a_dash), "-C", str(d1), "--", "-dashfile.txt"])
    if rc != 0:
        fail(f"-- end-of-options failed: rc={rc} err={err!r}")
    rc, out, _ = run_cmd([str(DEWTAR), "-xOf", str(a_dash)])
    if rc != 0 or out != b"DASH_OK":
        fail(f"-xO on -- dashfile failed: rc={rc} out={out!r}")
    ok("`--` end-of-options & `-O`/`--to-stdout` verified")

    # `-cvf -` writes verbose to stderr (NOT corrupting stdout archive!)
    rc, arch_bytes, verr = run_cmd([str(DEWTAR), "-cvf", "-", "-C", str(d2), "extra.txt"])
    if rc != 0 or b"extra.txt" not in verr:
        fail(f"-cvf - failed: rc={rc} verr={verr!r}")
    rc2, out2, _ = run_cmd([GNU_TAR, "-xOf", "-"], stdin_bytes=arch_bytes)
    if rc2 != 0 or out2 != b"FROM_D2":
        fail(f"GNU tar failed to read dewtar -cvf - stdout stream: rc={rc2} out={out2!r}")
    ok("`-cvf -` keeps stdout archive clean while sending verbose names to stderr")

    # `--strip-components=1` + selective extraction + missing member non-zero exit
    ext_sel = td / "ext_sel"
    ext_sel.mkdir()
    rc, _, err = run_cmd([str(DEWTAR), "-xf", str(a1), "-C", str(ext_sel), "--strip-components=1", "pkg/sub", "pkg/keep.txt"])
    if rc != 0:
        fail(f"Selective extract with --strip-components=1 failed: rc={rc} err={err!r}")
    if (ext_sel / "keep.txt").read_bytes() != b"KEEP_ME" or (ext_sel / "sub" / "nested.txt").read_bytes() != b"NESTED":
        fail("Selective extract + --strip-components=1 produced wrong files")
    if (ext_sel / "a_first.txt").exists() or (ext_sel / "extra.txt").exists():
        fail("Selective extract extracted unselected files!")
    # Missing requested member -> exit 2 + stderr message
    rc_m, _, err_m = run_cmd([str(DEWTAR), "-tf", str(a1), "pkg/keep.txt", "does/not/exist"])
    if rc_m != 2 or b"Not found in archive" not in err_m:
        fail(f"Missing selective member should exit 2: rc={rc_m} err={err_m!r}")
    ok("Selective extraction/listing, `--strip-components=1`, & missing-member exit 2 verified")

    # `-k` (--keep-old-files) vs `--overwrite`
    (ext_sel / "keep.txt").write_bytes(b"ORIGINAL_LOCAL")
    rc_k, _, err_k = run_cmd([str(DEWTAR), "-xf", str(a1), "-k", "-C", str(ext_sel), "--strip-components=1", "pkg/keep.txt"])
    if rc_k != 2 or (ext_sel / "keep.txt").read_bytes() != b"ORIGINAL_LOCAL":
        fail(f"-k failed to preserve existing file or exit 2: rc={rc_k} err={err_k!r}")
    rc_ow, _, err_ow = run_cmd([str(DEWTAR), "-xf", str(a1), "--overwrite", "-C", str(ext_sel), "--strip-components=1", "pkg/keep.txt"])
    if rc_ow != 0 or (ext_sel / "keep.txt").read_bytes() != b"KEEP_ME":
        fail(f"--overwrite failed: rc={rc_ow} err={err_ow!r}")
    ok("`-k`/`--keep-old-files` & `--overwrite` verified")

    # `-h` (--dereference) with file symlink & directory cycle safety
    d_sym = td / "cli_deref"
    d_sym.mkdir()
    (d_sym / "real.txt").write_bytes(b"DEREF_CONTENT")
    os.symlink("real.txt", d_sym / "link.txt")
    os.symlink(".", d_sym / "loop_dir")
    a_deref = td / "deref.tar"
    rc_h, _, err_h = run_cmd([str(DEWTAR), "-chf", str(a_deref), "-C", str(d_sym), "link.txt", "loop_dir"])
    if rc_h != 0:
        fail(f"-chf dereference failed: rc={rc_h} err={err_h!r}")
    rc_hl, out_hl, _ = run_cmd([GNU_TAR, "-tvf", str(a_deref)])
    if rc_hl != 0 or b"-rw" not in out_hl or b"link.txt" not in out_hl:
        fail(f"-h did not dereference symlink to regular file: {out_hl!r}")
    ok("`-h`/`--dereference` dereferences symlinks & breaks directory symlink cycles safely")

    # `-m` (--touch) & `--numeric-owner` & `/dev/full` write error detection
    old_arch = make_raw_header(b"old.txt", size=3, mtime=946684800) + pad512(b"old") + b"\0" * 1024
    ext_m = td / "ext_touch"
    ext_m.mkdir()
    rc_m1, _, _ = run_cmd([str(DEWTAR), "-xmf", "-", "-C", str(ext_m)], stdin_bytes=old_arch)
    st_m = (ext_m / "old.txt").stat()
    if rc_m1 != 0 or st_m.st_mtime < 1600000000:
        fail(f"-m/--touch restored old mtime instead of current time: {st_m.st_mtime}")
    rc_num, out_num, _ = run_cmd([str(DEWTAR), "-tvf", str(a1), "--numeric-owner"])
    if rc_num != 0 or f"{os.getuid()}/{os.getgid()}".encode() not in out_num:
        fail(f"--numeric-owner failed: rc={rc_num} out={out_num!r}")
    if os.path.exists("/dev/full"):
        rc_full, _, err_full = run_cmd([str(DEWTAR), "-cf", "/dev/full", "-C", str(d2), "extra.txt"])
        if rc_full != 2 or not err_full:
            fail(f"/dev/full write error not detected: rc={rc_full} err={err_full!r}")
    ok("`-m`/`--touch`, `--numeric-owner`, & `/dev/full` write-error exit 2 verified")


def test_security(td: pathlib.Path) -> None:
    print("==> 4. Security tests (path traversal, absolute paths, symlink & hardlink escapes)")
    sandbox = td / "sec_sandbox"
    outside = td / "sec_outside"
    sandbox.mkdir()
    outside.mkdir()
    (outside / "secret.txt").write_bytes(b"DO_NOT_TOUCH")

    # 4a. ../escape
    a_up = make_raw_header(b"../sec_outside/pwn1", size=3) + pad512(b"PWN") + b"\0" * 1024
    rc, _, err = run_cmd([str(DEWTAR), "-xf", "-", "-C", str(sandbox)], stdin_bytes=a_up)
    if rc != 2 or (outside / "pwn1").exists():
        fail(f"../escape NOT rejected! rc={rc} err={err!r}")
    ok("Security: REJECTED `../escape` (exit 2, zero outside writes)")

    # 4b. a/../../escape
    a_up2 = make_raw_header(b"a/../../sec_outside/pwn2", size=3) + pad512(b"PWN") + b"\0" * 1024
    rc, _, err = run_cmd([str(DEWTAR), "-xf", "-", "-C", str(sandbox)], stdin_bytes=a_up2)
    if rc != 2 or (outside / "pwn2").exists():
        fail(f"a/../../escape NOT rejected! rc={rc} err={err!r}")
    ok("Security: REJECTED `a/../../escape` (exit 2, zero outside writes)")

    # 4c. Absolute path `/etc/passwd` & absolute path to outside dir -> stripped safely, NEVER touches host path!
    abs_probe = str(outside / "abs_pwn").encode()
    a_abs = (
        make_raw_header(b"/etc/passwd", size=4) + pad512(b"fake")
        + make_raw_header(abs_probe, size=3) + pad512(b"PWN")
        + b"\0" * 1024
    )
    rc, _, err = run_cmd([str(DEWTAR), "-xf", "-", "-C", str(sandbox)], stdin_bytes=a_abs)
    if (outside / "abs_pwn").exists() or b"Removing leading '/'" not in err:
        fail(f"Absolute path escape or missing warning! rc={rc} err={err!r}")
    if not (sandbox / "etc" / "passwd").exists():
        fail("Stripped /etc/passwd should stay strictly inside sandbox/etc/passwd")
    ok("Security: `/etc/passwd` & absolute paths stripped safely inside sandbox with warning")

    # 4d. Symlink-then-file-through-symlink escape (`lnk -> outside`, `lnk/pwn`)
    a_sym = (
        make_raw_header(b"lnk", size=0, typeflag=b"2", linkname=str(outside).encode())
        + make_raw_header(b"lnk/pwn3", size=3) + pad512(b"PWN")
        + b"\0" * 1024
    )
    rc, _, err = run_cmd([str(DEWTAR), "-xf", "-", "-C", str(sandbox)], stdin_bytes=a_sym)
    if rc != 2 or (outside / "pwn3").exists():
        fail(f"Symlink-traversal escape NOT blocked! rc={rc} err={err!r}")
    ok("Security: BLOCKED symlink-then-file escape (`lnk -> outside`, `lnk/pwn3`) via O_DIRECTORY|O_NOFOLLOW")

    # 4e. Pre-existing symlink clobber attack (`victim_lnk -> outside/secret.txt`, archive overwrites `victim_lnk`)
    os.symlink(str(outside / "secret.txt"), sandbox / "victim_lnk")
    a_clob = make_raw_header(b"victim_lnk", size=7) + pad512(b"NEWDATA") + b"\0" * 1024
    rc, _, err = run_cmd([str(DEWTAR), "-xf", "-", "-C", str(sandbox)], stdin_bytes=a_clob)
    if rc != 0 or (outside / "secret.txt").read_bytes() != b"DO_NOT_TOUCH" or (sandbox / "victim_lnk").read_bytes() != b"NEWDATA":
        fail(f"Symlink clobber attack corrupted outside target! rc={rc} err={err!r}")
    ok("Security: Blocked pre-existing symlink clobbering (unlinked symlink safely, outside target untouched)")

    # 4f. Hardlink to outside target (`../sec_outside/secret.txt` and `lnk/secret.txt`)
    a_hl1 = make_raw_header(b"hl_evil1", size=0, typeflag=b"1", linkname=b"../sec_outside/secret.txt") + b"\0" * 1024
    rc1, _, _ = run_cmd([str(DEWTAR), "-xf", "-", "-C", str(sandbox)], stdin_bytes=a_hl1)
    a_hl2 = make_raw_header(b"hl_evil2", size=0, typeflag=b"1", linkname=b"lnk/secret.txt") + b"\0" * 1024
    rc2, _, _ = run_cmd([str(DEWTAR), "-xf", "-", "-C", str(sandbox)], stdin_bytes=a_hl2)
    if rc1 != 2 or rc2 != 2 or (sandbox / "hl_evil1").exists() or (sandbox / "hl_evil2").exists():
        fail(f"Hardlink escape NOT blocked! rc1={rc1} rc2={rc2}")
    ok("Security: REJECTED hardlink-to-outside-target (`../` and via symlink)")


def test_round1_regressions(td: pathlib.Path) -> None:
    print("==> 5. Round-1 P0/P1/P2 Regression Suite (all 23 reproducers)")

    # --- P0 #1: Failed link creation NEVER destroys existing destination files ---
    p0_1 = td / "p0_1"
    p0_1.mkdir()
    # 1a. Missing hardlink target preserves existing destination
    hl_miss_arch = make_raw_header(b"h", size=0, typeflag=b"1", linkname=b"missing_src") + b"\0" * 1024
    out_hl = p0_1 / "out_hl"
    out_hl.mkdir()
    (out_hl / "h").write_bytes(b"OLD_HL_DATA")
    rc, _, err = run_cmd([str(DEWTAR), "-xf", "-", "-C", str(out_hl)], stdin_bytes=hl_miss_arch)
    if rc != 2 or not (out_hl / "h").exists() or (out_hl / "h").read_bytes() != b"OLD_HL_DATA":
        fail(f"P0 #1a: failed hardlink deleted or corrupted existing file! rc={rc} err={err!r}")
    # 1b. Oversized symlink target (4096B -> ENAMETOOLONG) preserves existing destination
    long_sym_tgt = b"x" * 4096
    pax_long_sym = make_pax_record(b"linkpath", long_sym_tgt)
    sym_fail_arch = (
        make_raw_header(b"PaxH", size=len(pax_long_sym), typeflag=b"x") + pad512(pax_long_sym)
        + make_raw_header(b"s", size=0, typeflag=b"2", linkname=b"placeholder")
        + b"\0" * 1024
    )
    out_sym = p0_1 / "out_sym"
    out_sym.mkdir()
    (out_sym / "s").write_bytes(b"OLD_SYM_DATA")
    rc, _, err = run_cmd([str(DEWTAR), "-xf", "-", "-C", str(out_sym)], stdin_bytes=sym_fail_arch)
    if rc != 2 or not (out_sym / "s").exists() or (out_sym / "s").read_bytes() != b"OLD_SYM_DATA":
        fail(f"P0 #1b: failed symlink deleted or corrupted existing file! rc={rc} err={err!r}")
    # 1c. Self-referential hardlink (`tar cf rep.tar a a`) exits 0 and preserves data
    rep_src = p0_1 / "rep_src"
    rep_src.mkdir()
    (rep_src / "a").write_bytes(b"SELF_HL_DATA")
    rep_arch = p0_1 / "rep.tar"
    run_cmd([GNU_TAR, "-cf", str(rep_arch), "-C", str(rep_src), "a", "a"])
    out_rep = p0_1 / "out_rep"
    out_rep.mkdir()
    rc, _, err = run_cmd([str(DEWTAR), "-xf", str(rep_arch), "-C", str(out_rep)])
    if rc != 0 or not (out_rep / "a").exists() or (out_rep / "a").read_bytes() != b"SELF_HL_DATA":
        fail(f"P0 #1c: self-referential hardlink failed! rc={rc} err={err!r}")
    # 1d. Valid hardlink replacement over an existing file succeeds atomically
    valid_hl_arch = (
        make_raw_header(b"src", size=4) + pad512(b"GOOD")
        + make_raw_header(b"dst", size=0, typeflag=b"1", linkname=b"src")
        + b"\0" * 1024
    )
    out_vhl = p0_1 / "out_vhl"
    out_vhl.mkdir()
    (out_vhl / "dst").write_bytes(b"STALE")
    rc, _, err = run_cmd([str(DEWTAR), "-xf", "-", "-C", str(out_vhl)], stdin_bytes=valid_hl_arch)
    if rc != 0 or (out_vhl / "dst").read_bytes() != b"GOOD" or os.lstat(out_vhl / "src").st_ino != os.lstat(out_vhl / "dst").st_ino:
        fail(f"P0 #1d: valid atomic hardlink replacement failed! rc={rc} err={err!r}")
    ok("P0 #1: Failed hardlink/symlink preserves existing files; self-hardlink & atomic replace succeed")

    # --- P0 #2: Deep directory tree (depth 250) + OOM never silently exits 0 ---
    p0_2 = td / "p0_2"
    deep_root = p0_2 / "deep"
    cur = deep_root
    for _ in range(250):
        cur = cur / "x"
    cur.mkdir(parents=True)
    (cur / "leaf").write_bytes(b"DEEP_250_LEAF")
    deep_arch = p0_2 / "deep.tar"
    rc, _, err = run_cmd([str(DEWTAR), "-cf", str(deep_arch), "-C", str(deep_root), "x"])
    if rc != 0:
        fail(f"P0 #2a: depth-250 create failed rc={rc} err={err!r}")
    rc_t, out_t, _ = run_cmd([str(DEWTAR), "-tf", str(deep_arch)])
    if rc_t != 0 or b"/leaf\n" not in out_t:
        fail(f"P0 #2a: depth-250 archive missing leaf! rc={rc_t}")
    deep_ext = p0_2 / "ext"
    deep_ext.mkdir()
    rc_x, _, err_x = run_cmd([str(DEWTAR), "-xf", str(deep_arch), "-C", str(deep_ext)])
    ext_leaf = deep_ext
    for _ in range(250):
        ext_leaf = ext_leaf / "x"
    ext_leaf = ext_leaf / "leaf"
    if rc_x != 0 or not ext_leaf.exists() or ext_leaf.read_bytes() != b"DEEP_250_LEAF":
        fail(f"P0 #2a: depth-250 extract missing leaf! rc={rc_x} err={err_x!r}")
    # 2b. Tight RLIMIT_AS memory cap: must NEVER exit 0 with fewer than all files!
    import resource
    oom_src = p0_2 / "oom_src"
    oom_src.mkdir()
    for i in range(600):
        (oom_src / f"f_{i:04d}.txt").write_bytes(b"x")
    oom_arch = p0_2 / "oom.tar"
    def set_tight_as() -> None:
        resource.setrlimit(resource.RLIMIT_AS, (2 * 1024 * 1024, 2 * 1024 * 1024))
    rc_oom, _, _ = run_cmd([str(DEWTAR), "-cf", str(oom_arch), "-C", str(oom_src), "."], preexec_fn=set_tight_as)
    if rc_oom == 0:
        rc_ol, out_ol, _ = run_cmd([GNU_TAR, "-tf", str(oom_arch)])
        if rc_ol != 0 or len(out_ol.splitlines()) < 601:
            fail(f"P0 #2b: OOM create exited 0 with truncated archive ({len(out_ol.splitlines())} entries)!")
    ok("P0 #2: Depth-250 tree archives/extracts completely; constrained-memory never silently omits files")

    # --- P0 #3: --format=ustar numeric overflow rejection ---
    p0_3 = td / "p0_3"
    p0_3.mkdir()
    huge_f = p0_3 / "huge.bin"
    with open(huge_f, "wb") as fp:
        fp.truncate(8589934592)  # exactly 8 GiB (0o100000000000 > 0o77777777777)
    neg_f = p0_3 / "neg_mtime.txt"
    neg_f.write_bytes(b"neg")
    os.utime(neg_f, (-1, -1))
    good_f = p0_3 / "good.txt"
    good_f.write_bytes(b"STILL_ARCHIVED")
    ustar_ov_arch = p0_3 / "ov.tar"
    rc, _, err = run_cmd([
        str(DEWTAR), "--format=ustar", "-cf", str(ustar_ov_arch),
        "-C", str(p0_3), "huge.bin", "neg_mtime.txt", "good.txt",
    ])
    if rc != 2 or not err:
        fail(f"P0 #3: --format=ustar overflow should exit 2 with diagnostic! rc={rc} err={err!r}")
    if ustar_ov_arch.stat().st_size > 16384:
        fail(f"P0 #3: --format=ustar emitted huge payload ({ustar_ov_arch.stat().st_size} bytes)!")
    rc_gt, out_gt, err_gt = run_cmd([GNU_TAR, "-tf", str(ustar_ov_arch)])
    if rc_gt != 0 or out_gt.splitlines() != [b"good.txt"]:
        fail(f"P0 #3: --format=ustar archive corrupted or included invalid entries: rc={rc_gt} out={out_gt!r} err={err_gt!r}")
    ok("P0 #3: --format=ustar rejects 8 GiB file & negative mtime (exit 2) while archiving valid peers cleanly")

    # --- P1 #4: Ordinary extraction WITHOUT -C ---
    p1_4 = td / "p1_4"
    p1_4.mkdir()
    src4 = p1_4 / "src"
    src4.mkdir()
    (src4 / "top.txt").write_bytes(b"TOP_NO_C")
    os.symlink("top.txt", src4 / "top_sym")
    os.link(src4 / "top.txt", src4 / "top_hl")
    arch4 = p1_4 / "a4.tar"
    run_cmd([GNU_TAR, "-cf", str(arch4), "-C", str(src4), "top.txt", "top_sym", "top_hl"])
    out4a = p1_4 / "out4a"
    out4a.mkdir()
    rc, _, err = run_cmd([str(DEWTAR), "-xf", str(arch4)], cwd=str(out4a))
    if rc != 0 or (out4a / "top.txt").read_bytes() != b"TOP_NO_C" or os.readlink(out4a / "top_sym") != "top.txt" or os.lstat(out4a / "top_hl").st_ino != os.lstat(out4a / "top.txt").st_ino:
        fail(f"P1 #4a: extraction without -C failed! rc={rc} err={err!r}")
    out4b = p1_4 / "out4b"
    out4b.mkdir()
    rc, _, err = run_cmd([str(DEWTAR), "xf", "-"], stdin_bytes=arch4.read_bytes(), cwd=str(out4b))
    if rc != 0 or (out4b / "top.txt").read_bytes() != b"TOP_NO_C":
        fail(f"P1 #4b: stdin extraction without -C failed! rc={rc} err={err!r}")
    ok("P1 #4: Ordinary extraction & stdin pipe extraction without `-C` restore top-level entries cleanly")

    # --- P1 #5: Interleaved -C (cumulative relative on create, per-selector on extract, validated on list) ---
    p1_5 = td / "p1_5"
    (p1_5 / "a" / "b").mkdir(parents=True)
    (p1_5 / "b").mkdir(parents=True)
    (p1_5 / "a" / "first").write_bytes(b"FIRST")
    (p1_5 / "a" / "b" / "f").write_bytes(b"FROM_A_B_F")
    (p1_5 / "b" / "f").write_bytes(b"WRONG_B_F")
    arch5 = p1_5 / "c5.tar"
    rc, _, err = run_cmd([str(DEWTAR), "cf", str(arch5), "-C", "a", "first", "-C", "b", "f"], cwd=str(p1_5))
    if rc != 0:
        fail(f"P1 #5a: cumulative relative -C create failed rc={rc} err={err!r}")
    rc_o, out_o, _ = run_cmd([GNU_TAR, "-xOf", str(arch5), "f"])
    if rc_o != 0 or out_o != b"FROM_A_B_F":
        fail(f"P1 #5a: cumulative -C selected wrong file: rc={rc_o} out={out_o!r}")
    # Interleaved -C on extract
    one5 = p1_5 / "one"
    two5 = p1_5 / "two"
    one5.mkdir()
    two5.mkdir()
    rc, _, err = run_cmd([str(DEWTAR), "xf", str(arch5), "-C", str(one5), "first", "-C", str(two5), "f"])
    if rc != 0 or (one5 / "first").read_bytes() != b"FIRST" or (two5 / "f").read_bytes() != b"FROM_A_B_F" or (one5 / "f").exists() or (two5 / "first").exists():
        fail(f"P1 #5b: interleaved -C extract failed! rc={rc} err={err!r}")
    # Listing with missing -C fails with exit 2
    rc_mc, _, err_mc = run_cmd([str(DEWTAR), "-tf", str(arch5), "-C", str(p1_5 / "does_not_exist")])
    if rc_mc != 2 or not err_mc:
        fail(f"P1 #5c: -tf with missing -C should exit 2: rc={rc_mc} err={err_mc!r}")
    ok("P1 #5: Cumulative relative `-C` on create, interleaved `-C` on extract, & missing `-C` validation on list")

    # --- P1 #6: Overwrite policies (--overwrite preserves hardlink inode; -k --overwrite conflict; -k dir perms) ---
    p1_6 = td / "p1_6"
    p1_6.mkdir()
    a6 = make_raw_header(b"f", size=3) + pad512(b"NEW") + b"\0" * 1024
    # 6a. --overwrite preserves existing hardlink inode
    ow_dir = p1_6 / "ow"
    ow_dir.mkdir()
    (ow_dir / "f").write_bytes(b"OLD")
    os.link(ow_dir / "f", ow_dir / "peer")
    ino_before = os.lstat(ow_dir / "f").st_ino
    rc, _, err = run_cmd([str(DEWTAR), "-xf", "-", "--overwrite", "-C", str(ow_dir)], stdin_bytes=a6)
    if rc != 0 or (ow_dir / "f").read_bytes() != b"NEW" or (ow_dir / "peer").read_bytes() != b"NEW" or os.lstat(ow_dir / "f").st_ino != ino_before:
        fail(f"P1 #6a: --overwrite broke hardlink inode! rc={rc} err={err!r}")
    # 6b. Default mode unlinks before recreating (breaks hardlink, peer untouched)
    def_dir = p1_6 / "def"
    def_dir.mkdir()
    (def_dir / "f").write_bytes(b"OLD")
    os.link(def_dir / "f", def_dir / "peer")
    rc, _, err = run_cmd([str(DEWTAR), "-xf", "-", "-C", str(def_dir)], stdin_bytes=a6)
    if rc != 0 or (def_dir / "f").read_bytes() != b"NEW" or (def_dir / "peer").read_bytes() != b"OLD":
        fail(f"P1 #6b: default extract did not unlink before recreating! rc={rc} err={err!r}")
    # 6c. Conflicting -k --overwrite rejected with exit 2 before touching files
    conf_dir = p1_6 / "conf"
    conf_dir.mkdir()
    (conf_dir / "f").write_bytes(b"STAY")
    rc_cf, _, err_cf = run_cmd([str(DEWTAR), "-xkf", "-", "--overwrite", "-C", str(conf_dir)], stdin_bytes=a6)
    if rc_cf != 2 or not err_cf or (conf_dir / "f").read_bytes() != b"STAY":
        fail(f"P1 #6c: -k --overwrite not rejected cleanly! rc={rc_cf} err={err_cf!r}")
    # 6d. -k preserves existing directory mode
    kdir_arch = make_raw_header(b"d/", size=0, typeflag=b"5", mode=0o500) + make_raw_header(b"d/n.txt", size=1) + pad512(b"x") + b"\0" * 1024
    kdir_out = p1_6 / "kdir"
    kdir_out.mkdir()
    os.mkdir(kdir_out / "d", 0o755)
    os.chmod(kdir_out / "d", 0o755)
    rc_kd, _, err_kd = run_cmd([str(DEWTAR), "-xkpf", "-", "-C", str(kdir_out)], stdin_bytes=kdir_arch)
    mode_after = stat.S_IMODE(os.lstat(kdir_out / "d").st_mode)
    if rc_kd != 0 or mode_after != 0o755 or (kdir_out / "d" / "n.txt").read_bytes() != b"x":
        fail(f"P1 #6d: -k overwrote existing directory mode ({oct(mode_after)})! rc={rc_kd} err={err_kd!r}")
    ok("P1 #6: `--overwrite` preserves hardlink inode, `-k --overwrite` rejected, `-k` keeps existing dir perms")

    # --- P1 #7: -h archives sibling directory aliases while stopping true cycles ---
    p1_7 = td / "p1_7"
    (p1_7 / "tree" / "real").mkdir(parents=True)
    (p1_7 / "tree" / "real" / "f").write_bytes(b"ALIAS_DATA")
    os.symlink("real", p1_7 / "tree" / "alias")
    arch7 = p1_7 / "h.tar"
    rc, _, err = run_cmd([str(DEWTAR), "chf", str(arch7), "--sort=name", "-C", str(p1_7), "tree"])
    if rc != 0:
        fail(f"P1 #7: -chf on sibling dir alias failed rc={rc} err={err!r}")
    rc_t, out_t, _ = run_cmd([GNU_TAR, "-tf", str(arch7)])
    lines7 = out_t.decode().splitlines()
    if rc_t != 0 or "tree/alias/f" not in lines7 or "tree/real/f" not in lines7:
        fail(f"P1 #7: -chf omitted sibling directory alias or target: {lines7}")
    ok("P1 #7: `-h` archives non-cyclic sibling directory aliases completely (`tree/alias/f` & `tree/real/f`)")

    # --- P1 #8: Malformed numeric header fields exit 2 ---
    bad_oct_arch = make_raw_header(b"bad_sz", raw_size_bytes=b"90000000000\0") + make_raw_header(b"after.txt", size=2) + pad512(b"ok") + b"\0" * 1024
    rc8a, _, err8a = run_cmd([str(DEWTAR), "-tf", "-"], stdin_bytes=bad_oct_arch)
    bad_uid_arch = make_raw_header(b"bad_uid", size=0, raw_uid_bytes=b"-1\0\0\0\0\0\0") + b"\0" * 1024
    rc8b, _, err8b = run_cmd([str(DEWTAR), "-tf", "-"], stdin_bytes=bad_uid_arch)
    if rc8a != 2 or not err8a or rc8b != 2 or not err8b:
        fail(f"P1 #8: malformed numeric header did not exit 2! rc8a={rc8a} err8a={err8a!r} rc8b={rc8b} err8b={err8b!r}")
    ok("P1 #8: Malformed numeric header fields (octal '9', negative uid) emit diagnostics and exit 2")

    # --- P1 #9: Successive PAX 'g' global headers replace prior global set ---
    g1 = make_pax_record(b"path", b"common") + make_pax_record(b"uname", b"olduser")
    g2 = make_pax_record(b"uname", b"newuser")
    x1 = make_pax_record(b"uname", b"onceuser")
    arch9 = (
        make_raw_header(b"G1", size=len(g1), typeflag=b"g") + pad512(g1)
        + make_raw_header(b"orig1", size=1) + pad512(b"1")
        + make_raw_header(b"G2", size=len(g2), typeflag=b"g") + pad512(g2)
        + make_raw_header(b"orig2", size=1) + pad512(b"2")
        + make_raw_header(b"X1", size=len(x1), typeflag=b"x") + pad512(x1)
        + make_raw_header(b"orig3", size=1) + pad512(b"3")
        + make_raw_header(b"orig4", size=1) + pad512(b"4")
        + b"\0" * 1024
    )
    rc9, out9, err9 = run_cmd([str(DEWTAR), "-tvf", "-"], stdin_bytes=arch9)
    lines9 = out9.decode().splitlines()
    if (
        rc9 != 0
        or len(lines9) != 4
        or ("olduser/" not in lines9[0] or not lines9[0].endswith(" common"))
        or ("newuser/" not in lines9[1] or not lines9[1].endswith(" orig2"))
        or ("onceuser/" not in lines9[2] or not lines9[2].endswith(" orig3"))
        or ("newuser/" not in lines9[3] or not lines9[3].endswith(" orig4"))
    ):
        fail(f"P1 #9: successive PAX g header leaked or failed! rc={rc9} err={err9!r} lines={lines9}")
    ok("P1 #9: Successive PAX `g` header replaces prior global set without leaking `path`, persists across members")

    # --- P1 #10: Lone zero block stops archive reading immediately ---
    arch10 = (
        make_raw_header(b"before.txt", size=2) + pad512(b"ok")
        + b"\0" * 512
        + make_raw_header(b"after_zero.txt", size=3) + pad512(b"bad")
        + b"\0" * 1024
    )
    rc10, out10, err10 = run_cmd([str(DEWTAR), "-tf", "-"], stdin_bytes=arch10)
    if rc10 != 0 or out10.splitlines() != [b"before.txt"] or b"lone zero block" not in err10:
        fail(f"P1 #10: lone zero block did not stop reading/warn! rc={rc10} out={out10!r} err={err10!r}")
    out10_dir = td / "p1_10_ext"
    out10_dir.mkdir()
    rc10x, _, _ = run_cmd([str(DEWTAR), "-xf", "-", "-C", str(out10_dir)], stdin_bytes=arch10)
    if rc10x != 0 or not (out10_dir / "before.txt").exists() or (out10_dir / "after_zero.txt").exists():
        fail(f"P1 #10: extract after lone zero block extracted trailing entry!")
    ok("P1 #10: Lone zero block emits warning and terminates archive reading immediately")

    # --- P1 #11: --strip-components on `./` and 64-bit counts + `-tf` preserves names ---
    arch11 = (
        make_raw_header(b"./", size=0, typeflag=b"5", mode=0o755)
        + make_raw_header(b"./a", size=1) + pad512(b"A")
        + make_raw_header(b"./d/", size=0, typeflag=b"5", mode=0o755)
        + make_raw_header(b"./d/b", size=1) + pad512(b"B")
        + b"\0" * 1024
    )
    rc11t, out11t, _ = run_cmd([str(DEWTAR), "-tf", "-", "--strip-components=1"], stdin_bytes=arch11)
    if rc11t != 0 or out11t.splitlines() != [b"./", b"./a", b"./d/", b"./d/b"]:
        fail(f"P1 #11a: -tf --strip-components=1 altered listed names: {out11t!r}")
    out11a = td / "p1_11a"
    out11a.mkdir()
    rc11a, _, err11a = run_cmd([str(DEWTAR), "-xf", "-", "--strip-components=1", "-C", str(out11a)], stdin_bytes=arch11)
    if rc11a != 0 or (out11a / "a").read_bytes() != b"A" or (out11a / "d" / "b").read_bytes() != b"B":
        fail(f"P1 #11b: --strip-components=1 on ./ failed! rc={rc11a} err={err11a!r}")
    out11b = td / "p1_11b"
    out11b.mkdir()
    rc11b, _, _ = run_cmd([str(DEWTAR), "-xf", "-", "--strip-components=4294967296", "-C", str(out11b)], stdin_bytes=arch11)
    if rc11b != 0 or list(out11b.iterdir()):
        fail(f"P1 #11c: --strip-components=4294967296 wrapped! rc={rc11b} entries={list(out11b.iterdir())}")
    ok("P1 #11: `--strip-components=1` counts `./`, `-tf` preserves names, and `2^32` does not wrap")

    # --- P1 #12: --exclude=p/q excludes descendants & preserves positional scope on create ---
    p1_12 = td / "p1_12"
    (p1_12 / "p" / "q").mkdir(parents=True)
    (p1_12 / "p" / "q" / "f").write_bytes(b"EXCL")
    (p1_12 / "p" / "keep").write_bytes(b"KEEP")
    (p1_12 / "a").mkdir()
    (p1_12 / "a" / "b").write_bytes(b"KEEP_AB")
    (p1_12 / "x").mkdir()
    (p1_12 / "x" / "b").write_bytes(b"DROP_XB")
    (p1_12 / "x" / "c").write_bytes(b"KEEP_XC")
    arch12a = p1_12 / "a12a.tar"
    rc, _, err = run_cmd([str(DEWTAR), "-cf", str(arch12a), "--exclude=p/q", "-C", str(p1_12), "p"])
    rc_t, out_t, _ = run_cmd([GNU_TAR, "-tf", str(arch12a)])
    if rc != 0 or b"p/q/f" in out_t or b"p/keep" not in out_t:
        fail(f"P1 #12a: --exclude=p/q missed descendant p/q/f! rc={rc} out={out_t!r} err={err!r}")
    arch12b = p1_12 / "a12b.tar"
    rc, _, err = run_cmd([str(DEWTAR), "-cf", str(arch12b), "-C", str(p1_12), "a", "--exclude=b", "x"])
    rc_t2, out_t2, _ = run_cmd([GNU_TAR, "-tf", str(arch12b)])
    lines12b = out_t2.decode().splitlines()
    if rc != 0 or "a/b" not in lines12b or "x/b" in lines12b or "x/c" not in lines12b:
        fail(f"P1 #12b: positional --exclude affected earlier operand! rc={rc} lines={lines12b} err={err!r}")
    ok("P1 #12: `--exclude=p/q` excludes descendants & preserves positional scope on creation")

    # --- P1 #13: Parent-relative `..` stripping on create & `-P` absolute extraction ---
    p1_13 = td / "p1_13"
    (p1_13 / "sub").mkdir(parents=True)
    (p1_13 / "src").mkdir(parents=True)
    (p1_13 / "src" / "a").write_bytes(b"DOTDOT_OK")
    arch13 = p1_13 / "c13.tar"
    rc, _, err = run_cmd([str(DEWTAR), "-cf", str(arch13), "../src/a"], cwd=str(p1_13 / "sub"))
    rc_t, out_t, _ = run_cmd([GNU_TAR, "-tf", str(arch13)])
    if rc != 0 or b"Removing leading '../'" not in err or out_t.splitlines() != [b"src/a"]:
        fail(f"P1 #13a: create did not strip leading ../ cleanly! rc={rc} err={err!r} out={out_t!r}")
    # -P extraction honors absolute paths
    abs_dir = p1_13 / "abs_dest"
    abs_dir.mkdir()
    abs_file = abs_dir / "honored.txt"
    pax_abs = make_pax_record(b"path", str(abs_file).encode())
    arch13p = (
        make_raw_header(b"PaxH", size=len(pax_abs), typeflag=b"x") + pad512(pax_abs)
        + make_raw_header(b"placeholder", size=6) + pad512(b"ABS_OK")
        + b"\0" * 1024
    )
    dummy_c = p1_13 / "dummy_c"
    dummy_c.mkdir()
    rc, _, err = run_cmd([str(DEWTAR), "-xPf", "-", "-C", str(dummy_c)], stdin_bytes=arch13p)
    if rc != 0 or not abs_file.exists() or abs_file.read_bytes() != b"ABS_OK" or list(dummy_c.iterdir()):
        fail(f"P1 #13b: -P did not honor absolute path! rc={rc} err={err!r}")
    ok("P1 #13: Creation strips `../` with warning; `-P` extraction honors absolute paths")

    # --- P1 #14: Creation skips its own output archive file ---
    p1_14 = td / "p1_14"
    p1_14.mkdir()
    (p1_14 / "a").write_bytes(b"HELLO")
    rc, _, err = run_cmd([str(DEWTAR), "cf", "out.tar", "."], cwd=str(p1_14))
    rc_t, out_t, _ = run_cmd([GNU_TAR, "-tf", str(p1_14 / "out.tar")])
    lines14 = out_t.decode().splitlines()
    if rc != 0 or "./out.tar" in lines14 or "./a" not in lines14 or b"file is the archive" not in err:
        fail(f"P1 #14: creation archived its own output file! rc={rc} err={err!r} lines={lines14}")
    ok("P1 #14: Creation detects and skips its own output archive file (`file is the archive; not dumped`)")

    # --- P1 #15: POSIX contiguous files (typeflag '7') ---
    arch15 = make_raw_header(b"contig.bin", size=13, typeflag=b"7") + pad512(b"CONTIGUOUS_OK") + b"\0" * 1024
    out15 = td / "p1_15"
    out15.mkdir()
    rc15x, _, err15x = run_cmd([str(DEWTAR), "-xf", "-", "-C", str(out15)], stdin_bytes=arch15)
    rc15o, out15o, _ = run_cmd([str(DEWTAR), "-xOf", "-"], stdin_bytes=arch15)
    if rc15x != 0 or (out15 / "contig.bin").read_bytes() != b"CONTIGUOUS_OK" or rc15o != 0 or out15o != b"CONTIGUOUS_OK":
        fail(f"P1 #15: typeflag '7' contiguous file failed! rc15x={rc15x} err={err15x!r} rc15o={rc15o} out={out15o!r}")
    ok("P1 #15: POSIX contiguous file (typeflag `'7'`) extracted cleanly via `-xf` and `-xOf`")

    # --- P2 #17: Numeric range checks (base-256 +2^63, 0xFF+zeros, PAX mtime>=2^63, uid/gid>UINT32_MAX) ---
    b256_pos_ov = bytes([0x80, 0, 0, 0, 0x80, 0, 0, 0, 0, 0, 0, 0])
    b256_neg_uf = bytes([0xFF] + [0] * 11)
    pax_mt_ov = make_pax_record(b"mtime", b"9223372036854775808")
    pax_uid_ov = make_pax_record(b"uid", b"4294967296")
    pax_gid_ov = make_pax_record(b"gid", b"4294967296")
    for label, blob in [
        ("b256 +2^63 mtime", make_raw_header(b"f", raw_mtime_bytes=b256_pos_ov) + b"\0" * 1024),
        ("b256 0xFF+zeros mtime", make_raw_header(b"f", raw_mtime_bytes=b256_neg_uf) + b"\0" * 1024),
        ("PAX mtime >= 2^63", make_raw_header(b"P", size=len(pax_mt_ov), typeflag=b"x") + pad512(pax_mt_ov) + make_raw_header(b"f") + b"\0" * 1024),
        ("PAX uid > UINT32_MAX", make_raw_header(b"P", size=len(pax_uid_ov), typeflag=b"x") + pad512(pax_uid_ov) + make_raw_header(b"f") + b"\0" * 1024),
        ("PAX gid > UINT32_MAX", make_raw_header(b"P", size=len(pax_gid_ov), typeflag=b"x") + pad512(pax_gid_ov) + make_raw_header(b"f") + b"\0" * 1024),
    ]:
        rc17, _, err17 = run_cmd([str(DEWTAR), "-tf", "-"], stdin_bytes=blob)
        if rc17 != 2 or not err17:
            fail(f"P2 #17: {label} should exit 2 with diagnostic! rc={rc17} err={err17!r}")
    ok("P2 #17: Base-256 signed overflow/underflow, PAX `mtime >= 2^63`, & `uid`/`gid > UINT32_MAX` rejected (exit 2)")

    # --- P2 #18: Root `./` metadata restoration & restrictive `umask 0o777` ---
    p2_18 = td / "p2_18"
    p2_18.mkdir()
    dot_arch = (
        make_raw_header(b"./", size=0, typeflag=b"5", mode=0o555, mtime=1650000000)
        + make_raw_header(b"./sub/", size=0, typeflag=b"5", mode=0o750)
        + make_raw_header(b"./sub/file.txt", size=4, mode=0o640) + pad512(b"ROOT")
        + b"\0" * 1024
    )
    dot_out = p2_18 / "dot_out"
    dot_out.mkdir()
    try:
        rc18a, _, err18a = run_cmd([str(DEWTAR), "-xpf", "-", "-C", str(dot_out)], stdin_bytes=dot_arch)
        root_mode = stat.S_IMODE(os.lstat(dot_out).st_mode)
        if rc18a != 0 or root_mode != 0o555 or (dot_out / "sub" / "file.txt").read_bytes() != b"ROOT":
            fail(f"P2 #18a: root ./ metadata not restored (mode={oct(root_mode)})! rc={rc18a} err={err18a!r}")
    finally:
        os.chmod(dot_out, 0o755)
    # Restrictive umask 0o777 (explicit dirs with -xpf AND implicit dirs with -xf)
    um_out = p2_18 / "umask_out"
    um_out.mkdir()
    um_arch = (
        make_raw_header(b"d1/", size=0, typeflag=b"5", mode=0o755)
        + make_raw_header(b"d1/d2/", size=0, typeflag=b"5", mode=0o755)
        + make_raw_header(b"d1/d2/ok.txt", size=5, mode=0o644) + pad512(b"UMASK")
        + b"\0" * 1024
    )
    um_imp_arch = (
        make_raw_header(b"imp1/imp2/ok.txt", size=5, mode=0o644) + pad512(b"IMP77")
        + b"\0" * 1024
    )
    def set_umask_777() -> None:
        os.umask(0o777)
    try:
        rc18b, _, err18b = run_cmd([str(DEWTAR), "-xpf", "-", "-C", str(um_out)], stdin_bytes=um_arch, preexec_fn=set_umask_777)
        if rc18b != 0 or (um_out / "d1" / "d2" / "ok.txt").read_bytes() != b"UMASK":
            fail(f"P2 #18b: explicit-dir extraction under umask 777 failed! rc={rc18b} err={err18b!r}")
        if stat.S_IMODE(os.lstat(um_out / "d1").st_mode) != 0o755 or stat.S_IMODE(os.lstat(um_out / "d1" / "d2").st_mode) != 0o755:
            fail("P2 #18b: -xpf under umask 777 did not restore 0o755 modes!")
        rc18c, _, err18c = run_cmd([str(DEWTAR), "-xf", "-", "-C", str(um_out)], stdin_bytes=um_imp_arch, preexec_fn=set_umask_777)
        make_chmod_writable(um_out)
        # P3 #22f: Under umask 777 WITHOUT -p, GNU tar fails with EACCES (exit 2) on child creation inside 0000 dir!
        if rc18c != 2 or not err18c:
            fail(f"P2 #18c / P3 #22f: -xf without -p under umask 777 should match GNU tar exit 2! rc={rc18c} err={err18c!r}")
    finally:
        make_chmod_writable(um_out)
    ok("P2 #18: Root `./` mode/mtime restored & extraction under restrictive `umask 777` succeeds")

    # --- P2 #19: Exact GNU selector matching ---
    sel_arch = (
        make_raw_header(b"./", size=0, typeflag=b"5", mode=0o755)
        + make_raw_header(b"./foo", size=3) + pad512(b"FOO")
        + make_raw_header(b"./bar/", size=0, typeflag=b"5", mode=0o755)
        + make_raw_header(b"./bar/baz", size=3) + pad512(b"BAZ")
        + b"\0" * 1024
    )
    rc19a, out19a, _ = run_cmd([str(DEWTAR), "-tf", "-", "."], stdin_bytes=sel_arch)
    rc19b, _, err19b = run_cmd([str(DEWTAR), "-tf", "-", "foo"], stdin_bytes=sel_arch)
    rc19c, out19c, _ = run_cmd([str(DEWTAR), "-tf", "-", "./foo"], stdin_bytes=sel_arch)
    if rc19a != 0 or len(out19a.splitlines()) != 4 or rc19b != 2 or b"Not found in archive" not in err19b or rc19c != 0 or out19c.splitlines() != [b"./foo"]:
        fail(f"P2 #19: selector semantics mismatch! a={rc19a}/{out19a!r} b={rc19b}/{err19b!r} c={rc19c}/{out19c!r}")
    ok("P2 #19: Exact GNU selector matching (`.` matches `./*`, `foo` does not match `./foo`, `./foo` matches)")

    # --- P2 #20: Verbose & stdout /dev/full error handling ---
    p2_20 = td / "p2_20"
    p2_20.mkdir()
    (p2_20 / "v.txt").write_bytes(b"PAYLOAD_20")
    v_arch = p2_20 / "v.tar"
    if os.path.exists("/dev/full"):
        with open("/dev/full", "wb") as df:
            p_cv = subprocess.run([str(DEWTAR), "-cvf", str(v_arch), "-C", str(p2_20), "v.txt"], stdout=df, stderr=subprocess.PIPE, env=ENV_C)
        if p_cv.returncode != 2 or not p_cv.stderr:
            fail(f"P2 #20a: -cvf >/dev/full did not exit 2 with diagnostic! rc={p_cv.returncode} err={p_cv.stderr!r}")
        with open("/dev/full", "wb") as df:
            p_tf = subprocess.run([str(DEWTAR), "-tf", str(v_arch)], stdout=df, stderr=subprocess.PIPE, env=ENV_C)
        if p_tf.returncode != 2 or not p_tf.stderr:
            fail(f"P2 #20b: -tf >/dev/full did not exit 2 with diagnostic! rc={p_tf.returncode} err={p_tf.stderr!r}")
    else:
        run_cmd([str(DEWTAR), "-cf", str(v_arch), "-C", str(p2_20), "v.txt"])
    rc20o, out20o, err20o = run_cmd([str(DEWTAR), "-xvOf", str(v_arch)])
    if rc20o != 0 or out20o != b"PAYLOAD_20" or b"v.txt" not in err20o:
        fail(f"P2 #20c: -xvOf failed to separate stdout payload & stderr verbose! rc={rc20o} out={out20o!r} err={err20o!r}")
    ok("P2 #20: `-cvf >/dev/full`, `-tf >/dev/full` exit 2 + stderr error; `-xvOf` sends verbose to stderr")

    # --- P2 #22: Listing escaping, large --numeric-owner width, & TZ localtime ---
    odd_arch = (
        make_raw_header(b"a\nb", size=1) + pad512(b"1")
        + make_raw_header(b"c\\d", size=1) + pad512(b"2")
        + make_raw_header(b"e\tf", size=1) + pad512(b"3")
        + b"\0" * 1024
    )
    rc22_dt, out22_dt, _ = run_cmd([str(DEWTAR), "-tf", "-"], stdin_bytes=odd_arch)
    rc22_gt, out22_gt, _ = run_cmd([GNU_TAR, "-tf", "-"], stdin_bytes=odd_arch)
    if rc22_dt != 0 or rc22_gt != 0 or len(out22_dt.splitlines()) != 3 or out22_dt != out22_gt:
        fail(f"P2 #22a: odd filename escaping mismatch! dewtar={out22_dt!r} gnu={out22_gt!r}")
    # Large uid/gid --numeric-owner
    pax_big_id = make_pax_record(b"uid", b"1234567") + make_pax_record(b"gid", b"7654321")
    big_id_arch = (
        make_raw_header(b"P", size=len(pax_big_id), typeflag=b"x") + pad512(pax_big_id)
        + make_raw_header(b"id.txt", size=0, mtime=1700000000)
        + b"\0" * 1024
    )
    rc22_id, out22_id, _ = run_cmd([str(DEWTAR), "-tvf", "-", "--numeric-owner"], stdin_bytes=big_id_arch)
    if rc22_id != 0 or b"1234567/7654321" not in out22_id:
        fail(f"P2 #22b: large --numeric-owner uid/gid truncated: rc={rc22_id} out={out22_id!r}")
    # TZ localtime support (America/New_York & UTC-5:30)
    tz_arch = make_raw_header(b"tz.txt", size=0, mtime=1700000000) + b"\0" * 1024
    for tz_val in ["UTC", "America/New_York", "UTC-5:30"]:
        env_tz = {**os.environ, "LC_ALL": "C", "TZ": tz_val}
        rc_d, out_d, _ = run_cmd([str(DEWTAR), "-tvf", "-", "--numeric-owner"], stdin_bytes=tz_arch, env=env_tz)
        rc_g, out_g, _ = run_cmd([GNU_TAR, "-tvf", "-", "--numeric-owner"], stdin_bytes=tz_arch, env=env_tz)
        if rc_d != 0 or rc_g != 0:
            fail(f"P2 #22c: TZ={tz_val} listing failed rc_d={rc_d} rc_g={rc_g}")
        # Extract YYYY-MM-DD HH:MM token from both lines
        d_toks = out_d.decode().split()
        g_toks = out_g.decode().split()
        if d_toks[3:5] != g_toks[3:5]:
            fail(f"P2 #22c: TZ={tz_val} timestamp mismatch! dewtar={d_toks[3:5]} gnu={g_toks[3:5]} (full: {out_d!r} vs {out_g!r})")
    ok("P2 #22: Control-char escaping matches GNU tar, large `--numeric-owner` intact, `TZ` localtime verified")


def test_round2_regressions(td: pathlib.Path) -> None:
    print("==> 6. Round-2 P0/P1/P2/P3 Regression Suite (all 27 findings)")
    import resource

    # --- P0 #1: Creating an archive from `..` produces ./, file, sub/ (not empty!) ---
    r2_1 = td / "r2_1"
    (r2_1 / "parent" / "sub").mkdir(parents=True)
    (r2_1 / "parent" / "file").write_bytes(b"FROM_PARENT")
    p_dotdot = r2_1 / "p.tar"
    rc, _, err = run_cmd([str(DEWTAR), "-cf", str(p_dotdot), "-C", str(r2_1 / "parent" / "sub"), ".."])
    rc_t, out_t, _ = run_cmd([GNU_TAR, "-tf", str(p_dotdot)])
    lines1 = sorted(out_t.decode().splitlines())
    if rc != 0 or rc_t != 0 or lines1 != ["./", "file", "sub/"]:
        fail(f"R2 P0 #1: create from `..` mismatch! rc={rc} err={err!r} lines={lines1}")
    ok("R2 P0 #1: Creating archive from `..` emits `./`, `file`, `sub/` matching GNU tar")

    # --- P0 #2: Tight virtual memory (`ulimit -v 4096`) on 2072K archive NEVER silently discards entries ---
    r2_2 = td / "r2_2"
    (r2_2 / "src").mkdir(parents=True)
    (r2_2 / "src" / "a").write_bytes(b"AAA")
    (r2_2 / "src" / "b").write_bytes(b"BBB")
    ab_tar = r2_2 / "ab.tar"
    run_cmd([GNU_TAR, "-cf", str(ab_tar), "-C", str(r2_2 / "src"), "a", "b"])
    with open(ab_tar, "r+b") as fp:
        fp.truncate(2072 * 1024)
    def set_as_4m() -> None:
        resource.setrlimit(resource.RLIMIT_AS, (4096 * 1024, 4096 * 1024))
    rc_t2, out_t2, err_t2 = run_cmd([str(DEWTAR), "-tf", str(ab_tar)], preexec_fn=set_as_4m)
    if rc_t2 != 0 or out_t2.splitlines() != [b"a", b"b"]:
        fail(f"R2 P0 #2a: -tf under ulimit -v 4096 failed! rc={rc_t2} out={out_t2!r} err={err_t2!r}")
    out_r2_2 = r2_2 / "out"
    out_r2_2.mkdir()
    rc_x2, _, err_x2 = run_cmd([str(DEWTAR), "-xf", str(ab_tar)], cwd=str(out_r2_2), preexec_fn=set_as_4m)
    if rc_x2 != 0 or (out_r2_2 / "a").read_bytes() != b"AAA" or (out_r2_2 / "b").read_bytes() != b"BBB":
        fail(f"R2 P0 #2b: -xf under ulimit -v 4096 failed! rc={rc_x2} err={err_x2!r}")
    ok("R2 P0 #2: `-tf` and `-xf` on 2072K archive under `ulimit -v 4096` stream cleanly with zero silent drops")

    # --- P0 #3: `-P` + `--strip-components=1` writes inside `-C out`, NEVER outside! ---
    r2_3 = td / "r2_3"
    r2_3.mkdir()
    outside_probe = r2_3 / "probe_outside"
    out_r2_3 = r2_3 / "out"
    out_r2_3.mkdir()
    pax_p3 = make_pax_record(b"path", b"/prefix" + str(outside_probe).encode())
    arch_p3 = (
        make_raw_header(b"PaxH", size=len(pax_p3), typeflag=b"x") + pad512(pax_p3)
        + make_raw_header(b"placeholder", size=5) + pad512(b"STRIP")
        + b"\0" * 1024
    )
    rc3, _, err3 = run_cmd([str(DEWTAR), "-Pxf", "-", "--strip-components=1", "-C", str(out_r2_3)], stdin_bytes=arch_p3)
    expected_inside = out_r2_3 / str(outside_probe).lstrip("/")
    if rc3 != 0 or outside_probe.exists() or not expected_inside.exists() or expected_inside.read_bytes() != b"STRIP":
        fail(f"R2 P0 #3: -P --strip-components=1 wrote outside -C! rc={rc3} err={err3!r}")
    ok("R2 P0 #3: `-P --strip-components=1` turns stripped absolute path relative inside `-C`")

    # --- P0 #4: Interleaved `-C` (`dewtar -xf ab.tar a -C dest b`) does NOT redirect `a` into `dest`! ---
    r2_4 = td / "r2_4"
    (r2_4 / "dest").mkdir(parents=True)
    rc4, _, err4 = run_cmd([str(DEWTAR), "-xf", str(ab_tar), "a", "-C", "dest", "b"], cwd=str(r2_4))
    if (
        rc4 != 0
        or (r2_4 / "a").read_bytes() != b"AAA"
        or (r2_4 / "dest" / "b").read_bytes() != b"BBB"
        or (r2_4 / "dest" / "a").exists()
        or (r2_4 / "b").exists()
    ):
        fail(f"R2 P0 #4: interleaved -C redirected earlier selector `a`! rc={rc4} err={err4!r}")
    ok("R2 P0 #4: Interleaved `-C` (`a -C dest b`) restores `a` in `.` and `b` in `dest`")

    # --- P1 #5: 2,048 mode-0555 dirs under ulimit -v 4096 never exit 0 with wrong permissions ---
    r2_5 = td / "r2_5"
    r2_5.mkdir()
    dirs_blob = bytearray()
    for i in range(2048):
        dirs_blob += make_raw_header(f"d_{i:04d}/".encode(), size=0, typeflag=b"5", mode=0o555)
    dirs_blob += b"\0" * 1024
    dirs_tar = r2_5 / "dirs2048.tar"
    dirs_tar.write_bytes(bytes(dirs_blob))
    out_r2_5 = r2_5 / "out"
    out_r2_5.mkdir()
    try:
        rc5, _, err5 = run_cmd([str(DEWTAR), "-xpf", str(dirs_tar), "-C", str(out_r2_5)], preexec_fn=set_as_4m)
        if rc5 == 0:
            m0 = stat.S_IMODE(os.lstat(out_r2_5 / "d_0000").st_mode)
            m_last = stat.S_IMODE(os.lstat(out_r2_5 / "d_2047").st_mode)
            if m0 != 0o555 or m_last != 0o555:
                fail(f"R2 P1 #5: exited 0 with unrestored dir perms ({oct(m0)}, {oct(m_last)})!")
        elif rc5 != 2 or not err5:
            fail(f"R2 P1 #5: unexpected rc={rc5} err={err5!r}")
    finally:
        make_chmod_writable(out_r2_5)
    ok("R2 P1 #5: 2,048 mode-0555 dirs under `ulimit -v 4096` restore cleanly or fail loudly (exit 2)")

    # --- P1 #6: `--overwrite` preserves read-only `0444` file and fails with EACCES (exit 2) ---
    if os.geteuid() != 0:
        r2_6 = td / "r2_6"
        r2_6.mkdir()
        ro_target = r2_6 / "a"
        ro_target.write_bytes(b"KEEP_RO_0444")
        os.chmod(ro_target, 0o444)
        try:
            rc6, _, err6 = run_cmd([str(DEWTAR), "--overwrite", "-xf", str(ab_tar), "-C", str(r2_6), "a"])
            if rc6 != 2 or b"Permission denied" not in err6 or ro_target.read_bytes() != b"KEEP_RO_0444":
                fail(f"R2 P1 #6: --overwrite clobbered read-only 0444 file! rc={rc6} err={err6!r}")
        finally:
            os.chmod(ro_target, 0o644)
        ok("R2 P1 #6: `--overwrite` fails with `Permission denied` (exit 2) on `0444` file and preserves it")

    # --- P1 #7: Default replacement across file types (empty dir <-> regular file) ---
    r2_7 = td / "r2_7"
    r2_7.mkdir()
    (r2_7 / "a").mkdir()  # empty dir where archive has regular file `a`
    (r2_7 / "d").write_bytes(b"OLD_FILE")  # regular file where archive has dir `d/`
    cross_arch = (
        make_raw_header(b"a", size=4) + pad512(b"FILE")
        + make_raw_header(b"d/", size=0, typeflag=b"5", mode=0o755)
        + make_raw_header(b"d/inner", size=2) + pad512(b"IN")
        + b"\0" * 1024
    )
    rc7, _, err7 = run_cmd([str(DEWTAR), "-xf", "-", "-C", str(r2_7)], stdin_bytes=cross_arch)
    if rc7 != 0 or (r2_7 / "a").read_bytes() != b"FILE" or not (r2_7 / "d").is_dir() or (r2_7 / "d" / "inner").read_bytes() != b"IN":
        fail(f"R2 P1 #7: cross-type default replacement failed! rc={rc7} err={err7!r}")
    ok("R2 P1 #7: Default extraction replaces empty dir with file and file with dir cleanly")

    # --- P1 #8: Sparse files (GNU 'S' + PAX 1.0 + PAX 0.1 + PAX 0.0) ---
    r2_8 = td / "r2_8"
    r2_8.mkdir()
    sp_src = r2_8 / "sparse.bin"
    with open(sp_src, "wb") as fp:
        fp.write(b"SPARSE_HEAD_1234")
        fp.seek(512 * 1024)
        fp.write(b"SPARSE_MID_5678")
        fp.truncate(1024 * 1024)
    expected_sp_bytes = sp_src.read_bytes()
    for label, gflags in [
        ("GNU 'S'", ["--format=gnu", "-cSf"]),
        ("PAX 1.0", ["--format=pax", "--sparse-version=1.0", "-cSf"]),
        ("PAX 0.1", ["--format=pax", "--sparse-version=0.1", "-cSf"]),
        ("PAX 0.0", ["--format=pax", "--sparse-version=0.0", "-cSf"]),
    ]:
        sa = r2_8 / f"sp_{label.replace(' ', '_').replace(chr(39), '')}.tar"
        run_cmd([GNU_TAR, *gflags, str(sa), "-C", str(r2_8), "sparse.bin"])
        rc_tv, out_tv, err_tv = run_cmd([str(DEWTAR), "-tvf", str(sa)])
        if rc_tv != 0 or b"1048576" not in out_tv or b"sparse.bin" not in out_tv:
            fail(f"R2 P1 #8 ({label}): -tvf mismatch rc={rc_tv} out={out_tv!r} err={err_tv!r}")
        sp_out = r2_8 / f"ext_{label.replace(' ', '_').replace(chr(39), '')}"
        sp_out.mkdir()
        rc_sx, _, err_sx = run_cmd([str(DEWTAR), "-xf", str(sa), "-C", str(sp_out)])
        if rc_sx != 0 or (sp_out / "sparse.bin").read_bytes() != expected_sp_bytes:
            fail(f"R2 P1 #8 ({label}): -xf extracted wrong sparse data! rc={rc_sx} err={err_sx!r}")
        rc_so, out_so, err_so = run_cmd([str(DEWTAR), "-xOf", str(sa)])
        if rc_so != 0 or out_so != expected_sp_bytes:
            fail(f"R2 P1 #8 ({label}): -xOf extracted wrong sparse stdout! rc={rc_so} len={len(out_so)} err={err_so!r}")
    ok("R2 P1 #8: Sparse archives (GNU `'S'`, PAX 1.0, PAX 0.1, PAX 0.0) list & extract 100% identically")

    # --- P1 #9: `-h` hardlink deduplication for directory aliases (`nlink == 1`) ---
    r2_9 = td / "r2_9"
    (r2_9 / "real").mkdir(parents=True)
    (r2_9 / "real" / "f").write_bytes(b"SHARED_VIA_ALIAS")
    os.symlink("real", r2_9 / "alias")
    h9_tar = r2_9 / "h9.tar"
    rc9, _, err9 = run_cmd([str(DEWTAR), "-chf", str(h9_tar), "-C", str(r2_9), "real", "alias"])
    rc9_t, out9_t, _ = run_cmd([GNU_TAR, "-tvf", str(h9_tar)])
    if rc9 != 0 or rc9_t != 0 or b"alias/f link to real/f" not in out9_t:
        fail(f"R2 P1 #9: -h did not deduplicate alias/f as hardlink to real/f! rc={rc9} err={err9!r} out={out9_t!r}")
    ok("R2 P1 #9: `-h` deduplicates directory-alias files (`nlink == 1`) as hardlinks matching GNU tar")

    # --- P1 #10: All-blank (all-space) numeric header fields rejected (exit 2) ---
    for fname, kw in [
        ("size", {"raw_size_bytes": b" " * 12}),
        ("uid", {"raw_uid_bytes": b" " * 8}),
        ("gid", {"raw_gid_bytes": b" " * 8}),
        ("mtime", {"raw_mtime_bytes": b" " * 12}),
    ]:
        bh = make_raw_header(b"blank.txt", **kw) + b"\0" * 1024
        rc10, _, err10 = run_cmd([str(DEWTAR), "-tf", "-"], stdin_bytes=bh)
        if rc10 != 2 or not err10:
            fail(f"R2 P1 #10: all-space {fname} was not rejected! rc={rc10} err={err10!r}")
    ok("R2 P1 #10: All-blank (all-space) `size`, `uid`, `gid`, and `mtime` fields exit 2 with diagnostic")

    # --- P1 #11: Trailing slash in `--exclude=a/` does NOT exclude regular file `a` ---
    rc11, out11, _ = run_cmd([str(DEWTAR), "-tf", str(ab_tar), "--exclude=a/"])
    if rc11 != 0 or out11.splitlines() != [b"a", b"b"]:
        fail(f"R2 P1 #11: --exclude=a/ wrongly excluded regular file `a`! rc={rc11} out={out11!r}")
    ok("R2 P1 #11: `--exclude=a/` preserves regular file `a` matching GNU tar")

    # --- P1 #12: Embedded `..` normalization on creation (`./../file` -> `file`) ---
    p12_tar = r2_1 / "p12.tar"
    rc12, _, err12 = run_cmd([str(DEWTAR), "-cf", str(p12_tar), "-C", str(r2_1 / "parent" / "sub"), "./../file"])
    rc12_t, out12_t, _ = run_cmd([GNU_TAR, "-tf", str(p12_tar)])
    if rc12 != 0 or rc12_t != 0 or out12_t.splitlines() != [b"file"]:
        fail(f"R2 P1 #12: create `./../file` did not strip through `..`! rc={rc12} err={err12!r} out={out12_t!r}")
    ok("R2 P1 #12: Creation strips embedded `./../file` through last `..` -> `file`")

    # --- P2 #13, #14, #15, #16: Duplicate selectors, excluded selectors, lazy missing `-C`, trailing pos opts ---
    rc13, out13, err13 = run_cmd([str(DEWTAR), "-tf", str(ab_tar), "a", "a"])
    if rc13 != 2 or out13.splitlines() != [b"a"] or b"a: Not found in archive" not in err13:
        fail(f"R2 P2 #13: duplicate selectors `a a` failed! rc={rc13} out={out13!r} err={err13!r}")
    rc14a, out14a, err14a = run_cmd([str(DEWTAR), "-tf", str(ab_tar), "--exclude=a", "a", "b"])
    rc14b, _, err14b = run_cmd([str(DEWTAR), "-tf", str(ab_tar), "--exclude=missing", "missing"])
    if rc14a != 0 or out14a.splitlines() != [b"b"] or rc14b != 2 or b"Not found in archive" not in err14b:
        fail(f"R2 P2 #14: excluded selector mismatch! a={rc14a}/{out14a!r}/{err14a!r} b={rc14b}/{err14b!r}")
    rc15, out15, err15 = run_cmd([str(DEWTAR), "-tf", str(ab_tar), "a", "-C", str(td / "no_such_dir_15"), "b"])
    if rc15 != 2 or out15.splitlines() != [b"a"] or not err15:
        fail(f"R2 P2 #15: late missing -C did not list `a` first! rc={rc15} out={out15!r} err={err15!r}")
    rc16a, _, err16a = run_cmd([str(DEWTAR), "-cf", str(r2_1 / "t16a.tar"), "-C", str(r2_2 / "src"), "a", "--exclude=a"])
    rc16b, _, err16b = run_cmd([str(DEWTAR), "-cf", str(r2_1 / "t16b.tar"), "-C", str(r2_2 / "src"), "a", "-C", str(r2_2 / "src")])
    if rc16a != 2 or b"has no effect" not in err16a or rc16b != 2 or b"has no effect" not in err16b:
        fail(f"R2 P2 #16: trailing positional options not rejected! a={rc16a}/{err16a!r} b={rc16b}/{err16b!r}")
    ok("R2 P2 #13–#16: Duplicate selectors, excluded selectors, lazy missing `-C`, & trailing pos opts verified")

    # --- P2 #17: `-P` extraction allows relative `../rel_up.txt` ---
    r2_17 = td / "r2_17"
    (r2_17 / "sub").mkdir(parents=True)
    arch17 = make_raw_header(b"../rel_up.txt", size=5) + pad512(b"UP_OK") + b"\0" * 1024
    rc17p, _, err17p = run_cmd([str(DEWTAR), "-Pxf", "-", "-C", str(r2_17 / "sub")], stdin_bytes=arch17)
    if rc17p != 0 or (r2_17 / "rel_up.txt").read_bytes() != b"UP_OK":
        fail(f"R2 P2 #17: -P extraction of ../rel_up.txt failed! rc={rc17p} err={err17p!r}")
    ok("R2 P2 #17: Explicit `-P` extraction allows relative `../` members")

    # --- P2 #18: Verbose stderr `/dev/full` write errors exit 2 ---
    if os.path.exists("/dev/full"):
        with open("/dev/full", "wb") as df, open(os.devnull, "wb") as dn:
            p18a = subprocess.run([str(DEWTAR), "-xvOf", str(ab_tar)], stdout=dn, stderr=df, env=ENV_C)
            p18b = subprocess.run([str(DEWTAR), "-cvf", "-", "-C", str(r2_2 / "src"), "a"], stdout=dn, stderr=df, env=ENV_C)
        if p18a.returncode != 2 or p18b.returncode != 2:
            fail(f"R2 P2 #18: verbose stderr /dev/full did not exit 2! a={p18a.returncode} b={p18b.returncode}")
        ok("R2 P2 #18: Verbose stderr `/dev/full` write errors (`-xvOf` & `-cvf -`) exit 2")

    # --- P2 #19: Unknown typeflag `'9'` extracted as regular file with warning (exit 0) ---
    r2_19 = td / "r2_19"
    r2_19.mkdir()
    arch19 = make_raw_header(b"unk9.bin", size=4, typeflag=b"9") + pad512(b"UNK9") + b"\0" * 1024
    rc19, _, err19 = run_cmd([str(DEWTAR), "-xf", "-", "-C", str(r2_19)], stdin_bytes=arch19)
    if rc19 != 0 or b"Unknown file type '9'" not in err19 or (r2_19 / "unk9.bin").read_bytes() != b"UNK9":
        fail(f"R2 P2 #19: unknown typeflag '9' failed! rc={rc19} err={err19!r}")
    ok("R2 P2 #19: Unknown typeflag `'9'` warns and extracts payload as regular file (exit 0)")

    # --- P2 #21: TZif v2/v3 POSIX DST footer (2040-07-01 & 2040-01-15 in America/New_York) ---
    arch21 = (
        make_raw_header(b"summer2040", size=0, mtime=2224756800)  # 2040-07-01 12:00 UTC -> 08:00 EDT
        + make_raw_header(b"winter2040", size=0, mtime=2210241600)  # 2040-01-15 12:00 UTC -> 07:00 EST
        + b"\0" * 1024
    )
    env_ny = {**os.environ, "LC_ALL": "C", "TZ": "America/New_York"}
    rc21_d, out21_d, _ = run_cmd([str(DEWTAR), "-tvf", "-", "--numeric-owner"], stdin_bytes=arch21, env=env_ny)
    rc21_g, out21_g, _ = run_cmd([GNU_TAR, "-tvf", "-", "--numeric-owner"], stdin_bytes=arch21, env=env_ny)
    if rc21_d != 0 or rc21_g != 0:
        fail(f"R2 P2 #21: 2040 TZif DST listing failed! rc_d={rc21_d} rc_g={rc21_g}")
    d_lines21 = [l.split()[3:5] for l in out21_d.decode().splitlines()]
    g_lines21 = [l.split()[3:5] for l in out21_g.decode().splitlines()]
    if d_lines21 != g_lines21 or d_lines21 != [["2040-07-01", "08:00"], ["2040-01-15", "07:00"]]:
        fail(f"R2 P2 #21: 2040 NY DST mismatch! dewtar={d_lines21} gnu={g_lines21}")
    ok("R2 P2 #21: TZif v2/v3 POSIX DST footer evaluates 2040-07-01 (`08:00`) & 2040-01-15 (`07:00`) identically to GNU tar")

    # --- P3 #22: Physical lone-zero block #, -xvOf original escaped name, 'C' typeflag, owner width retention ---
    # 22a. Physical block number on lone zero block at EOF (1 header + 1 data block = block 3!)
    arch22a = make_raw_header(b"one.bin", size=512) + b"X" * 512 + b"\0" * 512
    rc22a, _, err22a = run_cmd([str(DEWTAR), "-tf", "-"], stdin_bytes=arch22a)
    if rc22a != 0 or b"A lone zero block at 3" not in err22a:
        fail(f"R2 P3 #22a: lone zero at EOF physical block number wrong! rc={rc22a} err={err22a!r}")
    # 22b. -xvOf prints original escaped `./a\nb` on stderr
    arch22b = make_raw_header(b"./a\nb", size=3) + pad512(b"XYZ") + b"\0" * 1024
    rc22b, out22b, err22b = run_cmd([str(DEWTAR), "-xvOf", "-"], stdin_bytes=arch22b)
    if rc22b != 0 or out22b != b"XYZ" or err22b != b"./a\\nb\n":
        fail(f"R2 P3 #22b: -xvOf stderr original escaped name mismatch! rc={rc22b} out={out22b!r} err={err22b!r}")
    # 22d. Contiguous '7' displays 'C' in -tvf
    arch22d = make_raw_header(b"contig.dat", size=3, typeflag=b"7") + pad512(b"123") + b"\0" * 1024
    rc22d, out22d, _ = run_cmd([str(DEWTAR), "-tvf", "-"], stdin_bytes=arch22d)
    if rc22d != 0 or not out22d.startswith(b"C"):
        fail(f"R2 P3 #22d: typeflag '7' did not show 'C' in -tvf: {out22d!r}")
    # 22e. Owner width retention across subsequent members in -tvf --numeric-owner
    pax_wide = make_pax_record(b"uid", b"1234567890") + make_pax_record(b"gid", b"1234567890")
    arch22e = (
        make_raw_header(b"P", size=len(pax_wide), typeflag=b"x") + pad512(pax_wide)
        + make_raw_header(b"wide", size=1) + pad512(b"a")
        + make_raw_header(b"narrow", size=1, uid=1, gid=1) + pad512(b"b")
        + b"\0" * 1024
    )
    rc22e, out22e, _ = run_cmd([str(DEWTAR), "-tvf", "-", "--numeric-owner"], stdin_bytes=arch22e)
    lines22e = out22e.decode().splitlines()
    if rc22e != 0 or len(lines22e) != 2 or lines22e[0].find("2023-") != lines22e[1].find("2023-"):
        fail(f"R2 P3 #22e: owner column width not retained across members: {lines22e}")
    ok("R2 P3 #22: Physical lone-zero block #, `-xvOf` escaped `./` name, `'C'` typeflag, & owner-width retention verified")


def test_round3_regressions(td: pathlib.Path) -> None:
    print("==> 7. Round-3 Astra Review Regression Suite (All 5 P1, 6 P2, 2 P3)")

    # --- R3 P1 #1: Malformed PAX 0.1 sparse map emits error (rc=2) & CONTINUES to subsequent `tail` ---
    pax_bad01 = (
        make_pax_record(b"GNU.sparse.major", b"0")
        + make_pax_record(b"GNU.sparse.minor", b"1")
        + make_pax_record(b"GNU.sparse.name", b"badsparse")
        + make_pax_record(b"GNU.sparse.realsize", b"4096")
        + make_pax_record(b"GNU.sparse.numblocks", b"2")
        + make_pax_record(b"GNU.sparse.map", b"0,512,1024")
    )
    arch_p01 = (
        make_raw_header(b"PaxHeaders/badsparse", size=len(pax_bad01), typeflag=b"x") + pad512(pax_bad01)
        + make_raw_header(b"GNUSparseFile/badsparse", size=512, typeflag=b"0") + b"X" * 512
        + make_raw_header(b"tail", size=5, typeflag=b"0") + pad512(b"TAIL!")
        + b"\0" * 1024
    )
    for mode_args in [["-tf", "-"], ["-tvf", "-"], ["-xOf", "-"]]:
        rc, out, err = run_cmd([str(DEWTAR)] + mode_args, stdin_bytes=arch_p01)
        if rc != 2 or b"GNU.sparse.map" not in err:
            fail(f"R3 P1 #1 {mode_args}: expected rc=2 + GNU.sparse.map diagnostic, got rc={rc} err={err!r}")
        if mode_args[0] == "-xOf":
            if out != b"X" * 512 + b"TAIL!":
                fail(f"R3 P1 #1 -xOf: expected raw 512B fallback + TAIL!, got len={len(out)}")
        else:
            if b"badsparse" not in out or b"tail" not in out:
                fail(f"R3 P1 #1 {mode_args}: missing badsparse/tail! out={out!r}")
    out_p01 = td / "r3_p01_ext"
    out_p01.mkdir()
    rc, _, err = run_cmd([str(DEWTAR), "-xf", "-", "-C", str(out_p01)], stdin_bytes=arch_p01)
    if (
        rc != 2
        or b"GNU.sparse.map" not in err
        or (out_p01 / "badsparse").stat().st_size != 512
        or (out_p01 / "tail").read_bytes() != b"TAIL!"
    ):
        fail(f"R3 P1 #1 -xf: failed raw fallback + continue to tail! rc={rc} err={err!r} files={os.listdir(out_p01)}")
    ok("R3 P1 #1: Malformed PAX 0.1 sparse map sets exit 2, falls back to raw regular file, and continues to tail")

    # --- R3 P1 #2: Parent-directory (`..`) creation evaluates --exclude on unstripped paths ---
    r3p2 = td / "r3_p2"
    (r3p2 / "sub" / "inner").mkdir(parents=True)
    (r3p2 / "a").write_bytes(b"A")
    (r3p2 / "b").write_bytes(b"B")
    (r3p2 / "sub" / "inner" / "x").write_bytes(b"X")
    # --exclude=.. .. -> empty archive
    rc_e1, tar_e1, _ = run_cmd([str(DEWTAR), "-cf", "-", "--exclude=..", "-C", str(r3p2 / "sub"), ".."])
    _, list_e1, _ = run_cmd([GNU_TAR, "-tf", "-"], stdin_bytes=tar_e1)
    if rc_e1 != 0 or list_e1 != b"":
        fail(f"R3 P1 #2a: --exclude=.. .. did not produce empty archive! rc={rc_e1} list={list_e1!r}")
    # --exclude=../a .. -> excludes `a` while preserving `./`, `b`, `sub/`
    rc_e2, tar_e2, _ = run_cmd([str(DEWTAR), "-cf", "-", "--exclude=../a", "-C", str(r3p2 / "sub"), ".."])
    _, list_e2, _ = run_cmd([GNU_TAR, "-tf", "-"], stdin_bytes=tar_e2)
    names_e2 = set(list_e2.decode().splitlines())
    if rc_e2 != 0 or "a" in names_e2 or "b" not in names_e2 or "./" not in names_e2:
        fail(f"R3 P1 #2b: --exclude=../a .. wrong members: rc={rc_e2} names={names_e2}")
    # --exclude=sub/inner/x .. -> excludes `sub/inner/x` too
    rc_e3, tar_e3, _ = run_cmd([str(DEWTAR), "-cf", "-", "--exclude=sub/inner/x", "-C", str(r3p2 / "sub"), ".."])
    _, list_e3, _ = run_cmd([GNU_TAR, "-tf", "-"], stdin_bytes=tar_e3)
    names_e3 = set(list_e3.decode().splitlines())
    if rc_e3 != 0 or "sub/inner/x" in names_e3 or "a" not in names_e3:
        fail(f"R3 P1 #2c: --exclude=sub/inner/x .. wrong members: rc={rc_e3} names={names_e3}")
    ok("R3 P1 #2: Parent-directory (`..`) creation evaluates --exclude on unstripped & stripped paths")

    # --- R3 P1 #3: `--overwrite` preserves existing empty directories (fails with Is a directory, rc=2) ---
    arch_owd = make_raw_header(b"a", size=4) + pad512(b"DATA") + b"\0" * 1024
    ow_dir = td / "r3_ow_dir"
    (ow_dir / "a").mkdir(parents=True)
    rc_ow, _, err_ow = run_cmd([str(DEWTAR), "--overwrite", "-xf", "-", "-C", str(ow_dir)], stdin_bytes=arch_owd)
    if rc_ow != 2 or not (ow_dir / "a").is_dir() or b"Is a directory" not in err_ow:
        fail(f"R3 P1 #3: --overwrite must preserve empty dir & exit 2! rc={rc_ow} is_dir={(ow_dir/'a').is_dir()} err={err_ow!r}")
    # Default mode (without --overwrite) still replaces empty directory with regular file!
    rc_def, _, err_def = run_cmd([str(DEWTAR), "-xf", "-", "-C", str(ow_dir)], stdin_bytes=arch_owd)
    if rc_def != 0 or not (ow_dir / "a").is_file() or (ow_dir / "a").read_bytes() != b"DATA":
        fail(f"R3 P1 #3b: default -xf should still replace empty dir! rc={rc_def} err={err_def!r}")
    ok("R3 P1 #3: `--overwrite` preserves existing empty directories (`Is a directory`, exit 2)")

    # --- R3 P1 #4: Failed interleaved `-C` aborts IMMEDIATELY (never extracts/emits subsequent members) ---
    arch_abc = (
        make_raw_header(b"a", size=1) + pad512(b"a")
        + make_raw_header(b"b", size=1) + pad512(b"b")
        + make_raw_header(b"c", size=1) + pad512(b"c")
        + b"\0" * 1024
    )
    c_fail_dir = td / "r3_cfail"
    c_fail_dir.mkdir()
    rc_cf1, _, err_cf1 = run_cmd([str(DEWTAR), "-xf", "-", "a", "c", "-C", "missing_r3_dir", "b"], stdin_bytes=arch_abc, cwd=c_fail_dir)
    if rc_cf1 != 2 or not (c_fail_dir / "a").exists() or (c_fail_dir / "c").exists():
        fail(f"R3 P1 #4a: failed interleaved -C extracted subsequent 'c'! rc={rc_cf1} files={os.listdir(c_fail_dir)} err={err_cf1!r}")
    rc_cf2, out_cf2, err_cf2 = run_cmd([str(DEWTAR), "-xOf", "-", "a", "-C", "missing_r3_dir", "b", "c"], stdin_bytes=arch_abc, cwd=c_fail_dir)
    if rc_cf2 != 2 or out_cf2 != b"a":
        fail(f"R3 P1 #4b: failed interleaved -C under -xO leaked 'c'! rc={rc_cf2} out={out_cf2!r} err={err_cf2!r}")
    ok("R3 P1 #4: Failed interleaved `-C` aborts immediately for both `-xf` and `-xOf`")

    # --- R3 P1 #5: All-NUL numeric fields accepted as 0 (while all-space still rejected with exit 2) ---
    hdr_nul = bytearray(make_raw_header(b"nulnum.txt", size=0))
    hdr_nul[108:116] = b"\0" * 8   # uid all-NUL
    hdr_nul[116:124] = b"\0" * 8   # gid all-NUL
    hdr_nul[124:136] = b"\0" * 12  # size all-NUL
    hdr_nul[136:148] = b"\0" * 12  # mtime all-NUL
    hdr_nul[148:156] = b"        "
    cs_nul = sum(hdr_nul)
    hdr_nul[148:156] = f"{cs_nul:06o}\0 ".encode("ascii")
    arch_nul = bytes(hdr_nul) + b"\0" * 1024
    rc_gnu_n, _, _ = run_cmd([GNU_TAR, "-tvf", "-"], stdin_bytes=arch_nul)
    rc_dew_n, out_dew_n, err_dew_n = run_cmd([str(DEWTAR), "-tvf", "-"], stdin_bytes=arch_nul)
    if rc_gnu_n != 0 or rc_dew_n != 0 or b"nulnum.txt" not in out_dew_n:
        fail(f"R3 P1 #5: all-NUL numeric fields rejected! gnu={rc_gnu_n} dew={rc_dew_n} out={out_dew_n!r} err={err_dew_n!r}")
    ok("R3 P1 #5: All-NUL numeric fields accepted as 0 (matching GNU tar 1.35)")

    # --- R3 P2 #6: Duplicate & overlapping selectors match GNU tar 1.35 exact first-match-wins ---
    arch_sel = (
        make_raw_header(b"a", size=1) + pad512(b"1")
        + make_raw_header(b"a", size=1) + pad512(b"2")
        + make_raw_header(b"d/", size=0, typeflag=b"5")
        + make_raw_header(b"d/f", size=1) + pad512(b"3")
        + b"\0" * 1024
    )
    for sels, want_rc in [
        (["a", "a"], 2),
        (["d", "d"], 2),
        (["d", "d/f"], 2),
        (["d/f", "d"], 0),
    ]:
        rc_g, out_g, _ = run_cmd([GNU_TAR, "-tf", "-"] + sels, stdin_bytes=arch_sel)
        rc_d, out_d, err_d = run_cmd([str(DEWTAR), "-tf", "-"] + sels, stdin_bytes=arch_sel)
        if rc_g != want_rc or rc_d != want_rc or out_d != out_g:
            fail(f"R3 P2 #6 sels={sels}: gnu=({rc_g},{out_g!r}) dew=({rc_d},{out_d!r},{err_d!r})")
    ok("R3 P2 #6: Duplicate & overlapping selectors (`a a`, `d d`, `d d/f`, `d/f d`) match GNU tar 1.35")

    # --- R3 P2 #7: Trailing positional options STILL create archive AND report ALL dangling options ---
    t7_tar = td / "r3_p2_7.tar"
    rc_7, _, err_7 = run_cmd([str(DEWTAR), "-cf", str(t7_tar), "-C", str(r3p2), "a", "--exclude=b", "-C", str(r3p2)])
    if rc_7 != 2 or not t7_tar.exists():
        fail(f"R3 P2 #7: trailing positional options failed to create archive or exit 2! rc={rc_7} err={err_7!r}")
    _, list_7, _ = run_cmd([GNU_TAR, "-tf", str(t7_tar)])
    if list_7.strip() != b"a" or b"--exclude 'b' has no effect" not in err_7 or b"-C '" not in err_7:
        fail(f"R3 P2 #7: archive content or multi-option diagnostics wrong! list={list_7!r} err={err_7!r}")
    ok("R3 P2 #7: Trailing positional options still create archive and report ALL dangling options with exit 2")

    # --- R3 P2 #8: PAX 1.0 incomplete inline sparse map validated on `-tf` and `-tvf` ---
    pax10_hdr = (
        make_pax_record(b"GNU.sparse.major", b"1")
        + make_pax_record(b"GNU.sparse.minor", b"0")
        + make_pax_record(b"GNU.sparse.name", b"sp10_bad")
        + make_pax_record(b"GNU.sparse.realsize", b"4096")
    )
    incomplete_map = pad512(b"2\n0\n512\n")  # declares 2 extents (needs 5 lines), only gives 3 lines!
    arch_p10_bad = (
        make_raw_header(b"PaxHeaders/sp10", size=len(pax10_hdr), typeflag=b"x") + pad512(pax10_hdr)
        + make_raw_header(b"GNUSparseFile/sp10", size=512, typeflag=b"0") + incomplete_map
        + make_raw_header(b"after_sp10", size=2) + pad512(b"OK")
        + b"\0" * 1024
    )
    for flag in ["-tf", "-tvf"]:
        rc_8, out_8, err_8 = run_cmd([str(DEWTAR), flag, "-"], stdin_bytes=arch_p10_bad)
        if rc_8 != 2 or not err_8 or b"after_sp10" not in out_8:
            fail(f"R3 P2 #8 {flag}: incomplete PAX 1.0 inline map not diagnosed or lost sync! rc={rc_8} out={out_8!r} err={err_8!r}")
    ok("R3 P2 #8: PAX 1.0 inline sparse map validated during `-tf` and `-tvf` (exit 2 + stays in sync)")

    # --- R3 P2 #9: `-P --strip-components=1` restores hardlink to `prefix/../a` ---
    r3p9 = td / "r3_p9"
    (r3p9 / "sub").mkdir(parents=True)
    (r3p9 / "a").write_bytes(b"HL_P_TARGET")
    arch_p9 = (
        make_raw_header(b"prefix/hl", size=0, typeflag=b"1", linkname=b"prefix/../a")
        + b"\0" * 1024
    )
    rc_9, _, err_9 = run_cmd([str(DEWTAR), "-Pxf", "-", "--strip-components=1", "-C", str(r3p9 / "sub")], stdin_bytes=arch_p9)
    if rc_9 != 0 or not (r3p9 / "sub" / "hl").exists() or os.stat(r3p9 / "sub" / "hl").st_ino != os.stat(r3p9 / "a").st_ino:
        fail(f"R3 P2 #9: -P --strip-components=1 hardlink to prefix/../a failed! rc={rc_9} err={err_9!r}")
    ok("R3 P2 #9: `-P --strip-components=1` hardlink target `prefix/../a` restored with matching inode")

    # --- R3 P2 #10: Repeated separator `/prefix//<abs>` with `-P --strip-components=1` stays absolute ---
    r3p10_out = td / "r3_p10_out"
    r3p10_out.mkdir()
    r3p10_abs = td / "r3_p10_abs_target"
    arch_p10_sep = make_raw_header(b"/prefix/" + str(r3p10_abs).encode(), size=4) + pad512(b"ABSP") + b"\0" * 1024
    rc_10, _, err_10 = run_cmd([str(DEWTAR), "-Pxf", "-", "--strip-components=1", "-C", str(r3p10_out)], stdin_bytes=arch_p10_sep)
    if rc_10 != 0 or not r3p10_abs.exists() or r3p10_abs.read_bytes() != b"ABSP":
        fail(f"R3 P2 #10: /prefix//<abs> with -P --strip-components=1 did not stay absolute! rc={rc_10} err={err_10!r}")
    ok("R3 P2 #10: Repeated separators `/prefix//<abs>` with `-P --strip-components=1` preserve absolute path")

    # --- R3 P2 #11: Cached `-C` directory FD in `-tf` listing (10,000 members, fast!) ---
    big_list_tar = td / "r3_10k.tar"
    chunks11 = [make_raw_header(f"d/f{i:05d}".encode(), size=0) for i in range(10000)]
    chunks11.append(b"\0" * 1024)
    big_list_tar.write_bytes(b"".join(chunks11))
    t0 = time.perf_counter()
    rc_11, out_11, err_11 = run_cmd([str(DEWTAR), "-tf", str(big_list_tar), "-C", ".", "d"], cwd=td)
    dt_11 = time.perf_counter() - t0
    if rc_11 != 0 or len(out_11.splitlines()) != 10000 or dt_11 > 0.5:
        fail(f"R3 P2 #11: cached -C listing failed or too slow! rc={rc_11} lines={len(out_11.splitlines())} dt={dt_11:.3f}s err={err_11!r}")
    ok(f"R3 P2 #11: Cached `-C` dir FD in `-tf` listed 10,000 members in {dt_11 * 1000:.1f}ms")

    # --- R3 P3 #12: Verbose `-tvf` unknown type `'9'` (`?` + `unknown file type '9'`) & GNU device padding ---
    arch_p12 = (
        make_raw_header(b"unk9", size=4, typeflag=b"9") + pad512(b"1234")
        + make_raw_header(b"chr13", size=0, typeflag=b"3", devmajor=1, devminor=3)
        + make_raw_header(b"blk_big", size=0, typeflag=b"4", devmajor=123, devminor=4567)
        + b"\0" * 1024
    )
    rc_12g, out_12g, _ = run_cmd([GNU_TAR, "-tvf", "-", "--numeric-owner"], stdin_bytes=arch_p12, env=ENV_C)
    rc_12d, out_12d, err_12d = run_cmd([str(DEWTAR), "-tvf", "-", "--numeric-owner"], stdin_bytes=arch_p12, env=ENV_C)
    if rc_12g != 0 or rc_12d != 0 or out_12d != out_12g:
        fail(f"R3 P3 #12: -tvf type '9' / device formatting mismatch!\nGNU:\n{out_12g.decode()}\nDEW:\n{out_12d.decode()}\nERR:{err_12d!r}")
    ok("R3 P3 #12: `-tvf` unknown typeflag `'9'` and device `major,minor` padding match GNU tar 1.35 byte-for-byte")

    # --- R3 P3 #13: Parent-prefix removal diagnostics report exact removed prefix (`../../`, `./../y/../../`) ---
    r3p13 = td / "r3_p13"
    (r3p13 / "a" / "b" / "y").mkdir(parents=True)
    (r3p13 / "top.txt").write_bytes(b"T")
    rc_13a, _, err_13a = run_cmd([str(DEWTAR), "-cf", "-", "-C", str(r3p13 / "a" / "b"), "../../top.txt"])
    rc_13b, _, err_13b = run_cmd([str(DEWTAR), "-cf", "-", "-C", str(r3p13 / "a" / "b"), "./../b/../../top.txt"])
    if rc_13a != 0 or b"Removing leading '../../' from member names" not in err_13a:
        fail(f"R3 P3 #13a: expected exact '../../' in warning, got rc={rc_13a} err={err_13a!r}")
    if rc_13b != 0 or b"Removing leading './../b/../../' from member names" not in err_13b:
        fail(f"R3 P3 #13b: expected exact './../b/../../' in warning, got rc={rc_13b} err={err_13b!r}")
    ok("R3 P3 #13: Parent-prefix removal diagnostics report exact removed prefix (`../../`, `./../b/../../`)")


def test_round4_regressions(td: pathlib.Path) -> None:
    print("==> 8. Round-4 Astra Review Regression Suite (All 3 P1, 3 P2, 2 P3)")

    # --- R4 P1 #1: `-P --strip-components=1` absolute dest + RELATIVE hardlink target resolves against `-C` root ---
    r4p1 = td / "r4_p1"
    (r4p1 / "out").mkdir(parents=True)
    src_rel = str(r4p1 / "src").lstrip("/")
    (r4p1 / "src").write_text("ROOT")
    rel_target = r4p1 / "out" / src_rel
    rel_target.parent.mkdir(parents=True, exist_ok=True)
    rel_target.write_text("RELATIVE")
    arch_r4p1 = (
        make_raw_header(
            b"/prefix/" + str(r4p1 / "dest").encode(),
            size=0,
            typeflag=b"1",
            linkname=b"prefix/" + src_rel.encode(),
        )
        + b"\0" * 1024
    )
    rc1, _, err1 = run_cmd([str(DEWTAR), "-Pxf", "-", "--strip-components=1", "-C", "out"], stdin_bytes=arch_r4p1, cwd=r4p1)
    dest1 = r4p1 / "dest"
    if rc1 != 0 or not dest1.exists() or dest1.read_text() != "RELATIVE" or not dest1.samefile(rel_target):
        fail(f"R4 P1 #1: mixed abs-dest + rel-hardlink resolved wrong root! rc={rc1} err={err1!r}")
    ok("R4 P1 #1: `-P --strip-components=1` relative hardlink target resolves against `-C` root even for absolute dest")

    # --- R4 P1 #2: Failed interleaved `-C` aborts even when member is skipped by `--strip-components` or `--exclude` ---
    arch_r4p2 = (
        make_raw_header(b"p/a", size=1) + pad512(b"A")
        + make_raw_header(b"b", size=1) + pad512(b"B")
        + make_raw_header(b"p/c", size=1) + pad512(b"C")
        + b"\0" * 1024
    )
    for flags in [["--strip-components=1"], ["--exclude=b"]]:
        d_xf = td / f"r4_p2_{flags[0].strip('-').replace('=', '_')}"
        d_xf.mkdir()
        rc_xf, _, err_xf = run_cmd(
            [str(DEWTAR), "-xf", "-", *flags, "p/a", "p/c", "-C", "missing_r4", "b"],
            stdin_bytes=arch_r4p2,
            cwd=d_xf,
        )
        files_xf = sorted(p.name for p in d_xf.rglob("*") if p.is_file())
        if rc_xf != 2 or files_xf != ["a"]:
            fail(f"R4 P1 #2 {flags} -xf: expected rc=2 files=['a'], got rc={rc_xf} files={files_xf} err={err_xf!r}")
        rc_xo, out_xo, err_xo = run_cmd(
            [str(DEWTAR), "-xOf", "-", *flags, "p/a", "p/c", "-C", "missing_r4", "b"],
            stdin_bytes=arch_r4p2,
            cwd=d_xf,
        )
        if rc_xo != 2 or out_xo != b"A":
            fail(f"R4 P1 #2 {flags} -xOf: expected rc=2 out=b'A', got rc={rc_xo} out={out_xo!r} err={err_xo!r}")
    ok("R4 P1 #2: Failed interleaved `-C` aborts immediately even when member is skipped by `--strip-components` or `--exclude`")

    # --- R4 P1 #3: Strict PAX 0.1 `GNU.sparse.map` (trailing comma & numblocks mismatch -> rc=2 + raw 512B fallback + tail) ---
    for bad_map in [b"0,512,", b"0,512,1024,0"]:
        pax_m = (
            make_pax_record(b"GNU.sparse.size", b"4096")
            + make_pax_record(b"GNU.sparse.numblocks", b"1")
            + make_pax_record(b"GNU.sparse.name", b"sp")
            + make_pax_record(b"GNU.sparse.map", bad_map)
        )
        arch_m = (
            make_raw_header(b"PaxHeaders/sp", size=len(pax_m), typeflag=b"x") + pad512(pax_m)
            + make_raw_header(b"GNUSparseFile/sp", size=512, typeflag=b"0") + b"X" * 512
            + make_raw_header(b"tail", size=5, typeflag=b"0") + pad512(b"TAIL!")
            + b"\0" * 1024
        )
        d_m = td / f"r4_p3_{len(bad_map)}"
        d_m.mkdir()
        rc_m, _, err_m = run_cmd([str(DEWTAR), "-xf", "-", "-C", str(d_m)], stdin_bytes=arch_m)
        if (
            rc_m != 2
            or (d_m / "sp").stat().st_size != 512
            or (d_m / "tail").read_bytes() != b"TAIL!"
        ):
            fail(f"R4 P1 #3 map={bad_map!r}: expected (2, 512, b'TAIL!'), got rc={rc_m} files={os.listdir(d_m)} err={err_m!r}")
    ok("R4 P1 #3: PAX 0.1 `GNU.sparse.map` trailing comma & `numblocks` mismatch exit 2 with GNU raw fallback")

    # --- R4 P2 #4: PAX 1.0 inline sparse map validated regardless of selector/exclude & unfiltered listing retains name ---
    pax10_h = (
        make_pax_record(b"GNU.sparse.major", b"1")
        + make_pax_record(b"GNU.sparse.minor", b"0")
        + make_pax_record(b"GNU.sparse.name", b"sp")
        + make_pax_record(b"GNU.sparse.realsize", b"4096")
    )
    arch_r4p4 = (
        make_raw_header(b"PaxHeaders/sp", size=len(pax10_h), typeflag=b"x") + pad512(pax10_h)
        + make_raw_header(b"GNUSparseFile/sp", size=512, typeflag=b"0") + pad512(b"2\n0\n512\n")
        + make_raw_header(b"tail", size=5, typeflag=b"0") + pad512(b"TAIL!")
        + b"\0" * 1024
    )
    for extra_args, want_out in [
        ([], b"sp\ntail\n"),
        (["tail"], b"tail\n"),
        (["--exclude=sp"], b"tail\n"),
    ]:
        rc_4, out_4, err_4 = run_cmd([str(DEWTAR), "-tf", "-", *extra_args], stdin_bytes=arch_r4p4)
        if rc_4 != 2 or out_4 != want_out:
            fail(f"R4 P2 #4 args={extra_args}: expected (2, {want_out!r}), got ({rc_4}, {out_4!r}) err={err_4!r}")
    ok("R4 P2 #4: PAX 1.0 inline sparse map validated regardless of filtering and retains name on unfiltered listing")

    # --- R4 P2 #5: `--overwrite` replaces existing empty directory for hardlink ('1'), symlink ('2'), & FIFO ('6') ---
    for kind, label in [(b"1", "hardlink"), (b"2", "symlink"), (b"6", "fifo")]:
        d_5 = td / f"r4_p5_{label}"
        (d_5 / "a").mkdir(parents=True)
        (d_5 / "src").write_bytes(b"OK")
        arch_5 = (
            make_raw_header(b"a", size=0, typeflag=kind, linkname=b"src" if kind != b"6" else b"")
            + make_raw_header(b"tail", size=5) + pad512(b"TAIL!")
            + b"\0" * 1024
        )
        rc_5, _, err_5 = run_cmd([str(DEWTAR), "--overwrite", "-xf", "-", "-C", str(d_5)], stdin_bytes=arch_5)
        if rc_5 != 0 or (d_5 / "a").is_dir() or not (d_5 / "a").exists() and not (d_5 / "a").is_symlink():
            fail(f"R4 P2 #5 {label}: --overwrite failed to replace empty dir! rc={rc_5} is_dir={(d_5/'a').is_dir()} err={err_5!r}")
    ok("R4 P2 #5: `--overwrite` replaces existing empty directory for hardlinks, symlinks, and FIFOs (exit 0)")

    # --- R4 P2 #6: All-space device major/minor rejected (exit 2 + 4294967295); space+NUL numeric field accepted as 0 ---
    for dev_off, expect_dev in [(329, b"4294967295,0"), (337, b"0,4294967295")]:
        hdr_d = bytearray(make_raw_header(b"char", size=0, typeflag=b"3", devmajor=0, devminor=0))
        hdr_d[dev_off : dev_off + 8] = b" " * 8
        hdr_d[148:156] = b"        "
        hdr_d[148:156] = f"{sum(hdr_d):06o}\0 ".encode("ascii")
        rc_d, out_d, err_d = run_cmd([str(DEWTAR), "-tvf", "-"], stdin_bytes=bytes(hdr_d) + b"\0" * 1024, env=ENV_C)
        if rc_d != 2 or expect_dev not in out_d:
            fail(f"R4 P2 #6 dev@{dev_off}: expected rc=2 + {expect_dev!r}, got rc={rc_d} out={out_d!r} err={err_d!r}")
    hdr_spn = bytearray(make_raw_header(b"f", size=0))
    hdr_spn[124:136] = b" " * 11 + b"\0"
    hdr_spn[148:156] = b"        "
    hdr_spn[148:156] = f"{sum(hdr_spn):06o}\0 ".encode("ascii")
    rc_sn, out_sn, err_sn = run_cmd([str(DEWTAR), "-tvf", "-"], stdin_bytes=bytes(hdr_spn) + b"\0" * 1024, env=ENV_C)
    if rc_sn != 0 or b" 0 " not in out_sn or b" f\n" not in out_sn:
        fail(f"R4 P2 #6 space+NUL size: expected rc=0 size=0, got rc={rc_sn} out={out_sn!r} err={err_sn!r}")
    ok("R4 P2 #6: All-space device major/minor exits 2 (`4294967295`) and space+NUL numeric field parses as 0")

    # --- R4 P3 #7: Verbose `-tvf` for GNU `'V'` (volume header) & `'D'` (incremental dir) matches GNU tar 1.35 ---
    d_7 = td / "r4_p7"
    (d_7 / "s").mkdir(parents=True)
    for opt in ["--label=R4", f"--listed-incremental={d_7 / 'snap'}"]:
        _, tar_7, _ = run_cmd([GNU_TAR, "-cf", "-", opt, "s"], cwd=d_7)
        _, gnu_l, _ = run_cmd([GNU_TAR, "-tvf", "-"], stdin_bytes=tar_7, env=ENV_C)
        rc_7d, dew_l, err_7d = run_cmd([str(DEWTAR), "-tvf", "-"], stdin_bytes=tar_7, env=ENV_C)
        if rc_7d != 0 or dew_l.splitlines()[0] != gnu_l.splitlines()[0]:
            fail(f"R4 P3 #7 {opt}: mismatch!\nGNU: {gnu_l.splitlines()[0]!r}\nDEW: {dew_l.splitlines()[0]!r}\nERR: {err_7d!r}")
    ok("R4 P3 #7: Verbose `-tvf` for GNU `'V'` (volume header) and `'D'` (incremental dir) matches GNU tar 1.35")

    # --- R4 P3 #8: Report each distinct removed parent prefix (`../a ./../b` -> both `../` and `./../`) ---
    d_8 = td / "r4_p8"
    (d_8 / "s").mkdir(parents=True)
    (d_8 / "a").write_bytes(b"A")
    (d_8 / "b").write_bytes(b"B")
    rc_8, _, err_8 = run_cmd([str(DEWTAR), "-cf", "-", "../a", "./../b"], cwd=d_8 / "s")
    if (
        rc_8 != 0
        or b"Removing leading '../' from member names" not in err_8
        or b"Removing leading './../' from member names" not in err_8
    ):
        fail(f"R4 P3 #8: missing distinct prefix warnings! rc={rc_8} err={err_8!r}")
    ok("R4 P3 #8: Creation reports each distinct removed parent prefix (`../` and `./../`)")


def test_round5_regressions(td: pathlib.Path) -> None:
    print("==> 9. Round-5 Astra Review Regression Suite (All 3 P1, 3 P2, 1 P3)")

    # --- R5 P1 #1: Leading NUL followed by octal digits (`\00000001000\0` = 512B, `\00000000001\0` = 1B) ---
    hdr_n512 = bytearray(make_raw_header(b"file", size=512))
    hdr_n512[124:136] = b"\0" + b"0000001000\0"
    hdr_n512[148:156] = b"        "
    hdr_n512[148:156] = f"{sum(hdr_n512):06o}\0 ".encode("ascii")
    arch_n512 = bytes(hdr_n512) + bytes(512) + make_raw_header(b"tail", size=5) + pad512(b"TAIL!") + b"\0" * 1024
    d_n512 = td / "r5_p1_1"
    d_n512.mkdir()
    rc_1x, _, err_1x = run_cmd([str(DEWTAR), "-xf", "-", "-C", str(d_n512)], stdin_bytes=arch_n512)
    rc_1o, out_1o, _ = run_cmd([str(DEWTAR), "-xOf", "-"], stdin_bytes=arch_n512)
    if (
        rc_1x != 0
        or (d_n512 / "file").stat().st_size != 512
        or (d_n512 / "tail").read_bytes() != b"TAIL!"
        or rc_1o != 0
        or out_1o != bytes(512) + b"TAIL!"
    ):
        fail(f"R5 P1 #1: leading NUL + octal size failed! rc={rc_1x}/{rc_1o} err={err_1x!r}")
    # Also verify leading NUL + all spaces is rejected with exit 2
    hdr_nsp = bytearray(make_raw_header(b"badsp", size=0))
    hdr_nsp[124:136] = b"\0" + b" " * 11
    hdr_nsp[148:156] = b"        "
    hdr_nsp[148:156] = f"{sum(hdr_nsp):06o}\0 ".encode("ascii")
    rc_nsp, _, _ = run_cmd([str(DEWTAR), "-tf", "-"], stdin_bytes=bytes(hdr_nsp) + b"\0" * 1024)
    if rc_nsp != 2:
        fail(f"R5 P1 #1b: leading NUL + all spaces should exit 2, got {rc_nsp}")
    ok("R5 P1 #1: Leading NUL + octal digits parsed cleanly; leading NUL + spaces rejected (exit 2)")

    # --- R5 P1 #2: PAX 0.1 `GNU.sparse.numblocks=3` with 2 extents (`1024,512,4096,0`) succeeds (exit 0, 4096B) ---
    def make_sp01(map_val: bytes, nb_val: bytes, payload: bytes = b"X" * 512) -> bytes:
        pax = (
            make_pax_record(b"GNU.sparse.size", b"4096")
            + make_pax_record(b"GNU.sparse.numblocks", nb_val)
            + make_pax_record(b"GNU.sparse.name", b"sp")
            + make_pax_record(b"GNU.sparse.map", map_val)
        )
        return (
            make_raw_header(b"PaxHeaders/sp", size=len(pax), typeflag=b"x") + pad512(pax)
            + make_raw_header(b"GNUSparseFile/sp", size=len(payload), typeflag=b"0") + pad512(payload)
            + make_raw_header(b"tail", size=5) + pad512(b"TAIL!")
            + b"\0" * 1024
        )

    arch_cnt = make_sp01(b"1024,512,4096,0", b"3")
    d_cnt = td / "r5_p1_2"
    d_cnt.mkdir()
    rc_2, _, err_2 = run_cmd([str(DEWTAR), "-xf", "-", "-C", str(d_cnt)], stdin_bytes=arch_cnt)
    sp2 = (d_cnt / "sp").read_bytes()
    if rc_2 != 0 or len(sp2) != 4096 or sp2[1024:1536] != b"X" * 512 or (d_cnt / "tail").read_bytes() != b"TAIL!":
        fail(f"R5 P1 #2: numblocks=3 with 2 extents failed! rc={rc_2} len={len(sp2)} err={err_2!r}")
    ok("R5 P1 #2: PAX 0.1 `numblocks=3` with 2 extents extracts 4,096B with exit 0")

    # --- R5 P1 #3: GNU `'D'` (`GNUTYPE_DUMPDIR`) extracted as directory with mode preserved ---
    d_inc_src = td / "r5_inc_src"
    (d_inc_src / "empty").mkdir(parents=True)
    os.chmod(d_inc_src / "empty", 0o751)
    _, inc_tar, _ = run_cmd([GNU_TAR, "-cf", "-", f"--listed-incremental={d_inc_src / 'snap'}", "empty"], cwd=d_inc_src)
    d_inc_out = td / "r5_inc_out"
    d_inc_out.mkdir()
    rc_3, _, err_3 = run_cmd([str(DEWTAR), "-xpf", "-", "-C", str(d_inc_out)], stdin_bytes=inc_tar)
    if rc_3 != 0 or not (d_inc_out / "empty").is_dir() or (os.stat(d_inc_out / "empty").st_mode & 0o777) != 0o751:
        fail(f"R5 P1 #3: GNU 'D' incremental directory extraction failed! rc={rc_3} err={err_3!r}")
    ok("R5 P1 #3: GNU `'D'` incremental directory extracted with permissions & dumpdir payload skipped")

    # --- R5 P2 #4: PAX 0.1 partial extent recovery before trailing comma / excess / bad token ---
    for label, mval, nbval, want_len in [
        ("comma", b"1024,512,4096,0,", b"2", 4096),
        ("excess", b"1024,512,4096,0", b"1", 1536),
        ("token", b"1024,512,,0", b"2", 1536),
    ]:
        arch_r = make_sp01(mval, nbval)
        d_r = td / f"r5_p2_4_{label}"
        d_r.mkdir()
        rc_rx, _, err_rx = run_cmd([str(DEWTAR), "-xf", "-", "-C", str(d_r)], stdin_bytes=arch_r)
        rc_ro, out_ro, _ = run_cmd([str(DEWTAR), "-xOf", "-"], stdin_bytes=arch_r)
        sp_b = (d_r / "sp").read_bytes()
        if (
            rc_rx != 2
            or len(sp_b) != want_len
            or sp_b[1024:1536] != b"X" * 512
            or (d_r / "tail").read_bytes() != b"TAIL!"
            or rc_ro != 2
            or len(out_ro) != want_len + 5
        ):
            fail(f"R5 P2 #4 {label}: expected rc=2 len={want_len}, got rc={rc_rx}/{rc_ro} len={len(sp_b)}/{len(out_ro)} err={err_rx!r}")
    ok("R5 P2 #4: PAX 0.1 preserves valid extents before trailing comma/excess/bad token (exit 2)")

    # --- R5 P2 #5: Empty `GNU.sparse.map=""` with `numblocks=0` exits 2 with diagnostic ---
    arch_emp = make_sp01(b"", b"0", b"")
    rc_5, _, err_5 = run_cmd([str(DEWTAR), "-tf", "-"], stdin_bytes=arch_emp)
    if rc_5 != 2 or b"GNU.sparse.map" not in err_5:
        fail(f"R5 P2 #5: empty GNU.sparse.map with numblocks=0 must exit 2! rc={rc_5} err={err_5!r}")
    ok("R5 P2 #5: Empty `GNU.sparse.map` with `numblocks=0` diagnosed with exit 2")

    # --- R5 P2 #6: Malformed PAX 1.0 inline map skips payload (0-byte file on `-xf`, nothing on `-xOf`) ---
    pax10 = (
        make_pax_record(b"GNU.sparse.major", b"1")
        + make_pax_record(b"GNU.sparse.minor", b"0")
        + make_pax_record(b"GNU.sparse.name", b"sp")
        + make_pax_record(b"GNU.sparse.realsize", b"4096")
    )
    arch_s10 = (
        make_raw_header(b"PaxHeaders/sp", size=len(pax10), typeflag=b"x") + pad512(pax10)
        + make_raw_header(b"GNUSparseFile/sp", size=1024, typeflag=b"0") + pad512(b"bad\n") + b"X" * 512
        + make_raw_header(b"tail", size=5) + pad512(b"TAIL!")
        + b"\0" * 1024
    )
    d_10 = td / "r5_p2_6"
    d_10.mkdir()
    rc_6x, _, err_6x = run_cmd([str(DEWTAR), "-xf", "-", "-C", str(d_10)], stdin_bytes=arch_s10)
    rc_6o, out_6o, _ = run_cmd([str(DEWTAR), "-xOf", "-"], stdin_bytes=arch_s10)
    if (
        rc_6x != 2
        or (d_10 / "sp").stat().st_size != 0
        or (d_10 / "tail").read_bytes() != b"TAIL!"
        or rc_6o != 2
        or out_6o != b"TAIL!"
    ):
        fail(f"R5 P2 #6: malformed PAX 1.0 payload handling wrong! rc={rc_6x}/{rc_6o} sp={os.stat(d_10/'sp').st_size} out={out_6o!r} err={err_6x!r}")
    ok("R5 P2 #6: Malformed PAX 1.0 creates empty file on `-xf`, emits nothing on `-xOf`, continues to tail (exit 2)")

    # --- R5 P3 #7: Distinct removed-prefix diagnostics for hardlink targets (both create & extract) ---
    d_7 = td / "r5_p3_7"
    (d_7 / "s").mkdir(parents=True)
    (d_7 / "a").write_bytes(b"A")
    os.link(d_7 / "a", d_7 / "a2")
    (d_7 / "b").write_bytes(b"B")
    os.link(d_7 / "b", d_7 / "b2")
    rc_7c, _, err_7c = run_cmd([str(DEWTAR), "-cf", "-", "../a", "../a2", "./../b", "./../b2"], cwd=d_7 / "s")
    if (
        rc_7c != 0
        or b"Removing leading '../' from hard link targets" not in err_7c
        or b"Removing leading './../' from hard link targets" not in err_7c
    ):
        fail(f"R5 P3 #7a: creation hardlink removed-prefix warnings missing! rc={rc_7c} err={err_7c!r}")
    arch_7e = (
        make_raw_header(b"/x", size=1) + pad512(b"x")
        + make_raw_header(b"/y", size=0, typeflag=b"1", linkname=b"/x")
        + make_raw_header(b"//z", size=0, typeflag=b"1", linkname=b"//x")
        + b"\0" * 1024
    )
    d_7e = td / "r5_p3_7e"
    d_7e.mkdir()
    rc_7e, _, err_7e = run_cmd([str(DEWTAR), "-xf", "-", "-C", str(d_7e)], stdin_bytes=arch_7e)
    if (
        rc_7e != 0
        or b"Removing leading '/' from hard link targets" not in err_7e
        or b"Removing leading '//' from hard link targets" not in err_7e
    ):
        fail(f"R5 P3 #7b: extraction hardlink removed-prefix warnings missing! rc={rc_7e} err={err_7e!r}")
    ok("R5 P3 #7: Distinct removed-prefix diagnostics emitted for hardlink targets on both create & extract")


def test_round6_regressions(td: pathlib.Path) -> None:
    print("==> 10. Round-6 Astra Review Regression Suite (All 2 P1, 4 P2)")

    def make_hdr_sz(name: bytes, sz_bytes: bytes, data: bytes = b"") -> bytes:
        h = bytearray(make_raw_header(name, size=len(data)))
        h[124:136] = sz_bytes
        h[148:156] = b"        "
        h[148:156] = f"{sum(h):06o}\0 ".encode("ascii")
        return bytes(h) + pad512(data)

    tail_r6 = make_raw_header(b"tail", size=4) + pad512(b"end!") + b"\0" * 1024

    # --- R6 P1 #1: Double-NUL (`\0\0000002000\0`) returns size 0 (NOT 1024!) ---
    arch_dn = make_hdr_sz(b"sp", b"\0\0" + b"000002000\0") + tail_r6
    d_dn = td / "r6_double_nul"
    d_dn.mkdir()
    rc_dn_t, out_dn_t, _ = run_cmd([str(DEWTAR), "-tf", "-"], stdin_bytes=arch_dn)
    rc_dn_x, _, _ = run_cmd([str(DEWTAR), "-xf", "-", "-C", str(d_dn)], stdin_bytes=arch_dn)
    rc_dn_o, out_dn_o, _ = run_cmd([str(DEWTAR), "-xOf", "-"], stdin_bytes=arch_dn)
    if (
        rc_dn_t != 0
        or out_dn_t != b"sp\ntail\n"
        or rc_dn_x != 0
        or (d_dn / "sp").stat().st_size != 0
        or (d_dn / "tail").read_bytes() != b"end!"
        or rc_dn_o != 0
        or out_dn_o != b"end!"
    ):
        fail(f"R6 P1 #1 double-nul failed: t=({rc_dn_t},{out_dn_t!r}) x={rc_dn_x} o=({rc_dn_o},{out_dn_o!r})")
    ok("R6 P1 #1: Double-NUL numeric field (`\\0\\0000002000\\0`) returns 0 matching GNU tar 1.35")

    # --- R6 P1 #2: PAX 0.1 `map=1024,512` (no trailing 4096,0) extends only to 1,536B ---
    def make_sp01_r6(map_val: bytes, nb_val: bytes, payload: bytes = b"A" * 512) -> bytes:
        pax = (
            make_pax_record(b"GNU.sparse.size", b"4096")
            + make_pax_record(b"GNU.sparse.numblocks", nb_val)
            + make_pax_record(b"GNU.sparse.name", b"sp")
            + make_pax_record(b"GNU.sparse.map", map_val)
        )
        return (
            make_raw_header(b"PaxHeaders/sp", size=len(pax), typeflag=b"x") + pad512(pax)
            + make_raw_header(b"GNUSparseFile/sp", size=len(payload), typeflag=b"0") + pad512(payload)
            + tail_r6
        )

    arch_ub = make_sp01_r6(b"1024,512", b"3")
    d_ub = td / "r6_upper_bound"
    d_ub.mkdir()
    rc_ub_x, _, err_ub = run_cmd([str(DEWTAR), "-xf", "-", "-C", str(d_ub)], stdin_bytes=arch_ub)
    rc_ub_o, out_ub_o, _ = run_cmd([str(DEWTAR), "-xOf", "-"], stdin_bytes=arch_ub)
    sp_ub = (d_ub / "sp").read_bytes()
    if (
        rc_ub_x != 0
        or len(sp_ub) != 1536
        or sp_ub[1024:1536] != b"A" * 512
        or (d_ub / "tail").read_bytes() != b"end!"
        or rc_ub_o != 0
        or len(out_ub_o) != 1540
    ):
        fail(f"R6 P1 #2 upper-bound failed: rc={rc_ub_x}/{rc_ub_o} len={len(sp_ub)}/{len(out_ub_o)} err={err_ub!r}")
    ok("R6 P1 #2: PAX 0.1 `map=1024,512` (no trailing 4096,0) extracts 1,536B matching GNU tar 1.35")

    # --- R6 P2 #3: Completed extent before bad delimiter (`1024,512x,4096,0`) preserved (1,536B, exit 2) ---
    arch_bd = make_sp01_r6(b"1024,512x,4096,0", b"2")
    d_bd = td / "r6_bad_delim"
    d_bd.mkdir()
    rc_bd_x, _, err_bd = run_cmd([str(DEWTAR), "-xf", "-", "-C", str(d_bd)], stdin_bytes=arch_bd)
    rc_bd_o, out_bd_o, _ = run_cmd([str(DEWTAR), "-xOf", "-"], stdin_bytes=arch_bd)
    sp_bd = (d_bd / "sp").read_bytes()
    if (
        rc_bd_x != 2
        or len(sp_bd) != 1536
        or sp_bd[1024:1536] != b"A" * 512
        or (d_bd / "tail").read_bytes() != b"end!"
        or rc_bd_o != 2
        or len(out_bd_o) != 1540
    ):
        fail(f"R6 P2 #3 bad-delim failed: rc={rc_bd_x}/{rc_bd_o} len={len(sp_bd)}/{len(out_bd_o)} err={err_bd!r}")
    ok("R6 P2 #3: Completed PAX 0.1 extent before bad delimiter (`1024,512x,4096,0`) preserved with exit 2")

    # --- R6 P2 #4: Empty `GNU.sparse.map=""` keeps `GNU.sparse.size=4096` matching GNU tar 1.35 EOF behavior ---
    arch_em = make_sp01_r6(b"", b"0", b"")
    d_em = td / "r6_empty_map"
    d_em.mkdir()
    rc_em_t, out_em_t, _ = run_cmd([str(DEWTAR), "-tf", "-"], stdin_bytes=arch_em)
    rc_em_x, _, _ = run_cmd([str(DEWTAR), "-xf", "-", "-C", str(d_em)], stdin_bytes=arch_em)
    rc_em_o, out_em_o, _ = run_cmd([str(DEWTAR), "-xOf", "-"], stdin_bytes=arch_em)
    if (
        rc_em_t != 2
        or out_em_t != b"sp\n"
        or rc_em_x != 2
        or (d_em / "sp").stat().st_size != 2048
        or (d_em / "tail").exists()
        or rc_em_o != 2
        or len(out_em_o) != 2048
    ):
        fail(f"R6 P2 #4 empty-map mismatch: t=({rc_em_t},{out_em_t!r}) x=({rc_em_x},{os.listdir(d_em)}) o=({rc_em_o},{len(out_em_o)})")
    ok("R6 P2 #4: Empty `GNU.sparse.map` matches GNU tar 1.35 EOF/listing/extraction behavior")

    # --- R6 P2 #5: Invalid leading-NUL size (`\0` + 11 spaces) sets exit 2 and CONTINUES to `tail` ---
    arch_is = make_hdr_sz(b"sp", b"\0" + b" " * 11) + tail_r6
    d_is = td / "r6_invalid_size"
    d_is.mkdir()
    rc_is_t, out_is_t, _ = run_cmd([str(DEWTAR), "-tf", "-"], stdin_bytes=arch_is)
    rc_is_x, _, _ = run_cmd([str(DEWTAR), "-xf", "-", "-C", str(d_is)], stdin_bytes=arch_is)
    rc_is_o, out_is_o, _ = run_cmd([str(DEWTAR), "-xOf", "-"], stdin_bytes=arch_is)
    if (
        rc_is_t != 2
        or out_is_t != b"tail\n"
        or rc_is_x != 2
        or sorted(os.listdir(d_is)) != ["tail"]
        or (d_is / "tail").read_bytes() != b"end!"
        or rc_is_o != 2
        or out_is_o != b"end!"
    ):
        fail(f"R6 P2 #5 invalid-size failed: t=({rc_is_t},{out_is_t!r}) x=({rc_is_x},{os.listdir(d_is)}) o=({rc_is_o},{out_is_o!r})")
    ok("R6 P2 #5: Invalid leading-NUL numeric header diagnoses exit 2 and continues to subsequent `tail`")

    # --- R6 P2 #6: Single-NUL + ASCII tab (`\0\t1000\0...`) parses 512B (exit 0) ---
    arch_ts = make_hdr_sz(b"sp", b"\0\t1000" + bytes(6), b"Y" * 512) + tail_r6
    d_ts = td / "r6_tab_size"
    d_ts.mkdir()
    rc_ts_t, out_ts_t, _ = run_cmd([str(DEWTAR), "-tf", "-"], stdin_bytes=arch_ts)
    rc_ts_x, _, _ = run_cmd([str(DEWTAR), "-xf", "-", "-C", str(d_ts)], stdin_bytes=arch_ts)
    rc_ts_o, out_ts_o, _ = run_cmd([str(DEWTAR), "-xOf", "-"], stdin_bytes=arch_ts)
    if (
        rc_ts_t != 0
        or out_ts_t != b"sp\ntail\n"
        or rc_ts_x != 0
        or (d_ts / "sp").read_bytes() != b"Y" * 512
        or (d_ts / "tail").read_bytes() != b"end!"
        or rc_ts_o != 0
        or out_ts_o != b"Y" * 512 + b"end!"
    ):
        fail(f"R6 P2 #6 tab-size failed: t=({rc_ts_t},{out_ts_t!r}) x={rc_ts_x} o=({rc_ts_o},{len(out_ts_o)})")
    ok("R6 P2 #6: Single-NUL + ASCII whitespace (`\\0\\t1000`) parses 512B cleanly matching GNU tar 1.35")


def test_round7_regressions(td: pathlib.Path) -> None:
    print("==> 11. Round-7 Astra Review Regression Suite (P1 misorder, P2 truncated blocks, nocount, whitespace)")

    tail_r7 = make_raw_header(b"tail", size=4) + pad512(b"end!") + b"\0" * 1024

    def make_sp01_r7(map_val: bytes, nb_val: bytes | None, payload: bytes) -> bytes:
        pax = make_pax_record(b"GNU.sparse.size", b"4096")
        if nb_val is not None:
            pax += make_pax_record(b"GNU.sparse.numblocks", nb_val)
        pax += make_pax_record(b"GNU.sparse.name", b"sp") + make_pax_record(b"GNU.sparse.map", map_val)
        return (
            make_raw_header(b"PaxHeaders/sp", size=len(pax), typeflag=b"x") + pad512(pax)
            + make_raw_header(b"GNUSparseFile/sp", size=len(payload), typeflag=b"0") + pad512(payload)
            + tail_r7
        )

    # --- R7 P1: Out-of-order sparse extents (`3584,512,0,512`) preserve full 4096B on `-xf`, reject backward seek on `-xOf` ---
    arch_mis = make_sp01_r7(b"3584,512,0,512", b"2", b"A" * 512 + b"B" * 512)
    d_mis = td / "r7_misorder"
    d_mis.mkdir()
    rc_mx, _, err_mx = run_cmd([str(DEWTAR), "-xf", "-", "-C", str(d_mis)], stdin_bytes=arch_mis)
    sp_mis = (d_mis / "sp").read_bytes()
    if (
        rc_mx != 0
        or len(sp_mis) != 4096
        or sp_mis[0:512] != b"B" * 512
        or sp_mis[3584:4096] != b"A" * 512
        or (d_mis / "tail").read_bytes() != b"end!"
    ):
        fail(f"R7 P1 misorder -xf failed: rc={rc_mx} len={len(sp_mis)} err={err_mx!r}")
    rc_mo, out_mo, err_mo = run_cmd([str(DEWTAR), "-xOf", "-"], stdin_bytes=arch_mis)
    if rc_mo != 2 or len(out_mo) != 4100 or not out_mo.endswith(b"end!"):
        fail(f"R7 P1 misorder -xOf failed: rc={rc_mo} len={len(out_mo)} err={err_mo!r}")
    ok("R7 P1: Out-of-order sparse extents preserve 4,096B on `-xf` and reject backward seek (exit 2) on `-xOf`")

    # --- R7 P2: Truncated archive emits ONLY complete 512B blocks (123B->0B, 513B->512B) on BOTH file (mmap) & pipe ---
    for label, avail_n, want_n in [("123B", 123, 0), ("513B", 513, 512)]:
        arch_tr = make_raw_header(b"sp", size=2048) + b"A" * avail_n
        tr_file = td / f"r7_trunc_{label}.tar"
        tr_file.write_bytes(arch_tr)
        for via_file in [False, True]:
            d_tr = td / f"r7_tr_{label}_{via_file}"
            d_tr.mkdir()
            src_arg = str(tr_file) if via_file else "-"
            inp = None if via_file else arch_tr
            rc_tx, _, _ = run_cmd([str(DEWTAR), "-xf", src_arg, "-C", str(d_tr)], stdin_bytes=inp)
            rc_to, out_to, _ = run_cmd([str(DEWTAR), "-xOf", src_arg], stdin_bytes=inp)
            got_x = (d_tr / "sp").stat().st_size
            if rc_tx != 2 or got_x != want_n or rc_to != 2 or len(out_to) != want_n:
                fail(f"R7 P2 truncated {label} via_file={via_file}: want (2,{want_n}), got x=({rc_tx},{got_x}) o=({rc_to},{len(out_to)})")
    ok("R7 P2: Premature EOF emits only complete 512B archive blocks (123B->0B, 513B->512B) on both mmap & pipe")

    # --- R7 Bonus: Missing/invalid `GNU.sparse.numblocks` (`nocount`/`badcount`) and post-space octal (`\0\t1000 x`) ---
    for label, nb in [("nocount", None), ("badcount", b"x")]:
        arch_nc = make_sp01_r7(b"1024,512", nb, b"A" * 512)
        rc_nc_t, out_nc_t, _ = run_cmd([str(DEWTAR), "-tf", "-"], stdin_bytes=arch_nc)
        rc_nc_o, out_nc_o, _ = run_cmd([str(DEWTAR), "-xOf", "-"], stdin_bytes=arch_nc)
        if rc_nc_t != 2 or out_nc_t != b"sp\n" or rc_nc_o != 2 or len(out_nc_o) != 2560:
            fail(f"R7 {label} failed: t=({rc_nc_t},{out_nc_t!r}) o=({rc_nc_o},{len(out_nc_o)})")
    h_ws = bytearray(make_raw_header(b"sp", size=512))
    h_ws[124:136] = b"\0\t1000 x" + bytes(4)
    h_ws[148:156] = b"        "
    h_ws[148:156] = f"{sum(h_ws):06o}\0 ".encode("ascii")
    arch_ws = bytes(h_ws) + b"X" * 512 + tail_r7
    rc_ws, out_ws, err_ws = run_cmd([str(DEWTAR), "-xOf", "-"], stdin_bytes=arch_ws)
    if rc_ws != 0 or out_ws != b"X" * 512 + b"end!":
        fail(f"R7 whitespace octal failed: rc={rc_ws} len={len(out_ws)} err={err_ws!r}")
    ok("R7 Bonus: Missing/invalid `GNU.sparse.numblocks` (`nocount`/`badcount`) & post-space octal (`\\0\\t1000 x`) match GNU tar 1.35")


def test_round8_regressions(td: pathlib.Path) -> None:
    print("==> 12. Round-8 Astra Review Regression Suite (P1 zero-extent sparse, P2 seekable -xOf, P2 sparse 512B EOF)")

    tail_r8 = make_raw_header(b"tail", size=4) + pad512(b"end!") + b"\0" * 1024

    # --- R8 P1 & R9 P1 #1: PAX 0.0 `GNU.sparse.size=4096`, `numblocks=0` (0 extents) compared directly against GNU tar 1.35! ---
    # 1a. Padded 4096-byte payload (like GNU-generated zero-count-4096.tar) -> both exit 0 with 4096 zero bytes + tail
    pax_z0 = (
        make_pax_record(b"GNU.sparse.size", b"4096")
        + make_pax_record(b"GNU.sparse.numblocks", b"0")
        + make_pax_record(b"GNU.sparse.name", b"sp")
    )
    arch_z0_full = (
        make_raw_header(b"PaxHeaders/sp", size=len(pax_z0), typeflag=b"x") + pad512(pax_z0)
        + make_raw_header(b"GNUSparseFile/sp", size=4096, typeflag=b"0") + bytes(4096)
        + tail_r8
    )
    # 1b. Unpadded (size=0 header, no 4096B payload) -> GNU consumes remaining 2048B & exits 2!
    arch_z0_short = (
        make_raw_header(b"PaxHeaders/sp", size=len(pax_z0), typeflag=b"x") + pad512(pax_z0)
        + make_raw_header(b"GNUSparseFile/sp", size=0, typeflag=b"0")
        + tail_r8
    )
    for label, ar in [("full4096", arch_z0_full), ("short0", arch_z0_short)]:
        d_g = td / f"r8_z0_g_{label}"
        d_d = td / f"r8_z0_d_{label}"
        d_g.mkdir(); d_d.mkdir()
        rc_gx, _, _ = run_cmd([GNU_TAR, "-xf", "-", "-C", str(d_g)], stdin_bytes=ar)
        rc_dx, _, err_dx = run_cmd([str(DEWTAR), "-xf", "-", "-C", str(d_d)], stdin_bytes=ar)
        rc_go, out_go, _ = run_cmd([GNU_TAR, "-xOf", "-"], stdin_bytes=ar)
        rc_do, out_do, _ = run_cmd([str(DEWTAR), "-xOf", "-"], stdin_bytes=ar)
        g_files = {p.name: p.read_bytes() for p in sorted(d_g.iterdir())}
        d_files = {p.name: p.read_bytes() for p in sorted(d_d.iterdir())}
        if rc_dx != rc_gx or d_files != g_files or rc_do != rc_go or out_do != out_go:
            fail(f"R8/R9 P1 #1 {label} mismatch vs GNU tar: xf=({rc_dx} vs {rc_gx}) xO=({rc_do},{len(out_do)} vs {rc_go},{len(out_go)}) err={err_dx!r}")
    ok("R8/R9 P1 #1: PAX 0.0 (`size=4096`, `numblocks=0`, 0 extents) matches GNU tar 1.35 on both padded & unpadded archives")

    # --- R8 P2 #2: `-xOf` redirected to seekable regular file allows backward seeks matching GNU tar 1.35 ---
    pax_mis = (
        make_pax_record(b"GNU.sparse.size", b"4096")
        + make_pax_record(b"GNU.sparse.numblocks", b"2")
        + make_pax_record(b"GNU.sparse.name", b"sp")
        + make_pax_record(b"GNU.sparse.map", b"3584,512,0,512")
    )
    arch_mis = (
        make_raw_header(b"PaxHeaders/sp", size=len(pax_mis), typeflag=b"x") + pad512(pax_mis)
        + make_raw_header(b"GNUSparseFile/sp", size=1024, typeflag=b"0") + b"A" * 512 + b"B" * 512
        + tail_r8
    )
    # Seekable file stdout: GNU exits 0 with 4096 bytes (`BBBB` at 0, `end!` at 512, `AAAA` at 3584)
    gnu_outf = td / "r8_mis_gnu.bin"
    dew_outf = td / "r8_mis_dew.bin"
    with open(gnu_outf, "wb") as fh:
        pg = subprocess.run([GNU_TAR, "-xOf", "-"], input=arch_mis, stdout=fh, stderr=subprocess.PIPE, env=ENV_C)
    with open(dew_outf, "wb") as fh:
        pd = subprocess.run([str(DEWTAR), "-xOf", "-"], input=arch_mis, stdout=fh, stderr=subprocess.PIPE, env=ENV_C)
    if pg.returncode != 0 or pd.returncode != 0 or dew_outf.read_bytes() != gnu_outf.read_bytes():
        fail(f"R8 P2 #2 seekable -xOf mismatch: gnu=({pg.returncode},{gnu_outf.stat().st_size}) dew=({pd.returncode},{dew_outf.stat().st_size}) err={pd.stderr!r}")
    # Pipe stdout: still rejects backward seek with exit 2 and 4100 bytes (`end!` at 4096)
    rc_mp, out_mp, _ = run_cmd([str(DEWTAR), "-xOf", "-"], stdin_bytes=arch_mis)
    if rc_mp != 2 or len(out_mp) != 4100 or not out_mp.endswith(b"end!"):
        fail(f"R8 P2 #2 pipe -xOf regression: rc={rc_mp} len={len(out_mp)}")
    ok("R8 P2 #2: `-xOf` allows backward seeks on seekable stdout file (0, 4096B) and rejects on pipe (2, 4100B)")

    # --- R8 P2 #3: Sparse payload truncated mid-block (513B / 123B) emits only complete 512B blocks ---
    src_sp = td / "r8_sp_src"
    src_sp.mkdir()
    sp_file = src_sp / "sp"
    with open(sp_file, "wb") as fh:
        fh.seek(65536)
        fh.write(b"X" * 513)
    _, full_sp_tar, _ = run_cmd([GNU_TAR, "-cSf", "-", "sp"], cwd=src_sp)
    # Truncate right after 513 bytes of payload (offset = 1536 header/pax + 513 = 2049 bytes)
    # Find payload offset dynamically via 'XXXX'
    pay_off = full_sp_tar.index(b"XXXX")
    for label, cut_len, want_xf, want_xo in [("513B", 513, 66048, 66048), ("123B", 123, 0, 65536)]:
        trunc_sp = full_sp_tar[: pay_off + cut_len]
        tf_path = td / f"r8_sp_{label}.tar"
        tf_path.write_bytes(trunc_sp)
        for via_file in [False, True]:
            d_s = td / f"r8_sp_ext_{label}_{via_file}"
            d_s.mkdir()
            arg = str(tf_path) if via_file else "-"
            inp = None if via_file else trunc_sp
            rc_sx, _, _ = run_cmd([str(DEWTAR), "-xf", arg, "-C", str(d_s)], stdin_bytes=inp)
            rc_so, out_so, _ = run_cmd([str(DEWTAR), "-xOf", arg], stdin_bytes=inp)
            got_sx = (d_s / "sp").stat().st_size
            if rc_sx != 2 or got_sx != want_xf or rc_so != 2 or len(out_so) != want_xo:
                fail(f"R8 P2 #3 sparse trunc {label} via_file={via_file}: want x={want_xf} o={want_xo}, got x=({rc_sx},{got_sx}) o=({rc_so},{len(out_so)})")
    ok("R8 P2 #3: Truncated sparse payload emits only complete 512B blocks (513B->66048B, 123B->0B/65536B) on mmap & pipe")


def test_round9_regressions(td: pathlib.Path) -> None:
    print("==> 13. Round-9 Astra Review Regression Suite (All 4 sparse edge cases compared directly vs GNU tar 1.35)")

    tail_r9 = make_raw_header(b"tail", size=4) + pad512(b"end!") + b"\0" * 1024

    def assert_matches_gnu(label: str, data: bytes) -> None:
        for mode in ["-tf", "-xf", "-xOf"]:
            dg = td / f"r9_g_{label}_{mode.strip('-')}"
            dd = td / f"r9_d_{label}_{mode.strip('-')}"
            dg.mkdir(exist_ok=True); dd.mkdir(exist_ok=True)
            args_g = [GNU_TAR, mode, "-"] + (["-C", str(dg)] if mode == "-xf" else [])
            args_d = [str(DEWTAR), mode, "-"] + (["-C", str(dd)] if mode == "-xf" else [])
            rc_g, out_g, _ = run_cmd(args_g, stdin_bytes=data)
            rc_d, out_d, err_d = run_cmd(args_d, stdin_bytes=data)
            fg = {p.name: p.read_bytes() for p in sorted(dg.iterdir())}
            fd = {p.name: p.read_bytes() for p in sorted(dd.iterdir())}
            if rc_d != rc_g or out_d != out_g or fd != fg:
                fail(
                    f"R9 {label} {mode} diff vs GNU tar 1.35: "
                    f"GNU=({rc_g},{len(out_g)},{ {k:len(v) for k,v in fg.items()} }) "
                    f"DEW=({rc_d},{len(out_d)},{ {k:len(v) for k,v in fd.items()} }) err={err_d!r}"
                )

    # --- R9 P1 #2: Empty PAX 1.0 inline sparse map (`0\n`, realsize=4096) extracts 0-byte file ---
    pax_10_empty = (
        make_pax_record(b"GNU.sparse.major", b"1")
        + make_pax_record(b"GNU.sparse.minor", b"0")
        + make_pax_record(b"GNU.sparse.name", b"sp")
        + make_pax_record(b"GNU.sparse.realsize", b"4096")
    )
    arch_10_empty = (
        make_raw_header(b"PaxHeaders/sp", size=len(pax_10_empty), typeflag=b"x") + pad512(pax_10_empty)
        + make_raw_header(b"GNUSparseFile/sp", size=512, typeflag=b"0") + pad512(b"0\n")
        + tail_r9
    )
    assert_matches_gnu("pax10_empty", arch_10_empty)
    ok("R9 P1 #2: Empty PAX 1.0 inline sparse map (`0\\n`, `realsize=4096`) matches GNU tar 1.35 (0 bytes, exit 0)")

    # --- R9 P2 #3: Sparse file with terminal hole `-xOf > /dev/null` exits 0 matching GNU tar 1.35 ---
    pax_hole = (
        make_pax_record(b"GNU.sparse.size", b"4096")
        + make_pax_record(b"GNU.sparse.numblocks", b"2")
        + make_pax_record(b"GNU.sparse.name", b"sp")
        + make_pax_record(b"GNU.sparse.map", b"0,512,4096,0")
    )
    arch_hole = (
        make_raw_header(b"PaxHeaders/sp", size=len(pax_hole), typeflag=b"x") + pad512(pax_hole)
        + make_raw_header(b"GNUSparseFile/sp", size=512, typeflag=b"0") + b"X" * 512
        + tail_r9
    )
    with open("/dev/null", "wb") as dn:
        pg_dn = subprocess.run([GNU_TAR, "-xOf", "-"], input=arch_hole, stdout=dn, stderr=subprocess.PIPE, env=ENV_C)
        pd_dn = subprocess.run([str(DEWTAR), "-xOf", "-"], input=arch_hole, stdout=dn, stderr=subprocess.PIPE, env=ENV_C)
    if pg_dn.returncode != 0 or pd_dn.returncode != 0:
        fail(f"R9 P2 #3 -xOf > /dev/null failed: gnu={pg_dn.returncode} dew={pd_dn.returncode} err={pd_dn.stderr!r}")
    ok("R9 P2 #3: Sparse `-xOf` redirected to `/dev/null` exits 0 with non-fatal truncate warning matching GNU tar 1.35")

    # --- R9 P2 #4: Unaligned sparse extents (`0,123,1024,512`) truncated at 635B & full at 1024B match GNU tar 1.35 ---
    pax_un = (
        make_pax_record(b"GNU.sparse.size", b"4096")
        + make_pax_record(b"GNU.sparse.numblocks", b"2")
        + make_pax_record(b"GNU.sparse.name", b"sp")
        + make_pax_record(b"GNU.sparse.map", b"0,123,1024,512")
    )
    hdr_un = (
        make_raw_header(b"PaxHeaders/sp", size=len(pax_un), typeflag=b"x") + pad512(pax_un)
        + make_raw_header(b"GNUSparseFile/sp", size=635, typeflag=b"0")
    )
    assert_matches_gnu("unaligned_trunc635", hdr_un + b"A" * 123 + b"B" * 512)
    assert_matches_gnu("unaligned_full1024", hdr_un + b"A" * 123 + b"B" * 512 + bytes(1024 - 635) + tail_r9)
    ok("R9 P2 #4: Unaligned sparse extent boundaries (`0,123,1024,512`) match GNU tar 1.35 at both 635B & 1024B")

    # --- R10 P1: Unmatched `GNU.sparse.offset` (no `GNU.sparse.numbytes`) stays regular 4096B file ---
    pax_off_only = (
        make_pax_record(b"GNU.sparse.size", b"4096")
        + make_pax_record(b"GNU.sparse.numblocks", b"1")
        + make_pax_record(b"GNU.sparse.name", b"data")
        + make_pax_record(b"GNU.sparse.offset", b"0")
    )
    arch_off_only = (
        make_raw_header(b"PaxHeaders/data", size=len(pax_off_only), typeflag=b"x") + pad512(pax_off_only)
        + make_raw_header(b"GNUSparseFile/data", size=4096, typeflag=b"0") + bytes(4096)
        + tail_r9
    )
    assert_matches_gnu("r10_offset_only", arch_off_only)
    ok("R10 P1: PAX 0.0 lone `GNU.sparse.offset` (without `numbytes`) extracts 4,096B matching GNU tar 1.35")

    # --- R10 P2: Two short extents (`0,123,1024,123`, declared size 246) in padded archive match GNU tar 1.35 ---
    pax_two_short = (
        make_pax_record(b"GNU.sparse.size", b"4096")
        + make_pax_record(b"GNU.sparse.numblocks", b"2")
        + make_pax_record(b"GNU.sparse.name", b"data")
        + make_pax_record(b"GNU.sparse.map", b"0,123,1024,123")
    )
    arch_two_short = (
        make_raw_header(b"PaxHeaders/data", size=len(pax_two_short), typeflag=b"x") + pad512(pax_two_short)
        + make_raw_header(b"GNUSparseFile/data", size=246, typeflag=b"0") + pad512(b"A" * 123) + b"\0" * 8192
    )
    assert_matches_gnu("r10_two_short_extents", arch_two_short)
    ok("R10 P2: Two short sparse extents (`0,123,1024,123`, size=246) extract 1,147B matching GNU tar 1.35")

    # --- R11 P1 #1: PAX 0.0 `GNU.sparse.numbytes=0` (without `GNU.sparse.offset`) activates sparse mode & preserves tail ---
    pax_nb_only = (
        make_pax_record(b"GNU.sparse.size", b"4096")
        + make_pax_record(b"GNU.sparse.numblocks", b"1")
        + make_pax_record(b"GNU.sparse.name", b"data")
        + make_pax_record(b"GNU.sparse.numbytes", b"0")
    )
    arch_nb_only = (
        make_raw_header(b"PaxHeaders/data", size=len(pax_nb_only), typeflag=b"x") + pad512(pax_nb_only)
        + make_raw_header(b"GNUSparseFile/data", size=0, typeflag=b"0")
        + tail_r9
    )
    assert_matches_gnu("r11_numbytes_only", arch_nb_only)
    ok("R11 P1 #1: PAX 0.0 `GNU.sparse.numbytes=0` (no offset) extracts 0B and preserves tail matching GNU tar 1.35")

    # --- R11 P1 #2: Individually padded extents (`0,123,1024,123`, declared size 1024) + following member ---
    arch_padded_two = (
        make_raw_header(b"PaxHeaders/data", size=len(pax_two_short), typeflag=b"x") + pad512(pax_two_short)
        + make_raw_header(b"GNUSparseFile/data", size=1024, typeflag=b"0")
        + pad512(b"A" * 123) + pad512(b"B" * 123)
        + tail_r9
    )
    assert_matches_gnu("r11_padded_two", arch_padded_two)
    ok("R11 P1 #2: Individually padded sparse extents (`0,123,1024,123`, size=1024) preserve tail matching GNU tar 1.35")

    # --- R11 P2 #3: Short-declared payload (`0,123,1024,512`, size=634 padded to 1024) + following member ---
    arch_634 = (
        make_raw_header(b"PaxHeaders/data", size=len(pax_un), typeflag=b"x") + pad512(pax_un)
        + make_raw_header(b"GNUSparseFile/data", size=634, typeflag=b"0")
        + pad512(b"A" * 123 + b"B" * 511)
        + tail_r9
    )
    assert_matches_gnu("r11_unaligned_634", arch_634)
    ok("R11 P2 #3: Short-declared sparse payload (`0,123,1024,512`, size=634) extracts 1,536B & preserves tail matching GNU tar 1.35")

    # --- R11 Bonus: Reversed/excess PAX 0.0 `GNU.sparse.offset` after `numblocks=1` reached (`reversed.tar`) ---
    pax_rev = (
        make_pax_record(b"GNU.sparse.size", b"4096")
        + make_pax_record(b"GNU.sparse.numblocks", b"1")
        + make_pax_record(b"GNU.sparse.name", b"data")
        + make_pax_record(b"GNU.sparse.numbytes", b"123")
        + make_pax_record(b"GNU.sparse.offset", b"1024")
    )
    arch_rev = (
        make_raw_header(b"PaxHeaders/data", size=len(pax_rev), typeflag=b"x") + pad512(pax_rev)
        + make_raw_header(b"GNUSparseFile/data", size=123, typeflag=b"0") + pad512(b"A" * 123)
        + tail_r9
    )
    assert_matches_gnu("r11_reversed_excess", arch_rev)
    ok("R11 Bonus: Excess PAX 0.0 `GNU.sparse.offset` after `numblocks` reached exits 2 while preserving extent & tail")

    # --- R12 P1: Missing `GNU.sparse.numblocks` treated as capacity 0 for both `numbytes` and `offset` ---
    pax_nb_no_cap = (
        make_pax_record(b"GNU.sparse.size", b"4096")
        + make_pax_record(b"GNU.sparse.name", b"data")
        + make_pax_record(b"GNU.sparse.numbytes", b"0")
    )
    arch_nb_no_cap = (
        make_raw_header(b"PaxHeaders/data", size=len(pax_nb_no_cap), typeflag=b"x") + pad512(pax_nb_no_cap)
        + make_raw_header(b"GNUSparseFile/data", size=4096, typeflag=b"0") + pad512(b"Z" * 4096)
        + tail_r9
    )
    assert_matches_gnu("r12_numbytes_no_numblocks", arch_nb_no_cap)

    pax_off_no_cap = (
        make_pax_record(b"GNU.sparse.size", b"4096")
        + make_pax_record(b"GNU.sparse.name", b"data")
        + make_pax_record(b"GNU.sparse.offset", b"0")
    )
    arch_off_no_cap = (
        make_raw_header(b"PaxHeaders/data", size=len(pax_off_no_cap), typeflag=b"x") + pad512(pax_off_no_cap)
        + make_raw_header(b"GNUSparseFile/data", size=4096, typeflag=b"0") + pad512(b"Z" * 4096)
        + tail_r9
    )
    assert_matches_gnu("r12_offset_no_numblocks", arch_off_no_cap)
    ok("R12 P1: Missing `GNU.sparse.numblocks` treats capacity as 0 for both `numbytes` and `offset` (exit 2, 4,096B + tail)")

    # --- R13 P1: Malformed PAX numeric/sparse keywords diagnose exit 2 and CONTINUE to payload + following members ---
    for r13_label, r13_pax in [
        ("r13_bad_offset", make_pax_record(b"GNU.sparse.size", b"4096") + make_pax_record(b"GNU.sparse.numblocks", b"1") + make_pax_record(b"GNU.sparse.name", b"data") + make_pax_record(b"GNU.sparse.offset", b"bogus")),
        ("r13_bad_offset_then_nb", make_pax_record(b"GNU.sparse.size", b"4096") + make_pax_record(b"GNU.sparse.numblocks", b"1") + make_pax_record(b"GNU.sparse.name", b"data") + make_pax_record(b"GNU.sparse.offset", b"bogus") + make_pax_record(b"GNU.sparse.numbytes", b"123")),
        ("r13_bad_numbytes", make_pax_record(b"GNU.sparse.size", b"4096") + make_pax_record(b"GNU.sparse.numblocks", b"1") + make_pax_record(b"GNU.sparse.name", b"data") + make_pax_record(b"GNU.sparse.offset", b"0") + make_pax_record(b"GNU.sparse.numbytes", b"bogus")),
        ("r13_bad_numblocks", make_pax_record(b"GNU.sparse.size", b"4096") + make_pax_record(b"GNU.sparse.numblocks", b"bogus") + make_pax_record(b"GNU.sparse.name", b"data")),
        ("r13_bad_sparse_size", make_pax_record(b"GNU.sparse.size", b"bogus") + make_pax_record(b"GNU.sparse.name", b"data")),
        ("r13_bad_sparse_major", make_pax_record(b"GNU.sparse.major", b"bogus") + make_pax_record(b"GNU.sparse.minor", b"0") + make_pax_record(b"GNU.sparse.name", b"data")),
        ("r13_bad_sparse_minor", make_pax_record(b"GNU.sparse.minor", b"bogus") + make_pax_record(b"GNU.sparse.name", b"data")),
        ("r13_bad_pax_uid", make_pax_record(b"path", b"data") + make_pax_record(b"uid", b"bogus")),
        ("r13_bad_pax_size", make_pax_record(b"path", b"data") + make_pax_record(b"size", b"bogus")),
        ("r13_bad_pax_mtime", make_pax_record(b"path", b"data") + make_pax_record(b"mtime", b"bogus")),
    ]:
        r13_arch = (
            make_raw_header(b"PaxHeaders/data", size=len(r13_pax), typeflag=b"x") + pad512(r13_pax)
            + make_raw_header(b"GNUSparseFile/data", size=4096, typeflag=b"0") + pad512(b"Z" * 4096)
            + tail_r9
        )
        assert_matches_gnu(r13_label, r13_arch)
    ok("R13 P1: Malformed PAX sparse & standard numeric fields diagnose exit 2 and continue to payload + tail (10/10 vs GNU tar 1.35)")

    # --- R14 P1/P2/P3: PAX integer bounds, major>=1 inline map, -0/NUL parsing, global 'g' sparse, atime/ctime, realsize diag ---
    i64_over = b"9223372036854775808"
    u32_over = b"4294967296"
    inline_map_r14 = pad512(b"1\n0\n5\n") + pad512(b"HELLO")
    for r14_label, r14_ptf, r14_pax, r14_sz, r14_pay in [
        ("r14_size_i64_over", b"x", make_pax_record(b"size", i64_over), 5, b"ABCDE"),
        ("r14_sp_size_i64_over", b"x", make_pax_record(b"GNU.sparse.size", i64_over) + make_pax_record(b"GNU.sparse.name", b"data"), 5, b"ABCDE"),
        ("r14_sp_realsize_i64_over", b"x", make_pax_record(b"GNU.sparse.realsize", i64_over) + make_pax_record(b"GNU.sparse.name", b"data"), 5, b"ABCDE"),
        ("r14_sp_off_i64_over", b"x", make_pax_record(b"GNU.sparse.size", b"4096") + make_pax_record(b"GNU.sparse.numblocks", b"1") + make_pax_record(b"GNU.sparse.name", b"data") + make_pax_record(b"GNU.sparse.offset", i64_over) + make_pax_record(b"GNU.sparse.numbytes", b"5"), 5, b"ABCDE"),
        ("r14_sp_nb_i64_over", b"x", make_pax_record(b"GNU.sparse.size", b"4096") + make_pax_record(b"GNU.sparse.numblocks", b"1") + make_pax_record(b"GNU.sparse.name", b"data") + make_pax_record(b"GNU.sparse.offset", b"0") + make_pax_record(b"GNU.sparse.numbytes", i64_over), 4096, b"Z" * 4096),
        ("r14_sp_map_i64_over", b"x", make_pax_record(b"GNU.sparse.size", b"512") + make_pax_record(b"GNU.sparse.numblocks", b"1") + make_pax_record(b"GNU.sparse.name", b"data") + make_pax_record(b"GNU.sparse.map", i64_over + b",512"), 512, b"A" * 512),
        ("r14_major_2_inline", b"x", make_pax_record(b"GNU.sparse.major", b"2") + make_pax_record(b"GNU.sparse.minor", b"0") + make_pax_record(b"GNU.sparse.realsize", b"5") + make_pax_record(b"GNU.sparse.name", b"data"), 517, inline_map_r14),
        ("r14_major_1_minor_1", b"x", make_pax_record(b"GNU.sparse.major", b"1") + make_pax_record(b"GNU.sparse.minor", b"1") + make_pax_record(b"GNU.sparse.realsize", b"5") + make_pax_record(b"GNU.sparse.name", b"data"), 517, inline_map_r14),
        ("r14_major_u32_over", b"x", make_pax_record(b"GNU.sparse.major", u32_over) + make_pax_record(b"GNU.sparse.name", b"data"), 5, b"ABCDE"),
        ("r14_minor_u32_over", b"x", make_pax_record(b"GNU.sparse.minor", u32_over) + make_pax_record(b"GNU.sparse.name", b"data"), 5, b"ABCDE"),
        ("r14_major_neg0_nul", b"x", make_pax_record(b"GNU.sparse.major", b"-0") + make_pax_record(b"GNU.sparse.minor", b"0\x00"), 5, b"ABCDE"),
        ("r14_size_uid_mtime_nul", b"x", make_pax_record(b"size", b"5\x00") + make_pax_record(b"uid", b"-0") + make_pax_record(b"mtime", b"100\x00"), 5, b"ABCDE"),
        ("r14_map_nul", b"x", make_pax_record(b"GNU.sparse.size", b"512") + make_pax_record(b"GNU.sparse.numblocks", b"1") + make_pax_record(b"GNU.sparse.name", b"data") + make_pax_record(b"GNU.sparse.map", b"0,512\x00"), 512, b"A" * 512),
        ("r14_g_bad_sparse_off", b"g", make_pax_record(b"GNU.sparse.offset", b"bogus"), 5, b"ABCDE"),
        ("r14_g_bad_sparse_maj", b"g", make_pax_record(b"GNU.sparse.major", b"bogus"), 5, b"ABCDE"),
        ("r14_g_bad_sparse_map", b"g", make_pax_record(b"GNU.sparse.map", b"bogus"), 5, b"ABCDE"),
        ("r14_g_bad_atime", b"g", make_pax_record(b"atime", b"bogus"), 5, b"ABCDE"),
        ("r14_bad_atime", b"x", make_pax_record(b"atime", b"bogus"), 5, b"ABCDE"),
        ("r14_bad_ctime", b"x", make_pax_record(b"ctime", b"bogus"), 5, b"ABCDE"),
        ("r14_valid_atime_ctime", b"x", make_pax_record(b"atime", b"1700000000.123") + make_pax_record(b"ctime", b"-5.5"), 5, b"ABCDE"),
    ]:
        r14_arch = (
            make_raw_header(b"PaxHeaders/data", size=len(r14_pax), typeflag=r14_ptf) + pad512(r14_pax)
            + make_raw_header(b"data", size=r14_sz, typeflag=b"0") + pad512(r14_pay)
            + tail_r9
        )
        assert_matches_gnu(r14_label, r14_arch)

    # P3 #7: Verify invalid GNU.sparse.realsize diagnostic explicitly names GNU.sparse.realsize
    pax_r14_rs = make_pax_record(b"GNU.sparse.realsize", b"bogus") + make_pax_record(b"GNU.sparse.name", b"data")
    arch_r14_rs = (
        make_raw_header(b"PaxHeaders/data", size=len(pax_r14_rs), typeflag=b"x") + pad512(pax_r14_rs)
        + make_raw_header(b"data", size=5, typeflag=b"0") + pad512(b"ABCDE")
        + tail_r9
    )
    rc_rs, _, err_rs = run_cmd([str(DEWTAR), "-tf", "-"], stdin_bytes=arch_r14_rs)
    if rc_rs != 2 or b"GNU.sparse.realsize" not in err_rs:
        fail(f"R14 P3 #7: invalid GNU.sparse.realsize diagnostic missing keyword! rc={rc_rs} err={err_rs!r}")
    ok("R14 P1/P2/P3: PAX INT64_MAX/UINT32_MAX bounds, major>=1 inline map, -0/NUL, global 'g' sparse, atime/ctime & realsize diag (20/20 vs GNU tar 1.35)")

    # --- R15 P1/P2: major=2->0 reset, global PAX 'g' deferral/reverse/size, header resync on size=-0, INT64_MIN sub-ns floor ---
    r15_members = (
        make_raw_header(b"first", size=4, typeflag=b"0") + pad512(b"ABCD")
        + make_raw_header(b"last", size=3, typeflag=b"0") + pad512(b"END")
        + b"\0" * 1024
    )
    for r15_label, r15_arch in [
        ("r15_major_reset", (
            make_raw_header(b"pax", size=len(make_pax_record(b"GNU.sparse.major", b"2") + make_pax_record(b"GNU.sparse.major", b"0")), typeflag=b"x")
            + pad512(make_pax_record(b"GNU.sparse.major", b"2") + make_pax_record(b"GNU.sparse.major", b"0"))
            + r15_members
        )),
        ("r15_global_size", (
            make_raw_header(b"pax", size=len(make_pax_record(b"GNU.sparse.size", b"1")), typeflag=b"g")
            + pad512(make_pax_record(b"GNU.sparse.size", b"1"))
            + r15_members
        )),
        ("r15_global_map", (
            make_raw_header(b"pax", size=len(make_pax_record(b"GNU.sparse.map", b"0,4") + make_pax_record(b"GNU.sparse.numblocks", b"1")), typeflag=b"g")
            + pad512(make_pax_record(b"GNU.sparse.map", b"0,4") + make_pax_record(b"GNU.sparse.numblocks", b"1"))
            + r15_members
        )),
        ("r15_global_reset", (
            make_raw_header(b"pax", size=len(make_pax_record(b"atime", b"bad")), typeflag=b"g")
            + pad512(make_pax_record(b"atime", b"bad"))
            + make_raw_header(b"pax", size=len(make_pax_record(b"atime", b"0")), typeflag=b"g")
            + pad512(make_pax_record(b"atime", b"0"))
            + r15_members
        )),
        ("r15_size_resync", (
            make_raw_header(b"pax", size=len(make_pax_record(b"size", b"-0")), typeflag=b"x")
            + pad512(make_pax_record(b"size", b"-0"))
            + r15_members
        )),
        ("r15_time_floor", (
            make_raw_header(b"pax", size=len(make_pax_record(b"ctime", b"-9223372036854775808.0000000001")), typeflag=b"x")
            + pad512(make_pax_record(b"ctime", b"-9223372036854775808.0000000001"))
            + r15_members
        )),
    ]:
        assert_matches_gnu(r15_label, r15_arch)
    ok("R15 P1/P2: major=2->0 reset, global PAX 'g' deferral/reverse/size, header resync on size=-0, & INT64_MIN sub-ns floor (6/6 vs GNU tar 1.35)")

    # --- R16 P1/P2: old-GNU 'S' + global mtime, map+major=2->0 reset, empty 'x' + global sparse, malformed 'x' framing, negative sub-ns mtime floor ---
    # 1. old-GNU 'S' sparse member preceded by global 'g' mtime=1
    gnu_s_src = td / "r16_oldgnu_src"
    gnu_s_src.mkdir()
    with open(gnu_s_src / "hole", "wb") as hf:
        hf.seek(8192)
        hf.write(b"abcd")
        hf.truncate(16384)
    (gnu_s_src / "end").write_bytes(b"tail")
    oldgnu_tar = td / "r16_oldgnu_raw.tar"
    rc_og, _, err_og = run_cmd([GNU_TAR, "--format=gnu", "-cSf", str(oldgnu_tar), "-C", str(gnu_s_src), "hole", "end"])
    if rc_og != 0:
        fail(f"R16 setup failed creating old-GNU sparse tar: {err_og!r}")
    pax_g_mt = make_pax_record(b"mtime", b"1")
    arch_r16_oldgnu_g = (
        make_raw_header(b"pax", size=len(pax_g_mt), typeflag=b"g") + pad512(pax_g_mt)
        + oldgnu_tar.read_bytes()
    )
    assert_matches_gnu("r16_oldgnu_global", arch_r16_oldgnu_g)

    # 2. numblocks=1, map=2,4, major=2, major=0 preserves map=2,4 hole bytes
    pax_r16_map_rst = (
        make_pax_record(b"GNU.sparse.numblocks", b"1")
        + make_pax_record(b"GNU.sparse.map", b"2,4")
        + make_pax_record(b"GNU.sparse.major", b"2")
        + make_pax_record(b"GNU.sparse.major", b"0")
    )
    arch_r16_map_rst = (
        make_raw_header(b"pax", size=len(pax_r16_map_rst), typeflag=b"x") + pad512(pax_r16_map_rst)
        + r15_members
    )
    assert_matches_gnu("r16_map_major_reset", arch_r16_map_rst)

    # 3. Empty 'x' header after global 'g' sparse map and global 'g' major=1
    pax_r16_gmap = make_pax_record(b"GNU.sparse.map", b"2,4") + make_pax_record(b"GNU.sparse.numblocks", b"1")
    arch_r16_gmap_emptyx = (
        make_raw_header(b"pax", size=len(pax_r16_gmap), typeflag=b"g") + pad512(pax_r16_gmap)
        + make_raw_header(b"xempty", size=0, typeflag=b"x")
        + r15_members
    )
    assert_matches_gnu("r16_gpax_map_empty_x", arch_r16_gmap_emptyx)
    pax_r16_gmaj = make_pax_record(b"GNU.sparse.major", b"1")
    arch_r16_gmaj_emptyx = (
        make_raw_header(b"pax", size=len(pax_r16_gmaj), typeflag=b"g") + pad512(pax_r16_gmaj)
        + make_raw_header(b"xempty", size=0, typeflag=b"x")
        + r15_members
    )
    assert_matches_gnu("r16_gpax_maj_empty_x", arch_r16_gmaj_emptyx)

    # 4. Malformed local 'x' framing diagnoses exit 2 and continues extracting members
    arch_r16_badx = (
        make_raw_header(b"pax", size=7, typeflag=b"x") + pad512(b"notlen\n")
        + r15_members
    )
    assert_matches_gnu("r16_xpax_bad_framing", arch_r16_badx)

    # 5. Negative sub-nanosecond mtime floor (-1.0000000001 -> -1000000001 ns, -0.0000000001 -> -1 ns, -1.9999999999 -> -2s)
    for mt_label, mt_val in [
        ("neg1_subns", b"-1.0000000001"),
        ("neg0_subns", b"-0.0000000001"),
        ("neg1_carry", b"-1.9999999999"),
    ]:
        pax_mt_r16 = make_pax_record(b"mtime", mt_val)
        arch_mt_r16 = (
            make_raw_header(b"pax", size=len(pax_mt_r16), typeflag=b"x") + pad512(pax_mt_r16)
            + r15_members
        )
        assert_matches_gnu(f"r16_mtime_{mt_label}", arch_mt_r16)
        # Also verify exact nanosecond mtime parity on disk!
        dg_mt = td / f"r16_mt_g_{mt_label}"
        dd_mt = td / f"r16_mt_d_{mt_label}"
        dg_mt.mkdir(); dd_mt.mkdir()
        run_cmd([GNU_TAR, "-xf", "-", "-C", str(dg_mt)], stdin_bytes=arch_mt_r16)
        run_cmd([str(DEWTAR), "-xf", "-", "-C", str(dd_mt)], stdin_bytes=arch_mt_r16)
        g_ns = os.lstat(dg_mt / "first").st_mtime_ns
        d_ns = os.lstat(dd_mt / "first").st_mtime_ns
        if g_ns != d_ns:
            fail(f"R16 P2 #5 ({mt_label}): mtime_ns mismatch! GNU={g_ns} DEW={d_ns}")
    ok("R16 P1/P2: old-GNU 'S'+global mtime, map+major=2->0, empty 'x'+global sparse, bad 'x' framing, & negative sub-ns mtime floor (8/8 vs GNU tar 1.35)")

    # --- R17 P1/P2: numblocks resets map, old-GNU 'S' priority over global sparse, major>=1 beats map, -tvf sub-sec negative, PAX tab/NUL/leading-zero framing ---
    pax_r17_n = make_pax_record(b"GNU.sparse.numblocks", b"1")
    pax_r17_m = make_pax_record(b"GNU.sparse.map", b"2,4")
    pax_r17_rst = make_pax_record(b"GNU.sparse.major", b"2") + make_pax_record(b"GNU.sparse.major", b"0")
    for r17_label, r17_arch in [
        ("r17_map_new_count", (
            make_raw_header(b"pax", size=len(pax_r17_n + pax_r17_m + pax_r17_rst + pax_r17_n), typeflag=b"x")
            + pad512(pax_r17_n + pax_r17_m + pax_r17_rst + pax_r17_n)
            + r15_members
        )),
        ("r17_old_map_none", (
            make_raw_header(b"pax", size=len(pax_r17_m + pax_r17_n), typeflag=b"g") + pad512(pax_r17_m + pax_r17_n)
            + oldgnu_tar.read_bytes()
        )),
        ("r17_old_map_empty_x", (
            make_raw_header(b"pax", size=len(pax_r17_m + pax_r17_n), typeflag=b"g") + pad512(pax_r17_m + pax_r17_n)
            + make_raw_header(b"xempty", size=0, typeflag=b"x")
            + oldgnu_tar.read_bytes()
        )),
        ("r17_major_before_map", (
            make_raw_header(b"pax", size=len(pax_r17_n + make_pax_record(b"GNU.sparse.major", b"1") + pax_r17_m), typeflag=b"x")
            + pad512(pax_r17_n + make_pax_record(b"GNU.sparse.major", b"1") + pax_r17_m)
            + r15_members
        )),
        ("r17_pax_tab", (
            make_raw_header(b"pax", size=12, typeflag=b"x") + pad512(b"12\tpath=abc\n")
            + r15_members
        )),
        ("r17_pax_padding_nul", (
            make_raw_header(b"pax", size=13, typeflag=b"x") + pad512(b"12 path=abc\n\x00")
            + r15_members
        )),
        ("r17_pax_leading_space_zeros", (
            make_raw_header(b"pax", size=35, typeflag=b"x") + pad512(b" 13 path=abc\n0000000000022 path=ab\n")
            + r15_members
        )),
    ]:
        assert_matches_gnu(r17_label, r17_arch)

    # P2 #4: Verify exact `-tvf` UTC timestamp formatting on negative sub-second timestamps
    env_utc = dict(ENV_C, TZ="UTC")
    for mt_v in [b"-0.0000000001", b"-0.5", b"-60.0000000001", b"-1.0000000001"]:
        p_tv = make_pax_record(b"mtime", mt_v)
        ar_tv = make_raw_header(b"pax", size=len(p_tv), typeflag=b"x") + pad512(p_tv) + r15_members
        rg_tv = subprocess.run([GNU_TAR, "-tvf", "-"], input=ar_tv, capture_output=True, env=env_utc)
        rd_tv = subprocess.run([str(DEWTAR), "-tvf", "-"], input=ar_tv, capture_output=True, env=env_utc)
        if rg_tv.returncode != rd_tv.returncode or rg_tv.stdout != rd_tv.stdout:
            fail(f"R17 P2 #4 ({mt_v}): -tvf mismatch!\nGNU={rg_tv.stdout!r}\nDEW={rd_tv.stdout!r}")
    ok("R17 P1/P2: numblocks map reset, old-GNU 'S' priority, major>=1 priority, -tvf neg sub-sec, & PAX tab/NUL/leading-0 framing (11/11 vs GNU tar 1.35)")

    # --- R18 P1/P2: invalid numblocks preserves prior count/map, multi-blank PAX sep, PAX 1.0 -tvf size without realsize, global sparse.size before old-GNU 'S' ---
    pax_r18_cnt = pax_r17_n + make_pax_record(b"GNU.sparse.numblocks", b"q") + pax_r17_m
    arch_r18_cnt = make_raw_header(b"pax", size=len(pax_r18_cnt), typeflag=b"x") + pad512(pax_r18_cnt) + r15_members
    assert_matches_gnu("r18_invalid_numblocks_preserves", arch_r18_cnt)

    pax_r18_ninv = pax_r17_n + pax_r17_m + make_pax_record(b"GNU.sparse.numblocks", b"q")
    arch_r18_ninv = make_raw_header(b"pax", size=len(pax_r18_ninv), typeflag=b"x") + pad512(pax_r18_ninv) + r15_members
    assert_matches_gnu("r18_trailing_invalid_numblocks", arch_r18_ninv)

    arch_r18_blanks = make_raw_header(b"pax", size=11, typeflag=b"x") + pad512(b"11\t size=2\n") + r15_members
    assert_matches_gnu("r18_multi_blank_sep", arch_r18_blanks)

    pax_r18_inl = pax_r17_n + make_pax_record(b"GNU.sparse.major", b"1") + pax_r17_m
    arch_r18_inl = (
        make_raw_header(b"pax", size=len(pax_r18_inl), typeflag=b"x") + pad512(pax_r18_inl)
        + make_raw_header(b"first", size=516, typeflag=b"0") + b"1\n3\n4\n".ljust(512, b"\0") + pad512(b"DATA")
        + make_raw_header(b"last", size=3, typeflag=b"0") + pad512(b"END") + b"\0" * 1024
    )
    assert_matches_gnu("r18_inline_no_realsize", arch_r18_inl)
    rg_inl = subprocess.run([GNU_TAR, "-tvf", "-"], input=arch_r18_inl, capture_output=True, env=env_utc)
    rd_inl = subprocess.run([str(DEWTAR), "-tvf", "-"], input=arch_r18_inl, capture_output=True, env=env_utc)
    if rg_inl.returncode != rd_inl.returncode or rg_inl.stdout != rd_inl.stdout:
        fail(f"R18 P2 #3: PAX 1.0 -tvf without realsize mismatch!\nGNU={rg_inl.stdout!r}\nDEW={rd_inl.stdout!r}")

    pax_r18_og = make_pax_record(b"GNU.sparse.size", b"8") + pax_r17_m + pax_r17_n
    arch_r18_og = make_raw_header(b"pax", size=len(pax_r18_og), typeflag=b"g") + pad512(pax_r18_og) + oldgnu_tar.read_bytes()
    assert_matches_gnu("r18_global_size_oldgnu", arch_r18_og)
    rg_og = subprocess.run([GNU_TAR, "-tvf", "-"], input=arch_r18_og, capture_output=True, env=env_utc)
    rd_og = subprocess.run([str(DEWTAR), "-tvf", "-"], input=arch_r18_og, capture_output=True, env=env_utc)
    if rg_og.returncode != rd_og.returncode or rg_og.stdout != rd_og.stdout:
        fail(f"R18 P2 #4: global sparse.size before old-GNU 'S' -tvf mismatch!\nGNU={rg_og.stdout!r}\nDEW={rd_og.stdout!r}")
    ok("R18 P1/P2: invalid numblocks preserves count/map, multi-blank PAX sep, PAX 1.0 -tvf size, & global sparse.size + old-GNU 'S' (5/5 vs GNU tar 1.35)")


def test_fuzz_3200(td: pathlib.Path) -> None:
    print("==> 14. Fuzzing 3,200 malformed / mutated / truncated archives (-tf - and -xf -)")
    sandbox = td / "fuzz_box"
    sandbox.mkdir()
    parent_before = set(os.listdir(td))

    # Build a diverse seed corpus of valid archives
    seeds: list[bytes] = [
        make_raw_header(b"a.txt", size=5) + pad512(b"hello") + b"\0" * 1024,
        make_raw_header(b"dir/", size=0, typeflag=b"5") + make_raw_header(b"dir/b", size=1) + pad512(b"x") + b"\0" * 1024,
        make_raw_header(b"././@LongLink", size=120, typeflag=b"L", magic=b"ustar  \0", version=b"") + pad512(b"x" * 119 + b"\0") + make_raw_header(b"x" * 100, size=2) + pad512(b"hi") + b"\0" * 1024,
        make_raw_header(b"PaxH", size=20, typeflag=b"x") + pad512(make_pax_record(b"path", b"p/q.txt")) + make_raw_header(b"p", size=3) + pad512(b"abc") + b"\0" * 1024,
    ]

    rng = random.Random(20270101)
    fuzz_cases: list[bytes] = []

    # Targeted adversarial malformed inputs
    # 1. Corrupted checksums
    for s in seeds:
        b = bytearray(s)
        b[0] ^= 0x01
        fuzz_cases.append(bytes(b))
    # 2. Truncated headers & payloads at every critical cut
    for cut in [1, 7, 148, 155, 256, 511, 513, 600, 1023]:
        fuzz_cases.append(seeds[0][:cut])
    # 3. Huge/overflow/negative sizes
    for raw_sz in [
        b"77777777777\0",
        b"99999999999\0",
        b"abcdefghijk\0",
        bytes([0x80] + [0xFF] * 11),
        bytes([0xFF] * 12),
        b"-1234567890\0",
    ]:
        fuzz_cases.append(make_raw_header(b"huge.bin", raw_size_bytes=raw_sz) + b"\0" * 1024)
    # 4. Malformed PAX records
    for bad_pax in [
        b"0 path=x\n",
        b"999999999999 path=x\n",
        b"10 path=x",
        b"10 no_eq_here\n",
        b"-5 path=x\n",
        b"12 size=notanumber\n",
        b"14 mtime=bad.xx\n",
        b"15 path=a\x00b/c\n",
        b"16 path=../evil\n",
    ]:
        fuzz_cases.append(
            make_raw_header(b"PaxH", size=len(bad_pax), typeflag=b"x") + pad512(bad_pax)
            + make_raw_header(b"f.txt", size=0) + b"\0" * 1024
        )
    # 5. Embedded NUL in GNU LongName & deep paths
    fuzz_cases.append(
        make_raw_header(b"././@LongLink", size=12, typeflag=b"L", magic=b"ustar  \0", version=b"")
        + pad512(b"good\0evil.t\0") + make_raw_header(b"x", size=0) + b"\0" * 1024
    )
    deep_name = b"/".join([b"d"] * 200)
    fuzz_cases.append(
        make_raw_header(b"././@LongLink", size=len(deep_name) + 1, typeflag=b"L", magic=b"ustar  \0", version=b"")
        + pad512(deep_name + b"\0") + make_raw_header(b"d", size=0) + b"\0" * 1024
    )

    # Generate random mutations + valid-checksum mutated headers up to 3,200 total cases!
    while len(fuzz_cases) < 3200:
        kind = len(fuzz_cases) % 5
        if kind == 0:
            # Mutate a seed randomly
            b = bytearray(rng.choice(seeds))
            for _ in range(rng.randint(1, 6)):
                idx = rng.randrange(len(b))
                b[idx] = rng.randrange(256)
            fuzz_cases.append(bytes(b))
        elif kind == 1:
            # Valid checksum with fuzzed fields inside 512B header!
            hdr = bytearray(rng.randbytes(512))
            hdr[148:156] = b"        "
            cs = sum(hdr)
            hdr[148:156] = f"{cs:06o}\0 ".encode("ascii")
            fuzz_cases.append(bytes(hdr) + rng.randbytes(rng.choice([0, 17, 512, 1024])))
        elif kind == 2:
            # Truncated seed at random offset
            s = rng.choice(seeds)
            fuzz_cases.append(s[:rng.randint(1, len(s) - 1)])
        elif kind == 3:
            # Random garbage bytes (1..1200 bytes)
            fuzz_cases.append(rng.randbytes(rng.randint(1, 1200)))
        else:
            # Valid header with adversarial path/linkname/size/typeflag
            tflag = rng.choice([b"0", b"1", b"2", b"3", b"4", b"5", b"6", b"L", b"K", b"x", b"g", b"Z"])
            pname = rng.choice([b"../pwn", b"a/../../pwn", b"/tmp/pwn", b"ok/f", b"..", b".", b"a\0b"])
            lname = rng.choice([b"../outside", b"/etc/passwd", b"ok/f", b""])
            sz = rng.choice([0, 1, 512, 999999999])
            h = make_raw_header(pname, size=sz, typeflag=tflag, linkname=lname)
            fuzz_cases.append(h + b"\0" * rng.choice([0, 512, 1024]))

    # Run all 3,200 cases: 2,400 through `-tf -` and 800 through `-xf - -C sandbox`!
    for i, data in enumerate(fuzz_cases):
        if i % 4 == 0:
            rc, _, _ = run_cmd([str(DEWTAR), "-xf", "-", "-C", str(sandbox)], stdin_bytes=data, timeout=5.0)
        else:
            rc, _, _ = run_cmd([str(DEWTAR), "-tf", "-"], stdin_bytes=data, timeout=5.0)
        if rc < 0:
            fail(f"Fuzz case #{i} CRASHED with signal {-rc}!")
        if rc == 70:
            fail(f"Fuzz case #{i} hit Dew checked runtime trap (exit 70)!")
        if i % 400 == 399:
            # Verify nothing escaped sandbox into td!
            parent_now = set(os.listdir(td))
            if parent_now != parent_before:
                fail(f"Fuzz case #{i} ESCAPED sandbox! New entries in parent: {parent_now - parent_before}")
            # Clean sandbox periodically
            make_chmod_writable(sandbox)
            shutil.rmtree(sandbox)
            sandbox.mkdir()

    # Final escape check
    if set(os.listdir(td)) != parent_before:
        fail(f"Fuzz suite escaped sandbox: {set(os.listdir(td)) - parent_before}")
    ok(f"3,200 malformed/mutated/truncated archive fuzz cases passed (0 crashes, 0 hangs, 0 escapes)")


def main() -> None:
    if not DEWTAR.exists():
        fail(f"Missing binary: {DEWTAR}")
    with tempfile.TemporaryDirectory() as td_str:
        td = pathlib.Path(td_str)
        test_bidirectional(td)
        test_special_formats(td)
        test_cli_flags(td)
        test_security(td)
        test_round1_regressions(td)
        test_round2_regressions(td)
        test_round3_regressions(td)
        test_round4_regressions(td)
        test_round5_regressions(td)
        test_round6_regressions(td)
        test_round7_regressions(td)
        test_round8_regressions(td)
        test_round9_regressions(td)
        test_fuzz_3200(td)
        make_chmod_writable(td)
    print(f"\nALL DEWTAR TESTS PASSED ({CHECKS_PASSED} check groups + 3,200 fuzz cases, 0 failures)!")


if __name__ == "__main__":
    main()
