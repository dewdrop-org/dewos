#!/usr/bin/env python3
"""Comprehensive differential, interoperability, security, resource-limit, and >= 3,000-case fuzz
test suite for `dewzip` (tested against BOTH strict `--prove-strict` and ordinary builds,
Info-ZIP `zip 3.0`, Info-ZIP `unzip 6.00`, and Python `zipfile`)."""

from __future__ import annotations

import hashlib
import os
import pathlib
import random
import shutil
import stat
import struct
import subprocess
import sys
import tempfile
import zipfile

ROOT = pathlib.Path(__file__).resolve().parent.parent
DEWZIP_STRICT = ROOT / "build" / "dewzip" / "dewzip"
DEWZIP_ORD = ROOT / "build" / "dewzip" / "dewzip_ord"
ENV_C = {**os.environ, "LC_ALL": "C.UTF-8", "TZ": "UTC"}


def run(cmd: list[str], cwd: str | pathlib.Path | None = None, input_bytes: bytes | None = None, timeout: int = 30):
    return subprocess.run(cmd, cwd=cwd, input=input_bytes, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=ENV_C, timeout=timeout)


def sha256_tree(root: pathlib.Path) -> dict[str, tuple[str, bytes]]:
    out: dict[str, tuple[str, bytes]] = {}
    for p in sorted(root.rglob("*")):
        rel = p.relative_to(root).as_posix()
        st = os.lstat(p)
        if stat.S_ISLNK(st.st_mode):
            out[rel] = ("LNK", os.readlink(p).encode())
        elif stat.S_ISDIR(st.st_mode):
            out[rel] = ("DIR", b"")
        elif stat.S_ISREG(st.st_mode):
            out[rel] = ("REG", hashlib.sha256(p.read_bytes()).digest())
    return out


def make_test_tree(base: pathlib.Path) -> None:
    (base / "empty.txt").write_bytes(b"")
    (base / "tiny.txt").write_bytes(b"hi")
    (base / "text.txt").write_bytes(("DewOS formally verified kernel!\n" * 400).encode())
    (base / "rle.bin").write_bytes(b"A" * 50000 + b"B" * 20000 + b"C" * 5000)
    rng = random.Random(42)
    (base / "incomp.bin").write_bytes(rng.randbytes(4096))
    (base / "big_mixed.dat").write_bytes((b"0123456789abcdef" * 1000) + rng.randbytes(8192) + (b"Z" * 15000))
    (base / "empty_dir").mkdir()
    (base / "nested" / "deep" / "dir").mkdir(parents=True)
    (base / "nested" / "deep" / "dir" / "leaf.dew").write_bytes(b"pub fn main() -> U32 { 0u32 }\n" * 200)
    (base / "nested" / "script.sh").write_bytes(b"#!/bin/sh\necho ok\n")
    os.chmod(base / "nested" / "script.sh", 0o755)
    # UTF-8 filename (tests GPBF bit 11 + 0x7075 Unicode Path)
    (base / "nested" / "café_日本語.txt").write_bytes("héllo 世界\n".encode("utf-8") * 50)
    # Long filename (>200 chars)
    long_name = "long_" + ("x" * 190) + ".txt"
    (base / "nested" / long_name).write_bytes(b"long filename payload\n" * 20)
    # Symlink
    os.symlink("text.txt", base / "link_to_text")


def test_binary_suite(dz_bin: pathlib.Path, label: str) -> dict[str, int]:
    counts = {"checks": 0, "fuzz": 0}
    dz = str(dz_bin)

    def check(cond: bool, msg: str) -> None:
        if not cond:
            raise AssertionError(f"[{label}] FAILED: {msg}")
        counts["checks"] += 1

    with tempfile.TemporaryDirectory() as td:
        d = pathlib.Path(td)
        src = d / "src"
        src.mkdir()
        make_test_tree(src)

        # ------------------------------------------------------------------
        # 1. Cross-compatibility: dewzip levels 0, 1, 3, 6, 9 -> /usr/bin/unzip & Python zipfile
        # ------------------------------------------------------------------
        for lvl in (0, 1, 3, 6, 9):
            z = d / f"dew_L{lvl}.zip"
            r = run([dz, f"-{lvl}", "-r", "-y", "-q", str(z), "."], cwd=src)
            check(r.returncode == 0, f"dewzip -{lvl} -r -y failed: rc={r.returncode} err={r.stderr}")

            # Verify with Info-ZIP unzip -t
            rt = run(["unzip", "-t", "-q", str(z)])
            check(rt.returncode == 0, f"infozip unzip -t failed on dewzip L{lvl}: rc={rt.returncode} {rt.stdout} {rt.stderr}")

            # Extract with Info-ZIP unzip -o and verify tree parity
            ex_iz = d / f"ex_iz_L{lvl}"
            re_iz = run(["unzip", "-o", "-q", "-d", str(ex_iz), str(z)])
            check(re_iz.returncode == 0, f"infozip unzip -o failed on L{lvl}: {re_iz.stderr}")
            check(sha256_tree(ex_iz) == sha256_tree(src), f"Info-ZIP extracted tree mismatch on L{lvl}")
            # Verify executable bit restored
            check((os.stat(ex_iz / "nested" / "script.sh").st_mode & 0o111) != 0, f"exec mode lost on L{lvl}")

            # Verify with Python zipfile
            with zipfile.ZipFile(z, "r") as zf:
                check(zf.testzip() is None, f"Python zipfile.testzip() failed on L{lvl}")
                if lvl == 0:
                    for info in zf.infolist():
                        check(info.compress_type == zipfile.ZIP_STORED, f"L0 entry {info.filename} not STORED")

            # Extract with dewzip unzip and verify tree parity
            ex_dz = d / f"ex_dz_L{lvl}"
            re_dz = run([dz, "unzip", "-o", "-q", "-d", str(ex_dz), str(z)])
            check(re_dz.returncode == 0, f"dewzip unzip failed on L{lvl}: {re_dz.stderr}")
            check(sha256_tree(ex_dz) == sha256_tree(src), f"dewzip extracted tree mismatch on L{lvl}")
            check((os.stat(ex_dz / "nested" / "script.sh").st_mode & 0o111) != 0, f"dewzip exec mode lost on L{lvl}")

        # ------------------------------------------------------------------
        # 2. Cross-compatibility: /usr/bin/zip levels 0, 1, 6, 9 -> dewzip unzip
        # ------------------------------------------------------------------
        for lvl in (0, 1, 6, 9):
            z = d / f"iz_L{lvl}.zip"
            r = run(["zip", f"-{lvl}", "-r", "-y", "-q", str(z), "."], cwd=src)
            check(r.returncode == 0, f"infozip zip -{lvl} failed")

            rt = run([dz, "unzip", "-t", str(z)])
            check(rt.returncode == 0 and b"No errors detected" in rt.stdout, f"dewzip unzip -t failed on infozip L{lvl}")

            ex = d / f"ex_from_iz_L{lvl}"
            re_dz = run([dz, "unzip", "-o", "-d", str(ex), str(z)])
            check(re_dz.returncode == 0, f"dewzip unzip -o failed on infozip L{lvl}: {re_dz.stderr}")
            check(sha256_tree(ex) == sha256_tree(src), f"extracted tree mismatch from infozip L{lvl}")

        # ------------------------------------------------------------------
        # 3. Dual-mode argv[0] dispatch (symlinks: unzip, dewunzip, zip) + dewzip -u + dewzip zip
        # ------------------------------------------------------------------
        bin_dir = d / "bins"
        bin_dir.mkdir()
        for alias in ("unzip", "dewunzip", "zip"):
            os.symlink(dz_bin, bin_dir / alias)

        z_alias = d / "alias.zip"
        r = run([str(bin_dir / "zip"), "-q", "-r", str(z_alias), "text.txt", "nested"], cwd=src)
        check(r.returncode == 0, "zip argv[0] alias failed")
        r = run([str(bin_dir / "unzip"), "-t", "-q", str(z_alias)])
        check(r.returncode == 0, "unzip argv[0] alias failed")
        r = run([str(bin_dir / "dewunzip"), "-l", str(z_alias)])
        check(r.returncode == 0 and b"text.txt" in r.stdout, "dewunzip argv[0] alias -l failed")
        # Explicit `dewzip -u` unzip shortcut
        ex_u = d / "ex_u_mode"
        r = run([dz, "-u", "-q", "-o", "-d", str(ex_u), str(z_alias)])
        check(r.returncode == 0 and (ex_u / "text.txt").read_bytes() == (src / "text.txt").read_bytes(), "dewzip -u shortcut failed")
        # Explicit `dewzip zip` subcommand
        z_sub = d / "subcmd.zip"
        r = run([dz, "zip", "-q", str(z_sub), "text.txt"], cwd=src)
        check(r.returncode == 0, "dewzip zip subcommand failed")
        # Auto `.zip` suffix
        r = run([dz, "-q", str(d / "noext"), "text.txt"], cwd=src)
        check(r.returncode == 0 and (d / "noext.zip").exists(), "auto .zip append in zip mode failed")
        r = run([dz, "unzip", "-t", "-q", str(d / "noext")])
        check(r.returncode == 0, "auto .zip lookup in unzip mode failed")

        # ------------------------------------------------------------------
        # 4. Flags: -l, -v, -p, -c, -j (zip & unzip), -x (zip & unzip), -C, -o, -n, -u, -f, -d (zip delete)
        # ------------------------------------------------------------------
        z_main = d / "dew_L6.zip"
        rl = run([dz, "unzip", "-l", str(z_main)])
        check(rl.returncode == 0 and b"text.txt" in rl.stdout and b"Length" in rl.stdout, "-l output bad")
        rv = run([dz, "unzip", "-v", str(z_main)])
        check(rv.returncode == 0 and b"Defl:N" in rv.stdout and b"CRC-32" in rv.stdout, "-v output bad")
        rp = run([dz, "unzip", "-p", str(z_main), "text.txt"])
        check(rp.returncode == 0 and rp.stdout == (src / "text.txt").read_bytes(), "-p stdout mismatch")
        rp_ci = run([dz, "unzip", "-p", "-C", str(z_main), "TEXT.TXT"])
        check(rp_ci.returncode == 0 and rp_ci.stdout == (src / "text.txt").read_bytes(), "-C case-insensitive match failed")

        # -j junk paths (unzip)
        ex_j = d / "ex_junk"
        rj = run([dz, "unzip", "-q", "-j", "-o", "-d", str(ex_j), str(z_main), "nested/deep/dir/leaf.dew"])
        check(rj.returncode == 0 and (ex_j / "leaf.dew").read_bytes() == (src / "nested" / "deep" / "dir" / "leaf.dew").read_bytes(), "unzip -j failed")

        # -j junk paths (zip)
        z_j = d / "junk_zip.zip"
        rjz = run([dz, "-q", "-j", str(z_j), "nested/deep/dir/leaf.dew"], cwd=src)
        check(rjz.returncode == 0, "zip -j failed")
        with zipfile.ZipFile(z_j, "r") as zf:
            check(zf.namelist() == ["leaf.dew"], f"zip -j namelist wrong: {zf.namelist()}")

        # -x exclude globs (zip & unzip)
        z_x = d / "excl.zip"
        rxz = run([dz, "-q", "-r", str(z_x), "nested", "-x", "*.sh", "*long_*"], cwd=src)
        check(rxz.returncode == 0, "zip -x failed")
        with zipfile.ZipFile(z_x, "r") as zf:
            names = zf.namelist()
            check(not any(n.endswith(".sh") or "long_" in n for n in names), f"zip -x failed to exclude: {names}")
            check(any(n.endswith("leaf.dew") for n in names), "zip -x excluded too much")

        ex_x = d / "ex_excl"
        rxu = run([dz, "unzip", "-q", "-o", "-d", str(ex_x), str(z_main), "-x", "*.bin", "nested/*"])
        check(rxu.returncode == 0, "unzip -x failed")
        check((ex_x / "text.txt").exists() and not (ex_x / "rle.bin").exists() and not (ex_x / "nested").exists(), "unzip -x filter wrong")

        # -n (never overwrite) vs -o (overwrite)
        ex_ow = d / "ex_ow"
        ex_ow.mkdir()
        (ex_ow / "text.txt").write_bytes(b"KEEP_ME")
        rn = run([dz, "unzip", "-q", "-n", "-d", str(ex_ow), str(z_main), "text.txt"])
        check(rn.returncode == 0 and (ex_ow / "text.txt").read_bytes() == b"KEEP_ME", "unzip -n overwrote existing file")
        ro = run([dz, "unzip", "-q", "-o", "-d", str(ex_ow), str(z_main), "text.txt"])
        check(ro.returncode == 0 and (ex_ow / "text.txt").read_bytes() == (src / "text.txt").read_bytes(), "unzip -o failed to overwrite")

        # zip -u (update), -f (freshen), -d (delete)
        upd_dir = d / "upd"
        upd_dir.mkdir()
        f1 = upd_dir / "one.txt"
        f2 = upd_dir / "two.txt"
        f3 = upd_dir / "three.txt"
        f1.write_bytes(b"v1_one")
        f2.write_bytes(b"v1_two")
        os.utime(f1, (1700000000, 1700000000))
        os.utime(f2, (1700000000, 1700000000))
        z_upd = d / "upd.zip"
        check(run([dz, "-q", str(z_upd), "one.txt", "two.txt"], cwd=upd_dir).returncode == 0, "initial upd.zip create failed")

        # Modify one.txt with newer mtime, create three.txt
        f1.write_bytes(b"v2_one_updated")
        os.utime(f1, (1700001000, 1700001000))
        f3.write_bytes(b"v1_three")
        os.utime(f3, (1700001000, 1700001000))

        # -f freshen: updates one.txt, does NOT add three.txt
        check(run([dz, "zip", "-q", "-f", str(z_upd), "one.txt", "two.txt", "three.txt"], cwd=upd_dir).returncode == 0, "zip -f failed")
        with zipfile.ZipFile(z_upd, "r") as zf:
            check(set(zf.namelist()) == {"one.txt", "two.txt"}, f"zip -f added new file: {zf.namelist()}")
            check(zf.read("one.txt") == b"v2_one_updated", "zip -f did not freshen one.txt")

        # -u update: adds three.txt
        check(run([dz, "zip", "-q", "-u", str(z_upd), "one.txt", "two.txt", "three.txt"], cwd=upd_dir).returncode == 0, "zip -u failed")
        with zipfile.ZipFile(z_upd, "r") as zf:
            check(set(zf.namelist()) == {"one.txt", "two.txt", "three.txt"}, f"zip -u failed: {zf.namelist()}")

        # -d delete: removes two.txt
        check(run([dz, "zip", "-q", "-d", str(z_upd), "two.txt"]).returncode == 0, "zip -d failed")
        with zipfile.ZipFile(z_upd, "r") as zf:
            check(set(zf.namelist()) == {"one.txt", "three.txt"}, f"zip -d failed: {zf.namelist()}")

        # ------------------------------------------------------------------
        # 5. Stdin `-` and Stdout `-` streaming (with Data Descriptors!)
        # ------------------------------------------------------------------
        z_stdin = d / "stdin.zip"
        rs = run([dz, "-q", str(z_stdin), "-"], input_bytes=b"streamed from stdin payload\n" * 100)
        check(rs.returncode == 0, f"zip stdin '-' failed: {rs.stderr}")
        with zipfile.ZipFile(z_stdin, "r") as zf:
            check(zf.read("-") == b"streamed from stdin payload\n" * 100, "stdin '-' content mismatch")

        r_out = run([dz, "-q", "-", "text.txt", "tiny.txt"], cwd=src)
        check(r_out.returncode == 0 and r_out.stdout[:4] == b"PK\x03\x04", "zip stdout '-' failed")
        z_streamed = d / "streamed.zip"
        z_streamed.write_bytes(r_out.stdout)
        check(run(["unzip", "-t", "-q", str(z_streamed)]).returncode == 0, "infozip unzip -t rejected dewzip streamed stdout zip")
        r_pipe = run([dz, "unzip", "-p", "-", "text.txt"], input_bytes=r_out.stdout)
        check(r_pipe.returncode == 0 and r_pipe.stdout == (src / "text.txt").read_bytes(), "dewzip unzip from stdin '-' failed")

        # ------------------------------------------------------------------
        # 6. ZIP64: forced --zip64, Python force_zip64, AND >65,535 entries (66,000 entries!)
        # ------------------------------------------------------------------
        z64_f = d / "forced64.zip"
        check(run([dz, "--zip64", "-q", str(z64_f), "text.txt", "rle.bin"], cwd=src).returncode == 0, "--zip64 create failed")
        check(b"PK\x06\x06" in z64_f.read_bytes() and b"PK\x06\x07" in z64_f.read_bytes(), "ZIP64 EOCD/Locator missing")
        check(run(["unzip", "-t", "-q", str(z64_f)]).returncode == 0, "infozip unzip -t failed on dewzip --zip64")
        check(run([dz, "unzip", "-t", "-q", str(z64_f)]).returncode == 0, "dewzip unzip -t failed on --zip64")

        # 66,000 entries ZIP64 archive (created with Python zipfile, parsed & verified by dewzip!)
        z64_many = d / "many66k.zip"
        with zipfile.ZipFile(z64_many, "w", compression=zipfile.ZIP_STORED, allowZip64=True) as zf:
            for k in range(66000):
                zf.writestr(f"e{k:05d}", b"x" if (k % 1000 == 0) else b"")
        r_many = run([dz, "unzip", "-t", "-q", str(z64_many)], timeout=60)
        check(r_many.returncode == 0, f"dewzip unzip -t failed on 66,000-entry ZIP64 archive: rc={r_many.returncode} err={r_many.stderr}")
        r_many_p = run([dz, "unzip", "-p", str(z64_many), "e65000"])
        check(r_many_p.returncode == 0 and r_many_p.stdout == b"x", "dewzip failed to read entry #65000 in ZIP64 archive")

        # Archive with comment + decoy PK\x05\x06 inside comment
        z_cmt = d / "comment.zip"
        with zipfile.ZipFile(z_cmt, "w", compression=zipfile.ZIP_DEFLATED) as zf:
            zf.writestr("hello.txt", b"with archive comment")
            zf.comment = b"prefix " + b"PK\x05\x06" + b"\x00" * 30 + b" suffix comment!"
        r_cmt = run([dz, "unzip", "-p", str(z_cmt), "hello.txt"])
        check(r_cmt.returncode == 0 and r_cmt.stdout == b"with archive comment", "EOCD scan with decoy signature in comment failed")

        # ------------------------------------------------------------------
        # 7. Security: Zip-Slip (`../`) & Symlink Traversal Defense
        # ------------------------------------------------------------------
        outside_sentinel = d / "escaped.txt"
        z_slip = d / "zipslip.zip"
        with zipfile.ZipFile(z_slip, "w") as zf:
            zf.writestr("../escaped.txt", b"PWNED")
            zf.writestr("a/../../escaped.txt", b"PWNED2")
            zf.writestr("safe.txt", b"SAFE_OK")
        ex_slip = d / "ex_slip"
        ex_slip.mkdir()
        r_slip = run([dz, "unzip", "-q", "-o", "-d", str(ex_slip), str(z_slip)])
        check(r_slip.returncode != 0, "Zip-Slip archive should exit nonzero")
        check(not outside_sentinel.exists(), "ZIP-SLIP VULNERABILITY: escaped.txt was created outside target dir!")
        check((ex_slip / "safe.txt").read_bytes() == b"SAFE_OK", "safe sibling file not extracted")

        # Symlink directory traversal attack inside archive
        sym_outside = d / "outside_dir"
        sym_outside.mkdir()
        z_symatk = d / "symatk.zip"
        with zipfile.ZipFile(z_symatk, "w") as zf:
            zi = zipfile.ZipInfo("evil_link")
            zi.create_system = 3
            zi.external_attr = (stat.S_IFLNK | 0o777) << 16
            zf.writestr(zi, str(sym_outside).encode())
            zf.writestr("evil_link/pwned.txt", b"ESCAPED_VIA_SYMLINK")
        ex_sym = d / "ex_symatk"
        ex_sym.mkdir()
        r_sym = run([dz, "unzip", "-q", "-o", "-d", str(ex_sym), str(z_symatk)])
        check(r_sym.returncode != 0, "Symlink traversal attack should exit nonzero")
        check(not (sym_outside / "pwned.txt").exists(), "SYMLINK TRAVERSAL VULNERABILITY: wrote through extracted symlink!")

        # ------------------------------------------------------------------
        # 8. /dev/full write-error propagation & tight ulimit -v graceful failure
        # ------------------------------------------------------------------
        if os.path.exists("/dev/full"):
            with open("/dev/full", "wb") as dfull:
                p_full1 = subprocess.run([dz, "-q", "-", "text.txt"], cwd=src, stdout=dfull, stderr=subprocess.PIPE, env=ENV_C)
                check(p_full1.returncode != 0, "zip stdout -> /dev/full MUST exit nonzero")
                p_full2 = subprocess.run([dz, "unzip", "-p", str(z_main), "text.txt"], stdout=dfull, stderr=subprocess.PIPE, env=ENV_C)
                check(p_full2.returncode != 0, "unzip -p -> /dev/full MUST exit nonzero")
            p_full3 = run([dz, "-q", "/dev/full", "text.txt"], cwd=src)
            check(p_full3.returncode != 0, "zip /dev/full MUST exit nonzero")

        # Tight ulimit -v (64 MiB virtual address space on a simple test -> must not crash with SIGSEGV)
        r_ulim = run(["bash", "-c", f"ulimit -v 65536; {dz} unzip -t -q {z_main}"])
        check(r_ulim.returncode >= 0, f"ulimit -v caused signal crash rc={r_ulim.returncode}")

        # ------------------------------------------------------------------
        # 9. >= 3,000 Malformed / Corrupted / Randomized Fuzz Archives!
        # ------------------------------------------------------------------
        # Build base seed archives (Store, Fixed/Dynamic Deflate, ZIP64)
        seeds: list[bytes] = [
            (d / "dew_L0.zip").read_bytes(),
            (d / "dew_L6.zip").read_bytes(),
            (d / "forced64.zip").read_bytes(),
            (d / "streamed.zip").read_bytes(),
            (d / "comment.zip").read_bytes(),
        ]
        # Use a compact valid seed too for high mutation density
        z_small = d / "small.zip"
        with zipfile.ZipFile(z_small, "w", compression=zipfile.ZIP_DEFLATED) as zf:
            zf.writestr("a.txt", b"hello world " * 40)
            zf.writestr("b.bin", bytes(range(128)) * 4)
        small_bytes = z_small.read_bytes()
        seeds.append(small_bytes)

        fuzz_dir = d / "fuzz"
        fuzz_dir.mkdir()
        fuzz_file = fuzz_dir / "case.zip"
        frng = random.Random(20270102)
        n_fuzz = 3200

        # Batch fuzzing via stdin `-` (avoids 3200 disk files, super fast!)
        for k in range(n_fuzz):
            mode = k % 8
            if mode == 0:
                # Pure random garbage (0..256 bytes)
                blob = frng.randbytes(frng.randint(0, 256))
            elif mode == 1:
                # Truncated valid archive
                s = seeds[k % len(seeds)]
                cut = frng.randint(0, max(0, len(s) - 1))
                blob = s[:cut]
            elif mode == 2:
                # Single/multi random bitflip in small valid archive
                arr = bytearray(small_bytes)
                for _ in range(frng.randint(1, 6)):
                    pos = frng.randrange(len(arr))
                    arr[pos] ^= 1 << frng.randrange(8)
                blob = bytes(arr)
            elif mode == 3:
                # Corrupt compressed DEFLATE stream inside valid ZIP framing
                arr = bytearray(small_bytes)
                # Flip bytes in payload area (offset 35..min(180, len-100))
                hi = max(36, len(arr) - 120)
                for _ in range(frng.randint(1, 8)):
                    pos = frng.randrange(35, hi)
                    arr[pos] = frng.randrange(256)
                blob = bytes(arr)
            elif mode == 4:
                # Corrupt CDH / EOCD header fields (sizes, offsets, entry counts)
                arr = bytearray(small_bytes)
                eocd = arr.rfind(b"PK\x05\x06")
                if eocd > 0:
                    pos = frng.randrange(max(0, eocd - 80), len(arr))
                    arr[pos] = frng.randrange(256)
                blob = bytes(arr)
            elif mode == 5:
                # Crafted invalid DEFLATE blocks wrapped in a valid single-entry ZIP
                payload = bytes([frng.randrange(256) for _ in range(frng.randint(1, 64))])
                crc = zipfile.crc32(b"x" * 16) & 0xFFFFFFFF
                name = b"f"
                lfh = struct.pack("<IHHHHHIIIHH", 0x04034B50, 20, 0, 8, 0, 0, crc, len(payload), 16, len(name), 0) + name + payload
                cdh = struct.pack("<IHHHHHHIIIHHHHHII", 0x02014B50, 0x031E, 20, 0, 8, 0, 0, crc, len(payload), 16, len(name), 0, 0, 0, 0, 0, 0) + name
                eocd = struct.pack("<IHHHHIIH", 0x06054B50, 0, 0, 1, 1, len(cdh), len(lfh), 0)
                blob = lfh + cdh + eocd
            elif mode == 6:
                # Zip64 header mutations
                arr = bytearray(seeds[2])
                for _ in range(frng.randint(1, 5)):
                    pos = frng.randrange(len(arr))
                    arr[pos] ^= frng.randint(1, 255)
                blob = bytes(arr)
            else:
                # Declared huge uncomp_size (zip-bomb header) with tiny compressed data
                payload = b"\x03\x00"  # empty fixed deflate block
                name = b"bomb"
                fake_uncomp = frng.choice([0x7FFF_FFFF, 0xFFFF_FFFE, 1000000])
                lfh = struct.pack("<IHHHHHIIIHH", 0x04034B50, 20, 0, 8, 0, 0, 0, len(payload), fake_uncomp, len(name), 0) + name + payload
                cdh = struct.pack("<IHHHHHHIIIHHHHHII", 0x02014B50, 0x031E, 20, 0, 8, 0, 0, 0, len(payload), fake_uncomp, len(name), 0, 0, 0, 0, 0, 0) + name
                eocd = struct.pack("<IHHHHIIH", 0x06054B50, 0, 0, 1, 1, len(cdh), len(lfh), 0)
                blob = lfh + cdh + eocd

            p = subprocess.run([dz, "unzip", "-t", "-q", "-"], input=blob, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, env=ENV_C, timeout=10)
            if p.returncode < 0:
                fuzz_file.write_bytes(blob)
                raise AssertionError(f"[{label}] FUZZ CRASH on case {k} (mode={mode}): signal {-p.returncode}")
            if mode in (0, 7) and p.returncode == 0:
                raise AssertionError(f"[{label}] FUZZ FALSE ACCEPT on case {k} (mode={mode})")
            counts["fuzz"] += 1

        # ------------------------------------------------------------------
        # 10. Round-1 Hardening Regressions (P0/P1/P2/P3 vs Info-ZIP)
        # ------------------------------------------------------------------
        import resource
        import signal

        reg = d / "reg"
        reg.mkdir()
        (reg / "a").write_bytes(b"new")
        (reg / "b").write_bytes(b"2")

        def make_z(path: pathlib.Path, items: dict[str, bytes]) -> None:
            with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
                for k, v in items.items():
                    zf.writestr(k, v)

        def fsize_limit_fn():
            signal.signal(signal.SIGXFSZ, signal.SIG_IGN)
            resource.setrlimit(resource.RLIMIT_FSIZE, (512, 512))
            resource.setrlimit(resource.RLIMIT_CORE, (0, 0))

        # P0 #1: `zip -d` without member patterns exits 12 and preserves archive untouched
        z_del0 = reg / "del0.zip"
        make_z(z_del0, {"a": b"original", "b": b"other"})
        r_del0 = run([dz, "-qd", str(z_del0)], cwd=reg)
        check(r_del0.returncode == 12, f"P0#1: expected exit 12 on empty zip -d, got {r_del0.returncode}")
        check(zipfile.ZipFile(z_del0).namelist() == ["a", "b"], "P0#1: zip -d without patterns modified archive!")

        # P0 #2: updating a corrupt / non-ZIP existing file MUST fail non-zero and preserve bytes untouched
        z_bad = reg / "bad.zip"
        z_bad.write_bytes(b"original-not-zip-bytes")
        r_bad = run([dz, "-q", str(z_bad), "a"], cwd=reg)
        check(r_bad.returncode == 12, f"P0#2: expected exit 12 on corrupt existing archive, got {r_bad.returncode}")
        check(z_bad.read_bytes() == b"original-not-zip-bytes", "P0#2: corrupt existing archive was overwritten!")

        # P1 #3: pre-existing `.dztmp` file AND directory collision (zero destructive fallback, no SIGBUS)
        z_tmpf = reg / "tmpf.zip"
        make_z(z_tmpf, {"a": b"old", "b": b"other"})
        (reg / "tmpf.zip.dztmp").write_bytes(b"user-owned-file")
        r_tmpf = run([dz, "-q", str(z_tmpf), "a"], cwd=reg)
        check(r_tmpf.returncode == 0, "P1#3: update failed with pre-existing .dztmp file")
        check((reg / "tmpf.zip.dztmp").read_bytes() == b"user-owned-file", "P1#3: pre-existing .dztmp file clobbered!")
        z_tmpd = reg / "tmpd.zip"
        make_z(z_tmpd, {"a": b"old", "b": b"other"})
        (reg / "tmpd.zip.dztmp").mkdir()
        r_tmpd = run([dz, "-q", str(z_tmpd), "a"], cwd=reg)
        check(r_tmpd.returncode == 0 and zipfile.ZipFile(z_tmpd).read("a") == b"new", "P1#3: .dztmp dir collision broke update")

        # P1 #4: do NOT commit partial archive updates on missing input or corrupted retained LFH
        z_miss = reg / "miss.zip"
        make_z(z_miss, {"a": b"original", "b": b"other"})
        r_miss = run([dz, "-q", str(z_miss), "a", "does_not_exist"], cwd=reg)
        check(r_miss.returncode != 0 and zipfile.ZipFile(z_miss).read("a") == b"original", "P1#4: partial update committed on missing input")
        z_badlfh = reg / "badlfh.zip"
        make_z(z_badlfh, {"a": b"original", "b": b"other"})
        raw_lfh = bytearray(z_badlfh.read_bytes())
        raw_lfh[0] = 0
        z_badlfh.write_bytes(bytes(raw_lfh))
        r_badlfh = run([dz, "-q", str(z_badlfh), "b"], cwd=reg)
        check(r_badlfh.returncode != 0 and z_badlfh.read_bytes() == bytes(raw_lfh), "P1#4: corrupted old LFH committed truncated archive")

        # P1 #5: atomic staged extraction preserves existing destination file on short write (RLIMIT_FSIZE)
        z_bigw = reg / "bigw.zip"
        make_z(z_bigw, {"dest": b"X" * 5000})
        (reg / "dest").write_bytes(b"KEEP")
        p_fsize = subprocess.run([dz, "unzip", "-qo", str(z_bigw)], cwd=reg, capture_output=True, env=ENV_C, preexec_fn=fsize_limit_fn)
        check(p_fsize.returncode != 0, "P1#5: RLIMIT_FSIZE extract unexpectedly succeeded")
        check((reg / "dest").read_bytes() == b"KEEP", "P1#5: short write corrupted existing destination file!")

        # P1 #6: recursive `-r` excludes both target archive and staging temp file (2 consecutive runs)
        tree_d = reg / "self_tree"
        tree_d.mkdir()
        (tree_d / "file.txt").write_bytes(b"me")
        for step in range(2):
            r_self = run([dz, "-qr", "out.zip", "."], cwd=tree_d)
            check(r_self.returncode == 0, f"P1#6: self -r run {step} failed")
            check(zipfile.ZipFile(tree_d / "out.zip").namelist() == ["file.txt"], f"P1#6: self-archived on run {step}: {zipfile.ZipFile(tree_d / 'out.zip').namelist()}")

        # P1 #7: `-j` colliding basenames rejects with exit 16 and creates no archive (matches Info-ZIP)
        (reg / "jdir1").mkdir()
        (reg / "jdir2").mkdir()
        (reg / "jdir1" / "same").write_bytes(b"1")
        (reg / "jdir2" / "same").write_bytes(b"2")
        z_junk = reg / "junk_col.zip"
        r_jdz = run([dz, "-qj", str(z_junk), "jdir1/same", "jdir2/same"], cwd=reg)
        r_jiz = run(["zip", "-qj", str(reg / "iz_junk_col.zip"), "jdir1/same", "jdir2/same"], cwd=reg)
        check(r_jdz.returncode == 16 and r_jiz.returncode == 16, f"P1#7: expected exit 16, got dz={r_jdz.returncode} iz={r_jiz.returncode}")
        check(not z_junk.exists(), "P1#7: -j collision left partial archive behind")

        # P1 #8: linear-time wildcard globbing on `"a"*20 + "b"` vs `"*aaaab"`
        aname = "a" * 20 + "b"
        (reg / aname).write_bytes(b"globdata")
        z_glob = reg / "glob.zip"
        check(run(["zip", "-q", str(z_glob), aname, "b"], cwd=reg).returncode == 0, "P1#8: setup zip failed")
        for pat in ("*aaaab", "*b", "*a?b", "*a[a]b", "*aaaaa?"):
            r_gdz = run([dz, "unzip", "-p", str(z_glob), pat])
            r_giz = run(["unzip", "-p", str(z_glob), pat])
            check(r_gdz.returncode == r_giz.returncode == 0 and r_gdz.stdout == r_giz.stdout, f"P1#8: glob mismatch on {pat}")
        z_gexc = reg / "gexc.zip"
        check(run([dz, "-q", str(z_gexc), aname, "b", "-x", "*aaaab"], cwd=reg).returncode == 0, "P1#8: -x *aaaab failed")
        check(zipfile.ZipFile(z_gexc).namelist() == ["b"], "P1#8: -x *aaaab did not exclude target")

        # P2 #9: classic ZIP with exactly 65,535 entries (no ZIP64 locator) + update to 65,536 (upgrades to ZIP64)
        z_65535 = reg / "classic65535.zip"
        with zipfile.ZipFile(z_65535, "w", compression=zipfile.ZIP_STORED, allowZip64=False) as zf:
            for k in range(65535):
                zf.writestr(f"e{k:05d}", b"")
        check(b"PK\x06\x06" not in z_65535.read_bytes()[-128:], "P2#9: expected classic non-ZIP64 65535 archive")
        check(run([dz, "unzip", "-t", "-q", str(z_65535)], timeout=60).returncode == 0, "P2#9: dewzip failed on classic 65,535-entry ZIP")
        check(run([dz, "-q", str(z_65535), "a"], cwd=reg, timeout=60).returncode == 0, "P2#9: dewzip failed updating 65,535 -> 65,536")
        check(len(zipfile.ZipFile(z_65535).namelist()) == 65536, "P2#9: expected 65,536 entries after update")

        # P2 #10: implicit `zip -qu` / `zip -qf` (0 input args), `-f` on absent archive, and 0-input create
        (reg / "imp").write_bytes(b"v1")
        os.utime(reg / "imp", (1700000000, 1700000000))
        z_imp_u = reg / "imp_u.zip"
        z_imp_f = reg / "imp_f.zip"
        check(run([dz, "-q", str(z_imp_u), "imp"], cwd=reg).returncode == 0, "P2#10: setup imp_u")
        check(run([dz, "-q", str(z_imp_f), "imp"], cwd=reg).returncode == 0, "P2#10: setup imp_f")
        (reg / "imp").write_bytes(b"v2-newer")
        os.utime(reg / "imp", (1900000000, 1900000000))
        check(run([dz, "-qu", str(z_imp_u)], cwd=reg).returncode == 0 and zipfile.ZipFile(z_imp_u).read("imp") == b"v2-newer", "P2#10: implicit -qu failed")
        check(run([dz, "-qf", str(z_imp_f)], cwd=reg).returncode == 0 and zipfile.ZipFile(z_imp_f).read("imp") == b"v2-newer", "P2#10: implicit -qf failed")
        check(run([dz, "-qf", str(reg / "absent_f.zip"), "imp"], cwd=reg).returncode == 12 and not (reg / "absent_f.zip").exists(), "P2#10: -f created absent archive")
        check(run([dz, "-q", str(reg / "empty_noin.zip")], cwd=reg).returncode == 12 and not (reg / "empty_noin.zip").exists(), "P2#10: 0-input zip created empty archive")

        # P2 #11: `unzip -u` / `-f` without `-o` MUST prompt & preserve disk file on stdin EOF
        u_dir = reg / "uf_eof"
        u_dir.mkdir()
        (u_dir / "f").write_bytes(b"archive-newer")
        os.utime(u_dir / "f", (1700000001, 1700000001))
        z_uf = u_dir / "uf.zip"
        check(run(["zip", "-q", str(z_uf), "f"], cwd=u_dir).returncode == 0, "P2#11: setup zip")
        for uf_flag in ("-u", "-f"):
            (u_dir / "f").write_bytes(b"disk-keep")
            os.utime(u_dir / "f", (1700000000, 1700000000))
            r_uf = run([dz, "unzip", uf_flag, str(z_uf)], cwd=u_dir, input_bytes=b"")
            check(r_uf.returncode == 1 and (u_dir / "f").read_bytes() == b"disk-keep", f"P2#11: unzip {uf_flag} clobbered file on EOF")

        # P2 #12: archive comments (`-z`), display in `-l`/`-v`, and preserving archive + per-member comments across updates
        z_cmt2 = reg / "cmt2.zip"
        with zipfile.ZipFile(z_cmt2, "w") as zf:
            zi_c = zipfile.ZipInfo("kept.txt")
            zi_c.comment = b"member-note-123"
            zf.writestr(zi_c, b"kept")
            zf.comment = b"archive-note-xyz"
        for opt in ("-l", "-v"):
            r_cl = run([dz, "unzip", opt, str(z_cmt2)])
            check(r_cl.returncode == 0 and b"archive-note-xyz" in r_cl.stdout, f"P2#12: archive comment missing in {opt}")
        check(run([dz, "-q", str(z_cmt2), "a"], cwd=reg).returncode == 0, "P2#12: update archive with comments failed")
        with zipfile.ZipFile(z_cmt2) as zf:
            check(zf.comment == b"archive-note-xyz", "P2#12: archive comment lost on update")
            check(zf.getinfo("kept.txt").comment == b"member-note-123", "P2#12: member comment lost on update")
        z_crz = reg / "created_z.zip"
        check(run([dz, "-qz", str(z_crz), "a"], cwd=reg, input_bytes=b"hello\nline2\n.\n").returncode == 0, "P2#12: zip -z create failed")
        check(zipfile.ZipFile(z_crz).comment == b"hello\r\nline2", f"P2#12: zip -z comment mismatch: {zipfile.ZipFile(z_crz).comment!r}")

        # P2 #13: directory 0700 mode + bottom-up mtime, updated archive 0600 mode, and year-2040 timestamp
        priv_d = reg / "private"
        priv_d.mkdir(mode=0o700)
        (priv_d / "one").write_bytes(b"hi")
        os.utime(priv_d, (1700000001, 1700000001))
        z_priv = reg / "priv.zip"
        check(run(["zip", "-qry", str(z_priv), "private"], cwd=reg).returncode == 0, "P2#13: setup priv.zip")
        out_priv = reg / "out_priv"
        check(run([dz, "unzip", "-qo", str(z_priv), "-d", str(out_priv)]).returncode == 0, "P2#13: extract priv.zip")
        pst = (out_priv / "private").stat()
        check(stat.S_IMODE(pst.st_mode) == 0o700 and int(pst.st_mtime) == 1700000001, f"P2#13: dir mode/mtime mismatch: {oct(pst.st_mode)} {pst.st_mtime}")
        z_m600 = reg / "m600.zip"
        make_z(z_m600, {"a": b"old"})
        z_m600.chmod(0o600)
        check(run([dz, "-q", str(z_m600), "b"], cwd=reg).returncode == 0, "P2#13: update 0600 archive failed")
        check(stat.S_IMODE(z_m600.stat().st_mode) == 0o600, f"P2#13: archive mode not preserved: {oct(z_m600.stat().st_mode)}")
        (reg / "fut").write_bytes(b"y2040")
        os.utime(reg / "fut", (2208988800, 2208988800))
        z_fut = reg / "fut.zip"
        check(run([dz, "-q", str(z_fut), "fut"], cwd=reg).returncode == 0, "P2#13: create y2040 zip")
        out_fut = reg / "out_fut"
        check(run([dz, "unzip", "-qo", str(z_fut), "-d", str(out_fut)]).returncode == 0, "P2#13: extract y2040 zip")
        check(int((out_fut / "fut").stat().st_mtime) == 2208988800, f"P2#13: year-2040 mtime wrapped: {(out_fut / 'fut').stat().st_mtime}")

        # P2 #14: stored directory extract_version == 20, and stripped Data Descriptor rejection
        z_dver = reg / "dver.zip"
        check(run([dz, "-qr", str(z_dver), "private"], cwd=reg).returncode == 0, "P2#14: create dir zip")
        check(zipfile.ZipFile(z_dver).getinfo("private/").extract_version == 20, "P2#14: stored dir version_needed != 20")
        st_bytes = run([dz, "-q", "-", "a"], cwd=reg).stdout
        dd_idx = st_bytes.index(b"PK\x07\x08")
        stripped = bytearray(st_bytes[:dd_idx] + st_bytes[dd_idx + 16:])
        struct.pack_into("<I", stripped, len(stripped) - 6, dd_idx)
        check(run([dz, "unzip", "-t", "-"], input_bytes=bytes(stripped)).returncode != 0, "P2#14: stripped Data Descriptor was falsely accepted!")

        # P3 #16: Info-ZIP exit code 11 on unzip no-match (-l/-t/-p/extract) and exit 12 on zip -d no-match
        for opt in ("-l", "-t", "-p"):
            check(run([dz, "unzip", opt, str(z_priv), "nomatch"]).returncode == 11, f"P3#16: unzip {opt} nomatch != 11")
        check(run([dz, "unzip", "-qo", str(z_priv), "-d", str(reg / "nomatch_out"), "nomatch"]).returncode == 11, "P3#16: unzip extract nomatch != 11")
        check(run([dz, "-qd", str(z_del0), "nomatch"]).returncode == 12, "P3#16: zip -d nomatch != 12")

        # ------------------------------------------------------------------
        # 11. Round-2 Hardening Regressions (all 9 items vs Info-ZIP)
        # ------------------------------------------------------------------
        reg2 = d / "reg2"
        reg2.mkdir()
        (reg2 / "newfile").write_bytes(b"added-data")

        # R2-P0 #1: Underreported Central Directory entry count (EOCD says 1, CD has 2 entries)
        z_under = reg2 / "under.zip"
        make_z(z_under, {"first": b"one", "second": b"two"})
        ub = bytearray(z_under.read_bytes())
        ueocd = ub.rfind(b"PK\x05\x06")
        struct.pack_into("<HH", ub, ueocd + 8, 1, 1)  # underreport entries_disk & entries_total as 1
        z_under.write_bytes(bytes(ub))
        check(run([dz, "unzip", "-tq", str(z_under)]).returncode != 0, "R2-P0#1: underreported CD entry count accepted by unzip -t!")
        r_upd_u = run([dz, "-q", str(z_under), "newfile"], cwd=reg2)
        check(r_upd_u.returncode != 0 and z_under.read_bytes() == bytes(ub), "R2-P0#1: underreported CD archive overwritten on update!")

        # R2-P0 #2: Preserve duplicate-name retained entries during archive update
        z_dup = reg2 / "dup.zip"
        with zipfile.ZipFile(z_dup, "w", compression=zipfile.ZIP_STORED) as zf:
            zf.writestr("dup", b"first-copy")
            zf.writestr("dup", b"second-copy")
            zf.writestr("other", b"keep-other")
        check(run([dz, "-q", str(z_dup), "newfile"], cwd=reg2).returncode == 0, "R2-P0#2: update of archive with duplicate names failed")
        with zipfile.ZipFile(z_dup) as zf:
            infos = zf.infolist()
            dup_payloads = [zf.read(zi) for zi in infos if zi.filename == "dup"]
            check(dup_payloads == [b"first-copy", b"second-copy"], f"R2-P0#2: duplicate retained entries lost/corrupted: {dup_payloads!r}")
            check(zf.read("newfile") == b"added-data" and zf.read("other") == b"keep-other", "R2-P0#2: sibling entries mismatch")

        # R2-P1 #3: Unreadable subdirectory during `-r` traversal must fail and NOT commit incomplete archive
        if os.geteuid() != 0:
            rtree = reg2 / "rtree"
            (rtree / "locked").mkdir(parents=True)
            (rtree / "good.txt").write_bytes(b"ok")
            (rtree / "locked" / "secret.txt").write_bytes(b"hidden")
            (rtree / "locked").chmod(0o000)
            try:
                z_rnew = reg2 / "rnew.zip"
                r_rnew = run([dz, "-qr", str(z_rnew), "rtree"], cwd=reg2)
                check(r_rnew.returncode != 0 and not z_rnew.exists(), "R2-P1#3: unreadable -r subdir committed incomplete new archive!")
                z_rext = reg2 / "rext.zip"
                make_z(z_rext, {"orig": b"keep"})
                orig_bytes = z_rext.read_bytes()
                r_rext = run([dz, "-qr", str(z_rext), "rtree"], cwd=reg2)
                check(r_rext.returncode != 0 and z_rext.read_bytes() == orig_bytes, "R2-P1#3: unreadable -r subdir clobbered existing archive!")
            finally:
                (rtree / "locked").chmod(0o755)

        # R2-P2 #4: Valid 255-byte NAME_MAX target filename on BOTH archive create and extraction
        long_dir = reg2 / "long255"
        long_dir.mkdir()
        name255 = "f" * 255
        arch255 = ("a" * 251) + ".zip"
        (long_dir / name255).write_bytes(b"name-max-255-payload")
        check(run([dz, "-q", arch255, name255], cwd=long_dir).returncode == 0, "R2-P2#4: 255-byte archive/member create failed (ENAMETOOLONG?)")
        check(run(["unzip", "-tq", str(long_dir / arch255)]).returncode == 0, "R2-P2#4: Info-ZIP rejected 255-byte archive")
        out255 = reg2 / "out255"
        check(run([dz, "unzip", "-qo", str(long_dir / arch255), "-d", str(out255)]).returncode == 0, "R2-P2#4: 255-byte filename extract failed")
        check((out255 / name255).read_bytes() == b"name-max-255-payload", "R2-P2#4: 255-byte extracted payload mismatch")

        # R2-P2 #5: Preserve per-member comment when replacing entry AND display in both `-l` and `-v`
        z_mc = reg2 / "mc.zip"
        with zipfile.ZipFile(z_mc, "w") as zf:
            zi_m = zipfile.ZipInfo("rep.txt")
            zi_m.comment = b"member-note-r2"
            zf.writestr(zi_m, b"old-body")
            zf.comment = b"arch-note-r2"
        for opt in ("-l", "-v"):
            r_dz_mc = run([dz, "unzip", opt, str(z_mc)])
            r_iz_mc = run(["unzip", opt, str(z_mc)])
            check(b"member-note-r2" in r_dz_mc.stdout and b"member-note-r2" in r_iz_mc.stdout, f"R2-P2#5: member comment missing in unzip {opt}")
        (reg2 / "rep.txt").write_bytes(b"replaced-body")
        check(run([dz, "-q", str(z_mc), "rep.txt"], cwd=reg2).returncode == 0, "R2-P2#5: replace entry with member comment failed")
        with zipfile.ZipFile(z_mc) as zf:
            check(zf.read("rep.txt") == b"replaced-body", "R2-P2#5: replaced body mismatch")
            check(zf.getinfo("rep.txt").comment == b"member-note-r2", f"R2-P2#5: member comment lost on replace: {zf.getinfo('rep.txt').comment!r}")
            check(zf.comment == b"arch-note-r2", "R2-P2#5: archive comment lost on replace")

        # R2-P2 #6: Byte-at-a-time prompt reads (`y\nn\n`) and explicit `N\n` exit 0 vs EOF exit 1
        z_pr = reg2 / "prompt.zip"
        make_z(z_pr, {"f1": b"new1", "f2": b"new2"})
        for tag, inp, exp_rc, exp1, exp2 in (
            ("y_n", b"y\nn\n", 0, b"new1", b"old2"),
            ("capN", b"N\n", 0, b"old1", b"old2"),
            ("eof", b"", 1, b"old1", b"old2"),
        ):
            for tool_name, cmd in (("dz", [dz, "unzip", str(z_pr)]), ("iz", ["unzip", str(z_pr)])):
                pdir = reg2 / f"pr_{tag}_{tool_name}"
                pdir.mkdir()
                (pdir / "f1").write_bytes(b"old1")
                (pdir / "f2").write_bytes(b"old2")
                rp = run(cmd, cwd=pdir, input_bytes=inp)
                check(rp.returncode == exp_rc, f"R2-P2#6 [{tag}/{tool_name}]: expected rc={exp_rc}, got {rp.returncode}")
                check((pdir / "f1").read_bytes() == exp1 and (pdir / "f2").read_bytes() == exp2, f"R2-P2#6 [{tag}/{tool_name}]: file contents mismatch")

        # R2-P2 #7: Implicit `zip -qu` / `-qf` with zero changed files returns 12 and leaves archive untouched
        (reg2 / "unch").write_bytes(b"same-body")
        os.utime(reg2 / "unch", (1700000000, 1700000000))
        z_unch = reg2 / "unch.zip"
        check(run([dz, "-q", str(z_unch), "unch"], cwd=reg2).returncode == 0, "R2-P2#7: setup unch.zip")
        st_before = z_unch.stat()
        bytes_before = z_unch.read_bytes()
        for flag in ("-qu", "-qf"):
            r_dz_u = run([dz, flag, str(z_unch)], cwd=reg2)
            r_iz_u = run(["zip", flag, str(z_unch)], cwd=reg2)
            check(r_dz_u.returncode == r_iz_u.returncode == 12, f"R2-P2#7 [{flag}]: expected rc=12, got dz={r_dz_u.returncode} iz={r_iz_u.returncode}")
            check(z_unch.stat().st_ino == st_before.st_ino and z_unch.read_bytes() == bytes_before, f"R2-P2#7 [{flag}]: archive rewritten when unchanged!")

        # R2-P3 #8: `-j` repeated identical input path deduplicates (exit 0) while distinct paths reject (exit 16)
        (reg2 / "jd1").mkdir()
        (reg2 / "jd2").mkdir()
        (reg2 / "jd1" / "x").write_bytes(b"one")
        (reg2 / "jd2" / "x").write_bytes(b"two")
        z_jsame = reg2 / "jsame.zip"
        r_js_dz = run([dz, "-qj", str(z_jsame), "jd1/x", "jd1/x"], cwd=reg2)
        r_js_iz = run(["zip", "-qj", str(reg2 / "iz_jsame.zip"), "jd1/x", "jd1/x"], cwd=reg2)
        check(r_js_dz.returncode == r_js_iz.returncode == 0 and zipfile.ZipFile(z_jsame).namelist() == ["x"], "R2-P3#8: -j identical path failed")
        r_jd_dz = run([dz, "-qj", str(reg2 / "jdiff.zip"), "jd1/x", "./jd1/x"], cwd=reg2)
        r_jd_iz = run(["zip", "-qj", str(reg2 / "iz_jdiff.zip"), "jd1/x", "./jd1/x"], cwd=reg2)
        check(r_jd_dz.returncode == r_jd_iz.returncode == 16 and not (reg2 / "jdiff.zip").exists(), "R2-P3#8: -j distinct path strings must fail 16")

        # R2-P3 #9: SIGXFSZ ignored by dewzip itself -> RLIMIT_FSIZE with SIG_DFL returns nonzero (not killed) and leaves ZERO .dz* temp files!
        def fsize_sigdfl_fn():
            signal.signal(signal.SIGXFSZ, signal.SIG_DFL)
            resource.setrlimit(resource.RLIMIT_FSIZE, (512, 512))
            resource.setrlimit(resource.RLIMIT_CORE, (0, 0))

        sig_d = reg2 / "sigxfsz"
        sig_d.mkdir()
        (sig_d / "bigin").write_bytes(b"B" * 8192)
        (sig_d / "keep").write_bytes(b"KEEP_ME")
        z_sig_ex = sig_d / "sig_ex.zip"
        make_z(z_sig_ex, {"keep": b"Z" * 8192})
        p_sx1 = subprocess.run([dz, "unzip", "-qo", str(z_sig_ex)], cwd=sig_d, capture_output=True, env=ENV_C, preexec_fn=fsize_sigdfl_fn)
        check(p_sx1.returncode > 0, f"R2-P3#9 extract: expected clean nonzero exit (not signal), got {p_sx1.returncode}")
        check((sig_d / "keep").read_bytes() == b"KEEP_ME", "R2-P3#9 extract: existing file corrupted!")
        check(not any(p.name.startswith(".dz") for p in sig_d.iterdir()), f"R2-P3#9 extract: leftover staging temp files: {[p.name for p in sig_d.iterdir()]}")
        p_sx2 = subprocess.run([dz, "-q0", str(sig_d / "bigout.zip"), "bigin"], cwd=sig_d, capture_output=True, env=ENV_C, preexec_fn=fsize_sigdfl_fn)
        check(p_sx2.returncode > 0, f"R2-P3#9 create: expected clean nonzero exit (not signal), got {p_sx2.returncode}")
        check(not (sig_d / "bigout.zip").exists(), "R2-P3#9 create: partial output committed!")
        check(not any(p.name.startswith(".dz") for p in sig_d.iterdir()), f"R2-P3#9 create: leftover staging temp files: {[p.name for p in sig_d.iterdir()]}")

        # ------------------------------------------------------------------
        # 12. Round-3 Hardening Regressions (all 3 items vs Info-ZIP)
        # ------------------------------------------------------------------
        reg3 = d / "reg3"
        reg3.mkdir()
        (reg3 / "extra").write_bytes(b"extra-data")

        # R3-P0: EOCD underreports BOTH total_entries AND cd_size (leaving CDH #2 between cd_end and eocd_off)
        z_under2 = reg3 / "under_both.zip"
        make_z(z_under2, {"one": b"111", "two": b"222"})
        ub2 = bytearray(z_under2.read_bytes())
        ue2 = ub2.rfind(b"PK\x05\x06")
        cd_off2 = struct.unpack_from("<I", ub2, ue2 + 16)[0]
        # Length of first CDH = 46 + name_len + extra_len + comment_len
        n1, e1, c1 = struct.unpack_from("<HHH", ub2, cd_off2 + 28)
        cd1_len = 46 + n1 + e1 + c1
        struct.pack_into("<HHI", ub2, ue2 + 8, 1, 1, cd1_len)  # underreport entries AND cd_size!
        z_under2.write_bytes(bytes(ub2))
        z_under2_iz = reg3 / "under_both_iz.zip"
        z_under2_iz.write_bytes(bytes(ub2))
        r_u2_dz = run([dz, "-q", str(z_under2), "extra"], cwd=reg3)
        r_u2_iz = run(["zip", "-q", str(z_under2_iz), "extra"], cwd=reg3)
        check(r_u2_dz.returncode != 0 and r_u2_iz.returncode != 0, f"R3-P0: expected both reject underreported total_entries+cd_size, dz={r_u2_dz.returncode} iz={r_u2_iz.returncode}")
        check(z_under2.read_bytes() == bytes(ub2), "R3-P0: underreported archive overwritten on update!")
        check(run([dz, "unzip", "-tq", str(z_under2)]).returncode != 0, "R3-P0: underreported archive accepted by unzip -t!")

        # R3-P3: Valid trailing APPNOTE §4.3.13 digital signature record (0x05054b50) — both inside cd_size and between cd_end and EOCD
        z_dsig_base = reg3 / "dsig_base.zip"
        make_z(z_dsig_base, {"signed.txt": b"signed-payload"})
        sb = bytearray(z_dsig_base.read_bytes())
        se = sb.rfind(b"PK\x05\x06")
        dsig_payload = b"SIGDATA123"
        dsig_rec = struct.pack("<IH", 0x05054B50, len(dsig_payload)) + dsig_payload
        # Variant A: digital signature counted in cd_size (inside [cd_start..cd_end])
        sb_in = bytearray(sb[:se] + dsig_rec + sb[se:])
        se_in = se + len(dsig_rec)
        old_cdsz = struct.unpack_from("<I", sb_in, se_in + 12)[0]
        struct.pack_into("<I", sb_in, se_in + 12, old_cdsz + len(dsig_rec))
        z_dsig_in = reg3 / "dsig_in.zip"
        z_dsig_in.write_bytes(bytes(sb_in))
        r_di_dz = run([dz, "unzip", "-p", str(z_dsig_in), "signed.txt"])
        r_di_iz = run(["unzip", "-p", str(z_dsig_in), "signed.txt"])
        check(r_di_dz.returncode == 0 and r_di_dz.stdout == r_di_iz.stdout == b"signed-payload", "R3-P3: digital signature inside cd_size failed")
        # Variant B: digital signature placed between cd_end and EOCD (not counted in cd_size)
        sb_out = bytearray(sb[:se] + dsig_rec + sb[se:])
        z_dsig_out = reg3 / "dsig_out.zip"
        z_dsig_out.write_bytes(bytes(sb_out))
        r_do_dz = run([dz, "unzip", "-p", str(z_dsig_out), "signed.txt"])
        check(r_do_dz.returncode == 0 and r_do_dz.stdout == b"signed-payload", "R3-P3: digital signature between cd_end and EOCD failed")

        # R4-P3: Digital signature payload whose last 20 bytes start with false-positive PK\x06\x07 (ZIP64 locator magic)
        decoy_sig = struct.pack("<IH", 0x05054B50, 20) + b"PK\x06\x07" + b"A" * 16
        sb_decoy_in = bytearray(sb[:se] + decoy_sig + sb[se:])
        se_decoy = se + len(decoy_sig)
        struct.pack_into("<I", sb_decoy_in, se_decoy + 12, struct.unpack_from("<I", sb, se + 12)[0] + len(decoy_sig))
        z_decoy_in = reg3 / "dsig_decoy_in.zip"
        z_decoy_in.write_bytes(bytes(sb_decoy_in))
        r_dec_dz = run([dz, "unzip", "-p", str(z_decoy_in), "signed.txt"])
        r_dec_iz = run(["unzip", "-p", str(z_decoy_in), "signed.txt"])
        check(r_dec_dz.returncode == 0 and r_dec_dz.stdout == r_dec_iz.stdout == b"signed-payload", "R4-P3: false-positive PK\\x06\\x07 inside digital signature failed (in cd_size)")
        z_decoy_out = reg3 / "dsig_decoy_out.zip"
        z_decoy_out.write_bytes(bytes(sb[:se] + decoy_sig + sb[se:]))
        r_deco_dz = run([dz, "unzip", "-p", str(z_decoy_out), "signed.txt"])
        check(r_deco_dz.returncode == 0 and r_deco_dz.stdout == b"signed-payload", "R4-P3: false-positive PK\\x06\\x07 inside digital signature failed (between cd_end and EOCD)")

        # R5-P3: Exactly 65,535-entry classic ZIP (ent_tot16 == 0xFFFF) whose last member comment ends with PK\x06\x07 + 16B
        z_65535_decoy = reg3 / "classic65535_decoy.zip"
        with zipfile.ZipFile(z_65535_decoy, "w", compression=zipfile.ZIP_STORED, allowZip64=False) as zf:
            for k in range(65534):
                zf.writestr(f"e{k:05d}", b"")
            zi_last = zipfile.ZipInfo("e65534")
            zi_last.comment = b"PK\x06\x07" + b"A" * 16
            zf.writestr(zi_last, b"last-65535")
        r_65d_dz = run([dz, "unzip", "-p", str(z_65535_decoy), "e65534"], timeout=60)
        r_65d_iz = run(["unzip", "-p", str(z_65535_decoy), "e65534"], timeout=60)
        check(r_65d_dz.returncode == r_65d_iz.returncode == 0 and r_65d_dz.stdout == r_65d_iz.stdout == b"last-65535", "R5-P3: 65,535-entry classic ZIP with PK\\x06\\x07 in last comment failed")
        # Also test 65,535-entry classic ZIP with trailing digital signature whose last 20 bytes start with PK\x06\x07
        b65 = bytearray(z_65535_decoy.read_bytes())
        e65 = b65.rfind(b"PK\x05\x06")
        b65_sig = bytearray(b65[:e65] + decoy_sig + b65[e65:])
        e65_s = e65 + len(decoy_sig)
        struct.pack_into("<I", b65_sig, e65_s + 12, struct.unpack_from("<I", b65, e65 + 12)[0] + len(decoy_sig))
        z_65535_dsig = reg3 / "classic65535_dsig.zip"
        z_65535_dsig.write_bytes(bytes(b65_sig))
        r_65s_dz = run([dz, "unzip", "-p", str(z_65535_dsig), "e65534"], timeout=60)
        r_65s_iz = run(["unzip", "-p", str(z_65535_dsig), "e65534"], timeout=60)
        check(r_65s_dz.returncode == 0 and r_65s_dz.stdout == r_65s_iz.stdout == b"last-65535", "R5-P3: 65,535-entry classic ZIP with PK\\x06\\x07 digital signature failed")

        # R3-P2: Preserve existing member comment when replacing `-` via stdin (matching Info-ZIP)
        for tool_name, cmd, zname in (
            ("dz", [dz, "-q"], reg3 / "stdin_cmt_dz.zip"),
            ("iz", ["zip", "-q"], reg3 / "stdin_cmt_iz.zip"),
        ):
            with zipfile.ZipFile(zname, "w") as zf:
                zi_s = zipfile.ZipInfo("-")
                zi_s.comment = b"stdin-member-note"
                zf.writestr(zi_s, b"old-stdin")
                zf.comment = b"stdin-arch-note"
            r_sc = run([*cmd, str(zname), "-"], cwd=reg3, input_bytes=b"new-stdin-body")
            check(r_sc.returncode == 0, f"R3-P2 [{tool_name}]: replace '-' via stdin failed")
            with zipfile.ZipFile(zname) as zf:
                check(zf.read("-") == b"new-stdin-body", f"R3-P2 [{tool_name}]: '-' body mismatch")
                check(zf.getinfo("-").comment == b"stdin-member-note", f"R3-P2 [{tool_name}]: '-' member comment lost: {zf.getinfo('-').comment!r}")
                check(zf.comment == b"stdin-arch-note", f"R3-P2 [{tool_name}]: archive comment lost")

    return counts


def main() -> int:
    for bin_path, label in ((DEWZIP_STRICT, "strict"), (DEWZIP_ORD, "ordinary")):
        if not bin_path.exists():
            print(f"ERROR: missing binary {bin_path}", file=sys.stderr)
            return 1
        stats = test_binary_suite(bin_path, label)
        print(f"test_dewzip [{label}]: ALL PASSED (checks={stats['checks']}, fuzz_archives={stats['fuzz']})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
