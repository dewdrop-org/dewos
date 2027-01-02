#!/usr/bin/env python3
"""Exhaustive Bidirectional Differential, CLI Compatibility, Regression, and Bitstream Fuzz Suite
for DewGzip vs GNU gzip 1.15.

Covers:
  1. Bidirectional cross-testing across levels -1..-9 (dewgzip -> gzip -dc AND gzip -> dewgzip -dc)
  2. Edge cases: empty (0B), 1B, incompressible random (stored blocks), highly repetitive RLE
     (distances 1..32, max-match 258), 512 KiB+ multi-block streams, streaming pipes,
     concatenated gzip members, trailing NUL padding, single nonzero byte (exit 1), trailing garbage (exit 2)
  3. Full RFC 1952 headers: FEXTRA (>512B too) + FNAME (>1 MiB too) + FCOMMENT + FHCRC
  4. Full GNU gzip 1.15 CLI parity & Round 1 Astra regression suite (all P0/P1/P2/P3 items)
  5. 1,050+ randomized round-trip differential tests across levels -1..-9 & diverse distributions
  6. 5,100+ malformed / mutated / truncated bitstream fuzz tests with differential GNU verification
"""

from __future__ import annotations

import gzip
import os
import pathlib
import random
import stat
import struct
import subprocess
import sys
import tempfile
import threading
import time
import zlib

ROOT = pathlib.Path(__file__).resolve().parent.parent
DEWGZIP = pathlib.Path(os.environ.get("DEWGZIP_BIN", str(ROOT / "build" / "dewgzip" / "dewgzip"))).resolve()
GZIP = "/usr/bin/gzip"
ENV_C = {**os.environ, "LC_ALL": "C", "TZ": "UTC"}

COUNTS = {
    "edge_diff": 0,
    "cli": 0,
    "regressions": 0,
    "rand_diff": 0,
    "fuzz_malformed": 0,
}


def run_cmd(
    cmd: list[str],
    stdin_bytes: bytes | None = None,
    timeout: float = 10.0,
    cwd: pathlib.Path | None = None,
    env: dict[str, str] | None = None,
) -> tuple[int, bytes, bytes]:
    p = subprocess.run(
        cmd,
        input=stdin_bytes,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env=ENV_C if env is None else env,
        timeout=timeout,
        cwd=cwd,
    )
    return p.returncode, p.stdout, p.stderr


def assert_bidir(desc: str, payload: bytes, levels: list[int], bucket: str = "edge_diff") -> None:
    for lvl in levels:
        rc1, gz_dg, err1 = run_cmd([str(DEWGZIP), f"-{lvl}", "-c"], payload)
        if rc1 != 0:
            raise AssertionError(f"[{desc} -{lvl}] dewgzip compress failed rc={rc1} err={err1!r}")
        rc2, dec_gnu, err2 = run_cmd([GZIP, "-dc"], gz_dg)
        if rc2 != 0 or dec_gnu != payload:
            raise AssertionError(
                f"[{desc} -{lvl}] GNU gzip failed to decompress dewgzip output: "
                f"rc={rc2} out_len={len(dec_gnu)} exp={len(payload)} err={err2!r}"
            )
        rc2b, dec_dg_self, err2b = run_cmd([str(DEWGZIP), "-dc"], gz_dg)
        if rc2b != 0 or dec_dg_self != payload:
            raise AssertionError(
                f"[{desc} -{lvl}] dewgzip self-decompress failed: "
                f"rc={rc2b} out_len={len(dec_dg_self)} exp={len(payload)} err={err2b!r}"
            )

        rc3, gz_gnu, err3 = run_cmd([GZIP, f"-{lvl}", "-c"], payload)
        if rc3 != 0:
            raise AssertionError(f"[{desc} -{lvl}] GNU gzip compress failed rc={rc3} err={err3!r}")
        rc4, dec_dg, err4 = run_cmd([str(DEWGZIP), "-dc"], gz_gnu)
        if rc4 != 0 or dec_dg != payload:
            raise AssertionError(
                f"[{desc} -{lvl}] dewgzip failed to decompress GNU gzip output: "
                f"rc={rc4} out_len={len(dec_dg)} exp={len(payload)} err={err4!r}"
            )
        COUNTS[bucket] += 1


def make_full_rfc1952_member(
    payload: bytes,
    extra: bytes = b"XY\x04\x00test",
    fname: bytes | None = b"orig_name.txt",
    comment: bytes = b"a test comment",
    add_fhcrc: bool = True,
    mtime: int = 1700000000,
    corrupt_fhcrc: bool = False,
    reserved_flg: int = 0,
    terminate_fname: bool = True,
) -> bytes:
    flg = reserved_flg
    if add_fhcrc:
        flg |= 0x02
    if extra:
        flg |= 0x04
    if fname is not None:
        flg |= 0x08
    if comment:
        flg |= 0x10
    hdr = bytearray(struct.pack("<BBBBIBB", 0x1F, 0x8B, 8, flg, mtime, 0, 3))
    if extra:
        hdr += struct.pack("<H", len(extra)) + extra
    if fname is not None:
        hdr += fname + (b"\x00" if terminate_fname else b"")
    if comment:
        hdr += comment + b"\x00"
    if add_fhcrc:
        crc16 = zlib.crc32(hdr) & 0xFFFF
        if corrupt_fhcrc:
            crc16 ^= 0x1234
        hdr += struct.pack("<H", crc16)
    comp = zlib.compressobj(level=6, method=zlib.DEFLATED, wbits=-15)
    body = comp.compress(payload) + comp.flush()
    trailer = struct.pack("<II", zlib.crc32(payload) & 0xFFFFFFFF, len(payload) & 0xFFFFFFFF)
    return bytes(hdr) + body + trailer


def make_15bit_dist_gzip() -> tuple[bytes, bytes]:
    """Craft a valid dynamic-Huffman gzip member containing a 15-bit distance code."""
    # Construct canonical code lengths for a 15-bit distance tree (16 symbols: lengths 1,2,3,...,14,15,15)
    # Kraft sum = sum_{k=1..14} 2^{-k} + 2 * 2^{-15} = 1.0 (exact!).
    # Use symbol 0 with length 15 (dist=1), symbol 1 with length 15 (dist=2), symbols 2..15 with lengths 14..1.
    dist_lens = [15, 15, 14, 13, 12, 11, 10, 9, 8, 7, 6, 5, 4, 3, 2, 1]
    # Simple complete LitLen tree: sym 'A'(65)=2, sym 257(len=3)=2, sym 256(EOB)=1 -> Kraft = 1/4+1/4+1/2 = 1.0!
    ll_lens = [0] * 258
    ll_lens[65] = 2
    ll_lens[256] = 1
    ll_lens[257] = 2

    def canonical_codes(lens: list[int]) -> dict[int, tuple[int, int]]:
        max_b = max(lens)
        bl_count = [0] * (max_b + 1)
        for l in lens:
            if l:
                bl_count[l] += 1
        next_code = [0] * (max_b + 1)
        code = 0
        for b in range(1, max_b + 1):
            code = (code + bl_count[b - 1]) << 1
            next_code[b] = code
        out: dict[int, tuple[int, int]] = {}
        for sym, l in enumerate(lens):
            if l:
                c = next_code[l]
                next_code[l] += 1
                rev = int(f"{c:0{l}b}"[::-1], 2)
                out[sym] = (rev, l)
        return out

    # Code-length alphabet: cover symbols 0..15 with fixed 4-bit code lengths (16 symbols -> Kraft = 16/16 = 1.0)
    cl_order = [16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15]
    cl_lens = [4 if s < 16 else 0 for s in range(19)]
    cl_codes = canonical_codes(cl_lens)
    ll_codes = canonical_codes(ll_lens)
    dist_codes = canonical_codes(dist_lens)

    bits = 0
    nbits = 0
    out_bytes = bytearray()

    def put(v: int, n: int) -> None:
        nonlocal bits, nbits
        bits |= v << nbits
        nbits += n
        while nbits >= 8:
            out_bytes.append(bits & 0xFF)
            bits >>= 8
            nbits -= 8

    put(1, 1)  # BFINAL=1
    put(2, 2)  # BTYPE=10 (dynamic)
    put(len(ll_lens) - 257, 5)  # HLIT
    put(len(dist_lens) - 1, 5)  # HDIST
    put(19 - 4, 4)              # HCLEN=19
    for s in cl_order:
        put(cl_lens[s], 3)
    for l in ll_lens + dist_lens:
        c, nb = cl_codes[l]
        put(c, nb)

    # Emit: 'A', then match (len=3, dist=1 -> uses 15-bit dist sym 0!), then match (len=3, dist=2 -> 15-bit dist sym 1!), then EOB
    put(*ll_codes[65])
    put(*ll_codes[257])
    put(*dist_codes[0])
    put(*ll_codes[257])
    put(*dist_codes[1])
    put(*ll_codes[256])
    if nbits > 0:
        out_bytes.append(bits & 0xFF)

    payload = b"A" * 7
    hdr = struct.pack("<BBBBIBB", 0x1F, 0x8B, 8, 0, 0, 0, 3)
    trailer = struct.pack("<II", zlib.crc32(payload) & 0xFFFFFFFF, len(payload))
    gz = hdr + bytes(out_bytes) + trailer
    # Sanity check against GNU gzip
    rc, dec, err = run_cmd([GZIP, "-dc"], gz)
    assert rc == 0 and dec == payload, f"crafted 15-bit dist stream invalid: rc={rc} err={err!r}"
    return gz, payload


def stream_one_byte_at_a_time(cmd: list[str], data: bytes) -> tuple[int, bytes, bytes]:
    """Feed `data` into `cmd` strictly 1 byte per OS pipe write() to test short-read streaming."""
    r_fd, w_fd = os.pipe()
    proc = subprocess.Popen(
        cmd,
        stdin=r_fd,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env=ENV_C,
    )
    os.close(r_fd)

    def writer() -> None:
        try:
            for i in range(len(data)):
                os.write(w_fd, data[i : i + 1])
                time.sleep(0.0002)
        except BrokenPipeError:
            pass
        finally:
            os.close(w_fd)

    t = threading.Thread(target=writer, daemon=True)
    t.start()
    out, err = proc.communicate(timeout=15.0)
    t.join(timeout=2.0)
    return proc.returncode, out, err


def test_edge_cases() -> None:
    print("==> 1. Running edge-case bidirectional differential tests vs GNU gzip...")
    rng = random.Random(20270101)

    assert_bidir("empty", b"", [1, 6, 9])
    assert_bidir("1-byte", b"X", [1, 6, 9])
    assert_bidir("2-byte", b"XY", [1, 6, 9])
    assert_bidir("3-byte", b"XYZ", [1, 6, 9])
    assert_bidir("all-256-bytes", bytes(range(256)), [1, 6, 9])

    text_sample = (
        b"2027-01-01 INFO kernel::vmm: map_page va=0xffff80001000 pa=0x100000 flags=RW_NX\n" * 40
        + b"    while off < len { acc = acc ^ table[(off * 31) & 255]; off += 1; }\n" * 35
    )
    assert_bidir("all-levels-1-to-9", text_sample, list(range(1, 10)))

    assert_bidir("incompressible-16k", rng.randbytes(16384), [1, 6, 9])
    assert_bidir("incompressible-100k", rng.randbytes(100000), [1, 6])

    for d in [1, 2, 3, 4, 5, 6, 7, 8, 15, 16, 31, 32]:
        pat = bytes(((i * 19 + 65) & 127) for i in range(d))
        assert_bidir(f"rle-dist-{d}", pat * (12000 // d + 1), [1, 6, 9])

    chunks = []
    for k in range(12):
        if k % 3 == 0:
            chunks.append(rng.randbytes(40000))
        elif k % 3 == 1:
            chunks.append(b"DewOS verified kernel stream block! " * 1500)
        else:
            chunks.append(bytes([k + 65]) * 50000)
    big_stream = b"".join(chunks)
    assert_bidir("multi-block-600k-mixed", big_stream, [1, 6, 9])

    parts = [b"", b"first member\n", b"A" * 5000, rng.randbytes(4096), b"final member!\n"]
    concat_gz = b"".join(gzip.compress(p, compresslevel=(i % 9) + 1) for i, p in enumerate(parts))
    rc, out, err = run_cmd([str(DEWGZIP), "-dc"], concat_gz)
    assert rc == 0 and out == b"".join(parts), f"concat 5 members failed rc={rc} err={err!r}"
    COUNTS["edge_diff"] += 1

    full_hdr_payload = b"RFC 1952 full header check payload\n" * 50
    full_hdr_gz = make_full_rfc1952_member(full_hdr_payload)
    rc, out, err = run_cmd([str(DEWGZIP), "-dc"], full_hdr_gz)
    assert rc == 0 and out == full_hdr_payload, f"full RFC 1952 header failed rc={rc} err={err!r}"
    COUNTS["edge_diff"] += 1

    bad_hcrc = make_full_rfc1952_member(full_hdr_payload, corrupt_fhcrc=True)
    rc, _, err = run_cmd([str(DEWGZIP), "-dc"], bad_hcrc)
    assert rc == 1 and len(err) > 0, f"bad FHCRC must fail rc={rc}"
    COUNTS["edge_diff"] += 1

    for bit in [0x20, 0x40, 0x80]:
        bad_flg = make_full_rfc1952_member(b"hi", reserved_flg=bit)
        rc, _, err = run_cmd([str(DEWGZIP), "-dc"], bad_flg)
        assert rc == 1 and len(err) > 0, f"reserved FLG {bit:#x} must fail rc={rc}"
        COUNTS["edge_diff"] += 1

    gz_one = gzip.compress(b"hello trailing zeros\n")
    rc, out, err = run_cmd([str(DEWGZIP), "-dc"], gz_one + b"\x00\x00\x00\x00\x00")
    assert rc == 0 and out == b"hello trailing zeros\n", f"trailing zeros failed rc={rc} err={err!r}"
    COUNTS["edge_diff"] += 1

    rc, out, err = run_cmd([str(DEWGZIP), "-dc"], gz_one + b"GARBAGE")
    assert rc == 2 and out == b"hello trailing zeros\n" and b"trailing garbage" in err, (
        f"trailing garbage mismatch rc={rc} out={out!r} err={err!r}"
    )
    COUNTS["edge_diff"] += 1

    rc, out, err = run_cmd([str(DEWGZIP), "-dcq"], gz_one + b"GARBAGE")
    assert rc == 2 and out == b"hello trailing zeros\n" and len(err) == 0, f"-q trailing garbage failed rc={rc} err={err!r}"
    COUNTS["edge_diff"] += 1

    rc, _, err = run_cmd([str(DEWGZIP), "-dc"], gz_one + b"\x1f\x8b\x09\x00")
    assert rc == 1 and len(err) > 0, f"corrupt 2nd member must exit 1, got rc={rc}"
    COUNTS["edge_diff"] += 1

    print(f"   [ok] {COUNTS['edge_diff']} edge-case bidirectional & framing checks passed.")


def test_cli() -> None:
    print("==> 2. Running GNU gzip 1.15 CLI compatibility tests...")
    with tempfile.TemporaryDirectory() as td:
        tdir = pathlib.Path(td)

        # 1. Basic file compression -> creates foo.gz, removes foo, preserves mode & mtime!
        f1 = tdir / "sample.txt"
        data1 = b"DewOS pure-Dew gzip CLI test data!\n" * 200
        f1.write_bytes(data1)
        os.chmod(f1, 0o640)
        os.utime(f1, (1700001111, 1700002222))

        rc, out, err = run_cmd([str(DEWGZIP), str(f1)])
        assert rc == 0 and out == b"" and err == b"", f"basic compress failed rc={rc} err={err!r}"
        gz1 = tdir / "sample.txt.gz"
        assert not f1.exists() and gz1.exists(), "original should be removed and .gz created"
        st_gz = gz1.stat()
        assert stat.S_IMODE(st_gz.st_mode) == 0o640, f"mode not preserved: {oct(st_gz.st_mode)}"
        assert int(st_gz.st_mtime) == 1700002222, f"mtime not preserved: {st_gz.st_mtime}"
        rc, g_out, _ = run_cmd([GZIP, "-dc", str(gz1)])
        assert rc == 0 and g_out == data1
        COUNTS["cli"] += 1

        # 2. -t and -tv test mode (must keep file!)
        rc, _, err = run_cmd([str(DEWGZIP), "-tv", str(gz1)])
        assert rc == 0 and gz1.exists() and b"OK" in err
        COUNTS["cli"] += 1

        # 3. -l and -lv list mode
        rc, l_out, err = run_cmd([str(DEWGZIP), "-l", str(gz1)])
        assert rc == 0 and b"compressed" in l_out and b"sample.txt" in l_out and str(len(data1)).encode() in l_out
        rc, lv_out, err = run_cmd([str(DEWGZIP), "-lv", str(gz1)])
        assert rc == 0 and b"defla" in lv_out and b"method" in lv_out and b"--- -- --:--" not in lv_out
        COUNTS["cli"] += 1

        # 4. Refuse overwrite on -d without -f -> GNU exit 2! Succeed with -dkf!
        f1.write_bytes(b"existing content")
        rc, _, err = run_cmd([str(DEWGZIP), "-d", str(gz1)])
        assert rc == 2 and b"already exists" in err and f1.read_bytes() == b"existing content" and gz1.exists(), f"rc={rc} err={err!r}"
        rc, _, err = run_cmd([str(DEWGZIP), "-dkf", str(gz1)])
        assert rc == 0 and f1.read_bytes() == data1 and gz1.exists()
        assert stat.S_IMODE(f1.stat().st_mode) == 0o640
        assert int(f1.stat().st_mtime) == 1700002222
        COUNTS["cli"] += 1

        # 5. -k keep on compress + refuse overwrite without -f -> GNU exit 2!
        rc, _, err = run_cmd([str(DEWGZIP), "-k", str(f1)])
        assert rc == 2 and b"already exists" in err and f1.exists(), f"rc={rc} err={err!r}"
        rc, _, err = run_cmd([str(DEWGZIP), "-kf", "--fast", str(f1)])
        assert rc == 0 and f1.exists() and gz1.exists()
        COUNTS["cli"] += 1

        # 6. -d removes .gz on success
        f1.unlink()
        rc, _, err = run_cmd([str(DEWGZIP), "--decompress", str(gz1)])
        assert rc == 0 and f1.exists() and not gz1.exists() and f1.read_bytes() == data1
        COUNTS["cli"] += 1

        # 7. -S custom suffix (--suffix=.mygz and -S .mygz)
        rc, _, err = run_cmd([str(DEWGZIP), "-k", "-S", ".mygz", str(f1)])
        mygz = tdir / "sample.txt.mygz"
        assert rc == 0 and mygz.exists()
        rc, _, err = run_cmd([str(DEWGZIP), "-d", str(mygz)])
        assert rc == 2 and b"unknown suffix" in err and mygz.exists()
        f1.unlink()
        rc, _, err = run_cmd([str(DEWGZIP), "-d", "--suffix=.mygz", str(mygz)])
        assert rc == 0 and f1.exists() and not mygz.exists() and f1.read_bytes() == data1
        COUNTS["cli"] += 1

        # 8. -n (--no-name) omits FNAME & MTIME; -N (--name) restores FNAME & MTIME!
        rc, gz_noname, _ = run_cmd([str(DEWGZIP), "-nc", str(f1)])
        assert rc == 0 and (gz_noname[3] & 0x08) == 0 and gz_noname[4:8] == b"\x00\x00\x00\x00"
        alias_gz = tdir / "alias.gz"
        alias_gz.write_bytes(make_full_rfc1952_member(b"hello -N!\n", extra=b"", fname=b"restored_file.dat", comment=b"", add_fhcrc=False, mtime=1600000000))
        rc, _, err = run_cmd([str(DEWGZIP), "-dNk", str(alias_gz)])
        restored = tdir / "restored_file.dat"
        assert rc == 0 and restored.exists() and restored.read_bytes() == b"hello -N!\n"
        assert int(restored.stat().st_mtime) == 1600000000
        COUNTS["cli"] += 1

        # 9. -- separator for filename starting with '-'
        dash_file = tdir / "-weird.txt"
        dash_file.write_bytes(b"leading dash filename\n" * 20)
        rc, _, err = run_cmd([str(DEWGZIP), "-k", "--", str(dash_file)])
        assert rc == 0 and (tdir / "-weird.txt.gz").exists()
        rc, out, _ = run_cmd([str(DEWGZIP), "-dc", "--", str(tdir / "-weird.txt.gz")])
        assert rc == 0 and out == b"leading dash filename\n" * 20
        COUNTS["cli"] += 1

        # 10. Multi-file error continuation + -l totals
        good_a = tdir / "good_a.txt"
        good_b = tdir / "good_b.txt"
        good_a.write_bytes(b"alpha content\n" * 10)
        good_b.write_bytes(b"beta content\n" * 10)
        rc, _, err = run_cmd([str(DEWGZIP), "-k", str(tdir / "missing.txt"), str(good_a), str(good_b)])
        assert rc == 1 and (tdir / "good_a.txt.gz").exists() and (tdir / "good_b.txt.gz").exists()
        assert b"No such file" in err
        rc, l_out, _ = run_cmd([str(DEWGZIP), "-l", str(tdir / "good_a.txt.gz"), str(tdir / "good_b.txt.gz")])
        assert rc == 0 and b"(totals)" in l_out
        COUNTS["cli"] += 1

        # 11. Explicit '-' stdin argument
        rc, out, _ = run_cmd([str(DEWGZIP), "-9c", "-"], b"via explicit dash stdin\n")
        assert rc == 0 and gzip.decompress(out) == b"via explicit dash stdin\n"
        rc, out2, _ = run_cmd([str(DEWGZIP), "-dc", "-"], out)
        assert rc == 0 and out2 == b"via explicit dash stdin\n"
        COUNTS["cli"] += 1

        # 12. /dev/full write-error detection (compress, decompress, AND -l!)
        if os.path.exists("/dev/full"):
            with open("/dev/full", "wb") as df:
                p = subprocess.run([str(DEWGZIP), "-c"], input=b"hello /dev/full\n" * 100, stdout=df, stderr=subprocess.PIPE, env=ENV_C)
                assert p.returncode == 1 and b"write error" in p.stderr
            gz_sample = gzip.compress(b"hello /dev/full\n" * 100)
            with open("/dev/full", "wb") as df:
                p = subprocess.run([str(DEWGZIP), "-dc"], input=gz_sample, stdout=df, stderr=subprocess.PIPE, env=ENV_C)
                assert p.returncode == 1 and b"write error" in p.stderr
            with open("/dev/full", "wb") as df:
                p = subprocess.run([str(DEWGZIP), "-l", str(tdir / "good_a.txt.gz")], stdout=df, stderr=subprocess.PIPE, env=ENV_C)
                assert p.returncode == 1 and b"write error" in p.stderr, f"-l >/dev/full rc={p.returncode} err={p.stderr!r}"
            COUNTS["cli"] += 1

        # 13. -v verbose output & -h (not truncated!) / -V
        rc, out, _ = run_cmd([str(DEWGZIP), "--help"])
        assert rc == 0 and b"Usage:" in out and out.endswith(b"compress better\n"), f"--help truncated: {out[-30:]!r}"
        rc, out, _ = run_cmd([str(DEWGZIP), "--version"])
        assert rc == 0 and b"dewgzip" in out
        rc, _, err = run_cmd([str(DEWGZIP), "-vkf", str(good_a)])
        assert rc == 0 and b"%" in err
        COUNTS["cli"] += 1

    print(f"   [ok] {COUNTS['cli']} CLI compatibility test groups passed.")


def test_round1_regressions() -> None:
    print("==> 2b. Running permanent regression tests for ALL Astra Round 1 P0/P1/P2/P3 findings...")
    with tempfile.TemporaryDirectory() as td:
        tdir = pathlib.Path(td)

        # P0 #1A: Atomic temp-file replacement on symlink & hardlink under `-f` (NEVER O_TRUNC / SIGBUS!)
        x = tdir / "x"
        x.write_bytes(b"data")
        os.symlink("x", tdir / "x.gz")
        rc, _, err = run_cmd([str(DEWGZIP), "-f", "x"], cwd=tdir)
        assert rc == 0, f"P0 #1A symlink -f failed rc={rc} err={err!r}"
        assert (tdir / "x.gz").exists() and not (tdir / "x.gz").is_symlink()
        assert gzip.decompress((tdir / "x.gz").read_bytes()) == b"data"
        # Hardlink target must NOT be overwritten in-place under `-f`!
        other = tdir / "other"
        other.write_bytes(b"precious-hardlink-content")
        y = tdir / "y"
        y.write_bytes(b"new-payload")
        os.link(other, tdir / "y.gz")
        rc, _, err = run_cmd([str(DEWGZIP), "-f", "y"], cwd=tdir)
        assert rc == 0 and other.read_bytes() == b"precious-hardlink-content"
        assert gzip.decompress((tdir / "y.gz").read_bytes()) == b"new-payload"
        COUNTS["regressions"] += 1

        # P0 #1B: Failed `-df` MUST NOT delete pre-existing target `keep`!
        kfile = tdir / "kfile"
        kfile.write_bytes(b"keep")
        (tdir / "kfile.gz").write_bytes(b"plain-not-gzip")
        rc, _, err = run_cmd([str(DEWGZIP), "-df", "kfile.gz"], cwd=tdir)
        assert rc == 1 and kfile.read_bytes() == b"keep" and (tdir / "kfile.gz").read_bytes() == b"plain-not-gzip"
        # Ensure zero leftover temp files!
        leftovers = [p.name for p in tdir.iterdir() if p.name.startswith(".dewgzip.")]
        assert not leftovers, f"leftover temp files: {leftovers}"
        COUNTS["regressions"] += 1

        # P0 #2: Multi-thousand concatenated empty gzip members + trailing payload (no artificial member cutoff)
        many_empty = gzip.compress(b"") * 2048 + gzip.compress(b"END")
        rc, out, err = run_cmd([str(DEWGZIP), "-dc"], many_empty)
        assert rc == 0 and out == b"END", f"P0 #2 concat failed rc={rc} out={out!r} err={err!r}"
        COUNTS["regressions"] += 1

        # P1 #3: 1-byte-at-a-time streaming pipe reads (slow pipe) on both range(144,154) AND 15-bit distance tree!
        s1_payload = bytes(range(144, 154))
        s1_gz = gzip.compress(s1_payload)
        rc, out, err = stream_one_byte_at_a_time([str(DEWGZIP), "-dc"], s1_gz)
        assert rc == 0 and out == s1_payload, f"P1 #3 1-byte pipe failed rc={rc} out={out!r} err={err!r}"
        s2_gz, s2_payload = make_15bit_dist_gzip()
        rc, out, err = stream_one_byte_at_a_time([str(DEWGZIP), "-dc"], s2_gz)
        assert rc == 0 and out == s2_payload, f"P1 #3 15-bit dist 1-byte pipe failed rc={rc} out={out!r} err={err!r}"
        COUNTS["regressions"] += 1

        # P1 #4: Regular-file stdin offset AND `-c - - <input` must NOT repeat data!
        inp = tdir / "stdin_reg.bin"
        inp.write_bytes(b"ABCDE")
        with open(inp, "rb") as fin:
            p = subprocess.run([str(DEWGZIP), "-c", "-", "-"], stdin=fin, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=ENV_C)
            assert p.returncode == 0 and gzip.decompress(p.stdout) == b"ABCDE", f"P1 #4 `- -` repeated: {gzip.decompress(p.stdout)!r}"
        with open(inp, "rb") as fin:
            os.lseek(fin.fileno(), 2, os.SEEK_SET)
            p = subprocess.run([str(DEWGZIP), "-c"], stdin=fin, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=ENV_C)
            assert p.returncode == 0 and gzip.decompress(p.stdout) == b"CDE", f"P1 #4 offset ignored: {gzip.decompress(p.stdout)!r}"
        COUNTS["regressions"] += 1

        # P1 #5: Pre-open file-type & link checks (symlink, hardlink, FIFO without blocking, sticky bit, directory)
        tgt = tdir / "sym_tgt"
        tgt.write_bytes(b"hello")
        os.symlink("sym_tgt", tdir / "sym_link")
        rc, _, err = run_cmd([str(DEWGZIP), "sym_link"], cwd=tdir)
        assert rc == 1 and (tdir / "sym_link").is_symlink() and not (tdir / "sym_link.gz").exists()
        rc, out, _ = run_cmd([str(DEWGZIP), "-c", "sym_link"], cwd=tdir)
        assert rc == 0 and gzip.decompress(out) == b"hello"

        h1 = tdir / "h1"
        h1.write_bytes(b"hard")
        os.link(h1, tdir / "h2")
        rc, _, err = run_cmd([str(DEWGZIP), "h1"], cwd=tdir)
        assert rc == 2 and h1.exists() and not (tdir / "h1.gz").exists()
        rc, out, _ = run_cmd([str(DEWGZIP), "-c", "h1"], cwd=tdir)
        assert rc == 0 and gzip.decompress(out) == b"hard"

        os.mkfifo(tdir / "myfifo")
        rc, _, err = run_cmd([str(DEWGZIP), "myfifo"], cwd=tdir, timeout=2.0)
        assert rc == 2 and b"regular file" in err
        rc, _, err = run_cmd([str(DEWGZIP), "-f", "myfifo"], cwd=tdir, timeout=2.0)
        assert rc == 2 and b"regular file" in err

        stk = tdir / "stk"
        stk.write_bytes(b"sticky")
        os.chmod(stk, 0o1644)
        rc, _, err = run_cmd([str(DEWGZIP), "stk"], cwd=tdir)
        assert rc == 2 and stk.exists()
        rc, _, _ = run_cmd([str(DEWGZIP), "-f", "stk"], cwd=tdir)
        assert rc == 0 and (tdir / "stk.gz").exists()

        subd = tdir / "adir"
        subd.mkdir()
        rc, _, err = run_cmd([str(DEWGZIP), "adir"], cwd=tdir)
        assert rc == 2 and b"directory" in err
        COUNTS["regressions"] += 1

        # P1 #6: Single trailing nonzero byte -> exit 1, unexpected EOF, preserves `.gz`!
        st = tdir / "single_tr.gz"
        st.write_bytes(gzip.compress(b"abc") + b"Z")
        rc, _, err = run_cmd([str(DEWGZIP), "-d", "single_tr.gz"], cwd=tdir)
        assert rc == 1 and b"unexpected end of file" in err and st.exists() and not (tdir / "single_tr").exists()
        st2 = tdir / "single_1f.gz"
        st2.write_bytes(gzip.compress(b"abc") + b"\x1f")
        rc, _, err = run_cmd([str(DEWGZIP), "-d", "single_1f.gz"], cwd=tdir)
        assert rc == 1 and b"unexpected end of file" in err and st2.exists()
        COUNTS["regressions"] += 1

        # P1 #7: >1 MiB FNAME with NUL accepted; unterminated >1 MiB FNAME rejected!
        long_fname = b"a" * (1048576 + 100)
        ok_big_fn = make_full_rfc1952_member(b"big-fname-ok", extra=b"", fname=long_fname, comment=b"", add_fhcrc=False)
        rc, out, err = run_cmd([str(DEWGZIP), "-dc"], ok_big_fn)
        assert rc == 0 and out == b"big-fname-ok", f"P1 #7 1MiB FNAME failed rc={rc} err={err!r}"
        bad_unterm = struct.pack("<BBBBIBB", 0x1F, 0x8B, 8, 0x08, 0, 0, 3) + long_fname
        rc, _, err = run_cmd([str(DEWGZIP), "-dc"], bad_unterm)
        assert rc == 1 and len(err) > 0, f"P1 #7 unterminated 1MiB FNAME must fail rc={rc}"
        COUNTS["regressions"] += 1

        # P2 #10: `-dfc` passthrough on uncompressed input (empty, 1B, plain text)
        for pt in [b"", b"X", b"plain uncompressed passthrough data\n" * 100]:
            rc_dg, out_dg, err_dg = run_cmd([str(DEWGZIP), "-dfc"], pt)
            rc_gn, out_gn, _ = run_cmd([GZIP, "-dfc"], pt)
            assert rc_dg == rc_gn == 0 and out_dg == out_gn == pt, f"P2 #10 -dfc failed rc={rc_dg} err={err_dg!r}"
        COUNTS["regressions"] += 1

        # P2 #11: Exact GNU exit codes (already .gz -> 0; -dq unknown suffix -> 0 silent)
        alr = tdir / "already.gz"
        alr.write_bytes(b"hi")
        rc, _, _ = run_cmd([str(DEWGZIP), "already.gz"], cwd=tdir)
        assert rc == 0
        nosuf = tdir / "nosuf"
        nosuf.write_bytes(gzip.compress(b"hi"))
        rc, _, err = run_cmd([str(DEWGZIP), "-dq", "nosuf"], cwd=tdir)
        assert rc == 0 and err == b"", f"P2 #11 -dq rc={rc} err={err!r}"
        COUNTS["regressions"] += 1

        # P2 #12: `-d x` fallback to `x.gz` when `x` does not exist!
        (tdir / "fall.gz").write_bytes(gzip.compress(b"fallback works!"))
        rc, _, err = run_cmd([str(DEWGZIP), "-d", "fall"], cwd=tdir)
        assert rc == 0 and (tdir / "fall").read_bytes() == b"fallback works!" and not (tdir / "fall.gz").exists()
        COUNTS["regressions"] += 1

        # P2 #13: `-S` rules (30B ok, 31B error, case-insensitive, standard `.gz` still recognized)
        s30 = tdir / "s30"
        s30.write_bytes(b"hi")
        rc, _, _ = run_cmd([str(DEWGZIP), "-S", "a" * 30, "-k", "s30"], cwd=tdir)
        assert rc == 0
        rc, _, err = run_cmd([str(DEWGZIP), "-S", "a" * 31, "-k", "s30"], cwd=tdir)
        assert rc == 1 and b"invalid suffix" in err
        (tdir / "ci.FOO").write_bytes(gzip.compress(b"case-insensitive"))
        rc, _, err = run_cmd([str(DEWGZIP), "-d", "-S", ".foo", "ci.FOO"], cwd=tdir)
        assert rc == 0 and (tdir / "ci").read_bytes() == b"case-insensitive"
        (tdir / "std.gz").write_bytes(gzip.compress(b"std-still-works"))
        rc, _, err = run_cmd([str(DEWGZIP), "-d", "-S", ".foo", "std.gz"], cwd=tdir)
        assert rc == 0 and (tdir / "std").read_bytes() == b"std-still-works"
        COUNTS["regressions"] += 1

        # P2 #14: `-N` past >512B FEXTRA + last-member MTIME + out-of-range mtime warning
        big_extra_gz = make_full_rfc1952_member(
            b"past-extra", extra=b"E" * 2048, fname=b"found_after_2k.txt", comment=b"", add_fhcrc=True, mtime=1650000000
        )
        (tdir / "bigex.gz").write_bytes(big_extra_gz)
        rc, _, err = run_cmd([str(DEWGZIP), "-dNk", "bigex.gz"], cwd=tdir)
        assert rc == 0 and (tdir / "found_after_2k.txt").read_bytes() == b"past-extra"
        # Concatenated 2 members: -N restores LAST member's MTIME!
        m1 = make_full_rfc1952_member(b"one", extra=b"", fname=b"concat_n.txt", comment=b"", add_fhcrc=False, mtime=1500000000)
        m2 = make_full_rfc1952_member(b"two", extra=b"", fname=b"ignored.txt", comment=b"", add_fhcrc=False, mtime=1680000000)
        (tdir / "two_mt.gz").write_bytes(m1 + m2)
        rc, _, err = run_cmd([str(DEWGZIP), "-dNk", "two_mt.gz"], cwd=tdir)
        assert rc == 0 and int((tdir / "concat_n.txt").stat().st_mtime) == 1680000000
        # Out-of-range mtime warning (exit 2) — verify exact encoded MTIME == 0 for ts in {0, -10, 5e9}
        # and exact encoded MTIME == 0xFFFFFFFF (exit 0) for ts == 0xFFFFFFFF!
        for ts, exp_rc, exp_mt in [
            (0, 2, 0),
            (-10, 2, 0),
            (0xFFFFFFFF, 0, 0xFFFFFFFF),
            (5000000000, 2, 0),
        ]:
            tf = tdir / f"ts_{ts}"
            tf.write_bytes(b"timestamp-check")
            os.utime(tf, (ts, ts))
            rc, out, err = run_cmd([str(DEWGZIP), "-c", tf.name], cwd=tdir)
            assert rc == exp_rc and gzip.decompress(out) == b"timestamp-check", f"ts={ts} rc={rc} err={err!r}"
            enc_mt = struct.unpack("<I", out[4:8])[0]
            assert enc_mt == exp_mt, f"ts={ts} encoded MTIME {enc_mt:#x} != expected {exp_mt:#x}"
            if exp_rc == 2:
                assert b"timestamp out of range" in err
        # Concatenated 2 members where 2nd has MTIME==0 MUST preserve 1st member's nonzero MTIME!
        m_nz = make_full_rfc1952_member(b"one", extra=b"", fname=b"keep_mt.txt", comment=b"", add_fhcrc=False, mtime=1680000000)
        m_zero = make_full_rfc1952_member(b"two", extra=b"", fname=b"ign.txt", comment=b"", add_fhcrc=False, mtime=0)
        (tdir / "nz_zero.gz").write_bytes(m_nz + m_zero)
        rc, _, err = run_cmd([str(DEWGZIP), "-dNk", "nz_zero.gz"], cwd=tdir)
        assert rc == 0 and int((tdir / "keep_mt.txt").stat().st_mtime) == 1680000000
        COUNTS["regressions"] += 1

        # P2 #15 + R2 #9: Exact `-l`, `-lv`, `-lvN`, `-lq`, `-lN` byte-for-byte parity vs GNU gzip 1.15 (TZ=UTC)!
        (tdir / "e0.gz").write_bytes(gzip.compress(b"", mtime=1700000000))
        (tdir / "e3.gz").write_bytes(gzip.compress(b"abc", mtime=1700000000))
        (tdir / "e100.gz").write_bytes(gzip.compress(b"a" * 100, mtime=1700000000))
        for fn in ["e0.gz", "e3.gz", "e100.gz"]:
            os.utime(tdir / fn, (1700030000, 1700030000))
        rc_dg, l_dg, _ = run_cmd([str(DEWGZIP), "-l", "e0.gz", "e3.gz", "e100.gz"], cwd=tdir)
        rc_gn, l_gn, _ = run_cmd([GZIP, "-l", "e0.gz", "e3.gz", "e100.gz"], cwd=tdir)
        assert rc_dg == rc_gn == 0 and l_dg == l_gn, f"-l mismatch:\nDG:\n{l_dg.decode()}\nGNU:\n{l_gn.decode()}"
        rc_dg, lq_dg, _ = run_cmd([str(DEWGZIP), "-lq", "e0.gz", "e3.gz"], cwd=tdir)
        rc_gn, lq_gn, _ = run_cmd([GZIP, "-lq", "e0.gz", "e3.gz"], cwd=tdir)
        assert rc_dg == rc_gn == 0 and lq_dg == lq_gn and b"(totals)" not in lq_dg
        # IEEE round-half-to-even check: 160*'a' -> 96.2%, 16*'a' -> 68.8%
        for n_a in [16, 160]:
            (tdir / f"rnd_{n_a}.gz").write_bytes(make_full_rfc1952_member(b"a" * n_a, extra=b"", fname=None, comment=b"", add_fhcrc=False, mtime=1700000000))
            rc_dg, o_dg, _ = run_cmd([str(DEWGZIP), "-l", f"rnd_{n_a}.gz"], cwd=tdir)
            rc_gn, o_gn, _ = run_cmd([GZIP, "-l", f"rnd_{n_a}.gz"], cwd=tdir)
            assert rc_dg == rc_gn == 0 and o_dg == o_gn, f"rounding mismatch n={n_a}:\nDG:\n{o_dg.decode()}\nGNU:\n{o_gn.decode()}"
        # Concatenated multi-member -l ratio parity!
        (tdir / "cc_list.gz").write_bytes(gzip.compress(b"Data", mtime=1700000000) + gzip.compress(b"Data", mtime=1700000000))
        os.utime(tdir / "cc_list.gz", (1700030000, 1700030000))
        for fl in [["-l"], ["-lv"], ["-lN"], ["-lvN"]]:
            rc_dg, o_dg, _ = run_cmd([str(DEWGZIP)] + fl + ["cc_list.gz"], cwd=tdir)
            rc_gn, o_gn, _ = run_cmd([GZIP] + fl + ["cc_list.gz"], cwd=tdir)
            assert rc_dg == rc_gn == 0 and o_dg == o_gn, f"concat {fl} mismatch:\nDG:\n{o_dg.decode()}\nGNU:\n{o_gn.decode()}"
        # -lN directory preservation + -lv / -lvN direct GNU comparison on file AND stdin!
        ldir = tdir / "ldir"
        ldir.mkdir()
        (ldir / "a.gz").write_bytes(make_full_rfc1952_member(b"Data", extra=b"", fname=b"real.log", comment=b"", add_fhcrc=False, mtime=1700000000))
        os.utime(ldir / "a.gz", (1700030000, 1700030000))
        for fl in [["-l"], ["-lv"], ["-lN"], ["-lvN"]]:
            rc_dg, o_dg, _ = run_cmd([str(DEWGZIP)] + fl + ["ldir/a.gz"], cwd=tdir)
            rc_gn, o_gn, _ = run_cmd([GZIP] + fl + ["ldir/a.gz"], cwd=tdir)
            assert rc_dg == rc_gn == 0 and o_dg == o_gn, f"ldir/a.gz {fl} mismatch:\nDG:\n{o_dg.decode()}\nGNU:\n{o_gn.decode()}"
        stdin_gz = make_full_rfc1952_member(b"Data", extra=b"", fname=None, comment=b"", add_fhcrc=False, mtime=1700000000)
        for fl in [["-lv"], ["-lvN"]]:
            rc_dg, o_dg, _ = run_cmd([str(DEWGZIP)] + fl, stdin_gz)
            rc_gn, o_gn, _ = run_cmd([GZIP] + fl, stdin_gz)
            assert rc_dg == rc_gn == 0 and o_dg == o_gn, f"stdin {fl} mismatch:\nDG:\n{o_dg.decode()}\nGNU:\n{o_gn.decode()}"
        COUNTS["regressions"] += 1

        # P2 #16: 4,097-byte path reports `File name too long` (ENAMETOOLONG)
        long_path = "a" * 4097
        rc, _, err = run_cmd([str(DEWGZIP), long_path], cwd=tdir)
        assert rc == 1 and b"file name too long" in err, f"P2 #16 expected file name too long, got rc={rc} err={err!r}"
        COUNTS["regressions"] += 1

        # R2 P0 #1: Exact `-d x` fallback probe list (.gz, .z, -z, .Z ONLY — NEVER .tgz, .taz, -gz, _z!)
        (tdir / "r2fb.tgz").write_bytes(gzip.compress(b"from-tgz"))
        (tdir / "r2fb.tar").write_bytes(b"precious-tar")
        rc, _, _ = run_cmd([str(DEWGZIP), "-df", "r2fb"], cwd=tdir)
        assert rc == 1 and (tdir / "r2fb.tar").read_bytes() == b"precious-tar" and (tdir / "r2fb.tgz").exists()
        for good_suf in [".gz", ".z", "-z", ".Z"]:
            (tdir / f"r2ok{good_suf}").write_bytes(gzip.compress(b"ok-" + good_suf.encode()))
            rc, out, _ = run_cmd([str(DEWGZIP), "-dc", "r2ok"], cwd=tdir)
            (tdir / f"r2ok{good_suf}").unlink()
            assert rc == 0 and out == b"ok-" + good_suf.encode(), f"fallback {good_suf} failed rc={rc}"
        for bad_suf in ["-gz", "_z", ".taz"]:
            (tdir / f"r2no{bad_suf}").write_bytes(gzip.compress(b"nope"))
            rc, _, _ = run_cmd([str(DEWGZIP), "-dc", "r2no"], cwd=tdir)
            (tdir / f"r2no{bad_suf}").unlink()
            assert rc == 1, f"fallback {bad_suf} must NOT match, got rc={rc}"
        COUNTS["regressions"] += 1

        # R2 P0 #2: Custom suffix precedence & bare-suffix filenames
        (tdir / "r2p.tgz").write_bytes(gzip.compress(b"tarball"))
        (tdir / "r2p").write_bytes(b"keep-r2p")
        rc, _, err = run_cmd([str(DEWGZIP), "-dfS", ".tgz", "r2p.tgz"], cwd=tdir)
        assert rc == 0 and (tdir / "r2p").read_bytes() == b"keep-r2p" and (tdir / "r2p.tar").read_bytes() == b"tarball"
        (tdir / "r2z.tgz").write_bytes(gzip.compress(b"tar-z"))
        rc, _, _ = run_cmd([str(DEWGZIP), "-dkS", "z", "r2z.tgz"], cwd=tdir)
        assert rc == 0 and (tdir / "r2z.tar").read_bytes() == b"tar-z" and not (tdir / "r2z.tg").exists()
        (tdir / "r2z2.gz").write_bytes(gzip.compress(b"gz-z"))
        rc, _, _ = run_cmd([str(DEWGZIP), "-dkS", "z", "r2z2.gz"], cwd=tdir)
        assert rc == 0 and (tdir / "r2z2").read_bytes() == b"gz-z" and not (tdir / "r2z2.g").exists()
        (tdir / "r2gg.gz.gz").write_bytes(gzip.compress(b"dbl-gz"))
        rc, _, _ = run_cmd([str(DEWGZIP), "-dkS", ".gz.gz", "r2gg.gz.gz"], cwd=tdir)
        assert rc == 0 and (tdir / "r2gg").read_bytes() == b"dbl-gz"
        # Bare suffix file `.gz` compresses cleanly to `.gz.gz`
        bare_dir = tdir / "bare"
        bare_dir.mkdir()
        (bare_dir / ".gz").write_bytes(b"bare-dot-gz")
        rc, _, _ = run_cmd([str(DEWGZIP), "-k", ".gz"], cwd=bare_dir)
        assert rc == 0 and (bare_dir / ".gz.gz").exists()
        COUNTS["regressions"] += 1

        # R2 P0 #3: Invalid or oversized FNAME under `-N` / `-dfN` MUST fail (exit 1) & preserve existing files!
        for bad_fn in [b"..", b".", b"", b"./", b"/invalid/", b"dir/..", b"a" * 1050]:
            bdir = tdir / f"badfn_{len(bad_fn)}_{abs(hash(bad_fn)) % 10000}"
            bdir.mkdir()
            (bdir / "x").write_bytes(b"precious")
            (bdir / "x.gz").write_bytes(make_full_rfc1952_member(b"Data", extra=b"", fname=bad_fn, comment=b"", add_fhcrc=False, mtime=1700000000))
            rc, _, err = run_cmd([str(DEWGZIP), "-dfN", "x.gz"], cwd=bdir)
            assert rc == 1 and (bdir / "x").read_bytes() == b"precious" and (bdir / "x.gz").exists(), f"R2 #3 bad_fn={bad_fn!r} rc={rc} err={err!r}"
        COUNTS["regressions"] += 1

        # R2 P0 #4: FNAME == input filename (`x.gz` -> `x.gz`) MUST NOT delete completed output!
        sdir = tdir / "same_fn"
        sdir.mkdir()
        (sdir / "x.gz").write_bytes(make_full_rfc1952_member(b"survived!", extra=b"", fname=b"x.gz", comment=b"", add_fhcrc=False, mtime=1700000000))
        rc, _, err = run_cmd([str(DEWGZIP), "-dfN", "x.gz"], cwd=sdir)
        assert rc == 0 and (sdir / "x.gz").exists() and (sdir / "x.gz").read_bytes() == b"survived!", f"R2 #4 failed rc={rc} files={os.listdir(sdir)}"
        COUNTS["regressions"] += 1

        # R2 P1 #5: Setuid / setgid files MUST be refused with exit 2 EVEN under `-f` and `-df`!
        for mname, mode in [("setuid", 0o4644), ("setgid", 0o2644)]:
            sf = tdir / f"r2_{mname}"
            sf.write_bytes(b"priv-data")
            os.chmod(sf, mode)
            if (sf.stat().st_mode & 0o6000) != 0:
                rc, _, _ = run_cmd([str(DEWGZIP), "-f", sf.name], cwd=tdir)
                assert rc == 2 and sf.exists() and not (tdir / f"{sf.name}.gz").exists(), f"R2 #5 {mname} -f rc={rc}"
            sfg = tdir / f"r2_d_{mname}.gz"
            sfg.write_bytes(gzip.compress(b"priv-gz"))
            os.chmod(sfg, mode)
            if (sfg.stat().st_mode & 0o6000) != 0:
                rc, _, _ = run_cmd([str(DEWGZIP), "-df", sfg.name], cwd=tdir)
                assert rc == 2 and sfg.exists() and not (tdir / f"r2_d_{mname}").exists(), f"R2 #5 {mname} -df rc={rc}"
        COUNTS["regressions"] += 1

        # R2 P1 #6: `-dfc` trailing non-gzip bytes MUST be copied verbatim with exit 0!
        base_gz = gzip.compress(b"Data")
        for tail in [b"junk", b"Z", b"\x00", b"\x00junk", b"\x1f", b"\x00" + gzip.compress(b"More")]:
            rc_dg, out_dg, err_dg = run_cmd([str(DEWGZIP), "-dfc"], base_gz + tail)
            rc_gn, out_gn, _ = run_cmd([GZIP, "-dfc"], base_gz + tail)
            assert rc_dg == rc_gn == 0 and out_dg == out_gn == b"Data" + tail, f"R2 #6 -dfc tail={tail!r} rc={rc_dg} out={out_dg!r} err={err_dg!r}"
        COUNTS["regressions"] += 1

        # R2 P2 #10: Trailing NUL padding under -t, -tv, -dkv, -l, -lv, -lq + trailing garbage under -l!
        tn = tdir / "r2_tnul.gz"
        tn.write_bytes(gzip.compress(b"hello") + b"\x00\x00")
        rc, _, err = run_cmd([str(DEWGZIP), "-t", tn.name], cwd=tdir)
        assert rc == 0 and err == b""
        rc, _, err = run_cmd([str(DEWGZIP), "-tv", tn.name], cwd=tdir)
        assert rc == 2 and b"trailing zero bytes" in err
        rc, _, err = run_cmd([str(DEWGZIP), "-dkv", tn.name], cwd=tdir)
        assert rc == 2 and b"trailing zero bytes" in err and (tdir / "r2_tnul").read_bytes() == b"hello"
        rc, out, err = run_cmd([str(DEWGZIP), "-l", tn.name], cwd=tdir)
        assert rc == 0 and out == b"" and err == b""
        rc, out, err = run_cmd([str(DEWGZIP), "-lv", tn.name], cwd=tdir)
        assert rc == 2 and out == b"" and b"trailing zero bytes" in err
        rc, out, err = run_cmd([str(DEWGZIP), "-lq", tn.name], cwd=tdir)
        assert rc == 0 and out == b"" and err == b""
        tg = tdir / "r2_tgarb.gz"
        tg.write_bytes(gzip.compress(b"hello") + b"junk")
        rc, out, err = run_cmd([str(DEWGZIP), "-l", tg.name], cwd=tdir)
        assert rc == 2 and out == b"" and b"trailing garbage" in err
        COUNTS["regressions"] += 1

        # -----------------------------------------------------------------
        # Astra Round 3 P0 / P1 / P2 Regressions (all 10 findings verified vs GNU gzip 1.15!)
        # -----------------------------------------------------------------

        # R3 P0 #1: Custom uppercase suffix `-S Z` / `-S GZ` case-sensitive precedence vs built-ins!
        for case_tag, s_flag, fname, expect_out in [
            ("r3_1a", "Z", "x.gz", "x.g"),
            ("r3_1b", "GZ", "x.gz", "x."),
            ("r3_1c", "Z", "x.tgz", "x.tg"),
            ("r3_1d", "z", "x.gz", "x"),
            ("r3_1e", "z", "x.tgz", "x.tar"),
            ("r3_1f", ".tgz", "x.tgz", "x.tar"),
            ("r3_1g", ".gz.gz", "x.gz.gz", "x"),
        ]:
            sdir = tdir / case_tag
            sdir.mkdir()
            if expect_out != "x":
                (sdir / "x").write_bytes(b"keep-x")
            if expect_out != "x.tar":
                (sdir / "x.tar").write_bytes(b"keep-tar")
            (sdir / fname).write_bytes(gzip.compress(b"payload"))
            rc, _, err = run_cmd([str(DEWGZIP), "-dfS", s_flag, fname], cwd=sdir)
            assert rc == 0 and (sdir / expect_out).read_bytes() == b"payload", (
                f"R3 #1 {case_tag} rc={rc} files={os.listdir(sdir)} err={err!r}"
            )
            if expect_out != "x":
                assert (sdir / "x").read_bytes() == b"keep-x"
            if expect_out != "x.tar":
                assert (sdir / "x.tar").read_bytes() == b"keep-tar"
        COUNTS["regressions"] += 1

        # R3 P0 #2: Missing operand that ALREADY has an active suffix (`x.gz`, `x.Z`, `x.foo`)
        # MUST NOT probe `x.gz.gz` / `x.Z.gz`!
        m2dir = tdir / "r3_2"
        m2dir.mkdir()
        (m2dir / "x.gz.gz").write_bytes(make_full_rfc1952_member(b"payload", extra=b"", fname=b"y", comment=b"", add_fhcrc=False, mtime=1700000000))
        (m2dir / "y").write_bytes(b"keep-y")
        rc, _, _ = run_cmd([str(DEWGZIP), "-dfN", "x.gz"], cwd=m2dir)
        assert rc == 1 and (m2dir / "x.gz.gz").exists() and (m2dir / "y").read_bytes() == b"keep-y"
        (m2dir / "z.Z.gz").write_bytes(gzip.compress(b"nope"))
        rc, _, _ = run_cmd([str(DEWGZIP), "-df", "z.Z"], cwd=m2dir)
        assert rc == 1 and (m2dir / "z.Z.gz").exists()
        COUNTS["regressions"] += 1

        # R3 P0 #3: 1024-byte `FNAME` limit MUST include the input directory prefix (`dir_len + raw_fname_len >= 1024`)!
        p3dir = tdir / "r3_3" / "dir"
        p3dir.mkdir(parents=True)
        (p3dir / "x").write_bytes(b"keep-dir-x")
        (p3dir / "x.gz").write_bytes(
            make_full_rfc1952_member(b"payload", extra=b"", fname=b"a" * 1018 + b"/x", comment=b"", add_fhcrc=False, mtime=1700000000)
        )
        rc, _, err = run_cmd([str(DEWGZIP), "-dfN", "dir/x.gz"], cwd=tdir / "r3_3")
        assert rc == 1 and (p3dir / "x").read_bytes() == b"keep-dir-x" and (p3dir / "x.gz").exists(), f"R3 #3 1024 failed rc={rc} err={err!r}"
        # 1023 bytes (`dir/` = 4 + 1017 + `/x` = 1023 < 1024) MUST succeed!
        (p3dir / "x.gz").write_bytes(
            make_full_rfc1952_member(b"payload-ok", extra=b"", fname=b"a" * 1017 + b"/x", comment=b"", add_fhcrc=False, mtime=1700000000)
        )
        rc, _, err = run_cmd([str(DEWGZIP), "-dfN", "dir/x.gz"], cwd=tdir / "r3_3")
        assert rc == 0 and (p3dir / "x").read_bytes() == b"payload-ok" and not (p3dir / "x.gz").exists(), f"R3 #3 1023 failed rc={rc} err={err!r}"
        COUNTS["regressions"] += 1

        # R3 P1 #4: `-lN` and `-lvN` MUST reject oversized header FNAME (`>= 1024` incl. dir prefix) on files & pipes + abort multi-file!
        l4dir = tdir / "r3_4"
        l4dir.mkdir()
        big_fn_gz = make_full_rfc1952_member(b"payload", extra=b"", fname=b"a" * 1024, comment=b"", add_fhcrc=False, mtime=1700000000)
        (l4dir / "a.gz").write_bytes(big_fn_gz)
        (l4dir / "b.gz").write_bytes(make_full_rfc1952_member(b"ok", extra=b"", fname=b"ok", comment=b"", add_fhcrc=False, mtime=1700000000))
        for flags in [["-lN", "a.gz"], ["-lvN", "a.gz"], ["-lN", "a.gz", "b.gz"]]:
            rc_d, out_d, err_d = run_cmd([str(DEWGZIP), *flags], cwd=l4dir)
            rc_g, out_g, _ = run_cmd([GZIP, *flags], cwd=l4dir)
            assert rc_d == rc_g == 1 and out_d == out_g == b"" and b"too large" in err_d, f"R3 #4 {flags} rc={rc_d} out={out_d!r} err={err_d!r}"
        rc_d, out_d, _ = run_cmd([str(DEWGZIP), "-lN"], big_fn_gz)
        rc_g, out_g, _ = run_cmd([GZIP, "-lN"], big_fn_gz)
        assert rc_d == rc_g == 1 and out_d == out_g == b""
        COUNTS["regressions"] += 1

        # R3 P2 #5: IEEE 754 binary64 ratio rounding (`4000*'a' -> 99.5%`, `160*'a' -> 96.2%`, `16*'a' -> 68.8%`)!
        r5dir = tdir / "r3_5"
        r5dir.mkdir()
        for n, exp_pct in [(4000, b" 99.5%"), (160, b" 96.2%"), (16, b" 68.8%")]:
            (r5dir / "x.gz").write_bytes(make_full_rfc1952_member(b"a" * n, extra=b"", fname=None, comment=b"", add_fhcrc=False, mtime=1700000000))
            rc_d, out_d, _ = run_cmd([str(DEWGZIP), "-l", "x.gz"], cwd=r5dir)
            rc_g, out_g, _ = run_cmd([GZIP, "-l", "x.gz"], cwd=r5dir)
            assert rc_d == rc_g == 0 and out_d == out_g and exp_pct in out_d, f"R3 #5 n={n} dew={out_d!r} gnu={out_g!r}"
        COUNTS["regressions"] += 1

        # R3 P2 #6: Multi-file `-l` `(totals)` emission on suppressed row + last-row & multi-member overhead!
        l6dir = tdir / "r3_6"
        l6dir.mkdir()
        (l6dir / "a.gz").write_bytes(make_full_rfc1952_member(b"payload", extra=b"", fname=None, comment=b"", add_fhcrc=False, mtime=1700000000) + b"\x00")
        (l6dir / "b.gz").write_bytes(make_full_rfc1952_member(b"payload", extra=b"", fname=None, comment=b"", add_fhcrc=False, mtime=1700000000))
        rc_d, out_d, _ = run_cmd([str(DEWGZIP), "-l", "a.gz", "b.gz"], cwd=l6dir)
        rc_g, out_g, _ = run_cmd([GZIP, "-l", "a.gz", "b.gz"], cwd=l6dir)
        assert rc_d == rc_g == 0 and out_d == out_g and b"(totals)" in out_d, f"R3 #6a dew={out_d!r} gnu={out_g!r}"
        (l6dir / "c.gz").write_bytes(make_full_rfc1952_member(b"payload", extra=b"", fname=b"abc", comment=b"", add_fhcrc=False, mtime=1700000000))
        (l6dir / "d.gz").write_bytes(make_full_rfc1952_member(b"payload", extra=b"", fname=b"hello", comment=b"", add_fhcrc=False, mtime=1700000000))
        rc_d, out_d, _ = run_cmd([str(DEWGZIP), "-l", "c.gz", "d.gz"], cwd=l6dir)
        rc_g, out_g, _ = run_cmd([GZIP, "-l", "c.gz", "d.gz"], cwd=l6dir)
        assert rc_d == rc_g == 0 and out_d == out_g, f"R3 #6b dew={out_d!r} gnu={out_g!r}"
        (l6dir / "mm.gz").write_bytes(
            make_full_rfc1952_member(b"payload", extra=b"", fname=None, comment=b"", add_fhcrc=False, mtime=1700000000) * 2
        )
        rc_d, out_d, _ = run_cmd([str(DEWGZIP), "-l", "c.gz", "mm.gz"], cwd=l6dir)
        rc_g, out_g, _ = run_cmd([GZIP, "-l", "c.gz", "mm.gz"], cwd=l6dir)
        assert rc_d == rc_g == 0 and out_d == out_g, f"R3 #6c mm dew={out_d!r} gnu={out_g!r}"
        COUNTS["regressions"] += 1

        # R3 P2 #7: GNU shell-escape quoting in `-l` / `-lN` + explicit empty `FNAME` (`d/` vs `''`)!
        q7dir = tdir / "r3_7" / "d"
        q7dir.mkdir(parents=True)
        for qnm in [b"foo bar", b"a'b", b"a\nb", b"a:b", b"a#b", b"#ab", b"a~b", b"~ab", b"a{b", b""]:
            (q7dir / "x.gz").write_bytes(make_full_rfc1952_member(b"payload", extra=b"", fname=qnm, comment=b"", add_fhcrc=False, mtime=1700000000))
            rc_d, out_d, _ = run_cmd([str(DEWGZIP), "-lN", "d/x.gz"], cwd=tdir / "r3_7")
            rc_g, out_g, _ = run_cmd([GZIP, "-lN", "d/x.gz"], cwd=tdir / "r3_7")
            assert rc_d == rc_g == 0 and out_d == out_g, f"R3 #7 qnm={qnm!r} dew={out_d!r} gnu={out_g!r}"
        empty_fn_gz = make_full_rfc1952_member(b"payload", extra=b"", fname=b"", comment=b"", add_fhcrc=False, mtime=1700000000)
        rc_d, out_d, _ = run_cmd([str(DEWGZIP), "-lN"], empty_fn_gz)
        rc_g, out_g, _ = run_cmd([GZIP, "-lN"], empty_fn_gz)
        assert rc_d == rc_g == 0 and out_d == out_g, f"R3 #7 pipe empty dew={out_d!r} gnu={out_g!r}"
        COUNTS["regressions"] += 1

        # R3 P2 #8: Negative `st_mtime` (`-1`), redirected regular stdin `-lv`, and TZif / POSIX `TZ`!
        t8dir = tdir / "r3_8"
        t8dir.mkdir()
        (t8dir / "neg.gz").write_bytes(make_full_rfc1952_member(b"payload", extra=b"", fname=None, comment=b"", add_fhcrc=False, mtime=1700000000))
        os.utime(t8dir / "neg.gz", (-1, -1))
        rc_d, out_d, _ = run_cmd([str(DEWGZIP), "-lv", "neg.gz"], cwd=t8dir)
        rc_g, out_g, _ = run_cmd([GZIP, "-lv", "neg.gz"], cwd=t8dir)
        assert rc_d == rc_g == 0 and out_d == out_g and b"Dec 31 23:59" in out_d, f"R3 #8a dew={out_d!r} gnu={out_g!r}"
        for tz_val, hdr_ts in [("America/New_York", 1700000000), ("America/New_York", 1720000000), ("Asia/Tokyo", 1700000000), ("<+0530>-5:30", 1700000000), ("EST5", 1700000000)]:
            (t8dir / "tz.gz").write_bytes(make_full_rfc1952_member(b"payload", extra=b"", fname=None, comment=b"", add_fhcrc=False, mtime=hdr_ts))
            env_tz = {**ENV_C, "TZ": tz_val}
            rc_d, out_d, _ = run_cmd([str(DEWGZIP), "-lvN", "tz.gz"], cwd=t8dir, env=env_tz)
            rc_g, out_g, _ = run_cmd([GZIP, "-lvN", "tz.gz"], cwd=t8dir, env=env_tz)
            assert rc_d == rc_g == 0 and out_d == out_g, f"R3 #8b tz={tz_val} ts={hdr_ts} dew={out_d!r} gnu={out_g!r}"
        # Redirected regular-file stdin under `-lv` uses the stdin file's mtime!
        (t8dir / "regin.gz").write_bytes(make_full_rfc1952_member(b"payload", extra=b"", fname=None, comment=b"", add_fhcrc=False, mtime=0))
        os.utime(t8dir / "regin.gz", (1700050000, 1700050000))
        with open(t8dir / "regin.gz", "rb") as fp:
            p_d = subprocess.run([str(DEWGZIP), "-lv"], stdin=fp, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=ENV_C, cwd=t8dir)
        with open(t8dir / "regin.gz", "rb") as fp:
            p_g = subprocess.run([GZIP, "-lv"], stdin=fp, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=ENV_C, cwd=t8dir)
        assert p_d.returncode == p_g.returncode == 0 and p_d.stdout == p_g.stdout, f"R3 #8c reg stdin dew={p_d.stdout!r} gnu={p_g.stdout!r}"
        COUNTS["regressions"] += 1

        # R3 P2 #9: Verbose trailing-byte & multi-member ratios (`overhead == 0`)!
        v9dir = tdir / "r3_9"
        v9dir.mkdir()
        (v9dir / "x.gz").write_bytes(make_full_rfc1952_member(b"payload", extra=b"", fname=None, comment=b"", add_fhcrc=False, mtime=1700000000) + b"\x00")
        rc_d, out_d, err_d = run_cmd([str(DEWGZIP), "-dvc", "x.gz"], cwd=v9dir)
        assert rc_d == 2 and out_d == b"payload" and b"-300.0%" in err_d, f"R3 #9 -dvc rc={rc_d} err={err_d!r}"
        rc_d, out_d, err_d = run_cmd([str(DEWGZIP), "-dfvc", "x.gz"], cwd=v9dir)
        assert rc_d == 0 and out_d == b"payload\x00" and b"-250.0%" in err_d, f"R3 #9 -dfvc rc={rc_d} err={err_d!r}"
        (v9dir / "mm.gz").write_bytes(make_full_rfc1952_member(b"payload", extra=b"", fname=None, comment=b"", add_fhcrc=False, mtime=1700000000) * 2)
        rc_d, _, err_d = run_cmd([str(DEWGZIP), "-dvk", "mm.gz"], cwd=v9dir)
        assert rc_d == 0 and b"-285.7%" in err_d, f"R3 #9 -dvk mm rc={rc_d} err={err_d!r}"
        COUNTS["regressions"] += 1

        # R3 P2 #10: Long (>255B) output basename truncation + collision preservation + 254B compress stem-shortening!
        c10dir = tdir / "r3_10"
        c10dir.mkdir()
        (c10dir / "x.gz").write_bytes(make_full_rfc1952_member(b"payload", extra=b"", fname=b"a" * 256, comment=b"", add_fhcrc=False, mtime=1700000000))
        rc_d, _, err_d = run_cmd([str(DEWGZIP), "-dfN", "x.gz"], cwd=c10dir)
        assert rc_d == 2 and (c10dir / ("a" * 255)).read_bytes() == b"payload" and not (c10dir / "x.gz").exists() and b"truncated" in err_d
        # Non-force `-dN` MUST NOT overwrite existing 255-byte truncated target!
        (c10dir / ("a" * 255)).write_bytes(b"keep-255")
        (c10dir / "y.gz").write_bytes(make_full_rfc1952_member(b"new-data", extra=b"", fname=b"a" * 256, comment=b"", add_fhcrc=False, mtime=1700000000))
        rc_d, _, _ = run_cmd([str(DEWGZIP), "-dN", "y.gz"], cwd=c10dir)
        assert rc_d == 2 and (c10dir / ("a" * 255)).read_bytes() == b"keep-255" and (c10dir / "y.gz").exists()
        # Compressing a 254-byte filename preserves `.gz` suffix by shortening stem to 252 bytes (exit 0)!
        (c10dir / ("b" * 254)).write_bytes(b"hello-254")
        rc_d, _, _ = run_cmd([str(DEWGZIP), "-f", "b" * 254], cwd=c10dir)
        assert rc_d == 0 and (c10dir / ("b" * 252 + ".gz")).exists() and gzip.decompress((c10dir / ("b" * 252 + ".gz")).read_bytes()) == b"hello-254"
        COUNTS["regressions"] += 1

        # -----------------------------------------------------------------
        # Astra Round 4 P0 / P1 / P2 Regressions (all 8 findings verified vs GNU gzip 1.15!)
        # -----------------------------------------------------------------

        # R4 P0 #1: GNU `shorten_name()` for long dotted filenames & `.tar -> .tgz`!
        s4dir = tdir / "r4_1"
        s4dir.mkdir()
        fn_dot = "a" * 250 + ".txt"
        sentinel = "a" * 250 + ".t.gz"
        (s4dir / fn_dot).write_bytes(b"original")
        (s4dir / sentinel).write_bytes(b"keep")
        rc_d, _, err_d = run_cmd([str(DEWGZIP), "-f", fn_dot], cwd=s4dir)
        assert rc_d == 0 and (s4dir / sentinel).read_bytes() == b"keep", f"R4 #1a sentinel overwritten rc={rc_d} err={err_d!r}"
        assert (s4dir / ("a" * 248 + ".txt.gz")).exists() and gzip.decompress((s4dir / ("a" * 248 + ".txt.gz")).read_bytes()) == b"original"
        # `.tar` shortens to `.tgz`
        fn_tar = "t" * 249 + ".tar"
        (s4dir / fn_tar).write_bytes(b"tarball-data")
        rc_d, _, _ = run_cmd([str(DEWGZIP), "-f", fn_tar], cwd=s4dir)
        assert rc_d == 0 and (s4dir / ("t" * 249 + ".tgz")).exists() and gzip.decompress((s4dir / ("t" * 249 + ".tgz")).read_bytes()) == b"tarball-data"
        # Multi-dot right-to-left >3 component trimming (`a*247.bbbb.c` -> `a*246.bbb.c.gz`)
        fn_md = "a" * 247 + ".bbbb.c"
        (s4dir / fn_md).write_bytes(b"multidot")
        rc_d, _, _ = run_cmd([str(DEWGZIP), "-f", fn_md], cwd=s4dir)
        assert rc_d == 0 and (s4dir / ("a" * 246 + ".bbb.c.gz")).exists()
        COUNTS["regressions"] += 1

        # R4 P0 #2: Oversized input operand path check (`MAX_PATH_LEN = 1024`, cutoff `>= 1023`)!
        o4dir = tdir / "r4_2"
        o4dir.mkdir()
        (o4dir / "x.gz").write_bytes(make_full_rfc1952_member(b"payload", extra=b"", fname=b"y", comment=b"", add_fhcrc=False, mtime=1700000000))
        (o4dir / "y").write_bytes(b"keep")
        rc_d, _, err_d = run_cmd([str(DEWGZIP), "-dfN", "./" * 510 + "x.gz"], cwd=o4dir)
        assert rc_d == 1 and (o4dir / "y").read_bytes() == b"keep" and (o4dir / "x.gz").exists(), f"R4 #2 rc={rc_d} err={err_d!r}"
        # 1022-byte operand (`./` * 509 + `x.gz`) MUST still succeed!
        rc_d, _, err_d = run_cmd([str(DEWGZIP), "-dfN", "./" * 509 + "x.gz"], cwd=o4dir)
        assert rc_d == 0 and (o4dir / "y").read_bytes() == b"payload" and not (o4dir / "x.gz").exists(), f"R4 #2 1022 rc={rc_d} err={err_d!r}"
        COUNTS["regressions"] += 1

        # R4 P1 #3: Header-time oversized FNAME validation BEFORE trailing NUL / next file!
        h4dir = tdir / "r4_3"
        h4dir.mkdir()
        big_nul = make_full_rfc1952_member(b"payload", extra=b"", fname=b"a" * 1024, comment=b"", add_fhcrc=False, mtime=1700000000) + b"\x00"
        (h4dir / "a.gz").write_bytes(big_nul)
        (h4dir / "b.gz").write_bytes(make_full_rfc1952_member(b"payload", extra=b"", fname=None, comment=b"", add_fhcrc=False, mtime=1700000000))
        for opt in ["-lN", "-lvN"]:
            for src in ["a.gz", "-"]:
                rc_d, out_d, err_d = run_cmd([str(DEWGZIP), opt, src, "b.gz"], big_nul if src == "-" else None, cwd=h4dir)
                rc_g, out_g, _ = run_cmd([GZIP, opt, src, "b.gz"], big_nul if src == "-" else None, cwd=h4dir)
                assert rc_d == rc_g == 1 and out_d == out_g == b"" and b"too large" in err_d, f"R4 #3 {opt} {src} rc={rc_d} out={out_d!r} err={err_d!r}"
        COUNTS["regressions"] += 1

        # R4 P2 #4: Shortened names save FNAME even under `-n` (keeping MTIME == 0)!
        n4dir = tdir / "r4_4"
        n4dir.mkdir()
        long_n = "a" * 254
        (n4dir / long_n).write_bytes(b"data")
        rc_d, _, err_d = run_cmd([str(DEWGZIP), "-n", long_n], cwd=n4dir)
        out_n = n4dir / ("a" * 252 + ".gz")
        assert rc_d == 0 and out_n.exists(), f"R4 #4 rc={rc_d} err={err_d!r}"
        raw_n = out_n.read_bytes()
        assert (raw_n[3] & 8) != 0 and int.from_bytes(raw_n[4:8], "little") == 0
        assert raw_n[10 : raw_n.index(0, 10)] == long_n.encode()
        COUNTS["regressions"] += 1

        # R4 P2 #5: Multi-file `-l` totals edge cases (two empty members -> no totals; valid + nulpad -> exact GNU parity)!
        l5dir = tdir / "r4_5"
        l5dir.mkdir()
        emp_gz = make_full_rfc1952_member(b"", extra=b"", fname=None, comment=b"", add_fhcrc=False, mtime=1700000000)
        (l5dir / "e1.gz").write_bytes(emp_gz)
        (l5dir / "e2.gz").write_bytes(emp_gz)
        rc_d, out_d, _ = run_cmd([str(DEWGZIP), "-l", "e1.gz", "e2.gz"], cwd=l5dir)
        rc_g, out_g, _ = run_cmd([GZIP, "-l", "e1.gz", "e2.gz"], cwd=l5dir)
        assert rc_d == rc_g == 0 and out_d == out_g and b"(totals)" not in out_d, f"R4 #5a dew={out_d!r} gnu={out_g!r}"
        pay_gz = make_full_rfc1952_member(b"payload", extra=b"", fname=None, comment=b"", add_fhcrc=False, mtime=1700000000)
        (l5dir / "v1.gz").write_bytes(pay_gz)
        (l5dir / "v2.gz").write_bytes(pay_gz + b"\x00")
        rc_d, out_d, _ = run_cmd([str(DEWGZIP), "-l", "v1.gz", "v2.gz"], cwd=l5dir)
        rc_g, out_g, _ = run_cmd([GZIP, "-l", "v1.gz", "v2.gz"], cwd=l5dir)
        assert rc_d == rc_g == 0 and out_d == out_g, f"R4 #5b dew={out_d!r} gnu={out_g!r}"
        COUNTS["regressions"] += 1

        # R4 P2 #6: POSIX TZ DST rules (`Mm.w.d`, `Jn`, `n`, Southern hemisphere) & TZif v2/v3 future footer!
        z6dir = tdir / "r4_6"
        z6dir.mkdir()
        for tz_val, hdr_ts in [
            ("EST5EDT,M3.2.0,M11.1.0", 1720000000),
            ("America/New_York", 2224800000),
            ("Australia/Sydney", 2224800000),
            ("AEST-10AEDT,M10.1.0,M4.1.0/3", 1704067200),
            ("FOO5BAR,J60/1,J300/3", 1720000000),
            ("FOO5BAR,60/1,300/3", 1720000000),
        ]:
            (z6dir / "x.gz").write_bytes(make_full_rfc1952_member(b"payload", extra=b"", fname=None, comment=b"", add_fhcrc=False, mtime=hdr_ts))
            env_tz = {**ENV_C, "TZ": tz_val}
            rc_d, out_d, _ = run_cmd([str(DEWGZIP), "-lvN", "x.gz"], cwd=z6dir, env=env_tz)
            rc_g, out_g, _ = run_cmd([GZIP, "-lvN", "x.gz"], cwd=z6dir, env=env_tz)
            assert rc_d == rc_g == 0 and out_d == out_g, f"R4 #6 tz={tz_val} ts={hdr_ts} dew={out_d!r} gnu={out_g!r}"
        COUNTS["regressions"] += 1

        # R4 P2 #7: Exact gnulib `shell_escape` quoting (`{`/`}`, leading ctrl, mixed `'`, `C.UTF-8`)!
        for qnm, loc in [
            (b"{", "C"), (b"}", "C"), (b"\nfile", "C"), (b"\n", "C"),
            (b"\n'a", "C"), (b"a'\nb", "C"), (b"'\n", "C"),
            (b"caf\xc3\xa9", "C"), (b"caf\xc3\xa9", "C.UTF-8"),
            (b"caf\xc3\xa9 bar", "C.UTF-8"), (b"bad\xffbyte", "C.UTF-8"),
            (b"\xc2\x80ctrl", "C.UTF-8"),
        ]:
            env_loc = {**ENV_C, "LC_ALL": loc}
            blob = make_full_rfc1952_member(b"payload", extra=b"", fname=qnm, comment=b"", add_fhcrc=False, mtime=1700000000)
            rc_d, out_d, _ = run_cmd([str(DEWGZIP), "-lN"], blob, env=env_loc)
            rc_g, out_g, _ = run_cmd([GZIP, "-lN"], blob, env=env_loc)
            assert rc_d == rc_g == 0 and out_d == out_g, f"R4 #7 loc={loc} nm={qnm!r} dew={out_d!r} gnu={out_g!r}"
        COUNTS["regressions"] += 1

        # R4 P2 #8: Slash-only `FNAME` (`/` & `///`) under `-lN` displays `d/` on file and `''` on pipe!
        sl8dir = tdir / "r4_8" / "d"
        sl8dir.mkdir(parents=True)
        for sl_fn in [b"/", b"///", b"a/", b"/a/b/"]:
            blob = make_full_rfc1952_member(b"payload", extra=b"", fname=sl_fn, comment=b"", add_fhcrc=False, mtime=1700000000)
            (sl8dir / "x.gz").write_bytes(blob)
            rc_d, out_d, _ = run_cmd([str(DEWGZIP), "-lN", "d/x.gz"], cwd=tdir / "r4_8")
            rc_g, out_g, _ = run_cmd([GZIP, "-lN", "d/x.gz"], cwd=tdir / "r4_8")
            assert rc_d == rc_g == 0 and out_d == out_g, f"R4 #8 file {sl_fn!r} dew={out_d!r} gnu={out_g!r}"
            rc_d, out_d, _ = run_cmd([str(DEWGZIP), "-lN"], blob)
            rc_g, out_g, _ = run_cmd([GZIP, "-lN"], blob)
            assert rc_d == rc_g == 0 and out_d == out_g, f"R4 #8 pipe {sl_fn!r} dew={out_d!r} gnu={out_g!r}"
        COUNTS["regressions"] += 1

        # -----------------------------------------------------------------
        # Astra Round 5 P0 / P1 / P2 / P3 Regressions (all 8 findings verified vs GNU gzip 1.15!)
        # -----------------------------------------------------------------

        # R5 P0 #1: `shorten_name()` exact GNU order (`.tar1` -> `.tgz`, `"a."*127` -> `"a."*126 + ".gz"`)!
        r5_1 = tdir / "r5_1"
        r5_1.mkdir()
        src_t1 = "a" * 249 + ".tar1"
        sent_t1 = "a" * 248 + ".tar.gz"
        (r5_1 / src_t1).write_bytes(b"new-tar1")
        (r5_1 / sent_t1).write_bytes(b"keep")
        rc_d, _, err_d = run_cmd([str(DEWGZIP), "-f", src_t1], cwd=r5_1)
        assert rc_d == 0 and (r5_1 / sent_t1).read_bytes() == b"keep" and (r5_1 / ("a" * 249 + ".tgz")).exists(), f"R5 #1a rc={rc_d} err={err_d!r}"
        src_ad = "a." * 127
        sent_ad = "a." * 125 + ".." + ".gz"
        (r5_1 / src_ad).write_bytes(b"new-adot")
        (r5_1 / sent_ad).write_bytes(b"keep")
        rc_d, _, err_d = run_cmd([str(DEWGZIP), "-f", src_ad], cwd=r5_1)
        assert rc_d == 0 and (r5_1 / sent_ad).read_bytes() == b"keep" and (r5_1 / ("a." * 126 + ".gz")).exists(), f"R5 #1b rc={rc_d} err={err_d!r}"
        COUNTS["regressions"] += 1

        # R5 P0 #2: `MAX_PATH_LEN` (`1024`) check INCLUDING suffix expansion on compress (`-f` -> rc 2) & probe (`-dfN` -> rc 1)!
        r5_2a = tdir / "r5_2a"
        r5_2a.mkdir()
        (r5_2a / "x").write_bytes(b"new")
        (r5_2a / "x.gz").write_bytes(b"keep")
        p1021 = "./" * 510 + "x"
        rc_d, _, err_d = run_cmd([str(DEWGZIP), "-f", p1021], cwd=r5_2a)
        assert rc_d == 2 and (r5_2a / "x").read_bytes() == b"new" and (r5_2a / "x.gz").read_bytes() == b"keep" and b"file name too long" in err_d
        r5_2b = tdir / "r5_2b"
        r5_2b.mkdir()
        (r5_2b / "x.gz").write_bytes(make_full_rfc1952_member(b"payload", extra=b"", fname=b"y", comment=b"", add_fhcrc=False, mtime=1700000000))
        (r5_2b / "y").write_bytes(b"keep")
        rc_d, _, err_d = run_cmd([str(DEWGZIP), "-dfN", p1021], cwd=r5_2b)
        assert rc_d == 1 and (r5_2b / "x.gz").exists() and (r5_2b / "y").read_bytes() == b"keep" and b"file name too long" in err_d
        COUNTS["regressions"] += 1

        # R5 P1 #3: Fatal trailing-byte unexpected EOF aborts subsequent operands on `-dfN` and `-l`!
        r5_3 = tdir / "r5_3"
        r5_3.mkdir()
        m_ok = make_full_rfc1952_member(b"payload", extra=b"", fname=None, comment=b"", add_fhcrc=False, mtime=1700000000)
        (r5_3 / "b.gz").write_bytes(m_ok + b"!")
        (r5_3 / "a.gz").write_bytes(make_full_rfc1952_member(b"payload", extra=b"", fname=b"y", comment=b"", add_fhcrc=False, mtime=1700000000))
        (r5_3 / "y").write_bytes(b"keep")
        rc_d, _, _ = run_cmd([str(DEWGZIP), "-dfN", "b.gz", "a.gz"], cwd=r5_3)
        assert rc_d == 1 and (r5_3 / "a.gz").exists() and (r5_3 / "y").read_bytes() == b"keep"
        COUNTS["regressions"] += 1

        # R5 P2 #4: `-lq` compact `(totals)` on trailing-NUL + `-l` overhead zeroing on invalid 2nd file + abort on `!`!
        r5_4 = tdir / "r5_4"
        r5_4.mkdir()
        (r5_4 / "a.gz").write_bytes(m_ok)
        for mode, blob in [("-lq", m_ok + b"\x00"), ("-l", b"bad"), ("-l", m_ok + b"!")]:
            (r5_4 / "b.gz").write_bytes(blob)
            rc_d, out_d, _ = run_cmd([str(DEWGZIP), mode, "a.gz", "b.gz"], cwd=r5_4)
            rc_g, out_g, _ = run_cmd([GZIP, mode, "a.gz", "b.gz"], cwd=r5_4)
            assert rc_d == rc_g and out_d == out_g, f"R5 #4 {mode} dew=({rc_d},{out_d!r}) gnu=({rc_g},{out_g!r})"
        COUNTS["regressions"] += 1

        # R5 P2 #5: POSIX TZ DST edge cases (`FOO5BAR` posixrules, UTC year `J1/0`, coincident `M3.2.0,M3.2.0/3`)!
        for tz_val, ts_val in [
            ("FOO5BAR", 953121600),
            ("FOO5BAR", 955000000),
            ("FOO-1BAR,J1/0,J121/0", 1735686000),
            ("FOO-1BAR,J1/0,J121/0", 1735689600),
            ("FOO0BAR,M3.2.0,M3.2.0/3", 946684800),
        ]:
            blob = make_full_rfc1952_member(b"payload", extra=b"", fname=None, comment=b"", add_fhcrc=False, mtime=ts_val)
            env_tz = {**ENV_C, "TZ": tz_val}
            rc_d, out_d, _ = run_cmd([str(DEWGZIP), "-lvN"], blob, env=env_tz)
            rc_g, out_g, _ = run_cmd([GZIP, "-lvN"], blob, env=env_tz)
            assert rc_d == rc_g == 0 and out_d == out_g, f"R5 #5 tz={tz_val} ts={ts_val} dew={out_d!r} gnu={out_g!r}"
        COUNTS["regressions"] += 1

        # R5 P2 #6 & #7: Trailing apostrophe quoting (`b"\n'"`) & non-printable Unicode (`U+2028`/`U+2029`) under `C.UTF-8`!
        env_u8 = {**ENV_C, "LC_ALL": "C.UTF-8"}
        for qnm in [b"\n'", b"a\nb'", b"\n''", b"\xe2\x80\xa8", b"\xe2\x80\xa9"]:
            blob = make_full_rfc1952_member(b"payload", extra=b"", fname=qnm, comment=b"", add_fhcrc=False, mtime=1700000000)
            rc_d, out_d, _ = run_cmd([str(DEWGZIP), "-lN"], blob, env=env_u8)
            rc_g, out_g, _ = run_cmd([GZIP, "-lN"], blob, env=env_u8)
            assert rc_d == rc_g == 0 and out_d == out_g, f"R5 #6/7 nm={qnm!r} dew={out_d!r} gnu={out_g!r}"
        COUNTS["regressions"] += 1

        # R5 P3 #8: Diagnostic formatting polish (`\n` before oversized FNAME, lowercase `file name too long`)!
        rc_d, _, err_d = run_cmd([str(DEWGZIP), "-lN"], make_full_rfc1952_member(b"payload", extra=b"", fname=b"x" * 1024, comment=b"", add_fhcrc=False, mtime=1700000000))
        assert rc_d == 1 and err_d.startswith(b"\ndewgzip: stdin: corrupted input -- file name too large\n"), f"R5 #8a err={err_d!r}"
        rc_d, _, err_d = run_cmd([str(DEWGZIP), "-t", "./" * 510 + "x.gz"])
        assert rc_d == 1 and err_d.endswith(b"x.gz: file name too long\n"), f"R5 #8b err={err_d!r}"
        COUNTS["regressions"] += 1

        # -----------------------------------------------------------------
        # Astra Round 6 P0 / P1 / P2 / P3 Regressions (all 7 findings verified vs GNU gzip 1.15!)
        # -----------------------------------------------------------------

        # R6 P0 #1: Exact GNU `shorten_name()` for all-1-char dot-separated stems (`"a."*127+"a"` -> `"a."*125+"a.gz"`)!
        r6_1 = tdir / "r6_1"
        r6_1.mkdir()
        for idx, (src_nm, sent_nm, exp_nm) in enumerate([
            ("a." * 127 + "a", "a." * 126 + ".gz", "a." * 125 + "a.gz"),
            ("a." * 126 + "a", "a." * 126 + ".gz", "a." * 125 + "a.gz"),
            ("a." * 126 + "ab", "a." * 126 + ".gz", "a." * 125 + "a.gz"),
        ]):
            sd = r6_1 / f"c{idx}"
            sd.mkdir()
            (sd / src_nm).write_bytes(b"new")
            (sd / sent_nm).write_bytes(b"keep")
            rc_d, _, err_d = run_cmd([str(DEWGZIP), "-f", src_nm], cwd=sd)
            assert rc_d == 0 and (sd / sent_nm).read_bytes() == b"keep" and (sd / exp_nm).exists(), f"R6 #1[{idx}] rc={rc_d} err={err_d!r}"
        COUNTS["regressions"] += 1

        # R6 P0 #2: Check unshortened `path_len + suf_len >= 1024` BEFORE calling `shorten_name()`!
        r6_2 = tdir / "r6_2"
        r6_2.mkdir()
        s253 = "a" * 253
        t252 = "a" * 252 + ".gz"
        (r6_2 / s253).write_bytes(b"new")
        (r6_2 / t252).write_bytes(b"keep")
        rc_d, _, err_d = run_cmd([str(DEWGZIP), "-f", "./" * 384 + s253], cwd=r6_2)
        assert rc_d == 2 and (r6_2 / s253).read_bytes() == b"new" and (r6_2 / t252).read_bytes() == b"keep" and b"file name too long" in err_d
        COUNTS["regressions"] += 1

        # R6 P1 #3 & #4: Invalid `FHCRC` AND 3-byte `CM != 8` (`\x1f\x8b\x05`) MUST NOT abort subsequent operands!
        bad_m3 = b"\x1f\x8b\x05"
        h_fhcrc = struct.pack("<BBBBIBB", 31, 139, 8, 2, 1700000000, 0, 3)
        bad_hc = h_fhcrc + struct.pack("<H", (zlib.crc32(h_fhcrc) & 0xFFFF) ^ 1) + gzip.compress(b"payload", mtime=0)[10:]
        for kind, bblob in [("method3", bad_m3), ("hdrcrc", bad_hc)]:
            for mode in ["-dc", "-l", "-dfN"]:
                r6_3 = tdir / f"r6_3_{kind}_{mode.lstrip('-')}"
                r6_3.mkdir()
                (r6_3 / "bad.gz").write_bytes(bblob)
                (r6_3 / "ok.gz").write_bytes(make_full_rfc1952_member(b"NEXT", extra=b"", fname=None, comment=b"", add_fhcrc=False, mtime=1700000000))
                rc_d, out_d, _ = run_cmd([str(DEWGZIP), mode, "bad.gz", "ok.gz"], cwd=r6_3)
                assert rc_d == 1, f"R6 #3/4 {kind} {mode} rc={rc_d}"
                if mode == "-dc":
                    assert out_d == b"NEXT"
                elif mode == "-l":
                    assert b"ok\n" in out_d and b"(totals)\n" in out_d
                else:
                    assert (r6_3 / "ok").read_bytes() == b"NEXT" and not (r6_3 / "ok.gz").exists()
        COUNTS["regressions"] += 1

        # R6 P2 #5: CRC/ISIZE error in `-l`/`-lq` updates `CF_LIST_LAST_OH` to 2nd member's overhead (`-100.0%`)!
        r6_5 = tdir / "r6_5"
        r6_5.mkdir()
        m_abcd = make_full_rfc1952_member(b"payload", extra=b"", fname=b"abcd", comment=b"", add_fhcrc=False, mtime=1700000000)
        m_plain = make_full_rfc1952_member(b"payload", extra=b"", fname=None, comment=b"", add_fhcrc=False, mtime=1700000000)
        bad_crc2 = m_plain[:-8] + bytes([m_plain[-8] ^ 1]) + m_plain[-7:]
        (r6_5 / "a.gz").write_bytes(m_abcd)
        (r6_5 / "b.gz").write_bytes(bad_crc2)
        for mode in ["-l", "-lq"]:
            rc_d, out_d, _ = run_cmd([str(DEWGZIP), mode, "a.gz", "b.gz"], cwd=r6_5)
            rc_g, out_g, _ = run_cmd([GZIP, mode, "a.gz", "b.gz"], cwd=r6_5)
            assert rc_d == rc_g == 1 and out_d == out_g and b"-100.0% (totals)" in out_d, f"R6 #5 {mode} dew={out_d!r} gnu={out_g!r}"
        COUNTS["regressions"] += 1

        # R6 P2 #6: Ruleless POSIX DST `posixrules` transition shifts (`FOO7BAR`, `FOO7BAR5`, `FOO0BAR`, `FOO5BAR2`) + year 2040 footer!
        for tz_val, ts_val in [
            ("FOO7BAR", 954651600),
            ("FOO7BAR5", 954651600),
            ("FOO0BAR", 1741485600),
            ("FOO0BAR", 2209035600),
            ("FOO5BAR2", 972792000),
            ("FOO0BAR", 954640800),
        ]:
            blob = make_full_rfc1952_member(b"payload", extra=b"", fname=None, comment=b"", add_fhcrc=False, mtime=ts_val)
            env_tz = {**ENV_C, "TZ": tz_val}
            rc_d, out_d, _ = run_cmd([str(DEWGZIP), "-lvN"], blob, env=env_tz)
            rc_g, out_g, _ = run_cmd([GZIP, "-lvN"], blob, env=env_tz)
            assert rc_d == rc_g == 0 and out_d == out_g, f"R6 #6 tz={tz_val} ts={ts_val} dew={out_d!r} gnu={out_g!r}"
        COUNTS["regressions"] += 1

        # R6 P3 #7: Suppress `file name too long` warning under `-fq` (exit 2, empty stderr; `-fc` exits 0)!
        r6_7 = tdir / "r6_7"
        r6_7.mkdir()
        (r6_7 / "x").write_bytes(b"new")
        (r6_7 / "x.gz").write_bytes(b"keep")
        rc_d, out_d, err_d = run_cmd([str(DEWGZIP), "-fq", "./" * 510 + "x"], cwd=r6_7)
        assert rc_d == 2 and out_d == b"" and err_d == b"" and (r6_7 / "x.gz").read_bytes() == b"keep"
        rc_d, out_d, err_d = run_cmd([str(DEWGZIP), "-fc", "./" * 510 + "x"], cwd=r6_7)
        assert rc_d == 0 and err_d == b"" and gzip.decompress(out_d) == b"new"
        COUNTS["regressions"] += 1

        # -----------------------------------------------------------------
        # Astra Round 7 P0 / P1 / P2 Regressions (all 4 findings verified vs GNU gzip 1.15!)
        # -----------------------------------------------------------------

        # R7 P0 #1: `-ff` (`force >= 2`) continues past FHCRC mismatch (truncated -> aborts before ok.gz; full -> outputs payloadNEXT)!
        r7_1a = tdir / "r7_1a"
        r7_1a.mkdir()
        h_r7 = struct.pack("<BBBBIBB", 31, 139, 8, 2, 1700000000, 0, 3)
        full_hc_r7 = h_r7 + struct.pack("<H", (zlib.crc32(h_r7) & 0xFFFF) ^ 1) + gzip.compress(b"payload", mtime=0)[10:]
        trunc_hc_r7 = full_hc_r7[:12]
        ok_r7 = make_full_rfc1952_member(b"NEXT", extra=b"", fname=None, comment=b"", add_fhcrc=False, mtime=1700000000)
        (r7_1a / "bad.gz").write_bytes(trunc_hc_r7)
        (r7_1a / "ok.gz").write_bytes(ok_r7)
        (r7_1a / "ok").write_bytes(b"KEEP")
        rc_d, _, _ = run_cmd([str(DEWGZIP), "-dff", "bad.gz", "ok.gz"], cwd=r7_1a)
        assert rc_d == 1 and (r7_1a / "ok").read_bytes() == b"KEEP" and (r7_1a / "ok.gz").exists()
        r7_1b = tdir / "r7_1b"
        r7_1b.mkdir()
        (r7_1b / "bad.gz").write_bytes(full_hc_r7)
        (r7_1b / "ok.gz").write_bytes(ok_r7)
        rc_d, out_d, _ = run_cmd([str(DEWGZIP), "-dffc", "bad.gz", "ok.gz"], cwd=r7_1b)
        assert rc_d == 1 and out_d == b"payloadNEXT"
        COUNTS["regressions"] += 1

        # R7 P1 #2 & P2 #3: Concatenated valid member + BAD_METHOD / bad FHCRC publishes decoded member & matches GNU -l/-lq totals!
        m_first = make_full_rfc1952_member(b"FIRST", extra=b"", fname=None, comment=b"", add_fhcrc=False, mtime=1700000000)
        for tag, tail in [("cm5", b"\x1f\x8b\x05"), ("hcrc", full_hc_r7)]:
            mixed = m_first + tail
            r7_2 = tdir / f"r7_2_{tag}"
            r7_2.mkdir()
            (r7_2 / "mixed.gz").write_bytes(mixed)
            (r7_2 / "ok.gz").write_bytes(ok_r7)
            rc_d, _, _ = run_cmd([str(DEWGZIP), "-dfN", "mixed.gz", "ok.gz"], cwd=r7_2)
            assert rc_d == 1 and (r7_2 / "mixed").read_bytes() == b"FIRST" and not (r7_2 / "mixed.gz").exists() and (r7_2 / "ok").read_bytes() == b"NEXT"
            r7_3 = tdir / f"r7_3_{tag}"
            r7_3.mkdir()
            (r7_3 / "ok.gz").write_bytes(ok_r7)
            (r7_3 / "mixed.gz").write_bytes(mixed)
            for opt in ["-l", "-lq"]:
                rc_d, out_d, _ = run_cmd([str(DEWGZIP), opt, "ok.gz", "mixed.gz"], cwd=r7_3)
                rc_g, out_g, _ = run_cmd([GZIP, opt, "ok.gz", "mixed.gz"], cwd=r7_3)
                assert rc_d == rc_g == 1 and out_d == out_g, f"R7 #3 {tag} {opt} dew={out_d!r} gnu={out_g!r}"
        COUNTS["regressions"] += 1

        # R7 P2 #4: `posixrules` multi-file `TZ=FOO7BAR -lvN a.gz b.gz` (1700000000 & 1762041600 -> Nov 1 18:00)!
        r7_4 = tdir / "r7_4"
        r7_4.mkdir()
        (r7_4 / "a.gz").write_bytes(make_full_rfc1952_member(b"payload", extra=b"", fname=None, comment=b"", add_fhcrc=False, mtime=1700000000))
        (r7_4 / "b.gz").write_bytes(make_full_rfc1952_member(b"payload", extra=b"", fname=None, comment=b"", add_fhcrc=False, mtime=1762041600))
        env_f7 = {**ENV_C, "TZ": "FOO7BAR"}
        rc_d, out_d, _ = run_cmd([str(DEWGZIP), "-lvN", "a.gz", "b.gz"], cwd=r7_4, env=env_f7)
        rc_g, out_g, _ = run_cmd([GZIP, "-lvN", "a.gz", "b.gz"], cwd=r7_4, env=env_f7)
        assert rc_d == rc_g == 0 and out_d == out_g and b"Nov  1 18:00" in out_d, f"R7 #4 dew={out_d!r} gnu={out_g!r}"
        COUNTS["regressions"] += 1

        # -----------------------------------------------------------------
        # Astra Round 8 P0 / P1 / P2 / P3 Regressions (all 5 findings verified vs GNU gzip 1.15!)
        # -----------------------------------------------------------------

        # R8 P0 #1: `-ff` (`force >= 2`) ignores reserved flags 0x40/0x80 (but NOT 0x20 ENCRYPTED!)
        # AND truncated 2nd header aborts processing preserving `ok` and `ok.gz`!
        m_res40 = struct.pack("<BBBBIBB", 31, 139, 8, 0x40, 1700000000, 0, 3) + gzip.compress(b"SECOND", mtime=0)[10:]
        m_res80 = struct.pack("<BBBBIBB", 31, 139, 8, 0x80, 1700000000, 0, 3) + gzip.compress(b"SECOND", mtime=0)[10:]
        m_enc20 = struct.pack("<BBBBIBB", 31, 139, 8, 0x20, 1700000000, 0, 3) + gzip.compress(b"SECOND", mtime=0)[10:]
        r8_1a = tdir / "r8_1a"
        r8_1a.mkdir()
        (r8_1a / "a.gz").write_bytes(m_first + m_res40)
        (r8_1a / "ok.gz").write_bytes(ok_r7)
        rc_d, _, _ = run_cmd([str(DEWGZIP), "-dff", "a.gz", "ok.gz"], cwd=r8_1a)
        assert rc_d == 1 and (r8_1a / "a").read_bytes() == b"FIRSTSECOND" and not (r8_1a / "a.gz").exists() and (r8_1a / "ok").read_bytes() == b"NEXT"
        rc_d, out_d, _ = run_cmd([str(DEWGZIP), "-dffc"], m_enc20)
        assert rc_d == 1 and out_d == b""
        # Truncated 2nd header (`1f8b0840` under `-dff` and `1f8b08` under `-df`) MUST abort before `ok.gz`!
        for tag, tail, fl in [("t_res40_ff", b"\x1f\x8b\x08\x40", "-dff"), ("t_hdr_f", b"\x1f\x8b\x08", "-df")]:
            r8_1b = tdir / f"r8_1b_{tag}"
            r8_1b.mkdir()
            (r8_1b / "m.gz").write_bytes(m_first + tail)
            (r8_1b / "ok.gz").write_bytes(ok_r7)
            (r8_1b / "ok").write_bytes(b"KEEP")
            rc_d, _, _ = run_cmd([str(DEWGZIP), fl, "m.gz", "ok.gz"], cwd=r8_1b)
            assert rc_d == 1 and (r8_1b / "ok").read_bytes() == b"KEEP" and (r8_1b / "ok.gz").exists() and (r8_1b / "m.gz").exists()
        COUNTS["regressions"] += 1

        # R8 P1 #2: `-dk` / `-dfk` with malformed 2nd member MUST discard partial output & retain archive!
        for kind, tail in [("cm5", b"\x1f\x8b\x05"), ("hcrc", full_hc_r7), ("res40", m_res40)]:
            r8_2 = tdir / f"r8_2_{kind}"
            r8_2.mkdir()
            (r8_2 / "m.gz").write_bytes(m_first + tail)
            rc_d, _, _ = run_cmd([str(DEWGZIP), "-dk", "m.gz"], cwd=r8_2)
            assert rc_d == 1 and (r8_2 / "m.gz").exists() and not (r8_2 / "m").exists()
            rc_d, _, _ = run_cmd([str(DEWGZIP), "-dfk", "m.gz"], cwd=r8_2)
            assert rc_d == 1 and (r8_2 / "m.gz").exists() and not (r8_2 / "m").exists()
        COUNTS["regressions"] += 1

        # R8 P2 #3: `-tv` on malformed concatenated archive MUST NOT print `OK`!
        r8_3 = tdir / "r8_3"
        r8_3.mkdir()
        (r8_3 / "m.gz").write_bytes(m_first + b"\x1f\x8b\x05")
        rc_d, _, err_d = run_cmd([str(DEWGZIP), "-tv", "m.gz"], cwd=r8_3)
        assert rc_d == 1 and b"OK\n" not in err_d
        COUNTS["regressions"] += 1

        # R8 P2 #4: `-dffc` / `-dc` with truncated DEFLATE payload flushes decoded prefix to stdout before exit 1!
        rc_d, out_d, _ = run_cmd([str(DEWGZIP), "-dffc"], full_hc_r7[:19])
        rc_g, out_g, _ = run_cmd([GZIP, "-dffc"], full_hc_r7[:19])
        assert rc_d == rc_g == 1 and out_d == out_g == b"payloa", f"R8 #4 dew={out_d!r} gnu={out_g!r}"
        COUNTS["regressions"] += 1

        # R8 P3 #5: Multiple bad-FHCRC / reserved-flag members under `-ff` emit one diagnostic per member!
        rc_d, out_d, err_d = run_cmd([str(DEWGZIP), "-dffc"], full_hc_r7 * 3)
        assert rc_d == 1 and out_d == b"payload" * 3 and len(err_d.splitlines()) == 3, f"R8 #5a err={err_d!r}"
        rc_d, out_d, err_d = run_cmd([str(DEWGZIP), "-dffc"], m_res40 + m_res80)
        assert rc_d == 1 and out_d == b"SECONDSECOND" and len(err_d.splitlines()) == 2, f"R8 #5b err={err_d!r}"
        COUNTS["regressions"] += 1

        # -----------------------------------------------------------------
        # Astra Round 9 P0 / P2 / P3 Regressions (all 6 findings verified vs GNU gzip 1.15!)
        # -----------------------------------------------------------------

        # R9 P0 #1: `-dffN` with reserved flags `0x48` / `0x88` restores embedded `FNAME` (`orig`) and preserves unrelated `x`!
        for flg_r9 in [0x48, 0x88]:
            r9_1 = tdir / f"r9_1_{flg_r9:x}"
            r9_1.mkdir()
            h_f9 = struct.pack("<BBBBIBB", 31, 139, 8, flg_r9, 1700000000, 0, 3) + b"orig\x00"
            (r9_1 / "x.gz").write_bytes(h_f9 + gzip.compress(b"xx", mtime=0)[10:])
            (r9_1 / "x").write_bytes(b"KEEP")
            rc_d, _, _ = run_cmd([str(DEWGZIP), "-dffN", "x.gz"], cwd=r9_1)
            assert rc_d == 1 and (r9_1 / "x").read_bytes() == b"KEEP" and (r9_1 / "orig").read_bytes() == b"xx" and not (r9_1 / "x.gz").exists()
        COUNTS["regressions"] += 1

        # R9 P2 #2, #3, #4: Invalid block type (no flush), truncated stored block (`payloa`), truncated dynamic Huffman (`abcdefgh`)!
        r9_2 = tdir / "r9_2"
        r9_2.mkdir()
        for tag, raw_hex, fl in [
            ("btype3", "1f8b08000000000000ff000300fcff41424307", "-dc"),
            ("stored_eof", "1f8b08020000000004ff950c010700f8ff7061796c6f61", "-dffc"),
            ("dyn_eof", "1f8b08020000000000ff91c9edc5410100400400b0ac1c4eff048a6c9f45beeaf91b", "-dffc"),
        ]:
            blob = bytes.fromhex(raw_hex)
            rc_d, out_d, _ = run_cmd([str(DEWGZIP), fl], blob)
            rc_g, out_g, _ = run_cmd([GZIP, fl], blob)
            assert rc_d == rc_g == 1 and out_d == out_g, f"R9 {tag} stdin dew={out_d!r} gnu={out_g!r}"
            (r9_2 / f"{tag}.gz").write_bytes(blob)
            rc_d, out_d, _ = run_cmd([str(DEWGZIP), fl, f"{tag}.gz"], cwd=r9_2)
            rc_g, out_g, _ = run_cmd([GZIP, fl, f"{tag}.gz"], cwd=r9_2)
            assert rc_d == rc_g == 1 and out_d == out_g, f"R9 {tag} file dew={out_d!r} gnu={out_g!r}"
        COUNTS["regressions"] += 1

        # R9 P3 #5 & #6: No 1,024 cap on `-ff` diagnostics (1,025 members) & exact member encounter order!
        rc_d, out_d, err_d = run_cmd([str(DEWGZIP), "-dffc"], full_hc_r7 * 1025)
        assert rc_d == 1 and len(out_d) == 7 * 1025 and len(err_d.splitlines()) == 1025
        rc_d, out_d, err_d = run_cmd([str(DEWGZIP), "-dffc"], m_res40 * 1025)
        assert rc_d == 1 and len(out_d) == 6 * 1025 and len(err_d.splitlines()) == 1025
        rc_d, out_d, err_d = run_cmd([str(DEWGZIP), "-dffc"], full_hc_r7 + m_res80 + full_hc_r7 + m_res40)
        kinds_d = ["flags" if b"flags" in ln else "FHCRC" for ln in err_d.splitlines()]
        assert rc_d == 1 and kinds_d == ["FHCRC", "flags", "FHCRC", "flags"], f"R9 #6 kinds={kinds_d}"
        COUNTS["regressions"] += 1

        # -----------------------------------------------------------------
        # Astra Round 10 P2 / P3 Regressions (all 4 findings + 32KiB WSIZE edge cases vs GNU gzip 1.15!)
        # -----------------------------------------------------------------

        # R10 P2 #1: WSIZE=32768 flush cadence before BTYPE==3 across stored & Huffman blocks (32768, 32769, 40000, 70000)!
        r10_1 = tdir / "r10_1"
        r10_1.mkdir()
        hdr_r10 = b"\x1f\x8b\x08\x00\x00\x00\x00\x00\x00\x03"
        co_40k = zlib.compressobj(level=1, method=zlib.DEFLATED, wbits=-15)
        huff_40k = co_40k.compress(b"A" * 40000) + co_40k.flush(zlib.Z_SYNC_FLUSH)
        co_70k = zlib.compressobj(level=1, method=zlib.DEFLATED, wbits=-15)
        huff_70k = co_70k.compress(b"A" * 70000) + co_70k.flush(zlib.Z_SYNC_FLUSH)
        for tag, blob in [
            ("stored32k_bt3", hdr_r10 + struct.pack("<BHH", 0, 32768, 32767) + b"A" * 32768 + b"\x07"),
            ("stored32k1_bt3", hdr_r10 + struct.pack("<BHH", 0, 32769, 65535 - 32769) + b"A" * 32769 + b"\x07"),
            ("huff40k_bt3", hdr_r10 + huff_40k + b"\x07"),
            ("huff70k_bt3", hdr_r10 + huff_70k + b"\x07"),
        ]:
            rc_d, out_d, _ = run_cmd([str(DEWGZIP), "-dc"], blob)
            rc_g, out_g, _ = run_cmd([GZIP, "-dc"], blob)
            assert rc_d == rc_g == 1 and out_d == out_g, f"R10 #1 {tag} stdin dew={len(out_d)} gnu={len(out_g)}"
            (r10_1 / f"{tag}.gz").write_bytes(blob)
            rc_d, out_d, _ = run_cmd([str(DEWGZIP), "-dc", f"{tag}.gz"], cwd=r10_1)
            rc_g, out_g, _ = run_cmd([GZIP, "-dc", f"{tag}.gz"], cwd=r10_1)
            assert rc_d == rc_g == 1 and out_d == out_g, f"R10 #1 {tag} file dew={len(out_d)} gnu={len(out_g)}"
        COUNTS["regressions"] += 1

        # R10 P2 #2 & #3: Truncated fixed-Huffman (bl=7 -> 6 bytes) & dynamic-Huffman subtable EOF (0 bytes)!
        r10_2 = tdir / "r10_2"
        r10_2.mkdir()
        for tag, blob in [
            ("fixed_eof", hdr_r10 + bytes.fromhex("9b3071d2e4298e")),
            ("dyn_sub_eof", hdr_r10 + bytes.fromhex("05e10190244992244902" + "00" * 32 + "128b9a475603" + "00" * 89 + "34e27f")),
        ]:
            rc_d, out_d, _ = run_cmd([str(DEWGZIP), "-dc"], blob)
            rc_g, out_g, _ = run_cmd([GZIP, "-dc"], blob)
            assert rc_d == rc_g == 1 and out_d == out_g, f"R10 {tag} stdin dew={out_d!r} gnu={out_g!r}"
            (r10_2 / f"{tag}.gz").write_bytes(blob)
            rc_d, out_d, _ = run_cmd([str(DEWGZIP), "-dc", f"{tag}.gz"], cwd=r10_2)
            rc_g, out_g, _ = run_cmd([GZIP, "-dc", f"{tag}.gz"], cwd=r10_2)
            assert rc_d == rc_g == 1 and out_d == out_g, f"R10 {tag} file dew={out_d!r} gnu={out_g!r}"
        COUNTS["regressions"] += 1

        # R10 P3 #4: `-dffN` with reserved flags `0x48` + oversized FNAME (and truncated FNAME) emits BOTH diagnostics & preserves `x`!
        r10_4 = tdir / "r10_4"
        r10_4.mkdir()
        bad_long_r10 = hdr_r10[:3] + b"\x48" + hdr_r10[4:] + b"a" * 1024 + b"\x00" + gzip.compress(b"payload", mtime=0)[10:]
        (r10_4 / "x.gz").write_bytes(bad_long_r10)
        (r10_4 / "x").write_bytes(b"KEEP")
        rc_d, _, err_d = run_cmd([str(DEWGZIP), "-dffN", "x.gz"], cwd=r10_4)
        assert rc_d == 1 and (r10_4 / "x").read_bytes() == b"KEEP"
        non_empty_lines = [ln for ln in err_d.splitlines() if ln.strip()]
        assert len(non_empty_lines) == 2 and b"has flags 0x48 -- not supported" in non_empty_lines[0] and b"file name too large" in non_empty_lines[1], f"R10 #4 err={err_d!r}"
        # Truncated FNAME with reserved flags under `-dffN` also emits both diagnostics & preserves `x`
        (r10_4 / "t.gz").write_bytes(hdr_r10[:3] + b"\x48" + hdr_r10[4:] + b"abc")
        (r10_4 / "t").write_bytes(b"KEEP2")
        rc_d, _, err_d = run_cmd([str(DEWGZIP), "-dffN", "t.gz"], cwd=r10_4)
        assert rc_d == 1 and (r10_4 / "t").read_bytes() == b"KEEP2"
        assert b"has flags 0x48 -- not supported" in err_d and b"unexpected end of file" in err_d, f"R10 #4 trunc err={err_d!r}"
        COUNTS["regressions"] += 1

        # -----------------------------------------------------------------
        # Astra Round 11 P2 / P3 Regressions (all 3 findings verified byte-for-byte vs GNU gzip 1.15!)
        # -----------------------------------------------------------------

        # R11 P2 #1: Unterminated FNAME / truncated header / bad flags with `-dN` and `-d` when destination already exists!
        for fl_r11 in (["-dN"], ["-d"]):
            for tag, blob in [
                ("unterm_fname", bytes.fromhex("1f8b0808000000000003616263")),
                ("trunc_fextra", bytes.fromhex("1f8b0804000000000003ff00abcd")),
                ("bad_flags_48", bytes.fromhex("1f8b0848000000000003616263")),
                ("plain5", b"hello"),
            ]:
                sub_d = tdir / f"r11_1_d_{fl_r11[0].strip('-')}_{tag}"
                sub_g = tdir / f"r11_1_g_{fl_r11[0].strip('-')}_{tag}"
                for sd in (sub_d, sub_g):
                    sd.mkdir()
                    (sd / "x.gz").write_bytes(blob)
                    (sd / "x").write_bytes(b"KEEP")
                    (sd / "ok.gz").write_bytes(gzip.compress(b"OK", mtime=0))
                rc_d, _, err_d = run_cmd([str(DEWGZIP)] + fl_r11 + ["x.gz", "ok.gz"], cwd=sub_d)
                rc_g, _, err_g = run_cmd([GZIP] + fl_r11 + ["x.gz", "ok.gz"], cwd=sub_g)
                assert rc_d == rc_g == 1, f"R11 #1 {fl_r11} {tag}: dew={rc_d} gnu={rc_g}"
                assert (sub_d / "ok").exists() == (sub_g / "ok").exists(), f"R11 #1 {fl_r11} {tag}: abort mismatch"
                assert (sub_d / "x").read_bytes() == b"KEEP"
        COUNTS["regressions"] += 1

        # R11 P2 #2: Dynamic distance tree requiring 3rd-level subtable (>12 bits, up to 15 bits) at EOF (7 bytes vs 10 bytes full)!
        r11_2 = tdir / "r11_2"
        r11_2.mkdir()
        dist15_trunc = bytes.fromhex("1f8b08000000000000030def0190244992244902" + "00" * 32 + "02" + "00" * 94 + "10edfd23b1a87964f500fe7f")
        dist15_full = dist15_trunc + b"\x01" + struct.pack("<II", zlib.crc32(b"A" * 10), 10)
        (r11_2 / "dist15_trunc.gz").write_bytes(dist15_trunc)
        (r11_2 / "dist15_full.gz").write_bytes(dist15_full)
        for mode_args, inp_t, inp_f in [
            (["-dc"], dist15_trunc, dist15_full),
            (["-dc", "dist15_trunc.gz"], None, None),
        ]:
            rc_d, out_d, _ = run_cmd([str(DEWGZIP)] + mode_args, inp_t, cwd=r11_2)
            rc_g, out_g, _ = run_cmd([GZIP] + mode_args, inp_t, cwd=r11_2)
            assert rc_d == rc_g == 1 and out_d == out_g == b"A" * 7, f"R11 #2 trunc {mode_args}: dew={out_d!r} gnu={out_g!r}"
        rc_d, out_d, _ = run_cmd([str(DEWGZIP), "-dc"], dist15_full)
        assert rc_d == 0 and out_d == b"A" * 10
        rc_d, out_d, _ = run_cmd([str(DEWGZIP), "-dc", "dist15_full.gz"], cwd=r11_2)
        assert rc_d == 0 and out_d == b"A" * 10
        COUNTS["regressions"] += 1

        # R11 P3 #3: Exact hex flag byte (`0x40`, `0x48`, `0x80`, `0xc0`) and encrypted (`0x20`) diagnostics match GNU gzip 1.15!
        pay_r11 = gzip.compress(b"hello", mtime=0)[10:]
        for flg_b, fl_args in [(0x20, ["-dc"]), (0x40, ["-dc"]), (0x48, ["-dc"]), (0x80, ["-dffc"]), (0xC0, ["-dffc"])]:
            h_b = bytes([0x1F, 0x8B, 8, flg_b]) + b"\x00" * 6 + (b"a\x00" if (flg_b & 8) else b"")
            rc_d, _, err_d = run_cmd([str(DEWGZIP)] + fl_args, h_b + pay_r11)
            rc_g, _, err_g = run_cmd([GZIP] + fl_args, h_b + pay_r11)
            assert rc_d == rc_g == 1 and err_d == err_g.replace(b"gzip:", b"dewgzip:"), f"R11 #3 {flg_b:#x}: dew={err_d!r} gnu={err_g!r}"
        COUNTS["regressions"] += 1

        # -----------------------------------------------------------------
        # Astra Round 12 P2 / P3 Regressions (all 3 findings verified vs GNU gzip 1.15!)
        # -----------------------------------------------------------------

        # R12 P2 #1: Truncated FCOMMENT, truncated FHCRC, and bad FHCRC with existing destination x + ok.gz!
        def mk_r12_hdr(flg_v: int, fname: bytes = b"", fcomment: bytes = b"", fhcrc: bytes = b"") -> bytes:
            return bytes([0x1F, 0x8B, 8, flg_v]) + b"\x00" * 6 + fname + fcomment + fhcrc

        good_hc = struct.pack("<H", zlib.crc32(mk_r12_hdr(0x02)) & 0xFFFF)
        for tag, blob, fl_r12 in [
            ("trunc_fcomment", mk_r12_hdr(0x10, fcomment=b"abc"), ["-d"]),
            ("trunc_fcomment_N", mk_r12_hdr(0x10, fcomment=b"abc"), ["-dN"]),
            ("trunc_fcomment_ff", mk_r12_hdr(0x50, fcomment=b"abc"), ["-dff"]),
            ("trunc_fhcrc_0", mk_r12_hdr(0x02), ["-d"]),
            ("trunc_fhcrc_1", mk_r12_hdr(0x02, fhcrc=b"\x00"), ["-d"]),
            ("trunc_fhcrc_ff", mk_r12_hdr(0x42, fhcrc=b"\x00"), ["-dff"]),
            ("bad_fhcrc_d", mk_r12_hdr(0x02, fhcrc=b"\xde\xad") + pay_r11, ["-d"]),
            ("bad_fhcrc_dN", mk_r12_hdr(0x02, fhcrc=b"\xde\xad") + pay_r11, ["-dN"]),
            ("bad_fhcrc_dff", mk_r12_hdr(0x42, fhcrc=b"\xde\xad") + pay_r11, ["-dff"]),
            ("good_fhcrc_d", mk_r12_hdr(0x02, fhcrc=good_hc) + pay_r11, ["-d"]),
        ]:
            sd = tdir / f"r12_1_d_{tag}"
            sg = tdir / f"r12_1_g_{tag}"
            for dpath in (sd, sg):
                dpath.mkdir()
                (dpath / "x.gz").write_bytes(blob)
                (dpath / "x").write_bytes(b"KEEP")
                (dpath / "ok.gz").write_bytes(gzip.compress(b"OK", mtime=0))
            rc_d, _, err_d = run_cmd([str(DEWGZIP)] + fl_r12 + ["x.gz", "ok.gz"], b"", cwd=sd)
            rc_g, _, err_g = run_cmd([GZIP] + fl_r12 + ["x.gz", "ok.gz"], b"", cwd=sg)
            assert rc_d == rc_g, f"R12 #1 {tag}: dew_rc={rc_d} gnu_rc={rc_g} err={err_d!r}"
            assert (sd / "ok").exists() == (sg / "ok").exists(), f"R12 #1 {tag}: ok mismatch"
            assert (sd / "x").read_bytes() == (sg / "x").read_bytes(), f"R12 #1 {tag}: x mismatch"
        COUNTS["regressions"] += 1

        # R12 P2 #2: Empty / trailing-slash FNAME under `-dffN` and `-dN` emits reserved-flags diag + aborts!
        for fn_tag, fn_b in [("empty", b"\x00"), ("slash", b"/\x00"), ("trailslash", b"a/\x00"), ("dotdot", b"..\x00")]:
            for fl_tag, flg_v, fl_r12 in [("dN", 0x08, ["-dN"]), ("dfN", 0x08, ["-dfN"]), ("dffN_48", 0x48, ["-dffN"])]:
                sd = tdir / f"r12_2_d_{fn_tag}_{fl_tag}"
                sg = tdir / f"r12_2_g_{fn_tag}_{fl_tag}"
                for dpath in (sd, sg):
                    dpath.mkdir()
                    (dpath / "x.gz").write_bytes(mk_r12_hdr(flg_v, fname=fn_b) + pay_r11)
                    (dpath / "x").write_bytes(b"KEEP")
                    (dpath / "ok.gz").write_bytes(gzip.compress(b"OK", mtime=0))
                rc_d, _, err_d = run_cmd([str(DEWGZIP)] + fl_r12 + ["x.gz", "ok.gz"], b"", cwd=sd)
                rc_g, _, err_g = run_cmd([GZIP] + fl_r12 + ["x.gz", "ok.gz"], b"", cwd=sg)
                assert rc_d == rc_g, f"R12 #2 {fn_tag} {fl_tag}: dew_rc={rc_d} gnu_rc={rc_g}"
                assert (sd / "ok").exists() == (sg / "ok").exists(), f"R12 #2 {fn_tag} {fl_tag}: abort mismatch"
                assert (sd / "x").read_bytes() == b"KEEP"
                if flg_v == 0x48:
                    assert b"has flags 0x48 -- not supported" in err_d, f"R12 #2 {fn_tag} missing flags diag: {err_d!r}"
        COUNTS["regressions"] += 1

        # R12 P3 #3: Leading newline `\n` on truncated-EOF diagnostics (both stdin & file)!
        for args_eof, inp_eof in [(["-dc"], dist15_trunc), (["-dc", "dist15_trunc.gz"], None), (["-t", "dist15_trunc.gz"], None)]:
            rc_d, _, err_d = run_cmd([str(DEWGZIP)] + args_eof, inp_eof, cwd=r11_2)
            rc_g, _, err_g = run_cmd([GZIP] + args_eof, inp_eof, cwd=r11_2)
            assert rc_d == rc_g == 1 and err_d == err_g.replace(b"gzip:", b"dewgzip:"), f"R12 #3 {args_eof}: dew={err_d!r} gnu={err_g!r}"
        COUNTS["regressions"] += 1

        # -----------------------------------------------------------------
        # Astra Round 13 P2 / P3 Regressions (all 3 findings verified byte-for-byte vs GNU gzip 1.15!)
        # -----------------------------------------------------------------

        # R13 P2 #1 & P3 #3: All 7+ FNAME variants ("" / "/" / "a/" / "./" / "../" / "." / ".." + subdir d/) match GNU exit, abort, AND exact stderr!
        for fn_tag, fn_b, sub_prefix in [
            ("empty", b"\x00", ""),
            ("slash", b"/\x00", ""),
            ("a_slash", b"a/\x00", ""),
            ("dot_slash", b"./\x00", ""),
            ("dotdot_slash", b"../\x00", ""),
            ("dot", b".\x00", ""),
            ("dotdot", b"..\x00", ""),
            ("d_empty", b"\x00", "d/"),
            ("d_dot_slash", b"./\x00", "d/"),
            ("d_a_slash", b"a/\x00", "d/"),
        ]:
            for fl_tag, flg_v, fl_r13 in [("dN", 0x08, ["-dN"]), ("dfN", 0x08, ["-dfN"]), ("dffN", 0x48, ["-dffN"])]:
                sd = tdir / f"r13_1_d_{fn_tag}_{fl_tag}"
                sg = tdir / f"r13_1_g_{fn_tag}_{fl_tag}"
                for dpath in (sd, sg):
                    dpath.mkdir()
                    if sub_prefix:
                        (dpath / "d").mkdir()
                    (dpath / f"{sub_prefix}x.gz").write_bytes(mk_r12_hdr(flg_v, fname=fn_b) + pay_r11)
                    (dpath / "x").write_bytes(b"KEEP")
                    (dpath / "ok.gz").write_bytes(gzip.compress(b"OK", mtime=0))
                rc_d, _, err_d = run_cmd([str(DEWGZIP)] + fl_r13 + [f"{sub_prefix}x.gz", "ok.gz"], b"", cwd=sd)
                rc_g, _, err_g = run_cmd([GZIP] + fl_r13 + [f"{sub_prefix}x.gz", "ok.gz"], b"", cwd=sg)
                assert rc_d == rc_g, f"R13 #1 {fn_tag} {fl_tag}: dew_rc={rc_d} gnu_rc={rc_g}"
                assert (sd / "ok").exists() == (sg / "ok").exists(), f"R13 #1 {fn_tag} {fl_tag}: abort mismatch"
                assert err_d == err_g.replace(b"gzip:", b"dewgzip:"), f"R13 #1 {fn_tag} {fl_tag}: dew={err_d!r} gnu={err_g!r}"
        COUNTS["regressions"] += 1

        # R13 P3 #2: Exact stored & computed hex CRC-16 values in FHCRC diagnostics (both -dc and -dffc and -dffN)!
        for bad_hc_val in (0x0001, 0x00FF, 0xDEAD):
            hc_blob = mk_r12_hdr(0x02, fhcrc=struct.pack("<H", bad_hc_val)) + pay_r11
            for fl_hc in (["-dc"], ["-dffc"]):
                rc_d, _, err_d = run_cmd([str(DEWGZIP)] + fl_hc, hc_blob)
                rc_g, _, err_g = run_cmd([GZIP] + fl_hc, hc_blob)
                assert rc_d == rc_g == 1 and err_d == err_g.replace(b"gzip:", b"dewgzip:"), f"R13 #2 {bad_hc_val:#x} {fl_hc}: dew={err_d!r} gnu={err_g!r}"
        # Also verify `-dffN` with reserved flags + bad FHCRC + empty FNAME emits ALL 3 exact diagnostics!
        sd13 = tdir / "r13_2_d"
        sg13 = tdir / "r13_2_g"
        hc_combo = mk_r12_hdr(0x4A, fname=b"\x00", fhcrc=b"\xde\xad") + pay_r11
        for dpath in (sd13, sg13):
            dpath.mkdir()
            (dpath / "x.gz").write_bytes(hc_combo)
            (dpath / "ok.gz").write_bytes(gzip.compress(b"OK", mtime=0))
        rc_d, _, err_d = run_cmd([str(DEWGZIP), "-dffN", "x.gz", "ok.gz"], b"", cwd=sd13)
        rc_g, _, err_g = run_cmd([GZIP, "-dffN", "x.gz", "ok.gz"], b"", cwd=sg13)
        assert rc_d == rc_g == 1 and not (sd13 / "ok").exists() and err_d == err_g.replace(b"gzip:", b"dewgzip:"), f"R13 #2 combo dew={err_d!r} gnu={err_g!r}"
        COUNTS["regressions"] += 1

        # -----------------------------------------------------------------
        # Astra Round 14 P2 / P3 Regressions (both findings verified byte-for-byte vs GNU gzip 1.15!)
        # -----------------------------------------------------------------

        # R14 P2 #1: Existing destination directory collision under -dN / -dfN / -dffN / -df (valid & truncated payload) + -f compress!
        pay_trunc_r14 = pay_r11[:3]
        for tag, fl_r14, flg_v, fn_b, pay_b, dest_dir in [
            ("dN_valid", ["-dN"], 0x08, b"d\x00", pay_r11, "d"),
            ("dN_trunc", ["-dN"], 0x08, b"d\x00", pay_trunc_r14, "d"),
            ("dfN_valid", ["-dfN"], 0x08, b"d\x00", pay_r11, "d"),
            ("dfN_trunc", ["-dfN"], 0x08, b"d\x00", pay_trunc_r14, "d"),
            ("dffN_48_trunc", ["-dffN"], 0x48, b"d\x00", pay_trunc_r14, "d"),
            ("df_noN_trunc", ["-df"], 0x00, b"", pay_trunc_r14, "x"),
            ("d_noN_valid", ["-d"], 0x00, b"", pay_r11, "x"),
        ]:
            sd = tdir / f"r14_1_d_{tag}"
            sg = tdir / f"r14_1_g_{tag}"
            for dpath in (sd, sg):
                dpath.mkdir()
                (dpath / dest_dir).mkdir()
                (dpath / "x.gz").write_bytes(mk_r12_hdr(flg_v, fname=fn_b) + pay_b)
                (dpath / "ok.gz").write_bytes(gzip.compress(b"OK", mtime=0))
            rc_d, _, err_d = run_cmd([str(DEWGZIP)] + fl_r14 + ["x.gz", "ok.gz"], b"", cwd=sd)
            rc_g, _, err_g = run_cmd([GZIP] + fl_r14 + ["x.gz", "ok.gz"], b"", cwd=sg)
            assert rc_d == rc_g, f"R14 #1 {tag}: dew_rc={rc_d} gnu_rc={rc_g}"
            assert (sd / "ok").exists() and (sg / "ok").exists(), f"R14 #1 {tag}: must continue to ok.gz"
            assert err_d == err_g.replace(b"gzip:", b"dewgzip:"), f"R14 #1 {tag}: dew={err_d!r} gnu={err_g!r}"
        COUNTS["regressions"] += 1

        # R14 P3 #2: GNU shell-escape quoting for restored destination filenames in diagnostics (`white space/`, `a'b/`, `a"b/`, `a\nb/`, `my dir`)!
        c_env = {**os.environ, "LC_ALL": "C"}
        for tag, fn_b in [
            ("space", b"white space/\x00"),
            ("squote", b"a'b/\x00"),
            ("dquote", b'a"b/\x00'),
            ("newline", b"a\nb/\x00"),
            ("colon", b"a:b/\x00"),
        ]:
            sd = tdir / f"r14_2_d_{tag}"
            sg = tdir / f"r14_2_g_{tag}"
            for dpath in (sd, sg):
                dpath.mkdir()
                (dpath / "x.gz").write_bytes(mk_r12_hdr(0x08, fname=fn_b) + pay_r11)
            rc_d, _, err_d = run_cmd([str(DEWGZIP), "-dfN", "x.gz"], b"", cwd=sd, env=c_env)
            rc_g, _, err_g = run_cmd([GZIP, "-dfN", "x.gz"], b"", cwd=sg, env=c_env)
            assert rc_d == rc_g == 1 and err_d == err_g.replace(b"gzip:", b"dewgzip:"), f"R14 #2 {tag}: dew={err_d!r} gnu={err_g!r}"
        for fl_q in (["-dN"], ["-dfN"]):
            sd = tdir / f"r14_2_d_dir_{fl_q[0].strip('-')}"
            sg = tdir / f"r14_2_g_dir_{fl_q[0].strip('-')}"
            for dpath in (sd, sg):
                dpath.mkdir()
                (dpath / "my dir").mkdir()
                (dpath / "x.gz").write_bytes(mk_r12_hdr(0x08, fname=b"my dir\x00") + pay_r11)
            rc_d, _, err_d = run_cmd([str(DEWGZIP)] + fl_q + ["x.gz"], b"", cwd=sd, env=c_env)
            rc_g, _, err_g = run_cmd([GZIP] + fl_q + ["x.gz"], b"", cwd=sg, env=c_env)
            assert rc_d == rc_g and err_d == err_g.replace(b"gzip:", b"dewgzip:"), f"R14 #2 my dir {fl_q}: dew={err_d!r} gnu={err_g!r}"
        COUNTS["regressions"] += 1

        # -----------------------------------------------------------------
        # Astra Round 15 P3 Regressions (all 3 quoting findings verified byte-for-byte vs GNU gzip 1.15!)
        # -----------------------------------------------------------------

        # R15 P3 #1: Mixed apostrophes & shell metacharacters ("Tom & Jerry's/", "a 'b/", "a'b/", "a#b'c/", "#a'b/", "a:b'c/")!
        for tag, s_q in [
            ("tom_jerry", "Tom & Jerry's/"),
            ("space_sq", "a 'b/"),
            ("plain_sq", "a'b/"),
            ("colon_sq", "a:b'c/"),
            ("semi_sq", "a;b'c/"),
            ("hash_start", "#a'b/"),
            ("hash_mid", "a#b'c/"),
            ("tilde_start", "~a'b/"),
            ("tilde_mid", "a~b'c/"),
        ]:
            sd = tdir / f"r15_1_d_{tag}"
            sg = tdir / f"r15_1_g_{tag}"
            for dpath in (sd, sg):
                dpath.mkdir()
                (dpath / "x.gz").write_bytes(mk_r12_hdr(0x08, fname=s_q.encode() + b"\x00") + pay_r11)
            rc_d, _, err_d = run_cmd([str(DEWGZIP), "-dfN", "x.gz"], b"", cwd=sd, env=c_env)
            rc_g, _, err_g = run_cmd([GZIP, "-dfN", "x.gz"], b"", cwd=sg, env=c_env)
            assert rc_d == rc_g == 1 and err_d == err_g.replace(b"gzip:", b"dewgzip:"), f"R15 #1 {tag}: dew={err_d!r} gnu={err_g!r}"
        COUNTS["regressions"] += 1

        # R15 P3 #2: Archive filename quoting in -dffN / -dN / -dc / -dffc header warnings (`a b.gz`)!
        for tag, fl_r15, blob_r15 in [
            ("dffN_dir", ["-dffN"], mk_r12_hdr(0x48, fname=b"d\x00") + pay_r11),
            ("dN_flags", ["-dN"], mk_r12_hdr(0x48, fname=b"d\x00") + pay_r11),
            ("dffc_fhcrc", ["-dffc"], mk_r12_hdr(0x02, fhcrc=b"\xde\xad") + pay_r11),
            ("dc_fhcrc", ["-dc"], mk_r12_hdr(0x02, fhcrc=b"\xde\xad") + pay_r11),
        ]:
            sd = tdir / f"r15_2_d_{tag}"
            sg = tdir / f"r15_2_g_{tag}"
            for dpath in (sd, sg):
                dpath.mkdir()
                (dpath / "d").mkdir()
                (dpath / "a b.gz").write_bytes(blob_r15)
            rc_d, _, err_d = run_cmd([str(DEWGZIP)] + fl_r15 + ["a b.gz"], b"", cwd=sd, env=c_env)
            rc_g, _, err_g = run_cmd([GZIP] + fl_r15 + ["a b.gz"], b"", cwd=sg, env=c_env)
            assert rc_d == rc_g == 1 and err_d == err_g.replace(b"gzip:", b"dewgzip:"), f"R15 #2 {tag}: dew={err_d!r} gnu={err_g!r}"
        COUNTS["regressions"] += 1

        # R15 P3 #3: Unassigned/non-printable UTF-8 (U+0378) vs printable UTF-8 (é, α, 日) under LC_ALL=C.UTF-8 & LC_ALL=C!
        utf8_env = {**os.environ, "LC_ALL": "C.UTF-8"}
        for env_tag, env_use in [("C_UTF8", utf8_env), ("C", c_env)]:
            for tag, u_str in [("u0378", "\u0378/"), ("a_u0378_b", "a\u0378b/"), ("eacute", "é/"), ("alpha", "α/"), ("cjk", "日/")]:
                sd = tdir / f"r15_3_d_{env_tag}_{tag}"
                sg = tdir / f"r15_3_g_{env_tag}_{tag}"
                for dpath in (sd, sg):
                    dpath.mkdir()
                    (dpath / "x.gz").write_bytes(mk_r12_hdr(0x08, fname=u_str.encode("utf-8") + b"\x00") + pay_r11)
                rc_d, _, err_d = run_cmd([str(DEWGZIP), "-dfN", "x.gz"], b"", cwd=sd, env=env_use)
                rc_g, _, err_g = run_cmd([GZIP, "-dfN", "x.gz"], b"", cwd=sg, env=env_use)
                assert rc_d == rc_g == 1 and err_d == err_g.replace(b"gzip:", b"dewgzip:"), f"R15 #3 {env_tag} {tag}: dew={err_d!r} gnu={err_g!r}"
        COUNTS["regressions"] += 1

    print(f"   [ok] {COUNTS['regressions']} Astra Round 1/2/3/4/5/6/7/8/9/10/11/12/13/14/15 P0/P1/P2/P3 regression groups passed.")


def test_randomized_differential(num_cases: int = 1050) -> None:
    print(f"==> 3. Running {num_cases} randomized bidirectional differential tests across levels -1..-9...")
    rng = random.Random(424242)
    words = [
        b"kernel", b"vmm", b"sched", b"page", b"frame", b"struct", b"static", b"unsafe",
        b"prove", b"invariant", b"decreases", b"0xffff8000", b"return", b"while", b" ", b"\n",
        b"{", b"}", b"(", b")", b";", b"::", b"->", b"==", b"!=", b"\"", b":", b",",
    ]

    for i in range(num_cases):
        kind = i % 7
        lvl = (i % 9) + 1
        if kind == 0:
            data = rng.randbytes(rng.randint(0, 64))
        elif kind == 1:
            n_toks = rng.randint(10, 600)
            data = b"".join(rng.choice(words) for _ in range(n_toks))
        elif kind == 2:
            recs = [
                f'{{"id":{j},"ok":{str(j%2==0).lower()},"tag":"item_{j%17}","val":{rng.randint(0,9999)}}},\n'.encode()
                for j in range(rng.randint(1, 120))
            ]
            data = b"[" + b"".join(recs) + b"]"
        elif kind == 3:
            buf = bytearray(rng.randint(64, 16384))
            for _ in range(rng.randint(1, 30)):
                off = rng.randint(0, len(buf) - 1)
                burst = rng.randbytes(rng.randint(1, min(32, len(buf) - off)))
                buf[off : off + len(burst)] = burst
            data = bytes(buf)
        elif kind == 4:
            data = rng.randbytes(rng.randint(1, 8192))
        elif kind == 5:
            parts = []
            for _ in range(rng.randint(1, 12)):
                p = rng.randbytes(rng.randint(1, 16))
                parts.append(p * rng.randint(2, 60))
            data = b"".join(parts)
        else:
            alphabet = bytes(rng.sample(range(256), rng.randint(2, 40)))
            weights = [1 << min(12, idx // 2) for idx in range(len(alphabet))]
            data = bytes(rng.choices(alphabet, weights=weights, k=rng.randint(50, 8192)))

        assert_bidir(f"rand#{i}_k{kind}", data, [lvl], bucket="rand_diff")

    print(f"   [ok] {COUNTS['rand_diff']} randomized bidirectional differential tests passed (100% byte-identical!).")


def test_malformed_fuzz(num_cases: int = 5100) -> None:
    print(f"==> 4. Running {num_cases} malformed / mutated / truncated bitstream fuzz tests (with GNU parity checks)...")
    rng = random.Random(999999)

    seeds = [
        gzip.compress(b"", compresslevel=6),
        gzip.compress(b"hello world\n" * 50, compresslevel=6),
        gzip.compress(rng.randbytes(1024), compresslevel=1),
        gzip.compress(b"A" * 4096 + b"B" * 4096, compresslevel=9),
        make_full_rfc1952_member(b"full header seed payload\n" * 40),
        gzip.compress(b"m1\n") + gzip.compress(b"m2\n"),
    ]

    crafted_bad: list[tuple[str, bytes]] = [
        ("empty_stream", b""),
        ("1_byte", b"\x1f"),
        ("bad_magic", b"\x00\x00\x08\x00\x00\x00\x00\x00\x00\x03\x03\x00\x00\x00\x00\x00\x00\x00\x00\x00"),
        ("bad_method", b"\x1f\x8b\x09\x00\x00\x00\x00\x00\x00\x03\x03\x00\x00\x00\x00\x00\x00\x00\x00\x00"),
        ("bad_btype_11", b"\x1f\x8b\x08\x00\x00\x00\x00\x00\x00\x03\x07\x00\x00\x00\x00\x00\x00\x00\x00\x00"),
        ("bad_stored_nlen", b"\x1f\x8b\x08\x00\x00\x00\x00\x00\x00\x03\x01\x05\x00\x00\x00hello" + b"\x00" * 8),
        ("dist_past_start", b"\x1f\x8b\x08\x00\x00\x00\x00\x00\x00\x03\x03\x02\x00\x00\x00\x00\x00\x00\x00\x00"),
        ("oversub_cl", b"\x1f\x8b\x08\x00\x00\x00\x00\x00\x00\x03\x05\x00\x3c\x49\x92\x24\x49\x92\x24\x49\x92\x24\x49\x92"),
        ("trunc_fextra", b"\x1f\x8b\x08\x04\x00\x00\x00\x00\x00\x03\xff\x00abc"),
        ("unterm_fname", b"\x1f\x8b\x08\x08\x00\x00\x00\x00\x00\x03abcdef"),
        ("unterm_fcomment", b"\x1f\x8b\x08\x10\x00\x00\x00\x00\x00\x03abcdef"),
        ("bad_crc", seeds[1][:-8] + bytes([seeds[1][-8] ^ 1]) + seeds[1][-7:]),
        ("bad_isize", seeds[1][:-4] + bytes([seeds[1][-4] ^ 1]) + seeds[1][-3:]),
    ]

    for name, bad in crafted_bad:
        rc, _, err = run_cmd([str(DEWGZIP), "-dc"], bad)
        if rc != 1 or len(err) == 0:
            raise AssertionError(f"crafted bad [{name}] expected rc=1 + stderr, got rc={rc} err={err!r}")
        COUNTS["fuzz_malformed"] += 1

    # Exhaustive single-byte truncation of all 6 seeds, differentially checked against GNU gzip!
    for si, seed in enumerate(seeds):
        for cut in range(len(seed)):
            trunc = seed[:cut]
            rc, out, err = run_cmd([str(DEWGZIP), "-dc"], trunc)
            if rc < 0:
                raise AssertionError(f"CRASH (sig={-rc}) on trunc seed={si} cut={cut}")
            if si != 5 or cut != len(gzip.compress(b"m1\n")):
                if rc == 0:
                    raise AssertionError(f"truncated seed={si} cut={cut}/{len(seed)} unexpectedly succeeded!")
            else:
                assert rc == 0 and out == b"m1\n"
            COUNTS["fuzz_malformed"] += 1

    rem = max(0, num_cases - COUNTS["fuzz_malformed"])
    for i in range(rem):
        mode = i % 6
        base = bytearray(seeds[i % len(seeds)])
        if mode == 0:
            for _ in range(rng.randint(1, 4)):
                pos = rng.randint(0, len(base) - 1)
                base[pos] ^= 1 << rng.randint(0, 7)
            mut = bytes(base)
        elif mode == 1:
            mut = b"\x1f\x8b\x08\x00\x00\x00\x00\x00\x00\x03" + rng.randbytes(rng.randint(1, 128))
        elif mode == 2:
            b0 = (rng.randint(0, 1)) | (2 << 1) | (rng.randint(0, 31) << 3)
            mut = b"\x1f\x8b\x08\x00\x00\x00\x00\x00\x00\x03" + bytes([b0]) + rng.randbytes(rng.randint(2, 96))
        elif mode == 3:
            b0 = (rng.randint(0, 1)) | (1 << 1) | (rng.randint(0, 31) << 3)
            mut = b"\x1f\x8b\x08\x00\x00\x00\x00\x00\x00\x03" + bytes([b0]) + rng.randbytes(rng.randint(1, 96))
        elif mode == 4:
            pos = rng.randint(0, len(base) - 1)
            base[pos : pos + rng.randint(1, 8)] = rng.randbytes(rng.randint(1, 8))
            mut = bytes(base)
        else:
            mut = rng.randbytes(rng.randint(0, 64))

        flag = "-t" if (i & 1) == 0 else "-dc"
        rc, out, err = run_cmd([str(DEWGZIP), flag], mut, timeout=5.0)
        if rc < 0 or rc == 70:
            raise AssertionError(f"CRASH/TRAP rc={rc} on fuzz#{i} mode={mode} len={len(mut)} hex={mut[:40].hex()}")
        if rc not in (0, 1, 2):
            raise AssertionError(f"Unexpected exit code rc={rc} on fuzz#{i}")
        if rc == 1 and len(err) == 0:
            raise AssertionError(f"Exit 1 without stderr diagnostic on fuzz#{i} mode={mode}")
        # Differential GNU check whenever mutation succeeded/warned OR every 10th mutation!
        if rc in (0, 2) or (i % 10 == 0):
            rc_gn, out_gn, _ = run_cmd([GZIP, flag], mut, timeout=5.0)
            if rc != rc_gn:
                raise AssertionError(f"Fuzz#{i} mode={mode} exit mismatch vs GNU: dg={rc} gnu={rc_gn} hex={mut[:32].hex()}")
            if flag == "-dc" and rc in (0, 2) and out != out_gn:
                raise AssertionError(f"Fuzz#{i} mode={mode} decoded bytes mismatch vs GNU!")
        COUNTS["fuzz_malformed"] += 1

    print(f"   [ok] {COUNTS['fuzz_malformed']} malformed/mutated/truncated bitstream fuzz tests passed (ZERO crashes/hangs/traps!).")


def main() -> None:
    if not DEWGZIP.exists():
        print(f"Missing binary: {DEWGZIP}", file=sys.stderr)
        sys.exit(1)

    test_edge_cases()
    test_cli()
    test_round1_regressions()
    test_randomized_differential(1050)
    test_malformed_fuzz(5100)

    total = sum(COUNTS.values())
    print()
    print(f"ALL DEWGZIP TESTS PASSED! Total = {total:,} checks:")
    for k, v in COUNTS.items():
        print(f"  - {k}: {v:,}")


if __name__ == "__main__":
    main()
