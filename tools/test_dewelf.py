#!/usr/bin/env python3
"""Exhaustive differential, Round-1 regression, & 7,700+ malformed ELF64 fuzz test suite for DewELF vs GNU Binutils 2.47."""

from __future__ import annotations

import os
import pathlib
import random
import re
import resource
import shutil
import struct
import subprocess
import sys
import tempfile
import threading

ROOT = pathlib.Path(__file__).resolve().parent.parent
DEWELF = pathlib.Path(os.environ.get("DEWELF_BIN", str(ROOT / "build" / "dewelf" / "dewelf"))).resolve()
ENV_C = {**os.environ, "LC_ALL": "C"}
TEST_COUNT = 0
FUZZ_COUNT = 0


def run_cmd(cmd: list[str], timeout: float = 20.0) -> tuple[int, bytes, bytes]:
    p = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=ENV_C, timeout=timeout)
    return p.returncode, p.stdout, p.stderr


def assert_nm_exact(desc: str, args: list[str], binary: pathlib.Path | None = None, check_err: bool = False) -> None:
    global TEST_COUNT
    exe = str(binary) if binary is not None else str(DEWELF)
    de_cmd = [exe, *args] if binary is not None else [exe, "--nm", *args]
    d_rc, d_out, d_err = run_cmd(de_cmd)
    g_rc, g_out, g_err = run_cmd(["nm", *args])
    if d_rc != g_rc or d_out != g_out or (check_err and bool(d_err) != bool(g_err)):
        print(f"FAIL [nm: {desc}]")
        print(f"  dewelf: rc={d_rc}, out_len={len(d_out)}, err={d_err[:200]!r}")
        print(f"  gnu nm: rc={g_rc}, out_len={len(g_out)}, err={g_err[:200]!r}")
        if d_out != g_out:
            l1 = d_out.decode(errors="replace").splitlines()
            l2 = g_out.decode(errors="replace").splitlines()
            for i in range(max(len(l1), len(l2))):
                a = l1[i] if i < len(l1) else "<EOF>"
                b = l2[i] if i < len(l2) else "<EOF>"
                if a != b:
                    print(f"  first diff at line {i + 1}:")
                    print(f"    dew: {a!r}")
                    print(f"    gnu: {b!r}")
                    break
        sys.exit(1)
    TEST_COUNT += 1


def parse_readelf_hdr(text: str) -> dict[str, str]:
    fields: dict[str, str] = {}
    in_hdr = False
    for line in text.splitlines():
        if line.strip() == "ELF Header:":
            in_hdr = True
            continue
        if in_hdr:
            if not line.strip():
                break
            if ":" in line and line.startswith("  "):
                k, v = line.split(":", 1)
                fields[k.strip()] = v.strip()
    return fields


def parse_readelf_phdrs(text: str) -> tuple[list[tuple[str, ...]], list[str], dict[int, list[str]]]:
    phdrs: list[tuple[str, ...]] = []
    interps: list[str] = []
    seg_map: dict[int, list[str]] = {}
    in_ph = False
    in_map = False
    for line in text.splitlines():
        s = line.strip()
        if s.startswith("Program Headers:"):
            in_ph = True
            in_map = False
            continue
        if s.startswith("Section to Segment mapping:"):
            in_ph = False
            in_map = True
            continue
        if in_ph:
            if not s:
                in_ph = False
                continue
            if s.startswith("Type"):
                continue
            if s.startswith("[Requesting program interpreter:"):
                interps.append(s)
                continue
            m = re.match(
                r"^(\S+)\s+(0x[0-9a-f]+)\s+(0x[0-9a-f]+)\s+(0x[0-9a-f]+)\s+"
                r"(0x[0-9a-f]+)\s+(0x[0-9a-f]+)\s+([RWE ]{1,3})\s+(0x[0-9a-f]+)$",
                s,
            )
            if m:
                phdrs.append(tuple(g.strip() for g in m.groups()))
        elif in_map:
            if not s:
                in_map = False
                continue
            if s.startswith("Segment"):
                continue
            m = re.match(r"^(\d+)\s*(.*)$", s)
            if m:
                seg_map[int(m.group(1))] = m.group(2).split()
    return phdrs, interps, seg_map


def parse_readelf_shdrs(text: str) -> list[tuple[str, ...]]:
    shdrs: list[tuple[str, ...]] = []
    for line in text.splitlines():
        m = re.match(
            r"^\s*\[\s*(\d+)\]\s+(\S*)\s+(\S+(?:\s+SHNDX)?)\s+([0-9a-f]{16})\s+"
            r"([0-9a-f]+)\s+([0-9a-f]+)\s+([0-9a-f]+)\s*([A-Za-z]*)\s+(\d+)\s+(\d+)\s+(\d+)$",
            line,
        )
        if m:
            shdrs.append(m.groups())
    return shdrs


def parse_readelf_syms(text: str) -> list[tuple[str, ...]]:
    syms: list[tuple[str, ...]] = []
    for line in text.splitlines():
        m = re.match(
            r"^\s*(\d+):\s+([0-9a-f]{16})\s+(\d+)\s+(\S+)\s+(\S+)\s+(\S+)\s+(\S+)\s*(.*)$",
            line,
        )
        if m:
            syms.append(tuple(g.strip() for g in m.groups()))
    return syms


def parse_readelf_relocs(text: str) -> tuple[list[tuple[str, str, str, str]], list[tuple[str, str, str]]]:
    """Parse BOTH standard RELA/REL relocations AND packed SHT_RELR relocated locations."""
    relas: list[tuple[str, str, str, str]] = []
    relrs: list[tuple[str, str, str]] = []
    mode = ""
    for line in text.splitlines():
        if line.startswith("Relocation section '"):
            if "relocate" in line:
                mode = "relr"
            else:
                mode = "rela"
            continue
        s = line.strip()
        if not s:
            mode = ""
            continue
        if mode == "rela":
            m = re.match(r"^([0-9a-f]{16})\s+([0-9a-f]{16})\s+(\S+)\s*(.*)$", s)
            if m:
                relas.append((m.group(1), m.group(2), m.group(3), " ".join(m.group(4).split())))
        elif mode == "relr":
            if s.startswith("Index:"):
                continue
            m1 = re.match(r"^(\d{4}):\s+([0-9a-f]{16})\s+([0-9a-f]{16})\s*(.*)$", s)
            if m1:
                relrs.append((m1.group(1), m1.group(3), " ".join(m1.group(4).split())))
            else:
                m2 = re.match(r"^([0-9a-f]{16})\s*(.*)$", s)
                if m2:
                    relrs.append(("", m2.group(1), " ".join(m2.group(2).split())))
    return relas, relrs


def parse_readelf_dynamic(text: str) -> list[tuple[str, str, str]]:
    dyns: list[tuple[str, str, str]] = []
    for line in text.splitlines():
        m = re.match(r"^\s*(0x[0-9a-f]{16})\s+\(([^)]+)\)\s+(.*)$", line)
        if m:
            dyns.append((m.group(1), m.group(2), m.group(3).strip()))
    return dyns


def parse_readelf_groups(text: str) -> list[str]:
    out: list[str] = []
    in_grp = False
    for line in text.splitlines():
        s = line.strip()
        if s.startswith("COMDAT group section") or s.startswith("group section") or s == "There are no section groups in this file.":
            in_grp = True
            out.append(" ".join(s.split()))
            continue
        if in_grp:
            if not s:
                in_grp = False
                continue
            out.append(" ".join(s.split()))
    return out


def parse_readelf_histogram(text: str) -> list[str]:
    out: list[str] = []
    in_h = False
    for line in text.splitlines():
        s = line.strip()
        if s.startswith("Histogram for `"):
            in_h = True
            out.append(" ".join(s.split()))
            continue
        if in_h:
            if not s:
                in_h = False
                continue
            out.append(" ".join(s.split()))
    return out


def parse_readelf_versions(text: str) -> list[str]:
    out: list[str] = []
    in_v = False
    for line in text.splitlines():
        s = line.strip()
        if (
            s.startswith("Version symbols section '")
            or s.startswith("Version definition section '")
            or s.startswith("Version needs section '")
            or s == "No version information found in this file."
        ):
            in_v = True
            out.append(" ".join(s.split()))
            continue
        if in_v:
            if not s:
                in_v = False
                continue
            out.append(" ".join(s.split()))
    return out


def get_verified_relr_got_values(path: str) -> dict[str, str]:
    """Return {hex_vaddr_16: true_hex_word} for GOT slots actually relocated by SHT_RELR."""
    rc_r, out_r, _ = run_cmd(["readelf", "-rW", path])
    if rc_r != 0 or b".relr" not in out_r:
        return {}
    _, relr_rows = parse_readelf_relocs(out_r.decode(errors="replace"))
    if not relr_rows:
        return {}
    relr_set = {r[1] for r in relr_rows}
    rc_s, out_s, _ = run_cmd(["readelf", "-SW", path])
    if rc_s != 0:
        return {}
    raw = pathlib.Path(path).read_bytes()
    is_be = len(raw) > 5 and raw[5] == 2
    fmt = ">Q" if is_be else "<Q"
    got_vals: dict[str, str] = {}
    for ln in out_s.decode(errors="replace").splitlines():
        m = re.match(r"^\s*\[\s*\d+\]\s+(\.got(?:\.plt)?)\s+PROGBITS\s+([0-9a-f]+)\s+([0-9a-f]+)\s+([0-9a-f]+)", ln)
        if not m:
            continue
        va = int(m.group(2), 16)
        foff = int(m.group(3), 16)
        sz = int(m.group(4), 16)
        for off in range(0, sz - 7, 8):
            addr_s = f"{va + off:016x}"
            if addr_s in relr_set and foff + off + 8 <= len(raw):
                val = struct.unpack_from(fmt, raw, foff + off)[0]
                got_vals[addr_s] = f"{val:x}"
    return got_vals


def parse_readelf_got(text: str) -> tuple[list[str], list[tuple[str, str, str, str]]]:
    """Parse Global Offset Table headers and (index, addr, reloc, detail) rows."""
    hdrs: list[str] = []
    rows: list[tuple[str, str, str, str]] = []
    in_got = False
    for line in text.splitlines():
        s = line.strip()
        if s.startswith("Global Offset Table '") or s == "There is no GOT section in this file.":
            in_got = s.startswith("Global Offset Table '")
            hdrs.append(s)
            continue
        if in_got:
            if not s:
                in_got = False
                continue
            if s.startswith("Index:"):
                continue
            m = re.match(r"^(\d+):\s+([0-9a-f]{12,16})\s+(R_\S+)?\s*(.*)$", s)
            if m:
                rows.append((m.group(1), m.group(2), m.group(3) or "", " ".join(m.group(4).split())))
    return hdrs, rows


def parse_readelf_unwind(text: str) -> list[str]:
    return [ln.strip() for ln in text.splitlines() if "unwind" in ln.lower()]


def parse_readelf_notes(text: str) -> list[tuple[str, str]]:
    notes: list[tuple[str, str]] = []
    for line in text.splitlines():
        s = line.strip()
        if (s.startswith("GNU") or s.startswith("stapsdt")) and "0x" in s:
            parts = s.split()
            if len(parts) >= 3:
                notes.append((parts[0], parts[1]))
        if "Build ID:" in s:
            idx = s.index("Build ID:")
            notes.append(("BUILD_ID", s[idx:].strip()))
        if "OS:" in s and "ABI:" in s:
            idx = s.index("OS:")
            notes.append(("ABI", s[idx:].strip()))
        if "Properties:" in s:
            idx = s.index("Properties:")
            notes.append(("PROPS", " ".join(s[idx:].split())))
        if "Provider:" in s:
            idx = s.index("Provider:")
            notes.append(("STAP_PROV", s[idx:].strip()))
        if s.startswith("Name:") or s.startswith("Location:") or s.startswith("Arguments:"):
            notes.append(("STAP", s))
    return notes


def assert_readelf_parity(desc: str, flags: list[str], path: str) -> None:
    global TEST_COUNT
    d_rc, d_out, d_err = run_cmd([str(DEWELF), *flags, path])
    g_rc, g_out, g_err = run_cmd(["readelf", *flags, path])
    if d_rc != g_rc:
        print(f"FAIL [readelf {desc}]: rc dew={d_rc} vs gnu={g_rc}, err={d_err!r}")
        sys.exit(1)
    dt = d_out.decode(errors="replace")
    gt = g_out.decode(errors="replace")

    joined = "".join(flags)
    if "h" in joined or "a" in joined or "e" in joined:
        dh, gh = parse_readelf_hdr(dt), parse_readelf_hdr(gt)
        if dh != gh:
            print(f"FAIL [readelf -h {desc}]:\n  dew={dh}\n  gnu={gh}")
            sys.exit(1)
    if "l" in joined or "a" in joined or "e" in joined:
        dp, di, dm = parse_readelf_phdrs(dt)
        gp, gi, gm = parse_readelf_phdrs(gt)
        if dp != gp or di != gi or dm != gm:
            print(f"FAIL [readelf -l {desc}]: phdr/interp/segmap mismatch")
            if dp != gp:
                print(f"  phdrs dew({len(dp)}) != gnu({len(gp)})")
            if di != gi:
                print(f"  interps dew={di} != gnu={gi}")
            if dm != gm:
                for k in sorted(set(dm) | set(gm)):
                    if dm.get(k) != gm.get(k):
                        print(f"  seg {k:02d} dew={dm.get(k)} != gnu={gm.get(k)}")
            sys.exit(1)
    if "S" in joined or "a" in joined or "e" in joined:
        ds, gs = parse_readelf_shdrs(dt), parse_readelf_shdrs(gt)
        if ds != gs:
            print(f"FAIL [readelf -S {desc}]: shdrs dew({len(ds)}) vs gnu({len(gs)})")
            for i in range(max(len(ds), len(gs))):
                a = ds[i] if i < len(ds) else None
                b = gs[i] if i < len(gs) else None
                if a != b:
                    print(f"  sec[{i}] dew={a}\n  sec[{i}] gnu={b}")
                    break
            sys.exit(1)
    if "g" in joined or "a" in joined:
        dg, gg = parse_readelf_groups(dt), parse_readelf_groups(gt)
        if dg != gg:
            print(f"FAIL [readelf -g {desc}]: groups dew({len(dg)}) vs gnu({len(gg)})")
            for i in range(max(len(dg), len(gg))):
                a = dg[i] if i < len(dg) else None
                b = gg[i] if i < len(gg) else None
                if a != b:
                    print(f"  grp[{i}] dew={a}\n  grp[{i}] gnu={b}")
                    break
            sys.exit(1)
    if "s" in joined or "a" in joined or "--dyn-syms" in flags:
        dsy, gsy = parse_readelf_syms(dt), parse_readelf_syms(gt)
        if dsy != gsy:
            print(f"FAIL [readelf -s {desc}]: syms dew({len(dsy)}) vs gnu({len(gsy)})")
            for i in range(max(len(dsy), len(gsy))):
                a = dsy[i] if i < len(dsy) else None
                b = gsy[i] if i < len(gsy) else None
                if a != b:
                    print(f"  sym[{i}] dew={a}\n  sym[{i}] gnu={b}")
                    break
            sys.exit(1)
    if "r" in joined or "a" in joined:
        (dr, drr), (gr, grr) = parse_readelf_relocs(dt), parse_readelf_relocs(gt)
        if dr != gr or drr != grr:
            print(f"FAIL [readelf -r {desc}]: rela={len(dr)}/{len(gr)} relr={len(drr)}/{len(grr)}")
            for i in range(max(len(dr), len(gr))):
                a = dr[i] if i < len(dr) else None
                b = gr[i] if i < len(gr) else None
                if a != b:
                    print(f"  rela[{i}] dew={a}\n  rela[{i}] gnu={b}")
                    break
            for i in range(max(len(drr), len(grr))):
                a = drr[i] if i < len(drr) else None
                b = grr[i] if i < len(grr) else None
                if a != b:
                    print(f"  relr[{i}] dew={a}\n  relr[{i}] gnu={b}")
                    break
            sys.exit(1)
    if "d" in joined or "a" in joined:
        dd, gd = parse_readelf_dynamic(dt), parse_readelf_dynamic(gt)
        if dd != gd:
            print(f"FAIL [readelf -d {desc}]: dynamic dew({len(dd)}) vs gnu({len(gd)})")
            for i in range(max(len(dd), len(gd))):
                a = dd[i] if i < len(dd) else None
                b = gd[i] if i < len(gd) else None
                if a != b:
                    print(f"  dyn[{i}] dew={a}\n  dyn[{i}] gnu={b}")
                    break
            sys.exit(1)
    if "I" in joined or "a" in joined:
        di_h, gi_h = parse_readelf_histogram(dt), parse_readelf_histogram(gt)
        if di_h != gi_h:
            print(f"FAIL [readelf -I {desc}]: histogram dew({len(di_h)}) vs gnu({len(gi_h)})")
            for i in range(max(len(di_h), len(gi_h))):
                a = di_h[i] if i < len(di_h) else None
                b = gi_h[i] if i < len(gi_h) else None
                if a != b:
                    print(f"  hist[{i}] dew={a}\n  hist[{i}] gnu={b}")
                    break
            sys.exit(1)
    if "V" in joined or "a" in joined:
        dv, gv = parse_readelf_versions(dt), parse_readelf_versions(gt)
        if dv != gv:
            print(f"FAIL [readelf -V {desc}]: versions dew({len(dv)}) vs gnu({len(gv)})")
            for i in range(max(len(dv), len(gv))):
                a = dv[i] if i < len(dv) else None
                b = gv[i] if i < len(gv) else None
                if a != b:
                    print(f"  ver[{i}] dew={a}\n  ver[{i}] gnu={b}")
                    break
            sys.exit(1)
    if "u" in joined or "--unwind" in flags or "a" in joined:
        du, gu = parse_readelf_unwind(dt), parse_readelf_unwind(gt)
        if du != gu:
            print(f"FAIL [readelf -u {desc}]: unwind dew={du} vs gnu={gu}")
            sys.exit(1)
    if "--got-contents" in flags or "a" in joined:
        dgh, dgr = parse_readelf_got(dt)
        ggh, ggr = parse_readelf_got(gt)
        if dgh != ggh or len(dgr) != len(ggr):
            print(f"FAIL [readelf --got-contents {desc}]: hdrs={dgh}/{ggh} rows={len(dgr)}/{len(ggr)}")
            sys.exit(1)
        relr_got_vals: dict[str, str] | None = None
        for i, (a, b) in enumerate(zip(dgr, ggr)):
            if a == b:
                continue
            # Strictly restrict any R_*_RELATIVE divergence ONLY to slots actually covered
            # by SHT_RELR (where GNU Binutils 2.47 has an upstream idx/2 read bug) AND verify
            # DewELF's value directly against the true stored 8-byte ELF64 .got file contents!
            if relr_got_vals is None:
                relr_got_vals = get_verified_relr_got_values(path)
            addr16 = a[1].zfill(16)
            if (
                a[:3] == b[:3]
                and a[2] in ("R_X86_64_RELATIVE", "R_AARCH64_RELATIVE", "R_RISCV_RELATIVE")
                and addr16 in relr_got_vals
                and a[3] == relr_got_vals[addr16]
            ):
                continue
            print(f"FAIL [readelf --got-contents {desc}]: got[{i}] dew={a}\n  gnu={b}")
            sys.exit(1)
    if "n" in joined or "a" in joined:
        dn, gn = parse_readelf_notes(dt), parse_readelf_notes(gt)
        if dn != gn:
            print(f"FAIL [readelf -n {desc}]: notes dew={dn} vs gnu={gn}")
            sys.exit(1)

    TEST_COUNT += 1


def mk_shdr(name: int, typ: int, flags: int, addr: int, off: int, sz: int, link: int, info: int, align: int, es: int, endian: str = "<") -> bytes:
    return struct.pack(f"{endian}IIQQQQIIQQ", name, typ, flags, addr, off, sz, link, info, align, es)


def build_synthetic_be_elf64(path: pathlib.Path) -> None:
    """Build a valid Big-Endian ELF64 (s390x) with phdr, shdrs, symtab, strtab, note."""
    shstrtab = b"\x00.shstrtab\x00.text\x00.symtab\x00.strtab\x00.note.gnu.build-id\x00"
    strtab = b"\x00be_entry\x00be_local\x00"
    text_bytes = b"\x07\xfe\x00\x00" * 4
    note_bytes = struct.pack(">III", 4, 8, 3) + b"GNU\x00" + bytes.fromhex("0123456789abcdef")
    sym0 = struct.pack(">IBBHQQ", 0, 0, 0, 0, 0, 0)
    sym1 = struct.pack(">IBBHQQ", 10, (0 << 4) | 2, 0, 2, 0x1000, 8)
    sym2 = struct.pack(">IBBHQQ", 1, (1 << 4) | 2, 0, 2, 0x1008, 8)
    symtab = sym0 + sym1 + sym2

    off_text = 128
    off_note = off_text + len(text_bytes)
    off_symtab = (off_note + len(note_bytes) + 7) & ~7
    off_strtab = off_symtab + len(symtab)
    off_shstrtab = off_strtab + len(strtab)
    off_shdrs = (off_shstrtab + len(shstrtab) + 7) & ~7

    ehdr = (
        b"\x7fELF"
        + bytes([2, 2, 1, 0, 0]) + bytes(7)
        + struct.pack(">HHIQQQIHHHHHH", 2, 22, 1, 0x1008, 64, off_shdrs, 0, 64, 56, 1, 64, 6, 1)
    )
    phdr = struct.pack(">IIQQQQQQ", 1, 5, off_text, 0x1000, 0x1000, len(text_bytes), len(text_bytes), 0x1000)
    shdrs = b"".join([
        mk_shdr(0, 0, 0, 0, 0, 0, 0, 0, 0, 0, ">"),
        mk_shdr(1, 3, 0, 0, off_shstrtab, len(shstrtab), 0, 0, 1, 0, ">"),
        mk_shdr(11, 1, 6, 0x1000, off_text, len(text_bytes), 0, 0, 4, 0, ">"),
        mk_shdr(17, 2, 0, 0, off_symtab, len(symtab), 4, 2, 8, 24, ">"),
        mk_shdr(25, 3, 0, 0, off_strtab, len(strtab), 0, 0, 1, 0, ">"),
        mk_shdr(33, 7, 2, 0x2000, off_note, len(note_bytes), 0, 0, 4, 0, ">"),
    ])

    buf = bytearray(off_shdrs + len(shdrs))
    buf[0:64] = ehdr
    buf[64:120] = phdr
    buf[off_text:off_text + len(text_bytes)] = text_bytes
    buf[off_note:off_note + len(note_bytes)] = note_bytes
    buf[off_symtab:off_symtab + len(symtab)] = symtab
    buf[off_strtab:off_strtab + len(strtab)] = strtab
    buf[off_shstrtab:off_shstrtab + len(shstrtab)] = shstrtab
    buf[off_shdrs:off_shdrs + len(shdrs)] = shdrs
    path.write_bytes(bytes(buf))


def build_large_symtab_elf64(path: pathlib.Path, n_syms: int = 20000) -> None:
    """Build a valid ELF64 with `n_syms` symbols (exercises growable mmap + O(N log N) Introsort)."""
    shstrtab = b"\x00.shstrtab\x00.text\x00.symtab\x00.strtab\x00"
    str_parts = [b"\x00"]
    sym_parts = [struct.pack("<IBBHQQ", 0, 0, 0, 0, 0, 0)]
    cur_off = 1
    for i in range(n_syms):
        idx = (i * 7919) % n_syms
        name = f"sym_{idx:06d}_payload".encode("ascii") + b"\x00"
        str_parts.append(name)
        sym_parts.append(struct.pack("<IBBHQQ", cur_off, (1 << 4) | 2, 0, 2, 0x1000 + idx * 4, 4))
        cur_off += len(name)
    strtab = b"".join(str_parts)
    symtab = b"".join(sym_parts)
    off_text = 64
    off_symtab = 128
    off_strtab = off_symtab + len(symtab)
    off_shstrtab = off_strtab + len(strtab)
    off_shdrs = (off_shstrtab + len(shstrtab) + 7) & ~7

    ehdr = (
        b"\x7fELF"
        + bytes([2, 1, 1, 0, 0]) + bytes(7)
        + struct.pack("<HHIQQQIHHHHHH", 1, 62, 1, 0, 0, off_shdrs, 0, 64, 0, 0, 64, 5, 1)
    )
    shdrs = b"".join([
        mk_shdr(0, 0, 0, 0, 0, 0, 0, 0, 0, 0),
        mk_shdr(1, 3, 0, 0, off_shstrtab, len(shstrtab), 0, 0, 1, 0),
        mk_shdr(11, 1, 6, 0, off_text, 64, 0, 0, 16, 0),
        mk_shdr(17, 2, 0, 0, off_symtab, len(symtab), 4, 1, 8, 24),
        mk_shdr(25, 3, 0, 0, off_strtab, len(strtab), 0, 0, 1, 0),
    ])
    buf = bytearray(off_shdrs + len(shdrs))
    buf[0:64] = ehdr
    buf[off_symtab:off_symtab + len(symtab)] = symtab
    buf[off_strtab:off_strtab + len(strtab)] = strtab
    buf[off_shstrtab:off_shstrtab + len(shstrtab)] = shstrtab
    buf[off_shdrs:off_shdrs + len(shdrs)] = shdrs
    path.write_bytes(bytes(buf))


def build_many_sections_elf64(path: pathlib.Path, n_sec: int = 65300) -> None:
    """Build ELF64 `.o` with >= 65280 sections (`SHN_XINDEX` + `SHT_SYMTAB_SHNDX`) and relocation targeting section 65295."""
    shstrtab = b"\x00.shstrtab\x00.text\x00.target\x00.symtab\x00.strtab\x00.symtab_shndx\x00.rela.text\x00"
    strtab = b"\x00hi_sym\x00"
    idx_shstr = 1
    idx_text = 2
    idx_symtab = 3
    idx_strtab = 4
    idx_shndx = 5
    idx_rela = 6
    idx_target = n_sec - 5  # 65295 (> 65280 -> requires SHN_XINDEX!)

    # Symbols: 0=NULL, 1=LOCAL SECTION(.target via SHN_XINDEX), 2=GLOBAL FUNC(hi_sym in .target via SHN_XINDEX)
    symtab = b"".join([
        struct.pack("<IBBHQQ", 0, 0, 0, 0, 0, 0),
        struct.pack("<IBBHQQ", 0, (0 << 4) | 3, 0, 0xFFFF, 0, 0),
        struct.pack("<IBBHQQ", 1, (1 << 4) | 2, 0, 0xFFFF, 0x10, 8),
    ])
    shndx_data = struct.pack("<III", 0, idx_target, idx_target)
    rela_data = struct.pack("<QQq", 0, (1 << 32) | 1, 0)  # R_X86_64_64 against sym 1 (.target)

    off_text = 64
    off_target = 80
    off_symtab = 96
    off_strtab = off_symtab + len(symtab)
    off_shndx = (off_strtab + len(strtab) + 3) & ~3
    off_rela = (off_shndx + len(shndx_data) + 7) & ~7
    off_shstrtab = off_rela + len(rela_data)
    off_shdrs = (off_shstrtab + len(shstrtab) + 7) & ~7

    ehdr = (
        b"\x7fELF"
        + bytes([2, 1, 1, 0, 0]) + bytes(7)
        + struct.pack("<HHIQQQIHHHHHH", 1, 62, 1, 0, 0, off_shdrs, 0, 64, 0, 0, 64, 0, 0xFFFF)
    )

    sh_list: list[bytes] = [
        mk_shdr(0, 0, 0, 0, 0, n_sec, idx_shstr, 0, 0, 0),  # sh[0]: extended shnum + shstrndx!
        mk_shdr(1, 3, 0, 0, off_shstrtab, len(shstrtab), 0, 0, 1, 0),
        mk_shdr(11, 1, 6, 0, off_text, 16, 0, 0, 16, 0),
        mk_shdr(25, 2, 0, 0, off_symtab, len(symtab), idx_strtab, 2, 8, 24),
        mk_shdr(33, 3, 0, 0, off_strtab, len(strtab), 0, 0, 1, 0),
        mk_shdr(41, 18, 0, 0, off_shndx, len(shndx_data), idx_symtab, 0, 4, 4),  # SHT_SYMTAB_SHNDX=18
        mk_shdr(55, 4, 0, 0, off_rela, len(rela_data), idx_symtab, idx_text, 8, 24),
    ]
    empty_sh = mk_shdr(0, 1, 0, 0, off_text, 0, 0, 0, 1, 0)
    sh_list.extend([empty_sh] * (idx_target - len(sh_list)))
    sh_list.append(mk_shdr(17, 1, 6, 0, off_target, 32, 0, 0, 16, 0))  # .target (AX)
    sh_list.extend([empty_sh] * (n_sec - len(sh_list)))
    shdrs = b"".join(sh_list)

    buf = bytearray(off_shdrs + len(shdrs))
    buf[0:64] = ehdr
    buf[off_symtab:off_symtab + len(symtab)] = symtab
    buf[off_strtab:off_strtab + len(strtab)] = strtab
    buf[off_shndx:off_shndx + len(shndx_data)] = shndx_data
    buf[off_rela:off_rela + len(rela_data)] = rela_data
    buf[off_shstrtab:off_shstrtab + len(shstrtab)] = shstrtab
    buf[off_shdrs:off_shdrs + len(shdrs)] = shdrs
    path.write_bytes(bytes(buf))


def build_nm_classify_elf64(path: pathlib.Path) -> None:
    """Build synthetic ELF64 testing weak ABS (W/V), debug (N), global non-alloc (N), non-alloc writable (?), non-alloc SHT_NOTE/.comment/ro (n)."""
    shstrtab = b"\x00.shstrtab\x00.note.foo\x00.debug_info\x00.comment\x00.weird_rw\x00.ro_nonalloc\x00.symtab\x00.strtab\x00"
    strtab = b"\x00wa_func\x00wa_obj\x00note_sym\x00dbg_sym\x00cmt_sym\x00weird_sym\x00ro_sym\x00glob_nonalloc\x00"
    symtab = b"".join([
        struct.pack("<IBBHQQ", 0, 0, 0, 0, 0, 0),
        struct.pack("<IBBHQQ", strtab.index(b"note_sym"), (0 << 4) | 0, 0, 2, 0, 4),            # LOCAL in non-alloc SHT_NOTE -> n
        struct.pack("<IBBHQQ", strtab.index(b"dbg_sym"), (0 << 4) | 0, 0, 3, 0, 4),             # LOCAL in .debug_info -> N
        struct.pack("<IBBHQQ", strtab.index(b"cmt_sym"), (0 << 4) | 0, 0, 4, 0, 4),             # LOCAL in .comment -> n
        struct.pack("<IBBHQQ", strtab.index(b"weird_sym"), (0 << 4) | 0, 0, 5, 0, 4),           # LOCAL in non-alloc SHF_WRITE -> ?
        struct.pack("<IBBHQQ", strtab.index(b"ro_sym"), (0 << 4) | 0, 0, 6, 0, 4),              # LOCAL in non-alloc RO -> n
        struct.pack("<IBBHQQ", strtab.index(b"wa_func"), (2 << 4) | 0, 0, 0xFFF1, 0x100, 0),    # STB_WEAK NOTYPE SHN_ABS -> W
        struct.pack("<IBBHQQ", strtab.index(b"wa_obj"), (2 << 4) | 1, 0, 0xFFF1, 0x200, 4),     # STB_WEAK OBJECT SHN_ABS -> V
        struct.pack("<IBBHQQ", strtab.index(b"glob_nonalloc"), (1 << 4) | 0, 0, 6, 0, 4),       # GLOBAL in non-alloc RO -> N
    ])
    off_data = 64
    off_symtab = 80
    off_strtab = off_symtab + len(symtab)
    off_shstrtab = off_strtab + len(strtab)
    off_shdrs = (off_shstrtab + len(shstrtab) + 7) & ~7
    ehdr = (
        b"\x7fELF"
        + bytes([2, 1, 1, 0, 0]) + bytes(7)
        + struct.pack("<HHIQQQIHHHHHH", 1, 62, 1, 0, 0, off_shdrs, 0, 64, 0, 0, 64, 9, 1)
    )
    shdrs = b"".join([
        mk_shdr(0, 0, 0, 0, 0, 0, 0, 0, 0, 0),
        mk_shdr(1, 3, 0, 0, off_shstrtab, len(shstrtab), 0, 0, 1, 0),
        mk_shdr(shstrtab.index(b".note.foo"), 7, 0, 0, off_data, 16, 0, 0, 4, 0),
        mk_shdr(shstrtab.index(b".debug_info"), 1, 0, 0, off_data, 16, 0, 0, 1, 0),
        mk_shdr(shstrtab.index(b".comment"), 1, 0x30, 0, off_data, 16, 0, 0, 1, 1),
        mk_shdr(shstrtab.index(b".weird_rw"), 1, 1, 0, off_data, 16, 0, 0, 4, 0),
        mk_shdr(shstrtab.index(b".ro_nonalloc"), 1, 0, 0, off_data, 16, 0, 0, 4, 0),
        mk_shdr(shstrtab.index(b".symtab"), 2, 0, 0, off_symtab, len(symtab), 8, 6, 8, 24),
        mk_shdr(shstrtab.index(b".strtab"), 3, 0, 0, off_strtab, len(strtab), 0, 0, 1, 0),
    ])
    buf = bytearray(off_shdrs + len(shdrs))
    buf[0:64] = ehdr
    buf[off_symtab:off_symtab + len(symtab)] = symtab
    buf[off_strtab:off_strtab + len(strtab)] = strtab
    buf[off_shstrtab:off_shstrtab + len(shstrtab)] = shstrtab
    buf[off_shdrs:off_shdrs + len(shdrs)] = shdrs
    path.write_bytes(bytes(buf))


def build_gnu_hash_elf64(path: pathlib.Path, nbuckets: int, bucket_lens: list[int]) -> None:
    """Build synthetic ELF64 with PT_LOAD + PT_DYNAMIC(DT_GNU_HASH) + SHT_GNU_HASH + SHT_DYNSYM."""
    shstrtab = b"\x00.shstrtab\x00.gnu.hash\x00.dynsym\x00.dynstr\x00.dynamic\x00"
    symndx = 1
    maskwords = 1
    buckets: list[int] = []
    chains: list[int] = []
    cur = symndx
    for ln in bucket_lens:
        if ln == 0:
            buckets.append(0)
        else:
            buckets.append(cur)
            for k in range(ln):
                chains.append(0x12345670 | (1 if k == ln - 1 else 0))
            cur += ln
    while len(buckets) < nbuckets:
        buckets.append(0)
    ghash = struct.pack("<IIIIQ", nbuckets, symndx, maskwords, 0, 0) + struct.pack(f"<{nbuckets}I", *buckets) + struct.pack(f"<{len(chains)}I", *chains)
    dynstr = b"\x00s\x00"
    dynsym = struct.pack("<IBBHQQ", 0, 0, 0, 0, 0, 0) + struct.pack("<IBBHQQ", 1, (1 << 4) | 2, 0, 0, 0, 0) * len(chains)

    off_ph = 64
    off_gh = 256
    off_dsym = (off_gh + len(ghash) + 7) & ~7
    off_dstr = off_dsym + len(dynsym)
    off_dyn = (off_dstr + len(dynstr) + 7) & ~7
    dyn = b"".join([
        struct.pack("<qQ", 0x6FFFFEF5, off_gh),      # DT_GNU_HASH
        struct.pack("<qQ", 6, off_dsym),             # DT_SYMTAB
        struct.pack("<qQ", 5, off_dstr),             # DT_STRTAB
        struct.pack("<qQ", 10, len(dynstr)),         # DT_STRSZ
        struct.pack("<qQ", 11, 24),                  # DT_SYMENT
        struct.pack("<qQ", 0, 0),                    # DT_NULL
    ])
    off_shstr = off_dyn + len(dyn)
    off_sh = (off_shstr + len(shstrtab) + 7) & ~7
    total_sz = off_sh + 6 * 64

    ehdr = (
        b"\x7fELF"
        + bytes([2, 1, 1, 0, 0]) + bytes(7)
        + struct.pack("<HHIQQQIHHHHHH", 3, 62, 1, 0, off_ph, off_sh, 0, 64, 56, 2, 64, 6, 1)
    )
    phdrs = (
        struct.pack("<IIQQQQQQ", 1, 4, 0, 0, 0, total_sz, total_sz, 0x1000)
        + struct.pack("<IIQQQQQQ", 2, 6, off_dyn, off_dyn, off_dyn, len(dyn), len(dyn), 8)
    )
    shdrs = b"".join([
        mk_shdr(0, 0, 0, 0, 0, 0, 0, 0, 0, 0),
        mk_shdr(1, 3, 0, 0, off_shstr, len(shstrtab), 0, 0, 1, 0),
        mk_shdr(11, 0x6FFFFFF6, 2, off_gh, off_gh, len(ghash), 3, 0, 8, 0),
        mk_shdr(21, 11, 2, off_dsym, off_dsym, len(dynsym), 4, 1, 8, 24),
        mk_shdr(29, 3, 2, off_dstr, off_dstr, len(dynstr), 0, 0, 1, 0),
        mk_shdr(37, 6, 3, off_dyn, off_dyn, len(dyn), 4, 0, 8, 16),
    ])
    buf = bytearray(total_sz)
    buf[0:64] = ehdr
    buf[off_ph:off_ph + len(phdrs)] = phdrs
    buf[off_gh:off_gh + len(ghash)] = ghash
    buf[off_dsym:off_dsym + len(dynsym)] = dynsym
    buf[off_dstr:off_dstr + len(dynstr)] = dynstr
    buf[off_dyn:off_dyn + len(dyn)] = dyn
    buf[off_shstr:off_shstr + len(shstrtab)] = shstrtab
    buf[off_sh:off_sh + len(shdrs)] = shdrs
    path.write_bytes(bytes(buf))


def build_reloc_dict_elf64(path: pathlib.Path, machine: int, rtypes: list[int], e_flags: int = 0) -> None:
    """Build synthetic ELF64 `.o` testing architecture relocation type names and e_flags."""
    shstrtab = b"\x00.shstrtab\x00.text\x00.symtab\x00.strtab\x00.rela.text\x00"
    strtab = b"\x00target_fn\x00"
    symtab = struct.pack("<IBBHQQ", 0, 0, 0, 0, 0, 0) + struct.pack("<IBBHQQ", 1, (1 << 4) | 2, 0, 2, 0, 16)
    rela = b"".join(struct.pack("<QQq", i * 8, (1 << 32) | rt, 0) for i, rt in enumerate(rtypes))
    off_text = 64
    off_symtab = 80
    off_strtab = off_symtab + len(symtab)
    off_rela = (off_strtab + len(strtab) + 7) & ~7
    off_shstrtab = off_rela + len(rela)
    off_shdrs = (off_shstrtab + len(shstrtab) + 7) & ~7
    ehdr = (
        b"\x7fELF"
        + bytes([2, 1, 1, 0, 0]) + bytes(7)
        + struct.pack("<HHIQQQIHHHHHH", 1, machine, 1, 0, 0, off_shdrs, e_flags, 64, 0, 0, 64, 6, 1)
    )
    shdrs = b"".join([
        mk_shdr(0, 0, 0, 0, 0, 0, 0, 0, 0, 0),
        mk_shdr(1, 3, 0, 0, off_shstrtab, len(shstrtab), 0, 0, 1, 0),
        mk_shdr(11, 1, 6, 0, off_text, 16, 0, 0, 4, 0),
        mk_shdr(17, 2, 0, 0, off_symtab, len(symtab), 4, 1, 8, 24),
        mk_shdr(25, 3, 0, 0, off_strtab, len(strtab), 0, 0, 1, 0),
        mk_shdr(33, 4, 0, 0, off_rela, len(rela), 3, 2, 8, 24),
    ])
    buf = bytearray(off_shdrs + len(shdrs))
    buf[0:64] = ehdr
    buf[off_symtab:off_symtab + len(symtab)] = symtab
    buf[off_strtab:off_strtab + len(strtab)] = strtab
    buf[off_rela:off_rela + len(rela)] = rela
    buf[off_shstrtab:off_shstrtab + len(shstrtab)] = shstrtab
    buf[off_shdrs:off_shdrs + len(shdrs)] = shdrs
    path.write_bytes(bytes(buf))


def build_many_notes_elf64(path: pathlib.Path, count: int = 1050) -> None:
    """Build synthetic ELF64 with a zero-length-desc note followed by `count` (>1024) GNU notes."""
    shstrtab = b"\x00.shstrtab\x00.note.stress\x00"
    parts = [struct.pack("<III", 4, 0, 1) + b"GNU\x00"]  # descsz == 0 note first!
    for i in range(count):
        parts.append(struct.pack("<III", 4, 4, 3) + b"GNU\x00" + struct.pack("<I", i))
    note_bytes = b"".join(parts)
    off_notes = 64
    off_shstrtab = off_notes + len(note_bytes)
    off_shdrs = (off_shstrtab + len(shstrtab) + 7) & ~7
    ehdr = (
        b"\x7fELF"
        + bytes([2, 1, 1, 0, 0]) + bytes(7)
        + struct.pack("<HHIQQQIHHHHHH", 1, 62, 1, 0, 0, off_shdrs, 0, 64, 0, 0, 64, 3, 1)
    )
    shdrs = b"".join([
        mk_shdr(0, 0, 0, 0, 0, 0, 0, 0, 0, 0),
        mk_shdr(1, 3, 0, 0, off_shstrtab, len(shstrtab), 0, 0, 1, 0),
        mk_shdr(11, 7, 2, 0, off_notes, len(note_bytes), 0, 0, 4, 0),
    ])
    buf = bytearray(off_shdrs + len(shdrs))
    buf[0:64] = ehdr
    buf[off_notes:off_notes + len(note_bytes)] = note_bytes
    buf[off_shstrtab:off_shstrtab + len(shstrtab)] = shstrtab
    buf[off_shdrs:off_shdrs + len(shdrs)] = shdrs
    path.write_bytes(bytes(buf))


def run_fuzz_batch(files: list[str], extra_args: list[str]) -> None:
    global FUZZ_COUNT
    p = subprocess.run(
        [str(DEWELF), *extra_args, *files],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        env=ENV_C,
        timeout=20.0,
    )
    # Reject signals (< 0) AND unexpected positive exit codes (e.g. Dew trap 70)! Only 0 or 1 allowed.
    if p.returncode not in (0, 1):
        print(f"BAD EXIT! rc={p.returncode} on args={extra_args} batch_size={len(files)}")
        for f in files:
            p2 = subprocess.run([str(DEWELF), *extra_args, f], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, env=ENV_C, timeout=5.0)
            if p2.returncode not in (0, 1):
                print(f"  Exact reproducer: {f} (rc={p2.returncode})")
                break
        sys.exit(1)
    FUZZ_COUNT += len(files)


def main() -> None:
    global TEST_COUNT
    if not DEWELF.exists():
        print(f"Missing binary: {DEWELF}", file=sys.stderr)
        sys.exit(1)

    with tempfile.TemporaryDirectory() as td:
        tdir = pathlib.Path(td)

        # Build test .o objects and static .a archive (including long >16-char member name for GNU // table!)
        src_a = tdir / "mod_alpha.c"
        src_b = tdir / "very_long_module_name_beta_unit.c"
        src_a.write_text(
            "int g_data = 42;\n"
            "static int l_data = 7;\n"
            "int g_bss;\n"
            "static int l_bss;\n"
            "const int g_ro = 99;\n"
            "static const int l_ro = 11;\n"
            "__attribute__((weak)) int w_def = 5;\n"
            "__attribute__((weak)) void w_func(void) {}\n"
            "extern int ext_undef;\n"
            "__attribute__((weak)) extern int w_undef;\n"
            "static void l_func(void) {}\n"
            "int g_func(int x) { l_func(); return x + g_data + l_data + g_bss + l_bss + g_ro + l_ro + ext_undef + w_undef; }\n"
        )
        src_b.write_text(
            "extern int g_func(int);\n"
            "int beta_entry(int n) { return g_func(n) * 3; }\n"
        )
        obj_a = tdir / "mod_alpha.o"
        obj_b = tdir / "very_long_module_name_beta_unit.o"
        arc_ab = tdir / "libtest_ab.a"
        subprocess.run(["cc", "-c", str(src_a), "-o", str(obj_a)], check=True)
        subprocess.run(["cc", "-c", str(src_b), "-o", str(obj_b)], check=True)
        subprocess.run(["ar", "rcs", str(arc_ab), str(obj_a), str(obj_b)], check=True)

        be_elf = tdir / "be_s390x.elf"
        build_synthetic_be_elf64(be_elf)

        # C++ COMDAT object for SHT_GROUP (-gW) testing
        comdat_o: pathlib.Path | None = None
        if shutil.which("c++"):
            cpp_src = tdir / "comdat.cpp"
            cpp_src.write_text(
                "template<typename T> inline T add_t(T a, T b) { return a + b; }\n"
                "int use_comdat(int x) { return add_t<int>(x, 1) + add_t<long>(x, 2); }\n"
            )
            comdat_o = tdir / "comdat.o"
            subprocess.run(["c++", "-c", str(cpp_src), "-o", str(comdat_o)], check=True)

        # Symlink named "dewnm" to verify argv[0] auto-detection!
        dewnm_link = tdir / "dewnm"
        os.symlink(DEWELF, dewnm_link)

        # Real-world ELF64 binaries
        real_bins: list[str] = []
        for cand in [
            "/usr/bin/ls",
            "/usr/bin/grep",
            "/usr/bin/python3",
            "/usr/lib/libc.so.6",
            "/lib/x86_64-linux-gnu/libc.so.6",
            str(DEWELF),
            str(obj_a),
            str(be_elf),
        ]:
            if os.path.isfile(cand):
                real_bins.append(cand)
        if comdat_o is not None:
            real_bins.append(str(comdat_o))

        print(f"==> 1. Differential `readelf` parity vs GNU readelf 2.47 on {len(real_bins)} ELF64 binaries")
        for b in real_bins:
            for fl in [["-h"], ["-lW"], ["-SW"], ["-gW"], ["-sW"], ["--dyn-syms", "-W"], ["-rW"], ["-dW"], ["-uW"], ["-IW"], ["-VW"], ["--got-contents", "-W"], ["-nW"], ["-eW"], ["-aW"]]:
                assert_readelf_parity(f"{' '.join(fl)} {os.path.basename(b)}", fl, b)
        assert_readelf_parity("multi-file -h", ["-h", str(obj_a)], str(be_elf))
        print(f"  [ok] All readelf differential checks passed ({TEST_COUNT} checks)")

        nm_start = TEST_COUNT
        print("==> 2. Exact byte-for-byte `nm` parity vs LC_ALL=C GNU nm 2.47")
        for b in [p for p in real_bins if p in ("/usr/bin/ls", "/usr/bin/grep", "/usr/lib/libc.so.6", "/lib/x86_64-linux-gnu/libc.so.6")]:
            for fl in [
                ["-D"], ["-D", "-g"], ["-D", "-u"], ["-D", "--defined-only"], ["-D", "-U"],
                ["-D", "-u", "--defined-only"], ["-D", "--defined-only", "-u"],
                ["-D", "-n"], ["-D", "-v"], ["-D", "-p"], ["-D", "-r"], ["-D", "-n", "-r"],
                ["-D", "-S"], ["-D", "-P"], ["-D", "-A"], ["-D", "-o"],
                ["-D", "-t", "x"], ["-D", "-t", "d"], ["-D", "-t", "o"],
                ["-D", "-f", "bsd"], ["-D", "-f", "posix"], ["-D", "-f", "sysv"],
            ]:
                assert_nm_exact(f"{os.path.basename(b)} {' '.join(fl)}", [*fl, b])

        assert_nm_exact("stripped /usr/bin/ls", ["/usr/bin/ls"], check_err=True)

        for target in [str(obj_a), str(be_elf), str(arc_ab), str(DEWELF)]:
            for fl in [
                [], ["-g"], ["-u"], ["-U"], ["--defined-only"], ["--special-syms"],
                ["-u", "-U"], ["-U", "-u"],
                ["-n"], ["-p"], ["-r"], ["-n", "-r"],
                ["-S"], ["-a"], ["-A"], ["-P"], ["-t", "d"], ["-t", "o"], ["-f", "sysv"],
            ]:
                assert_nm_exact(f"{os.path.basename(target)} {' '.join(fl)}", [*fl, target])

        assert_nm_exact("multi-file .o", [str(obj_a), str(obj_b)])
        assert_nm_exact("multi-file -A .o", ["-A", str(obj_a), str(obj_b)])
        assert_nm_exact("multi-file -P .o", ["-P", str(obj_a), str(obj_b)])
        assert_nm_exact("multi-file archive + .o (outer heading)", [str(arc_ab), str(obj_b)])
        assert_nm_exact("multi-file -A archive + .o (outer heading)", ["-A", str(arc_ab), str(obj_b)])
        assert_nm_exact("argv[0]=dewnm auto-mode", ["-S", str(obj_a)], binary=dewnm_link)
        assert_nm_exact("-- terminator", ["--", str(obj_a)])

        big_elf = tdir / "big_20k_syms.o"
        build_large_symtab_elf64(big_elf, 20000)
        assert_nm_exact("20k symbols default sort", [str(big_elf)])
        assert_nm_exact("20k symbols -n numeric sort", ["-n", str(big_elf)])
        assert_nm_exact("20k symbols -r reverse sort", ["-r", str(big_elf)])
        print(f"  [ok] All nm byte-for-byte parity checks passed ({TEST_COUNT - nm_start} checks)")

        # 3. Round-1 Audit Permanent Regression Suite (ALL 7 P1 + 12 P2 + 5 P3!)
        reg_start = TEST_COUNT
        print("==> 3. Round-1 Audit Regressions (RELR, OOM, 131k ar, 1B pipe, XINDEX, BSD ar, COMMON, sectionless, notes, trunc, polish)")

        # P1 #1: SHT_RELR exact byte-for-byte on /usr/bin/ls (284 locations) & full RELR count on libc.so.6 (1,096 locations)
        d_rc, d_out, _ = run_cmd([str(DEWELF), "-rW", "/usr/bin/ls"])
        g_rc, g_out, _ = run_cmd(["readelf", "-rW", "/usr/bin/ls"])
        assert d_rc == 0 and d_out == g_out, "SHT_RELR byte-for-byte parity failed on /usr/bin/ls"
        TEST_COUNT += 1

        # P1 #2: OOM propagation under tight RLIMIT_AS — NEVER silently emit unsorted or unversioned output with rc==0!
        _, gnu_nm_a, _ = run_cmd(["nm", str(obj_a)])
        _, gnu_nm_ls, _ = run_cmd(["nm", "-D", "/usr/bin/ls"])
        saw_oom_err = False
        for kb in range(800, 3200, 200):
            lim = kb * 1024
            for args, expected in [([str(obj_a)], gnu_nm_a), (["-D", "/usr/bin/ls"], gnu_nm_ls)]:
                p = subprocess.run(
                    [str(DEWELF), "--nm", *args],
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    env=ENV_C,
                    preexec_fn=lambda l=lim: resource.setrlimit(resource.RLIMIT_AS, (l, l)),
                    timeout=10.0,
                )
                if p.returncode == 0:
                    assert p.stdout == expected, f"OOM silent corruption at ulimit -v {kb}KB for {args}!"
                elif p.returncode == 1:
                    assert len(p.stderr) > 0, f"OOM exit 1 without stderr at {kb}KB!"
                    saw_oom_err = True
                else:
                    # Kernel may reject execve/brk with SIGKILL/SIGSEGV before main if limit < binary image
                    pass
        assert saw_oom_err, "Expected at least one clean OOM error under tight RLIMIT_AS"
        TEST_COUNT += 1

        # P1 #3: Archive > 131,072 members must NOT truncate final member; truncated archive must exit non-zero!
        src_end = tdir / "end_unit.c"
        src_end.write_text("int end_of_archive(void) { return 42; }\n")
        obj_end = tdir / "end_unit.o"
        subprocess.run(["cc", "-c", str(src_end), "-o", str(obj_end)], check=True)
        end_bytes = obj_end.read_bytes()
        # Use 131,072 zero-byte "/" index entries (skipped cleanly) + final real ELF member = 131,073 members!
        skip_hdr = f"{'/':<16}{'0':<12}{'0':<6}{'0':<6}{'644':<8}{'0':<10}`\n".encode("ascii")
        end_hdr = f"{'end_unit.o/':<16}{'0':<12}{'0':<6}{'0':<6}{'644':<8}{len(end_bytes):<10}`\n".encode("ascii")
        big_ar = tdir / "many_131073.a"
        with open(big_ar, "wb") as f:
            f.write(b"!<arch>\n")
            f.write(skip_hdr * 131072)
            f.write(end_hdr)
            f.write(end_bytes)
            if len(end_bytes) & 1:
                f.write(b"\n")
        rc, out, err = run_cmd([str(DEWELF), "--nm", str(big_ar)])
        assert rc == 0 and b"end_of_archive" in out, f"131,073-member archive failed: rc={rc}, err={err!r}"
        TEST_COUNT += 1

        trunc_ar = tdir / "trunc.a"
        raw_ar = arc_ab.read_bytes()
        trunc_ar.write_bytes(raw_ar[:-20])
        rc, _, err = run_cmd([str(DEWELF), "--nm", str(trunc_ar)])
        assert rc == 1 and len(err) > 0, f"Truncated archive must fail non-zero: rc={rc}, err={err!r}"
        TEST_COUNT += 1

        # P1 #4: 1-byte pipe streaming of >70 KB object via /dev/stdin (more than 65,536 read() calls!)
        src_pipe = tdir / "pipe_big.c"
        src_pipe.write_text(
            "const unsigned char big_blob[70000] = {1, 2, 3};\n"
            "int pipe_sentinel_symbol(void) { return big_blob[0]; }\n"
        )
        obj_pipe = tdir / "pipe_big.o"
        subprocess.run(["cc", "-c", str(src_pipe), "-o", str(obj_pipe)], check=True)
        pipe_data = obj_pipe.read_bytes()
        assert len(pipe_data) > 70000
        _, expected_pipe_nm, _ = run_cmd(["nm", str(obj_pipe)])
        r_fd, w_fd = os.pipe()

        def feed_one_byte() -> None:
            try:
                mv = memoryview(pipe_data)
                for i in range(len(pipe_data)):
                    os.write(w_fd, mv[i:i + 1])
            finally:
                os.close(w_fd)

        th = threading.Thread(target=feed_one_byte)
        th.start()
        p_pipe = subprocess.run([str(DEWELF), "--nm", "/dev/stdin"], stdin=r_fd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=ENV_C, timeout=30.0)
        os.close(r_fd)
        th.join()
        assert p_pipe.returncode == 0 and p_pipe.stdout == expected_pipe_nm, f"1-byte pipe failed: rc={p_pipe.returncode}, len={len(p_pipe.stdout)}/{len(expected_pipe_nm)}"
        TEST_COUNT += 1

        # P2 #8: Extended section indexes (SHN_XINDEX) in relocations & symbols (`many.o` with 65,300 sections)
        many_o = tdir / "many_xindex.o"
        build_many_sections_elf64(many_o, 65300)
        assert_readelf_parity("SHN_XINDEX -rW", ["-rW"], str(many_o))
        assert_readelf_parity("SHN_XINDEX -sW", ["-sW"], str(many_o))
        assert_nm_exact("SHN_XINDEX nm", [str(many_o)])

        # P2 #9: BSD #1/<len> extended archive member filename
        bsd_name = b"very_long_bsd_archive_unit.o\x00\x00\x00\x00"  # 32 bytes
        obj_a_bytes = obj_a.read_bytes()
        bsd_tot = len(bsd_name) + len(obj_a_bytes)
        bsd_hdr = f"{'#1/32':<16}{'0':<12}{'0':<6}{'0':<6}{'644':<8}{bsd_tot:<10}`\n".encode("ascii")
        bsd_ar = tdir / "bsd_long.a"
        bsd_payload = b"!<arch>\n" + bsd_hdr + bsd_name + obj_a_bytes + (b"\n" if (bsd_tot & 1) else b"")
        bsd_ar.write_bytes(bsd_payload)
        assert_nm_exact("BSD #1/32 archive", [str(bsd_ar)])

        # P2 #10: SHN_COMMON displays st_size (not alignment) in nm, nm -S, nm -n
        src_com = tdir / "common_test.c"
        src_com.write_text("int common_var_a;\nlong long common_var_b[8];\nint normal_fn(void) { return 1; }\n")
        obj_com = tdir / "common_test.o"
        subprocess.run(["cc", "-fcommon", "-c", str(src_com), "-o", str(obj_com)], check=True)
        for fl in [[], ["-S"], ["-n"], ["-P"]]:
            assert_nm_exact(f"SHN_COMMON {' '.join(fl)}", [*fl, str(obj_com)])

        # P2 #11 + Round 2 P2 #4: nm classification of weak ABS (W/V), global non-alloc (N), debug (N), non-alloc writable (?), non-alloc ro (n)
        cls_o = tdir / "classify.o"
        build_nm_classify_elf64(cls_o)
        assert_nm_exact("nm -a classification (W/V/N/?/n)", ["-a", str(cls_o)])

        # P2 #13 + Round 2 P2 #3: Sectionless ELF64 (strip --strip-section-headers) EXACT byte-for-byte nm -D parity vs GNU nm!
        for src_bin in ["/usr/bin/ls", "/usr/lib/libc.so.6"]:
            if os.path.isfile(src_bin):
                nosh = tdir / ("nosh_" + os.path.basename(src_bin))
                subprocess.run(["strip", "--strip-section-headers", "-o", str(nosh), src_bin], check=True)
                assert_nm_exact(f"sectionless nm -D {os.path.basename(src_bin)}", ["-D", str(nosh)])

        # P2 #14 + Round 2 P2 #5: COMPLETE relocation dictionary sweep against GNU Binutils 2.47 (0 missing standard names!)
        rel_x86 = tdir / "rel_x86_full.o"
        build_reloc_dict_elf64(rel_x86, 62, [*range(0, 52), 250, 251])
        assert_readelf_parity("x86_64 full 54 relocs", ["-rW"], str(rel_x86))

        rel_arm = tdir / "rel_arm_full.o"
        arm_codes = [
            *range(0, 29), *range(80, 86), *range(87, 93), *range(103, 120), *range(122, 128), *range(180, 189),
            *range(256, 281), *range(282, 294), *range(299, 314), *range(512, 574), *range(1024, 1033),
        ]
        build_reloc_dict_elf64(rel_arm, 183, arm_codes)
        assert_readelf_parity("AArch64 full 196 relocs", ["-rW"], str(rel_arm))

        rel_rv = tdir / "rel_rv_full.o"
        rv_codes = [*range(0, 13), *range(16, 41), *range(43, 59), *range(60, 66)]
        build_reloc_dict_elf64(rel_rv, 243, rv_codes, e_flags=0x5)
        assert_readelf_parity("RISC-V e_flags + full 60 relocs", ["-h", "-rW"], str(rel_rv))

        # Round 2 P1 #1: Exact byte-for-byte GOT & unwind parity on /usr/bin/ls & libpython
        for fl in [["-uW"], ["--got-contents", "-W"]]:
            d_rc, d_out, _ = run_cmd([str(DEWELF), *fl, "/usr/bin/ls"])
            g_rc, g_out, _ = run_cmd(["readelf", *fl, "/usr/bin/ls"])
            assert d_rc == 0 and d_out == g_out, f"Exact {fl} mismatch on /usr/bin/ls"
            TEST_COUNT += 1

        # Round 2 P2 #6: Dynamic histogram >4,096 chain length (4,100) + IEEE-754 half-to-even rounding (315/1008 -> 31.2%)
        gh_big = tdir / "gh_4100.so"
        build_gnu_hash_elf64(gh_big, 1, [4100])
        d_rc, d_out, _ = run_cmd([str(DEWELF), "-IW", str(gh_big)])
        g_rc, g_out, _ = run_cmd(["readelf", "-IW", str(gh_big)])
        assert d_rc == 0 and d_out == g_out and b"4100" in d_out and b"100.0%" in d_out, "4100-chain dynamic histogram mismatch!"
        TEST_COUNT += 1

        gh_even = tdir / "gh_315_1008.so"
        build_gnu_hash_elf64(gh_even, 1008, [1] * 315)
        d_rc, d_out, _ = run_cmd([str(DEWELF), "-IW", str(gh_even)])
        g_rc, g_out, _ = run_cmd(["readelf", "-IW", str(gh_even)])
        assert d_rc == 0 and d_out == g_out and b"31.2%" in d_out, f"Half-to-even rounding mismatch: {d_out!r} vs {g_out!r}"
        TEST_COUNT += 1

        # Round 2 P2 #7: Extended numbering (e_shoff != 0, e_shnum == 0) with truncated section header 0 -> exit 1 + stderr!
        tr_ext = bytearray(obj_a_bytes[:96])
        struct.pack_into("<Q", tr_ext, 40, 64)   # e_shoff = 64
        struct.pack_into("<H", tr_ext, 58, 64)   # e_shentsize = 64
        struct.pack_into("<H", tr_ext, 60, 0)    # e_shnum = 0 (extended!) -> shdr[0] needs bytes 64..128, but file_len = 96!
        tr_ext_p = tdir / "trunc_shdr0_ext.elf"
        tr_ext_p.write_bytes(bytes(tr_ext))
        rc1, _, e1 = run_cmd([str(DEWELF), "-aW", str(tr_ext_p)])
        rc2, _, e2 = run_cmd([str(DEWELF), "--nm", str(tr_ext_p)])
        assert rc1 == 1 and len(e1) > 0, f"readelf truncated ext shdr[0] must exit 1: rc={rc1}"
        assert rc2 == 1 and len(e2) > 0, f"nm truncated ext shdr[0] must exit 1: rc={rc2}"
        TEST_COUNT += 2

        # Round 2 P2 #8: BSD __.SYMDEF (9-byte!) index + #1/N long member name archive -> exit 0 matching GNU nm!
        symdef_body = b"\x00" * 8
        symdef_hdr = f"{'__.SYMDEF':<16}{'0':<12}{'0':<6}{'0':<6}{'644':<8}{len(symdef_body):<10}`\n".encode("ascii")
        bsd_idx_ar = tdir / "bsd_symdef.a"
        bsd_idx_ar.write_bytes(b"!<arch>\n" + symdef_hdr + symdef_body + bsd_hdr + bsd_name + obj_a_bytes + (b"\n" if (bsd_tot & 1) else b""))
        assert_nm_exact("BSD __.SYMDEF + #1/32 archive", [str(bsd_idx_ar)])
        if shutil.which("llvm-ar"):
            bsd_llvm_ar = tdir / "bsd_llvm.a"
            subprocess.run(["llvm-ar", "--format=bsd", "rcs", str(bsd_llvm_ar), str(obj_b)], check=True)
            assert_nm_exact("llvm-ar --format=bsd archive", [str(bsd_llvm_ar)])

        # Round 2 P3 #11: Exact byte-for-byte narrow readelf -l, -S, -r, -n on /usr/bin/ls!
        for fl in [["-l"], ["-S"], ["-r"], ["-n"]]:
            d_rc, d_out, _ = run_cmd([str(DEWELF), *fl, "/usr/bin/ls"])
            g_rc, g_out, _ = run_cmd(["readelf", *fl, "/usr/bin/ls"])
            assert d_rc == 0 and d_out == g_out, f"Narrow readelf {fl} mismatch on /usr/bin/ls"
            TEST_COUNT += 1

        # P2 #15: Notes with descsz == 0 and > 1,024 notes (1,051 notes total!)
        notes_o = tdir / "many_notes.o"
        build_many_notes_elf64(notes_o, 1050)
        rc, out, err = run_cmd([str(DEWELF), "-nW", str(notes_o)])
        note_lines = [ln for ln in out.decode().splitlines() if ln.strip().startswith("GNU")]
        assert rc == 0 and len(note_lines) == 1051, f"Expected 1051 notes, got {len(note_lines)} (rc={rc})"
        TEST_COUNT += 1

        # P2 #16: Truncated e_shoff / e_phoff past EOF must report stderr error & exit 1!
        for off_field in [32, 40]:  # e_phoff, e_shoff
            tr_elf = bytearray(obj_a_bytes[:128])
            struct.pack_into("<Q", tr_elf, off_field, 0x100000)
            struct.pack_into("<H", tr_elf, 56 if off_field == 32 else 60, 4)
            tr_p = tdir / f"trunc_tbl_{off_field}.elf"
            tr_p.write_bytes(bytes(tr_elf))
            rc1, _, e1 = run_cmd([str(DEWELF), "-aW", str(tr_p)])
            rc2, _, e2 = run_cmd([str(DEWELF), "--nm", str(tr_p)])
            assert rc1 == 1 and len(e1) > 0, f"readelf truncated table {off_field} must exit 1: rc={rc1}"
            assert rc2 == 1 and len(e2) > 0, f"nm truncated table {off_field} must exit 1: rc={rc2}"
            TEST_COUNT += 2

        # P3 #18: Narrow readelf -s [...] truncation
        rc, out_narrow, _ = run_cmd([str(DEWELF), "-s", "/usr/bin/ls"])
        assert rc == 0 and b"[...]" in out_narrow, "Narrow readelf -s should emit [...] truncation on long symbols"
        TEST_COUNT += 1

        # Round 2 P3 #12: Mixed well-formed archive with non-ELF member warns on stderr & exits 0 matching GNU nm!
        bad_txt = b"not an elf member!\n"
        bad_hdr = f"{'readme.txt/':<16}{'0':<12}{'0':<6}{'0':<6}{'644':<8}{len(bad_txt):<10}`\n".encode("ascii")
        mixed_ar = tdir / "mixed.a"
        mixed_ar.write_bytes(arc_ab.read_bytes() + bad_hdr + bad_txt + (b"\n" if (len(bad_txt) & 1) else b""))
        assert_nm_exact("mixed well-formed archive (non-ELF member)", [str(mixed_ar)], check_err=True)

        # P3 #18: Long path > 4095 bytes reports File name too long
        long_path = "/" + "a" * 4500
        rc, _, err_lp = run_cmd([str(DEWELF), "-h", long_path])
        assert rc == 1 and b"File name too long" in err_lp, f"Long path diagnostic failed: rc={rc}, err={err_lp!r}"
        TEST_COUNT += 1

        # === Round 3 Regressions (ALL 9 items!) ===
        # R3 #2 (P1): Empty DT_GNU_HASH sectionless executable must output 0 symbols (no bogus rows!)
        min_c = tdir / "min_gnu_hash.c"
        min_exe = tdir / "min_gnu_hash"
        min_nosh = tdir / "min_gnu_hash_nosh"
        min_c.write_text("int main(void) { return 0; }\n")
        subprocess.run(["cc", "-Wl,--hash-style=gnu", "-o", str(min_exe), str(min_c)], check=True)
        subprocess.run(["strip", "--strip-section-headers", "-o", str(min_nosh), str(min_exe)], check=True)
        assert_nm_exact("sectionless empty DT_GNU_HASH executable", ["-D", str(min_nosh)], check_err=True)

        # R3 #3 (P2): ET_REL with .rela.data + unrelated .got must report "There is no GOT section in this file."
        etrel_got_s = tdir / "etrel_got.s"
        etrel_got_o = tdir / "etrel_got.o"
        etrel_got_s.write_text(
            '.section .got,"aw",@progbits\n.quad 0\n'
            '.data\n.globl not_a_got_symbol\nnot_a_got_symbol:\n.quad not_a_got_symbol\n'
        )
        subprocess.run(["cc", "-c", "-o", str(etrel_got_o), str(etrel_got_s)], check=True)
        d_rc, d_out, _ = run_cmd([str(DEWELF), "--got-contents", str(etrel_got_o)])
        g_rc, g_out, _ = run_cmd(["readelf", "--got-contents", str(etrel_got_o)])
        assert d_rc == 0 and d_out == g_out and b"There is no GOT section" in d_out and b"not_a_got_symbol" not in d_out, (
            f"ET_REL .got+.rela.data mismatch: {d_out!r} vs {g_out!r}"
        )
        TEST_COUNT += 1

        # R3 #3b: Verify libc.so.6 RELR GOT slots 54 & 84 hold the true ELF64 .got implicit addends
        libc_path = next((p for p in ["/usr/lib/libc.so.6", "/lib/x86_64-linux-gnu/libc.so.6"] if os.path.isfile(p)), None)
        if libc_path:
            d_rc, d_out, _ = run_cmd([str(DEWELF), "--got-contents", "-W", libc_path])
            assert d_rc == 0 and b"R_X86_64_RELATIVE" in d_out, "libc --got-contents failed"
            _, got_rows = parse_readelf_got(d_out.decode())
            libc_sh_rc, libc_sh_out, _ = run_cmd(["readelf", "-SW", libc_path])
            assert libc_sh_rc == 0
            got_foff = None
            for ln in libc_sh_out.decode().splitlines():
                if " .got " in ln:
                    parts = ln.split()
                    got_foff = int(parts[parts.index(".got") + 3], 16)
                    break
            assert got_foff is not None
            libc_bytes = pathlib.Path(libc_path).read_bytes()
            for r_idx, _, r_type, r_det in got_rows:
                if r_type == "R_X86_64_RELATIVE":
                    true_val = struct.unpack_from("<Q", libc_bytes, got_foff + int(r_idx) * 8)[0]
                    assert r_det == f"{true_val:x}", f"libc .got[{r_idx}] RELR addend {r_det} != true {true_val:x}"
            TEST_COUNT += 1

        # R3 #4 & #8 (P2/P3): Exact byte-for-byte libc.so.6 -n & -nW (78 NT_STAPSDT notes + MASK property) & -S (R retain)
        if libc_path:
            for fl in [["-n"], ["-nW"], ["-S"]]:
                d_rc, d_out, _ = run_cmd([str(DEWELF), *fl, libc_path])
                g_rc, g_out, _ = run_cmd(["readelf", *fl, libc_path])
                assert d_rc == 0 and d_out == g_out, f"Exact {fl} mismatch on libc.so.6"
                TEST_COUNT += 1

        # R3 #5 (P2): Sectionless nm -D on stripped /usr/bin/bash (2,094 syms incl. A __bss_start/_edata/_end) & STT_NOTYPE .so
        if os.path.isfile("/usr/bin/bash"):
            nosh_bash = tdir / "nosh_bash"
            subprocess.run(["strip", "--strip-section-headers", "-o", str(nosh_bash), "/usr/bin/bash"], check=True)
            assert_nm_exact("sectionless nm -D /usr/bin/bash", ["-D", str(nosh_bash)])
        nt_s = tdir / "nt_nosh.s"
        nt_so = tdir / "nt_nosh_full.so"
        nt_nosh = tdir / "nt_nosh.so"
        nt_s.write_text(
            ".text\n.globl nt_text\nnt_text:\n ret\n"
            ".globl fn_text\n.type fn_text,@function\nfn_text:\n ret\n"
            ".data\n.globl nt_data\nnt_data:\n .quad 1\n"
            ".globl obj_data\n.type obj_data,@object\nobj_data:\n .quad 2\n"
        )
        subprocess.run(["cc", "-shared", "-nostdlib", "-o", str(nt_so), str(nt_s)], check=True)
        subprocess.run(["strip", "--strip-section-headers", "-o", str(nt_nosh), str(nt_so)], check=True)
        assert_nm_exact("sectionless nm -D STT_NOTYPE->A shared lib", ["-D", str(nt_nosh)])

        # R3 #6 (P2): IEEE-754 binary64 histogram percentage rounding (1/2000 -> 0.1%, 3/2000 -> 0.1%, 315/1008 -> 31.2%)
        for nbuck, nocc, expect_b in [(2000, 1, b"  0.1%"), (2000, 3, b"  0.1%"), (1008, 315, b" 31.2%")]:
            gh_p = tdir / f"gh_{nocc}_{nbuck}.so"
            build_gnu_hash_elf64(gh_p, nbuck, [1] * nocc)
            d_rc, d_out, _ = run_cmd([str(DEWELF), "-IW", str(gh_p)])
            g_rc, g_out, _ = run_cmd(["readelf", "-IW", str(gh_p)])
            assert d_rc == 0 and d_out == g_out and expect_b in d_out, (
                f"Histogram F64 rounding {nocc}/{nbuck} mismatch:\n  dew={d_out!r}\n  gnu={g_out!r}"
            )
            TEST_COUNT += 1

        # R3 #7 & #8 (P2/P3): Exact byte-for-byte narrow -r & --got-contents on /usr/bin/bash (@VERSION retained + 17-char reloc!)
        if os.path.isfile("/usr/bin/bash"):
            for fl in [["-r"], ["--got-contents"]]:
                d_rc, d_out, _ = run_cmd([str(DEWELF), *fl, "/usr/bin/bash"])
                g_rc, g_out, _ = run_cmd(["readelf", *fl, "/usr/bin/bash"])
                assert d_rc == 0 and d_out == g_out, f"Narrow {fl} mismatch on /usr/bin/bash"
                TEST_COUNT += 1
        if libc_path:
            d_rc, d_out, _ = run_cmd([str(DEWELF), "-r", libc_path])
            g_rc, g_out, _ = run_cmd(["readelf", "-r", libc_path])
            assert d_rc == 0 and b"R_X86_64_IRELATIV " in d_out and b"R_X86_64_IRELATIVE" not in d_out, (
                "Narrow -r libc must truncate R_X86_64_IRELATIVE to 17 chars"
            )
            TEST_COUNT += 1

        # R3 #9 (P3): BSD #1/N archive member with legitimate trailing ASCII space ("with space.o ")
        bsd_sp_name = b"with space.o \x00\x00\x00"  # 16 bytes, NUL-padded, trailing space BEFORE NUL!
        bsd_sp_tot = len(bsd_sp_name) + len(obj_a_bytes)
        bsd_sp_hdr = f"{'#1/16':<16}{'0':<12}{'0':<6}{'0':<6}{'644':<8}{bsd_sp_tot:<10}`\n".encode("ascii")
        bsd_sp_ar = tdir / "bsd_trailing_space.a"
        bsd_sp_ar.write_bytes(b"!<arch>\n" + bsd_sp_hdr + bsd_sp_name + obj_a_bytes + (b"\n" if (bsd_sp_tot & 1) else b""))
        assert_nm_exact("BSD #1/16 trailing ASCII space filename", [str(bsd_sp_ar)])
        assert_nm_exact("BSD #1/16 trailing ASCII space -A", ["-A", str(bsd_sp_ar)])

        # === Round 4/5 Regressions (SHT_RELA R_X86_64_RELATIVE GOT addend, LAM + individual unknown GNU prop bits, zero ISA, empty STAPSDT args) ===
        # R4 #2 + R5 #3 + R6 #2 (P2): Explicit SHT_RELA R_X86_64_RELATIVE targeting .got (no SHT_RELR!)
        # Patch the raw .got slot bytes to 0x5678 while keeping the RELA addend intact, proving
        # both GNU readelf and DewELF report the RELA addend rather than raw .got slot bytes!
        rela_got_c = tdir / "rela_got.c"
        rela_got_so = tdir / "rela_got.so"
        rela_got_c.write_text('static int x = 7; int *__attribute__((section(".got"), used)) p = &x; int *get_p(void) { return p; }\n')
        subprocess.run(
            ["cc", "-shared", "-fPIC", "-Wl,-z,nopack-relative-relocs", "-o", str(rela_got_so), str(rela_got_c)],
            check=True,
        )
        sh_rc, sh_out, _ = run_cmd(["readelf", "-SW", str(rela_got_so)])
        assert sh_rc == 0
        got_va = got_foff = None
        for ln in sh_out.decode().splitlines():
            m_g = re.match(r"^\s*\[\s*\d+\]\s+\.got\s+PROGBITS\s+([0-9a-f]+)\s+([0-9a-f]+)", ln)
            if m_g:
                got_va, got_foff = int(m_g.group(1), 16), int(m_g.group(2), 16)
                break
        assert got_va is not None and got_foff is not None
        g_rc0, g_out0, _ = run_cmd(["readelf", "--got-contents", "-W", str(rela_got_so)])
        assert g_rc0 == 0 and b"R_X86_64_RELATIVE" in g_out0, f"Test fixture rela_got.so missing R_X86_64_RELATIVE:\n{g_out0!r}"
        _, g_rows0 = parse_readelf_got(g_out0.decode())
        rel_rows = [r for r in g_rows0 if r[2] == "R_X86_64_RELATIVE"]
        assert rel_rows, "Expected at least one R_X86_64_RELATIVE GOT row"
        so_buf = bytearray(rela_got_so.read_bytes())
        for _, r_addr, _, r_addend in rel_rows:
            slot_off = got_foff + (int(r_addr, 16) - got_va)
            assert r_addend != "5678"
            struct.pack_into("<Q", so_buf, slot_off, 0x5678)
        rela_got_so.write_bytes(bytes(so_buf))
        d_rc, d_out, _ = run_cmd([str(DEWELF), "--got-contents", "-W", str(rela_got_so)])
        g_rc, g_out, _ = run_cmd(["readelf", "--got-contents", "-W", str(rela_got_so)])
        assert g_rc == 0 and b"R_X86_64_RELATIVE" in g_out and b"5678" not in g_out
        assert d_rc == 0 and d_out == g_out and b"5678" not in d_out, f"SHT_RELA GOT exact mismatch:\n{d_out!r}\nvs\n{g_out!r}"
        assert_readelf_parity("SHT_RELA R_X86_64_RELATIVE GOT (patched raw slot 0x5678)", ["--got-contents", "-W"], str(rela_got_so))
        TEST_COUNT += 1

        # R6 #1 (P2): Exhaustive 32-case differential test (PROGBITS/NOBITS x all 8 W/A/X combos x local/global) vs GNU nm -a!
        m32_lines: list[str] = []
        for tname, stype in [("pb", "@progbits"), ("nb", "@nobits")]:
            for low in range(8):
                fl_s = ("w" if (low & 1) else "") + ("a" if (low & 2) else "") + ("x" if (low & 4) else "")
                m32_lines.append(f'.section .s_{tname}_{low},"{fl_s}",{stype}')
                m32_lines.append(f".globl g_{tname}_{low}")
                m32_lines.append(f"g_{tname}_{low}:")
                m32_lines.append(f"l_{tname}_{low}:")
                m32_lines.append(".byte 0" if stype == "@progbits" else ".space 1")
        m32_s = tdir / "nm_32cases.s"
        m32_o = tdir / "nm_32cases.o"
        m32_s.write_text("\n".join(m32_lines) + "\n")
        subprocess.run(["cc", "-c", "-o", str(m32_o), str(m32_s)], check=True)
        assert_nm_exact("all 32 (PROGBITS/NOBITS x 8 flags x local/global) -a", ["-a", str(m32_o)])
        assert_nm_exact("all 32 (PROGBITS/NOBITS x 8 flags x local/global) default", [str(m32_o)])

        # Helper for minimal note ELF64
        def _mk_note_elf(out_p: pathlib.Path, sec_name: str, owner: str, ntype: int, desc: bytes, align: int = 8) -> None:
            shstr = b"\x00.shstrtab\x00" + sec_name.encode() + b"\x00"
            ob = owner.encode() + b"\x00"
            p1 = (align - ((12 + len(ob)) % align)) % align
            p2 = (align - (len(desc) % align)) % align
            note = struct.pack("<III", len(ob), len(desc), ntype) + ob + b"\x00" * p1 + desc + b"\x00" * p2
            eh = bytearray(64)
            eh[0:4] = b"\x7fELF"
            eh[4], eh[5], eh[6] = 2, 1, 1
            struct.pack_into("<HHI", eh, 16, 1, 62, 1)
            noff = 64
            soff = noff + len(note)
            shoff = (soff + len(shstr) + 7) & ~7
            struct.pack_into("<Q", eh, 40, shoff)
            struct.pack_into("<HHHHHH", eh, 52, 64, 0, 0, 64, 3, 1)
            raw = bytes(eh) + note + shstr + b"\x00" * (shoff - (soff + len(shstr)))
            raw += mk_shdr(0, 0, 0, 0, 0, 0, 0, 0, 0, 0)
            raw += mk_shdr(1, 3, 0, 0, soff, len(shstr), 0, 0, 1, 0)
            raw += mk_shdr(1 + len(b".shstrtab\x00"), 7, 2, 0, noff, len(note), 0, 0, align, 0)
            out_p.write_bytes(raw)

        # R4 #3 + R5 #2/#4 (P2/P3): LAM_U48/LAM_U57, individual ascending <unknown: %x> bits, & zero-valued x86 ISA properties!
        for lbl, pr_t, bits, must_contain in [
            ("feat1_lam_0f", 0xC0000002, 0x000F, b"IBT, SHSTK, LAM_U48, LAM_U57"),
            ("feat1_0x30", 0xC0000002, 0x0030, b"<unknown: 10>, <unknown: 20>"),
            ("feat1_zero", 0xC0000002, 0x0000, b"<None>"),
            ("feat2_used_1000", 0xC0010001, 0x1000, b"<unknown: 1000>"),
            ("feat2_used_1800", 0xC0010001, 0x1800, b"MASK, <unknown: 1000>"),
            ("feat2_used_3000", 0xC0010001, 0x3000, b"<unknown: 1000>, <unknown: 2000>"),
            ("feat2_need_1800", 0xC0008001, 0x1800, b"MASK, <unknown: 1000>"),
            ("isa_used_31", 0xC0010002, 0x0031, b"x86-64-baseline, <unknown: 10>, <unknown: 20>"),
            ("isa_need_zero", 0xC0008002, 0x0000, b"x86 ISA needed: "),
            ("isa_used_zero", 0xC0010002, 0x0000, b"x86 ISA used: "),
        ]:
            gp = tdir / f"prop_{lbl}.o"
            _mk_note_elf(gp, ".note.gnu.property", "GNU", 5, struct.pack("<III", pr_t, 4, bits) + b"\x00" * 4, align=8)
            for fl in [["-n"], ["-nW"]]:
                d_rc, d_out, _ = run_cmd([str(DEWELF), *fl, str(gp)])
                g_rc, g_out, _ = run_cmd(["readelf", *fl, str(gp)])
                assert d_rc == 0 and d_out == g_out and must_contain in d_out, (
                    f"GNU property {lbl} {fl} mismatch:\n  dew={d_out!r}\n  gnu={g_out!r}"
                )
                TEST_COUNT += 1

        # R4 #4 (P3): Empty Arguments: field on SystemTap probe in -n, -nW, -a, -aW
        stap_empty = tdir / "stap_empty.o"
        _mk_note_elf(
            stap_empty, ".note.stapsdt", "stapsdt", 3,
            struct.pack("<QQQ", 0x1000, 0x2000, 0) + b"prov\x00probe_name\x00\x00",
            align=4,
        )
        for fl in [["-n"], ["-nW"], ["-a"], ["-aW"]]:
            d_rc, d_out, _ = run_cmd([str(DEWELF), *fl, str(stap_empty)])
            g_rc, g_out, _ = run_cmd(["readelf", *fl, str(stap_empty)])
            assert d_rc == 0 and b"    Arguments: \n" in d_out, f"Empty STAPSDT Arguments missing for {fl}: {d_out!r}"
            if fl[0].startswith("-n"):
                assert d_out == g_out, f"Empty STAPSDT {fl} exact mismatch:\n  dew={d_out!r}\n  gnu={g_out!r}"
            TEST_COUNT += 1

        print(f"  [ok] All Round-1/2/3/4 regression checks passed ({TEST_COUNT - reg_start} checks)")

        # 4. Error continuation & /dev/full write-error check
        print("==> 4. Error handling, continuation & /dev/full write-error verification")
        missing = str(tdir / "does_not_exist.elf")
        rc, out, err = run_cmd([str(DEWELF), "-h", missing, str(obj_a)])
        assert rc == 1 and b"ELF Header:" in out and len(err) > 0, f"multi-file continuation failed: rc={rc}"
        TEST_COUNT += 1

        rc, out, err = run_cmd([str(DEWELF), "--nm", missing, str(obj_a)])
        assert rc == 1 and b"g_func" in out and len(err) > 0, f"nm continuation failed: rc={rc}"
        TEST_COUNT += 1

        if os.path.exists("/dev/full"):
            with open("/dev/full", "wb") as df:
                p1 = subprocess.run([str(DEWELF), "-aW", "/usr/bin/ls"], stdout=df, stderr=subprocess.PIPE, env=ENV_C)
                assert p1.returncode == 1 and len(p1.stderr) > 0, f"readelf /dev/full failed: rc={p1.returncode}"
                p2 = subprocess.run([str(DEWELF), "--nm", "-D", "/usr/lib/libc.so.6"], stdout=df, stderr=subprocess.PIPE, env=ENV_C)
                assert p2.returncode == 1 and len(p2.stderr) > 0, f"nm /dev/full failed: rc={p2.returncode}"
            TEST_COUNT += 2
        print("  [ok] Multi-file error continuation & /dev/full write-error detection passed")

        # 5. 7,700+ malformed / mutated / truncated / adversarial ELF64 & ar fuzz suite (strict rc in (0,1), all 3 modes!)
        print("==> 5. Fuzzing 7,700+ malformed / mutated / truncated / adversarial ELF64 & ar inputs (readelf -aW, --nm, --nm -D)")
        fuzz_dir = tdir / "fuzz"
        fuzz_dir.mkdir()
        seed_ls = pathlib.Path("/usr/bin/ls").read_bytes()
        seed_obj = obj_a.read_bytes()
        seed_ar = arc_ab.read_bytes()
        seed_be = be_elf.read_bytes()

        fuzz_files: list[str] = []

        # 5a. Every truncation length 0..256 of real ELF64
        for cut in range(0, 257):
            fp = fuzz_dir / f"trunc_{cut}.elf"
            fp.write_bytes(seed_ls[:cut])
            fuzz_files.append(str(fp))

        # 5b. Targeted adversarial header/section/strtab/version/note/ar attacks
        adv_cases: list[bytes] = []
        base_hdr = bytearray(seed_obj[:512])
        for bad_val in [1 << 63, (1 << 64) - 1, 0xFFFF_FFFF_FFFF_FFE0]:
            b = bytearray(base_hdr)
            struct.pack_into("<Q", b, 32, bad_val)
            struct.pack_into("<H", b, 56, 0xFFFF)
            adv_cases.append(bytes(b))
            b2 = bytearray(base_hdr)
            struct.pack_into("<Q", b2, 40, bad_val)
            struct.pack_into("<H", b2, 60, 0xFFFF)
            adv_cases.append(bytes(b2))
        for entsz in [0, 1, 63, 0xFFFF]:
            b = bytearray(seed_obj)
            struct.pack_into("<H", b, 58, entsz)
            struct.pack_into("<H", b, 54, entsz)
            adv_cases.append(bytes(b))
        b_nonul = bytearray(seed_obj)
        for i in range(64, len(b_nonul)):
            if b_nonul[i] == 0:
                b_nonul[i] = 0x41
        adv_cases.append(bytes(b_nonul))
        b_sh = bytearray(seed_obj)
        shoff = struct.unpack_from("<Q", b_sh, 40)[0]
        if shoff + 128 <= len(b_sh):
            struct.pack_into("<QQI", b_sh, shoff + 64 + 24, 1 << 63, 1 << 63, 99999)
        adv_cases.append(bytes(b_sh))
        adv_cases.append(b"!<arch>\n")
        adv_cases.append(b"!<arch>\n" + b"x" * 60)
        adv_cases.append(b"!<arch>\n" + b"a.o/            0           0     0     644     9999999999`\n" + b"abc")
        adv_cases.append(b"!<arch>\n" + b"/999999999      0           0     0     644     4         `\n1234")
        adv_cases.append(b"!<arch>\n" + b"//              0           0     0     644     0         `\n")
        adv_cases.append(b"!<arch>\n" + b"#1/999999999    0           0     0     644     4         `\n1234")

        for idx, data in enumerate(adv_cases):
            fp = fuzz_dir / f"adv_{idx}.bin"
            fp.write_bytes(data)
            fuzz_files.append(str(fp))

        # 5c. 2,300 deterministic random bitflips/mutations/truncations (tested under ALL 3 modes => 7,700+ runs!)
        rng = random.Random(0xDE0E1F2027)
        seeds = [seed_obj, seed_be, seed_ar, seed_ls[:4096]]
        for idx in range(2300):
            src = bytearray(rng.choice(seeds))
            nmut = rng.randint(1, 12)
            for _ in range(nmut):
                pos = rng.randrange(len(src))
                kind = rng.randrange(4)
                if kind == 0:
                    src[pos] ^= 1 << rng.randrange(8)
                elif kind == 1:
                    src[pos] = rng.choice([0x00, 0xFF, 0x7F, 0x80, 0x01])
                elif kind == 2 and pos + 8 <= len(src):
                    struct.pack_into("<Q", src, pos, rng.choice([0, 1, 0xFFFF, 1 << 63, (1 << 64) - 1]))
                else:
                    src[pos] = rng.randrange(256)
            if rng.random() < 0.25:
                cut = rng.randrange(len(src) + 1)
                src = src[:cut]
            fp = fuzz_dir / f"mut_{idx}.bin"
            fp.write_bytes(bytes(src))
            fuzz_files.append(str(fp))

        BATCH = 128
        for mode_args in [["-aW"], ["--nm"], ["--nm", "-D"]]:
            for start in range(0, len(fuzz_files), BATCH):
                run_fuzz_batch(fuzz_files[start:start + BATCH], mode_args)

        print(f"  [ok] {FUZZ_COUNT:,} malformed/mutated ELF64 & ar fuzz executions completed with ZERO crashes, ZERO traps, ZERO hangs!")
        print(f"\nALL TESTS PASSED: {TEST_COUNT} differential/regression checks + {FUZZ_COUNT:,} adversarial fuzz executions!")


if __name__ == "__main__":
    main()
