#!/usr/bin/env python3
"""Read-only StarFive VisionFive 2 real-hardware FDT/DTB verification tool.

Pulls `/sys/firmware/fdt` read-only from the VisionFive 2 RISC-V board over SSH
(or reads any local `--dtb` file), validates the FDT v17 header using the exact
same overflow-free bounds model as DewOS's `kernel/05_core_math/pci_dtb_model.dew`
and `kernel/60_drivers/pci_dtb.dew`, walks the FDT token stream
(`FDT_BEGIN_NODE=1`, `FDT_END_NODE=2`, `FDT_PROP=3`, `FDT_NOP=4`, `FDT_END=9`),
reports real hardware topology (model, harts, RAM, UART, PLIC), and checks that
DewOS's `build/dewos-riscv64.bin` load window at `0x80200000` lies strictly
inside the board's real physical RAM window.
"""

from __future__ import annotations

import argparse
import json
import pathlib
import struct
import subprocess
import sys
from dataclasses import dataclass, field
from typing import Any

ROOT = pathlib.Path(__file__).resolve().parent.parent
DEFAULT_DTB_PATH = ROOT / "build" / "vf2_hardware.dtb"
DEFAULT_KERNEL_BIN = ROOT / "build" / "dewos-riscv64.bin"
DEFAULT_LOAD_ADDR = 0x8020_0000

# Exact constants from kernel/05_core_math/pci_dtb_model.dew
FDT_MAGIC = 0xD00D_FEED
FDT_HEADER_SIZE = 40
FDT_MAX_TOTAL_SIZE = 0x0200_0000  # 32 MiB ceiling
FDT_MIN_VERSION = 17

# Standard Devicetree Specification v0.4 structure block tokens
FDT_BEGIN_NODE = 1
FDT_END_NODE = 2
FDT_PROP = 3
FDT_NOP = 4
FDT_END = 9

# Read-only VisionFive 2 SSH parameters
VF2_SSH_KEY = "/home/dev/.ssh/id_ed25519_box"
VF2_SSH_TARGET = "root@visionfive2"
VF2_FDT_REMOTE_PATH = "/sys/firmware/fdt"


@dataclass
class FdtHeader:
    magic: int
    totalsize: int
    off_dt_struct: int
    off_dt_strings: int
    off_mem_rsvmap: int
    version: int
    last_comp_version: int
    boot_cpuid_phys: int
    size_dt_strings: int
    size_dt_struct: int


@dataclass
class FdtNode:
    name: str
    path: str
    parent: FdtNode | None = None
    properties: dict[str, bytes] = field(default_factory=dict)
    children: list[FdtNode] = field(default_factory=list)


def cm_fdt_header_valid(
    magic: int,
    totalsize: int,
    off_struct: int,
    size_struct: int,
    off_strings: int,
    size_strings: int,
) -> bool:
    """Exact mirror of `cm_fdt_header_valid` in `kernel/05_core_math/pci_dtb_model.dew`."""
    if magic != FDT_MAGIC:
        return False
    if totalsize < FDT_HEADER_SIZE or totalsize > FDT_MAX_TOTAL_SIZE:
        return False
    if off_struct < FDT_HEADER_SIZE or (off_struct & 3) != 0:
        return False
    if size_struct < 4 or (size_struct & 3) != 0:
        return False
    if off_struct > totalsize or size_struct > totalsize - off_struct:
        return False
    if off_strings < FDT_HEADER_SIZE or off_strings > totalsize:
        return False
    if size_strings > totalsize - off_strings:
        return False
    struct_end = off_struct + size_struct
    strings_end = off_strings + size_strings
    if size_strings > 0 and off_struct < strings_end and off_strings < struct_end:
        return False
    return True


def cm_fdt_version_rsvmap_valid(
    version: int,
    last_comp_version: int,
    off_mem_rsvmap: int,
    totalsize: int,
) -> bool:
    """Exact mirror of `cm_fdt_version_rsvmap_valid` in `kernel/05_core_math/pci_dtb_model.dew`."""
    if version < FDT_MIN_VERSION:
        return False
    if last_comp_version > version:
        return False
    if totalsize < FDT_HEADER_SIZE or totalsize > FDT_MAX_TOTAL_SIZE:
        return False
    if off_mem_rsvmap < FDT_HEADER_SIZE or (off_mem_rsvmap & 7) != 0:
        return False
    if off_mem_rsvmap > totalsize:
        return False
    if 16 > totalsize - off_mem_rsvmap:
        return False
    return True


def fdt_read_be32(blob: bytes, off: int) -> int:
    if off < 0 or off + 4 > len(blob):
        raise ValueError(f"Out-of-bounds BE32 read at offset {off:#x} (len={len(blob)})")
    return struct.unpack_from(">I", blob, off)[0]


def drv_fdt_validate(blob: bytes) -> FdtHeader:
    """Exact mirror of `drv_fdt_validate` in `kernel/60_drivers/pci_dtb.dew`."""
    max_len = len(blob)
    if max_len < FDT_HEADER_SIZE:
        raise ValueError(f"DTB too small: {max_len} < {FDT_HEADER_SIZE}")

    magic = fdt_read_be32(blob, 0)
    totalsize = fdt_read_be32(blob, 4)
    if magic != FDT_MAGIC:
        raise ValueError(f"Invalid FDT magic: {magic:#010x} (expected {FDT_MAGIC:#010x})")
    if totalsize < FDT_HEADER_SIZE or totalsize > max_len:
        raise ValueError(f"Invalid totalsize: {totalsize} (file len={max_len})")

    off_struct = fdt_read_be32(blob, 8)
    off_strings = fdt_read_be32(blob, 12)
    off_mem_rsvmap = fdt_read_be32(blob, 16)
    version = fdt_read_be32(blob, 20)
    last_comp_version = fdt_read_be32(blob, 24)
    boot_cpuid_phys = fdt_read_be32(blob, 28)
    size_strings = fdt_read_be32(blob, 32)
    size_struct = fdt_read_be32(blob, 36)

    if not cm_fdt_header_valid(
        magic, totalsize, off_struct, size_struct, off_strings, size_strings
    ):
        raise ValueError("DTB failed cm_fdt_header_valid() bounds/alignment/overlap check")
    if not cm_fdt_version_rsvmap_valid(version, last_comp_version, off_mem_rsvmap, totalsize):
        raise ValueError("DTB failed cm_fdt_version_rsvmap_valid() version/rsvmap check")

    return FdtHeader(
        magic=magic,
        totalsize=totalsize,
        off_dt_struct=off_struct,
        off_dt_strings=off_strings,
        off_mem_rsvmap=off_mem_rsvmap,
        version=version,
        last_comp_version=last_comp_version,
        boot_cpuid_phys=boot_cpuid_phys,
        size_dt_strings=size_strings,
        size_dt_struct=size_struct,
    )


def parse_mem_rsvmap(blob: bytes, hdr: FdtHeader) -> list[tuple[int, int]]:
    """Parse the 64-bit (address, size) memory reservation table terminated by (0, 0)."""
    entries: list[tuple[int, int]] = []
    pos = hdr.off_mem_rsvmap
    limit = hdr.totalsize
    while pos + 16 <= limit:
        addr, size = struct.unpack_from(">QQ", blob, pos)
        pos += 16
        if addr == 0 and size == 0:
            return entries
        entries.append((addr, size))
    raise ValueError("Unterminated FDT memory reservation block")


def _read_cstr(blob: bytes, start: int, end: int) -> tuple[str, int]:
    nul = blob.find(b"\x00", start, end)
    if nul == -1:
        raise ValueError(f"Unterminated NUL-terminated string at offset {start:#x}")
    return blob[start:nul].decode("utf-8", errors="replace"), nul + 1


def _align4(off: int) -> int:
    return (off + 3) & ~3


def parse_fdt_tree(blob: bytes, hdr: FdtHeader) -> tuple[FdtNode, dict[str, int]]:
    """Walk the FDT v17 structure block token stream with strict bounds checks."""
    struct_start = hdr.off_dt_struct
    struct_end = hdr.off_dt_struct + hdr.size_dt_struct
    strings_start = hdr.off_dt_strings
    strings_end = hdr.off_dt_strings + hdr.size_dt_strings

    pos = struct_start
    stack: list[FdtNode] = []
    root: FdtNode | None = None
    saw_end = False
    token_counts = {
        "begin_node": 0,
        "end_node": 0,
        "prop": 0,
        "nop": 0,
        "end": 0,
    }

    while pos + 4 <= struct_end:
        token = fdt_read_be32(blob, pos)
        pos += 4

        if token == FDT_BEGIN_NODE:
            token_counts["begin_node"] += 1
            name, after_nul = _read_cstr(blob, pos, struct_end)
            pos = _align4(after_nul)
            if pos > struct_end:
                raise ValueError("FDT_BEGIN_NODE alignment overflowed struct block")

            if not stack:
                if root is not None:
                    raise ValueError("Multiple root nodes in FDT structure block")
                node = FdtNode(name=name, path="/", parent=None)
                root = node
            else:
                parent = stack[-1]
                path = f"/{name}" if parent.path == "/" else f"{parent.path}/{name}"
                node = FdtNode(name=name, path=path, parent=parent)
                parent.children.append(node)
            stack.append(node)

        elif token == FDT_END_NODE:
            token_counts["end_node"] += 1
            if not stack:
                raise ValueError("FDT_END_NODE stack underflow")
            stack.pop()

        elif token == FDT_PROP:
            token_counts["prop"] += 1
            if not stack:
                raise ValueError("FDT_PROP encountered outside any node")
            if pos + 8 > struct_end:
                raise ValueError("Truncated FDT_PROP header")
            prop_len = fdt_read_be32(blob, pos)
            nameoff = fdt_read_be32(blob, pos + 4)
            pos += 8
            if nameoff >= hdr.size_dt_strings:
                raise ValueError(
                    f"FDT_PROP nameoff {nameoff:#x} exceeds size_dt_strings {hdr.size_dt_strings:#x}"
                )
            prop_name, _ = _read_cstr(blob, strings_start + nameoff, strings_end)
            if prop_len > struct_end - pos:
                raise ValueError(
                    f"FDT_PROP '{prop_name}' len {prop_len} overflows struct block"
                )
            val = blob[pos : pos + prop_len]
            pos = _align4(pos + prop_len)
            if pos > struct_end:
                raise ValueError(f"FDT_PROP '{prop_name}' padding overflows struct block")
            stack[-1].properties[prop_name] = val

        elif token == FDT_NOP:
            token_counts["nop"] += 1

        elif token == FDT_END:
            token_counts["end"] += 1
            saw_end = True
            break

        else:
            raise ValueError(f"Unknown FDT token {token:#010x} at offset {pos - 4:#x}")

    if not saw_end:
        raise ValueError("Missing FDT_END (9) terminator in structure block")
    if stack:
        raise ValueError(f"Unclosed FDT nodes at FDT_END: {[n.path for n in stack]}")
    if root is None:
        raise ValueError("Empty FDT: no root node found")

    return root, token_counts


def iter_nodes(node: FdtNode):
    yield node
    for child in node.children:
        yield from iter_nodes(child)


def find_node(root: FdtNode, path: str) -> FdtNode | None:
    norm = "/" + path.strip("/") if path.strip("/") else "/"
    for n in iter_nodes(root):
        if n.path == norm:
            return n
    return None


def prop_str(node: FdtNode, key: str) -> str | None:
    raw = node.properties.get(key)
    if raw is None:
        return None
    return raw.split(b"\x00", 1)[0].decode("utf-8", errors="replace")


def prop_strlist(node: FdtNode, key: str) -> list[str]:
    raw = node.properties.get(key)
    if raw is None:
        return []
    parts = [p.decode("utf-8", errors="replace") for p in raw.split(b"\x00") if p]
    return parts


def prop_u32(node: FdtNode, key: str) -> int | None:
    raw = node.properties.get(key)
    if raw is None or len(raw) < 4:
        return None
    return struct.unpack_from(">I", raw, 0)[0]


def parent_cells(node: FdtNode) -> tuple[int, int]:
    """Return (#address-cells, #size-cells) declared by `node.parent` (DT spec defaults 2, 1)."""
    if node.parent is None:
        return (2, 1)
    ac = prop_u32(node.parent, "#address-cells")
    sc = prop_u32(node.parent, "#size-cells")
    return (ac if ac is not None else 2, sc if sc is not None else 1)


def decode_reg(node: FdtNode) -> list[tuple[int, int]]:
    """Decode `reg` property into a list of `(base_addr, size)` pairs using parent's cell sizes."""
    raw = node.properties.get("reg")
    if raw is None or len(raw) == 0:
        return []
    ac, sc = parent_cells(node)
    stride = (ac + sc) * 4
    if stride == 0 or len(raw) % stride != 0:
        return []
    out: list[tuple[int, int]] = []
    for off in range(0, len(raw), stride):
        addr = 0
        for i in range(ac):
            addr = (addr << 32) | struct.unpack_from(">I", raw, off + i * 4)[0]
        size = 0
        for i in range(sc):
            size = (size << 32) | struct.unpack_from(">I", raw, off + (ac + i) * 4)[0]
        out.append((addr, size))
    return out


def resolve_stdout_path(root: FdtNode) -> tuple[str | None, FdtNode | None]:
    chosen = find_node(root, "/chosen")
    if chosen is None:
        return None, None
    raw_stdout = prop_str(chosen, "stdout-path")
    if not raw_stdout:
        return None, None

    # Format can be `/soc/serial@10000000:115200n8` or `serial0:115200n8`
    path_part = raw_stdout.split(":", 1)[0]
    if path_part.startswith("/"):
        return raw_stdout, find_node(root, path_part)

    aliases = find_node(root, "/aliases")
    if aliases is not None:
        alias_target = prop_str(aliases, path_part)
        if alias_target:
            return f"{raw_stdout} -> {alias_target}", find_node(root, alias_target)
    return raw_stdout, None


def extract_hardware_summary(
    root: FdtNode,
    hdr: FdtHeader,
    rsvmap: list[tuple[int, int]],
    token_counts: dict[str, int],
) -> dict[str, Any]:
    model = prop_str(root, "model") or "<unknown>"
    compatible = prop_strlist(root, "compatible")

    # /cpus hart discovery
    cpus_node = find_node(root, "/cpus")
    harts: list[dict[str, Any]] = []
    timebase_hz: int | None = None
    if cpus_node is not None:
        timebase_hz = prop_u32(cpus_node, "timebase-frequency")
        for child in cpus_node.children:
            dev_type = prop_str(child, "device_type")
            if dev_type == "cpu" or child.name.startswith("cpu@"):
                hart_id = prop_u32(child, "reg")
                harts.append(
                    {
                        "path": child.path,
                        "hart_id": hart_id,
                        "status": prop_str(child, "status") or "okay",
                        "compatible": prop_strlist(child, "compatible"),
                        "isa": prop_str(child, "riscv,isa") or prop_str(child, "riscv,isa-base"),
                    }
                )

    # /memory physical RAM regions
    memory_regions: list[dict[str, Any]] = []
    for n in root.children:
        dev_type = prop_str(n, "device_type")
        if dev_type == "memory" or n.name == "memory" or n.name.startswith("memory@"):
            for base, size in decode_reg(n):
                memory_regions.append(
                    {
                        "node": n.path,
                        "base": base,
                        "size": size,
                        "end": base + size,
                    }
                )

    # /reserved-memory child nodes (e.g., OpenSBI mmode_resv*)
    reserved_nodes: list[dict[str, Any]] = []
    rsv_root = find_node(root, "/reserved-memory")
    if rsv_root is not None:
        for child in rsv_root.children:
            for base, size in decode_reg(child):
                if size > 0:
                    reserved_nodes.append(
                        {
                            "node": child.path,
                            "base": base,
                            "size": size,
                            "end": base + size,
                        }
                    )

    # stdout-path + UART nodes
    stdout_desc, stdout_node = resolve_stdout_path(root)
    uarts: list[dict[str, Any]] = []
    seen_uart_paths: set[str] = set()
    for n in iter_nodes(root):
        comp = prop_strlist(n, "compatible")
        is_uart = any(
            kw in c.lower()
            for c in comp
            for kw in ("ns16550", "dw-apb-uart", "uart", "serial")
        )
        if is_uart or (stdout_node is not None and n.path == stdout_node.path):
            if n.path in seen_uart_paths:
                continue
            seen_uart_paths.add(n.path)
            regs = decode_reg(n)
            uarts.append(
                {
                    "path": n.path,
                    "compatible": comp,
                    "status": prop_str(n, "status") or "okay",
                    "regs": [{"base": b, "size": s} for b, s in regs],
                    "is_stdout": stdout_node is not None and n.path == stdout_node.path,
                }
            )

    # PLIC nodes
    plics: list[dict[str, Any]] = []
    for n in iter_nodes(root):
        comp = prop_strlist(n, "compatible")
        if any("plic" in c.lower() for c in comp) or "plic" in n.name.lower():
            regs = decode_reg(n)
            plics.append(
                {
                    "path": n.path,
                    "compatible": comp,
                    "status": prop_str(n, "status") or "okay",
                    "ndev": prop_u32(n, "riscv,ndev"),
                    "regs": [{"base": b, "size": s} for b, s in regs],
                }
            )

    return {
        "model": model,
        "compatible": compatible,
        "header": {
            "magic": hdr.magic,
            "totalsize": hdr.totalsize,
            "off_dt_struct": hdr.off_dt_struct,
            "size_dt_struct": hdr.size_dt_struct,
            "off_dt_strings": hdr.off_dt_strings,
            "size_dt_strings": hdr.size_dt_strings,
            "off_mem_rsvmap": hdr.off_mem_rsvmap,
            "version": hdr.version,
            "last_comp_version": hdr.last_comp_version,
            "boot_cpuid_phys": hdr.boot_cpuid_phys,
        },
        "tokens": token_counts,
        "mem_rsvmap": [{"addr": a, "size": s} for a, s in rsvmap],
        "reserved_memory": reserved_nodes,
        "cpus": {
            "hart_count": len(harts),
            "enabled_harts": sum(1 for h in harts if h["status"] == "okay"),
            "timebase_hz": timebase_hz,
            "harts": harts,
        },
        "memory": memory_regions,
        "stdout_path": stdout_desc,
        "uarts": uarts,
        "plics": plics,
    }


def verify_kernel_load_window(
    memory_regions: list[dict[str, Any]],
    rsvmap: list[tuple[int, int]],
    reserved_nodes: list[dict[str, Any]],
    kernel_path: pathlib.Path,
    load_addr: int,
) -> dict[str, Any]:
    """Verify `[load_addr, load_addr + kernel_size)` fits strictly inside physical RAM."""
    kernel_exists = kernel_path.is_file()
    kernel_size = kernel_path.stat().st_size if kernel_exists else 0
    # Even if kernel binary isn't built yet, verify at least a 4 KiB page at load_addr.
    check_size = kernel_size if kernel_exists and kernel_size > 0 else 4096
    load_end = load_addr + check_size

    containing_region: dict[str, Any] | None = None
    for reg in memory_regions:
        if reg["base"] <= load_addr and load_end <= reg["end"]:
            containing_region = reg
            break

    rsv_conflicts: list[dict[str, Any]] = []
    for r_addr, r_size in rsvmap:
        r_end = r_addr + r_size
        if r_size > 0 and load_addr < r_end and r_addr < load_end:
            rsv_conflicts.append({"source": "mem_rsvmap", "addr": r_addr, "size": r_size})
    for rn in reserved_nodes:
        if load_addr < rn["end"] and rn["base"] < load_end:
            rsv_conflicts.append({"source": rn["node"], "addr": rn["base"], "size": rn["size"]})

    ok = containing_region is not None and len(rsv_conflicts) == 0
    return {
        "kernel_path": str(kernel_path),
        "kernel_built": kernel_exists,
        "kernel_size": kernel_size,
        "load_addr": load_addr,
        "load_end": load_end,
        "containing_ram": containing_region,
        "rsvmap_conflicts": rsv_conflicts,
        "ok": ok,
    }


def fetch_vf2_dtb(out_path: pathlib.Path) -> pathlib.Path:
    """Read-only SSH fetch of `/sys/firmware/fdt` from the VisionFive 2 board."""
    out_path.parent.mkdir(parents=True, exist_ok=True)
    cmd = [
        "ssh",
        "-i",
        VF2_SSH_KEY,
        "-o",
        "IdentitiesOnly=yes",
        "-o",
        "ConnectTimeout=5",
        "-o",
        "BatchMode=yes",
        VF2_SSH_TARGET,
        f"cat {VF2_FDT_REMOTE_PATH}",
    ]
    res = subprocess.run(cmd, capture_output=True, timeout=15)
    if res.returncode != 0:
        err = res.stderr.decode("utf-8", errors="replace").strip()
        raise RuntimeError(
            f"SSH fetch from {VF2_SSH_TARGET}:{VF2_FDT_REMOTE_PATH} failed (rc={res.returncode}): {err}"
        )
    if len(res.stdout) < FDT_HEADER_SIZE:
        raise RuntimeError(
            f"Fetched FDT payload is unexpectedly small ({len(res.stdout)} bytes)"
        )
    out_path.write_bytes(res.stdout)
    return out_path


def _fmt_mib(size: int) -> str:
    if size >= (1 << 30) and size % (1 << 30) == 0:
        return f"{size // (1 << 30)} GiB"
    if size >= (1 << 20):
        return f"{size / (1 << 20):.1f} MiB"
    if size >= 1024:
        return f"{size / 1024:.1f} KiB"
    return f"{size} B"


def print_report(dtb_path: pathlib.Path, summary: dict[str, Any], load_check: dict[str, Any]) -> None:
    hdr = summary["header"]
    tok = summary["tokens"]
    cpus = summary["cpus"]

    print(f"=== VisionFive 2 / RISC-V Hardware FDT Verification ({dtb_path}) ===")
    print(f"Model             : {summary['model']}")
    print(f"Compatible        : {', '.join(summary['compatible']) or '<none>'}")
    print(
        f"FDT Header        : magic={hdr['magic']:#010x}  totalsize={hdr['totalsize']} B "
        f"({_fmt_mib(hdr['totalsize'])})  version={hdr['version']} "
        f"(last_comp_version={hdr['last_comp_version']})  boot_cpuid_phys={hdr['boot_cpuid_phys']}"
    )
    print(
        f"FDT Sections      : struct=[{hdr['off_dt_struct']:#x}, +{hdr['size_dt_struct']:#x})  "
        f"strings=[{hdr['off_dt_strings']:#x}, +{hdr['size_dt_strings']:#x})  "
        f"mem_rsvmap={hdr['off_mem_rsvmap']:#x}"
    )
    print(
        f"FDT Tokens        : BEGIN_NODE={tok['begin_node']}  END_NODE={tok['end_node']}  "
        f"PROP={tok['prop']}  NOP={tok['nop']}  END={tok['end']}  "
        "[cm_fdt_header_valid=OK, cm_fdt_version_rsvmap_valid=OK]"
    )
    if summary["mem_rsvmap"]:
        rsv_str = ", ".join(
            f"[{r['addr']:#x}, {r['addr'] + r['size']:#x}) ({_fmt_mib(r['size'])})"
            for r in summary["mem_rsvmap"]
        )
        print(f"FDT mem_rsvmap    : {rsv_str}")
    else:
        print("FDT mem_rsvmap    : <none>")
    if summary["reserved_memory"]:
        print("Reserved Nodes    :")
        for rn in summary["reserved_memory"]:
            print(
                f"  - {rn['node']}: [{rn['base']:#x}, {rn['end']:#x}) ({_fmt_mib(rn['size'])})"
            )

    tb = f"{cpus['timebase_hz']:,} Hz" if cpus["timebase_hz"] is not None else "<unspecified>"
    print(
        f"CPUs (/cpus)      : {cpus['hart_count']} harts total "
        f"({cpus['enabled_harts']} enabled), timebase={tb}"
    )
    for h in cpus["harts"]:
        hid = h["hart_id"] if h["hart_id"] is not None else "?"
        isa = h["isa"] or "<unspecified>"
        print(f"  - hart {hid} ({h['path']}): status={h['status']} isa={isa}")

    print("Physical RAM      :")
    if not summary["memory"]:
        print("  - <no /memory nodes found>")
    for reg in summary["memory"]:
        print(
            f"  - {reg['node']}: base={reg['base']:#012x}  size={reg['size']:#012x} "
            f"({_fmt_mib(reg['size'])})  range=[{reg['base']:#x}, {reg['end']:#x})"
        )

    print(f"stdout-path       : {summary['stdout_path'] or '<none>'}")
    print("UART Nodes        :")
    for u in summary["uarts"]:
        tag = " [stdout]" if u["is_stdout"] else ""
        regs_s = ", ".join(f"{r['base']:#x}+{r['size']:#x}" for r in u["regs"]) or "<no reg>"
        print(
            f"  - {u['path']}{tag}: status={u['status']}  reg={regs_s}  "
            f"compatible={','.join(u['compatible'])}"
        )

    print("PLIC Nodes        :")
    if not summary["plics"]:
        print("  - <none>")
    for p in summary["plics"]:
        regs_s = ", ".join(f"{r['base']:#x}+{r['size']:#x}" for r in p["regs"]) or "<no reg>"
        ndev = f" ndev={p['ndev']}" if p["ndev"] is not None else ""
        print(
            f"  - {p['path']}: status={p['status']}{ndev}  reg={regs_s}  "
            f"compatible={','.join(p['compatible'])}"
        )

    print("Kernel Load Check :")
    if load_check["kernel_built"]:
        print(
            f"  - image  : {load_check['kernel_path']} "
            f"({load_check['kernel_size']:,} B / {_fmt_mib(load_check['kernel_size'])})"
        )
    else:
        print(
            f"  - image  : {load_check['kernel_path']} (not built yet; checking 4 KiB window at load_addr)"
        )
    print(
        f"  - window : [{load_check['load_addr']:#012x}, {load_check['load_end']:#012x})"
    )
    if load_check["containing_ram"] is not None:
        ram = load_check["containing_ram"]
        headroom = ram["end"] - load_check["load_end"]
        print(
            f"  - result : PASS — strictly inside {ram['node']} "
            f"[{ram['base']:#x}, {ram['end']:#x}) with {_fmt_mib(headroom)} headroom"
        )
    else:
        print("  - result : FAIL — load window is NOT contained within any /memory RAM region!")
    if load_check["rsvmap_conflicts"]:
        print(f"  - ERROR  : overlaps FDT mem_rsvmap: {load_check['rsvmap_conflicts']}")


def main() -> int:
    ap = argparse.ArgumentParser(
        description="Read-only VisionFive 2 FDT v17 hardware verification tool for DewOS."
    )
    ap.add_argument(
        "--fetch-vf2",
        action="store_true",
        help=f"Fetch {VF2_FDT_REMOTE_PATH} read-only via SSH from {VF2_SSH_TARGET}",
    )
    ap.add_argument(
        "--dtb",
        type=pathlib.Path,
        default=None,
        help=f"Local DTB file to inspect (default: {DEFAULT_DTB_PATH})",
    )
    ap.add_argument(
        "--out",
        type=pathlib.Path,
        default=DEFAULT_DTB_PATH,
        help=f"Destination path when --fetch-vf2 is set (default: {DEFAULT_DTB_PATH})",
    )
    ap.add_argument(
        "--kernel",
        type=pathlib.Path,
        default=DEFAULT_KERNEL_BIN,
        help=f"Path to flat RV64 kernel binary (default: {DEFAULT_KERNEL_BIN})",
    )
    ap.add_argument(
        "--load-addr",
        type=lambda s: int(s, 0),
        default=DEFAULT_LOAD_ADDR,
        help=f"Kernel physical load address (default: {DEFAULT_LOAD_ADDR:#x})",
    )
    ap.add_argument(
        "--json",
        action="store_true",
        help="Emit machine-readable JSON instead of human-readable report",
    )
    args = ap.parse_args()

    try:
        if args.fetch_vf2:
            dtb_path = fetch_vf2_dtb(args.out)
        else:
            dtb_path = args.dtb if args.dtb is not None else DEFAULT_DTB_PATH
            if not dtb_path.is_file():
                raise FileNotFoundError(
                    f"DTB file not found: {dtb_path} (pass --fetch-vf2 or --dtb <path>)"
                )

        blob = dtb_path.read_bytes()
        hdr = drv_fdt_validate(blob)
        rsvmap = parse_mem_rsvmap(blob, hdr)
        root, token_counts = parse_fdt_tree(blob, hdr)
        summary = extract_hardware_summary(root, hdr, rsvmap, token_counts)
        load_check = verify_kernel_load_window(
            summary["memory"], rsvmap, summary["reserved_memory"], args.kernel, args.load_addr
        )
    except Exception as exc:
        print(f"verify_vf2_dtb: ERROR: {exc}", file=sys.stderr)
        return 1

    if args.json:
        print(json.dumps({"dtb": str(dtb_path), "hardware": summary, "kernel_load": load_check}, indent=2))
    else:
        print_report(dtb_path, summary, load_check)

    return 0 if load_check["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
