#!/usr/bin/env python3
"""Audit all `unsafe` blocks and `unsafe fn` in kernel/ for structured 5-point // SAFETY: comments
and enforce Zone-3 assembly (.S) LOC ceilings per ISA (riscv64 <= 450, aarch64 <= 450, x86_64 <= 850).
"""

from __future__ import annotations

import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
KERNEL_DIR = ROOT / "kernel"

# Match `\bunsafe\b` unconditionally so `pub unsafe recursive fn`, `unsafe fn`, `unsafe {`,
# and multi-line `unsafe /* ... */ {` are ALL caught with zero syntax bypasses.
UNSAFE_TOKEN_RE = re.compile(r"\bunsafe\b")
REQUIRED_FIELDS = (
    ("Validity/Bounds", re.compile(r"Validity(?:/Bounds)?\s*:(.*)")),
    ("Alignment", re.compile(r"Alignment\s*:(.*)")),
    ("Aliasing", re.compile(r"Aliasing\s*:(.*)")),
    ("Context", re.compile(r"Context\s*:(.*)")),
    ("Proof", re.compile(r"Proof\s*:(.*)")),
)
PLACEHOLDER_RE = re.compile(r"^(?:todo|tbd|n/?a|none|obvious|fixme|\?+|\.+|-+)$", re.IGNORECASE)
ATTR_LINE_RE = re.compile(r"^\s*#[a-zA-Z_]")

# Per-ISA Zone-3 assembly code LOC ceilings (see docs/safety/UNSAFE_AUDIT_POLICY.md §3):
# - riscv64 / aarch64: <= 450 code LOC (64-bit handoff via OpenSBI / EL1)
# - x86_64: <= 850 code LOC (32->64 Multiboot2 bootstrap, GDT/TSS/IST1-4, 256-entry IDT,
#   paranoid swapgs, CVE-2012-0217 sysretq/.dew_extable, 4 KiB W^X tables, SMAP 64-bit uaccess)
ZONE3_MAX_LOC_PER_ISA: dict[str, int] = {
    "x86_64": 850,
    "riscv64": 450,
    "aarch64": 450,
}


def strip_block_comments_and_strings(src: str) -> str:
    """Replace /* ... */ comments and string/char literals with spaces, preserving newlines
    and // line comments so line numbers and // SAFETY: comment parsing remain exact."""
    out: list[str] = []
    i = 0
    n = len(src)
    while i < n:
        c = src[i]
        if c == "/" and i + 1 < n and src[i + 1] == "/":
            while i < n and src[i] != "\n":
                out.append(src[i])
                i += 1
        elif c == "/" and i + 1 < n and src[i + 1] == "*":
            out.append("  ")
            i += 2
            while i + 1 < n and not (src[i] == "*" and src[i + 1] == "/"):
                out.append("\n" if src[i] == "\n" else " ")
                i += 1
            if i + 1 < n:
                out.append("  ")
                i += 2
        elif c == '"':
            out.append('"')
            i += 1
            while i < n and src[i] != '"':
                if src[i] == "\\" and i + 1 < n:
                    out.append("  ")
                    i += 2
                else:
                    out.append("\n" if src[i] == "\n" else " ")
                    i += 1
            if i < n:
                out.append('"')
                i += 1
        elif c == "'":
            out.append("'")
            i += 1
            while i < n and src[i] != "'":
                if src[i] == "\\" and i + 1 < n:
                    out.append("  ")
                    i += 2
                else:
                    out.append("\n" if src[i] == "\n" else " ")
                    i += 1
            if i < n:
                out.append("'")
                i += 1
        else:
            out.append(c)
            i += 1
    return "".join(out)


def strip_all_comments(src_no_block_str: str) -> str:
    """Remove // line comments while preserving exact line count and character offsets."""
    lines = src_no_block_str.splitlines(keepends=True)
    out: list[str] = []
    for line in lines:
        nl = "\n" if line.endswith("\n") else ""
        body = line[:-1] if nl else line
        if "//" in body:
            code, rest = body.split("//", 1)
            out.append(code + (" " * (len(rest) + 2)) + nl)
        else:
            out.append(line)
    return "".join(out)


def collect_preceding_safety_block(raw_lines: list[str], unsafe_line_idx: int) -> tuple[int, list[str]] | None:
    """Scan strictly upward from `unsafe_line_idx - 1` stopping at the first non-comment,
    non-attribute code line. Returns (start_line_idx, comment_lines) if a `// SAFETY:` block
    is directly attached, else None."""
    j = unsafe_line_idx - 1
    while j >= 0 and ATTR_LINE_RE.match(raw_lines[j]):
        j -= 1

    collected: list[str] = []
    while j >= 0:
        s = raw_lines[j].strip()
        if s.startswith("//"):
            collected.append(raw_lines[j])
            j -= 1
        else:
            break

    if not collected:
        return None
    collected.reverse()
    safety_pos = None
    for k, cl in enumerate(collected):
        if "SAFETY:" in cl:
            safety_pos = k
    if safety_pos is None:
        return None
    block_start = (j + 1) + safety_pos
    return block_start, collected[safety_pos:]


def audit_dew_file(path: pathlib.Path, rel: str, layer_dir: str) -> tuple[int, list[str]]:
    raw = path.read_text(encoding="utf-8")
    no_block_str = strip_block_comments_and_strings(raw)
    code_only = strip_all_comments(no_block_str)
    raw_lines = raw.splitlines()
    is_zone1 = layer_dir in ("00_uabi", "05_core_math")

    errors: list[str] = []
    count = 0
    claimed_safety_blocks: set[int] = set()

    for m in UNSAFE_TOKEN_RE.finditer(code_only):
        line_idx = code_only[: m.start()].count("\n")
        line_no = line_idx + 1
        count += 1

        if is_zone1:
            errors.append(f"{rel}:{line_no}: `unsafe` is strictly forbidden in Zone-1 ({layer_dir})")
            continue

        block_info = collect_preceding_safety_block(raw_lines, line_idx)
        if block_info is None:
            errors.append(
                f"{rel}:{line_no}: `unsafe` missing its own directly preceding `// SAFETY:` comment block"
            )
            continue

        block_start, safety_lines = block_info
        if block_start in claimed_safety_blocks:
            errors.append(
                f"{rel}:{line_no}: `unsafe` reuses `// SAFETY:` block from line {block_start + 1} "
                f"(every `unsafe` must have its own dedicated `// SAFETY:` block)"
            )
            continue
        claimed_safety_blocks.add(block_start)

        safety_text = "\n".join(safety_lines)
        for field_name, field_re in REQUIRED_FIELDS:
            fm = field_re.search(safety_text)
            if not fm:
                errors.append(
                    f"{rel}:{line_no}: `// SAFETY:` block missing required field `{field_name}:`"
                )
                continue
            val = fm.group(1).strip()
            if not val or PLACEHOLDER_RE.match(val):
                errors.append(
                    f"{rel}:{line_no}: `// SAFETY:` field `{field_name}:` must have non-empty rationale (got `{val}`)"
                )

    return count, errors


def audit_zone3_asm(kernel_dir: pathlib.Path) -> tuple[dict[str, tuple[int, int]], list[str]]:
    """Count Zone-3 assembly (.S) code LOC and total LOC per ISA under `kernel_dir`;
    fail if code LOC exceeds the documented per-ISA ceiling."""
    arch_dir = kernel_dir / "10_arch"
    isa_stats: dict[str, tuple[int, int]] = {}
    errors: list[str] = []
    if not arch_dir.exists():
        return isa_stats, errors

    for isa, ceiling in ZONE3_MAX_LOC_PER_ISA.items():
        d = arch_dir / isa
        if not d.exists():
            continue
        total_lines = 0
        code_lines = 0
        for p in sorted(d.glob("*.S")):
            raw = p.read_text(encoding="utf-8")
            cleaned = strip_block_comments_and_strings(raw)
            for line in cleaned.splitlines():
                total_lines += 1
                s = line.strip()
                if not s or s.startswith("//") or s.startswith("#"):
                    continue
                code_lines += 1
        isa_stats[isa] = (code_lines, total_lines)
        if code_lines > ceiling:
            errors.append(
                f"kernel/10_arch/{isa}/*.S: Zone-3 assembly budget exceeded "
                f"({code_lines} code LOC / {total_lines} total LOC > {ceiling} LOC ceiling)"
            )
    return isa_stats, errors


def audit_directory(root_dir: pathlib.Path, kernel_dir: pathlib.Path) -> tuple[int, dict[str, int], dict[str, tuple[int, int]], list[str]]:
    files = sorted(kernel_dir.rglob("*.dew"))
    errors: list[str] = []
    total_unsafe = 0
    per_layer: dict[str, int] = {}

    for path in files:
        rel = str(path.relative_to(root_dir))
        layer_dir = path.relative_to(kernel_dir).parts[0]
        cnt, errs = audit_dew_file(path, rel, layer_dir)
        total_unsafe += cnt
        if cnt:
            per_layer[layer_dir] = per_layer.get(layer_dir, 0) + cnt
        errors.extend(errs)

    isa_stats, asm_errs = audit_zone3_asm(kernel_dir)
    errors.extend(asm_errs)
    return total_unsafe, per_layer, isa_stats, errors


def main() -> int:
    target_kernel = pathlib.Path(sys.argv[1]).resolve() if len(sys.argv) > 1 else KERNEL_DIR
    target_root = target_kernel.parent
    total_unsafe, per_layer, isa_stats, errors = audit_directory(target_root, target_kernel)

    asm_summary = ", ".join(
        f"{isa}={code}c/{tot}t(max={ZONE3_MAX_LOC_PER_ISA[isa]})"
        for isa, (code, tot) in sorted(isa_stats.items())
    )
    if errors:
        print(f"audit_unsafe: FAILED ({len(errors)} violation(s)):", file=sys.stderr)
        for e in errors:
            print(f"  - {e}", file=sys.stderr)
        if asm_summary:
            print(f"  Zone-3 .S LOC: {asm_summary}", file=sys.stderr)
        return 1

    summary = ", ".join(f"{k}={v}" for k, v in sorted(per_layer.items())) or "none"
    asm_part = f"; asm_loc=[{asm_summary}]" if asm_summary else ""
    print(f"audit_unsafe: OK (total_unsafe={total_unsafe}; {summary}{asm_part})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
