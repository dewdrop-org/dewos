#!/usr/bin/env python3
"""Enforce DewOS monotonic 00..90 layer DAG, strict tri-arch HAL parity & isolation
(including Zone-3 `.S` `.global`/`.globl` symbols), Zone-1 purity, and zero-assume policy."""

from __future__ import annotations

import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
KERNEL_DIR = ROOT / "kernel"
ALL_ARCHES = frozenset(("x86_64", "riscv64", "aarch64"))

LAYER_RE = re.compile(r"^(\d{2})_")
# Strip leading #attr(...) annotations at top-level (brace depth 0)
LEADING_ATTR_RE = re.compile(r"^(?:#[A-Za-z_][A-Za-z0-9_]*(?:\([^)]*\))?\s*)+")
# Match top-level declarations (brace depth == 0) with repeatable modifiers and optional indentation
DECL_RE = re.compile(
    r"^(?:pub\s+|export\s+)?(?:(?:unsafe|recursive|spec)\s+)*(?:fn|const|static(?:\s+mut)?|struct|enum|type|lemma|theorem)\s+([A-Za-z_][A-Za-z0-9_]*)"
)
LOCAL_DECL_RE = re.compile(
    r"^local\s+(?:(?:unsafe|recursive|spec)\s+)*(?:fn|const|static(?:\s+mut)?|struct|enum|type)\s+([A-Za-z_][A-Za-z0-9_]*)"
)
EXTERN_FN_RE = re.compile(
    r'^extern\s+(?:""\s+)?(?:(?:unsafe|recursive)\s+)*fn\s+([A-Za-z_][A-Za-z0-9_]*)'
)
ASM_GLOBAL_RE = re.compile(r"^\s*\.(?:global|globl)\s+(.+)")
IDENT_RE = re.compile(r"\b([A-Za-z_][A-Za-z0-9_]*)\b")


def strip_comments_and_strings(src: str) -> str:
    out = []
    i = 0
    n = len(src)
    while i < n:
        c = src[i]
        if c == "/" and i + 1 < n and src[i + 1] == "/":
            while i < n and src[i] != "\n":
                i += 1
        elif c == "/" and i + 1 < n and src[i + 1] == "*":
            out.append(" ")
            i += 2
            while i + 1 < n and not (src[i] == "*" and src[i + 1] == "/"):
                if src[i] == "\n":
                    out.append("\n")
                i += 1
            i += 2
        elif c == '"':
            i += 1
            while i < n and src[i] != '"':
                if src[i] == "\\" and i + 1 < n:
                    i += 2
                else:
                    if src[i] == "\n":
                        out.append("\n")
                    i += 1
            i += 1
            out.append('""')
        elif c == "'":
            i += 1
            while i < n and src[i] != "'":
                if src[i] == "\\" and i + 1 < n:
                    i += 2
                else:
                    if src[i] == "\n":
                        out.append("\n")
                    i += 1
            i += 1
            out.append("''")
        else:
            out.append(c)
            i += 1
    return "".join(out)


def layer_info(path: pathlib.Path, kernel_dir: pathlib.Path) -> tuple[int, str | None]:
    rel = path.relative_to(kernel_dir)
    top = rel.parts[0]
    m = LAYER_RE.match(top)
    if not m:
        raise ValueError(f"kernel file outside numbered layer: {rel}")
    layer = int(m.group(1))
    arch = None
    if top == "10_arch" and len(rel.parts) >= 3 and rel.parts[1] in ALL_ARCHES:
        arch = rel.parts[1]
    return layer, arch


def normalize_top_level_decl(line: str) -> str:
    """Strip indentation and any leading `#attr(...)` tokens from a depth-0 top-level line."""
    s = line.lstrip()
    s = LEADING_ATTR_RE.sub("", s)
    return s


def audit_directory(root_dir: pathlib.Path, kernel_dir: pathlib.Path) -> tuple[int, int, list[str]]:
    files = sorted(kernel_dir.rglob("*.dew"))
    if not files:
        return 0, 0, [f"no .dew files found under {kernel_dir}"]

    errors: list[str] = []
    # Map symbol -> list of (layer, arch, relpath)
    pub_symbols: dict[str, list[tuple[int, str | None, str]]] = {}
    cleaned: dict[pathlib.Path, str] = {}

    # Index Zone-3 assembly `.global`/`.globl` symbols under kernel/10_arch/<isa>/*.S
    arch_dir = kernel_dir / "10_arch"
    if arch_dir.exists():
        for isa in sorted(ALL_ARCHES):
            isa_dir = arch_dir / isa
            if not isa_dir.exists():
                continue
            for spath in sorted(isa_dir.glob("*.S")):
                srel = str(spath.relative_to(root_dir))
                sraw = spath.read_text(encoding="utf-8")
                sclean = strip_comments_and_strings(sraw)
                for sline in sclean.splitlines():
                    sline_nc = sline.split("#", 1)[0]
                    gm = ASM_GLOBAL_RE.match(sline_nc)
                    if gm:
                        for part in gm.group(1).split(","):
                            sm = re.match(r"^\s*([A-Za-z_][A-Za-z0-9_]*)", part)
                            if sm:
                                pub_symbols.setdefault(sm.group(1), []).append((10, isa, srel))

    for path in files:
        rel = str(path.relative_to(root_dir))
        layer, arch = layer_info(path, kernel_dir)
        raw = path.read_text(encoding="utf-8")
        clean = strip_comments_and_strings(raw)
        cleaned[path] = clean

        # Zone-1 purity checks (00_uabi and 05_core_math)
        if layer <= 5:
            if re.search(r"\bunsafe\b", clean):
                errors.append(f"{rel}: Zone-1 file (layer {layer:02d}) MUST NOT use `unsafe`")
            if re.search(r"^\s*freestanding\s*;", clean, re.MULTILINE):
                errors.append(
                    f"{rel}: Zone-1 file (layer {layer:02d}) MUST NOT declare top-level `freestanding;` (must stay host-testable)"
                )

        # Zero assume policy across the entire kernel
        if re.search(r"\bassume\b", clean):
            errors.append(f"{rel}: `assume` is strictly forbidden in DewOS kernel")

        brace_depth = 0
        for line in clean.splitlines():
            if brace_depth == 0:
                norm = normalize_top_level_decl(line)
                if not LOCAL_DECL_RE.match(norm):
                    m = DECL_RE.match(norm)
                    if m:
                        sym = m.group(1)
                        pub_symbols.setdefault(sym, []).append((layer, arch, rel))
            brace_depth += line.count("{") - line.count("}")
            if brace_depth < 0:
                brace_depth = 0

    # Check symbol references respect monotonic layers, arch isolation, & tri-arch HAL parity
    for path in files:
        rel = str(path.relative_to(root_dir))
        caller_layer, caller_arch = layer_info(path, kernel_dir)
        clean = cleaned[path]

        local_syms: set[str] = set()
        brace_depth = 0
        for line in clean.splitlines():
            if brace_depth == 0:
                norm = normalize_top_level_decl(line)
                lm = LOCAL_DECL_RE.match(norm)
                if lm:
                    local_syms.add(lm.group(1))
                dm = DECL_RE.match(norm)
                if dm:
                    local_syms.add(dm.group(1))
            brace_depth += line.count("{") - line.count("}")
            if brace_depth < 0:
                brace_depth = 0

        seen_refs: set[str] = set()
        brace_depth = 0
        for line_no, line in enumerate(clean.splitlines(), 1):
            norm = normalize_top_level_decl(line) if brace_depth == 0 else line.lstrip()
            # Check extern fn declarations do not smuggle higher-layer or single-arch exports
            em = EXTERN_FN_RE.match(norm)
            if em:
                esym = em.group(1)
                edefs = pub_symbols.get(esym, [])
                higher = [d for d in edefs if d[0] > caller_layer]
                if higher and not any(d[0] <= caller_layer for d in edefs):
                    targets = ", ".join(f"{d[2]} (layer {d[0]:02d})" for d in higher)
                    errors.append(
                        f"{rel}:{line_no}: `extern` layer inversion importing `{esym}` exported by {targets} "
                        f"from layer {caller_layer:02d}"
                    )
                    seen_refs.add(esym)

            for tok in IDENT_RE.findall(line):
                if tok in local_syms or tok in seen_refs:
                    continue
                defs = pub_symbols.get(tok)
                if not defs:
                    continue

                if caller_arch is not None:
                    # Arch-specific file: can reference common (<= caller_layer) or SAME arch (<= caller_layer)
                    compatible = [
                        d for d in defs
                        if d[0] <= caller_layer and (d[1] is None or d[1] == caller_arch)
                    ]
                    if not compatible:
                        seen_refs.add(tok)
                        targets = ", ".join(
                            f"{d[2]} (layer {d[0]:02d}" + (f", {d[1]}" if d[1] else "") + ")" for d in defs
                        )
                        errors.append(
                            f"{rel}:{line_no}: layer/arch violation referencing `{tok}` defined in {targets} "
                            f"from layer {caller_layer:02d} ({caller_arch})"
                        )
                else:
                    # Arch-independent layer (00..05, 10_arch common, 15..90):
                    # Legal iff defined in common layer <= caller_layer OR defined in ALL THREE architectures (<= caller_layer)!
                    common_defs = [d for d in defs if d[0] <= caller_layer and d[1] is None]
                    if common_defs:
                        continue
                    arch_defs = [d for d in defs if d[0] <= caller_layer and d[1] is not None]
                    present_arches = {d[1] for d in arch_defs}
                    if arch_defs and present_arches == ALL_ARCHES:
                        continue
                    seen_refs.add(tok)
                    if arch_defs:
                        missing_arches = sorted(ALL_ARCHES - present_arches)
                        targets = ", ".join(f"{d[2]} ({d[1]})" for d in arch_defs)
                        errors.append(
                            f"{rel}:{line_no}: single-arch leak referencing `{tok}` from arch-independent "
                            f"layer {caller_layer:02d}; defined only in [{targets}], missing on {', '.join(missing_arches)}"
                        )
                    else:
                        targets = ", ".join(
                            f"{d[2]} (layer {d[0]:02d}" + (f", {d[1]}" if d[1] else "") + ")" for d in defs
                        )
                        errors.append(
                            f"{rel}:{line_no}: layer violation referencing `{tok}` defined in {targets} "
                            f"from layer {caller_layer:02d}"
                        )

            brace_depth += line.count("{") - line.count("}")
            if brace_depth < 0:
                brace_depth = 0

    return len(files), len(pub_symbols), errors


def main() -> int:
    target_kernel = pathlib.Path(sys.argv[1]).resolve() if len(sys.argv) > 1 else KERNEL_DIR
    target_root = target_kernel.parent
    n_files, n_syms, errors = audit_directory(target_root, target_kernel)

    if errors:
        print(f"check_layers: FAILED ({len(errors)} violation(s)):", file=sys.stderr)
        for e in errors:
            print(f"  - {e}", file=sys.stderr)
        return 1

    print(f"check_layers: OK ({n_files} kernel files, {n_syms} public symbols, tri-arch HAL parity verified, 0 violations)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
