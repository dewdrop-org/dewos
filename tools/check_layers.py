#!/usr/bin/env python3
"""Enforce DewOS monotonic 00..90 layer DAG, arch isolation, and Zone-1 purity."""

from __future__ import annotations

import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
KERNEL_DIR = ROOT / "kernel"

LAYER_RE = re.compile(r"^(\d{2})_")
DECL_RE = re.compile(
    r"^\s*(?:pub\s+|export\s+)?(?:unsafe\s+|recursive\s+|spec\s+)?(?:fn|const|static(?:\s+mut)?|struct|enum|type|lemma|theorem)\s+([A-Za-z_][A-Za-z0-9_]*)"
)
LOCAL_DECL_RE = re.compile(
    r"^\s*local\s+(?:unsafe\s+|recursive\s+|spec\s+)?(?:fn|const|static(?:\s+mut)?|struct|enum|type)\s+([A-Za-z_][A-Za-z0-9_]*)"
)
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
                    i += 1
            i += 1
            out.append('""')
        elif c == "'":
            i += 1
            while i < n and src[i] != "'":
                if src[i] == "\\" and i + 1 < n:
                    i += 2
                else:
                    i += 1
            i += 1
            out.append("''")
        else:
            out.append(c)
            i += 1
    return "".join(out)


def layer_info(path: pathlib.Path) -> tuple[int, str | None]:
    rel = path.relative_to(KERNEL_DIR)
    top = rel.parts[0]
    m = LAYER_RE.match(top)
    if not m:
        raise ValueError(f"kernel file outside numbered layer: {rel}")
    layer = int(m.group(1))
    arch = None
    if top == "10_arch" and len(rel.parts) >= 3 and rel.parts[1] in ("x86_64", "riscv64", "aarch64"):
        arch = rel.parts[1]
    return layer, arch


def main() -> int:
    files = sorted(KERNEL_DIR.rglob("*.dew"))
    if not files:
        print("check_layers: no .dew files found under kernel/", file=sys.stderr)
        return 1

    errors: list[str] = []
    # Map symbol -> list of (layer, arch, relpath)
    pub_symbols: dict[str, list[tuple[int, str | None, str]]] = {}
    cleaned: dict[pathlib.Path, str] = {}

    for path in files:
        rel = str(path.relative_to(ROOT))
        layer, arch = layer_info(path)
        raw = path.read_text(encoding="utf-8")
        clean = strip_comments_and_strings(raw)
        cleaned[path] = clean

        # Zone-1 purity checks (00_uabi and 05_core_math)
        if layer <= 5:
            if re.search(r"\bunsafe\b", clean):
                errors.append(f"{rel}: Zone-1 file (layer {layer:02d}) MUST NOT use `unsafe`")
            if re.search(r"^\s*freestanding\s*;", clean, re.MULTILINE):
                errors.append(f"{rel}: Zone-1 file (layer {layer:02d}) MUST NOT declare top-level `freestanding;` (must stay host-testable)")

        # Zero assume policy across the entire kernel
        if re.search(r"\bassume\b", clean):
            errors.append(f"{rel}: `assume` is strictly forbidden in DewOS kernel")

        for line in clean.splitlines():
            if LOCAL_DECL_RE.match(line):
                continue
            m = DECL_RE.match(line)
            if m:
                sym = m.group(1)
                pub_symbols.setdefault(sym, []).append((layer, arch, rel))

    # Check symbol references respect monotonic layers & arch isolation
    for path in files:
        rel = str(path.relative_to(ROOT))
        caller_layer, caller_arch = layer_info(path)
        clean = cleaned[path]

        # Collect local symbols declared in this file so they don't trigger false positives
        local_syms = set()
        for line in clean.splitlines():
            lm = LOCAL_DECL_RE.match(line)
            if lm:
                local_syms.add(lm.group(1))
            dm = DECL_RE.match(line)
            if dm:
                local_syms.add(dm.group(1))

        seen_refs: set[str] = set()
        for line_no, line in enumerate(clean.splitlines(), 1):
            if DECL_RE.match(line) or LOCAL_DECL_RE.match(line):
                # Still check body after '{' if on same line, skip signature name
                pass
            for tok in IDENT_RE.findall(line):
                if tok in local_syms or tok in seen_refs:
                    continue
                defs = pub_symbols.get(tok)
                if not defs:
                    continue
                # If ANY valid definition exists in <= caller_layer and compatible arch, it's legal
                compatible = [
                    d for d in defs
                    if d[0] <= caller_layer and (
                        d[1] is None or caller_arch is None or d[1] == caller_arch
                    )
                ]
                if not compatible:
                    # Check if referencing higher layer or foreign arch
                    seen_refs.add(tok)
                    targets = ", ".join(f"{d[2]} (layer {d[0]:02d}" + (f", {d[1]}" if d[1] else "") + ")" for d in defs)
                    errors.append(
                        f"{rel}:{line_no}: layer/arch violation referencing `{tok}` defined in {targets} "
                        f"from layer {caller_layer:02d}" + (f" ({caller_arch})" if caller_arch else "")
                    )

    if errors:
        print(f"check_layers: FAILED ({len(errors)} violation(s)):", file=sys.stderr)
        for e in errors:
            print(f"  - {e}", file=sys.stderr)
        return 1

    print(f"check_layers: OK ({len(files)} kernel files, {len(pub_symbols)} public symbols, 0 violations)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
