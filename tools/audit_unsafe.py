#!/usr/bin/env python3
"""Audit all `unsafe` blocks and `unsafe fn` in kernel/ for structured 5-point // SAFETY: comments."""

from __future__ import annotations

import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
KERNEL_DIR = ROOT / "kernel"

UNSAFE_RE = re.compile(r"\bunsafe\s*(?:\{|fn\b)")
REQUIRED_FIELDS = ("Validity", "Alignment", "Aliasing", "Context", "Proof")


def main() -> int:
    files = sorted(KERNEL_DIR.rglob("*.dew"))
    errors: list[str] = []
    total_unsafe = 0
    per_layer: dict[str, int] = {}

    for path in files:
        rel = str(path.relative_to(ROOT))
        layer_dir = path.relative_to(KERNEL_DIR).parts[0]
        is_zone1 = layer_dir in ("00_uabi", "05_core_math")
        lines = path.read_text(encoding="utf-8").splitlines()

        for idx, line in enumerate(lines):
            # Ignore comment lines
            stripped = line.lstrip()
            if stripped.startswith("//"):
                continue
            code_part = line.split("//", 1)[0]
            if not UNSAFE_RE.search(code_part):
                continue

            total_unsafe += 1
            per_layer[layer_dir] = per_layer.get(layer_dir, 0) + 1

            if is_zone1:
                errors.append(f"{rel}:{idx + 1}: `unsafe` is strictly forbidden in Zone-1 ({layer_dir})")
                continue

            # Look upward up to 14 lines for a structured // SAFETY: comment block
            window_start = max(0, idx - 14)
            comment_block = "\n".join(
                lines[j] for j in range(window_start, idx + 1) if "//" in lines[j]
            )
            if "SAFETY:" not in comment_block:
                errors.append(f"{rel}:{idx + 1}: `unsafe` missing preceding `// SAFETY:` block")
                continue
            missing = [f for f in REQUIRED_FIELDS if f"{f}:" not in comment_block and f"{f}/" not in comment_block]
            if missing:
                errors.append(
                    f"{rel}:{idx + 1}: `// SAFETY:` block missing required field(s): {', '.join(missing)}"
                )

    if errors:
        print(f"audit_unsafe: FAILED ({len(errors)} violation(s)):", file=sys.stderr)
        for e in errors:
            print(f"  - {e}", file=sys.stderr)
        return 1

    summary = ", ".join(f"{k}={v}" for k, v in sorted(per_layer.items())) or "none"
    print(f"audit_unsafe: OK (total_unsafe={total_unsafe}; {summary})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
