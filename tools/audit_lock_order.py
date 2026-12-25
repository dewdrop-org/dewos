#!/usr/bin/env python3
"""Static lock-rank hierarchy auditor for DewOS kernel."""

from __future__ import annotations

import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
KERNEL_DIR = ROOT / "kernel"

RANK_CONST_RE = re.compile(
    r"^\s*(?:pub\s+|local\s+)?const\s+(LOCK_RANK_[A-Z0-9_]+)\s*:\s*U32\s*=\s*(\d+)u32"
)


def main() -> int:
    ranks: dict[str, tuple[int, str]] = {}
    by_value: dict[int, list[str]] = {}
    errors: list[str] = []

    for path in sorted(KERNEL_DIR.rglob("*.dew")):
        rel = str(path.relative_to(ROOT))
        for ln, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
            m = RANK_CONST_RE.match(line)
            if m:
                name, val = m.group(1), int(m.group(2))
                if val > 99:
                    errors.append(f"{rel}:{ln}: lock rank `{name}` = {val} exceeds max 99")
                if name in ranks:
                    errors.append(f"{rel}:{ln}: duplicate lock rank constant `{name}` (also in {ranks[name][1]})")
                ranks[name] = (val, f"{rel}:{ln}")
                by_value.setdefault(val, []).append(name)

    for val, names in sorted(by_value.items()):
        if len(names) > 1:
            errors.append(f"lock rank value {val} shared by multiple locks: {', '.join(names)}")

    if errors:
        print(f"audit_lock_order: FAILED ({len(errors)} issue(s)):", file=sys.stderr)
        for e in errors:
            print(f"  - {e}", file=sys.stderr)
        return 1

    print(f"audit_lock_order: OK ({len(ranks)} unique lock ranks validated)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
