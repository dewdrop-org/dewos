#!/usr/bin/env python3
"""Verify dewdrop --prove-report=json output: enforce schema v1, 0 assumes, 0 undecided/refuted."""

from __future__ import annotations

import json
import sys


def main() -> int:
    label = sys.argv[1] if len(sys.argv) > 1 else "kernel"
    raw = sys.stdin.read()

    # Extract JSON payload (the report is emitted as a single JSON line on stderr)
    report = None
    for line in raw.splitlines():
        line = line.strip()
        if line.startswith("{") and '"dewdrop.prove-report.v1"' in line:
            report = json.loads(line)
            break

    if report is None:
        print(f"check_prove_report ({label}): FAILED (no dewdrop.prove-report.v1 JSON found)", file=sys.stderr)
        if raw.strip():
            print(raw[:1000], file=sys.stderr)
        return 1

    if report.get("schema") != "dewdrop.prove-report.v1":
        print(f"check_prove_report ({label}): FAILED (unexpected schema {report.get('schema')})", file=sys.stderr)
        return 1

    fns = report.get("functions", [])
    if not fns:
        print(f"check_prove_report ({label}): FAILED (0 functions in report)", file=sys.stderr)
        return 1

    bad = []
    assumes = 0
    total_obs = 0
    total_k_core = 0
    total_k_ext = 0
    total_elided = 0
    for fn in fns:
        verdict = fn.get("verdict")
        if verdict != "proven":
            bad.append(f"{fn.get('file')}:{fn.get('name')} verdict={verdict}")
        if fn.get("has_assume"):
            assumes += 1
            bad.append(f"{fn.get('file')}:{fn.get('name')} has_assume=true")
        total_obs += int(fn.get("obligations", 0))
        total_k_core += int(fn.get("k_core_facts", 0))
        total_k_ext += int(fn.get("k_ext_facts", 0))
        total_elided += int(fn.get("guards_elided", 0))

    if bad or assumes > 0:
        print(f"check_prove_report ({label}): FAILED ({len(bad)} issue(s)):", file=sys.stderr)
        for b in bad[:20]:
            print(f"  - {b}", file=sys.stderr)
        return 1

    print(
        f"  [ok] {label}: {len(fns)}/{len(fns)} fns proven "
        f"(obligations={total_obs}, k_core={total_k_core}, k_ext={total_k_ext}, "
        f"guards_elided={total_elided}, assumes=0)"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
