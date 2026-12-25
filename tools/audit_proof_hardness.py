#!/usr/bin/env python3
"""Audit DewOS proof hardness: ban vacuous/checkbox proofs, assume, and unannotated Zone-1 loops."""

from __future__ import annotations

import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
KERNEL_DIR = ROOT / "kernel"

VACUOUS_RE = re.compile(
    r"\bprove\s+(?:true|1\s*==\s*1|0\s*==\s*0|1u32\s*==\s*1u32|0u32\s*==\s*0u32|1u64\s*==\s*1u64|0u64\s*==\s*0u64|1usize\s*==\s*1usize)\s*(?:;|$)",
    re.MULTILINE,
)
ASSUME_RE = re.compile(r"\bassume\b")
FN_START_RE = re.compile(
    r"^\s*(?:pub\s+|export\s+|local\s+)?(?:unsafe\s+|recursive\s+)?fn\s+([A-Za-z_][A-Za-z0-9_]*)\b"
)
SPEC_START_RE = re.compile(r"^\s*(?:pub\s+|local\s+)?(?:recursive\s+)?spec\s+fn\b")
LOOP_RE = re.compile(r"^\s*(?:while|for)\b")
SIZEOF_ONLY_RE = re.compile(r"\bprove\s+(?:sizeof|alignof|offsetof|strideof)\b")


def strip_comments(src: str) -> str:
    out = []
    i = 0
    n = len(src)
    while i < n:
        if src[i] == "/" and i + 1 < n and src[i + 1] == "/":
            while i < n and src[i] != "\n":
                i += 1
        elif src[i] == "/" and i + 1 < n and src[i + 1] == "*":
            i += 2
            while i + 1 < n and not (src[i] == "*" and src[i + 1] == "/"):
                if src[i] == "\n":
                    out.append("\n")
                i += 1
            i += 2
        else:
            out.append(src[i])
            i += 1
    return "".join(out)


def extract_brace_block(lines: list[str], start_idx: int) -> tuple[int, str]:
    depth = 0
    started = False
    buf = []
    for idx in range(start_idx, len(lines)):
        line = lines[idx]
        buf.append(line)
        for ch in line:
            if ch == "{":
                depth += 1
                started = True
            elif ch == "}":
                depth -= 1
                if started and depth == 0:
                    return idx, "\n".join(buf)
    return len(lines) - 1, "\n".join(buf)


def main() -> int:
    files = sorted(KERNEL_DIR.rglob("*.dew"))
    if not files:
        print("audit_proof_hardness: no .dew files under kernel/", file=sys.stderr)
        return 1

    errors: list[str] = []
    stats = {
        "files": 0,
        "fns": 0,
        "requires": 0,
        "returns": 0,
        "invariants": 0,
        "decreases": 0,
        "proves": 0,
        "lemmas": 0,
        "proof_blocks": 0,
    }

    for path in files:
        rel = str(path.relative_to(ROOT))
        is_zone1 = rel.startswith("kernel/00_uabi/") or rel.startswith("kernel/05_core_math/")
        raw = path.read_text(encoding="utf-8")
        clean = strip_comments(raw)
        lines = clean.splitlines()
        stats["files"] += 1

        if ASSUME_RE.search(clean):
            errors.append(f"{rel}: contains forbidden `assume` statement")
        for m in VACUOUS_RE.finditer(clean):
            line_no = clean[: m.start()].count("\n") + 1
            errors.append(f"{rel}:{line_no}: vacuous checkbox proof `{m.group(0).strip()}` is forbidden")

        stats["requires"] += len(re.findall(r"\brequires\b", clean))
        stats["returns"] += len(re.findall(r"\breturns\s*\(", clean))
        stats["invariants"] += len(re.findall(r"\binvariant\b", clean))
        stats["decreases"] += len(re.findall(r"\bdecreases\b", clean))
        stats["proves"] += len(re.findall(r"\bprove\b", clean))
        stats["lemmas"] += len(re.findall(r"^\s*(?:pub\s+|local\s+)?(?:recursive\s+)?(?:lemma|theorem)\b", clean, re.MULTILINE))
        stats["proof_blocks"] += len(re.findall(r'^\s*proof\s+"', clean, re.MULTILINE))

        # Check functions and loops
        idx = 0
        while idx < len(lines):
            line = lines[idx]
            if SPEC_START_RE.match(line):
                idx, _ = extract_brace_block(lines, idx)
                idx += 1
                continue
            m = FN_START_RE.match(line)
            if m and "extern" not in line and not line.strip().endswith(";"):
                fn_name = m.group(1)
                start_line = idx + 1
                end_idx, body = extract_brace_block(lines, idx)
                stats["fns"] += 1

                # Every concrete fn must have at least one obligation
                has_returns = bool(re.search(r"\breturns\s*\(", body))
                has_inv = bool(re.search(r"\binvariant\b", body))
                has_dec = bool(re.search(r"\bdecreases\b", body))
                has_prove = bool(re.search(r"\bprove\b", body))

                if not (has_returns or has_inv or has_dec or has_prove):
                    errors.append(f"{rel}:{start_line}: fn `{fn_name}` has no proof obligation")

                # Zone-1 non-trivial pure functions returning non-Unit must have functional contracts, not layout-only proofs
                if is_zone1 and not ("-> Unit" in line) and (end_idx - idx) >= 4:
                    if not has_returns and not has_inv and has_prove:
                        # Check if ALL prove statements in body are purely sizeof/alignof/offsetof
                        prove_lines = [l for l in body.splitlines() if re.search(r"\bprove\b", l)]
                        if prove_lines and all(SIZEOF_ONLY_RE.search(l) for l in prove_lines):
                            errors.append(
                                f"{rel}:{start_line}: Zone-1 fn `{fn_name}` uses only layout `prove sizeof/offsetof` "
                                f"without a functional `returns(...)` or relational `prove` contract (P2 required)"
                            )

                # In Zone-1, every while/for loop MUST carry BOTH `invariant` and `decreases` (P3 total termination)
                if is_zone1:
                    body_lines = body.splitlines()
                    for bi, bl in enumerate(body_lines):
                        if LOOP_RE.match(bl):
                            _, loop_body = extract_brace_block(body_lines, bi)
                            if not re.search(r"\binvariant\b", loop_body) or not re.search(r"\bdecreases\b", loop_body):
                                errors.append(
                                    f"{rel}:{start_line + bi}: Zone-1 loop in `{fn_name}` must declare both `invariant` and `decreases` (P3)"
                                )

                idx = end_idx + 1
                continue
            idx += 1

    if errors:
        print(f"audit_proof_hardness: FAILED ({len(errors)} issue(s)):", file=sys.stderr)
        for e in errors:
            print(f"  - {e}", file=sys.stderr)
        return 1

    print(
        "audit_proof_hardness: OK "
        f"(files={stats['files']}, fns={stats['fns']}, requires={stats['requires']}, "
        f"returns={stats['returns']}, invariants={stats['invariants']}, decreases={stats['decreases']}, "
        f"proves={stats['proves']}, lemmas={stats['lemmas']}, proof_blocks={stats['proof_blocks']}, assumes=0)"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
