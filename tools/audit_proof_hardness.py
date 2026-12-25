#!/usr/bin/env python3
"""Audit DewOS proof hardness:
- Zero `assume` statements anywhere in kernel/
- Ban vacuous/checkbox proofs (`prove true`, `X == X`, `x <= U64_MAX_VAL`, `x >= 0u64`,
  `prove LITERAL == LITERAL`, `prove CONST == LITERAL` outside HAL/ABI, vacuous `returns(...)`,
  and vacuous `invariant true`)
- Require strict P2 `returns(...)` contracts on `pub fn` in `05_core_math/`
- Enforce P3 `invariant` + `decreases` on EVERY `while`/`for` loop across ALL of kernel/ (Zones 1 & 2),
  detecting loops anywhere on a line and scanning brace depth char-by-char so inline `if false { invariant ... }`
  bypasses are closed.
"""

from __future__ import annotations

import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
KERNEL_DIR = ROOT / "kernel"

VACUOUS_LITERAL_RE = re.compile(
    r"\bprove\s+(?:"
    r"true"
    r"|!\s*false"
    r"|false\s*==\s*false"
    r"|true\s*==\s*true"
    r"|(?:0x[0-9a-fA-F_]+|\d+)(?:u8|u16|u32|u64|usize|i32|i64)?\s*==\s*(?:0x[0-9a-fA-F_]+|\d+)(?:u8|u16|u32|u64|usize|i32|i64)?"
    r")\s*(?:;|by\b|$)",
    re.MULTILINE,
)

# Self-equality tautology: `prove foo == foo;` or `prove 123u32 == 123u32;`
VACUOUS_SELF_EQ_RE = re.compile(
    r"\bprove\s+([A-Za-z_][A-Za-z0-9_]*|(?:0x[0-9a-fA-F_]+|\d+)(?:u8|u16|u32|u64|usize|i32|i64)?)\s*==\s*\1\s*(?:;|by\b|$)",
    re.MULTILINE,
)

# Trivial unsigned type-bound tautologies: `prove x <= U64_MAX_VAL;`, `prove x >= 0u64;`
VACUOUS_UNSIGNED_BOUND_RE = re.compile(
    r"\bprove\s+[A-Za-z_][A-Za-z0-9_]*\s*(?:"
    r"<=\s*(?:U64_MAX_VAL|0xFFFF_FFFF_FFFF_FFFFu64|0xFFFFFFFFFFFFFFFFu64|0xFFFF_FFFFu32|0xFFFFFFFFu32)"
    r"|>=\s*0(?:u8|u16|u32|u64|usize)"
    r")\s*(?:;|by\b|$)",
    re.MULTILINE,
)

# Constant-literal tautologies (`prove CONST == LITERAL;` or `prove LITERAL == CONST;`) outside 00_uabi & 10_arch
VACUOUS_CONST_LIT_RE = re.compile(
    r"\bprove\s+(?:"
    r"[A-Z][A-Z0-9_]{2,}\s*==\s*(?:0x[0-9a-fA-F_]+|\d+)(?:u8|u16|u32|u64|usize|i32|i64)?"
    r"|(?:0x[0-9a-fA-F_]+|\d+)(?:u8|u16|u32|u64|usize|i32|i64)?\s*==\s*[A-Z][A-Z0-9_]{2,}"
    r")\s*(?:;|by\b|$)",
    re.MULTILINE,
)

# Vacuous loop invariants (`invariant true`, `invariant 1 == 1`, `invariant x == x`, `invariant x >= 0u64`)
VACUOUS_INVARIANT_RE = re.compile(
    r"\binvariant\s+(?:"
    r"true\b"
    r"|!\s*false\b"
    r"|([A-Za-z_][A-Za-z0-9_]*|(?:0x[0-9a-fA-F_]+|\d+)(?:u8|u16|u32|u64|usize|i32|i64)?)\s*==\s*\1\b"
    r"|[A-Za-z_][A-Za-z0-9_]*\s*(?:>=\s*0(?:u8|u16|u32|u64|usize)|<=\s*(?:U64_MAX_VAL|0xFFFF_FFFF_FFFF_FFFFu64|0xFFFF_FFFFu32))"
    r")\s*(?:;|$)",
    re.MULTILINE,
)

# Disjunctive tautology inside returns/prove: `x <= 1u64 || x >= 2u64`, `x == 0u64 || x >= 1u64`, `x < K || x >= K`
DISJ_TAUT_LE_GE_RE = re.compile(
    r"\b([A-Za-z_][A-Za-z0-9_]*)\s*<=\s*(\d+)(?:u8|u16|u32|u64|usize)?\b\s*\|\|\s*\1\s*>=\s*(\d+)(?:u8|u16|u32|u64|usize)?\b"
)
DISJ_TAUT_EQ0_GE1_RE = re.compile(
    r"\b([A-Za-z_][A-Za-z0-9_]*)\s*==\s*0(?:u8|u16|u32|u64|usize)?\b\s*\|\|\s*\1\s*>=\s*1(?:u8|u16|u32|u64|usize)?\b"
)
DISJ_TAUT_LT_GE_RE = re.compile(
    r"\b([A-Za-z_][A-Za-z0-9_]*)\s*<\s*([A-Za-z0-9_]+)\s*\|\|\s*\1\s*>=\s*\2\b"
)
DISJ_TAUT_LE_GT_RE = re.compile(
    r"\b([A-Za-z_][A-Za-z0-9_]*)\s*<=\s*([A-Za-z0-9_]+)\s*\|\|\s*\1\s*>\s*\2\b"
)

ASSUME_RE = re.compile(r"\bassume\b")
FN_START_RE = re.compile(
    r"^\s*(?:pub\s+|export\s+|local\s+)?(?:(?:unsafe|recursive|spec)\s+)*fn\s+([A-Za-z_][A-Za-z0-9_]*)\b"
)
PUB_FN_RE = re.compile(
    r"^\s*pub\s+(?:(?:unsafe|recursive)\s+)*fn\s+([A-Za-z_][A-Za-z0-9_]*)\b"
)
SPEC_START_RE = re.compile(
    r"^\s*(?:pub\s+|local\s+)?(?:(?:unsafe|recursive)\s+)*spec\s+fn\b"
)
LEADING_ATTR_RE = re.compile(r"^(?:#[A-Za-z_][A-Za-z0-9_]*(?:\([^)]*\))?\s*)+")
LOOP_KW_RE = re.compile(r"\b(?:while|for)\b")
SIZEOF_ONLY_RE = re.compile(r"\bprove\s+(?:sizeof|alignof|offsetof|strideof)\b")
RETURNS_START_RE = re.compile(r"\breturns\s*\(")


def strip_comments_and_strings(src: str) -> str:
    """Strip // comments, /* ... */ comments, and string/char literals while preserving exact line numbers."""
    out: list[str] = []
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
            out.append('""')
            i += 1
            while i < n and src[i] != '"':
                if src[i] == "\\" and i + 1 < n:
                    i += 2
                else:
                    if src[i] == "\n":
                        out.append("\n")
                    i += 1
            i += 1
        elif c == "'":
            out.append("''")
            i += 1
            while i < n and src[i] != "'":
                if src[i] == "\\" and i + 1 < n:
                    i += 2
                else:
                    if src[i] == "\n":
                        out.append("\n")
                    i += 1
            i += 1
        else:
            out.append(c)
            i += 1
    return "".join(out)


def extract_brace_block(lines: list[str], start_idx: int) -> tuple[int, list[str]]:
    """Extract lines of a brace-delimited block starting at `start_idx` (input already stripped of strings/comments)."""
    depth = 0
    started = False
    buf: list[str] = []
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
                    return idx, buf
    return len(lines) - 1, buf


def extract_balanced_paren(text: str, open_paren_pos: int) -> str | None:
    """Return inner substring inside matching '(' .. ')' starting at `open_paren_pos`."""
    depth = 0
    for i in range(open_paren_pos, len(text)):
        ch = text[i]
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
            if depth == 0:
                return text[open_paren_pos + 1 : i]
    return None


def check_vacuous_returns(body: str, ret_type: str, rel: str, start_line: int) -> list[str]:
    """Reject vacuous `returns(r => ...)` postconditions."""
    errs: list[str] = []
    for m in RETURNS_START_RE.finditer(body):
        inner = extract_balanced_paren(body, m.end() - 1)
        if inner is None:
            continue
        line_no = start_line + body[: m.start()].count("\n")
        if "=>" not in inner:
            continue
        ident, pred = inner.split("=>", 1)
        ident = ident.strip()
        pred_s = pred.strip()
        # Strip outer matching parens around predicate
        while pred_s.startswith("(") and pred_s.endswith(")"):
            if extract_balanced_paren(pred_s, 0) == pred_s[1:-1]:
                pred_s = pred_s[1:-1].strip()
            else:
                break

        reason: str | None = None
        if pred_s in ("true", "!false"):
            reason = "tautological `true`"
        elif re.search(r"(?:^|\|\|)\s*(?:true|!false)\s*(?:$|\|\|)", pred_s):
            reason = "disjunctive tautology with `true`"
        elif re.fullmatch(rf"(?:!\s*{re.escape(ident)}\s*\|\|\s*{re.escape(ident)}|{re.escape(ident)}\s*\|\|\s*!\s*{re.escape(ident)})", pred_s):
            reason = f"excluded-middle tautology `{pred_s}`"
        elif re.fullmatch(r"([0-9][0-9A-Fa-f_xX]*(?:u8|u16|u32|u64|usize|i8|i16|i32|i64|isize)?)\s*==\s*\1", pred_s):
            reason = f"literal self-equality `{pred_s}`"
        elif re.fullmatch(rf"{re.escape(ident)}\s*==\s*{re.escape(ident)}", pred_s):
            reason = f"self-equality `{ident} == {ident}`"
        elif re.fullmatch(
            rf"{re.escape(ident)}\s*<=\s*(?:U64_MAX_VAL|0xFFFF_FFFF_FFFF_FFFFu64|0xFFFFFFFFFFFFFFFFu64|0xFFFF_FFFFu32|0xFFFFFFFFu32)",
            pred_s,
        ):
            reason = "vacuous unsigned max bound"
        elif re.fullmatch(rf"{re.escape(ident)}\s*>=\s*0(?:u8|u16|u32|u64|usize)", pred_s):
            reason = "vacuous unsigned >= 0 bound"
        elif ret_type == "U16" and re.fullmatch(
            rf"(?:u32_from_u16\(\s*{re.escape(ident)}\s*\)|{re.escape(ident)})\s*<=\s*(?:0xFFFFu(?:16|32)|65535u(?:16|32))",
            pred_s,
        ):
            reason = "vacuous U16 <= 0xFFFF bound"
        elif ret_type == "U8" and re.fullmatch(
            rf"(?:u32_from_u8\(\s*{re.escape(ident)}\s*\)|{re.escape(ident)})\s*<=\s*(?:0xFFu(?:8|32)|255u(?:8|32))",
            pred_s,
        ):
            reason = "vacuous U8 <= 0xFF bound"
        else:
            dm = DISJ_TAUT_LE_GE_RE.search(pred_s)
            if dm and int(dm.group(2)) + 1 >= int(dm.group(3)):
                reason = f"disjunctive tautology `{dm.group(0)}`"
            elif DISJ_TAUT_EQ0_GE1_RE.search(pred_s):
                reason = f"disjunctive tautology `{DISJ_TAUT_EQ0_GE1_RE.search(pred_s).group(0)}`"
            elif DISJ_TAUT_LT_GE_RE.search(pred_s):
                reason = f"disjunctive tautology `{DISJ_TAUT_LT_GE_RE.search(pred_s).group(0)}`"
            elif DISJ_TAUT_LE_GT_RE.search(pred_s):
                reason = f"disjunctive tautology `{DISJ_TAUT_LE_GT_RE.search(pred_s).group(0)}`"

        if reason:
            errs.append(f"{rel}:{line_no}: vacuous `returns({inner.strip()})` ({reason}) is forbidden")
    return errs


def scan_loops_in_body(body: str, fn_name: str, rel: str, start_line: int) -> tuple[int, list[str]]:
    """Detect EVERY `while`/`for` loop anywhere in `body` (including mid-line), extract its
    brace-delimited body char-by-char, and verify `invariant` & `decreases` appear strictly at
    brace depth 1 (closing inline `if false { invariant ... }` and nested-loop bypasses)."""
    errs: list[str] = []
    loop_count = 0
    n = len(body)

    for m in LOOP_KW_RE.finditer(body):
        loop_count += 1
        loop_line = start_line + body[: m.start()].count("\n")
        # Find the opening '{' of this loop's body
        brace_pos = body.find("{", m.end())
        if brace_pos == -1:
            errs.append(f"{rel}:{loop_line}: malformed loop in `{fn_name}` missing opening `{{`")
            continue

        # Scan char-by-char from brace_pos, collecting ONLY text at depth == 1
        depth = 0
        depth1_chars: list[str] = []
        i = brace_pos
        while i < n:
            ch = body[i]
            if ch == "{":
                depth += 1
                if depth == 2:
                    depth1_chars.append(" ")
            elif ch == "}":
                depth -= 1
                if depth == 0:
                    break
            else:
                if depth == 1:
                    depth1_chars.append(ch)
            i += 1

        depth1_text = "".join(depth1_chars)
        has_inv = bool(re.search(r"\binvariant\b", depth1_text))
        has_dec = bool(re.search(r"\bdecreases\b", depth1_text))
        if not has_inv or not has_dec:
            missing = []
            if not has_inv:
                missing.append("invariant")
            if not has_dec:
                missing.append("decreases")
            errs.append(
                f"{rel}:{loop_line}: loop in `{fn_name}` missing top-level "
                f"`{'` and `'.join(missing)}` (P3 total termination required across all kernel layers)"
            )

    return loop_count, errs


def audit_directory(root_dir: pathlib.Path, kernel_dir: pathlib.Path) -> tuple[dict[str, int], list[str]]:
    files = sorted(kernel_dir.rglob("*.dew"))
    errors: list[str] = []
    stats = {
        "files": 0,
        "fns": 0,
        "loops": 0,
        "requires": 0,
        "returns": 0,
        "invariants": 0,
        "decreases": 0,
        "proves": 0,
        "lemmas": 0,
        "proof_blocks": 0,
    }
    if not files:
        errors.append(f"no .dew files under {kernel_dir}")
        return stats, errors

    for path in files:
        rel = str(path.relative_to(root_dir))
        rel_k = str(path.relative_to(kernel_dir))
        is_uabi = rel_k.startswith("00_uabi/")
        is_arch = rel_k.startswith("10_arch/")
        is_zone1 = is_uabi or rel_k.startswith("05_core_math/")
        is_core_math = rel_k.startswith("05_core_math/") and not rel_k.startswith("05_core_math/proofs/")
        raw = path.read_text(encoding="utf-8")
        clean = strip_comments_and_strings(raw)
        lines = clean.splitlines()
        stats["files"] += 1

        if ASSUME_RE.search(clean):
            errors.append(f"{rel}: contains forbidden `assume` statement")

        checks: list[tuple[re.Pattern[str], str]] = [
            (VACUOUS_LITERAL_RE, "vacuous checkbox proof"),
            (VACUOUS_SELF_EQ_RE, "vacuous self-equality proof"),
            (VACUOUS_UNSIGNED_BOUND_RE, "vacuous unsigned type-bound proof"),
            (VACUOUS_INVARIANT_RE, "vacuous loop invariant"),
        ]
        if not is_uabi and not is_arch:
            checks.append((VACUOUS_CONST_LIT_RE, "vacuous constant-literal equality proof"))

        for regex, label in checks:
            for m in regex.finditer(clean):
                line_no = clean[: m.start()].count("\n") + 1
                errors.append(f"{rel}:{line_no}: {label} `{m.group(0).strip()}` is forbidden")

        # Also ban disjunctive tautologies like `prove rem == 0u64 || rem >= 1u64;` anywhere
        for m in re.finditer(r"\bprove\b[^;\n]*", clean):
            p_text = m.group(0)
            line_no = clean[: m.start()].count("\n") + 1
            for dre in (DISJ_TAUT_LE_GE_RE, DISJ_TAUT_EQ0_GE1_RE, DISJ_TAUT_LT_GE_RE, DISJ_TAUT_LE_GT_RE):
                dm = dre.search(p_text)
                if dm:
                    if dre is DISJ_TAUT_LE_GE_RE and int(dm.group(2)) + 1 < int(dm.group(3)):
                        continue
                    errors.append(f"{rel}:{line_no}: vacuous disjunctive tautology `{dm.group(0)}` in `prove` is forbidden")

        stats["requires"] += len(re.findall(r"\brequires\b", clean))
        stats["returns"] += len(re.findall(r"\breturns\s*\(", clean))
        stats["invariants"] += len(re.findall(r"\binvariant\b", clean))
        stats["decreases"] += len(re.findall(r"\bdecreases\b", clean))
        stats["proves"] += len(re.findall(r"\bprove\b", clean))
        stats["lemmas"] += len(
            re.findall(r"^\s*(?:pub\s+|local\s+)?(?:recursive\s+)?(?:lemma|theorem)\b", clean, re.MULTILINE)
        )
        stats["proof_blocks"] += len(re.findall(r'^\s*proof\s+"', raw, re.MULTILINE))

        # Check functions and ALL loops across Zones 1 and 2
        idx = 0
        while idx < len(lines):
            line = lines[idx]
            norm_line = LEADING_ATTR_RE.sub("", line.lstrip())
            if SPEC_START_RE.match(norm_line):
                idx, _ = extract_brace_block(lines, idx)
                idx += 1
                continue
            m = FN_START_RE.match(norm_line)
            if m and not norm_line.strip().endswith(";"):
                fn_name = m.group(1)
                start_line = idx + 1
                end_idx, body_lines = extract_brace_block(lines, idx)
                body = "\n".join(body_lines)
                sig_text = body.split("{", 1)[0]
                ret_m = re.search(r"->\s*([A-Za-z_][A-Za-z0-9_]*)", sig_text)
                ret_type = ret_m.group(1) if ret_m else ""
                stats["fns"] += 1

                # Check for vacuous `returns(...)`
                errors.extend(check_vacuous_returns(body, ret_type, rel, start_line))

                # Every concrete fn must have at least one obligation
                has_returns = bool(RETURNS_START_RE.search(body))
                has_inv = bool(re.search(r"\binvariant\b", body))
                has_dec = bool(re.search(r"\bdecreases\b", body))
                has_prove = bool(re.search(r"\bprove\b", body))

                if not (has_returns or has_inv or has_dec or has_prove):
                    errors.append(f"{rel}:{start_line}: fn `{fn_name}` has no proof obligation")

                # Zone-1 non-trivial pure functions returning non-Unit must have functional contracts
                if is_zone1 and ret_type != "Unit" and (end_idx - idx) >= 4:
                    if not has_returns and not has_inv and has_prove:
                        prove_lines = [l for l in body_lines if re.search(r"\bprove\b", l)]
                        if prove_lines and all(SIZEOF_ONLY_RE.search(l) for l in prove_lines):
                            errors.append(
                                f"{rel}:{start_line}: Zone-1 fn `{fn_name}` uses only layout `prove sizeof/offsetof` "
                                f"without a functional `returns(...)` or relational `prove` contract (P2 required)"
                            )

                # Core-math non-Unit `pub fn` MUST strictly declare `returns(...)` (no fallback to arbitrary `prove`)
                if is_core_math and PUB_FN_RE.match(norm_line) and ret_type != "Unit":
                    if not has_returns:
                        errors.append(
                            f"{rel}:{start_line}: core-math pub fn `{fn_name}` missing mandatory P2 `returns(...)` contract"
                        )

                # Universal P3: EVERY while/for loop anywhere in kernel/ MUST declare BOTH
                # top-level (depth-1) `invariant` and `decreases`
                lcnt, lerrs = scan_loops_in_body(body, fn_name, rel, start_line)
                stats["loops"] += lcnt
                errors.extend(lerrs)

                idx = end_idx + 1
                continue
            idx += 1

    # Verify P4 proofs exist when auditing the real kernel tree
    if kernel_dir == KERNEL_DIR and stats["lemmas"] == 0:
        errors.append("kernel/05_core_math/proofs/: missing P4 `lemma` theorems")

    return stats, errors


def main() -> int:
    target_kernel = pathlib.Path(sys.argv[1]).resolve() if len(sys.argv) > 1 else KERNEL_DIR
    target_root = target_kernel.parent
    stats, errors = audit_directory(target_root, target_kernel)

    if errors:
        print(f"audit_proof_hardness: FAILED ({len(errors)} issue(s)):", file=sys.stderr)
        for e in errors:
            print(f"  - {e}", file=sys.stderr)
        return 1

    print(
        "audit_proof_hardness: OK "
        f"(files={stats['files']}, fns={stats['fns']}, loops={stats['loops']}, requires={stats['requires']}, "
        f"returns={stats['returns']}, invariants={stats['invariants']}, decreases={stats['decreases']}, "
        f"proves={stats['proves']}, lemmas={stats['lemmas']}, proof_blocks={stats['proof_blocks']}, assumes=0)"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
