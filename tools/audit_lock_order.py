#!/usr/bin/env python3
"""Static lock-rank hierarchy & ordering auditor for DewOS kernel:
1. Validates all `const LOCK_RANK_* : U32 = <N>u32` (<= 99, unique names, unique values)
   and alias constants (`const LOCK_RANK_* : U32 = LOCK_RANK_*`).
2. Strips // and /* ... */ comments and string literals before scanning code.
3. Verifies every `LOCK_RANK_*` identifier referenced in kernel code OR `// SAFETY:` comments
   is actually declared in `kernel/15_sync/lock_ranks.dew`.
4. Audits function bodies with multi-line call parsing, nested `irq_save_depth` counting,
   branch / early-return state restoration (so early-return unlocks/restores never blind
   the fallthrough path), AND constant `sync_lock_order_ok(A, B)` inversion checking.
"""

from __future__ import annotations

import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
KERNEL_DIR = ROOT / "kernel"

RANK_CONST_RE = re.compile(
    r"^\s*(?:pub\s+|local\s+)?const\s+(LOCK_RANK_[A-Z0-9_]+)\s*:\s*U32\s*=\s*(\d+)u32"
)
RANK_ALIAS_RE = re.compile(
    r"^\s*(?:pub\s+|local\s+)?const\s+(LOCK_RANK_[A-Z0-9_]+)\s*:\s*U32\s*=\s*(LOCK_RANK_[A-Z0-9_]+)"
)
RANK_IDENT_RE = re.compile(r"\b(LOCK_RANK_[A-Z0-9_]+)\b")
FN_START_RE = re.compile(
    r"^\s*(?:pub\s+|export\s+|local\s+)?(?:(?:unsafe|recursive)\s+)*fn\s+([A-Za-z_][A-Za-z0-9_]*)\b"
)
PROOF_BLOCK_RE = re.compile(r'^\s*proof\s+""')

ACQ_FNS = frozenset(("sync_spin_lock", "sync_spin_lock_irqsave", "sync_mutex_lock", "lock_acquire"))
REL_FNS = frozenset(("sync_spin_unlock", "sync_spin_unlock_irqrestore", "sync_mutex_unlock", "lock_release"))
LEADING_ATTR_RE = re.compile(r"^(?:#[A-Za-z_][A-Za-z0-9_]*(?:\([^)]*\))?\s*)+")
SLEEP_RANK_LIMIT = 50


def strip_comments_and_strings(src: str) -> str:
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


def extract_call_args(body: str, open_paren: int) -> tuple[str, int] | None:
    """Return `(args_text, close_paren_idx)` for balanced `(...)` starting at `open_paren`."""
    depth = 0
    for i in range(open_paren, len(body)):
        ch = body[i]
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
            if depth == 0:
                return body[open_paren + 1 : i], i
    return None


def audit_function_body(
    body: str,
    fn_name: str,
    rel: str,
    start_ln: int,
    resolved: dict[str, int],
) -> list[str]:
    """Token-stream audit of one function body supporting:
    - multi-line call expressions (any whitespace/newlines inside `fn(\n arg1,\n arg2\n)`)
    - integer `irq_save_depth` tracking for nested `arch_irq_save()`/`arch_irq_restore()`
    - branch / early-return state restoration so early-exit unlocks/restores never clear
      held locks or IRQ-off state on the fallthrough path
    - constant `sync_lock_order_ok(A, B)` inversion detection (excluding negated `!sync_lock_order_ok`)
    """
    errors: list[str] = []
    open_brace = body.find("{")
    if open_brace == -1:
        return errors

    # Stack of (held_stack_snapshot, irq_depth_snapshot, saw_early_exit) for nested `{ ... }` blocks
    held_stack: list[tuple[str, int, int]] = []
    irq_save_depth = 0
    block_stack: list[list[object]] = []  # [saved_held, saved_irq, exited_bool]
    last_closed: tuple[list[tuple[str, int, int]], int] | None = None

    tok_re = re.compile(r"\{|\}|\b[A-Za-z_][A-Za-z0-9_]*\b")
    pos = open_brace + 1
    n = len(body)

    while pos < n:
        m = tok_re.search(body, pos)
        if not m:
            break
        tok = m.group(0)
        tok_start = m.start()
        pos = m.end()

        if tok == "else":
            if last_closed is not None:
                # Non-returning `if { unlock/irq_restore } else { ... }`:
                # the `else` branch starts from the pre-`if` lock/IRQ state!
                held_stack = list(last_closed[0])
                irq_save_depth = last_closed[1]
                last_closed = None
            continue

        last_closed = None

        if tok == "{":
            block_stack.append([list(held_stack), irq_save_depth, False])
            continue

        if tok == "}":
            if not block_stack:
                # Reached end of function body
                break
            saved_held, saved_irq, exited = block_stack.pop()
            last_closed = (list(saved_held), saved_irq)  # type: ignore[arg-type]
            if exited:
                # Early-return / break / continue block: restore pre-block state for fallthrough path!
                held_stack = saved_held  # type: ignore[assignment]
                irq_save_depth = saved_irq  # type: ignore[assignment]
            continue

        if tok in ("return", "break", "continue"):
            if block_stack:
                block_stack[-1][2] = True
            continue

        # Check if this identifier is followed by `(` (possibly across whitespace/newlines)
        j = pos
        while j < n and body[j].isspace():
            j += 1
        if j >= n or body[j] != "(":
            continue

        call = extract_call_args(body, j)
        if call is None:
            continue
        args_text, close_idx = call
        cur_ln = start_ln + body[:tok_start].count("\n")

        if tok == "arch_irq_save":
            irq_save_depth += 1
            pos = close_idx + 1
            continue

        if tok == "arch_irq_restore":
            if irq_save_depth > 0:
                irq_save_depth -= 1
            pos = close_idx + 1
            continue

        if tok in ACQ_FNS:
            rm = RANK_IDENT_RE.search(args_text)
            if rm:
                rname = rm.group(1)
                if rname in resolved:
                    rval = resolved[rname]
                    if irq_save_depth > 0 and rval < SLEEP_RANK_LIMIT:
                        errors.append(
                            f"{rel}:{cur_ln}: fn `{fn_name}` acquires sleepable lock `{rname}` "
                            f"(rank {rval} < {SLEEP_RANK_LIMIT}) with IRQs disabled "
                            f"(`arch_irq_save` depth={irq_save_depth})"
                        )
                    if held_stack:
                        prev_name, prev_val, prev_ln = held_stack[-1]
                        if rval <= prev_val:
                            errors.append(
                                f"{rel}:{cur_ln}: lock-rank inversion in `{fn_name}`: "
                                f"acquiring `{rname}` (rank {rval}) while holding `{prev_name}` "
                                f"(rank {prev_val}, acquired at line {prev_ln})"
                            )
                    held_stack.append((rname, rval, cur_ln))
            pos = close_idx + 1
            continue

        if tok in REL_FNS:
            rm = RANK_IDENT_RE.search(args_text)
            if rm:
                rname = rm.group(1)
                for k in range(len(held_stack) - 1, -1, -1):
                    if held_stack[k][0] == rname:
                        held_stack.pop(k)
                        break
            pos = close_idx + 1
            continue

        if tok == "sync_lock_order_ok":
            # Check if preceded by `!` (negated assertion like `prove !sync_lock_order_ok(...)`
            # or `if !sync_lock_order_ok(A, B)` is an assertion that A < B SHOULD hold!).
            # Wait: `if !sync_lock_order_ok(LOCK_RANK_MM_LOCK, LOCK_RANK_PMM_SLAB)` checks that the
            # order IS valid and fails if not; `prove !sync_lock_order_ok(HI, LO)` is only inside proof blocks
            # which are skipped by FN_START_RE! Inside non-proof functions, `sync_lock_order_ok(HI, LO)`
            # with constant HI >= LO is a static lock-rank inversion unless directly preceded by `prove !`.
            prefix = body[max(0, tok_start - 16) : tok_start].rstrip()
            is_prove_neg = bool(re.search(r"\bprove\s*!$", prefix))
            if not is_prove_neg:
                parts = [p.strip() for p in args_text.split(",")]
                if len(parts) == 2 and parts[0] in resolved and parts[1] in resolved:
                    a_name, b_name = parts[0], parts[1]
                    a_val, b_val = resolved[a_name], resolved[b_name]
                    if a_val >= b_val:
                        errors.append(
                            f"{rel}:{cur_ln}: static lock-rank inversion in `{fn_name}`: "
                            f"`sync_lock_order_ok({a_name}={a_val}, {b_name}={b_val})` is inverted ({a_val} >= {b_val})"
                        )
            pos = close_idx + 1
            continue

    return errors


def audit_directory(root_dir: pathlib.Path, kernel_dir: pathlib.Path) -> tuple[int, int, list[str]]:
    ranks: dict[str, tuple[int, str]] = {}
    aliases: dict[str, tuple[str, str]] = {}
    by_value: dict[int, list[str]] = {}
    errors: list[str] = []
    files = sorted(kernel_dir.rglob("*.dew"))

    cleaned_map: dict[pathlib.Path, str] = {}
    for path in files:
        rel = str(path.relative_to(root_dir))
        raw = path.read_text(encoding="utf-8")
        clean = strip_comments_and_strings(raw)
        cleaned_map[path] = clean

        for ln, line in enumerate(clean.splitlines(), 1):
            m = RANK_CONST_RE.match(line)
            if m:
                name, val = m.group(1), int(m.group(2))
                if val > 99:
                    errors.append(f"{rel}:{ln}: lock rank `{name}` = {val} exceeds max 99")
                if name in ranks or name in aliases:
                    prev = ranks[name][1] if name in ranks else aliases[name][1]
                    errors.append(f"{rel}:{ln}: duplicate lock rank constant `{name}` (also in {prev})")
                ranks[name] = (val, f"{rel}:{ln}")
                by_value.setdefault(val, []).append(name)
                continue
            am = RANK_ALIAS_RE.match(line)
            if am:
                name, target = am.group(1), am.group(2)
                if name in ranks or name in aliases:
                    prev = ranks[name][1] if name in ranks else aliases[name][1]
                    errors.append(f"{rel}:{ln}: duplicate lock rank alias `{name}` (also in {prev})")
                aliases[name] = (target, f"{rel}:{ln}")

    for val, names in sorted(by_value.items()):
        if len(names) > 1:
            errors.append(f"lock rank value {val} shared by multiple locks: {', '.join(names)}")

    resolved: dict[str, int] = {k: v[0] for k, v in ranks.items()}
    for name, (target, loc) in aliases.items():
        if target not in resolved:
            errors.append(f"{loc}: lock rank alias `{name}` references undefined `{target}`")
        else:
            resolved[name] = resolved[target]

    checked_fns = 0
    for path in files:
        rel = str(path.relative_to(root_dir))
        raw = path.read_text(encoding="utf-8")
        raw_lines = raw.splitlines()
        clean = cleaned_map[path]
        clean_lines = clean.splitlines()

        for ln, line in enumerate(raw_lines, 1):
            for m in RANK_IDENT_RE.finditer(line):
                rname = m.group(1)
                if rname not in resolved:
                    errors.append(f"{rel}:{ln}: reference to undeclared lock rank `{rname}`")

        idx = 0
        while idx < len(clean_lines):
            if PROOF_BLOCK_RE.match(clean_lines[idx]):
                idx, _ = extract_brace_block(clean_lines, idx)
                idx += 1
                continue
            norm_line = LEADING_ATTR_RE.sub("", clean_lines[idx].lstrip())
            fm = FN_START_RE.match(norm_line)
            if fm and not norm_line.strip().endswith(";"):
                fn_name = fm.group(1)
                start_ln = idx + 1
                end_idx, body_lines = extract_brace_block(clean_lines, idx)
                checked_fns += 1
                body = "\n".join(body_lines)
                errors.extend(audit_function_body(body, fn_name, rel, start_ln, resolved))
                idx = end_idx + 1
                continue
            idx += 1

    return len(ranks), checked_fns, errors


def main() -> int:
    target_kernel = pathlib.Path(sys.argv[1]).resolve() if len(sys.argv) > 1 else KERNEL_DIR
    target_root = target_kernel.parent
    n_ranks, n_fns, errors = audit_directory(target_root, target_kernel)

    if errors:
        print(f"audit_lock_order: FAILED ({len(errors)} issue(s)):", file=sys.stderr)
        for e in errors:
            print(f"  - {e}", file=sys.stderr)
        return 1

    print(f"audit_lock_order: OK ({n_ranks} unique lock ranks validated, {n_fns} fns audited, 0 inversions)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
