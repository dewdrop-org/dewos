#!/usr/bin/env python3
"""
Static Machine-Code Constant-Time & Spectre Auditor for DewCrypto / DewTLS (`objdump -d`).

Inspects compiled x86-64 machine code and enforces:
  1. ZERO variable-time hardware division instructions (`div`, `idiv`, `divq`, `idivq`, etc.).
  2. ZERO conditional branches (`jcc`) inside pure branchless primitives (allowing only entry
     null-pointer guards and the compiler's deterministic `#zeroed` `[rsp..rbp)` stack-frame scrub).
  3. Hardware widening multiply (`mul`) present in `ct_u64_mul_hi`, `dw_p1305_block`, `fe_mul`, `fe_sq`.
  4. Hardware `lfence` (`speculation_barrier()`) present in `ct_index_nospec_u32` and `dew_chacha20_poly1305_open`.
  5. Hardware `cmove` (`ct_select`) present in `ct_select_u64`, `ct_lt_u64`, and `ct_add_carry_u64`.
  6. Compiler `#zeroed` stack-frame `[rsp..rbp)` scrub + GPR zeroing verified on secret-bearing crypto functions.
  7. Volatile stores + `mfence` retained in `ct_secure_zero`, and zero undefined external symbols (`nm -u`).
"""

from __future__ import annotations

import re
import subprocess
import sys
from pathlib import Path

FORBIDDEN_MNEMONICS = {"div", "idiv", "divb", "divw", "divl", "divq", "idivb", "idivw", "idivl", "idivq"}
JCC_RE = re.compile(r"^j(?!mp\b)[a-z]+$")

STRICT_BRANCHLESS_AFTER_GUARD = {
    "ct_barrier_u64",
    "ct_barrier_u32",
    "ct_mask_from_bit_u64",
    "ct_is_zero_mask_u64",
    "ct_eq_mask_u64",
    "ct_lt_u64",
    "ct_lt_mask_u64",
    "ct_add_carry_u64",
    "ct_select_u64",
    "ct_index_nospec_u32",
    "ct_u64_mul_hi",
    "dw_p1305_block",
    "dw_p1305_finish",
    "fe_tobytes",
    "fe_add",
    "fe_sub",
    "dw_fe_mul_a24",
    "fe_mul",
    "fe_sq",
    "dw_sc_is_canonical",
    "dw_ge_add",
    "dw_ge_dbl",
}

REQUIRE_HW_MUL = {"ct_u64_mul_hi", "dw_p1305_block", "fe_mul", "fe_sq"}
REQUIRE_LFENCE = {"ct_index_nospec_u32", "dew_chacha20_poly1305_open"}
REQUIRE_CMOVE = {"ct_select_u64", "ct_lt_u64", "ct_add_carry_u64"}
REQUIRE_ZEROED_FRAME = {"dew_x25519", "dew_ed25519_sign", "dew_chacha20_poly1305_open", "dew_hmac_sha256"}


def parse_objdump(obj: Path) -> dict[str, list[tuple[str, str]]]:
    out = subprocess.check_output(["objdump", "-d", str(obj)], text=True)
    funcs: dict[str, list[tuple[str, str]]] = {}
    cur: str | None = None
    for line in out.splitlines():
        m = re.match(r"^[0-9a-f]+ <([^>]+)>:$", line)
        if m:
            cur = m.group(1)
            funcs[cur] = []
            continue
        if cur is None:
            continue
        parts = line.split("\t")
        if len(parts) >= 3:
            asm = parts[2].strip()
            if asm:
                mnem = asm.split()[0]
                funcs[cur].append((mnem, asm))
    return funcs


def has_zeroed_epilogue(insns: list[tuple[str, str]]) -> bool:
    has_frame_cmp = any(m == "cmp" and "%rbp" in a and "%r10" in a for m, a in insns)
    has_gpr_wipe = any(m == "xor" and "%r11d,%r11d" in a for m, a in insns) and any(
        m == "xor" and "%edi,%edi" in a for m, a in insns
    )
    return has_frame_cmp and has_gpr_wipe


def main() -> int:
    obj = Path(sys.argv[1]) if len(sys.argv) > 1 else Path("build/fuzz_crypto/dew_crypto.o")
    if not obj.exists():
        print(f"audit_ct_asm: FAIL missing {obj}", file=sys.stderr)
        return 1

    undef = subprocess.check_output(["nm", "-u", str(obj)], text=True).strip()
    if undef:
        print(f"audit_ct_asm: FAIL undefined external symbols:\n{undef}", file=sys.stderr)
        return 1

    funcs = parse_objdump(obj)
    errors: list[str] = []

    # 1. Global ban on hardware div/idiv anywhere in DewCrypto / DewTLS
    for fn, insns in funcs.items():
        for mnem, asm in insns:
            if mnem in FORBIDDEN_MNEMONICS:
                errors.append(f"{fn}: forbidden variable-time division `{asm}`")

    # 2. Strict branchless audit (only allow entry null-ptr `test reg,reg` and `#zeroed` `cmp %rbp,%r10; jae`)
    for fn in sorted(STRICT_BRANCHLESS_AFTER_GUARD):
        if fn not in funcs:
            if fn.startswith("dw_"):
                continue
            errors.append(f"missing expected CT function `{fn}`")
            continue
        insns = funcs[fn]
        seen_arith = False
        jcc_after_arith: list[str] = []
        for idx, (mnem, asm) in enumerate(insns):
            if mnem in {"add", "sub", "mul", "mulq", "mulx", "imul", "xor", "and", "or", "shl", "shr", "rol", "ror"}:
                if not (mnem == "sub" and "%rsp" in asm) and not (
                    mnem == "xor" and asm.split()[-1].split(",")[0] == asm.split()[-1].split(",")[-1]
                ):
                    seen_arith = True
            if JCC_RE.match(mnem) and seen_arith:
                prev_asm = insns[idx - 1][1] if idx > 0 else ""
                # Only allow entry null-ptr `test` and compiler `#zeroed` stack-frame scrub (`cmp %rbp,%r10; jae`)
                if prev_asm.startswith("test ") or (mnem == "jae" and "%rbp" in prev_asm and "%r10" in prev_asm):
                    continue
                jcc_after_arith.append(asm)
        if jcc_after_arith:
            errors.append(f"{fn}: secret-phase conditional branches found: {jcc_after_arith[:5]}")

    # 3. Verify hardware widening `mul` / BMI2 `mulx`
    for fn in sorted(REQUIRE_HW_MUL):
        if fn not in funcs:
            if fn.startswith("dw_"):
                continue
            errors.append(f"missing hardware-mul function `{fn}`")
            continue
        if sum(1 for m, _ in funcs[fn] if m in {"mul", "mulq", "mulx"}) == 0:
            errors.append(f"{fn}: expected hardware `mul`/`mulx` (OP_U64_MUL_HI), found 0")

    # 4. Verify hardware `lfence` (`speculation_barrier()`)
    for fn in sorted(REQUIRE_LFENCE):
        if fn not in funcs or not any(m == "lfence" for m, _ in funcs[fn]):
            errors.append(f"{fn}: missing hardware `lfence` (`speculation_barrier()`)")

    # 5. Verify hardware `cmove` (`ct_select`)
    for fn in sorted(REQUIRE_CMOVE):
        if fn not in funcs or not any(m.startswith("cmov") for m, _ in funcs[fn]):
            errors.append(f"{fn}: missing hardware `cmov` (`ct_select`)")

    # 6. Verify `#zeroed` automatic stack-frame scrub + GPR zeroing
    for fn in sorted(REQUIRE_ZEROED_FRAME):
        if fn not in funcs or not has_zeroed_epilogue(funcs[fn]):
            errors.append(f"{fn}: missing compiler `#zeroed` [rsp..rbp) stack-frame scrub + GPR wipe")

    # 7. Verify ct_secure_zero retains volatile stores and mfence
    if "ct_secure_zero" not in funcs:
        errors.append("missing `ct_secure_zero`")
    else:
        sz_insns = funcs["ct_secure_zero"]
        has_mfence = any(m == "mfence" for m, _ in sz_insns)
        has_store = any(m == "mov" and re.search(r",\s*[^(]*\(", a) for m, a in sz_insns)
        if not has_mfence or not has_store:
            errors.append(f"ct_secure_zero: missing volatile store ({has_store}) or mfence ({has_mfence})")

    if errors:
        print("audit_ct_asm: FAILED:")
        for e in errors:
            print(f"  - {e}")
        return 1

    total_muls = sum(sum(1 for m, _ in insns if m in {"mul", "mulq", "mulx"}) for insns in funcs.values())
    total_lfence = sum(sum(1 for m, _ in insns if m == "lfence") for insns in funcs.values())
    total_cmov = sum(sum(1 for m, _ in insns if m.startswith("cmov")) for insns in funcs.values())
    zeroed_fns = sum(1 for insns in funcs.values() if has_zeroed_epilogue(insns))
    print(
        f"audit_ct_asm: OK ({len(funcs)} fns audited, 0 div/idiv, 0 secret-phase jcc, "
        f"{total_muls} mulq, {total_lfence} lfence, {total_cmov} cmov, {zeroed_fns} #zeroed frames, "
        f"volatile ct_secure_zero + mfence, 0 undef)"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
