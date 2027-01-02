#!/usr/bin/env python3
"""Audit compiled bare-metal DewOS kernel .o and .elf images for kernel ABI invariants:
- Zero undefined symbols (*UND*) and zero dd_* checked-runtime symbols
- Relocation audit (no unsafe R_X86_64_32 in higher-half x86_64)
- Multi-arch FP/SIMD/NEON/Vector/x87/CSR disassembly audit on BOTH .o and final .elf
- x86_64 System V red-zone prohibition (including indexed %rsp addressing)
- Exact RIP-referenced literal-pool filtering (never blinds reachable code after `int3`)
- ELF64 format + W^X program-header check (zero RWE PT_LOAD segments)
- Non-empty .dew_extable (__start_dew_extable < __stop_dew_extable)
- RV64 kernel and boot stack fit below the first user mapping
"""

from __future__ import annotations

import argparse
import re
import subprocess
import sys

# Catch both direct `-0x10(%rsp)` and indexed `-0x10(%rsp, %rax, 8)` / `[rsp + rax*8 - 0x10]` red-zone accesses
REDZONE_RE = re.compile(
    r"-\s*(?:0x[0-9a-fA-F]+|\d+)\(%rsp(?:\s*,[^)]*)?\)"
    r"|\[rsp(?:\s*\+[^]]*)?\s*-\s*(?:0x[0-9a-fA-F]+|\d+)\]"
)

# Per-ISA FP / SIMD / Vector / x87 / CSR register & opcode detectors (matched ONLY on instruction text,
# never on address/hex-byte columns or symbol labels).
X86_FP_SIMD_RE = re.compile(
    r"(?:%|(?:\b))(?:xmm\d+|ymm\d+|zmm\d+|mm[0-7]|st)\b"
    r"|(?:%|(?:\b))st\(\d\)"
    r"|(?:%|(?<=,\s)|(?<=\s))k[0-7]\b"
    r"|^\s*(?:fld[a-z0-9]*|fstp?[a-z0-9]*|fild[a-z0-9]*|fistp?[a-z0-9]*|fiadd[a-z0-9]*|fisub[a-z0-9]*|fimul[a-z0-9]*|fidiv[a-z0-9]*"
    r"|faddp?|fsubp?|fmulp?|fdivp?|fchs|fabs|fsqrt|fsin|fcos|fpatan|fscale|fprem1?|fbld|fbstp|fnop|fdecstp|fincstp"
    r"|fn?init|fn?clex|fn?stcw|fldcw|fn?stsw|fn?stenv|fldenv|fn?save|frstor|f?wait"
    r"|fxsave(?:64)?|fxrstor(?:64)?|xsave(?:64|c|opt|s)?|xrstor(?:64|s)?"
    r"|vzeroupper|vzeroall|emms|femms|ldmxcsr|stmxcsr|vldmxcsr|vstmxcsr)\b",
    re.IGNORECASE,
)

RV64_FP_VEC_RE = re.compile(
    r"\b(?:ft(?:1[01]|[0-9])|fs(?:1[01]|[0-9])|fa[0-7]|f(?:3[01]|[12][0-9]|[0-9])|v(?:3[01]|[12][0-9]|[0-9])"
    r"|fcsr|fflags|frm|vtype|vl|vlenb|vstart|vxsat|vxrm|vcsr)\b"
    r"|^\s*(?:flw|fld|fsw|fsd|fmv\.[a-z.]+|fadd\.[a-z.]+|fsub\.[a-z.]+|fmul\.[a-z.]+|fdiv\.[a-z.]+|fcvt\.[a-z.]+"
    r"|frcsr|fscsr|frflags|fsflagsi?|frrm|fsrmi?"
    r"|vsetvli|vsetivli|vsetvl|vle\d+|vse\d+)\b",
    re.IGNORECASE,
)

ARM64_FP_NEON_RE = re.compile(
    r"(?:^|\s|,|\[)(?:v|q|d|s|h|b|z)(?:3[01]|[12][0-9]|[0-9])\b"
    r"|\b(?:fpcr|fpsr)\b"
    r"|^\s*(?:fmov|fadd|fsub|fmul|fdiv|fcvt[a-z]*|fmla|ld1|st1|dup|umov|ins)\b",
    re.IGNORECASE,
)

# Disassembly instruction line: "  <hex_addr>: <hex_bytes>\t<mnemonic> <operands>"
ADDR_LINE_RE = re.compile(r"^\s*([0-9a-fA-F]+):\s*(.*)$")
INSN_LINE_RE = re.compile(r"^\s*[0-9a-fA-F]+:\s+(?:[0-9a-fA-F]{2,8}\s+)+\t?(.*)$")
SYM_LINE_RE = re.compile(r"^([0-9a-fA-F]+)\s+.*?\s(\S+)$")
SYM_HEADER_RE = re.compile(r"^[0-9a-fA-F]+\s+<([^>]+)>:")
# Exact audited Zone-3 assembly leaf shims permitted to save/restore user FPU/SIMD context on task switch
# (ONLY allowed in final linked .elf for the matching ISA, NEVER in Dew-compiled kernel_dew.o!).
ALLOWED_ELF_FPU_CTX_SYMS: dict[str, frozenset[str]] = {
    "x86_64": frozenset({"arch_x86_fpu_save", "arch_x86_fpu_restore"}),
    "riscv64": frozenset({"arch_rv64_fpu_save", "arch_rv64_fpu_restore"}),
    "aarch64": frozenset({"arch_arm64_fpu_save", "arch_arm64_fpu_restore"}),
}
# Strict mnemonic whitelist inside allow-listed Zone-3 FPU context leaf shims so arbitrary FP/SIMD
# arithmetic or calls can never hide under an exempt symbol name.
ALLOWED_FPU_CTX_MNEMONICS: dict[str, frozenset[str]] = {
    "x86_64": frozenset({
        "cmpb", "je", "jz", "movl", "xorl",
        "xsave64", "xrstor64", "fxsave64", "fxrstor64",
        "ret", "retq", "nop", "nopl", "nopw", "int3",
    }),
    "riscv64": frozenset({
        "csrr", "csrs", "csrw", "csrrs", "csrrw", "li", "addi", "lui",
        "fsd", "fld", "frcsr", "fscsr", "sw", "lw", "ret", "nop",
    }),
    "aarch64": frozenset({
        "stp", "ldp", "mrs", "msr", "str", "ldr", "ret", "nop",
    }),
}
RIP_REF_RE = re.compile(r"(-?(?:0x[0-9a-fA-F]+|\d+))\(%rip\)")
COMMENT_ADDR_RE = re.compile(r"#\s*0x([0-9a-fA-F]+)")
BRANCH_MNEM_RE = re.compile(r"^(?:j[a-z]+|callq?|loop[a-z]*)$", re.IGNORECASE)
HEX_TARGET_RE = re.compile(r"\b(?:0x)?([0-9a-fA-F]{2,16})\b")


def run(cmd: list[str]) -> str:
    return subprocess.check_output(cmd, text=True, stderr=subprocess.STDOUT)


def parse_insn_line(line: str) -> tuple[int | None, str | None]:
    """Return `(addr, insn_text)` from an llvm-objdump -d line, stripping comments & `<sym>`."""
    am = ADDR_LINE_RE.match(line)
    if not am:
        return None, None
    addr = int(am.group(1), 16)
    after_colon = am.group(2)
    if "\t" in after_colon:
        parts = after_colon.split("\t")
        idx = 0
        # Skip leading empty parts and at most ONE hex-byte column so hex-letter mnemonics like `fadd`/`add`/`adc` are never dropped
        while idx < len(parts) and not parts[idx].strip():
            idx += 1
        if idx < len(parts) and re.fullmatch(r"[0-9a-fA-F ]+", parts[idx].strip()):
            idx += 1
        while idx < len(parts) and not parts[idx].strip():
            idx += 1
        if idx >= len(parts):
            return addr, None
        insn = "\t".join(parts[idx:]).strip()
    else:
        m = INSN_LINE_RE.match(line)
        if not m:
            return addr, None
        insn = m.group(1).strip()
    insn = re.sub(r"\s*#.*$", "", insn)
    insn = re.sub(r"\s*<[^>]*>", "", insn)
    return addr, (insn.strip() or None)


def extract_insn_text(line: str) -> str | None:
    _, insn = parse_insn_line(line)
    return insn


def _check_x86_function_lines(
    func_entries: list[tuple[int, str, str]],
    label: str,
    check_redzone: bool,
) -> tuple[list[str], int, int]:
    """2-pass audit of a single x86_64 function's disassembled instructions.
    Only treats bytes after `ret`/`ud2`/`hlt` + `int3` as a Dewdrop inline literal pool when:
      1. The first non-`int3` address `pool_addr` is actually referenced by a `(%rip)` load in this function, AND
      2. No direct branch/jump target in this function targets any address `>= pool_addr`.
    This closes the `in_literal_pool` blind spot on reachable or unreferenced code after `int3`.
    """
    rip_targets: set[int] = set()
    branch_targets: set[int] = set()
    func_start = func_entries[0][0]
    func_end = func_entries[-1][0]

    for idx, (addr, insn, raw_line) in enumerate(func_entries):
        if "(%rip)" in insn:
            cm = COMMENT_ADDR_RE.search(raw_line)
            if cm:
                rip_targets.add(int(cm.group(1), 16))
            else:
                rm = RIP_REF_RE.search(insn)
                if rm and idx + 1 < len(func_entries):
                    disp = int(rm.group(1), 0)
                    next_addr = func_entries[idx + 1][0]
                    rip_targets.add(next_addr + disp)

        parts = insn.split(None, 1)
        mnem = parts[0].lower()
        if len(parts) == 2 and BRANCH_MNEM_RE.match(mnem):
            ops = parts[1].strip()
            if not ops.startswith("*"):
                tm = HEX_TARGET_RE.search(ops)
                if tm:
                    target = int(tm.group(1), 16)
                    if func_start <= target <= func_end:
                        branch_targets.add(target)

    errs: list[str] = []
    fp_hits = 0
    rz_hits = 0
    saw_ret = False
    saw_ret_int3 = False
    in_literal_pool = False

    for addr, insn, raw_line in func_entries:
        if insn.startswith(".") or insn.startswith("<unknown>"):
            continue

        if in_literal_pool:
            # If any branch target lands here or later, we are back in reachable code!
            if addr in branch_targets:
                in_literal_pool = False
            else:
                continue

        mnem = insn.split(None, 1)[0].lower()
        if mnem in ("ret", "retq", "ud2", "hlt"):
            saw_ret = True
            saw_ret_int3 = False
        elif mnem == "int3":
            if saw_ret:
                saw_ret_int3 = True
            continue
        else:
            if saw_ret_int3:
                # Only enter literal pool if `addr` is genuinely referenced by a (%rip) load
                # in this function AND no branch targets `>= addr`!
                if addr in rip_targets and not any(bt >= addr for bt in branch_targets):
                    in_literal_pool = True
                    continue
            saw_ret = False
            saw_ret_int3 = False

        if X86_FP_SIMD_RE.search(insn):
            fp_hits += 1
            if fp_hits <= 5:
                errs.append(f"FP/SIMD/Vector instruction/register in {label} (x86_64): {raw_line.strip()}")
        if check_redzone and REDZONE_RE.search(insn):
            rz_hits += 1
            if rz_hits <= 5:
                errs.append(f"x86_64 System V red-zone access below %rsp in {label}: {raw_line.strip()}")

    return errs, fp_hits, rz_hits


def check_disassembly(
    arch: str,
    label: str,
    dis: str,
    check_redzone: bool,
    allow_fpu_ctx_syms: bool = False,
) -> list[str]:
    errs: list[str] = []
    fp_hits = 0
    rz_hits = 0

    allowed_syms = ALLOWED_ELF_FPU_CTX_SYMS.get(arch, frozenset())
    allowed_mnems = ALLOWED_FPU_CTX_MNEMONICS.get(arch, frozenset())

    if arch == "x86_64":
        func_entries: list[tuple[int, str, str]] = []
        cur_sym = ""

        def flush() -> None:
            nonlocal fp_hits, rz_hits
            if not func_entries:
                return
            is_fpu_shim = allow_fpu_ctx_syms and (cur_sym in allowed_syms)
            if is_fpu_shim:
                for _addr, insn, raw_line in func_entries:
                    if insn.startswith(".") or insn.startswith("<unknown>"):
                        continue
                    mnem = insn.split(None, 1)[0].lower()
                    if mnem not in allowed_mnems:
                        fp_hits += 1
                        if fp_hits <= 5:
                            errs.append(
                                f"Disallowed instruction `{mnem}` inside FPU ctx shim `{cur_sym}` in {label} (x86_64): {raw_line.strip()}"
                            )
                    if check_redzone and REDZONE_RE.search(insn):
                        rz_hits += 1
                        if rz_hits <= 5:
                            errs.append(f"x86_64 System V red-zone access below %rsp in {label}: {raw_line.strip()}")
                func_entries.clear()
                return
            ferrs, fh, rh = _check_x86_function_lines(func_entries, label, check_redzone)
            for e in ferrs:
                if "FP/SIMD" in e and fp_hits < 5:
                    errs.append(e)
                elif "red-zone" in e and rz_hits < 5:
                    errs.append(e)
            fp_hits += fh
            rz_hits += rh
            func_entries.clear()

        for line in dis.splitlines():
            if line.startswith("Disassembly of section "):
                flush()
                cur_sym = ""
                continue
            sm = SYM_HEADER_RE.match(line.strip())
            if sm:
                flush()
                cur_sym = sm.group(1)
                continue
            addr, insn = parse_insn_line(line)
            if addr is not None and insn is not None:
                func_entries.append((addr, insn, line))
        flush()
    else:
        fp_re = RV64_FP_VEC_RE if arch == "riscv64" else ARM64_FP_NEON_RE
        cur_sym = ""
        for line in dis.splitlines():
            if line.startswith("Disassembly of section "):
                cur_sym = ""
                continue
            sm = SYM_HEADER_RE.match(line.strip())
            if sm:
                cur_sym = sm.group(1)
                continue
            insn = extract_insn_text(line)
            if not insn or insn.startswith(".") or insn.startswith("<unknown>"):
                continue
            if allow_fpu_ctx_syms and cur_sym in allowed_syms:
                mnem = insn.split(None, 1)[0].lower()
                if mnem not in allowed_mnems:
                    fp_hits += 1
                    if fp_hits <= 5:
                        errs.append(
                            f"Disallowed instruction `{mnem}` inside FPU ctx shim `{cur_sym}` in {label} ({arch}): {line.strip()}"
                        )
                continue
            if fp_re.search(insn):
                fp_hits += 1
                if fp_hits <= 5:
                    errs.append(f"FP/SIMD/Vector instruction/register in {label} ({arch}): {line.strip()}")

    if fp_hits > 5:
        errs.append(f"... plus {fp_hits - 5} more FP/SIMD/Vector hits in {label}")
    if rz_hits > 5:
        errs.append(f"... plus {rz_hits - 5} more red-zone hits in {label}")
    return errs


def check_phdrs_wx(elf: str) -> list[str]:
    errs: list[str] = []
    out = run(["llvm-readelf", "-l", elf])
    load_count = 0
    for line in out.splitlines():
        s = line.strip()
        if not s.startswith("LOAD"):
            continue
        load_count += 1
        m = re.search(r"\s([R ][W ][E ])\s+0x[0-9a-fA-F]+\s*$", line)
        if not m:
            parts = s.split()
            flags = parts[-2] if len(parts) >= 2 else ""
        else:
            flags = m.group(1)
        if "W" in flags and "E" in flags:
            errs.append(f"W^X violation: RWE PT_LOAD segment in {elf}: {s}")
    if load_count == 0:
        errs.append(f"no PT_LOAD program headers found in {elf}")
    return errs


def check_rv64_stack(symbols: str) -> list[str]:
    # dewlink places a downward-growing stack immediately after .bss.
    # Sv39 maps the kernel at 0x80200000 and user space at 0x80400000.
    for line in symbols.splitlines():
        match = SYM_LINE_RE.match(line.strip())
        if match and match[2] == "__stack_top":
            top = int(match[1], 16)
            if 0x80200000 < top <= 0x80400000:
                return []
            return [f"RV64 __stack_top {top:#x} outside kernel window (0x80200000, 0x80400000]"]
    return ["missing RV64 __stack_top symbol"]


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--arch", required=True, choices=["x86_64", "riscv64", "aarch64"])
    ap.add_argument("--obj", required=True)
    ap.add_argument("--elf", required=True)
    args = ap.parse_args()

    errors: list[str] = []

    # 1. Zero undefined dd_* or libc symbols in final linked ELF + verify .dew_extable non-empty
    syms = run(["llvm-objdump", "-t", args.elf])
    if args.arch == "riscv64":
        errors.extend(check_rv64_stack(syms))
    extable_start: int | None = None
    extable_stop: int | None = None
    for line in syms.splitlines():
        if "*UND*" in line:
            errors.append(f"undefined symbol in final ELF: {line.strip()}")
        if re.search(r"\bdd_[a-z0-9_]+\b", line):
            errors.append(f"checked-runtime dd_* symbol leaked into kernel ELF: {line.strip()}")
        m = SYM_LINE_RE.match(line.strip())
        if m:
            addr_hex, sym_name = m.group(1), m.group(2)
            if sym_name == "__start_dew_extable":
                extable_start = int(addr_hex, 16)
            elif sym_name == "__stop_dew_extable":
                extable_stop = int(addr_hex, 16)

    if extable_start is None or extable_stop is None:
        errors.append(
            f"missing .dew_extable boundary symbols in {args.elf} "
            f"(start={extable_start}, stop={extable_stop})"
        )
    elif not (extable_start < extable_stop):
        errors.append(
            f"empty or inverted .dew_extable in {args.elf}: "
            f"__start_dew_extable (0x{extable_start:x}) >= __stop_dew_extable (0x{extable_stop:x})"
        )

    # 2. Relocation audit on Dew kernel object
    relocs = run(["llvm-objdump", "-r", args.obj])
    if args.arch == "x86_64":
        for line in relocs.splitlines():
            if re.search(r"\bR_X86_64_32\b", line):
                errors.append(
                    f"unsafe unsigned R_X86_64_32 relocation in higher-half x86_64 obj: {line.strip()}"
                )

    # 3. Disassembly audit on BOTH Dew kernel object AND final linked ELF across ALL 3 ISAs
    dis_obj = run(["llvm-objdump", "-d", args.obj])
    errors.extend(check_disassembly(args.arch, args.obj, dis_obj, check_redzone=True, allow_fpu_ctx_syms=False))

    dis_elf = run(["llvm-objdump", "-d", args.elf])
    errors.extend(check_disassembly(args.arch, args.elf, dis_elf, check_redzone=True, allow_fpu_ctx_syms=True))

    # 4. Verify ELF64 headers & W^X PT_LOAD program headers
    hdr = run(["llvm-objdump", "-f", args.elf])
    if "file format elf64" not in hdr.lower():
        errors.append(f"unexpected ELF format: {hdr.strip()}")
    errors.extend(check_phdrs_wx(args.elf))

    if errors:
        print(f"check_elf_kernel ({args.arch}): FAILED ({len(errors)} issue(s)):", file=sys.stderr)
        for e in errors:
            print(f"  - {e}", file=sys.stderr)
        return 1

    extable_bytes = (extable_stop - extable_start) if (extable_start is not None and extable_stop is not None) else 0
    print(
        f"check_elf_kernel ({args.arch}): OK "
        f"(zero dd_*, zero undef, zero FP/SIMD/vec in obj+elf, zero red-zone, "
        f"zero RWE PT_LOAD, .dew_extable={extable_bytes}B, valid ELF64)"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
