#!/usr/bin/env python3
"""Negative & positive regression tests for ALL 5 DewOS audit scripts:
- tools/audit_proof_hardness.py
- tools/audit_unsafe.py
- tools/check_layers.py
- tools/audit_lock_order.py
- tools/check_elf_kernel.py
"""

from __future__ import annotations

import importlib.util
import pathlib
import subprocess
import sys
import tempfile

ROOT = pathlib.Path(__file__).resolve().parent.parent.parent
TOOLS = ROOT / "tools"


def run_tool(script: str, target_dir: pathlib.Path) -> tuple[int, str]:
    r = subprocess.run(
        [sys.executable, str(TOOLS / script), str(target_dir)],
        capture_output=True,
        text=True,
    )
    return r.returncode, (r.stdout + "\n" + r.stderr).strip()


def make_tree(base: pathlib.Path, files: dict[str, str]) -> pathlib.Path:
    kdir = base / "kernel"
    for rel, content in files.items():
        p = kdir / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content, encoding="utf-8")
    return kdir


def load_check_elf_module():
    spec = importlib.util.spec_from_file_location("check_elf_kernel", TOOLS / "check_elf_kernel.py")
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_audit_proof_hardness() -> None:
    # 1. Reject vacuous proofs, `assume`, vacuous `returns(...)`, `invariant true`,
    #    constant-literal tautologies in 05_core_math/, and core-math pub fn missing `returns(...)`
    with tempfile.TemporaryDirectory() as td:
        kdir = make_tree(
            pathlib.Path(td),
            {
                "20_mm/bad.dew": (
                    "pub fn bad1(x: U64) -> U64 {\n"
                    "    prove x <= U64_MAX_VAL;\n"
                    "    x\n"
                    "}\n"
                    "pub fn bad2(x: U32) -> U32 {\n"
                    "    prove x == x;\n"
                    "    x\n"
                    "}\n"
                    "pub fn bad3(x: U32) -> U32 {\n"
                    "    assume x > 0u32;\n"
                    "    x\n"
                    "}\n"
                    "pub unsafe recursive fn bad_rec_no_proof(x: U32) -> U32 {\n"
                    "    x\n"
                    "}\n"
                    "pub fn bad_inv_true(n: U32) -> U32 {\n"
                    "    returns(r => r <= n)\n"
                    "    var i = 0u32;\n"
                    "    while i < n {\n"
                    "        invariant true\n"
                    "        decreases n - i\n"
                    "        i = i + 1u32;\n"
                    "    }\n"
                    "    i\n"
                    "}\n"
                ),
                "05_core_math/bad_math.dew": (
                    "pub fn vac_ret_self(x: U32) -> U32 {\n"
                    "    returns(r => r == r)\n"
                    "    x\n"
                    "}\n"
                    "pub fn vac_ret_u16(x: U32) -> U16 {\n"
                    "    returns(c => u32_from_u16(c) <= 0xFFFFu32)\n"
                    "    u16_from_u32_trunc(x)\n"
                    "}\n"
                    "pub fn vac_ret_disj(p: U64) -> Bool {\n"
                    "    returns(ok => !ok || p <= 1u64 || p >= 2u64)\n"
                    "    true\n"
                    "}\n"
                    "pub fn missing_ret(x: U32) -> U32 {\n"
                    "    prove CONST_LIMIT == 42u32;\n"
                    "    x\n"
                    "}\n"
                ),
            },
        )
        rc, out = run_tool("audit_proof_hardness.py", kdir)
        assert rc != 0, f"expected failure on vacuous/assume proofs, got rc=0: {out}"
        assert "vacuous unsigned type-bound" in out, out
        assert "vacuous self-equality" in out, out
        assert "forbidden `assume`" in out, out
        assert "bad_rec_no_proof" in out, out
        assert "vacuous loop invariant" in out, out
        assert "self-equality `r == r`" in out, out
        assert "vacuous U16 <= 0xFFFF bound" in out, out
        assert "disjunctive tautology" in out, out
        assert "vacuous constant-literal equality proof" in out, out
        assert "missing mandatory P2 `returns(...)` contract" in out, out

    # 2. Reject outer nested loop without top-level inv/dec, mid-line loop, and inline `if false { invariant ... }` bypass
    with tempfile.TemporaryDirectory() as td:
        kdir = make_tree(
            pathlib.Path(td),
            {
                "50_fs/nested.dew": (
                    "pub fn nested_loops(n: U32) -> U32 {\n"
                    "    returns(r => r <= n)\n"
                    "    var i = 0u32;\n"
                    "    while i < n {\n"
                    "        var j = 0u32;\n"
                    "        while j < n {\n"
                    "            invariant j <= n\n"
                    "            decreases n - j\n"
                    "            j = j + 1u32;\n"
                    "        }\n"
                    "        i = i + 1u32;\n"
                    "    }\n"
                    "    i\n"
                    "}\n"
                    "pub fn inline_bypass(n: U32) -> U32 {\n"
                    "    returns(r => r <= n)\n"
                    "    var i = 0u32; while i < n {\n"
                    "        if false { invariant i <= n; decreases n - i; }\n"
                    "        i = i + 1u32;\n"
                    "    }\n"
                    "    i\n"
                    "}\n"
                )
            },
        )
        rc, out = run_tool("audit_proof_hardness.py", kdir)
        assert rc != 0, f"expected loop bypass failures, got rc=0: {out}"
        assert "loop in `nested_loops` missing top-level `invariant` and `decreases`" in out, out
        assert "loop in `inline_bypass` missing top-level `invariant` and `decreases`" in out, out

    # 3. Handle "}" inside string literal without breaking brace parsing
    with tempfile.TemporaryDirectory() as td:
        kdir = make_tree(
            pathlib.Path(td),
            {
                "20_mm/str_brace.dew": (
                    "pub fn ok_str(n: U32) -> U32 {\n"
                    "    returns(r => r <= n)\n"
                    '    let s = "}}} while true { assume false; }";\n'
                    "    var i = 0u32;\n"
                    "    while i < n {\n"
                    "        invariant i <= n\n"
                    "        decreases n - i\n"
                    "        i = i + 1u32;\n"
                    "    }\n"
                    "    i\n"
                    "}\n"
                )
            },
        )
        rc, out = run_tool("audit_proof_hardness.py", kdir)
        assert rc == 0, f"expected pass with brace/keywords in string, got rc={rc}: {out}"


def test_audit_unsafe() -> None:
    # 1. Catch `unsafe /* comment */ {`, multi-line `unsafe\n{` in Zone-1, AND `pub unsafe recursive fn`
    with tempfile.TemporaryDirectory() as td:
        kdir = make_tree(
            pathlib.Path(td),
            {
                "05_core_math/sneaky.dew": (
                    "pub fn sneaky() -> U32 {\n"
                    "    unsafe /* hide */\n"
                    "    {\n"
                    "        0u32\n"
                    "    }\n"
                    "}\n"
                ),
                "20_mm/rec_unsafe.dew": (
                    "pub unsafe recursive fn rec_bad(x: U32) -> U32 {\n"
                    "    x\n"
                    "}\n"
                ),
            },
        )
        rc, out = run_tool("audit_unsafe.py", kdir)
        assert rc != 0 and "Zone-1" in out and "rec_unsafe.dew:1" in out, out

    # 2. Catch SAFETY comment reuse across two unsafe blocks & empty/placeholder fields
    with tempfile.TemporaryDirectory() as td:
        kdir = make_tree(
            pathlib.Path(td),
            {
                "20_mm/reuse.dew": (
                    "pub fn two_unsafe(a: USize, b: USize) -> U64 {\n"
                    "    // SAFETY:\n"
                    "    // Validity/Bounds: valid slot a\n"
                    "    // Alignment: 8-byte aligned\n"
                    "    // Aliasing: exclusive lock\n"
                    "    // Context: thread context\n"
                    "    // Proof: bounds checked\n"
                    "    let x = unsafe { raw_read::<U64>(a) };\n"
                    "    let y = unsafe { raw_read::<U64>(b) };\n"
                    "    x + y\n"
                    "}\n"
                ),
                "20_mm/placeholder.dew": (
                    "pub fn bad_fields(a: USize) -> U64 {\n"
                    "    // SAFETY:\n"
                    "    // Validity/Bounds: valid\n"
                    "    // Alignment: TODO\n"
                    "    // Aliasing: N/A\n"
                    "    // Context: \n"
                    "    // Proof: none\n"
                    "    unsafe { raw_read::<U64>(a) }\n"
                    "}\n"
                ),
            },
        )
        rc, out = run_tool("audit_unsafe.py", kdir)
        assert rc != 0, f"expected reuse & placeholder failures, got rc=0: {out}"
        assert "reuse.dew:9" in out, out
        assert "placeholder.dew:8" in out and "Alignment" in out and "Context" in out, out

    # 3. Exercise audit_zone3_asm on temp directories: reject riscv64 > 450 LOC, accept x86_64 == 500 LOC
    with tempfile.TemporaryDirectory() as td:
        kdir = make_tree(
            pathlib.Path(td),
            {
                "10_arch/riscv64/big.S": "nop\n" * 451,
                "10_arch/x86_64/ok.S": "nop\n" * 500,
            },
        )
        rc, out = run_tool("audit_unsafe.py", kdir)
        assert rc != 0 and "riscv64/*.S" in out and "450 LOC ceiling" in out, out
        assert "x86_64/*.S" not in out, out

    # 4. Clean compliant unsafe passes
    with tempfile.TemporaryDirectory() as td:
        kdir = make_tree(
            pathlib.Path(td),
            {
                "20_mm/good.dew": (
                    "pub fn good(a: USize) -> U64 {\n"
                    "    // SAFETY:\n"
                    "    // 1. Validity/Bounds: a points to mapped static U64.\n"
                    "    // 2. Alignment: 8-byte aligned U64.\n"
                    "    // 3. Aliasing: exclusive spinlock held.\n"
                    "    // 4. Context: IRQ-off critical section.\n"
                    "    // 5. Proof: cm_is_aligned_u64.\n"
                    "    unsafe { raw_read::<U64>(a) }\n"
                    "}\n"
                )
            },
        )
        rc, out = run_tool("audit_unsafe.py", kdir)
        assert rc == 0, f"expected clean unsafe pass, got rc={rc}: {out}"


def test_check_layers() -> None:
    # 1. Catch single-arch leak into layer 20, including #attr + repeatable modifiers + .S .global leak + extern "C" inversion
    with tempfile.TemporaryDirectory() as td:
        kdir = make_tree(
            pathlib.Path(td),
            {
                "10_arch/x86_64/cpu.dew": (
                    "#inline pub unsafe recursive fn arch_x86_only() -> U32 { 1u32 }\n"
                ),
                "10_arch/x86_64/boot.S": (
                    ".global arch_x86_asm_only\n"
                    "arch_x86_asm_only:\n"
                    "  ret\n"
                ),
                "20_mm/leak.dew": (
                    'extern "C" fn high_layer_fn() -> U32;\n'
                    "pub fn mm_bad() -> U32 { arch_x86_only() + arch_x86_asm_only() }\n"
                ),
                "50_fs/high.dew": (
                    "export fn high_layer_fn() -> U32 { 7u32 }\n"
                ),
            },
        )
        rc, out = run_tool("check_layers.py", kdir)
        assert rc != 0, f"expected check_layers failure, got rc=0: {out}"
        assert "arch_x86_only" in out, out
        assert "arch_x86_asm_only" in out, out
        assert "`extern` layer inversion importing `high_layer_fn`" in out, out

    # 2. Allow symbol defined across ALL THREE architectures (including tri-arch .S globals)
    with tempfile.TemporaryDirectory() as td:
        kdir = make_tree(
            pathlib.Path(td),
            {
                "10_arch/x86_64/cpu.dew": "pub fn arch_common_op() -> U32 { 1u32 }\n",
                "10_arch/riscv64/cpu.dew": "pub fn arch_common_op() -> U32 { 2u32 }\n",
                "10_arch/aarch64/cpu.dew": "pub fn arch_common_op() -> U32 { 3u32 }\n",
                "10_arch/x86_64/uaccess.S": ".global __tri_copy\n",
                "10_arch/riscv64/uaccess.S": ".globl __tri_copy\n",
                "10_arch/aarch64/uaccess.S": ".global __tri_copy\n",
                "20_mm/ok.dew": (
                    'extern "C" fn __tri_copy() -> U32;\n'
                    "pub fn mm_ok() -> U32 { arch_common_op() + __tri_copy() }\n"
                ),
            },
        )
        rc, out = run_tool("check_layers.py", kdir)
        assert rc == 0, f"expected tri-arch symbol pass, got rc={rc}: {out}"


def test_audit_lock_order() -> None:
    # 1. Catch undeclared LOCK_RANK_*, multi-line lock inversion, early-return unlock bypass,
    #    nested arch_irq_save depth > 0 sleepable lock, and constant sync_lock_order_ok(HI, LO) inversion
    with tempfile.TemporaryDirectory() as td:
        kdir = make_tree(
            pathlib.Path(td),
            {
                "15_sync/lock_ranks.dew": (
                    "pub const LOCK_RANK_MM_LOCK: U32 = 20u32\n"
                    "pub const LOCK_RANK_SLAB: U32 = 90u32\n"
                    "pub const LOCK_RANK_PMM: U32 = 92u32\n"
                ),
                "20_mm/bad_locks.dew": (
                    "pub fn inv_multiline() -> Unit {\n"
                    "    sync_spin_lock(\n"
                    "        LOCK_RANK_PMM\n"
                    "    );\n"
                    "    sync_spin_lock(\n"
                    "        LOCK_RANK_SLAB\n"
                    "    );\n"
                    "    sync_spin_unlock(LOCK_RANK_SLAB);\n"
                    "    sync_spin_unlock(LOCK_RANK_PMM);\n"
                    "}\n"
                    "pub fn inv_early_ret(err: Bool) -> Unit {\n"
                    "    sync_spin_lock(LOCK_RANK_PMM);\n"
                    "    if err {\n"
                    "        sync_spin_unlock(LOCK_RANK_PMM);\n"
                    "        return;\n"
                    "    }\n"
                    "    sync_spin_lock(LOCK_RANK_SLAB);\n"
                    "    sync_spin_unlock(LOCK_RANK_SLAB);\n"
                    "    sync_spin_unlock(LOCK_RANK_PMM);\n"
                    "}\n"
                    "pub fn nested_irq_sleep() -> Unit {\n"
                    "    let f1 = arch_irq_save();\n"
                    "    let f2 = arch_irq_save();\n"
                    "    arch_irq_restore(f2);\n"
                    "    sync_mutex_lock(LOCK_RANK_MM_LOCK);\n"
                    "    sync_mutex_unlock(LOCK_RANK_MM_LOCK);\n"
                    "    arch_irq_restore(f1);\n"
                    "}\n"
                    "pub fn bad_const_order() -> Bool {\n"
                    "    sync_lock_order_ok(LOCK_RANK_PMM, LOCK_RANK_SLAB)\n"
                    "}\n"
                    "// LOCK_RANK_BOGUS\n"
                ),
            },
        )
        rc, out = run_tool("audit_lock_order.py", kdir)
        assert rc != 0, f"expected lock order failure, got rc=0: {out}"
        assert "inv_multiline" in out, out
        assert "inv_early_ret" in out, out
        assert "nested_irq_sleep" in out and "depth=1" in out, out
        assert "static lock-rank inversion in `bad_const_order`" in out, out
        assert "undeclared lock rank `LOCK_RANK_BOGUS`" in out, out

    # 2. Ignore commented-out duplicate rank declarations and accept ascending order
    with tempfile.TemporaryDirectory() as td:
        kdir = make_tree(
            pathlib.Path(td),
            {
                "15_sync/lock_ranks.dew": (
                    "pub const LOCK_RANK_SLAB: U32 = 90u32\n"
                    "pub const LOCK_RANK_PMM: U32 = 92u32\n"
                    "/* pub const LOCK_RANK_SLAB: U32 = 90u32 */\n"
                ),
                "20_mm/good_locks.dew": (
                    "pub fn ok(err: Bool) -> Bool {\n"
                    "    let f1 = arch_irq_save();\n"
                    "    sync_spin_lock(LOCK_RANK_SLAB);\n"
                    "    if err {\n"
                    "        sync_spin_unlock(LOCK_RANK_SLAB);\n"
                    "        arch_irq_restore(f1);\n"
                    "        return false;\n"
                    "    }\n"
                    "    sync_spin_lock(LOCK_RANK_PMM);\n"
                    "    sync_spin_unlock(LOCK_RANK_PMM);\n"
                    "    sync_spin_unlock(LOCK_RANK_SLAB);\n"
                    "    arch_irq_restore(f1);\n"
                    "    sync_lock_order_ok(LOCK_RANK_SLAB, LOCK_RANK_PMM)\n"
                    "}\n"
                ),
            },
        )
        rc, out = run_tool("audit_lock_order.py", kdir)
        assert rc == 0, f"expected clean lock order pass, got rc={rc}: {out}"


def test_check_elf_kernel() -> None:
    mod = load_check_elf_module()

    # The top is exclusive. A larger initramfs once moved the RV64 stack
    # into the first user page and boot stopped before the selftest marker.
    stack = "00000000{:08x} g       *ABS*\t0000000000000000 __stack_top\n"
    assert not mod.check_rv64_stack(stack.format(0x80400000))
    assert mod.check_rv64_stack(stack.format(0x80400010))
    assert mod.check_rv64_stack(stack.format(0x804006C0))
    assert mod.check_rv64_stack("")

    # 1. Catch unreferenced SIMD after `retq; int3; int3;` (closes `in_literal_pool` blind spot!)
    dis_unref = (
        "0000000000000100 <sneaky_simd>:\n"
        "     100: c3                           \tretq\n"
        "     101: cc                           \tint3\n"
        "     102: cc                           \tint3\n"
        "     103: 0f 29 04 24                  \tmovaps\t%xmm0, (%rsp)\n"
    )
    errs = mod.check_disassembly("x86_64", "test.o", dis_unref, check_redzone=True)
    assert errs and "FP/SIMD" in errs[0], f"expected unreferenced post-int3 SIMD caught: {errs}"

    # 2. Catch reachable SIMD after `retq; int3; int3;` jumped to by a branch!
    dis_branch = (
        "0000000000000200 <branched_simd>:\n"
        "     200: 75 03                        \tjne\t0x205 <branched_simd+0x5>\n"
        "     202: c3                           \tretq\n"
        "     203: cc                           \tint3\n"
        "     204: cc                           \tint3\n"
        "     205: c5 f8 77                     \tvzeroupper\n"
    )
    errs = mod.check_disassembly("x86_64", "test.o", dis_branch, check_redzone=True)
    assert errs and "vzeroupper" in errs[0], f"expected branched vzeroupper caught: {errs}"

    # 3. Legitimate Dewdrop RIP-referenced literal pool after `retq; int3; int3;` passes cleanly
    dis_pool = (
        "0000000000000868 <cm_x86_pte_make>:\n"
        "     87b: 48 23 05 06 00 00 00         \tandq\t0x6(%rip), %rax         # 0x888 <cm_x86_pte_make+0x20>\n"
        "     882: 49 0b c2                     \torq\t%r10, %rax\n"
        "     885: c3                           \tretq\n"
        "     886: cc                           \tint3\n"
        "     887: cc                           \tint3\n"
        "     888: c5 f8 77                     \tvzeroupper\n"
    )
    errs = mod.check_disassembly("x86_64", "test.o", dis_pool, check_redzone=True)
    assert not errs, f"expected legitimate RIP-referenced pool to pass, got: {errs}"

    # 4. Catch indexed `%rsp` red-zone, `fninit`, `ldmxcsr`, `emms`, `%k1`, `fildl`, `fistpl`, `wait` on x86_64
    for bad_insn in (
        "     300: 48 89 44 cc f0               \tmovq\t%rax, -0x10(%rsp, %rcx, 8)\n",
        "     304: db e3                        \tfninit\n",
        "     306: 0f ae 14 24                  \tldmxcsr\t(%rsp)\n",
        "     30a: 0f 77                        \temms\n",
        "     30c: c5 f8 92 c8                  \tkmovw\t%eax, %k1\n",
        "     310: db 04 24                     \tfildl\t(%rsp)\n",
        "     313: db 1c 24                     \tfistpl\t(%rsp)\n",
        "     316: 9b                           \twait\n",
    ):
        dis = "0000000000000300 <f>:\n" + bad_insn
        errs = mod.check_disassembly("x86_64", "test.o", dis, check_redzone=True)
        assert errs, f"expected x86_64 violation caught for: {bad_insn.strip()}"

    # 5. Catch RV64 FP CSR pseudoinstructions (`frcsr`, `fsflagsi`, `frrm`, `fscsr`) + `vsetivli` and ARM64 `fpcr`/`fpsr`
    for bad_rv in (
        "     400: 003022f3 \tcsrr\tt0, fcsr\n",
        "     404: 003022f3 \tfrcsr\tt0\n",
        "     408: 00105073 \tfsflagsi\t0x0\n",
        "     40c: 002022f3 \tfrrm\tt0\n",
        "     410: 00329073 \tfscsr\tt0\n",
        "     414: c0007057 \tvsetivli\tzero, 0, e8, m1, ta, ma\n",
    ):
        errs = mod.check_disassembly("riscv64", "test.o", bad_rv, check_redzone=False)
        assert errs, f"expected riscv64 FP/vec CSR caught: {bad_rv.strip()}"

    for bad_arm in (
        "     500: d53b4400 \tmrs\tx0, fpcr\n",
        "     504: d53b4420 \tmrs\tx0, fpsr\n",
    ):
        errs = mod.check_disassembly("aarch64", "test.o", bad_arm, check_redzone=False)
        assert errs, f"expected aarch64 FP CSR caught: {bad_arm.strip()}"

    # 5b. FPU ctx shim allow-list: allowed ONLY for matching arch in .elf, NEVER in .o, NEVER cross-arch, NEVER arbitrary FP ops, resets on section boundary
    x86_fpu_ok = (
        "0000000000000100 <arch_x86_fpu_save>:\n"
        "     100: 80 3d 00 00 00 00 00 \tcmpb\t$0x0, (%rip)\n"
        "     107: 74 0a                \tje\t0x113\n"
        "     109: b8 07 00 00 00       \tmovl\t$0x7, %eax\n"
        "     10e: 31 d2                \txorl\t%edx, %edx\n"
        "     110: 48 0f ae 27          \txsave64\t(%rdi)\n"
        "     114: c3                   \tretq\n"
        "     115: 48 0f ae 07          \tfxsave64\t(%rdi)\n"
        "     119: c3                   \tretq\n"
    )
    assert not mod.check_disassembly("x86_64", "kernel.elf", x86_fpu_ok, check_redzone=True, allow_fpu_ctx_syms=True)
    assert mod.check_disassembly("x86_64", "kernel_dew.o", x86_fpu_ok, check_redzone=True, allow_fpu_ctx_syms=False)
    # Disallowed FP arithmetic inside FPU ctx shim must be caught
    x86_fpu_rogue = (
        "0000000000000100 <arch_x86_fpu_save>:\n"
        "     100: 0f 58 c1             \taddps\t%xmm1, %xmm0\n"
        "     103: c3                   \tretq\n"
    )
    assert mod.check_disassembly("x86_64", "kernel.elf", x86_fpu_rogue, check_redzone=True, allow_fpu_ctx_syms=True)
    # Cross-arch shim name must NOT bypass check on another arch
    arm_cross_arch = (
        "0000000000000100 <arch_x86_fpu_save>:\n"
        "     100: ad000400 \tstp\tq0, q1, [x0]\n"
        "     104: d65f03c0 \tret\n"
    )
    assert mod.check_disassembly("aarch64", "kernel.elf", arm_cross_arch, check_redzone=False, allow_fpu_ctx_syms=True)
    # New section boundary resets cur_sym so trailing FP insns in next section are caught
    rv_section_reset = (
        "0000000000000100 <arch_rv64_fpu_save>:\n"
        "     100: 00053027 \tfsd\tf0, 0(a0)\n"
        "     104: 00008067 \tret\n"
        "Disassembly of section .text.other:\n"
        "     200: 00053027 \tfsd\tf0, 0(a0)\n"
    )
    assert mod.check_disassembly("riscv64", "kernel.elf", rv_section_reset, check_redzone=False, allow_fpu_ctx_syms=True)

    # 6. Round-3 audit-script regression checks: /* */ separator, `extern` in fn name, #attr fn, if/else lock leak, vacuous returns, multi-.global
    with tempfile.TemporaryDirectory() as td:
        root = pathlib.Path(td)
        k = root / "kernel"
        (k / "05_core_math").mkdir(parents=True)
        (k / "10_arch" / "x86_64").mkdir(parents=True)
        (k / "10_arch" / "riscv64").mkdir(parents=True)
        (k / "10_arch" / "aarch64").mkdir(parents=True)
        (k / "15_sync").mkdir(parents=True)
        (k / "15_sync" / "lock_ranks.dew").write_text(
            "pub const LOCK_RANK_MM: U32 = 20u32\n"
            "pub const LOCK_RANK_A: U32 = 60u32\n"
            "pub const LOCK_RANK_B: U32 = 70u32\n",
            encoding="utf-8",
        )
        # /* */ token separation + extern-in-name + #inline + vacuous returns
        (k / "05_core_math" / "bad_r3.dew").write_text(
            "pub/* */fn parse_external_extent(n: U32) -> U32 {\n"
            "    returns(r => 1u32 == 1u32)\n"
            "    var i = 0u32;\n"
            "    while/* */i < n { i = i + 1u32; }\n"
            "    assume/* */n > 0u32;\n"
            "    i\n"
            "}\n"
            "#inline pub fn v_ret(ok: Bool) -> Bool {\n"
            "    returns(r => !r || true)\n"
            "    ok\n"
            "}\n"
            "#inline pub fn cm_attr_no_returns(x: U32) -> U32 {\n"
            "    prove x <= 100u32;\n"
            "    x\n"
            "}\n",
            encoding="utf-8",
        )
        rc_ph, out_ph = run_tool("audit_proof_hardness.py", k)
        assert rc_ph != 0, f"expected audit_proof_hardness failure, got: {out_ph}"
        assert "invariant" in out_ph, out_ph
        assert "assume" in out_ph, out_ph
        assert "1u32 == 1u32" in out_ph, out_ph
        assert "disjunctive tautology" in out_ph, out_ph
        assert "cm_attr_no_returns" in out_ph and "missing mandatory P2" in out_ph, out_ph

        # Non-returning if { unlock; irq_restore } else { inversion + sleep lock } + extern-in-name
        (k / "15_sync" / "bad_else.dew").write_text(
            "pub fn parse_external_lock(c: Bool) -> Unit {\n"
            "    let f = arch_irq_save();\n"
            "    sync_spin_lock(LOCK_RANK_B);\n"
            "    if c {\n"
            "        sync_spin_unlock(LOCK_RANK_B);\n"
            "        arch_irq_restore(f);\n"
            "    } else {\n"
            "        sync_mutex_lock(LOCK_RANK_MM);\n"
            "        sync_spin_lock(LOCK_RANK_A);\n"
            "    }\n"
            "}\n",
            encoding="utf-8",
        )
        rc_lo, out_lo = run_tool("audit_lock_order.py", k)
        assert rc_lo != 0, f"expected audit_lock_order failure, got: {out_lo}"
        assert "IRQs disabled" in out_lo, out_lo
        assert "inversion" in out_lo, out_lo

        # Multi-symbol `.global a, b` in x86_64 only called from layer 15
        (k / "10_arch" / "x86_64" / "boot.S").write_text(".global arch_only_a, arch_only_b\n", encoding="utf-8")
        (k / "15_sync" / "bad_asm_call.dew").write_text(
            'extern "C" fn arch_only_b() -> Unit;\n'
            "pub/* */fn call_b() -> Unit { arch_only_b(); }\n",
            encoding="utf-8",
        )
        rc_ly, out_ly = run_tool("check_layers.py", k)
        assert rc_ly != 0, f"expected check_layers failure, got: {out_ly}"
        assert "arch_only_b" in out_ly, out_ly


def main() -> int:
    test_audit_proof_hardness()
    test_audit_unsafe()
    test_check_layers()
    test_audit_lock_order()
    test_check_elf_kernel()
    print("test_audit_scripts: OK (all 5 audit-script negative & positive regression suites passed)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
