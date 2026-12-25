# DewOS — Agent Operating Manual (`GEMINI.md`)

**DewOS** is a formally verified (`--prove-strict`, **0 `assume`**), Linux-UABI-compatible operating system kernel written in the **Dew** programming language ([dewdrop.sh](https://dewdrop.sh) / `dewdrop-org/dewdrop`), compiled with `--os=none --profile=kernel` (zero libc, zero garbage collector, zero hidden runtime allocations, zero SIMD/FP kernel pollution).

Every Gemini agent (and human contributor) working in this repository MUST read and follow this document before editing any code.

---

## 1. Philosophy of the Dewdrop Compiler & DewOS

Understanding **why** Dewdrop and DewOS are built the way they are is the single most important thing for making good engineering decisions here. See [`docs/PHILOSOPHY.md`](docs/PHILOSOPHY.md) for the full essay.

### Core Tenets of Dewdrop (`dew` / `dewdrop` / `dewlink`)
1. **Self-Hosted, Zero-Dependency Simplicity:** Dewdrop is a self-hosted native compiler (bootstrapped to a 3-stage byte-identical fixed point) targeting `x86_64`, `riscv64`, and `aarch64` directly — no LLVM dependency, no C runtime required in freestanding mode, and a tiny, auditable Trusted Computing Base (TCB).
2. **Proofs Are Optimizations (Not Paperwork):** Dewdrop's verifier is built directly into the compiler IR pipeline:
   - **`K_CORE`** is the small, kernel-checked linear/interval/relational proof kernel (including 64-bit `U64`/`I64`/`USize`/`ISize` intervals). Facts certified in `K_CORE` flow across function boundaries via `PF_IMPORT_CALL_FACT` and feed **Pass D guard elision** (removing proven-redundant bounds checks, division-by-zero `OP_GUARD_ZERO` traps, and unreachable branches).
   - **`K_EXT`** (`by bitvec`, `by ring`, symbolic equalities) discharges deep bitwise and algebraic invariants (PTE round-trips, buddy XOR involution, RFC 1071 checksum folding, signal unmaskability).
   - **Stronger proofs produce faster, smaller, safer machine code.** Weak "shadow" contracts (`returns(r => r <= MAX)`) force callers to emit defensive re-checks and masks; tight `K_CORE` contracts let both the compiler and audited callers drop dead runtime branches safely.
3. **Explicit Over Magic:** No implicit integer promotions, no hidden heap allocations, no silent runtime traps in `--profile=kernel`, no implicit `import` graph. Every integer width, cast, section placement (`#section`), alignment (`#align`), and `unsafe` operation is explicit in source.
4. **Freestanding Kernel First:** `--os=none --profile=kernel` implies `freestanding;` and `--no-simd` (zero FPU/XMM/YMM/NEON register usage, zero `dd_*` runtime calls, zero libc, zero x86-64 red-zone usage, zero unsigned `R_X86_64_32` relocations for higher-half linking at `0xFFFFFFFF80000000`).
5. **Safety & Security Are Paramount:** NEVER remove a runtime check guarding untrusted userspace, hardware/MMIO/DTB/ELF/disk/network inputs, or `static mut` state against corruption. ONLY remove a runtime guard when `--prove-strict` (`0 assume`) mathematically proves it redundant, and ALWAYS keep an explicit `prove <bounds>;` immediately before every `unsafe` memory dereference.

---

## 2. Top-Level DewOS Architecture

1. **Linux UABI Contract:** DewOS implements the stable Linux userspace ABI (`include/uapi/linux/*`) across `x86_64` (primary, higher-half `0xFFFFFFFF80000000`, PVH/Multiboot2), `riscv64` (co-primary, OpenSBI Sv39 `0x80200000`), and `aarch64` (Tier-2, EL1 `0x40080000`, PL011 + PSCI): syscalls, ELF64 loading & `AT_*` auxv, virtual memory (`mmap`/`mprotect`/`brk`/W^X), signals, `futex`, VFS + `initramfs`/`tmpfs`/`devtmpfs`/`procfs`/`ext2`, pipes/`epoll`/`io_uring`, `N_TTY`, loopback + RFC 9293 TCP, POSIX capabilities, seccomp-cBPF, namespaces, cgroup v2, PCIe ECAM/FDT, VirtIO 1.2 split virtqueue, and RFC 8439 ChaCha20 CSPRNG. Out-of-tree binary Linux `.ko` modules are intentionally out of scope.
2. **The Three-Zone Verification Split (Golden Rule):**
   - **Zone 1 — Pure Verified Core (`kernel/00_uabi/*`, `kernel/05_core_math/*`, `kernel/05_core_math/proofs/*`):** 100% safe Dew, **0 `unsafe`**, **0 raw pointers**, compiles identically in both host `dewtest` and `--os=none --profile=kernel`. Carries hardened **P2–P4** `--prove-strict` proofs (`returns`, `invariant`/`decreases`, universal P4 `lemma`s).
   - **Zone 2 — Audited Unsafe Hardware & Memory Shell (`kernel/10_arch/*/*.dew`, `15_sync/` .. `90_init/`):** Minimal `unsafe` wrappers over verified Zone-1 math. Every `unsafe` block/fn MUST carry a structured 5-part `// SAFETY:` block and an immediately preceding `prove` establishing the memory bound.
   - **Zone 3 — Minimal Trusted Assembly Shims (`kernel/10_arch/<isa>/*.S`, `linker.ld`):** Strictly limited to boot entry, trap/IRQ/syscall register save/restore, `context_switch`, `.dew_extable` fault-guarded usercopy, and privileged instructions outside `OP_CPU_PRIV`.
3. **Strict Monotonic Layering (`just check-layers`):**
   - Layers are strictly ordered:
     `00_uabi -> 05_core_math -> 10_arch -> 15_sync -> 20_mm -> 30_time -> 40_sched -> 50_fs -> 60_drivers -> 70_net -> 80_security -> 85_syscall -> 90_init`.
   - `layer(caller) >= layer(callee)` is enforced mechanically. Lower layers NEVER reference symbols from higher layers. Architecture directories `10_arch/x86_64`, `10_arch/riscv64`, `10_arch/aarch64` NEVER reference each other and must maintain exact public HAL symbol parity.

---

## 3. Dew Language & Kernel Compilation Rules

DewOS targets the self-hosted **Dewdrop** compiler (`dew`, `dewdrop`, `dewlink`, `dewtest`, `dewfmt`, `dewbug` on `PATH`). Keep these strict Dew rules in mind:

- **No `import` statements:** All `.dew` files listed in `kernel/sources_{core,x86_64,riscv64,aarch64}.txt` share one flat compilation scope.
  - Mark file-private helpers and constants with **`local fn`** / **`local const`**.
  - Prefix every public symbol with its subsystem tag: `uabi_`, `cm_`, `arch_`, `sync_`, `klog_`, `pmm_`, `slab_`, `vmm_`, `uaccess_`, `time_`, `sched_`, `sig_`, `futex_`, `vfs_`, `fd_`, `drv_`, `net_`, `sec_`, `sys_`.
- **Syntax traps to avoid:**
  - Separate struct/enum fields, constructors (`Vma::{ start: a; end: b }`), and patterns with **newlines or semicolons (`;`)**, NEVER commas.
  - Decorators ALWAYS use `#` (`#repr(C)`, `#repr(packed)`, `#repr(transparent)`, `#align(4096)`, `#section(".text.boot")`, `#noreturn`, `#feature(...)`), NEVER `@`.
  - Zero implicit numeric promotions: suffix integer literals explicitly (`0u32`, `4096u64`, `1usize`, `-22i64`) and use explicit conversion intrinsics (`u64_from_u32`, `usize_from_u64`, `i64_from_u64_bits`, `u32_from_u64_trunc`).
  - Keep function parameters `<= 6` to stay in registers with zero stack-spill warnings.
  - **NEVER run `dewfmt` on `kernel/`** — `dewfmt` can alter `prove (...)` syntax used across verified kernel files.
- **Kernel profile (`--os=none --profile=kernel`):**
  - Pure-core files (`00_uabi/`, `05_core_math/`) MUST omit top-level `freestanding;` so they compile identically in **both** host `dewtest` and bare-metal `--os=none --profile=kernel` builds.
  - Never use managed `Array<T>` or `String` inside kernel runtime code; use `#repr(C)` structs, fixed arrays `[T; N]`, `static mut`, `b"..."` static `.rodata` slices, `ptr_field`/`raw_read`/`raw_write`, and caller-backed allocators.

---

## 4. Dewdrop Prover Engineering Patterns (`--prove-strict`)

These battle-tested patterns will save hours when writing hardened P2–P4 proofs in Dewdrop:

1. **Split `returns(...)` clauses so `K_CORE` facts export cleanly:**
   - Dewdrop selects one solver per `returns(...)` clause. Mixing a linear bound and a bitwise equality in one `&&` clause (`returns(r => r <= MASK && r == (x & MASK))`) can demote the whole clause out of `K_CORE`!
   - Instead, write TWO clauses with the pure `K_CORE` interval bound FIRST:
     ```dew
     returns(r => r <= MASK)
     returns(r => r == (x & MASK))
     ```
2. **Boolean validators & biconditionals (`<==>`):**
   - Put `returns(ok => !ok || P)` FIRST (preserves caller branch-refinement via `pdrv_append_cond_ret_param_facts`).
   - Add biconditional `returns(ok => ok <==> (...))` as a second clause, using explicit `if !cond { return false; } ... true` rather than short-circuit `a && b && c` in return position.
3. **Avoid multi-early-return conjunctive `returns` pitfall:**
   - If a function with conjunctive `returns(r => r >= a && r < b)` and multiple early `return` paths hits a spurious `[REFUTED]`, rewrite it to a single-return `var res = ...; ... res`.
4. **`K_CORE` across `OP_BITCAST` (`i64_from_u64_bits`) and `call requires`:**
   - `PF_IMPORT_CALL_FACT` does not propagate numeric intervals across `i64_from_u64_bits`. If a caller needs a `K_CORE` range from a function ending in a bitcast, add a 2-line explicit `K_CORE` range check before returning or keep the return expression linear.
   - `call requires` checks linear/relational preconditions cleanly; avoid putting bitwise `&` expressions inside `requires` of functions called from runtime code (prove bitwise properties in `lemma`s / `by bitvec` instead).
5. **Bitvec proofs (`by bitvec`):**
   - `by bitvec` works best on atomic inline expressions over parameters and constants (not multi-step `let`-bound chains or `if`-branch refinements).
6. **Freestanding division (`OP_GUARD_ZERO`):**
   - Under `--os=none --profile=kernel`, division/modulo must have its divisor proven non-zero in `K_CORE` (either a nonzero constant like `SYS_NSEC_PER_SEC` or an explicit `if d == 0` guard) so Pass D elides `OP_GUARD_ZERO` with zero `numeric_trap`.

---

## 5. Mandatory Spec-First Workflow

Before writing or modifying ANY subsystem:
1. Read [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md), [`docs/PHILOSOPHY.md`](docs/PHILOSOPHY.md), and [`docs/ROADMAP.md`](docs/ROADMAP.md).
2. Read the safety plans in [`docs/safety/`](docs/safety/SAFETY_PLAN.md) — especially [`SAFETY_PLAN.md`](docs/safety/SAFETY_PLAN.md), [`PROOF_HARDNESS_STANDARD.md`](docs/safety/PROOF_HARDNESS_STANDARD.md), [`UNSAFE_AUDIT_POLICY.md`](docs/safety/UNSAFE_AUDIT_POLICY.md), and [`LOCK_ORDERING.md`](docs/safety/LOCK_ORDERING.md).
3. Read the target subsystem's specification in [`docs/specs/`](docs/specs/00_SPEC_TEMPLATE.md).
4. Implement **in strict order**:
   1. UABI constants/structs in `kernel/00_uabi/` + verify with `just check-uabi`.
   2. Pure-core state machine & math in `kernel/05_core_math/` + P2–P4 `--prove-strict` proofs + P4 theorems in `kernel/05_core_math/proofs/kernel_invariants.dew`.
   3. Tier-0 host unit/property tests in `tests/unit/` (`just test-unit`).
   4. Thin audited `unsafe` shell in the target layer + Tier-1 simulated-hardware tests in `tests/sim/` (`just test-sim`).
   5. Tier-2 QEMU multi-arch Ring-3/U-mode/EL0 boot (`just test-qemu`), fuzzers (`just fuzz`), and benchmarks (`just bench`).
5. Run ALL local gates before committing or reporting completion.

---

## 6. Proof Hardness, Unsafe, Lock Ordering, & Uaccess Discipline

- **100% `--prove-strict`, 0 `assume`:** Every `.dew` file in `kernel/` MUST pass `just prove-strict` with **zero `assume` statements**.
- **Zero Checkbox Proofs (`just audit-proofs`):**
  - `prove true`, `X == X`, `x <= U64_MAX_VAL`, `x >= 0u64`, vacuous `returns(...)`, and vacuous `invariant true` are **BANNED**.
  - Pure functions (Zone 1) MUST carry **P2+ functional postconditions** (`returns(r => ...)`).
  - Every `while`/`for` loop across ALL of `kernel/` MUST carry **P3 `invariant` + `decreases`** proving total termination on adversarial inputs.
  - Subsystem-wide invariants MUST be proved as **P4 `lemma`/`proof` theorems** in `kernel/05_core_math/proofs/kernel_invariants.dew`.
- **5-Point `// SAFETY:` comments (`just audit-unsafe`):** Every `unsafe { ... }` block and `unsafe fn` MUST document:
  1. `Validity/Bounds:` why the address/index is in-range and live
  2. `Alignment:` why alignment requirements hold
  3. `Aliasing:` why no data race or prohibited overlap occurs
  4. `Context:` IRQ/preemption & lock-rank state required
  5. `Proof:` which verified pure-core function/invariant establishes the precondition
- **Lock Ordering (`just audit-locks`):** Acquire locks strictly in ascending rank order (`RANK_10` -> `RANK_95`) defined in [`docs/safety/LOCK_ORDERING.md`](docs/safety/LOCK_ORDERING.md). Never sleep or allocate while holding a spinlock or with IRQs disabled.
- **Userspace Boundary:** NEVER dereference a userspace pointer directly. Always validate with `uaccess_user_range_ok` and copy via `.dew_extable`-protected `uaccess_copy_from_user` / `uaccess_copy_to_user` (copy-once to prevent TOCTOU double-fetch; zero struct padding and scratch buffers after use).

---

## 7. Verification Gates (`justfile`)

Run these gates after every change:

```sh
just check-uabi       # Verify kernel/00_uabi/*.dew matches host Linux C headers (139/139 checks)
just check-layers     # Verify monotonic 00..90 layer DAG, zero cross-arch refs, tri-arch HAL parity
just prove-strict     # Formally verify 100% of kernel/ (Zone-1 + x86_64 + riscv64 + aarch64, 0 assume)
just audit-proofs     # Enforce Proof Hardness Tiers (ban vacuous/checkbox proofs, require loop P3)
just audit-unsafe     # Verify 5-point // SAFETY: blocks & unsafe LOC budgets
just audit-locks      # Static lock-rank ordering audit
just test-unit        # Tier 0: host-native dewtest pure-core, property, & audit-script tests
just test-sim         # Tier 1: host-native simulated-hardware kernel tests
just build-all        # Build x86_64, riscv64, aarch64 ELFs + verify zero dd_*/SIMD/red-zone/RWE
just test-qemu        # Tier 2: live multi-arch QEMU Ring-3 / U-mode / EL0 userspace boot
just check-full       # Run ALL gates above + tri-arch QEMU boot
just fuzz             # 5.46M exhaustive + 20B Zone-1 model checks + 1B live KVM Ring-3 syscalls
just bench            # Isolated 15-kernel KVM benchmark suite (identical ELF64 PID 1)
```

---

## 8. Operational Hygiene

- Always wrap QEMU, GDB, or `dewbug` invocations in `timeout <N>s ...`.
- Never place loose `.dew` files or `dew.json` directly in `/tmp/` (use `mktemp -d` or `build/`).
- Never commit build artifacts (`build/` is gitignored).
- Do not modify `../dewdrop` directly from DewOS tasks unless explicitly coordinated with the Dewdrop compiler repo.
- License: DewOS is licensed under the **MIT + No Capture License (MITNC-1.1)** (`SPDX-License-Identifier: LicenseRef-MITNC-1.1`) — see [`LICENSE`](LICENSE).
