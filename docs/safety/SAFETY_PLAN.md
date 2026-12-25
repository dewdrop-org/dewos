# DewOS Master Safety Plan (`SAFETY_PLAN.md`)

**Status:** Binding engineering policy (M0–M12)
**Applies to:** Every `.dew`, `.S`, linker script, and build/verification tool in `/home/dev/Projects/dewos`
**Enforcement:** Mechanical gates in `justfile` (`just check-all`) and milestone exit reviews

---

## 1. Purpose & Kernel Safety Case

DewOS implements the Linux userspace ABI (`include/uapi/linux/*`) from scratch in bare-metal **Dew** (`--os=none --profile=kernel`). Because an operating system kernel runs at maximum hardware privilege (x86-64 Ring 0, RISC-V S-mode, AArch64 EL1) and processes continuously adversarial inputs from untrusted userspace, storage media, and networks, DewOS does not rely on any single mitigation.

Instead, DewOS constructs a **defense-in-depth safety case** backed by six concentric, mechanically enforced engineering layers:

| Layer | Mechanism | Primary Failure Modes Eliminated | Mechanical Gate |
| --- | --- | --- | --- |
| **L1. Language & Nominal Domains** | Strict Dew typing (no implicit integer promotions), `stdlib/addr.dew` transparent `pub opaque` address types, monotonic layer DAG (`00_uabi -> 90_init`), `--profile=kernel` (`freestanding;`, `--no-simd`) | Address-space confusion (`PhysAddr` vs `VirtAddr` vs `UserPtr<T>`), silent truncation/sign bugs, hidden heap/GC allocations, FPU register clobber, architectural layering cycles | `just check-layers`, `just build-all` |
| **L2. Three-Zone Verification Split** | Pure Verified Core (Zone 1, 0 `unsafe`), Audited Unsafe Hardware Shell (Zone 2, leaf wrappers), Minimal Assembly TCB (Zone 3, `< 450 LOC`/ISA) | Unbounded blast radius of low-level bugs; untestable hardware-entangled algorithms | `just audit-unsafe`, `just check-layers` |
| **L3. Formal Verification (`--prove-strict`)** | 100% of `kernel/` proven with **0 `assume`**, P2 functional contracts, P3 total loop termination, P4 subsystem invariant theorems | Integer overflow/wraparound, OOB indexing, division-by-zero, infinite loops on crafted inputs, allocator/VMA/PTE/signal invariant violations | `just prove-strict`, `just audit-proofs` |
| **L4. Audited Unsafe, Lock & Boundary Discipline** | Mandatory 5-field `// SAFETY:` proofs, strict lock rank partial order (`RANK_00`..`RANK_99`), IRQ/preemption lattice, fault-guarded `uaccess` | Use-after-free, unaligned/aliased raw copies, deadlocks, sleep-in-atomic, TOCTOU double-fetch, kernel info-leaks | `just audit-unsafe`, `just audit-locks` |
| **L5. Hardware Memory & Execution Protections** | Strict W^X, NX/XD, `CR0.WP`, SMEP/SMAP (x86-64), `sstatus.SUM=0` & Sv39 U/X (RV64), PAN/PXN/UXN (AArch64), 64 KiB null guard, 16 KiB stacks + 4 KiB unmapped guard pages, TSS IST / RV64 ISR scratch | Kernel code injection, jump-to-user exploits, accidental user-memory dereference, silent kernel stack overflow, double-fault triple-faulting | `just build-all`, `just test-qemu` |
| **L6. Five-Tier Verification & Testing Pyramid** | UABI C-header parity, Tier-0 host unit/property tests, Tier-1 simulated-hardware tests, Tier-2 QEMU multi-arch selftests, Tier-3 upstream Linux suites, Tier-4 real hardware & fuzzing | ABI drift, hardware/SMP race conditions, Linux userspace compatibility regressions, adversarial parser crashes | `just check-uabi`, `just test-unit`, `just test-sim`, `just test-qemu` |

---

## 2. Companion Binding Safety Documents

This master plan governs six binding operational specifications in `docs/safety/`:

1. [`UNSAFE_AUDIT_POLICY.md`](UNSAFE_AUDIT_POLICY.md) — Mandatory 5-field `// SAFETY:` contracts, per-layer unsafe budgets, nominal address rules, and prohibited patterns.
2. [`PROOF_HARDNESS_STANDARD.md`](PROOF_HARDNESS_STANDARD.md) — Proof Hardness Tiers P1–P4, ban on vacuous/checkbox proofs, `K_CORE` vs `K_EXT`, zero `assume`, and `tools/audit_proof_hardness.py`.
3. [`LOCK_ORDERING.md`](LOCK_ORDERING.md) — Global strict lock partial order (`RANK_00`..`RANK_99`), nesting/same-rank tie-break rules, runtime `lockdep`, and static auditing.
4. [`IRQ_AND_PREEMPTION_RULES.md`](IRQ_AND_PREEMPTION_RULES.md) — Execution context lattice, allowed-operations matrix, stack/guard-page/IST contracts, zero IRQ recursion, and `--no-simd` FPU isolation.
5. [`UACCESS_AND_FAULT_MODEL.md`](UACCESS_AND_FAULT_MODEL.md) — `UserPtr<T>` opacity, overflow-free `access_ok`, SMAP/`SUM` bracketing, `.dew_extable` recovery, TOCTOU copy-once, and zero kernel info-leak.
6. [`THREAT_MODEL.md`](THREAT_MODEL.md) — Adversarial userspace, untrusted filesystem/network/ELF/cBPF inputs, resource exhaustion, and side-channel/isolation mitigations.

All implementation agents MUST read the relevant documents above plus the target subsystem spec in `docs/specs/` before writing or modifying kernel code.

---

## 3. The Three-Zone Verification Split

Every line of code in `kernel/` belongs to exactly one zone:

### Zone 1 — Pure Verified Core (`00_uabi/`, `05_core_math/`, pure helpers in `20_mm..85_syscall`)
- **Unsafe budget:** Strictly **0 `unsafe` blocks, 0 `unsafe fn`, 0 raw pointers, 0 MMIO/CSR/inline-asm**.
- **Dual-compilation invariant:** Must omit top-level `freestanding;` so every file compiles identically in host `dew test` AND bare-metal `--os=none --profile=kernel`.
- **Proof standard:** 100% `--prove-strict` with **0 `assume`**, P1+ in `00_uabi/`, P2+ functional postconditions and P3 total loop termination in `05_core_math/` and pure helpers, and P4 subsystem theorems in `05_core_math/proofs/`.
- **Rule of thumb:** All non-trivial kernel state machines (buddy index math, slab freelist validation, VMA interval trees, PTE bit encoding, ELF64 validation, path/namei normalization, ext2/ext4 bounds, TCP state machine, cBPF verifier, signal mask rules, FD allocation) MUST live in Zone 1.

### Zone 2 — Audited Unsafe Hardware & Memory Shell (`10_arch/*/`, `15_sync/`, `20_mm/`, `60_drivers/`, thin leaves elsewhere)
- **Role:** Translate Zone-1 verified decisions into hardware register writes, page-table updates, DMA descriptor updates, atomic operations, and fault-guarded copies.
- **Address discipline:** Exclusively uses `stdlib/addr.dew` opaque types (`PhysAddr`, `VirtAddr`, `PageAddr`, `FrameId`, `DmaAddr`, `UserPtr<T>`, `MmioPtr<T>`, `PerCpuPtr<T>`, `Handle<T>`).
- **Auditability:** Every `unsafe` block and `unsafe fn` requires the 5-field `// SAFETY:` block citing the Zone-1 invariant that discharges its preconditions.

### Zone 3 — Minimal Trusted Assembly TCB (`10_arch/<isa>/*.S`, `linker.ld`)
- **Strict LOC ceiling:** `< 450 LOC` per ISA (`x86_64`, `riscv64`, `aarch64`), excluding blank lines and comments.
- **Permitted responsibilities ONLY:**
  1. Early boot entry (`_start`), early page tables, BSS zeroing, initial stack setup.
  2. Trap, IRQ, and syscall entry/exit register save/restore stubs.
  3. Callee-saved `context_switch` and lazy/eager FPU/SIMD state save/restore.
  4. `.dew_extable`-annotated `uaccess` byte-copy/zero/strlen routines with strict SMAP (`stac`/`clac`) or RV64 `sstatus.SUM` bracketing.
  5. Privileged instructions not exposed via Dewdrop's `OP_CPU_PRIV`.
- **Prohibited in Zone 3:** Business logic, syscall argument decoding, allocator logic, or unbounded loops without explicit hardware/bound guarantees.

---

## 4. Hardware Protection Baseline

Every supported architecture MUST enforce these hardware invariants before executing any Ring-3 / U-mode / EL0 userspace instruction (M2+):

| Protection | x86-64 | RISC-V 64 (Sv39) | AArch64 (EL1/EL0) |
| --- | --- | --- | --- |
| **Strict W^X & NX** | `EFER.NXE = 1`, `CR0.WP = 1`; `.text` RX, `.rodata` RO+NX, `.data`/`.bss`/HHDM/`vmalloc` RW+NX | `.text` `R+X`, `.rodata` `R`, `.data`/`.bss`/HHDM/`vmalloc` `R+W` (never `W+X`) | `PXN`/`UXN` on all writable mappings; `.text` RO+EL1-X |
| **Kernel Execution of User Pages** | `CR4.SMEP = 1` (panic if CPU lacks SMEP unless explicitly booted in legacy QEMU compat test mode) | Hardware-enforced: S-mode cannot fetch instructions from `PTE.U = 1` pages | `PXN = 1` on all EL0 (`AP[1]=1`) pages |
| **Kernel Access to User Data** | `CR4.SMAP = 1`; `AC` cleared everywhere except inside `.dew_extable` `uaccess.S` | `sstatus.SUM = 0` everywhere except inside `.dew_extable` `uaccess.S` | `PSTATE.PAN = 1` everywhere except inside `.dew_extable` `uaccess.S` |
| **Null-Pointer Guard** | `[0x0, 0x1_0000)` (64 KiB) permanently unmapped (`mmap_min_addr = 65536`) | `[0x0, 0x1_0000)` permanently unmapped | `[0x0, 0x1_0000)` permanently unmapped |
| **Kernel Stack Guard** | 16 KiB mapped stack + 4 KiB unmapped guard page immediately below | 16 KiB mapped stack + 4 KiB unmapped guard page immediately below | 16 KiB mapped stack + 4 KiB unmapped guard page immediately below |
| **Fatal Trap Isolation** | TSS IST1 (`#DF`), IST2 (`#NMI`), IST3 (`#MC`) dedicated 8 KiB stacks | Dedicated per-hart S-mode scratch stack in `sscratch` / `tp` | `SP_EL1` dedicated exception stack + overflow check |
| **ABI & Codegen Hygiene** | `-mno-red-zone`, `--no-simd` (zero XMM/YMM in kernel), zero `R_X86_64_32` low-32 relocs in higher-half kernel | `--no-simd` (zero FP regs in kernel), `sstatus.FS = Off` in kernel mode | `--no-simd` (zero NEON/FP regs in kernel), `CPACR_EL1.FPEN` trapped |

---

## 5. Five-Tier Verification & Testing Pyramid

1. **Tier 0 — Host Pure-Core & Static Verification (`just check-uabi`, `just check-layers`, `just prove-strict`, `just audit-proofs`, `just audit-unsafe`, `just audit-locks`, `just test-unit`):**
   - Runs on every edit in seconds without QEMU.
   - Verifies C-header `sizeof`/`offsetof`/constant parity against Linux UAPI headers, monotonic layer DAG, 100% `--prove-strict` (0 `assume`), P2–P4 proof hardness, `// SAFETY:` compliance, lock-rank compliance, and host unit + property tests.
2. **Tier 1 — Host Simulated-Hardware Kernel Tests (`just test-sim`):**
   - Executes Zone-2 kernel subsystems against deterministic host mocks (`tests/sim/`): synthetic physical RAM arenas, mock VirtIO/PCI/NVMe MMIO devices, fault-injecting `uaccess` harnesses, lockdep cycle injection, and SMP interleaving stress.
3. **Tier 2 — QEMU Multi-Arch Boot & In-Kernel Selftests (`just test-qemu`):**
   - Boots `build/dewos-x86_64.elf`, `build/dewos-riscv64.elf`, and (M2+) `build/dewos-aarch64.elf` under `timeout` in QEMU.
   - Runs built-in `kselftest` probes: W^X fault test, SMEP/SMAP enforcement test, `.dew_extable` intentional bad-user-pointer fault recovery test, guard-page stack overflow detection, timer/IRQ latency, PMM/slab/VMM stress.
4. **Tier 3 — Upstream Linux Conformance Ratchet (`tests/upstream/`):**
   - Monotonically non-regressing pass-rate ratchet across Linux `kselftest`, gVisor syscall tests, musl `libc-test`, LTP (`syscalls`, `mm`, `fs`, `ipc`, `containers`, `cve`), `xfstests`, and `packetdrill`.
   - Once a test passes on `main`, it is pinned in the ratchet manifest and CANNOT regress.
5. **Tier 4 — Real Hardware & Adversarial Fuzzing (M11–M12):**
   - Real-hardware boot and soak on StarFive VisionFive 2 (`riscv64`) and x86-64 KVM/UEFI.
   - Continuous syscall fuzzing (syzkaller-class) and malformed corpus fuzzing (ELF64, ext2/ext4 images, cBPF programs, TCP/IP/Netlink packets).

---

## 6. Defect Severity Classes (`S0`–`S3`)

Every safety, security, or verification defect is classified under one of four severity tiers:

| Class | Definition | Concrete Examples | Handling & Merge Policy |
| --- | --- | --- | --- |
| **S0 — Critical Kernel Compromise / Unsoundness** | Privilege escalation, arbitrary kernel R/W or code execution, `assume` in `kernel/`, broken W^X/SMEP/SMAP, missing `access_ok`, kernel-to-user raw memory disclosure, memory corruption (UAF/OOB/double-free), or silent filesystem data corruption | Dereferencing `UserPtr<T>` directly; integer wrap in `mmap`/`access_ok`; freeing an in-use page frame; `assume` slipped into a proof; writable+executable kernel page | **Immediate hard block.** Revert or fix before any other work merges. Requires a new P2–P4 formal regression proof or Tier-1/2 negative test plus audit-script rule if bypassable. |
| **S1 — Denial of Service / Deadlock / Contract Breach** | Unprivileged user can panic, hang, deadlock, or starve the kernel; lock-rank violation; sleep-in-atomic; infinite loop on malformed input; kernel stack overflow; unchecked `unsafe` missing 5-field `// SAFETY:` | Lockdep cycle; missing `decreases` on ELF/ext2 parser loop; unbounded kernel memory allocation by unprivileged syscall; `copy_from_user` under spinlock | **Release & milestone blocker.** Must be fixed in the same milestone with a regression test reproducing the exact hang/panic/cycle. |
| **S2 — ABI / Isolation / Hardening Degradation** | Linux UABI mismatch (`errno`, struct layout, signal semantics), minor metadata leak (unscrubbed non-secret padding, raw kernel address in `/proc` text), proof downgraded from P2 to P1, unsafe budget overrun | Wrong `errno` on edge case (`-EINVAL` vs `-EFAULT`); missing `zeroed` on a UABI output struct without secrets; unsafe LOC exceeding layer budget | **Must fix before milestone sign-off.** Tracked with explicit owner and gate check. |
| **S3 — Hygiene / Diagnostic / Non-Safety Defect** | Poor panic message, suboptimal debug logging, redundant proof hint, formatting drift (`dew fmt`), non-critical test flakiness | Missing lock name in lockdep output; overly verbose `klog` in hot path | Fix opportunistically or before next minor milestone. |

---

## 7. Incident & Regression Response Protocol

When an **S0** or **S1** defect is discovered (via fuzzing, QEMU panic, lockdep trip, code audit, or upstream test failure):

1. **Contain (Immediate):** Halt merges touching the affected layer; record the failing commit SHA, architecture, and minimal reproducer input.
2. **Reproduce Deterministically:** Capture a deterministic reproducer at the lowest possible tier (prefer Tier-0 unit/proof test or Tier-1 sim test; fall back to Tier-2 QEMU seed).
3. **Root-Cause & Blast-Radius Audit:** Identify the violated invariant (e.g., which `// SAFETY:` field or Zone-1 precondition failed) and grep the entire repository for sibling occurrences of the same antipattern.
4. **Fix & Formally Lock In:**
   - Move the defective calculation into Zone 1 (`05_core_math/`) if it was erroneously performed inside Zone 2 `unsafe`.
   - Add a hardened P2–P4 `--prove-strict` contract/lemma or negative test that fails on the buggy code and passes on the fix.
5. **Harden the Mechanical Gates:** If an existing audit script (`audit_unsafe.py`, `audit_proof_hardness.py`, `audit_locks.py`, `check_layers.py`) failed to catch a policy violation, extend the script so the entire bug class is permanently blocked.
6. **Verify Full Gate Suite:** Run `just check-all` (and `just test-qemu` for arch/MM/trap/driver fixes) before closing the incident.

---

## 8. Milestone & Release Safety Sign-Off Criteria

A milestone (M0–M12 in `docs/ROADMAP.md`) or release candidate CANNOT be declared complete until **every** applicable criterion below is green on the exact commit SHA:

- [ ] **Zero open S0 or S1 defects** (and zero open S2 defects for milestone sign-off).
- [ ] **`just check-uabi`** passes with 0 mismatches against Linux UAPI C headers on target architectures.
- [ ] **`just check-layers`** passes with 0 layer inversions and 0 cross-arch references.
- [ ] **`just prove-strict`** passes on **100% of `.dew` files in `kernel/`** with **0 `assume` statements** and exit code `0`.
- [ ] **`just audit-proofs`** passes with 0 banned checkbox proofs, P2+ on all Zone-1 pure functions, P3 `invariant` + `decreases` on all kernel loops, and P4 subsystem theorems passing.
- [ ] **`just audit-unsafe`** passes with 0 `unsafe` in Zone 1, 100% 5-field `// SAFETY:` coverage in Zone 2, and every layer within its unsafe LOC budget (and Zone 3 `.S` `< 450 LOC`/ISA).
- [ ] **`just audit-locks`** passes with 0 static rank inversions and 0 sleep-in-atomic violations.
- [ ] **`just test-unit` & `just test-sim`** pass 100% with debug `lockdep` enabled.
- [ ] **`just build-all`** succeeds for all active targets (`x86_64`, `riscv64`, and `aarch64` from M2+) with verified W^X ELF program headers, zero red-zone usage, zero SIMD instructions in kernel `.text`, and zero `R_X86_64_32` relocations.
- [ ] **`just test-qemu`** (M1+) boots cleanly under `timeout`, passes all in-kernel selftests (including negative W^X, SMEP/SMAP, and `.dew_extable` fault tests), and meets the milestone's Tier-3 upstream test ratchet.
