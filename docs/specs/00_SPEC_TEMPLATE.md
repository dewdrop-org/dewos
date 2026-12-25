# Subsystem Spec Template (`NN_<subsystem_slug>.md`)

> **How to use this template:** Copy all 9 sections verbatim when authoring or updating any DewOS kernel subsystem specification (`01` through `19`). Every section is **mandatory**; if a subsystem has no Zone-3 assembly (e.g., Layer `00` or `05`), explicitly state `None (0 LOC)` and explain why. Every code block MUST use valid Dew 2026 syntax (`#repr(C)`, `;`-or-newline-separated fields, explicit integer suffixes, `local fn` / `local const`, nominal address domains from `stdlib/addr.dew`, and zero `import` statements).

---

## 1. Subsystem ID, Layer, & Dependencies

| Attribute | Value |
| --- | --- |
| **Spec ID** | `SPEC-NN` |
| **Subsystem Name** | `<Canonical Name>` |
| **Monotonic Layer** | `XX_<layer_dir>` (`layer_id = XX`) |
| **Symbol Prefix(es)** | `<prefix>_` (e.g., `uabi_`, `arch_`, `pmm_`, `vmm_`, `sync_`, `time_`, `sched_`, `sig_`, `futex_`) |
| **Roadmap Milestone(s)** | `M<a..b>` (reference [`docs/ROADMAP.md`](../ROADMAP.md)) |
| **Allowed Callee Layers** | `<= XX` strictly (`tools/check_layers.py` enforced; cross-arch refs forbidden) |
| **Owned Files (Zone 1 — Pure Core)** | `kernel/00_uabi/...`, `kernel/05_core_math/...`, `kernel/05_core_math/proofs/...` |
| **Owned Files (Zone 2 — Audited Unsafe)** | `kernel/XX_.../*.dew` |
| **Owned Files (Zone 3 — Minimal Assembly)** | `kernel/10_arch/<isa>/*.S` or `None (0 LOC)` |
| **Unsafe / Assembly LOC Budget** | Zone 2 `unsafe` LOC cap + Zone 3 `.S` LOC cap (enforced by `just audit-unsafe`) |

### Architectural Responsibility & Non-Goals
- **Owns:** Bullet list of exact invariants, data structures, and runtime services owned by this subsystem.
- **Does NOT Own:** Explicit boundaries with sibling/higher/lower subsystems to prevent scope creep or layering inversions.

---

## 2. Linux UABI Contract

> Specify the exact userspace-visible Linux ABI (`include/uapi/linux/*`, `arch/x86/include/uapi/asm/*`, `include/uapi/asm-generic/*`). For internal-only layers (e.g., `10_arch`, `15_sync`, `20_mm` PMM), document both any ABI-visible effects (fault signals `SIGSEGV`/`SIGBUS`/`SIGFPE`/`SIGILL`, `si_code`, `/proc` stats, OOM `-ENOMEM`) and the internal HAL/ABI contract.

### 2.1 Syscalls & Entrypoints
| Syscall | `x86_64` NR | `asm-generic` (`riscv64`/`aarch64`) NR | Signature (C / Dew UABI) | Return Value Semantics |
| --- | --- | --- | --- | --- |
| `<name>` | `<nr>` | `<nr>` | `fn sys_<name>(...) -> I64` | `>= 0` success or `-ERRNO` in `[-4095, -1]` |

### 2.2 `#repr(C)` Structs, Flags, & Constants
- Exact `#repr(C)` / `#repr(packed)` / `#align(N)` Dew definitions with byte sizes, alignments, and field offsets checked by `tools/check_uabi_parity.py`.
- Exact flag bitmasks (including reserved/unknown bit validation rules — e.g., reject unknown flags with `-EINVAL`).
- Explicit padding zeroing rule before any `uaccess_copy_to_user`.

### 2.3 Errno Precedence Order
Ordered decision list from highest to lowest precedence (so two error conditions trigger the exact Linux errno expected by LTP / gVisor / musl):
1. `<Check 1>` -> `-<ERRNO>`
2. `<Check 2>` -> `-<ERRNO>`
3. ...

---

## 3. Zone-1 Pure-Core Design (`00_uabi/`, `05_core_math/`)

> **Golden Rules:** 100% safe Dew, **0 `unsafe`**, **0 raw pointers**, **0 hardware I/O**, **no top-level `freestanding;`** (so every file compiles and executes identically under host `dew test` AND bare-metal `--os=none --profile=kernel`). Uses only `#repr(C)` value types, fixed arrays `[T; N]`, nominal address types (`PhysAddr`, `VirtAddr`, `PageAddr`, `FrameId`, `UserPtr<T>`), and caller-owned storage.

### 3.1 Pure Data Models & State Machines
- Exact struct/enum layouts, state transition diagrams/tables, and representation invariants (`spec fn <prefix>_inv(...) -> Bool`).

### 3.2 Pure Function Signatures & Contracts
- Exact `pub fn` signatures (and `local fn` decomposition notes) with `requires`, `returns(r => ...)`, and `guard` clauses.
- Explicit note of which `K_CORE` certified facts (`PFACT_SCOPE_RETURN`, interval/relational bounds) feed Dewdrop Pass D (`pbridge_apply_kfacts_to_tape`) to elide runtime bounds/division guards without `unsafe`.

---

## 4. Zone-2/3 Unsafe Shell & Hardware Interface

> **Golden Rules:** Every `unsafe { ... }` block and `unsafe fn` MUST carry the mandatory 5-part `// SAFETY:` comment (`Validity/Bounds`, `Alignment`, `Aliasing`, `Context`, `Proof`). Prefer Dewdrop's `OP_CPU_PRIV` intrinsics and `stdlib/atomic.dew` / `stdlib/addr.dew` over assembly whenever possible; keep Zone-3 `.S` strictly within its per-ISA LOC cap (`< 450 LOC` total per ISA).

### 4.1 Zone-2 Audited Unsafe Wrappers (`*.dew`)
- Exact wrappers over `PhysAddr`, `VirtAddr`, `PageAddr`, `FrameId`, `DmaAddr`, `UserPtr<T>`, `MmioPtr<T>`, `PerCpuPtr<T>`, `OP_CPU_PRIV`, and `stdlib/atomic.dew`.
- Explicit 5-part `// SAFETY:` template for each unsafe operation class.

### 4.2 Zone-3 Trusted Assembly Shims (`*.S`) & Linker Sections
- Exact symbols exported to/from assembly, ABI calling convention, register preservation, stack alignment (`16`-byte aligned on call entry), red-zone prohibition (`-mno-red-zone` / `--no-simd`), and special ELF sections (`.text.boot`, `.bss.page_tables`, `.dew_extable`).
- Explicit justification for why each `.S` instruction cannot be emitted via `OP_CPU_PRIV` or `extern "dew.raw"`.

---

## 5. Concurrency, Lock Ranks, & IRQ Matrix

> Reference [`docs/safety/LOCK_ORDERING.md`](../safety/LOCK_ORDERING.md). Locks MUST be acquired strictly in ascending rank order (`RANK_10` -> `RANK_95`). Sleeping locks MUST NOT be acquired with IRQs disabled, inside an IRQ/NMI handler, or while holding any spinlock.

### 5.1 Locks Owned & Acquired
| Lock Symbol | Primitive Type | Rank | Protects | Allowed Contexts |
| --- | --- | --- | --- | --- |
| `<LOCK_NAME>` | `IrqSpinLock<T>` / `Mutex<T>` / `RwSem<T>` / Lock-free | `RANK_XX` | `<Exact fields>` | Task / SoftIRQ / HardIRQ / NMI |

### 5.2 Execution Context & Preemption Matrix
| Operation | Task (IRQs on, preemptible) | Spinlock Held / Preempt Off | HardIRQ Context | NMI / `#DF` Context |
| --- | --- | --- | --- | --- |
| `<op_a>` | Allowed | Allowed / Forbidden | Allowed / Forbidden | Forbidden |

### 5.3 Memory Ordering & Cross-CPU Synchronization
- Exact atomic orderings (`ORDER_RELAXED`, `ORDER_ACQUIRE`, `ORDER_RELEASE`, `ORDER_ACQ_REL`, `ORDER_SEQ_CST`), `fence_*`, `sfence.vma` / `invlpg` / IPI shootdown protocols, and QSBR RCU grace-period rules.

---

## 6. Hardened `--prove-strict` Obligations Table (`P1`–`P4`)

> **Zero `assume`, zero checkbox proofs (`prove true` / `prove 1 == 1` BANNED).** Every obligation MUST discharge through Dewdrop's trusted linear checker `K_CORE` (`dew prove --prove-strict`, exit `0`). See [`docs/safety/PROOF_HARDNESS_STANDARD.md`](../safety/PROOF_HARDNESS_STANDARD.md).

| Obligation ID | Target Function / Lemma | Tier | `K_CORE` Contract / Theorem Statement | Loop Variant / Proof Technique |
| --- | --- | --- | --- | --- |
| `PO-NN-01` | `<fn_name>` | `P2` | `returns(r => ...)` tying output to input | Interval / relational `PF_ARITH_TRANSFER` |
| `PO-NN-02` | `<loop_fn>` | `P3` | `invariant(...)` + `decreases(...)` | Bounded loop termination on adversarial input |
| `PO-NN-03` | `proof_<theorem>` | `P4` | `lemma` / `proof` in `kernel/05_core_math/proofs/` | Universal symbolic / `bv_decide` RUP / induction |

---

## 7. Adversarial Edge Cases & Failure Modes

> Enumerate malicious userspace, malformed firmware/hardware inputs, concurrency races, and exhaustion scenarios — along with the deterministic, safe kernel response (never kernel panic, never OOB, never infinite loop, never info leak).

| # | Attack / Edge Case | Trigger | Required Kernel Behavior | Verified By |
| --- | --- | --- | --- | --- |
| 1 | `<Scenario>` | `<Malformed input / race / exhaustion>` | `<Exact errno / signal / recovery>` | `PO-NN-XX` + `<test>` |

---

## 8. Multi-Tier & Upstream Test Matrix

### 8.1 Tier 0 — Host-Native Pure-Core & Property Tests (`just test-unit`)
- Concrete `tests/unit/test_<subsystem>.dew` test cases, boundary matrices, and deterministic property/fuzz tests.

### 8.2 Tier 1 — Host-Native Simulated-Hardware Tests (`just test-sim`)
- Concrete `tests/sim/sim_<subsystem>.dew` tests exercising Zone-2 shells against mock hardware (mock page tables, mock LAPIC/PLIC, mock fault injection, mock SMP interleavings).

### 8.3 Tier 2 — Multi-Arch QEMU Boot & In-Kernel Selftests (`just test-qemu`)
- Concrete QEMU (`x86_64`, `riscv64`, `aarch64`) in-kernel selftests and hardware exception/SMP stress tests (`timeout <N>s`).

### 8.4 Tier 3 — Upstream Conformance Ratchet (`tests/upstream/`)
- Exact upstream test suites and individual test names from **LTP**, Linux **`kselftest`**, **gVisor** `syscall_test`, **musl `libc-test`**, **`xfstests`**, or **`packetdrill`** that this subsystem must pass, with milestone pass targets.

---

## 9. Exit Gate Checklist

- [ ] `just check-uabi` passes with 0 size/offset/constant mismatches against host Linux UAPI headers.
- [ ] `just check-layers` passes with 0 layering inversions and 0 cross-arch references.
- [ ] `just prove-strict` passes across 100% of owned `.dew` files with **0 `assume`** and **0 `[UNDECIDED]`**.
- [ ] `just audit-proofs` passes with all `PO-NN-*` obligations meeting P2/P3/P4 hardness tiers (0 vacuous proofs).
- [ ] `just audit-unsafe` passes with 5-part `// SAFETY:` comments on every `unsafe` block/fn and within LOC budgets.
- [ ] `just audit-locks` passes with 0 lock-rank inversions and 0 sleeping calls under spinlocks/IRQs-off.
- [ ] `just test-unit` and `just test-sim` pass 100% with 0 skipped assertions.
- [ ] `just build-all` produces clean `x86_64` and `riscv64` ELFs (0 red-zone violations, 0 `R_X86_64_32` relocs, W^X PT_LOAD segments, 0 `dd_*` symbols).
- [ ] `just test-qemu` passes subsystem selftests on `x86_64` and `riscv64` (and `aarch64` once M2 lands) within `timeout`.
- [ ] Required Tier-3 upstream test slice passes without regression.
