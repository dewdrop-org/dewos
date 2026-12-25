# DewOS — Agent Operating Manual (`GEMINI.md`)

**DewOS** is a formally verified (`--prove-strict`, **0 `assume`**), Linux-UABI-compatible operating system kernel written in the **Dew** programming language (`dew` / `dewdrop`, compiled with `--os=none --profile=kernel`, zero libc, zero garbage collector, zero hidden runtime allocations).

Every agent working in this repository MUST read and follow this document before editing any code.

---

## 1. Mission & Non-Negotiable Architecture

1. **Linux UABI Contract:** DewOS implements the stable Linux userspace ABI (`include/uapi/linux/*`) across `x86_64` (primary), `riscv64` (co-primary), and `aarch64` (Tier-2): syscalls, ELF64 loading & `AT_*` auxv, virtual memory (`mmap`/`mprotect`/`mremap`/`brk`/CoW), signals, `clone`/`clone3`/`futex`, VFS + `initramfs`/`tmpfs`/`devtmpfs`/`procfs`/`sysfs`/`ext2`/`ext4`, pipes/`epoll`/`eventfd`/`timerfd`/`signalfd`, TTY/PTY, sockets (`AF_UNIX`/`AF_INET`/`AF_INET6`/`AF_NETLINK`) + TCP/UDP/IP, capabilities/seccomp-cBPF/namespaces/cgroups v2, and VirtIO/NVMe/AHCI/PCIe/ACPI/DTB drivers. Out-of-tree binary Linux `.ko` modules are intentionally out of scope.
2. **The Three-Zone Verification Split (Golden Rule):**
   - **Zone 1 — Pure Verified Core (`kernel/00_uabi/*`, `kernel/05_core_math/*`, pure helpers in `20_mm..85_syscall`):** 100% safe Dew, **0 `unsafe`**, **0 raw pointers**, compiled & tested both natively under `dew test` and inside `--os=none --profile=kernel`. Carries hardened **P2–P4** `--prove-strict` proofs.
   - **Zone 2 — Audited Unsafe Hardware/Memory Shell (`10_arch/*/cpu.dew`, `paging.dew`, `20_mm/pmm_buddy.dew`, `uaccess.dew`, drivers):** Minimal LOC `unsafe` wrappers using nominal address domains from `stdlib/addr.dew` (`PhysAddr`, `VirtAddr`, `PageAddr`, `FrameId`, `DmaAddr`, `UserPtr<T>`, `MmioPtr<T>`, `PerCpuPtr<T>`). Every `unsafe` block/fn MUST carry a 5-part `// SAFETY:` block.
   - **Zone 3 — Minimal Trusted Assembly Shims (`kernel/10_arch/<isa>/*.S`, `linker.ld`):** Strictly limited to boot entry, trap/IRQ/syscall register save/restore, `context_switch`, FPU save/restore, `.dew_extable` fault-guarded usercopy, and privileged instructions not exposed by Dew's `OP_CPU_PRIV`. Target ceiling: `< 450 LOC` per ISA.
3. **Strict Monotonic Layering (`just check-layers`):**
   - Layers are strictly ordered `00_uabi -> 05_core_math -> 10_arch -> 15_sync -> 20_mm -> 30_time -> 40_sched -> 50_fs -> 60_drivers -> 70_net -> 80_security -> 85_syscall -> 90_init`.
   - `layer(caller) >= layer(callee)` is enforced mechanically. Lower layers NEVER reference symbols from higher layers. Architecture directories `10_arch/x86_64`, `10_arch/riscv64`, `10_arch/aarch64` NEVER reference each other.

---

## 2. Dewdrop Language & Kernel Compilation Rules

DewOS targets the self-hosted **Dewdrop** compiler (`dew`, `dewdrop`, `dewlink`, `dewtest`, `dewfmt`, `dewbug` on `PATH`, built from `../dewdrop`). Keep these strict Dew rules top of mind:

- **No `import` statements:** Files in a compilation unit share one flat scope.
  - Mark file-private helpers and constants with **`local fn`** / **`local const`**.
  - Prefix every public symbol with its subsystem tag: `uabi_`, `cm_`, `arch_`, `sync_`, `klog_`, `pmm_`, `slab_`, `vmm_`, `uaccess_`, `time_`, `sched_`, `sig_`, `futex_`, `vfs_`, `fd_`, `drv_`, `net_`, `sec_`, `sys_`.
- **Syntax traps to avoid:**
  - Separate struct/enum fields, constructors (`Vma::{ start: a; end: b }`), and patterns with **newlines or semicolons (`;`)**, NEVER commas.
  - Decorators ALWAYS use `#` (`#repr(C)`, `#repr(packed)`, `#repr(transparent)`, `#align(4096)`, `#section(".bss.page_tables")`, `#feature(...)`), NEVER `@`.
  - Zero implicit numeric promotions: suffix integer literals explicitly (`0u32`, `4096u64`, `1usize`, `-22i64`) and use explicit conversion intrinsics (`u64_from_u32`, `usize_from_u64`, etc.).
- **Kernel profile (`--os=none --profile=kernel`):**
  - Implies `freestanding;` and `--no-simd` (no FPU/XMM/YMM register pollution, zero `dd_*` runtime calls, zero libc).
  - Pure-core files (`00_uabi/`, `05_core_math/`) MUST omit top-level `freestanding;` so they compile identically in **both** host `dew test` and `--os=none --profile=kernel` builds!
  - Never use `Array<T>` or `String` inside kernel runtime code (only in pure-core host tests or proof specs where appropriate); kernel data uses `#repr(C)` structs, fixed arrays `[T; N]`, `static [mut]`, and caller-backed allocators (`stdlib/alloc_foundation.dew`).

---

## 3. Mandatory Spec-First Workflow

Before writing or modifying ANY subsystem:
1. Read [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) and [`docs/ROADMAP.md`](docs/ROADMAP.md).
2. Read the safety plans in [`docs/safety/`](docs/safety/SAFETY_PLAN.md) — especially [`SAFETY_PLAN.md`](docs/safety/SAFETY_PLAN.md), [`PROOF_HARDNESS_STANDARD.md`](docs/safety/PROOF_HARDNESS_STANDARD.md), [`UNSAFE_AUDIT_POLICY.md`](docs/safety/UNSAFE_AUDIT_POLICY.md), and [`LOCK_ORDERING.md`](docs/safety/LOCK_ORDERING.md).
3. Read the target subsystem's specification in [`docs/specs/`](docs/specs/00_SPEC_TEMPLATE.md).
4. Implement **in strict order**:
   1. UABI constants/structs in `kernel/00_uabi/` + verify with `just check-uabi`.
   2. Pure-core state machine & math in `kernel/05_core_math/` + P2–P4 `--prove-strict` proofs + P4 theorems in `kernel/05_core_math/proofs/`.
   3. Tier-0 host unit/property tests in `tests/unit/` (`just test-unit`).
   4. Thin audited `unsafe` shell in the target layer + Tier-1 simulated-hardware tests in `tests/sim/` (`just test-sim`).
   5. Tier-2 QEMU multi-arch boot/selftest (`just test-qemu`) and Tier-3 upstream test ratchet (`tests/upstream/`).
5. Run ALL local gates before committing or reporting completion.

---

## 4. Formal Verification (`--prove-strict`) & Proof Hardness Policy

- **100% `--prove-strict`, 0 `assume`:** Every `.dew` file in `kernel/` MUST pass `dew prove --prove-strict` with **zero `assume` statements**.
- **Zero Checkbox Proofs (enforced by `just audit-proofs`):**
  - `prove true`, `prove 1 == 1`, and unrelated tautologies are **BANNED**.
  - Pure functions (Zone 1) MUST carry **P2+ functional postconditions** (`returns(r => ...)`) tying output values/ranges/alignment/errno bounds to inputs.
  - Every `while`/`for` loop in kernel code MUST carry **P3 `invariant` + `decreases`** proving total termination on adversarial inputs (no infinite loops on malformed ELFs, symlinks, disk images, cBPF filters, or network packets).
  - Subsystem-wide invariants (buddy XOR involution, VMA pairwise disjointness, `access_ok` non-wraparound, `SIGKILL`/`SIGSTOP` unmaskability, cBPF forward-jump termination) MUST be proved as **P4 `lemma`/`proof` theorems** in `kernel/05_core_math/proofs/`.
- See [`docs/safety/PROOF_HARDNESS_STANDARD.md`](docs/safety/PROOF_HARDNESS_STANDARD.md) for exact rules and examples.

---

## 5. Unsafe, Lock Ordering, IRQ, & Uaccess Discipline

- **Structured `// SAFETY:` comments (enforced by `just audit-unsafe`):** Every `unsafe { ... }` block and `unsafe fn` MUST include a `// SAFETY:` comment documenting:
  1. `Validity/Bounds:` why the address/index is in-range and live
  2. `Alignment:` why alignment requirements hold
  3. `Aliasing:` why no data race or prohibited overlap occurs
  4. `Context:` IRQ/preemption & lock-rank state required
  5. `Proof:` which verified pure-core function/invariant establishes the precondition
- **Lock Ordering:** Acquire locks strictly in ascending rank order (`RANK_10` -> `RANK_95`) defined in [`docs/safety/LOCK_ORDERING.md`](docs/safety/LOCK_ORDERING.md). Never sleep or allocate while holding a spinlock or with IRQs disabled.
- **Userspace Boundary:** NEVER dereference a `UserPtr<T>` directly. Always validate with `uaccess_access_ok` and copy via `.dew_extable`-protected `uaccess_copy_from_user` / `uaccess_copy_to_user` (copy-once to prevent TOCTOU double-fetch; zero struct padding before copy-out).

---

## 6. Verification Gates (`justfile`)

Run these gates after every change:

```sh
just check-uabi       # Verify kernel/00_uabi/*.dew matches host Linux C headers (sizeof/offsetof/consts)
just check-layers     # Verify monotonic 00..90 layer DAG and zero cross-arch references
just prove-strict     # Formally verify 100% of kernel/ under --prove-strict (0 assume)
just audit-proofs     # Enforce Proof Hardness Tiers (ban vacuous/checkbox proofs)
just audit-unsafe     # Verify 5-point // SAFETY: blocks & unsafe LOC budgets
just audit-locks      # Static lock-rank ordering audit
just test-unit        # Tier 0: host-native dewtest pure-core & property tests
just test-sim         # Tier 1: host-native simulated-hardware kernel tests
just build-all        # Build build/dewos-x86_64.elf and build/dewos-riscv64.elf + check relocs & red-zone
just test-qemu        # Tier 2: QEMU boot & in-kernel selftests (when qemu-system-* installed)
just check-all        # Run all host-available Tier 0 + Tier 1 + ELF build & binary audits
```

---

## 7. Operational Hygiene

- Always wrap QEMU, GDB, or `dewbug` invocations in `timeout <N>s ...`.
- Never place loose `.dew` files or `dew.json` directly in `/tmp/` (use `mktemp -d` or `build/`).
- Never commit build artifacts (`build/` is gitignored).
- Do not modify `../dewdrop` directly from DewOS tasks unless explicitly coordinated with the Dewdrop compiler thread.
