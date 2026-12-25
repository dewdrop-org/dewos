# Contributing to DewOS

Welcome! Whether you are a human systems engineer, a formal-verification enthusiast, or an AI agent (read [`GEMINI.md`](../GEMINI.md) first!), we'd love your help pushing DewOS toward full Linux UABI compatibility and self-hosting Dewdrop inside DewOS.

---

## 1. Where to Start

1. Read [`README.md`](../README.md), [`docs/PHILOSOPHY.md`](PHILOSOPHY.md), and [`docs/ARCHITECTURE.md`](ARCHITECTURE.md).
2. Run `just check-all` (and `just test-qemu` if you have QEMU installed) to confirm your environment is green.
3. Browse [`docs/ROADMAP.md`](ROADMAP.md) and [`docs/specs/`](specs/00_SPEC_TEMPLATE.md) to pick a subsystem or milestone task.
4. Before touching any code, read the safety policies in [`docs/safety/`](safety/SAFETY_PLAN.md) — especially:
   - [`PROOF_HARDNESS_STANDARD.md`](safety/PROOF_HARDNESS_STANDARD.md)
   - [`UNSAFE_AUDIT_POLICY.md`](safety/UNSAFE_AUDIT_POLICY.md)
   - [`LOCK_ORDERING.md`](safety/LOCK_ORDERING.md)

---

## 2. The Spec-First Implementation Order

Every new feature, syscall, or driver follows the same five-step rhythm:

1. **UABI (`kernel/00_uabi/`):** Add Linux constants and `#repr(C)` structs, and verify exact byte-for-byte parity against host Linux C headers with `just check-uabi`.
2. **Pure Verified Model (`kernel/05_core_math/`):** Implement the core math and state transitions in 100% safe Dew (0 `unsafe`, 0 raw pointers) with hardened `K_CORE` + `K_EXT` `returns(...)`, loop `invariant` + `decreases`, and universal P4 `lemma`s in `kernel/05_core_math/proofs/kernel_invariants.dew`.
3. **Host Unit & Property Tests (`tests/unit/`):** Exercise positive, boundary, and adversarial inputs natively via `just test-unit`.
4. **Thin Audited Hardware Shell (`10_arch/` .. `90_init/`):** Wire the verified Zone-1 model into the kernel layer with 5-point `// SAFETY:` comments, explicit pre-`unsafe` `prove <bounds>;`, and ascending lock ranks. Add simulated-hardware tests in `tests/sim/` (`just test-sim`).
5. **Hardware & Fuzz Verification:** Verify tri-arch ELF builds (`just build-all`), QEMU userspace boot (`just test-qemu`), and billion-scale fuzzers (`just fuzz`).

---

## 3. Coding & Proof Conventions

- **Flat scope:** Dew has no `import` statements. Mark file-private helpers `local fn` / `local const` and prefix public symbols with their layer/subsystem tag (`uabi_`, `cm_`, `arch_`, `sync_`, `klog_`, `pmm_`, `slab_`, `vmm_`, `uaccess_`, `time_`, `sched_`, `futex_`, `vfs_`, `fd_`, `drv_`, `net_`, `sec_`, `sys_`).
- **Delimiters & decorators:** Separate struct/enum fields and constructors with newlines or `;` (never commas). Decorators use `#` (`#repr(C)`, `#align(4096)`, `#section(...)`), never `@`.
- **Keep functions `<= 6` parameters** so all arguments stay in registers across `x86_64`, `riscv64`, and `aarch64`.
- **Never add `assume`**, never weaken a `returns(...)` contract, and never remove a runtime check unless `--prove-strict` proves it redundant *and* it does not guard untrusted or `static mut` data.
- **Never run `dewfmt` on `kernel/`** (it can reformat `prove (...)` syntax).
- **Never commit `build/` artifacts.**

---

## 4. Pull Request Checklist

Before opening a pull request, make sure all of the following pass cleanly:

```sh
just check-full   # UABI parity, layers, --prove-strict (all 3 ISAs, 0 assume),
                  # proof/unsafe/lock audits, unit+sim tests, ELF audits, tri-arch QEMU boot
just fuzz         # 5.46M exhaustive + 20B Zone-1 checks + 1B live KVM Ring-3 syscalls
```

---

## 5. License

By contributing to DewOS, you agree that your contributions are licensed under the **MIT + No Capture License (MITNC-1.1)** (`SPDX-License-Identifier: LicenseRef-MITNC-1.1`). See [`LICENSE`](../LICENSE).
