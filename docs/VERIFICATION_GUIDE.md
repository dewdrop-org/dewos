# Formal Verification Guide (Plain English)

DewOS is 100% formally verified under `dewdrop --prove-strict` with **zero `assume` statements**. This guide explains what that actually means, how the prover works, and how to write strong proofs that both harden security and optimize machine code.

---

## 1. What Does `--prove-strict` with `0 assume` Actually Prove?

When you run `just prove-strict`, the Dewdrop compiler analyzes every single function in `kernel/` across all three architectures (`x86_64`, `riscv64`, `aarch64`) and mathematically proves that for **all possible input values** (not just test cases!):

1. **Every `requires` precondition is satisfied at every call site.**
2. **Every `returns(...)` postcondition holds on every return path.**
3. **Every `prove ...` assertion holds** (including every memory-bounds proof right before an `unsafe` `raw_read`/`raw_write`).
4. **Every `while`/`for` loop maintains its `invariant` and strictly decreases its `decreases` metric** (proving total termination — no infinite loops on adversarial ELF headers, symlink chains, disk images, or cBPF programs).
5. **Every `lemma` and `proof` theorem holds universally** across the full 32-bit / 64-bit integer domain.
6. **Zero `assume` escape hatches exist** anywhere in `kernel/`.

---

## 2. How Dewdrop's Prover Works (`K_CORE`, `K_EXT`, and Pass D)

Dewdrop uses a two-tier verification architecture designed to keep the Trusted Computing Base (TCB) tiny:

| Engine | What It Proves | Compiler Impact |
|---|---|---|
| **`K_CORE`** (Linear & 64-bit Interval Kernel) | Unsigned/signed 64-bit bounds, inequalities, linear sums/differences, branch refinements, call-site postcondition imports (`PF_IMPORT_CALL_FACT`) | Feeds directly into **Pass D guard elision** (eliminating `OP_GUARD_ZERO` div-by-zero traps and redundant bounds/errno checks) |
| **`K_EXT`** (`by bitvec`, `by ring`, symbolic equalities) | Exact bitwise masks, shifts, XOR involutions, PTE field non-interference, W^X bit predicates, modular arithmetic | Certifies deep bit-level security and algebraic invariants |

### Real Example: Proof-Driven Optimization in Action

Look at `kernel/85_syscall/dispatch.dew`:
- Every syscall handler (`sys_handle_read`, `sys_handle_write`, `sys_handle_mmap`, `sys_handle_clock_gettime`, etc.) declares a `K_CORE` postcondition such as `returns(r => r >= -4095i64 && r <= 64i64)`.
- `sys_dispatch` inherits those bounds and exports `returns(r => r >= -4095i64)`.
- `k_syscall_entry` calls `sys_dispatch` and imports `res >= -4095i64` via `PF_IMPORT_CALL_FACT` — so it needs **zero runtime errno clamping**, compiling straight to `callq sys_dispatch` + epilogue!
- Similarly, in `sys_handle_clock_gettime`, dividing by `SYS_NSEC_PER_SEC = 1_000_000_000u64` is proven non-zero in `K_CORE`, so Pass D emits a bare `divq %rcx` with zero `OP_GUARD_ZERO` check and zero `numeric_trap` dependency.

---

## 3. Proof Hardness Tiers (P1 – P4)

Not all proofs are created equal. `returns(r => r <= U64_MAX_VAL)` passes a naive verifier, yet proves nothing! DewOS enforces **four Proof Hardness Tiers** (detailed in [`docs/safety/PROOF_HARDNESS_STANDARD.md`](safety/PROOF_HARDNESS_STANDARD.md) and checked mechanically by [`tools/audit_proof_hardness.py`](../tools/audit_proof_hardness.py)):

- **P1 — Layout & Constant Integrity (`kernel/00_uabi/`):**
  Proves `sizeof`, `alignof`, `offsetof` of every Linux UABI struct (`Elf64Ehdr`, `Elf64Phdr`, `UabiStatX86_64`, `UabiTimespec`), bit-flag disjointness (`PROT_READ`/`WRITE`/`EXEC`), and syscall constant distinctness — cross-checked against host `/usr/include/linux/*` headers (`just check-uabi`).
- **P2 — Functional Postconditions (`returns(...)`):**
  Every pure Zone-1 function and hot Zone-2 API must tie its output value, range, alignment, or errno set directly to its inputs. Today DewOS carries **589 `returns(...)` contracts** across the kernel.
- **P3 — Loop Termination & Preservation (`invariant` + `decreases`):**
  Every single loop in `kernel/` (`155` loops across all 13 layers) carries a top-level `invariant` and `decreases` expression. `audit_proof_hardness.py` parses brace depth character-by-character so hidden or vacuous invariants are rejected automatically.
- **P4 — Universal Subsystem Theorems (`kernel/05_core_math/proofs/kernel_invariants.dew`):**
  **41 universal `lemma`s** prove end-to-end kernel invariants across the full input space, including:
  - Physical buddy allocator XOR involution & `order -> pages -> order` round-trip
  - x86-64, RISC-V Sv39, and AArch64 PTE address/flag round-trips and W^X exclusion
  - `SIGKILL`/`SIGSTOP` unmaskability across block, unblock, and sanitize masks
  - Strict `uaccess` non-NULL (`mmap_min_addr`) and non-wraparound below kernel base
  - VMA split disjointness and strict ordering
  - cBPF forward-jump termination (`pc + jt + 2 <= prog_len`) and zero-division safety
  - POSIX DAC & capability non-escalation (`CAP_DAC_READ_SEARCH` never grants write)
  - `epoll` mandatory `EPOLLERR | EPOLLHUP` delivery
  - Cgroup v2 charge/uncharge conservation
  - Scheduler task-state non-resurrection (`ZOMBIE` cannot return to `RUNNING`)
  - RFC 1071 IPv4 checksum folding, PCIe ECAM alignment/bounds, FDT non-overlap, and ext2/ext4 extent depth bounds

---

## 4. Practical Tips for Writing Strong Dew Proofs

1. **Split `K_CORE` and `K_EXT` into separate `returns(...)` clauses:**
   ```dew
   // GOOD: First clause stays pure K_CORE for callers & Pass D;
   //       second clause proves exact bitwise equality in K_EXT.
   returns(p => p <= X86_PTE_ADDR_MASK)
   returns(p => p == (pte & X86_PTE_ADDR_MASK))
   ```
2. **Use `<==>` for biconditional Boolean validators:**
   Keep `returns(ok => !ok || P)` as the first clause (so caller `if valid(...)` refines parameters cleanly), and add `returns(ok => ok <==> (...))` as the second clause using explicit `if !cond { return false; } ... true`.
3. **Keep an explicit `prove <bounds>;` directly above every `unsafe` memory access:**
   Even when a loop invariant or callee contract already implies the bound, an explicit `prove idx < TABLE_LEN;` right above `unsafe { raw_write(...) }` makes the safety argument locally auditable by both humans and the prover.
4. **Never remove a check guarding untrusted or `static mut` data:**
   Values read from userspace, MMIO, DTB, ELF, ext2, or `static mut` tables can be adversarial or corrupted — always validate them explicitly and fail closed!
