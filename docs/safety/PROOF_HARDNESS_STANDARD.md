# DewOS Formal Verification & Proof Hardness Standard (`PROOF_HARDNESS_STANDARD.md`)

**Status:** Binding engineering policy (aligned with Dewdrop `310647b4` `--prove-strict`)
**Mechanical Enforcement:** `just prove-strict` (`dew prove --prove-strict`) and `tools/audit_proof_hardness.py` (`just audit-proofs`)
**Applies to:** 100% of `.dew` files under `kernel/`

---

## 1. Zero-`assume`, 100% `--prove-strict` Mandate

Dewdrop natively verifies Dew source code at compile time via its trusted linear proof-tape kernel (`proof_check.dew`, zero external proof assistants, fail-closed exit code `4` on `[UNDECIDED]`).

DewOS enforces two non-negotiable rules across **every** `.dew` file in `kernel/`:
1. **100% `--prove-strict` coverage:** Every concrete non-`spec` function in `kernel/` must discharge at least one non-vacuous formal proof obligation under `dew prove --prove-strict`.
2. **Zero `assume` statements (`0` allowed):** `assume <expr>` is **completely banned** in `kernel/`. Any `assume` triggers both a `--prove-strict` compiler failure (exit code `4`) and a `just audit-proofs` S0 violation.

> **Why a Hardness Standard Is Needed:** `--prove-strict` mechanically checks that every function has *some* verified obligation, but without a hardness policy an author could satisfy the compiler with a vacuous "checkbox proof" like `prove true` or `prove 1 == 1`. This standard — enforced by `tools/audit_proof_hardness.py` — **bans checkbox proofs** and specifies the exact mathematical strength required for every layer.

---

## 2. Proof Hardness Tiers (`P0`–`P4`)

| Tier | Name | Required Content | Where Permitted / Mandatory |
| --- | --- | --- | --- |
| **P0** | **Vacuous / Checkbox (BANNED)** | `prove true`, `prove 1 == 1`, `prove 0u64 == 0u64`, constant tautologies (`a == a`), or unrelated `sizeof`/`alignof` checks inside non-trivial pure functions | **BANNED everywhere in `kernel/`** (`just audit-proofs` hard failure). |
| **P1** | **Structural / ABI Layout** | Exact ABI sizes, alignments, struct offsets, flag-bit disjointness, and thin newtype representation invariants (e.g., `sizeof::<LinuxStat>() == 144usize`, `(PROT_READ & PROT_WRITE) == 0u32`) | Permitted **ONLY** in `kernel/00_uabi/` and trivial 1-line wrapper/accessors in Zone 2 shells. **Insufficient** for `05_core_math/`. |
| **P2** | **Functional Input-Output Contract** | `requires` preconditions + `returns(r => ...)` postconditions tying output values, ranges, alignment, overflow absence, or canonical errno bounds directly to function inputs | **MANDATORY** for all pure functions in `05_core_math/` and all pure helper functions in `10_arch..85_syscall`. |
| **P3** | **Loop Safety & Total Termination** | Every `while` / `for` loop carries BOTH `invariant <pure Bool>` (inductive state & index bounds) AND `decreases <pure Int>` (strictly decreasing non-negative termination measure) | **MANDATORY** for **EVERY** `while`/`for` loop anywhere in `kernel/` (prevents infinite loops on adversarial ELF/ext2/symlink/cBPF/packet inputs). |
| **P4** | **Subsystem Invariant Theorems** | Cross-function algebraic, relational, and state-machine soundness theorems expressed with `spec fn`, `lemma`, and `proof "..." { ... }` | **MANDATORY** in `kernel/05_core_math/proofs/` for every security/safety-critical subsystem algorithm. |

---

## 3. Concrete Dewdrop Proof Syntax Reference

Dewdrop formal verification uses **first-class statements** (NO `#` proof decorators, NO `result` keyword; semicolons or newlines separate statements):

### P2 — Functional `requires` + `returns(r => ...)` Contract
```dew
// Checked page-aligned range validation (no U64 wraparound, strictly below user limit)
pub fn cm_access_ok(addr: U64, len: U64, user_limit: U64) -> Bool {
    requires user_limit > 0u64 && user_limit <= 0x0000_8000_0000_0000u64;
    returns(ok => !ok || (addr < user_limit && len <= user_limit - addr));
    if addr >= user_limit {
        return false;
    }
    if len > user_limit - addr {
        return false;
    }
    true
}

// Canonical Linux negative errno postcondition
pub fn cm_validate_page_order(order: U32, max_order: U32) -> I64 {
    requires max_order <= 18u32;
    returns(r => r == 0i64 || (r < 0i64 && r >= -4095i64));
    if order > max_order {
        return -22i64; // -EINVAL
    }
    0i64
}
```

### P3 — Loop `invariant` + `decreases` Total Termination
Every loop in `kernel/` MUST bound its iteration count with a decreasing non-negative measure so malformed inputs cannot hang the kernel:
```dew
// Bounded bit-scan / population count over fixed-width descriptor bitmap
pub fn cm_count_free_bits(mask: U64, limit: U32) -> U32 {
    requires limit <= 64u32;
    returns(cnt => cnt <= limit);
    var i: U32 = 0u32;
    var cnt: U32 = 0u32;
    while i < limit {
        invariant i <= limit && cnt <= i;
        decreases limit - i;
        let bit = (mask >> u64_from_u32(i)) & 1u64;
        if bit != 0u64 {
            cnt = cnt + 1u32;
        }
        i = i + 1u32;
    }
    cnt
}
```
For loops walking linked structures or untrusted kernel/disk data (symlinks, ELF program headers, ext4 extent depth, IPv4/TCP options, cBPF instructions), include an explicit fuel/step cap (`MAX_SYMLINK_DEPTH = 40u32`, `MAX_PHDRS = 64u32`, `BPF_MAXINSNS = 4096u32`) and prove `decreases max_steps - steps`.

### P4 — Subsystem `spec fn`, `lemma`, and `proof` Theorems (`kernel/05_core_math/proofs/`)
Dewdrop supports proof-only `spec fn`, compositional `lemma`, `have`, `==>`, `<==>`, `by linear`, `by bitvec`, `by ring`, `by simp`, and bounded exhaustive `by bmc(N)`:

```dew
// Buddy allocator XOR involution & alignment theorem (by bitvec)
spec fn buddy_peer_idx(frame_idx: U64, order: U32) -> U64 {
    frame_idx ^ (1u64 << u64_from_u32(order))
}

lemma buddy_xor_involution(frame_idx: U64, order: U32) {
    requires order <= 18u32;
    let peer = buddy_peer_idx(frame_idx, order);
    prove buddy_peer_idx(peer, order) == frame_idx by bitvec;
}

// VMA non-overlap symmetry & containment (by linear)
spec fn vma_disjoint(a_start: U64, a_end: U64, b_start: U64, b_end: U64) -> Bool {
    a_end <= b_start || b_end <= a_start
}

lemma vma_split_disjoint(lo: U64, mid: U64, hi: U64) {
    requires lo < mid && mid < hi;
    prove vma_disjoint(lo, mid, mid, hi) by linear;
}

// Exhaustive bounded model check across all 64 signal numbers (by bmc)
lemma sigkill_sigstop_unmaskable(sig: U32, blocked: U64) {
    requires sig >= 1u32 && sig <= 64u32;
    let masked = cm_sigmask_sanitize(blocked);
    let kill_bit = 1u64 << 8u64;  // SIGKILL = 9 -> bit 8
    let stop_bit = 1u64 << 18u64; // SIGSTOP = 19 -> bit 18
    prove ((masked & kill_bit) == 0u64) && ((masked & stop_bit) == 0u64) by bmc(64);
}

proof "PTE W^X exclusivity holds across all valid flag combinations" {
    let pte_rx = cm_pte_encode(0x1000u64, false, true, false);
    let pte_rw = cm_pte_encode(0x1000u64, true, false, false);
    prove !cm_pte_is_wx(pte_rx) && !cm_pte_is_wx(pte_rw);
}
```

> **Note:** `spec fn`, `lemma`, and `proof` blocks emit **zero bytes** into kernel `.o` / `.elf` binaries when `--prove` is off, and zero dead runtime code when `--prove` is on.

---

## 4. `K_CORE` vs `K_EXT` Awareness

Dewdrop's linear kernel checker (`proof_check_tape_certify`) partitions verified proof facts into two trust classes:

1. **`K_CORE` (Kernel-Certified Facts — highest assurance, Pass-D eligible):**
   - Independently replayed and certified directly by the linear $O(\text{steps})$ kernel `proof_check.dew`:
     - `PF_CONST`, `POB_REQUIRES`-backed `PF_ASSUME_PRE`, `PF_BRANCH_REFINE`
     - 32-bit and 64-bit `PF_LOOP_INDUCT` and `PF_MEASURE_DEC`
     - `PF_IMPORT_CALL_FACT` (verified return summaries across calls)
     - Interval and relational `PF_ARITH_TRANSFER`, `PF_REL_INTRO`, `PF_REL_TRANS`, `PF_WEAKEN`, `PF_JOIN`, `PF_CASE_SPLIT`, `PF_POST_JOIN`, `PF_DISCHARGE`
   - **Optimizer benefit:** When building with `--prove`, strictly `K_CORE` facts flow into Dewdrop's Pass D (`proof_opt_bridge.dew`), safely eliding proven-redundant division-by-zero, overflow, and array-bounds guards in hot kernel paths (syscall dispatch, ring buffers, PTE walkers, slab indices) with zero trust in untrusted prover passes.
2. **`K_EXT` (Extended Producer Certificates — `by bmc(N)`, `by linear`, `by bitvec`, `by ring`, `by simp`, `PF_LEMMA_INST`):**
   - Verified by Dewdrop's tactic/BMC/lemma engines and structurally checked by `proof_check_tape_bound`, but **never exported to Pass D**.

### DewOS Engineering Guideline
- **Hot-path Zone-1 functions** (bitops, ring indexing, checked arithmetic, PTE indexing, FD slot bounds, buddy/slab bounds): Write `requires`/`returns`/`invariant`/`decreases` using linear/interval/relational predicates so Dewdrop certifies them in **`K_CORE`**, enabling verified zero-overhead guard elision.
- **P4 Subsystem Theorems (`kernel/05_core_math/proofs/`):** Freely use **`K_EXT`** (`by bitvec`, `by linear`, `by ring`, `by bmc(N)`, `lemma`, `spec fn`, `MathInt`, `Seq<T>`, `Set<T>`, `Map<K, V>`) to prove deep universal algebraic and state-machine invariants.

---

## 5. Mandatory P4 Theorem Catalog (`kernel/05_core_math/proofs/`)

Every core kernel subsystem MUST maintain P4 theorems covering its defining safety invariants:

| Subsystem | Required P4 Invariants |
| --- | --- |
| **Checked Arith & Align** | `align_down(x) <= x`, `align_down(x) % align == 0`, `align_up` overflow-to-`None`, `add_checked` exactness |
| **PMM Buddy Allocator** | Buddy XOR involution (`peer(peer(i, o), o) == i`), power-of-two order alignment, split/coalesce frame-count conservation |
| **VMM / Interval Tree** | VMA pairwise disjointness preserved by insert/split/merge, `mmap_min_addr` guard exclusion, canonical user/kernel address disjointness |
| **PTE Model (x86-64 / RV64 / AArch64)** | Strict W^X exclusivity (`!(writable && executable)`), frame address round-trip without clobbering permission bits, `USER` bit never set on kernel mappings |
| **Uaccess (`access_ok`)** | Zero wraparound (`addr + len >= addr`), `addr + len <= USER_LIMIT`, disjointness from kernel HHDM/text/vmalloc |
| **ELF64 Loader** | `p_offset + p_filesz` / `p_vaddr + p_memsz` non-overflow, `p_filesz <= p_memsz`, W^X segment check, bounded `e_phnum` termination |
| **Signals** | `SIGKILL` (9) and `SIGSTOP` (19) can never be masked or ignored; pending/blocked bitset disjointness |
| **FD Table & Ring Math** | Lowest-free FD monotonicity, `fd < max_fds`, ring-buffer head/tail wrap invariants (`count <= cap`) |
| **Seccomp-cBPF (M9)** | All jump targets strictly forward (`pc + 1 + jt < len`), bounded execution (`<= BPF_MAXINSNS`), valid return action |
| **FS & Net Parsers (M7–M8)** | Extent/indirect-block depth termination, packet header offset monotonic advance (`off <= pkt_len`), checksum/length non-underflow |

---

## 6. How `tools/audit_proof_hardness.py` Audits Compliance

`just audit-proofs` executes `tools/audit_proof_hardness.py` over `kernel/` and fails closed (non-zero exit) on any violation:

1. **Zero `assume` Scan:** Rejects any `assume` statement anywhere in `kernel/**/*.dew`.
2. **Banned Checkbox Pattern Detector (P0 Ban):**
   - Rejects `prove true`, `prove 1 == 1`, `prove 0 == 0`, `prove 0u32 == 0u32`, `prove 0u64 == 0u64`, `prove false == false`, and self-equality tautologies (`prove X == X` on literals/idents).
   - Rejects `sizeof::<...>()` / `alignof::<...>()` as the *sole* proof obligation inside any non-trivial function outside `00_uabi/` and 1-line transparent wrappers.
3. **Zone-1 P2 Functional Postcondition Gate:**
   - Every `pub fn` and non-trivial `local fn` in `kernel/05_core_math/` (excluding `proofs/` `lemma`/`spec fn`) MUST declare a `returns(ident => ...)` postcondition referencing `ident` in a non-trivial relational/boolean predicate (not `ident == ident`).
4. **Universal P3 Loop Termination Gate:**
   - Every `while` and `for` loop in `kernel/**/*.dew` MUST contain both `invariant` and `decreases` clauses at the top of the loop body.
5. **P4 Theorem Presence Check:**
   - Verifies that `kernel/05_core_math/proofs/` contains non-empty `lemma` and `proof` blocks corresponding to active core-math modules, all verified under `just prove-strict`.
6. **Zone-2 Shell Floor:**
   - Zone-2 `unsafe` wrapper functions in `10_arch..90_init` must carry at least a P1/P2 precondition/postcondition (`requires`/`returns`) or non-vacuous `prove` tying inputs/bounds (never a P0 tautology).

### Remediation When `just audit-proofs` Fails
- **Never weaken the audit script.**
- If a function's contract is hard to express in `--prove-strict`, decompose it: extract the arithmetic/bounds/state decision into a pure Zone-1 function with a clean `requires`/`returns` postcondition, prove its invariant in `05_core_math/proofs/`, and keep the Zone-2 shell thin.
