# Spec 17: Process Credentials, POSIX Capabilities, `NO_NEW_PRIVS`, & `seccomp` (Verified cBPF)

---

## 1. Subsystem ID, Layer, & Dependencies

| Field | Value |
| --- | --- |
| **Subsystem ID** | `SPEC-17` — `security_creds_caps_seccomp` |
| **Layer** | `80_security` (DAC credentials, POSIX capabilities, privilege latches, & seccomp-cBPF sandboxing) |
| **Public Symbol Prefix** | `sec_`, `cred_`, `cap_`, `seccomp_`, `cbpf_` (file-private: `local fn` / `local const`) |
| **Allowed Callee Layers** | `00_uabi`, `05_core_math`, `10_arch`, `15_sync`, `20_mm`, `30_time`, `40_sched`, `50_fs`, `60_drivers`, `70_net` (registers security hook tables into `40_sched`/`50_fs`/`70_net` at boot so lower layers never statically call `80_security`!) |
| **Forbidden Dependencies** | `85_syscall`, `90_init` |
| **Target Milestone** | **M9** (Full Linux credentials, capabilities, `PR_SET_NO_NEW_PRIVS`, `seccomp` strict & cBPF filter mode), with baseline `Cred` struct initialized for PID 1 since **M2/M3** |

### File Map
- `kernel/00_uabi/security_abi.dew` — `CapUserHeader`, `CapUserData`, `SeccompData` (`64` bytes), `SockFilter` (`8` bytes), `SockFprog` (`16` bytes), `CAP_*` (`0..40`), `SECCOMP_SET_MODE_*`, `SECCOMP_FILTER_FLAG_*`, `SECCOMP_RET_*`, `AUDIT_ARCH_X86_64 (0xC000003E)`, `AUDIT_ARCH_RISCV64 (0xC00000F3)`, `AUDIT_ARCH_AARCH64 (0xC00000B7)`, `BPF_*` classic opcodes, `PR_*` capability/no_new_privs constants
- `kernel/05_core_math/cred_cap_model.dew` — Pure verified `setuid`/`setreuid`/`setresuid`/`setfsuid` & GID transition state machine, POSIX capability 64-bit bitmask transformations on `setuid` (`0 -> non-0`) and `execve` (file caps + ambient + bounding + `NO_NEW_PRIVS`), `capset` permission validator
- `kernel/05_core_math/cbpf_model.dew` — Pure verified cBPF static verifier (`cm_cbpf_verify`: instruction allowlist, strict forward-jump bounds, scratch `M[0..15]` init-before-read, `SeccompData` 4-byte aligned offset `< 64`, `BPF_DIV`/`BPF_MOD` zero-divisor check, guaranteed `BPF_RET` termination) AND pure verified cBPF evaluator (`cm_cbpf_eval`), plus multi-filter lowest-precedence composer (`cm_seccomp_compose_action`)
- `kernel/05_core_math/proofs/security_proofs.dew` — P4 theorems (**cBPF total termination in `<= len` steps**, **cBPF zero div-by-zero & zero OOB load/store**, **`NO_NEW_PRIVS` irreversibility & privilege-escalation impossibility**, **capability `effective <= permitted` & `ambient <= (permitted & inheritable)` invariants**)
- `kernel/80_security/creds_caps.dew` — Immutable copy-on-write refcounted `Cred` objects, UID/GID syscalls, `getgroups`/`setgroups`, `capget`/`capset`, `prctl` cap/keepcaps/no_new_privs handlers, `execve` credential commit
- `kernel/80_security/seccomp.dew` — Immutable refcounted `SeccompFilter` chains, `seccomp(2)` (`STRICT`, `FILTER`, `GET_ACTION_AVAIL`, `GET_NOTIF_SIZES`), `prctl(PR_SET_SECCOMP/PR_GET_SECCOMP)`, `SECCOMP_FILTER_FLAG_TSYNC` cross-thread atomic sync, `SECCOMP_RET_USER_NOTIF` listener FD, syscall entry hook
- `tests/unit/test_cred_cap_model.dew`, `tests/unit/test_cbpf_model.dew`
- `tests/sim/test_security_sim.dew`

---

## 2. Linux UABI Contract

### 2.1 Syscalls (x86-64 / `asm-generic` RV64 & AArch64)

| Syscall | x86-64 `#` | Generic `#` | Semantics & Rules |
| --- | ---: | ---: | --- |
| `getuid`/`geteuid`/`getgid`/`getegid` | `102`/`107`/`104`/`108` | `174`/`175`/`176`/`177` | Never fail; mapped through caller's user namespace (Spec 18) |
| `setuid`/`setgid` | `105` / `106` | `146` / `144` | Privileged (`CAP_SETUID`): sets `ruid=euid=suid=fsuid=uid`; unprivileged: sets `euid=fsuid=uid` iff `uid in {ruid, suid}`, else `-EPERM` |
| `setreuid`/`setregid` | `113` / `114` | `145` / `143` | `-1` leaves field unchanged; updates `suid` if `ruid != -1` or `euid` changed from old `ruid` |
| `setresuid`/`setresgid` | `117` / `119` | `147` / `149` | Exact atomic transition of `(ruid, euid, suid)` + `fsuid = new_euid`; unprivileged allows any value in `{old_ruid, old_euid, old_suid}` |
| `getresuid`/`getresgid` | `118` / `120` | `148` / `150` | Writes 3 `U32`s to userspace |
| `setfsuid`/`setfsgid` | `122` / `123` | `151` / `152` | Always returns **previous** `fsuid`/`fsgid` (never returns `-EPERM`!) |
| `getgroups`/`setgroups` | `115` / `116` | `158` / `159` | `size == 0` returns count; `setgroups` requires `CAP_SETGID` and `size <= NGROUPS_MAX (65536)` (subject to `/proc/[pid]/setgroups` deny in userns) |
| `capget`/`capset` | `125` / `126` | `90` / `91` | Supports `_LINUX_CAPABILITY_VERSION_3 (0x20080522)` (2× `CapUserData` = 64 bits); unknown version writes `VERSION_3` back & returns `-EINVAL` (or `0` on `capget` with `datap == NULL`) |
| `prctl` (sec subset) | `157` | `167` | `PR_GET_KEEPCAPS(7)`, `PR_SET_KEEPCAPS(8)`, `PR_CAPBSET_READ(23)`, `PR_CAPBSET_DROP(24)`, `PR_GET_SECUREBITS(27)`, `PR_SET_SECUREBITS(28)`, `PR_SET_NO_NEW_PRIVS(38)`, `PR_GET_NO_NEW_PRIVS(39)`, `PR_CAP_AMBIENT(47)` (`IS_SET`/`RAISE`/`LOWER`/`CLEAR_ALL`), `PR_GET_SECCOMP(21)`, `PR_SET_SECCOMP(22)` |
| `seccomp` | `317` | `277` | `SECCOMP_SET_MODE_STRICT(0)`, `SECCOMP_SET_MODE_FILTER(1)`, `SECCOMP_GET_ACTION_AVAIL(2)`, `SECCOMP_GET_NOTIF_SIZES(3)` |

### 2.2 Exact `#repr(C)` UABI Structs (`kernel/00_uabi/security_abi.dew`)

```dew
#repr(C)
pub struct SeccompData {
    nr: I32;
    arch: U32;                 // AUDIT_ARCH_X86_64 / RISCV64 / AARCH64
    instruction_pointer: U64;
    args: [U64; 6];
} // sizeof == 64usize, alignof == 8usize

#repr(C)
pub struct SockFilter {
    code: U16;
    jt: U8;
    jf: U8;
    k: U32;
} // sizeof == 8usize, alignof == 4usize

#repr(C)
pub struct SockFprog {
    len: U16;                  // 1 <= len <= BPF_MAXINSNS (4096)
    pad: [U8; 6];
    filter: USize;             // UserPtr<SockFilter>
} // sizeof == 16usize, alignof == 8usize

#repr(C)
pub struct CapUserHeader {
    version: U32;
    pid: I32;
} // sizeof == 8usize

#repr(C)
pub struct CapUserData {
    effective: U32;
    permitted: U32;
    inheritable: U32;
} // sizeof == 12usize (2 elements = 24 bytes for VERSION_3)
```

### 2.3 Seccomp Action Precedence & Filter Loading Rules
- **Unprivileged Filter Install Requirement:** `SECCOMP_SET_MODE_FILTER` requires EITHER `task.no_new_privs == true` OR `CAP_SYS_ADMIN` in current user namespace; otherwise returns `-EACCES`.
- **Action Precedence (Lowest `action & SECCOMP_RET_ACTION_FULL` wins across stacked filters):**
  1. `SECCOMP_RET_KILL_PROCESS (0x8000_0000)` — terminates entire thread group immediately with `SIGSYS` (uncatchable).
  2. `SECCOMP_RET_KILL_THREAD (0x0000_0000)` — terminates calling thread immediately with `SIGSYS` (uncatchable).
  3. `SECCOMP_RET_TRAP (0x0003_0000)` — delivers synchronous `SIGSYS` with `si_code = SYS_SECCOMP`, `si_syscall = nr`, `si_arch = arch`, `si_errno = data`, `si_call_addr = ip`.
  4. `SECCOMP_RET_ERRNO (0x0005_0000)` — skips syscall and returns `-(data & 0x0FFF)` (or `0` if `data == 0`).
  5. `SECCOMP_RET_USER_NOTIF (0x7FC0_0000)` — forwards to supervisor FD (`SECCOMP_IOCTL_NOTIF_RECV/SEND`).
  6. `SECCOMP_RET_TRACE (0x7FF0_0000)` — notifies ptrace tracer (`PTRACE_EVENT_SECCOMP`), or `-ENOSYS` if no tracer.
  7. `SECCOMP_RET_LOG (0x7FFC_0000)` — logs audit message and allows syscall.
  8. `SECCOMP_RET_ALLOW (0x7FFF_0000)` — allows syscall.
  - Note: `KILL_PROCESS (0x8000_0000)` is special-cased as highest severity (wins over `KILL_THREAD (0x0000_0000)` per Linux `seccomp_run_filters`!), and any unknown return action defaults to `SECCOMP_RET_KILL_PROCESS` (fail-closed!).

---

## 3. Zone-1 Pure-Core Design

### 3.1 `cred_cap_model.dew`
- **`CredState`:** `(ruid, euid, suid, fsuid, rgid, egid, sgid, fsgid: U32; cap_inh, cap_prm, cap_eff, cap_bnd, cap_amb: U64; securebits: U32; no_new_privs: Bool; keepcaps: Bool)`.
- **Core Invariant Predicate (`spec fn cm_cred_inv(c: CredState) -> Bool`):**
  - `(c.cap_eff & !c.cap_prm) == 0u64` (effective is always a subset of permitted).
  - `(c.cap_amb & !(c.cap_prm & c.cap_inh)) == 0u64` (ambient is always a subset of `permitted & inheritable`).
  - Unused capability bits above `CAP_LAST_CAP (40)` are always `0` (`(mask & !CAP_VALID_MASK) == 0u64`).
- **`cm_cred_setresuid(c, r, e, s)`:** Validates privileges, updates UIDs, clears `cap_eff` (and `cap_prm`/`cap_amb` if transitioning all of `r/e/s` from `0` to non-`0` without `keepcaps`), preserving `cm_cred_inv`.
- **`cm_cred_exec_transform(c, file_suid, file_sgid, fcap_prm, fcap_inh, fcap_eff_bit, nosuid_mnt)`:** Implements exact Linux `capabilities(7)` equations:
  - If `c.no_new_privs || nosuid_mnt`: suppresses `file_suid`, `file_sgid`, and file capabilities (`fcap_* = 0`).
  - `P'(ambient) = (file_is_privileged ? 0 : P(ambient))`
  - `P'(permitted) = (P(inheritable) & F(inheritable)) | (F(permitted) & P(bounding)) | P'(ambient)`
  - `P'(effective) = F(effective) ? P'(permitted) : P'(ambient)`
  - Preserves `cm_cred_inv` unconditionally!

### 3.2 `cbpf_model.dew`
- **Verified Static cBPF Verifier (`cm_cbpf_verify(insns: Ref<[SockFilter; 4096]>, len: U16) -> I32`):**
  - Requires `1 <= len <= 4096`.
  - Tracks initialized scratch register bitmap `m_init: U16` (strictly conservative join across forward branches, or DewOS kernel zeroes `M[0..15] = 0` at entry AND verifies every `M[k]` index `< 16` — zeroing `M[0..15]` matches Linux `seccomp_check_filter` + eliminates any uninitialized-stack leak!).
  - Single forward linear pass `pc = 0 .. len - 1`:
    - **Allowed Opcodes Only:** `BPF_LD|BPF_W|BPF_ABS` (`k < 64 && (k & 3) == 0`), `BPF_LD|BPF_W|BPF_LEN`, `BPF_LD|BPF_IMM`, `BPF_LD|BPF_MEM` (`k < 16`), `BPF_LDX|BPF_W|BPF_IMM`, `BPF_LDX|BPF_W|BPF_MEM` (`k < 16`), `BPF_LDX|BPF_W|BPF_LEN`, `BPF_ST`/`BPF_STX` (`k < 16`), `BPF_ALU` (`ADD`/`SUB`/`MUL`/`DIV`/`OR`/`AND`/`LSH`/`RSH`/`NEG`/`MOD`/`XOR` with `BPF_K` or `BPF_X`), `BPF_JMP` (`JA`/`JEQ`/`JGT`/`JGE`/`JSET`), `BPF_RET` (`BPF_K`/`BPF_A`), `BPF_MISC` (`TAX`/`TXA`). Any other opcode (e.g., `BPF_LD|BPF_IND`, `BPF_MSH`, packet extensions) -> `-EINVAL`!
    - **Strict Forward Jumps:** For `BPF_JMP|BPF_JA`: `pc + 1 + k < len` (with overflow check `k < len - 1 - pc`). For conditional jumps: `pc + 1 + jt < len` AND `pc + 1 + jf < len`. **Backward jumps are syntactically impossible!**
    - **Zero-Div Rejection:** `BPF_ALU|BPF_DIV|BPF_K` and `BPF_ALU|BPF_MOD|BPF_K` with `k == 0` -> `-EINVAL`.
    - **Shift Width Check:** `BPF_LSH`/`BPF_RSH` with `BPF_K` and `k >= 32` -> `-EINVAL`; with `BPF_X`, shifts mask or return `0` when `X >= 32` per Linux cBPF spec (zero UB!).
    - **Mandatory Terminator:** Final instruction `insns[len - 1]` MUST be `BPF_RET|BPF_K` or `BPF_RET|BPF_A`.
- **Verified Pure Interpreter (`cm_cbpf_eval(insns, len, data: Ref<SeccompData>) -> U32`):**
  - Loop `invariant pc < len`; on every non-`RET` step, `next_pc >= pc + 1` (strictly increasing!), so `decreases (len as U32) - (pc as U32)` proves **100% total termination in at most `len <= 4096` instructions**!
  - Runtime `BPF_DIV|BPF_X` / `BPF_MOD|BPF_X` checks `if x == 0u32 { return SECCOMP_RET_KILL_PROCESS; }`.

---

## 4. Zone-2 / Zone-3 Unsafe Shell & Hardware Interface

- **Immutable Copy-on-Write `Cred` (`kernel/80_security/creds_caps.dew`):**
  - Each `Task` holds an atomic pointer to an immutable `Cred` struct (`cred_refcount: AtomicU32`). Reading credentials (`getuid`, DAC check, capability check) is lock-free / RCU-safe (`cred = task.cred`).
  - Mutating credentials (`setuid`, `capset`, `execve`) allocates a new `Cred` from `slab_cred_cache`, validates & populates via Zone-1 `cred_cap_model.dew`, publishes atomically (`atomic_store_release`), and decrements old `Cred` refcount (freeing via QSBR RCU).
- **Immutable Linked `SeccompFilter` Chain (`kernel/80_security/seccomp.dew`):**
  - Installing a filter copies `SockFprog` + `len * 8` bytes **once** via `uaccess_copy_from_user` into a newly allocated kernel buffer (zero TOCTOU!), runs `cm_cbpf_verify`, freezes the filter as read-only (`refcount = 1`), and prepends it to `task.seccomp.filter` (forked children increment refcount in `O(1)` without copying bytecode!).
  - **Total Chain Budget:** Capped at `MAX_INSNS_PER_PATH = 32768` total instructions (including `4` penalty per filter, matching Linux) -> exceeding returns `-ENOMEM` (prevents filter-chain CPU DoS!).
- **Syscall Fast-Path Hook:** Called at Layer-85 syscall entry (`sys_dispatch`) BEFORE invoking any syscall handler: populates stack `SeccompData` (`nr`, arch `AUDIT_ARCH_*`, user `rip`/`sepc`, `args[0..5]`) and runs `seccomp_evaluate_current(&data)`.
- **Unsafe LOC Budget for `80_security/{creds_caps,seccomp}.dew`:** `<= 120` unsafe LOC total.
- **5-Point `// SAFETY:` Block Example (Seccomp filter install):**
  ```dew
  // SAFETY:
  // 1. Validity/Bounds: prog.len in 1..=4096; slab/vmalloc buffer allocated for prog.len * 8 bytes; uaccess_copy_from_user verified.
  // 2. Alignment: SockFilter buffer 8-byte aligned >= alignof::<SockFilter>() (4).
  // 3. Aliasing: Newly allocated buffer exclusively owned until cm_cbpf_verify succeeds, then frozen immutable.
  // 4. Context: Process syscall context, IRQs enabled, no spinlock held during uaccess or verification.
  // 5. Proof: cm_cbpf_verify proves every pc, jump target, M[k], and SeccompData offset is in-bounds (K_CORE).
  ```
- **Zone-3 Assembly:** Zero `.S` changes.

---

## 5. Concurrency, Lock Ranks, & IRQ Matrix

| Lock | Type | Canonical Rank | Protects | Ordering Rule |
| --- | --- | --- | --- | --- |
| `task->cred_guard_mutex` / `seccomp_notif_lock` | `Mutex` | `LOCK_RANK_SECCOMP_CRED` (`45`) | Serializes `execve` credential commit against `ptrace_attach`, `TSYNC` filter install, & `SECCOMP_RET_USER_NOTIF` queue | Sleepable security lock (`< 50`); strictly before `LOCK_RANK_TASK_PID` (`62`) & `LOCK_RANK_SIGNAL` (`65`) |
| `task_sig_lock` | `SpinLockIrq` | `LOCK_RANK_SIGNAL` (`65`) | `SECCOMP_FILTER_FLAG_TSYNC` atomic install across all sibling threads in thread group + `SIGSYS` delivery | Acquired after `LOCK_RANK_SECCOMP_CRED` (`45`) & `LOCK_RANK_TASK_PID` (`62`) |

- **Lock-Free Fast Paths:**
  - `cred_current_has_cap(cap)` and `seccomp_run_filters(&data)` acquire **zero locks** (both `Cred` and `SeccompFilter` chains are immutable once published and reclaimed via QSBR RCU).
- **IRQ Context Matrix:**
  - All `80_security` syscalls and hooks run strictly in **Process/Syscall** context (`HardIRQ`/`SoftIRQ`/`NMI` forbidden).

---

## 6. Hardened `--prove-strict` Obligations Table

| Target Symbol / Unit | Tier | Contract / Invariant / Theorem | `K_CORE` / Pass-D |
| --- | --- | --- | --- |
| `cm_cred_setresuid` | **P2** | `requires cm_cred_inv(c)`; `returns(r => r.err != 0 \|\| cm_cred_inv(r.cred))` | `K_CORE` |
| `cm_cred_exec_transform` | **P2** | `requires cm_cred_inv(c)`; `returns(c2 => cm_cred_inv(c2) && (c.no_new_privs ==> (c2.no_new_privs && c2.euid == c.euid && (c2.cap_prm & !c.cap_prm) == 0u64)))` | `K_CORE` |
| `cm_cbpf_verify` | **P2 + P3** | `requires len >= 1u16 && len <= 4096u16`; loop `invariant pc <= len`; `decreases (len as U32) - (pc as U32)`; proves every jump target `< len`, every `M[k]` has `k < 16`, every `LD_ABS` has `k < 64 && (k & 3) == 0`, no `DIV/MOD` by `K == 0`, and `insns[len-1]` is `BPF_RET` | `K_CORE` |
| `cm_cbpf_eval` | **P2 + P3** | `requires cm_cbpf_is_verified(insns, len)`; loop `invariant pc < len`; `decreases (len as U32) - (pc as U32)` | `K_CORE` (elides instruction, `M[16]`, & `SeccompData` bounds checks!) |
| `cm_seccomp_compose_action` | **P2** | Proves `KILL_PROCESS` dominates all actions, `KILL_THREAD` dominates `TRAP`/`ERRNO`/`ALLOW`, and `ALLOW` is identity | `K_CORE` |
| `security_proofs.dew`: `lemma_cbpf_always_terminates` | **P4** | Formal proof that any filter passing `cm_cbpf_verify` terminates in `<= len <= 4096` steps on ALL 2^512 possible `SeccompData` inputs | Theorem (`0 assume`) |
| `security_proofs.dew`: `lemma_cbpf_zero_div_impossible` | **P4** | Proves `cm_cbpf_eval` never executes hardware division by zero (neither via `BPF_K` nor `BPF_X`) | Theorem (`0 assume`) |
| `security_proofs.dew`: `lemma_no_new_privs_monotone` | **P4** | Proves once `no_new_privs == true`, no `setuid`/`capset`/`prctl`/`execve` transition can clear it or raise `cap_prm` | Theorem (`0 assume`) |
| `security_proofs.dew`: `lemma_cap_subset_invariant` | **P4** | Proves `effective <= permitted` and `ambient <= (permitted & inheritable)` across every credential syscall | Theorem (`0 assume`) |

---

## 7. Adversarial Edge Cases & Failure Modes

1. **Seccomp Architecture Confusion Attack (`AUDIT_ARCH_*`):** A process on x86-64 (or compat) tries invoking a different arch/ABI; `SeccompData.arch` is always populated accurately from the hardware trap frame so filters checking `arch == AUDIT_ARCH_X86_64` / `AUDIT_ARCH_RISCV64` cannot be bypassed.
2. **cBPF Backward Jump / Integer-Overflow Jump (`pc + 1 + jt` wraps `U16`/`U32`):** Arithmetic uses `U32` addition `pc + 1 + jt` compared against `len <= 4096` (no wrap possible); `BPF_JA` checks `k < len - 1 - pc` before adding.
3. **cBPF `BPF_DIV | BPF_X` with `X == 0`:** Static verifier allows `DIV|X` (since `X` is dynamic), and interpreter explicitly guards `if x == 0u32 { return SECCOMP_RET_KILL_PROCESS; }` — never triggers kernel `#DE` divide-error trap!
4. **cBPF Unaligned / Out-of-Bounds `SeccompData` Load:** `k = 62` or `k = 64` or `k = 0xFFFF_FFFC` rejected at load time with `-EINVAL`.
5. **TOCTOU Filter Rewrite:** Userspace thread overwrites `SockFilter` array from another thread while `seccomp(SECCOMP_SET_MODE_FILTER)` is verifying -> impossible because DewOS copies the entire bytecode array into private kernel memory **before** calling `cm_cbpf_verify`.
6. **Filter Bypass via `SECCOMP_FILTER_FLAG_TSYNC` Race:** `TSYNC` locks `task_sig_lock` across the entire thread group; if any sibling thread already has a divergent filter chain not an ancestor of caller's filter, returns that sibling's `tid > 0` without partially applying the filter!
7. **Setuid-`execve` + `ptrace` Privilege Escalation:** `cred_guard_mutex` (`LOCK_RANK_SECCOMP_CRED = 45`) serializes `execve` and `ptrace`; if a process is being traced by an unprivileged tracer (or has `no_new_privs`), `execve` suppresses setuid/setgid/file-caps identically to Linux.
8. **`SIGSYS` Ignored or Blocked on `SECCOMP_RET_TRAP`:** Like Linux, `SECCOMP_RET_TRAP` forces `SIGSYS` delivery even if masked or ignored (killing the process with `SIGSYS` if handler is `SIG_IGN`/`SIG_DFL` or blocked).

---

## 8. Multi-Tier & Upstream Test Matrix

- **Tier 0 (`tests/unit/` — `just test-unit`):**
  - `test_cred_cap_model.dew`: complete matrix of `setuid`/`setreuid`/`setresuid`/`setfsuid`, `keepcaps`, `NO_NEW_PRIVS`, `execve` capability equations, bounding/ambient drop/raise rules.
  - `test_cbpf_model.dew`: valid filters (Chrome/Docker/systemd-style syscall allowlists), plus 300 adversarial filters (jump-out-of-bounds, `BPF_JA` wrap `0xFFFF_FFFF`, `DIV/0`, `MOD/0`, `X == 0` runtime kill, unaligned `LD_ABS`, missing `BPF_RET`, `len == 0`, `len == 4097`, unknown opcodes, stacked filter precedence).
- **Tier 1 (`tests/sim/test_security_sim.dew` — `just test-sim`):**
  - Simulated multi-threaded `TSYNC`, `SECCOMP_RET_TRAP` (`siginfo_t` inspection), `SECCOMP_RET_ERRNO`, `SECCOMP_RET_KILL_PROCESS` vs `KILL_THREAD`, `SECCOMP_RET_USER_NOTIF`, and `capset`/`setresuid` privilege drop.
- **Tier 2 (QEMU x86-64 & riscv64 `just test-qemu`):**
  - Real Ring-3 / U-mode ELF binaries installing seccomp filters (verifying `AUDIT_ARCH_X86_64` and `AUDIT_ARCH_RISCV64`), catching `SIGSYS` via `SA_SIGINFO`, and verifying `SECCOMP_RET_KILL_PROCESS` terminates multi-threaded group cleanly.
- **Tier 3 (Upstream Conformance Suites — Milestone M9/M11):**
  - **Linux `kselftest`:** `tools/testing/selftests/seccomp/seccomp_bpf` (the gold-standard 90+ case Linux seccomp test suite!), `tools/testing/selftests/capabilities/test_execve`.
  - **gVisor `test/syscalls/linux/`:** `uidgid_test`, `capget_test`, `prctl_setuid_test`, `seccomp_test`.
  - **LTP:** `syscalls/setuid*`, `setresuid*`, `capget*`, `capset*`, `prctl01..10`, `seccomp01`, `cve` privilege-escalation regression tests.

---

## 9. Exit Gate Checklist

- [ ] `kernel/00_uabi/security_abi.dew` verified by `just check-uabi` on `x86_64` and `riscv64`.
- [ ] `just check-layers` passes cleanly (zero upward calls from lower layers into `80_security`).
- [ ] `just prove-strict` verifies `cred_cap_model.dew`, `cbpf_model.dew`, `security_proofs.dew`, and `80_security/{creds_caps,seccomp}.dew` with **0 `assume`**.
- [ ] `just audit-proofs` confirms P2–P4 proofs including `lemma_cbpf_always_terminates`, `lemma_cbpf_zero_div_impossible`, and `lemma_no_new_privs_monotone`.
- [ ] `just audit-unsafe` confirms 5-point `// SAFETY:` blocks and `<= 120` unsafe LOC.
- [ ] `just audit-locks` confirms lock-free read paths and `LOCK_RANK_SECCOMP_CRED` (`45`) < `LOCK_RANK_TASK_PID` (`62`) < `LOCK_RANK_SIGNAL` (`65`).
- [ ] `just test-unit`, `just test-sim`, `just build-all`, and `just test-qemu` pass cleanly.
- [ ] M9 Tier-3 gate: `kselftest/seccomp/seccomp_bpf`, `kselftest/capabilities/test_execve`, and gVisor `uidgid_test`/`seccomp_test` pass.
