# SPEC-08: POSIX/Linux Signals & Full `futex` (`40_sched`)

---

## 1. Subsystem ID, Layer, & Dependencies

| Attribute | Value |
| --- | --- |
| **Spec ID** | `SPEC-08` |
| **Subsystem Name** | POSIX/Linux Signals (1..64) & Userspace Fast Mutex (`futex` + Robust Lists) |
| **Monotonic Layer** | `40_sched` (`layer_id = 40`) |
| **Symbol Prefix(es)** | `sig_`, `futex_` |
| **Roadmap Milestone(s)** | `M3` (full signals 1..64, `rt_sigreturn`, `sigaltstack`, `SA_RESTART`, full `futex` + PI + robust lists), `M6` (job-control `SIGTSTP`/`SIGTTIN`/`SIGTTOU`/`SIGCONT` with TTY) |
| **Allowed Callee Layers** | `00_uabi`, `05_core_math`, `10_arch`, `15_sync`, `20_mm`, `30_time`, `40_sched` |
| **Owned Files (Zone 1 — Pure Core)** | `kernel/05_core_math/signal_model.dew`, `kernel/05_core_math/futex_model.dew`, `kernel/05_core_math/proofs/signal_futex_proofs.dew` |
| **Owned Files (Zone 2 — Audited Unsafe)** | `kernel/40_sched/{signal,sigframe_x64,sigframe_rv64,sigframe_aa64,futex,futex_pi,futex_robust}.dew` |
| **Owned Files (Zone 3 — Minimal Assembly)** | None (`0 LOC` — user `sa_restorer` / vDSO sigreturn trampoline lives in `vDSO` mapped read+exec page) |
| **Unsafe / Assembly LOC Budget** | Zone 2 `unsafe <= 180 LOC` across `sigframe_*.dew` and `futex*.dew`; Zone 3 `0 LOC` |

### Architectural Responsibility & Non-Goals
- **Owns:** Full Linux 64-signal model (`1..31` standard coalescing signals + `32..64` real-time FIFO queued signals with `UabiSiginfo`), shared process-wide pending queue + per-thread pending queue, per-thread `sigmask` and `sigaltstack`, `SIGKILL` (9) / `SIGSTOP` (19) strict unmaskability & uncatchability, user signal frame setup & `rt_sigreturn` context restoration (with FPU state), `ERESTARTSYS`/`SA_RESTART`/`ERESTART_RESTARTBLOCK` syscall restart semantics, `kill`/`tkill`/`tgkill`/`rt_sigqueueinfo`/`rt_tgsigqueueinfo`; and the complete Linux `futex(2)` subsystem (`FUTEX_WAIT`, `FUTEX_WAKE`, `FUTEX_REQUEUE`, `FUTEX_CMP_REQUEUE`, `FUTEX_WAKE_OP`, `FUTEX_WAIT_BITSET`, `FUTEX_WAKE_BITSET`, `FUTEX_LOCK_PI`, `FUTEX_UNLOCK_PI`, `FUTEX_TRYLOCK_PI`, `FUTEX_PRIVATE_FLAG`, `FUTEX_CLOCK_REALTIME`) plus `set_robust_list` / `get_robust_list` owner-death recovery.
- **Does NOT Own:** `signalfd(2)` file descriptor wrapper (`50_fs`, which subscribes to `sig_pending_wq` hooks) or hardware trap generation (`SPEC-03`).

---

## 2. Linux UABI Contract

### 2.1 Syscalls & Entrypoints
| Syscall | `x86_64` NR | `asm-generic` NR | Signature | Key Semantics |
| --- | --- | --- | --- | --- |
| `rt_sigaction` | `13` | `134` | `(sig, act, oldact, sigsetsize) -> I64` | `sigsetsize` MUST equal `8` (`sizeof(UabiSigset)`); `SIGKILL`/`SIGSTOP` set -> `-EINVAL` |
| `rt_sigprocmask` | `14` | `135` | `(how, set, oldset, sigsetsize) -> I64` | `SIG_BLOCK=0`, `SIG_UNBLOCK=1`, `SIG_SETMASK=2`; silently strips `SIGKILL`/`SIGSTOP` bits! |
| `rt_sigreturn` | `15` | `139` | `() -> I64` | Restores `TrapFrame` + `sigmask` + `FPU` from user `ucontext` frame; preserves restored `rax`/`a0`! |
| `rt_sigpending` | `127` | `136` | `(set, sigsetsize) -> I64` | Union of thread + shared pending masks |
| `rt_sigtimedwait` | `128` | `137` | `(uthese, uinfo, uts, sigsetsize) -> I64` | Synchronously dequeues matching signal or times out (`-EAGAIN`) |
| `rt_sigsuspend` | `130` | `133` | `(unewset, sigsetsize) -> I64` | Atomically swaps mask & sleeps; always returns `-EINTR` after handler runs (restoring saved mask!) |
| `sigaltstack` | `131` | `132` | `(ss, old_ss) -> I64` | `SS_ONSTACK=1`, `SS_DISABLE=2`, `SS_AUTODISARM=0x80000000`, `MINSIGSTKSZ=2048` |
| `kill` / `tkill` / `tgkill` | `62`/`200`/`234` | `129`/`130`/`131` | Target PID/PGID/TID + `sig` | `sig == 0` performs permission/existence probe only |
| `rt_sigqueueinfo` / `rt_tgsigqueueinfo` | `129` / `297` | `138` / `240` | Queues custom `siginfo_t` | Rejects positive `si_code` (except `SI_TKILL`/`SI_QUEUE`) when targeting another process (`-EPERM`) |
| `futex` | `202` | `98` | `(uaddr, op, val, timeout_or_val2, uaddr2, val3) -> I64` | `uaddr` MUST be 4-byte aligned (`(uaddr & 3) != 0` -> `-EINVAL`) |
| `set_robust_list` / `get_robust_list` | `273` / `274` | `99` / `100` | `(head, len)` / `(pid, head_ptr, len_ptr)` | `len` MUST equal `24` (`sizeof(RobustListHead)`) -> else `-EINVAL` |

### 2.2 Errno Precedence Order
**`rt_sigaction`:**
1. `sigsetsize != 8` -> `-EINVAL`.
2. `sig < 1 || sig > 64` -> `-EINVAL`.
3. `act != 0 && (sig == SIGKILL || sig == SIGSTOP)` -> `-EINVAL` (note: reading `oldact` with `act == 0` for `SIGKILL`/`SIGSTOP` SUCCEEDS!).
4. `act`/`oldact` invalid user pointer -> `-EFAULT`.

**`futex`:**
1. Unknown command `cmd = op & ~FUTEX_CMD_MASK` -> `-ENOSYS`.
2. `(uaddr & 3) != 0` (or `(uaddr2 & 3) != 0` for requeue/wake_op) -> `-EINVAL`.
3. `FUTEX_WAIT_BITSET` / `FUTEX_WAKE_BITSET` with `val3 == 0` -> `-EINVAL`.
4. Invalid `timespec` (`tv_sec < 0 || tv_nsec >= 1_000_000_000`) -> `-EINVAL`.
5. `uaccess` fault reading `*uaddr` -> `-EFAULT`.
6. Value mismatch (`*uaddr != val` on `WAIT` / `CMP_REQUEUE`) -> `-EAGAIN`.
7. Timeout expired -> `-ETIMEDOUT`; signal arrived -> `-ERESTARTSYS` (converted to `-EINTR` on user exit for `WAIT` with relative timeout or `FUTEX_WAIT_BITSET` -> `-ERESTART_RESTARTBLOCK` for relative `FUTEX_WAIT`).

### 2.3 Syscall Restart Semantics (`SA_RESTART`)
When a blocking syscall returns `-ERESTARTSYS`:
- If a signal handler is invoked and `sa_flags` has `SA_RESTART`: rewind user PC (`rip -= 2` on x86-64 for `syscall`; `sepc -= 4` on RV64 for `ecall`; `elr -= 4` on AArch64) and restore original syscall NR (`orig_rax` / `orig_a0`) so userspace transparently re-executes the syscall after `rt_sigreturn`!
- Otherwise (no `SA_RESTART`, or `sigsuspend`/`poll`/`nanosleep` returning `-ERESTARTNOHAND` / `-ERESTART_RESTARTBLOCK`): deliver `-EINTR` to userspace.

---

## 3. Zone-1 Pure-Core Design (`kernel/05_core_math/`)

### 3.1 Verified Signal Model (`kernel/05_core_math/signal_model.dew`)
```dew
pub const SIG_MIN: U32 = 1u32
pub const SIG_MAX: U32 = 64u32
pub const SIG_RT_MIN: U32 = 32u32
pub const SIGKILL: U32 = 9u32
pub const SIGSTOP: U32 = 19u32
pub const SIG_UNMASKABLE_MASK: U64 = (1u64 << 8u64) | (1u64 << 18u64) // bits 8 (SIGKILL=9) and 18 (SIGSTOP=19)

pub fn cm_sig_bit(sig: U32) -> U64 {
    requires(sig >= SIG_MIN && sig <= SIG_MAX)
    returns(b => b != 0u64 && b == (1u64 << u64_from_u32(sig - 1u32)))
    1u64 << u64_from_u32(sig - 1u32)
}

pub fn cm_sig_sanitize_mask(mask: U64) -> U64 {
    returns(m => (m & SIG_UNMASKABLE_MASK) == 0u64 && (m & !mask) == 0u64)
    mask & !SIG_UNMASKABLE_MASK
}

pub fn cm_sig_deliverable(pending: U64, blocked: U64) -> U64 {
    returns(d => (d & cm_sig_sanitize_mask(blocked)) == 0u64 && ((pending & SIG_UNMASKABLE_MASK) & !d) == 0u64)
    pending & !cm_sig_sanitize_mask(blocked)
}

pub fn cm_sig_pick_next(deliverable: U64) -> Option<U32>
// Priority order: SIGKILL first if pending, else lowest-numbered bit (1..64 via ctz + 1)
```
- Also defines default dispositions (`TERM`, `CORE`, `IGN`, `STOP`, `CONT`) for all 64 signals (`cm_sig_default_action(sig)`).
- Bounded RT signal queue per process (`SIG_MAX_RT_QUEUE = 128` entries; exceeding `RLIMIT_SIGPENDING` returns `-EAGAIN` for RT signals, whereas standard signals `1..31` coalesce into the 64-bit bitmask without allocating).

### 3.2 Verified Futex Key & Hash Bucket Model (`kernel/05_core_math/futex_model.dew`)
- **Futex Key (`FutexKey`):**
  - `FUTEX_PRIVATE_FLAG` set: `(aspace_id: U64, va_aligned: U64, kind = PRIVATE)` — zero page-table lookup needed!
  - Shared futex (no `FUTEX_PRIVATE_FLAG`): `(backing_phys_or_inode: U64, page_offset: U64, kind = SHARED)` — works seamlessly across `fork()` / `MAP_SHARED` / SysV SHM processes!
- **Hash Table:** `FUTEX_HASH_BUCKETS = 256` (power of two); `cm_futex_bucket_idx(key) -> U32` (`returns(idx => idx < 256u32)` via FNV/mix + `& 255`).
- **Dual-Bucket Lock Ordering (`FUTEX_REQUEUE` / `FUTEX_CMP_REQUEUE` / `FUTEX_WAKE_OP`):** `cm_futex_lock_order(b1, b2) -> (U32, U32)` returns `(min(b1, b2), max(b1, b2))` (`b1 == b2` locks single bucket once) so requeue operations can NEVER deadlock!
- **Bitset Matching:** `cm_futex_bitset_matches(waiter_mask: U32, wake_mask: U32) -> Bool` (`(waiter_mask & wake_mask) != 0u32`; standard `FUTEX_WAIT`/`WAKE` passes `FUTEX_BITSET_MATCH_ANY = 0xFFFF_FFFFu32`).

---

## 4. Zone-2/3 Unsafe Shell & Hardware Interface

### 4.1 Architecture Signal Frame Setup & `rt_sigreturn` (`sigframe_*.dew`)
Executed on `on_exit_to_user(frame)` when `cm_sig_pick_next(deliverable)` returns `Some(sig)` with a user handler:
1. Choose user stack: if `(act.sa_flags & SA_ONSTACK) != 0` and `altstack` enabled and not currently on altstack, use `altstack.ss_sp + altstack.ss_size`; else use `frame.user_sp - 128` (respecting 128-byte x86-64 user red-zone!).
2. Align down to 16 bytes (on x86-64: `sp = ((sp - sizeof(RtSigframeX64)) & ~15) - 8` so handler entry sees `sp % 16 == 8` just as after a `call` instruction!).
3. Populate zeroed `UabiSiginfo` + `UabiUcontext` (saving full GPRs, PC, flags, FPU state, old `sigmask`) and copy out via `uaccess_copy_to_user`.
   - **Fault during sigframe write** (e.g., user stack overflow without valid `sigaltstack`): immediately force-deliver uncatchable `SIGSEGV` (`force_sigsegv`) — never loops infinitely trying to deliver `SIGSEGV` onto an unmapped stack!
4. Set handler arguments:
   - x86-64: `rdi = sig`, `rsi = &siginfo`, `rdx = &ucontext`, `rip = act.sa_handler`, `[rsp] = act.sa_restorer` (must have `SA_RESTORER`, else vDSO `__vdso_rt_sigreturn`).
   - RV64: `a0 = sig`, `a1 = &siginfo`, `a2 = &ucontext`, `sepc = act.sa_handler`, `ra = vdso_rt_sigreturn`.
   - AArch64: `x0 = sig`, `x1 = &siginfo`, `x2 = &ucontext`, `elr = act.sa_handler`, `x30 = vdso_rt_sigreturn`.
5. Update `task.sigmask = cm_sig_sanitize_mask(old_mask | act.sa_mask | (if !SA_NODEFER { sig_bit } else { 0 }))`.
6. If `SA_RESETHAND`: reset `act.sa_handler = SIG_DFL`.
- **`sys_rt_sigreturn`:** Copies `UabiUcontext` from user `sp`, validates/sanitizes `CS`/`SS`/`RFLAGS` (forcing `DPL=3`, `IF=1`, stripping `IOPL`/`VIF` so userspace CANNOT elevate privileges via forged `ucontext`!), restores `sigmask` via `cm_sig_sanitize_mask`, restores FPU state, and returns directly through `iretq`/`sret`.

### 4.2 Atomic `futex` Wait/Wake, PI, & Robust Lists (`futex*.dew`)
- **`FUTEX_WAIT` / `FUTEX_WAIT_BITSET`:**
  1. Compute `FutexKey` + `bucket_idx = cm_futex_bucket_idx(key)`.
  2. Lock `FUTEX_BUCKETS[bucket_idx]` (`RANK_35`).
  3. Read `*uaddr` atomically via `.dew_extable`-protected 32-bit user load (if fault requires paging in, drop bucket lock, fault page in via VMM, retry once; hard fault -> `-EFAULT`).
  4. Compare `*uaddr == val`: if unequal -> unlock, return `-EAGAIN`.
  5. Enqueue `FutexWaiter { task, key, bitset }` into bucket while holding bucket lock (eliminates lost-wakeup race with `FUTEX_WAKE`!).
  6. Arm optional `hrtimer` (`CLOCK_MONOTONIC` default, or `CLOCK_REALTIME` if `FUTEX_CLOCK_REALTIME`), unlock bucket, sleep interruptibly.
- **`FUTEX_LOCK_PI` / `FUTEX_UNLOCK_PI` (`futex_pi.dew`):** Implements Linux TID-based lock word (`FUTEX_WAITERS = 0x8000_0000`, `FUTEX_OWNER_DIED = 0x4000_0000`, `FUTEX_TID_MASK = 0x3FFF_FFFF`) with bounded priority-inheritance boosting (boosting lock owner's effective priority while high-prio waiter blocks, max chain depth `PI_MAX_DEPTH = 16`, cycle detection -> `-EDEADLK`).
- **Robust Futex Exit Walk (`futex_robust.dew`):** On thread exit, walks `task.robust_list` up to `ROBUST_LIST_LIMIT = 2048` nodes (bounded `decreases(2048 - steps)` so cyclic user lists cannot hang the kernel!), setting `FUTEX_OWNER_DIED` and waking 1 waiter on each futex owned by the dying `TID`.

---

## 5. Concurrency, Lock Ranks, & IRQ Matrix

| Lock Symbol | Primitive Type | Rank | Protects | Allowed Contexts |
| --- | --- | --- | --- | --- |
| `FUTEX_BUCKET_LOCK[0..255]` | `IrqSpinLock<FutexBucket>` | `RANK_35` | Waiter list & PI state for hash bucket `i` (dual lock strictly ascending `b_lo < b_hi`) | Task (never HardIRQ) |
| `TASK_SIGHAND_LOCK` | `IrqSpinLock<SigHand>` | `RANK_40` | Shared `sigaction[64]`, pending masks, RT signal queue | Task, HardIRQ (e.g., TTY `SIGINT` / timer signal) |

- **Strict Ordering:**
  - `PROC_TREE_LOCK (30)` -> `TASK_SIGHAND_LOCK (40)` -> `SCHED_RQ_LOCK (60)` (e.g., `kill(-pgid, SIGKILL)` walks process group, queues signal, wakes sleeping tasks).
  - `FUTEX_BUCKET_LOCK (35)` -> `SCHED_RQ_LOCK (60)` (`FUTEX_WAKE` wakes waiters).
  - `FUTEX_BUCKET_LOCK (35)` NEVER held across blocking page faults (drop lock before faulting in `uaddr`!).

---

## 6. Hardened `--prove-strict` Obligations Table (`P1`–`P4`)

| Obligation ID | Target Function / Lemma | Tier | `K_CORE` Contract / Theorem Statement | Loop Variant / Proof Technique |
| --- | --- | --- | --- | --- |
| `PO-08-01` | `cm_sig_sanitize_mask` | `P2` | `returns(m => (m & SIG_UNMASKABLE_MASK) == 0u64)` | Bitmask `bv_decide` |
| `PO-08-02` | `proof_sigkill_sigstop_unmaskable` | `P4` | `forall blocked: (cm_sig_deliverable(SIGKILL_BIT, blocked) & SIGKILL_BIT) != 0 && (cm_sig_deliverable(SIGSTOP_BIT, blocked) & SIGSTOP_BIT) != 0` | Universal `bv_decide` lemma in `signal_futex_proofs.dew` |
| `PO-08-03` | `cm_sig_pick_next` | `P2` | `returns(Some(s) => 1 <= s <= 64 && (deliverable & cm_sig_bit(s)) != 0)` and `Some(SIGKILL)` whenever `SIGKILL` is pending | Exact priority postcondition |
| `PO-08-04` | `cm_futex_bucket_idx` | `P2` | `returns(idx => idx < 256u32)` | Power-of-two mask (elides bucket bounds checks in Pass D!) |
| `PO-08-05` | `cm_futex_lock_order` | `P2` | `returns((lo, hi) => lo <= hi && hi < 256u32)` | Guarantees deadlock-free dual-bucket requeue |
| `PO-08-06` | `cm_robust_walk_step` | `P3` | Loop `invariant(steps <= 2048)` + `decreases(2048 - steps)` | Total termination on cyclic malicious robust list |
| `PO-08-07` | `cm_x64_sanitize_sigreturn_rflags` | `P2` | Strips privileged bits (`IOPL`, `NT`, `VM`, `VIF`, `VIP`), forces `IF = 1` | Prevents privilege escalation via forged `ucontext` |

---

## 7. Adversarial Edge Cases & Failure Modes

| # | Attack / Edge Case | Trigger | Required Kernel Behavior | Verified By |
| --- | --- | --- | --- | --- |
| 1 | Forged `ucontext` in `rt_sigreturn` (`CS = 0x08`, `IOPL = 3`, `IF = 0`) | Malicious user alters `ucontext` on stack before calling `rt_sigreturn` | Kernel unconditionally forces `CS = 0x23`, `SS = 0x1B`, sanitizes `RFLAGS` (`IF=1`, `IOPL=0`), validates canonical `RIP` | `PO-08-07` + `kselftest/x86/sigreturn` |
| 2 | Stack overflow delivering `SIGSEGV` | User exhausts stack, has `SIGSEGV` handler without `SA_ONSTACK` | `uaccess_copy_to_user` fails writing sigframe -> `force_sigsegv` immediately terminates process (no infinite loop!) | `gVisor signal_test` |
| 3 | Cyclic `robust_list` on thread exit | User creates cycle `node->next = node` in `set_robust_list` | Bounded at `2048` iterations + `uaccess` fault-safe -> exits cleanly in O(1) bounded time | `PO-08-06` + `kselftest/futex` |
| 4 | `FUTEX_REQUEUE` deadlocking two CPUs (`A->B` vs `B->A`) | Concurrent threads call `FUTEX_REQUEUE(a, b)` and `FUTEX_REQUEUE(b, a)` | Both lock `(min(b1,b2), max(b1,b2))` -> strictly cycle-free | `PO-08-05` + `sim_futex.dew` |
| 5 | Attempting to block/catch `SIGKILL` or `SIGSTOP` | `rt_sigprocmask(SIG_SETMASK, ~0)` or `rt_sigaction(SIGKILL, ...)` | `rt_sigaction` returns `-EINVAL`; `rt_sigprocmask` silently strips bits 8 & 18; `SIGKILL` always kills immediately | `PO-08-01`, `PO-08-02` |
| 6 | Unaligned `futex` pointer (`uaddr = 0x1001`) | Misaligned user pointer passed to `futex` | Rejected immediately with `-EINVAL` before touching memory | `gVisor futex_test` |

---

## 8. Multi-Tier & Upstream Test Matrix

### 8.1 Tier 0 — Host-Native Pure-Core Tests (`just test-unit`)
- `tests/unit/test_signal_model.dew`: `SIGKILL`/`SIGSTOP` unmaskability across all mask ops, priority delivery ordering, RT queue overflow `-EAGAIN`, `RFLAGS` sanitization, `SA_RESTART` state transitions.
- `tests/unit/test_futex_model.dew`: Bucket hashing distribution & bounds, `cm_futex_lock_order` symmetry, bitset matching, `WAKE_OP` arithmetic operations (`SET`/`ADD`/`OR`/`ANDN`/`XOR` + `EQ`/`NE`/`LT`/`LE`/`GT`/`GE`).

### 8.2 Tier 1 — Simulated-Hardware Tests (`just test-sim`)
- `tests/sim/sim_signal_futex.dew`: Simulated `FUTEX_WAIT`/`WAKE`/`CMP_REQUEUE`/`WAIT_BITSET`/`LOCK_PI` contention across 8 virtual threads, lost-wakeup check, robust list owner-death wake, RT signal FIFO ordering with distinct `si_value`.

### 8.3 Tier 2 — QEMU Multi-Arch Selftests (`just test-qemu`)
- End-to-end user-mode signal delivery, nested `sigaltstack`, `rt_sigreturn` register/FPU preservation, `SA_RESTART` across `read`/`futex`, multi-threaded `pthread_mutex`/`pthread_cond` stress across 4 vCPUs on `x86_64` and `riscv64`.

### 8.4 Tier 3 — Upstream Conformance Ratchet (`tests/upstream/`)
- **Linux `kselftest/futex`:** `futex_wait_timeout`, `futex_requeue_pi`, `futex_wait_wouldblock`, `futex_wait_uninitialized_heap`, `futex_requeue` (M3+).
- **Linux `kselftest/signals` & `kselftest/x86/sigreturn`:** `sigreturn_64`, `sigaltstack` (M3+).
- **gVisor `syscall_test`:** `signal_test`, `sigaltstack_test`, `sigprocmask_test`, `sigtimedwait_test`, `kill_test`, `tkill_test`, `tgkill_test`, `futex_test` (M3+).
- **LTP:** `rt_sigaction01..03`, `rt_sigprocmask01..02`, `rt_sigsuspend01`, `rt_sigtimedwait01`, `sigaltstack01..02`, `kill01..12`, `tgkill01..03`, `futex_wait01..05`, `futex_wake01..04`, `futex_cmp_requeue01..02`, `set_robust_list01` (M3+).
- **musl `libc-test`:** `src/functional/pthread_mutex*`, `pthread_cond*`, `pthread_rwlock*`, `pthread_barrier*`, `pthread_cancel*`, `sem_*` (M3+).

---

## 9. Exit Gate Checklist

- [ ] `just check-layers` confirms `40_sched` calls only `<= 40`.
- [ ] `just prove-strict` & `just audit-proofs` pass 100% including `PO-08-01..07` with 0 `assume`.
- [ ] `just audit-unsafe` confirms 5-part `// SAFETY:` comments and safe `UserPtr<T>` handling everywhere.
- [ ] `just audit-locks` confirms `PROC_TREE (30) < FUTEX_BUCKET (35) < SIGHAND (40) < SCHED_RQ (60)`.
- [ ] `just test-unit` and `just test-sim` pass 100%.
- [ ] `just test-qemu` passes signal delivery, `rt_sigreturn`, and 4-vCPU `futex` stress on `x86_64` and `riscv64`.
- [ ] Tier-3 `kselftest/futex`, gVisor `{signal,futex}_test`, and musl `libc-test` pthreads pass in M3.
