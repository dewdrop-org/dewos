# Spec 19: `io_uring`, `rseq`, `ptrace`, `inotify`, `xattr`, & Zero-Copy File Transfer (`sendfile`/`copy_file_range`)

---

## 1. Subsystem ID, Layer, & Dependencies

| Field | Value |
| --- | --- |
| **Subsystem ID** | `SPEC-19` — `io_uring_and_advanced_uabi` |
| **Layer** | `85_syscall` (Advanced Linux UABI & cross-subsystem syscall orchestrators) |
| **Public Symbol Prefix** | `uring_`, `rseq_`, `ptrace_`, `inotify_`, `xattr_`, `splice_copy_` (file-private: `local fn` / `local const`) |
| **Allowed Callee Layers** | All lower layers `00_uabi` .. `80_security` (`85_syscall` is the top-level syscall dispatch & cross-subsystem orchestration layer below `90_init`) |
| **Forbidden Dependencies** | `90_init` |
| **Target Milestone** | **M10** (`io_uring`, `rseq`, `ptrace` for **`dewbug`** & GDB, `inotify`, `xattr` syscalls, `sendfile`/`copy_file_range`), enabling unmodified Go, Rust, Python, Node.js, OCI runtimes, and native `dewbug` debugging inside DewOS! |

### File Map
- `kernel/00_uabi/advanced_uabi.dew` — `IoUringSqe` (`64`B), `IoUringCqe` (`16`B), `IoUringParams` (`120`B), `IoSqringOffsets` (`40`B), `IoCqringOffsets` (`40`B), `Rseq` (`32`B), `RseqCs` (`32`B), `InotifyEvent` (`16`B header), `UserRegsStruct` (arch-specific x86-64 / RV64 / AArch64), `IORING_*`, `IOSQE_*`, `RSEQ_*`, `PTRACE_*`, `IN_*`, `XATTR_*`
- `kernel/05_core_math/io_uring_model.dew` — Pure verified `io_uring` SQ/CQ power-of-2 ring-size calculator (`1..32768`), mmap offset layout validator (`IORING_OFF_SQ_RING`, `CQ_RING`, `SQES`), acquire/release head/tail consumption & wrap-safe `tail - head` bounds, `IOSQE_IO_LINK` chain depth & failure-cancel state machine
- `kernel/05_core_math/rseq_ptrace_model.dew` — Pure verified `rseq` critical-section IP-range containment check (`start_ip <= ip < start_ip + post_commit_offset`, overflow-safe!), `ptrace` state machine (`RUNNING`/`TRACED`/`SYSCALL_ENTER`/`SYSCALL_EXIT`/`SIGNAL_STOP`) & `ptrace_may_access` DAC/userns/dumpable policy evaluator, `inotify` event coalescing & queue-overflow (`IN_Q_OVERFLOW`) ring model
- `kernel/05_core_math/proofs/advanced_uabi_proofs.dew` — P4 theorems (`io_uring` SQ/CQ ring index masking & zero OOB on adversarial user-mutated `sq_tail`, `rseq` critical-section non-wraparound & abort soundness, `inotify` overflow sentinel monotonicity, `ptrace` unprivileged-cross-UID attach impossibility)
- `kernel/85_syscall/io_uring.dew` — `io_uring_setup`, `io_uring_enter`, `io_uring_register`, shared `mmap` pages for SQ/CQ/SQEs, bounded submission batch loop dispatching `NOP`/`READV`/`WRITEV`/`READ`/`WRITE`/`FSYNC`/`POLL_ADD`/`POLL_REMOVE`/`TIMEOUT`/`OPENAT`/`OPENAT2`/`CLOSE`/`ACCEPT`/`CONNECT`/`SEND`/`RECV`
- `kernel/85_syscall/rseq.dew` — `rseq(2)` registration/unregistration, preemption & signal-delivery hook (`rseq_handle_notify_resume`) updating `cpu_id` and aborting IP to `abort_ip` after verifying 4-byte signature `*(abort_ip - 4) == sig`
- `kernel/85_syscall/ptrace.dew` — `ptrace(2)` full implementation (`TRACEME`, `ATTACH`, `SEIZE`, `DETACH`, `PEEKDATA`/`POKEDATA` with CoW break, `GETREGS`/`SETREGS`, `GETREGSET`/`SETREGSET`, `SINGLESTEP`, `SYSCALL`, `CONT`, `SETOPTIONS`, `GETSIGINFO`/`GETEVENTMSG`), integrated with `40_sched` stop/wait4 & `10_arch` single-step trap!
- `kernel/85_syscall/inotify.dew` — `inotify_init`/`inotify_init1`, `inotify_add_watch`, `inotify_rm_watch`, VFS hook fan-out (`fsnotify`), `FIONREAD`, `poll`/`epoll` readiness
- `kernel/85_syscall/xattr_copy.dew` — `*getxattr`, `*setxattr`, `*listxattr`, `*removexattr`, `sendfile(2)`, `copy_file_range(2)`
- `tests/unit/test_io_uring_model.dew`, `tests/unit/test_rseq_ptrace_model.dew`
- `tests/sim/test_advanced_uabi_sim.dew`

---

## 2. Linux UABI Contract

### 2.1 Syscalls (x86-64 / `asm-generic` RV64 & AArch64)

| Syscall | x86-64 `#` | Generic `#` | Semantics & Key Rules |
| --- | ---: | ---: | --- |
| `io_uring_setup` | `425` | `425` | Allocates ring FD (`O_CLOEXEC`), rounds `entries` to power of 2 in `[1, 32768]`, sets CQ entries = `2 * sq_entries` (unless `IORING_SETUP_CQSIZE`), writes `IoUringParams` offsets |
| `io_uring_enter` | `426` | `426` | Submits up to `to_submit` SQEs, optionally waits (`IORING_ENTER_GETEVENTS`) for `min_complete` CQEs with optional atomic `sigmask` |
| `io_uring_register` | `427` | `427` | `IORING_REGISTER_BUFFERS`/`UNREGISTER_BUFFERS`, `REGISTER_FILES`/`UNREGISTER_FILES`/`FILES_UPDATE`, `REGISTER_EVENTFD`, `REGISTER_PROBE` |
| `rseq` | `334` | `293` | `rseq_len == 32`, 32-byte aligned `UserPtr<Rseq>`, `flags in {0, RSEQ_FLAG_UNREGISTER}`, `sig: U32`; re-registering returns `-EBUSY` |
| `ptrace` | `101` | `117` | `PTRACE_TRACEME(0)`, `PEEKTEXT(1)`/`PEEKDATA(2)`, `POKETEXT(4)`/`POKEDATA(5)`, `CONT(7)`, `KILL(8)`, `SINGLESTEP(9)`, `GETREGS(12)`/`SETREGS(13)` (x86-64), `ATTACH(16)`, `DETACH(17)`, `SYSCALL(24)`, `SETOPTIONS(0x4200)`, `GETEVENTMSG(0x4201)`, `GETSIGINFO(0x4202)`, `GETREGSET(0x4204)`/`SETREGSET(0x4205)` (all arches incl. RV64/AArch64!), `SEIZE(0x4206)`, `INTERRUPT(0x4207)` |
| `inotify_init` / `inotify_init1` | `253` / `294` | `—` / `26` | `IN_NONBLOCK`, `IN_CLOEXEC`; `inotify_add_watch` (`254`/`27`) returns watch descriptor `wd >= 1`; `inotify_rm_watch` (`255`/`28`) queues `IN_IGNORED` |
| `setxattr` / `lsetxattr` / `fsetxattr` | `188`/`189`/`190` | `5`/`6`/`7` | `XATTR_CREATE(1)` (`-EEXIST` if present), `XATTR_REPLACE(2)` (`-ENODATA` if absent); `XATTR_NAME_MAX = 255`, `XATTR_SIZE_MAX = 65536` |
| `getxattr` / `lgetxattr` / `fgetxattr` | `191`/`192`/`193` | `8`/`9`/`10` | `size == 0` queries required length; `size < actual` -> `-ERANGE`; missing attr -> `-ENODATA` |
| `listxattr` / `llistxattr` / `flistxattr` | `194`/`195`/`196` | `11`/`12`/`13` | Returns NUL-separated attribute names; `size == 0` queries required length |
| `removexattr` / `lremovexattr` / `fremovexattr` | `197`/`198`/`199` | `14`/`15`/`16` | Removes attribute or returns `-ENODATA` |
| `sendfile` | `40` | `71` | `in_fd` must be mmap-capable regular file (else `-EINVAL`); `out_fd` may be socket, pipe, or file; optional `UserPtr<I64>` `offset` leaves `in_fd`'s `f_pos` untouched |
| `copy_file_range` | `326` | `285` | Copies between two regular files (`flags` must be `0`, else `-EINVAL`); rejects overlapping ranges on same inode with `-EINVAL` |

### 2.2 Exact `#repr(C)` UABI Structs (`kernel/00_uabi/advanced_uabi.dew`)

```dew
#repr(C)
pub struct IoUringSqe {
    opcode: U8;
    flags: U8;
    ioprio: U16;
    fd: I32;
    off: U64;            // offset or addr2
    addr: U64;           // pointer to buffer or iovecs
    len: U32;            // buffer size or nr_iovecs
    op_flags: U32;       // rw_flags / fsync_flags / poll_events / open_flags
    user_data: U64;      // opaque tag echoed verbatim in CQE
    buf_index: U16;
    personality: U16;
    splice_fd_in: I32;
    addr3: U64;
    pad2: U64;
} // sizeof == 64usize, alignof == 8usize

#repr(C)
pub struct IoUringCqe {
    user_data: U64;
    res: I32;
    flags: U32;
} // sizeof == 16usize, alignof == 8usize

#repr(C)
#align(32)
pub struct Rseq {
    cpu_id_start: U32;
    cpu_id: U32;
    rseq_cs: U64;        // UserPtr<RseqCs>
    flags: U32;
    node_id: U32;
    mm_cid: U32;
    end_pad: U32;
} // sizeof == 32usize, alignof == 32usize

#repr(C)
#align(32)
pub struct RseqCs {
    version: U32;        // must be 0
    flags: U32;
    start_ip: U64;
    post_commit_offset: U64;
    abort_ip: U64;
} // sizeof == 32usize, alignof == 32usize

#repr(C)
pub struct InotifyEventHeader {
    wd: I32;
    mask: U32;
    cookie: U32;
    len: U32;            // length of NUL-padded name[] (multiple of 16 or 4)
} // sizeof == 16usize, alignof == 4usize
```

---

## 3. Zone-1 Pure-Core Design

### 3.1 `io_uring_model.dew`
- **`cm_uring_calc_layout(req_entries: U32, flags: U32, cq_entries_req: U32) -> UringLayout`:**
  - Rounds `sq_entries` to next power of 2 in `[1, 32768]`, `cq_entries` in `[sq_entries, 65536]`.
  - Computes exact byte sizes & offsets for shared ring page(s) (`head`, `tail`, `ring_mask`, `ring_entries`, `flags`, `dropped`, `array[]`, `cqes[]`) and separate SQE array (`sq_entries * 64`), guaranteeing zero `U64` overflow and 4 KiB page alignment.
- **`cm_uring_pop_sqe_index(sq_head: U32, sq_tail_user: U32, sq_entries: U32, to_submit: U32) -> UringPopResult`:**
  - **Adversarial user-memory safety:** Because userspace maps `sq_tail` and `sq_array[]` RW, userspace can write **arbitrary garbage** into `sq_tail` or `sq_array[idx]`!
  - Pure core caps submission count to `min(to_submit, min(sq_tail_user.wrapping_sub(sq_head), sq_entries))`, masks ring slot via `sq_head & (sq_entries - 1)`, and validates `sqe_idx < sq_entries` (else emits CQE with `-EINVAL` and increments `sq_dropped`!).
- **`cm_uring_cqe_push(cq_head: U32, cq_tail: U32, cq_entries: U32) -> CqePushPlan`:**
  - If `cq_tail.wrapping_sub(cq_head) >= cq_entries`, returns `Overflow` (routes CQE to bounded kernel overflow list and sets `IORING_SQ_CQ_OVERFLOW` flag in shared ring!); else returns exact slot `cq_tail & (cq_entries - 1)`.
- **`cm_uring_link_transition(link_failed: Bool, sqe_flags: U8, res: I32)`:** Pure `IOSQE_IO_LINK` / `IOSQE_IO_HARDLINK` state machine returning `-ECANCELED` for remaining linked SQEs after a failed op.

### 3.2 `rseq_ptrace_model.dew`
- **`cm_rseq_should_abort(ip: U64, start_ip: U64, post_commit_offset: U64, abort_ip: U64, user_max: U64) -> RseqDecision`:**
  - Validates `start_ip < user_max`, `post_commit_offset <= user_max - start_ip`, `abort_ip < user_max`, and `abort_ip` is **outside** `[start_ip, start_ip + post_commit_offset)` (else kills process with `SIGSEGV`, matching Linux `rseq_ip_fixup`!).
  - Returns `AbortTo(abort_ip)` iff `ip >= start_ip && ip < start_ip + post_commit_offset`; else `ClearCsNoAbort`.
- **`cm_ptrace_check_access(tracer_cred, target_cred, target_dumpable, ptrace_scope) -> I32`:**
  - Pure Linux `ptrace_may_access` policy: allows same-UID/GID (`ruid == euid == suid == target.*` & `dumpable == 1`), or `CAP_SYS_PTRACE` in target's owning `UserNs`; rejects cross-user / non-dumpable setuid processes with `-EPERM` / `-EACCES`.
- **`cm_inotify_can_coalesce(last_wd, last_mask, last_cookie, last_name_hash, new_wd, new_mask, new_cookie, new_name_hash) -> Bool`:** Exact Linux coalescing rule (merges consecutive identical events without allocating a duplicate queue entry).
- **`cm_copy_range_overlap(same_inode: Bool, off_in: U64, off_out: U64, len: U64) -> I32`:** Overflow-safe overlap detector returning `-EINVAL` if `[off_in, off_in + len)` and `[off_out, off_out + len)` overlap on the same inode.

---

## 4. Zone-2 / Zone-3 Unsafe Shell & Hardware Interface

- **`io_uring` Shared Ring Pages (`kernel/85_syscall/io_uring.dew`):**
  - Ring pages and SQE array pages are allocated as contiguous physical DMA/kernel frames (`pmm_alloc_order`) and mapped into userspace via `io_uring_mmap` using `IORING_OFF_SQ_RING (0)`, `IORING_OFF_CQ_RING (0x8000000)`, `IORING_OFF_SQES (0x10000000)`.
  - **Anti-TOCTOU Rule:** Each SQE (`64` bytes) is copied **once** via volatile/atomic copy from the shared SQE array into a private kernel stack `IoUringSqe` BEFORE validating `opcode`, `fd`, `addr`, or `len`!
  - Uses explicit acquire/release atomics (`atomic_load_acquire(&sq->tail)`, `atomic_store_release(&sq->head, ...)`, `atomic_store_release(&cq->tail, ...)`) matching `liburing` memory-ordering contracts on both x86-64 (TSO) and RISC-V 64 / AArch64 (weakly ordered!).
- **`rseq` Architecture Hook (`kernel/85_syscall/rseq.dew`):**
  - On return-to-userspace after preemption or signal delivery (`TIF_NOTIFY_RESUME`), reads `Rseq` & `RseqCs` via `.dew_extable`-protected `uaccess_copy_from_user`, updates `cpu_id_start` and `cpu_id` to current CPU ID, verifies `*(abort_ip - 4) == task.rseq_sig` via `uaccess_copy_from_user`, and sets `trap_frame.ip = abort_ip` (clearing `rseq.rseq_cs = 0`). Any fault or invalid `rseq_cs` delivers `SIGSEGV` cleanly (never kernel panics!).
- **`ptrace` Hardware Interface (`kernel/85_syscall/ptrace.dew`):**
  - **`PEEKDATA`/`POKEDATA`:** Operates on tracee's `AddressSpace` via `vmm_access_remote_vm(target_mm, addr, buf, write)`: handles read-only `.text` pages by triggering **private CoW page break** (`FOLL_FORCE`) so `dewbug`/GDB can insert `0xCC` (`int3` on x86-64) or `ebreak` (`0x00100073` / `c.ebreak` on RV64) software breakpoints cleanly without corrupting shared executable page cache! Issues `arch_icache_sync_range` after `POKETEXT` on RV64/AArch64!
  - **`PTRACE_SINGLESTEP`:** On x86-64, sets `RFLAGS.TF (bit 8)` in tracee's saved trap frame (`#DB` trap vector 1 clears `TF` and stops tracee with `SIGTRAP`); on RV64, uses Sdtrig hardware step trigger or single-instruction software breakpoint trampoline.
  - **`PTRACE_GETREGSET`/`SETREGSET` (`NT_PRSTATUS`, `NT_FPREGSET`):** Copies arch-exact `UserRegsStruct` from/to tracee's stopped trap frame while sanitizing privileged bits (`RFLAGS` only allows user-modifiable arithmetic/TF bits; `sstatus` never lets tracer clear `SPP=U` or modify supervisor bits!).
- **Unsafe LOC Budget for `85_syscall/{io_uring,rseq,ptrace,inotify,xattr_copy}.dew`:** `<= 240` unsafe LOC total.
- **5-Point `// SAFETY:` Block Example (`io_uring` CQE write):**
  ```dew
  // SAFETY:
  // 1. Validity/Bounds: slot = cm_uring_cqe_push(...) < ctx.cq_entries; cq_ring buffer has cq_entries * 16 bytes.
  // 2. Alignment: cq_ring allocated at 4096-byte PageAddr boundary >= alignof::<IoUringCqe>() (16).
  // 3. Aliasing: ctx.completion_lock (SpinLockIrq, RANK_84) held exclusively; atomic_store_release(&cq_tail) publishes CQE.
  // 4. Context: Process/SoftIRQ completion context with IRQs disabled under completion_lock.
  // 5. Proof: cm_uring_cqe_push returns(p => p.overflow \|\| p.slot < cq_entries) (K_CORE).
  ```
- **Zone-3 Assembly:** Zero new `.S` files; reuses `trap_frame` save/restore (`#DB`/`int3`/`ebreak`) and `uaccess.S` from Spec 02/03.

---

## 5. Concurrency, Lock Ranks, & IRQ Matrix

| Lock | Type | Canonical Rank | Protects | Ordering Rule |
| --- | --- | --- | --- | --- |
| `uring->uring_lock` | `Mutex` | `RANK_08` (sleepable, outermost syscall orchestrator) | `io_uring_enter` submission serialization & `io_uring_register` fixed files/buffers | Strictly before `LOCK_RANK_FS_SUPER` (`10`), `VFS_INODE` (`15`), & `NET_SOCK_SLEEP` (`35`) |
| `ptrace_lock` | `Mutex` | `RANK_18` (sleepable, strictly before `MM_VMA` `20` & `SECCOMP_CRED` `45`) | Tracer-tracee attach/detach/stop state transition | Strictly before `LOCK_RANK_MM_VMA` (`20`), `SECCOMP_CRED` (`45`), `TASK_PID` (`62`), & `SIGNAL` (`65`) |
| `inotify->group_mutex` | `Mutex` | `RANK_28` (sleepable, strictly after `VFS_INODE` `15` & `MM_PAGECACHE` `25`) | `inotify` watch table (`wd -> inode`) & event queue | VFS mutators holding `LOCK_RANK_VFS_INODE` (`15`) emit `fsnotify` events into `group_mutex` (`28`) |
| `uring->completion_lock` | `SpinLockIrq` | `RANK_84` (same tier as `epoll_ready_lock`, strictly between `WAITQ` `82` and `SCHED_RQ` `88`) | `io_uring` CQ ring `tail`, overflow list, & eventfd notification | Acquired from async poll/timeout completions (SoftIRQ/HardIRQ-safe!) |

- **Critical Ordering Verification (`fsnotify` / `inotify`):** VFS `create`/`unlink`/`rename`/`write` emits `fsnotify_event` **after** releasing spinlocks (`LOCK_RANK_VFS_DCACHE = 50`), holding at most `LOCK_RANK_VFS_INODE` (`15`), and acquires `inotify->group_mutex` (`28`) -> `LOCK_RANK_WAITQ` (`82`). Strictly ascending (`15 < 28 < 82`)!
- **IRQ Context Matrix:**
  - `uring_poll_wakeup` / `uring_timeout_cb`: **SoftIRQ / HardIRQ** — posts CQE under `uring->completion_lock` (`RANK_84`) and wakes `LOCK_RANK_WAITQ` (`82`) via deferred wake or acquires `completion_lock` (`84`) inside `WaitQueue` (`82`) callback (matching `LOCK_ORDERING.md` `epoll_ready_lock` pattern!).
  - `io_uring_setup`/`enter`/`register`, `rseq`, `ptrace`, `inotify_*`, `*xattr`, `sendfile`, `copy_file_range`: **Process/Syscall** context.

---

## 6. Hardened `--prove-strict` Obligations Table

| Target Symbol / Unit | Tier | Contract / Invariant / Theorem | `K_CORE` / Pass-D |
| --- | --- | --- | --- |
| `cm_uring_calc_layout` | **P2** | `requires req_entries >= 1u32 && req_entries <= 32768u32`; `returns(l => is_pow2(l.sq_entries) && is_pow2(l.cq_entries) && l.sq_entries <= 32768u32 && l.cq_entries <= 65536u32)` | `K_CORE` |
| `cm_uring_pop_sqe_index` | **P2** | `returns(r => !r.has_item \|\| (r.ring_slot < sq_entries && r.consumed <= to_submit && r.consumed <= sq_entries))` | `K_CORE` (elides shared SQ ring bounds) |
| `cm_uring_cqe_push` | **P2** | `returns(p => p.overflow \|\| p.slot < cq_entries)` | `K_CORE` (elides shared CQ ring bounds) |
| `cm_rseq_should_abort` | **P2** | `returns(d => match d { KillSigsegv => true; ClearCsNoAbort => true; AbortTo(a) => a < user_max && (a < start_ip \|\| a >= start_ip + post_commit_offset) })` | `K_CORE` |
| `cm_ptrace_sanitize_rflags` | **P2** | Proves privileged bits (`IOPL`, `IF`, `VM`, `VIF`, `VIP`) are NEVER modifiable by `PTRACE_SETREGS` | `K_CORE` |
| `cm_copy_range_overlap` | **P2** | `returns(e => e != 0i32 \|\| !same_inode \|\| (off_in + len <= off_out) \|\| (off_out + len <= off_in))` | `K_CORE` |
| `advanced_uabi_proofs.dew`: `lemma_uring_hostile_tail_bounded` | **P4** | Proves even if userspace writes `sq_tail = sq_head + 0xFFFF_FFFF`, `io_uring_enter` processes at most `min(to_submit, sq_entries) <= 32768` SQEs and never reads out of bounds | Theorem (`0 assume`) |
| `advanced_uabi_proofs.dew`: `lemma_rseq_no_infinite_abort_loop` | **P4** | Proves `cm_rseq_should_abort` rejects any `abort_ip` lying inside `[start_ip, start_ip + post_commit_offset)` | Theorem (`0 assume`) |
| `advanced_uabi_proofs.dew`: `lemma_ptrace_no_priv_escalation` | **P4** | Proves an unprivileged tracer (`!CAP_SYS_PTRACE`) cannot attach to a different-UID or non-dumpable (`dumpable == 0`) process | Theorem (`0 assume`) |

---

## 7. Adversarial Edge Cases & Failure Modes

1. **Adversarial Shared-Memory Mutation in `io_uring`:** Malicious userspace thread concurrently mutates `sq->tail`, `sq->array[i]`, or `sqe[idx]` while `io_uring_enter` is running -> mitigated completely by (a) clamping `tail - head <= sq_entries`, (b) masking ring index, (c) validating `sqe_idx < sq_entries`, and (d) copying the 64-byte `IoUringSqe` once into kernel stack before validation!
2. **`io_uring` `IOSQE_IO_LINK` Chain DoS:** Submitting 32768 linked ops with `IORING_OP_TIMEOUT` or `POLL_ADD` -> bounded by `sq_entries` and cancellation on `close(ring_fd)` (`uring_cancel_all`), never leaks pending requests or deadlocks exit.
3. **Hostile `rseq` Structures:** Userspace registers `rseq_cs` pointing into kernel VA (`0xFFFF_8880_...`), or sets `abort_ip == start_ip` (infinite abort loop!), or maps `abort_ip - 4` unmapped -> `cm_rseq_should_abort` and `.dew_extable` `uaccess` immediately deliver `SIGSEGV` to the process with zero kernel crash!
4. **`ptrace` Privilege Escalation & Register Tampering:** Tracer tries setting `RFLAGS.IF = 0` (disabling hardware interrupts from Ring 3!) or setting non-canonical `RIP = 0x0001_0000_0000_0000` (triggering `#GP` on `sysretq`!) via `PTRACE_SETREGS` -> `cm_ptrace_sanitize_rflags` strips privileged bits, and canonical-VA check rejects non-canonical `RIP`/`RSP` (or forces `iretq` return path, preventing the classic Intel `sysretq` kernel-GS swap vulnerability!).
5. **`ptrace` `POKETEXT` on Shared Read-Only Executable (`libc` / `dewbug` Breakpoints):** Must break CoW privately in the tracee's page table (never modifying the shared page-cache frame seen by other processes!) and flush I-cache on RISC-V 64 (`fence.i` + remote SBI `rfence_i`) & AArch64 (`dc cvau` + `ic ivau`).
6. **`inotify` Event Flood (`max_queued_events = 16384`):** When queue hits cap, appends a single `IN_Q_OVERFLOW` (`wd = -1`) sentinel event and drops subsequent events until userspace drains, preventing kernel OOM.
7. **`copy_file_range` Cross-FS & Huge Count:** Supports both intra-FS and cross-FS copies (e.g., `tmpfs` -> `ext4`), clamps single call chunk to `MAX_RW_COUNT`, checks `signal_pending()` every 256 KiB, and rejects overlapping same-inode ranges with `-EINVAL`.

---

## 8. Multi-Tier & Upstream Test Matrix

- **Tier 0 (`tests/unit/` — `just test-unit`):**
  - `test_io_uring_model.dew`: ring sizing (`1..32768`), hostile `sq_tail` wrap/garbage, `sqe_idx >= sq_entries` drop, CQ overflow, `IOSQE_IO_LINK` cancel cascade.
  - `test_rseq_ptrace_model.dew`: `rseq` IP boundary & wraparound, `abort_ip` inside CS rejection, `ptrace_may_access` matrix, `RFLAGS` sanitization, `inotify` coalescing & `IN_Q_OVERFLOW`, `copy_file_range` overlap matrix.
- **Tier 1 (`tests/sim/test_advanced_uabi_sim.dew` — `just test-sim`):**
  - Simulated `io_uring` batch `READV`/`WRITEV`/`OPENAT`/`POLL_ADD`/`TIMEOUT`, `inotify` create/rename/delete/overflow, `xattr` CRUD, `sendfile`/`copy_file_range` integrity.
- **Tier 2 (QEMU x86-64 & riscv64 `just test-qemu`):**
  - Real Ring-3 / U-mode tests: `liburing`-compatible `io_uring` echo server + file I/O, `rseq` forced-preemption abort test, `inotify` watcher, and **running self-hosted `dewbug` (and GDB) inside DewOS** setting breakpoints (`POKETEXT`), single-stepping (`SINGLESTEP`), reading registers (`GETREGSET`), and inspecting variables!
- **Tier 3 (Upstream Conformance Suites — Milestone M10/M11):**
  - **`liburing` test suite (core slice):** `nop`, `read-write`, `open-close`, `poll-ring`, `timeout`, `link`, `cq-overflow`, `ring-leak`.
  - **Linux `kselftest`:** `tools/testing/selftests/rseq/` (`basic_test`, `param_test`), `tools/testing/selftests/ptrace/` (`peeksiginfo`, `get_syscall_info`).
  - **gVisor `test/syscalls/linux/`:** `ptrace_test`, `inotify_test`, `xattr_test`, `sendfile_test`, `copy_file_range_test`, `rseq_test`, `io_uring_test`.
  - **LTP `syscalls`:** `io_uring01..02`, `ptrace01..11`, `inotify01..12`, `sendfile02..09`, `copy_file_range01..03`, `getxattr01..05`, `setxattr01..03`.
  - **DewOS Native Tooling:** `dewbug` debugging a Dew binary live inside DewOS on both `x86_64` and `riscv64`!

---

## 9. Exit Gate Checklist

- [ ] `kernel/00_uabi/advanced_uabi.dew` verified by `just check-uabi` on `x86_64` and `riscv64`.
- [ ] `just check-layers` passes cleanly (`85_syscall` -> `00..80`, zero calls to `90_init`).
- [ ] `just prove-strict` verifies `io_uring_model.dew`, `rseq_ptrace_model.dew`, `advanced_uabi_proofs.dew`, and all `85_syscall/` files with **0 `assume`**.
- [ ] `just audit-proofs` confirms P2–P4 proofs including hostile `io_uring` tail bound, `rseq` non-looping abort, and `ptrace` privilege/register sanitization.
- [ ] `just audit-unsafe` confirms 5-point `// SAFETY:` blocks and `<= 240` unsafe LOC.
- [ ] `just audit-locks` confirms `uring_lock` (`08`) < `VFS_INODE` (`15`) < `ptrace_lock` (`18`) < `MM_VMA` (`20`) < `inotify->group_mutex` (`28`) < `LOCK_RANK_WAITQ` (`82`) < `uring->completion_lock` (`84`) < `LOCK_RANK_SCHED_RQ` (`88`).
- [ ] `just test-unit`, `just test-sim`, `just build-all`, and `just test-qemu` pass cleanly.
- [ ] M10 Tier-3 gate: `kselftest/{rseq,ptrace}`, gVisor `{ptrace,inotify,xattr,sendfile,copy_file_range,io_uring}_test`, `liburing` core slice, and live `dewbug` debugging inside DewOS pass on both `x86_64` and `riscv64`.
