# Spec 13: Pipes, FIFOs, `epoll`, `poll`/`select`, `eventfd`, `signalfd`, `timerfd`, & `memfd`

---

## 1. Subsystem ID, Layer, & Dependencies

| Field | Value |
| --- | --- |
| **Subsystem ID** | `SPEC-13` — `pipes_epoll_eventfd_ipc` |
| **Layer** | `50_fs` (FD-backed IPC, I/O multiplexing, & anonymous file objects) |
| **Public Symbol Prefix** | `pipe_`, `epoll_`, `poll_`, `eventfd_`, `signalfd_`, `timerfd_`, `memfd_` (file-private: `local fn` / `local const`) |
| **Allowed Callee Layers** | `00_uabi`, `05_core_math`, `10_arch`, `15_sync`, `20_mm`, `30_time` (for `timerfd` hrtimers & poll timeouts), `40_sched` (for `signalfd` & `SIGPIPE`), and Layer-50 VFS/FD core (`vfs_*`, `fd_*`, `tmpfs_*`) |
| **Forbidden Dependencies** | `60_drivers`, `70_net`, `80_security`, `85_syscall`, `90_init` |
| **Target Milestone** | **M4** (Pipes, FIFOs, `epoll`, `poll`/`ppoll`, `select`/`pselect6`, `eventfd2`, `signalfd4`, `timerfd_*`, `memfd_create` + seals, `splice`/`tee`) |

### File Map
- `kernel/00_uabi/ipc_poll_abi.dew` — `EpollEvent` (arch-exact packed on x86-64 vs aligned on RV64/AArch64), `PollFd`, `SignalfdSiginfo` (`128` bytes), `ItimerSpec`, `EPOLL*`, `POLL*`, `EFD_*`, `SFD_*`, `TFD_*`, `MFD_*`, `F_SEAL_*`, `SPLICE_F_*`
- `kernel/05_core_math/pipe_ring_model.dew` — Pure verified power-of-2 ring-buffer arithmetic, `PIPE_BUF = 4096` atomic write planner, `F_SETPIPE_SZ` power-of-2 rounding & cap validator, reader/writer EOF & `EPIPE`/`SIGPIPE` transition table
- `kernel/05_core_math/epoll_graph_model.dew` — Pure verified `epoll` interest/ready state machine, `EPOLLET`/`EPOLLONESHOT`/`EPOLLEXCLUSIVE` re-arming transitions, and bounded DFS cycle + nesting-depth (`MAX_DEPTH = 5`) detector
- `kernel/05_core_math/event_timer_seal_model.dew` — Pure verified `eventfd` 64-bit saturating counter (`UINT64_MAX - 1 = 0xFFFF_FFFF_FFFF_FFFE`) + `EFD_SEMAPHORE` model, `timerfd` interval expiration counter, `memfd` monotonic seal bitmask (`F_SEAL_SEAL` irreversibility)
- `kernel/05_core_math/proofs/ipc_poll_proofs.dew` — P4 theorems (pipe ring no-wraparound & byte conservation, `epoll` DAG acyclicity + depth `<= 5`, `eventfd` counter never reaches `UINT64_MAX`, `memfd` seal monotonicity)
- `kernel/50_fs/pipe.dew` — Anonymous pipes (`pipe`/`pipe2`), named FIFOs (`S_IFIFO`), `F_GETPIPE_SZ`/`F_SETPIPE_SZ`, `splice`/`tee`/`vmsplice`
- `kernel/50_fs/epoll.dew` — `epoll_create1`, `epoll_ctl`, `epoll_wait`/`epoll_pwait`/`epoll_pwait2`
- `kernel/50_fs/poll_select.dew` — `poll`/`ppoll`, `select`/`pselect6`
- `kernel/50_fs/anon_fds.dew` — `eventfd`/`eventfd2`, `signalfd`/`signalfd4`, `timerfd_create`/`settime`/`gettime`, `memfd_create` + `F_ADD_SEALS`/`F_GET_SEALS`
- `tests/unit/test_pipe_ring_model.dew`, `tests/unit/test_epoll_graph_model.dew`, `tests/unit/test_event_timer_seal_model.dew`
- `tests/sim/test_ipc_poll_sim.dew`

---

## 2. Linux UABI Contract

### 2.1 Syscalls (x86-64 / `asm-generic` RV64 & AArch64)

| Syscall | x86-64 `#` | Generic `#` | Semantics & Key Flags |
| --- | ---: | ---: | --- |
| `pipe` / `pipe2` | `22` / `293` | `—` / `59` | `pipe2` flags: `O_CLOEXEC`, `O_NONBLOCK`, `O_DIRECT` (packet mode); unknown flag -> `-EINVAL` |
| `splice` / `tee` / `vmsplice` | `275`/`276`/`278` | `76`/`77`/`75` | `SPLICE_F_MOVE`, `SPLICE_F_NONBLOCK`, `SPLICE_F_MORE`, `SPLICE_F_GIFT`; at least one end must be pipe (`splice`) or both pipes (`tee`), else `-EINVAL` |
| `epoll_create` / `epoll_create1` | `213` / `291` | `—` / `20` | `epoll_create(size <= 0)` -> `-EINVAL`; `epoll_create1(flags)` accepts only `EPOLL_CLOEXEC` |
| `epoll_ctl` | `233` | `21` | `EPOLL_CTL_ADD(1)`, `EPOLL_CTL_DEL(2)`, `EPOLL_CTL_MOD(3)`; `EPOLLIN`, `EPOLLOUT`, `EPOLLRDHUP`, `EPOLLPRI`, `EPOLLERR`, `EPOLLHUP`, `EPOLLET`, `EPOLLONESHOT`, `EPOLLEXCLUSIVE` |
| `epoll_wait` / `epoll_pwait` / `epoll_pwait2` | `232`/`281`/`441` | `—`/`22`/`441` | `maxevents <= 0` or `> INT_MAX / sizeof(EpollEvent)` -> `-EINVAL`; `epoll_pwait2` accepts `Timespec` (nanosecond timeout) + atomic `sigmask` |
| `poll` / `ppoll` | `7` / `271` | `—` / `73` | `nfds > max(RLIMIT_NOFILE, 1024)` -> `-EINVAL`; negative `fd` ignored (`revents = 0`); invalid `fd` sets `POLLNVAL` |
| `select` / `pselect6` | `23` / `270` | `—` / `72` | `nfds < 0` or `> 1024` (or `RLIMIT_NOFILE`) -> `-EINVAL`; updates `timeval` with remaining time on Linux `select` |
| `eventfd` / `eventfd2` | `284` / `290` | `—` / `19` | `EFD_SEMAPHORE (1)`, `EFD_CLOEXEC`, `EFD_NONBLOCK`; read/write strictly 8-byte `U64` (`< 8` -> `-EINVAL`) |
| `signalfd` / `signalfd4` | `282` / `289` | `—` / `74` | `SFD_CLOEXEC`, `SFD_NONBLOCK`; `fd == -1` creates new, else updates mask; strips `SIGKILL`/`SIGSTOP`; read size `< 128` -> `-EINVAL` |
| `timerfd_create`/`settime`/`gettime` | `283`/`286`/`287` | `85`/`86`/`87` | `CLOCK_REALTIME`, `CLOCK_MONOTONIC`, `CLOCK_BOOTTIME`; `TFD_TIMER_ABSTIME`, `TFD_TIMER_CANCEL_ON_SET`; read 8-byte overrun count |
| `memfd_create` | `319` | `279` | `MFD_CLOEXEC`, `MFD_ALLOW_SEALING`, `MFD_NOEXEC_SEAL`, `MFD_EXEC`; name `<= 249` bytes (prefixed `"memfd:"`) |

### 2.2 Exact `#repr(C)` / `#repr(packed)` UABI Structs (`kernel/00_uabi/ipc_poll_abi.dew`)

```dew
// CRITICAL LINUX ABI DIFFERENCE:
// On x86-64, struct epoll_event is __attribute__((packed)) -> sizeof == 12, alignof == 4.
// On riscv64 / aarch64, struct epoll_event is naturally aligned -> sizeof == 16, alignof == 8!
#feature(target == "x86_64")
#repr(C)
#repr(packed)
pub struct EpollEvent {
    events: U32;
    data: U64;
} // sizeof == 12usize

#feature(target != "x86_64")
#repr(C)
pub struct EpollEvent {
    events: U32;
    pad: U32;
    data: U64;
} // sizeof == 16usize

#repr(C)
pub struct PollFd {
    fd: I32;
    events: I16;
    revents: I16;
} // sizeof == 8usize

#repr(C)
pub struct SignalfdSiginfo {
    ssi_signo: U32;
    ssi_errno: I32;
    ssi_code: I32;
    ssi_pid: U32;
    ssi_uid: U32;
    ssi_fd: I32;
    ssi_tid: U32;
    ssi_band: U32;
    ssi_overrun: U32;
    ssi_trapno: U32;
    ssi_status: I32;
    ssi_int: I32;
    ssi_ptr: U64;
    ssi_utime: U64;
    ssi_stime: U64;
    ssi_addr: U64;
    ssi_addr_lsb: U16;
    pad2: U16;
    ssi_syscall: I32;
    ssi_call_addr: U64;
    ssi_arch: U32;
    pad: [U8; 28];
} // sizeof == 128usize, alignof == 8usize
```

### 2.3 Key Semantics & Errno Precedence
- **Pipes (`PIPE_BUF = 4096`):**
  - Default capacity: `16` pages (`65536` bytes); adjustable via `fcntl(F_SETPIPE_SZ)` rounded up to next power of 2 in `[4096, pipe_max_size (1 MiB)]`; shrinking below current unread bytes returns `-EBUSY`.
  - Writes `<= PIPE_BUF`: atomic (never interleaved with other writers); under `O_NONBLOCK`, if free space `< count` -> `-EAGAIN` (all-or-nothing!).
  - Writes with `readers == 0`: deliver `SIGPIPE` to current thread and return `-EPIPE` (regardless of `O_NONBLOCK`).
  - Reads with `writers == 0` and buffer empty -> `0` (EOF); with `writers > 0` and empty -> block (or `-EAGAIN` if `O_NONBLOCK`).
  - **FIFOs:** Opening `O_RDONLY` blocks until a writer opens (unless `O_NONBLOCK` -> succeeds immediately); opening `O_WRONLY | O_NONBLOCK` with no readers returns `-ENXIO`; `O_RDWR` never blocks.
- **`epoll_ctl` Rules:**
  - Target FD is not pollable (regular file/dir) -> `-EPERM`; target FD equals `epfd` -> `-EINVAL`; duplicate `ADD` -> `-EEXIST`; missing `MOD`/`DEL` -> `-ENOENT`.
  - Adding an `epfd` inside another `epfd`: cycle -> `-ELOOP`; nesting depth `> 5` -> `-EINVAL`.
  - `EPOLLEXCLUSIVE`: only allowed on `EPOLL_CTL_ADD` (rejected on `MOD` -> `-EINVAL`), cannot be combined with `EPOLLONESHOT` or nested `epoll` targets (`-EINVAL`).
  - `EPOLLERR` and `EPOLLHUP` are ALWAYS monitored even if omitted from `event.events`.
- **`memfd` Seals (`F_ADD_SEALS` / `F_GET_SEALS`):**
  - `F_SEAL_SEAL (0x01)`, `F_SEAL_SHRINK (0x02)`, `F_SEAL_GROW (0x04)`, `F_SEAL_WRITE (0x08)`, `F_SEAL_FUTURE_WRITE (0x10)`.
  - Without `MFD_ALLOW_SEALING`, `F_ADD_SEALS` returns `-EPERM` (file implicitly has `F_SEAL_SEAL`). Adding `F_SEAL_WRITE` while writable `MAP_SHARED` VMAs exist returns `-EBUSY`.

---

## 3. Zone-1 Pure-Core Design

### 3.1 `pipe_ring_model.dew`
- **`PipeRingState`:** `(head: U64, tail: U64, cap: U32, readers: U32, writers: U32)` where `cap` is a power of 2 in `[4096, 1048576]` (`cap_mask = cap - 1`) and `0 <= head - tail <= cap`.
- **`cm_pipe_used(s)` / `cm_pipe_free(s)`:** Exact `head - tail` and `cap - (head - tail)` without wraparound overflow.
- **`cm_pipe_write_plan(s, req_len, nonblock)`:** Returns `PipeWriteAction`:
  - `writers == 0` impossible on write fd; `readers == 0` -> `SendSigpipeEpipe`.
  - `req_len == 0` -> `WriteDone(0)`.
  - `req_len <= 4096 && free < req_len`: if `nonblock` -> `ReturnEagain`, else `BlockWriter` (enforces POSIX `PIPE_BUF` atomicity!).
  - Otherwise returns `WriteChunk(min(req_len, free))` split into at most 2 contiguous slices `[off1..end1)` and `[0..len2)` in the ring.
- **`cm_pipe_round_size(req: U32, used: U32, max_sz: U32) -> I64`:** Rounds `req` up to power-of-2 multiple of `4096`, returns `-EBUSY` if `< used`, `-EPERM` if `> max_sz` (unprivileged).

### 3.2 `epoll_graph_model.dew`
- **Event Mask & Mode State Machine (`cm_epoll_eval_item`):**
  - Given `(interest_mask, revents, is_et, is_oneshot, armed)`: computes effective mask `ready = revents & (interest_mask | EPOLLERR | EPOLLHUP)`.
  - For `EPOLLONESHOT`: disarms (`armed = false`) atomically on delivery; requires `EPOLL_CTL_MOD` to re-arm.
  - For `EPOLLET`: delivers once per readiness edge transition (`!was_ready && is_ready`, or new wakeup event) and removes item from ready list on pop, whereas level-triggered re-queues if still ready.
- **Cycle & Depth Validator (`cm_epoll_check_dag`):** Bounded iterative DFS over up to `MAX_EPOLL_INSTANCES` graph adjacency model verifying `(a)` adding edge `parent -> child` creates no cycle (`-ELOOP`) and `(b)` longest path through `parent -> child` has length `<= 5` (`-EINVAL`).

### 3.3 `event_timer_seal_model.dew`
- **`cm_eventfd_write(cur: U64, add: U64, nonblock: Bool)`:** Rejects `add == 0xFFFF_FFFF_FFFF_FFFFu64` (`-EINVAL`); checks `add <= 0xFFFF_FFFF_FFFF_FFFEu64 - cur` (if not, blocks or `-EAGAIN`).
- **`cm_eventfd_read(cur: U64, is_sem: Bool, nonblock: Bool)`:** If `cur == 0`, blocks or `-EAGAIN`; if `is_sem`, returns `(val = 1, next = cur - 1)`; else returns `(val = cur, next = 0)`.
- **`cm_timerfd_expirations(now_ns: U64, next_ns: U64, interval_ns: U64)`:** Computes exact overrun count `1 + (now_ns - next_ns) / interval_ns` and advances `next_ns` without loop-spinning when a timer was missed for hours!
- **`cm_memfd_apply_seals(cur_seals: U32, add_seals: U32, has_writable_mmap: Bool) -> SealResult`:** Rejects unknown bits (`-EINVAL`), rejects if `(cur_seals & F_SEAL_SEAL) != 0` (`-EPERM`), rejects `F_SEAL_WRITE` when `has_writable_mmap` (`-EBUSY`), returns `cur_seals | add_seals`.

---

## 4. Zone-2 / Zone-3 Unsafe Shell & Hardware Interface

- **Pipe Ring Buffer Storage:** Array of page frames `[FrameId; 256]` (up to `1 MiB`) allocated lazily via `pmm_alloc_order(0)` on demand and returned on `close`. `splice` between two pipes or page-cache -> pipe transfers `FrameId` references (incrementing frame refcount) for **zero-copy** page movement!
- **`epoll` Waitqueue Callbacks:** Each `EpItem` (allocated from `slab_epitem_cache`) registers a lightweight `WaitEntry` callback (`epoll_poll_callback`) on the target file's `WaitQueue` (`LOCK_RANK_WAITQ = 82`). Per `LOCK_ORDERING.md`, wakeup callbacks from `WaitQueue` (`82`) MUST NOT synchronously lock `LOCK_RANK_IPC_EPOLL` (`70`); instead they append `EpItem` to `ep->ready_list` under `ep->ready_lock` (`SpinLockIrq`, `RANK_84`, strictly between `WAITQ` `82` and `SCHED_RQ` `88`) and wake `ep->waitq`!
- **Uaccess Safety:** `epoll_wait` builds an array of `EpollEvent` in a kernel staging buffer (up to 64 events per batch) with `zeroed::<EpollEvent>()` (zeroing the 4-byte `pad` on RV64/AArch64!) and copies out via `uaccess_copy_to_user` **after** releasing `ep->mtx` and `ep->ready_lock`.
- **Unsafe LOC Budget for `50_fs/{pipe,epoll,poll_select,anon_fds}.dew`:** `<= 150` unsafe LOC total.
- **5-Point `// SAFETY:` Block Example (pipe ring frame copy):**
  ```dew
  // SAFETY:
  // 1. Validity/Bounds: page_idx = (tail >> 12) & (nr_pages - 1) < nr_pages; off + chunk <= 4096.
  // 2. Alignment: PageAddr HHDM mapping is 4096-byte aligned; byte copy requires alignment 1.
  // 3. Aliasing: pipe->io_mutex (sleepable, RANK_32) serializes uaccess copy; ring metadata updated under LOCK_RANK_IPC_PIPE_TTY (72) outside uaccess.
  // 4. Context: Process syscall context; IRQs enabled; zero spinlocks held across uaccess_copy_from_user.
  // 5. Proof: cm_pipe_write_plan proves slice1_off + slice1_len <= 4096u32 (K_CORE).
  ```
- **Zone-3 Assembly:** Zero `.S` changes.

---

## 5. Concurrency, Lock Ranks, & IRQ Matrix

| Lock | Type | Canonical Rank | Protects | Ordering Rule |
| --- | --- | --- | --- | --- |
| `ep_loop_mutex` | `Mutex` | `RANK_28` (sleepable) | Global `epoll` nesting/cycle check during `EPOLL_CTL_ADD` of another `epfd` | Acquired ONLY when target is itself an `epoll` FD; strictly before `ep->mtx` |
| `ep->mtx` | `Mutex` | `RANK_29` (sleepable) | `epoll` interest red-black/hash tree (`ep_ctl` & `ep_wait` drain) | Never acquired from IRQ; strictly before target sleep locks & `LOCK_RANK_IPC_EPOLL` (`70`) |
| `pipe->io_mutex` | `Mutex` | `RANK_32` (sleepable) | Pipe `PIPE_BUF` atomic user-copy serialization & `F_SETPIPE_SZ` | For `tee`/`splice` between 2 pipes, lock ascending pipe address |
| `ep->lock` | `SpinLockIrq` | `LOCK_RANK_IPC_EPOLL` (`70`) | `epoll` poll registration / readiness query | Strictly BEFORE `LOCK_RANK_IPC_PIPE_TTY` (`72`), `NET_STACK` (`75`), & `WAITQ` (`82`) |
| `pipe->ring_lock` / `eventfd->lock` / `timerfd->lock` | `SpinLockIrq` | `LOCK_RANK_IPC_PIPE_TTY` (`72`) | Pipe ring indices, `eventfd` 64-bit counter, `timerfd` tick count & hrtimer arm/cancel | Same lock taken by `timerfd` hrtimer callback; paired `pipe_lock_pair(a, b)` in ascending address order |
| `waitqueue_lock` | `SpinLockIrq` | `LOCK_RANK_WAITQ` (`82`) | Waiter sleep/wake queues | Strictly before `ep->ready_lock` (`84`) & `LOCK_RANK_SCHED_RQ` (`88`) |
| `ep->ready_lock` | `SpinLockIrq` | `RANK_84` (per `LOCK_ORDERING.md`) | `epoll` ready list (`rdllist`) & `ovflist` | Acquired inside `epoll_poll_callback` from `WAITQ` (`82`) in any IRQ/SoftIRQ without inverting `IPC_EPOLL` (`70`)! |

- **Double-Pipe Deadlock Prevention (`splice`/`tee`):** Uses `pipe_lock_pair(a, b)` in canonical ascending address order (`a < b`, per `LOCK_ORDERING.md` §4); if `p1 == p2`, `tee` returns `-EINVAL`.
- **IRQ Context Matrix:**
  - `epoll_poll_callback` & `timerfd_hrtimer_cb`: Safe in **Process, SoftIRQ, and HardIRQ** (uses ONLY `SpinLockIrq` at `72`/`82`/`84`, zero allocations).
  - `pipe_*`, `epoll_ctl`, `epoll_wait`, `poll`, `select`, `memfd_create`: Strictly **Process/Syscall** context.

---

## 6. Hardened `--prove-strict` Obligations Table

| Target Symbol / Unit | Tier | Contract / Invariant / Theorem | `K_CORE` / Pass-D |
| --- | --- | --- | --- |
| `cm_pipe_write_plan` | **P2** | `requires s.head >= s.tail && s.head - s.tail <= (s.cap as U64) && is_pow2(s.cap)`; `returns(p => p.slice1_len + p.slice2_len <= s.cap - ((s.head - s.tail) as U32))` | `K_CORE` (elides ring-buffer wraparound bounds) |
| `cm_pipe_round_size` | **P2** | `returns(r => r < 0i64 \|\| (r >= 4096i64 && (r as U32) >= used && is_pow2(r as U32)))` | `K_CORE` |
| `cm_epoll_check_dag` | **P2 + P3** | `returns(r => r == 0i32 \|\| r == -40i32 \|\| r == -22i32)`; bounded DFS `invariant depth <= 6u32 && visited <= max_nodes`; `decreases max_nodes - visited` | `K_CORE` |
| `cm_epoll_eval_item` | **P2** | Proves `EPOLLERR` & `EPOLLHUP` are always delivered regardless of `interest_mask`, and `EPOLLONESHOT` transitions `armed: true -> false` | `K_CORE` |
| `cm_eventfd_write` | **P2** | `requires cur <= 0xFFFFFFFFFFFFFFFEu64`; `returns(r => r.err != 0i32 \|\| (r.next <= 0xFFFFFFFFFFFFFFFEu64 && r.next >= cur))` | `K_CORE` |
| `cm_timerfd_expirations` | **P2** | `requires interval_ns > 0u64 && now_ns >= next_ns`; `returns(r => r.ticks >= 1u64 && r.new_next_ns > now_ns)` | `K_CORE` (elides div-by-zero on `interval_ns`) |
| `cm_memfd_apply_seals` | **P2** | Proves `(cur & F_SEAL_SEAL) != 0 ==> err == -1i32` (`-EPERM`) and `(result & cur) == cur` (monotonic) | `K_CORE` |
| `ipc_poll_proofs.dew`: `lemma_pipe_ring_conservation` | **P4** | Proves write of `n` bytes followed by read of `m <= n` preserves `used' == used + n - m` with zero wraparound loss | Theorem (`0 assume`) |
| `ipc_poll_proofs.dew`: `lemma_epoll_dag_max_depth_5` | **P4** | Proves `cm_epoll_check_dag` rejects any cycle and any path of depth `>= 6` | Theorem (`0 assume`) |
| `ipc_poll_proofs.dew`: `lemma_eventfd_never_max_u64` | **P4** | Inductive proof over arbitrary sequences of reads/writes that `counter != 0xFFFFFFFFFFFFFFFFu64` | Theorem (`0 assume`) |
| `ipc_poll_proofs.dew`: `lemma_memfd_seals_irreversible` | **P4** | Proves no sequence of `cm_memfd_apply_seals` ever clears a previously set seal bit | Theorem (`0 assume`) |

---

## 7. Adversarial Edge Cases & Failure Modes

1. **Nested `epoll` Cycle & Depth-6 Attack:** `ep1 -> ep2 -> ep3 -> ep4 -> ep5 -> ep6` rejected with `-EINVAL`; `ep1 -> ep2 -> ep1` rejected with `-ELOOP`; concurrent `EPOLL_CTL_ADD` across two CPUs serialized by `ep_loop_mutex` (`RANK_28`) so simultaneous `ep1->ep2` and `ep2->ep1` cannot form a hidden cycle!
2. **Closing an FD Still Registered in `epoll`:** Because `epoll` indexes by `(File*, fd)` and hooks `vfs_file_release`, closing the last FD referencing a `File` automatically removes its `EpItem` from all `epoll` instances; closing a `dup`'d FD while another FD keeps the `File` open leaves the `EpItem` active (exact Linux behavior!).
3. **`EPOLLET` Lost-Wakeup Race:** If an event arrives between `epoll_wait` draining `rdllist` and sleeping, the `ovflist` capture + sequence check ensures zero lost wakeups.
4. **`EPOLLEXCLUSIVE` Thundering Herd:** When 64 worker threads wait on one listening socket/pipe with `EPOLLEXCLUSIVE`, a single readiness wakeup wakes **at most one** exclusive waiter (plus any non-exclusive waiters).
5. **Broken Pipe (`SIGPIPE`) vs `MSG_NOSIGNAL` / Ignored `SIGPIPE`:** Writing to a pipe with 0 readers queues `SIGPIPE` to the calling thread and returns `-EPIPE`; if `SIGPIPE` is ignored or blocked, syscall still returns `-EPIPE`.
6. **`signalfd` vs Normal Signal Delivery:** `signalfd` only dequeues signals that are **pending** (typically blocked with `sigprocmask`); reading `signalfd` atomically removes the signal from `pending`/`shared_pending` under `task_sig_lock`.
7. **`timerfd` Clock Jump (`CLOCK_REALTIME` + `TFD_TIMER_CANCEL_ON_SET`):** When `clock_settime(CLOCK_REALTIME)` jumps the wall clock, armed `CANCEL_ON_SET` timerfds wake waiters and return `-ECANCELED` on `read()`.
8. **`memfd` Seal + `mmap` Race:** Taking `inode->i_rwsem` write lock + checking `i_mmap_writable == 0` atomically prevents a concurrent `mmap(PROT_WRITE, MAP_SHARED)` from racing with `F_ADD_SEALS(F_SEAL_WRITE)`.

---

## 8. Multi-Tier & Upstream Test Matrix

- **Tier 0 (`tests/unit/` — `just test-unit`):**
  - `test_pipe_ring_model.dew`: `PIPE_BUF` atomicity boundaries (`4095`, `4096`, `4097`), wraparound slicing, `F_SETPIPE_SZ` rounding/shrink `-EBUSY`.
  - `test_epoll_graph_model.dew`: depth 1..6 chains, cycles of length 1..5, `EPOLLET` edge re-arm, `EPOLLONESHOT` disarm/re-arm.
  - `test_event_timer_seal_model.dew`: `eventfd` `UINT64_MAX - 1` overflow blocking, `EFD_SEMAPHORE`, `timerfd` multi-billion-tick overrun math, `memfd` seal monotonicity.
- **Tier 1 (`tests/sim/test_ipc_poll_sim.dew` — `just test-sim`):**
  - Multi-threaded producer/consumer pipe stress (`<= PIPE_BUF` atomicity check across 8 writers), `epoll` edge-triggered + oneshot + exclusive stress, `eventfd`/`timerfd`/`signalfd`/`memfd` end-to-end simulation.
- **Tier 2 (QEMU x86-64 & riscv64 `just test-qemu`):**
  - Verify `sizeof(EpollEvent) == 12` on x86-64 and `16` on riscv64 in real userspace binaries; pipe/epoll/timerfd real-timer wakeup tests.
- **Tier 3 (Upstream Conformance Suites — Milestone M4/M11):**
  - **gVisor `test/syscalls/linux/`:** `pipe_test`, `epoll_test`, `poll_test`, `ppoll_test`, `select_test`, `pselect_test`, `eventfd_test`, `signalfd_test`, `timerfd_test`, `memfd_test`, `splice_test`.
  - **Linux `kselftest`:** `tools/testing/selftests/memfd/memfd_test`, `tools/testing/selftests/timers/timerfd_test`, `tools/testing/selftests/filesystems/epoll/`.
  - **LTP `syscalls`:** `pipe01..15`, `pipe2_01..04`, `epoll_create1_01..02`, `epoll_ctl01..05`, `epoll_wait01..07`, `epoll_pwait01..05`, `poll01..02`, `select01..04`, `eventfd01..06`, `signalfd01..04`, `timerfd01..04`, `memfd_create01..04`, `splice01..09`, `tee01..02`.

---

## 9. Exit Gate Checklist

- [ ] `kernel/00_uabi/ipc_poll_abi.dew` verified by `just check-uabi` on both `x86_64` (`EpollEvent` = 12B packed) and `riscv64` (`EpollEvent` = 16B aligned).
- [ ] `just check-layers` passes cleanly.
- [ ] `just prove-strict` verifies `pipe_ring_model.dew`, `epoll_graph_model.dew`, `event_timer_seal_model.dew`, `ipc_poll_proofs.dew`, and all `50_fs/` IPC files with **0 `assume`**.
- [ ] `just audit-proofs` confirms P2–P4 contracts and zero checkbox proofs.
- [ ] `just audit-unsafe` confirms 5-point `// SAFETY:` blocks and `<= 150` unsafe LOC.
- [ ] `just audit-locks` confirms `LOCK_RANK_IPC_EPOLL` (`70`) < `LOCK_RANK_IPC_PIPE_TTY` (`72`) < `LOCK_RANK_WAITQ` (`82`) < `ep->ready_lock` (`84`) < `LOCK_RANK_SCHED_RQ` (`88`).
- [ ] `just test-unit`, `just test-sim`, `just build-all`, and `just test-qemu` pass cleanly.
- [ ] M4 Tier-3 gate: gVisor `pipe_test`, `epoll_test`, `eventfd_test`, `signalfd_test`, `timerfd_test`, `memfd_test` and `kselftest/memfd` pass.
