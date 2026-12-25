# DewOS Lock Ordering & Concurrency Discipline (`LOCK_ORDERING.md`)

**Status:** Binding engineering policy
**Mechanical Enforcement:** Runtime debug `lockdep` (`kernel/15_sync/lockdep.dew`) + static audit `tools/audit_locks.py` (`just audit-locks`)
**Applies to:** Every `Mutex`, `RwSem`, `SpinLock`, `RwSpinLock`, and IRQ-masked critical section in `kernel/`

---

## 1. Fundamental Deadlock-Freedom Invariant

Every lock in DewOS is statically assigned an integer rank in **`RANK_00`..`RANK_99`**.

**The Global Lock Order Law:**
> If a CPU currently holds a lock of rank $R_{\text{held}}$, it may ONLY acquire another lock of rank $R_{\text{next}}$ if:
> 1. **Strict Ascension:** $R_{\text{next}} > R_{\text{held}}$, **OR**
> 2. **Documented Same-Rank Tie-Break:** $R_{\text{next}} == R_{\text{held}}$ AND the lock class explicitly defines a deterministic total order (Section 4) AND the acquisition uses the paired `*_lock_nested(a, b)` helper.

Violating this order (an AB-BA inversion) is an **S1 defect** and immediately panics under debug `lockdep`.

---

## 2. Global Lock Rank Hierarchy (`RANK_00`..`RANK_99`)

Ranks `05..49` are **sleepable locks** (`Mutex`, `RwSem`) — acquirable ONLY in `THREAD_PREEMPTIBLE` context.
Ranks `50..99` are **spinlocks** (`SpinLock`, `RwSpinLock`) — preemption is disabled while held; ranks `>= 65` (and any lock taken in an IRQ handler) MUST use IRQ-saving (`lock_irqsave` / `unlock_irqrestore`).

| Rank | Constant Name | Lock Kind | IRQ Policy | Owner / Subsystem |
| --- | --- | --- | --- | --- |
| `05` | `LOCK_RANK_NS_CGROUP` | `Mutex` / `RwSem` | Preemptible | Mount namespace, PID/UTS/IPC/net namespace topology, cgroup v2 hierarchy |
| `10` | `LOCK_RANK_FS_SUPER` | `RwSem` / `Mutex` | Preemptible | Filesystem superblock mount/unmount, ext2/ext4 JBD2 journal transaction |
| `12` | `LOCK_RANK_VFS_RENAME` | `Mutex` | Preemptible | Per-superblock cross-directory `rename(2)` serialization lock (acquired BEFORE `LOCK_RANK_VFS_INODE` for cross-dir renames) |
| `15` | `LOCK_RANK_VFS_INODE` | `RwSem` / `Mutex` | Preemptible | VFS inode content/metadata (`i_rwsem`: directory before child; rename uses `RANK_12` above) |
| `20` | `LOCK_RANK_MM_VMA` | `RwSem` | Preemptible | Per-`AddressSpace` VMA tree lock (`mmap_rwsem`: `mmap`/`munmap`/`mprotect`/`mremap`/`brk`/`#PF`) |
| `25` | `LOCK_RANK_MM_PAGECACHE` | `Mutex` | Preemptible | File page-cache writeback / truncate / folio sleep lock |
| `30` | `LOCK_RANK_TTY_LDISC` | `Mutex` | Preemptible | TTY line discipline (`N_TTY`) & PTY configuration (master before slave) |
| `35` | `LOCK_RANK_NET_SOCK_SLEEP` | `Mutex` | Preemptible | Socket user-context serialization (`connect`/`bind`/`listen`/`setsockopt`/`AF_UNIX`) |
| `40` | `LOCK_RANK_BLK_DEV` | `Mutex` | Preemptible | Block device / partition table / device probe & hotplug configuration |
| `45` | `LOCK_RANK_SECCOMP_CRED` | `Mutex` | Preemptible | Seccomp filter installation (`TSYNC`), process credential/setuid group updates |
| --- | **SLEEPABLE / ATOMIC BOUNDARY (`50`)** | --- | --- | **NO sleepable lock (`< 50`), NO blocking I/O, NO `copy_{from,to}_user` below this line** |
| `50` | `LOCK_RANK_VFS_DCACHE` | `SpinLock` | Preempt-off | VFS dentry cache, inode hash table, mount hash lookup buckets |
| `55` | `LOCK_RANK_FD_TABLE` | `SpinLock` | Preempt-off | Process open file descriptor table (`fd_table`) |
| `60` | `LOCK_RANK_MM_PTL` | `SpinLock` | Preempt-off | Per-`AddressSpace` (or per-page-table-page) PTE mutation & TLB shootdown lock |
| `62` | `LOCK_RANK_TASK_PID` | `SpinLock` | IRQ-save | Task list, PID/TGID/PGID/SID hash table, parent/child exit/wait linkage |
| `65` | `LOCK_RANK_SIGNAL` | `SpinLock` | IRQ-save | Per-process `sighand` (pending masks, signal actions, `sigqueue`) |
| `68` | `LOCK_RANK_FUTEX_BUCKET` | `SpinLock` | Preempt-off | Futex hash-bucket waitqueue lock |
| `70` | `LOCK_RANK_IPC_EPOLL` | `SpinLock` | IRQ-save | `epoll` instance lock (acquired BEFORE underlying file/pipe/socket waitqueue lock) |
| `72` | `LOCK_RANK_IPC_PIPE_TTY` | `SpinLock` | IRQ-save | Pipe ring buffer, `eventfd`, `timerfd`, `signalfd`, TTY input/output ring |
| `75` | `LOCK_RANK_NET_STACK` | `SpinLock` | IRQ-save | Socket RX/TX queues, TCP TCB, ARP/neighbor cache, routing table, Netlink queues |
| `78` | `LOCK_RANK_DRV_HWQ` | `SpinLock` | IRQ-save | VirtIO virtqueues, NVMe submission/completion queues, AHCI ports, PCIe config |
| `82` | `LOCK_RANK_WAITQ` | `SpinLock` | IRQ-save | Generic `WaitQueue` head lock |
| `85` | `LOCK_RANK_TIMER_WHEEL` | `SpinLock` | IRQ-save | Per-CPU hierarchical hrtimer wheel & clocksource seqlock |
| `88` | `LOCK_RANK_SCHED_RQ` | `SpinLock` | IRQ-save | Per-CPU scheduler runqueue (`rq->lock`) |
| `90` | `LOCK_RANK_MM_SLAB` | `SpinLock` | IRQ-save | Kernel slab allocator per-cache / partial-list lock |
| `92` | `LOCK_RANK_MM_PMM` | `SpinLock` | IRQ-save | Physical buddy page-frame allocator (`pmm_buddy`) — strictly AFTER `MM_SLAB` so slab refill can request frames! |
| `95` | `LOCK_RANK_KLOG_CONSOLE` | `SpinLock` | IRQ-save | Kernel log ring buffer & COM1 UART / OpenSBI console output (strict leaf lock) |
| `99` | `LOCK_RANK_PANIC` | `SpinLock` | IRQ-off | Fatal kernel panic serialization (`trylock` only with bounded spin cap) |

### Key Subsystem Cross-Order Invariants
- **VFS -> MM (`15 -> 20 -> 25 -> 60 -> 90 -> 92`):** Reading/writing a file or handling a file-backed page fault takes `VFS_INODE` (or `MM_VMA` in `#PF` -> read-only page-cache lookup without reacquiring `VFS_INODE` write lock — **IMPORTANT:** page-fault handlers MUST NEVER acquire `LOCK_RANK_VFS_INODE` while holding `LOCK_RANK_MM_VMA`!).
  - To prevent `VFS_INODE <-> MM_VMA` AB-BA deadlock during `read(2)`/`write(2)` into an `mmap`'d buffer: perform `uaccess_copy_*` ONLY outside `MM_VMA` and fault-in or drop/re-check per Linux's `fault_in_readable`/`fault_in_writeable` pattern, OR acquire `VFS_INODE` strictly before `MM_VMA` and ensure `#PF` on a file mapping accesses the page cache via `MM_PAGECACHE` (`RANK_25`), never `VFS_INODE` (`RANK_15`).
- **`epoll` -> pipe/socket/waitqueue (`70 -> 72/75 -> 82`):** `epoll_wait`/`epoll_ctl` locks `IPC_EPOLL` (`70`) before polling/registering on a pipe (`72`), socket (`75`), or `WaitQueue` (`82`). Wakeup callbacks from `WaitQueue` (`82`) into `epoll` MUST NOT synchronously lock `IPC_EPOLL` (`70`) — instead they set an atomic ready flag and schedule a deferred wake or use an `epoll_ready_lock` at `RANK_84` (strictly between `WAITQ` `82` and `SCHED_RQ` `88`).
- **Slab -> Buddy (`90 -> 92`):** `LOCK_RANK_MM_SLAB` (`90`) strictly precedes `LOCK_RANK_MM_PMM` (`92`) so slab refill can call `pmm_alloc_pages` while holding the slab cache lock. `pmm_buddy` NEVER calls `slab_alloc`.
- **Console Leaf (`95`):** `LOCK_RANK_KLOG_CONSOLE` (`95`) is a strict leaf lock — `klog` NEVER allocates memory, NEVER wakes tasks, and NEVER acquires any lock `< 95`.

---

## 3. Exact Nesting & Context Rules

1. **No Sleeping Under Spinlocks or IRQ-Off:**
   - Never acquire any lock with `rank < 50` (`Mutex`, `RwSem`) while holding any lock with `rank >= 50`, while preemption is disabled, or while IRQs are masked.
   - Never call `sched_yield`, `waitq_sleep`, `futex_wait`, or blocking I/O while holding a spinlock or with IRQs disabled.
2. **No `uaccess` Under Spinlocks:**
   - Never call `uaccess_copy_from_user` / `uaccess_copy_to_user` while holding ANY spinlock (`rank >= 50`) or with IRQs disabled. A userspace page fault may need to acquire `LOCK_RANK_MM_VMA` (`20`) and sleep on disk I/O.
3. **IRQ-Save Rule (`rank >= 62` or any IRQ-accessed lock):**
   - If a spinlock is EVER acquired inside a `HARD_IRQ` or `SOFTIRQ_BH` handler, EVERY thread-context acquisition of that lock MUST use `spin_lock_irqsave` / `spin_unlock_irqrestore`. Using plain `spin_lock` on an IRQ-shared lock causes instant single-CPU self-deadlock when the IRQ fires on the same core.
4. **No Blocking Allocation Under Spinlocks:**
   - Memory allocation under any spinlock MUST use `ALLOC_ATOMIC` (non-blocking slab/PMM fastpath returning `Option::None` on exhaustion — never reclaim/sleep).
   - Never call `slab_alloc` / `pmm_alloc` while holding `LOCK_RANK_MM_PMM` (`92`) or `LOCK_RANK_KLOG_CONSOLE` (`95`).
5. **No Recursive Self-Locking:**
   - DewOS locks are strictly non-recursive. Acquiring the same lock instance twice on the same CPU is an immediate deadlock (`lockdep` panic).

---

## 4. Same-Rank Ordering Rules (Tie-Breaking)

When an operation genuinely requires holding **two distinct lock instances of the exact same rank**, callers MUST use the paired `*_lock_pair(a, b)` helper implementing the deterministic total order below:

| Rank | Lock Class | Required Total Order for Simultaneous Acquisition |
| --- | --- | --- |
| `15` | `LOCK_RANK_VFS_INODE` | **1st:** Always hold `LOCK_RANK_VFS_RENAME` (`12`) for cross-directory renames. **2nd:** Ancestor directory BEFORE descendant directory. **3rd:** If neither is an ancestor of the other, lock in strictly ascending `(sb_id, ino_num)` order. |
| `30` | `LOCK_RANK_TTY_LDISC` | Always lock PTY **master** before PTY **slave**. |
| `35` | `LOCK_RANK_NET_SOCK_SLEEP` | Ascending socket object address (`VirtAddr::raw(a) < VirtAddr::raw(b)`). |
| `50` | `LOCK_RANK_VFS_DCACHE` | Parent dentry before child dentry; unrelated buckets in ascending bucket index. |
| `68` | `LOCK_RANK_FUTEX_BUCKET` | Ascending hash-bucket index (`idx_a < idx_b`) for `FUTEX_REQUEUE` / `FUTEX_CMP_REQUEUE`. If `idx_a == idx_b`, acquire once. |
| `72` | `LOCK_RANK_IPC_PIPE_TTY` | Ascending object address (`a < b`) for `splice(2)` between two pipes. |
| `88` | `LOCK_RANK_SCHED_RQ` | Ascending `cpu_id` (`cpu_a < cpu_b`) during SMP load balancing / task migration. |

---

## 5. Runtime Debug `lockdep` Design (`kernel/15_sync/lockdep.dew`)

Enabled automatically in all Tier-1 (`test-sim`), Tier-2 (`test-qemu`), and debug builds via `#feature(debug_lockdep)`:

- **Per-CPU Held-Lock Stack:** Each CPU maintains a fixed-size stack (`MAX_HELD_LOCKS = 16usize`) in its `PerCpuData` struct storing `{ lock_addr: USize; rank: U8; irq_saved: Bool; is_sleepable: Bool; name_id: U16 }`.
- **Checks Executed on Every `lock()`:**
  1. **Context check:** If `is_sleepable` (`rank < 50`), verify `ctx == THREAD_PREEMPTIBLE` and `held_spinlock_count == 0` and `irqs_enabled()`.
  2. **Self-deadlock check:** Scan held stack (`0..depth`) and panic if `lock_addr` is already present.
  3. **Strict rank monotonicity:** If `depth > 0`, verify `new_rank > top.rank` (or `new_rank == top.rank` ONLY via `*_lock_pair` with `new_addr > top.lock_addr`).
  4. **IRQ-inversion check:** If a lock with `rank >= 62` is acquired in thread context without `irq_saved == true`, panic immediately (even if no IRQ happened to fire during the test!).
  5. **Stack overflow check:** Panic if `depth >= MAX_HELD_LOCKS` (excessive lock nesting is a design bug).
- **Checks Executed on Every `unlock()`:**
  - Verify the lock is currently held (prefer strict LIFO; allow out-of-order hand-over-hand unlock only for explicitly flagged `HAND_OVER_HAND` locks like VFS path walk).
- **Checks Executed on `sched_schedule()` / `uaccess_*()` / `ALLOC_SLEEP`:**
  - Assert `held_spinlock_count == 0` and `preempt_count == 0` and `irqs_enabled()`.

---

## 6. Static Audit Rules (`tools/audit_locks.py` / `just audit-locks`)

`just audit-locks` statically scans `kernel/**/*.dew` to enforce:
1. Every `SpinLock::init`, `RwSpinLock::init`, `Mutex::init`, and `RwSem::init` passes a named `LOCK_RANK_*` constant defined in `kernel/15_sync/lock_ranks.dew` (no raw magic rank integers).
2. Every lock with `rank >= 62` is acquired ONLY via `*_lock_irqsave` / `*_trylock_irqsave` (never bare `spin_lock`).
3. No call to `uaccess_*`, `mutex_lock`, `rwsem_*`, `waitq_sleep`, or `sched_yield` appears lexically inside a `spin_lock`..`spin_unlock` or `arch_irq_disable`..`arch_irq_restore` critical section.
4. No call to `slab_alloc` or `pmm_alloc` appears inside `klog_*` or `pmm_*` (under `LOCK_RANK_MM_PMM` / `LOCK_RANK_KLOG_CONSOLE`).
5. Every `// SAFETY:` block in `15_sync..90_init` names a valid `LOCK_RANK_*` or IRQ state in its `4. Context:` field.
