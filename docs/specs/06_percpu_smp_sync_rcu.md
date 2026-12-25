# SPEC-06: Per-CPU Context, SMP Bring-Up, Synchronization, RCU, & `klog` (`15_sync`)

---

## 1. Subsystem ID, Layer, & Dependencies

| Attribute | Value |
| --- | --- |
| **Spec ID** | `SPEC-06` |
| **Subsystem Name** | Per-CPU Storage, SMP AP/Hart Bring-Up, Spinlocks/Lockdep, Sleeping Locks, QSBR RCU, & `klog` |
| **Monotonic Layer** | `15_sync` (`layer_id = 15`) |
| **Symbol Prefix(es)** | `percpu_`, `smp_`, `sync_`, `lockdep_`, `rcu_`, `klog_` |
| **Roadmap Milestone(s)** | `M1` (Per-CPU, `IrqSpinLock`, lockdep, `klog` ring buffer), `M3` (SMP AP/hart bring-up, `Mutex`/`RwSem`/`WaitQueue`/`Completion`, QSBR RCU) |
| **Allowed Callee Layers** | `00_uabi`, `05_core_math`, `10_arch`, `15_sync` (sleep/wake hooks for `Mutex`/`RwSem`/`WaitQueue` registered by `40_sched` via `SyncSchedHooks` to preserve monotonic layering!) |
| **Owned Files (Zone 1 — Pure Core)** | `kernel/05_core_math/ring_math.dew`, `kernel/05_core_math/lockdep_model.dew`, `kernel/05_core_math/rcu_qsbr_model.dew`, `kernel/05_core_math/proofs/sync_proofs.dew` |
| **Owned Files (Zone 2 — Audited Unsafe)** | `kernel/15_sync/{percpu,smp_boot,spinlock,lockdep,waitqueue,mutex,rwsem,completion,rcu_qsbr,klog}.dew` |
| **Owned Files (Zone 3 — Minimal Assembly)** | `kernel/10_arch/x86_64/ap_trampoline.S` (`<= 60 LOC` real-mode -> long-mode SIPI stub; RV64 uses SBI HSM directly in `boot.S`) |
| **Unsafe / Assembly LOC Budget** | Zone 2 `unsafe <= 240 LOC` across `15_sync/*.dew`; Zone 3 `ap_trampoline.S <= 60 LOC` |

### Architectural Responsibility & Non-Goals
- **Owns:** Hardware-anchored per-CPU storage (`PerCpu` struct accessed via Dewdrop `--per-hart=gs` on x86-64, `--per-hart=tp` on RV64, `--per-hart=tpidr_el1` on AArch64); SMP secondary CPU bring-up (x86-64 INIT-SIPI-SIPI via LAPIC, RV64 SBI HSM `sbi_hsm_hart_start`, AArch64 PSCI `CPU_ON`); ticket/TTAS `IrqSpinLock<T>` with built-in debug lockdep rank-stack checking; sleeping `Mutex<T>`, `RwSem<T>`, `WaitQueue`, and `Completion`; Quiescent-State-Based Reclamation (QSBR) RCU for lock-free read-side paths (FD table, dcache, mount table, route table); and a lock-free / NMI-safe `klog` ring buffer (`dmesg` / `syslog(2)` backing).
- **Does NOT Own:** Scheduler runqueues or context switching (`SPEC-07`), userspace `futex` (`SPEC-08`), or filesystem `/dev/kmsg` node (`50_fs`, which reads from `klog_*`).

---

## 2. Linux UABI Contract

### 2.1 UABI-Visible Interfaces
- **`syslog(2)` (`x86_64` NR `103`, `asm-generic` NR `116`):** Reads/clears `klog` ring buffer (`SYSLOG_ACTION_READ_ALL = 3`, `READ_CLEAR = 4`, `CLEAR = 5`, `SIZE_UNREAD = 9`, `SIZE_BUFFER = 10`) for `dmesg`.
- **SMP Visibility:** `/proc/cpuinfo`, `sched_getaffinity`, `getcpu(2)`, and `sysconf(_SC_NPROCESSORS_ONLN)` report the exact `smp_online_cpu_mask()` brought up by `smp_init()`.
- **Deadlock Freedom Guarantee:** Lockdep guarantees zero lock-rank inversions and zero sleep-in-atomic bugs in debug/CI builds (`-Flockdep=true`), catching concurrency defects before they manifest as production hangs.

---

## 3. Zone-1 Pure-Core Design (`kernel/05_core_math/`)

### 3.1 Lock-Free Ring Buffer Math (`kernel/05_core_math/ring_math.dew`)
Power-of-two capacity (`KLOG_CAP = 65536usize`, `mask = KLOG_CAP - 1`) wrapping monotonic 64-bit `head`/`tail` indices (eliminates empty-vs-full ambiguity and ABA for `2^64` writes!):
```dew
pub fn cm_ring_mask(cap: USize) -> USize {
    requires(cap >= 2usize && (cap & (cap - 1usize)) == 0usize)
    returns(m => m == cap - 1usize && m < cap)
    cap - 1usize
}

pub fn cm_ring_slot(seq: U64, cap: USize) -> USize {
    requires(cap >= 2usize && (cap & (cap - 1usize)) == 0usize)
    returns(idx => idx < cap)
    usize_from_u64(seq) & (cap - 1usize)
}

pub fn cm_ring_len(head: U64, tail: U64, cap: USize) -> USize
// Exact unread byte count clamped to cap when producer laps slow reader
```

### 3.2 Pure Lockdep Rank-Stack Model (`kernel/05_core_math/lockdep_model.dew`)
Per-CPU fixed stack of held lock ranks (`LOCKDEP_MAX_DEPTH = 16`, `[U8; 16]`):
- **Core Rule (`cm_lockdep_can_acquire`):** Acquiring `new_rank` is legal iff `depth == 0 || top_rank < new_rank` (or `top_rank == new_rank && same_class_suborder_ok`, e.g., ascending `cpu_id` for double-RQ lock or ascending `bucket_idx` for `FUTEX_REQUEUE`!).
- **Sleep Check (`cm_lockdep_can_sleep`):** Sleeping is legal iff `depth == 0 && preempt_count == 0 && !in_irq && irqs_enabled`.
- **Release Check:** Unlock verifies `new_rank` is present on stack (supports LIFO and rare out-of-order release while preserving ascending monotonicity of remaining stack!).

### 3.3 Pure QSBR RCU Epoch State Machine (`kernel/05_core_math/rcu_qsbr_model.dew`)
- Global monotonic epoch `gp_seq: AtomicU64`.
- Each online CPU `c` maintains `cpu_quiescent_epoch[c]: AtomicU64` updated at every quiescent state (context switch, return to userspace, idle loop `hlt`/`wfi`, explicit `rcu_quiescent_state()`).
- Pure predicate `cm_rcu_gp_complete(target_epoch: U64, online_mask: U64, cpu_epochs: Ref<[U64; 64]>) -> Bool`: returns `true` iff for every CPU bit `c` set in `online_mask`, `cpu_epochs[c] >= target_epoch`.
- Reclamation safety theorem: no reader that began before `target_epoch` can still hold an RCU-protected reference once `cm_rcu_gp_complete` holds (since read-side critical sections `rcu_read_lock()`..`rcu_read_unlock()` disable preemption and never cross a quiescent state).

---

## 4. Zone-2/3 Unsafe Shell & Hardware Interface

### 4.1 Per-CPU Storage (`kernel/15_sync/percpu.dew`)
Static array `static mut PERCPU_AREAS: [PerCpu; MAX_CPUS]` (`MAX_CPUS = 64`, `#align(64)` cache-line aligned to prevent false sharing!).
```dew
#repr(C)
#align(64)
pub struct PerCpu {
    self_ptr: USize            // Offset 0: MUST be first field! Matches --per-hart=gs (%gs:0) & --per-hart=tp
    kernel_rsp: USize          // Offset 8: Current task kernel stack top (used by trap.S syscall entry)
    user_rsp_scratch: USize    // Offset 16: Scratch slot for user RSP on x86-64 syscall entry
    cpu_id: U32                // Logical CPU 0..MAX_CPUS-1
    hw_id: U64                 // APIC ID / hartid / MPIDR
    preempt_count: U32         // Preemption disable depth (>0 forbids voluntary/preemptive sched)
    irq_depth: U32             // HardIRQ nesting counter (>0 means in_irq)
    need_resched: AtomicBool   // Set by timer tick or wake IPI
    current_task: USize        // Opaque handle/ptr to running Task (owned by 40_sched)
    rcu_read_depth: U32        // Debug assertion counter for rcu_read_lock
    rcu_epoch: AtomicU64       // Last observed quiescent epoch
    lockdep_depth: U8
    lockdep_ranks: [U8; 16]
    lockdep_subkeys: [U64; 16] // For same-rank ordered pairs (e.g., cpu_id / bucket_idx)
    dew_scratch: [U64; 16]     // Freestanding Dewdrop per-hart runtime scratch area
}
```
- **Binding at Boot:**
  - x86-64: writes `&PERCPU_AREAS[cpu_id]` to `IA32_GS_BASE` (`wrmsr(0xC000_0101, addr)`) and sets `self_ptr = addr` so `--per-hart=gs` (`per_hart_gs_get()`) reads `self_ptr` in a single `mov %gs:0, %rax`!
  - RV64: calls `per_hart_tp_set(addr)` (`mv tp, a0`) so `--per-hart=tp` reads `tp` in a single register move!
  - AArch64: calls `per_hart_tpidr_el1_set(addr)`.

### 4.2 SMP AP / Secondary Hart Bring-Up (`kernel/15_sync/smp_boot.dew`)
- **x86-64:** Copies `ap_trampoline.S` (`<= 60 LOC`) into low physical page `0x8000` (reserved in memmap!), writes boot PML4 CR3, per-AP 16 KiB kernel stack top, and `ap_entry_rust_dew` target into trampoline mailbox, `fence_seq_cst()`, sends INIT IPI -> 10ms delay -> SIPI (`vector = 0x08`) -> waits up to 200ms for `ap_online_flag[cpu]` (`ORDER_ACQUIRE`).
- **RV64:** For each enabled CPU hart in FDT `/cpus` (`hartid != bsp_hartid`), allocates 16 KiB stack, populates per-hart boot arg struct, `fence_seq_cst()`, invokes `sbi_hsm_hart_start(hartid, _rv64_ap_entry_phys, arg_phys)` and waits for `ap_online_flag[cpu]`.
- Each AP initializes its own `PerCpu`, GDT/TSS/IDT (or `stvec`), LAPIC/PLIC, timer, marks its bit in `SMP_ONLINE_MASK` (`atomic_u64_fetch_or`), and enters the scheduler idle loop.

### 4.3 Synchronization Primitives (`kernel/15_sync/`)
- **`IrqSpinLock<T>` (`spinlock.dew`):** Ticket spinlock (`next_ticket: AtomicU32`, `now_serving: AtomicU32`, fair FIFO — prevents starvation on 8+ vCPUs!). `lock()` disables IRQs (`saved = arch_irq_disable()`), runs `lockdep_on_acquire(rank, subkey)`, fetches ticket with `ORDER_RELAXED`, spins with `ORDER_ACQUIRE` + `arch_cpu_pause()` until `now_serving == my_ticket`. `unlock()` releases with `atomic_u32_store_release(&now_serving, my_ticket + 1)`, calls `lockdep_on_release(rank)`, calls `arch_irq_restore(saved)`.
- **`WaitQueue` (`waitqueue.dew`):** Intrusive doubly-linked list protected by `IrqSpinLock` (`RANK_65`). Uses `SyncSchedHooks` (`block_current`, `wake_task`) registered by `40_sched` so `15_sync` never statically depends on `40_sched`. Supports `wake_one`, `wake_all`, `wake_n`, and interruptible waits (returns `-EINTR`/`-ERESTARTSYS` when pending signal arrives).
- **`Mutex<T>` (`mutex.dew`):** Sleeping exclusive lock (ranks `10..25`). Asserts `cm_lockdep_can_sleep()` before blocking on internal `WaitQueue`; fastpath uncontended atomic CAS (`0 -> owner_tid`) with zero waitqueue lock acquisition!
- **`RwSem<T>` (`rwsem.dew`):** Sleeping reader-writer lock (`state: AtomicI64`: `>0` readers, `0` unlocked, `-1` writer + writer-preference waiter bit to prevent writer starvation on `mmap_lock`!).
- **`Completion` (`completion.dew`):** One-shot/reusable barrier (`done: AtomicU32` + `WaitQueue`) for driver I/O and `vfork()`.
- **`klog` (`klog.dew`):** 64 KiB static ring buffer (`#section(".bss.klog")`). Protected by `KLOG_RING_LOCK` (`RANK_90`) with NMI-safe `try_lock` fallback to raw serial UART so panic messages from NMI/double-fault never deadlock!

---

## 5. Concurrency, Lock Ranks, & IRQ Matrix

| Lock Symbol | Primitive Type | Rank | Protects | Allowed Contexts |
| --- | --- | --- | --- | --- |
| `Mutex` / `RwSem` instances | Sleeping | `RANK_10..25` | Higher-layer subsystems (`VFS`, `MMAP`) | Task (preemptible, IRQs on) ONLY |
| `WaitQueue.lock` | `IrqSpinLock` | `RANK_65` | Waiter list | Task, SoftIRQ, HardIRQ (`wake_*` only; `wait` is Task-only) |
| `KLOG_RING_LOCK` | `IrqSpinLock` | `RANK_90` | 64 KiB `klog` ring & console mirror | Task, SoftIRQ, HardIRQ (NMI uses `try_lock`) |
| `PANIC_LOCK` | Atomic CAS flag | `RANK_95` | Terminal kernel panic serializer | Any (never releases; halts system) |

- **Ticket Spinlock Ordering:** `fetch_add(1, ORDER_RELAXED)` on `next_ticket` + `load(ORDER_ACQUIRE)` on `now_serving` pairs with `store(my_ticket + 1, ORDER_RELEASE)` on unlock — strictly establishes happens-before across all protected fields on both x86-64 TSO and RV64/AArch64 weak memory models (`RVWMO`!).
- **QSBR RCU Ordering:** Writer updates pointer via `atomic_usize_store_release`, calls `rcu_synchronize()` (which advances `gp_seq` with `ORDER_SEQ_CST` and waits until every online CPU's `rcu_epoch` observed with `ORDER_ACQUIRE` reaches `gp_seq`), then frees old object. Readers load pointer via `atomic_usize_load_acquire` inside `rcu_read_lock()` (preempt-disabled).

---

## 6. Hardened `--prove-strict` Obligations Table (`P1`–`P4`)

| Obligation ID | Target Function / Lemma | Tier | `K_CORE` Contract / Theorem Statement | Loop Variant / Proof Technique |
| --- | --- | --- | --- | --- |
| `PO-06-01` | `cm_ring_slot` | `P2` | `requires(cap >= 2 && is_pow2(cap))` `returns(idx => idx < cap)` | Bitmask `PF_ARITH_TRANSFER` (elides ring bounds checks in Pass D!) |
| `PO-06-02` | `cm_ring_len` | `P2` | `returns(n => n <= cap)` across 64-bit monotonic wraparound | Checked subtraction + clamp |
| `PO-06-03` | `cm_lockdep_can_acquire` | `P2` | `returns(ok => ok == (depth < 16 && (depth == 0 || top_rank < rank || (top_rank == rank && top_sub < sub))))` | Exact strict-order postcondition |
| `PO-06-04` | `proof_lockdep_acyclic_order` | `P4` | Any valid lockdep stack is strictly ascending in `(rank, subkey)`, guaranteeing cycle-free lock acquisition DAG | Induction lemma in `sync_proofs.dew` |
| `PO-06-05` | `cm_rcu_gp_complete` | `P3` | Loop `invariant(c <= 64)` + `decreases(64 - c)` returning `true` iff every bit `c` in `online_mask` satisfies `epochs[c] >= target` | Exact bounded bitmask scan |
| `PO-06-06` | `proof_rcu_epoch_monotonic` | `P4` | If `cm_rcu_gp_complete(e1, mask, epochs)` and `e0 <= e1`, then `cm_rcu_gp_complete(e0, mask, epochs)` | Universal lemma in `sync_proofs.dew` |

---

## 7. Adversarial Edge Cases & Failure Modes

| # | Attack / Edge Case | Trigger | Required Kernel Behavior | Verified By |
| --- | --- | --- | --- | --- |
| 1 | Lock-rank inversion (`PMM_BUDDY (75)` -> `SLAB (70)`) | Kernel code bug acquiring lower-rank lock while holding higher-rank lock | Lockdep immediately catches `75 >= 70`, dumps both lock ranks & call sites, panics in CI/debug builds | `PO-06-04` + `test_lockdep.dew` |
| 2 | Sleeping while holding spinlock or with IRQs off | Calling `mutex_lock` or `wait_event` under `IrqSpinLock` | `cm_lockdep_can_sleep()` fails immediately -> deterministic assertion panic | `sim_sync.dew` |
| 3 | Recursive `IrqSpinLock` on same CPU | Interrupt handler attempts to acquire spinlock already held by interrupted task | Prevented because `IrqSpinLock` disables local IRQs on acquire; same-context recursion caught by lockdep `rank == rank`! | `PO-06-03` |
| 4 | Weak-memory reordering on RV64/AArch64 | Spinlock critical-section load hoisted before lock acquire or store sunk past release | `stdlib/atomic.dew` `ORDER_ACQUIRE` / `ORDER_RELEASE` emits `fence r, rw` / `fence rw, w` (RV64) and `ldar`/`stlr` (AArch64) | `test_qemu` SMP RV64 |
| 5 | `klog` overflow from flood of warnings | Rapid kernel log messages exceed 64 KiB buffer | Wrapping monotonic `head`/`tail` cleanly overwrites oldest entries, advances dropped-bytes counter, never corrupts ring | `PO-06-01`, `PO-06-02` |
| 6 | AP / secondary hart fails to boot | Firmware lists faulty/disabled CPU in MADT/FDT | 200 ms timeout logs warning, leaves CPU offline (bit 0 in `SMP_ONLINE_MASK`), BSP continues cleanly | `sim_sync.dew` |

---

## 8. Multi-Tier & Upstream Test Matrix

### 8.1 Tier 0 — Host-Native Pure-Core Tests (`just test-unit`)
- `tests/unit/test_ring_math.dew`: Power-of-two masking, wraparound at `U64::MAX`, reader-lapped clamping.
- `tests/unit/test_lockdep_rcu.dew`: Valid ascending stacks, inversion rejection, same-rank ascending subkey (double-RQ), sleep-in-atomic rejection, QSBR epoch completion with partial/full online CPU masks.

### 8.2 Tier 1 — Simulated-Hardware Tests (`just test-sim`)
- `tests/sim/sim_sync.dew`: Multi-threaded host `dew test` stress of `IrqSpinLock` (ticket fairness under contention), `Mutex`/`RwSem` writer priority, `klog` concurrent write + `syslog` read, QSBR grace-period callback reclamation.

### 8.3 Tier 2 — QEMU SMP Boot & Stress (`just test-qemu`)
- `timeout 30s qemu-system-x86_64 -smp 4 ...` and `timeout 30s qemu-system-riscv64 -smp 4 ...`:
  - Verifies all 4 CPUs come online (`SMP_ONLINE_MASK == 0xF`), each reads distinct `arch_cpu_id()` and `percpu_self()` via `--per-hart=gs` / `--per-hart=tp`.
  - 4-CPU ticket spinlock shared-counter stress (`4 * 50,000 == 200,000` exact).
  - 4-CPU QSBR RCU pointer-swap + synchronize stress with zero UAF.

### 8.4 Tier 3 — Upstream Conformance Ratchet (`tests/upstream/`)
- **LTP:** `syslog01..12` (subset for `klog` ring read/clear) (M4+).
- **gVisor `syscall_test`:** `syslog_test`, `getcpu_test` (M4+).

---

## 9. Exit Gate Checklist

- [ ] `just check-layers` confirms `15_sync` calls only `<= 15` (sched hooks registered dynamically).
- [ ] `just prove-strict` & `just audit-proofs` pass 100% including `PO-06-01..06`.
- [ ] `just audit-unsafe` confirms 5-part `// SAFETY:` comments and `ap_trampoline.S <= 60 LOC`.
- [ ] `just audit-locks` passes across `15_sync`.
- [ ] `just test-unit` and `just test-sim` pass 100%.
- [ ] `just test-qemu` passes 4-vCPU SMP bring-up, per-hart anchor, ticket lock, and QSBR RCU selftests on `x86_64` and `riscv64`.
