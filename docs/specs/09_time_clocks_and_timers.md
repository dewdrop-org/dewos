# SPEC-09: Timekeeping, Clocksources, vDSO, & High-Resolution Timers (`30_time`)

---

## 1. Subsystem ID, Layer, & Dependencies

| Attribute | Value |
| --- | --- |
| **Spec ID** | `SPEC-09` |
| **Subsystem Name** | Clocksources, POSIX Clocks, vDSO Time Page, & Hierarchical `hrtimer` Subsystem |
| **Monotonic Layer** | `30_time` (`layer_id = 30`) |
| **Symbol Prefix(es)** | `time_`, `clk_`, `hrtimer_`, `vdso_` |
| **Roadmap Milestone(s)** | `M1` (TSC/HPET/LAPIC/CLINT/SBI clocksource & periodic tick), `M3` (full POSIX clocks, vDSO time page, `hrtimer` min-heap, `clock_gettime`/`clock_nanosleep`/`nanosleep`/`setitimer`/`timer_create`), `M4` (`timerfd`) |
| **Allowed Callee Layers** | `00_uabi`, `05_core_math`, `10_arch`, `15_sync`, `20_mm`, `30_time` (timer expiry wakes/signals tasks via `TimeSchedHooks` registered by `40_sched` to preserve monotonic layering!) |
| **Owned Files (Zone 1 — Pure Core)** | `kernel/05_core_math/time_math.dew`, `kernel/05_core_math/hrtimer_heap.dew`, `kernel/05_core_math/proofs/time_proofs.dew` |
| **Owned Files (Zone 2 — Audited Unsafe)** | `kernel/30_time/{clocksource,timekeeper,vdso_page,hrtimer,posix_timer,itimer}.dew`, `kernel/10_arch/x86_64/timer_x64.dew`, `kernel/10_arch/riscv64/timer_rv64.dew`, `kernel/10_arch/aarch64/timer_aa64.dew` |
| **Owned Files (Zone 3 — Minimal Assembly)** | `kernel/30_time/vdso_x86_64.S` (`<= 90 LOC`), `kernel/30_time/vdso_riscv64.S` (`<= 90 LOC`) — userspace-mapped PIC ELF shared object (`__vdso_clock_gettime`, `__vdso_gettimeofday`, `__vdso_time`, `__vdso_rt_sigreturn`) |
| **Unsafe / Assembly LOC Budget** | Zone 2 `unsafe <= 180 LOC` across `30_time/*.dew`; vDSO user stub `<= 90 LOC` per ISA (runs in ring 3 / U-mode, zero kernel privilege!) |

### Architectural Responsibility & Non-Goals
- **Owns:** Hardware clocksource discovery, calibration, and monotonic tick-to-nanosecond conversion (x86-64 Invariant `TSC` + `HPET` / ACPI PM timer / PIT calibration + `LAPIC` one-shot/TSC-deadline timer; RV64 `rdtime` / `time` CSR + `Sstc` `stimecmp` / `sbi_set_timer` / CLINT; AArch64 `CNTVCT_EL0` + `CNTP_TVAL_EL0`); POSIX clocks (`CLOCK_REALTIME`, `CLOCK_MONOTONIC`, `CLOCK_BOOTTIME`, `CLOCK_MONOTONIC_RAW`, `CLOCK_REALTIME_COARSE`, `CLOCK_MONOTONIC_COARSE`, `CLOCK_PROCESS_CPUTIME_ID`, `CLOCK_THREAD_CPUTIME_ID`); lockless seqlock-protected **vDSO shared data page** mapped read-only into every user `AddressSpace`; per-CPU high-resolution timer (`hrtimer`) binary min-heap / timer wheel with dynamic tickless reprogramming; `clock_gettime`, `clock_settime`, `clock_getres`, `clock_nanosleep`, `nanosleep`, `gettimeofday`, `setitimer`/`getitimer`, `alarm`, `timer_create`/`timer_settime`/`timer_gettime`/`timer_getoverrun`/`timer_delete`, and backend timer engine for `timerfd_*`.
- **Does NOT Own:** `timerfd` FD table / `epoll` integration (`50_fs`, which wraps `hrtimer`), RTC persistent hardware storage beyond boot wall-clock seed, or scheduler runqueue policy (`SPEC-07`).

---

## 2. Linux UABI Contract

### 2.1 Syscalls & Entrypoints
| Syscall | `x86_64` NR | `asm-generic` NR | Signature | Key Semantics |
| --- | --- | --- | --- | --- |
| `clock_gettime` | `228` | `113` | `(clk_id, tp: UserPtr<UabiTimespec>) -> I64` | Fast-pathed via vDSO for `REALTIME`/`MONOTONIC`/`BOOTTIME`/`*_COARSE` |
| `clock_settime` | `227` | `112` | `(clk_id, tp: UserPtr<UabiTimespec>) -> I64` | Requires `CAP_SYS_TIME`; only `CLOCK_REALTIME` settable (others `-EINVAL`) |
| `clock_getres` | `229` | `114` | `(clk_id, res: UserPtr<UabiTimespec>) -> I64` | `res == NULL` validates `clk_id` only; reports `1 ns` (HR) or `4_000_000 ns` (`*_COARSE`) |
| `clock_nanosleep` | `230` | `115` | `(clk_id, flags, req, rem) -> I64` | `flags == 0` (relative) or `TIMER_ABSTIME = 1`; note Linux returns **positive** or `-EINTR`? In kernel syscall ABI returns `-EINTR` (libc `clock_nanosleep` negates!) |
| `nanosleep` | `35` | `101` | `(req, rem) -> I64` | Equivalent to `clock_nanosleep(CLOCK_MONOTONIC, 0, req, rem)`; writes remaining time to `rem` on `-EINTR` |
| `gettimeofday` | `96` | `169` | `(tv, tz) -> I64` | Legacy microsecond `CLOCK_REALTIME` (vDSO accelerated) |
| `setitimer` / `getitimer` / `alarm` | `38`/`36`/`37` | `103`/`102`/`-` | `(which, new_val, old_val)` | `ITIMER_REAL` (`SIGALRM`), `ITIMER_VIRTUAL` (`SIGVTALRM`), `ITIMER_PROF` (`SIGPROF`) |
| `timer_create`/`settime`/`gettime`/`getoverrun`/`delete` | `222`..`226` | `107`..`111` | POSIX per-process interval timers | `SIGEV_SIGNAL`, `SIGEV_NONE`, `SIGEV_THREAD_ID`; overrun count saturates at `I32::MAX` |
| `timerfd_create`/`settime`/`gettime` | `283`/`286`/`287` | `85`/`86`/`87` | Timer FD interface (`50_fs` + `30_time`) | `TFD_NONBLOCK`, `TFD_CLOEXEC`, `TFD_TIMER_ABSTIME`, `TFD_TIMER_CANCEL_ON_SET` |

### 2.2 Errno Precedence Order (`clock_nanosleep` / `clock_gettime`)
1. Unsupported `clk_id` (not in valid clock set, or `CLOCK_THREAD_CPUTIME_ID` passed to `clock_nanosleep`) -> `-EINVAL` (`-EOPNOTSUPP` for non-sleepable valid clocks).
2. Unknown `flags` bit (anything other than `0` or `TIMER_ABSTIME`) -> `-EINVAL`.
3. Invalid user pointer `req`/`tp` -> `-EFAULT`.
4. Invalid `timespec` (`tv_sec < 0 || tv_nsec < 0 || tv_nsec >= 1_000_000_000`) -> `-EINVAL`.
5. Interrupted by signal during sleep: write remaining time (if `rem != NULL` and relative sleep) -> `-ERESTART_RESTARTBLOCK` (or `-EINTR` if `TIMER_ABSTIME` or non-restarted).

---

## 3. Zone-1 Pure-Core Design (`kernel/05_core_math/`)

### 3.1 Overflow-Free Fixed-Point Clock Conversion (`kernel/05_core_math/time_math.dew`)
Converting hardware ticks (`delta_ticks: U64`) to nanoseconds at multi-GHz frequencies using naive `(delta * 1_000_000_000) / freq` overflows 64 bits in seconds! DewOS uses Linux's `(mult, shift)` fixed-point scaling with verified 128-bit emulation `(hi: U64, lo: U64)`:
```dew
pub const NSEC_PER_SEC: U64 = 1_000_000_000u64

#repr(C)
pub struct ClockScale {
    mult: U32      // Precomputed so (delta * mult) >> shift == ns
    shift: U32     // In [1..32]
    max_delta: U64 // Safe delta cap before scaling
}

pub fn cm_time_ticks_to_ns(delta_ticks: U64, scale: ClockScale) -> U64
// Uses pure 64x32 -> 96-bit split (hi32*mult + ((lo32*mult)>>32)) >> shift:
// ZERO 128-bit compiler intrinsics needed, ZERO overflow, provably monotonic!

pub fn cm_timespec_normalize(sec: I64, nsec: I64) -> Option<UabiTimespec>
// Validates non-negative range and normalizes 0 <= tv_nsec < 1_000_000_000

pub fn cm_timespec_to_ns_saturating(ts: UabiTimespec) -> Option<U64>
// Returns None if invalid (negative or tv_nsec >= 1e9); saturates at U64::MAX on huge tv_sec

pub fn cm_ns_to_timespec(ns: U64) -> UabiTimespec {
    returns(ts => ts.tv_sec >= 0i64 && ts.tv_nsec >= 0i64 && ts.tv_nsec < 1_000_000_000i64)
    UabiTimespec::{
        tv_sec: i64_from_u64(ns / NSEC_PER_SEC)
        tv_nsec: i64_from_u64(ns % NSEC_PER_SEC)
    }
}
```
Notice `cm_ns_to_timespec` exports a `K_CORE` `PFACT_SCOPE_RETURN` proving `0 <= tv_nsec < 1_000_000_000`, which automatically discharges downstream validity obligations!

### 3.2 Verified `hrtimer` Binary Min-Heap (`kernel/05_core_math/hrtimer_heap.dew`)
Per-CPU intrusive / indexed binary min-heap keyed by `expires_ns: U64` (earliest deadline at index `0`):
- **Operations:** `cm_heap_push` (`O(log N)` sift-up), `cm_heap_pop_min` (`O(log N)` sift-down), `cm_heap_remove_at(idx)` (`O(log N)` O(1)-handle cancellation!), `cm_heap_peek_min` (`O(1)` for reprogramming next hardware oneshot interrupt).
- **Bounded Loops:** Every sift-up/sift-down loop carries explicit `invariant` + `decreases` (`idx` strictly halves on sift-up; `len - idx` strictly decreases on sift-down) so heap operations provably terminate in `<= 16` steps (`HRTIMER_CPU_CAP <= 4096`).
- **Monotonicity Invariant:** Hardware `time_monotonic_ns()` is strictly non-decreasing (`t2 >= t1`) even across CPUs via atomic `LAST_MONOTONIC_NS` floor (guards against slight cross-core TSC skew on virtualized hosts!).

---

## 4. Zone-2/3 Unsafe Shell & Hardware Interface

### 4.1 Hardware Clocksource & Oneshot Event Devices (`10_arch/<isa>/timer_*.dew`)
- **x86-64 (`timer_x64.dew`):**
  - Clocksource priority: (1) Invariant `TSC` (`CPUID 0x8000_0007 EDX[8]`, calibrated via CPUID leaf `0x15`/`0x16` or HPET/PIT 10ms window), (2) `HPET` MMIO counter (`MmioPtr<U64>`), (3) ACPI PM timer.
  - Event device: `LAPIC` timer (TSC-deadline mode via `IA32_TSC_DEADLINE` MSR `0x6E0` if supported, else LAPIC one-shot countdown register), vector `239` (`0xEF`).
- **RV64 (`timer_rv64.dew`):**
  - Clocksource: `rdtime` (`csrr a0, time` via `OP_CPU_PRIV`), frequency read from FDT `/cpus/timebase-frequency` (e.g., `10 MHz` on QEMU `virt`, `4 MHz` on VisionFive 2).
  - Event device: `stimecmp` CSR (`0x14D`) when `Sstc` extension present, else `sbi_set_timer(next_tick)` (SBI TIME extension `0x54494D45`).
- **AArch64 (`timer_aa64.dew`):**
  - Clocksource: `CNTVCT_EL0` / `CNTFRQ_EL0`; event device: `CNTP_CVAL_EL0` + `CNTP_CTL_EL0` (GIC PPI 30).

### 4.2 Lockless vDSO Shared Time Page (`kernel/30_time/vdso_page.dew`)
Two contiguous 4 KiB pages mapped into every user `AddressSpace` (`AT_SYSINFO_EHDR` points to page 0):
- **Page 0 (`RO + X`, `VMA_VDSO`):** Valid ELF64 shared object containing PIC stubs (`__vdso_clock_gettime`, `__vdso_gettimeofday`, `__vdso_time`, `__vdso_rt_sigreturn`).
- **Page 1 (`RO + NX`, `VMA_VVAR`):** `#repr(C)` `VdsoDataPage` updated atomically by kernel timekeeper on each tick / `clock_settime` using a **seqlock** (`seq: AtomicU32` — odd while writer updates, even when consistent!):
```dew
#repr(C)
#align(64)
pub struct VdsoDataPage {
    seq: AtomicU32            // Even = consistent; odd = writer active
    clock_mode: U32           // 0=syscall fallback, 1=x64 TSC, 2=rv64 rdtime, 3=aa64 cntvct
    cycle_last: U64
    scale_mult: U32
    scale_shift: U32
    mono_sec: I64
    mono_nsec: I64
    realtime_offset_sec: I64  // REALTIME = MONOTONIC + realtime_offset
    realtime_offset_nsec: I64
    boottime_offset_ns: U64
    coarse_mono_sec: I64
    coarse_mono_nsec: I64
    coarse_real_sec: I64
    coarse_real_nsec: I64
}
```
Userspace vDSO reads `seq1 = load_acquire(seq)` (spin if odd) -> reads `rdtsc`/`rdtime` + fields -> `fence_acquire` -> reads `seq2 = load_relaxed(seq)` -> retries if `seq1 != seq2`. Zero syscalls for `clock_gettime`!

### 4.3 `hrtimer` Expiry & Tickless Reprogramming (`kernel/30_time/hrtimer.dew`)
On timer IRQ (`ArchTrapHooks.on_timer_irq`):
1. Acquire per-CPU `HRTIMER_CPU_LOCK[cpu]` (`RANK_55`).
2. Read `now = time_monotonic_ns()`.
3. Loop (`while peek_min() <= now`, bounded by `HRTIMER_MAX_EXPIRE_PER_IRQ = 64` so a timer flood cannot starve the CPU): pop expired timer, re-insert if periodic (`interval_ns > 0`, computing exact overrun count `(now - expires) / interval + 1` in `O(1)` without looping!), invoke callback **outside** or via deferred wake list (`TimeSchedHooks.wake_task` / `send_signal` / `sched_tick`).
4. Reprogram hardware oneshot timer to `min(peek_min(), now + MAX_TICK_NS)`.

---

## 5. Concurrency, Lock Ranks, & IRQ Matrix

| Lock Symbol | Primitive Type | Rank | Protects | Allowed Contexts |
| --- | --- | --- | --- | --- |
| `CLOCKSOURCE_LOCK` | `IrqSpinLock` + Seqlock writer | `RANK_55` | `VdsoDataPage` updates, `clock_settime` offset, `LAST_MONOTONIC_NS` | Task, HardIRQ (BSP tick) |
| `HRTIMER_CPU_LOCK[cpu]` | `IrqSpinLock<HrtimerHeap>` | `RANK_55` | Per-CPU `hrtimer` binary min-heap & hardware oneshot reprogram | Task, HardIRQ (timer IRQ) |

- **Lock Ordering:** `HRTIMER_CPU_LOCK (55)` -> `SCHED_RQ_LOCK (60)` when timer expiry wakes a sleeping task or sets `need_resched`. Never acquires `CLOCKSOURCE_LOCK` and `HRTIMER_CPU_LOCK` simultaneously (both at `RANK_55`, disjoint critical sections!).
- **Lock-Free Fast Reads:** `time_monotonic_ns()` and `time_realtime_ns()` use the seqlock reader loop (zero spinlock acquisition!), safe from Task, SoftIRQ, HardIRQ, and even NMI (bounded retry fallback to `coarse_mono`).

---

## 6. Hardened `--prove-strict` Obligations Table (`P1`–`P4`)

| Obligation ID | Target Function / Lemma | Tier | `K_CORE` Contract / Theorem Statement | Loop Variant / Proof Technique |
| --- | --- | --- | --- | --- |
| `PO-09-01` | `cm_time_ticks_to_ns` | `P2` | Overflow-free 96-bit split arithmetic; `delta == 0 => result == 0` | Interval `PF_ARITH_TRANSFER` |
| `PO-09-02` | `proof_time_ticks_monotonic` | `P4` | `forall d1 <= d2, scale: cm_time_ticks_to_ns(d1, scale) <= cm_time_ticks_to_ns(d2, scale)` | Universal monotonicity lemma in `time_proofs.dew` |
| `PO-09-03` | `cm_ns_to_timespec` | `P2` | `returns(ts => ts.tv_sec >= 0 && 0 <= ts.tv_nsec < 1_000_000_000)` | Division/modulo interval contract |
| `PO-09-04` | `cm_heap_sift_up` / `cm_heap_sift_down` | `P3` | `invariant(idx < len)` + `decreases(idx)` / `decreases(len - idx)` preserving parent `<=` children min-heap property | Bounded `O(log N)` termination |
| `PO-09-05` | `proof_hrtimer_heap_min_root` | `P4` | If heap satisfies `min_heap_inv` and `len > 0`, `heap[0].expires_ns <= heap[i].expires_ns` for all `i < len` | Induction lemma in `time_proofs.dew` |
| `PO-09-06` | `cm_periodic_overrun` | `P2` | `requires(interval > 0 && now >= expires)` `returns((next_exp, overruns) => next_exp > now && overruns >= 1)` | Single-division `O(1)` overrun calculation (never loops!) |

---

## 7. Adversarial Edge Cases & Failure Modes

| # | Attack / Edge Case | Trigger | Required Kernel Behavior | Verified By |
| --- | --- | --- | --- | --- |
| 1 | `nanosleep` with `tv_nsec = 1_000_000_000` or `-1` or `tv_sec = -5` | Malformed `UabiTimespec` | Rejected immediately with `-EINVAL` | `PO-09-03` + `gVisor clock_nanosleep` |
| 2 | `nanosleep` with `tv_sec = I64::MAX` (292+ years) | Overflowing deadline `now + req` | `cm_timespec_to_ns_saturating` saturates deadline safely without wrapping into the past! | `test_time_math.dew` |
| 3 | Tiny periodic timer (`interval = 1 ns`) flood | User creates `timer_create` / `timerfd` firing every `1 ns` | `cm_periodic_overrun` computes overrun count in `O(1)` division and `HRTIMER_MAX_EXPIRE_PER_IRQ` + min slack prevents IRQ livelock | `PO-09-06` + `sim_hrtimer.dew` |
| 4 | Backward `CLOCK_REALTIME` jump via `clock_settime` | Admin sets wall clock backward by 1 hour | `CLOCK_MONOTONIC` & `CLOCK_BOOTTIME` remain strictly monotonic; `TFD_TIMER_CANCEL_ON_SET` timers wake with `-ECANCELED`; `CLOCK_REALTIME` sleepers re-evaluated | `kselftest/timers` |
| 5 | Cross-CPU TSC skew on SMP VM | Thread migrates from CPU 0 to CPU 1 and calls `clock_gettime(CLOCK_MONOTONIC)` twice | Atomic `LAST_MONOTONIC_NS` floor (and vDSO `cycle_last` clamp `if cur < cycle_last { 0 }`) guarantees `t2 >= t1` always | `kselftest/timers/inconsistency-check` |
| 6 | Userspace attempts to write `VMA_VVAR` (vDSO data page) | Malicious process writes to `VdsoDataPage` | Mapped strictly `RO + NX` (`VMA_READ` only) -> triggers `SIGSEGV` (`SEGV_ACCERR`) | `test_qemu` |

---

## 8. Multi-Tier & Upstream Test Matrix

### 8.1 Tier 0 — Host-Native Pure-Core Tests (`just test-unit`)
- `tests/unit/test_time_math.dew`: `cm_time_ticks_to_ns` accuracy within `< 1 ns` across frequencies (`1 MHz`, `4 MHz`, `10 MHz`, `2.4 GHz`, `3.8 GHz`) and multi-year deltas without overflow; `timespec` normalization & saturation; `cm_periodic_overrun` boundary values.
- `tests/unit/test_hrtimer_heap.dew`: Randomized push/pop/cancel of 1,000 timers verifying exact ascending expiry order and `min_heap_inv` after every operation.

### 8.2 Tier 1 — Simulated-Hardware Tests (`just test-sim`)
- `tests/sim/sim_time.dew`: Simulated clocksource stepping, seqlock concurrent reader/writer consistency, `clock_settime` + `TFD_TIMER_CANCEL_ON_SET`, `hrtimer` periodic overrun & cancellation race.

### 8.3 Tier 2 — QEMU Multi-Arch Selftests (`just test-qemu`)
- Calibrates TSC/LAPIC (`x86_64`) and `rdtime`/SBI (`riscv64`), verifies `clock_gettime(CLOCK_MONOTONIC)` advances monotonically across 4 vCPUs (100,000 samples, 0 backward steps), verifies `nanosleep(10ms)` wakes within bounds, verifies vDSO `__vdso_clock_gettime` matches syscall `clock_gettime` within `< 1ms` and cannot be written from user mode.

### 8.4 Tier 3 — Upstream Conformance Ratchet (`tests/upstream/`)
- **Linux `kselftest/timers`:** `inconsistency-check`, `nanosleep`, `nsleep-lat`, `posix_timers`, `set-timer-lat`, `valid-adjtimex` (subset), `clocksource-switch` (M3+).
- **gVisor `syscall_test`:** `clock_gettime_test`, `clock_getres_test`, `clock_nanosleep_test`, `time_test`, `itimer_test`, `timerfd_test`, `vdso_clock_gettime_test` (M3–M4).
- **LTP:** `clock_gettime01..04`, `clock_getres01`, `clock_nanosleep01..04`, `nanosleep01..04`, `setitimer01..02`, `timer_create01..04`, `timer_settime01..03`, `timerfd01..04` (M3–M4).

---

## 9. Exit Gate Checklist

- [ ] `just check-layers` confirms `30_time` calls only `<= 30` (scheduler/signal callbacks via `TimeSchedHooks`).
- [ ] `just prove-strict` & `just audit-proofs` pass 100% including `PO-09-01..06` with 0 `assume`.
- [ ] `just audit-unsafe` confirms 5-part `// SAFETY:` comments and vDSO stubs `<= 90 LOC` per ISA.
- [ ] `just audit-locks` confirms `HRTIMER_CPU_LOCK (55) < SCHED_RQ_LOCK (60)`.
- [ ] `just test-unit` and `just test-sim` pass 100%.
- [ ] `just test-qemu` passes monotonicity, `nanosleep`, `hrtimer`, and vDSO selftests on `x86_64` and `riscv64`.
- [ ] Tier-3 `kselftest/timers` and gVisor `clock_*`/`itimer`/`timerfd` tests pass in M3–M4.
