# DewOS Interrupt, Preemption & Stack Safety Rules (`IRQ_AND_PREEMPTION_RULES.md`)

**Status:** Binding engineering policy
**Mechanical Enforcement:** `lockdep` runtime context checks, `tools/audit_locks.py`, `just build-all` binary audit (`--no-simd`, zero red-zone), and Tier-2 QEMU fault tests
**Applies to:** All kernel code in `10_arch..90_init`

---

## 1. Execution Context Lattice

Every CPU core (x86-64 logical CPU, RISC-V hart, AArch64 PE) executes at any instant in exactly one of five strictly ordered execution contexts, tracked in per-CPU `PerCpuData.ctx_state` (`preempt_count`, `softirq_depth`, `hardirq_depth`, `nmi_depth`):

```text
  NMI_FAULT           (Highest restriction — #NMI, #MC, #DF, fatal S-mode trap)
      ▲
  HARD_IRQ            (Hardware interrupt top-half — LAPIC/IOAPIC, PLIC/SBI timer, GIC)
      ▲
  SOFTIRQ_BH          (Deferred bottom-half — timer wheel, net RX/TX, block completion, RCU callbacks)
      ▲
  THREAD_NONPREEMPT   (Kernel thread or syscall with preempt_count > 0 or spinlock held)
      ▲
  THREAD_PREEMPTIBLE  (Least restricted — normal syscall / kthread with preempt_count == 0, IRQs enabled)
```

> **Monotonic Restriction Rule:** Any function callable from context $C$ MUST obey all restrictions of $C$ and every less-restricted context. Lower-level helpers called from `HARD_IRQ` cannot assume thread context.

---

## 2. Allowed-Operations Matrix per Context

| Operation | `THREAD_PREEMPTIBLE` | `THREAD_NONPREEMPT` | `SOFTIRQ_BH` | `HARD_IRQ` | `NMI_FAULT` |
| --- | :---: | :---: | :---: | :---: | :---: |
| **Sleep / block / `sched_yield` / `waitq_sleep`** | YES | **NO (S1)** | **NO (S1)** | **NO (S1)** | **NO (S0)** |
| **Acquire sleepable lock (`Mutex`/`RwSem`, `RANK < 50`)** | YES | **NO (S1)** | **NO (S1)** | **NO (S1)** | **NO (S0)** |
| **Acquire plain spinlock (`RANK 50..61`)** | YES | YES | YES (if never taken in `HARD_IRQ`) | **NO (S1)** | **NO (S0)** |
| **Acquire IRQ-save spinlock (`RANK 62..95`)** | YES (via `irqsave`) | YES (via `irqsave`) | YES (via `irqsave`) | YES (rank order) | **NO** (only `PANIC_LOCK` trylock) |
| **`uaccess_copy_{from,to}_user` (may `#PF`)** | YES | **NO (S1)** | **NO (S1)** | **NO (S0)** | **NO (S0)** |
| **Blocking memory alloc (`ALLOC_SLEEP`)** | YES | **NO (S1)** | **NO (S1)** | **NO (S1)** | **NO (S0)** |
| **Atomic memory alloc (`ALLOC_ATOMIC`)** | YES | YES | YES | YES (bounded fastpath only) | **NO (S0)** |
| **Per-CPU variable access (`PerCpuPtr<T>`)** | Only with preempt disabled! | YES | YES | YES | Read-only / lockless |
| **Wake a waiting task (`waitq_wake` / `sched_enqueue`)** | YES | YES | YES | YES | **NO** (defer via atomic flag) |
| **Kernel logging (`klog_*`)** | YES | YES | YES | YES (rate-limited) | Lockless emergency UART only |
| **Direct FPU / XMM / YMM / FP registers** | **NO (S0)** | **NO (S0)** | **NO (S0)** | **NO (S0)** | **NO (S0)** |

### Key Per-CPU Access Rule
A task running in `THREAD_PREEMPTIBLE` can be migrated to another CPU between two instructions. Therefore, reading or modifying non-atomic `PerCpuPtr<T>` fields MUST disable preemption (`sync_preempt_disable()` / `sync_preempt_enable()`) or mask IRQs (`arch_irq_save()` / `arch_irq_restore()`).

---

## 3. Kernel Stack & Guard Page Contract

Every kernel thread and userspace task receives a dedicated kernel stack allocated from the `vmalloc` region with an unmapped guard page immediately beneath it:

```text
  High Address  ┌──────────────────────────────────────────┐ ◄── stack_top (16-byte aligned)
                │  Initial TrapFrame / pt_regs (top)       │
                │                                          │
                │  16 KiB Mapped Kernel Stack (RW + NX)    │   4 contiguous 4 KiB pages
                │  (grows downward toward stack_base)      │
                │                                          │
  stack_base    ├──────────────────────────────────────────┤ ◄── stack_top - 16384
                │  4 KiB UNMAPPED GUARD PAGE (PTE.P = 0)   │   Immediate #PF -> IST #DF/panic
  Low Address   └──────────────────────────────────────────┘ ◄── stack_top - 20480
```

### Stack Safety Budgets & Rules
1. **16 KiB Usable + 4 KiB Guard:** Every task kernel stack is **16 KiB** (`16384` bytes, 4 pages) backed by a **4 KiB unmapped guard page** immediately below `stack_base` (`20 KiB` virtual stride, aligned to 4 KiB). Stack overflow deterministically traps into the hardware fault handler instead of silently corrupting adjacent heap/task memory.
2. **Per-Function Frame Budget (`<= 1024 bytes`):** No kernel function may allocate large arrays or buffers (`> 1024 bytes`) on the stack. Path buffers (`PATH_MAX = 4096`), sector buffers, and ELF/packet scratch buffers MUST come from the kernel slab allocator (`slab_alloc`) or per-CPU scratch buffers.
3. **Zero Unbounded Recursion:** Direct or mutual recursion in kernel runtime code is prohibited unless explicitly bounded by a P3 `decreases` depth cap (e.g., symlink resolution uses an explicit iterative loop with `MAX_SYMLINK_DEPTH = 40u32`, never recursive `vfs_lookup` stack calls).
4. **Zero Red-Zone (`x86_64`):** Kernel code is compiled with `-mno-red-zone` (implied by `--os=none --profile=kernel`). Because x86-64 hardware pushes the interrupt frame directly at `RSP` when taking a Ring-0 trap/IRQ, any use of `[rsp - N]` red-zone storage would be silently overwritten. `just build-all` verifies zero negative-`rsp` stack accesses below the current frame.

---

## 4. Architecture-Specific Trap, IST, & ISR Stack Isolation

### x86-64 (TSS `RSP0` + Dedicated IST1–IST3 Stacks)
Each CPU has its own `TaskStateSegment` (TSS) configured during `arch_cpu_init`:
- **`TSS.RSP0`:** Updated on every context switch to `next_task.kernel_stack_top` (16-byte aligned). Used by hardware on Ring-3 -> Ring-0 interrupts/exceptions.
- **`IST1` (8 KiB + 4 KiB guard) — `#DF` (Vector 8, Double Fault):** Guarantees that a Ring-0 kernel stack overflow hitting the 4 KiB guard page transitions onto a clean, valid `IST1` stack rather than triple-faulting and rebooting the machine silently. The `#DF` handler logs the faulting `RIP`/`CR2`/`RSP` via lockless COM1 serial and halts cleanly.
- **`IST2` (8 KiB + 4 KiB guard) — `#NMI` (Vector 2, Non-Maskable Interrupt):** Isolates NMIs from `SWAPGS` race windows and kernel stack pressure.
- **`IST3` (8 KiB + 4 KiB guard) — `#MC` (Vector 18, Machine Check):** Isolates hardware machine-check exceptions.
- **`SWAPGS` Discipline:** Every Ring-3 entry/exit path checks the saved `CS & 3` (CPL) before executing `swapgs`, and NMI entry checks `IA32_GS_BASE` sign bit (`>= 0xFFFF_8000_0000_0000`) to prevent double-`swapgs` kernel GS corruption.

### RISC-V 64 (OpenSBI S-Mode, `sscratch` & `--per-hart=tp`)
- **`tp` Register (`--per-hart=tp`):** Always holds the current hart's `PerCpuData` kernel virtual address while executing in S-mode.
- **`sscratch` Convention:**
  - When executing in **U-mode**: `sscratch` holds the current task's kernel trap-context pointer (or `PerCpuData` pointer), and `sp` holds the user stack pointer. On trap entry (`_rv64_trap_entry`), `csrrw sp, sscratch, sp` atomically swaps to the kernel stack with zero clobbered user GPRs.
  - When executing in **S-mode**: `sscratch == 0`. `_rv64_trap_entry` detects `sp == 0` after `csrrw`, swaps back, and remains on the current S-mode kernel stack — UNLESS `sp` is detected below `stack_base` (guard-page fault), in which case it pivots immediately to the hart's dedicated 8 KiB emergency trap stack (`PerCpuData.emergency_stack_top`) before calling the panic printer.
- **`sstatus.SIE`:** Hardware automatically clears `sstatus.SIE` on trap entry (storing prior value in `SPIE`). S-mode NEVER re-enables `SIE` inside `HARD_IRQ`.

### AArch64 (EL1/EL0, M2+)
- Uses `SP_EL0` for userspace and `SP_EL1` for kernel task stacks (`SPSel = 1`).
- Unhandled stack-overflow faults at EL1 route via `VBAR_EL1` synchronous vector using a checked emergency stack pivot when `SP_EL1` falls into the guard page.

---

## 5. Zero Recursion in Hardware IRQ Handlers

Hardware interrupt nesting is **disabled** across all DewOS architectures to bound maximum kernel stack depth deterministically:

1. **Non-Nested Top-Half (`HARD_IRQ`):**
   - Hardware masks interrupts on IRQ entry (`RFLAGS.IF = 0` on x86-64, `sstatus.SIE = 0` on RV64, `DAIF.I = 1` on AArch64).
   - DewOS **NEVER** re-enables interrupts (`sti` / `csrsi sstatus, 2`) inside a `HARD_IRQ` handler.
2. **Short Top-Half, Deferred Bottom-Half (`SOFTIRQ_BH`):**
   - `HARD_IRQ` handlers do strictly minimal work: acknowledge/quiesce the hardware device register (`MmioPtr::read`/`write`), record timestamp or enqueue a lightweight descriptor, raise a `SOFTIRQ_BH` pending bit in `PerCpuData.softirq_pending`, and issue EOI (LAPIC EOI / PLIC complete / GIC EOI).
   - Heavy processing (TCP/IP protocol parsing, block I/O completion callbacks, timer callbacks, RCU grace-period callbacks) runs in `SOFTIRQ_BH` on return from `HARD_IRQ` (with interrupts enabled, preemption disabled, and a hard per-tick work budget of `SOFTIRQ_MAX_LOOPS = 16` before deferring to per-CPU `ksoftirqd` thread).
3. **Strict EOI Ordering:**
   - Level-triggered interrupts MUST quiesce the device interrupt source BEFORE issuing controller EOI (prevents interrupt storms).
   - Spurious interrupts (LAPIC vector `0xFF`, PLIC claim `0`) return immediately without issuing EOI.

---

## 6. `--no-simd` & FPU/XMM/YMM Isolation Rules

Dewdrop's `--os=none --profile=kernel` flag enforces **`--no-simd`** (no SSE/AVX/XMM/YMM/ZMM, no x87, no RISC-V F/D, no AArch64 NEON/FP instructions emitted anywhere in compiled kernel code):

1. **Zero Kernel FPU/SIMD Usage:**
   - Kernel Dew code MUST NOT use `F16`, `F32`, `F64`, or SIMD vector types in runtime kernel paths.
   - `just build-all` disassembles `build/dewos-*.elf` and FAILS the build if any SIMD/FP register instruction (`xmm*`, `ymm*`, `zmm*`, `fld`/`fst`, `flw`/`fld`/`fmadd`, `v0`..`v31`) appears outside the explicitly whitelisted Zone-3 `fpu_save.S` / `fpu_restore.S` functions.
2. **Userspace FPU/SIMD State Isolation (M2+):**
   - Because the kernel never touches FPU/SIMD registers, userspace XMM/YMM/FP state is untouched during fast syscalls and short IRQs.
   - On **context switch** (`40_sched/context_switch`) between two userspace tasks, if the outgoing task used FPU/SIMD, its architectural state (`FXSAVE`/`XSAVE` on x86-64; `fsd` + `fcsr` when `sstatus.FS == Dirty` on RV64; `q0..q31` + `fpsr`/`fpcr` on AArch64) is saved into its aligned `Task.fpu_state` slab buffer and restored for the incoming task (eager save/restore on x86-64/RV64 once FPU is dirty; hardware trap `sstatus.FS = Off` / `CPACR_EL1.FPEN = 0` enforces that accidental kernel FP execution immediately traps as an S0 bug!).
   - On `execve(2)` and new task creation, `Task.fpu_state` is zeroed/reset to ABI defaults (`MXCSR = 0x1F80`, `FCW = 0x037F` on x86-64; `fcsr = 0` on RV64) so no prior process's register contents ever leak across processes.
   - On signal delivery (`rt_sigframe`), user FPU state is saved into the user `ucontext_t` via `uaccess_copy_to_user` and validated/restored on `rt_sigreturn` (masking reserved `MXCSR` bits to prevent `#GP` on `fxrstor`/`xrstor`).
