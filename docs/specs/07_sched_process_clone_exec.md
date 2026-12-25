# SPEC-07: Processes, Threads, SMP Scheduler, `clone`/`clone3`, & ELF64 `execve` (`40_sched`)

---

## 1. Subsystem ID, Layer, & Dependencies

| Attribute | Value |
| --- | --- |
| **Spec ID** | `SPEC-07` |
| **Subsystem Name** | Task/Process Hierarchy, SMP EEVDF/CFS + RT Scheduler, `fork`/`clone`/`clone3`, ELF64 `execve`, & `wait`/`pidfd` |
| **Monotonic Layer** | `40_sched` (`layer_id = 40`) |
| **Symbol Prefix(es)** | `sched_`, `task_`, `pid_`, `exec_`, `elf_`, `wait_` |
| **Roadmap Milestone(s)** | `M2` (first static ELF64 `execve` + ring-3 entry), `M3` (preemptive SMP EEVDF + RT scheduler, `fork`/`vfork`/`clone`/`clone3`, `wait4`/`waitid`/`pidfd`, zombie/orphan), `M5` (dynamic ELF `PT_INTERP` + shebang `#!`) |
| **Allowed Callee Layers** | `00_uabi`, `05_core_math`, `10_arch`, `15_sync`, `20_mm`, `30_time`, `40_sched` (file reading for `execve` uses registered `SchedFsHooks` installed by `50_fs` to preserve monotonic layering!) |
| **Owned Files (Zone 1 — Pure Core)** | `kernel/05_core_math/sched_eevdf.dew`, `kernel/05_core_math/elf_loader_model.dew`, `kernel/05_core_math/pid_tree_model.dew`, `kernel/05_core_math/proofs/sched_proofs.dew` |
| **Owned Files (Zone 2 — Audited Unsafe)** | `kernel/40_sched/{task,pid_table,runqueue,scheduler,clone_fork,exec_elf,wait_exit,pidfd}.dew` |
| **Owned Files (Zone 3 — Minimal Assembly)** | `kernel/10_arch/x86_64/context_switch.S` (`<= 70 LOC`), `kernel/10_arch/riscv64/context_switch.S` (`<= 70 LOC`), `kernel/10_arch/aarch64/context_switch.S` (`<= 70 LOC`) |
| **Unsafe / Assembly LOC Budget** | `context_switch.S <= 70 LOC` per ISA (within total `< 450 LOC` per-ISA budget); Zone 2 `unsafe <= 220 LOC` |

### Architectural Responsibility & Non-Goals
- **Owns:** `Task` control block (`TID`, `TGID`, `PPID`, `PGID`, `SID`, credentials ref, `AddressSpace` ref, FD table handle, signal state ref, kernel stack, saved callee-saved context & FPU state); thread groups (`TGID` shared across threads, unique `TID` per thread); process groups & sessions (`setpgid`, `setsid`, controlling TTY link); SMP per-CPU runqueues with **EEVDF** (Earliest Eligible Virtual Deadline First, Linux 6.6+ fair scheduler) + real-time **SCHED_FIFO / SCHED_RR** (`prio 1..99`) + work-stealing load balancing + CPU affinity (`sched_setaffinity`); `fork`, `vfork`, `clone`, `clone3` (`CLONE_THREAD`, `CLONE_VM`, `CLONE_FILES`, `CLONE_SIGHAND`, `CLONE_FS`, `CLONE_SETTLS`, `CLONE_PARENT_SETTID`, `CLONE_CHILD_SETTID`, `CLONE_CHILD_CLEARTID`, `CLONE_VFORK`, `CLONE_PIDFD`, `CLONE_CLEAR_SIGHAND`, `CLONE_INTO_CGROUP`); verified ELF64 loader (`ET_EXEC`, `ET_DYN` PIE, `PT_LOAD`, `PT_INTERP`, `PT_PHDR`, `PT_GNU_STACK`, `PT_TLS`), shebang `#!` interpreter recursion (capped at `BINPRM_MAX_DEPTH = 4`), initial user stack & `AT_*` auxv construction; `exit`, `exit_group`, `wait4`, `waitid`, `pidfd_open`/`pidfd_send_signal`, zombie reaping, and orphan reparenting (to nearest `PR_SET_CHILD_SUBREAPER` or PID 1).
- **Does NOT Own:** Signal queuing/delivery (`SPEC-08`), `futex` wait/wake (`SPEC-08`, invoked on `CLONE_CHILD_CLEARTID` exit), or VFS pathname lookup (`50_fs`, invoked via `SchedFsHooks`).

---

## 2. Linux UABI Contract

### 2.1 Syscalls & Entrypoints
| Syscall | `x86_64` NR | `asm-generic` NR | Signature | Key Semantics |
| --- | --- | --- | --- | --- |
| `getpid`/`getppid`/`gettid` | `39`/`110`/`186` | `172`/`173`/`178` | `() -> I64` | `getpid` returns `TGID`; `gettid` returns `TID` |
| `setpgid`/`getpgid`/`getpgrp`/`setsid`/`getsid` | `109`/`121`/`111`/`112`/`124` | `154`/`155`/`-`/`157`/`156` | Process group & session ops | `setsid` fails `-EPERM` if already PGID leader |
| `fork` / `vfork` | `57` / `58` | *(via `clone`)* | `() -> I64` | `vfork` suspends parent on `Completion` until child `execve`/`_exit` |
| `clone` | `56` | `220` | x86-64: `(flags, stack, ptid, ctid, tls)`; generic: `(flags, stack, ptid, tls, ctid)` (**arg4/arg5 order differs!**) | Note exact arch arg order difference! |
| `clone3` | `435` | `435` | `(uargs: UserPtr<UabiCloneArgs>, size: USize) -> I64` | Unified extensible clone across all arches |
| `execve` / `execveat` | `59` / `322` | `221` / `281` | `(path, argv, envp)` | Replaces `AddressSpace`, kills sibling threads, resets caught signals to `SIG_DFL`, closes `O_CLOEXEC` FDs |
| `exit` / `exit_group` | `60` / `231` | `93` / `94` | `(status: I32) -> !` | `exit` ends thread; `exit_group` sends fatal termination to entire thread group |
| `wait4` / `waitid` | `61` / `247` | `260` / `95` | `(pid/idtype, ..., options, rusage)` | `WNOHANG`, `WUNTRACED`, `WCONTINUED`, `WNOWAIT`, `__WALL`, `__WCLONE`, `P_PIDFD` |
| `pidfd_open` / `pidfd_send_signal` | `434` / `424` | `434` / `424` | `(pid, flags)` / `(pidfd, sig, info, flags)` | Race-free `epoll`-pollable process handle (`POLLIN` on thread-group exit) |
| `sched_yield` | `24` | `124` | `() -> I64` | Advances vruntime / moves RT task to tail of same-prio queue |
| `sched_setscheduler`/`getscheduler`/`setparam`/`getparam`/`setaffinity`/`getaffinity` | `144`/`145`/`142`/`143`/`203`/`204` | `119`/`120`/`118`/`121`/`122`/`123` | Policy & CPU affinity | `SCHED_OTHER`, `SCHED_BATCH`, `SCHED_IDLE`, `SCHED_FIFO`, `SCHED_RR` |
| `set_tid_address` | `218` | `96` | `(tidptr: UserPtr<I32>) -> I64` | Sets `clear_child_tid`, returns caller `TID` |
| `arch_prctl` (x86-64) | `158` | *(N/A)* | `(code, addr) -> I64` | `ARCH_SET_FS=0x1002`, `ARCH_GET_FS=0x1003`, `ARCH_SET_GS=0x1001`, `ARCH_GET_GS=0x1004` |

### 2.2 Mandatory Linux `clone` / `clone3` Flag Validation Precedence
1. `clone3`: `size < 64` or `size > 4096` -> `-EINVAL`; bytes past known `sizeof(UabiCloneArgs)` non-zero -> `-E2BIG`.
2. Invalid flag combinations (all return `-EINVAL` per Linux `kernel/fork.c`):
   - `CLONE_THREAD` without `CLONE_SIGHAND` -> `-EINVAL`.
   - `CLONE_SIGHAND` without `CLONE_VM` -> `-EINVAL`.
   - `CLONE_THREAD` with `CLONE_NEWPID` or `CLONE_PARENT` -> `-EINVAL`.
   - `CLONE_CLEAR_SIGHAND` with `CLONE_SIGHAND` -> `-EINVAL`.
   - `CLONE_PIDFD` with `CLONE_THREAD` or `CLONE_DETACHED` -> `-EINVAL`.
   - `clone3`: `exit_signal > 64` or `(exit_signal != 0 && (flags & (CLONE_THREAD | CLONE_PARENT)) != 0)` -> `-EINVAL`.
   - `clone3`: `(stack != 0 && stack_size == 0)` or `(stack == 0 && stack_size != 0)` -> `-EINVAL`.
3. `RLIMIT_NPROC` / `PID_MAX_LIMIT` exceeded -> `-EAGAIN`.
4. Memory/stack/FD-table clone OOM -> `-ENOMEM`.

### 2.3 ELF64 Initial User Stack & `AT_*` Auxv Contract
Stack pointer `sp` on entry to `_start` MUST be **16-byte aligned** (ABI requirement on x86-64, RV64, AArch64):
```text
[High VA: stack_top]
  16 random bytes (from kernel CSPRNG for AT_RANDOM)
  platform string ("x86_64\0" / "riscv64\0" / "aarch64\0")
  execfn string, envp strings..., argv strings...
  [padding to 16-byte boundary]
  Elf64Auxv { AT_NULL, 0 }
  Elf64Auxv { AT_EXECFN, ... }
  Elf64Auxv { AT_RANDOM, rand16_va }
  Elf64Auxv { AT_SECURE, 0 or 1 }
  Elf64Auxv { AT_EGID/AT_GID/AT_EUID/AT_UID }
  Elf64Auxv { AT_CLKTCK, 100 }
  Elf64Auxv { AT_FLAGS, 0 }
  Elf64Auxv { AT_ENTRY, main_elf_entry }     // Main binary entry even when PT_INTERP runs first!
  Elf64Auxv { AT_BASE, interp_load_bias }    // 0 if static; ld.so base if PT_INTERP
  Elf64Auxv { AT_PAGESZ, 4096 }
  Elf64Auxv { AT_PHNUM, ehdr.e_phnum }
  Elf64Auxv { AT_PHENT, ehdr.e_phentsize }
  Elf64Auxv { AT_PHDR, phdr_vaddr_in_mem }
  Elf64Auxv { AT_HWCAP, cpu_hwcap }
  Elf64Auxv { AT_SYSINFO_EHDR, vdso_base }   // vDSO ELF header VA (SPEC-09)
  0u64 (envp terminator)
  envp[envc-1] ... envp[0]
  0u64 (argv terminator)
  argv[argc-1] ... argv[0]
  argc: U64                                  <--- initial user RSP / SP (16B aligned!)
```

---

## 3. Zone-1 Pure-Core Design (`kernel/05_core_math/`)

### 3.1 Pure EEVDF & RT Scheduler Math (`kernel/05_core_math/sched_eevdf.dew`)
- **Priority Weights:** Linux `prio_to_weight[40]` table (`nice -20..+19`, `nice 0 -> weight 1024`, ~1.25x per nice level) + precomputed inverse multipliers `prio_to_wmult[40]` for overflow-free 64-bit scaled division without software division.
- **EEVDF Virtual Time & Eligibility:**
  - `vruntime_delta = (delta_ns * NICE_0_WEIGHT) / task_weight` (saturating, overflow-free).
  - Virtual deadline: `vdeadline = vruntime + (slice_ns * NICE_0_WEIGHT) / task_weight`.
  - Eligibility predicate: `cm_eevdf_is_eligible(vruntime, avg_vruntime) -> Bool` (`i64_wrapping_sub(vruntime, avg_vruntime) <= 0`).
  - Selection rule (`cm_sched_pick_next`):
    1. Highest-priority runnable RT task (`rt_prio 99` down to `1`, `SCHED_FIFO`/`SCHED_RR` bitmap via `clz`/`ctz`).
    2. Otherwise, among eligible EEVDF tasks (`vruntime <= avg_vruntime`), task with earliest `vdeadline` (ties broken by `tid`).
    3. Otherwise, per-CPU `idle` task (`SCHED_IDLE_TASK`).
- **Time-Slice Preemption:** `SCHED_RR` quantum = `100 ms`; EEVDF base slice = `3 ms` (`3_000_000 ns`).

### 3.2 Pure ELF64 Validator & Layout Planner (`kernel/05_core_math/elf_loader_model.dew`)
Validates untrusted ELF64 headers **entirely in Zone 1** before touching any page table:
- Checks `e_ident` magic `\x7FELF`, `ELFCLASS64`, `ELFDATA2LSB`, `EV_CURRENT`, matching `e_machine` (`EM_X86_64=62`, `EM_RISCV=243`, `EM_AARCH64=183`), `e_type in {ET_EXEC, ET_DYN}`, `e_phentsize == 56`, `e_phnum <= 64`, `e_phoff + e_phnum * 56 <= file_size`.
- For every `PT_LOAD` segment:
  - `p_filesz <= p_memsz` (strictly required; else `-ENOEXEC`).
  - `(p_offset & 4095) == (p_vaddr & 4095)` (page-congruent!).
  - `p_offset + p_filesz <= file_size` (no overflow).
  - Relocated `[vaddr_down, vaddr_up)` strictly within `[USER_VA_MIN, USER_VA_MAX)` and pairwise disjoint from all prior `PT_LOAD` segments!
- Extracts optional `PT_INTERP` path (NUL-terminated, `<= 256` bytes), `PT_GNU_STACK` (`PF_X` flag -> defaults to NX if absent!), and `PT_PHDR` runtime VA.

### 3.3 Pure PID & Process-Tree State Machine (`kernel/05_core_math/pid_tree_model.dew`)
- `PID_MAX = 32768` (bitmap allocator with monotonic cursor wrapping past `300` to avoid immediate PID reuse races).
- Pure task lifecycle transitions: `EMBRYO -> RUNNABLE <-> RUNNING -> SLEEPING/STOPPED -> ZOMBIE -> DEAD` (verified valid-transition table!).
- Pure `wait4`/`waitid` status encoding: `W_EXITCODE(code, 0) = (code & 0xFF) << 8`, `W_TERMSIG(sig, core) = (sig & 0x7F) | (core ? 0x80 : 0)`, `W_STOPCODE(sig) = ((sig & 0xFF) << 8) | 0x7F`, `W_CONTINUED = 0xFFFF`.

---

## 4. Zone-2/3 Unsafe Shell & Hardware Interface

### 4.1 Callee-Saved `context_switch.S` (Zone 3, `<= 70 LOC` per ISA)
`extern fn arch_context_switch(prev_ctx: MutPtr<ArchContext>, next_ctx: Ptr<ArchContext>) -> Unit`:
- **x86-64:** Saves `rbx, rbp, r12, r13, r14, r15, rsp` into `prev_ctx`; restores from `next_ctx`; `ret` resumes next task's kernel execution point. Caller updates `TSS.rsp0`, `PerCpu.kernel_rsp`, `IA32_FS_BASE`, and `CR3` (only when `prev.aspace != next.aspace`!) before switching.
- **RV64:** Saves/restores `ra, sp, s0..s11`; caller updates `satp` + `sfence.vma` (or ASID) if `aspace` changed.
- **AArch64:** Saves/restores `x19..x30, sp`; caller updates `TTBR0_EL1` + `TPIDR_EL0`.
- **FPU/SIMD Lazy/Eager State (`FXSAVE`/`FXRSTOR` / RV64 `f0..f31`):** Saved/restored strictly on **user-thread context switches** (`next` is a user task, never touched by kernel `--no-simd` code!).

### 4.2 `CLONE_CHILD_CLEARTID` Exit Protocol (Critical for `pthread_join` / musl!)
When any thread exits (`sys_exit` / `sys_exit_group` / fatal signal):
1. If `task.clear_child_tid != 0`: write `0i32` via `uaccess_copy_to_user(clear_child_tid, &0i32)` and invoke `futex_wake_kernel(clear_child_tid, 1u32)` (`SPEC-08`) so `pthread_join()` wakes immediately without racing!
2. Walk robust futex list (`task.robust_list`, `SPEC-08`) to mark `FUTEX_OWNER_DIED` and wake waiters.
3. If last thread in thread group: notify parent (`SIGCHLD` or `exit_signal`), wake `pidfd` `epoll` waiters (`POLLIN`), reparent live children to nearest subreaper or PID 1, transition leader to `ZOMBIE`, and wake parent's `wait_wq`.
4. Call `rcu_quiescent_state()` and schedule next task; final kernel stack + `Task` struct freed only after `wait4` reaps the zombie (or immediately on detached/reaped thread exit via deferred RCU/reaper queue so a task never frees its own running stack!).

---

## 5. Concurrency, Lock Ranks, & IRQ Matrix

| Lock Symbol | Primitive Type | Rank | Protects | Allowed Contexts |
| --- | --- | --- | --- | --- |
| `PROC_TREE_LOCK` | `IrqSpinLock<ProcTree>` | `RANK_30` | PID table, parent/child/sibling lists, PGID/SID tables, zombie state | Task |
| `SCHED_RQ_LOCK[cpu]` | `IrqSpinLock<RunQueue>` | `RANK_60` | Per-CPU RT + EEVDF runqueue, `curr`, `nr_running` | Task, HardIRQ (timer tick / wake IPI) |

- **Double Runqueue Locking (Work Stealing / Migration):** Always lock `min(cpu_a, cpu_b)` before `max(cpu_a, cpu_b)` with lockdep `subkey = cpu_id` (verified cycle-free by `PO-06-04`!).
- **Strict Context-Switch Invariant:** `sched_schedule()` holds `SCHED_RQ_LOCK[self]` across `arch_context_switch`, then immediately releases the **incoming** CPU's `SCHED_RQ_LOCK` in `sched_finish_switch(prev_task)` (including for freshly forked child's `ret_from_fork` trampoline!).

---

## 6. Hardened `--prove-strict` Obligations Table (`P1`–`P4`)

| Obligation ID | Target Function / Lemma | Tier | `K_CORE` Contract / Theorem Statement | Loop Variant / Proof Technique |
| --- | --- | --- | --- | --- |
| `PO-07-01` | `cm_elf_validate_ehdr` | `P2` | Rejects malformed magic/class/machine/type/`e_phnum > 64`/overflowing `e_phoff + e_phnum * 56` | Checked arithmetic postconditions |
| `PO-07-02` | `cm_elf_validate_phdrs` | `P3` | Loop `invariant(i <= phnum)` + `decreases(phnum - i)` proving every `PT_LOAD` is page-congruent, `filesz <= memsz`, within user VA, and pairwise disjoint | Bounded segment verification |
| `PO-07-03` | `cm_clone_flags_valid` | `P2` | Encodes exact Linux mutually-exclusive flag combinations (`THREAD => SIGHAND => VM`, etc.) | Exact boolean decision contract |
| `PO-07-04` | `cm_eevdf_vruntime_delta` | `P2` | `requires(weight >= 15 && weight <= 88761)` `returns(v => v >= 0)` with zero division-by-zero or 64-bit overflow | Interval `PF_ARITH_TRANSFER` |
| `PO-07-05` | `proof_task_state_transitions` | `P4` | Proves `DEAD` is terminal and a `ZOMBIE` task can never transition back to `RUNNABLE` | Universal state-machine lemma in `sched_proofs.dew` |
| `PO-07-06` | `cm_stack_align16_auxv` | `P2` | Proves computed initial user `sp` satisfies `(sp & 15u64) == 0u64` for all valid `argc`/`envc`/`auxv_count` | Bitmask alignment postcondition |

---

## 7. Adversarial Edge Cases & Failure Modes

| # | Attack / Edge Case | Trigger | Required Kernel Behavior | Verified By |
| --- | --- | --- | --- | --- |
| 1 | Malformed ELF (`filesz > memsz`, overlapping `PT_LOAD`, `vaddr` in kernel half, `e_phnum = 65535`) | `execve` on crafted malicious ELF binary | `cm_elf_validate_*` rejects with `-ENOEXEC` **before** destroying caller's `AddressSpace` (so failed `execve` returns cleanly to caller!) | `PO-07-01`, `PO-07-02` |
| 2 | Cyclic shebang (`#!/tmp/a` pointing to itself) | `execve` recursion bomb | Capped at `BINPRM_MAX_DEPTH = 4` -> returns `-ELOOP` cleanly | `test_elf_loader.dew` |
| 3 | `fork()` bomb exhausting PIDs or RAM | Unbounded child creation | `PID_MAX` -> `-EAGAIN`; PMM OOM -> rolls back partial `AddressSpace`/FD/Task cleanly -> `-ENOMEM` | `sim_sched.dew` |
| 4 | Multi-threaded `execve` race | Thread A calls `execve` while Thread B is running on CPU 2 | `execve` sends fatal de-thread signal to all sibling threads, waits for sibling exit before swapping `AddressSpace`, leader adopts TGID | `gVisor exec_test` |
| 5 | `vfork` child exits without `execve` or parent receives `SIGKILL` | Child crashes (`SIGSEGV`) or exits immediately | `vfork_done` `Completion` always signalled in `task_exit` and `execve` so parent never hangs forever | `gVisor fork_test` |
| 6 | Self-stack UAF on `exit()` | Exiting task frees its own kernel stack while still executing on it | Stack & `Task` are queued to per-CPU deferred zombie/reaper list and freed only AFTER switching off its stack | `sim_sched.dew` |

---

## 8. Multi-Tier & Upstream Test Matrix

### 8.1 Tier 0 — Host-Native Pure-Core Tests (`just test-unit`)
- `tests/unit/test_elf_loader.dew`: Valid static & PIE+`PT_INTERP` ELF headers, 20+ malformed/adversarial ELF mutations (`filesz > memsz`, kernel `vaddr`, non-congruent offset, overlapping `PT_LOAD`, huge `phnum`), 16B stack alignment check across odd/even `argc`/`envc`.
- `tests/unit/test_sched_eevdf.dew`: EEVDF fairness ratio (`nice 0` vs `nice +5` vs `nice -5`), RT preemption over fair tasks, `SCHED_RR` round-robin rotation, `clone3` flag rejection matrix, task state machine invariants.

### 8.2 Tier 1 — Simulated-Hardware Tests (`just test-sim`)
- `tests/sim/sim_sched.dew`: Simulated 4-CPU runqueue work stealing, double-RQ lock ordering under lockdep, orphan reparenting to subreaper and PID 1, `wait4` (`WNOHANG`, `WUNTRACED`, `-ECHILD`), `pidfd` readiness notification.

### 8.3 Tier 2 — QEMU Multi-Arch Selftests (`just test-qemu`)
- M2: Boot `x86_64` and `riscv64`, execute unmodified static Linux ELF64 (`write(1, "hello\n", 6)` + `exit_group(0)`).
- M3: 4-vCPU preemptive stress: spawn 16 threads via `clone`, hammer `sched_yield` + `fork`/`execve`/`wait4`, verify zero leaked tasks/frames after completion.
- M5: Execute dynamic musl-linked ELF via `/lib/ld-musl-x86_64.so.1` and `/lib/ld-musl-riscv64.so.1`.

### 8.4 Tier 3 — Upstream Conformance Ratchet (`tests/upstream/`)
- **Linux `kselftest`:** `clone3/clone3`, `clone3/clone3_clear_sighand`, `clone3/clone3_set_tid`, `pidfd/pidfd_test`, `pidfd/pidfd_wait`, `pidfd/pidfd_poll_test`, `exec/execveat` (M3–M5).
- **gVisor `syscall_test`:** `fork_test`, `exec_test`, `wait_test`, `exit_test`, `getdents`/proc pid tests, `sched_test`, `affinity_test`, `vfork_test` (M3–M5).
- **LTP:** `fork01..14`, `vfork01..02`, `clone01..09`, `clone301..03`, `execve01..06`, `wait401..03`, `waitid01..11`, `setpgid01..03`, `setsid01` (M3–M5).
- **musl `libc-test`:** `src/functional/pthread_*` (with `SPEC-08` futex) (M3+).

---

## 9. Exit Gate Checklist

- [ ] `just check-layers` confirms `40_sched` calls only `<= 40` (FS reads via `SchedFsHooks`).
- [ ] `just prove-strict` & `just audit-proofs` pass 100% including `PO-07-01..06` with 0 `assume`.
- [ ] `just audit-unsafe` confirms 5-part `// SAFETY:` comments and `context_switch.S <= 70 LOC` per ISA.
- [ ] `just audit-locks` confirms `PROC_TREE_LOCK (30) < SCHED_RQ_LOCK (60)` and ascending `cpu_id` double-RQ lock.
- [ ] `just test-unit` and `just test-sim` pass 100%.
- [ ] `just test-qemu` runs unmodified static (M2) and dynamic `PT_INTERP` (M5) Linux ELFs + 4-vCPU SMP stress on `x86_64` and `riscv64`.
- [ ] Tier-3 `kselftest/{clone3,pidfd}` and gVisor `{fork,exec,wait}_test` pass.
