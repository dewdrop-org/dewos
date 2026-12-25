# SPEC-03: Traps, Interrupts, Syscall Entry, & `.dew_extable` (`10_arch`)

---

## 1. Subsystem ID, Layer, & Dependencies

| Attribute | Value |
| --- | --- |
| **Spec ID** | `SPEC-03` |
| **Subsystem Name** | Exceptions, Hardware IRQs, Syscall/Trap Frames, & Extable Fault Fixup |
| **Monotonic Layer** | `10_arch` (`layer_id = 10`) |
| **Symbol Prefix(es)** | `arch_trap_`, `arch_irq_`, `arch_extable_`, `x64_idt_`, `x64_apic_`, `rv64_plic_`, `aa64_gic_` |
| **Roadmap Milestone(s)** | `M1` (IDT/exceptions/LAPIC/IOAPIC/PLIC/CLINT/`.dew_extable`), `M2` (`syscall`/`sysretq`, `ecall`/`sret`, AArch64 GICv2/v3) |
| **Allowed Callee Layers** | `00_uabi`, `05_core_math`, `10_arch/<same_isa>` (upcalls into higher layers `20_mm`/`30_time`/`40_sched`/`85_syscall` registered at boot via typed function-pointer dispatch table `ArchTrapHooks` to preserve strict monotonic layering!) |
| **Owned Files (Zone 1 — Pure Core)** | `kernel/05_core_math/extable_model.dew`, `kernel/05_core_math/trap_classify.dew`, `kernel/05_core_math/proofs/extable_proofs.dew` |
| **Owned Files (Zone 2 — Audited Unsafe)** | `kernel/10_arch/trap_hooks.dew`, `kernel/10_arch/x86_64/{idt,lapic,ioapic,trap_dispatch}.dew`, `kernel/10_arch/riscv64/{trap_dispatch,plic,clint}.dew`, `kernel/10_arch/aarch64/{trap_dispatch,gic}.dew` |
| **Owned Files (Zone 3 — Minimal Assembly)** | `kernel/10_arch/x86_64/{trap.S,uaccess.S}`, `kernel/10_arch/riscv64/{trap.S,uaccess.S}`, `kernel/10_arch/aarch64/{trap.S,uaccess.S}` |
| **Unsafe / Assembly LOC Budget** | `trap.S <= 160 LOC` + `uaccess.S <= 80 LOC` per ISA (within total `< 450 LOC` per-ISA budget) |

### Architectural Responsibility & Non-Goals
- **Owns:** Register save/restore into canonical `TrapFrame`, CPU exception classification (`#DE`, `#UD`, `#DF`, `#GP`, `#PF`, `#NM`, illegal instruction, misaligned/access/page faults), ring-3 `syscall`/`sysretq` & U-mode `ecall`/`sret` fastpaths, interrupt controller drivers (x86-64 xAPIC/x2APIC + IOAPIC, RV64 PLIC + CLINT/SSTC, AArch64 GICv2/v3), IPI delivery (reschedule, TLB shootdown, halt), `.dew_extable` fault table binary search & fixup, and NMI / Double-Fault IST stack isolation.
- **Does NOT Own:** Page-fault VMA resolution (`SPEC-05`), signal delivery (`SPEC-08`), syscall implementation (`85_syscall`), or scheduler runqueues (`SPEC-07`); those register callbacks into `ArchTrapHooks` during `kmain` init.

---

## 2. Linux UABI Contract

### 2.1 Hardware Exception -> POSIX Signal Mapping
When an exception occurs in **user mode** (and is not resolved by VMM demand-paging/CoW):
| Condition | x86-64 Vector | RV64 `scause` | AArch64 `ESR_EL1.EC` | Linux Signal | `si_code` | `si_addr` |
| --- | --- | --- | --- | --- | --- | --- |
| Integer divide-by-zero / `INT_MIN / -1` | `0` (`#DE`) | *(N/A — RV64 div never traps)* | *(N/A)* | `SIGFPE` | `FPE_INTDIV` | Faulting `RIP` |
| Breakpoint | `3` (`#BP`) | `3` (Breakpoint) | `0x3C` (`BRK`) | `SIGTRAP` | `TRAP_BRKPT` | Faulting `PC` |
| Single-step debug | `1` (`#DB`) | `3` | `0x32` | `SIGTRAP` | `TRAP_TRACE` | Faulting `PC` |
| Illegal / privileged instruction | `6` (`#UD`) | `2` (Illegal instr) | `0x00` / `0x18` | `SIGILL` | `ILL_ILLOPC` | Faulting `PC` |
| Protection / canonical / GPF | `13` (`#GP`) | `1`/`5`/`7` (Access fault) | `0x20`/`0x24` | `SIGSEGV` | `SI_KERNEL` / `SEGV_ACCERR` | `0` or fault VA |
| Unmapped page fault | `14` (`#PF`, `P=0`) | `12`/`13`/`15` (Page fault) | Translation fault | `SIGSEGV` | `SEGV_MAPERR` | `CR2` / `stval` / `FAR_EL1` |
| Permission page fault | `14` (`#PF`, `P=1`) | `12`/`13`/`15` | Permission fault | `SIGSEGV` | `SEGV_ACCERR` | `CR2` / `stval` / `FAR_EL1` |
| Bus / truncated mmap page | `14` (`#PF`, beyond file EOF) | `12`/`13`/`15` | Data/Instr abort | `SIGBUS` | `BUS_ADRERR` | Fault VA |
| Alignment check | `17` (`#AC`) | `0`/`4`/`6` (Misaligned) | `0x21`/`0x25` | `SIGBUS` | `BUS_ADRALN` | Fault VA |
| SIMD / FP exception | `16` (`#MF`) / `19` (`#XM`) | *(IEEE flags)* | `0x2C` | `SIGFPE` | `FPE_FLTINV` etc. | Faulting `PC` |

### 2.2 Syscall Register ABI
| ISA | Entry Instr | Syscall NR | Arg0..Arg5 | Return Value | Clobbered by Hardware |
| --- | --- | --- | --- | --- | --- |
| **x86-64** | `syscall` | `rax` | `rdi, rsi, rdx, r10, r8, r9` | `rax` | `rcx` (saved RIP), `r11` (saved RFLAGS); all other GPRs preserved across `sysretq`! |
| **riscv64** | `ecall` | `a7` | `a0, a1, a2, a3, a4, a5` | `a0` | `sepc += 4` advanced by kernel before dispatch; all other GPRs preserved |
| **aarch64** | `svc #0` | `x8` | `x0, x1, x2, x3, x4, x5` | `x0` | `ELR_EL1` already points to next instr; callee-saved preserved |

### 2.3 Kernel-Mode Fault & `.dew_extable` Contract
When a data/page fault occurs in **kernel mode**:
1. Look up faulting PC (`rip` / `sepc` / `ELR_EL1`) in the sorted immutable `.dew_extable` section (`[__dew_extable_start, __dew_extable_end)`).
2. If found: set `frame.pc = entry.fixup_pc`, set fixup error register (`rax`/`a0` = `-EFAULT`), clear SMAP `AC` / RV64 `SUM`, and return cleanly to the fixup label (which returns `-EFAULT` to the syscall caller without crashing the kernel).
3. If NOT found: kernel bug — disable IRQs, acquire `PANIC_LOCK` (`RANK_95`), dump full `TrapFrame`, faulting address, and stack backtrace to emergency serial console, and halt all CPUs via NMI/IPI.

---

## 3. Zone-1 Pure-Core Design (`kernel/05_core_math/`)

### 3.1 `.dew_extable` Binary Search Model (`kernel/05_core_math/extable_model.dew`)

```dew
#repr(C)
pub struct ExtableEntry {
    fault_pc: U64
    fixup_pc: U64
}

pub spec fn extable_is_sorted(entries: Ptr<ExtableEntry>, count: USize) -> Bool

pub fn cm_extable_find(
    fault_pcs: Ref<Array<U64>>, // Pure slice/fixed-array model for Zone-1 proofs
    fixup_pcs: Ref<Array<U64>>,
    len: USize,
    target_pc: U64,
) -> Option<U64>
// Exact binary search with loop invariant:
//   0 <= lo <= hi <= len &&
//   (forall k < lo: fault_pcs[k] < target_pc) &&
//   (forall k >= hi: fault_pcs[k] > target_pc)
// decreases(hi - lo)
```

In kernel builds, `cm_extable_search_index(lo, hi, mid)` provides the verified binary-search step arithmetic (`mid = lo + ((hi - lo) >> 1)` — strictly overflow-free!) so Zone-2 `arch_extable_lookup(pc: U64) -> Option<U64>` only performs the single bounded `unsafe` read of `__dew_extable_start[mid]`.

### 3.2 Pure Trap Classification (`kernel/05_core_math/trap_classify.dew`)
- `cm_x64_is_canonical_user_va(va: U64) -> Bool`: returns `va < 0x0000_8000_0000_0000u64` (guards `sysretq` against non-canonical `rcx` exploit CVE-2014-4699 / Intel SYSRET bug).
- `cm_x64_pf_decode(err_code: U64) -> PageFaultInfo`: decodes `P (bit 0)`, `W (bit 1)`, `U (bit 2)`, `RSVD (bit 3)`, `I/D (bit 4)`, `PK (bit 5)`.
- `cm_rv64_cause_decode(scause: U64) -> TrapKind`: separates interrupt bit (`scause >> 63 == 1`) from exception code (`scause & 0x7FFF_FFFF_FFFF_FFFF`).
- `cm_irq_vector_valid(vec: U32) -> Bool`: validates x86-64 vectors `32..255` (`32..223` external/IOAPIC/MSI, `239` LAPIC timer, `240` IPI resched, `241` IPI TLB shootdown, `242` IPI halt, `255` spurious).

---

## 4. Zone-2/3 Unsafe Shell & Hardware Interface

### 4.1 Layering-Preserving Upcall Table (`kernel/10_arch/trap_hooks.dew`)
Because `10_arch` CANNOT statically call `20_mm`, `30_time`, `40_sched`, or `85_syscall`, `trap_hooks.dew` stores a boot-initialized `#repr(C)` function-pointer table:
```dew
#repr(C)
pub struct ArchTrapHooks {
    on_page_fault: fn(U64, U64, U32) -> I64      // (fault_va, pc, flags) -> 0 handled or -EFAULT/-EACCES
    on_syscall: fn(U64, U64, U64, U64, U64, U64, U64) -> I64
    on_timer_irq: fn() -> Unit
    on_external_irq: fn(U32) -> Unit
    on_ipi_resched: fn() -> Unit
    on_ipi_tlb_shootdown: fn() -> Unit
    on_user_exception: fn(U32, U32, U64) -> Unit // (signo, si_code, si_addr)
    on_exit_to_user: fn(USize) -> Unit           // Signal delivery & need_resched check on TrapFrame ptr
}
```
Registered once during `kmain` before enabling interrupts; read-only afterward (`fence_release` on install).

### 4.2 x86-64 IDT, LAPIC, IOAPIC, & Syscall Fastpath
- **IDT (`256` 16-byte gates, `#align(16)`):**
  - Vectors `0..31`: Exception stubs (pushes dummy `0` error code for vectors without CPU-pushed error code).
  - `#DF (8)` uses `IST = 1`; `NMI (2)` uses `IST = 2`; `#MC (18)` uses `IST = 3`.
  - `#BP (3)` uses `DPL = 3` (`0xEE` trap/interrupt gate) so userspace `int3` traps cleanly.
  - Vectors `32..255`: Interrupt gates (`0x8E`, clears `IF` atomically on entry).
- **`swapgs` Invariant:** Every trap stub checks `(saved_cs & 3) == 3`; executes `swapgs` ONLY when transitioning from ring 3 -> ring 0 and again on ring 0 -> ring 3 return. NMI stub checks `IA32_GS_BASE` directly (against kernel canonical sign bit `>= 0xFFFF_8000_0000_0000`) because an NMI can preempt inside the `syscall` entry window before `swapgs` executes!
- **Syscall Fastpath (`_x64_syscall_entry` in `trap.S`):**
  1. `swapgs`; save user `rsp` to `%gs:PERCPU_USER_RSP`; load kernel `rsp` from `%gs:PERCPU_KERNEL_RSP`.
  2. Build full `TrapFrame` on kernel stack (including `rcx` as `rip`, `r11` as `rflags`, `0x23` CS, `0x1B` SS).
  3. Enable IRQs (`sti`) once frame is saved; call `hooks.on_syscall(rax, rdi, rsi, rdx, r10, r8, r9)`.
  4. Disable IRQs (`cli`), invoke `hooks.on_exit_to_user(&frame)` (delivers pending signals, checks `need_resched`).
  5. Verify `cm_x64_is_canonical_user_va(frame.rip)` AND `(frame.rflags & 0x0000_0100) == 0` (no `TF` single-step) AND `frame.cs == 0x23`: if all hold, restore GPRs, `swapgs`, `sysretq`; otherwise take full `iretq` path.
- **LAPIC & IOAPIC:** Supports MMIO xAPIC (mapped via `MmioPtr<U32>` at HHDM/vmalloc) and x2APIC MSRs (`0x800..0x83F`) when CPUID leaf 1 ECX[21] is set. Spurious vector `0xFF`, timer vector `0xEF`, IPI vectors `0xF0..0xF2`. IOAPIC redirection entries parsed from ACPI MADT.

### 4.3 RV64 Traps, PLIC, & CLINT/SBI
- `stvec` points directly to 4B-aligned `_rv64_trap_entry` (`trap.S`).
- **`sscratch` Swap Protocol:** In U-mode, `sscratch` holds kernel per-CPU `sp` (or `PerCpu` pointer); in S-mode, `sscratch == 0`. Entry does `csrrw sp, sscratch, sp`: if `sp == 0`, trap came from S-mode -> restore `sp` from `sscratch` (`csrrw sp, sscratch, zero`) and allocate `TrapFrame` on current kernel stack.
- Saves `x1..x31`, `sepc`, `sstatus`, `stval`, `scause`; restores `tp` (`--per-hart=tp`) from `PerCpu`.
- PLIC (`MmioPtr<U32>`): Per-hart S-mode context `claim`/`complete` registers, priority `1..7`, threshold `0`.
- Timer IRQ (`scause = 0x8000...0005`): Uses `stimecmp` (`Zicond`/`Sstc`) when present, else `sbi_set_timer`. IPI (`scause = 0x8000...0001`): `sbi_send_ipi` + `csrrc sip, SSIP`.

### 4.4 `.dew_extable` Assembly (`uaccess.S`)
Link-time section `.section .dew_extable, "a"` sorted ascending by `fault_pc` via `tools/sort_extable.py` (or linker build step) and verified sorted at boot (`kmain` asserts `extable_verify_sorted()` before allowing any userspace!).
- On x86-64: `stac` (if SMAP enabled) -> `rep movsb` / unrolled byte copy labeled `.L_uaccess_fault_N` -> `clac`; fixup label clears `AC` (`clac`) and returns remaining uncopied byte count.
- On RV64: `csrs sstatus, SSTATUS_SUM` -> byte copy -> `csrc sstatus, SSTATUS_SUM`; fixup label clears `SUM` and returns remaining uncopied byte count.

---

## 5. Concurrency, Lock Ranks, & IRQ Matrix

| Lock Symbol | Primitive Type | Rank | Protects | Allowed Contexts |
| --- | --- | --- | --- | --- |
| `IRQ_DESC_LOCK` | `IrqSpinLock<IrqDescTable>` | `RANK_80` | IOAPIC / PLIC / GIC routing & handler registration | Task, HardIRQ (never NMI) |
| `ARCH_TRAP_HOOKS` | Write-once boot init | Lock-free | `ArchTrapHooks` dispatch pointers | All contexts (read-only after boot) |

| Operation | Task | Spinlock Held | HardIRQ | NMI / `#DF` |
| --- | --- | --- | --- | --- |
| `arch_irq_register` / `unmask` | Allowed | Forbidden (if rank > 80) | Forbidden | Forbidden |
| `arch_ipi_send` | Allowed | Allowed (rank < 85) | Allowed | Forbidden (except panic NMI) |
| `arch_extable_lookup` | Allowed | Allowed | Allowed | Allowed (read-only binary search!) |

- **No nested HardIRQ re-entrancy** on the same CPU stack in M1–M3 (`IF = 0` / `SIE = 0` throughout HardIRQ handler; EOI sent before returning from IRQ, never enabling nested hardware IRQs on the kernel stack).

---

## 6. Hardened `--prove-strict` Obligations Table (`P1`–`P4`)

| Obligation ID | Target Function / Lemma | Tier | `K_CORE` Contract / Theorem Statement | Loop Variant / Proof Technique |
| --- | --- | --- | --- | --- |
| `PO-03-01` | `cm_extable_midpoint` | `P2` | `requires(lo < hi)` `returns(m => lo <= m && m < hi)` | Overflow-free `lo + ((hi - lo) >> 1)` |
| `PO-03-02` | `cm_extable_find` | `P3` | `invariant(lo <= hi && hi <= len)` + `decreases(hi - lo)` | Binary search guaranteed termination in `<= ceil(log2(len+1))` |
| `PO-03-03` | `proof_extable_sound_complete` | `P4` | For any sorted table, `cm_extable_find` returns `Some(fixup)` iff `exists i: fault_pcs[i] == target_pc && fixup_pcs[i] == fixup` | Induction lemma in `extable_proofs.dew` |
| `PO-03-04` | `cm_x64_is_canonical_user_va` | `P2` | `returns(r => r == (va <= 0x0000_7FFF_FFFF_FFFFu64))` | Exact boundary check for `SYSRET` safety |
| `PO-03-05` | `cm_x64_pf_decode` | `P2` | Decodes all 6 hardware error bits bijectively without truncation | Bitfield `bv_decide` |
| `PO-03-06` | `cm_rv64_cause_decode` | `P2` | Separates bit 63 interrupt flag from low 63-bit exception code cleanly | `bv_decide` |

---

## 7. Adversarial Edge Cases & Failure Modes

| # | Attack / Edge Case | Trigger | Required Kernel Behavior | Verified By |
| --- | --- | --- | --- | --- |
| 1 | Non-canonical `SYSRET` attack (CVE-2014-4699) | User places `syscall` at `0x0000_7FFF_FFFF_FFFE` so `rcx = 0x0000_8000_0000_0000` | Syscall exit detects `!cm_x64_is_canonical_user_va(rcx)` and returns via `iretq` (user `#GP` -> `SIGSEGV`) | `PO-03-04` + `kselftest/x86/sysret_rip` |
| 2 | NMI interrupting `syscall` before `swapgs` | Hardware NMI arrives between `syscall` entry and first `swapgs` | NMI stub checks `MSR_GS_BASE` sign bit; performs conditional `swapgs` and mirrors on exit | `sim_trap.dew` |
| 3 | User passes kernel VA or unmapped VA to `uaccess` | `read(fd, 0xFFFF_FFFF_8000_0000, 64)` or unmapped `0x1000` | `access_ok` rejects kernel VA; unmapped user VA faults in `uaccess.S`, `.dew_extable` fixes up, clears `AC`/`SUM`, returns `-EFAULT` | `PO-03-03` + `test_qemu` |
| 4 | Kernel stack overflow | Deep recursion or runaway kernel fault | Guard page triggers `#PF` -> double fault `#DF` switches onto dedicated `IST1` stack -> clean panic dump (no triple fault!) | `test_qemu` |
| 5 | Spurious LAPIC / PLIC interrupt | Vector `0xFF` (x86-64) or PLIC claim `0` (RV64) | Ignored immediately without sending spurious EOI / complete | `sim_trap.dew` |
| 6 | Unsorted `.dew_extable` table | Build/linker misconfiguration | Boot-time `extable_verify_sorted()` panics immediately before enabling userspace | `test_qemu` |

---

## 8. Multi-Tier & Upstream Test Matrix

### 8.1 Tier 0 — Host-Native Pure-Core Tests (`just test-unit`)
- `tests/unit/test_extable.dew`: Empty table, 1-element table, duplicate check rejection, first/middle/last/missing PC lookup, unsorted table detector.
- `tests/unit/test_trap_classify.dew`: All x86-64 `#PF` bit combinations, canonical boundary `0x7FFF_FFFF_FFFF` vs `0x8000_0000_0000`, RV64 `scause` interrupt/exception decoding.

### 8.2 Tier 1 — Simulated-Hardware Tests (`just test-sim`)
- `tests/sim/sim_trap.dew`: Mock `ArchTrapHooks` dispatch, simulated extable fault injection returning `-EFAULT` and verifying `AC`/`SUM` restored to `0`, mock IOAPIC/PLIC claim/complete sequencing.

### 8.3 Tier 2 — QEMU Multi-Arch Hardware Selftests (`just test-qemu`)
- Deliberate `uaccess_copy_from_user` from unmapped address `0x12340000` -> verifies real hardware `#PF` / Load Page Fault recovers via `.dew_extable` and returns `-EFAULT` on both `x86_64` and `riscv64`.
- Deliberate `int3` / `ebreak` and LAPIC/CLINT timer interrupt firing + EOI verification.
- SMP IPI ping-pong test across `>= 2` vCPUs (`-smp 2`).

### 8.4 Tier 3 — Upstream Conformance Ratchet (`tests/upstream/`)
- **Linux `kselftest/x86`:** `sysret_rip`, `single_step_syscall`, `syscall_nt`, `sigreturn`, `ldt_gdt` (subset relevant to 64-bit) (M2–M3).
- **gVisor `syscall_test`:** `fault_test` (verifies `EFAULT` on every syscall family with unmapped/kernel pointers), `fpsig_nested` (M3+).
- **LTP:** `sigaltstack01..02`, `fpe` / `segv` / `ill` signal generation tests (M3+).

---

## 9. Exit Gate Checklist

- [ ] `just check-layers` confirms `10_arch` never imports symbols from `15..90` (all upcalls via `ArchTrapHooks`).
- [ ] `just prove-strict` & `just audit-proofs` pass 100% including `PO-03-01..06`.
- [ ] `just audit-unsafe` confirms 5-part `// SAFETY:` comments and total `.S` LOC `< 450` per ISA.
- [ ] `just test-unit` and `just test-sim` pass 100%.
- [ ] `just test-qemu` passes real hardware `.dew_extable` recovery, timer IRQ, and IPI tests on `x86_64` and `riscv64`.
- [ ] `kselftest/x86/sysret_rip` and gVisor `fault_test` pass once M2/M3 lands.
