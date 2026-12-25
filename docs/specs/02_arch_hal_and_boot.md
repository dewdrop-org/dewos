# SPEC-02: Architecture HAL Contract & Multi-Arch Boot (`10_arch`)

---

## 1. Subsystem ID, Layer, & Dependencies

| Attribute | Value |
| --- | --- |
| **Spec ID** | `SPEC-02` |
| **Subsystem Name** | Architecture Hardware Abstraction Layer (HAL) & Multi-Arch Boot |
| **Monotonic Layer** | `10_arch` (`layer_id = 10`) |
| **Symbol Prefix(es)** | `arch_`, `x64_`, `rv64_`, `aa64_` (`local fn` for arch-private helpers) |
| **Roadmap Milestone(s)** | `M0` (x86-64 PVH/MB2 + RV64 OpenSBI boot), `M1` (GDT/TSS/IST/ACPI/FDT/SBI v2), `M2` (AArch64 EL1 Tier-2 bring-up) |
| **Allowed Callee Layers** | `00_uabi`, `05_core_math`, `10_arch/<same_isa>` ONLY (**ZERO** cross-arch references across `x86_64`/`riscv64`/`aarch64`) |
| **Owned Files (Zone 1 — Pure Core)** | `kernel/05_core_math/boot_info.dew`, `kernel/05_core_math/fdt_parser.dew`, `kernel/05_core_math/acpi_parser.dew`, `kernel/05_core_math/proofs/boot_proofs.dew` |
| **Owned Files (Zone 2 — Audited Unsafe)** | `kernel/10_arch/hal_contract.dew`, `kernel/10_arch/x86_64/{cpu,serial,gdt_tss,msr,boot_info_x64}.dew`, `kernel/10_arch/riscv64/{cpu,sbi,uart_ns16550,boot_info_rv64}.dew`, `kernel/10_arch/aarch64/{cpu,uart_pl011,boot_info_aa64}.dew` |
| **Owned Files (Zone 3 — Minimal Assembly)** | `kernel/10_arch/x86_64/{boot.S,linker.ld}`, `kernel/10_arch/riscv64/{boot.S,linker.ld}`, `kernel/10_arch/aarch64/{boot.S,linker.ld}` |
| **Unsafe / Assembly LOC Budget** | Zone 3 total per ISA (shared with `SPEC-03` & `SPEC-07` `context_switch`): **<= 450 LOC** (`boot.S <= 160 LOC` per ISA); Zone 2 HAL `unsafe <= 250 LOC` per ISA |

### Architectural Responsibility & Non-Goals
- **Owns:** Hardware reset/firmware entry (`_start`), early page-table bootstrap to higher-half (`0xFFFFFFFF80000000`), BSS clearing, boot stack setup, CPU identification/feature detection, early debug console (COM1 / SBI DBCN / PL011), GDT/TSS/IST/MSRs (x86-64), SBI v2 HSM/SRST/RFNC/TIME wrappers (RV64), ACPI RSDP/MADT/MCFG & Flattened Device Tree (FDT) pure parsing into a unified `BootInfo` struct, and the cross-ISA `hal_contract.dew` interface.
- **Does NOT Own:** Trap/IRQ dispatch & `.dew_extable` (`SPEC-03`), full PMM/VMM management (`SPEC-04`, `SPEC-05`), SMP spinlocks & per-CPU scheduling (`SPEC-06`, `SPEC-07`), or full PCIe device drivers (`SPEC-13`).

---

## 2. Linux UABI Contract (Hardware-to-Kernel & Firmware ABI)

### 2.1 Bootloader & Firmware Entry Contracts
1. **x86-64 PVH ELF Note (`XEN_ELFNOTE_PHYS32_ENTRY = 18`) & Multiboot2 (`magic = 0x36D76289`):**
   - QEMU `-kernel build/dewos-x86_64.elf` parses the `PT_NOTE` PVH note (`entry = phys _start_pvh`, 32-bit flat protected mode, `ebx = hvm_start_info` physical addr, paging off, IRQs off).
   - Multiboot2 loaders (GRUB/QEMU) enter `_start_mb2` with `eax = 0x36D76289`, `ebx = mb2_info_phys`.
   - Physical load address (LMA): `0x0020_0000` (2 MiB, above legacy ISA hole); virtual link base (VMA): `0xFFFF_FFFF_8000_0000`.
   - Segment permissions (strict W^X): `.text.boot` + `.text` (`PF_R | PF_X`), `.rodata` + `.dew_extable` (`PF_R`), `.data` + `.bss` (`PF_R | PF_W`).
2. **RISC-V 64 OpenSBI S-Mode Payload (`0x8020_0000`):**
   - OpenSBI (QEMU `virt` and VisionFive 2) jumps to `_start` in S-mode with `a0 = hartid`, `a1 = dtb_phys`, `satp = 0` (bare), `sstatus.SIE = 0`.
   - Stage 0 links at `0x8020_0000` (identity-mapped via `dewlink --os none --text-base 0x80200000` for direct QEMU `-kernel` and TFTP `.bin`); M1 installs Sv39 higher-half trampoline mapping `0xFFFF_FFFF_8000_0000 -> phys_kernel_base` plus `0xFFFF_FFC0_0000_0000` HHDM (`128 GiB`) before calling `kmain_high`.
   - SBI v2 extensions probed via `sbi_probe_extension`: Base (`0x10`), TIME (`0x54494D45`), sPI/IPI (`0x735049`), RFNC (`0x52464E43`), HSM (`0x48534D`), SRST (`0x53525354`), DBCN (`0x4442434E`), legacy fallback `0x01` (putchar) only if DBCN absent.
3. **AArch64 EL1 Tier-2 Plan (M2):**
   - Entered in EL2 or EL1 with `x0 = dtb_phys` (or UEFI stub); drops EL2 -> EL1 via `eret` with `HCR_EL2.RW = 1`, configures `MAIR_EL1`/`TCR_EL1` (4 KiB granule, 48-bit VA, TTBR0 identity + TTBR1 `0xFFFF_FFFF_8000_0000`), enables `SCTLR_EL1.{M,C,I,WXN}`, binds `TPIDR_EL1` (`--per-hart=tpidr_el1`), and uses PSCI (`HVC`/`SMC`) for secondary CPU bring-up and shutdown.

### 2.2 UABI-Visible CPU Guarantees
- **x86-64 CPU Security Features Enabled at Boot:** `CR0.WP = 1`, `EFER.NXE = 1`, `EFER.SCE = 1` (SYSCALL/SYSRET), `CR4.SMEP = 1` (if CPUID leaf 7 EBX[7]), `CR4.SMAP = 1` (if CPUID leaf 7 EBX[20]), `CR4.FSGSBASE = 1` (if available), `CR4.OSFXSR = 1` (only for user FPU save/restore; kernel compiled with `--no-simd` NEVER touches XMM/YMM).
- **RV64 Security Features:** `sstatus.SUM = 0` by default (toggled strictly inside `.dew_extable`-protected `uaccess.S`), `sstatus.MXR = 0`, `sstatus.FS = Off` in kernel mode (lazy/explicit save/restore for userspace FP).
- **Userspace `AT_HWCAP` / `AT_HWCAP2`:** Populated directly from boot-time `ArchCpuFeatures` discovered by `arch_cpu_init_bsp()`.

---

## 3. Zone-1 Pure-Core Design (`05_core_math/`)

### 3.1 Unified `BootInfo` & Pure Firmware Parsers
- `kernel/05_core_math/boot_info.dew` defines `#repr(C)` `BootMemRegion`, `BootInfo` (fixed `[BootMemRegion; 128]`, `rsdp_phys: PhysAddr`, `dtb_phys: PhysAddr`, `initrd_start: PhysAddr`, `initrd_len: U64`, `cmdline: [U8; 256]`, `cpu_count: U32`, `bsp_hw_id: U32`).
- `kernel/05_core_math/fdt_parser.dew` parses big-endian Devicetree Blob (magic `0xD00DFEED`, `totalsize`, `off_dt_struct`, `off_dt_strings`, `off_mem_rsvmap`) purely over a bounded byte slice with strict bounds/alignment/depth caps (`FDT_MAX_DEPTH = 32`, `FDT_MAX_TOKENS = 65536`) so corrupt DTBs cannot loop infinitely or read OOB.
- `kernel/05_core_math/acpi_parser.dew` verifies RSDP v1/v2 8-bit checksums, walks RSDT/XSDT SDT headers with checked length & checksum validation, and extracts MADT (LAPIC, IOAPIC, ISO entries) and MCFG (PCIe ECAM segments).

### 3.2 Shared HAL Contract (`kernel/10_arch/hal_contract.dew`)
Every ISA (`x86_64`, `riscv64`, `aarch64`) MUST implement this exact signature set so Layers `15..90` never `#feature(target == ...)` except where UABI differs:

```dew
// Mandatory cross-ISA HAL functions implemented by each 10_arch/<isa>/
pub fn arch_cpu_id() -> U32                        // Logical CPU index (0..MAX_CPUS-1)
pub fn arch_hw_cpu_id() -> U64                     // APIC ID / hartid / MPIDR
pub fn arch_irq_disable() -> U64                   // Returns opaque saved IRQ flags
pub fn arch_irq_restore(saved_flags: U64) -> Unit
pub fn arch_irq_enabled() -> Bool
pub fn arch_cpu_pause() -> Unit                    // pause / pause-or-nop / yield
pub fn arch_cpu_halt() -> Unit                     // hlt / wfi / wfi (expects IRQs enabled or wake event)
pub fn arch_tlb_flush_page(va: VirtAddr) -> Unit   // invlpg / sfence.vma va, zero / tlbi vae1
pub fn arch_tlb_flush_all() -> Unit                // CR3 reload / sfence.vma / tlbi vmalle1
pub fn arch_switch_root_pt(pt_phys: PageAddr, asid: U16) -> Unit
pub fn arch_early_putc(ch: U8) -> Unit
pub fn arch_shutdown(exit_code: U32) -> !          // QEMU isa-debug-exit / ACPI / SBI SRST / PSCI
pub fn arch_reboot() -> !
```

---

## 4. Zone-2/3 Unsafe Shell & Hardware Interface

### 4.1 Dewdrop `OP_CPU_PRIV` vs Minimal `.S` Shims
Dewdrop's `--os=none --profile=kernel` natively provides `OP_CPU_PRIV` (`unsafe` compiler intrinsics) and `extern "dew.raw"` per-hart anchors:
- **Use Dew `OP_CPU_PRIV` (Zone 2 — NO assembly needed):**
  - x86-64: `cpu_pause`, `cpu_halt`, `irq_disable`, `irq_enable`, `port_in8/16/32`, `port_out8/16/32`, `read_cr2`, `read_cr3`, `write_cr3`, `invlpg`, `rdmsr`, `wrmsr`, plus `per_hart_gs_get/set` and `per_hart_fs_get/set`.
  - RV64: `csrrw`, `csrrs`, `csrrc`, `csrrwi`, `csrrsi`, `csrrci`, `sfence_vma`, `fence_i`, `wfi`, `sret`, `ecall`, `ebreak`, plus `per_hart_tp_get/set` and `per_hart_sscratch_get/set`.
  - AArch64: `per_hart_tpidr_el0_get/set`, `per_hart_tpidr_el1_get/set`.
- **Keep in Zone-3 `.S` (`boot.S`, strictly minimal):**
  - x86-64 `boot.S` (`<= 140 LOC`): PVH `PT_NOTE` + Multiboot2 header, 32-bit -> 64-bit long mode transition (`lgdt`, CR0/CR4/EFER setup, `ljmp` to 64-bit code segment), `.bss.page_tables` early PML4/PDPT/PD setup mapping `0x0000_0000_0000_0000` (identity) + `0xFFFF_FFFF_8000_0000` (higher-half), BSS clear, 16B-aligned boot stack load, `lgdt`/`ltr` helper for 64-bit GDT/TSS (`x64_load_gdt_tss`), `stac`/`clac` (SMAP toggle in `uaccess.S`), and `cpuid` 4-register wrapper (`x64_cpuid`).
  - RV64 `boot.S` (`<= 90 LOC`): `.text.boot` `_start` entry at `0x8020_0000`, `csrw sie, zero`, `mv tp, zero`, BSS zero loop, stack pointer load, `stvec` setup, `sbi_ecall(eid, fid, a0..a5)` 8-register ABI wrapper, and M1 higher-half `satp` trampoline.
  - AArch64 `boot.S` (`<= 120 LOC`): EL2->EL1 drop, early TTBR0/TTBR1 identity+higher-half tables, `SCTLR_EL1` enable, BSS clear, `sp` load, `psci_hvc` wrapper.

### 4.2 x86-64 GDT, TSS, & IST Layout (`kernel/10_arch/x86_64/gdt_tss.dew`)
Per-CPU 64-bit GDT (7 entries, 56 bytes, `#align(16)`):
| Selector | Index | Segment | Notes |
| --- | --- | --- | --- |
| `0x00` | 0 | Null | Mandatory |
| `0x08` | 1 | Kernel Code 64 (`DPL=0, L=1`) | `STAR[47:32] = 0x08` |
| `0x10` | 2 | Kernel Data (`DPL=0`) | `SS` on `SYSCALL` (`0x08 + 8`) |
| `0x18` | 3 | User Data (`DPL=3`, selector `0x1B`) | `SYSRET` `SS = 0x10 + 8 + 3` (`STAR[63:48] = 0x10`, compat CS unused -> SS=`0x1B`, CS=`0x23`) |
| `0x20` | 4 | User Code 64 (`DPL=3`, selector `0x23`) | `SYSRET` `CS = 0x10 + 16 + 3` (matches Linux `STAR` layout!) |
| `0x28` | 5–6 | 64-bit TSS Descriptor (16 bytes) | Points to per-CPU `#repr(packed)` `X64Tss` (`104B`) |

Per-CPU `X64Tss` fields:
- `rsp0`: Current task's kernel stack top (updated on every context switch).
- `ist1`: Dedicated 16 KiB Double Fault (`#DF`) stack (with 4 KiB unmapped guard page below).
- `ist2`: Dedicated 16 KiB NMI stack.
- `ist3`: Dedicated 16 KiB Machine Check (`#MC`) stack.
- `iomap_base = 104u16`: Disallows all ring-3 `in`/`out` instructions.

### 4.3 x86-64 Essential MSRs (`kernel/10_arch/x86_64/msr.dew`)
- `IA32_EFER (0xC000_0080)`: `SCE | LME | NXE`
- `IA32_STAR (0xC000_0081)`: `(0x0013u64 << 48) | (0x0008u64 << 32)`
- `IA32_LSTAR (0xC000_0082)`: `_x64_syscall_entry` (higher-half canonical VA)
- `IA32_FMASK (0xC000_0084)`: `IF | TF | DF | AC | NT` (`0x0004_4700u64` — clears `IF`, `DF`, `AC` on syscall entry!)
- `IA32_FS_BASE (0xC000_0100)`: User TLS base
- `IA32_GS_BASE (0xC000_0101)`: Kernel per-CPU `PerCpu` struct VA (used by `--per-hart=gs`)
- `IA32_KERNEL_GS_BASE (0xC000_0102)`: Swapped via `swapgs` on ring-3 <-> ring-0 boundary

### 4.4 Mandatory 5-Part `// SAFETY:` Contract Pattern
Every `OP_CPU_PRIV` / MMIO / port I/O wrapper in `10_arch/<isa>/*.dew` MUST document:
- `Validity/Bounds`: e.g., COM1 ports `0x3F8..0x3FD` are ISA UART registers; MSR index is a valid architectural MSR verified via CPUID.
- `Alignment`: e.g., GDT 16-byte aligned, page table 4096-byte aligned (`PageAddr`).
- `Aliasing`: e.g., per-CPU GDT/TSS/MSRs accessed exclusively by owning CPU with IRQs disabled.
- `Context`: e.g., BSP single-threaded boot or IRQs disabled (`arch_irq_enabled() == false`).
- `Proof`: e.g., `PO-02-01` / `page_addr_from_phys` guarantees 4 KiB alignment and canonical range.

---

## 5. Concurrency, Lock Ranks, & IRQ Matrix

| Lock Symbol | Primitive Type | Rank | Protects | Allowed Contexts |
| --- | --- | --- | --- | --- |
| `SERIAL_UART_LOCK` | `IrqSpinLock<UartState>` | `RANK_90` | Early COM1 / NS16550 / PL011 TX FIFO | Any except NMI (NMI uses lockless emergency try-lock) |
| `BOOT_INFO_RO` | Immutable after `arch_boot_init` | Lock-free | Parsed `BootInfo` | All contexts (read-only post-BSP init) |

- Early boot (`_start` -> `kmain` before SMP AP startup) runs strictly single-core with IRQs masked.
- Per-CPU registers (`CR3`, `GS_BASE`, `TSS.rsp0`, `stvec`, `sscratch`, `satp`) are strictly CPU-local and modified only with IRQs disabled.
- Memory ordering: After writing `BootInfo` and initial page tables on BSP, execute `fence_seq_cst()` before sending INIT-SIPI-SIPI (x86-64) or `sbi_hsm_hart_start` (RV64).

---

## 6. Hardened `--prove-strict` Obligations Table (`P1`–`P4`)

| Obligation ID | Target Function / Lemma | Tier | `K_CORE` Contract / Theorem Statement | Loop Variant / Proof Technique |
| --- | --- | --- | --- | --- |
| `PO-02-01` | `fdt_validate_header` | `P2` | Validates `magic == 0xD00DFEED`, `totalsize >= 40`, `off_dt_struct + size_dt_struct <= totalsize`, `off_dt_strings + size_dt_strings <= totalsize`, all 4B-aligned | Checked arithmetic + `returns(r => ...)` |
| `PO-02-02` | `fdt_walk_nodes` | `P3` | Loop `invariant(off <= end && depth <= FDT_MAX_DEPTH && steps <= FDT_MAX_TOKENS)` + `decreases(end - off)` | Total termination on adversarial/cyclic FDT |
| `PO-02-03` | `acpi_checksum_valid` | `P3` | Loop `invariant(i <= len)` + `decreases(len - i)` | Bounded byte-sum termination |
| `PO-02-04` | `acpi_parse_madt_entry` | `P2` | Rejects `entry_len < 2` or `off + entry_len > madt_len` (prevents zero-length infinite loop) | Strict progress postcondition |
| `PO-02-05` | `proof_x64_star_msr_selectors` | `P4` | Proves `STAR` user/kernel CS/SS arithmetic yields `KCS=0x08, KSS=0x10, USS=0x1B, UCS=0x23` with `DPL=3` on user selectors | Bitvector `bv_decide` lemma in `boot_proofs.dew` |
| `PO-02-06` | `proof_higher_half_phys_virt_bijection` | `P4` | Proves `va = phys + KERNEL_VMA - KERNEL_LMA` is canonical, 4 KiB-aligned, and overflow-free for `phys in [2 MiB, 512 MiB)` | Symbolic interval lemma |

---

## 7. Adversarial Edge Cases & Failure Modes

| # | Attack / Edge Case | Trigger | Required Kernel Behavior | Verified By |
| --- | --- | --- | --- | --- |
| 1 | Malformed / truncated FDT or zero-length MADT entry | Corrupt firmware/QEMU DTB or ACPI table | `fdt_parser` / `acpi_parser` returns `-EINVAL` cleanly in bounded steps; never OOB reads or hangs | `PO-02-01`, `PO-02-02`, `PO-02-04` |
| 2 | Non-canonical `LSTAR` / user `RIP` on `SYSRET` | Userspace executes `syscall` at `0x0000_7FFF_FFFF_FFFF` (`rcx` wraps to `0x0000_8000_0000_0000`) | Syscall exit checks `uabi_is_canonical_user_va(rcx)` (SPEC-03); falls back to `iretq` so `#GP` faults safely in user context, not ring-0 with user `RSP`! | `SPEC-03` + `test_arch_sim` |
| 3 | Kernel red-zone corruption | Compiler emits `-8(%rsp)` accesses and an IRQ fires on same stack | Build gate verifies `0` red-zone accesses and `--profile=kernel` implies `--no-simd` + no red-zone | `just build-all` objdump audit |
| 4 | High-half `R_X86_64_32` relocation truncation | Linking kernel at `0xFFFFFFFF80000000` with small-code-model relocs | Build gate runs `readelf -r` and fails if any unsigned 32-bit `R_X86_64_32` exists (`kernel` / `pic` code model enforced) | `just build-all` reloc audit |
| 5 | Missing SMEP/SMAP on older QEMU CPU | QEMU `-cpu qemu64` lacks SMEP/SMAP | Feature-gated via CPUID leaf 7; logs warning to `klog` and proceeds cleanly without `#GP` on `CR4` write | `test_qemu` |
| 6 | SBI DBCN extension absent on older OpenSBI | VisionFive 2 or older QEMU OpenSBI < v1.2 | Probes `0x4442434E`; transparently falls back to NS16550 MMIO UART or legacy SBI `0x01` | `test_qemu` RV64 |

---

## 8. Multi-Tier & Upstream Test Matrix

### 8.1 Tier 0 — Host-Native Pure-Core Tests (`just test-unit`)
- `tests/unit/test_boot_parsers.dew`: Valid QEMU `virt` FDT fixture, truncated FDT, cyclic/excess-depth FDT, bad magic, valid/corrupt RSDP+XSDT+MADT+MCFG tables, zero-length MADT record rejection, `STAR` MSR selector arithmetic.

### 8.2 Tier 1 — Simulated-Hardware Tests (`just test-sim`)
- `tests/sim/sim_hal.dew`: Mock `BootInfo` ingestion, HHDM address roundtrip, GDT/TSS descriptor encoding verification, SBI call argument packing.

### 8.3 Tier 2 — QEMU Multi-Arch Boot & Selftests (`just test-qemu`)
- `timeout 30s qemu-system-x86_64 -kernel build/dewos-x86_64.elf -nographic -no-reboot -device isa-debug-exit,iobase=0xf4,iosize=0x04`: Verifies PVH higher-half boot, COM1 banner, GDT/TSS/IST load, CPUID/SMEP/SMAP init, and clean exit status `0`.
- `timeout 30s qemu-system-riscv64 -machine virt -bios default -kernel build/dewos-riscv64.elf -nographic -no-reboot`: Verifies OpenSBI boot, FDT parse, SBI v2 console/probe, Sv39 transition (M1), and clean SBI SRST shutdown.
- `timeout 30s qemu-system-aarch64 -machine virt -cpu cortex-a72 -kernel build/dewos-aarch64.elf -nographic`: M2 EL1 boot & PSCI shutdown.

### 8.4 Tier 3 — Upstream Conformance Ratchet
- **Hardware validation (M11):** Real-hardware TFTP boot of `build/dewos-riscv64.bin` on StarFive VisionFive 2 (`riscv64`) and KVM-accelerated x86-64 boot.
- **LTP / `kselftest`:** `kselftest/x86/sysret_rip` (canonical `SYSRET` boundary test, M2+).

---

## 9. Exit Gate Checklist

- [ ] `just check-layers` confirms zero cross-arch references between `x86_64/`, `riscv64/`, and `aarch64/`.
- [ ] `just prove-strict` & `just audit-proofs` pass 100% on `boot_info.dew`, `fdt_parser.dew`, `acpi_parser.dew`, `boot_proofs.dew`, and all `10_arch/*/*.dew`.
- [ ] `just audit-unsafe` confirms 5-part `// SAFETY:` comments and `.S` LOC within per-ISA cap.
- [ ] `just test-unit` and `just test-sim` pass 100%.
- [ ] `just build-all` passes W^X ELF segment audit, zero `R_X86_64_32`, zero red-zone, zero `dd_*` runtime imports.
- [ ] `just test-qemu` boots both `x86_64` and `riscv64` cleanly to `kmain` selftest pass and deterministic exit.
