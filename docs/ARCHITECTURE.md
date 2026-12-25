# DewOS System Architecture

## 1. Design Philosophy

DewOS implements the **Linux Userspace ABI (UABI)** from scratch in **Dew** using a strict **Three-Zone Verification Split**:

1. **Zone 1 — Pure Verified Core (`00_uabi/`, `05_core_math/`, pure state-machine helpers):**
   - Zero `unsafe`, zero raw pointers, zero hardware I/O.
   - Compiles identically in host `dew test` AND bare-metal `--os=none --profile=kernel`.
   - Formally verified under `dew prove --prove-strict` with **zero `assume`** and hardened **P2–P4** contracts (`requires`, `returns`, loop `invariant` + `decreases`, `spec fn`, `lemma`, `proof`).
2. **Zone 2 — Audited Unsafe Hardware & Memory Shell (`10_arch/*/`, `15_sync/`, `20_mm/`, drivers):**
   - Thin, auditable `unsafe` wrappers over nominal address types (`PhysAddr`, `VirtAddr`, `PageAddr`, `FrameId`, `DmaAddr`, `UserPtr<T>`, `MmioPtr<T>`, `PerCpuPtr<T>`).
   - Every `unsafe` block is justified by a 5-point `// SAFETY:` contract citing the Zone-1 invariant that guarantees bounds, alignment, lifetime, and lock/IRQ context.
3. **Zone 3 — Minimal Trusted Assembly TCB (`10_arch/<isa>/*.S`, `linker.ld`):**
   - Strictly `< 450 LOC` per ISA: boot trampoline, trap/IRQ/syscall stubs, callee-saved `context_switch`, FPU state save/restore, and `.dew_extable`-protected `uaccess` byte copy.

---

## 2. Monotonic Layer Dependency Graph

`tools/check_layers.py` enforces `layer(caller) >= layer(callee)` across the entire kernel:

```text
90_init          Boot sequence (kmain) & built-in kselftest runner
   │
85_syscall       Syscall table dispatch, argument validation, vDSO
   │
80_security      Credentials, POSIX capabilities, seccomp-cBPF, namespaces, cgroups v2
   │
70_net           Skb, netdev, loopback, Ethernet/ARP, IPv4/IPv6/ICMP, UDP, TCP, AF_UNIX, Netlink
   │
60_drivers       PCIe/ACPI/FDT bus, block layer, VirtIO (blk/net/console/rng/9p), NVMe/AHCI, TTY/PTY, CSPRNG
   │
50_fs            FD table, VFS/dcache/icache/mount, namei, initramfs, tmpfs, devtmpfs, procfs, sysfs, ext2/ext4, pipe/epoll/IPC
   │
40_sched         Task/PID/TGID, SMP EEVDF/CFS + RT scheduler, clone/fork, ELF64 exec, wait/exit, signals, futex
   │
30_time          Clocksource (monotonic/realtime/boottime/vDSO), hierarchical hrtimer wheel
   │
20_mm            Memory map, PMM buddy allocator, kernel slab, VMM AddressSpace/VMAs, page faults, uaccess, page cache
   │
15_sync          Per-CPU context (--per-hart), IRQ-saving spinlocks + lockdep, mutex/rwsem/waitqueue, QSBR RCU, klog
   │
10_arch          Isolated ISA HALs: x86_64 | riscv64 | aarch64 (ZERO cross-arch references!)
   │
05_core_math     Pure verified algorithms, state machines, bitops, interval/radix trees, PTE/ELF/ext2/net models, proofs/
   │
00_uabi          Linux UABI constants, errno, #repr(C) structs, syscall numbers (verified against host Linux headers)
```

---

## 3. Canonical Virtual Address Space Layouts

### x86-64 (4-level PML4, 48-bit canonical VA; 5-level LA57 ready)
| Virtual Address Range | Size | Purpose | PTE Permissions |
| --- | --- | --- | --- |
| `0x0000_0000_0000_0000` – `0x0000_0000_0000_FFFF` | 64 KiB | Null-pointer guard (`mmap_min_addr`) | Unmapped |
| `0x0000_0000_0001_0000` – `0x0000_7FFF_FFFF_EFFF` | ~128 TiB | Userspace (ELF, brk, mmap, stack, vDSO) | `USER`, per-VMA R/W/X |
| `0x0000_7FFF_FFFF_F000` – `0xFFFF_7FFF_FFFF_FFFF` | Non-canonical | Architectural hole + user/kernel guard | Unmapped |
| `0xFFFF_8880_0000_0000` – `0xFFFF_C87F_FFFF_FFFF` | 64 TiB | Direct physical memory map (HHDM) | Kernel `RW + NX` |
| `0xFFFF_C900_0000_0000` – `0xFFFF_E8FF_FFFF_FFFF` | 32 TiB | `vmalloc` / kernel stacks (16 KiB + 4 KiB guard) / MMIO | Kernel `RW + NX` |
| `0xFFFF_FFFF_8000_0000` – `0xFFFF_FFFF_9FFF_FFFF` | 512 MiB | Higher-half kernel image (`.text` RX, `.rodata` RO+NX, `.data`/`.bss` RW+NX) | W^X strict |

### RISC-V 64 (Sv39, 39-bit canonical VA; Sv48 ready)
| Virtual Address Range | Size | Purpose | PTE Permissions |
| --- | --- | --- | --- |
| `0x0000_0000_0000_0000` – `0x0000_0000_0000_FFFF` | 64 KiB | Null-pointer guard | Unmapped |
| `0x0000_0000_0001_0000` – `0x0000_003F_FFFF_EFFF` | 256 GiB | Userspace | `U`, per-VMA R/W/X |
| `0xFFFF_FFC0_0000_0000` – `0xFFFF_FFDF_FFFF_FFFF` | 128 GiB | Direct physical map (HHDM) | `R+W+A+D` (no `U`, no `X`) |
| `0xFFFF_FFE0_0000_0000` – `0xFFFF_FFFF_7FFF_FFFF` | ~126 GiB | `vmalloc` / kernel stacks / MMIO | `R+W+A+D` |
| `0xFFFF_FFFF_8000_0000` – `0xFFFF_FFFF_FFFF_FFFF` | 2 GiB | Higher-half kernel image (Stage 0 starts identity-mapped at `0x80200000` under OpenSBI, transitioning cleanly to higher-half in M1) | W^X strict |

---

## 4. Boot Sequences

### x86-64 (Direct QEMU `-kernel` via PVH ELF Note & Multiboot2)
1. Firmware/QEMU loads ELF segments at physical LMA `0x0020_0000` and enters `_start` (32-bit protected mode for PVH/Multiboot2, or 64-bit for Limine/UEFI).
2. `boot.S` builds early identity + higher-half (`0xFFFFFFFF80000000`) 4-level page tables (2 MiB pages), enables PAE + `EFER.LME` + `EFER.NXE` + `CR0.PG` + `CR0.WP`, jumps to higher-half `_start64`, zeroes `[__bss_start, __bss_end)`, loads the 16-byte-aligned boot stack (`__stack_top`), and calls `kmain(boot_magic, boot_info_phys)`.
3. `kmain` initializes COM1 serial (`klog`), GDT/TSS/IDT, parses boot memory map, brings up PMM buddy + kernel slab + full higher-half VMM (removing low identity map), enables SMEP/SMAP, initializes LAPIC/IOAPIC/timers, wakes APs, mounts initramfs/tmpfs/devtmpfs/procfs/sysfs, and launches PID 1 (`/sbin/init`).

### RISC-V 64 (OpenSBI S-Mode Payload at `0x80200000`)
1. OpenSBI enters `_start` in S-mode with `a0 = hartid`, `a1 = dtb_phys`.
2. `boot.S` masks S-mode interrupts, clears `tp`, zeroes `.bss`, installs direct-mode `_rv64_trap_entry` into `stvec`, sets 16-byte-aligned `__stack_top`, and calls `kmain(hartid, dtb_phys)`.
3. `kmain` initializes SBI DBCN/legacy console (`klog`), binds per-hart scratch (`--per-hart=tp`), parses FDT memory/PLIC/VirtIO nodes, initializes PMM + Sv39 higher-half VMM, PLIC/timer interrupts, secondary harts via SBI HSM, VFS/drivers, and launches PID 1.

---

## 5. Build & Linking Model

- Dew sources are compiled with `dewdrop --target=<arch> --os=none --profile=kernel` (plus `--per-hart=tp` on RV64 / `--per-hart=gs` on x86-64 when per-hart scratch is active) to a single ELF64 relocatable object `.o`.
- Minimal arch `.S` shims are assembled with `clang --target=<triple> -c`.
- Stage 0 RV64 links natively with `dewlink --os none --text-base 0x80200000` (and emits a TFTP-bootable `.bin` via `llvm-objcopy -O binary`); higher-half x86-64 links with `ld.lld -T kernel/10_arch/x86_64/linker.ld` (and will switch to `dewlink --os none --lma-base` once the Dewdrop compiler wishlist lands).
