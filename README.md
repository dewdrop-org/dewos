# DewOS

**A formally verified (`--prove-strict`, 0 `assume`), Linux-UABI-compatible operating system kernel written from scratch in [Dew](https://dewdrop.sh).**

> **0 `assume` · 80 kernel `.dew` files · 1,237 / 1,271 / 1,234 verified functions (`x86_64` / `riscv64` / `aarch64`) · 4,333 proof obligations · 1,187 formal `returns` contracts · 51 universal P4 theorems · 314/314 Linux UABI parity checks · Tri-arch hardware per-process page tables & CoW (`CR3`/`satp`/`TTBR0_EL1`) + multi-core SMP work-dispatch · Ring-3 ELF64 vDSO (`AT_SYSINFO_EHDR`) + `clone3`/`pidfd` + `AF_UNIX`/`SCM_RIGHTS` + `accept4` + `unshare`/`setns` & cgroup v2 · Unmodified Alpine Linux 3.21 dynamic `ld-musl-x86_64.so.1` + dynamic `/bin/busybox` + `DT_NEEDED` `.so`s · Self-hosted byte-identical Zone-1 pure core compilation (`--prove-strict`, all 32 files) natively inside DewOS · #1 of 15 Linux-ABI kernels (`1.00x`, 10.0 MiB Guest RAM RSS)**

---

## What is DewOS?

DewOS is an experimental, verification-first operating system kernel that implements the **Linux userspace ABI (UABI)** in the self-hosted **Dew** programming language ([`dewdrop-org/dewdrop`](https://github.com/dewdrop-org/dewdrop)), compiled bare-metal with `--os=none --profile=kernel`:

- **Zero libc, zero garbage collector, zero hidden runtime allocations, zero FPU/SIMD register pollution, and zero x86-64 red-zone usage.**
- **100% `--prove-strict` with zero `assume` statements** across all three target architectures (`x86_64`, `riscv64`, and `aarch64`), enforced mechanically on every single build.
- **Proofs that make the kernel faster:** Dewdrop's `K_CORE` prover feeds directly into Pass D guard elision and caller invariants — eliminating redundant bounds checks, division-by-zero traps, ring re-masks, and dead branches **only after they are mathematically proven unreachable**.
- **Real unmodified static Linux ELF64 userspace binaries** boot and execute in hardware Ring-3 (`x86_64`), U-mode (`riscv64`), and EL0 (`aarch64`) under QEMU/KVM today.

---

## Why Build a Kernel in Dew?

Most kernels force a painful trade-off:
- **C kernels** run fast and stay close to the metal, but every integer overflow, page-table W^X bug, VMA overlap, or ring-buffer wraparound is one slip away from privilege escalation.
- **Traditional formal verification** often lives in a separate proof assistant disconnected from the compiled binary, or slows down development with heavyweight proof scripts.

DewOS explores a third path powered by Dewdrop's built-in SMT/linear proof kernel:

1. **Write the math & state machines once in pure safe Dew (Zone 1).** Prove overflow safety, W^X exclusion, buddy XOR involution, VMA disjointness, `SIGKILL`/`SIGSTOP` unmaskability, and loop termination (`invariant` + `decreases`) right in the source file.
2. **Keep hardware & memory access in a tiny audited shell (Zone 2) and minimal assembly (Zone 3).** Every `unsafe` block carries a mechanically audited 5-point `// SAFETY:` contract and an immediately preceding `prove` discharging its bounds.
3. **Let stronger proofs speed up the binary.** Because the compiler verifies contracts at compile time, hot paths like `k_syscall_entry`, `clock_gettime`, `uaccess_user_range_ok`, `tmpfs` byte copies, and power-of-2 ring buffers shed proved-dead branches without sacrificing fail-closed security.

Read the full story in [**`docs/PHILOSOPHY.md`**](docs/PHILOSOPHY.md) and [**`docs/VERIFICATION_GUIDE.md`**](docs/VERIFICATION_GUIDE.md).

---

## Architecture at a Glance

### The Three-Zone Verification Split

```text
┌─────────────────────────────────────────────────────────────────────────┐
│ Zone 1 — Pure Verified Core (kernel/00_uabi/, kernel/05_core_math/)     │
│   • 0 unsafe, 0 raw pointers, 0 assume                                  │
│   • Compiles identically in host `dewtest` AND `--os=none --profile=kernel` │
│   • 284 functions, 1,713 proof obligations, 51 universal P4 lemmas      │
├─────────────────────────────────────────────────────────────────────────┤
│ Zone 2 — Audited Unsafe Hardware & Memory Shell (10_arch .. 90_init)    │
│   • Thin wrappers calling Zone-1 validators before any raw memory op    │
│   • Every `unsafe` audited for 5-point `// SAFETY:` + pre-op `prove`    │
│   • Strict monotonic 13-layer DAG (00_uabi -> 90_init) & 20 lock ranks  │
├─────────────────────────────────────────────────────────────────────────┤
│ Zone 3 — Minimal Trusted Assembly TCB (kernel/10_arch/<isa>/*.S)        │
│   • Boot entry, trap/IRQ/syscall stubs, `.dew_extable` fault usercopy   │
│   • Strictly isolated per ISA (x86_64 | riscv64 | aarch64)              │
└─────────────────────────────────────────────────────────────────────────┘
```

### Supported Architectures

| Architecture | Virtual Layout & Boot | Hardware Security Features | Userspace Boot |
|---|---|---|---|
| **`x86_64`** (Primary) | Higher-half `0xFFFFFFFF80000000`, PVH / Multiboot2, 4-level PML4 | 4 KiB hardware W^X on kernel image, low-half unmapped, TSS IST1–4, paranoid `swapgs`, CVE-2012-0217 `sysret` guard, `.dew_extable` usercopy, GPR scrubbing | Ring-3 `syscall`/`sysretq` (`QEMU` + `KVM`) |
| **`riscv64`** (Co-Primary) | OpenSBI S-mode payload `0x80200000`, live hardware Sv39 `satp` + CoW, `--per-hart=tp` | Sv39 W^X + reserved-bit checks, per-process `satp` + Store-PF CoW, `sscratch` hygiene, `.dew_extable` usercopy, GPR scrubbing, flat `.bin` TFTP image | U-mode `ecall`/`sret` (`QEMU`) |
| **`aarch64`** (Tier-2) | EL1 `0x40080000`, QEMU `virt` PL011 + PSCI, live hardware 39-bit `TTBR0_EL1` + CoW | ARMv8 W^X (`PXN`/`UXN`/`AP_RO`), per-process `TTBR0_EL1` + Data-Abort CoW, `SP_EL1` reset, `CPACR_EL1.FPEN` trap, `.dew_extable` usercopy, GPR scrubbing | EL0 `svc`/`eret` (`QEMU`) |

---

## Benchmarks & Fuzzing

**DewOS is the fastest of 15 isolated Linux-ABI implementations (`1.00x` geometric mean), running 4.15x faster than Linux 7.3.8 (default mitigations), 5.07x faster than Puppy Linux 6.1.148, and 1.19x faster than Linux 7.3.8 with `mitigations=off`, while using 10.0 MiB Guest RAM RSS (8x–17x less than Linux kernels).**

All 15 implementations run the **exact same 9,032-byte static ELF64 PID 1 binary** inside an isolated `256 MiB` guest VM/sandbox on the same machine (`3.793 GHz` hardware TSC). See [**`docs/BENCHMARKS.md`**](docs/BENCHMARKS.md) for the full methodology, all 15 rows, and honest caveats.

| Implementation | Guest RAM RSS | Boot+Bench | `getpid` (cyc) | `uname` | `clock` | `getrnd` | `pipeRW` | `pipe2C` | `openRC` | `brk4K` | `mmap4K` | vs DewOS |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| **DewOS (KVM)** | **10.0 MiB** | **315 ms** | 173 | 287 | **234** | **1,401** | 1,369 | **885** | 1,500 | **2,156** | **2,435** | **1.00x** |
| Linux 5.4 virt | 172.0 MiB | 1,130 ms | 137 | 207 | 239 | 678 | 710 | 2,287 | 2,110 | 6,351 | 3,462 | 1.09x |
| Linux 7.3.8 (`mitigations=off`) | 164.0 MiB | 1,125 ms | 143 | 349 | 341 | 626 | 643 | 2,137 | 1,482 | 6,287 | 5,498 | 1.19x |
| Linux 6.18 (`mitigations=off`) | 102.0 MiB | 964 ms | 160 | 348 | 346 | 688 | 706 | 2,327 | 1,738 | 6,835 | 5,453 | 1.28x |
| Puppy 6.1.148 (`mitigations=off`) | 160.0 MiB | 2,570 ms | 159 | 332 | 359 | 617 | 935 | 3,213 | 2,535 | 6,339 | 6,393 | 1.42x |
| Linux 7.3.8 (default) | 158.0 MiB | 1,597 ms | 896 | 1,157 | 1,223 | 1,440 | 2,678 | 8,443 | 6,163 | 15,512 | 14,232 | 4.15x |
| Puppy 6.1.148 (default) | 154.0 MiB | 3,196 ms | 988 | 1,229 | 1,333 | 1,615 | 3,664 | 11,670 | 9,149 | 18,052 | 18,521 | 5.07x |
| gVisor KVM | (n/a) | 2,653 ms | 2,208 | 3,025 | 3,336 | 3,141 | 7,175 | 16,106 | 100,347 | 28,562 | 41,966 | 12.26x |

### Billion-Scale Stress & Fuzz Verification (`just fuzz`)
- **Exhaustive Zone-1 property suite:** `5,465,000+` adversarial model cases (`7/7` passing).
- **Multi-core native Zone-1 fuzzer (16 shards):** **20,000,000,000 model checks** in `12.57s` (`1.59B checks/s`, **0 failures**).
- **Multi-VM live Ring-3 QEMU-KVM syscall fuzzer (16 isolated VMs, unique `RDRAND`+ChaCha20 seeds):** **1,000,000,000 live hardware syscalls** in `10.95s` (`91.3M syscalls/s`, `108.8 MiB` max child RSS, **0 crashes, 0 leaks**).

---

## Quickstart

You'll need the [Dewdrop compiler](https://dewdrop.sh) (`dew`, `dewdrop`, `dewlink`, `dewtest`), `clang`, `ld.lld`, `llvm-objcopy`, `python3`, `just`, and (optionally) `qemu-system-{x86_64,riscv64,aarch64}`. Full setup instructions are in [**`docs/GETTING_STARTED.md`**](docs/GETTING_STARTED.md).

```sh
# Clone and run all verification, proof, audit, unit/sim test, and tri-arch ELF build gates:
git clone https://github.com/dewdrop-org/dewos.git
cd dewos
just check-all

# Boot all 3 architectures (x86_64, riscv64, aarch64) in QEMU and run Ring-3/U-mode/EL0 init:
just test-qemu

# Run the full suite (all proofs + audits + tests + tri-arch QEMU boots):
just check-full

# Boot multi-core SMP QEMU across x86_64 (-smp 4), riscv64 (-smp 2), and aarch64 (-smp 2):
just test-smp

# Boot unmodified upstream static musl BusyBox 1.35.0 + static-PIE/PT_INTERP/threads/futex/signals/PTY/ext2 suite:
just test-busybox

# Launch an interactive BusyBox ash shell inside DewOS x86_64 over serial + writable /mnt/ext2:
just play-shell

# Milestone M12 Preview: Compile (--prove-strict), link, and execute Dew natively inside DewOS using unmodified dewdrop + dewlink:
just test-self-host-smoke

# Build & smoke-test upstream ozkl/doomgeneric + Freedoom Phase 1 WAD on DewOS x86_64:
just test-real-doom

# Run the billion-scale Zone-1 (20B checks) + live Ring-3 KVM (1B syscalls) fuzzers:
just fuzz

# Run the isolated KVM syscall benchmark suite:
just bench
```

---

## Implemented Subsystems (Layers `00` – `90`)

| Layer | Directory | What's Inside |
|---|---|---|
| `00` | [`kernel/00_uabi/`](kernel/00_uabi/) | Linux `errno`, `types`, `mm_abi`, `elf_abi`, `x86_64` & `asm-generic` syscall tables (`255/255` host C header parity) |
| `05` | [`kernel/05_core_math/`](kernel/05_core_math/) | 22 pure verified models (`checked_arith`, `bitops`, `pte_model` + CoW, `interval_tree`, `ring_math`, `signal`, `fd_table`, `cbpf`, `perm`, `path_norm`, `cpio`, `epoll`, `futex`, `ext2`, `cgroup`, `io_uring`, `net_proto`, `pci_dtb` + UART/PLIC, `spinlock_model`, `sched`, `time`, `virtio`) + 51 P4 theorems in [`proofs/kernel_invariants.dew`](kernel/05_core_math/proofs/kernel_invariants.dew) |
| `10` | [`kernel/10_arch/`](kernel/10_arch/) | Isolated `x86_64`, `riscv64`, and `aarch64` HALs (per-process hardware CR3 PML4/Sv39/ARMv8 W^X paging, traps, `.dew_extable` usercopy, SMP bring-up via LAPIC INIT-SIPI-SIPI / SBI HSM / PSCI `CPU_ON`, serial/SBI/PL011) |
| `15` | [`kernel/15_sync/`](kernel/15_sync/) | 20-rank static lock hierarchy (`lock_ranks.dew`), hardware-atomic FIFO ticket spinlocks & SMP per-CPU accounting (`spinlock.dew`), and SMP-safe ring-buffered kernel logger (`klog.dew`) |
| `20` | [`kernel/20_mm/`](kernel/20_mm/) | Refcounted buddy PMM (`pmm_buddy.dew`), naturally aligned slab (`kmalloc_slab.dew`), 16-slot hardware CR3 + `#PF` Copy-on-Write VMA manager (`vmm_aspace.dew`), fault-guarded usercopy (`uaccess.dew`) |
| `30` | [`kernel/30_time/`](kernel/30_time/) | Monotonic/realtime clocksource + `hrtimer` slots |
| `40` | [`kernel/40_sched/`](kernel/40_sched/) | EEVDF weighted runqueue scheduler, 16-slot process/PID/signal/FD tables, two-pass ELF64 loader (full Linux `auxv` + `ET_DYN` static-PIE), `futex` (`WAIT`/`WAKE`/`REQUEUE`/`BITSET`) |
| `50` | [`kernel/50_fs/`](kernel/50_fs/) | FD objects, `tmpfs` (DAC/sticky/SUID strip), pipes, CPIO `newc` initramfs, `devtmpfs`/`procfs`, `epoll` (depth-8 `-ELOOP` + mandatory `EPOLLERR\|EPOLLHUP`), `io_uring`, writable `e2fsck`-clean `ext2` |
| `60` | [`kernel/60_drivers/`](kernel/60_drivers/) | RFC 8439 ChaCha20 CSPRNG with fast-key-erasure ratchet, `N_TTY` line discipline, Bochs VGA `/dev/fb0` + PS/2 keyboard, VirtIO 1.2 blk/net split virtqueue, PCIe ECAM + FDT/DTB walker + DW-APB 8250 UART & JH7110 PLIC |
| `70` | [`kernel/70_net/`](kernel/70_net/) | Wire ARP/ICMP/UDP/TCP-HTTP + loopback ring + RFC 1071 IPv4 checksum + RFC 9293 TCP state machine |
| `80` | [`kernel/80_security/`](kernel/80_security/) | Fail-closed credentials, POSIX capabilities, monotonic `no_new_privs`, seccomp-cBPF verifier & evaluator, namespaces, hierarchical cgroups v2 |
| `85` | [`kernel/85_syscall/`](kernel/85_syscall/) | Modular dual-ABI (`x86_64` & `asm-generic`) verified syscall layer (`sys_{state,fs,mm,proc,net}.dew` + `dispatch.dew`) |
| `90` | [`kernel/90_init/`](kernel/90_init/) | `kmain`, built-in multi-subsystem selftests, scratch scrubbing, and initramfs PID 1 ELF64 launch |

---

## Documentation Guide

### Start Here (Human-Friendly Guides)
- [**`docs/GETTING_STARTED.md`**](docs/GETTING_STARTED.md) — Step-by-step setup, building, booting in QEMU, fuzzing, and benchmarking
- [**`docs/PHILOSOPHY.md`**](docs/PHILOSOPHY.md) — Why Dewdrop + DewOS treat formal proofs as first-class performance and security primitives
- [**`docs/VERIFICATION_GUIDE.md`**](docs/VERIFICATION_GUIDE.md) — Plain-English guide to `--prove-strict`, `0 assume`, `K_CORE`, Pass D, and P1–P4 proofs
- [**`docs/BENCHMARKS.md`**](docs/BENCHMARKS.md) — Isolated 15-kernel KVM benchmark methodology, full tables, and caveats
- [**`docs/CONTRIBUTING.md`**](docs/CONTRIBUTING.md) — How to contribute safely as a human engineer or AI agent

### Architecture, Safety Plans & Subsystem Specs
- [**`GEMINI.md`**](GEMINI.md) — Agent operating manual (Dewdrop compiler philosophy, prover patterns, DewOS rules & gates)
- [**`docs/ARCHITECTURE.md`**](docs/ARCHITECTURE.md) — Address-space layouts, boot sequences, layer DAG, and linking model
- [**`docs/ROADMAP.md`**](docs/ROADMAP.md) — Phased milestones M0–M12 toward full Linux UABI and self-hosting Dewdrop inside DewOS
- [**`docs/safety/`**](docs/safety/SAFETY_PLAN.md) — Master safety plan, proof hardness standard, unsafe audit policy, lock ordering, IRQ/preemption rules, uaccess fault model, and threat model
- [**`docs/specs/`**](docs/specs/00_SPEC_TEMPLATE.md) — Detailed engineering specifications for all 19 kernel subsystems

---

## License

DewOS is source-available under the **MIT + No Capture License (MITNC-1.1)** (`SPDX-License-Identifier: LicenseRef-MITNC-1.1`). See [**`LICENSE`**](LICENSE) for the full legal text.
