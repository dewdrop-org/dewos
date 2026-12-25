# DewOS

A formally verified (`--prove-strict`, **0 `assume`**), Linux-UABI-compatible operating system kernel written in [Dew](https://dewdrop.sh) (`--os=none --profile=kernel`, zero libc, zero GC, zero hidden allocations).

## Quickstart

```sh
# Run all host-native verification, proof, audit, unit/sim tests, and multi-arch kernel ELF builds:
just check-all

# Individual gates:
just check-uabi        # Cross-check kernel/00_uabi/*.dew against real Linux C headers
just check-layers      # Enforce monotonic 00..90 layering & arch isolation
just prove-strict      # Run `dew prove --prove-strict` across 100% of kernel/ (0 assume)
just audit-proofs      # Enforce Proof Hardness Standard (no vacuous proofs)
just audit-unsafe      # Audit all `unsafe` blocks for 5-point // SAFETY: justifications
just test-unit         # Tier 0: host-native pure-core tests via `dewtest`
just test-sim          # Tier 1: simulated-hardware kernel tests via `dewtest`
just build-x86_64      # Build higher-half x86-64 PVH/Multiboot2 ELF64 kernel
just build-riscv64     # Build RV64 OpenSBI Sv39 ELF64 + TFTP .bin kernel
just build-aarch64     # Build AArch64 EL1 QEMU virt ELF64 kernel
just fmt-check         # Check canonical Dew formatting across kernel/ and tests/
just test-qemu         # Tier 2: boot & run selftests under QEMU (requires qemu-system-*)
```

## Current Status (Tri-Arch Verified Core)

- **Architectures**: `x86_64` (higher-half `0xFFFFFFFF80000000`, PVH/Multiboot2), `riscv64` (OpenSBI Sv39 `0x80200000`), `aarch64` (EL1 `0x40080000`, PL011 + PSCI)
- **Verification**: 100% `--prove-strict` with **0 `assume`** across all 64 kernel files (401 verified functions, 23 universal symbolic P4 `lemma`s, 761 `prove` obligations, 138/138 Linux UABI header parity checks, 16 validated lock ranks, 100% 5-point `// SAFETY:` coverage)
- **Subsystems Implemented**: UABI/ELF64, 4-level x86_64 / Sv39 / ARMv8 W^X paging, `.dew_extable` fault-guarded usercopy on all 3 ISAs, physical buddy allocator (per-frame order metadata), naturally aligned slab allocator, full-overlap VMA manager, monotonic/realtime clocksource + `hrtimer`, EEVDF weighted runqueue scheduler, tasks/signals/256-FD tables, futex (`WAIT`/`WAKE`/`REQUEUE`/`BITSET`), ELF64 two-pass loader, pipes, `tmpfs` (DAC/sticky/SUID strip), CPIO `newc` initramfs, `devtmpfs`/`procfs`, `epoll` (depth-5 `-ELOOP` + mandatory `EPOLLERR|EPOLLHUP`), `io_uring`, read-only `ext2`, VirtIO 1.2 split virtqueue, RFC 8439 ChaCha20 CSPRNG with fast-key-erasure ratchet, `N_TTY` line discipline, PCIe ECAM + FDT/DTB parser, RFC 9293 TCP + loopback RFC 1071 checksum, seccomp-cBPF verifier, POSIX capabilities + fail-closed credentials + monotonic `no_new_privs`, namespaces + hierarchical cgroup v2 quotas, and dual-ABI syscall dispatcher.
- **Tests**: 45/45 host-native `dewtest` unit/property & simulated-hardware integration tests passing, plus audited bare-metal ELF64 kernel builds on all 3 ISAs.

## Documentation

- [`GEMINI.md`](GEMINI.md) — Agent operating manual, Dew kernel rules, and workflow
- [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) — System architecture, address-space layout, boot flow, and layer DAG
- [`docs/ROADMAP.md`](docs/ROADMAP.md) — Phased Milestones M0–M12 to full Linux UABI and self-hosting
- [`docs/safety/`](docs/safety/SAFETY_PLAN.md) — Safety plan, unsafe audit policy, proof hardness standard, lock ordering, IRQ/preemption rules, uaccess fault model, and threat model
- [`docs/specs/`](docs/specs/00_SPEC_TEMPLATE.md) — Detailed, agent-executable specifications for all 19 kernel subsystems
