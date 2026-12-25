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
just test-qemu         # Tier 2: boot & run selftests under QEMU (requires qemu-system-*)
```

## Documentation

- [`GEMINI.md`](GEMINI.md) — Agent operating manual, Dew kernel rules, and workflow
- [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) — System architecture, address-space layout, boot flow, and layer DAG
- [`docs/ROADMAP.md`](docs/ROADMAP.md) — Phased Milestones M0–M12 to full Linux UABI and self-hosting
- [`docs/safety/`](docs/safety/SAFETY_PLAN.md) — Safety plan, unsafe audit policy, proof hardness standard, lock ordering, IRQ/preemption rules, uaccess fault model, and threat model
- [`docs/specs/`](docs/specs/00_SPEC_TEMPLATE.md) — Detailed, agent-executable specifications for all 19 kernel subsystems
