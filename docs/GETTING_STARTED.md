# Getting Started with DewOS

This guide walks you through installing the toolchain, verifying the proofs, building bare-metal kernels for all three architectures, booting DewOS in QEMU, and running the fuzzers and benchmarks.

---

## 1. Prerequisites

| Tool | Required For | Notes |
|---|---|---|
| **Dewdrop toolchain** (`dew`, `dewdrop`, `dewlink`, `dewtest`) | Everything | Install from [dewdrop.sh](https://dewdrop.sh) or build from [`dewdrop-org/dewdrop`](https://github.com/dewdrop-org/dewdrop) (`just install` into `~/.dewdrop` / `~/.local/bin`). |
| **`clang`, `ld.lld`, `llvm-objcopy`, `llvm-objdump`** | Bare-metal ELF builds & binary audits | LLVM/Clang 17+ recommended. |
| **`python3`** (3.10+) | Verification & audit tooling | Standard library only — no `pip` packages needed. |
| **`just`** | Command runner | [github.com/casey/just](https://github.com/casey/just) |
| **Linux kernel UABI headers** (`/usr/include/linux/*`) | `just check-uabi` | Usually `linux-headers` / `linux-libc-dev`. |
| **`qemu-system-x86_64`, `qemu-system-riscv64`, `qemu-system-aarch64`** | `just test-qemu`, `just test-regressions`, `just fuzz`, `just bench` | Optional for host-only `just check-all`; KVM (`/dev/kvm`) recommended for `just fuzz` and `just bench`. |
| **`e2fsprogs`** | `just test-regressions`, `just check-full` | Put `mke2fs`, `debugfs` and `e2fsck` on your `PATH` for the ext2 image checks. |

Check that Dewdrop is on your `PATH`:

```sh
which dew dewdrop dewlink dewtest
# Expected: ~/.local/bin/dew, ~/.local/bin/dewdrop, ...
```

If your Dewdrop installation lives somewhere other than `~/.dewdrop`, export `DEWDROP_ROOT=/path/to/.dewdrop`.

---

## 2. Clone & Run the Verification Suite

```sh
git clone https://github.com/dewdrop-org/dewos.git
cd dewos

# See every available recipe:
just --list

# Run all host-side checks (UABI parity, layer DAG, --prove-strict on all 3 ISAs,
# proof-hardness / unsafe / lock-order audits, unit & sim tests, and tri-arch ELF builds):
just check-all
```

What `just check-all` checks (in ~15 seconds):
1. **`just check-uabi`** — compiles a tiny host C probe against `/usr/include/linux/*` and verifies all `139/139` constants, struct sizes, and field offsets in `kernel/00_uabi/*.dew`.
2. **`just check-layers`** — verifies the strict 13-layer monotonic DAG (`00_uabi -> 90_init`), zero Zone-1 `unsafe`, zero cross-arch imports, and tri-arch HAL parity.
3. **`just prove-strict`** — runs `dewdrop --prove-only --prove-strict --prove-report=json` on Zone-1 (`225` fns), `x86_64` (`602` fns), `riscv64` (`638` fns), and `aarch64` (`601` fns), asserting **100% proven, 0 `assume`**.
4. **`just audit-proofs`** — rejects vacuous/checkbox proofs and ensures every loop across `kernel/` has `invariant` + `decreases`.
5. **`just audit-unsafe`** — verifies every `unsafe` block has a 5-point `// SAFETY:` justification.
6. **`just audit-locks`** — statically verifies all 20 lock ranks have zero lock-order inversions.
7. **`just test-unit` & `just test-sim`** — runs all 5 audit-script regression suites, 42 host-native Zone-1 unit/property tests, and 11 simulated-hardware kernel integration tests via `dewtest`.
8. **`just build-all`** — builds `build/dewos-x86_64.elf`, `build/dewos-riscv64.elf` (+ `.bin`), and `build/dewos-aarch64.elf`, and audits every object and ELF for zero `dd_*` runtime refs, zero undefined symbols, zero FP/SIMD/NEON instructions, zero x86-64 red-zone usage, and zero `RWE` `PT_LOAD` segments.

---

## 3. Boot DewOS in QEMU (All 3 Architectures!)

```sh
# Boot all 3 architectures and verify Ring-3 (x86_64), U-mode (riscv64), and EL0 (aarch64)
# static Linux ELF64 PID 1 execution:
just test-qemu

# Or boot a single architecture:
just test-qemu x86_64
just test-qemu riscv64
just test-qemu aarch64
```

On each architecture, DewOS boots from firmware/OpenSBI/PVH, enables hardware W^X paging and traps, runs its built-in multi-subsystem selftests, unpacks the embedded CPIO `newc` initramfs, loads `/sbin/init` (an unmodified static Linux ELF64 binary) with a Linux `AT_*` auxv stack, enters userspace, executes real syscalls (`write`, `getpid`, `uname`, `clock_gettime`, `getrandom`, `pipe2`, `openat`, `read`, `close`, `brk`, `mmap`, `munmap`, `epoll_create1`, `rt_sigprocmask`, `futex`, `exit_group`), and shuts down cleanly.

### Syscall regression tests

`just test-regressions` runs the [syscall tests](../tests/upstream/syscall_regressions.c) as PID 1 on each architecture with fresh 64 KiB and 8 MiB ext2 images. After shutdown the [runner](../tools/test_regressions.py) checks filenames, reads the saved bytes through `debugfs` and runs `e2fsck -fn`. The images remain in `build/regressions/<arch>/` for inspection. This suite also runs in `just check-full`.

On Linux x86-64 the runner first builds the same program with `-DHOST` and runs it in a temporary directory. This comparison needs a host that permits `clone3`. The larger guest image and the native test directory each contain 64 directories so failed truncation attempts exercise the entire open-file table.

---

## 4. Run the Billion-Scale Fuzzers

```sh
just fuzz
```

This runs three escalating tiers of fuzzing:
1. **Tier 0 (`tests/fuzz/zone1_model_fuzzer_test.dew`):** `5.46M+` exhaustive randomized Zone-1 cases via `dewtest`.
2. **Stage 1 (16 native Dew shards):** **2,000,000,000 loop iterations (`20,000,000,000` Zone-1 model checks)** across all 16 cores (~12–13s).
3. **Stage 2 (16 parallel isolated QEMU-KVM VMs):** **1,000,000,000 live Ring-3 hardware syscalls** (`62.5M` syscalls per VM, each seeded with unique `RDRAND` + ChaCha20 entropy) hammering malformed pointers, bad FDs, unaligned buffers, W^X `mmap` attempts, pipe/tmpfs/epoll/futex/signal/getrandom stress, verifying **0 crashes and 0 leaks** (~10–11s).

---

## 5. Run the Benchmark Suite

```sh
just bench
```

Builds the static ELF64 benchmark PID 1 binary, boots DewOS under QEMU-KVM (`-cpu host`), and compares Guest RAM RSS, Total Tree RSS, Boot-to-Done wall time, and 9 hardware-TSC syscall cycle counts against any installed reference kernels (Linux, Puppy Linux, UML, gVisor). See [`docs/BENCHMARKS.md`](BENCHMARKS.md) for details.

---

## 6. Inspecting Proofs & Disassembly

Want to inspect the JSON proof report or the generated assembly for any kernel function?

```sh
# Emit per-function proof statistics (obligations, k_core, k_ext, guards_elided, verdict):
mapfile -t x86_files < <(grep -v '^[[:space:]]*#' kernel/sources_x86_64.txt | grep -v '^[[:space:]]*$')
dewdrop --target=x86_64 --os=none --profile=kernel --prove-only --prove-strict --prove-report=json "${x86_files[@]}" 2>&1 | tail -n 1 | python3 -m json.tool | head -n 40

# Disassemble a kernel function from the built ELF:
llvm-objdump -d --disassemble-symbols=k_syscall_entry build/dewos-x86_64.elf
```

---

## Troubleshooting

- **`DEWDROP_ROOT` not found on `riscv64` builds:** Make sure `dewdrop` is installed via `just install` (which populates `~/.dewdrop/runtime/foundation/per_hart_scratch.dew`), or set `DEWDROP_ROOT=/path/to/dewdrop`.
- **`just test-qemu` skipped or missing QEMU:** Install `qemu-system-x86`, `qemu-system-riscv`, and `qemu-system-arm` from your distro package manager.
- **KVM permission denied in `just fuzz` / `just bench`:** Ensure your user is in the `kvm` group (`ls -l /dev/kvm`).
- **Never run `dewfmt` on `kernel/`:** Use `just check-all` to verify kernel changes; `dewfmt` is known to reformat certain `prove (...)` expressions inside `kernel/`.
