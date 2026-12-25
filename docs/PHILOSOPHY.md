# The Philosophy of Dewdrop and DewOS

If you are coming from C, Rust, or traditional formal methods (Coq, Lean, Isabelle), DewOS may feel surprisingly different. This document explains **why** the [Dewdrop compiler](https://dewdrop.sh) and DewOS are designed the way they are, and how their philosophies reinforce each other.

---

## 1. Proofs Make Code Faster, Not Slower

A common myth in systems programming is that formal verification is a slow, academic tax you pay *after* the real engineering is done. Dewdrop flips that premise on its head:

> **The stronger your proofs, the less defensive code the CPU has to execute at runtime.**

Inside Dewdrop, formal verification is not an external linter bolted onto the side — it is a first-class pass inside the compiler IR pipeline:

1. **You state the truth once in `requires`, `returns`, and loop `invariant`s.**
   For example, `fd_obj_alloc_flags` proves `returns(r => r >= -4095i64 && r < 64i64)`, `epoll_create` proves `returns(r => r >= -4095i64 && r < 8i64)`, and `cm_x86_va_level_index` proves `returns(idx => idx < 512u32)`.
2. **`K_CORE` certifies those linear/interval facts across function boundaries.**
   Dewdrop's small, trusted linear proof kernel (`K_CORE`) tracks 64-bit unsigned and signed intervals (`U64`, `I64`, `USize`, `ISize`) and exports them to callers via `PF_IMPORT_CALL_FACT`.
3. **Pass D elides runtime traps and callers drop proved-dead branches.**
   - When `clock_gettime` divides by `SYS_NSEC_PER_SEC = 1_000_000_000u64`, Pass D proves the divisor is non-zero and emits a bare `divq %rcx` with zero `OP_GUARD_ZERO` check and zero runtime trap dependency.
   - When all 17 syscall handlers prove `returns(r => r >= -4095i64)`, `k_syscall_entry` drops its post-dispatch errno clamp on **every single syscall** — compiling down to a bare `callq sys_dispatch` and epilogue.
   - When `tmpfs` read/write loops hoist the inode offset and prove `base_off <= TMPFS_TOTAL_BYTES - n`, four per-byte bounds checks vanish from the inner loop while an explicit `prove byte_off < TMPFS_TOTAL_BYTES;` stays right above every `unsafe` memory access.

And notice the **non-negotiable safety rule**: we **never** delete a check that guards untrusted userspace, hardware, MMIO, disk, network, or potentially corrupted `static mut` state. A guard is removed *only* when `--prove-strict` (`0 assume`) mathematically proves it is impossible to trigger.

---

## 2. Zero `assume`, Zero Checkbox Proofs

A verifier that allows `assume(x < len)` turns formal verification into theater: one wrong assumption silently invalidates every proof downstream.

DewOS enforces two mechanical rules on every single commit:
- **Zero `assume` anywhere in `kernel/`.** Every function across all 65 kernel `.dew` files must prove under `dewdrop --prove-strict` with `assumes=0`.
- **Zero checkbox proofs (`tools/audit_proof_hardness.py`).** Vacuous statements like `prove true`, `prove x == x`, `prove u <= U64_MAX_VAL`, `invariant true`, or unannotated loops fail CI automatically. Every loop in the entire kernel (both Zone 1 and Zone 2!) must carry an `invariant` and a `decreases` termination metric so malformed ELFs, symlink cycles, corrupted disk images, or adversarial cBPF filters can never hang the kernel.

---

## 3. The Three-Zone Verification Split

You do not need to prove x86-64 `iretq` microcode to get massive real-world safety wins from formal verification. DewOS draws two sharp boundaries across the kernel:

- **Zone 1 — Pure Verified Core (`kernel/00_uabi/`, `kernel/05_core_math/`):**
  100% safe Dew. Zero `unsafe`, zero raw pointers, zero hardware I/O. Every bit of tricky kernel math — buddy XOR involution, page-table W^X codecs, VMA interval splits, CPIO/ELF64/ext2/FDT parsing, cBPF forward-jump validation, POSIX DAC & sticky-bit rules, RFC 1071 checksum folding, EEVDF vruntime scaling, ring-buffer wraparound — lives here. Because Zone 1 is pure Dew, it compiles identically for **both** host-native `dewtest` (and our 20-billion-check native fuzzer!) **and** bare-metal `--os=none --profile=kernel`.
- **Zone 2 — Audited Unsafe Hardware & Memory Shell (`10_arch/` .. `90_init/`):**
  Thin, readable code that invokes Zone-1 validators before touching physical memory, page tables, MMIO registers, or static kernel tables. Every `unsafe` block must carry a structured 5-point `// SAFETY:` justification (`Validity/Bounds`, `Alignment`, `Aliasing`, `Context`, `Proof`) checked automatically by `tools/audit_unsafe.py`.
- **Zone 3 — Minimal Trusted Assembly (`kernel/10_arch/<isa>/*.S`):**
  Only what the CPU forces into assembly: boot entry, trap/IRQ/syscall register save/restore, and `.dew_extable` fault-guarded usercopy.

---

## 4. Explicit Over Magic, Small TCB Over Bloat

Dewdrop itself is a self-hosted native compiler that bootstraps to a byte-identical 3-stage fixed point (`stage2 == stage3`) with zero LLVM dependency. DewOS inherits that exact aesthetic:

- **Zero hidden runtime:** `--os=none --profile=kernel` guarantees zero `dd_*` runtime calls, zero libc, zero GC, zero FPU/SIMD/XMM/NEON register usage, zero x86-64 red-zone usage, and zero `RWE` `PT_LOAD` segments — all mechanically verified by `tools/check_elf_kernel.py` on the final ELF64 binaries.
- **Zero implicit casts:** Integer widths and signedness conversions are always explicit (`u64_from_u32`, `i64_from_u64_bits`), eliminating the entire class of C integer-promotion vulnerabilities.
- **Strict monotonic layering:** The kernel is organized into 13 strictly ordered layers (`00_uabi` through `90_init`). Lower layers can never call upward, and `x86_64`, `riscv64`, and `aarch64` can never reference each other (`tools/check_layers.py`).
- **Proofs + Billion-Scale Fuzzing Together:** Formal proofs verify invariants across *all* mathematical inputs; billion-scale hardware fuzzing (`20B` Zone-1 checks + `1B` live Ring-3 QEMU-KVM syscalls) stress-tests the assembly shims, hardware page tables, exception tables, and real CPU behavior where the model meets silicon.

---

## 5. Why Linux UABI?

A new OS kernel with a bespoke syscall interface starts with zero software. By targeting the **stable Linux userspace ABI** (`include/uapi/linux/*`, cross-checked against real host Linux C headers by `tools/check_uabi_parity.py`) instead of trying to load binary Linux `.ko` kernel modules:
- Unmodified static Linux ELF64 binaries run directly on DewOS today across `x86_64`, `riscv64`, and `aarch64`.
- We can benchmark DewOS apples-to-apples against real Linux kernels (5.4 through 7.3.8), Puppy Linux, User-Mode Linux, and gVisor using the exact same PID 1 binary.
- As subsystems mature along [`docs/ROADMAP.md`](ROADMAP.md), upstream Linux test suites (`kselftest`, gVisor syscall tests, musl `libc-test`, LTP) serve as an objective conformance ratchet — all the way to self-hosting Dewdrop inside DewOS.
