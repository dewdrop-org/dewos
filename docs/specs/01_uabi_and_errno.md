# SPEC-01: Linux UABI, Errno, & Header Parity (`00_uabi`)

---

## 1. Subsystem ID, Layer, & Dependencies

| Attribute | Value |
| --- | --- |
| **Spec ID** | `SPEC-01` |
| **Subsystem Name** | Linux UABI Definitions, Errno Encoding, & Header Parity |
| **Monotonic Layer** | `00_uabi` (`layer_id = 00`) |
| **Symbol Prefix(es)** | `uabi_`, `E*` (errno constants), `SYS_*`, `ELF_*`, `AT_*`, `PROT_*`, `MAP_*`, `O_*`, `SIG*`, `CLONE_*`, `FUTEX_*`, `AF_*`, `SOCK_*`, `TC*` |
| **Roadmap Milestone(s)** | `M0` (core errno/types/elf/mm/syscalls), extended incrementally in `M2–M10` |
| **Allowed Callee Layers** | `00` only (leaf layer — ZERO dependencies on `05..90` or any arch hardware) |
| **Owned Files (Zone 1 — Pure Core)** | `kernel/00_uabi/errno.dew`, `kernel/00_uabi/types.dew`, `kernel/00_uabi/syscall_nr_x86_64.dew`, `kernel/00_uabi/syscall_nr_generic.dew`, `kernel/00_uabi/elf_abi.dew`, `kernel/00_uabi/mm_abi.dew`, `kernel/00_uabi/fs_abi.dew`, `kernel/00_uabi/sched_abi.dew`, `kernel/00_uabi/signal_abi.dew`, `kernel/00_uabi/time_abi.dew`, `kernel/00_uabi/net_abi.dew`, `kernel/00_uabi/tty_abi.dew`, `kernel/05_core_math/proofs/uabi_proofs.dew` |
| **Owned Files (Zone 2 — Audited Unsafe)** | None (`0 LOC` — `00_uabi` is 100% Zone 1 safe Dew) |
| **Owned Files (Zone 3 — Minimal Assembly)** | None (`0 LOC`) |
| **Verification Tooling** | `tools/check_uabi_parity.py` (invoked by `just check-uabi`) |

### Architectural Responsibility & Non-Goals
- **Owns:** Canonical Linux userspace ABI constants, negative-errno wire encoding (`-1 .. -4095`), POSIX/Linux primitive typedefs, syscall number tables for `x86_64` and `asm-generic` (`riscv64` / `aarch64`), `#repr(C)` binary struct layouts across ELF64/auxv/mm/fs/sched/signal/time/net/tty, and pure `sizeof`/`offsetof`/encoding helpers.
- **Does NOT Own:** Any runtime kernel state, pointer dereferencing, `UserPtr<T>` copies (Layer `20_mm`), syscall handler dispatch (Layer `85_syscall`), or architecture register frames (Layer `10_arch`).

---

## 2. Linux UABI Contract

### 2.1 Errno Wire Contract (`include/uapi/asm-generic/errno-base.h`, `errno.h`)
Linux syscalls return a signed 64-bit value `I64` in the arch return register (`rax` on x86-64, `a0` on RV64, `x0` on AArch64):
- Values in `[-4095i64, -1i64]` (`0xFFFF_FFFF_FFFF_F001 .. 0xFFFF_FFFF_FFFF_FFFF`) represent negated errno codes (`-err`).
- All other values (`>= 0i64`, or unsigned addresses `< 0xFFFF_FFFF_FFFF_F001u64` for `mmap`/`brk`) are successful returns.
- `MAX_ERRNO = 4095u32` (`uabi_is_err_value(ret: U64) -> Bool` iff `ret >= 0xFFFF_FFFF_FFFF_F001u64`).
- Internal restart codes (`ERESTARTSYS = 512`, `ERESTARTNOINTR = 513`, `ERESTARTNOHAND = 514`, `ERESTART_RESTARTBLOCK = 516`) MUST NEVER leak to userspace; Layer `40_sched`/`85_syscall` converts them to `-EINTR` or replays the syscall instruction before returning to ring 3 / U-mode.

Mandatory base & extended errno table (positive values; encoded via `uabi_err(code)`):
- `EPERM = 1`, `ENOENT = 2`, `ESRCH = 3`, `EINTR = 4`, `EIO = 5`, `ENXIO = 6`, `E2BIG = 7`, `ENOEXEC = 8`, `EBADF = 9`, `ECHILD = 10`, `EAGAIN = 11` (`EWOULDBLOCK = 11`), `ENOMEM = 12`, `EACCES = 13`, `EFAULT = 14`, `ENOTBLK = 15`, `EBUSY = 16`, `EEXIST = 17`, `EXDEV = 18`, `ENODEV = 19`, `ENOTDIR = 20`, `EISDIR = 21`, `EINVAL = 22`, `ENFILE = 23`, `EMFILE = 24`, `ENOTTY = 25`, `ETXTBSY = 26`, `EFBIG = 27`, `ENOSPC = 28`, `ESPIPE = 29`, `EROFS = 30`, `EMLINK = 31`, `EPIPE = 32`, `EDOM = 33`, `ERANGE = 34`.
- Extended: `EDEADLK = 35`, `ENAMETOOLONG = 36`, `ENOLCK = 37`, `ENOSYS = 38`, `ENOTEMPTY = 39`, `ELOOP = 40`, `ENOMSG = 42`, `EIDRM = 43`, `ENOSTR = 60`, `ENODATA = 61`, `ETIME = 62`, `ENOLINK = 67`, `EPROTO = 71`, `EBADMSG = 74`, `EOVERFLOW = 75`, `EILSEQ = 84`, `ENOTSOCK = 88`, `EDESTADDRREQ = 89`, `EMSGSIZE = 90`, `EPROTOTYPE = 91`, `ENOPROTOOPT = 92`, `EPROTONOSUPPORT = 93`, `EOPNOTSUPP = 95`, `EAFNOSUPPORT = 97`, `EADDRINUSE = 98`, `EADDRNOTAVAIL = 99`, `ENETDOWN = 100`, `ENETUNREACH = 101`, `ECONNABORTED = 103`, `ECONNRESET = 104`, `ENOBUFS = 105`, `EISCONN = 106`, `ENOTCONN = 107`, `ETIMEDOUT = 110`, `ECONNREFUSED = 111`, `EHOSTUNREACH = 113`, `EALREADY = 114`, `EINPROGRESS = 115`, `ESTALE = 116`, `ECANCELED = 125`, `EOWNERDEAD = 130`, `ENOTRECOVERABLE = 131`.

### 2.2 POSIX / Linux 64-Bit Primitive Types (`kernel/00_uabi/types.dew`)
All DewOS targets (`x86_64`, `riscv64`, `aarch64`) are LP64 little-endian:
- `UabiPid = I32`, `UabiUid = U32`, `UabiGid = U32`, `UabiMode = U32`, `UabiDev = U64`, `UabiIno = U64`, `UabiNlink = U64` (x86-64 `stat.st_nlink`) / `U32` (asm-generic `stat.st_nlink`), `UabiOff = I64`, `UabiBlksize = I64` / `I32`, `UabiBlkcnt = I64`, `UabiTime = I64`, `UabiClockId = I32`, `UabiSigset = U64` (64 signals, bits `0..63`), `UabiSocklen = U32`.
- `#repr(C)` structs MUST match exact arch-specific field order and padding (notably `struct stat` differs between `x86_64` and `asm-generic` `riscv64`/`aarch64`! Use `#feature(target == "x86_64")` vs `#feature(target != "x86_64")` or explicit `UabiStatX86_64` + `UabiStatGeneric` aliases).

### 2.3 Syscall Number Tables
- `kernel/00_uabi/syscall_nr_x86_64.dew`: Canonical `arch/x86/entry/syscalls/syscall_64.tbl` numbers (`SYS_X64_READ = 0` .. `SYS_X64_CLONE3 = 435` .. `SYS_X64_FACCESSAT2 = 439`, `SYS_X64_MAX = 463`).
- `kernel/00_uabi/syscall_nr_generic.dew`: Canonical `include/uapi/asm-generic/unistd.h` numbers shared by `riscv64` and `aarch64` (`SYS_GEN_IO_SETUP = 0`, `SYS_GEN_GETCWD = 17`, `SYS_GEN_OPENAT = 56`, `SYS_GEN_CLOSE = 57`, `SYS_GEN_READ = 63`, `SYS_GEN_WRITE = 64`, `SYS_GEN_EXIT = 93`, `SYS_GEN_EXIT_GROUP = 94`, `SYS_GEN_FUTEX = 98`, `SYS_GEN_CLOCK_GETTIME = 113`, `SYS_GEN_RT_SIGACTION = 134`, `SYS_GEN_RT_SIGPROCMASK = 135`, `SYS_GEN_RT_SIGRETURN = 139`, `SYS_GEN_BRK = 214`, `SYS_GEN_MUNMAP = 215`, `SYS_GEN_CLONE = 220`, `SYS_GEN_EXECVE = 221`, `SYS_GEN_MMAP = 222`, `SYS_GEN_MPROTECT = 226`, `SYS_GEN_WAIT4 = 260`, `SYS_GEN_CLONE3 = 435`).
- Both tables are always compiled in Zone 1 so host unit tests on x86-64 can verify both `x86_64` and `asm-generic` tables simultaneously.

### 2.4 Core `#repr(C)` Binary Struct Layouts (Verified by `check_uabi_parity.py`)
| File | Structs Verified | Key Size / Alignment Contracts |
| --- | --- | --- |
| `elf_abi.dew` | `Elf64Ehdr`, `Elf64Phdr`, `Elf64Shdr`, `Elf64Auxv`, `Elf64Dyn`, `Elf64Rela` | `Ehdr = 64B`, `Phdr = 56B`, `Shdr = 64B`, `Auxv = 16B`; `AT_NULL=0..AT_RANDOM=25..AT_SYSINFO_EHDR=33` |
| `mm_abi.dew` | `PROT_*`, `MAP_*`, `MREMAP_*`, `MADV_*`, `MS_*`, `MLOCK_*`, `UabiRlimit` | `UabiRlimit = 16B`; `PROT_NONE=0`, `PROT_READ=1`, `PROT_WRITE=2`, `PROT_EXEC=4`, `MAP_SHARED=1`, `MAP_PRIVATE=2`, `MAP_FIXED=0x10`, `MAP_ANONYMOUS=0x20`, `MAP_FIXED_NOREPLACE=0x100000` |
| `time_abi.dew` | `UabiTimespec`, `UabiTimeval`, `UabiItimerspec`, `UabiItimerval`, `UabiTimezone`, `UabiTms` | `UabiTimespec = 16B` (`tv_sec: I64; tv_nsec: I64`), `UabiItimerspec = 32B` |
| `sched_abi.dew` | `UabiCloneArgs`, `UabiSchedParam`, `UabiRusage`, `UabiUtsname` | `UabiCloneArgs = 88B` (extensible v0=64B, v1=80B, v2=88B), `UabiUtsname = 390B` (6x65B) |
| `signal_abi.dew` | `UabiSigaction`, `UabiSiginfo`, `UabiStackT`, `UabiSigcontextX86_64`, `UabiUcontextX86_64`, `UabiUcontextRv64` | `UabiSiginfo = 128B`, `UabiSigaction = 32B` (`sa_handler`, `sa_flags`, `sa_restorer`, `sa_mask`), `UabiStackT = 24B` |
| `fs_abi.dew` | `UabiStatX86_64`, `UabiStatGeneric`, `UabiStatx`, `UabiLinuxDirent64`, `UabiPollfd`, `UabiEpollEvent` (`#repr(packed)` on x86-64, `#repr(C)` on generic!), `UabiIovec`, `UabiStatfs`, `UabiFlock` | `UabiStatX86_64 = 144B`, `UabiStatGeneric = 128B`, `UabiStatx = 256B`, `UabiEpollEvent = 12B` (x86-64) / `16B` (RV64/AArch64), `UabiIovec = 16B`, `UabiPollfd = 8B` |
| `net_abi.dew` | `UabiSockaddrIn`, `UabiSockaddrIn6`, `UabiSockaddrUn`, `UabiSockaddrNl`, `UabiMsghdr`, `UabiCmsghdr`, `UabiNlmsghdr` | `SockaddrIn = 16B`, `SockaddrIn6 = 28B`, `SockaddrUn = 110B`, `SockaddrNl = 12B`, `Msghdr = 56B`, `Cmsghdr = 16B`, `Nlmsghdr = 16B` |
| `tty_abi.dew` | `UabiTermios`, `UabiTermios2`, `UabiWinsize` | `UabiWinsize = 8B`, `UabiTermios` matches `NCCS=19` (Linux kernel `ktermios` vs glibc 32B) |

### 2.5 Errno Precedence Order
For UABI validation helpers in `00_uabi`:
1. Unrecognized syscall number (`nr >= SYS_MAX` or unimplemented slot) -> `-ENOSYS`.
2. Out-of-range errno input to `uabi_err_checked(code)` (`code == 0 || code > MAX_ERRNO`) -> saturates/clamps to `-EINVAL` (never produces `0` or non-errno value).
3. Struct size/version mismatch (e.g., `clone3` `size < CLONE_ARGS_SIZE_VER0` or `size > PAGE_SIZE`) -> `-EINVAL` (or `-E2BIG` if trailing bytes beyond known version are non-zero).

---

## 3. Zone-1 Pure-Core Design (`kernel/00_uabi/`)

All files in `kernel/00_uabi/` omit `freestanding;` so they compile identically in host `dew test` and `--os=none --profile=kernel`.

### 3.1 Pure Data Models & Encoding Helpers

```dew
// kernel/00_uabi/errno.dew
pub const UABI_MAX_ERRNO: U32 = 4095u32
pub const UABI_ERR_PTR_THRESHOLD: U64 = 0xFFFFFFFFFFFFF001u64

pub fn uabi_err(code: U32) -> I64 {
    requires(code >= 1u32 && code <= UABI_MAX_ERRNO)
    returns(r => r >= -4095i64 && r <= -1i64)
    0i64 - i64_from_u32(code)
}

pub fn uabi_is_err_i64(ret: I64) -> Bool {
    returns(r => r == (ret >= -4095i64 && ret <= -1i64))
    ret >= -4095i64 && ret <= -1i64
}

pub fn uabi_is_err_u64(ret: U64) -> Bool {
    returns(r => r == (ret >= UABI_ERR_PTR_THRESHOLD))
    ret >= UABI_ERR_PTR_THRESHOLD
}

pub fn uabi_errno_from_i64(ret: I64) -> U32 {
    requires(ret >= -4095i64 && ret <= -1i64)
    returns(r => r >= 1u32 && r <= UABI_MAX_ERRNO)
    u32_from_i64(0i64 - ret)
}

pub fn uabi_is_internal_restart(code: U32) -> Bool {
    returns(r => r == (code == 512u32 || code == 513u32 || code == 514u32 || code == 516u32))
    code == 512u32 || code == 513u32 || code == 514u32 || code == 516u32
}
```

### 3.2 `tools/check_uabi_parity.py` Verification Pipeline
`just check-uabi` runs `tools/check_uabi_parity.py`, which:
1. Parses every `#repr(C)` / `#repr(packed)` struct and `pub const` tagged with `// uabi-check: <C-header> <C-symbol>` in `kernel/00_uabi/*.dew`.
2. Compiles a generated C probe against the host Linux UAPI headers (`/usr/include/linux/*`, `/usr/include/asm/*`, `/usr/include/asm-generic/*`, plus cross-header checks for `riscv64` where installed) printing `sizeof`, `alignof`, every field's `offsetof`, and exact macro numeric value.
3. Compiles a generated Dew probe using `sizeof::<T>()`, `alignof::<T>()`, and `offsetof::<T>("field")` via `dew test` / `dew build`.
4. Fails with a diff on any single-byte mismatch in size, alignment, field offset, or constant value.

### 3.3 `K_CORE` Optimizer Synergy
`uabi_err` and `uabi_errno_from_i64` export `PFACT_SCOPE_RETURN` scalar intervals `[-4095, -1]` and `[1, 4095]` into Dewdrop Pass D (`pbridge_apply_kfacts_to_tape`), letting callers in `40_sched`/`85_syscall` prove without runtime guards that negative syscall results cannot alias valid positive FDs or page-aligned user addresses.

---

## 4. Zone-2/3 Unsafe Shell & Hardware Interface

- **Zone-2 Unsafe Shell:** None (`0 LOC`). Every symbol in `kernel/00_uabi/` is pure safe Dew.
- **Zone-3 Trusted Assembly:** None (`0 LOC`).

---

## 5. Concurrency, Lock Ranks, & IRQ Matrix

- **Locks Owned:** None. `00_uabi` contains exclusively immutable constants, `#repr(C)` POD structs, and pure functions.
- **Execution Context:** Safe to call from **all** contexts (Task, SoftIRQ, HardIRQ, NMI, `#DF`, early boot before MMU/per-CPU).

---

## 6. Hardened `--prove-strict` Obligations Table (`P1`–`P4`)

| Obligation ID | Target Function / Lemma | Tier | `K_CORE` Contract / Theorem Statement | Loop Variant / Proof Technique |
| --- | --- | --- | --- | --- |
| `PO-01-01` | `uabi_err` | `P2` | `requires(1 <= code <= 4095)` `returns(r => -4095 <= r <= -1)` | Interval `PF_ARITH_TRANSFER` |
| `PO-01-02` | `uabi_errno_from_i64` | `P2` | `requires(-4095 <= ret <= -1)` `returns(r => 1 <= r <= 4095)` | Interval `PF_ARITH_TRANSFER` |
| `PO-01-03` | `proof_uabi_err_roundtrip` | `P4` | `forall c in 1..4095: uabi_errno_from_i64(uabi_err(c)) == c && uabi_is_err_i64(uabi_err(c))` | Universal symbolic lemma in `uabi_proofs.dew` |
| `PO-01-04` | `proof_uabi_err_disjoint_from_user_va` | `P4` | `forall a < 0x0000_8000_0000_0000u64: !uabi_is_err_u64(a)` | `bv_decide` / interval separation |
| `PO-01-05` | `uabi_elf64_layout_assert` | `P2` | `sizeof::<Elf64Ehdr>() == 64 && sizeof::<Elf64Phdr>() == 56 && sizeof::<Elf64Auxv>() == 16 && offsetof::<Elf64Ehdr>("e_entry") == 24` | Compile-time layout `prove` |
| `PO-01-06` | `uabi_timespec_valid` | `P2` | `returns(r => r == (ts.tv_sec >= 0 && ts.tv_nsec >= 0 && ts.tv_nsec < 1_000_000_000i64))` | Exact relational postcondition |
| `PO-01-07` | `uabi_prot_flags_valid` | `P2` | `returns(r => r == ((prot & !0x7u32) == 0u32))` | Known-bits `PF_ARITH_TRANSFER` |
| `PO-01-08` | `uabi_sigset_bit_valid` | `P2` | `requires(sig >= 1 && sig <= 64)` `returns(r => r == (1u64 << u64_from_u32(sig - 1u32)) && r != 0u64)` | Shift bounds + `bv_decide` |

---

## 7. Adversarial Edge Cases & Failure Modes

| # | Attack / Edge Case | Trigger | Required Kernel Behavior | Verified By |
| --- | --- | --- | --- | --- |
| 1 | `epoll_event` packing divergence | `x86_64` userspace passes 12-byte packed `epoll_event` array; `riscv64` passes 16-byte aligned array | Use arch-matched `UabiEpollEvent` verified by `check_uabi_parity.py`; never assume 16B on x86-64 | `check_uabi_parity.py` + `test_uabi.dew` |
| 2 | `struct stat` field reordering | `x86_64` has `st_nlink` (8B) before `st_mode` (4B); `asm-generic` has `st_mode` (4B) before `st_nlink` (4B) | Separate `UabiStatX86_64` / `UabiStatGeneric` layouts verified against arch headers | `check_uabi_parity.py` |
| 3 | Internal `ERESTARTSYS` leak | Signal interrupts syscall and return path forgets restart conversion | `uabi_is_internal_restart` caught by syscall exit assertion; converted to `-EINTR` or restarted | `PO-01-03` + `SPEC-08` |
| 4 | High `mmap` VA confused with errno | `mmap` returns `0x7FFF_FFFF_F000` | `0x7FFF_FFFF_F000 < 0xFFFF_FFFF_FFFF_F001`, guaranteed `!uabi_is_err_u64` | `PO-01-04` |
| 5 | Uninitialized struct padding leak | Kernel copies `#repr(C)` struct with padding holes (`UabiStatX86_64.__pad0`, `UabiSiginfo._pad`) to user | All `uabi_*_zeroed()` constructors explicitly zero every byte including `_pad*` fields before `uaccess_copy_to_user` | `test_uabi.dew` + `SPEC-05` |
| 6 | Unknown flag bits in future Linux ABI | Userspace passes undefined bits in `MAP_*`, `PROT_*`, `CLONE_*`, `O_*` | Explicit bitmask validators reject unknown bits with `-EINVAL` (or ignore per Linux quirk documented in subsystem spec) | `PO-01-07` |

---

## 8. Multi-Tier & Upstream Test Matrix

### 8.1 Tier 0 — Host-Native Unit & Property Tests (`just test-unit`)
- `tests/unit/test_uabi.dew`:
  - Exhaustive check of `uabi_err` / `uabi_errno_from_i64` for all `1..4095`.
  - Exact `sizeof`, `alignof`, and `offsetof` assertions for every struct in `00_uabi/*.dew`.
  - Syscall number spot-checks matching Linux 6.x `x86_64` and `asm-generic` tables (no duplicate numbers within a table).
  - Padding-zero verification on every `uabi_*_zeroed()` helper.

### 8.2 Tier 1 — Simulated-Hardware Tests (`just test-sim`)
- `tools/check_uabi_parity.py --strict`: Cross-compiles C header probes against host Linux UAPI headers and compares every struct/constant against Dew `00_uabi/*.dew`.

### 8.3 Tier 2 — QEMU Boot & Selftests (`just test-qemu`)
- Early `kmain` selftest verifies `sizeof`/`offsetof` under `--target=x86_64 --os=none --profile=kernel` and `--target=riscv64 --os=none --profile=kernel` match host expectations.

### 8.4 Tier 3 — Upstream Conformance Ratchet (`tests/upstream/`)
- **musl `libc-test`:** `src/api/*` (header constant & struct ABI checks), `src/functional/errno` (M2+).
- **LTP:** `testcases/kernel/syscalls/syscall/syscall01` (invalid syscall `-ENOSYS` check) (M2+).
- **gVisor `syscall_test`:** `raw_syscall_test` (errno range & unknown syscall `-ENOSYS`) (M2+).

---

## 9. Exit Gate Checklist

- [ ] `just check-uabi` passes with 0 size, alignment, offset, or constant mismatches against host Linux headers.
- [ ] `just check-layers` confirms `00_uabi` has 0 references to layers `05..90`.
- [ ] `just prove-strict` passes across 100% of `kernel/00_uabi/*.dew` and `uabi_proofs.dew` with 0 `assume`.
- [ ] `just audit-proofs` confirms all `PO-01-*` obligations meet P2–P4 standards.
- [ ] `just audit-unsafe` confirms `0` `unsafe` blocks in `kernel/00_uabi/`.
- [ ] `just test-unit` passes `test_uabi.dew` 100%.
- [ ] `just build-all` compiles `00_uabi/*.dew` cleanly under both `x86_64` and `riscv64` kernel profiles.
