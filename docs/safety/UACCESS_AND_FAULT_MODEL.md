# DewOS Userspace Boundary & Fault Recovery Model (`UACCESS_AND_FAULT_MODEL.md`)

**Status:** Binding engineering policy
**Mechanical Enforcement:** `stdlib/addr.dew` type system, `just prove-strict`, `just audit-unsafe`, `just audit-locks`, and Tier-1/Tier-2 `.dew_extable` fault tests
**Applies to:** `kernel/05_core_math/checked_arith.dew`, `kernel/10_arch/<isa>/uaccess.S`, `kernel/20_mm/uaccess.dew`, `kernel/20_mm/page_fault.dew`, and all syscall handlers (`85_syscall/`)

---

## 1. Nominal Opacity of `UserPtr<T>`

Every pointer supplied by userspace (syscall register arguments, fields inside user structs such as `iovec.iov_base`, `msghdr.msg_name`, `sigaction`, `clone_args`) MUST be typed as **`UserPtr<T>`** from `stdlib/addr.dew`:

- `UserPtr<T>` is a `pub opaque` single-variant transparent ADT (`sizeof == 8`, zero runtime overhead) with **NO** dereference method.
- Kernel code MUST NEVER convert a `UserPtr<T>` into `VirtAddr`, `Ptr<T>`, or `MutPtr<T>`, nor call `raw_read`/`raw_write` on `UserPtr::addr(u)`.
- Every byte read from or written to userspace MUST pass through the single audited gateway in `kernel/20_mm/uaccess.dew`:
  - `uaccess_access_ok(addr: USize, len: USize) -> Bool`
  - `uaccess_copy_from_user(dst_kernel: MutPtr<U8>, src_user: UserPtr<U8>, len: USize) -> I64`
  - `uaccess_copy_to_user(dst_user: UserPtr<U8>, src_kernel: Ptr<U8>, len: USize) -> I64`
  - `uaccess_copy_struct_from_user<T>(src_user: UserPtr<T>) -> Result<T, I64>`
  - `uaccess_copy_struct_to_user<T>(dst_user: UserPtr<T>, val: T) -> I64`
  - `uaccess_clear_user(dst_user: UserPtr<U8>, len: USize) -> I64`
  - `uaccess_strncpy_from_user(dst_kernel: MutPtr<U8>, src_user: UserPtr<U8>, max_len: USize) -> I64`
  - `uaccess_get_user_u32` / `uaccess_put_user_u32` / `uaccess_cmpxchg_user_u32` (for `futex(2)`)

---

## 2. Overflow-Free `access_ok(addr, len)` Formal Contract

Before touching any user address, `uaccess_*` validates `[addr, addr + len)` via the Zone-1 `--prove-strict`-verified function `cm_access_ok` in `kernel/05_core_math/`:

### Architectural User Address Limits (`USER_ADDR_LIMIT`)
| Architecture | Null Guard (`MMAP_MIN_ADDR`) | Exclusive `USER_ADDR_LIMIT` | Kernel Half Start |
| --- | --- | --- | --- |
| **x86-64 (4-level PML4)** | `0x0000_0000_0001_0000` (64 KiB) | `0x0000_7FFF_FFFF_F000` | `0xFFFF_8000_0000_0000` |
| **RISC-V 64 (Sv39)** | `0x0000_0000_0001_0000` (64 KiB) | `0x0000_003F_FFFF_F000` | `0xFFFF_FFC0_0000_0000` |
| **AArch64 (48-bit TTBR0)** | `0x0000_0000_0001_0000` (64 KiB) | `0x0000_FFFF_FFFF_F000` | `0xFFFF_0000_0000_0000` |

### Verified Non-Wraparound Predicate
```dew
pub fn cm_access_ok(addr: U64, len: U64, limit: U64) -> Bool {
    requires limit > 0u64 && limit <= 0x0000_FFFF_FFFF_F000u64;
    returns(ok => !ok || (addr < limit && len <= limit - addr));
    if addr >= limit {
        return false;
    }
    if len > limit - addr {
        return false;
    }
    true
}
```
Notice that `len <= limit - addr` is mathematically immune to 64-bit unsigned wraparound (`addr + len` is NEVER computed before checking `len <= limit - addr`), and P4 theorems in `05_core_math/proofs/` prove that for all `addr, len: U64`:
1. If `cm_access_ok(addr, len, limit)` returns `true`, then `addr + len >= addr` (zero overflow) AND `addr + len <= limit` (strictly disjoint from the non-canonical hole and higher-half kernel address space).
2. `len == 0` with `addr < limit` is permitted by `cm_access_ok` (needed for Linux `read(fd, ptr, 0)` compatibility when `ptr` is valid), whereas `addr >= limit` is ALWAYS rejected even for `len == 0` when an address must be validated.

---

## 3. Hardware SMAP / `sstatus.SUM` / PAN Strict Bracketing

Hardware prevents accidental kernel access to userspace memory **at all times** outside `uaccess.S`:

- **x86-64 (`CR4.SMAP = 1`):**
  - `RFLAGS.AC` is `0` everywhere in the kernel.
  - Inside `kernel/10_arch/x86_64/uaccess.S`, `stac` is executed IMMEDIATELY before the faultable copy loop, and `clac` is executed IMMEDIATELY on both the normal exit path AND the `.dew_extable` fixup path.
  - Every trap/IRQ/syscall entry stub in `trap.S` executes `clac` unconditionally before calling any Dew code (so an interrupt taken mid-`uaccess` never executes kernel IRQ handlers with `AC = 1`!).
- **RISC-V 64 (`sstatus.SUM = 0`):**
  - `sstatus.SUM` (bit 18) is `0` everywhere in S-mode.
  - Inside `kernel/10_arch/riscv64/uaccess.S`, `csrs sstatus, t_sum` sets `SUM` strictly around the faultable copy instructions, and `csrc sstatus, t_sum` clears `SUM` on both normal exit and `.dew_extable` fixup exit.
  - `_rv64_trap_entry` clears `sstatus.SUM` before entering any Dew trap/IRQ handler (preserving the interrupted `sstatus` in `TrapFrame` so `sret` restores it cleanly if the interrupted code was inside `uaccess.S`).
- **AArch64 (`PSTATE.PAN = 1`, M2+):**
  - `PAN` is `1` everywhere in EL1; `uaccess.S` brackets the copy loop with `msr pan, #0` / `msr pan, #1` (and clears on fixup).

**Prohibited:** NEVER execute `stac`, set `sstatus.SUM`, or clear `PAN` anywhere outside `kernel/10_arch/<isa>/uaccess.S`.

---

## 4. `.dew_extable` Sorted Exception Table & Page-Fault Recovery

Because userspace pages may be unmapped, read-only (CoW), swapped/demand-paged, or unmapped concurrently by another thread via `munmap(2)`, **every** load/store touching a `UserPtr<T>` inside `uaccess.S` registers an entry in the read-only `.dew_extable` ELF section.

### Entry Layout & Linker Contract
```dew
#repr(C)
pub struct ExtableEntry {
    fault_ip: U64;
    fixup_ip: U64;
}
```
- `linker.ld` collects all `*(.dew_extable)` sections into `.rodata` (strictly read-only, non-executable) bounded by `__start_dew_extable` and `__stop_dew_extable`.
- `just build-all` verifies (or sorts at link/post-link time) that `fault_ip` entries are strictly ascending and all `fixup_ip` targets reside inside `.text` of `uaccess.S`.
- Lookup uses a Zone-1 P3-verified binary search (`cm_extable_lookup`) with `decreases hi - lo`, guaranteeing $O(\log N)$ termination.

### Kernel-Mode Page Fault (`#PF` / Load-Store Page Fault) Decision Tree
When a page fault occurs while executing in **kernel mode** at instruction pointer `fault_ip` accessing virtual address `fault_va`:

1. **Check `cm_extable_lookup(fault_ip)` FIRST:**
   - **Not found in `.dew_extable`:** This is a **kernel bug** (null deref, stack guard page hit, W^X violation, or illegal kernel pointer). Immediately panic with full register/stack dump (no recovery!).
2. **Found in `.dew_extable` (fault originated inside `uaccess.S`):**
   - Assert `ctx == THREAD_PREEMPTIBLE` (no spinlocks held; guaranteed by `LOCK_ORDERING.md`).
   - Verify `fault_va < USER_ADDR_LIMIT` (if a kernel address somehow faulted inside `uaccess.S`, panic immediately — `access_ok` invariant violation!).
   - Attempt normal userspace VMM fault resolution (`vmm_handle_user_fault(current_mm, fault_va, fault_flags)`):
     - Demand-zero anonymous page allocation
     - Copy-on-Write (CoW) private page copy
     - File-backed page-cache fault-in
     - Stack auto-growth (within `RLIMIT_STACK`)
   - **If `vmm_handle_user_fault` succeeds (`0`):** Return directly to `fault_ip` (`iretq` / `sret`) — the interrupted `uaccess.S` instruction retries transparently!
   - **If `vmm_handle_user_fault` fails (unmapped VMA, `PROT_NONE`, write to `PROT_READ` shared mapping, or OOM):**
     - Rewrite `TrapFrame.ip = entry.fixup_ip` (and clear SMAP/SUM in `fixup_ip`).
     - Return from `#PF` to `fixup_ip`, which clears `AC`/`SUM` and returns the remaining uncopied byte count (or `-EFAULT = -14i64`) to the `uaccess_*` caller.
     - **DO NOT** send `SIGSEGV` to the process for a failed syscall `uaccess` — Linux UABI requires returning `-EFAULT` from the syscall!

### Assembly Macro Example (`uaccess.S`, x86-64)
```asm
.macro EXTABLE fault_lbl, fixup_lbl
    .pushsection .dew_extable, "a"
    .balign 8
    .quad \fault_lbl
    .quad \fixup_lbl
    .popsection
.endm

// uaccess_copy_from_user_asm(rdi=dst, rsi=src_user, rdx=len) -> rax=uncopied_bytes
.global uaccess_copy_from_user_asm
uaccess_copy_from_user_asm:
    stac
.Lcopy_loop:
    test rdx, rdx
    jz .Lcopy_done
.Lfault_ld:
    movb (%rsi), %al
    movb %al, (%rdi)
    inc %rsi
    inc %rdi
    dec %rdx
    jmp .Lcopy_loop
.Lcopy_done:
    clac
    xor %eax, %eax
    ret
.Lfixup:
    clac
    mov %rdx, %rax
    ret
    EXTABLE .Lfault_ld, .Lfixup
```
*(Production M1+ `uaccess.S` adds 8-byte word-loop fastpaths with every user load/store instruction individually listed in `.dew_extable`.)*

---

## 5. TOCTOU Double-Fetch Prevention (Copy-Once Rule)

A malicious multithreaded userspace process can mutate memory pointed to by a syscall argument on CPU 1 while the kernel is validating it on CPU 0.

**Mandatory Copy-Once Law:**
1. Copy every userspace parameter struct (`struct stat`, `struct timespec`, `struct sigaction`, `struct clone_args`, `struct iovec[]`, `struct sock_fprog`, path strings, ELF headers) **EXACTLY ONCE** into a private kernel stack variable or slab buffer via `uaccess_copy_from_user`.
2. Perform **ALL** bounds, length, flag, capability, and seccomp checks exclusively on the **private kernel copy**.
3. NEVER re-read the same userspace field a second time after validation (e.g., never read `len` from user memory to allocate a buffer, then re-read `len` from user memory to copy data!).
4. When copying variable-length arrays (`iovec`, `pollfd`, `epoll_event`, `sock_filter` cBPF programs), enforce an explicit Linux-compatible upper bound (`UIO_MAXIOV = 1024`, `BPF_MAXINSNS = 4096`) BEFORE allocating kernel buffers.

---

## 6. Zero Kernel Information-Leak Policy

Unprivileged userspace MUST NEVER observe uninitialized kernel stack/slab bytes, freed pages from another process, or raw kernel virtual/physical addresses:

1. **Zero All UABI Output Structs (`zeroed`):**
   - Every `#repr(C)` struct returned to userspace MUST be initialized with `var out: T = zeroed;` before populating its fields. This guarantees that implicit compiler alignment padding bytes are `0x00` rather than leaked kernel stack memory.
2. **Zero-Fill Trailing Bytes on Short `copy_from_user`:**
   - If `uaccess_copy_from_user(dst, src, len)` faults partway through, `uaccess_copy_from_user` zeroes the remaining uncopied tail bytes in `dst` before returning `-EFAULT`, preventing callers that inspect `dst` from consuming uninitialized kernel memory.
3. **Zero All Fresh User Pages:**
   - Every physical frame handed to userspace (anonymous `mmap`, `brk`, stack growth, `tmpfs`, zero-filled ELF `.bss` tail) MUST be zeroed before mapping into any user page table (`PTE.U = 1`).
4. **No Raw Kernel Addresses in Userspace APIs:**
   - Never print raw kernel `VirtAddr` or `PhysAddr` in `/proc/*`, `/sys/*`, `uname`, `klog` exposed to unprivileged users, or error messages.
   - `dmesg` / `syslog(2)` requires `CAP_SYSLOG` (when `dmesg_restrict = 1`).

---

## 7. Canonical `-EFAULT` & Errno Precedence

To match Linux UABI conformance suites (gVisor, LTP, musl `libc-test`):

1. **Zero-Length Operations (`read`/`write` with `count == 0`):** Follow exact Linux syscall semantics — e.g., `read(fd, bad_ptr, 0)` validates `fd` first (`-EBADF`) and may return `0` without faulting, whereas `stat(NULL, &buf)` returns `-EFAULT`.
2. **Bad FD / Flag Validation Before Copy-Out:** Validate `fd` (`-EBADF`), invalid flags (`-EINVAL`), and permission checks (`-EPERM`/`-EACCES`) before writing output structs to userspace, EXCEPT where Linux specifies input-struct copy-in first (`-EFAULT` if input pointer is unreadable).
3. **Partial vs Atomic Failure:**
   - Stream I/O (`read`, `write`, `getdents64`) that successfully transfers `N > 0` bytes before faulting on byte `N` returns `N` (short transfer); if it faults on byte `0`, it returns `-EFAULT`.
   - Structured syscalls (`stat`, `clock_gettime`, `uname`, `rt_sigaction`, `futex`, `ioctl`) are atomic with respect to `-EFAULT` (any copy fault returns `-EFAULT = -14i64`).
