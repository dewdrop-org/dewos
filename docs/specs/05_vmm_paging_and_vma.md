# SPEC-05: Virtual Memory Manager, Paging, VMAs, CoW, & Uaccess (`20_mm`)

---

## 1. Subsystem ID, Layer, & Dependencies

| Attribute | Value |
| --- | --- |
| **Spec ID** | `SPEC-05` |
| **Subsystem Name** | Hardware Paging, `AddressSpace`, VMA Interval Tree, `mmap` Family, CoW `#PF`, TLB Shootdown, Page Cache, & `uaccess` |
| **Monotonic Layer** | `20_mm` (`layer_id = 20`) |
| **Symbol Prefix(es)** | `vmm_`, `vma_`, `pte_`, `uaccess_`, `pcache_`, `shm_` |
| **Roadmap Milestone(s)** | `M1` (higher-half paging, `AddressSpace`, VMA tree, `#PF` demand-zero, `uaccess`), `M5` (full `mmap`/`mprotect`/`mremap`/`brk`/`madvise`/`msync`/`mincore`/`mlock`, CoW, TLB shootdown, page cache & shm) |
| **Allowed Callee Layers** | `00_uabi`, `05_core_math`, `10_arch`, `15_sync`, `20_mm` (file-backed page-fault read/writeback invokes registered VFS pager hooks `VmmFileOps` installed by `50_fs` to maintain monotonic layering!) |
| **Owned Files (Zone 1 — Pure Core)** | `kernel/05_core_math/pte_model.dew`, `kernel/05_core_math/interval_tree.dew`, `kernel/05_core_math/uaccess_math.dew`, `kernel/05_core_math/proofs/vmm_proofs.dew` |
| **Owned Files (Zone 2 — Audited Unsafe)** | `kernel/10_arch/x86_64/paging.dew`, `kernel/10_arch/riscv64/paging.dew`, `kernel/10_arch/aarch64/paging.dew`, `kernel/20_mm/{address_space,vma,mmap_ops,page_fault,tlb_shootdown,uaccess,page_cache,shm}.dew` |
| **Owned Files (Zone 3 — Minimal Assembly)** | `kernel/10_arch/<isa>/uaccess.S` (budget accounted in `SPEC-03`) |
| **Unsafe / Assembly LOC Budget** | Zone 2 `unsafe <= 320 LOC` across `paging.dew`, `tlb_shootdown.dew`, `uaccess.dew` |

### Architectural Responsibility & Non-Goals
- **Owns:** Pure x86-64 4-level PML4 and RV64 Sv39/Sv48 (and AArch64 4-level) PTE bitfield models and walk indices; kernel higher-half + HHDM + `vmalloc` + guarded kernel stacks (`16 KiB + 4 KiB` unmapped guard page); per-process `AddressSpace` with non-overlapping VMA interval tree; full Linux virtual memory syscalls (`mmap`, `munmap`, `mprotect`, `mremap`, `brk`, `madvise`, `msync`, `mincore`, `mlock`/`munlock`/`mlockall`/`munlockall`); demand-zero, file-backed, and Copy-on-Write (CoW) page fault resolution; SMP TLB shootdown IPIs; safe `UserPtr<T>` validation (`uaccess_access_ok`) and `.dew_extable` copy-once helpers; unified file page cache (`pcache_*`) and POSIX/SysV shared memory (`shm_*`).
- **Does NOT Own:** Physical frame allocation (`SPEC-04`), filesystem inode/dentry trees (`50_fs`), or `SIGSEGV`/`SIGBUS` delivery (`SPEC-08`; VMM returns fault outcome `VmmFaultResult` to trap dispatcher).

---

## 2. Linux UABI Contract

### 2.1 Syscalls & Entrypoints
| Syscall | `x86_64` NR | `asm-generic` NR | Signature | Key Semantics |
| --- | --- | --- | --- | --- |
| `mmap` | `9` | `222` | `(addr, len, prot, flags, fd, off) -> I64` | Page-aligned VA or `-ERRNO`; `off` must be page-aligned |
| `mprotect` | `10` | `226` | `(addr, len, prot) -> I64` | Splits VMAs at boundaries, updates PTEs + TLB shootdown |
| `munmap` | `11` | `215` | `(addr, len) -> I64` | Unmaps partial/whole VMAs, frees pages, TLB shootdown |
| `brk` | `12` | `214` | `(addr) -> I64` | Returns current/new program break (never `-ERRNO` on failure; returns unchanged `cur_brk`!) |
| `mremap` | `25` | `216` | `(old_addr, old_len, new_len, flags, new_addr) -> I64` | Shrink/grow/move VMA (`MREMAP_MAYMOVE`, `MREMAP_FIXED`, `MREMAP_DONTUNMAP`) |
| `msync` | `26` | `227` | `(addr, len, flags) -> I64` | `MS_SYNC` / `MS_ASYNC` / `MS_INVALIDATE` (`MS_SYNC \| MS_ASYNC` -> `-EINVAL`) |
| `mincore` | `27` | `232` | `(addr, len, vec) -> I64` | Writes 1 bit/page residency into user `vec` |
| `madvise` | `28` | `233` | `(addr, len, advice) -> I64` | `MADV_NORMAL`, `RANDOM`, `SEQUENTIAL`, `WILLNEED`, `DONTNEED` (zaps anon pages to demand-zero!), `FREE`, `DONTFORK`, `DOFORK` |
| `mlock` / `munlock` | `149`/`150` | `228`/`229` | `(addr, len) -> I64` | Sets/clears `VMA_LOCKED`, prefaults pages, respects `RLIMIT_MEMLOCK` |
| `mlockall` / `munlockall` | `151`/`152` | `230`/`231` | `(flags) -> I64` | `MCL_CURRENT`, `MCL_FUTURE`, `MCL_ONFAULT` |
| `shmget`/`shmat`/`shmdt`/`shmctl` | `29`/`30`/`67`/`31` | `194`/`196`/`197`/`195` | SysV shared memory segments | Shared `ShmObject` pages mapped into multiple `AddressSpace`s |

### 2.2 Errno Precedence Order (`mmap`)
1. `len == 0` -> `-EINVAL`.
2. `(off & 4095) != 0` or `off < 0` or `off + align_up(len)` overflows `I64` -> `-EINVAL` / `-EOVERFLOW`.
3. Sharing type invalid: neither `MAP_PRIVATE` nor `MAP_SHARED` (nor `MAP_SHARED_VALIDATE`), or both `MAP_PRIVATE | MAP_SHARED` -> `-EINVAL`.
4. `MAP_SHARED_VALIDATE` with unknown flag bits -> `-EOPNOTSUPP`.
5. `MAP_FIXED` / `MAP_FIXED_NOREPLACE`: `(addr & 4095) != 0` or `addr < MMAP_MIN_ADDR` (unless `CAP_SYS_RAWIO`) or `addr + align_up(len) > USER_VA_LIMIT` -> `-EINVAL` (`-EPERM` for `< MMAP_MIN_ADDR`); if `MAP_FIXED_NOREPLACE` overlaps existing VMA -> `-EEXIST`.
6. Non-`MAP_ANONYMOUS`: bad `fd` -> `-EBADF`; unmappable fd (pipe/socket/dir) -> `-ENODEV`/`-EACCES`; file not opened for read -> `-EACCES`; `MAP_SHARED` + `PROT_WRITE` on read-only or `O_APPEND`-only fd -> `-EACCES`.
7. No free VA gap or PMM/VMA allocation failure -> `-ENOMEM`.

### 2.3 Canonical User Boundary & `uaccess` Contract
- `USER_VA_MIN = 0x0000_0000_0001_0000u64` (64 KiB null guard)
- `USER_VA_MAX_X64 = 0x0000_7FFF_FFFF_F000u64` (128 TiB - 4 KiB)
- `USER_VA_MAX_RV64_SV39 = 0x0000_003F_FFFF_F000u64` (256 GiB - 4 KiB)
- `uaccess_access_ok(ptr, len)`: `len == 0 || (ptr <= USER_VA_MAX && len <= USER_VA_MAX - ptr)` (overflow-free!).
- **Copy-once TOCTOU rule:** Kernel NEVER reads a user struct field twice through `UserPtr<T>`; always copies once into a kernel stack/slab struct via `uaccess_copy_from_user`, validates the kernel copy, and zeroes every kernel output struct before `uaccess_copy_to_user`.

---

## 3. Zone-1 Pure-Core Design (`kernel/05_core_math/`)

### 3.1 Pure PTE & Page-Table Walk Model (`kernel/05_core_math/pte_model.dew`)
- **x86-64 4-level (PML4 -> PDPT -> PD -> PT):**
  - `cm_x64_va_indices(va: U64) -> [U16; 4]`: extracts 9-bit indices `[39..47]`, `[30..38]`, `[21..29]`, `[12..20]` (`returns` each `< 512u16`).
  - `cm_x64_pte_encode(frame: FrameId, flags: PteFlags) -> U64`: encodes `P`, `RW`, `US`, `PWT`, `PCD`, `A`, `D`, `G`, `NX` (bit 63), and 40-bit physical PFN `[12..51]`. Enforces **kernel W^X**: `!(flags.write && flags.exec && !flags.user)`!
  - `cm_x64_pte_decode_frame(pte: U64) -> FrameId`: masks `[12..51] >> 12`.
- **RV64 Sv39 (L2 -> L1 -> L0, 39-bit canonical):**
  - `cm_rv64_sv39_indices(va: U64) -> [U16; 3]`: extracts `[30..38]`, `[21..29]`, `[12..20]` (`< 512u16`).
  - `cm_rv64_pte_encode(frame: FrameId, flags: PteFlags) -> U64`: sets `V`, `R`, `W`, `X`, `U`, `G`, `A`, `D`, PPN `[10..53]`. Hardware rule enforced by `requires`: `!(flags.write && !flags.read)` (RV64 `W=1, R=0` is reserved!).

### 3.2 Verified VMA Interval Tree (`kernel/05_core_math/interval_tree.dew`)
Static-capacity / slab-backed red-black or sorted gap-augmented interval tree storing non-overlapping half-open intervals `[start, end)`:
```dew
pub const VMA_READ: U32      = 0x01u32
pub const VMA_WRITE: U32     = 0x02u32
pub const VMA_EXEC: U32      = 0x04u32
pub const VMA_SHARED: U32    = 0x08u32
pub const VMA_GROWSDOWN: U32 = 0x10u32
pub const VMA_LOCKED: U32    = 0x20u32
pub const VMA_DONTFORK: U32  = 0x40u32
pub const VMA_COW: U32       = 0x80u32

#repr(C)
pub struct VmaRegion {
    start: U64        // Page-aligned, >= USER_VA_MIN
    end: U64          // Page-aligned, > start, <= USER_VA_MAX
    flags: U32
    backing: U32      // ANON=0, FILE=1, SHM=2, VDSO=3
    file_off: U64     // Page-aligned byte offset into backing object
    backing_id: U64   // Inode/ShmObject handle
}
```
Pure verified operations:
- `cm_vma_overlaps(a_start, a_end, b_start, b_end) -> Bool` (`a_start < b_end && b_start < a_end`)
- `cm_vma_lookup(tree, va)` -> `Option<VmaId>`
- `cm_vma_find_free_gap(tree, hint, len, min_va, max_va)` -> `Option<U64>` (top-down Linux mmap allocator with ASLR offset support)
- `cm_vma_split(vma, split_va)` -> `(VmaRegion, VmaRegion)` (exact preservation of `file_off + (split_va - vma.start)`)
- `cm_vma_can_merge(left, right)` -> `Bool` (adjacent `left.end == right.start`, identical `flags`/`backing`/`backing_id`, contiguous `file_off`)

---

## 4. Zone-2/3 Unsafe Shell & Hardware Interface

### 4.1 Hardware Page-Table Walkers (`10_arch/<isa>/paging.dew`)
- Uses `PageAddr` / `FrameId` + HHDM offset (`phys_to_hhdm(p: PageAddr) -> VirtAddr`) to read/write 512-entry `U64` page-table pages without temporary kmap windows.
- `arch_pt_map_page(root: PageAddr, va: VirtAddr, frame: FrameId, flags: PteFlags) -> I64`: allocates intermediate PT pages via `pmm_alloc_zeroed_page` (returning `-ENOMEM` cleanly on exhaustion without leaking newly allocated intermediate tables if upper level fails!).
- `arch_pt_unmap_page(root: PageAddr, va: VirtAddr) -> Option<FrameId>`: clears leaf PTE, returns previously mapped `FrameId` (caller decrements `mapcount` and `pmm_page_put` **after** TLB shootdown completes!).
- `arch_pt_clone_cow(src_root: PageAddr, dst_root: PageAddr, vma: Ref<VmaRegion>) -> I64`: for `MAP_PRIVATE` VMAs during `fork()`, marks writable leaf PTEs read-only (`RW=0`, software `PTE_COW=1`) in **both** parent and child, increments `PageMeta.refcount` & `mapcount`, and schedules TLB shootdown on parent's active CPUs.

### 4.2 Page-Fault Handler (`kernel/20_mm/page_fault.dew`)
Called from `ArchTrapHooks.on_page_fault(fault_va, pc, fault_flags)`:
1. If kernel fault with `pc` in `.dew_extable` -> try VMA resolution first if `fault_va` is in user range (so `uaccess` into a valid demand-zero or CoW user page succeeds just like Linux!), else apply `.dew_extable` fixup -> `-EFAULT`.
2. Acquire `aspace.mmap_lock` read (`RANK_20`). Lookup `vma` containing `fault_va` (if miss and next VMA has `VMA_GROWSDOWN` within `RLIMIT_STACK`, expand stack VMA under write lock). If still no VMA -> `VmmFaultResult::SigSegv(SEGV_MAPERR)`.
3. Check permission (`write` requires `VMA_WRITE`, `exec` requires `VMA_EXEC`, `read` requires `VMA_READ`). Violation -> `VmmFaultResult::SigSegv(SEGV_ACCERR)`.
4. Acquire `aspace.pt_lock` (`RANK_50`):
   - **Demand-zero anonymous:** allocate zeroed frame via `pmm_alloc_zeroed_page` (OOM -> `VmmFaultResult::Oom`), install PTE with VMA permissions, `mapcount = 1`.
   - **Copy-on-Write (`PTE_COW` write fault):** check `meta.refcount`:
     - If `refcount == 1` (sole remaining owner!): simply restore `RW=1`, clear `PTE_COW`, `arch_tlb_flush_page(fault_va)` — zero copy!
     - If `refcount > 1`: allocate fresh page, copy 4096 bytes from old frame, atomically swap PTE to new frame with `RW=1`, `arch_tlb_flush_page(fault_va)` (+ SMP shootdown if `aspace` active on >1 CPU), decrement old `mapcount` and `pmm_page_put(old_frame)`.
   - **File-backed (`VMA_FILE`):** lookup/populate `pcache_get_page(inode, page_idx)`; if `file_off >= inode_size`, return `VmmFaultResult::SigBus(BUS_ADRERR)`! For `MAP_PRIVATE` write, install CoW copy; for `MAP_SHARED` write, mark page `PAGE_FLAG_DIRTY`.

### 4.3 SMP TLB Shootdown (`kernel/20_mm/tlb_shootdown.dew`)
- Tracks `aspace.active_cpus: AtomicU64` (CPU bitmask running this `AddressSpace`).
- When unmapping or reducing permissions (`munmap`, `mprotect`, `mremap`, `fork` CoW downgrade):
  1. Update PTE(s) under `pt_lock`.
  2. Flush local CPU (`invlpg` / `sfence.vma` for `<= 32` pages, else full flush).
  3. Compute `remote_mask = active_cpus & ~(1 << self_cpu)`. If non-zero: acquire `TLB_SHOOTDOWN_LOCK` (`RANK_85`), populate mailbox `(aspace_id, start_va, page_count)`, set `ack_pending = popcount(remote_mask)`, send `IPI_TLB_SHOOTDOWN` (`x86-64` vector `241` / `RV64` `sbi_rfence_remote_sfence_vma`), spin (`arch_cpu_pause()`) until `ack_pending == 0`.
  4. **CRITICAL ORDERING:** Never call `pmm_page_put` (which could recycle a page to another process!) until AFTER step 3 completes!

### 4.4 Safe `uaccess` Layer (`kernel/20_mm/uaccess.dew`)
- `uaccess_copy_from_user<T>(dst: MutPtr<T>, src: UserPtr<T>) -> I64`
- `uaccess_copy_to_user<T>(dst: UserPtr<T>, src: Ptr<T>) -> I64`
- `uaccess_copy_bytes_from_user(dst: MutPtr<U8>, src: UserPtr<U8>, len: USize) -> I64`
- `uaccess_copy_cstr_from_user(dst: MutPtr<U8>, max_len: USize, src: UserPtr<U8>) -> I64` (bounded by `max_len`, returns length or `-EFAULT` / `-ENAMETOOLONG`, always NUL-terminates).
- Every function calls `uaccess_access_ok(user_ptr_raw(src), len)` first, then delegates to `.dew_extable`-instrumented `arch_uaccess_raw_copy` (`uaccess.S`).

---

## 5. Concurrency, Lock Ranks, & IRQ Matrix

| Lock Symbol | Primitive Type | Rank | Protects | Allowed Contexts |
| --- | --- | --- | --- | --- |
| `aspace.mmap_lock` | `RwSem<VmaTree>` | `RANK_20` | VMA interval tree, `brk`, `mlock` state | Task (preemptible, IRQs enabled) |
| `PAGE_CACHE_LOCK` / `SHM_LOCK` | `IrqSpinLock` | `RANK_45` | Radix tree of `(inode, page_idx) -> FrameId`, SysV SHM table | Task |
| `aspace.pt_lock` | `IrqSpinLock` | `RANK_50` | Hardware page tables of `aspace` | Task (never HardIRQ) |
| `TLB_SHOOTDOWN_LOCK` | `IrqSpinLock` | `RANK_85` | Cross-CPU shootdown mailbox | Task (IRQs on before wait, or polling IPI) |

- **Deadlock Prevention on IPI Shootdown:** To avoid AB-BA deadlock when two CPUs simultaneously send TLB shootdown IPIs with IRQs off, `TLB_SHOOTDOWN_LOCK` (`RANK_85`) is acquired with IRQs **enabled** (or polls incoming shootdowns while waiting via `trylock` + local service loop) so neither CPU ever starves the other's IPI!
- **Lock Rank Chain:** `mmap_lock (20)` -> `PAGE_CACHE_LOCK (45)` -> `pt_lock (50)` -> `PMM_BUDDY_LOCK (75)` -> `TLB_SHOOTDOWN_LOCK (85)`. Strictly monotonic!

---

## 6. Hardened `--prove-strict` Obligations Table (`P1`–`P4`)

| Obligation ID | Target Function / Lemma | Tier | `K_CORE` Contract / Theorem Statement | Loop Variant / Proof Technique |
| --- | --- | --- | --- | --- |
| `PO-05-01` | `cm_uaccess_access_ok` | `P2` | `returns(ok => ok == (len == 0 || (addr <= USER_VA_MAX && len <= USER_VA_MAX - addr)))` | Overflow-free bounds contract |
| `PO-05-02` | `proof_uaccess_no_kernel_overlap` | `P4` | `forall addr, len: access_ok(addr, len) && len > 0 => addr + len <= USER_VA_MAX < KERNEL_VA_MIN` | Universal `bv_decide` lemma in `vmm_proofs.dew` |
| `PO-05-03` | `cm_x64_va_indices` / `cm_rv64_sv39_indices` | `P2` | Every returned level index `idx < 512u16` | Shift/mask interval (elides 512-entry bounds checks in Pass D!) |
| `PO-05-04` | `cm_x64_pte_encode` / `cm_rv64_pte_encode` | `P2` | Enforces kernel W^X (`!(W && X && !U)`) and RV64 `!(!R && W)` plus lossless `FrameId` roundtrip | `bv_decide` bitfield contract |
| `PO-05-05` | `proof_vma_tree_disjoint` | `P4` | Insertion, split, and merge preserve `forall i < j: vma[i].end <= vma[j].start` and page alignment | Universal invariant lemma in `vmm_proofs.dew` |
| `PO-05-06` | `cm_vma_find_free_gap` | `P3` | Loop `invariant` + `decreases` proving termination and returned `[va, va+len)` disjoint from all existing VMAs | Bounded VMA walk termination |
| `PO-05-07` | `cm_vma_split` | `P2` | `left.start == orig.start && left.end == split_va && right.start == split_va && right.end == orig.end && right.file_off == orig.file_off + (split_va - orig.start)` | Exact algebraic postcondition |

---

## 7. Adversarial Edge Cases & Failure Modes

| # | Attack / Edge Case | Trigger | Required Kernel Behavior | Verified By |
| --- | --- | --- | --- | --- |
| 1 | Integer wrap in `uaccess` (`addr = 0x7FFF_FFFF_F000, len = 0x2000`) | User passes wrapping `(ptr, len)` to `write`/`read` | `cm_uaccess_access_ok` uses subtraction `len <= USER_VA_MAX - addr`, rejects with `-EFAULT` | `PO-05-01`, `PO-05-02` |
| 2 | `MAP_FIXED` at `0x0` (null-deref exploit) | Unprivileged user calls `mmap(0, 4096, ..., MAP_FIXED, ...)` | Rejected with `-EPERM` (`addr < USER_VA_MIN`) | `test_vmm.dew` |
| 3 | Concurrent CoW fault + `munmap` / `fork` race | Thread A writes CoW page while Thread B `munmap`s or `fork`s | `mmap_lock` + `pt_lock` + post-shootdown `pmm_page_put` prevents UAF or stale writable TLB | `sim_vmm.dew` + `kselftest/mm` |
| 4 | Truncated file `mmap` access | File truncated to 0 bytes after `mmap`, user touches page 0 | Page-fault handler checks `file_off >= inode_size` -> delivers `SIGBUS` (`BUS_ADRERR`), never reads stale disk/RAM | `gVisor mmap_test` |
| 5 | `mremap` overlapping self or overflowing VA space | `mremap(a, 8192, 0xFFFF_FFFF_FFFF_F000, ...)` | Checked addition rejects with `-ENOMEM`/`-EINVAL` before mutating VMAs | `gVisor mremap_test` |
| 6 | TOCTOU double-fetch on `UserPtr<T>` | Malicious thread mutates user struct concurrently during syscall | Every syscall copies user struct once via `uaccess_copy_from_user` and validates kernel copy | `just audit-unsafe` + `SPEC-05` |

---

## 8. Multi-Tier & Upstream Test Matrix

### 8.1 Tier 0 — Host-Native Pure-Core Tests (`just test-unit`)
- `tests/unit/test_pte_model.dew`: x86-64 and Sv39 index extraction, W^X rejection, PTE encode/decode roundtrip across full physical address space.
- `tests/unit/test_interval_tree.dew`: Insert, overlap rejection, split (left/middle/right), merge, `MAP_FIXED` punch-hole, `find_free_gap` under heavy fragmentation, `uaccess_access_ok` wraparound boundaries.

### 8.2 Tier 1 — Simulated-Hardware Tests (`just test-sim`)
- `tests/sim/sim_vmm.dew`: Full 4-level x86-64 + 3-level Sv39 simulated page-table walks backed by simulated PMM buddy; simulates `fork()` CoW clone + write fault (both `refcount > 1` copy and `refcount == 1` zero-copy upgrade!), `mprotect` splitting, `munmap` page conservation (`free_frames` returns to 100%).

### 8.3 Tier 2 — QEMU Multi-Arch Selftests (`just test-qemu`)
- Higher-half VMM switch (removes low identity map on x86-64, enables Sv39 on RV64), verifies W^X (writing `.rodata` faults, executing `.data` faults), verifies SMEP/SMAP/SUM enforcement, demand-zero & CoW page fault selftests, SMP TLB shootdown across 2+ vCPUs.

### 8.4 Tier 3 — Upstream Conformance Ratchet (`tests/upstream/`)
- **Linux `kselftest/mm`:** `cow`, `mremap_test`, `mremap_dontunmap`, `map_fixed_noreplace`, `mlock2-tests`, `protection_keys` (subset), `va_high_addr_switch` (M5+).
- **LTP `mm` / `syscalls`:** `mmap01..20`, `mprotect01..05`, `munmap01..03`, `mremap01..06`, `brk01..02`, `madvise01..11`, `mincore01..04`, `mlock01..05`, `msync01..04`, `shmget01..06`, `shmat01..04` (M5+).
- **gVisor `syscall_test`:** `mmap_test`, `mremap_test`, `brk_test`, `mincore_test`, `msync_test`, `mlock_test`, `shm_test` (M5+).

---

## 9. Exit Gate Checklist

- [ ] `just check-layers` passes (`20_mm` never calls `30..90` statically; file pager via `VmmFileOps`).
- [ ] `just prove-strict` & `just audit-proofs` pass 100% including `PO-05-01..07` with 0 `assume`.
- [ ] `just audit-unsafe` confirms 5-part `// SAFETY:` comments and zero direct `UserPtr<T>` dereferences.
- [ ] `just audit-locks` confirms `mmap_lock (20) < PAGE_CACHE (45) < pt_lock (50) < PMM_BUDDY (75) < TLB_SHOOTDOWN (85)`.
- [ ] `just test-unit` and `just test-sim` pass 100% with exact frame conservation across CoW/munmap cycles.
- [ ] `just test-qemu` passes W^X, SMEP/SMAP/SUM, CoW, and SMP TLB shootdown selftests on `x86_64` and `riscv64`.
- [ ] Tier-3 `kselftest/mm` and gVisor `mmap_test`/`mremap_test`/`brk_test` pass in M5.
