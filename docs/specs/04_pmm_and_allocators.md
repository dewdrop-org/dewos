# SPEC-04: Physical Memory Manager (Buddy), `PageMeta`, & Kernel Slab (`20_mm`)

---

## 1. Subsystem ID, Layer, & Dependencies

| Attribute | Value |
| --- | --- |
| **Spec ID** | `SPEC-04` |
| **Subsystem Name** | Boot Memmap Normalization, PMM Buddy Allocator, `PageMeta`, & Kernel Slab |
| **Monotonic Layer** | `20_mm` (`layer_id = 20`) |
| **Symbol Prefix(es)** | `pmm_`, `slab_`, `memmap_` |
| **Roadmap Milestone(s)** | `M1` (memmap normalization, buddy orders 0..10, `PageMeta` refcounts, slab 16B..8KiB, OOM handling) |
| **Allowed Callee Layers** | `00_uabi`, `05_core_math`, `10_arch`, `15_sync`, `20_mm` |
| **Owned Files (Zone 1 — Pure Core)** | `kernel/05_core_math/memmap_norm.dew`, `kernel/05_core_math/buddy_math.dew`, `kernel/05_core_math/slab_math.dew`, `kernel/05_core_math/proofs/pmm_proofs.dew` |
| **Owned Files (Zone 2 — Audited Unsafe)** | `kernel/20_mm/memmap.dew`, `kernel/20_mm/pmm_buddy.dew`, `kernel/20_mm/page_meta.dew`, `kernel/20_mm/slab.dew` |
| **Owned Files (Zone 3 — Minimal Assembly)** | None (`0 LOC`) |
| **Unsafe / Assembly LOC Budget** | Zone 2 `unsafe <= 220 LOC` across `20_mm/{pmm_buddy,page_meta,slab}.dew`; Zone 3 `0 LOC` |

### Architectural Responsibility & Non-Goals
- **Owns:** Normalizing firmware memory maps (x86-64 E820 / PVH / Multiboot2 / UEFI, RV64/AArch64 FDT `/memory` + `/reserved-memory`) into sorted, non-overlapping, page-aligned usable RAM spans; carving out kernel image, initrd, DTB/ACPI, and `PageMeta[]` backing memory; managing physical 4 KiB page frames via a verified binary Buddy Allocator (`PMM_MAX_ORDER = 10`, `4 KiB .. 4 MiB`); per-frame `PageMeta` metadata (refcount, mapcount, flags, slab/page-cache link); fixed size-class Kernel Slab Allocator (`16B, 32B, 64B, 128B, 256B, 512B, 1024B, 2048B, 4096B, 8192B`) with zero hidden heap allocations; and deterministic OOM (`Option::None` -> `-ENOMEM`) failure propagation.
- **Does NOT Own:** Virtual address spaces, hardware page tables, VMAs, page faults, or userspace `mmap` (`SPEC-05`), nor `Array<T>` / `String` runtime allocations (strictly banned in kernel runtime).

---

## 2. Linux UABI Contract

PMM and Slab expose no direct syscalls, but enforce critical Linux UABI contracts observable by userspace:
1. **Strict `-ENOMEM` on Exhaustion:** Every allocation path (`pmm_alloc_pages`, `pmm_alloc_zeroed_page`, `slab_alloc`) returns `Option<PageAddr>` / `Option<VirtAddr>` (`Option::None` on exhaustion) — **never panics on OOM** when servicing userspace syscalls (`mmap`, `brk`, `clone`, `pipe`, `write`, `socket`). Callers propagate `-ENOMEM` cleanly.
2. **Zero Information Leak Across Processes:** Every physical page allocated for userspace (`pmm_alloc_zeroed_page`) MUST be zeroed before mapping into any user `AddressSpace`. Freed slab objects can optionally be poisoned (`0x6B`) in debug builds (`-Fdebug-mm`).
3. **`/proc/meminfo` & `sysinfo(2)` Counters:** Atomic counters maintained in `PmmStats`: `total_frames`, `free_frames`, `slab_reclaimable_frames`, `slab_unreclaimable_frames`, `page_cache_frames`, `shared_frames` (`totalram`, `freeram`, `bufferram`, `mem_unit = 4096`).
4. **DMA Contiguous Constraints:** `PMM_ZONE_DMA32` (`phys < 4 GiB`) separated from `PMM_ZONE_NORMAL` (`>= 4 GiB`) for 32-bit PCI/VirtIO DMA devices when needed.

---

## 3. Zone-1 Pure-Core Design (`kernel/05_core_math/`)

### 3.1 Boot Memmap Normalization (`kernel/05_core_math/memmap_norm.dew`)
Firmware memory maps routinely contain unsorted, overlapping, adjacent, unaligned, or conflicting regions (e.g., an E820 `USABLE` region overlapping `RESERVED` or kernel image `[__kernel_phys_start, __kernel_phys_end)`).
- **Precedence rule:** `RESERVED` / `KERNEL` / `INITRD` / `ACPI_RECLAIM` strictly overrides `USABLE`.
- **Page-alignment rounding (conservative!):**
  - `USABLE` regions round `start` **up** to `4096` (`align_up`) and `end` **down** to `4096` (`align_down`); drop if `aligned_start >= aligned_end`.
  - `RESERVED` / `KERNEL` regions round `start` **down** and `end` **up** so partial pages containing reserved data are never handed to the buddy allocator!
- **Output invariant (`memmap_is_normalized`):** Strictly sorted, pairwise disjoint (`r[i].end <= r[i+1].start`), non-empty (`start < end`), page-aligned (`(start & 4095) == 0 && (end & 4095) == 0`), coalesced adjacent usable spans.

### 3.2 Buddy Allocator Pure Math (`kernel/05_core_math/buddy_math.dew`)

```dew
pub const PMM_MAX_ORDER: U32 = 10u32   // Orders 0..10 => 4 KiB .. 4 MiB (1..1024 frames)
pub const PMM_NUM_ORDERS: U32 = 11u32

pub fn cm_buddy_block_frames(order: U32) -> U64 {
    requires(order <= PMM_MAX_ORDER)
    returns(r => r >= 1u64 && r <= 1024u64 && r == (1u64 << u64_from_u32(order)))
    1u64 << u64_from_u32(order)
}

pub fn cm_buddy_is_aligned(pfn: U64, order: U32) -> Bool {
    requires(order <= PMM_MAX_ORDER)
    returns(r => r == ((pfn & ((1u64 << u64_from_u32(order)) - 1u64)) == 0u64))
    (pfn & ((1u64 << u64_from_u32(order)) - 1u64)) == 0u64
}

pub fn cm_buddy_xor_pfn(pfn: U64, order: U32) -> U64 {
    requires(order <= PMM_MAX_ORDER && cm_buddy_is_aligned(pfn, order))
    returns(b => b != pfn && cm_buddy_is_aligned(b, order))
    pfn ^ (1u64 << u64_from_u32(order))
}

pub fn cm_buddy_parent_pfn(pfn: U64, order: U32) -> U64 {
    requires(order < PMM_MAX_ORDER && cm_buddy_is_aligned(pfn, order))
    returns(p => p <= pfn && cm_buddy_is_aligned(p, order + 1u32))
    pfn & !(1u64 << u64_from_u32(order))
}

pub fn cm_buddy_order_for_bytes(bytes: U64) -> Option<U32>
// Smallest order in 0..10 whose block size (4096 << order) >= bytes; None if > 4 MiB or 0
```

### 3.3 Slab Size-Class Pure Math (`kernel/05_core_math/slab_math.dew`)
10 power-of-two size classes (`index 0..9`): `16, 32, 64, 128, 256, 512, 1024, 2048, 4096, 8192` bytes.
- Classes `0..8` (`16B..4096B`): backed by order-0 (`4 KiB`) pages (`256, 128, 64, 32, 16, 8, 4, 2, 1` objects per slab).
- Class `9` (`8192B`): backed by order-1 (`8 KiB`) pages (`1` object per slab).
- `cm_slab_class_for_size(size: USize) -> Option<U32>`: returns `Some(cls)` with `cls < 10 && cm_slab_class_size(cls) >= size`, or `None` if `size == 0 || size > 8192`.
- `cm_slab_slot_offset(cls: U32, slot_idx: U32) -> USize`: `returns(off => off + obj_size <= slab_bytes && (off & (obj_size - 1)) == 0)`.
- `cm_slab_ptr_to_slot(slab_base: USize, ptr: USize, cls: U32) -> Option<U32>`: validates `ptr >= slab_base`, `ptr < slab_base + slab_bytes`, and exact alignment `((ptr - slab_base) & (obj_size - 1)) == 0` (catches misaligned/corrupt frees deterministically!).

### 3.4 `PageMeta` Per-Frame State Machine (`kernel/20_mm/page_meta.dew`)
Contiguous array of `#repr(C)` `PageMeta` (`32` bytes per 4 KiB frame => `0.78%` RAM overhead, allocated from largest normalized usable RAM span at boot and mapped via HHDM):
```dew
pub const PAGE_FLAG_RESERVED: U16  = 0x0001u16
pub const PAGE_FLAG_BUDDY_FREE: U16 = 0x0002u16
pub const PAGE_FLAG_SLAB: U16      = 0x0004u16
pub const PAGE_FLAG_ANON: U16      = 0x0008u16
pub const PAGE_FLAG_FILECACHE: U16 = 0x0010u16
pub const PAGE_FLAG_DIRTY: U16     = 0x0020u16
pub const PAGE_FLAG_LOCKED: U16    = 0x0040u16

#repr(C)
pub struct PageMeta {
    refcount: AtomicU32       // 0 = free/reserved; >= 1 = live owner(s)
    mapcount: AtomicU32       // Number of user PTEs mapping this frame (for CoW)
    flags: U16
    order: U8                 // Buddy order (0..10) when BUDDY_FREE or compound head
    slab_class: U8            // 0..9 when PAGE_FLAG_SLAB
    slab_inuse: U16           // Active object count in slab page
    slab_freelist_head: U16   // Embedded slot index (0xFFFF = full)
    next_pfn: U32             // Intrusive doubly-linked free list / partial slab list (0xFFFF_FFFF = NIL)
    prev_pfn: U32
    owner_tag: U64            // Page cache (inode_id << 32 | page_idx) or debug tag
}
```
Notice the zero-allocation intrusive design: free buddy blocks and partial slabs link via `next_pfn`/`prev_pfn` (`U32` indices into `PageMeta[]`, supporting up to `16 TiB` physical RAM!) with **zero dynamic memory allocation** and **zero pointer chasing into freed RAM** for buddy metadata.

---

## 4. Zone-2/3 Unsafe Shell & Hardware Interface

### 4.1 Zone-2 PMM Buddy Shell (`kernel/20_mm/pmm_buddy.dew`)
- Uses `PhysAddr`, `PageAddr`, `FrameId` from `stdlib/addr.dew` exclusively.
- Converts `FrameId` <-> `PageMeta` pointer via `pmm_meta_ptr(frame: FrameId) -> Option<MutPtr<PageMeta>>` guarded by `frame_id_raw(frame) < pmm_max_pfn`.
- **Allocation (`pmm_alloc_pages(order: U32, zone: U32) -> Option<PageAddr>`):**
  1. Validate `order <= PMM_MAX_ORDER`.
  2. Acquire `PMM_BUDDY_LOCK` (`RANK_75`, IRQs disabled).
  3. Find lowest `cur_order >= order` with non-empty `free_head[cur_order]`. If none -> release lock, return `Option::None`.
  4. Pop block `pfn`, clear `PAGE_FLAG_BUDDY_FREE`.
  5. Split loop (`while cur_order > order`, `decreases(cur_order - order)`): decrement `cur_order`, compute `buddy = cm_buddy_xor_pfn(pfn, cur_order)`, mark `buddy` `PAGE_FLAG_BUDDY_FREE` at `cur_order`, push onto `free_head[cur_order]`.
  6. Set head `refcount = 1`, `mapcount = 0`, `order = order`, update `free_frames -= (1 << order)`. Release lock; return `Some(frame_id_to_page(FrameId(pfn)))`.
- **Reference Counting (`pmm_page_get(frame)` / `pmm_page_put(frame)`):**
  - `pmm_page_get`: atomic CAS loop asserting `old >= 1` (catches use-after-free resurrection!).
  - `pmm_page_put`: `atomic_u32_fetch_sub(&meta.refcount, 1)` with `ORDER_ACQ_REL`; asserts `old >= 1` (catches double-free!); when `old == 1`, invokes `pmm_free_pages_internal(frame, order)` which coalesces upward while `order < PMM_MAX_ORDER` and `buddy_pfn < max_pfn` and `meta[buddy_pfn]` has `PAGE_FLAG_BUDDY_FREE && meta[buddy_pfn].order == order`.

### 4.2 Zone-2 Kernel Slab Shell (`kernel/20_mm/slab.dew`)
- 10 global caches `SLAB_CACHES[10]` (plus M6+ optional per-CPU magazine caches of 8 pointers per class to eliminate lock contention).
- Each slab page stores an intrusive free-slot index (`U16`, next free slot index stored at offset `0` of each free slot — every class is `>= 16B`, guaranteed `>= 2B`!).
- **Strict Double-Free & Bounds Detection:** Each slab page maintains a 256-bit (`[U64; 4]`) occupancy bitmap in a side header or `PageMeta` extension for classes `<= 128B` (or inline bitmap for `<= 256` slots) so `slab_free` verifies the slot was actually allocated before freeing; releasing an unallocated slot panics immediately in debug / logs + halts in hardened mode.
- When `slab_inuse` drops to `0` and cache already holds `>= 2` empty slabs, return the slab page cleanly to `pmm_free_pages`.

### 4.3 Mandatory 5-Part `// SAFETY:` Invariants
- `Validity/Bounds`: `pfn < pmm_max_pfn` checked via `pmm_meta_ptr`; HHDM address `HHDM_BASE + (pfn << 12)` is mapped RW+NX for all physical RAM below `max_pfn`.
- `Alignment`: `PageAddr` guarantees 4 KiB alignment (`page_addr_from_phys`); `cm_slab_slot_offset` proves `obj_size` alignment.
- `Aliasing`: `PMM_BUDDY_LOCK` (`RANK_75`) serializes buddy list mutations; `SLAB_CACHE_LOCK` (`RANK_70`) serializes slab partial/empty lists; `refcount == 1` guarantees unique ownership prior to reuse/zeroing.
- `Context`: `IrqSpinLock` disables local IRQs; never sleeps.
- `Proof`: `PO-04-01..07` prove buddy XOR involution, alignment preservation, non-overlap of split halves, and slab slot containment.

---

## 5. Concurrency, Lock Ranks, & IRQ Matrix

| Lock Symbol | Primitive Type | Rank | Protects | Allowed Contexts |
| --- | --- | --- | --- | --- |
| `SLAB_CACHE_LOCK[cls]` | `IrqSpinLock<SlabCache>` | `RANK_70` | Size-class `cls` partial/full/empty slab lists | Task, SoftIRQ, HardIRQ (`GFP_ATOMIC` only) |
| `PMM_BUDDY_LOCK` | `IrqSpinLock<BuddyZone>` | `RANK_75` | Buddy free lists `free_head[0..10]` & `PAGE_FLAG_BUDDY_FREE` | Task, SoftIRQ, HardIRQ |

- **Strict Ordering:** `SLAB_CACHE_LOCK (70)` -> `PMM_BUDDY_LOCK (75)` when slab refills from or releases pages to buddy. Buddy NEVER calls slab!
- **Atomic Refcounts:** `PageMeta.refcount` and `mapcount` use `ORDER_ACQ_REL` (`atomic_u32_fetch_add`/`fetch_sub`) so `pmm_page_get` / `pmm_page_put` on live shared pages (e.g., CoW faults) never acquire `PMM_BUDDY_LOCK` unless the count hits `0`.
- **NMI / `#DF`:** Allocation is **FORBIDDEN** in NMI and `#DF` contexts.

---

## 6. Hardened `--prove-strict` Obligations Table (`P1`–`P4`)

| Obligation ID | Target Function / Lemma | Tier | `K_CORE` Contract / Theorem Statement | Loop Variant / Proof Technique |
| --- | --- | --- | --- | --- |
| `PO-04-01` | `cm_buddy_xor_pfn` | `P2` | `requires(order <= 10 && cm_buddy_is_aligned(pfn, order))` `returns(b => b != pfn && cm_buddy_is_aligned(b, order))` | `bv_decide` / bitmask transfer |
| `PO-04-02` | `proof_buddy_xor_involution` | `P4` | `forall pfn, order <= 10: aligned(pfn, order) => xor(xor(pfn, order), order) == pfn` | Universal `bv_decide` lemma in `pmm_proofs.dew` |
| `PO-04-03` | `proof_buddy_split_disjoint_cover` | `P4` | Splitting aligned block `[p, p + 2^(o+1))` yields `[p, p + 2^o)` and `[p ^ 2^o, (p ^ 2^o) + 2^o)` which are strictly disjoint and partition the parent | Universal symbolic lemma in `pmm_proofs.dew` |
| `PO-04-04` | `cm_memmap_normalize` | `P3` | Loop `invariant` + `decreases` proving termination and output sortedness, page-alignment, and pairwise disjointness | Bounded sort/merge loop variant |
| `PO-04-05` | `cm_slab_class_for_size` | `P2` | `returns(Some(cls) => cls < 10 && size <= class_size(cls) && (cls == 0 || size > class_size(cls - 1)))` | Exact minimal power-of-two postcondition |
| `PO-04-06` | `cm_slab_slot_offset` | `P2` | `requires(cls < 10 && slot < slots_per_slab(cls))` `returns(off => off + class_size(cls) <= slab_bytes(cls))` | Interval `PF_ARITH_TRANSFER` (feeds Pass D bounds elision!) |
| `PO-04-07` | `proof_slab_slots_disjoint` | `P4` | `forall cls < 10, i != j < slots: [off(i), off(i)+sz)` disjoint from `[off(j), off(j)+sz)` | Universal lemma in `pmm_proofs.dew` |

---

## 7. Adversarial Edge Cases & Failure Modes

| # | Attack / Edge Case | Trigger | Required Kernel Behavior | Verified By |
| --- | --- | --- | --- | --- |
| 1 | Overlapping E820 / FDT usable & reserved regions | Malformed firmware map marks ACPI/kernel region also usable | `memmap_norm` subtracts all reserved/kernel/initrd spans conservatively (rounds reserved outward, usable inward) | `PO-04-04` + `test_pmm.dew` |
| 2 | Total RAM exhaustion (`mmap` / `fork` bomb) | Userspace allocates until `free_frames == 0` | `pmm_alloc_pages` & `slab_alloc` return `Option::None` -> syscalls return `-ENOMEM`; kernel stays alive | `sim_pmm.dew` + `test_qemu` |
| 3 | Double-free or misaligned slab free | Buggy driver frees same pointer twice or offset `+3` | `cm_slab_ptr_to_slot` + occupancy bitmap detects invalid/double free immediately without corrupting freelist | `test_slab.dew` |
| 4 | Max-order boundary coalescing (`pfn = 0` or `buddy_pfn >= max_pfn`) | Freeing last page of physical RAM whose XOR buddy lies outside RAM | `buddy_pfn < pmm_max_pfn` guard prevents OOB `PageMeta` access and leaves block uncoalesced | `sim_pmm.dew` |
| 5 | Allocation `size == 0` or `size > 8192` | Call to `slab_alloc(0)` or `slab_alloc(16384)` | `cm_slab_class_for_size` returns `Option::None`; callers use buddy for `> 8 KiB` | `PO-04-05` |
| 6 | Refcount overflow (`U32::MAX`) | Maliciously sharing one page `2^32` times via `mmap` | `pmm_page_get` checks `old < 0x7FFF_FFFFu32` and returns `Err(-ENOMEM)` before wrapping | `sim_pmm.dew` |

---

## 8. Multi-Tier & Upstream Test Matrix

### 8.1 Tier 0 — Host-Native Pure-Core & Property Tests (`just test-unit`)
- `tests/unit/test_pmm_math.dew`: Exhaustive buddy XOR/parent/split tests across orders `0..10`; memmap normalization with overlapping, unsorted, unaligned, zero-length, and reserved-over-usable cases; slab class & slot roundtrip across `0..16384`.

### 8.2 Tier 1 — Simulated-Hardware Tests (`just test-sim`)
- `tests/sim/sim_pmm_slab.dew`: Full in-memory simulated buddy + slab over a 16 MiB RAM buffer: allocate-to-exhaustion (verifies exact `free_frames == 0` and `None`), free in shuffled order (verifies 100% coalescing back to exact initial `free_frames` and max-order blocks!), CoW `page_get`/`page_put` refcount stress, slab alloc/free fragmentation & page return to buddy.

### 8.3 Tier 2 — QEMU Boot & Selftests (`just test-qemu`)
- Boots `x86_64` and `riscv64` with `-m 128M` and `-m 512M`, verifies memmap parse, allocates & zeroes 1000 pages across orders `0..6`, verifies every byte zeroed, frees all, asserts `free_frames` conserved to the exact frame, exercises all 10 slab classes.

### 8.4 Tier 3 — Upstream Conformance Ratchet (`tests/upstream/`)
- **LTP `mm`:** `oom01..03` (bounded `-ENOMEM` handling without kernel panic), `mmapstress01..04` (M5+).
- **gVisor `syscall_test`:** `sysinfo_test` (`/proc/meminfo` & `sysinfo` memory totals), `mmap_test` exhaustion subtests (M5+).

---

## 9. Exit Gate Checklist

- [ ] `just check-layers` passes (`20_mm` calls only `<= 20`).
- [ ] `just prove-strict` & `just audit-proofs` pass 100% including `PO-04-01..07` with 0 `assume`.
- [ ] `just audit-unsafe` confirms 5-part `// SAFETY:` comments and `<= 220` unsafe LOC.
- [ ] `just audit-locks` confirms `SLAB_CACHE_LOCK (70) < PMM_BUDDY_LOCK (75)` and 0 inversions.
- [ ] `just test-unit` and `just test-sim` pass 100% including 100% frame conservation under randomized alloc/free.
- [ ] `just test-qemu` passes buddy/slab conservation & OOM selftests on `x86_64` and `riscv64`.
