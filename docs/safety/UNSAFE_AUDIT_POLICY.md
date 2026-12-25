# DewOS Unsafe Code & Audit Policy (`UNSAFE_AUDIT_POLICY.md`)

**Status:** Binding engineering policy
**Mechanical Enforcement:** `tools/audit_unsafe.py` (`just audit-unsafe`)
**Applies to:** Every `unsafe { ... }` block, `unsafe fn`, `extern` assembly symbol call, and raw/volatile/atomic memory operation in `kernel/`

---

## 1. Core Principle

Dewdrop's safe subset guarantees memory safety, bounds checking, and type safety, whereas bare-metal kernels must perform a small set of inherently privileged operations (page-table writes, MMIO, DMA descriptors, raw slab/buddy frame pointers, hardware atomics, CSR/MSR access).

DewOS contains these risks with three strict rules:
1. **Isolate:** Keep all algorithms, validation, and bounds math in Zone 1 (0 `unsafe`). Zone 2 `unsafe` blocks are strictly **leaf operations** (ideally `<= 15 LOC` per block).
2. **Type-Separate:** Represent every address using the nominal transparent types from `stdlib/addr.dew` — never raw `U64`/`USize` integers in public APIs.
3. **Prove & Document:** Every `unsafe { ... }` block and `unsafe fn` MUST carry a machine-checked **5-field `// SAFETY:` block** tying the unsafe operation back to a formally verified Zone-1 precondition or hardware invariant.

---

## 2. Mandatory 5-Field `// SAFETY:` Template

Immediately preceding every `unsafe { ... }` block and every `unsafe fn` declaration (allowing only `#repr`/`#align`/`#section` attributes between the comment and `unsafe fn`), authors MUST write a structured comment containing **all five** exact field headers:

```dew
// SAFETY:
// 1. Validity/Bounds: <why the address/index/range is mapped, live, and within object/page bounds>
// 2. Alignment: <why addr % alignof::<T>() == 0 holds, or why an unaligned op is used>
// 3. Aliasing: <why no data race, mutable-alias hazard, or overlapping raw_mem_copy occurs>
// 4. Context: <required IRQ/preemption state and held lock rank(s) per LOCK_ORDERING.md>
// 5. Proof: <exact Zone-1 verified function, lemma, or hardware invariant establishing 1–4>
unsafe {
    ...
}
```

### Rules Enforced by `tools/audit_unsafe.py`
- All 5 numbered or unnumbered headers (`Validity/Bounds:`, `Alignment:`, `Aliasing:`, `Context:`, `Proof:`) MUST appear in the contiguous comment block immediately preceding `unsafe {` or `unsafe fn`.
- No field may be empty, `"TODO"`, `"TBD"`, `"N/A"`, or `"obvious"`. If alignment is `1` (`U8`), write `Alignment: U8 has alignment 1; any byte address is aligned.` If single-CPU early boot, write `Context: Early BSP boot before AP startup with IRQs masked (HARD_IRQ-equivalent single-core init).`
- For an `unsafe fn`, the `// SAFETY:` block documents the **caller preconditions**; every call site's `unsafe { ... }` block documents how **this caller** satisfies those exact preconditions.

### Compliant Example
```dew
pub fn vmm_write_pte_leaf(table_hhdm: VirtAddr, idx: USize, entry: U64) -> Unit {
    requires idx < 512usize;
    let byte_off = idx * 8usize;
    let slot_va = VirtAddr::add(table_hhdm, byte_off);
    // SAFETY:
    // 1. Validity/Bounds: table_hhdm points to a live, 4 KiB-mapped page-table frame owned by
    //    the locked AddressSpace; idx < 512 ensures byte_off + 8 <= 4096.
    // 2. Alignment: table_hhdm is 4096-byte aligned (PageAddr->HHDM) and idx * 8 is 8-byte aligned,
    //    satisfying alignof::<U64>() == 8 for atomic 64-bit PTE store.
    // 3. Aliasing: Caller holds exclusive MM_PTL_SPIN (RANK_60); concurrent hardware page-table
    //    walker performs atomic 64-bit loads, matched by atomic_store_u64(ORDER_RELEASE).
    // 4. Context: Thread or softirq context with MM_PTL_SPIN (RANK_60) held; non-sleeping.
    // 5. Proof: cm_pte_index_in_bounds(idx) and pte_encode_wx_exclusive(entry) in 05_core_math/pte_model.dew.
    unsafe {
        atomic_store_u64(VirtAddr::raw(slot_va), entry, ORDER_RELEASE);
    }
}
```

### Non-Compliant Examples (Automatically Rejected)
```dew
// REJECTED: Missing 5-field structure
// SAFETY: pointer is valid
unsafe { raw_write::<U64>(addr, val); }

// REJECTED: Placeholder text
// SAFETY:
// 1. Validity/Bounds: valid
// 2. Alignment: N/A
// 3. Aliasing: TODO
// 4. Context: kernel
// 5. Proof: none
unsafe { raw_write::<U64>(addr, val); }
```

---

## 3. Per-Layer Unsafe Budgets

`tools/audit_unsafe.py` enforces strict unsafe-block counts and unsafe LOC ceilings per kernel layer (`unsafe LOC / total layer LOC` and absolute block limits):

| Layer | Zone | Unsafe Allowed? | Max Unsafe Ratio | Max Single Block | Permitted Unsafe Operations |
| --- | --- | --- | --- | --- | --- |
| `00_uabi/` | Zone 1 | **NEVER (0%)** | **0.0%** (0 blocks) | 0 LOC | None. Pure `#repr(C)` structs, constants, ABI predicates only. |
| `05_core_math/` | Zone 1 | **NEVER (0%)** | **0.0%** (0 blocks) | 0 LOC | None. Pure verified algorithms, state machines, and `proofs/`. |
| `10_arch/<isa>/*.dew` | Zone 2 | Yes (leaf HAL) | `<= 25%` | `<= 20 LOC` | `OP_CPU_PRIV`, MSR/CSR/CPUID, GDT/IDT/TSS/PTE root writes, port I/O, per-CPU base, calling Zone-3 `.S` shims. |
| `10_arch/<isa>/*.S` | Zone 3 | Assembly TCB | `<= 450 LOC` (`riscv64`/`aarch64`), `<= 850 LOC` (`x86_64`) | N/A | Boot entry, trap/IRQ/syscall stubs, `context_switch`, FPU save/restore, `.dew_extable` `uaccess.S`. |
| `15_sync/` | Zone 2 | Yes (primitives) | `<= 20%` | `<= 15 LOC` | Hardware atomics/fences, IRQ flag save/restore, per-CPU `PerCpuPtr<T>` access, `klog` UART/SBI write. |
| `20_mm/` | Zone 2 | Yes (alloc/PTE) | `<= 15%` | `<= 15 LOC` | HHDM `PhysAddr <-> VirtAddr` conversion, PMM/slab raw slot access, page-table entry atomic R/W, calling `uaccess.S`. |
| `30_time/` | Zone 2 | Minimal | `<= 5%` | `<= 10 LOC` | Clocksource MMIO/TSC/cycle read, vDSO data-page atomic publish. |
| `40_sched/` | Zone 2 | Minimal | `<= 5%` | `<= 10 LOC` | Invoking `arch_context_switch`, kernel stack frame initialization, FPU state buffer pointer handoff. |
| `50_fs/` | Zone 2 | Near-zero | `<= 2%` | `<= 10 LOC` | Slab-backed inode/dentry intrusive node pointer dereference and page-cache frame copy helpers ONLY. |
| `60_drivers/` | Zone 2 | Yes (MMIO/DMA) | `<= 15%` | `<= 15 LOC` | `MmioPtr::read`/`write`, DMA ring descriptor access (`DmaAddr`), PCI ECAM MMIO. |
| `70_net/` | Zone 2 | Near-zero | `<= 2%` | `<= 10 LOC` | Zero-copy `skb` ring buffer handoff with VirtIO-Net/NIC DMA descriptors ONLY. |
| `80_security/` | Zone 2 | **0% target** | `<= 1%` | `<= 8 LOC` | Prefer 0 `unsafe`; only atomic credential pointer RCU publish if needed. |
| `85_syscall/` | Zone 2 | **0% target** | `<= 1%` | `<= 8 LOC` | Syscall dispatch MUST use safe wrappers (`uaccess_copy_from_user`, `uaccess_copy_to_user`); never raw derefs. |
| `90_init/` | Zone 2 | Minimal | `<= 5%` | `<= 10 LOC` | Boot-info handoff (`dtb_phys` / PVH / Multiboot2) and explicit Tier-2 selftest fault probes. |

> **Zone-3 Assembly Budget Rationale (`x86_64 <= 850` vs `riscv64/aarch64 <= 450`):** Unlike `riscv64` (OpenSBI hands off in 64-bit S-mode with a single `stvec` entry) and `aarch64` (firmware/QEMU hands off in 64-bit EL1 with `VBAR_EL1`), `x86_64` uniquely requires in Zone-3 assembly: 32-bit protected-mode -> 64-bit long-mode Multiboot2 bootstrap, GDT + 64-bit TSS with dedicated IST1–IST4 stacks (`#DF`/`#DB`/`NMI`/`#MC`), a 256-entry IDT stub table, paranoid `swapgs` entry/exit gating, CVE-2012-0217 canonical-return `sysretq` mitigation with `.dew_extable`, 4 KiB kernel W^X page tables, and SMAP-aware (`stac`/`clac`) 64-bit bulk `uaccess` copy loops.
>
> Any PR that exceeds a layer's budget MUST either refactor logic into Zone 1 (`05_core_math/`) or obtain an explicit architecture review sign-off updating the documented budget rationale.

---

## 4. Mandatory Nominal Address Domain Discipline (`stdlib/addr.dew`)

All kernel APIs MUST use the zero-overhead `pub opaque` types from `stdlib/addr.dew`:

| Domain Type | Backing | Direct Deref? | Permitted Construction / Conversion |
| --- | --- | --- | --- |
| `PhysAddr` | `U64` | **FORBIDDEN** | From boot memory map, `PageAddr::to_phys`, `FrameId::to_phys`, or `pmm_hhdm_to_phys`. Convert to kernel VA ONLY via `pmm_phys_to_hhdm(p)`. |
| `PageAddr` | `U64` | **FORBIDDEN** | Always 4 KiB-aligned (`raw & 4095 == 0`). Constructed ONLY via `PageAddr::from_phys`, `PhysAddr::align_down`, `PhysAddr::align_up`, or `FrameId::to_page`. |
| `FrameId` | `U64` | **FORBIDDEN** | 4 KiB physical frame index (`phys >> 12`). Verified `< pmm_total_frames()` before indexing frame metadata. |
| `VirtAddr` | `USize` | Only via `unsafe` `VirtAddr::as_ptr` / `as_mut_ptr` | Kernel virtual addresses only (higher-half HHDM, `vmalloc`, kernel image). NEVER hold an untrusted userspace address in `VirtAddr`. |
| `DmaAddr` | `U64` | **FORBIDDEN** | Bus/IOMMU address for hardware descriptors. Constructed ONLY by `drv_dma_map_page` / IOMMU mapper (never assume `DmaAddr == PhysAddr` outside verified identity-IOMMU path). |
| `UserPtr<T>` | `USize` | **ABSOLUTELY FORBIDDEN** | Constructed from syscall register arguments via `UserPtr::new`. Crosses kernel boundary EXCLUSIVELY via `uaccess_copy_from_user` / `uaccess_copy_to_user` / `uaccess_strncpy_from_user` (see [`UACCESS_AND_FAULT_MODEL.md`](UACCESS_AND_FAULT_MODEL.md)). |
| `MmioPtr<T>` | `USize` | Volatile + fence ONLY | Accessed EXCLUSIVELY via `MmioPtr::read` / `MmioPtr::write` (which wrap `raw_read_volatile`/`raw_write_volatile` + `memory_fence`). |
| `PerCpuPtr<T>` | `USize` | Per-CPU base only | Accessed ONLY with preemption disabled (or IRQ-off) via `sync_percpu_*` wrappers bound to `--per-hart=gs` (x86-64) or `--per-hart=tp` (RV64). |
| `Handle<T>` | `U32` | N/A (index/ID) | Validated against table bounds and generation before lookup. |

---

## 5. Prohibited Unsafe Patterns (Hard Rejections)

The following patterns are **unconditionally banned** in DewOS (`S0` or `S1` severity):

1. **Direct dereference or cast of `UserPtr<T>` / user integers:**
   - NEVER call `raw_read`, `raw_write`, `ptr_from_addr`, `mut_ptr_from_addr`, or `VirtAddr::new` on a value originating from a userspace register or user struct. Always keep it as `UserPtr<T>` and use `uaccess_*`.
2. **Uninitialized stack or padding leaks (`uninit` hazards):**
   - NEVER pass a `var x: T = uninit` or partially initialized `#repr(C)` struct to `uaccess_copy_to_user`, network `skb` transmit, or disk write.
   - ALWAYS initialize UABI output structs with `var out: T = zeroed;` before populating fields so implicit `#repr(C)` alignment padding is guaranteed zero.
3. **Aliased or overlapping `raw_mem_copy`:**
   - `raw_mem_copy(dst, src, n)` requires strictly disjoint `[dst, dst+n)` and `[src, src+n)`. If ranges can overlap (e.g., `memmove`, ring-buffer compaction, VMA/pipe shift), MUST use `raw_mem_move`.
4. **Non-volatile MMIO access:**
   - NEVER use `raw_read` / `raw_write` or ordinary pointer loads/stores on hardware device registers (DCE/reordering hazard). ALWAYS use `MmioPtr::read` / `MmioPtr::write`.
5. **Unaligned typed or atomic accesses:**
   - Regular `raw_read<T>`, `raw_write<T>`, and ALL `atomic_*` operations require `addr % alignof::<T>() == 0`. For `#repr(packed)` fields (ACPI, PCI, ext2/ext4, Ethernet/IP/TCP headers), MUST use `raw_read_unaligned` / `raw_write_unaligned` or pure-core byte decoding in `05_core_math/`.
6. **Stack pointer escape:**
   - NEVER store `addr_of(local)` / `addr_of_mut(local)` into a global, per-CPU slot, waitqueue node that outlives the function, or DMA descriptor after the stack frame returns.
7. **Unchecked `#non_zero` (`NonNull<T>`) or function-pointer zero construction:**
   - Constructing a `#non_zero` value or `fn(...) -> ...` from `0` is UB. Always branch-check `addr != 0usize` before constructing.
8. **Unsynchronized `static mut` access (data races):**
   - Direct unsynchronized read/write of `static mut` after AP/secondary-hart bring-up is UB. Wrap shared globals in `SpinLock<T>` / `Mutex<T>` / `Atomic*` or prove single-core early-init exclusivity in `Context:`.
9. **Mega `unsafe` blocks & mixed logic:**
   - NEVER wrap an entire function body or loop containing validation/branching logic in `unsafe { ... }`. Compute and validate indices/bounds outside `unsafe`, then wrap only the single minimal primitive operation.
10. **Calling unknown/sleepable functions inside `unsafe` while holding spinlocks or raw pointers:**
    - Re-entering subsystems while holding raw pointers risks invalidating backing slabs/pages (UAF) or violating lock order.

---

## 6. Code Review & Audit Checklist

Before approving or merging any PR that adds or modifies `unsafe`:

- [ ] Does `just audit-unsafe` pass with zero warnings and zero budget overruns?
- [ ] Could the logic inside `unsafe` be split so arithmetic, bounds checks, and state transitions move to Zone 1 (`05_core_math/`) with a P2+ `--prove-strict` contract?
- [ ] Does every `unsafe { ... }` and `unsafe fn` have all 5 `// SAFETY:` fields, and does field `5. Proof:` cite a real, existing, `--prove-strict`-verified function/lemma or exact hardware guarantee?
- [ ] Are all addresses typed with `stdlib/addr.dew` (`PhysAddr`, `PageAddr`, `FrameId`, `VirtAddr`, `DmaAddr`, `UserPtr<T>`, `MmioPtr<T>`, `PerCpuPtr<T>`)?
- [ ] Are all UABI/DMA/network output buffers zero-initialized (`zeroed`) before writing?
- [ ] Are all MMIO operations volatile + fenced (`MmioPtr::read`/`write`), and are all SMP shared accesses synchronized with proper C11/Dewdrop orderings (`ORDER_ACQUIRE`/`ORDER_RELEASE`/`ORDER_ACQ_REL`/`ORDER_SEQ_CST`)?
- [ ] Does the operation respect the execution context and lock rank documented in `Context:`?
