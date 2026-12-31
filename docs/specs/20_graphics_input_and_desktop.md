# Spec 20: Multi-Tier Graphics (VirtIO-GPU / CPU / VFIO-NVIDIA), Evdev Input, & Desktop IPC

> **Scope:** Defines DewOS's three-tier automatic-fallback graphics stack (**Tier 1:** Ring-3 VFIO/IOMMU `nvidia-open` GSP → **Tier 2:** VirtIO-GPU 3D/Venus Vulkan 1.3 → **Tier 3:** VirtIO-GPU 2D / Bochs VBE / UEFI GOP + CPU rendering) and specifies **Step 1 (Milestone M13a)** in full implementation detail so a multi-threaded Rust/Hayai or Wayland desktop boots cleanly on CPU + VirtIO-GPU 2D while establishing stable UABI boundaries for Steps 2 and 3.

---

## 1. Subsystem ID, Layer, & Dependencies

| Attribute | Value |
| --- | --- |
| **Spec ID** | `SPEC-20` |
| **Subsystem Name** | `graphics_input_and_desktop` |
| **Monotonic Layer** | Cross-cutting spec spanning `00_uabi`, `05_core_math`, `10_arch` (FPU/SIMD ctx + PAT WC), `20_mm` (`MAP_SHARED` & widened pools), `40_sched` (FPU task state & task slots), `50_fs` (`eventfd2`, `memfd_create` + seals), `60_drivers` (`virtio_gpu`, `virtio_input`, high-res `fb_vga`, `evdev`), `70_net` (named `AF_UNIX` streams), & `85_syscall` |
| **Symbol Prefix(es)** | `uabi_`, `cm_gpu_`, `cm_evdev_`, `cm_memfd_`, `arch_fpu_`, `memfd_`, `eventfd_`, `drv_gpu_`, `drv_input_`, `drv_fb_` |
| **Roadmap Milestone(s)** | **M13a (Step 1):** Desktop Kernel Prep + VirtIO-GPU 2D + Evdev + CPU Hayai/Wayland · **M13b (Step 2):** VirtIO-GPU 3D/Venus Vulkan 1.3 + DRM/dma-buf · **M13c (Step 3):** VFIO/IOMMU + Ring-3 `nvidia-open` GSP |
| **Allowed Callee Layers** | Strictly monotonic (`layer(caller) >= layer(callee)`, `just check-layers` enforced; zero cross-arch references) |
| **Owned Files (Zone 1 — Pure Core)** | `kernel/00_uabi/gfx_input_abi.dew`, `kernel/05_core_math/virtio_gpu_model.dew`, `kernel/05_core_math/evdev_model.dew`, `kernel/05_core_math/memfd_seal_model.dew`, `kernel/05_core_math/proofs/kernel_invariants.dew` (extended) |
| **Owned Files (Zone 2 — Audited Unsafe)** | `kernel/20_mm/{pmm_buddy,vmm_aspace}.dew` (widened + `MAP_SHARED`), `kernel/40_sched/task.dew` (FPU/task slots), `kernel/50_fs/{fd_objects,epoll,anon_fds}.dew`, `kernel/60_drivers/{fb_vga,virtio_gpu,virtio_input}.dew`, `kernel/70_net/{tcp_state,net_loopback}.dew`, `kernel/85_syscall/{dispatch,sys_mm,sys_fs,sys_net}.dew` |
| **Owned Files (Zone 3 — Minimal Assembly)** | `kernel/10_arch/x86_64/trap.S` (`FXSAVE`/`FXRSTOR` or `XSAVE`/`XRSTOR`), `kernel/10_arch/riscv64/boot.S` (`FS` dirty-state save/restore), `kernel/10_arch/aarch64/boot.S` (`FP/SIMD` Q0–Q31 save/restore) |
| **Unsafe / Assembly LOC Budget** | Zone 2: `<= 450` new `unsafe` LOC across Step 1 drivers/IPC; Zone 3: `<= 8` new code LOC on `x86_64` (keeping total `<= 850` per `tools/audit_unsafe.py`), `<= 35` new code LOC on `riscv64`/`aarch64` (keeping total `<= 450`) |

### Architectural Responsibility & Non-Goals
- **Owns:**
  - Verified hardware scanout abstraction (`raw NVIDIA` → `VirtIO-GPU 3D` → `VirtIO-GPU 2D` → `Bochs VBE / UEFI GOP /dev/fb0`).
  - IRQ-driven keyboard and absolute/relative pointer input via Linux `/dev/input/event0` (kbd) and `/dev/input/event1` (pointer/tablet) with `epoll`/`poll` readiness.
  - Multi-threaded Ring-3 desktop prerequisites: per-task FPU/SSE/AVX context switching, expanded PMM/VA/VMA/task/FD ceilings, `eventfd2`, `memfd_create` + real `ftruncate` + monotonic `F_ADD_SEALS`, true cross-process frame-sharing `MAP_SHARED`, and named `AF_UNIX` `SOCK_STREAM` sockets with large per-socket ring buffers.
  - Clean forward extension hooks for Step 2 (VirtIO-GPU 3D/Venus + `/dev/dri/renderD128` + `dma-buf` + `syncobj` + installed Alpine `mesa-vulkan-virtio`) and Step 3 (VFIO + IOMMU VT-d/AMD-Vi + Ring-3 `nvidia-open` GSP daemon).
- **Does NOT Own:**
  - Ring-0 shader compilers, Vulkan/OpenGL ICDs, or out-of-tree Linux `.ko` kernel modules (ALL heavy GPU/Vulkan/C stacks stay strictly in Ring 3).
  - Window-manager layout policy, font shaping, or UI toolkits (owned by userspace compositor + Hayai / Wayland clients).

---

## 2. Linux UABI Contract

### 2.1 Syscalls & Entrypoints (Step 1 Additions / Upgrades)

| Syscall | `x86_64` NR | `asm-generic` (`riscv64`/`aarch64`) NR | Signature (Dew UABI) | Return Value Semantics |
| --- | ---: | ---: | --- | --- |
| `eventfd2` | `290` | `19` | `fn sys_handle_eventfd2(cur: U32, initval: U64, flags: U64) -> I64` | New FD (`>= 0`) or `-EINVAL` / `-EMFILE` / `-ENOMEM` |
| `memfd_create` | `319` | `279` | `fn sys_handle_memfd_create(cur: U32, name_uptr: U64, flags: U64) -> I64` | New FD (`>= 0`) or `-EINVAL` / `-EFAULT` / `-EMFILE` / `-ENOMEM` |
| `ftruncate` | `77` | `46` | `fn sys_handle_ftruncate(cur: U32, fd: U64, length: U64) -> I64` | `0` on resize (real PMM page alloc/free for `memfd`/tmpfs) or `-EBADF` / `-EINVAL` / `-EPERM` / `-ENOMEM` |
| `fcntl` (`F_ADD_SEALS`/`F_GET_SEALS`) | `72` | `25` | `fn sys_handle_fcntl(cur: U32, fd: U64, cmd: U64, arg: U64) -> I64` | `0` / seal mask on `memfd`, `-EPERM` if sealing disallowed or `F_SEAL_SEAL` set, `-EBUSY` if `F_SEAL_WRITE` with writable `MAP_SHARED` |
| `mmap` (`MAP_SHARED`) | `9` | `222` | `fn sys_handle_mmap(cur: U32, addr: U64, len: U64, prot: U64, flags: U64, fd: U64) -> I64` | User VA mapped to **shared physical PMM frames** (refcounted) for `memfd` & `/dev/fb0` (up to 32 MiB WC) |
| `bind` / `connect` (`AF_UNIX`) | `49` / `42` | `200` / `203` | `fn sys_handle_bind/connect(...) -> I64` | `0` for `sockaddr_un` filesystem paths (e.g. `/run/wayland-0`) & abstract sockets |
| `epoll_pwait` / `ppoll` | `281` / `271` | `22` / `73` | `fn sys_handle_epoll_pwait/poll(...) -> I64` | Blocks with real hrtimer timeout; wakes on `eventfd`, `evdev`, `AF_UNIX`, `pipe`, `pty` |
| `sched_getaffinity` | `204` | `123` | `fn sys_handle_sched_getaffinity(pid: U64, cpusetsize: U64, mask_uptr: U64) -> I64` | Bytes written (`8`) with online CPU bitmask (needed by Rust/Hayai thread pools) |
| `clock_nanosleep` | `230` | `115` | `fn sys_handle_clock_nanosleep(...) -> I64` | `0` or `-EINTR` / `-EINVAL` |

### 2.2 `#repr(C)` Structs, Flags, & Constants (`kernel/00_uabi/gfx_input_abi.dew`)

All structs verified against host Linux `<linux/fb.h>`, `<linux/input.h>`, `<linux/memfd.h>`, `<linux/virtio_gpu.h>`, and `<sys/un.h>` via `tools/check_uabi_parity.py`:

```dew
// Linux <linux/input.h> struct input_event on 64-bit targets (24 bytes, align 8)
#repr(C)
pub struct UabiInputEvent {
    tv_sec: I64;
    tv_usec: I64;
    ev_type: U16;   // EV_SYN(0x00), EV_KEY(0x01), EV_REL(0x02), EV_ABS(0x03)
    code: U16;      // KEY_*, BTN_LEFT(0x110), REL_X(0), REL_Y(1), ABS_X(0), ABS_Y(1)
    value: I32;     // 0=release, 1=press, 2=repeat, or delta/abs coordinate
} // sizeof == 24usize

pub const UABI_EV_SYN: U16 = 0x00u16
pub const UABI_EV_KEY: U16 = 0x01u16
pub const UABI_EV_REL: U16 = 0x02u16
pub const UABI_EV_ABS: U16 = 0x03u16
pub const UABI_SYN_REPORT: U16 = 0x00u16

// Linux <linux/fb.h> ioctl command numbers
pub const UABI_FBIOGET_VSCREENINFO: U32 = 0x4600u32
pub const UABI_FBIOPUT_VSCREENINFO: U32 = 0x4601u32
pub const UABI_FBIOGET_FSCREENINFO: U32 = 0x4602u32
pub const UABI_FBIOPAN_DISPLAY: U32 = 0x4606u32

// Linux <linux/memfd.h> & <linux/fcntl.h> seal flags
pub const UABI_MFD_CLOEXEC: U32 = 0x0001u32
pub const UABI_MFD_ALLOW_SEALING: U32 = 0x0002u32
pub const UABI_F_ADD_SEALS: U32 = 1033u32
pub const UABI_F_GET_SEALS: U32 = 1034u32
pub const UABI_F_SEAL_SEAL: U32 = 0x0001u32
pub const UABI_F_SEAL_SHRINK: U32 = 0x0002u32
pub const UABI_F_SEAL_GROW: U32 = 0x0004u32
pub const UABI_F_SEAL_WRITE: U32 = 0x0008u32

// Linux <sys/eventfd.h> flags
pub const UABI_EFD_SEMAPHORE: U32 = 0x0001u32
pub const UABI_EFD_CLOEXEC: U32 = 0x80000u32
pub const UABI_EFD_NONBLOCK: U32 = 0x00800u32

// VirtIO 1.2 GPU Control Header (24 bytes, little-endian)
#repr(C)
pub struct VirtioGpuCtrlHdr {
    hdr_type: U32;   // VIRTIO_GPU_CMD_* or VIRTIO_GPU_RESP_*
    flags: U32;      // VIRTIO_GPU_FLAG_FENCE (1)
    fence_id: U64;
    ctx_id: U32;
    ring_idx: U8;
    padding: [U8; 3];
} // sizeof == 24usize

pub const VIRTIO_GPU_CMD_GET_DISPLAY_INFO: U32 = 0x0100u32
pub const VIRTIO_GPU_CMD_RESOURCE_CREATE_2D: U32 = 0x0101u32
pub const VIRTIO_GPU_CMD_RESOURCE_UNREF: U32 = 0x0102u32
pub const VIRTIO_GPU_CMD_SET_SCANOUT: U32 = 0x0103u32
pub const VIRTIO_GPU_CMD_RESOURCE_FLUSH: U32 = 0x0104u32
pub const VIRTIO_GPU_CMD_TRANSFER_TO_HOST_2D: U32 = 0x0105u32
pub const VIRTIO_GPU_CMD_RESOURCE_ATTACH_BACKING: U32 = 0x0106u32
pub const VIRTIO_GPU_CMD_RESOURCE_DETACH_BACKING: U32 = 0x0107u32
pub const VIRTIO_GPU_RESP_OK_NODATA: U32 = 0x1100u32
pub const VIRTIO_GPU_RESP_OK_DISPLAY_INFO: U32 = 0x1101u32
pub const VIRTIO_GPU_FORMAT_B8G8R8X8_UNORM: U32 = 2u32
pub const VIRTIO_GPU_FORMAT_B8G8R8A8_UNORM: U32 = 1u32
```

- **Padding Zeroing Rule:** Every `fb_fix_screeninfo` (80 B), `fb_var_screeninfo` (160 B), `UabiInputEvent` (24 B), and `VirtioGpuCtrlHdr` (24 B) scratch buffer MUST be zero-initialized in kernel memory before populating fields and calling `uaccess_copy_to_user` or DMA submission.

### 2.3 Errno Precedence Order
1. **`memfd_create(name, flags)`:** unknown flag bits outside `MFD_CLOEXEC | MFD_ALLOW_SEALING` -> `-EINVAL` · invalid/faulting `name` pointer -> `-EFAULT` · name length `> 249` -> `-EINVAL` · table/FD exhaustion -> `-EMFILE` / `-ENOMEM`.
2. **`ftruncate(fd, len)` on `memfd`:** invalid FD -> `-EBADF` · negative `len` or `len > MEMFD_MAX_BYTES` -> `-EINVAL` · shrinking with `F_SEAL_SHRINK` or growing with `F_SEAL_GROW` -> `-EPERM` · PMM exhaustion -> `-ENOMEM`.
3. **`mmap(addr, len, prot, MAP_SHARED, memfd, off)`:** invalid prot/W^X violation (`PROT_WRITE | PROT_EXEC`) -> `-EACCES` / `-EINVAL` · unaligned `off` or `len == 0` -> `-EINVAL` · writable mapping when `F_SEAL_WRITE` is active -> `-EPERM` · out of VA/PMM -> `-ENOMEM`.
4. **`ioctl(/dev/fb0, FBIOPUT_VSCREENINFO | FBIOPAN_DISPLAY)`:** bad user pointer -> `-EFAULT` · geometry outside `[320..3840] x [200..2160] x 32bpp` or `yoffset + yres > yres_virtual` -> `-EINVAL`.

---

## 3. Zone-1 Pure-Core Design (`00_uabi/`, `05_core_math/`)

### 3.1 Pure Data Models & State Machines
1. **`virtio_gpu_model.dew` (`cm_gpu_*`):**
   - Verified mode & framebuffer stride/size arithmetic: checks `width in [320, 3840]`, `height in [200, 2160]`, `bpp == 32`, `stride == width * 4`, double-buffer `total_bytes = stride * height * 2 <= 67_108_864u64` (64 MiB max, zero U32/U64 overflow).
   - Verified damage-rect clipping (`cm_gpu_rect_valid(x, y, w, h, fb_w, fb_h)`) guaranteeing `x + w <= fb_w` and `y + h <= fb_h` without wraparound before `TRANSFER_TO_HOST_2D` / `RESOURCE_FLUSH`.
   - Verified backing-page scatter-gather entry count (`pages == (total_bytes + 4095) >> 12`, bounded `<= 16384`).
   - Verified 3-tier runtime backend selector (`cm_gpu_select_tier(has_nvidia, has_virtio_3d, has_virtio_2d, has_lfb) -> U32`): strictly prioritizes `GPU_TIER_NVIDIA_VFIO (4) > GPU_TIER_VIRTIO_3D (3) > GPU_TIER_VIRTIO_2D (2) > GPU_TIER_FB_CPU (1) > GPU_TIER_NONE (0)` (with `GPU_MAX_FB_PAGES = 16200`).
2. **`evdev_model.dew` (`cm_evdev_*`):**
   - Pure verified power-of-2 ring-buffer state machine (`EVDEV_RING_CAP = 256u32` events per device) with overflow drop-and-`SYN_DROPPED` policy (never corrupts unread tail, never deadlocks).
   - Pure PS/2 Set-1 make/break + `0xE0` extended scancode → Linux `KEY_*` table (preserving both press `value = 1` and release `value = 0`, plus Left/Right Shift, Ctrl, Alt, Super — removing the Doom-only remaps from raw evdev while keeping legacy console compat separate).
   - Pure PS/2 3-byte/4-byte IntelliMouse packet decoder + `virtio-input` event validator.
3. **`memfd_seal_model.dew` (`cm_memfd_*`):**
   - Monotonic seal transition validator: once `F_SEAL_SEAL` is set, no further seal changes are ever permitted (`new_seals == cur_seals` rejected with `-EPERM`); `cur_seals` is strictly subset-monotonic (`(next & cur) == cur`).
   - `eventfd` 64-bit saturating-add validator (`cur + val <= 0xFFFF_FFFF_FFFF_FFFEu64`, never wraps to `UINT64_MAX`, returns `-EAGAIN` / blocks on overflow).

### 3.2 Pure Function Signatures & Contracts
```dew
pub fn cm_gpu_fb_bytes(width: U32, height: U32, buffers: U32) -> U64 {
    requires width >= 320u32 && width <= 3840u32
    requires height >= 200u32 && height <= 2160u32
    requires buffers >= 1u32 && buffers <= 2u32
    returns(sz => sz >= 256_000u64 && sz <= 66_355_200u64)
    returns(sz => (sz & 3u64) == 0u64)
    u64_from_u32(width) * u64_from_u32(height) * 4u64 * u64_from_u32(buffers)
}

pub fn cm_gpu_rect_valid(x: U32, y: U32, w: U32, h: U32, fb_w: U32, fb_h: U32) -> Bool {
    returns(ok => !ok || (w > 0u32 && h > 0u32 && x <= fb_w && w <= fb_w - x && y <= fb_h && h <= fb_h - y))
    if w == 0u32 || h == 0u32 { return false; }
    if x > fb_w || y > fb_h { return false; }
    if w > fb_w - x || h > fb_h - y { return false; }
    true
}

pub fn cm_memfd_can_add_seals(allow_sealing: Bool, cur_seals: U32, add_seals: U32, writable_shared_maps: U32) -> Bool {
    returns(ok => !ok || (allow_sealing && (cur_seals & UABI_F_SEAL_SEAL) == 0u32))
    if !allow_sealing { return false; }
    if (cur_seals & UABI_F_SEAL_SEAL) != 0u32 { return false; }
    if (add_seals & (0xFFFF_FFFFu32 ^ 0x1Fu32)) != 0u32 { return false; }
    if (add_seals & UABI_F_SEAL_WRITE) != 0u32 && writable_shared_maps > 0u32 { return false; }
    true
}
```
- `K_CORE` exports `sz <= 66_355_200u64` and `x + w <= fb_w` across call boundaries via `PF_IMPORT_CALL_FACT`, letting Pass D elide redundant overflow/bounds traps in `virtio_gpu.dew` and `fb_vga.dew`.

---

## 4. Zone-2/3 Unsafe Shell & Hardware Interface

### 4.1 Zone-2 Audited Unsafe Wrappers (`*.dew`)
1. **Widened Memory & Task Ceilings (Milestone M13a-1):**
   - `kernel/20_mm/pmm_buddy.dew` + `kernel/10_arch/x86_64/{boot.S,paging.dew,cpu.dew}`: widen PMM pool, direct map, `X86_AS_MAX`, and user VA window / `vmm_unmap_free_pages` / `vmm_protect_range` ceilings consistently across all coupled tables.
   - `kernel/40_sched/task.dew` + `kernel/05_core_math/fd_table_model.dew` + `kernel/50_fs/fd_objects.dew`: widen `TASK_PROC_CTX_SLOTS` + `task_ctx_slot_wrap` and multi-word FD table (`FD_OBJ_MAX`) + add `FD_KIND_EVENTFD`, `FD_KIND_MEMFD`, `FD_KIND_EVDEV`, `FD_KIND_DRM`.
   - **Strict Layering for `MAP_SHARED`:** `kernel/20_mm/vmm_aspace.dew` stays `FD_KIND_*`-agnostic (exposes `vmm_map_shared_phys_page(va, phys, prot)` using `pmm_frame_ref_inc(phys)`), while Layer 85 (`sys_mm.dew`) performs `FD_KIND_MEMFD` lookup, seal checks, and `writable_shared_maps` accounting across Layer 50 + Layer 20.
2. **IPC & Event Multiplexing (Milestone M13a-2):**
   - `kernel/50_fs/anon_fds.dew`: `eventfd2` (`EVENTFD_MAX_OBJECTS = 32`, `read`/`write` 8-byte `U64`, `EPOLLIN`/`EPOLLOUT` readiness) and `memfd_create` (`MEMFD_MAX_OBJECTS = 32`, PMM-backed resizable page table up to `MEMFD_MAX_BYTES = 32 MiB`, monotonic seals).
   - `kernel/70_net/tcp_state.dew` + `sys_net.dew`: named `AF_UNIX` `SOCK_STREAM` filesystem path registry (`/run/wayland-0`, etc.), enlarged per-socket RX stream buffers (replacing `NET_SOCK_RX_CAP = 256` for Unix streams), `accept4` queue, `SCM_RIGHTS` FD passing of `memfd` handles, and `epoll` wakeup hooks.
   - `kernel/50_fs/epoll.dew`: wire real `hrtimer` deadlines into `epoll_pwait` / `ppoll` so idle UI apps sleep at 0% CPU.
3. **Display & Input Drivers (Milestone M13a-3):**
   - `kernel/60_drivers/fb_vga.dew`: upgrade Bochs VBE to configurable **1280×720×32bpp** (default, double-buffered virtual height `1440`) with `FBIOPUT_VSCREENINFO`, `FBIOGET_FSCREENINFO`, `FBIOPAN_DISPLAY`, 32 MiB `mmap` cap, and **PAT Write-Combining (`WC`)** PTE attributes on x86-64.
   - `kernel/60_drivers/virtio_gpu.dew`: VirtIO-GPU PCI (vendor `0x1AF4`, device `0x1050`) and VirtIO-MMIO (device ID `16`) driver over `virtio_core.dew` supporting `GET_DISPLAY_INFO`, `RESOURCE_CREATE_2D`, `RESOURCE_ATTACH_BACKING`, `SET_SCANOUT`, `TRANSFER_TO_HOST_2D`, and `RESOURCE_FLUSH` — exposed as `/dev/fb0` (when no raw NVIDIA present) AND `/dev/dri/card0` (dumb buffer ioctls for Step 1/2 continuity).
   - `kernel/60_drivers/virtio_input.dew` (plus IRQ-driven PS/2 kbd + PS/2 mouse fallback in `fb_vga.dew`): discovers VirtIO-Input keyboard + tablet (PCI `0x1052` / MMIO device ID `18`), translates events via `evdev_model.dew`, enqueues into per-device 256-entry rings exposed as `/dev/input/event0` (keyboard) and `/dev/input/event1` (absolute tablet / relative mouse), and wakes `epoll` waiters on IRQ.

Every `unsafe` block carries the mandatory 5-point `// SAFETY:` block (`Validity/Bounds`, `Alignment`, `Aliasing`, `Context`, `Proof`) citing the verified Zone-1 predicate.

### 4.2 Zone-3 Trusted Assembly Shims (`*.S`)
- **`kernel/10_arch/x86_64/trap.S` (<= 8 new code LOC to stay strictly <= 850 total):**
  - Keep FPU buffer storage (`TASK_FPU_STATE`, 512 B `FXSAVE` / 16-byte aligned per task slot) and canonical init (`FCW = 0x037F`, `MXCSR = 0x1F80`) in Zone-2 Dew (`task.dew` / `cpu.dew`).
  - Export ultra-compact leaf stubs `arch_x86_fpu_save(dst: USize)` (`fxsave64 (%rdi); ret`) and `arch_x86_fpu_restore(src: USize)` (`fxrstor64 (%rdi); ret`) in `trap.S` (4 code lines total!). Kernel stays `--no-simd` so syscalls returning to the *same* task pay zero FPU save/restore cost.
- **`kernel/10_arch/riscv64/boot.S` & `aarch64/boot.S` (<= 25 code LOC each, staying <= 450 total):**
  - Export matching `arch_fpu_save` / `arch_fpu_restore` HAL parity shims.

---

## 5. Concurrency, Lock Ranks, & IRQ Matrix

### 5.1 Locks Owned & Acquired
Aligned strictly with `kernel/15_sync/lock_ranks.dew` (enforced by `tools/audit_lock_order.py`):

| Lock Constant (`lock_ranks.dew`) | Primitive Type | Rank | Protects | Allowed Contexts |
| --- | --- | ---: | --- | --- |
| `LOCK_RANK_VMA` | `Mutex` / `RwSem` | `RANK_20` | Per-process VMA list & `MAP_SHARED` `writable_shared_maps` accounting | Task (preemptible) |
| `LOCK_RANK_TASK_LOCK` | `IrqSpinLock` | `RANK_50` | Task table, FPU state ownership, and per-task FD bitmap | Task / IRQ-save |
| `LOCK_RANK_FD_TABLE` | `IrqSpinLock` | `RANK_55` | Per-task FD object slots (`eventfd`, `memfd`, `evdev`, `fb`, `drm`) | Task |
| `LOCK_RANK_MM_PTL` | `IrqSpinLock` | `RANK_65` | Per-process PTE updates (`MAP_SHARED`, WC PAT bits) | Task |
| `LOCK_RANK_PIPE` | `IrqSpinLock` | `RANK_70` | `eventfd` counters, `memfd` seal/size metadata, pipe & `evdev` rings | Task / HardIRQ |
| `LOCK_RANK_EPOLL` | `IrqSpinLock` | `RANK_72` | `epoll` interest list & ready bitmap | Task |
| `LOCK_RANK_NET` | `IrqSpinLock` | `RANK_75` | Named `AF_UNIX` path table & Unix stream RX rings | Task |
| `LOCK_RANK_DRIVER_MMIO` | `IrqSpinLock` | `RANK_80` | `virtio_gpu` controlq, `virtio_input` eventq, Bochs VBE ports | Task / HardIRQ |
| `LOCK_RANK_PMM` | `IrqSpinLock` | `RANK_92` | Backing frame allocation & `MAP_SHARED` refcount updates | Task / Atomic |

### 5.2 Execution Context & Preemption Matrix

| Operation | Task (IRQs on) | Spinlock Held / Preempt Off | HardIRQ Context | NMI / `#DF` |
| --- | --- | --- | --- | --- |
| `memfd_ftruncate` / `MAP_SHARED` | Allowed | Forbidden (calls `PMM`, may zero pages) | Forbidden | Forbidden |
| `eventfd_write` / `evdev_irq_push` | Allowed | Allowed (`rank <= 72`) | Allowed (IRQ-save, non-sleeping) | Forbidden |
| `drv_gpu_flush_rect` (VirtIO-GPU 2D) | Allowed | Allowed (`rank <= 78`, polling/async fence) | Completion IRQ only | Forbidden |
| `arch_fpu_save` / `arch_fpu_restore` | Forbidden (must mask IRQs) | Allowed (context switch path only) | Forbidden | Forbidden |

### 5.3 Memory Ordering & Cross-CPU Synchronization
- `virtio_gpu` / `virtio_input` virtqueue descriptors use `ORDER_RELEASE` before incrementing `avail.idx` and `dma_wmb()` before MMIO doorbell writes; `used.idx` reads use `ORDER_ACQUIRE`.
- `MAP_SHARED` page-table updates execute `INVLPG` (and SMP TLB shootdown IPI on multi-core runs) under `RANK_60` before returning to Ring 3.
- `evdev` / `eventfd` IRQ handlers never lock `IPC_EPOLL_LOCK` (`RANK_70`) synchronously; they update the ring under `RANK_72` and wake `epoll` via the lock-free / `RANK_84` ready-notification path.

---

## 6. Hardened `--prove-strict` Obligations Table (`P1`–`P4`)

| Obligation ID | Target Function / Lemma | Tier | `K_CORE` Contract / Theorem Statement | Loop Variant / Proof Technique |
| --- | --- | --- | --- | --- |
| `PO-20-01` | `cm_gpu_fb_bytes` | `P2` | `returns(sz => sz >= 256_000u64 && sz <= 66_355_200u64)` and 4-byte aligned | Linear interval `K_CORE` arithmetic (split clauses) |
| `PO-20-02` | `cm_gpu_rect_valid` | `P2` | Biconditional `returns(ok => ok <==> (w > 0 && h > 0 && x + w <= fb_w && y + h <= fb_h))` | Split `K_CORE` guard + biconditional |
| `PO-20-03` | `cm_gpu_select_tier` | `P2` | Total priority ordering `NVIDIA > VIRTIO_3D > VIRTIO_2D > FB_CPU` | Exhaustive boolean case split in `K_CORE` |
| `PO-20-04` | `cm_evdev_ring_push` / `pop` | `P3` | Ring head/tail modular invariant, `slot < 256`, bounded drain loop `decreases count - i` | `by bitvec` power-of-2 mask + loop variant |
| `PO-20-05` | `cm_memfd_can_add_seals` | `P2` | `F_SEAL_SEAL` blocks all subsequent mutations; `F_SEAL_WRITE` rejected when `writable_shared_maps > 0` | `K_CORE` + `by bitvec` mask checks |
| `PO-20-06` | `proof_memfd_seals_monotonic` | `P4` | Universal lemma in `kernel_invariants.dew`: seal transitions are irreversible & subset-monotonic | `lemma` + `by bitvec` |
| `PO-20-07` | `proof_eventfd_no_u64_wrap` | `P4` | Universal lemma: accepted `eventfd` writes satisfy `cur + val <= U64_MAX - 1` | `K_CORE` relational proof |
| `PO-20-08` | `drv_gpu_attach_backing` | `P3` | Bounded scatter-gather loop `invariant k <= pages && pages <= 16384` + `decreases pages - k` | Bounded termination + PMM refcount rollback |

---

## 7. Adversarial Edge Cases & Failure Modes

| # | Attack / Edge Case | Trigger | Required Kernel Behavior | Verified By |
| --- | --- | --- | --- | --- |
| 1 | Malicious Wayland client shrinks `wl_shm` buffer mid-frame | Client calls `ftruncate(memfd, 0)` after compositor maps it | Compositor checks `F_SEAL_SHRINK`; kernel rejects shrink with `-EPERM` (and even unsealed shrink never faults kernel) | `PO-20-05`, `PO-20-06`, `test_memfd_seals` |
| 2 | Malicious client passes overlapping / wrapping damage rect | `x = 0xFFFF_FFF0, w = 32` to `TRANSFER_TO_HOST_2D` | `cm_gpu_rect_valid` rejects with `-EINVAL` before touching DMA descriptors | `PO-20-02`, `test_virtio_gpu_model` |
| 3 | Concurrent SSE/AVX threads corrupt each other's layout floats | Two Hayai threads execute `vmovaps`/`addps` across preemptive tick | Per-task `FXSAVE`/`XSAVE` isolates XMM/YMM/MXCSR across every switch | Tier-2 QEMU multi-thread SIMD stress test |
| 4 | Input flood from stuck device / host spam | > 256 rapid mouse events while compositor is busy | Ring drops excess without OOB/deadlock and emits `EV_SYN/SYN_DROPPED` | `PO-20-04`, `test_evdev_model` |
| 5 | `eventfd` counter overflow | `write(efd, 0xFFFF_FFFF_FFFF_FFFF)` | Rejected with `-EINVAL`; write causing `cur + val >= UINT64_MAX` returns `-EAGAIN` (nonblock) or blocks | `PO-20-07`, `test_eventfd_model` |
| 6 | Host lacks GPU / VirtIO-GPU absent / Ring-3 NVIDIA crashes | Headless QEMU or faulted Step-3 daemon | `cm_gpu_select_tier` cleanly degrades to next available tier (down to Bochs VBE / CPU) without kernel panic | `PO-20-03`, Tier-2 QEMU fallback matrix |

---

## 8. Multi-Tier & Upstream Test Matrix

### 8.1 Tier 0 — Host-Native Pure-Core & Property Tests (`just test-unit`)
- `tests/unit/virtio_gpu_model_test.dew`: mode bounds, 4K stride/size math, wraparound rect rejection, 3-tier fallback selection truth table.
- `tests/unit/evdev_model_test.dew`: ring wraparound at 256+, `SYN_DROPPED` recovery, full Set-1 make/break + extended `0xE0` + PS/2 mouse packet decoding.
- `tests/unit/memfd_seal_model_test.dew`: seal irreversibility, `F_SEAL_WRITE` vs active shared mappings, `eventfd` saturation and `EFD_SEMAPHORE` mode.

### 8.2 Tier 1 — Host-Native Simulated-Hardware Tests (`just test-sim`)
- `tests/sim/gfx_desktop_sim_test.dew`: mock VirtIO-GPU 2D virtqueue handshake, mock `MAP_SHARED` cross-process page visibility, mock named `AF_UNIX` + `SCM_RIGHTS` `memfd` transfer, mock `evdev` IRQ → `epoll_pwait` wakeup.

### 8.3 Tier 2 — Multi-Arch QEMU Boot & Live Desktop Tests (`just test-qemu`)
- **SIMD Context-Switch Stress:** 4 concurrent Ring-3 threads hammering distinct XMM/YMM patterns across 10,000 preemptive ticks with zero register corruption (`x86_64`, `riscv64`, `aarch64`).
- **VirtIO-GPU 2D + CPU Desktop Smoke (`just test-desktop`):** Boot QEMU with `-device virtio-gpu-pci` (and fallback `-vga std`) + `-device virtio-keyboard-pci` + `-device virtio-tablet-pci`, launch the Step-1 compositor + a Hayai `HAYAI_RENDERER=cpu` demo binary (`examples/hello` / `examples/panel`), inject synthetic key/pointer events, and verify non-black rendered frame checksum + clean shutdown within `timeout 45s`.

### 8.4 Tier 3 — Upstream Conformance Ratchet (`tests/upstream/`)
- `kselftest/memfd/memfd_test` (sealing + `MAP_SHARED` + `ftruncate`)
- `gvisor/eventfd_test` & `gvisor/socket_unix_stream_test` (named `AF_UNIX` + `SCM_RIGHTS` + `epoll`)
- `ltp/syscalls/eventfd2` & `ltp/syscalls/memfd_create`

---

## 9. Phased Implementation Plan & Exit Gate Checklist

### Step 1 Sub-Milestones (M13a — CPU + VirtIO-GPU 2D Desktop)
1. **M13a-1 (Kernel Scalability & FPU Safety):** Per-task `FXSAVE`/`XSAVE` in `trap.S` (and RV64/AArch64 FP save/restore); raise PMM to 512 MiB, direct map to 1 GiB, user VA to 1 GiB, `VMM_MAX_VMAS` to 512, `TASK_PROC_CTX_SLOTS` to 64, `FD_OBJ_MAX` to 256.
2. **M13a-2 (Desktop IPC & Shared Memory):** `eventfd2`, `memfd_create` + real `ftruncate` + `F_ADD_SEALS`/`F_GET_SEALS`, true PMM-refcounted `MAP_SHARED`, named `AF_UNIX` filesystem sockets with 64 KiB stream buffers, `epoll_pwait` real timeout, `sched_getaffinity`.
3. **M13a-3 (Display & Evdev Input):** High-res 1280×720×32bpp WC Bochs VBE (`/dev/fb0` + `FBIOPAN_DISPLAY`), `virtio_gpu.dew` 2D scanout (PCI + MMIO, all 3 ISAs), `virtio_input.dew` + PS/2 mouse/kbd exposing `/dev/input/event{0,1}` with `epoll` readiness.
4. **M13a-4 (First Hayai Desktop on DewOS):** Boot a minimal CPU Wayland compositor (`wl_compositor`, `wl_shm`, `wl_seat`, `xdg_wm_base`, `zwlr_layer_shell_v1`) — or initial direct `fbdev` Hayai shell — rendering live Hayai panels/apps at 1280×720 with mouse + keyboard + zero-CPU idle sleep.

### Forward Path (Steps 2 & 3 — Unblocked Without Rewriting Step 1)
- **Step 2 (M13b — VirtIO-GPU 3D / Venus Vulkan 1.3):** Extend `virtio_gpu.dew` with `BLOB` resources + `CTX_CREATE`/`SUBMIT_3D`, add `/dev/dri/renderD128` + `dma-buf` + `syncobj` ioctls, and bundle Alpine's `mesa-vulkan-virtio` (`libvulkan_virtio.so`) into the rootfs. Hayai auto-promotes from CPU → Vulkan 1.3 on QEMU/KVM.
- **Step 3 (M13c — Raw Bare-Metal NVIDIA):** Upgrade `uio_vfio.dew` with VT-d/AMD-Vi IOMMU DMA domains + MSI-X `eventfd` + scatter-gather pinning; run `nvidia-open`'s OS-independent C core (`src/nvidia` + `src/nvidia-modeset`) in Ring 3 over a thin `os-interface.h` shim + GSP firmware; automatic fallback to Step 1 CPU scanout on hardware absence or daemon crash.

### Exit Gate Checklist (Required Before Closing Each Sub-Milestone)
- [ ] `just check-uabi` passes with 0 size/offset/constant mismatches against host Linux headers.
- [ ] `just check-layers` passes with 0 layering inversions and 0 cross-arch references.
- [ ] `just prove-strict` passes across 100% of `kernel/` with **0 `assume`** and **0 `[UNDECIDED]`**.
- [ ] `just audit-proofs` passes with all `PO-20-*` obligations at P2/P3/P4 hardness tiers.
- [ ] `just audit-unsafe` passes with 5-part `// SAFETY:` comments on every new `unsafe` block/fn.
- [ ] `just audit-locks` passes with 0 lock-rank inversions and 0 sleeping calls under spinlocks/IRQs-off.
- [ ] `just test-unit` and `just test-sim` pass 100%.
- [ ] `just build-all` produces clean `x86_64`, `riscv64`, and `aarch64` ELFs (0 red-zone, 0 `R_X86_64_32`, W^X, 0 `dd_*`).
- [ ] `just test-qemu` passes multi-thread FPU/SIMD stress + VirtIO-GPU 2D / Bochs VBE fallback + live Hayai CPU desktop smoke test within `timeout`.
- [ ] Required Tier-3 upstream test slice (`memfd_test`, `eventfd_test`, `socket_unix_stream_test`) passes without regression.
