# Spec 11: Pseudo & In-Memory Filesystems (`initramfs`, `tmpfs`, `devtmpfs`, `procfs`, `sysfs`)

---

## 1. Subsystem ID, Layer, & Dependencies

| Field | Value |
| --- | --- |
| **Subsystem ID** | `SPEC-11` — `filesystems_tmpfs_proc_sys_dev` |
| **Layer** | `50_fs` (Built-in VFS filesystem implementations) |
| **Public Symbol Prefix** | `initramfs_`, `tmpfs_`, `devtmpfs_`, `procfs_`, `sysfs_` (file-private: `local fn` / `local const`) |
| **Allowed Callee Layers** | `00_uabi`, `05_core_math`, `10_arch`, `15_sync`, `20_mm`, `30_time`, `40_sched`, and Layer-50 VFS core (`vfs_*`) |
| **Forbidden Dependencies** | Direct calls into `60_drivers`, `70_net`, `80_security`, `85_syscall`, `90_init`. Device nodes in `devtmpfs` bind via a Layer-50 character/block device registry (`vfs_chrdev_register` / `vfs_blkdev_register`) populated by `60_drivers` at boot; `sysfs` exposes generic `Kobject`/`SysfsAttr` nodes registered by higher layers. |
| **Target Milestone** | **M4** (`initramfs`, `tmpfs`, `devtmpfs`, core `procfs`, core `sysfs`), enriched in **M6** (PTY/TTY `/dev/ptmx`, `/dev/tty`), **M7** (`/dev/loop*`, block sysfs), **M9** (`/sys/fs/cgroup`, `/proc/[pid]/ns/*`) |

### File Map
- `kernel/00_uabi/fs_magic_abi.dew` — `TMPFS_MAGIC (0x01021994)`, `PROC_SUPER_MAGIC (0x9FA0)`, `SYSFS_MAGIC (0x62656572)`, `RAMFS_MAGIC (0x858458F6)`, `DEVTMPFS` magic (`TMPFS_MAGIC`), `RND*` / `LOOP_*` ioctl numbers, `dev_t` (`makedev`/`major`/`minor`) helpers
- `kernel/05_core_math/cpio_newc_model.dew` — Pure verified `cpio` SVR4 `newc` (`"070701"`) & `crc` (`"070702"`) header parser, ASCII hex decoder, 4-byte alignment calculator, `TRAILER!!!` terminator
- `kernel/05_core_math/tmpfs_model.dew` — Pure verified sparse page-index arithmetic, hole/data seek (`SEEK_DATA`/`SEEK_HOLE`), quota/block accounting, truncate page-tail zeroing offset math, bounded xattr key-value table validator
- `kernel/05_core_math/proc_format_model.dew` — Pure verified decimal/hex/permission/range formatter for `/proc/[pid]/{status,maps,stat,limits,mounts}` and `/proc/{meminfo,cpuinfo,uptime,version,filesystems}` with overflow-proof buffer cursor
- `kernel/05_core_math/proofs/inmem_fs_proofs.dew` — P4 theorems (`cpio` parse termination & zero out-of-bounds reads, `tmpfs` sparse size/page-count conservation, `proc` formatter cursor monotonicity)
- `kernel/50_fs/initramfs.dew` — Boot-time archive unpacker into initial root `tmpfs` (regular files, dirs, symlinks, hardlinks via `(dev, ino)` table, device nodes, modes)
- `kernel/50_fs/tmpfs.dew` — Page-backed `tmpfs` (sparse files, `truncate`/`fallocate(PUNCH_HOLE)`, hardlinks, symlinks, `mmap` shared/private page-cache integration, xattrs, `size=`/`nr_inodes=`/`mode=` mount options)
- `kernel/50_fs/devtmpfs.dew` — Kernel-managed `/dev` (`tmpfs` instance + char/blk registry + built-in `/dev/null`, `/dev/zero`, `/dev/full`, `/dev/random`, `/dev/urandom`, `/dev/kmsg`, plus `/dev/tty`, `/dev/console`, `/dev/ptmx`, `/dev/loop-control`, `/dev/loop0..7` bindings)
- `kernel/50_fs/procfs.dew` — Dynamic `/proc` filesystem (`/proc/self`, `/proc/thread-self`, `/proc/[pid]/*`, system files)
- `kernel/50_fs/sysfs.dew` — Dynamic `/sys` attribute tree (`/sys/devices`, `/sys/class`, `/sys/kernel`, `/sys/fs/cgroup` mountpoint)
- `tests/unit/test_cpio_newc_model.dew`, `tests/unit/test_tmpfs_model.dew`, `tests/unit/test_proc_format_model.dew`
- `tests/sim/test_inmem_fs_sim.dew`

---

## 2. Linux UABI Contract

### 2.1 `initramfs` (`cpio` `newc` Archive Format)

```dew
// Fixed 110-byte ASCII header (no NUL terminators), followed by NUL-terminated name
// padded to 4-byte boundary, followed by filesize bytes padded to 4-byte boundary.
#repr(C)
pub struct CpioNewcRawHeader {
    c_magic: [U8; 6];     // "070701" (newc) or "070702" (crc)
    c_ino: [U8; 8];
    c_mode: [U8; 8];
    c_uid: [U8; 8];
    c_gid: [U8; 8];
    c_nlink: [U8; 8];
    c_mtime: [U8; 8];
    c_filesize: [U8; 8];
    c_devmajor: [U8; 8];
    c_devminor: [U8; 8];
    c_rdevmajor: [U8; 8];
    c_rdevminor: [U8; 8];
    c_namesize: [U8; 8];
    c_check: [U8; 8];
} // sizeof == 110usize
```

- Supports concatenated `cpio` streams (skips NUL padding between archives after `TRAILER!!!`, matching Linux `init/initramfs.c`).
- Hardlinks: `c_nlink > 1` with `c_filesize == 0` defers data until the final link entry sharing `(c_devmajor, c_devminor, c_ino)` carries the payload, then links all paths to the same `tmpfs` inode.

### 2.2 `tmpfs` UABI Semantics
- **Mount Options:** `size=<bytes|K|M|G|%>` (default: 50% of physical RAM), `nr_inodes=<N>`, `mode=<octal>` (default `01777`), `uid=<N>`, `gid=<N>`.
- **Sparse Files:** Writing beyond EOF leaves unwritten 4 KiB pages unallocated (`PageCache` slot empty -> reads return zero pages without consuming RAM). `st_blocks` reports allocated 512-byte sectors (`allocated_pages * 8`).
- **`lseek(SEEK_DATA / SEEK_HOLE)`:** Returns exact byte offset of next allocated page / sparse hole; virtual hole at `i_size`; `-ENXIO` if `offset >= i_size`.
- **`ftruncate` / `truncate`:** Shrinking frees pages strictly above `align_up(new_size, 4096)` and zeroes `[new_size % 4096, 4096)` in the boundary page; growing updates `i_size` without allocating pages.
- **`mmap`:** `MAP_SHARED` maps `tmpfs` page-cache frames directly (allocating on write fault); `MAP_PRIVATE` uses CoW; `SIGBUS` when accessing beyond `align_up(i_size, 4096)`.
- **Extended Attributes (`xattr`):** Supports `user.*`, `security.*`, `trusted.*` (requires `CAP_SYS_ADMIN` for `trusted.*`), max value `65536` bytes, max total xattrs per inode `65536` bytes.
- **`statfs`:** `f_type = 0x01021994`, `f_bsize = 4096`, `f_namelen = 255`.

### 2.3 `devtmpfs` Built-In Devices & Semantics

| Device | Major:Minor | Mode | Read / Write / Ioctl / Poll Semantics |
| --- | --- | --- | --- |
| `/dev/null` | `1:3` | `0666` | `read` -> `0` (EOF); `write` -> `count`; `mmap` -> `-ENODEV`; `poll` -> `POLLIN\|POLLOUT` |
| `/dev/zero` | `1:5` | `0666` | `read` -> fills zeroes up to `count`; `write` -> `count`; `mmap(MAP_PRIVATE)` -> anon zero pages; `poll` -> `POLLIN\|POLLOUT` |
| `/dev/full` | `1:7` | `0666` | `read` -> fills zeroes; `write` -> `-ENOSPC`; `lseek` -> `0` |
| `/dev/random` | `1:8` | `0666` | Reads from ChaCha20 CSPRNG (Spec 15) once seeded (blocks until seeded unless `O_NONBLOCK` -> `-EAGAIN`); `write` mixes entropy; `RNDGETENTCNT` ioctl |
| `/dev/urandom` | `1:9` | `0666` | Non-blocking reads from ChaCha20 CSPRNG; `poll` -> `POLLIN\|POLLOUT` |
| `/dev/kmsg` | `1:11` | `0644` | Structured `prio,seq,usec,-;msg\n` ring-buffer read (`O_NONBLOCK` -> `-EAGAIN`); `write` logs to `klog` (`CAP_SYSLOG` for restricted dmesg) |
| `/dev/tty` | `5:0` | `0666` | Opens current process's controlling terminal (Spec 14) or `-ENXIO` if none |
| `/dev/console` | `5:1` | `0600` | System active console (serial / VirtIO console, Spec 14) |
| `/dev/ptmx` | `5:2` | `0666` | Allocates new PTY master/slave pair (Spec 14); `/dev/pts` mounted as `devpts` |
| `/dev/loop-control` | `10:237` | `0660` | `LOOP_CTL_GET_FREE`, `LOOP_CTL_ADD`, `LOOP_CTL_REMOVE` |
| `/dev/loop0..7` | `7:0..7` | `0660` | Loopback block device backed by a regular file (`LOOP_SET_FD`, `LOOP_CLR_FD`, `LOOP_SET_STATUS64`, `LOOP_GET_STATUS64`) |

### 2.4 `procfs` Layout & Exact Formats

| Path | Kind | Required Content / Linux Parity Rules |
| --- | --- | --- |
| `/proc/self` | Symlink | Dynamically resolves to decimal `tgid` in caller's PID namespace |
| `/proc/thread-self` | Symlink | Dynamically resolves to `<tgid>/task/<tid>` |
| `/proc/[pid]/status` | File | `Name:`, `State:`, `Tgid:`, `Pid:`, `PPid:`, `TracerPid:`, `Uid:` (r/e/s/fs), `Gid:`, `FDSize:`, `Groups:`, `VmPeak:`, `VmSize:`, `VmRSS:`, `Threads:`, `SigPnd:`, `SigBlk:`, `SigIgn:`, `SigCgt:`, `CapInh:`, `CapPrm:`, `CapEff:`, `CapBnd:`, `CapAmb:`, `NoNewPrivs:`, `Seccomp:` |
| `/proc/[pid]/maps` | File | `start-end rwxp offset dev_maj:dev_min inode   pathname` (exact hex lowercase, 8-char zero-padded offset, `[heap]`, `[stack]`, `[vdso]`) |
| `/proc/[pid]/stat` | File | 52 space-separated fields: `pid (comm) state ppid pgrp session tty_nr tpgid flags ...` (handles spaces/`)` in `comm`) |
| `/proc/[pid]/fd` & `fd/[N]` | Dir + Magic Symlinks | Lists open FDs; `readlink` yields target path (or `pipe:[ino]`, `socket:[ino]`, `anon_inode:[eventpoll]`); `open` re-opens underlying file with access check (blocked by `RESOLVE_NO_MAGICLINKS`) |
| `/proc/[pid]/cmdline` | File | NUL-separated `argv` from user `arg_start..arg_end` |
| `/proc/[pid]/exe` | Magic Symlink | Target executable dentry (`(deleted)` suffix if unlinked) |
| `/proc/[pid]/auxv` | File | Raw binary `AT_*` `(U64, U64)` pairs copied from task's initial auxv |
| `/proc/[pid]/limits` | File | Formatted table of all `RLIM_NLIMITS` (`Soft Limit`, `Hard Limit`, `Units`) |
| `/proc/[pid]/mounts` | File | `<source> <target> <fstype> <opts> 0 0\n` for caller's mount namespace |
| `/proc/meminfo` | File | `MemTotal:`, `MemFree:`, `MemAvailable:`, `Buffers:`, `Cached:`, `Slab:`, `Shmem:` in `kB` |
| `/proc/cpuinfo` | File | Per-online-CPU blocks (`processor`, `vendor_id`/`isa`, `hart`, `flags`/`mmu`) |
| `/proc/uptime` | File | `<uptime_sec>.<centisec> <idle_sec>.<centisec>\n` |
| `/proc/version` | File | `Linux version 6.6.0-dewos (dewdrop) #1 SMP PREEMPT ...` (POSIX/glibc/musl/Go compatibility) |
| `/proc/filesystems` | File | `nodev\ttmpfs\n`, `nodev\tproc\n`, `nodev\tsysfs\n`, `nodev\tdevtmpfs\n`, `\text2\n`, `\text4\n` |

### 2.5 `sysfs` Layout
- `/sys/devices/` — Device hierarchy (`system/cpu/cpu0..N`, `system/cpu/online`, `system/cpu/possible`, `pci0000:00/...`, `virtual/block/loop*`, `virtual/tty/*`, `virtual/net/lo`).
- `/sys/class/` — Symlinks grouped by class (`tty`, `block`, `net`, `misc`, `rng`).
- `/sys/kernel/` — Kernel attributes (`hostname`, `ostype`, `osrelease`, `mm/`, `random/uuid`).
- `/sys/fs/cgroup` — Empty directory mountpoint for unified cgroup v2 hierarchy (Spec 18).
- Errno rules: Writing to read-only attribute returns `-EACCES` (at open) or `-EIO`; unknown attribute value returns `-EINVAL`; `statfs` returns `f_type = 0x62656572`.

---

## 3. Zone-1 Pure-Core Design

### 3.1 `cpio_newc_model.dew`
- **`cm_hex8_parse(bytes: Ref<[U8; 8]>) -> I64`:** Parses 8 ASCII hex digits (`0-9`, `a-f`, `A-F`) into `[0, 0xFFFF_FFFF]` or `-22i64` (`-EINVAL`).
- **`cm_align4_usize(n: USize) -> Option<USize>`:** Computes `(n + 3usize) & !3usize` with explicit overflow guard `n <= USIZE_MAX - 3usize`.
- **`cm_cpio_parse_entry(buf_len: USize, offset: USize, hdr: Ref<CpioNewcRawHeader>) -> CpioParsedEntry`:**
  - Validates magic (`"070701"` or `"070702"`), `offset <= buf_len`, `buf_len - offset >= 110usize`, `namesize >= 1u32 && namesize <= 4096u32`.
  - Computes checked `name_off = offset + 110`, `data_off = align4(name_off + namesize)`, `next_off = align4(data_off + filesize)` guaranteeing `offset < next_off <= buf_len` (strict forward progress!).

### 3.2 `tmpfs_model.dew`
- **`cm_tmpfs_quota_can_alloc(used_pages: U64, max_pages: U64, delta: U64) -> Bool`:** Overflow-safe `delta <= max_pages && used_pages <= max_pages - delta`.
- **`cm_tmpfs_write_span(offset: U64, len: USize, max_file_size: U64) -> TmpfsWritePlan`:** Computes clamped byte count, starting page index `offset >> 12`, in-page offset `offset & 4095`, and new `i_size = max(old_size, offset + clamped_len)` without `U64` overflow.
- **`cm_tmpfs_truncate_plan(old_size: U64, new_size: U64) -> TmpfsTruncPlan`:** Computes `first_free_page = (new_size + 4095u64) >> 12`, `tail_zero_page = new_size >> 12`, `tail_zero_off = new_size & 4095u64`, `tail_zero_len = (4096u64 - tail_zero_off) & 4095u64`.
- **`cm_xattr_validate(name: Ref<[U8; 256]>, name_len: USize, val_len: USize, is_root: Bool) -> I32`:** Validates namespace prefix (`user.`, `trusted.`, `security.`, `system.`), non-empty suffix, `val_len <= 65536`, and privilege requirement.

### 3.3 `proc_format_model.dew`
- **`ProcSeqBuf`:** Bounded fixed-capacity formatter `(buf_cap: USize, pos: USize, overflowed: Bool)` with pure append helpers (`cm_seq_put_bytes`, `cm_seq_put_u64_dec`, `cm_seq_put_u64_hex`, `cm_seq_put_vma_line`). Guarantees `pos <= buf_cap` unconditionally, supporting snapshot-on-open `seq_file` reads with arbitrary `lseek`/`pread` offsets.

---

## 4. Zone-2 / Zone-3 Unsafe Shell & Hardware Interface

- **`initramfs` Boot Buffer (`PhysAddr` -> HHDM `VirtAddr`):** Bootloader passes `(initrd_phys: PhysAddr, initrd_len: USize)`. Zone 2 validates `initrd_phys` falls within reserved boot memory, maps via HHDM `VirtAddr`, runs `cm_cpio_parse_entry` in a bounded loop, unpacks into root `tmpfs`, and releases the initrd physical frames back to PMM buddy (`pmm_free_range`) after unpack completes!
- **`tmpfs` Page Storage:** Backed by Layer-20 `PageCache` (radix tree of `FrameId`s allocated via `pmm_alloc_order(0)`). Reads from holes zero-fill user buffer via `uaccess_clear_user` without allocating a frame. Writes allocate a frame, zero-init it before inserting into radix tree (preventing stale-memory disclosure), and copy from `UserPtr<U8>` via `uaccess_copy_from_user`.
- **`procfs` Snapshots:** Opening `/proc/[pid]/maps` or `/proc/[pid]/status` formats into a single-page or multi-page slab/vmalloc snapshot buffer under `mm->mmap_rwsem` (read lock) or `task_sig_lock`, then releases all task/mm locks BEFORE copying to `UserPtr<U8>` (preventing lock inversion on page fault during `read` of `/proc/self/maps` into a newly allocated buffer!).
- **Unsafe LOC Budget for `50_fs/{initramfs,tmpfs,devtmpfs,procfs,sysfs}.dew`:** `<= 160` unsafe LOC total.
- **5-Point `// SAFETY:` Block Example (tmpfs frame write):**
  ```dew
  // SAFETY:
  // 1. Validity/Bounds: frame_id owned exclusively by this tmpfs inode's page cache; in_page_off + chunk <= 4096.
  // 2. Alignment: HHDM mapping of PageAddr is 4096-byte aligned; byte slice access requires align 1.
  // 3. Aliasing: inode->i_rwsem (LOCK_RANK_VFS_INODE = 15) held exclusively; page frame is not concurrently freed.
  // 4. Context: Process syscall context, IRQs enabled, no spinlock held across uaccess_copy_from_user.
  // 5. Proof: cm_tmpfs_write_span returns(p => p.in_page_off + p.chunk <= 4096u64) (K_CORE).
  ```
- **Zone-3 Assembly:** Zero `.S` changes.

---

## 5. Concurrency, Lock Ranks, & IRQ Matrix

| Lock | Type | Canonical Rank | Protects | Notes |
| --- | --- | --- | --- | --- |
| `loop_dev->lo_mutex` | `Mutex` | `LOCK_RANK_FS_SUPER` (`10`) / `RANK_13` | Loop device backing file binding (`LOOP_SET_FD`) | Acquired before `LOCK_RANK_VFS_INODE` (`15`) of backing file |
| `devtmpfs_reg_lock` / `sysfs_tree_rwsem` | `RwSem` | `LOCK_RANK_VFS_INODE` (`15`) / `RANK_16` | Character/block major:minor driver table & `Kobject`/attribute tree | Read-held during device open & `sysfs` read/write |
| `tmpfs_inode->xattr_lock` | `RwSem` | `RANK_17` (sub-rank after `VFS_INODE` `15`, before `MM_VMA` `20`) | Per-inode xattr list | Strictly after `LOCK_RANK_VFS_INODE` (`15`) |
| `tmpfs_sb->quota_lock` | `SpinLock` | `LOCK_RANK_VFS_DCACHE` (`50`) / `RANK_52` | `used_pages`, `used_inodes` counters | Leaf under `LOCK_RANK_VFS_INODE` (`15`); never sleeps |
| `proc_pid_lock` | `SpinLockIrq` | `LOCK_RANK_TASK_PID` (`62`) | Snapshot of `task` PID/state/creds | Never held across `uaccess_copy_to_user` |

- **Critical Lock-Inversion Prevention (`/proc/self/maps`):** `procfs` acquires `target_mm->mmap_rwsem` (`LOCK_RANK_MM_VMA = 20`) ONLY while formatting into a kernel buffer, releases `mmap_rwsem`, and THEN calls `uaccess_copy_to_user` (which may fault and acquire caller's `mmap_rwsem`).
- **IRQ Context:** All `50_fs` pseudo-fs operations run strictly in process/syscall context (`HardIRQ`/`SoftIRQ`/`NMI` forbidden). Only `/dev/kmsg` readers wake via `klog` deferred workqueue (`SoftIRQ`-safe wakeup).

---

## 6. Hardened `--prove-strict` Obligations Table

| Target Symbol / Unit | Tier | Contract / Invariant / Theorem | `K_CORE` / Pass-D |
| --- | --- | --- | --- |
| `cm_hex8_parse` | **P2 + P3** | `returns(r => r == -22i64 \|\| (r >= 0i64 && r <= 0xFFFFFFFFi64))`; loop `invariant i <= 8usize && acc <= (1u64 << (4u32 * i)) - 1u64`; `decreases 8usize - i` | `K_CORE` (elides digit array bounds) |
| `cm_cpio_parse_entry` | **P2** | `requires offset <= buf_len`; `returns(e => e.err != 0i32 \|\| (e.name_off < e.data_off && e.data_off <= e.next_off && e.next_off <= buf_len && e.next_off > offset))` | `K_CORE` (elides initrd slice bounds) |
| `cm_tmpfs_quota_can_alloc` | **P2** | `returns(ok => !ok \|\| (used_pages + delta >= used_pages && used_pages + delta <= max_pages))` | `K_CORE` |
| `cm_tmpfs_write_span` | **P2** | `requires len > 0usize`; `returns(p => p.err != 0i32 \|\| (p.in_page_off < 4096u64 && p.chunk <= 4096u64 - p.in_page_off))` | `K_CORE` (elides 4 KiB page bounds) |
| `cm_tmpfs_truncate_plan` | **P2** | `returns(p => p.tail_zero_off < 4096u64 && p.tail_zero_off + p.tail_zero_len <= 4096u64)` | `K_CORE` |
| `cm_seq_put_bytes` | **P2 + P3** | `requires s.pos <= s.buf_cap`; `returns(s2 => s2.pos <= s2.buf_cap && s2.pos >= s.pos)`; loop `decreases count - i` | `K_CORE` (elides seq buffer writes) |
| `inmem_fs_proofs.dew`: `lemma_cpio_stream_terminates` | **P4** | Proves strict progress `next_off > offset` implies initramfs unpack terminates in `<= buf_len / 110` steps on ANY adversarial archive | Theorem (`0 assume`) |
| `inmem_fs_proofs.dew`: `lemma_tmpfs_truncate_tail_zero_exact` | **P4** | Proves if `new_size % 4096 == 0`, `tail_zero_len == 0`; else `tail_zero_off + tail_zero_len == 4096` | Theorem (`0 assume`) |
| `inmem_fs_proofs.dew`: `lemma_proc_seq_no_overflow` | **P4** | Proves arbitrary sequences of `cm_seq_put_*` never exceed `buf_cap` | Theorem (`0 assume`) |

---

## 7. Adversarial Edge Cases & Failure Modes

1. **Corrupted/Hostile `initramfs` CPIO:** Malformed hex digits, `namesize == 0`, `namesize` without trailing NUL, `filesize` overflowing `U32`/`USize`, path traversal `../../etc/shadow` inside archive -> cleanly rejected (`-EINVAL`) or normalized relative to rootfs without panic or OOB read.
2. **Sparse `tmpfs` OOM Bomb & `fallocate` Overflow:** Seeking to `1 TiB` and writing 1 byte must allocate only 1 page (not `256M` pages) and still charge `nr_blocks` accurately; writing past `size=` quota returns `-ENOSPC` without corrupting `i_size`.
3. **`mmap` + `ftruncate` Race (`SIGBUS`):** Shrinking a `tmpfs` file while mapped unmaps truncated PTEs (`unmap_mapping_range`); subsequent user access triggers `SIGBUS` instead of reading freed/reused physical frames.
4. **`/dev/full` & `/dev/zero` Edge Cases:** `writev` to `/dev/full` with 0-length iovec returns `0` or `-ENOSPC` consistently with Linux (`-ENOSPC` on non-zero write, `0` on zero-length write); `read` of `2 GiB` from `/dev/zero` clamps to `MAX_RW_COUNT` and checks `signal_pending()` every 64 KiB so `Ctrl-C` interrupts it promptly.
5. **`/proc/[pid]/*` Process Exit Race & Permission Check:** Target task exiting mid-read returns `-ESRCH` / `0` EOF cleanly without UAF (refcounted `Task`); reading `/proc/[other_pid]/maps`, `auxv`, `mem`, or `fd/*` enforces `ptrace_may_access(PTRACE_MODE_READ_FSCREDS)` (`-EACCES`).
6. **`/proc/[pid]/comm` Injection:** Process names containing spaces or `)` (e.g., `foo) (bar`) are printed verbatim inside `(%s)` in `/proc/[pid]/stat` matching Linux (`strrchr(')')` parser rule).
7. **Loop Device Self-Reference:** Binding `/dev/loop0` to `/dev/loop0` (or a block device) is rejected with `-EINVAL`.

---

## 8. Multi-Tier & Upstream Test Matrix

- **Tier 0 (`tests/unit/` — `just test-unit`):**
  - `test_cpio_newc_model.dew`: valid newc/crc archives, concatenated archives, `TRAILER!!!`, fuzzing 500 malformed/truncated/overflowing headers.
  - `test_tmpfs_model.dew`: sparse offsets up to `2^62`, truncate alignment edges (`0`, `1`, `4095`, `4096`, `4097`), quota exhaustion, xattr prefix/size boundaries.
  - `test_proc_format_model.dew`: `/proc/pid/maps` and `/proc/meminfo` exact golden strings, small-buffer truncation safety.
- **Tier 1 (`tests/sim/test_inmem_fs_sim.dew` — `just test-sim`):**
  - Unpack realistic synthetic BusyBox initramfs (dirs, symlinks, hardlinks, device nodes) into `tmpfs`; verify `SEEK_DATA`/`SEEK_HOLE`, `ftruncate` tail-zeroing, xattrs, `/dev/{null,zero,full,urandom}`, `/proc/self/{status,maps,fd,cmdline,mounts}`, `/sys/devices/system/cpu/online`.
- **Tier 2 (QEMU x86-64 & riscv64 `just test-qemu`):**
  - Boot with real QEMU `-initrd` cpio archive, unpack `/sbin/init`, verify initrd frames reclaimed to PMM, read `/proc/cpuinfo`, `/proc/meminfo`, `/proc/self/maps`.
- **Tier 3 (Upstream Conformance Suites — Milestone M4/M6/M11):**
  - **gVisor `test/syscalls/linux/`:** `tmpfs_test`, `proc_test`, `proc_isolated_test`, `dev_test`, `xattr_test`, `lseek_test` (`SEEK_DATA`/`SEEK_HOLE`).
  - **LTP:** `fs/tmpfs`, `syscalls/truncate01..03`, `syscalls/ftruncate01..04`, `kernel/fs/proc/proc01`, `syscalls/getxattr*`, `syscalls/setxattr*`.
  - **BusyBox / Alpine init:** `ps`, `free`, `uptime`, `ls /proc/self/fd`, `df -h`, `mount`, `mdev`.

---

## 9. Exit Gate Checklist

- [ ] `kernel/00_uabi/fs_magic_abi.dew` verified by `just check-uabi`.
- [ ] `just check-layers` passes cleanly.
- [ ] `just prove-strict` verifies `cpio_newc_model.dew`, `tmpfs_model.dew`, `proc_format_model.dew`, `inmem_fs_proofs.dew`, and all 5 filesystem modules with **0 `assume`**.
- [ ] `just audit-proofs` verifies P2–P4 contracts and termination proofs on all parsers/formatters.
- [ ] `just audit-unsafe` confirms 5-point `// SAFETY:` blocks and `<= 160` unsafe LOC.
- [ ] `just audit-locks` confirms zero lock-order inversions (especially `/proc/self/maps` vs `mmap_rwsem`).
- [ ] `just test-unit`, `just test-sim`, `just build-all`, and `just test-qemu` (including `-initrd` unpack + frame reclaim) pass on `x86_64` and `riscv64`.
- [ ] M4 Tier-3 gate: gVisor `tmpfs_test`, `proc_test`, `dev_test`, and LTP `proc01` pass.
