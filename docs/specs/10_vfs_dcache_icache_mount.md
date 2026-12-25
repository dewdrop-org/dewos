# Spec 10: VFS, Dcache, Icache, Path Resolution (`namei`), Mount Table, & FD Table

---

## 1. Subsystem ID, Layer, & Dependencies

| Field | Value |
| --- | --- |
| **Subsystem ID** | `SPEC-10` — `vfs_dcache_icache_mount` |
| **Layer** | `50_fs` (Core VFS, FD table, `namei`, mount table) |
| **Public Symbol Prefix** | `vfs_`, `fd_`, `dcache_`, `icache_`, `mnt_`, `namei_` (file-private: `local fn` / `local const`) |
| **Allowed Callee Layers** | `00_uabi`, `05_core_math`, `10_arch`, `15_sync`, `20_mm`, `30_time`, `40_sched` (`layer(caller) >= layer(callee)`) |
| **Forbidden Dependencies** | `60_drivers` (block/TTY drivers register via Layer-50 ops tables or upward callback registration from `60_drivers`), `70_net`, `80_security` (DAC/capability hooks injected via `VfsSecHooks` registered at boot), `85_syscall`, `90_init` |
| **Target Milestone** | **M4** (Core VFS, FD table, `namei`, mounts), extended in **M5** (mmap/page-cache integration) & **M7** (disk filesystems) |

### File Map
- `kernel/00_uabi/fs_abi.dew` — `Stat`, `Statx`, `LinuxDirent64`, `Iovec`, `OpenHow`, `Statfs`, `O_*`, `AT_*`, `RESOLVE_*`, `S_IF*`, `F_*`, `SEEK_*`, `MS_*`, `MNT_*`, `RWF_*`
- `kernel/05_core_math/fd_table_model.dew` — Pure verified FD bitmap/table state machine (`fd_alloc_lowest`, `fd_dup2_plan`, `fd_cloexec_sweep`, `RLIMIT_NOFILE`)
- `kernel/05_core_math/namei_model.dew` — Pure verified path component splitter, symlink depth counter (`MAXSYMLINKS = 40`), `RESOLVE_*` containment checks, DAC permission & sticky-bit evaluator
- `kernel/05_core_math/mount_tree_model.dew` — Pure verified mount-tree cycle/descendant detector, `pivot_root` structural validator, bind/propagation flag validator
- `kernel/05_core_math/proofs/vfs_proofs.dew` — P4 theorems (FD lowest-free uniqueness, `MAXSYMLINKS` termination, `RESOLVE_BENEATH`/`IN_ROOT` escape impossibility, mount-tree acyclicity)
- `kernel/50_fs/fd_table.dew` — Runtime `FdTable`, `File`, `FileOps`, `dup`/`dup2`/`dup3`, `fcntl`, `close`/`close_range`
- `kernel/50_fs/vfs_core.dew` — `Superblock`, `Inode`, `Dentry`, `VfsMount`, `SuperOps`, `InodeOps`, `Dcache`, `Icache`, `Stat`/`Statx`
- `kernel/50_fs/namei.dew` — `namei_lookup_at`, `openat`/`openat2`, `mkdirat`, `mknodat`, `unlinkat`, `renameat2`, `linkat`, `symlinkat`, `readlinkat`, `fchmodat`, `fchownat`, `utimensat`, `faccessat2`
- `kernel/50_fs/mount.dew` — `mount`, `umount2`, `pivot_root`, `statfs`/`fstatfs`, mount namespace root bindings
- `tests/unit/test_fd_table_model.dew`, `tests/unit/test_namei_model.dew`, `tests/unit/test_mount_tree_model.dew`
- `tests/sim/test_vfs_sim.dew`

---

## 2. Linux UABI Contract

### 2.1 Syscalls (x86-64 / `asm-generic` RV64 & AArch64)

| Syscall | x86-64 `#` | Generic `#` | Signature / Semantics |
| --- | ---: | ---: | --- |
| `read` / `write` | `0` / `1` | `63` / `64` | Update `f_pos` under `f_pos_lock` for seekable files; `0` returns `0` after FD validation |
| `pread64` / `pwrite64` | `17` / `18` | `67` / `68` | Positional I/O without modifying `f_pos`; `-ESPIPE` on pipes/sockets; `-EINVAL` if `offset < 0` |
| `readv` / `writev` | `19` / `20` | `65` / `66` | Scatter/gather up to `UIO_MAXIOV = 1024`; total length clamped to `MAX_RW_COUNT = 0x7FFFF000` |
| `preadv` / `pwritev` | `295` / `296` | `69` / `70` | Split `pos_l`/`pos_h` 64-bit offset; `offset == -1` uses current `f_pos` only in `preadv2`/`pwritev2` |
| `preadv2` / `pwritev2` | `327` / `328` | `286` / `287` | Flags: `RWF_HIPRI`, `RWF_DSYNC`, `RWF_SYNC`, `RWF_NOWAIT`, `RWF_APPEND`; unknown flag -> `-EOPNOTSUPP` |
| `open` / `openat` / `openat2` | `2` / `257` / `437` | `—` / `56` / `437` | `openat2` takes `UserPtr<OpenHow>` + `size` (`>= 24`, extensible zero-tail check -> `-E2BIG`) |
| `close` / `close_range` | `3` / `436` | `57` / `436` | `close_range(first, last, flags)`: `CLOSE_RANGE_UNSHARE`, `CLOSE_RANGE_CLOEXEC` |
| `lseek` | `8` | `62` | `SEEK_SET(0)`, `SEEK_CUR(1)`, `SEEK_END(2)`, `SEEK_DATA(3)`, `SEEK_HOLE(4)` |
| `dup` / `dup2` / `dup3` | `32` / `33` / `292` | `23` / `—` / `24` | `dup3`: `oldfd == newfd` -> `-EINVAL`; only `O_CLOEXEC` permitted in `flags` |
| `fcntl` | `72` | `25` | `F_DUPFD`, `F_DUPFD_CLOEXEC`, `F_GETFD`, `F_SETFD`, `F_GETFL`, `F_SETFL`, `F_GETLK`/`F_SETLK`/`F_SETLKW`, `F_OFD_*`, `F_GETOWN`/`F_SETOWN` |
| `stat` / `fstat` / `lstat` / `newfstatat` | `4`/`5`/`6`/`262` | `—`/`80`/`—`/`79` | Populate arch-exact `Stat` (`144` bytes on x86-64, `128` bytes on `asm-generic` RV64/AArch64) |
| `statx` | `332` | `291` | `Statx` (`256` bytes, identical across x86-64/RV64/AArch64), `AT_EMPTY_PATH`, `AT_STATX_SYNC_AS_STAT`/`FORCE_SYNC`/`DONT_SYNC` |
| `getdents64` | `217` | `61` | Packed 8-byte aligned `LinuxDirent64` records; `-EINVAL` if buffer too small for first entry |
| `access` / `faccessat` / `faccessat2` | `21`/`269`/`439` | `—`/`48`/`439` | `AT_EACCESS`, `AT_SYMLINK_NOFOLLOW`, `AT_EMPTY_PATH`; checks real UID/GID unless `AT_EACCESS` |
| `chdir` / `fchdir` / `getcwd` | `80`/`81`/`79` | `49`/`50`/`17` | `getcwd` returns length incl. NUL (Linux ABI), `-ERANGE` if `size` too small, `"(unreachable)"` if detached |
| `chroot` | `161` | `51` | Requires `CAP_SYS_CHROOT`; updates `fs_struct.root` without changing `cwd` |
| `mkdirat` / `mknodat` | `258` / `259` | `34` / `33` | Applies `umask`; `mknodat` checks `CAP_MKNOD` for block/char devices |
| `unlinkat` | `263` | `35` | `AT_REMOVEDIR` removes empty dir (`-ENOTEMPTY` / `-EBUSY` if mountpoint); checks sticky bit (`S_ISVTX`) |
| `renameat` / `renameat2` | `264` / `316` | `38` / `276` | `RENAME_NOREPLACE`, `RENAME_EXCHANGE`, `RENAME_WHITEOUT`; rejects `NOREPLACE|EXCHANGE` (`-EINVAL`) |
| `linkat` / `symlinkat` / `readlinkat` | `265`/`266`/`267` | `37`/`36`/`78` | `linkat` respects `AT_SYMLINK_FOLLOW` & `AT_EMPTY_PATH`; `readlinkat` does NOT NUL-terminate |
| `truncate` / `ftruncate` | `76` / `77` | `45` / `46` | `-EINVAL` if `length < 0`; clears `S_ISUID`/`S_ISGID` on non-privileged truncate |
| `fchmodat` / `fchmod` / `fchownat` / `fchown` | `268`/`91`/`260`/`93` | `53`/`52`/`54`/`55` | `fchmodat2` (`452`) supports `AT_SYMLINK_NOFOLLOW` (`-EOPNOTSUPP` on symlinks) |
| `utimensat` | `280` | `88` | `UTIME_NOW = 0x3FFFFFFF`, `UTIME_OMIT = 0x3FFFFFFE` |
| `mount` / `umount2` / `pivot_root` | `165`/`166`/`155` | `40`/`39`/`41` | `MS_RDONLY`, `MS_NOSUID`, `MS_NODEV`, `MS_NOEXEC`, `MS_REMOUNT`, `MS_BIND`, `MS_MOVE`, `MS_REC`, `MS_PRIVATE`/`SHARED`/`SLAVE`, `MNT_DETACH`, `MNT_FORCE`, `MNT_EXPIRE`, `UMOUNT_NOFOLLOW` |
| `statfs` / `fstatfs` | `137` / `138` | `43` / `44` | `Statfs` (`120` bytes on x86-64/RV64) |
| `sync` / `syncfs` / `fsync` / `fdatasync` | `162`/`306`/`74`/`75` | `81`/`267`/`82`/`83` | `fsync` on pipe/socket returns `-EINVAL` |
| `umask` | `95` | `166` | Returns previous `umask & 0o777`; sets new `mask & 0o777` |

### 2.2 Exact `#repr(C)` UABI Structs (`kernel/00_uabi/fs_abi.dew`)

```dew
#repr(C)
pub struct OpenHow {
    flags: U64;
    mode: U64;
    resolve: U64;
} // sizeof == 24usize, alignof == 8usize

#repr(C)
pub struct Iovec {
    iov_base: USize;
    iov_len: USize;
} // sizeof == 16usize, alignof == 8usize

#repr(C)
pub struct LinuxDirent64Header {
    d_ino: U64;
    d_off: I64;
    d_reclen: U16;
    d_type: U8;
    // followed by NUL-terminated d_name[] + zero padding to 8-byte boundary
} // offsetof(d_name) == 19usize

#repr(C)
pub struct StatxTimestamp {
    tv_sec: I64;
    tv_nsec: U32;
    reserved: I32;
} // sizeof == 16usize

#repr(C)
pub struct Statx {
    stx_mask: U32;
    stx_blksize: U32;
    stx_attributes: U64;
    stx_nlink: U32;
    stx_uid: U32;
    stx_gid: U32;
    stx_mode: U16;
    spare0: U16;
    stx_ino: U64;
    stx_size: U64;
    stx_blocks: U64;
    stx_attributes_mask: U64;
    stx_atime: StatxTimestamp;
    stx_btime: StatxTimestamp;
    stx_ctime: StatxTimestamp;
    stx_mtime: StatxTimestamp;
    stx_rdev_major: U32;
    stx_rdev_minor: U32;
    stx_dev_major: U32;
    stx_dev_minor: U32;
    stx_mnt_id: U64;
    stx_dio_mem_align: U32;
    stx_dio_offset_align: U32;
    stx_subvol: U64;
    stx_atomic_write_unit_min: U32;
    stx_atomic_write_unit_max: U32;
    stx_atomic_write_segments_max: U32;
    stx_dio_read_offset_align: U32;
    spare3: [U64; 9];
} // sizeof == 256usize, alignof == 8usize
```

Architecture-specific `Stat` (`x86_64` `144` bytes vs `asm-generic` `128` bytes) is guarded by `#feature(target == "x86_64")` vs `#feature(target != "x86_64")` and cross-checked against host Linux headers by `just check-uabi`.

### 2.3 Key Constants & Errno Precedence

- `OPEN_HOW_SIZE_VER0 = 24u64`, `PATH_MAX = 4096usize`, `NAME_MAX = 255usize`, `MAXSYMLINKS = 40u32`, `AT_FDCWD = -100i32`.
- `RESOLVE_NO_XDEV = 0x01u64`, `RESOLVE_NO_MAGICLINKS = 0x02u64`, `RESOLVE_NO_SYMLINKS = 0x04u64`, `RESOLVE_BENEATH = 0x08u64`, `RESOLVE_IN_ROOT = 0x10u64`, `RESOLVE_CACHED = 0x20u64`.
- **Deterministic `openat2` Errno Precedence:**
  1. `size < 24` or `size > PAGE_SIZE` -> `-EINVAL`; unreadable `how` or non-zero unknown trailing bytes -> `-EFAULT` / `-E2BIG`.
  2. Unknown bits in `how.flags` or `how.resolve` -> `-EINVAL`.
  3. `(how.flags & (O_CREAT | O_TMPFILE)) == 0 && how.mode != 0` -> `-EINVAL` (Linux `openat2` strictness).
  4. `(how.mode & ~0o7777u64) != 0` -> `-EINVAL`.
  5. `RESOLVE_BENEATH` combined with `RESOLVE_IN_ROOT` -> `-EINVAL`.
  6. Unreadable `pathname` -> `-EFAULT`; empty path without `AT_EMPTY_PATH` -> `-ENOENT`; component length `> 255` -> `-ENAMETOOLONG`; total path `>= 4096` -> `-ENAMETOOLONG`.
  7. Invalid `dirfd` (not `AT_FDCWD` and not open) -> `-EBADF`; relative path with non-directory `dirfd` -> `-ENOTDIR`.
  8. `RESOLVE_BENEATH` escape (`..` above start or leading `/`) -> `-EXDEV`; `RESOLVE_NO_XDEV` mount crossing -> `-EXDEV`; `RESOLVE_NO_SYMLINKS` on symlink -> `-ELOOP`.
  9. Symlink depth exceeds `40` -> `-ELOOP`.
  10. Missing intermediate component -> `-ENOENT`; non-dir intermediate -> `-ENOTDIR`; missing search (`X`) bit -> `-EACCES`.
  11. `O_CREAT | O_EXCL` on existing target (even dangling symlink) -> `-EEXIST`; `O_DIRECTORY` on non-dir -> `-ENOTDIR`; `O_WRONLY`/`O_RDWR` on directory -> `-EISDIR`; `O_NOFOLLOW` on symlink (without `O_PATH`) -> `-ELOOP`.
  12. Read-only mount/filesystem on mutating open -> `-EROFS`; DAC failure -> `-EACCES`.
  13. FD allocation exceeds `RLIMIT_NOFILE` -> `-EMFILE`; system open-file limit -> `-ENFILE`.

---

## 3. Zone-1 Pure-Core Design

All pure models live in `kernel/05_core_math/` with **zero `unsafe`**, **zero raw pointers**, no top-level `freestanding;`, and fixed-size `#repr(C)` structs suitable for both `dew test` and `--os=none --profile=kernel`.

### 3.1 `fd_table_model.dew`
- **State representation:** Fixed hierarchical 2-level bitmap model `FdBitmapModel` (`l1: U64`, `l2: [U64; 64]`, capacity up to `4096` FDs per table chunk; extendable via slab-backed indirect table in Zone 2), parallel `cloexec_bits: [U64; 64]`, `rlimit_nofile: U32`, and `open_count: U32`.
- **Operations:**
  - `cm_fd_alloc_from(m: Ref<FdBitmapModel>, min_fd: U32, rlimit: U32) -> I32`: Scans `l1`/`l2` starting at `min_fd` using `ctz64`; returns lowest free `fd` with `min_fd <= fd < min(rlimit, capacity)` or `-24i32` (`-EMFILE`).
  - `cm_fd_dup2_plan(old_open: Bool, oldfd: U32, newfd: U32, rlimit: U32, is_dup3: Bool, flags: U32) -> DupPlan`: Pure decision enum (`DupNoop`, `DupInstall`, `DupReplace`, `DupError(I32)`) encoding exact `dup2` vs `dup3` semantics (`oldfd == newfd` noop in `dup2`, `-EINVAL` in `dup3`; `newfd >= rlimit` -> `-EBADF`).
  - `cm_fd_cloexec_mask(open_word: U64, cloexec_word: U64) -> U64`: Computes surviving FD word `open_word & ~cloexec_word` and closed bitmask `open_word & cloexec_word` for `execve`.
  - `cm_fd_close_range_clamp(first: U32, last: U32, cap: U32) -> RangeClamp`: Rejects `first > last` (`-EINVAL`) and clamps `last` to `cap - 1u32` safely without wraparound.

### 3.2 `namei_model.dew`
- **Component Walker (`cm_path_next_component`):** Pure cursor `(pos: USize, len: USize)` scanning a `[U8; 4096]` byte buffer. Collapses consecutive `'/'`, detects trailing slash (`must_be_dir`), classifies `.` (`CompDot`), `..` (`CompDotDot`), normal (`CompName(off, clen)` with `1 <= clen <= 255`), or error (`-ENAMETOOLONG`).
- **Symlink & Scope State Machine (`NameiState`):**
  - Tracks `symlink_depth: U32` (strict bound `<= MAXSYMLINKS = 40u32`), `beneath_depth: U32` (for `RESOLVE_BENEATH` — decrementing at `0` immediately returns `-EXDEV`), `in_root: Bool` (clamps `..` at `dirfd` root and re-anchors leading `/` to `dirfd`), `no_xdev: Bool`, `no_symlinks: Bool`, `no_magiclinks: Bool`.
- **DAC & Sticky-Bit Evaluator (`cm_vfs_check_dac`, `cm_vfs_check_sticky`):**
  - Pure function of `(fsuid, fsgid, supp_groups_match, inode_uid, inode_gid, inode_mode, req_mask, has_dac_override, has_dac_read_search)` returning `0i32` or `-EACCES`.
  - Sticky bit (`S_ISVTX` on parent directory during `unlink`/`rename`): permits only if `fsuid == 0` with `CAP_FOWNER`, `fsuid == dir_uid`, or `fsuid == target_uid`; otherwise `-EPERM`.
- **`OpenHow` Validator (`cm_validate_open_how`):** Pure check of all `openat2` flag/mode/resolve incompatibilities before any lock or VFS walk.

### 3.3 `mount_tree_model.dew`
- **Static Tree Validator (`MountTreeModel`):** Fixed node table `[MountNode; 256]` storing `(id, parent_id, mnt_flags, prop_group, busy_refs)`.
- **`cm_mnt_is_descendant(tree, candidate, ancestor)`:** Bounded ancestor walk (`decreases remaining_nodes`) preventing mount loops (`MS_MOVE` of an ancestor under its own descendant -> `-EINVAL`).
- **`cm_mnt_validate_pivot_root(new_root, put_old, current_root, is_shared_parent)`:** Enforces Linux `pivot_root(2)` preconditions (`new_root` and `put_old` are dirs, `put_old` is at or underneath `new_root`, `new_root` is a mountpoint, neither is on rootfs, parent mount not `MS_SHARED`).

---

## 4. Zone-2 / Zone-3 Unsafe Shell & Hardware Interface

### 4.1 VFS Object Lifetime & Vtables (`kernel/50_fs/vfs_core.dew`)
- **`Superblock`**, **`Inode`**, **`Dentry`**, **`File`**, **`VfsMount`**: Allocated from Layer-20 slab caches (`slab_alloc`), reference-counted with atomic `U32` refcounts (`atomic_fetch_add_relaxed` / `atomic_fetch_sub_acq_rel` -> destroy on `1 -> 0` transition).
- **Polymorphism without heap closures:** Explicit `#repr(C)` function-pointer tables (`SuperOps`, `InodeOps`, `FileOps`, `DentryOps`) stored as `const` static tables in `.rodata` per filesystem driver; zero dynamic code generation.
- **Dcache & Icache:** Fixed power-of-two open-addressed or intrusive hash buckets (`DCACHE_BUCKETS = 1024usize`, `ICACHE_BUCKETS = 1024usize`) using SipHash-2-4 seeded from `drv_csprng` (prevents hash-flooding DoS). Negative dentries cached with bounded LRU eviction so repeated `ENOENT` lookups do not thrash disk.
- **Userspace Copy Discipline:**
  - `namei_copy_path_from_user(uptr: UserPtr<U8>, dst: Ref<[U8; 4096]>)` validates `uaccess_access_ok` and invokes Zone-3 `.dew_extable`-guarded `uaccess_strncpy_from_user` **once** (eliminating TOCTOU double-fetch).
  - `stat`, `statx`, `statfs`, and `getdents64` build complete structs on a zero-initialized kernel stack buffer (`zeroed::<Statx>()`), ensuring zero kernel stack information leaks through padding bytes, before calling `uaccess_copy_to_user`.

### 4.2 5-Point `// SAFETY:` Template & Budget
- **Unsafe LOC Budget for `50_fs/{fd_table,vfs_core,namei,mount}.dew`:** `<= 180` unsafe LOC total (restricted to slab object casting, intrusive list link traversal under bucket lock, and `UserPtr<T>` marshaling).
- Every `unsafe` block carries:
  ```dew
  // SAFETY:
  // 1. Validity/Bounds: fd < table.capacity verified by cm_fd_alloc_from / bounds guard; slot pointer non-null when bitmap bit is set.
  // 2. Alignment: File struct allocated from slab_file_cache with 64-byte alignment >= alignof::<File>().
  // 3. Aliasing: files->file_lock (LOCK_RANK_FD_TABLE = 55) held exclusively during slot install/remove; readers take atomic ref before unlocking.
  // 4. Context: Process syscall context; IRQs enabled; no higher-rank spinlock held.
  // 5. Proof: cm_fd_alloc_from returns(r => r < 0 || (r as U32) < cap) (K_CORE).
  ```
- **Zone-3 Assembly:** Zero new `.S` code; reuses `uaccess.S` (`.dew_extable`).

---

## 5. Concurrency, Lock Ranks, & IRQ Matrix

### 5.1 Lock Hierarchy (Aligned with `docs/safety/LOCK_ORDERING.md`, `RANK_05` -> `RANK_95`)

| Lock | Type | Canonical Rank | Protects | Ordering Rule |
| --- | --- | --- | --- | --- |
| `mnt_ns_rwsem` | `RwSem` | `LOCK_RANK_NS_CGROUP` (`05`) | Mount tree topology, `mount`/`umount2`/`pivot_root` | Read-held during mount crossing; write-held on topology mutation |
| `sb->s_umount_rwsem` | `RwSem` | `LOCK_RANK_FS_SUPER` (`10`) | Superblock mount/remount/unmount lifecycle | Acquired after `LOCK_RANK_NS_CGROUP` |
| `sb->s_rename_mutex` | `Mutex` | `LOCK_RANK_VFS_RENAME` (`12`) | Cross-directory `renameat2` serialization per superblock | Acquired before locking two directory inodes |
| `file->f_pos_lock` | `Mutex` | `RANK_14` (sub-rank of VFS sleepable) | `f_pos` atomicity for regular/dir `read`/`write`/`lseek`/`getdents64` | Strictly before `LOCK_RANK_VFS_INODE` (`15`) |
| `inode->i_rwsem` | `RwSem` | `LOCK_RANK_VFS_INODE` (`15`) | Inode metadata, dir entries, truncate | Ancestor before child; siblings in ascending `(sb_id, ino)` under `LOCK_RANK_VFS_RENAME` (`12`) |
| `page_cache_lock` | `Mutex` | `LOCK_RANK_MM_PAGECACHE` (`25`) | File page-cache writeback / truncate / folio sleep lock | Strictly after `LOCK_RANK_MM_VMA` (`20`) so `#PF` never touches `VFS_INODE` (`15`) |
| `dcache_bucket_lock[h]` / `icache` | `SpinLock` | `LOCK_RANK_VFS_DCACHE` (`50`) | Dcache & icache hash chains & LRU links | Parent dentry before child; unrelated buckets in ascending index |
| `files->file_lock` | `SpinLock` | `LOCK_RANK_FD_TABLE` (`55`) | Process FD bitmap & slot array (`FdTable`) | Never sleep or call `uaccess` while held; pre-allocate `File` before locking |

> **Critical Discipline:** `LOCK_RANK_NS_CGROUP` (`05`) < `FS_SUPER` (`10`) < `VFS_RENAME` (`12`) < `VFS_INODE` (`15`) < `MM_VMA` (`20`) < `MM_PAGECACHE` (`25`) < **[SLEEPABLE/ATOMIC BOUNDARY `50`]** < `VFS_DCACHE` (`50`) < `FD_TABLE` (`55`) < `MM_SLAB` (`90`) < `MM_PMM` (`92`). Never call `uaccess_copy_*` while holding any spinlock (`>= 50`).

### 5.2 IRQ & Execution Context Matrix

| Operation | Process/Syscall | SoftIRQ | HardIRQ | NMI |
| --- | --- | --- | --- | --- |
| `namei` / `openat2` / `mount` / `getdents64` | Allowed (may sleep) | Forbidden | Forbidden | Forbidden |
| `fd_lookup_get_ref` (`files->file_lock`) | Allowed | Forbidden | Forbidden | Forbidden |
| `file_put_async` (deferred close queue) | Allowed | Allowed (enqueues work) | Forbidden | Forbidden |
| RCU path walk fast-path (M11 opt) | Allowed | Forbidden | Forbidden | Forbidden |

---

## 6. Hardened `--prove-strict` Obligations Table

All obligations compile with `dew prove --prove-strict`, **0 `assume`**, **0 checkbox proofs**.

| Target Symbol / Unit | Tier | Contract / Invariant / Theorem | `K_CORE` / Pass-D |
| --- | --- | --- | --- |
| `cm_fd_alloc_from` | **P2 + P3** | `requires min_fd <= cap && rlimit <= cap`; `returns(r => r == -24i32 \|\| (r >= (min_fd as I32) && (r as U32) < rlimit && (r as U32) < cap))`; loop `invariant word_idx <= 64usize`; `decreases 64usize - word_idx` | `K_CORE` (elides FD slot array bounds check) |
| `cm_fd_dup2_plan` | **P2** | `returns(p => ...)` proves `dup3` never returns `DupNoop` on `oldfd == newfd` and rejects invalid flags | `K_CORE` |
| `cm_fd_close_range_clamp` | **P2** | `returns(r => r.err != 0 \|\| (r.start <= r.end && r.end < cap))` | `K_CORE` (elides range-close loop bounds) |
| `cm_path_next_component` | **P2 + P3** | `requires pos <= len && len <= 4096usize`; `returns(c => c.next_pos >= pos && c.next_pos <= len && (c.kind != COMP_NAME \|\| (c.clen >= 1usize && c.clen <= 255usize)))`; loop `invariant i >= pos && i <= len`; `decreases len - i` | `K_CORE` (elides path buffer bounds) |
| `cm_namei_step_symlink` | **P2** | `requires depth <= 40u32`; `returns(r => (depth == 40u32 ==> r == -40i32) && (r >= 0i32 ==> (r as U32) == depth + 1u32 && (r as U32) <= 40u32))` | `K_CORE` |
| `cm_namei_step_dotdot` | **P2** | `returns(r => (resolve_beneath && depth == 0u32) ==> r.err == -18i32)` (`-EXDEV`) | `K_CORE` |
| `cm_validate_open_how` | **P2** | `returns(e => e == 0i32 \|\| e == -22i32)`; proves `(RESOLVE_BENEATH \| RESOLVE_IN_ROOT)` always yields `-EINVAL` | `K_CORE` |
| `cm_vfs_check_dac` | **P2** | Proves root-with-`CAP_DAC_OVERRIDE` bypasses R/W and requires >=1 exec bit for X on non-dirs | `K_CORE` |
| `cm_mnt_is_descendant` | **P3** | Loop `invariant steps <= max_nodes && cur < max_nodes`; `decreases max_nodes - steps` | `K_CORE` |
| `vfs_proofs.dew`: `lemma_fd_alloc_lowest_free` | **P4** | Proves no smaller `k` in `[min_fd, returned_fd)` has bit `0` in `FdBitmapModel` | Theorem (`0 assume`) |
| `vfs_proofs.dew`: `lemma_resolve_beneath_no_escape` | **P4** | Inductive proof over any component sequence that `RESOLVE_BENEATH` never reaches `beneath_depth < 0` | Theorem (`0 assume`) |
| `vfs_proofs.dew`: `lemma_symlink_loop_terminates` | **P4** | Proves any symlink graph (including self-loop `a -> a` and mutual `a -> b -> a`) terminates in `<= 41` expansions with `-ELOOP` | Theorem (`0 assume`) |
| `vfs_proofs.dew`: `lemma_mount_move_acyclic` | **P4** | Proves rejecting `cm_mnt_is_descendant(dst, src)` preserves strict tree acyclicity | Theorem (`0 assume`) |

---

## 7. Adversarial Edge Cases & Failure Modes

1. **Symlink Bomb & Mutual Loops (`a -> b -> a`, `a -> a/a/a`):** Enforced strictly by `symlink_depth <= 40` across the entire `namei` call (not per-component), returning `-ELOOP` deterministically.
2. **`openat2` Escape Attacks (`RESOLVE_BENEATH` / `RESOLVE_IN_ROOT`):** Symlinks pointing to `/etc/passwd` or `../../../../etc/shadow` are re-evaluated against `beneath_depth` (`-EXDEV`) or clamped inside `dirfd` root (`RESOLVE_IN_ROOT`), including `/proc/self/fd/N` magic-link traversal (`RESOLVE_NO_MAGICLINKS` -> `-ELOOP`).
3. **TOCTOU Path & `OpenHow` Double-Fetch:** Pathname and `OpenHow` are copied exactly once into kernel stack/slab buffers before validation.
4. **Cross-Directory `renameat2` Deadlock & Cycle Creation (`rename("/a/b", "/a/b/c")`):** Serialized by `sb->s_rename_mutex` (`RANK_20`); ancestor walk detects moving a directory under itself and returns `-EINVAL`.
5. **Unlink While Open / Unlink Directory Mountpoint:** Open FD holds `Inode` refcount (`i_nlink == 0`, `i_ref > 0`); inode data survives until final `close`, then `evict_inode` frees blocks. Unlinking or rmdir-ing an active mountpoint returns `-EBUSY`.
6. **FD Exhaustion & `dup2` Self-Race:** `dup2(fd, fd)` checks `fd` is open (else `-EBADF`) and returns `fd` without clearing `O_CLOEXEC`. `dup3(fd, fd, ...)` returns `-EINVAL`. Concurrent `close` + `open` under `CLONE_FILES` serialized by `files->file_lock`.
7. **`readv`/`writev` Integer Overflow:** Sum of `iov_len` checked using saturating/overflow-safe `U64` addition; `iovcnt > 1024` or `< 0` -> `-EINVAL`; total clamped to `0x7FFFF000` (`MAX_RW_COUNT`), matching Linux.
8. **`getdents64` Truncated Buffer / Concurrent Dir Mutation:** If `count` cannot fit even the first entry (`19 + name_len + 1` rounded up to 8), returns `-EINVAL`; if at least one entry already written, returns bytes written without advancing cookie past unfitting entry.
9. **Umapping/Detaching Mount While Busy (`MNT_DETACH`):** Normal `umount2(..., 0)` returns `-EBUSY` if any open file or `cwd` references the mount; `MNT_DETACH` unlinks mount from namespace immediately and tears down superblock when last `VfsMount` ref drops to 0.
10. **Sticky Bit & Setuid Stripping:** `truncate`/`write` by non-root clears `S_ISUID` and (if group-exec set) `S_ISGID`; `unlink`/`rename` in `01777` `/tmp` enforces `cm_vfs_check_sticky`.

---

## 8. Multi-Tier & Upstream Test Matrix

- **Tier 0 (`tests/unit/` — host `just test-unit`):**
  - `test_fd_table_model.dew`: lowest-free allocation across 64-bit word boundaries, `RLIMIT_NOFILE` shrinking below existing high FDs, `dup2`/`dup3` matrix, `close_range` overflow edges, `O_CLOEXEC` sweep.
  - `test_namei_model.dew`: 100+ path edge cases (`""`, `"/"`, `"///"`, `"a/."`, `"a/.."`, 255 vs 256 char names, 4095 vs 4096 paths, trailing slash on symlink, `RESOLVE_BENEATH`/`IN_ROOT`/`NO_SYMLINKS`, DAC + sticky-bit truth table).
  - `test_mount_tree_model.dew`: nested mounts, bind mounts, `MS_MOVE` cycle rejection, `pivot_root` validation.
- **Tier 1 (`tests/sim/test_vfs_sim.dew` — host `just test-sim`):**
  - Multi-threaded simulated VFS stress: concurrent `open`/`unlink`/`renameat2(RENAME_EXCHANGE)`/dcache eviction, lockdep rank verification, unlinked-open-file persistence, `openat2` extension struct zero-tail check.
- **Tier 2 (QEMU x86-64 & riscv64 `just test-qemu`):**
  - In-kernel VFS selftest mounting rootfs + tmpfs, verifying `.dew_extable` `-EFAULT` on bad `UserPtr` in `openat2`/`statx`/`getdents64`/`readv`.
- **Tier 3 (Upstream Conformance Suites — Milestone M4/M11):**
  - **gVisor `test/syscalls/linux/`:** `open_test`, `open_create_test`, `stat_test`, `stat_times_test`, `statfs_test`, `read_test`, `write_test`, `readv_test`, `pread64_test`, `pwrite64_test`, `lseek_test`, `dup_test`, `fcntl_test`, `close_range_test`, `unlink_test`, `rename_test`, `link_test`, `symlink_test`, `mkdir_test`, `chmod_test`, `chown_test`, `utimes_test`, `chdir_test`, `chroot_test`, `access_test`, `getdents_test`, `mount_test`, `pivot_root_test`.
  - **Linux `kselftest`:** `tools/testing/selftests/openat2/` (`openat2_test`, `resolve_test`, `rename_attack_test`), `tools/testing/selftests/core/close_range_test`.
  - **LTP `syscalls`:** `openat01..04`, `openat201..03`, `dup201..07`, `dup3_01..02`, `fcntl01..39`, `statx01..12`, `getdents01..02`, `renameat201..02`, `preadv201..03`, `pwritev201..03`, `mount01..07`, `umount2_01..06`, `pivot_root01`.

---

## 9. Exit Gate Checklist

- [ ] `kernel/00_uabi/fs_abi.dew` passes `just check-uabi` (byte-exact `sizeof`/`offsetof` vs host Linux `x86_64` & `asm-generic` headers).
- [ ] `just check-layers` passes with zero upward or cross-arch dependencies.
- [ ] `just prove-strict` verifies `fd_table_model.dew`, `namei_model.dew`, `mount_tree_model.dew`, `vfs_proofs.dew`, and all `50_fs/` files with **0 `assume`**.
- [ ] `just audit-proofs` confirms P2–P4 contracts and zero vacuous/checkbox proofs.
- [ ] `just audit-unsafe` confirms 5-point `// SAFETY:` blocks and `<= 180` unsafe LOC.
- [ ] `just audit-locks` confirms strict ascending rank order (`LOCK_RANK_NS_CGROUP` `05` -> `LOCK_RANK_FD_TABLE` `55` -> `LOCK_RANK_MM_SLAB` `90`) and zero `uaccess` under spinlock.
- [ ] `just test-unit`, `just test-sim`, `just build-all`, and `just test-qemu` pass cleanly on both `x86_64` and `riscv64`.
- [ ] M4 Tier-3 gate: 100% pass on `kselftest/openat2`, `kselftest/core/close_range_test`, and core gVisor VFS tests listed in Section 8.
