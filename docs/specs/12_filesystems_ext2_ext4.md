# Spec 12: Persistent Disk Filesystems (`ext2` / `ext4` + JBD2 Journaling)

---

## 1. Subsystem ID, Layer, & Dependencies

| Field | Value |
| --- | --- |
| **Subsystem ID** | `SPEC-12` — `filesystems_ext2_ext4` |
| **Layer** | `50_fs` (Persistent block-backed filesystem driver) |
| **Public Symbol Prefix** | `ext2_`, `ext4_`, `jbd2_` (file-private: `local fn` / `local const`) |
| **Allowed Callee Layers** | `00_uabi`, `05_core_math`, `10_arch`, `15_sync`, `20_mm` (page cache / buffer cache), `30_time`, `40_sched`, and Layer-50 VFS/block-interface (`vfs_*`, `vfs_blk_submit_bio` ops table) |
| **Forbidden Dependencies** | Direct calls to `60_drivers` (block devices register `BlkDevOps` into Layer-50 block registry), `70_net`, `80_security`, `85_syscall`, `90_init` |
| **Target Milestone** | **M7** (`ext2` full RW + `ext4` extents, HTree dirs, 64-bit groups, JBD2 ordered journaling, `fsync`/`fdatasync`, `fallocate`, crash-consistency) |

### File Map
- `kernel/00_uabi/ext4_disk_abi.dew` — `#repr(C)` little-endian on-disk structures (`Ext4SuperBlock`, `Ext4GroupDesc64`, `Ext4Inode`, `Ext4DirEntry2`, `Ext4ExtentHeader`/`Idx`/`Leaf`, `Ext4DxRoot`/`DxEntry`, `Jbd2SuperBlock`, `Jbd2Header`, `Jbd2BlockTag3`), `EXT4_SUPER_MAGIC = 0xEF53`, `FALLOC_FL_*`, `FS_IOC_*`
- `kernel/05_core_math/ext2_model.dew` — Pure verified `ext2`/`ext4` superblock validator, block-group geometry calculator, bitmap allocator math, indirect-block (direct/single/double/triple) index splitter, ext4 extent-tree validator & binary search, HTree SipHash/half-MD4 hash & directory record walker, CRC32C checksum verifier
- `kernel/05_core_math/jbd2_model.dew` — Pure verified JBD2 ring-buffer wraparound arithmetic, transaction sequence state machine, revoke-table lookup, and replay pass planner (scan -> revoke -> replay)
- `kernel/05_core_math/proofs/ext4_proofs.dew` — P4 theorems (superblock geometry overflow freedom, extent-tree strict monotonicity & depth bound `<= 5`, indirect-block disjointness, directory entry walk termination, JBD2 ring wraparound safety)
- `kernel/50_fs/ext4_sb.dew` — Mount/remount/unmount, superblock feature negotiation (`INCOMPAT`/`RO_COMPAT`/`COMPAT`), block-group descriptor cache, orphan list recovery
- `kernel/50_fs/ext4_balloc.dew` — Block & inode bitmap allocator/deallocator with per-group reservation and CRC32C checksum updates
- `kernel/50_fs/ext4_extent.dew` — Indirect-block (`ext2`) & extent-tree (`ext4`) lookup, split, merge, punch-hole, `fallocate` unwritten extents (`EE_UNWRITTEN`)
- `kernel/50_fs/ext4_dir.dew` — Linear & HTree (`EXT4_INDEX_FL`) directory lookup, insert, split, delete, `getdents64` cookie mapping
- `kernel/50_fs/ext4_file.dew` — Page-cache integration (`address_space` readpage/writepage/dirty-writeback), `fsync`/`fdatasync`, `fallocate`, `fiemap`, `mmap`
- `kernel/50_fs/jbd2.dew` — JBD2 ordered-mode journal (`data=ordered`), transaction handle API (`jbd2_journal_start`/`get_write_access`/`dirty_metadata`/`stop`), commit thread, checkpointing, mount-time crash replay
- `tests/unit/test_ext2_model.dew`, `tests/unit/test_jbd2_model.dew`
- `tests/sim/test_ext4_sim.dew` (in-memory fault-injecting block device + crash-replay simulator)

---

## 2. Linux UABI & On-Disk Format Contract

### 2.1 Syscalls & Ioctls
- Standard VFS syscalls (Spec 10) plus:
  - `fsync` (`74`/`82`) & `fdatasync` (`75`/`83`): Flushes dirty file data pages to block device (`data=ordered`), commits active JBD2 transaction covering inode/extent metadata, and issues hardware `BLK_OP_FLUSH` (write-cache barrier) before returning `0`.
  - `fallocate` (`285`/`47`): Supports `0` (allocate unwritten extents / zero blocks), `FALLOC_FL_KEEP_SIZE (0x01)`, `FALLOC_FL_PUNCH_HOLE (0x02)` (requires `KEEP_SIZE`), `FALLOC_FL_ZERO_RANGE (0x10)`, `FALLOC_FL_COLLAPSE_RANGE (0x08)`, `FALLOC_FL_INSERT_RANGE (0x20)`. Invalid flag combos -> `-EOPNOTSUPP` / `-EINVAL`; `offset < 0` or `len <= 0` -> `-EINVAL`.
  - `syncfs` (`306`/`267`): Commits journal + checkpoints all dirty buffers + device flush.
  - `ioctl`: `FS_IOC_GETFLAGS`, `FS_IOC_SETFLAGS`, `FS_IOC_FIEMAP`, `FIBMAP`.
  - `statfs`: `f_type = 0xEF53`, accurate `f_blocks`, `f_bfree`, `f_bavail` (subtracting `s_r_blocks_count` for non-root), `f_files`, `f_ffree`, `f_namelen = 255`.

### 2.2 Exact `#repr(C)` On-Disk Structures (`kernel/00_uabi/ext4_disk_abi.dew`)

```dew
// Superblock resides at byte offset 1024 on disk (1024 bytes total).
#repr(C)
pub struct Ext4SuperBlock {
    s_inodes_count: U32;
    s_blocks_count_lo: U32;
    s_r_blocks_count_lo: U32;
    s_free_blocks_count_lo: U32;
    s_free_inodes_count: U32;
    s_first_data_block: U32;
    s_log_block_size: U32;       // block_size = 1024 << s_log_block_size (0..2 -> 1K/2K/4K)
    s_log_cluster_size: U32;
    s_blocks_per_group: U32;
    s_clusters_per_group: U32;
    s_inodes_per_group: U32;
    s_mtime: U32;
    s_wtime: U32;
    s_mnt_count: U16;
    s_max_mnt_count: U16;
    s_magic: U16;                // 0xEF53
    s_state: U16;
    s_errors: U16;
    s_minor_rev_level: U16;
    s_lastcheck: U32;
    s_checkinterval: U32;
    s_creator_os: U32;
    s_rev_level: U32;
    s_def_resuid: U16;
    s_def_resgid: U16;
    // EXT4_DYNAMIC_REV fields (offset 84..1024)
    s_first_ino: U32;
    s_inode_size: U16;           // 128 or 256 (power of 2, <= block_size)
    s_block_group_nr: U16;
    s_feature_compat: U32;
    s_feature_incompat: U32;
    s_feature_ro_compat: U32;
    s_uuid: [U8; 16];
    s_volume_name: [U8; 16];
    s_last_mounted: [U8; 64];
    s_algorithm_usage_bitmap: U32;
    // ... remaining standard ext4 fields through s_checksum (offset 1020) ...
    s_tail_bytes: [U8; 816];
} // sizeof == 1024usize

#repr(C)
pub struct Ext4ExtentHeader {
    eh_magic: U16;               // 0xF30A
    eh_entries: U16;
    eh_max: U16;
    eh_depth: U16;               // 0 = leaf, 1..5 = internal index
    eh_generation: U32;
} // sizeof == 12usize

#repr(C)
pub struct Ext4Extent {
    ee_block: U32;               // first logical block covered
    ee_len: U16;                 // <= 32768 initialized; > 32768 => unwritten (len - 32768)
    ee_start_hi: U16;            // high 16 bits of physical block
    ee_start_lo: U32;            // low 32 bits of physical block
} // sizeof == 12usize

#repr(C)
pub struct Ext4ExtentIdx {
    ei_block: U32;
    ei_leaf_lo: U32;
    ei_leaf_hi: U16;
    ei_unused: U16;
} // sizeof == 12usize

#repr(C)
pub struct Ext4DirEntry2Header {
    inode: U32;
    rec_len: U16;
    name_len: U8;
    file_type: U8;
} // sizeof == 8usize
```

### 2.3 Supported Feature Flags & Mount Policy
- **Supported `INCOMPAT`:** `FILETYPE (0x02)`, `RECOVER (0x04)`, `EXTENTS (0x40)`, `64BIT (0x80)`, `FLEX_BG (0x200)`, `CSUM_SEED (0x2000)`. Any unsupported `INCOMPAT` bit MUST fail mount with `-EINVAL` (never silently corrupt an unrecognized disk!).
- **Supported `RO_COMPAT`:** `SPARSE_SUPER (0x01)`, `LARGE_FILE (0x02)`, `HUGE_FILE (0x08)`, `GDT_CSUM (0x10)`, `DIR_NLINK (0x20)`, `EXTRA_ISIZE (0x40)`, `METADATA_CSUM (0x400)`. Unknown `RO_COMPAT` bits force read-only mount (`MS_RDONLY`) or `-EROFS` if RW requested.
- **Supported `COMPAT`:** `DIR_PREALLOC`, `HAS_JOURNAL (0x04)`, `EXT_ATTR (0x08)`, `DIR_INDEX (0x20)`.

---

## 3. Zone-1 Pure-Core Design

### 3.1 `ext2_model.dew`
- **Superblock Geometry Validator (`cm_ext4_validate_sb`):**
  - Verifies `s_magic == 0xEF53u16`, `s_log_block_size <= 2u32` (1024/2048/4096 bytes), `s_blocks_per_group >= 8u32 && s_blocks_per_group <= block_size * 8u32`, `s_inodes_per_group >= 1u32 && s_inodes_per_group <= block_size * 8u32`, `s_inode_size >= 128u16 && s_inode_size <= block_size && is_pow2(s_inode_size)`, `total_blocks > s_first_data_block`, `group_count = ceil((total_blocks - s_first_data_block) / s_blocks_per_group)` matches `ceil(s_inodes_count / s_inodes_per_group)` without overflow, and `s_desc_size` is `32` or `64`.
- **Inode Location Calculator (`cm_ext4_inode_loc`):**
  - Given `ino >= 1 && ino <= s_inodes_count`, computes `(group = (ino - 1) / inodes_per_group, index = (ino - 1) % inodes_per_group, block_off, byte_off)` with `byte_off + inode_size <= block_size`.
- **Indirect Block Path Splitter (`cm_ext2_indirect_path`):**
  - Given `logical_block: U32` and `ptrs_per_block = block_size / 4` (`256`, `512`, or `1024`), returns exact level (`0` direct `[0..11]`, `1` single, `2` double, `3` triple) and exact indices `(i0, i1, i2)` strictly `< ptrs_per_block`, or `-EFBIG` if above triple-indirect capacity.
- **Extent Tree Validator & Binary Search (`cm_ext4_validate_extent_node`, `cm_ext4_extent_search`):**
  - Validates `eh_magic == 0xF30Au16`, `eh_depth <= 5u16`, `eh_entries <= eh_max`, `12 + eh_max * 12 <= node_bytes` (`60` bytes in inode `i_block`, `block_size - 4` in external block with tail checksum).
  - Verifies strict key monotonicity (`entries[i].ee_block + entries[i].actual_len <= entries[i+1].ee_block`, no overlaps, no 32-bit wraparound) and physical block bounds (`phys_start + actual_len <= total_blocks`).
  - Binary search executes in `O(log eh_entries)` with proven `decreases hi - lo`.
- **Directory Entry Walker (`cm_ext4_dir_next`):**
  - Given `block_size`, `offset`, and `Ext4DirEntry2Header`: validates `(offset & 3) == 0`, `rec_len >= 8`, `(rec_len & 3) == 0`, `offset + rec_len <= block_size`, `8 + name_len <= rec_len` (when `inode != 0`), guaranteeing `next_off = offset + rec_len > offset` and termination in `<= block_size / 8` steps.
- **CRC32C (Castagnoli) Pure Verifier (`cm_crc32c_update`):** Used for `METADATA_CSUM` verification on superblock, group descriptors, bitmaps, inodes, extent blocks, and JBD2 headers.

### 3.2 `jbd2_model.dew`
- **Big-Endian On-Disk Decoder:** JBD2 headers (`JBD2_MAGIC_NUMBER = 0xC03B3998`) are **big-endian** (unlike little-endian ext4)! Pure `cm_be32_load`/`cm_be64_load` decoders avoid host endianness bugs.
- **Ring Buffer Arithmetic (`cm_jbd2_wrap_block`):** Maps logical journal offset `[first, maxlen)` with wraparound `if blk >= maxlen { blk = first + (blk - maxlen) }`, ensuring `first <= blk < maxlen` always.
- **3-Pass Recovery State Machine (`cm_jbd2_replay_step`):**
  1. **Scan Pass:** Walks forward from `s_start` with consecutive `h_sequence == expected_seq`, collecting valid committed transactions (descriptor + data blocks + matching commit block). Stops cleanly at first sequence mismatch or corrupt checksum.
  2. **Revoke Pass:** Builds bounded revoke set `(fs_blk -> max_revoked_tid)` from all `JBD2_REVOKE_BLOCK` records in committed transactions.
  3. **Replay Pass:** Replays committed metadata blocks whose `(fs_blk, tid)` is NOT superseded by a revoke with `revoked_tid >= tid`, unescaping `JBD2_FLAG_ESCAPE` (`0x01`) blocks by restoring `0xC03B3998` in bytes `0..3`.

---

## 4. Zone-2 / Zone-3 Unsafe Shell & Hardware Interface

- **Buffer Cache & Page Cache Integration:**
  - Metadata blocks (`bh: BufferHead`) live in Layer-20 page/buffer cache indexed by `(dev_id, block_nr)` with explicit dirty/uptodate/locked/journaled state bits.
  - File data pages live in the inode's `PageCache` radix tree (`FrameId`); dirty pages are flushed **before** the JBD2 metadata commit (`data=ordered`) so a crash never exposes uninitialized disk blocks through a newly committed extent!
- **Block I/O Submission:** Calls `vfs_blk_submit_bio(bdev, bio)` passing `PageAddr` / `FrameId` vectors (converted to `DmaAddr` inside Layer-60 block/VirtIO/NVMe drivers). Uses `BLK_OP_FLUSH` / `REQ_FUA` barriers on journal commit blocks.
- **Endianness & Unaligned On-Disk Access:** All on-disk metadata is copied/decoded through explicit little-endian (ext4) or big-endian (JBD2) byte helpers; zero unaligned raw struct casts across untrusted disk bytes.
- **Unsafe LOC Budget for `50_fs/{ext4_*,jbd2}.dew`:** `<= 220` unsafe LOC total.
- **5-Point `// SAFETY:` Block Example (extent block access):**
  ```dew
  // SAFETY:
  // 1. Validity/Bounds: bh->frame_id is pinned (refcount >= 1) and uptodate; idx < eh_entries <= eh_max and 12 + idx*12 + 12 <= block_size.
  // 2. Alignment: Ext4Extent decoded via explicit LE byte loads (alignment 1) from 4096-byte aligned HHDM frame.
  // 3. Aliasing: inode->i_rwsem (LOCK_RANK_VFS_INODE = 15) held (read for lookup, write for mutation); buffer lock (LOCK_RANK_MM_PAGECACHE = 25) held on write.
  // 4. Context: Process syscall context, IRQs enabled, no spinlock held during block I/O.
  // 5. Proof: cm_ext4_validate_extent_node guarantees 12 + eh_max * 12 <= block_size (K_CORE).
  ```
- **Zone-3 Assembly:** Zero `.S` code.

---

## 5. Concurrency, Lock Ranks, & IRQ Matrix

| Lock | Type | Canonical Rank | Protects | Ordering Rule |
| --- | --- | --- | --- | --- |
| `jbd2->j_state_lock` | `Mutex` | `LOCK_RANK_FS_SUPER` (`10`) | Running vs committing transaction switch, journal space reservation | Outermost FS/journal transaction handle lock (matches `LOCK_ORDERING.md` `RANK_10`!) |
| `sb->s_rename_mutex` | `Mutex` | `LOCK_RANK_VFS_RENAME` (`12`) | Cross-dir rename | Inherited from Spec 10 |
| `inode->i_rwsem` | `RwSem` | `LOCK_RANK_VFS_INODE` (`15`) | Inode size, extents, dir entries | Ancestor before child; ascending `(sb_id, ino)` |
| `ext4_inode->i_data_sem` | `RwSem` | `RANK_23` (between `MM_VMA` `20` and `MM_PAGECACHE` `25`) | Extent tree & indirect block mapping | Strictly after `LOCK_RANK_MM_VMA` (`20`) so `#PF` can map blocks without taking `LOCK_RANK_VFS_INODE` (`15`)! |
| `bh->b_lock` | `Mutex` / bit-wait | `LOCK_RANK_MM_PAGECACHE` (`25`) | Single metadata buffer I/O & serialization | Ordered by ascending `block_nr` if locking >1 buffer |
| `ext4_bg->bg_lock` | `SpinLock` | `RANK_52` (above `VFS_DCACHE` `50`) | Per-group block/inode bitmap allocation | Acquire single group lock at a time (or ascending group index) |
| `jbd2->j_list_lock` | `SpinLock` | `RANK_54` | Transaction metadata/checkpoint lists | Leaf under `j_state_lock` (`10`) and `bh->b_lock` (`25`) |

- **Deadlock Prevention (Page Fault vs `write` vs Journal):** Starting a JBD2 handle (`jbd2_journal_start`, `LOCK_RANK_FS_SUPER = 10`) happens **outside** `bh->b_lock` (`25`) and **never** while holding any spinlock (`>= 50`). In `write()`, user pages are faulted in (`uaccess_copy_from_user`) BEFORE calling `jbd2_journal_start`, preventing `FS_SUPER` (`10`) <-> `MM_VMA` (`20`) inversion.
- **IRQ Context:** All `ext4`/`jbd2` operations execute in process or kernel-thread (`kjournald2`) context; bio completion callbacks run in `SoftIRQ`/IRQ only to clear `BH_LOCKED` and wake waiters (`LOCK_RANK_WAITQ = 82`).

---

## 6. Hardened `--prove-strict` Obligations Table

| Target Symbol / Unit | Tier | Contract / Invariant / Theorem | `K_CORE` / Pass-D |
| --- | --- | --- | --- |
| `cm_ext4_validate_sb` | **P2** | `returns(r => r.err != 0i32 \|\| (r.block_size == 1024u32 \|\| r.block_size == 2048u32 \|\| r.block_size == 4096u32) && r.group_count >= 1u32 && r.inodes_per_group >= 1u32)` | `K_CORE` (elides div-by-zero on `inodes_per_group` / `blocks_per_group`) |
| `cm_ext4_inode_loc` | **P2** | `requires ino >= 1u32 && ino <= s_inodes_count`; `returns(l => l.group < group_count && l.byte_off + inode_size <= block_size)` | `K_CORE` (elides group & block offset bounds) |
| `cm_ext2_indirect_path` | **P2** | `requires ptrs_per_block == 256u32 \|\| ptrs_per_block == 512u32 \|\| ptrs_per_block == 1024u32`; `returns(p => p.err != 0i32 \|\| (p.depth <= 3u8 && p.i0 < ptrs_per_block && p.i1 < ptrs_per_block && p.i2 < ptrs_per_block))` | `K_CORE` (elides indirect-table bounds) |
| `cm_ext4_validate_extent_node` | **P2 + P3** | `returns(ok => !ok \|\| (eh_depth <= 5u16 && eh_entries <= eh_max && 12usize + (eh_max as USize) * 12usize <= node_bytes))`; loop checks monotonicity with `decreases eh_entries - i` | `K_CORE` (elides extent array bounds) |
| `cm_ext4_extent_search` | **P2 + P3** | `requires eh_entries <= eh_max`; binary search `invariant lo <= hi && hi <= eh_entries`; `decreases hi - lo` | `K_CORE` |
| `cm_ext4_dir_next` | **P2** | `requires offset < block_size`; `returns(e => e.err != 0i32 \|\| (e.next_off > offset && e.next_off <= block_size && (e.ino == 0u32 \|\| e.name_off + e.name_len <= e.next_off)))` | `K_CORE` (elides dir block reads) |
| `cm_jbd2_wrap_block` | **P2** | `requires first < maxlen && blk >= first && blk < maxlen + (maxlen - first)`; `returns(r => r >= first && r < maxlen)` | `K_CORE` |
| `ext4_proofs.dew`: `lemma_extent_tree_bounded_depth` | **P4** | Proves any extent lookup traverses `<= 6` tree levels and terminates on corrupt self-referential disk blocks | Theorem (`0 assume`) |
| `ext4_proofs.dew`: `lemma_dir_walk_terminates` | **P4** | Proves strict `next_off >= offset + 8` bounds directory block traversal to `<= block_size / 8` iterations | Theorem (`0 assume`) |
| `ext4_proofs.dew`: `lemma_jbd2_revoke_dominates_older_tid` | **P4** | Proves a revoked block at `tid_r` is never overwritten by an older transaction `tid <= tid_r` during replay | Theorem (`0 assume`) |

---

## 7. Adversarial Edge Cases & Failure Modes

1. **Malicious / Corrupted Disk Images (Fuzzed `ext4`):**
   - `s_blocks_per_group == 0` or `s_inodes_per_group == 0` (div-by-zero), `s_log_block_size == 31` (shift UB), `rec_len == 0` (infinite dir loop), overlapping or cyclic extent trees (`eh_depth` not strictly decreasing from parent to child!), physical block numbers `>= total_blocks`, invalid `i_blocks` -> every one caught by Zone-1 validators, returning `-EFSCORRUPTED` (`-EUCLEAN`) and transitioning filesystem to read-only (`errors=remount-ro`) without kernel panic.
2. **Power-Loss / Torn-Write Crash Consistency:**
   - Crash mid-`rename` (e.g., SQLite rollback journal or WAL): JBD2 atomically either commits both unlink+link or rolls back completely.
   - Crash mid-append: `data=ordered` guarantees file data blocks hit disk BEFORE the extent tree commit block, so files never contain stale data from other users' deleted files.
   - Crash with open unlinked files: On-disk orphan inode list (`s_last_orphan` / `i_dtime` chain) is replayed and reclaimed on next mount!
3. **`fallocate(PUNCH_HOLE)` & Unwritten Extents:**
   - Reading an unwritten extent (`ee_len > 32768`) returns zeroes without disk read; writing splits the unwritten extent into up to 3 extents (unwritten-left, initialized-mid, unwritten-right), handling extent-node splits when `eh_entries == eh_max`.
4. **Disk Full (`ENOSPC`) / Inode Exhaustion During Multi-Block Transaction:**
   - Pre-reserves journal credits before mutating metadata; on `-ENOSPC` mid-write, rolls back partial extent allocation cleanly without leaking blocks or leaving dangling directory entries.
5. **HTree Hash Collisions & Deep Directory Splits:**
   - Supports 2-level HTree (`indirect_levels <= 2`) and deterministic hash-collision continuation bit (`LSB == 1` in `dx_entry.hash`) across leaf blocks.
6. **Large Files (`> 4 GiB`) & 64-Bit Timestamps:**
   - Combines `i_size_lo` + `i_size_high` (regular files only; dirs use `i_size_lo`), supports 48-bit physical block addresses (`ee_start_hi << 32 | ee_start_lo`) and extra-inode nanosecond/post-2038 timestamps (`i_extra_isize`).

---

## 8. Multi-Tier & Upstream Test Matrix

- **Tier 0 (`tests/unit/` — `just test-unit`):**
  - `test_ext2_model.dew`: valid 1K/2K/4K ext2 & ext4 superblocks, fuzzed corrupt superblocks/dir blocks/extent nodes, indirect-block boundary offsets (`11`, `12`, `12+1024`, `12+1024+1024^2`), CRC32C known test vectors (`"123456789"` -> `0xE3069283`).
  - `test_jbd2_model.dew`: ring wraparound, multi-transaction scan with torn commit, revoke superseding older tx, escape-block unescaping.
- **Tier 1 (`tests/sim/test_ext4_sim.dew` — `just test-sim`):**
  - Mount real `mkfs.ext2` and `mkfs.ext4` images in memory; create/write/truncate/rename/unlink 1000+ files; inject simulated power-cut after every Nth block write (`FaultInjectBlkDev`), remount, replay JBD2, and verify `e2fsck -fn` reports **0 errors**!
- **Tier 2 (QEMU x86-64 & riscv64 `just test-qemu`):**
  - Attach VirtIO-blk ext4 disk image in QEMU, mount RW, run file + journal + `fsync` + `fallocate` + remount persistence selftest, then run host `e2fsck -fn` on resulting disk image.
- **Tier 3 (Upstream Conformance Suites — Milestone M7/M11):**
  - **`xfstests` (`generic` + `ext4` groups):** `generic/001`, `generic/013`, `generic/068`, `generic/075`, `generic/083`, `generic/091`, `generic/112`, `generic/127`, `generic/204`, `generic/263`, `generic/311` (`fsync` crash test), `generic/321` (dir `fsync` crash), `generic/348`, `generic/475` (dm-error), `ext4/001`, `ext4/034`.
  - **SQLite ACID & Crash Suite:** Rollback journal + WAL mode transactional stress tests + power-loss simulation verifying `PRAGMA integrity_check == ok`.
  - **Host `e2fsck -f -n`:** Mandatory post-test invariant check on every disk image mutated by DewOS.

---

## 9. Exit Gate Checklist

- [ ] `kernel/00_uabi/ext4_disk_abi.dew` verified by `just check-uabi` (exact on-disk byte offsets & sizes).
- [ ] `just check-layers` passes cleanly.
- [ ] `just prove-strict` verifies `ext2_model.dew`, `jbd2_model.dew`, `ext4_proofs.dew`, and all `50_fs/{ext4_*,jbd2}.dew` files with **0 `assume`**.
- [ ] `just audit-proofs` confirms P2–P4 contracts, extent-tree termination, and dir-walk termination.
- [ ] `just audit-unsafe` confirms 5-point `// SAFETY:` blocks and `<= 220` unsafe LOC.
- [ ] `just audit-locks` confirms `LOCK_RANK_FS_SUPER` (`10`) < `VFS_RENAME` (`12`) < `VFS_INODE` (`15`) < `MM_VMA` (`20`) < `i_data_sem` (`23`) < `MM_PAGECACHE` (`25`) < `bg_lock` (`52`) < `j_list_lock` (`54`).
- [ ] `just test-unit`, `just test-sim` (including crash-replay + `e2fsck -fn`), `just build-all`, and `just test-qemu` pass cleanly.
- [ ] M7 Tier-3 gate: `xfstests` POSIX + crash-consistency slice, SQLite ACID suite, and `e2fsck -fn` pass with zero corruption.
