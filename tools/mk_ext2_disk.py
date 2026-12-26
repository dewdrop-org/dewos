#!/usr/bin/env python3
"""Deterministic zero-dependency 64 KiB ext2 filesystem image builder for DewOS.

Generates a standards-compliant ext2 image (64 blocks x 1,024 bytes = 65,536 bytes,
128 x 512-byte VirtIO-Blk sectors) that passes both:
  1. DewOS's verified `cm_ext2_superblock_valid` & `cm_ext2_sb_extra_valid`
     (`kernel/05_core_math/ext2_model.dew`) and `vfs_ext2_validate_image`.
  2. Upstream Linux `e2fsck -fn` with zero errors or warnings.

Fixed layout (s_log_block_size = 0 => 1,024 B blocks, s_first_data_block = 1):
  Block  0 (0x0000..0x03FF): zero boot sector
  Block  1 (0x0400..0x07FF): ext2 superblock (rev 1, 128 B inodes, filetype)
  Block  2 (0x0800..0x0BFF): Block Group Descriptor Table (1 group)
  Block  3 (0x0C00..0x0FFF): Block bitmap (blocks 1..11 allocated; bits 63..8191 padded)
  Block  4 (0x1000..0x13FF): Inode bitmap (inodes 1..12 allocated; bits 32..8191 padded)
  Blocks 5..8 (0x1400..0x23FF): Inode table (32 inodes x 128 B = 4,096 B)
    Inode  2: `/`          (S_IFDIR | 0755, block 9)
    Inode 11: `/hello.txt` (S_IFREG | 0644, block 10)
    Inode 12: `/ver.txt`   (S_IFREG | 0644, block 11)
  Block  9 (0x2400..0x27FF): Root directory entries (., .., hello.txt, ver.txt)
  Block 10 (0x2800..0x2BFF): `/hello.txt` data
  Block 11 (0x2C00..0x2FFF): `/ver.txt` data
  Blocks 12..63: free zero-filled blocks (52 free blocks)
"""

from __future__ import annotations

import argparse
import pathlib
import struct
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent

# Filesystem geometry constants
BLOCK_SIZE = 1024
LOG_BLOCK_SIZE = 0
BLOCKS_COUNT = 64
FIRST_DATA_BLOCK = 1
BLOCKS_PER_GROUP = 64
FRAGS_PER_GROUP = 64
INODES_COUNT = 32
INODES_PER_GROUP = 32
INODE_SIZE = 128
FIRST_INO = 11
IMAGE_SIZE = BLOCKS_COUNT * BLOCK_SIZE  # 65,536 bytes (128 x 512B sectors)

# Block assignments
BLK_SUPERBLOCK = 1
BLK_BGDT = 2
BLK_BLOCK_BITMAP = 3
BLK_INODE_BITMAP = 4
BLK_INODE_TABLE = 5  # occupies blocks 5..8 (4 blocks = 32 * 128 B)
BLK_ROOT_DIR = 9
BLK_HELLO_DATA = 10
BLK_VER_DATA = 11

USED_DATA_BLOCKS = 11  # blocks 1..11 inclusive
GROUP0_BLOCKS = BLOCKS_COUNT - FIRST_DATA_BLOCK  # 63 blocks (1..63)
FREE_BLOCKS_COUNT = GROUP0_BLOCKS - USED_DATA_BLOCKS  # 52 free blocks (12..63)

USED_INODES = 12  # reserved 1..10 + hello.txt (11) + ver.txt (12)
FREE_INODES_COUNT = INODES_COUNT - USED_INODES  # 20 free inodes (13..32)

# Ext2 constants
EXT2_SUPER_MAGIC = 0xEF53
EXT2_VALID_FS = 1
EXT2_ERRORS_CONTINUE = 1
EXT2_OS_LINUX = 0
EXT2_DYNAMIC_REV = 1
EXT2_FEATURE_INCOMPAT_FILETYPE = 0x0002

EXT2_FT_REG_FILE = 1
EXT2_FT_DIR = 2

S_IFDIR_0755 = 0x41ED
S_IFREG_0644 = 0x81A4

# Deterministic metadata
VOLUME_NAME = b"dewos-ext2"
DETERMINISTIC_UUID = bytes.fromhex("de05e2000000400080006465776f7331")
DETERMINISTIC_TS = 1700000000  # 2023-11-14T22:13:20Z

# File payloads
HELLO_CONTENT = b"Hello from DewOS ext2 over VirtIO-Blk!\n"
VER_CONTENT = b"DewOS-ext2-v1\n"

EXPECTED_FILES: dict[str, tuple[int, bytes]] = {
    "hello.txt": (11, HELLO_CONTENT),
    "ver.txt": (12, VER_CONTENT),
}


def _set_bit(buf: bytearray, base_off: int, bit_idx: int) -> None:
    buf[base_off + (bit_idx >> 3)] |= 1 << (bit_idx & 7)


def _align4(n: int) -> int:
    return (n + 3) & ~3


def _pack_inode(
    *,
    mode: int,
    size: int,
    links_count: int,
    blocks_512: int,
    direct_block0: int,
) -> bytes:
    inode = bytearray(INODE_SIZE)
    struct.pack_into("<H", inode, 0x00, mode)
    struct.pack_into("<H", inode, 0x02, 0)  # i_uid
    struct.pack_into("<I", inode, 0x04, size)
    struct.pack_into("<I", inode, 0x08, DETERMINISTIC_TS)  # i_atime
    struct.pack_into("<I", inode, 0x0C, DETERMINISTIC_TS)  # i_ctime
    struct.pack_into("<I", inode, 0x10, DETERMINISTIC_TS)  # i_mtime
    struct.pack_into("<I", inode, 0x14, 0)  # i_dtime
    struct.pack_into("<H", inode, 0x18, 0)  # i_gid
    struct.pack_into("<H", inode, 0x1A, links_count)
    struct.pack_into("<I", inode, 0x1C, blocks_512)
    struct.pack_into("<I", inode, 0x20, 0)  # i_flags
    struct.pack_into("<I", inode, 0x24, 0)  # i_osd1
    struct.pack_into("<I", inode, 0x28, direct_block0)  # i_block[0]
    return bytes(inode)


def _pack_dir_block(entries: list[tuple[int, int, bytes]]) -> bytes:
    """Pack ext2_dir_entry_2 records into a single 1,024-byte directory block."""
    blk = bytearray(BLOCK_SIZE)
    off = 0
    for idx, (ino, file_type, name) in enumerate(entries):
        min_len = _align4(8 + len(name))
        if idx == len(entries) - 1:
            rec_len = BLOCK_SIZE - off
            if rec_len < min_len:
                raise ValueError(f"Directory block overflow at entry {name!r}")
        else:
            rec_len = min_len
        struct.pack_into("<IHBB", blk, off, ino, rec_len, len(name), file_type)
        blk[off + 8 : off + 8 + len(name)] = name
        off += rec_len
    if off != BLOCK_SIZE:
        raise ValueError(f"Directory block did not fill block size ({off} != {BLOCK_SIZE})")
    return bytes(blk)


def build_ext2_image() -> bytes:
    """Deterministically construct the 64 KiB DewOS ext2 filesystem image."""
    img = bytearray(IMAGE_SIZE)

    # Block 0 (0..1023): zero boot sector (already zero-initialized)

    # Block 1 (1024..2047): ext2 superblock
    sb = BLK_SUPERBLOCK * BLOCK_SIZE
    struct.pack_into("<I", img, sb + 0x00, INODES_COUNT)        # s_inodes_count
    struct.pack_into("<I", img, sb + 0x04, BLOCKS_COUNT)        # s_blocks_count
    struct.pack_into("<I", img, sb + 0x08, 0)                   # s_r_blocks_count
    struct.pack_into("<I", img, sb + 0x0C, FREE_BLOCKS_COUNT)   # s_free_blocks_count
    struct.pack_into("<I", img, sb + 0x10, FREE_INODES_COUNT)   # s_free_inodes_count
    struct.pack_into("<I", img, sb + 0x14, FIRST_DATA_BLOCK)    # s_first_data_block
    struct.pack_into("<I", img, sb + 0x18, LOG_BLOCK_SIZE)      # s_log_block_size
    struct.pack_into("<I", img, sb + 0x1C, LOG_BLOCK_SIZE)      # s_log_frag_size
    struct.pack_into("<I", img, sb + 0x20, BLOCKS_PER_GROUP)    # s_blocks_per_group
    struct.pack_into("<I", img, sb + 0x24, FRAGS_PER_GROUP)     # s_frags_per_group
    struct.pack_into("<I", img, sb + 0x28, INODES_PER_GROUP)    # s_inodes_per_group
    struct.pack_into("<I", img, sb + 0x2C, 0)                   # s_mtime
    struct.pack_into("<I", img, sb + 0x30, DETERMINISTIC_TS)    # s_wtime
    struct.pack_into("<H", img, sb + 0x34, 0)                   # s_mnt_count
    struct.pack_into("<H", img, sb + 0x36, 0xFFFF)              # s_max_mnt_count (-1)
    struct.pack_into("<H", img, sb + 0x38, EXT2_SUPER_MAGIC)    # s_magic
    struct.pack_into("<H", img, sb + 0x3A, EXT2_VALID_FS)       # s_state
    struct.pack_into("<H", img, sb + 0x3C, EXT2_ERRORS_CONTINUE)  # s_errors
    struct.pack_into("<H", img, sb + 0x3E, 0)                   # s_minor_rev_level
    struct.pack_into("<I", img, sb + 0x40, DETERMINISTIC_TS)    # s_lastcheck
    struct.pack_into("<I", img, sb + 0x44, 0)                   # s_checkinterval
    struct.pack_into("<I", img, sb + 0x48, EXT2_OS_LINUX)       # s_creator_os
    struct.pack_into("<I", img, sb + 0x4C, EXT2_DYNAMIC_REV)    # s_rev_level
    struct.pack_into("<H", img, sb + 0x50, 0)                   # s_def_resuid
    struct.pack_into("<H", img, sb + 0x52, 0)                   # s_def_resgid
    # EXT2_DYNAMIC_REV fields
    struct.pack_into("<I", img, sb + 0x54, FIRST_INO)           # s_first_ino
    struct.pack_into("<H", img, sb + 0x58, INODE_SIZE)          # s_inode_size
    struct.pack_into("<H", img, sb + 0x5A, 0)                   # s_block_group_nr
    struct.pack_into("<I", img, sb + 0x5C, 0)                   # s_feature_compat
    struct.pack_into("<I", img, sb + 0x60, EXT2_FEATURE_INCOMPAT_FILETYPE)  # s_feature_incompat
    struct.pack_into("<I", img, sb + 0x64, 0)                   # s_feature_ro_compat
    img[sb + 0x68 : sb + 0x68 + len(DETERMINISTIC_UUID)] = DETERMINISTIC_UUID
    img[sb + 0x78 : sb + 0x78 + len(VOLUME_NAME)] = VOLUME_NAME

    # Block 2 (2048..3071): Block Group Descriptor Table (Group 0)
    bgdt = BLK_BGDT * BLOCK_SIZE
    struct.pack_into("<I", img, bgdt + 0x00, BLK_BLOCK_BITMAP)  # bg_block_bitmap
    struct.pack_into("<I", img, bgdt + 0x04, BLK_INODE_BITMAP)  # bg_inode_bitmap
    struct.pack_into("<I", img, bgdt + 0x08, BLK_INODE_TABLE)   # bg_inode_table
    struct.pack_into("<H", img, bgdt + 0x0C, FREE_BLOCKS_COUNT) # bg_free_blocks_count
    struct.pack_into("<H", img, bgdt + 0x0E, FREE_INODES_COUNT) # bg_free_inodes_count
    struct.pack_into("<H", img, bgdt + 0x10, 1)                 # bg_used_dirs_count

    # Block 3: Block bitmap
    # Bit i corresponds to block (FIRST_DATA_BLOCK + i).
    # Blocks 1..11 (bits 0..10) are allocated; bits 63..8191 are ext2 end-of-bitmap padding.
    bbm = BLK_BLOCK_BITMAP * BLOCK_SIZE
    for blk_no in range(FIRST_DATA_BLOCK, FIRST_DATA_BLOCK + USED_DATA_BLOCKS):
        _set_bit(img, bbm, blk_no - FIRST_DATA_BLOCK)
    for pad_bit in range(GROUP0_BLOCKS, BLOCK_SIZE * 8):
        _set_bit(img, bbm, pad_bit)

    # Block 4: Inode bitmap
    # Bit i corresponds to inode (1 + i).
    # Inodes 1..12 (bits 0..11) are allocated; bits 32..8191 are ext2 end-of-bitmap padding.
    ibm = BLK_INODE_BITMAP * BLOCK_SIZE
    for ino in range(1, USED_INODES + 1):
        _set_bit(img, ibm, ino - 1)
    for pad_bit in range(INODES_PER_GROUP, BLOCK_SIZE * 8):
        _set_bit(img, ibm, pad_bit)

    # Blocks 5..8: Inode table (32 inodes x 128 B = 4,096 B)
    itab = BLK_INODE_TABLE * BLOCK_SIZE

    def write_inode(ino: int, data: bytes) -> None:
        off = itab + (ino - 1) * INODE_SIZE
        img[off : off + INODE_SIZE] = data

    # Inode #2: root directory `/`
    write_inode(
        2,
        _pack_inode(
            mode=S_IFDIR_0755,
            size=BLOCK_SIZE,
            links_count=2,
            blocks_512=BLOCK_SIZE // 512,
            direct_block0=BLK_ROOT_DIR,
        ),
    )
    # Inode #11: `hello.txt`
    write_inode(
        11,
        _pack_inode(
            mode=S_IFREG_0644,
            size=len(HELLO_CONTENT),
            links_count=1,
            blocks_512=BLOCK_SIZE // 512,
            direct_block0=BLK_HELLO_DATA,
        ),
    )
    # Inode #12: `ver.txt`
    write_inode(
        12,
        _pack_inode(
            mode=S_IFREG_0644,
            size=len(VER_CONTENT),
            links_count=1,
            blocks_512=BLOCK_SIZE // 512,
            direct_block0=BLK_VER_DATA,
        ),
    )

    # Block 9: Root directory entries
    root_dir = _pack_dir_block(
        [
            (2, EXT2_FT_DIR, b"."),
            (2, EXT2_FT_DIR, b".."),
            (11, EXT2_FT_REG_FILE, b"hello.txt"),
            (12, EXT2_FT_REG_FILE, b"ver.txt"),
        ]
    )
    img[BLK_ROOT_DIR * BLOCK_SIZE : (BLK_ROOT_DIR + 1) * BLOCK_SIZE] = root_dir

    # Block 10: hello.txt payload
    img[BLK_HELLO_DATA * BLOCK_SIZE : BLK_HELLO_DATA * BLOCK_SIZE + len(HELLO_CONTENT)] = (
        HELLO_CONTENT
    )

    # Block 11: ver.txt payload
    img[BLK_VER_DATA * BLOCK_SIZE : BLK_VER_DATA * BLOCK_SIZE + len(VER_CONTENT)] = VER_CONTENT

    return bytes(img)


def _cm_ext2_superblock_valid(
    magic: int,
    log_block_size: int,
    blocks_count: int,
    inodes_count: int,
    blocks_per_group: int,
    inodes_per_group: int,
) -> bool:
    """Exact Python mirror of DewOS `cm_ext2_superblock_valid` (kernel/05_core_math/ext2_model.dew)."""
    if magic != EXT2_SUPER_MAGIC:
        return False
    if log_block_size > 2:
        return False
    bs = 1024 << log_block_size
    if blocks_count == 0 or inodes_count == 0:
        return False
    if blocks_per_group == 0 or inodes_per_group == 0:
        return False
    max_bits = bs * 8
    if blocks_per_group > max_bits or inodes_per_group > max_bits:
        return False
    if inodes_per_group > inodes_count:
        return False
    first_data = 1 if bs == 1024 else 0
    if blocks_count <= first_data:
        return False
    data_blocks = blocks_count - first_data
    block_groups = (data_blocks + blocks_per_group - 1) // blocks_per_group
    if block_groups == 0:
        return False
    if inodes_count != block_groups * inodes_per_group:
        return False
    return True


def _cm_ext2_sb_extra_valid(log_block_size: int, first_data_block: int, inode_size: int) -> bool:
    """Exact Python mirror of DewOS `cm_ext2_sb_extra_valid` (kernel/05_core_math/ext2_model.dew)."""
    if log_block_size > 2:
        return False
    bs = 1024 << log_block_size
    expected_first = 1 if bs == 1024 else 0
    if first_data_block != expected_first:
        return False
    if inode_size < 128 or inode_size > bs:
        return False
    if (inode_size & (inode_size - 1)) != 0:
        return False
    return True


def verify_ext2_image(img: bytes) -> None:
    """Self-verify superblock, DewOS model predicates, BGDT, bitmaps, dirents, and file data."""
    if len(img) != IMAGE_SIZE:
        raise AssertionError(f"Expected image size {IMAGE_SIZE}, got {len(img)}")
    if img[:BLOCK_SIZE] != b"\x00" * BLOCK_SIZE:
        raise AssertionError("Block 0 boot sector is not zero-filled")

    sb = BLOCK_SIZE
    inodes_count = struct.unpack_from("<I", img, sb + 0x00)[0]
    blocks_count = struct.unpack_from("<I", img, sb + 0x04)[0]
    free_blocks_count = struct.unpack_from("<I", img, sb + 0x0C)[0]
    free_inodes_count = struct.unpack_from("<I", img, sb + 0x10)[0]
    first_data_block = struct.unpack_from("<I", img, sb + 0x14)[0]
    log_block_size = struct.unpack_from("<I", img, sb + 0x18)[0]
    blocks_per_group = struct.unpack_from("<I", img, sb + 0x20)[0]
    inodes_per_group = struct.unpack_from("<I", img, sb + 0x28)[0]
    magic = struct.unpack_from("<H", img, sb + 0x38)[0]
    rev_level = struct.unpack_from("<I", img, sb + 0x4C)[0]
    inode_size = struct.unpack_from("<H", img, sb + 0x58)[0]
    vol_name = img[sb + 0x78 : sb + 0x88].rstrip(b"\x00")

    if not _cm_ext2_superblock_valid(
        magic, log_block_size, blocks_count, inodes_count, blocks_per_group, inodes_per_group
    ):
        raise AssertionError("Superblock failed DewOS cm_ext2_superblock_valid")
    if not _cm_ext2_sb_extra_valid(log_block_size, first_data_block, inode_size):
        raise AssertionError("Superblock failed DewOS cm_ext2_sb_extra_valid")
    if rev_level != EXT2_DYNAMIC_REV or vol_name != VOLUME_NAME:
        raise AssertionError(f"Unexpected rev={rev_level} or volume={vol_name!r}")

    bs = 1024 << log_block_size
    if blocks_count * bs != len(img):
        raise AssertionError("blocks_count * block_size != image length")

    # Verify BGDT
    bgdt = BLK_BGDT * bs
    bg_bbm, bg_ibm, bg_itab, bg_free_blk, bg_free_ino, bg_dirs = struct.unpack_from(
        "<IIIHHH", img, bgdt
    )
    if (bg_bbm, bg_ibm, bg_itab) != (BLK_BLOCK_BITMAP, BLK_INODE_BITMAP, BLK_INODE_TABLE):
        raise AssertionError(f"Unexpected BGDT pointers: {(bg_bbm, bg_ibm, bg_itab)}")
    if bg_free_blk != free_blocks_count or bg_free_ino != free_inodes_count or bg_dirs != 1:
        raise AssertionError(
            f"BGDT counts mismatch: free_blk={bg_free_blk}, free_ino={bg_free_ino}, dirs={bg_dirs}"
        )

    # Verify bitmap free counts match superblock/BGDT
    bbm_bytes = img[bg_bbm * bs : (bg_bbm + 1) * bs]
    zero_block_bits = sum(
        1
        for i in range(GROUP0_BLOCKS)
        if (bbm_bytes[i >> 3] & (1 << (i & 7))) == 0
    )
    if zero_block_bits != free_blocks_count:
        raise AssertionError(f"Block bitmap free count {zero_block_bits} != {free_blocks_count}")

    ibm_bytes = img[bg_ibm * bs : (bg_ibm + 1) * bs]
    zero_inode_bits = sum(
        1
        for i in range(inodes_per_group)
        if (ibm_bytes[i >> 3] & (1 << (i & 7))) == 0
    )
    if zero_inode_bits != free_inodes_count:
        raise AssertionError(f"Inode bitmap free count {zero_inode_bits} != {free_inodes_count}")

    def read_inode(ino: int) -> tuple[int, int, int, int, int]:
        off = bg_itab * bs + (ino - 1) * inode_size
        mode = struct.unpack_from("<H", img, off + 0x00)[0]
        size = struct.unpack_from("<I", img, off + 0x04)[0]
        links = struct.unpack_from("<H", img, off + 0x1A)[0]
        blks512 = struct.unpack_from("<I", img, off + 0x1C)[0]
        blk0 = struct.unpack_from("<I", img, off + 0x28)[0]
        return mode, size, links, blks512, blk0

    # Walk root directory (inode 2)
    r_mode, r_size, r_links, r_blks512, r_blk0 = read_inode(2)
    if (r_mode, r_size, r_links, r_blks512, r_blk0) != (S_IFDIR_0755, bs, 2, 2, BLK_ROOT_DIR):
        raise AssertionError(f"Unexpected root inode: {(r_mode, r_size, r_links, r_blks512, r_blk0)}")

    dir_off = r_blk0 * bs
    pos = 0
    found: dict[str, tuple[int, int]] = {}
    while pos < r_size:
        d_ino, rec_len, name_len, file_type = struct.unpack_from("<IHBB", img, dir_off + pos)
        if rec_len < 8 or (rec_len & 3) != 0 or pos + rec_len > r_size:
            raise AssertionError(f"Corrupt dirent rec_len={rec_len} at pos={pos}")
        if 8 + name_len > rec_len:
            raise AssertionError(f"Dirent name_len={name_len} exceeds rec_len={rec_len}")
        name = img[dir_off + pos + 8 : dir_off + pos + 8 + name_len].decode("ascii")
        found[name] = (d_ino, file_type)
        pos += rec_len

    if pos != r_size:
        raise AssertionError(f"Dirent walk ended at {pos} != {r_size}")
    if found.get(".") != (2, EXT2_FT_DIR) or found.get("..") != (2, EXT2_FT_DIR):
        raise AssertionError(f"Missing or invalid '.' / '..' entries: {found}")

    # Verify every expected regular file and its payload
    for fname, (expected_ino, expected_data) in EXPECTED_FILES.items():
        if found.get(fname) != (expected_ino, EXT2_FT_REG_FILE):
            raise AssertionError(f"Missing or mismatched dirent for {fname}: {found.get(fname)}")
        f_mode, f_size, f_links, f_blks512, f_blk0 = read_inode(expected_ino)
        if f_mode != S_IFREG_0644 or f_links != 1 or f_blks512 != 2 or f_size != len(expected_data):
            raise AssertionError(
                f"Inode #{expected_ino} ({fname}) mismatch: "
                f"mode={f_mode:#x} size={f_size} links={f_links} blks512={f_blks512}"
            )
        actual_data = img[f_blk0 * bs : f_blk0 * bs + f_size]
        if actual_data != expected_data:
            raise AssertionError(f"Content mismatch for {fname}: {actual_data!r} != {expected_data!r}")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Build a deterministic 64 KiB ext2 test disk image for DewOS."
    )
    parser.add_argument(
        "--out",
        default=str(ROOT / "build" / "test_disk.ext2"),
        help="Output ext2 image path (default: build/test_disk.ext2)",
    )
    args = parser.parse_args(argv)

    img = build_ext2_image()
    verify_ext2_image(img)

    out_path = pathlib.Path(args.out)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_bytes(img)

    # Re-read from disk to confirm written artifact matches
    verify_ext2_image(out_path.read_bytes())
    print(
        f"mk_ext2_disk: wrote {out_path} "
        f"({len(img)} bytes, {BLOCKS_COUNT}x{BLOCK_SIZE}B blocks, "
        f"free_blocks={FREE_BLOCKS_COUNT}, free_inodes={FREE_INODES_COUNT}, verified=ok)"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
