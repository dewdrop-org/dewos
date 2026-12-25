# Spec 15: Bus Enumeration (PCIe/ACPI/FDT), Block Layer, VirtIO 1.x, NVMe/AHCI, & ChaCha20 CSPRNG

---

## 1. Subsystem ID, Layer, & Dependencies

| Field | Value |
| --- | --- |
| **Subsystem ID** | `SPEC-15` — `block_and_virtio_pci_acpi` |
| **Layer** | `60_drivers` (Platform bus discovery, storage, VirtIO transports, & kernel entropy) |
| **Public Symbol Prefix** | `pci_`, `acpi_`, `fdt_`, `blk_`, `part_`, `virtio_`, `nvme_`, `ahci_`, `rng_` (file-private: `local fn` / `local const`) |
| **Allowed Callee Layers** | `00_uabi`, `05_core_math`, `10_arch` (MSI/MSI-X, IOAPIC/PLIC IRQ routing, port/MMIO barriers), `15_sync`, `20_mm` (contiguous DMA frames, `iomap`), `30_time`, `40_sched`, `50_fs` (registers `BlkDevOps` & char/block devices into Layer-50 registries) |
| **Forbidden Dependencies** | `70_net` (instead, `virtio-net` registers via a `NetDevOps` interface or `70_net` consumes `virtio_core` — **strictly enforce layering**: `virtio_net_rx_tx` lives in `60_drivers` calling a registered Layer-60 callback hook set by `70_net` at init, OR `virtio_net.dew` lives in `70_net` calling `60_drivers/virtio_core.dew`! **Decision:** place `virtio_net.dew` in `70_net` calling `60_drivers/virtio_core.dew` so `layer(70_net) > layer(60_drivers)` strictly without any callback inversion!), `80_security`, `85_syscall`, `90_init` |
| **Target Milestone** | **M1** (FDT/ACPI minimal early discovery + CSPRNG), **M7** (PCIe ECAM, generic block + GPT/MBR, VirtIO 1.x PCI & MMIO, `virtio-blk`/`console`/`rng`/`9p`), **M11** (Real-hardware NVMe & AHCI) |

### File Map
- `kernel/00_uabi/blk_rng_abi.dew` — `BLKGETSIZE64`, `BLKSSZGET`, `BLKBSZGET`, `BLKFLSBUF`, `HDIO_GETGEO`, `GRND_NONBLOCK`, `GRND_RANDOM`, `GRND_INSECURE`, `GPT` / `MBR` on-disk structs, `VirtqDesc`/`Avail`/`Used`, `NvmeSqe`/`NvmeCqe`, `AhciHbaPort`/`FisRegH2d`
- `kernel/05_core_math/bus_parse_model.dew` — Pure verified ACPI (`RSDP`/`XSDT`/`MADT`/`MCFG`) checksum & entry walker, FDT (`0xD00DFEED`) big-endian token/property parser, PCIe ECAM address & BAR size decoder
- `kernel/05_core_math/part_table_model.dew` — Pure verified MBR (`0xAA55`) & GPT (`"EFI PART"`, CRC32 header + partition-entry array) parser & overlap/bounds validator
- `kernel/05_core_math/virtq_model.dew` — Pure verified VirtIO 1.x split-virtqueue descriptor-table allocator, chained descriptor bounds validator, `avail`/`used` modulo-`qsize` index arithmetic, feature-bit negotiation state machine
- `kernel/05_core_math/nvme_ahci_model.dew` — Pure verified NVMe Submission/Completion Queue ring + phase-bit (`P`) state machine, PRP1/PRP2 page-list builder, AHCI command-slot bitmap & PRDT builder
- `kernel/05_core_math/chacha20_model.dew` — Pure verified RFC 8439 ChaCha20 quarter-round & block function, fast-key-erasure CSPRNG state machine, BLAKE2s entropy pool mixer
- `kernel/05_core_math/proofs/drivers_proofs.dew` — P4 theorems (FDT/ACPI parser termination, GPT non-overlap & LBA bounds, VirtIO split-virtqueue ring safety & descriptor chain acyclicity, NVMe SQ/CQ phase monotonicity, ChaCha20 RFC 8439 test vector proof)
- `kernel/60_drivers/acpi_fdt_pci.dew` — ACPI RSDP/XSDT/MADT/MCFG + FDT walker + PCIe ECAM & legacy `0xCF8/0xCFC` enumeration + MSI/MSI-X setup
- `kernel/60_drivers/blk_core.dew` — Generic block device registry, `Bio` request queue, sector-to-partition offset translator, GPT/MBR partition probe (`/dev/vda`, `/dev/vda1`, `/dev/nvme0n1p1`, `/dev/sda1`)
- `kernel/60_drivers/virtio_core.dew` — VirtIO 1.x modern PCI capability transport & MMIO v2 (`0x74726976`) transport, split virtqueue DMA management
- `kernel/60_drivers/virtio_devs.dew` — `virtio-blk`, `virtio-console`, `virtio-rng`, `virtio-9p` (9P2000.L host-share filesystem client)
- `kernel/60_drivers/nvme_ahci.dew` — Real-hardware NVMe 1.4 PCIe controller driver & AHCI 1.3.1 SATA controller driver
- `kernel/60_drivers/csprng.dew` — Kernel ChaCha20 CSPRNG (`getrandom(2)`, `/dev/random`, `/dev/urandom`, per-CPU fast-key-erasure pool, seeded from `RDRAND`/`RDSEED`, RISC-V `Zkr` `seed`, `virtio-rng`, boot FDT `rng-seed`, & IRQ timing jitter)
- `tests/unit/test_bus_parse_model.dew`, `tests/unit/test_part_table_model.dew`, `tests/unit/test_virtq_model.dew`, `tests/unit/test_chacha20_model.dew`
- `tests/sim/test_drivers_sim.dew`

---

## 2. Linux UABI & Hardware Protocol Contract

### 2.1 Syscalls & Block/RNG Ioctls
- **`getrandom(buf: UserPtr<U8>, buflen: USize, flags: U32)`** (`318` x86-64 / `278` generic):
  - Flags: `GRND_NONBLOCK (0x01)`, `GRND_RANDOM (0x02)`, `GRND_INSECURE (0x04)`.
  - Unknown flags -> `-EINVAL`; `GRND_RANDOM | GRND_INSECURE` -> `-EINVAL`.
  - If CSPRNG unseeded and `!GRND_INSECURE`: blocks (interruptible -> `-EINTR`) or returns `-EAGAIN` (`GRND_NONBLOCK`).
  - Once seeded: never blocks; `buflen <= 256` never interrupted by signals; `buflen > 33554432` clamped per Linux `MAX_RW_COUNT` / `INT_MAX` chunking with `signal_pending()` checks.
- **Block Device Ioctls:**
  - `BLKGETSIZE64 (0x80081272)`: writes `U64` device/partition size in bytes.
  - `BLKSSZGET (0x1268)`: writes `I32` logical sector size (`512` or `4096`).
  - `BLKBSZGET (0x80081270)`: writes `I32` soft block size.
  - `BLKFLSBUF (0x1261)`: flushes buffer cache & issues `BLK_OP_FLUSH`.
  - `BLKROGET (0x125E)` / `BLKROSET (0x125D)`: read-only status (`CAP_SYS_ADMIN` for set).

### 2.2 Exact `#repr(C)` Hardware DMA & On-Disk Structs (`kernel/00_uabi/blk_rng_abi.dew`)

```dew
// VirtIO 1.x Split Virtqueue Descriptor (16 bytes, little-endian, 16-byte aligned)
#repr(C)
#align(16)
pub struct VirtqDesc {
    addr: U64;    // DmaAddr physical guest address
    len: U32;
    flags: U16;   // VIRTQ_DESC_F_NEXT(1), WRITE(2), INDIRECT(4)
    next: U16;
} // sizeof == 16usize

// NVMe Submission Queue Entry (64 bytes, 64-byte aligned)
#repr(C)
#align(64)
pub struct NvmeSqe {
    cdw0: U32;    // opcode[7:0], fuse[9:8], psdt[15:14], cid[31:16]
    nsid: U32;
    cdw2: U32;
    cdw3: U32;
    mptr: U64;
    prp1: U64;    // DmaAddr page 1
    prp2: U64;    // DmaAddr page 2 or PRP list page
    cdw10: U32;
    cdw11: U32;
    cdw12: U32;
    cdw13: U32;
    cdw14: U32;
    cdw15: U32;
} // sizeof == 64usize

// NVMe Completion Queue Entry (16 bytes)
#repr(C)
#align(16)
pub struct NvmeCqe {
    dw0: U32;
    dw1: U32;
    sq_head: U16;
    sq_id: U16;
    cid: U16;
    status: U16;  // bit 0 = Phase Tag (P), bits 15:1 = Status Field
} // sizeof == 16usize

// GPT Header (92 bytes at LBA 1)
#repr(C)
pub struct GptHeader {
    signature: [U8; 8];      // "EFI PART"
    revision: U32;           // 0x00010000
    header_size: U32;        // >= 92 && <= sector_size
    header_crc32: U32;
    reserved: U32;
    my_lba: U64;
    alternate_lba: U64;
    first_usable_lba: U64;
    last_usable_lba: U64;
    disk_guid: [U8; 16];
    part_entry_lba: U64;
    num_part_entries: U32;   // capped <= 128..1024
    part_entry_size: U32;    // >= 128 && power of 2
    part_array_crc32: U32;
} // sizeof == 92usize
```

---

## 3. Zone-1 Pure-Core Design

### 3.1 `bus_parse_model.dew`
- **ACPI Validator:** Verifies `RSDP` `"RSD PTR "` signature, v1 20-byte checksum & v2 36-byte extended checksum, `XSDT`/`RSDT` SDT header length `>= 36` and total byte checksum `== 0`, bounded walk of `MADT` (LAPIC/IOAPIC/ISO entries, `entry.len >= 2` strictly advancing!) and `MCFG` (ECAM base address + bus start/end ranges).
- **FDT (`0xD00DFEED`) Validator:** Big-endian header checks (`totalsize`, `off_dt_struct`, `off_dt_strings`, `size_dt_struct`, `size_dt_strings` all within `totalsize` without overflow); bounded token walker (`FDT_BEGIN_NODE`, `FDT_END_NODE`, `FDT_PROP`, `FDT_NOP`, `FDT_END`) strictly advancing offset and tracking nesting depth `<= 32`.
- **PCIe ECAM Address Calculator (`cm_pcie_ecam_off`):** Given `(bus: U8, dev: U8, func: U8, reg: U16)` with `dev < 32 && func < 8 && reg <= 4092 && (reg & 3) == 0`, computes exact offset `(bus << 20) | (dev << 15) | (func << 12) | reg < 256 MiB`.

### 3.2 `part_table_model.dew`
- **`cm_gpt_validate_header(hdr, disk_sectors, sector_size)`:** Checks `"EFI PART"`, `header_size >= 92 && header_size <= sector_size`, CRC32 match, `first_usable_lba <= last_usable_lba < disk_sectors`, `part_entry_size >= 128 && part_entry_size <= 512`, `num_part_entries <= 128` (or bounded table cap).
- **`cm_part_translate_lba(part_start, part_len, req_lba, req_count) -> Option<U64>`:** Overflow-proof check `req_count <= part_len && req_lba <= part_len - req_count` returning `Some(part_start + req_lba)` (prevents partition escape into adjacent partitions!).

### 3.3 `virtq_model.dew` & `nvme_ahci_model.dew`
- **VirtIO Split Virtqueue Model (`VirtqState`):** Power-of-2 `qsize` in `[2, 4096]`, free descriptor head + `free_count`, `avail_idx: U16`, `last_used_idx: U16`.
  - `cm_vq_alloc_chain(n)` requires `n >= 1 && n <= free_count`, allocates `n` distinct indices `< qsize`, proves chain length `== n` and acyclic.
  - `cm_vq_pop_used(used_idx)` checks `used_idx != last_used_idx`, extracts slot `last_used_idx & (qsize - 1)`, validates returned `desc_id < qsize`.
- **NVMe Queue Model (`NvmeQueueState`):** `sq_tail`, `sq_head`, `cq_head`, `cq_phase: U8` (flips `0 <-> 1` on `cq_head` wrap to `0`), `qdepth` in `[2, 4096]`; detects queue-full (`(sq_tail + 1) % qdepth == sq_head`) cleanly.
- **PRP Builder (`cm_nvme_prp_count`):** Computes exact 4 KiB page count for `(buf_addr, byte_len)`, distinguishing direct `PRP1` (1 page), `PRP1 + PRP2` (2 pages), and `PRP1 + PRP_list` (`>= 3` pages, capped at 512 pages = 2 MiB per single IO).

### 3.4 `chacha20_model.dew`
- Pure RFC 8439 ChaCha20 (`cm_chacha20_block(key: [U32; 8], counter: U32, nonce: [U32; 3]) -> [U8; 64]`), verified against RFC 8439 Section 2.3.2 test vector.
- **Fast-Key-Erasure CSPRNG (`cm_csprng_generate`):** Every generation produces `64` keystream bytes: first `32` bytes immediately overwrite `key` (forward secrecy / backtracking resistance!), remaining bytes fill output (or encrypt subsequent blocks under the old key before overwriting `key`), incrementing 64-bit block counter and forcing reseed every `2^20` blocks or `300s`.

---

## 4. Zone-2 / Zone-3 Unsafe Shell & Hardware Interface

- **Nominal Address Discipline (`stdlib/addr.dew`):**
  - Every hardware register read/write goes strictly through `MmioPtr<U8|U16|U32|U64>` with volatile semantics (`volatile_load`/`volatile_store`) and architecture memory barriers (`arch_mmio_mb()` -> `mfence`/`sfence` on x86-64, `fence iorw, iorw` on RV64, `dsb sy` on AArch64).
  - Every DMA buffer (virtqueue rings, virtio-blk request headers/status, NVMe SQ/CQ/PRP lists, AHCI command list/FIS/PRDT) is allocated via `pmm_alloc_dma(order)` returning `(PageAddr, DmaAddr)` with zeroed pages before hardware exposure!
  - **DMA Coherency:** On non-coherent platforms (e.g., VisionFive 2 RISC-V SiFive U74 / AArch64), `arch_dma_sync_for_device(dma_addr, len, dir)` and `arch_dma_sync_for_cpu(...)` issue cache clean/invalidate operations (`cbo.clean`/`cbo.inval` or platform cache controller) before kicking doorbells and after reading completion rings.
- **VirtIO 1.x Bring-Up Sequence (Spec §3.1):**
  1. Reset (`status = 0`), set `ACKNOWLEDGE (1)`, set `DRIVER (2)`.
  2. Read device features, mask with driver-supported features (including `VIRTIO_F_VERSION_1`), write driver features, set `FEATURES_OK (8)`, re-read status to verify `FEATURES_OK` remained set.
  3. Discover queues, allocate DMA-aligned `desc`/`avail`/`used` rings, write physical `DmaAddr`s, enable `queue_ready = 1`.
  4. Set `DRIVER_OK (4)`.
- **Unsafe LOC Budget for `60_drivers/{acpi_fdt_pci,blk_core,virtio_core,virtio_devs,nvme_ahci,csprng}.dew`:** `<= 320` unsafe LOC total (strictly isolated to MMIO register access, PCI config access, and DMA ring descriptors).
- **5-Point `// SAFETY:` Block Example (VirtIO descriptor write):**
  ```dew
  // SAFETY:
  // 1. Validity/Bounds: desc_idx < vq.qsize verified by cm_vq_alloc_chain; desc_ring DMA buffer has vq.qsize * 16 bytes.
  // 2. Alignment: desc_ring allocated at 4096-byte PageAddr boundary >= alignof::<VirtqDesc>() (16).
  // 3. Aliasing: vq.lock (LOCK_RANK_DRV_HWQ = 78, SpinLockIrq) held exclusively; descriptor not yet published in avail ring.
  // 4. Context: Process/block-submit context with IRQs disabled under vq.lock; arch_dma_wmb() issued before avail_idx update.
  // 5. Proof: cm_vq_alloc_chain returns(id => id < qsize) (K_CORE).
  ```
- **Zone-3 Assembly:** Zero new `.S` code (reuses `arch_in*/out*`, `arch_mmio_mb`, and IRQ vector dispatch from Spec 02/03).

---

## 5. Concurrency, Lock Ranks, & IRQ Matrix

| Lock | Type | Canonical Rank | Protects | Ordering Rule |
| --- | --- | --- | --- | --- |
| `pci_bus_mutex` / `blk_dev_rwsem` | `Mutex` / `RwSem` | `LOCK_RANK_BLK_DEV` (`40`) | PCIe bus enumeration, block device & partition table probe/hotplug | Sleepable config lock; strictly after `LOCK_RANK_MM_PAGECACHE` (`25`) |
| `blk_q_lock` | `SpinLockIrq` | `RANK_76` (strictly before `DRV_HWQ` `78`) | Generic block request queue & in-flight `Bio` list | Leaf under VFS/ext4/page-cache locks (`10..25`) |
| `virtio_vq_lock` / `nvme_q_lock` / `ahci_port_lock` | `SpinLockIrq` | `LOCK_RANK_DRV_HWQ` (`78`) | VirtIO virtqueues, NVMe SQ/CQ rings, AHCI ports, PCIe config | Acquired on submit (after `blk_q_lock`) and in HardIRQ |
| `csprng_lock` | `SpinLockIrq` | `RANK_80` (between `DRV_HWQ` `78` and `WAITQ` `82`) | ChaCha20 CSPRNG key, counter, & entropy pool | Never sleeps; `getrandom` generates into stack buffer, unlocks, then calls `uaccess_copy_to_user` |

- **IRQ Context Matrix:**
  - `virtio_irq_handler`, `nvme_irq_handler`, `ahci_irq_handler`: **HardIRQ** — pops completions under `LOCK_RANK_DRV_HWQ` (`78`), records `Bio` status, wakes waiting threads via `LOCK_RANK_WAITQ` (`82`). Never allocates memory, never touches VFS/ext4 mutexes directly.
  - `csprng_add_irq_entropy`: **HardIRQ** — mixes cycle-counter LSBs into per-CPU entropy ring (`RANK_80` try-lock or lock-free per-CPU ring).
  - `pci_enumerate`, `blk_probe_partitions`, `getrandom`: **Process/Boot** context.

---

## 6. Hardened `--prove-strict` Obligations Table

| Target Symbol / Unit | Tier | Contract / Invariant / Theorem | `K_CORE` / Pass-D |
| --- | --- | --- | --- |
| `cm_fdt_next_token` | **P2 + P3** | `requires off <= struct_size && (off & 3) == 0`; `returns(t => t.err != 0i32 \|\| (t.next_off > off && t.next_off <= struct_size && (t.next_off & 3) == 0))` | `K_CORE` (elides FDT buffer bounds) |
| `cm_acpi_madt_next` | **P2** | `requires off <= table_len`; `returns(e => e.err != 0i32 \|\| (e.next_off >= off + 2usize && e.next_off <= table_len))` | `K_CORE` |
| `cm_pcie_ecam_off` | **P2** | `requires dev < 32u8 && func < 8u8 && reg <= 4092u16 && (reg & 3u16) == 0u16`; `returns(o => o + 4usize <= 268435456usize)` | `K_CORE` |
| `cm_part_translate_lba` | **P2** | `returns(opt => match opt { None => true; Some(lba) => lba >= part_start && lba + req_count <= part_start + part_len })` | `K_CORE` (prevents partition escape) |
| `cm_vq_alloc_chain` | **P2 + P3** | `requires n >= 1u16 && n <= st.free_count && st.free_count <= st.qsize`; loop `invariant i <= n`; `decreases n - i`; proves all allocated IDs `< st.qsize` | `K_CORE` (elides VirtIO descriptor bounds) |
| `cm_nvme_cq_poll` | **P2** | `requires st.cq_head < st.qdepth`; `returns(r => r.next_cq_head < st.qdepth && (r.next_phase == 0u8 \|\| r.next_phase == 1u8))` | `K_CORE` |
| `cm_chacha20_block` | **P2 + P3** | Loop `invariant round <= 10usize`; `decreases 10usize - round`; total termination with zero division/OOB | `K_CORE` |
| `drivers_proofs.dew`: `lemma_fdt_parse_terminates` | **P4** | Proves strict 4-byte advance bounds FDT walk to `<= struct_size / 4` steps on arbitrary corrupt DTB | Theorem (`0 assume`) |
| `drivers_proofs.dew`: `lemma_gpt_no_partition_escape` | **P4** | Proves no `(req_lba, req_count)` accepted by `cm_part_translate_lba` can access any sector outside `[part_start, part_start + part_len)` | Theorem (`0 assume`) |
| `drivers_proofs.dew`: `lemma_virtq_ring_index_in_bounds` | **P4** | Proves `(idx & (qsize - 1)) < qsize` for all power-of-2 `qsize in 2..4096` and any `U16` wraparound | Theorem (`0 assume`) |
| `drivers_proofs.dew`: `lemma_chacha20_rfc8439_vector` | **P4** | Compile-time verified exact match of `cm_chacha20_block` against RFC 8439 §2.3.2 reference test vector | Theorem (`0 assume`) |

---

## 7. Adversarial Edge Cases & Failure Modes

1. **Corrupt / Malicious Device Tree (DTB) or ACPI Tables:** Truncated `totalsize`, bad checksums, `MADT` entry with `len == 0` or `len == 1` (infinite loop!), FDT `FDT_PROP` claiming `len = 0xFFFF_FFFF` -> rejected cleanly by Zone-1 parsers without OOB read or hang.
2. **Hostile / Untrusted VirtIO Device (Confidential Computing / Buggy Hypervisor Threat Model):** Device writes out-of-range `used.id >= qsize` or returns duplicate completion for an already-completed descriptor -> validated in `cm_vq_pop_used`, ignored/logged + device marked faulted (`-EIO`), never causes OOB write or double-free!
3. **GPT / MBR Partition Overlap & Overflow:** Overlapping GPT partitions, `ending_lba < starting_lba`, `last_usable_lba >= disk_sectors`, corrupt CRC32 -> invalid primary GPT falls back to backup GPT at `disk_sectors - 1`; if both invalid, falls back to MBR or raw disk without panic.
4. **NVMe Controller Fatal Status (`CSTS.CFS = 1`) / Admin Command Timeout:** Bounded timeout on admin & I/O completions prevents infinite poll spin on dead hardware; aborts outstanding `Bio`s with `-EIO`.
5. **Early Boot Low-Entropy Attack:** `getrandom(..., 0)` blocks until at least 256 bits of cryptographic entropy (`RDRAND`/`RDSEED`/`Zkr`/`virtio-rng`/FDT `rng-seed`/IRQ jitter) have seeded the pool; `getrandom(..., GRND_NONBLOCK)` returns `-EAGAIN` before seeding (never silently returns predictable zeroes!).
6. **DMA Buffer Split Across Unaligned Physical Pages:** Block I/O requests with non-contiguous scatter-gather `Bio` vectors build multi-descriptor VirtIO chains / NVMe PRP lists; requests exceeding `max_seg_size` are split transparently in `blk_core.dew`.

---

## 8. Multi-Tier & Upstream Test Matrix

- **Tier 0 (`tests/unit/` — `just test-unit`):**
  - `test_bus_parse_model.dew`: real QEMU x86-64 ACPI MADT/MCFG & RV64/VisionFive2 FDT binaries + 200 fuzzed corrupt headers.
  - `test_part_table_model.dew`: real `sgdisk`/`fdisk` GPT & MBR headers, overlapping/overflowing LBA attack vectors.
  - `test_virtq_model.dew`: full ring wraparound across `U16` `0xFFFF -> 0x0000`, chained descriptors, malicious `used.id >= qsize` rejection.
  - `test_chacha20_model.dew`: RFC 8439 test vectors + fast-key-erasure state transitions (confirming key changes on every call).
- **Tier 1 (`tests/sim/test_drivers_sim.dew` — `just test-sim`):**
  - Simulated VirtIO-blk device (software device backend consuming real `VirtqDesc`/`Avail`/`Used` rings in RAM) + GPT partition probe + concurrent multi-sector read/write/flush; simulated NVMe SQ/CQ controller.
- **Tier 2 (QEMU x86-64 & riscv64 `just test-qemu`):**
  - QEMU with `-drive file=disk.img,if=none,id=d0 -device virtio-blk-pci,drive=d0`, `-device virtio-rng-pci`, `-device nvme,drive=d1,serial=deadbeef`, `-device ahci`, and RV64 `virtio-mmio` verifying end-to-end DMA I/O, IRQ completion, GPT partition detection, and `getrandom(2)`.
- **Tier 3 (Upstream Conformance Suites — Milestone M7/M11):**
  - **gVisor `test/syscalls/linux/`:** `getrandom_test`.
  - **LTP `syscalls`:** `getrandom01..05`.
  - **Real Hardware (M11):** StarFive VisionFive 2 (`riscv64`) FDT + SD/NVMe/UART bring-up; x86-64 KVM/bare-metal PCIe NVMe & AHCI disk read/write + `fio` / `sha256sum` integrity verification.

---

## 9. Exit Gate Checklist

- [ ] `kernel/00_uabi/blk_rng_abi.dew` verified by `just check-uabi` (exact VirtIO/NVMe/GPT/ioctl sizes & constants).
- [ ] `just check-layers` passes cleanly (`virtio_net` placed in `70_net`, zero upward calls from `60_drivers`).
- [ ] `just prove-strict` verifies `bus_parse_model.dew`, `part_table_model.dew`, `virtq_model.dew`, `nvme_ahci_model.dew`, `chacha20_model.dew`, `drivers_proofs.dew`, and all `60_drivers/` files with **0 `assume`**.
- [ ] `just audit-proofs` confirms P2–P4 contracts including RFC 8439 vector proof and VirtIO/FDT termination.
- [ ] `just audit-unsafe` confirms 5-point `// SAFETY:` blocks, `MmioPtr`/`DmaAddr` discipline, and `<= 320` unsafe LOC.
- [ ] `just audit-locks` confirms `LOCK_RANK_BLK_DEV` (`40`) < `blk_q_lock` (`76`) < `LOCK_RANK_DRV_HWQ` (`78`) < `csprng_lock` (`80`) < `LOCK_RANK_WAITQ` (`82`).
- [ ] `just test-unit`, `just test-sim`, `just build-all`, and `just test-qemu` (VirtIO-blk + VirtIO-rng + NVMe) pass on `x86_64` and `riscv64`.
- [ ] M7/M11 Tier-3 gate: LTP `getrandom01..05`, gVisor `getrandom_test`, and real-image VirtIO/NVMe/AHCI block integrity suites pass.
