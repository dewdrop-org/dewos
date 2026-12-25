# DewOS Threat Model (`THREAT_MODEL.md`)

**Status:** Binding security engineering baseline (M0–M12)
**Applies to:** All kernel subsystems crossing userspace, storage, network, or hardware boundaries
**Companion Docs:** [`SAFETY_PLAN.md`](SAFETY_PLAN.md), [`UACCESS_AND_FAULT_MODEL.md`](UACCESS_AND_FAULT_MODEL.md), [`PROOF_HARDNESS_STANDARD.md`](PROOF_HARDNESS_STANDARD.md)

---

## 1. Security Objectives & Assets

DewOS enforces four core security properties on behalf of the system administrator and co-resident workloads:

1. **Kernel Integrity & Privilege Boundary (T0):** No unprivileged userspace process, crafted binary, disk image, or network packet can execute code at kernel privilege (Ring 0 / S-mode / EL1), corrupt kernel memory, or escalate credentials/capabilities.
2. **Process & Namespace Isolation (T1):** Processes cannot read or modify another process's address space, file descriptors, credentials, or namespace-isolated resources except via authorized Linux UABI channels (`ptrace`, `CAP_SYS_PTRACE`, shared mappings, explicit IPC).
3. **Kernel Confidentiality (T2):** Unprivileged code cannot read uninitialized kernel memory, physical RAM freed by another process, or sensitive kernel pointers.
4. **Kernel Availability / Anti-DoS (T3):** Unprivileged userspace or malformed external inputs cannot trigger a kernel panic, infinite loop, deadlock, stack overflow, or unbounded unkillable resource exhaustion.

---

## 2. Adversaries & Trust Boundaries

| Adversary | Capabilities | Primary Attack Surfaces |
| --- | --- | --- |
| **A1. Unprivileged Local User** | Executes arbitrary Ring-3/U-mode machine code, invokes any syscall with arbitrary register values, spawns threads/processes sharing `mm` and `files` | Syscall ABI (`85_syscall`), `uaccess` (`20_mm`), VMM (`mmap`/`mremap`/`brk`), signals, `futex`, `epoll`, `AF_UNIX`, `procfs`/`sysfs` |
| **A2. Sandboxed / Containerized Process** | Runs inside user/PID/mount/net namespaces + seccomp-cBPF + cgroups v2 + dropped capabilities | Seccomp filter bypass, namespace escape (`..` / `rename` / `pivot_root` / `SCM_RIGHTS`), cgroup limit bypass |
| **A3. Untrusted Executable Provider** | Supplies crafted ELF64 binaries, `PT_INTERP` dynamic loaders, or `#!` scripts to `execve(2)` | `40_sched/exec_elf.dew`, VMA setup, initial user stack (`argv`/`envp`/`auxv`) |
| **A4. Untrusted Storage / Disk Image** | Supplies crafted `initramfs` cpio archives or `ext2`/`ext4` filesystem images (USB/VirtIO-blk/loop) | `50_fs/initramfs.dew`, `50_fs/ext2_ext4.dew`, block layer (`60_drivers/blk.dew`), VFS `namei` |
| **A5. Remote Network Attacker** | Sends arbitrary Ethernet/ARP/IPv4/IPv6/ICMP/UDP/TCP packets (and local Netlink messages) | `70_net/*`, `60_drivers/virtio_net.dew` |
| **A6. Malicious/Buggy Peripheral (DMA)** | Corrupts VirtIO virtqueue descriptors/used rings or writes out-of-bounds DMA | `60_drivers/virtio_*.dew`, `nvme_ahci.dew`, IOMMU/DMA boundary |

---

## 3. Threat Catalog & Required Mitigations

### 3.1 Malicious Syscalls & Integer / Pointer Wraparound
- **Threats:**
  - Passing kernel-half addresses (`0xFFFF_8880_...`) or wrapping pointers (`addr = 0xFFFF_FFFF_FFFF_F000, len = 0x2000`) to `read`/`write`/`mmap`/`mprotect`/`futex`/`ioctl`.
  - Integer overflow in `len + offset`, `count * sizeof::<T>()`, `align_up(size, 4096)`, or negative `off_t`/`ssize_t` passed to `pread`/`lseek`/`mmap`.
  - Unknown syscall numbers (`nr >= NR_SYSCALLS` or negative `nr`).
- **Mandatory Mitigations:**
  - All user pointers typed as `UserPtr<T>` and validated via P2/P4-verified `cm_access_ok(addr, len, USER_ADDR_LIMIT)` (`addr < limit && len <= limit - addr`).
  - All size/offset/alignment math performed in Zone 1 (`05_core_math/checked_arith.dew`) returning `Option::None` -> `-EINVAL`/`-ENOMEM`/`-EOVERFLOW` on overflow.
  - Syscall dispatch bounds-checks `nr < SYSCALL_TABLE_LEN` before table lookup and returns `-ENOSYS` (`-38i64`) for all unimplemented/out-of-range numbers.

### 3.2 Multithreaded TOCTOU, Shared-`mm`, & Shared-`files` Races
- **Threats:**
  - **TOCTOU double-fetch:** Thread B mutates a user struct/path/length between Thread A's validation and consumption.
  - **Shared-`mm` race:** Thread B calls `munmap`/`mprotect` while Thread A is mid-`uaccess` or handling a `#PF`.
  - **Shared-`files` race:** Thread B calls `close(fd)` or `dup2` while Thread A is executing a blocking `read`/`ioctl` on `fd` (use-after-free on `File` object).
- **Mandatory Mitigations:**
  - Strict **copy-once** discipline (`UACCESS_AND_FAULT_MODEL.md` §5): copy input structs once to kernel memory, validate only the kernel copy.
  - Every `uaccess` instruction is `.dew_extable`-protected; concurrent `munmap` cleanly resolves to `-EFAULT` instead of crashing the kernel.
  - `fd_table` lookup (`LOCK_RANK_FD_TABLE`, `RANK_55`) atomically increments `File.refcount` (`atomic_fetch_add`) BEFORE releasing the table lock; syscall operates on its owned refcounted `File` handle and drops the ref on return.

### 3.3 Crafted ELF64 Binaries (`execve(2)`)
- **Threats:**
  - `e_phnum` overflow or huge `e_phoff + e_phnum * e_phentsize` wraparound.
  - `PT_LOAD` segments with `p_filesz > p_memsz`, `p_offset + p_filesz` overflow, overlapping virtual address ranges, segments mapping `< MMAP_MIN_ADDR` or `>= USER_ADDR_LIMIT`, or `PF_W | PF_X` segments violating W^X.
  - Non-canonical `e_entry`, malformed/cyclic `PT_INTERP`, or huge `argv`/`envp` exhausting kernel memory or overflowing the user stack.
- **Mandatory Mitigations:**
  - Pure Zone-1 ELF64 validator (`05_core_math/` + `00_uabi/elf_abi.dew`) with P2 overflow-free checks and P3 `decreases e_phnum - i` (`MAX_PHDRS = 64u32`).
  - Enforce `p_vaddr >= MMAP_MIN_ADDR`, `p_vaddr + p_memsz <= USER_ADDR_LIMIT`, `p_filesz <= p_memsz`, pairwise disjoint `PT_LOAD` page ranges, and `PT_INTERP` depth `<= 1` (interpreter cannot specify another interpreter).
  - Enforce `MAX_ARG_STRLEN` (128 KiB) and `ARG_MAX` (2 MiB / 1/4 `RLIMIT_STACK`) before allocating pages; zero-fill `.bss` tails (`p_memsz - p_filesz`) and new `Task.fpu_state`.

### 3.4 Symlink, Path Traversal, Mount, & Rename Attacks
- **Threats:**
  - Symlink cycles (`a -> b -> a`) causing infinite recursion or kernel stack overflow.
  - `..` traversal escaping `chroot(2)` or mount namespace root; concurrent `rename(2)` moving a directory under its own descendant to create a disconnected directory cycle.
  - Path buffers exceeding `PATH_MAX` (4096) or component names exceeding `NAME_MAX` (255).
- **Mandatory Mitigations:**
  - Iterative path resolution in `50_fs/namei.dew` (zero stack recursion!) with P3 `decreases MAX_SYMLINK_DEPTH - depth` (`MAX_SYMLINK_DEPTH = 40u32`, returning `-ELOOP`).
  - Root-dentry clamping: `..` at `current_task.fs.root` stays at `root` (verified under `LOCK_RANK_VFS_DCACHE`).
  - Cross-directory `rename(2)` acquires `LOCK_RANK_VFS_RENAME` (`RANK_12`) and checks ancestor containment before relinking, preventing directory cycles.

### 3.5 Crafted `initramfs` & `ext2`/`ext4` Disk Images
- **Threats:**
  - Corrupt superblock (`s_log_block_size` shift `>= 32` causing UB/huge block size, `s_blocks_per_group == 0` causing div-by-zero, `s_inodes_per_group == 0`, out-of-bounds group descriptor table).
  - Cyclic indirect block pointers or ext4 extent trees (`eh_depth > 5`, overlapping/unsorted extents) causing infinite traversal.
  - Directory entry `rec_len == 0` (infinite loop!) or `rec_len` exceeding block boundary; crafted `cpio` header lengths overflowing `U64`.
- **Mandatory Mitigations:**
  - All on-disk header validation and extent/indirect-block bounds math live in Zone 1 (`05_core_math/`) with `--prove-strict` P2 checks rejecting `0` divisors, shift `>= 32`, and out-of-bounds block/inode numbers (`-EIO` / `-EFSCORRUPTED`).
  - Directory scans enforce `rec_len >= 8 && (rec_len & 3) == 0 && off + rec_len <= block_size` with P3 `decreases block_size - off`.
  - Ext4 extent tree walks enforce `eh_depth <= 5` with P3 `decreases depth`.
  - Never panic on a corrupt filesystem image — always return `-EIO` / `-EINVAL` cleanly.

### 3.6 Malformed Network Packets & IPC Cycles
- **Threats:**
  - Truncated Ethernet/IPv4/IPv6/TCP/UDP/ICMP headers, `ip.ihl < 5`, `ip.tot_len < ip.ihl * 4`, overlapping IP fragments (Teardrop), zero-length TCP/IPv4 options (infinite option-parsing loop!).
  - SYN flood exhausting socket memory; predictable TCP ISN enabling spoofing; malformed Netlink `nla_len < 4` infinite loop.
  - `AF_UNIX` `SCM_RIGHTS` passing a Unix socket FD inside itself (reference cycle leaking kernel memory forever).
- **Mandatory Mitigations:**
  - Pure Zone-1 packet parsers in `05_core_math/` with P2 length checks and P3 `decreases opt_end - opt_off` (explicitly rejecting `opt_len == 0` or `opt_len < 2` for variable options and `nla_len < 4` for Netlink).
  - Drop malformed packets silently (increment MIB counter; never panic).
  - Bounded SYN backlog + SYN cookies (M8); CSPRNG-seeded SipHash TCP ISNs (RFC 6528).
  - Bounded `SCM_RIGHTS` inflight FD garbage-collector (marking unreachable Unix socket cycles) and `SCM_MAX_FD = 253` cap.

### 3.7 Hostile Seccomp-cBPF Programs (M9)
- **Threats:**
  - Backward jumps or out-of-bounds jump offsets causing infinite loops or kernel OOB reads.
  - Division/modulo by zero (`BPF_DIV | BPF_K` with `k == 0`, or runtime `X == 0`).
  - Reading uninitialized scratch memory `M[0..15]` or reading past `sizeof(struct seccomp_data)`.
  - Chaining thousands of filters to exceed latency/memory budgets.
- **Mandatory Mitigations:**
  - Pure Zone-1 cBPF verifier (`05_core_math/`) with P4 theorem proving:
    1. `len >= 1 && len <= BPF_MAXINSNS (4096)`
    2. Every jump target strictly advances PC (`pc + 1 + jt < len`, `pc + 1 + jf < len`) -> guaranteed termination in `<= len` steps (`decreases len - pc`).
    3. Final instruction is always `BPF_RET`; `BPF_DIV`/`BPF_MOD` with `K == 0` rejected at load time (and runtime `X == 0` terminates with `SECCOMP_RET_KILL_PROCESS`).
    4. All `BPF_LD | BPF_ABS` offsets satisfy `k < sizeof::<SeccompData>() && (k & 3) == 0`; `M[0..15]` is zero-initialized on every filter invocation.
  - Enforce total instruction cap across chained filters (`MAX_INSNS_PER_PATH = 32768`).

### 3.8 Resource Exhaustion & Kernel DoS
- **Threats:** Fork bombs, PID exhaustion, FD exhaustion, unbounded `tmpfs`/pipe/socket buffers, `mmap` VMA explosions, kernel stack overflow.
- **Mandatory Mitigations:**
  - Enforce POSIX `rlimit` ceilings (`RLIMIT_NPROC`, `RLIMIT_NOFILE`, `RLIMIT_AS`, `RLIMIT_STACK`, `RLIMIT_MEMLOCK`, `RLIMIT_DATA`) and cgroups v2 (`pids.max`, `memory.max`, M9).
  - Hard kernel caps: per-process `MAX_VMAS`, per-pipe buffer cap (`pipe-max-size`), socket `rmem_max`/`wmem_max`, `tmpfs` mount size cap (default `50%` RAM).
  - 16 KiB kernel stacks + 4 KiB unmapped guard pages (`IRQ_AND_PREEMPTION_RULES.md` §3).
  - OOM killer targets highest-score user task (never PID 1, never kernel threads) rather than panicking the kernel.

### 3.9 Hardware Isolation, Randomness, & Side-Channel Roadmap
| Mitigation | Status / Milestone | Enforcement |
| --- | --- | --- |
| **W^X, NX/XD, `CR0.WP`** | **M0–M1 (Mandatory)** | Page-table P4 invariant + `just build-all` ELF PHDR audit + Tier-2 QEMU negative write-to-`.text` / exec-on-stack tests |
| **SMEP/SMAP (x86-64), `sstatus.SUM=0` (RV64), PAN/PXN (AArch64)** | **M1–M2 (Mandatory)** | Enabled before Ring-3 launch; verified by Tier-2 QEMU negative probes |
| **64 KiB Null Guard (`mmap_min_addr`)** | **M1 (Mandatory)** | Enforced in VMM `mmap` & ELF loader (`05_core_math/proofs/`) |
| **CSPRNG (`60_drivers/rng.dew`, ChaCha20 seeded by `RDRAND`/VirtIO-RNG/jitter)** | **M6–M8** | Drives `getrandom(2)`, `/dev/urandom`, `AT_RANDOM`, TCP ISN, ephemeral ports, ASLR |
| **Userspace ASLR (PIE, stack, `mmap`, `brk`)** | **M5–M6** | Randomized using CSPRNG (`AT_RANDOM`) on every `execve(2)` |
| **Spectre v1 Bounds Masking (`array_index_nospec`)** | **M2+** | Applied at syscall table dispatch and user-indexed kernel lookup tables |
| **KASLR (Kernel Address Space Layout Randomization)** | **M11 Roadmap** | Randomize kernel higher-half load base & HHDM offset at early boot |
| **KPTI (Kernel Page-Table Isolation / Meltdown mitigation)** | **M11 Roadmap** | Separate user/kernel PML4 roots mapping only minimal trampoline + IDT on x86-64 CPUs affected by Meltdown |

---

## 4. Security Verification Mandate

Every threat class above MUST have at least one automated regression test before its milestone exits:
- **Tier 0 (`just prove-strict` & `just test-unit`):** Formal P2–P4 proofs + fuzz/property tests for `access_ok`, ELF64 validation, ext2/ext4 bounds, packet parsers, and cBPF verifier.
- **Tier 1 (`just test-sim`):** Deterministic fault injection, concurrent TOCTOU simulation, and corrupt disk/packet corpora.
- **Tier 2–3 (`just test-qemu` & `tests/upstream/`):** Hardware W^X/SMEP/SMAP/guard-page probes, `.dew_extable` bad-pointer probes, and LTP `cve` + `kselftest/seccomp` suites.
