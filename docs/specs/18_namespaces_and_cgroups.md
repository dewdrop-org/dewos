# Spec 18: Linux Namespaces & Unified Cgroups v2 (`cgroup2`)

---

## 1. Subsystem ID, Layer, & Dependencies

| Field | Value |
| --- | --- |
| **Subsystem ID** | `SPEC-18` — `namespaces_and_cgroups` |
| **Layer** | `80_security` (Container isolation: namespaces & hierarchical resource accounting) |
| **Public Symbol Prefix** | `ns_`, `userns_`, `pidns_`, `utsns_`, `ipcns_`, `cg2_` (file-private: `local fn` / `local const`) |
| **Allowed Callee Layers** | `00_uabi`, `05_core_math`, `10_arch`, `15_sync`, `20_mm`, `30_time`, `40_sched`, `50_fs` (registers `cgroup2` filesystem & `/proc/[pid]/ns/*` hooks), `60_drivers`, `70_net` (creates isolated `NetNs` instances), and Layer-80 `creds_caps` (`cred_*`) |
| **Forbidden Dependencies** | `85_syscall`, `90_init` |
| **Target Milestone** | **M9** (Full 7 Linux namespaces + `unshare`/`setns` + unified cgroup v2 `pids`/`memory`/`cpu` controllers for OCI/container workloads) |

### File Map
- `kernel/00_uabi/ns_cgroup_abi.dew` — `CLONE_NEWNS (0x00020000)`, `CLONE_NEWCGROUP (0x02000000)`, `CLONE_NEWUTS (0x04000000)`, `CLONE_NEWIPC (0x08000000)`, `CLONE_NEWUSER (0x10000000)`, `CLONE_NEWPID (0x20000000)`, `CLONE_NEWNET (0x40000000)`, `CGROUP2_SUPER_MAGIC (0x63677270)`, `NSFS_MAGIC (0x6E736673)`, `NS_GET_USERNS`/`NS_GET_PARENT`/`NS_GET_NSTYPE`/`NS_GET_OWNER_UID` ioctls, `NewUtsName` (`390` bytes)
- `kernel/05_core_math/userns_map_model.dew` — Pure verified UID/GID extent-map parser, non-overlap & monotonic validator (`MAX_ID_EXTENTS = 340`), bidirectional `ns_id <-> kuid` translation (returning `overflowuid = 65534` if unmapped), parent-userns containment checker, nesting depth `<= 32`
- `kernel/05_core_math/cgroup2_model.dew` — Pure verified cgroup v2 hierarchy model: "no internal processes" constraint validator, `pids.max` / `pids.current` hierarchical reservation & charge/uncharge, `memory.max` / `memory.current` hierarchical accounting & OOM trigger check, `cpu.max` (`quota / period`) & `cpu.weight` (`1..10000`) validator
- `kernel/05_core_math/proofs/ns_cgroup_proofs.dew` — P4 theorems (UID/GID extent bijection on mapped ranges, userns nesting bound `<= 32`, `pids.current <= pids.max` hierarchical conservation, cgroup2 tree acyclicity & "no internal processes" invariant)
- `kernel/80_security/ns_proxy.dew` — `NsProxy`, `UserNs`, `PidNs`, `UtsNs`, `IpcNs`, `NetNs` binding, `MntNs` binding, `CgroupNs`, `unshare(2)`, `setns(2)`, `/proc/[pid]/ns/*` (`nsfs`), `/proc/[pid]/{uid_map,gid_map,setgroups}`
- `kernel/80_security/cgroup_v2.dew` — Unified `cgroup2` VFS filesystem mounted at `/sys/fs/cgroup`, `cgroup.{controllers,subtree_control,procs,threads,events,kill}`, `pids.{max,current}`, `memory.{max,high,current,events}`, `cpu.{max,weight,stat}`, hooks into `40_sched` fork/exit/tick and `20_mm` page charge/uncharge
- `tests/unit/test_userns_map_model.dew`, `tests/unit/test_cgroup2_model.dew`
- `tests/sim/test_ns_cgroup_sim.dew`

---

## 2. Linux UABI Contract

### 2.1 Syscalls (x86-64 / `asm-generic` RV64 & AArch64)

| Syscall | x86-64 `#` | Generic `#` | Semantics & Errno |
| --- | ---: | ---: | --- |
| `unshare` | `272` | `97` | Disassociates specified `CLONE_NEW*` namespaces; `CLONE_NEWUSER` allowed unprivileged (fails `-EINVAL` if multi-threaded or `chroot`'d); `CLONE_NEWPID` sets `pid_ns_for_children` (takes effect on next `fork`/`clone`); `CLONE_NEWNS` implies `CLONE_FS` |
| `setns` | `308` | `268` | Joins namespace referenced by `fd` (`/proc/[pid]/ns/*` OR a `pidfd` with bitmask of `CLONE_NEW*` in `nstype`); `CLONE_NEWUSER` requires single-threaded (`-EINVAL`) and cannot join ancestor/own userns (`-EINVAL`); requires `CAP_SYS_ADMIN` in target's owning `UserNs` (`-EPERM`) |
| `uname` / `sethostname` / `setdomainname` | `63`/`170`/`171` | `160`/`161`/`162` | Scoped to caller's `UtsNs`; `set*name` requires `CAP_SYS_ADMIN` in `uts_ns->user_ns` and `len <= 64` (`-EINVAL`) |
| `clone` / `clone3` (NS flags) | `56` / `435` | `220` / `435` | Creating `CLONE_NEWUSER` simultaneously with `CLONE_NEW{NS,PID,UTS,IPC,NET,CGROUP}` grants full capabilities inside the new `UserNs` BEFORE creating the sibling namespaces (enabling rootless containers!) |

### 2.2 `/proc/[pid]/ns/*` & UID/GID Map UABI
- **`/proc/[pid]/ns/` Entries:** `mnt`, `pid`, `pid_for_children`, `uts`, `ipc`, `net`, `user`, `cgroup`.
  - `readlink` yields `<type>:[<inum>]` (e.g., `net:[4026531992]`); `stat` on two processes' links yields identical `(st_dev, st_ino)` iff they share that namespace.
  - `ioctl` on opened `nsfs` FD: `NS_GET_USERNS (0xB701)`, `NS_GET_PARENT (0xB702)`, `NS_GET_NSTYPE (0xB703)`, `NS_GET_OWNER_UID (0xB704)`.
- **UID/GID Maps (`/proc/[pid]/uid_map`, `gid_map`, `setgroups`):**
  - Format: `<inside_id> <outside_id> <length>\n` (up to `340` lines, write-once! Second write -> `-EPERM`).
  - Unprivileged rule: Process without `CAP_SETUID`/`CAP_SETGID` in parent `UserNs` may write **at most 1 extent** mapping its own `euid` (or `egid`, ONLY after writing `"deny"` to `/proc/[pid]/setgroups` first -> prevents dropping supplementary groups to bypass negative group ACLs, CVE-2014-8989!).
  - Mapping `0xFFFF_FFFF` (`INVALID_UID`) is forbidden (`-EINVAL`).

### 2.3 Unified Cgroup v2 (`/sys/fs/cgroup`) UABI
- **Mount:** `mount("none", "/sys/fs/cgroup", "cgroup2", 0, NULL)` (`statfs.f_type == 0x63677270`).
- **Directory Lifecycle:** `mkdir` creates a child cgroup; `rmdir` removes an empty child cgroup (must have 0 child dirs and 0 live processes, else `-EBUSY`).
- **Core Interface Files:**

| File | Read Format | Write Format & Rules |
| --- | --- | --- |
| `cgroup.controllers` | `cpu memory pids\n` | Read-only (available controllers delegated from parent) |
| `cgroup.subtree_control` | Space-separated enabled controllers | `+pids -memory +cpu`; fails `-EBUSY` on non-root cgroup if `cgroup.procs` is non-empty (**no internal processes** rule); fails `-ENOENT` if controller not in `cgroup.controllers` |
| `cgroup.procs` | One TGID per line | Write `<pid>` to migrate entire thread group (moves all threads atomically, updates `pids.current` across old/new ancestors, checks `pids.max` unless privileged) |
| `cgroup.events` | `populated <0\|1>\nfrozen 0\n` | Read-only; supports `poll`/`inotify` notification when `populated` flips `0 <-> 1` |
| `cgroup.kill` | Write-only | Writing `1` sends `SIGKILL` to every process in subtree atomically |
| `pids.max` / `pids.current` | `<N>` or `max\n` | Write `<N>` or `max`; `fork`/`clone` fails `-EAGAIN` if ANY ancestor has `pids.current >= pids.max` |
| `memory.max` / `memory.high` / `memory.current` | Bytes (`max\n` or multiple of 4096) | Write bytes or `max` (rounded down to 4096); exceeding `memory.max` triggers cgroup reclaim then cgroup OOM-kill (`SIGKILL`) & increments `oom_kill` in `memory.events` |
| `cpu.max` | `<quota_us\|max> <period_us>\n` | Default `max 100000`; `period_us` in `[1000, 1000000]`; throttles runnable tasks in cgroup when quota exhausted in current period |
| `cpu.weight` | `1..10000` (default `100`) | Proportional weight fed into Layer-40 EEVDF/CFS scheduler |

---

## 3. Zone-1 Pure-Core Design

### 3.1 `userns_map_model.dew`
- **`IdMapTable`:** `#repr(C)` struct containing `count: U16` (`<= 340u16`), `extents: [IdExtent; 340]` where `IdExtent = { first: U32; lower_first: U32; count: U32 }`.
- **`cm_idmap_validate(extents, count, caller_is_priv, caller_euid, setgroups_denied) -> I32`:**
  - Checks `1 <= count <= 340`, every `count > 0`, no `U32` wrap (`first <= 0xFFFF_FFFE - len` and `lower_first <= 0xFFFF_FFFE - len`), pairwise disjointness on **both** `first` (inside) and `lower_first` (outside) ranges (guarantees strict bijection!).
  - Enforces unprivileged 1-line self-mapping rule and `setgroups == "deny"` requirement for `gid_map`.
- **`cm_idmap_to_kuid(map, ns_id) -> Option<U32>`** & **`cm_idmap_from_kuid(map, kuid) -> U32`:**
  - Bounded scan over `0..count` (`decreases count - i`), returning `Some(lower_first + (ns_id - first))` or `None` / `65534u32` (`overflowuid`).
- **Nested UserNS Composition:** Recursively (iteratively, depth `<= 32`) chains `UserNs -> parent` to root `init_user_ns`, proving `decreases 32u32 - depth`.

### 3.2 `cgroup2_model.dew`
- **`CgNodeModel`:** Fixed tree model (`MAX_CG_NODES = 256`, `MAX_CG_DEPTH = 32`) with `parent: U16`, `subtree_ctrl: U8`, `avail_ctrl: U8`, `nr_procs: U32`, `nr_children: U32`, `pids_cur: U64`, `pids_max: U64`, `mem_cur: U64`, `mem_max: U64`, `cpu_quota_us: U64`, `cpu_period_us: U64`, `cpu_weight: U32`.
- **`cm_cg2_set_subtree_ctrl(node, add_mask, del_mask) -> I32`:** Enforces `(add_mask & !node.avail_ctrl) == 0` (`-ENOENT`), and if `node.id != ROOT && add_mask != 0 && node.nr_procs > 0` returns `-EBUSY` (no internal processes!).
- **`cm_cg2_try_charge_pids(tree, node_id, delta)`:** Walks ancestors `[node_id .. ROOT]` (`decreases MAX_CG_DEPTH - step`) checking `pids_cur + delta <= pids_max` across **every** ancestor BEFORE committing increments (all-or-nothing atomicity, zero partial leak on `-EAGAIN`!).
- **`cm_cg2_try_charge_mem(tree, node_id, bytes)`:** Same two-phase ancestor check-then-commit for `memory.current <= memory.max`, returning `MemChargeOk` or `MemChargeOom(breached_cg_id)`.
- **`cm_cg2_parse_cpu_max(quota, period) -> I32`:** Enforces `1000 <= period <= 1000000` and `quota == MAX || quota >= 1000` (`-EINVAL`).

---

## 4. Zone-2 / Zone-3 Unsafe Shell & Hardware Interface

- **Refcounted `NsProxy` & Namespace Objects:**
  - `NsProxy` holds refcounted pointers to `{MntNs, UtsNs, IpcNs, PidNs, NetNs, CgroupNs}`; `UserNs` lives directly on `Cred` (matching Linux so credentials always know their owning user namespace!).
  - `clone`/`unshare` copies `NsProxy` (incrementing refs of uncloned namespaces and allocating new objects for `CLONE_NEW*` flags).
  - **PID Namespace Translation:** Each `Task` holds a fixed inline array `[PidLevel; 32]` (`pid_ns_id`, `nr_in_ns`) for its ancestor PID namespaces (`depth <= 32`), enabling `O(1)` `task_pid_nr_ns(task, ns)` without dynamic allocations! When PID 1 of a non-root `PidNs` exits, `pidns_zap_processes` sends `SIGKILL` to every remaining task in that `PidNs` and rejects any future `fork` inside it (`-ENOMEM`).
- **Cgroup v2 Hooks into Lower Layers:**
  - At boot, `80_security/cgroup_v2.dew` registers `Cg2SchedHooks` (`on_fork_try_charge`, `on_exit_uncharge`, `on_tick_account_cpu`) into `40_sched` and `Cg2MmHooks` (`on_page_charge`, `on_page_uncharge`) into `20_mm` — preserving strict monotonic layering (`layer(80) > layer(40) > layer(20)`).
  - Each `Task` stores an RCU-protected pointer `cg_node` (defaulting to root cgroup); each charged user `PageFrame` metadata stores its owning `cg_id: U16` so `pmm_free` uncharges the exact cgroup even if the allocating task already exited or migrated!
- **Unsafe LOC Budget for `80_security/{ns_proxy,cgroup_v2}.dew`:** `<= 150` unsafe LOC total.
- **5-Point `// SAFETY:` Block Example (PID namespace table lookup):**
  ```dew
  // SAFETY:
  // 1. Validity/Bounds: ns->level < 32 verified at PidNs creation (depth <= MAX_NS_DEPTH = 32).
  // 2. Alignment: Task.pid_levels is inline [PidLevel; 32] in 64-byte aligned slab Task struct.
  // 3. Aliasing: Task.pid_levels is immutable after task creation until task reap; read safely under RCU/ref.
  // 4. Context: Process syscall context; IRQs enabled; zero spinlocks required for immutable level read.
  // 5. Proof: cm_ns_depth_ok(parent_depth) returns(ok => parent_depth + 1u32 <= 32u32) (K_CORE).
  ```
- **Zone-3 Assembly:** Zero `.S` changes.

---

## 5. Concurrency, Lock Ranks, & IRQ Matrix

| Lock | Type | Canonical Rank | Protects | Ordering Rule |
| --- | --- | --- | --- | --- |
| `cgroup_mutex` / `mnt_ns_rwsem` / `uts_rwsem` | `Mutex` / `RwSem` | `LOCK_RANK_NS_CGROUP` (`05`) (sub-ranks `05`..`08`) | Global cgroup v2 directory tree, `mnt_ns` topology, `UtsNs` nodename/domainname | Outermost container/namespace config locks; strictly before `LOCK_RANK_FS_SUPER` (`10`) & `LOCK_RANK_VFS_INODE` (`15`) |
| `userns_map_mutex` | `Mutex` | `LOCK_RANK_SECCOMP_CRED` (`45`) | One-time `uid_map`/`gid_map`/`setgroups` write serialization | Prevents concurrent double-write race on `uid_map` |
| `pidns_lock` | `SpinLockIrq` | `LOCK_RANK_TASK_PID` (`62`) | Per-`PidNs` PID allocator bitmap & `pid_1_dead` flag | Strictly after sleepable locks (`< 50`); below `LOCK_RANK_SIGNAL` (`65`) |
| `cg_stat_lock` | `SpinLockIrq` | `RANK_86` (between `TIMER_WHEEL` `85` and `SCHED_RQ` `88`) | `pids.current`, `memory.current`, `cpu.stat` atomic/hierarchical counters | Acquired in fork/exit/page-charge/timer-tick; never sleeps! |

- **IRQ Context Matrix:**
  - `cg2_on_tick_account_cpu`: **HardIRQ (timer tick)** — touches ONLY `cg_stat_lock` (`RANK_86`) and `LOCK_RANK_SCHED_RQ` (`88`), zero allocations.
  - `cg2_on_page_charge`/`uncharge`: **Process / page-fault** context (`cg_stat_lock`, `RANK_86`, never sleeps while locked; drops lock before triggering cgroup OOM-kill!).
  - `unshare`, `setns`, `uid_map` write, `cgroup2` VFS ops: **Process/Syscall** context.

---

## 6. Hardened `--prove-strict` Obligations Table

| Target Symbol / Unit | Tier | Contract / Invariant / Theorem | `K_CORE` / Pass-D |
| --- | --- | --- | --- |
| `cm_idmap_validate` | **P2 + P3** | `requires count <= 340u16`; nested disjointness loops `invariant i <= count && j <= count`; `decreases count - i` / `count - j`; rejects overlapping inside OR outside ranges and `INVALID_UID` | `K_CORE` |
| `cm_idmap_to_kuid` | **P2 + P3** | Loop `invariant i <= map.count`; `decreases map.count - i`; `returns(opt => match opt { None => true; Some(k) => k != 0xFFFFFFFFu32 })` | `K_CORE` (elides extent array bounds) |
| `cm_cg2_set_subtree_ctrl` | **P2** | Proves `(node.id != 0u16 && add_mask != 0u8 && node.nr_procs > 0u32) ==> err == -16i32` (`-EBUSY`) | `K_CORE` |
| `cm_cg2_try_charge_pids` | **P2 + P3** | Ancestor walk `invariant step <= 32u32`; `decreases 32u32 - step`; proves if `Ok`, EVERY ancestor satisfies `pids_cur' <= pids_max`, and if `Err(-11)`, ZERO ancestors were modified | `K_CORE` |
| `cm_cg2_try_charge_mem` | **P2 + P3** | Ancestor walk `decreases 32u32 - step`; proves overflow-free `mem_cur + bytes <= mem_max` on `Ok` and zero partial mutation on `Oom` | `K_CORE` |
| `ns_cgroup_proofs.dew`: `lemma_idmap_bijection` | **P4** | Proves for any validated `IdMapTable`, `cm_idmap_from_kuid(m, cm_idmap_to_kuid(m, x)) == x` for every mapped `x` (injective & invertible!) | Theorem (`0 assume`) |
| `ns_cgroup_proofs.dew`: `lemma_userns_depth_bounded` | **P4** | Proves `UserNs` ancestor walk terminates in `<= 32` steps | Theorem (`0 assume`) |
| `ns_cgroup_proofs.dew`: `lemma_cg2_pids_conserved_on_failure` | **P4** | Proves failed `cm_cg2_try_charge_pids` leaves all ancestor `pids.current` values bitwise identical to pre-state | Theorem (`0 assume`) |

---

## 7. Adversarial Edge Cases & Failure Modes

1. **CVE-2014-8989 (`setgroups` Supplementary Group Drop Bypass):** Unprivileged user creates `CLONE_NEWUSER`, maps own GID in `gid_map` without first writing `"deny"` to `/proc/self/setgroups`, then calls `setgroups(0, NULL)` to bypass a file's negative group ACL -> prevented mechanically because `cm_idmap_validate` rejects unprivileged `gid_map` writes unless `setgroups == "deny"` is latched!
2. **Namespace Nesting Exhaustion (Kernel Stack Overflow):** Creating 1000 nested `CLONE_NEWUSER` or `CLONE_NEWPID` namespaces -> hard-capped at `MAX_NS_DEPTH = 32`, returning `-EUSERS` / `-EINVAL` cleanly.
3. **PID Namespace Init Death (`SIGKILL` to Container PID 1):** Killing PID 1 of a child `PidNs` immediately sends uncatchable `SIGKILL` to all tasks in that `PidNs` and rejects subsequent `fork` inside it (`-ENOMEM`), preventing orphaned zombie leaks.
4. **Fork Bomb Inside `pids.max` Cgroup:** Process in cgroup with `pids.max = 16` attempts 1000 concurrent `clone`s across 8 CPUs -> `cg_stat_lock` (`RANK_86`) serializes hierarchical check+charge atomically so `pids.current` NEVER exceeds `16`, returning `-EAGAIN` cleanly.
5. **`memory.max` Thrash & OOM Isolation:** Process in container cgroup allocates memory exceeding `memory.max` -> cgroup OOM-killer terminates ONLY processes inside the offending cgroup (never host PID 1 or other containers!) and increments `memory.events: oom_kill`.
6. **`setns` Multi-Threaded UserNS Join:** Joining a `UserNs` while `mm` or `Cred` is shared with sibling threads (`nr_threads > 1`) returns `-EINVAL` (matching Linux's strict thread-consistency rule).
7. **Hostile `uid_map` Overlaps & Wraparound:** Writing `0 1000 4294967295` or two overlapping ranges `0 1000 10` + `5 2000 10` -> rejected cleanly by `cm_idmap_validate` with `-EINVAL`.

---

## 8. Multi-Tier & Upstream Test Matrix

- **Tier 0 (`tests/unit/` — `just test-unit`):**
  - `test_userns_map_model.dew`: multi-extent translation, overlap/wraparound rejection, unprivileged `setgroups == "deny"` rule, depth-32 limit.
  - `test_cgroup2_model.dew`: "no internal processes" rule, multi-level `pids.max` & `memory.max` rollback on ancestor breach, `cpu.max` validation.
- **Tier 1 (`tests/sim/test_ns_cgroup_sim.dew` — `just test-sim`):**
  - Simulated rootless container bring-up (`unshare(CLONE_NEWUSER|NEWNS|NEWPID|NEWUTS|NEWNET)` + `uid_map`/`gid_map` + `pivot_root`), `pids.max` fork-bomb containment, `memory.max` cgroup OOM isolation, `cgroup.kill`.
- **Tier 2 (QEMU x86-64 & riscv64 `just test-qemu`):**
  - Unprivileged userspace binary spawning a nested PID+User+UTS+Mount+Net namespace container, verifying `/proc/self/ns/*` inode distinctness, `setns` via `pidfd`, and `/sys/fs/cgroup` `pids.max`/`memory.max`/`cpu.max` enforcement.
- **Tier 3 (Upstream Conformance Suites — Milestone M9/M11):**
  - **Linux `kselftest`:** `tools/testing/selftests/namespaces/`, `tools/testing/selftests/cgroup/` (`test_core`, `test_pids`, `test_memcontrol`, `test_cpu`, `test_kill`), `tools/testing/selftests/user_namespaces/`.
  - **LTP `containers`:** `pidns01..32`, `utsns01..04`, `mountns01..04`, `netns_*`, `userns01..08`, `cgroup_v2_*`.
  - **gVisor `test/syscalls/linux/`:** `unshare_test`, `uidgid_test` (userns), `cgroup_test`.

---

## 9. Exit Gate Checklist

- [ ] `kernel/00_uabi/ns_cgroup_abi.dew` verified by `just check-uabi`.
- [ ] `just check-layers` passes cleanly (hooks injected downward from `80_security` into `40_sched`/`20_mm`/`50_fs`).
- [ ] `just prove-strict` verifies `userns_map_model.dew`, `cgroup2_model.dew`, `ns_cgroup_proofs.dew`, and `80_security/{ns_proxy,cgroup_v2}.dew` with **0 `assume`**.
- [ ] `just audit-proofs` confirms P2–P4 contracts including `lemma_idmap_bijection` and `lemma_cg2_pids_conserved_on_failure`.
- [ ] `just audit-unsafe` confirms 5-point `// SAFETY:` blocks and `<= 150` unsafe LOC.
- [ ] `just audit-locks` confirms `LOCK_RANK_NS_CGROUP` (`05`) < `LOCK_RANK_SECCOMP_CRED` (`45`) < `LOCK_RANK_TASK_PID` (`62`) < `cg_stat_lock` (`86`) < `LOCK_RANK_SCHED_RQ` (`88`).
- [ ] `just test-unit`, `just test-sim`, `just build-all`, and `just test-qemu` pass cleanly.
- [ ] M9 Tier-3 gate: `kselftest/cgroup/{test_core,test_pids,test_memcontrol,test_cpu,test_kill}` and LTP `containers/{pidns,utsns,userns}` pass.
