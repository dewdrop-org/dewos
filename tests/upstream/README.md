# DewOS Tier-3 Upstream Linux Conformance Ratchet (`tests/upstream/`)

DewOS validates Linux userspace ABI compatibility against **six upstream Linux conformance suites**, tracked via a **monotonic golden ratchet**. Once an upstream test target transitions from `"planned"` to `"pass"` on `main`, it is permanently pinned in its suite manifest and **cannot regress** on subsequent commits or milestones.

## The Six Upstream Suites

| Suite | Directory | Focus Area | Primary Unlock Milestones |
| --- | --- | --- | --- |
| **Linux `kselftest`** | [`kselftest/manifest.json`](kselftest/manifest.json) | Upstream kernel self-tests for futex, timers, signals, clone3/pidfd, mm, net, seccomp, namespaces, cgroups v2, ptrace, rseq | M3, M5, M8, M9, M10, M11 |
| **Linux Test Project (LTP)** | [`ltp/manifest.json`](ltp/manifest.json) | Broad POSIX & Linux syscall, VFS/fs, SysV/POSIX IPC, VM/mm, containers, and CVE regression tests | M4, M5, M9, M11 |
| **gVisor `syscall_test`** | [`gvisor/manifest.json`](gvisor/manifest.json) | Hermetic, edge-case-heavy Linux UABI syscall test suite (fork, signals, futex, open/pipe/epoll/proc/tmpfs, mmap/mremap, sockets/TCP, advanced syscalls) | M3, M4, M5, M8, M10, M11 |
| **musl `libc-test`** | [`musl_libc_test/manifest.json`](musl_libc_test/manifest.json) | Static & dynamic musl libc conformance: ELF startup/auxv, pthreads, TLS, dynamic linker (`ld-musl.so`), stdio/math/POSIX APIs | M2, M3, M5, M11 |
| **`xfstests`** | [`xfstests/manifest.json`](xfstests/manifest.json) | Generic POSIX filesystem semantics, `ext2`/`ext4` extent/allocation integrity, and JBD2 crash-consistency tests | M7, M11 |
| **`packetdrill`** | [`packetdrill/manifest.json`](packetdrill/manifest.json) | Deterministic packet-level verification of RFC 9293 TCP state machine, congestion control, SACK/retransmit, UDP, ICMP, IPv4/IPv6 | M8, M11 |

## How the Monotonic Golden Ratchet Works

1. **Manifest Schema:** Every `<suite>/manifest.json` lists concrete upstream test targets with:
   - `id`: Stable suite-qualified identifier (e.g. `kselftest/futex/functional`).
   - `upstream_target`: Exact upstream binary, script, or target path.
   - `milestone`: Roadmap milestone (`M2`..`M12`, per [`docs/ROADMAP.md`](../../docs/ROADMAP.md)) that unlocks this target.
   - `architectures`: Target ISAs verified (`x86_64`, `riscv64`, `aarch64`).
   - `status`: One of `"planned"` (not yet unlocked), `"pass"` (ratchet-pinned green), or `"xfail"` (tracked known-gap with issue reference; forbidden from replacing `"pass"`).
   - `min_pass_rate`: Minimum required pass fraction once unlocked (`1.0` for deterministic tests).
2. **Ratchet Enforcement Rule:**
   - A commit MAY promote entries from `"planned"` -> `"pass"` (or increase `min_pass_rate`).
   - A commit MUST NOT demote any `"pass"` entry back to `"planned"` or `"xfail"`, nor delete a passing entry, nor lower `min_pass_rate`.
   - Any regression on a pinned `"pass"` target is classified as **S1/S2** per [`docs/safety/SAFETY_PLAN.md`](../../docs/safety/SAFETY_PLAN.md) and blocks merge.

## Milestone Unlock Schedule (M2 – M12)

- **M2 (Ring-3 & Static ELF64):** `musl_libc_test` static startup/auxv/exit smoke tests.
- **M3 (SMP Scheduler, `clone`/`clone3`, `futex`, Signals, Timers):** `kselftest/{futex,timers,signals,clone3,pidfd}`, gVisor `fork_test`/`signal_test`/`futex_test`, musl `libc-test` pthreads & TLS.
- **M4 (VFS, `tmpfs`, `procfs`, `sysfs`, Pipes, `epoll`):** gVisor `open_test`/`pipe_test`/`epoll_test`/`proc_test`/`tmpfs_test`, LTP `fs` & `ipc` core slices.
- **M5 (Full VM UABI & Dynamic ELF `PT_INTERP`):** `kselftest/mm`, LTP `mm`, gVisor `mmap_test`/`mremap_test`, dynamic `musl_libc_test` (`ld-musl.so`).
- **M6 (TTY/PTY & Interactive Userspace):** BusyBox `ash`/coreutils job-control integration (Tier 2/3 interactive harness) plus gVisor TTY/PTY tests.
- **M7 (Block Layer & `ext2`/`ext4` + JBD2):** `xfstests` generic POSIX + `ext4` crash-consistency suites.
- **M8 (Sockets & Full TCP/IP/UDP/Unix/Netlink Stack):** `packetdrill` RFC 9293 TCP/UDP/ICMP scripts, `kselftest/net`, gVisor `socket_*`/`tcp_*`.
- **M9 (Security, Capabilities, Seccomp-cBPF, Namespaces, Cgroups v2):** `kselftest/{seccomp,namespaces,cgroup}`, LTP `containers` & `cve` security tests.
- **M10 (Advanced UABI: `io_uring`, `rseq`, `ptrace`, `inotify`, `xattr`, `splice`):** `kselftest/{ptrace,rseq}`, gVisor advanced syscall tests.
- **M11 (Real Hardware & Release Ratchet):** Full LTP `syscalls`, gVisor `syscall_test`, `kselftest`, `xfstests`, and `packetdrill` release gates on x86-64 KVM and StarFive VisionFive 2 (`riscv64`).
- **M12 (Self-Hosting):** Native `dewdrop` fixed-point bootstrap (`stage2 == stage3`) and `dewos` build inside DewOS.
