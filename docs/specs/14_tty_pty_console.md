# Spec 14: TTY, PTY, `N_TTY` Line Discipline, Console, & Job Control

---

## 1. Subsystem ID, Layer, & Dependencies

| Field | Value |
| --- | --- |
| **Subsystem ID** | `SPEC-14` — `tty_pty_console` |
| **Layer** | `60_drivers` (Character/TTY/PTY/Console device subsystem) |
| **Public Symbol Prefix** | `tty_`, `pty_`, `ntty_`, `console_` (file-private: `local fn` / `local const`) |
| **Allowed Callee Layers** | `00_uabi`, `05_core_math`, `10_arch`, `15_sync`, `20_mm`, `30_time`, `40_sched` (sessions, process groups, job-control signals), `50_fs` (char-dev registration, `devpts` pseudo-fs) |
| **Forbidden Dependencies** | `70_net`, `80_security`, `85_syscall`, `90_init` |
| **Target Milestone** | **M6** (Interactive BusyBox `ash`, pipelines, job control, PTY/SSH/tmux readiness), with early boot console active since **M0/M1** |

### File Map
- `kernel/00_uabi/tty_abi.dew` — `Termios` (`36`/`44` bytes), `Termios2`, `Winsize` (`8` bytes), `TCGETS`/`TCSETS`/`TCSETSW`/`TCSETSF`/`TCGETS2`/`TCSETS2`, `TIOCGWINSZ`/`TIOCSWINSZ`, `TIOCGPGRP`/`TIOCSPGRP`/`TIOCGSID`/`TIOCSCTTY`/`TIOCNOTTY`, `TIOCGPTN`/`TIOCSPTLCK`/`TIOCGPTPEER`/`TIOCPKT`, `FIONREAD`, `VMIN`/`VTIME`/`VINTR`/`VQUIT`/`VERASE`/`VKILL`/`VEOF`/`VSUSP`, `ICANON`/`ECHO`/`ECHOE`/`ECHOK`/`ISIG`/`ICRNL`/`ONLCR`/`OPOST`
- `kernel/05_core_math/ntty_model.dew` — Pure verified `N_TTY` input/output line-discipline state machine (canonical line editor with erase/kill/EOF/newline/echo expansion, raw mode with `VMIN`/`VTIME` readiness semantics, `ICRNL`/`IGNCR`/`INLCR`, `OPOST`/`ONLCR`/`OCRNL`, signal char recognition `VINTR`/`VQUIT`/`VSUSP`)
- `kernel/05_core_math/job_control_model.dew` — Pure verified POSIX session/process-group/controlling-TTY rules (`TIOCSCTTY`, `TIOCSPGRP`, orphaned process group detection, `SIGTTIN`/`SIGTTOU`/`SIGHUP`/`SIGCONT` decision table)
- `kernel/05_core_math/proofs/tty_proofs.dew` — P4 theorems (`N_TTY` canonical buffer never overflows or underflows on `VERASE`/`VKILL`, output ring bounds, PTY packet-mode framing, job-control orphaned-pgrp `-EIO` invariant)
- `kernel/60_drivers/tty_core.dew` — `TtyStruct`, `TtyDriverOps`, `termios`/`winsize`/job-control ioctls, `/dev/tty`, `/dev/console`
- `kernel/60_drivers/ntty_ldisc.dew` — `N_TTY` runtime driver connecting IRQ/PTY input bursts -> line discipline -> reader waitqueues & signal dispatch
- `kernel/60_drivers/serial_console.dew` — 16550A UART (x86-64 COM1 / RV64 NS16550A), OpenSBI DBCN fallback, PL011 (AArch64), and VirtIO-console binding
- `kernel/60_drivers/pty_devpts.dew` — `/dev/ptmx` allocator, `devpts` filesystem (`/dev/pts/0..255`), PTY master/slave peer ring linkage, `TIOCGPTN`, `TIOCSPTLCK`, `TIOCGPTPEER`, hangup (`HUPCL` / master close -> `SIGHUP` + `EPOLLHUP`)
- `tests/unit/test_ntty_model.dew`, `tests/unit/test_job_control_model.dew`
- `tests/sim/test_tty_pty_sim.dew`

---

## 2. Linux UABI Contract

### 2.1 Exact `#repr(C)` UABI Structs (`kernel/00_uabi/tty_abi.dew`)

```dew
// Linux asm-generic/termbits.h (identical layout on x86_64, riscv64, aarch64 for struct termios / termios2)
#repr(C)
pub struct Termios {
    c_iflag: U32;
    c_oflag: U32;
    c_cflag: U32;
    c_lflag: U32;
    c_line: U8;
    c_cc: [U8; 19];   // NCCS = 19 (kernel_termios)
} // sizeof == 36usize, alignof == 4usize

#repr(C)
pub struct Termios2 {
    c_iflag: U32;
    c_oflag: U32;
    c_cflag: U32;
    c_lflag: U32;
    c_line: U8;
    c_cc: [U8; 19];
    c_ispeed: U32;
    c_ospeed: U32;
} // sizeof == 44usize, alignof == 4usize

#repr(C)
pub struct Winsize {
    ws_row: U16;
    ws_col: U16;
    ws_xpixel: U16;
    ws_ypixel: U16;
} // sizeof == 8usize, alignof == 2usize
```

### 2.2 Mandatory Ioctls & Errno Precedence

| Ioctl | Code | Semantics & Errno |
| --- | ---: | --- |
| `TCGETS` / `TCSETS` / `TCSETSW` / `TCSETSF` | `0x5401..0x5404` | Get/set `Termios`; `TCSETSW` drains output; `TCSETSF` drains output & flushes unread input; background pgrp gets `SIGTTOU` (or `-EIO` if orphaned) |
| `TCFLSH` | `0x540B` | `TCIFLUSH(0)`, `TCOFLUSH(1)`, `TCIOFLUSH(2)`; invalid arg -> `-EINVAL` |
| `TIOCSCTTY` | `0x540E` | Make TTY controlling terminal of caller's session; caller must be session leader (`-EPERM` else); if already ctty of another session, requires `arg == 1 && CAP_SYS_ADMIN` (steal) else `-EPERM` |
| `TIOCGPGRP` / `TIOCSPGRP` | `0x540F` / `0x5410` | Get/set foreground `pgrp` (`UserPtr<I32>`); `TIOCSPGRP` requires `pgrp > 0`, pgrp exists in caller's session (`-EPERM` else), TTY is caller's ctty (`-ENOTTY` else) |
| `TIOCGWINSZ` / `TIOCSWINSZ` | `0x5413` / `0x5414` | Get/set window size; if `ws_row`/`ws_col` changed on `TIOCSWINSZ`, sends `SIGWINCH` to foreground `pgrp` |
| `FIONREAD` (`TIOCINQ`) | `0x541B` | Returns readable byte count (`canonical`: bytes in completed lines only; `raw`: all buffered bytes) |
| `TIOCNOTTY` | `0x5422` | Detach controlling terminal; if session leader, sends `SIGHUP` + `SIGCONT` to foreground `pgrp` |
| `TIOCGSID` | `0x5429` | Returns session ID controlling TTY or `-ENOTTY` if none |
| `TIOCGPTN` | `0x80045430` | PTY master only: writes `U32` slave index `N` for `/dev/pts/N` |
| `TIOCSPTLCK` | `0x40045431` | PTY master only: locks (`*arg != 0`) or unlocks (`*arg == 0`) slave open (`ptsname`/`unlockpt`); locked slave returns `-EIO` on `open` |
| `TIOCGPTPEER` | `0x5441` | PTY master only: safely opens paired slave FD with `flags` (`O_RDWR\|O_NOCTTY\|O_CLOEXEC`) without racing `/dev/pts/N` path lookup |
| `TIOCPKT` | `0x5420` | Enables PTY packet mode (prepends 1-byte status header `TIOCPKT_DATA(0)` / `TIOCPKT_FLUSHREAD` / `TIOCPKT_STOP` / ...) on master reads |

### 2.3 POSIX `N_TTY` & Job-Control Semantics
- **Default Initial `Termios`:** `c_iflag = ICRNL | IXON`, `c_oflag = OPOST | ONLCR`, `c_cflag = B38400 | CS8 | CREAD`, `c_lflag = ISIG | ICANON | ECHO | ECHOE | ECHOK | IEXTEN`, `c_cc = { VINTR=^C(3), VQUIT=^\(28), VERASE=0x7F, VKILL=^U(21), VEOF=^D(4), VSUSP=^Z(26), VSTART=^Q(17), VSTOP=^S(19), VMIN=1, VTIME=0 }`.
- **Canonical (`ICANON`) vs Raw (`!ICANON`) Mode:**
  - Canonical: Input accumulates in line buffer (`4096` bytes) until `\n`, `VEOL`, or `VEOF` (`^D`). `VERASE` deletes previous char (echoing `\b \b` when `ECHO|ECHOE`). `VKILL` clears current line. `VEOF` flushes current line immediately (0-byte read if line empty -> EOF to reader!).
  - Raw: `VMIN`/`VTIME` 4-quadrant POSIX semantics (`(0,0)` immediate poll, `(>0,0)` wait for `min(count, VMIN)`, `(0,>0)` timed read up to `VTIME * 100ms`, `(>0,>0)` inter-byte timer after 1st byte).
- **Signal Characters (`ISIG`):** `VINTR` -> `SIGINT`, `VQUIT` -> `SIGQUIT`, `VSUSP` -> `SIGTSTP` delivered to entire foreground process group (`-fg_pgrp`); flushes input/output queues unless `NOFLSH` is set.
- **Background Access (`SIGTTIN` / `SIGTTOU`):**
  - Background process reading from its controlling TTY: if `SIGTTIN` ignored/blocked OR pgrp is orphaned -> returns `-EIO`; otherwise sends `SIGTTIN` to caller's pgrp and returns `-ERESTARTSYS`.
  - Background process writing with `TOSTOP` set (or calling `TCSETS*`): if `SIGTTOU` ignored/blocked -> allowed (or `-EIO` if orphaned on `TCSETS`); otherwise sends `SIGTTOU` to caller's pgrp.
- **PTY Master/Slave Lifecycle:**
  - Opening `/dev/ptmx` creates a locked PTY pair (`locked = true`), allocates lowest free `pty_idx` in `0..255`, creates `/dev/pts/<pty_idx>` in `devpts`.
  - Master close: hangs up slave (`SIGHUP` + `SIGCONT` to slave's foreground pgrp, sets `TTY_HUP`, slave reads return `0` EOF, slave writes return `-EIO`, `poll` returns `POLLHUP`).
  - Last slave close: master `read` returns `-EIO` (exact Linux behavior!) and `poll` returns `POLLHUP`.

---

## 3. Zone-1 Pure-Core Design

### 3.1 `ntty_model.dew`
- **`NttyLineBuf`:** Fixed `#repr(C)` ring + canonical editing state: `canon_buf: [U8; 4096]`, `canon_len: U32`, `read_ring: [U8; 4096]`, `r_head: U32`, `r_tail: U32`, `echo_ring: [U8; 256]`, `echo_len: U32`, `eol_count: U32` (number of completed lines / EOF markers queued).
- **`cm_ntty_receive_byte(st: Ref<NttyLineBuf>, termios: Ref<Termios>, ch: U8) -> NttyRxAction`:**
  - Pure transition function handling:
    1. Input flags (`ISTRIP` 7-bit mask, `IGNCR`, `ICRNL` `\r -> \n`, `INLCR` `\n -> \r`).
    2. `ISIG` signal check (`ch != 0` and equals `VINTR`/`VQUIT`/`VSUSP`) -> emits `EmitSignal(sig, flush: !NOFLSH)`.
    3. `IXON` software flow control (`VSTOP`/`VSTART`) -> sets `stopped` flag.
    4. Canonical editing (`VERASE` safely decrements `canon_len` iff `> 0`, emits `\b \b` echo bytes; `VKILL` resets `canon_len = 0`; `VEOF` commits `canon_buf` to `read_ring` and increments `eol_count`; `\n`/`VEOL` appends char, commits, increments `eol_count`; normal char appends if `canon_len < 4095`, else rings BEL if `IMAXBEL`).
    5. Raw mode: pushes directly into `read_ring` if free space `> 0`.
- **`cm_ntty_process_out_byte(oflag: U32, ch: U8) -> NttyOutSeq`:** Expands `\n` -> `\r\n` when `(oflag & (OPOST | ONLCR)) == (OPOST | ONLCR)`, `\r` -> `\n` on `OCRNL`, returns `(bytes: [U8; 2], len: U8)` with `len <= 2u8`.
- **`cm_ntty_raw_read_ready(avail: U32, req: U32, vmin: U8, vtime: U8, elapsed_ds: U32) -> RawReadDecision`:** Exact 4-quadrant POSIX `VMIN`/`VTIME` state evaluator.

### 3.2 `job_control_model.dew`
- **`cm_tty_check_bg_read(caller_sid, caller_pgrp, tty_sid, tty_fg_pgrp, sigttin_ignored_or_blocked, pgrp_orphaned) -> JobCtrlAction`:** Pure decision returning `Allow`, `ReturnEio`, or `SendSignalPgrp(SIGTTIN)`.
- **`cm_tty_check_bg_write(caller_sid, caller_pgrp, tty_sid, tty_fg_pgrp, tostop, sigttou_ignored_or_blocked, pgrp_orphaned) -> JobCtrlAction`:** Exact POSIX `SIGTTOU` rule.
- **`cm_tty_validate_tiocspgrp(caller_sid, tty_sid, target_pgrp, target_pgrp_sid) -> I32`:** Enforces `tty_sid == caller_sid` (`-ENOTTY`), `target_pgrp > 0` (`-EINVAL`), `target_pgrp_sid == caller_sid` (`-EPERM`).

---

## 4. Zone-2 / Zone-3 Unsafe Shell & Hardware Interface

- **Serial Hardware (`serial_console.dew`):**
  - **x86-64 16550A (COM1 `0x3F8`, IRQ 4):** Uses Dewdrop `OP_CPU_PRIV` port I/O wrappers (`arch_inb`/`arch_outb`), enables FIFO (`FCR = 0xC7`) and RX interrupt (`IER = 0x01`), drains RX FIFO in HardIRQ into a lock-free/IRQ-spinlock raw RX staging ring (`256` bytes), and schedules a SoftIRQ/bottom-half worker to feed `ntty_receive_buf` (keeping HardIRQ latency `< 2 us` and avoiding signal delivery directly from HardIRQ!).
  - **RISC-V 64 NS16550A (QEMU `virt` `0x1000_0000`, PLIC IRQ 10; VisionFive 2 DW8250):** Uses `MmioPtr<U8>` volatile reads/writes with `fence io, io` barriers; falls back to OpenSBI DBCN `ecall` for early printk before MMIO map is active.
  - **VirtIO Console (Spec 15):** Binds as `/dev/hvc0` (and optionally `/dev/console`) via standard `TtyDriverOps`.
- **PTY Pair (`pty_devpts.dew`):**
  - Master and slave share a heap-allocated `PtyPair` (two `TtyStruct`s with cross-linked `other` pointers, refcounted so neither can be freed while the other is open). Master `write` feeds directly into slave's `N_TTY` `receive_buf`; slave `write` (post-`OPOST`) pushes into master's input ring.
- **Unsafe LOC Budget for `60_drivers/{tty_core,ntty_ldisc,serial_console,pty_devpts}.dew`:** `<= 160` unsafe LOC total.
- **5-Point `// SAFETY:` Block Example (RV64 NS16550A MMIO RX read):**
  ```dew
  // SAFETY:
  // 1. Validity/Bounds: uart_base MmioPtr<U8> mapped from verified FDT reg node [0x10000000, +0x100); offset 0 (RBR) < 0x100.
  // 2. Alignment: Byte register access (align 1) on 4-byte aligned MMIO base.
  // 3. Aliasing: serial_hw_lock (LOCK_RANK_DRV_HWQ = 78, SpinLockIrq) held exclusively with IRQs disabled.
  // 4. Context: HardIRQ / Process context with IRQs disabled; no allocation or sleep.
  // 5. Proof: cm_uart_reg_offset_ok(reg) returns(ok => reg < 8usize) (K_CORE).
  ```
- **Zone-3 Assembly:** Zero `.S` changes.

---

## 5. Concurrency, Lock Ranks, & IRQ Matrix

| Lock | Type | Canonical Rank | Protects | Ordering Rule |
| --- | --- | --- | --- | --- |
| `devpts_alloc_mutex` | `Mutex` | `RANK_13` (before `VFS_INODE` `15`) | `/dev/ptmx` PTY index bitmap & `/dev/pts/N` dentry creation | Acquired before `LOCK_RANK_VFS_INODE` (`15`) |
| `tty->termios_rwsem` | `RwSem` | `LOCK_RANK_TTY_LDISC` (`30`) | `Termios`, `Winsize`, `TCSETSW`/`TCSETSF` drain | PTY master locked before slave (`LOCK_ORDERING.md` §4) |
| `task_sig_lock` | `SpinLockIrq` | `LOCK_RANK_SIGNAL` (`65`) | Delivering `SIGINT`/`SIGQUIT`/`SIGTSTP`/`SIGHUP`/`SIGWINCH` | Acquired after dropping `tty->ring_lock` (`72`) so `SIGNAL` (`65`) < `IPC_PIPE_TTY` (`72`) is NEVER inverted! |
| `tty->ring_lock` | `SpinLockIrq` | `LOCK_RANK_IPC_PIPE_TTY` (`72`) | `NttyLineBuf` rings, `fg_pgrp`, `session_id`, `TTY_HUP` flags | Never sleeps; for PTY echo/writeback or signal delivery, snapshot target/bytes and unlock `ring_lock` first |
| `serial_hw_lock` | `SpinLockIrq` | `LOCK_RANK_DRV_HWQ` (`78`) | UART hardware TX/RX registers & raw IRQ staging ring | Strictly after `IPC_PIPE_TTY` (`72`); acquired in HardIRQ (early console uses `LOCK_RANK_KLOG_CONSOLE = 95`) |

- **PTY Peer & Signal Lock Ordering:** Never hold both master and slave `ring_lock` (`72`) simultaneously during echo/writeback, and never hold `ring_lock` (`72`) when calling `sig_send_pgrp` (`LOCK_RANK_SIGNAL = 65`) — return `NttyRxAction::EmitSignal(sig)` from `cm_ntty_receive_byte`, release `ring_lock` (`72`), and THEN dispatch the signal under `LOCK_RANK_SIGNAL` (`65`)! Guarantees 0% AB-BA deadlock!
- **IRQ Context Matrix:**
  - `serial_irq_handler`: **HardIRQ** — touches ONLY `serial_hw_lock` (`LOCK_RANK_DRV_HWQ = 78`) and kicks SoftIRQ/RX worker.
  - `ntty_rx_worker`: **SoftIRQ / kernel thread** — acquires `ring_lock` (`72`), releases it before delivering signals (`65`), and wakes readers (`LOCK_RANK_WAITQ = 82`).
  - `tty_read`/`write`/`ioctl` & `pty_open`: **Process/Syscall** context.

---

## 6. Hardened `--prove-strict` Obligations Table

| Target Symbol / Unit | Tier | Contract / Invariant / Theorem | `K_CORE` / Pass-D |
| --- | --- | --- | --- |
| `cm_ntty_receive_byte` | **P2** | `requires st.canon_len <= 4096u32 && st.r_head - st.r_tail <= 4096u32`; `returns(act => st.canon_len <= 4096u32 && st.r_head - st.r_tail <= 4096u32 && st.echo_len <= 256u32)` | `K_CORE` (elides line/ring/echo buffer bounds) |
| `cm_ntty_process_out_byte` | **P2** | `returns(seq => seq.len >= 1u8 && seq.len <= 2u8)` | `K_CORE` |
| `cm_ntty_raw_read_ready` | **P2** | Proves `(vmin == 0 && vtime == 0)` never blocks and `(vmin > 0 && avail >= min(req, vmin))` returns ready | `K_CORE` |
| `cm_tty_check_bg_read` | **P2** | Proves `(caller_sid == tty_sid && caller_pgrp != tty_fg_pgrp && pgrp_orphaned) ==> ReturnEio` | `K_CORE` |
| `cm_tty_validate_tiocspgrp` | **P2** | Proves cross-session `TIOCSPGRP` always returns `-EPERM` (`-1i32`) | `K_CORE` |
| `tty_proofs.dew`: `lemma_ntty_erase_no_underflow` | **P4** | Proves arbitrary sequences of `VERASE` / `VKILL` on empty or populated `NttyLineBuf` maintain `0 <= canon_len <= 4096` | Theorem (`0 assume`) |
| `tty_proofs.dew`: `lemma_ntty_eof_produces_delimiter` | **P4** | Proves `VEOF` in canonical mode always increments `eol_count` so a blocked reader wakes (returning 0 on empty line) | Theorem (`0 assume`) |
| `tty_proofs.dew`: `lemma_orphaned_pgrp_never_stops_on_ttin` | **P4** | Proves POSIX guarantee: an orphaned background process group reading its ctty NEVER receives `SIGTTIN` (returns `-EIO` instead) | Theorem (`0 assume`) |

---

## 7. Adversarial Edge Cases & Failure Modes

1. **Canonical Line Overflow (`> 4096` bytes without `\n`):** Stops appending at `4095` bytes (reserving 1 byte for `\n`), echoes BEL (`\x07`) if `IMAXBEL`, never panics or overwrites adjacent memory.
2. **Echo Storm / PTY Infinite Feedback Loop:** If both master and slave had echo or a user program loops master->slave->master, bounded echo ring (`256` bytes per burst) + non-blocking echo drop when peer buffer is full prevents kernel livelock/deadlock.
3. **Master Closed While Slave Blocked in `read` / `write`:** Master `release` sets `TTY_HUP`, wakes both read and write waitqueues; slave `read` drains remaining buffered bytes then returns `0`; slave `write` returns `-EIO`; slave `poll` returns `POLLHUP | POLLIN`.
4. **Locked PTY Slave Open (`TIOCSPTLCK`):** Opening `/dev/pts/N` before `unlockpt` (`TIOCSPTLCK(0)`) returns `-EIO`; re-locking prevents new opens while keeping existing slave FDs alive.
5. **Orphaned Process Group Job Control:** Shell exits leaving background child running; child attempts `read()` on ctty -> MUST return `-EIO` (not hang forever stopped by `SIGTTIN`!).
6. **`^C` Inside `read` on Canonical TTY:** Delivers `SIGINT` to foreground pgrp, flushes partial input buffer (unless `NOFLSH`), and interrupts blocked `read` with `-EINTR` (or `SA_RESTART` if handler specifies it).
7. **Concurrent `TIOCSWINSZ` + `SIGWINCH`:** Window resize updates `Winsize` atomically under `termios_rwsem` write lock before sending `SIGWINCH`, so signal handler calling `TIOCGWINSZ` always observes the new dimensions.

---

## 8. Multi-Tier & Upstream Test Matrix

- **Tier 0 (`tests/unit/` — `just test-unit`):**
  - `test_ntty_model.dew`: canonical erase/kill/`^D` EOF/`^C` flush/`ICRNL`/`ONLCR`, all 4 `VMIN`/`VTIME` quadrants, 4096-byte line overflow.
  - `test_job_control_model.dew`: session leader `TIOCSCTTY`, steal with/without `CAP_SYS_ADMIN`, foreground/background `SIGTTIN`/`SIGTTOU`, orphaned pgrp `-EIO`.
- **Tier 1 (`tests/sim/test_tty_pty_sim.dew` — `just test-sim`):**
  - Simulated `/dev/ptmx` + `/dev/pts/0` master/slave interactive session: `TCSETS` raw/canon toggle, `^C` -> `SIGINT`, `^Z` -> `SIGTSTP`, `TIOCSWINSZ` -> `SIGWINCH`, master close -> `SIGHUP` + slave EOF, `TIOCGPTPEER`.
- **Tier 2 (QEMU x86-64 & riscv64 `just test-qemu`):**
  - Automated QEMU serial expect script interacting with BusyBox `ash`: running `ls | grep | wc -l`, sending `^C` to `sleep 60`, `^Z` + `bg` + `fg`, verifying PTY under `script`/`expect`.
- **Tier 3 (Upstream Conformance Suites — Milestone M6/M11):**
  - **gVisor `test/syscalls/linux/`:** `pty_test`, `pty_root_test`, `tty_test`, `termios_test`, `job_control_test`.
  - **LTP:** `kernel/pty/pty01..07`, `kernel/pty/hangup01`, `syscalls/ioctl01..02`.
  - **Interactive BusyBox / Alpine Shell Suite:** `ash` job control (`Ctrl-C`, `Ctrl-Z`, `fg`, `bg`, `jobs`), `stty raw -echo`, `vi` / `less` screen redraw (`TIOCGWINSZ`).

---

## 9. Exit Gate Checklist

- [ ] `kernel/00_uabi/tty_abi.dew` verified by `just check-uabi` against host Linux `termbits.h` & `ioctls.h`.
- [ ] `just check-layers` passes cleanly.
- [ ] `just prove-strict` verifies `ntty_model.dew`, `job_control_model.dew`, `tty_proofs.dew`, and all `60_drivers/{tty,ntty,serial,pty}*` files with **0 `assume`**.
- [ ] `just audit-proofs` confirms P2–P4 contracts and zero checkbox proofs.
- [ ] `just audit-unsafe` confirms 5-point `// SAFETY:` blocks and `<= 160` unsafe LOC.
- [ ] `just audit-locks` confirms `LOCK_RANK_TTY_LDISC` (`30`) < `LOCK_RANK_SIGNAL` (`65`) < `LOCK_RANK_IPC_PIPE_TTY` (`72`) < `LOCK_RANK_DRV_HWQ` (`78`), with zero dual-PTY lock hold and signal delivery strictly outside `ring_lock`.
- [ ] `just test-unit`, `just test-sim`, `just build-all`, and `just test-qemu` pass cleanly.
- [ ] M6 Tier-3 gate: gVisor `pty_test`, LTP `pty01..04`, and interactive BusyBox `ash` job-control script pass on both `x86_64` and `riscv64`.
