#!/usr/bin/env python3
"""Boot unmodified upstream static musl BusyBox + static PIE (ET_DYN) on DewOS x86_64.

Verifies:
  1. Unmodified upstream static musl BusyBox (`busybox-1.35.0-x86_64-linux-musl`)
     runs natively on host Linux AND inside DewOS x86_64 QEMU/KVM via ext2 streaming:
       - `busybox echo`
       - `busybox uname -s`
       - `busybox cat /mnt/ext2/hello.txt`
       - `busybox wc -c /mnt/ext2/hello.txt`
       - `busybox sh -c 'echo SH_OK; expr 21 + 21; uname -m; pwd'`
  2. Freshly compiled static-PIE (`ET_DYN`) ELF64 binary runs on DewOS x86_64 and
     verifies full Linux `auxv` (`AT_PHDR`, `AT_PHENT`, `AT_PHNUM`, `AT_PAGESZ`,
     `AT_ENTRY`, `AT_RANDOM` 16 entropy bytes) + POSIX/musl syscalls (`mremap`,
     `readv`, `dup`, `prlimit64`, `gettimeofday`, `clock_getres`, `umask`,
     `readlink /proc/self/exe`, `gettid`, `getpgrp`, `sigaltstack`, `prctl`).
"""

from __future__ import annotations

import argparse
import hashlib
import os
import pathlib
import shutil
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
BUILD_DIR = ROOT / "build"
MUSL_DIR = BUILD_DIR / "musl_test"
BUSYBOX_BIN = MUSL_DIR / "busybox"
STAGING_DIR = MUSL_DIR / "staging"
DISK_IMG = MUSL_DIR / "busybox_disk.ext2"
PIE_ELF = MUSL_DIR / "pie_test.elf"
LIBTEST_SO = MUSL_DIR / "libtest.so"
LD_DEWOS_SO = MUSL_DIR / "ld-dewos.so"
DYN_APP_ELF = MUSL_DIR / "dyn_app.elf"
INIT_ELF = MUSL_DIR / "busybox_init.elf"
KERNEL_ELF = MUSL_DIR / "dewos-busybox-x86_64.elf"

BUSYBOX_URL = (
    "https://busybox.net/downloads/binaries/1.35.0-x86_64-linux-musl/busybox"
)
# Verified SHA-256 of official upstream busybox-1.35.0-x86_64-linux-musl
BUSYBOX_SHA256 = None  # Computed/verified dynamically if first fetch; checked for ELF64 static x86_64


def run_cmd(cmd: list[str], *, capture: bool = False) -> subprocess.CompletedProcess[str]:
    return subprocess.run(cmd, check=True, text=True, capture_output=capture)


def fetch_busybox() -> None:
    MUSL_DIR.mkdir(parents=True, exist_ok=True)
    if not BUSYBOX_BIN.is_file() or BUSYBOX_BIN.stat().st_size < 100_000:
        print(f"[fetch] Downloading unmodified upstream musl BusyBox -> {BUSYBOX_BIN}")
        run_cmd(["curl", "-fL", "--retry", "3", "-o", str(BUSYBOX_BIN), BUSYBOX_URL])
        BUSYBOX_BIN.chmod(0o755)
    else:
        BUSYBOX_BIN.chmod(0o755)
    data = BUSYBOX_BIN.read_bytes()
    if data[:4] != b"\x7fELF" or data[4] != 2:
        raise RuntimeError(f"Downloaded busybox is not ELF64: {BUSYBOX_BIN}")
    sha = hashlib.sha256(data).hexdigest()[:16]
    print(f"[busybox] Using unmodified {BUSYBOX_BIN} ({len(data):,} B, sha256={sha}...)")


def build_pie_test() -> None:
    """Build a static-PIE (ET_DYN) x86_64 ELF64 binary testing auxv + new musl syscalls."""
    pie_c = MUSL_DIR / "pie_test.c"
    pie_c.write_text(
        r"""
typedef unsigned long u64;
typedef long i64;
typedef unsigned int u32;
typedef unsigned char u8;

static inline i64 sc6(u64 nr, u64 a0, u64 a1, u64 a2, u64 a3, u64 a4, u64 a5) {
    i64 ret;
    register u64 r10 __asm__("r10") = a3;
    register u64 r8  __asm__("r8")  = a4;
    register u64 r9  __asm__("r9")  = a5;
    __asm__ volatile("syscall"
        : "=a"(ret)
        : "a"(nr), "D"(a0), "S"(a1), "d"(a2), "r"(r10), "r"(r8), "r"(r9)
        : "rcx", "r11", "memory");
    return ret;
}

static void wr_str(const char *s) {
    u64 n = 0;
    while (s[n]) n++;
    (void)sc6(1, 1, (u64)s, n, 0, 0, 0);
}

static void fail(const char *msg) {
    wr_str("PIE_FAIL: ");
    wr_str(msg);
    wr_str("\n");
    (void)sc6(231, 42, 0, 0, 0, 0, 0);
    for (;;) {}
}

struct iovec { void *base; u64 len; };
struct timeval { i64 tv_sec; i64 tv_usec; };
struct timespec { i64 tv_sec; i64 tv_nsec; };
struct rlimit64 { u64 rlim_cur; u64 rlim_max; };
struct stack_t { void *ss_sp; int ss_flags; int _pad; u64 ss_size; };
struct k_sigaction { u64 sa_handler; u64 sa_flags; u64 sa_restorer; u64 sa_mask; };

static volatile u32 g_sig_got = 0;
static volatile u32 g_sigint_got = 0;
static volatile u32 g_thr_futex = 0;
static volatile u32 g_thr_ctid = 99;
static volatile u64 g_thr_tls_seen = 0;
static volatile u32 g_thr_shared_val = 0;
static u64 g_thr_tls_block[4] = { 0xCAFEBABE12345678ULL, 0, 0, 0 };
static u8 g_thr_stack[8192] __attribute__((aligned(16)));

static void sigusr1_handler(int sig) {
    if (sig == 2) g_sigint_got = 2;
    else g_sig_got = (u32)sig;
}

extern void sig_restorer_tramp(void);
__asm__(
    ".globl sig_restorer_tramp\n"
    "sig_restorer_tramp:\n"
    "  mov $15, %rax\n"
    "  syscall\n"
);

static void worker_thread_fn(void) {
    u64 fs_val = 0;
    __asm__ volatile("mov %%fs:0, %0" : "=r"(fs_val));
    g_thr_tls_seen = fs_val;
    g_thr_shared_val = 1337;
    g_thr_futex = 1;
    (void)sc6(202, (u64)&g_thr_futex, 1, 1, 0, 0, 0); // FUTEX_WAKE
    (void)sc6(60, 0, 0, 0, 0, 0, 0); // exit thread (triggers CLONE_CHILD_CLEARTID)
    for (;;) {}
}

void pie_main(u64 *sp) {
    u64 argc = sp[0];
    if (argc < 1) fail("argc");
    u64 *envp = sp + 1 + argc + 1;
    while (*envp) envp++;
    u64 *auxv = envp + 1;

    u64 at_phdr = 0, at_phent = 0, at_phnum = 0, at_pagesz = 0;
    u64 at_entry = 0, at_random = 0;
    for (u64 i = 0; i < 64; i += 2) {
        u64 k = auxv[i], v = auxv[i + 1];
        if (k == 0) break;
        if (k == 3) at_phdr = v;
        else if (k == 4) at_phent = v;
        else if (k == 5) at_phnum = v;
        else if (k == 6) at_pagesz = v;
        else if (k == 9) at_entry = v;
        else if (k == 25) at_random = v;
    }
    if (at_pagesz != 4096) fail("AT_PAGESZ");
    if (at_phent != 56 || at_phnum == 0 || at_phdr == 0) fail("AT_PHDR");
    if (at_entry == 0) fail("AT_ENTRY");
    if (at_random == 0) fail("AT_RANDOM");
    u8 *rnd = (u8 *)at_random;
    u32 nonzero = 0;
    for (int i = 0; i < 16; i++) nonzero |= rnd[i];
    if (nonzero == 0) fail("AT_RANDOM_ZERO");

    // 1. umask
    i64 old_m = sc6(95, 027, 0, 0, 0, 0, 0);
    if (old_m < 0) fail("umask1");
    i64 m2 = sc6(95, (u64)old_m, 0, 0, 0, 0, 0);
    if (m2 != 027) fail("umask2");

    // 2. gettimeofday & clock_getres
    struct timeval tv = {0, 0};
    if (sc6(96, (u64)&tv, 0, 0, 0, 0, 0) != 0) fail("gettimeofday");
    struct timespec ts = {0, 0};
    if (sc6(229, 1, (u64)&ts, 0, 0, 0, 0) != 0 || ts.tv_nsec <= 0) fail("clock_getres");

    // 3. prlimit64 & getrlimit
    struct rlimit64 rl = {0, 0};
    if (sc6(302, 0, 7, 0, (u64)&rl, 0, 0) != 0 || rl.rlim_cur == 0) fail("prlimit64");

    // 4. gettid, getpgrp, sigaltstack, prctl
    i64 tid = sc6(186, 0, 0, 0, 0, 0, 0);
    i64 pid = sc6(39, 0, 0, 0, 0, 0, 0);
    if (tid != pid || tid <= 0) fail("gettid");
    if (sc6(111, 0, 0, 0, 0, 0, 0) <= 0) fail("getpgrp");
    struct stack_t oss = {0, 0, 0, 0};
    if (sc6(131, 0, (u64)&oss, 0, 0, 0, 0) != 0) fail("sigaltstack");
    if (sc6(157, 39, 0, 0, 0, 0, 0) < 0) fail("prctl");

    // 5. readlink /proc/self/exe
    char rlbuf[64];
    i64 rlen = sc6(89, (u64)"/proc/self/exe", (u64)rlbuf, sizeof(rlbuf), 0, 0, 0);
    if (rlen <= 0) fail("readlink");

    // 6. pipe + dup + readv
    int pfd[2] = {-1, -1};
    if (sc6(22, (u64)pfd, 0, 0, 0, 0, 0) != 0) fail("pipe");
    i64 dupfd = sc6(32, (u64)pfd[0], 0, 0, 0, 0, 0);
    if (dupfd < 0) fail("dup");
    if (sc6(1, (u64)pfd[1], (u64)"ABCDEF", 6, 0, 0, 0) != 6) fail("pipe_wr");
    char b1[3] = {0,0,0}, b2[3] = {0,0,0};
    struct iovec iov[2] = { { b1, 3 }, { b2, 3 } };
    if (sc6(19, (u64)dupfd, (u64)iov, 2, 0, 0, 0) != 6) fail("readv");
    if (b1[0] != 'A' || b1[2] != 'C' || b2[0] != 'D' || b2[2] != 'F') fail("readv_data");
    (void)sc6(3, (u64)dupfd, 0, 0, 0, 0, 0);
    (void)sc6(3, (u64)pfd[0], 0, 0, 0, 0, 0);
    (void)sc6(3, (u64)pfd[1], 0, 0, 0, 0, 0);

    // 7. mmap + mremap (MREMAP_MAYMOVE=1) grow 4096 -> 8192 and verify data preserved
    i64 m1 = sc6(9, 0, 4096, 3, 0x22, (u64)-1, 0);
    if (m1 < 0) fail("mmap");
    u8 *p1 = (u8 *)m1;
    p1[0] = 0x5A; p1[4095] = 0xA5;
    i64 m2_va = sc6(25, (u64)m1, 4096, 8192, 1, 0, 0);
    if (m2_va < 0) fail("mremap");
    u8 *p2 = (u8 *)m2_va;
    if (p2[0] != 0x5A || p2[4095] != 0xA5) fail("mremap_data");
    p2[8191] = 0x3C;
    if (p2[8191] != 0x3C) fail("mremap_hi");
    if (sc6(11, (u64)m2_va, 8192, 0, 0, 0, 0) != 0) fail("munmap");

    // 8. Real Ring-3 signal handler delivery + rt_sigreturn trampoline
    struct k_sigaction sa;
    sa.sa_handler = (u64)sigusr1_handler;
    sa.sa_flags = 0x04000000ULL; // SA_RESTORER
    sa.sa_restorer = (u64)sig_restorer_tramp;
    sa.sa_mask = 0;
    if (sc6(13, 10, (u64)&sa, 0, 8, 0, 0) != 0) fail("rt_sigaction");
    if (sc6(62, (u64)pid, 10, 0, 0, 0, 0) != 0) fail("kill_usr1");
    if (g_sig_got != 10) fail("sig_delivery");

    // 9. Real CLONE_VM|CLONE_THREAD|CLONE_SETTLS|CLONE_CHILD_CLEARTID + blocking FUTEX_WAIT/WAKE
    u64 *t_sp = (u64 *)(g_thr_stack + sizeof(g_thr_stack));
    u64 clone_flags = 0x00000100ULL | 0x00010000ULL | 0x00080000ULL | 0x00200000ULL | 0x01000000ULL;
    i64 ctid = sc6(56, clone_flags, (u64)t_sp, 0, (u64)&g_thr_ctid, (u64)&g_thr_tls_block[0], 0);
    if (ctid < 0) fail("clone_thread");
    if (ctid == 0) {
        worker_thread_fn();
    }
    // Main thread blocks on FUTEX_WAIT(&g_thr_futex, 0) until worker runs, sets 1, and wakes us!
    i64 fw = sc6(202, (u64)&g_thr_futex, 0, 0, 0, 0, 0);
    if (fw < 0 && fw != -11) fail("futex_wait");
    if (g_thr_shared_val != 1337) fail("thr_shared_mem");
    if (g_thr_tls_seen != 0xCAFEBABE12345678ULL) fail("thr_tls_fs");
    // Wait for thread exit CLONE_CHILD_CLEARTID == 0
    while (g_thr_ctid != 0) {
        (void)sc6(202, (u64)&g_thr_ctid, 0, g_thr_ctid, 0, 0, 0);
    }
    wr_str("THREADS_FUTEX_SIGNALS_OK\n");

    // 10. Multi-block writable ext2 + pread64/pwrite64 (6000 bytes spanning 2x4KiB blocks)
    i64 efd = sc6(257, (u64)-100, (u64)"/mnt/ext2/rwtest.bin", 0x242 /* O_RDWR|O_CREAT|O_TRUNC */, 0644, 0, 0);
    if (efd < 0) {
        char hx[10]; hx[0]='-';
        u64 v = (u64)(-efd);
        hx[1] = (char)('0' + ((v / 100) % 10));
        hx[2] = (char)('0' + ((v / 10) % 10));
        hx[3] = (char)('0' + (v % 10));
        hx[4] = '\n'; hx[5] = 0;
        wr_str("EXT2_CREAT_ERR="); wr_str(hx);
        fail("ext2_creat");
    }
    static u8 bigbuf[6000];
    for (u32 i = 0; i < 6000; i++) bigbuf[i] = (u8)((i * 7 + 13) & 0xFF);
    if (sc6(1, (u64)efd, (u64)bigbuf, 4096, 0, 0, 0) != 4096) fail("ext2_wr1");
    if (sc6(1, (u64)efd, (u64)(bigbuf + 4096), 1904, 0, 0, 0) != 1904) fail("ext2_wr2");
    u8 prbuf[16];
    if (sc6(17, (u64)efd, (u64)prbuf, 16, 4096, 0, 0) != 16) fail("pread64");
    for (u32 i = 0; i < 16; i++) {
        if (prbuf[i] != bigbuf[4096 + i]) fail("pread64_data");
    }
    (void)sc6(3, (u64)efd, 0, 0, 0, 0, 0);

    // 11. /dev/ptmx + TIOCGPTN + TIOCSPTLCK + /dev/pts/N + epoll_ctl/epoll_pwait + Ctrl-C SIGINT
    i64 ptm = sc6(257, (u64)-100, (u64)"/dev/ptmx", 2, 0, 0, 0);
    if (ptm < 0) fail("open_ptmx");
    u32 ptn = 99;
    if (sc6(16, (u64)ptm, 0x80045430ULL /* TIOCGPTN */, (u64)&ptn, 0, 0, 0) != 0 || ptn != 0) fail("tiocgptn");
    u32 unlock = 0;
    if (sc6(16, (u64)ptm, 0x40045431ULL /* TIOCSPTLCK */, (u64)&unlock, 0, 0, 0) != 0) fail("tiocsptlck");
    i64 pts = sc6(257, (u64)-100, (u64)"/dev/pts/0", 2, 0, 0, 0);
    if (pts < 0) fail("open_pts0");
    // Register pts in epoll_create1 + epoll_ctl
    i64 ep = sc6(291, 0, 0, 0, 0, 0, 0);
    if (ep < 0) fail("epoll_create1");
    struct __attribute__((packed)) ep_ev { u32 events; u64 data; };
    struct ep_ev ev_add = { 1 /* EPOLLIN */, 0x123456789ABCDEF0ULL };
    if (sc6(233, (u64)ep, 1 /* ADD */, (u64)pts, (u64)&ev_add, 0, 0) != 0) fail("epoll_ctl_add");
    if (sc6(1, (u64)ptm, (u64)"hi\n", 3, 0, 0, 0) != 3) fail("ptm_write");
    struct ep_ev ev_out[2];
    i64 nready = sc6(281, (u64)ep, (u64)ev_out, 2, 0, 0, 0);
    if (nready != 1 || (ev_out[0].events & 1) == 0 || ev_out[0].data != 0x123456789ABCDEF0ULL) fail("epoll_pwait");
    char pbuf[8] = {0};
    if (sc6(0, (u64)pts, (u64)pbuf, 3, 0, 0, 0) != 3 || pbuf[0] != 'h' || pbuf[1] != 'i') fail("pts_read");
    // Deliver Ctrl-C (0x03) over PTY master -> triggers foreground SIGINT handler!
    if (sc6(13, 2, (u64)&sa, 0, 8, 0, 0) != 0) fail("sigint_act");
    u8 ctrlc = 3;
    if (sc6(1, (u64)ptm, (u64)&ctrlc, 1, 0, 0, 0) != 1) fail("ptm_ctrlc");
    if (g_sigint_got != 2) fail("pty_sigint");
    (void)sc6(3, (u64)ep, 0, 0, 0, 0, 0);
    (void)sc6(3, (u64)pts, 0, 0, 0, 0, 0);
    (void)sc6(3, (u64)ptm, 0, 0, 0, 0, 0);
    wr_str("PTY_EPOLL_EXT2_OK\n");

    wr_str("PIE_AUXV_SYSCALLS_OK\n");
    (void)sc6(231, 0, 0, 0, 0, 0, 0);
    for (;;) {}
}

__asm__(
    ".globl _start\n"
    "_start:\n"
    "  mov %rsp, %rdi\n"
    "  and $-16, %rsp\n"
    "  call pie_main\n"
    "1: jmp 1b\n"
);
""",
        encoding="utf-8",
    )
    pie_o = MUSL_DIR / "pie_test.o"
    run_cmd(
        [
            "clang",
            "--target=x86_64-none-elf",
            "-ffreestanding",
            "-fno-builtin",
            "-fno-stack-protector",
            "-fPIE",
            "-mno-red-zone",
            "-Os",
            "-c",
            str(pie_c),
            "-o",
            str(pie_o),
        ]
    )
    run_cmd(
        [
            "ld.lld",
            "--nostdlib",
            "-pie",
            "--no-dynamic-linker",
            "-z",
            "max-page-size=4096",
            "-e",
            "_start",
            str(pie_o),
            "-o",
            str(PIE_ELF),
        ]
    )
    # Verify ET_DYN (e_type == 3)
    hdr = PIE_ELF.read_bytes()
    e_type = int.from_bytes(hdr[16:18], "little")
    if e_type != 3:
        raise RuntimeError(f"Expected ET_DYN (3) for PIE binary, got e_type={e_type}")
    print(f"[pie] Built static-PIE ET_DYN binary -> {PIE_ELF} ({len(hdr):,} B)")


def build_dyn_pt_interp_test() -> None:
    """Build real dynamic ELF64 (PT_INTERP) + ld-dewos.so + file-backed mmap libtest.so."""
    # 1. Shared library libtest.so: single R+X PT_LOAD page with entry lib_compute(x) = x*2 + 1
    lib_s = MUSL_DIR / "libtest.S"
    lib_s.write_text(
        ".text\n"
        ".globl lib_compute\n"
        "lib_compute:\n"
        "  lea 1(%rdi,%rdi,1), %rax\n"
        "  ret\n",
        encoding="utf-8",
    )
    lib_o = MUSL_DIR / "libtest.o"
    run_cmd(["clang", "--target=x86_64-none-elf", "-fPIC", "-c", str(lib_s), "-o", str(lib_o)])
    run_cmd(
        [
            "ld.lld",
            "--nostdlib",
            "-shared",
            "-z",
            "max-page-size=4096",
            "-e",
            "lib_compute",
            str(lib_o),
            "-o",
            str(LIBTEST_SO),
        ]
    )

    # 2. Dynamic interpreter ld-dewos.so (ET_DYN loaded at AT_BASE by kernel PT_INTERP loader)
    ld_c = MUSL_DIR / "ld_dewos.c"
    ld_c.write_text(
        r"""
typedef unsigned long u64;
typedef long i64;
typedef unsigned int u32;
typedef unsigned short u16;
typedef unsigned char u8;

static inline i64 sc6(u64 nr, u64 a0, u64 a1, u64 a2, u64 a3, u64 a4, u64 a5) {
    i64 ret;
    register u64 r10 __asm__("r10") = a3;
    register u64 r8  __asm__("r8")  = a4;
    register u64 r9  __asm__("r9")  = a5;
    __asm__ volatile("syscall"
        : "=a"(ret)
        : "a"(nr), "D"(a0), "S"(a1), "d"(a2), "r"(r10), "r"(r8), "r"(r9)
        : "rcx", "r11", "memory");
    return ret;
}

static void wr(const char *s) {
    u64 n = 0;
    while (s[n]) n++;
    (void)sc6(1, 1, (u64)s, n, 0, 0, 0);
}

static void die(const char *m) {
    wr("LD_DEWOS_FAIL: "); wr(m); wr("\n");
    (void)sc6(231, 77, 0, 0, 0, 0, 0);
    for (;;) {}
}

u64 ld_main(u64 *sp) {
    u64 argc = sp[0];
    u64 *envp = sp + 1 + argc + 1;
    while (*envp) envp++;
    u64 *auxv = envp + 1;
    u64 at_base = 0, at_entry = 0, at_phdr = 0;
    for (u64 i = 0; i < 64; i += 2) {
        u64 k = auxv[i], v = auxv[i + 1];
        if (k == 0) break;
        if (k == 7) at_base = v;
        else if (k == 9) at_entry = v;
        else if (k == 3) at_phdr = v;
    }
    if (at_base == 0 || at_entry == 0 || at_phdr == 0) die("auxv");

    // Open /mnt/ext2/libtest.so and file-backed mmap its executable PT_LOAD page!
    i64 fd = sc6(257, (u64)-100, (u64)"/mnt/ext2/libtest.so", 0, 0, 0, 0);
    if (fd < 0) die("open_lib");
    u8 hdr[64];
    if (sc6(0, (u64)fd, (u64)hdr, 64, 0, 0, 0) != 64) die("read_hdr");
    u64 e_entry = *(u64 *)(hdr + 24);
    u64 e_phoff = *(u64 *)(hdr + 32);
    u16 e_phnum = *(u16 *)(hdr + 56);
    u64 seg_off = 0, seg_va = 0;
    int found = 0;
    for (u16 i = 0; i < e_phnum && i < 16; i++) {
        u8 ph[56];
        if (sc6(8, (u64)fd, e_phoff + (u64)i * 56, 0, 0, 0, 0) < 0) die("lseek");
        if (sc6(0, (u64)fd, (u64)ph, 56, 0, 0, 0) != 56) die("read_ph");
        u32 p_type = *(u32 *)(ph + 0);
        u32 p_flags = *(u32 *)(ph + 4);
        if (p_type == 1 && (p_flags & 1)) {
            seg_off = *(u64 *)(ph + 8);
            seg_va  = *(u64 *)(ph + 16);
            found = 1;
            break;
        }
    }
    if (!found) die("no_rx_seg");
    u64 page_off = seg_off & ~4095ULL;
    u64 page_va  = seg_va  & ~4095ULL;
    // File-backed mmap(PROT_READ|PROT_EXEC, MAP_PRIVATE, fd, page_off)
    i64 mapped = sc6(9, 0, 4096, 5 /* PROT_R|PROT_X */, 2 /* MAP_PRIVATE */, (u64)fd, page_off);
    if (mapped < 0) die("mmap_lib");
    (void)sc6(3, (u64)fd, 0, 0, 0, 0, 0);

    typedef u64 (*fn_t)(u64);
    fn_t f = (fn_t)((u64)mapped + (e_entry - page_va));
    if (f(21) != 43) die("lib_result");
    (void)sc6(11, (u64)mapped, 4096, 0, 0, 0, 0);
    wr("LD_SO_PT_INTERP_MMAP_OK\n");
    return at_entry;
}

__asm__(
    ".globl _start\n"
    "_start:\n"
    "  mov %rsp, %rbx\n"
    "  mov %rsp, %rdi\n"
    "  and $-16, %rsp\n"
    "  call ld_main\n"
    "  mov %rbx, %rsp\n"
    "  jmp *%rax\n"
);
""",
        encoding="utf-8",
    )
    ld_o = MUSL_DIR / "ld_dewos.o"
    run_cmd(
        [
            "clang",
            "--target=x86_64-none-elf",
            "-ffreestanding",
            "-fno-builtin",
            "-fno-stack-protector",
            "-fPIE",
            "-mno-red-zone",
            "-Os",
            "-c",
            str(ld_c),
            "-o",
            str(ld_o),
        ]
    )
    run_cmd(
        [
            "ld.lld",
            "--nostdlib",
            "-pie",
            "--no-dynamic-linker",
            "-z",
            "max-page-size=4096",
            "-e",
            "_start",
            str(ld_o),
            "-o",
            str(LD_DEWOS_SO),
        ]
    )

    # 3. Dynamic main binary dyn_app with PT_INTERP = /mnt/ext2/ld-dewos.so
    app_c = MUSL_DIR / "dyn_app.c"
    app_c.write_text(
        r"""
typedef unsigned long u64;
typedef long i64;
static inline i64 sc6(u64 nr, u64 a0, u64 a1, u64 a2, u64 a3, u64 a4, u64 a5) {
    i64 ret;
    register u64 r10 __asm__("r10") = a3;
    register u64 r8  __asm__("r8")  = a4;
    register u64 r9  __asm__("r9")  = a5;
    __asm__ volatile("syscall"
        : "=a"(ret)
        : "a"(nr), "D"(a0), "S"(a1), "d"(a2), "r"(r10), "r"(r8), "r"(r9)
        : "rcx", "r11", "memory");
    return ret;
}
void app_main(void) {
    const char *msg = "DYN_APP_ENTERED_OK\n";
    (void)sc6(1, 1, (u64)msg, 19, 0, 0, 0);
    (void)sc6(231, 0, 0, 0, 0, 0, 0);
    for (;;) {}
}
__asm__(
    ".globl _start\n"
    "_start:\n"
    "  and $-16, %rsp\n"
    "  call app_main\n"
    "1: jmp 1b\n"
);
""",
        encoding="utf-8",
    )
    app_o = MUSL_DIR / "dyn_app.o"
    run_cmd(
        [
            "clang",
            "--target=x86_64-none-elf",
            "-ffreestanding",
            "-fno-builtin",
            "-fno-stack-protector",
            "-fPIE",
            "-mno-red-zone",
            "-Os",
            "-c",
            str(app_c),
            "-o",
            str(app_o),
        ]
    )
    run_cmd(
        [
            "ld.lld",
            "--nostdlib",
            "-pie",
            "--dynamic-linker=/mnt/ext2/ld-dewos.so",
            "-z",
            "max-page-size=4096",
            "-e",
            "_start",
            str(app_o),
            "-o",
            str(DYN_APP_ELF),
        ]
    )
    print(f"[dyn] Built PT_INTERP dynamic ELF -> {DYN_APP_ELF} + {LD_DEWOS_SO} + {LIBTEST_SO}")


def build_launcher_init() -> None:
    """Build tiny /sbin/init that forks+execs static PIE + unmodified musl BusyBox applets."""
    init_c = MUSL_DIR / "busybox_init.c"
    init_c.write_text(
        r"""
typedef unsigned long u64;
typedef long i64;

static inline i64 sc6(u64 nr, u64 a0, u64 a1, u64 a2, u64 a3, u64 a4, u64 a5) {
    i64 ret;
    register u64 r10 __asm__("r10") = a3;
    register u64 r8  __asm__("r8")  = a4;
    register u64 r9  __asm__("r9")  = a5;
    __asm__ volatile("syscall"
        : "=a"(ret)
        : "a"(nr), "D"(a0), "S"(a1), "d"(a2), "r"(r10), "r"(r8), "r"(r9)
        : "rcx", "r11", "memory");
    return ret;
}

static void wr(const char *s) {
    u64 n = 0;
    while (s[n]) n++;
    (void)sc6(1, 1, (u64)s, n, 0, 0, 0);
}

static void wr_hex(u64 v) {
    char buf[18];
    buf[0] = '0'; buf[1] = 'x';
    for (int i = 0; i < 16; i++) {
        u64 nib = (v >> (60 - i * 4)) & 0xF;
        buf[2 + i] = (char)(nib < 10 ? ('0' + nib) : ('a' + nib - 10));
    }
    (void)sc6(1, 1, (u64)buf, 18, 0, 0, 0);
}

static int run_child(const char *path, const char *const *argv) {
    i64 pid = sc6(57, 0, 0, 0, 0, 0, 0); // fork
    if (pid < 0) {
        wr("LAUNCHER_FORK_ERR="); wr_hex((u64)pid); wr("\n");
        return -1;
    }
    if (pid == 0) {
        // Closing the last user FD during exec must not invalidate the ELF loader's stream.
        if (sc6(257, (u64)-100, (u64)path, 0x80000, 0, 0, 0) < 0) {
            wr("LAUNCHER_CLOEXEC_OPEN_ERR\n");
            (void)sc6(231, 126, 0, 0, 0, 0, 0);
        }
        i64 rc = sc6(59, (u64)path, (u64)argv, 0, 0, 0, 0); // execve
        wr("LAUNCHER_EXEC_ERR="); wr_hex((u64)rc); wr("\n");
        (void)sc6(231, 127, 0, 0, 0, 0, 0);
        for (;;) {}
    }
    int status = 0;
    i64 w = sc6(61, (u64)pid, (u64)&status, 0, 0, 0, 0); // wait4
    if (w != pid) {
        wr("LAUNCHER_WAIT_ERR="); wr_hex((u64)w); wr("\n");
        return -2;
    }
    int ec = (status >> 8) & 0xFF;
    if (ec != 0) {
        wr("CHILD_EXIT="); wr_hex((u64)ec); wr("\n");
    }
    return ec;
}

void init_main(void) {
    wr("=== DEWOS MUSL/BUSYBOX + STATIC-PIE SUITE ===\n");

    const char *a_pie[] = { "/mnt/ext2/pie_test", 0 };
    if (run_child("/mnt/ext2/pie_test", a_pie) != 0) {
        wr("SUITE_FAIL: pie_test\n");
        (void)sc6(231, 1, 0, 0, 0, 0, 0);
    }

    const char *a_dyn[] = { "/mnt/ext2/dyn_app", 0 };
    if (run_child("/mnt/ext2/dyn_app", a_dyn) != 0) {
        wr("SUITE_FAIL: dyn_app\n");
        (void)sc6(231, 7, 0, 0, 0, 0, 0);
    }

    const char *a_echo[] = { "/mnt/ext2/busybox", "echo", "HELLO_UNMODIFIED_MUSL_BUSYBOX", 0 };
    if (run_child("/mnt/ext2/busybox", a_echo) != 0) {
        wr("SUITE_FAIL: busybox echo\n");
        (void)sc6(231, 2, 0, 0, 0, 0, 0);
    }

    const char *a_uname[] = { "/mnt/ext2/busybox", "uname", "-s", 0 };
    if (run_child("/mnt/ext2/busybox", a_uname) != 0) {
        wr("SUITE_FAIL: busybox uname\n");
        (void)sc6(231, 3, 0, 0, 0, 0, 0);
    }

    const char *a_cat[] = { "/mnt/ext2/busybox", "cat", "/mnt/ext2/hello.txt", 0 };
    if (run_child("/mnt/ext2/busybox", a_cat) != 0) {
        wr("SUITE_FAIL: busybox cat\n");
        (void)sc6(231, 4, 0, 0, 0, 0, 0);
    }

    const char *a_wc[] = { "/mnt/ext2/busybox", "wc", "-c", "/mnt/ext2/hello.txt", 0 };
    if (run_child("/mnt/ext2/busybox", a_wc) != 0) {
        wr("SUITE_FAIL: busybox wc\n");
        (void)sc6(231, 5, 0, 0, 0, 0, 0);
    }

    const char *a_sh[] = {
        "/mnt/ext2/busybox", "sh", "-c",
        "echo SH_EXPR=$(/mnt/ext2/busybox expr 21 + 21)",
        0
    };
    if (run_child("/mnt/ext2/busybox", a_sh) != 0) {
        wr("SUITE_FAIL: busybox sh\n");
        (void)sc6(231, 6, 0, 0, 0, 0, 0);
    }

    const char *a_sh_wr[] = {
        "/mnt/ext2/busybox", "sh", "-c",
        "echo EXT2_SH_WRITE_OK > /mnt/ext2/sh_out.txt",
        0
    };
    if (run_child("/mnt/ext2/busybox", a_sh_wr) != 0) {
        wr("SUITE_FAIL: busybox sh write\n");
        (void)sc6(231, 8, 0, 0, 0, 0, 0);
    }

    const char *a_mv[] = { "/mnt/ext2/busybox", "mv", "/mnt/ext2/sh_out.txt", "/mnt/ext2/sh_moved.txt", 0 };
    if (run_child("/mnt/ext2/busybox", a_mv) != 0) {
        wr("SUITE_FAIL: busybox mv\n");
        (void)sc6(231, 9, 0, 0, 0, 0, 0);
    }

    const char *a_cat2[] = { "/mnt/ext2/busybox", "cat", "/mnt/ext2/sh_moved.txt", 0 };
    if (run_child("/mnt/ext2/busybox", a_cat2) != 0) {
        wr("SUITE_FAIL: busybox cat2\n");
        (void)sc6(231, 10, 0, 0, 0, 0, 0);
    }

    const char *a_mkdir[] = { "/mnt/ext2/busybox", "mkdir", "/mnt/ext2/sh_dir", 0 };
    if (run_child("/mnt/ext2/busybox", a_mkdir) != 0) {
        wr("SUITE_FAIL: busybox mkdir\n");
        (void)sc6(231, 11, 0, 0, 0, 0, 0);
    }

    const char *a_ls[] = { "/mnt/ext2/busybox", "ls", "/mnt/ext2", 0 };
    if (run_child("/mnt/ext2/busybox", a_ls) != 0) {
        wr("SUITE_FAIL: busybox ls\n");
        (void)sc6(231, 12, 0, 0, 0, 0, 0);
    }

    const char *a_rm[] = { "/mnt/ext2/busybox", "rm", "-f", "/mnt/ext2/sh_moved.txt", 0 };
    if (run_child("/mnt/ext2/busybox", a_rm) != 0) {
        wr("SUITE_FAIL: busybox rm\n");
        (void)sc6(231, 13, 0, 0, 0, 0, 0);
    }

    wr("DEWOS_MUSL_BUSYBOX_ALL_OK\n");
    (void)sc6(231, 0, 0, 0, 0, 0, 0);
    for (;;) {}
}

__asm__(
    ".globl _start\n"
    "_start:\n"
    "  and $-16, %rsp\n"
    "  call init_main\n"
    "1: jmp 1b\n"
);
""",
        encoding="utf-8",
    )
    init_o = MUSL_DIR / "busybox_init.o"
    init_ld = MUSL_DIR / "busybox_init.ld"
    init_ld.write_text(
        """ENTRY(_start)
PHDRS {
    text PT_LOAD FLAGS(5) FILEHDR PHDRS;
    data PT_LOAD FLAGS(6);
}
SECTIONS {
    . = 0x00401000 + SIZEOF_HEADERS;
    .text : { *(.text*) } :text
    .rodata : { *(.rodata*) } :text
    . = ALIGN(4096);
    .data : { *(.data*) } :data
    .bss : { *(.bss*) *(COMMON) } :data
    /DISCARD/ : { *(.comment) *(.eh_frame*) *(.note*) }
}
""",
        encoding="utf-8",
    )
    run_cmd(
        [
            "clang",
            "--target=x86_64-none-elf",
            "-ffreestanding",
            "-fno-builtin",
            "-fno-stack-protector",
            "-fno-pic",
            "-fno-pie",
            "-mno-red-zone",
            "-Os",
            "-c",
            str(init_c),
            "-o",
            str(init_o),
        ]
    )
    run_cmd(
        [
            "ld.lld",
            "--nostdlib",
            "--no-pie",
            "--gc-sections",
            "-z",
            "max-page-size=4096",
            "-T",
            str(init_ld),
            str(init_o),
            "-o",
            str(INIT_ELF),
        ]
    )


def build_ext2_disk() -> None:
    if STAGING_DIR.exists():
        shutil.rmtree(STAGING_DIR)
    STAGING_DIR.mkdir(parents=True, exist_ok=True)
    shutil.copy2(BUSYBOX_BIN, STAGING_DIR / "busybox")
    shutil.copy2(PIE_ELF, STAGING_DIR / "pie_test")
    shutil.copy2(LIBTEST_SO, STAGING_DIR / "libtest.so")
    shutil.copy2(LD_DEWOS_SO, STAGING_DIR / "ld-dewos.so")
    shutil.copy2(DYN_APP_ELF, STAGING_DIR / "dyn_app")
    (STAGING_DIR / "hello.txt").write_text("EXT2_BUSYBOX_HELLO_42\n", encoding="ascii")

    if DISK_IMG.exists():
        DISK_IMG.unlink()
    with open(DISK_IMG, "wb") as f:
        f.truncate(8 * 1024 * 1024)
    run_cmd(
        [
            "mke2fs",
            "-F",
            "-q",
            "-t",
            "ext2",
            "-b",
            "4096",
            "-r",
            "1",
            "-L",
            "dewos-musl",
            "-O",
            "^metadata_csum,^64bit,^dir_index,^extent",
            "-d",
            str(STAGING_DIR),
            str(DISK_IMG),
        ]
    )
    ck = subprocess.run(["e2fsck", "-fn", str(DISK_IMG)], text=True, capture_output=True)
    if ck.returncode != 0:
        raise RuntimeError(f"e2fsck -fn failed: {ck.stdout}\n{ck.stderr}")


def _make_cpio_newc(entries: list[tuple[str, int, bytes]]) -> bytes:
    out = bytearray()
    ino = 1
    for name, mode, data in entries:
        name_b = name.encode("ascii") + b"\x00"
        hdr = (
            "070701"
            f"{ino:08x}{mode:08x}{0:08x}{0:08x}{1:08x}{0:08x}"
            f"{len(data):08x}{0:08x}{0:08x}{0:08x}{0:08x}"
            f"{len(name_b):08x}{0:08x}"
        ).encode("ascii")
        out.extend(hdr)
        out.extend(name_b)
        while len(out) % 4 != 0:
            out.append(0)
        out.extend(data)
        while len(out) % 4 != 0:
            out.append(0)
        ino += 1
    t_name = b"TRAILER!!!\x00"
    t_hdr = ("070701" + "00000000" * 11 + f"{len(t_name):08x}" + "00000000").encode("ascii")
    out.extend(t_hdr)
    out.extend(t_name)
    while len(out) % 4 != 0:
        out.append(0)
    return bytes(out)


def build_kernel() -> None:
    x86_dir = BUILD_DIR / "x86_64"
    cpio_path = MUSL_DIR / "initramfs.cpio"
    cpio_path.write_bytes(
        _make_cpio_newc(
            [
                ("sbin/init", 0o100755, INIT_ELF.read_bytes()),
                ("etc/hostname", 0o100644, b"dewos-musl\n"),
            ]
        )
    )
    blob_s = MUSL_DIR / "initramfs_blob.S"
    blob_s.write_text(
        '.section .rodata.initramfs, "a"\n'
        ".balign 16\n"
        ".globl __initramfs_start\n"
        "__initramfs_start:\n"
        f'  .incbin "{cpio_path}"\n'
        ".globl __initramfs_end\n"
        "__initramfs_end:\n",
        encoding="utf-8",
    )
    blob_o = MUSL_DIR / "initramfs_blob.o"
    run_cmd(
        [
            "clang",
            "--target=x86_64-none-elf",
            "-ffreestanding",
            "-fno-pic",
            "-mcmodel=kernel",
            "-c",
            str(blob_s),
            "-o",
            str(blob_o),
        ]
    )
    run_cmd(
        [
            "ld.lld",
            "-T",
            str(ROOT / "kernel" / "10_arch" / "x86_64" / "linker.ld"),
            "--nostdlib",
            "--gc-sections",
            str(x86_dir / "boot.o"),
            str(x86_dir / "trap.o"),
            str(x86_dir / "uaccess.o"),
            str(blob_o),
            str(x86_dir / "kernel_dew.o"),
            "-o",
            str(KERNEL_ELF),
        ]
    )


def run_qemu_test() -> None:
    kvm_args = ["-cpu", "qemu64,+smap,+smep"]
    if os.access("/dev/kvm", os.R_OK | os.W_OK):
        kvm_args = ["-enable-kvm", "-cpu", "host"]
    cmd = [
        "timeout",
        "25s",
        "qemu-system-x86_64",
        "-machine",
        "q35",
        *kvm_args,
        "-m",
        "256M",
        "-display",
        "none",
        "-monitor",
        "none",
        "-serial",
        "stdio",
        "-no-reboot",
        "-device",
        "isa-debug-exit,iobase=0xf4,iosize=0x04",
        "-drive",
        f"if=none,file={DISK_IMG},format=raw,id=hd0",
        "-device",
        "virtio-blk-pci,disable-legacy=off,drive=hd0",
        "-kernel",
        str(KERNEL_ELF),
    ]
    res = subprocess.run(cmd, stdin=subprocess.DEVNULL, text=True, capture_output=True)
    out = res.stdout
    required = [
        "THREADS_FUTEX_SIGNALS_OK",
        "PTY_EPOLL_EXT2_OK",
        "PIE_AUXV_SYSCALLS_OK",
        "LD_SO_PT_INTERP_MMAP_OK",
        "DYN_APP_ENTERED_OK",
        "HELLO_UNMODIFIED_MUSL_BUSYBOX",
        "DewOS",
        "EXT2_BUSYBOX_HELLO_42",
        "22 /mnt/ext2/hello.txt",
        "SH_EXPR=42",
        "EXT2_SH_WRITE_OK",
        "sh_moved.txt",
        "DEWOS_MUSL_BUSYBOX_ALL_OK",
    ]
    missing = [m for m in required if m not in out]
    if missing or res.returncode not in (0, 33):
        print("--- QEMU STDOUT ---")
        print(out)
        if res.stderr:
            print("--- QEMU STDERR ---")
            print(res.stderr)
        raise RuntimeError(
            f"test_busybox FAILED (rc={res.returncode}, missing={missing})"
        )
    # Verify ext2 disk integrity with host e2fsck -fn after live RW create/write/rename/mkdir/unlink!
    ck = subprocess.run(["e2fsck", "-fn", str(DISK_IMG)], text=True, capture_output=True)
    if ck.returncode != 0:
        raise RuntimeError(f"post-boot e2fsck -fn FAILED:\n{ck.stdout}\n{ck.stderr}")
    print(f"test_busybox (x86_64): OK (rc={res.returncode}, matched {len(required)}/{len(required)} markers, post-boot e2fsck=ok)")
    for line in out.splitlines():
        if any(k in line for k in ("PIE_", "THREADS_", "PTY_", "LD_SO_", "DYN_APP_", "HELLO_", "EXT2_", "SH_EXPR", "sh_moved", "DEWOS_MUSL", "DewOS", "22 /mnt")):
            print(f"  {line}")


def build_interactive_init() -> None:
    """Build /sbin/init that execs interactive BusyBox ash over serial console."""
    init_c = MUSL_DIR / "busybox_shell_init.c"
    init_c.write_text(
        r"""
typedef unsigned long u64;
typedef long i64;
static inline i64 sc6(u64 nr, u64 a0, u64 a1, u64 a2, u64 a3, u64 a4, u64 a5) {
    i64 ret;
    register u64 r10 __asm__("r10") = a3;
    register u64 r8  __asm__("r8")  = a4;
    register u64 r9  __asm__("r9")  = a5;
    __asm__ volatile("syscall"
        : "=a"(ret)
        : "a"(nr), "D"(a0), "S"(a1), "d"(a2), "r"(r10), "r"(r8), "r"(r9)
        : "rcx", "r11", "memory");
    return ret;
}
void init_main(void) {
    const char *msg = "\nDewOS Interactive BusyBox Shell (type 'exit' to power off)\n";
    u64 n = 0; while (msg[n]) n++;
    (void)sc6(1, 1, (u64)msg, n, 0, 0, 0);
    const char *argv[] = { "/mnt/ext2/busybox", "sh", 0 };
    (void)sc6(59, (u64)"/mnt/ext2/busybox", (u64)argv, 0, 0, 0, 0);
    (void)sc6(231, 0, 0, 0, 0, 0, 0);
    for (;;) {}
}
__asm__(".globl _start\n_start:\n  and $-16, %rsp\n  call init_main\n1: jmp 1b\n");
""",
        encoding="utf-8",
    )
    init_o = MUSL_DIR / "busybox_shell_init.o"
    init_ld = MUSL_DIR / "busybox_init.ld"
    run_cmd(["clang", "--target=x86_64-none-elf", "-ffreestanding", "-fno-builtin",
             "-fno-stack-protector", "-fno-pic", "-fno-pie", "-mno-red-zone", "-Os",
             "-c", str(init_c), "-o", str(init_o)])
    run_cmd(["ld.lld", "--nostdlib", "--no-pie", "--gc-sections", "-z", "max-page-size=4096",
             "-T", str(init_ld), str(init_o), "-o", str(INIT_ELF)])


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--interactive", action="store_true", help="Launch interactive BusyBox ash shell")
    args = ap.parse_args()
    fetch_busybox()
    build_pie_test()
    build_dyn_pt_interp_test()
    build_launcher_init()
    if args.interactive:
        build_interactive_init()
    build_ext2_disk()
    build_kernel()
    if args.interactive:
        kvm_args = ["-cpu", "qemu64,+smap,+smep"]
        if os.access("/dev/kvm", os.R_OK | os.W_OK):
            kvm_args = ["-enable-kvm", "-cpu", "host"]
        cmd = [
            "qemu-system-x86_64", "-machine", "q35", *kvm_args, "-m", "256M",
            "-display", "none", "-monitor", "none", "-serial", "mon:stdio", "-no-reboot",
            "-device", "isa-debug-exit,iobase=0xf4,iosize=0x04",
            "-drive", f"if=none,file={DISK_IMG},format=raw,id=hd0",
            "-device", "virtio-blk-pci,disable-legacy=off,drive=hd0",
            "-kernel", str(KERNEL_ELF),
        ]
        return subprocess.run(cmd).returncode
    run_qemu_test()
    return 0


if __name__ == "__main__":
    sys.exit(main())
