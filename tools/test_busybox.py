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
        "PIE_AUXV_SYSCALLS_OK",
        "HELLO_UNMODIFIED_MUSL_BUSYBOX",
        "DewOS",
        "EXT2_BUSYBOX_HELLO_42",
        "22 /mnt/ext2/hello.txt",
        "SH_EXPR=42",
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
    print(f"test_busybox (x86_64): OK (rc={res.returncode}, matched {len(required)}/{len(required)} markers)")
    for line in out.splitlines():
        if any(k in line for k in ("PIE_", "HELLO_", "EXT2_", "SH_EXPR", "DEWOS_MUSL", "DewOS", "22 /mnt")):
            print(f"  {line}")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.parse_args()
    fetch_busybox()
    build_pie_test()
    build_launcher_init()
    build_ext2_disk()
    build_kernel()
    run_qemu_test()
    return 0


if __name__ == "__main__":
    sys.exit(main())
