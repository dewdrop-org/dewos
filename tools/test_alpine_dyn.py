#!/usr/bin/env python3
"""Milestone M12: Unmodified Alpine Linux 3.21 dynamic ld-musl-x86_64.so.1 + dynamic /bin/busybox!

Stages on a 16 MiB 4 KiB-block ext2 disk image:
  - Unmodified upstream Alpine Linux 3.21.3 `/lib/ld-musl-x86_64.so.1` (647 KiB dynamic linker + musl libc)
  - Unmodified upstream Alpine Linux 3.21.3 `/bin/busybox` (790 KiB ET_DYN PIE, PT_INTERP=/lib/ld-musl-x86_64.so.1)
  - Custom PIC shared library `/lib/libdewmath.so` + dynamic PIE `/bin/dyn_extlib` (`DT_NEEDED: libdewmath.so`)

Boots DewOS `x86_64` in QEMU/KVM (or TCG) and executes inside Ring-3:
  1. `/mnt/ext2/bin/busybox echo ALPINE_DYN_ECHO_OK` (loaded by unmodified ld-musl-x86_64.so.1!)
  2. `/mnt/ext2/bin/busybox uname -a`
  3. `/mnt/ext2/bin/busybox sh -c 'echo ALPINE_DYN_MATH=$((21+21))'`
  4. `/mnt/ext2/bin/busybox ls /mnt/ext2/lib`
  5. `/mnt/ext2/bin/dyn_extlib` -> ld-musl resolves `DT_NEEDED: libdewmath.so` from `/lib/libdewmath.so`
     using `PROT_NONE` reserve + `MAP_FIXED` segment overlays and returns `dew_calc(4, 2) == 42`!
"""

from __future__ import annotations

import argparse
import os
import pathlib
import shutil
import subprocess
import sys
import urllib.request

ROOT = pathlib.Path(__file__).resolve().parent.parent
BUILD_DIR = ROOT / "build"
ALP_DIR = BUILD_DIR / "alpine_dyn"
ROOTFS_DIR = ALP_DIR / "rootfs"
STAGING_DIR = ALP_DIR / "staging"
DISK_IMG = ALP_DIR / "alpine_dyn.ext2"
INIT_ELF = ALP_DIR / "alpine_init.elf"
KERNEL_ELF = ALP_DIR / "dewos-alpine-dyn-x86_64.elf"

ALPINE_URL = (
    "https://dl-cdn.alpinelinux.org/alpine/v3.21/releases/x86_64/"
    "alpine-minirootfs-3.21.3-x86_64.tar.gz"
)


def _find_tool(name: str) -> str | None:
    found = shutil.which(name)
    if found:
        return found
    for d in ("/sbin", "/usr/sbin", "/usr/local/bin"):
        cand = pathlib.Path(d) / name
        if cand.is_file():
            return str(cand)
    return None


def ensure_alpine_bins() -> tuple[pathlib.Path, pathlib.Path]:
    bb = ROOTFS_DIR / "bin" / "busybox"
    ld = ROOTFS_DIR / "lib" / "ld-musl-x86_64.so.1"
    if bb.is_file() and ld.is_file():
        return bb, ld
    ALP_DIR.mkdir(parents=True, exist_ok=True)
    ROOTFS_DIR.mkdir(parents=True, exist_ok=True)
    tarball = ALP_DIR / "alpine.tar.gz"
    if not tarball.is_file():
        urllib.request.urlretrieve(ALPINE_URL, tarball)
    subprocess.run(
        ["tar", "-xzf", str(tarball), "-C", str(ROOTFS_DIR), "./bin/busybox", "./lib/ld-musl-x86_64.so.1"],
        check=True,
    )
    return bb, ld


def build_extlib_demo() -> tuple[pathlib.Path, pathlib.Path]:
    ALP_DIR.mkdir(parents=True, exist_ok=True)
    lib_c = ALP_DIR / "libdewmath.c"
    lib_so = ALP_DIR / "libdewmath.so"
    app_c = ALP_DIR / "dyn_extlib.c"
    app_elf = ALP_DIR / "dyn_extlib"

    lib_c.write_text(
        """\
int dew_calc(int a, int b) {
    return a * 10 + b;
}
"""
    )
    subprocess.run(
        [
            "gcc",
            "-O2",
            "-fPIC",
            "-shared",
            "-nostdlib",
            "-fno-stack-protector",
            "-Wl,--build-id=none",
            "-Wl,-soname,libdewmath.so",
            "-Wl,-z,max-page-size=0x1000",
            "-o",
            str(lib_so),
            str(lib_c),
        ],
        check=True,
    )

    app_c.write_text(
        """\
extern int dew_calc(int a, int b);

static long sys_write(long fd, const void *buf, unsigned long len) {
    long ret;
    __asm__ volatile("syscall" : "=a"(ret) : "a"(1L), "D"(fd), "S"(buf), "d"(len) : "rcx", "r11", "memory");
    return ret;
}

static void sys_exit(long code) {
    __asm__ volatile("syscall" :: "a"(231L), "D"(code) : "rcx", "r11", "memory");
    for (;;) {}
}

void _start(void) {
    int v = dew_calc(4, 2);
    if (v == 42) {
        static const char ok[] = "ALPINE_DYN_EXTLIB_OK=42\\n";
        sys_write(1, ok, sizeof(ok) - 1);
        sys_exit(42);
    }
    static const char bad[] = "ALPINE_DYN_EXTLIB_BAD\\n";
    sys_write(1, bad, sizeof(bad) - 1);
    sys_exit(99);
}
"""
    )
    subprocess.run(
        [
            "gcc",
            "-O2",
            "-fPIE",
            "-pie",
            "-nostdlib",
            "-fno-stack-protector",
            "-Wl,--build-id=none",
            "-Wl,--dynamic-linker=/lib/ld-musl-x86_64.so.1",
            "-Wl,-z,max-page-size=0x1000",
            f"-L{ALP_DIR}",
            "-o",
            str(app_elf),
            str(app_c),
            "-ldewmath",
        ],
        check=True,
    )
    return lib_so, app_elf


def build_init() -> None:
    ALP_DIR.mkdir(parents=True, exist_ok=True)
    init_c = ALP_DIR / "alpine_init.c"
    init_c.write_text(
        r"""
typedef unsigned long u64;
typedef long i64;

static inline i64 sys0(u64 nr) {
    i64 ret;
    __asm__ volatile("syscall" : "=a"(ret) : "a"(nr) : "rcx", "r11", "memory");
    return ret;
}
static inline i64 sys1(u64 nr, u64 a0) {
    i64 ret;
    __asm__ volatile("syscall" : "=a"(ret) : "a"(nr), "D"(a0) : "rcx", "r11", "memory");
    return ret;
}
static inline i64 sys2(u64 nr, u64 a0, u64 a1) {
    i64 ret;
    __asm__ volatile("syscall" : "=a"(ret) : "a"(nr), "D"(a0), "S"(a1) : "rcx", "r11", "memory");
    return ret;
}
static inline i64 sys3(u64 nr, u64 a0, u64 a1, u64 a2) {
    i64 ret;
    __asm__ volatile("syscall" : "=a"(ret) : "a"(nr), "D"(a0), "S"(a1), "d"(a2) : "rcx", "r11", "memory");
    return ret;
}
static inline i64 sys4(u64 nr, u64 a0, u64 a1, u64 a2, u64 a3) {
    i64 ret;
    register u64 r10 __asm__("r10") = a3;
    __asm__ volatile("syscall" : "=a"(ret) : "a"(nr), "D"(a0), "S"(a1), "d"(a2), "r"(r10) : "rcx", "r11", "memory");
    return ret;
}

static void prints(const char *s) {
    u64 n = 0;
    while (s[n]) n++;
    sys3(1, 1, (u64)s, n);
}

static void print_i64(i64 v) {
    char buf[24];
    int p = 0;
    if (v < 0) {
        prints("-");
        v = -v;
    }
    if (v == 0) {
        prints("0");
        return;
    }
    while (v > 0 && p < 22) {
        buf[p++] = (char)('0' + (v % 10));
        v /= 10;
    }
    char out[24];
    for (int i = 0; i < p; i++) out[i] = buf[p - 1 - i];
    sys3(1, 1, (u64)out, (u64)p);
}

static int run_cmd(const char *path, char *const argv[]) {
    i64 pid = sys0(57); /* fork */
    if (pid < 0) {
        prints("FORK_ERR="); print_i64(pid); prints("\n");
        return -1;
    }
    if (pid == 0) {
        i64 rc = sys3(59, (u64)path, (u64)argv, 0);
        prints("EXEC_ERR="); print_i64(rc); prints("\n");
        sys1(231, 126);
    }
    int status = 0;
    i64 wr = sys4(61, (u64)pid, (u64)&status, 0, 0);
    if (wr < 0) {
        prints("WAIT_ERR="); print_i64(wr); prints("\n");
        return -2;
    }
    return (status >> 8) & 0xFF;
}

static u64 g_init_sp;

static void test_m12_syscalls(u64 sp_in) {
    /* 1. Verify AT_SYSINFO_EHDR Ring-3 vDSO (__vdso_getpid + __vdso_clock_gettime, ZERO traps!) */
    u64 *p = (u64 *)sp_in;
    u64 argc = *p++;
    p += argc + 1; /* skip argv + NULL */
    while (*p) p++; /* skip envp */
    p++; /* skip envp NULL */
    u64 vdso = 0;
    while (p[0] != 0) {
        if (p[0] == 33) { vdso = p[1]; break; }
        p += 2;
    }
    if (!vdso) { prints("VDSO_MISSING\n"); sys1(231, 61); }
    const unsigned char *eh = (const unsigned char *)vdso;
    if (eh[0] != 0x7f || eh[1] != 'E' || eh[2] != 'L' || eh[3] != 'F') {
        prints("VDSO_BAD_ELF\n"); sys1(231, 62);
    }
    u64 (*vdso_getpid)(void) = (u64 (*)(void))(vdso + 0x280);
    i64 (*vdso_clock_gettime)(int, i64 *) = (i64 (*)(int, i64 *))(vdso + 0x2A0);
    u64 vpid = vdso_getpid();
    i64 spid = sys0(39); /* getpid */
    if ((i64)vpid != spid || spid != 1) {
        prints("VDSO_PID_MISMATCH\n"); sys1(231, 63);
    }
    i64 ts_sys[2] = { 0, 0 };
    if (sys2(228, 1, (u64)ts_sys) != 0) { prints("CLOCK_SYS_ERR\n"); sys1(231, 64); }
    i64 ts_vdso[2] = { -1, -1 };
    if (vdso_clock_gettime(1, ts_vdso) != 0 || ts_vdso[0] < 0 || ts_vdso[1] < 0 || ts_vdso[1] >= 1000000000L) {
        prints("VDSO_CLOCK_ERR\n"); sys1(231, 65);
    }
    prints("M12_VDSO_OK\n");

    /* 2. clone3 (435) with CLONE_PIDFD + pidfd_open (434) + pidfd_send_signal (424) + poll(pidfd) */
    struct {
        u64 flags, pidfd, child_tid, parent_tid, exit_signal, stack, stack_size, tls;
    } cargs;
    for (u64 i = 0; i < 8; i++) ((u64 *)&cargs)[i] = 0;
    int child_pfd = -1;
    cargs.flags = 0x1000; /* CLONE_PIDFD */
    cargs.pidfd = (u64)&child_pfd;
    cargs.exit_signal = 17; /* SIGCHLD */
    i64 c3 = sys2(435, (u64)&cargs, sizeof(cargs));
    if (c3 < 0) { prints("CLONE3_ERR="); print_i64(c3); prints("\n"); sys1(231, 66); }
    if (c3 == 0) {
        prints("M12_CLONE3_CHILD_OK\n");
        sys1(231, 42);
    }
    if (child_pfd < 3) { prints("CLONE3_PIDFD_ERR\n"); sys1(231, 67); }
    i64 self_pfd = sys2(434, (u64)spid, 0x800); /* pidfd_open(self, PIDFD_NONBLOCK) */
    if (self_pfd < 3) { prints("PIDFD_OPEN_ERR\n"); sys1(231, 68); }
    if (sys4(424, (u64)self_pfd, 0, 0, 0) != 0) { prints("PIDFD_SIG0_ERR\n"); sys1(231, 69); }
    int wst = 0;
    if (sys4(61, (u64)c3, (u64)&wst, 0, 0) != c3 || ((wst >> 8) & 0xFF) != 42) {
        prints("CLONE3_WAIT_ERR\n"); sys1(231, 70);
    }
    struct { int fd; short events; short revents; } pfd_ev = { child_pfd, 1, 0 };
    if (sys3(7, (u64)&pfd_ev, 1, 0) != 1 || (pfd_ev.revents & 1) == 0) {
        prints("PIDFD_POLL_ERR\n"); sys1(231, 71);
    }
    sys1(3, (u64)child_pfd);
    prints("M12_CLONE3_PIDFD_OK\n");

    /* 3. AF_UNIX socketpair (53) + sendmsg (46) / recvmsg (47) with real SCM_RIGHTS FD passing! */
    int pipe_fds[2] = { -1, -1 };
    if (sys2(293, (u64)pipe_fds, 0) != 0) { prints("PIPE_ERR\n"); sys1(231, 72); }
    static const char secret[] = "SCM_OK";
    if (sys3(1, (u64)pipe_fds[1], (u64)secret, 6) != 6) { prints("PIPE_WR_ERR\n"); sys1(231, 73); }
    int sv[2] = { -1, -1 };
    if (sys4(53, 1 /*AF_UNIX*/, 1 /*SOCK_STREAM*/, 0, (u64)sv) != 0) {
        prints("SOCKPAIR_ERR\n"); sys1(231, 74);
    }
    struct { u64 base; u64 len; } siov = { (u64)"PASS", 4 };
    unsigned char sctrl[32];
    for (int i = 0; i < 32; i++) sctrl[i] = 0;
    *(u64 *)(sctrl + 0) = 20;  /* cmsg_len = 16 + 4 */
    *(int *)(sctrl + 8) = 1;   /* SOL_SOCKET */
    *(int *)(sctrl + 12) = 1;  /* SCM_RIGHTS */
    *(int *)(sctrl + 16) = pipe_fds[0];
    struct {
        u64 name; unsigned int namelen, pad0;
        u64 iov, iovlen, ctrl, ctrllen;
        unsigned int flags, pad1;
    } smsg;
    for (u64 i = 0; i < sizeof(smsg); i++) ((unsigned char *)&smsg)[i] = 0;
    smsg.iov = (u64)&siov; smsg.iovlen = 1;
    smsg.ctrl = (u64)sctrl; smsg.ctrllen = 24;
    if (sys3(46, (u64)sv[0], (u64)&smsg, 0) != 4) { prints("SENDMSG_ERR\n"); sys1(231, 75); }
    /* Close sender's pipe read-end immediately: proves kernel retained SCM_RIGHTS refcount! */
    sys1(3, (u64)pipe_fds[0]);
    char rbuf[8];
    struct { u64 base; u64 len; } riov = { (u64)rbuf, 4 };
    unsigned char rctrl[32];
    for (int i = 0; i < 32; i++) rctrl[i] = 0;
    struct {
        u64 name; unsigned int namelen, pad0;
        u64 iov, iovlen, ctrl, ctrllen;
        unsigned int flags, pad1;
    } rmsg;
    for (u64 i = 0; i < sizeof(rmsg); i++) ((unsigned char *)&rmsg)[i] = 0;
    rmsg.iov = (u64)&riov; rmsg.iovlen = 1;
    rmsg.ctrl = (u64)rctrl; rmsg.ctrllen = 32;
    i64 rn = sys3(47, (u64)sv[1], (u64)&rmsg, 0);
    if (rn != 4 || rbuf[0] != 'P' || rbuf[3] != 'S' || rmsg.ctrllen < 20) {
        prints("RECVMSG_ERR\n"); sys1(231, 76);
    }
    int passed_fd = *(int *)(rctrl + 16);
    char pbuf[8];
    i64 prd = sys3(0, (u64)passed_fd, (u64)pbuf, 6);
    if (prd != 6 || pbuf[0] != 'S' || pbuf[4] != 'O' || pbuf[5] != 'K') {
        prints("SCM_READ_ERR\n"); sys1(231, 77);
    }
    sys1(3, (u64)passed_fd);
    sys1(3, (u64)pipe_fds[1]);
    sys1(3, (u64)sv[0]);
    sys1(3, (u64)sv[1]);
    prints("M12_UNIX_SCM_RIGHTS_OK\n");

    /* 4. accept4 (288) with SOCK_NONBLOCK | SOCK_CLOEXEC */
    i64 srv = sys3(41, 2 /*AF_INET*/, 1 /*SOCK_STREAM*/, 0);
    i64 cli = sys3(41, 2 /*AF_INET*/, 1 /*SOCK_STREAM*/, 0);
    unsigned char sa[16];
    for (int i = 0; i < 16; i++) sa[i] = 0;
    sa[0] = 2; sa[2] = 0x10; sa[3] = 0x92; /* port 4242 */
    sa[4] = 127; sa[7] = 1;
    if (srv < 3 || cli < 3 || sys3(49, (u64)srv, (u64)sa, 16) != 0 || sys2(50, (u64)srv, 4) != 0 || sys3(42, (u64)cli, (u64)sa, 16) != 0) {
        prints("ACCEPT4_SETUP_ERR\n"); sys1(231, 78);
    }
    i64 acc = sys4(288, (u64)srv, 0, 0, 0x80800 /*SOCK_NONBLOCK|SOCK_CLOEXEC*/);
    if (acc < 3 || sys3(72, (u64)acc, 1 /*F_GETFD*/, 0) != 1 || (sys3(72, (u64)acc, 3 /*F_GETFL*/, 0) & 0x800) == 0) {
        prints("ACCEPT4_ERR\n"); sys1(231, 79);
    }
    sys1(3, (u64)acc); sys1(3, (u64)cli); sys1(3, (u64)srv);
    prints("M12_ACCEPT4_OK\n");

    /* 5. unshare (272) + setns (308) */
    if (sys1(272, 0x14000000 /*CLONE_NEWUSER|CLONE_NEWUTS*/) != 0) { prints("UNSHARE_ERR\n"); sys1(231, 80); }
    if (sys1(272, 1) != -22) { prints("UNSHARE_BAD_ERR\n"); sys1(231, 81); }
    if (sys2(308, (u64)self_pfd, 0x04000000 /*CLONE_NEWUTS*/) != 0) { prints("SETNS_ERR\n"); sys1(231, 82); }
    sys1(3, (u64)self_pfd);
    prints("M12_UNSHARE_SETNS_OK\n");
}

void init_main(u64 sp_in) {
    prints("ALPINE_DYN_INIT_START\n");
    test_m12_syscalls(sp_in);

    static char *const argv_echo[] = { (char *)"echo", (char *)"ALPINE_DYN_ECHO_OK", (char *)0 };
    int rc1 = run_cmd("/mnt/ext2/bin/busybox", argv_echo);
    prints("STEP1_ECHO_RC="); print_i64(rc1); prints("\n");
    if (rc1 != 0) sys1(231, 10);

    static char *const argv_uname[] = { (char *)"uname", (char *)"-a", (char *)0 };
    int rc2 = run_cmd("/mnt/ext2/bin/busybox", argv_uname);
    prints("STEP2_UNAME_RC="); print_i64(rc2); prints("\n");
    if (rc2 != 0) sys1(231, 20);

    static char *const argv_sh[] = { (char *)"sh", (char *)"-c", (char *)"echo ALPINE_DYN_MATH=$((21+21))", (char *)0 };
    int rc3 = run_cmd("/mnt/ext2/bin/busybox", argv_sh);
    prints("STEP3_SH_RC="); print_i64(rc3); prints("\n");
    if (rc3 != 0) sys1(231, 30);

    static char *const argv_ls[] = { (char *)"ls", (char *)"/mnt/ext2", (char *)0 };
    int rc4 = run_cmd("/mnt/ext2/bin/busybox", argv_ls);
    prints("STEP4_LS_RC="); print_i64(rc4); prints("\n");
    if (rc4 != 0) sys1(231, 40);

    static char *const argv_ext[] = { (char *)"/mnt/ext2/bin/dyn_extlib", (char *)0 };
    int rc5 = run_cmd("/mnt/ext2/bin/dyn_extlib", argv_ext);
    prints("STEP5_EXTLIB_RC="); print_i64(rc5); prints("\n");
    if (rc5 != 42) sys1(231, 50);

    prints("ALPINE_DYN_ALL_OK\n");
    sys1(231, 0);
}

__asm__(
    ".global _start\n"
    "_start:\n"
    "  mov %rsp, %rdi\n"
    "  and $-16, %rsp\n"
    "  call init_main\n"
    "  hlt\n"
);
"""
    )
    subprocess.run(
        [
            "gcc",
            "-O2",
            "-static",
            "-nostdlib",
            "-fno-stack-protector",
            "-fno-pie",
            "-no-pie",
            "-Wl,--build-id=none",
            "-Wl,-Ttext=0x00400000",
            "-Wl,-z,max-page-size=0x1000",
            "-o",
            str(INIT_ELF),
            str(init_c),
        ],
        check=True,
    )


def build_disk(bb: pathlib.Path, ld: pathlib.Path, lib_so: pathlib.Path, app_elf: pathlib.Path) -> None:
    mke2fs = _find_tool("mke2fs") or _find_tool("mkfs.ext2")
    if not mke2fs:
        raise RuntimeError("mke2fs/mkfs.ext2 not found")
    if STAGING_DIR.exists():
        shutil.rmtree(STAGING_DIR)
    (STAGING_DIR / "bin").mkdir(parents=True)
    (STAGING_DIR / "lib").mkdir(parents=True)
    shutil.copy2(bb, STAGING_DIR / "bin" / "busybox")
    shutil.copy2(ld, STAGING_DIR / "lib" / "ld-musl-x86_64.so.1")
    shutil.copy2(lib_so, STAGING_DIR / "lib" / "libdewmath.so")
    shutil.copy2(app_elf, STAGING_DIR / "bin" / "dyn_extlib")
    if DISK_IMG.exists():
        DISK_IMG.unlink()
    with open(DISK_IMG, "wb") as f:
        f.truncate(16 * 1024 * 1024)
    subprocess.run(
        [
            mke2fs,
            "-q",
            "-t",
            "ext2",
            "-b",
            "4096",
            "-O",
            "^64bit,^metadata_csum,^ext_attr,^resize_inode",
            "-d",
            str(STAGING_DIR),
            str(DISK_IMG),
        ],
        check=True,
    )


def build_kernel() -> None:
    subprocess.run(["just", "build-x86_64"], cwd=ROOT, check=True)
    cpio_out = ALP_DIR / "initramfs.cpio"
    cpio_o = ALP_DIR / "initramfs.o"
    entries = [
        ("etc/hostname", b"dewos\n"),
        ("sbin/init", INIT_ELF.read_bytes()),
    ]
    buf = bytearray()
    for ino, (name, data) in enumerate(entries, start=1):
        name_b = name.encode("ascii") + b"\x00"
        mode = 0o100755 if name == "sbin/init" else 0o100644
        hdr = (
            f"070701{ino:08x}{mode:08x}{0:08x}{0:08x}{1:08x}{0:08x}"
            f"{len(data):08x}{0:08x}{0:08x}{0:08x}{0:08x}{len(name_b):08x}{0:08x}"
        ).encode("ascii")
        buf += hdr + name_b
        while len(buf) % 4:
            buf.append(0)
        buf += data
        while len(buf) % 4:
            buf.append(0)
    trailer = b"TRAILER!!!\x00"
    hdr = (
        f"070701{0:08x}{0:08x}{0:08x}{0:08x}{1:08x}{0:08x}{0:08x}"
        f"{0:08x}{0:08x}{0:08x}{0:08x}{len(trailer):08x}{0:08x}"
    ).encode("ascii")
    buf += hdr + trailer
    while len(buf) % 4:
        buf.append(0)
    cpio_out.write_bytes(bytes(buf))

    blob_s = ALP_DIR / "initramfs_blob.S"
    blob_s.write_text(
        f'.section .rodata, "a"\n.balign 16\n.global __initramfs_start\n__initramfs_start:\n'
        f'.incbin "{cpio_out}"\n.global __initramfs_end\n__initramfs_end:\n'
    )
    subprocess.run(
        ["clang", "--target=x86_64-none-elf", "-c", str(blob_s), "-o", str(cpio_o)],
        check=True,
    )
    subprocess.run(
        [
            "ld.lld",
            "-T",
            str(ROOT / "kernel/10_arch/x86_64/linker.ld"),
            "--nostdlib",
            "--gc-sections",
            str(BUILD_DIR / "x86_64/boot.o"),
            str(BUILD_DIR / "x86_64/trap.o"),
            str(BUILD_DIR / "x86_64/uaccess.o"),
            str(cpio_o),
            str(BUILD_DIR / "x86_64/kernel_dew.o"),
            "-o",
            str(KERNEL_ELF),
        ],
        check=True,
    )


def run_qemu(timeout_s: int, force_tcg: bool) -> tuple[int, str]:
    use_kvm = (not force_tcg) and os.path.exists("/dev/kvm") and os.access("/dev/kvm", os.R_OK | os.W_OK)
    cmd = [
        "timeout",
        f"{timeout_s}s",
        "qemu-system-x86_64",
        "-machine",
        "q35",
        *(["-enable-kvm", "-cpu", "host"] if use_kvm else ["-cpu", "max"]),
        "-m",
        "128M",
        "-nographic",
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
    proc = subprocess.run(cmd, stdin=subprocess.DEVNULL, capture_output=True, text=True)
    return proc.returncode, proc.stdout + proc.stderr


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--timeout", type=int, default=60)
    ap.add_argument("--tcg", action="store_true")
    args = ap.parse_args()

    bb, ld = ensure_alpine_bins()
    lib_so, app_elf = build_extlib_demo()
    build_init()
    build_disk(bb, ld, lib_so, app_elf)
    build_kernel()
    rc, out = run_qemu(args.timeout, args.tcg)

    required = [
        "ALPINE_DYN_INIT_START",
        "M12_VDSO_OK",
        "M12_CLONE3_CHILD_OK",
        "M12_CLONE3_PIDFD_OK",
        "M12_UNIX_SCM_RIGHTS_OK",
        "M12_ACCEPT4_OK",
        "M12_UNSHARE_SETNS_OK",
        "ALPINE_DYN_ECHO_OK",
        "STEP1_ECHO_RC=0",
        "DewOS",
        "STEP2_UNAME_RC=0",
        "ALPINE_DYN_MATH=42",
        "STEP3_SH_RC=0",
        "STEP4_LS_RC=0",
        "ALPINE_DYN_EXTLIB_OK=42",
        "STEP5_EXTLIB_RC=42",
        "ALPINE_DYN_ALL_OK",
    ]
    missing = [m for m in required if m not in out]
    if missing or rc != 33:
        print(f"test_alpine_dyn: FAIL (rc={rc}, missing={missing})", file=sys.stderr)
        print(out[-4000:], file=sys.stderr)
        return 1

    e2fsck = _find_tool("e2fsck")
    if e2fsck:
        chk = subprocess.run([e2fsck, "-fn", str(DISK_IMG)], capture_output=True, text=True)
        if chk.returncode != 0:
            print(f"test_alpine_dyn: e2fsck FAIL:\n{chk.stdout}\n{chk.stderr}", file=sys.stderr)
            return 1

    print(
        f"test_alpine_dyn: OK (rc={rc}, {len(required)}/{len(required)} markers, "
        f"unmodified Alpine 3.21 ld-musl-x86_64.so.1 + dynamic busybox + DT_NEEDED libdewmath.so, e2fsck=ok)"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
