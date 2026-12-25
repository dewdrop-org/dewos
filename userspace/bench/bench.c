/* DewOS vs. Linux / UML / gVisor Universal Identical-Binary x86_64 Syscall Microbenchmark
 * Compiled statically with zero libc (`clang -nostdlib -Os`).
 * Runs UNMODIFIED as `/sbin/init` across DewOS (KVM), upstream Linux 5.4..7.3 (KVM),
 * Linux ARCH=um (UML), and Google gVisor (Systrap & KVM).
 * Uses hardware `lfence; rdtsc` (zero VM-exit on AMD-V/VT-x) across 5 trials per benchmark.
 */

typedef unsigned char u8;
typedef unsigned int u32;
typedef unsigned long u64;
typedef long i64;

#define SYS_read          0
#define SYS_write         1
#define SYS_close         3
#define SYS_mmap          9
#define SYS_munmap        11
#define SYS_brk           12
#define SYS_getpid        39
#define SYS_uname         63
#define SYS_reboot        169
#define SYS_clock_gettime 228
#define SYS_exit_group    231
#define SYS_openat        257
#define SYS_pipe2         293
#define SYS_getrandom     318

#define LINUX_REBOOT_MAGIC1        0xfee1deadUL
#define LINUX_REBOOT_MAGIC2        0x28121969UL
#define LINUX_REBOOT_CMD_POWER_OFF 0x4321fedcUL

#define CLOCK_MONOTONIC 1
#define PROT_READ       1
#define PROT_WRITE      2
#define MAP_PRIVATE     2
#define MAP_ANON        0x20
#define AT_FDCWD        (-100L)
#define MMAP_HINT_VA    0x00410000UL
#define TRIALS          5

struct timespec {
    i64 tv_sec;
    i64 tv_nsec;
};

struct utsname {
    char sysname[65];
    char nodename[65];
    char release[65];
    char version[65];
    char machine[65];
    char domainname[65];
};

static inline i64 syscall6(u64 nr, u64 a0, u64 a1, u64 a2, u64 a3, u64 a4, u64 a5) {
    i64 ret;
    register u64 r10 __asm__("r10") = a3;
    register u64 r8  __asm__("r8")  = a4;
    register u64 r9  __asm__("r9")  = a5;
    __asm__ volatile(
        "syscall"
        : "=a"(ret)
        : "a"(nr), "D"(a0), "S"(a1), "d"(a2), "r"(r10), "r"(r8), "r"(r9)
        : "rcx", "r11", "memory"
    );
    return ret;
}

static inline u64 rdtsc_ordered(void) {
    u32 lo, hi;
    __asm__ volatile("lfence\n\trdtsc" : "=a"(lo), "=d"(hi) :: "memory");
    return ((u64)hi << 32) | (u64)lo;
}

static void write_str(const char *s) {
    u64 n = 0;
    while (s[n]) n++;
    (void)syscall6(SYS_write, 1, (u64)s, n, 0, 0, 0);
}

static void write_u64(u64 v) {
    char buf[24];
    int i = 0;
    if (v == 0) {
        buf[i++] = '0';
    } else {
        while (v > 0) {
            buf[i++] = (char)('0' + (v % 10));
            v /= 10;
        }
    }
    char out[24];
    for (int j = 0; j < i; j++) out[j] = buf[i - 1 - j];
    (void)syscall6(SYS_write, 1, (u64)out, (u64)i, 0, 0, 0);
}

static void emit_trial(const char *name, u64 iters, u64 cycles) {
    write_str("BENCH ");
    write_str(name);
    write_str(" ");
    write_u64(iters);
    write_str(" ");
    write_u64(cycles);
    write_str("\n");
}

static void shutdown_clean(int is_linux_pid1, u64 code) {
    if (is_linux_pid1) {
        (void)syscall6(SYS_reboot, LINUX_REBOOT_MAGIC1, LINUX_REBOOT_MAGIC2,
                       LINUX_REBOOT_CMD_POWER_OFF, 0, 0, 0);
    }
    (void)syscall6(SYS_exit_group, code, 0, 0, 0, 0, 0);
    for (;;) {}
}

static int g_is_linux_pid1 = 0;

static void fail(const char *msg) {
    write_str("BENCH_FAIL ");
    write_str(msg);
    write_str("\n");
    shutdown_clean(g_is_linux_pid1, 1);
}

/* Keep an explicit RW PT_LOAD segment so every ELF64 loader maps .data/.bss */
volatile u64 g_bench_sink = 1;

void bench_main(void) {
    struct utsname uts;
    if (syscall6(SYS_uname, (u64)&uts, 0, 0, 0, 0, 0) != 0) fail("uname_init");
    i64 pid = syscall6(SYS_getpid, 0, 0, 0, 0, 0, 0);
    if (uts.sysname[0] == 'L' && pid == 1) {
        g_is_linux_pid1 = 1;
    }
    write_str("BENCH_KERNEL ");
    write_str(uts.sysname);
    write_str(" ");
    write_str(uts.release);
    write_str("\n");

    /* 1. getpid */
    for (u64 i = 0; i < 2000; i++) g_bench_sink += (u64)syscall6(SYS_getpid, 0, 0, 0, 0, 0, 0);
    for (int t = 0; t < TRIALS; t++) {
        u64 iters = 50000;
        u64 t0 = rdtsc_ordered();
        for (u64 i = 0; i < iters; i++) {
            if (syscall6(SYS_getpid, 0, 0, 0, 0, 0, 0) <= 0) fail("getpid");
        }
        u64 t1 = rdtsc_ordered();
        emit_trial("getpid", iters, t1 - t0);
    }

    /* 2. uname (390-byte copy_to_user) */
    for (u64 i = 0; i < 1000; i++) (void)syscall6(SYS_uname, (u64)&uts, 0, 0, 0, 0, 0);
    for (int t = 0; t < TRIALS; t++) {
        u64 iters = 20000;
        u64 t0 = rdtsc_ordered();
        for (u64 i = 0; i < iters; i++) {
            if (syscall6(SYS_uname, (u64)&uts, 0, 0, 0, 0, 0) != 0) fail("uname");
        }
        u64 t1 = rdtsc_ordered();
        emit_trial("uname", iters, t1 - t0);
    }

    /* 3. clock_gettime(CLOCK_MONOTONIC) raw syscall (bypasses vDSO) */
    struct timespec ts;
    for (u64 i = 0; i < 1000; i++) (void)syscall6(SYS_clock_gettime, CLOCK_MONOTONIC, (u64)&ts, 0, 0, 0, 0);
    for (int t = 0; t < TRIALS; t++) {
        u64 iters = 20000;
        u64 t0 = rdtsc_ordered();
        for (u64 i = 0; i < iters; i++) {
            if (syscall6(SYS_clock_gettime, CLOCK_MONOTONIC, (u64)&ts, 0, 0, 0, 0) != 0) fail("clock");
        }
        u64 t1 = rdtsc_ordered();
        emit_trial("clock_gettime", iters, t1 - t0);
    }

    /* 4. getrandom(16) */
    u8 rnd[16];
    for (u64 i = 0; i < 500; i++) (void)syscall6(SYS_getrandom, (u64)rnd, 16, 0, 0, 0, 0);
    for (int t = 0; t < TRIALS; t++) {
        u64 iters = 10000;
        u64 t0 = rdtsc_ordered();
        for (u64 i = 0; i < iters; i++) {
            if (syscall6(SYS_getrandom, (u64)rnd, 16, 0, 0, 0, 0) != 16) fail("getrandom");
        }
        u64 t1 = rdtsc_ordered();
        emit_trial("getrandom_16", iters, t1 - t0);
    }

    /* 5. pipe 64-byte write+read round-trip (2 syscalls/iter) */
    u32 pfd[2];
    if (syscall6(SYS_pipe2, (u64)pfd, 0, 0, 0, 0, 0) != 0) fail("pipe_setup");
    u8 pbuf_w[64];
    u8 pbuf_r[64];
    for (int i = 0; i < 64; i++) pbuf_w[i] = (u8)(i + 1);
    for (u64 i = 0; i < 1000; i++) {
        (void)syscall6(SYS_write, pfd[1], (u64)pbuf_w, 64, 0, 0, 0);
        (void)syscall6(SYS_read, pfd[0], (u64)pbuf_r, 64, 0, 0, 0);
    }
    for (int t = 0; t < TRIALS; t++) {
        u64 iters = 20000;
        u64 t0 = rdtsc_ordered();
        for (u64 i = 0; i < iters; i++) {
            if (syscall6(SYS_write, pfd[1], (u64)pbuf_w, 64, 0, 0, 0) != 64) fail("pipe_w");
            if (syscall6(SYS_read, pfd[0], (u64)pbuf_r, 64, 0, 0, 0) != 64) fail("pipe_r");
        }
        u64 t1 = rdtsc_ordered();
        emit_trial("pipe_64b_rt", iters, t1 - t0);
    }
    (void)syscall6(SYS_close, pfd[0], 0, 0, 0, 0, 0);
    (void)syscall6(SYS_close, pfd[1], 0, 0, 0, 0, 0);

    /* 6. pipe2 + close(r) + close(w) lifecycle (3 syscalls/iter) */
    for (u64 i = 0; i < 500; i++) {
        if (syscall6(SYS_pipe2, (u64)pfd, 0, 0, 0, 0, 0) != 0) fail("p2_warm");
        (void)syscall6(SYS_close, pfd[0], 0, 0, 0, 0, 0);
        (void)syscall6(SYS_close, pfd[1], 0, 0, 0, 0, 0);
    }
    for (int t = 0; t < TRIALS; t++) {
        u64 iters = 10000;
        u64 t0 = rdtsc_ordered();
        for (u64 i = 0; i < iters; i++) {
            if (syscall6(SYS_pipe2, (u64)pfd, 0, 0, 0, 0, 0) != 0) fail("p2");
            if (syscall6(SYS_close, pfd[0], 0, 0, 0, 0, 0) != 0) fail("p2_c0");
            if (syscall6(SYS_close, pfd[1], 0, 0, 0, 0, 0) != 0) fail("p2_c1");
        }
        u64 t1 = rdtsc_ordered();
        emit_trial("pipe2_close", iters, t1 - t0);
    }

    /* 7. tmpfs/rootfs openat + read(19) + close on /etc/motd (3 syscalls/iter) */
    u8 mbuf[32];
    for (u64 i = 0; i < 500; i++) {
        i64 fd = syscall6(SYS_openat, (u64)AT_FDCWD, (u64)"/etc/motd", 0, 0, 0, 0);
        if (fd < 3) fail("open_warm");
        (void)syscall6(SYS_read, (u64)fd, (u64)mbuf, 19, 0, 0, 0);
        (void)syscall6(SYS_close, (u64)fd, 0, 0, 0, 0, 0);
    }
    for (int t = 0; t < TRIALS; t++) {
        u64 iters = 10000;
        u64 t0 = rdtsc_ordered();
        for (u64 i = 0; i < iters; i++) {
            i64 fd = syscall6(SYS_openat, (u64)AT_FDCWD, (u64)"/etc/motd", 0, 0, 0, 0);
            if (fd < 3) fail("open");
            if (syscall6(SYS_read, (u64)fd, (u64)mbuf, 19, 0, 0, 0) != 19) fail("read");
            if (syscall6(SYS_close, (u64)fd, 0, 0, 0, 0, 0) != 0) fail("close");
        }
        u64 t1 = rdtsc_ordered();
        emit_trial("tmpfs_open_rd_cl", iters, t1 - t0);
    }

    /* 8. brk +4 KiB grow + page touch + shrink */
    i64 brk0 = syscall6(SYS_brk, 0, 0, 0, 0, 0, 0);
    if (brk0 <= 0) fail("brk0");
    for (u64 i = 0; i < 300; i++) {
        (void)syscall6(SYS_brk, (u64)brk0 + 4096, 0, 0, 0, 0, 0);
        *(volatile u64 *)(u64)brk0 = i;
        (void)syscall6(SYS_brk, (u64)brk0, 0, 0, 0, 0, 0);
    }
    for (int t = 0; t < TRIALS; t++) {
        u64 iters = 5000;
        u64 t0 = rdtsc_ordered();
        for (u64 i = 0; i < iters; i++) {
            if (syscall6(SYS_brk, (u64)brk0 + 4096, 0, 0, 0, 0, 0) != brk0 + 4096) fail("brk_up");
            *(volatile u64 *)(u64)brk0 = i;
            if (syscall6(SYS_brk, (u64)brk0, 0, 0, 0, 0, 0) != brk0) fail("brk_dn");
        }
        u64 t1 = rdtsc_ordered();
        emit_trial("brk_4k_touch", iters, t1 - t0);
    }

    /* 9. mmap(4 KiB) + page touch + munmap(4 KiB) */
    for (u64 i = 0; i < 300; i++) {
        i64 m = syscall6(SYS_mmap, MMAP_HINT_VA, 4096, PROT_READ | PROT_WRITE,
                         MAP_PRIVATE | MAP_ANON, (u64)(-1L), 0);
        if (m <= 0) fail("mmap_warm");
        *(volatile u64 *)(u64)m = i;
        (void)syscall6(SYS_munmap, (u64)m, 4096, 0, 0, 0, 0);
    }
    for (int t = 0; t < TRIALS; t++) {
        u64 iters = 5000;
        u64 t0 = rdtsc_ordered();
        for (u64 i = 0; i < iters; i++) {
            i64 m = syscall6(SYS_mmap, MMAP_HINT_VA, 4096, PROT_READ | PROT_WRITE,
                             MAP_PRIVATE | MAP_ANON, (u64)(-1L), 0);
            if (m <= 0) fail("mmap");
            *(volatile u64 *)(u64)m = i;
            if (syscall6(SYS_munmap, (u64)m, 4096, 0, 0, 0, 0) != 0) fail("munmap");
        }
        u64 t1 = rdtsc_ordered();
        emit_trial("mmap_munmap_4k", iters, t1 - t0);
    }

    write_str("BENCH_DONE\n");
    shutdown_clean(g_is_linux_pid1, 0);
}

__asm__(
    ".globl _start\n"
    "_start:\n"
    "  and $-16, %rsp\n"
    "  call bench_main\n"
    "1: jmp 1b\n"
);
