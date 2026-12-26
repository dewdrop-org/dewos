/* DewOS Upstream Linux UABI Conformance Suite
 * Modeled on musl libc-test and gVisor syscall_test.
 * Zero-libc static Linux ELF64 executable compiling identically for x86_64, riscv64, and aarch64,
 * passing BOTH natively on host Linux x86_64 AND inside DewOS (x86_64 / riscv64 / aarch64).
 */

typedef unsigned char u8;
typedef unsigned short u16;
typedef unsigned int u32;
typedef unsigned long u64;
typedef long i64;

/* Linux UABI errno values */
#define ENOENT      2
#define EBADF       9
#define EFAULT      14
#define EBUSY       16
#define EINVAL      22
#define EPIPE       32
#define ENOSYS      38
#define EADDRINUSE  98

/* Linux UABI constants */
#define AT_FDCWD        (-100L)
#define SEEK_SET        0
#define SEEK_CUR        1
#define SEEK_END        2
#define CLOCK_MONOTONIC 1

#define PROT_NONE   0
#define PROT_READ   1
#define PROT_WRITE  2
#define PROT_EXEC   4
#define MAP_PRIVATE 0x02
#define MAP_FIXED   0x10
#define MAP_ANON    0x20

#define SIGKILL     9
#define SIGUSR1     10
#define SIGPIPE     13
#define SIGSTOP     19
#define SIG_BLOCK   0
#define SIG_UNBLOCK 1
#define SIG_SETMASK 2
#define SIG_DFL     0UL
#define SIG_IGN     1UL

#define FUTEX_WAKE  1

#define AF_INET     2
#define SOCK_STREAM 1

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

struct sockaddr_in {
    u16 sin_family;
    u16 sin_port;
    u32 sin_addr;
    u32 sin_zero0;
    u32 sin_zero1;
};

struct k_sigaction {
    u64 sa_handler;
    u64 sa_flags;
    u64 sa_restorer;
    u64 sa_mask;
};

#if defined(__x86_64__)
#define SYS_read          0
#define SYS_write         1
#define SYS_close         3
#define SYS_fstat         5
#define SYS_lseek         8
#define SYS_mmap          9
#define SYS_mprotect      10
#define SYS_munmap        11
#define SYS_brk           12
#define SYS_rt_sigaction  13
#define SYS_rt_sigprocmask 14
#define SYS_sched_yield   24
#define SYS_dup2          33
#define SYS_getpid        39
#define SYS_socket        41
#define SYS_connect       42
#define SYS_accept        43
#define SYS_sendto        44
#define SYS_recvfrom      45
#define SYS_bind          49
#define SYS_listen        50
#define SYS_uname         63
#define SYS_getcwd        79
#define SYS_chdir         80
#define SYS_getppid       110
#define SYS_futex         202
#define SYS_getdents64    217
#define SYS_clock_gettime 228
#define SYS_exit_group    231
#define SYS_openat        257
#define SYS_dup3          292
#define SYS_pipe2         293
#define SYS_getrandom     318
#define TEST_MMAP_HINT    0x00410000UL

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
#elif defined(__riscv)
#define SYS_getcwd         17
#define SYS_dup3           24
#define SYS_chdir          49
#define SYS_openat         56
#define SYS_close          57
#define SYS_pipe2          59
#define SYS_getdents64     61
#define SYS_lseek          62
#define SYS_read           63
#define SYS_write          64
#define SYS_fstat          80
#define SYS_exit_group     94
#define SYS_futex          98
#define SYS_clock_gettime  113
#define SYS_sched_yield    124
#define SYS_rt_sigaction   134
#define SYS_rt_sigprocmask 135
#define SYS_uname          160
#define SYS_getpid         172
#define SYS_getppid        173
#define SYS_socket         198
#define SYS_bind           200
#define SYS_listen         201
#define SYS_accept         202
#define SYS_connect        203
#define SYS_sendto         206
#define SYS_recvfrom       207
#define SYS_brk            214
#define SYS_munmap         215
#define SYS_mmap           222
#define SYS_mprotect       226
#define SYS_getrandom      278
#define TEST_MMAP_HINT     0x80410000UL

static inline i64 syscall6(u64 nr, u64 a0, u64 a1, u64 a2, u64 a3, u64 a4, u64 a5) {
    register u64 x0 __asm__("a0") = a0;
    register u64 x1 __asm__("a1") = a1;
    register u64 x2 __asm__("a2") = a2;
    register u64 x3 __asm__("a3") = a3;
    register u64 x4 __asm__("a4") = a4;
    register u64 x5 __asm__("a5") = a5;
    register u64 x7 __asm__("a7") = nr;
    __asm__ volatile(
        "ecall"
        : "+r"(x0)
        : "r"(x1), "r"(x2), "r"(x3), "r"(x4), "r"(x5), "r"(x7)
        : "memory"
    );
    return (i64)x0;
}
#elif defined(__aarch64__)
#define SYS_getcwd         17
#define SYS_dup3           24
#define SYS_chdir          49
#define SYS_openat         56
#define SYS_close          57
#define SYS_pipe2          59
#define SYS_getdents64     61
#define SYS_lseek          62
#define SYS_read           63
#define SYS_write          64
#define SYS_fstat          80
#define SYS_exit_group     94
#define SYS_futex          98
#define SYS_clock_gettime  113
#define SYS_sched_yield    124
#define SYS_rt_sigaction   134
#define SYS_rt_sigprocmask 135
#define SYS_uname          160
#define SYS_getpid         172
#define SYS_getppid        173
#define SYS_socket         198
#define SYS_bind           200
#define SYS_listen         201
#define SYS_accept         202
#define SYS_connect        203
#define SYS_sendto         206
#define SYS_recvfrom       207
#define SYS_brk            214
#define SYS_munmap         215
#define SYS_mmap           222
#define SYS_mprotect       226
#define SYS_getrandom      278
#define TEST_MMAP_HINT     0x40410000UL

static inline i64 syscall6(u64 nr, u64 a0, u64 a1, u64 a2, u64 a3, u64 a4, u64 a5) {
    register u64 x0 __asm__("x0") = a0;
    register u64 x1 __asm__("x1") = a1;
    register u64 x2 __asm__("x2") = a2;
    register u64 x3 __asm__("x3") = a3;
    register u64 x4 __asm__("x4") = a4;
    register u64 x5 __asm__("x5") = a5;
    register u64 x8 __asm__("x8") = nr;
    __asm__ volatile(
        "svc #0"
        : "+r"(x0)
        : "r"(x1), "r"(x2), "r"(x3), "r"(x4), "r"(x5), "r"(x8)
        : "memory"
    );
    return (i64)x0;
}
#else
#error "Unsupported architecture"
#endif

static u64 c_strlen(const char *s) {
    u64 n = 0;
    while (s[n]) n++;
    return n;
}

static int c_streq(const char *a, const char *b) {
    u64 i = 0;
    while (a[i] && b[i]) {
        if (a[i] != b[i]) return 0;
        i++;
    }
    return a[i] == b[i];
}

static void c_zero(void *dst, u64 n) {
    volatile u8 *p = (volatile u8 *)dst;
    for (u64 i = 0; i < n; i++) p[i] = 0;
}

static void puts_out(const char *s) {
    u64 len = c_strlen(s);
    u64 off = 0;
    while (off < len) {
        i64 w = syscall6(SYS_write, 1, (u64)(s + off), len - off, 0, 0, 0);
        if (w <= 0) break;
        off += (u64)w;
    }
}

static void put_u64(u64 v) {
    char tmp[24];
    u64 n = 0;
    if (v == 0) {
        puts_out("0");
        return;
    }
    while (v > 0) {
        tmp[n++] = (char)('0' + (v % 10));
        v /= 10;
    }
    while (n > 0) {
        (void)syscall6(SYS_write, 1, (u64)&tmp[--n], 1, 0, 0, 0);
    }
}

static inline u16 htons16(u16 x) {
    return (u16)((x << 8) | (x >> 8));
}

static inline u32 ipv4_be(u8 a, u8 b, u8 c, u8 d) {
    return (u32)a | ((u32)b << 8) | ((u32)c << 16) | ((u32)d << 24);
}

static int g_is_dewos = 0;

/* 1. errno negative return convention (EBADF, ENOENT, EINVAL, EFAULT, ENOSYS) */
static int test_errno_convention(void) {
    struct timespec ts;
    if (syscall6(SYS_close, 999, 0, 0, 0, 0, 0) != -EBADF) return 0;
    if (syscall6(SYS_openat, (u64)AT_FDCWD, (u64)"/no_such_uabi_file_xyz", 0, 0, 0, 0) != -ENOENT) return 0;
    if (syscall6(SYS_clock_gettime, 999, (u64)&ts, 0, 0, 0, 0) != -EINVAL) return 0;
    if (syscall6(SYS_uname, 0, 0, 0, 0, 0, 0) != -EFAULT) return 0;
    if (syscall6(511, 0, 0, 0, 0, 0, 0) != -ENOSYS) return 0;
    return 1;
}

/* 2. getpid / getppid / sched_yield */
static int test_pid_sched(void) {
    i64 pid = syscall6(SYS_getpid, 0, 0, 0, 0, 0, 0);
    i64 ppid = syscall6(SYS_getppid, 0, 0, 0, 0, 0, 0);
    i64 yr = syscall6(SYS_sched_yield, 0, 0, 0, 0, 0, 0);
    if (pid < 1) return 0;
    if (ppid < 0) return 0;
    if (yr != 0) return 0;
    return 1;
}

/* 3. uname (sysname/machine non-empty NUL-terminated) */
static int test_uname(void) {
    struct utsname uts;
    u8 *raw = (u8 *)&uts;
    for (u64 i = 0; i < sizeof(uts); i++) raw[i] = 0xAA;
    if (syscall6(SYS_uname, (u64)&uts, 0, 0, 0, 0, 0) != 0) return 0;

    int sys_nul = 0, mach_nul = 0;
    for (int i = 0; i < 65; i++) {
        if (uts.sysname[i] == '\0') { sys_nul = 1; break; }
    }
    for (int i = 0; i < 65; i++) {
        if (uts.machine[i] == '\0') { mach_nul = 1; break; }
    }
    if (!sys_nul || !mach_nul) return 0;
    if (uts.sysname[0] == '\0' || uts.machine[0] == '\0') return 0;
    if (c_streq(uts.sysname, "DewOS")) {
        g_is_dewos = 1;
    }
    return 1;
}

/* 4. clock_gettime(CLOCK_MONOTONIC) monotonicity + invalid clockid + NULL tp */
static int test_clock_gettime(void) {
    struct timespec t1, t2;
    t1.tv_sec = -1; t1.tv_nsec = -1;
    t2.tv_sec = -1; t2.tv_nsec = -1;
    if (syscall6(SYS_clock_gettime, CLOCK_MONOTONIC, (u64)&t1, 0, 0, 0, 0) != 0) return 0;
    if (t1.tv_sec < 0 || t1.tv_nsec < 0 || t1.tv_nsec >= 1000000000L) return 0;
    if (syscall6(SYS_clock_gettime, CLOCK_MONOTONIC, (u64)&t2, 0, 0, 0, 0) != 0) return 0;
    if (t2.tv_sec < 0 || t2.tv_nsec < 0 || t2.tv_nsec >= 1000000000L) return 0;
    if (t2.tv_sec < t1.tv_sec || (t2.tv_sec == t1.tv_sec && t2.tv_nsec < t1.tv_nsec)) return 0;
    if (syscall6(SYS_clock_gettime, 0x7FFF, (u64)&t1, 0, 0, 0, 0) != -EINVAL) return 0;
    if (syscall6(SYS_clock_gettime, CLOCK_MONOTONIC, 0, 0, 0, 0, 0) != -EFAULT) return 0;
    return 1;
}

/* 5. getrandom non-zero entropy + len=0 + bad pointer -> -EFAULT */
static int test_getrandom(void) {
    u8 rnd[24];
    for (int i = 0; i < 24; i++) rnd[i] = 0xCC;
    i64 n = syscall6(SYS_getrandom, (u64)rnd, 16, 0, 0, 0, 0);
    if (n != 16) return 0;
    u8 acc = 0;
    for (int i = 0; i < 16; i++) acc |= rnd[i];
    if (acc == 0) return 0;
    for (int i = 16; i < 24; i++) {
        if (rnd[i] != 0xCC) return 0;
    }
    if (syscall6(SYS_getrandom, (u64)rnd, 0, 0, 0, 0, 0) != 0) return 0;
    if (syscall6(SYS_getrandom, 0, 16, 0, 0, 0, 0) != -EFAULT) return 0;
    return 1;
}

/* 6. pipe2 + dup2/dup3 + write/read + close EOF/EPIPE semantics */
static int test_pipe_dup(void) {
    u32 pfd[2] = { 0, 0 };
    if (syscall6(SYS_pipe2, (u64)pfd, 0, 0, 0, 0, 0) != 0) return 0;
    if (pfd[0] < 3 || pfd[1] < 3 || pfd[0] == pfd[1]) return 0;

    i64 dup_w = syscall6(SYS_dup3, pfd[1], 20, 0, 0, 0, 0);
    if (dup_w != 20) return 0;
    if (syscall6(SYS_dup3, pfd[1], pfd[1], 0, 0, 0, 0) != -EINVAL) return 0;

#if defined(__x86_64__)
    i64 dup2_w = syscall6(SYS_dup2, pfd[1], 21, 0, 0, 0, 0);
    if (dup2_w != 21) return 0;
    if (syscall6(SYS_write, 21, (u64)"hi", 2, 0, 0, 0) != 2) return 0;
    if (syscall6(SYS_close, 21, 0, 0, 0, 0, 0) != 0) return 0;
#else
    if (syscall6(SYS_write, 20, (u64)"hi", 2, 0, 0, 0) != 2) return 0;
#endif
    if (syscall6(SYS_write, 20, (u64)"pipe", 4, 0, 0, 0) != 4) return 0;

    char rbuf[16];
    c_zero(rbuf, sizeof(rbuf));
    if (syscall6(SYS_read, pfd[0], (u64)rbuf, 6, 0, 0, 0) != 6) return 0;
    if (!c_streq(rbuf, "hipipe")) return 0;

    /* Close all write ends -> read must return 0 (EOF) */
    if (syscall6(SYS_close, 20, 0, 0, 0, 0, 0) != 0) return 0;
    if (syscall6(SYS_close, pfd[1], 0, 0, 0, 0, 0) != 0) return 0;
    if (syscall6(SYS_read, pfd[0], (u64)rbuf, 4, 0, 0, 0) != 0) return 0;
    if (syscall6(SYS_close, pfd[0], 0, 0, 0, 0, 0) != 0) return 0;

    /* Test EPIPE with SIGPIPE ignored (SIG_IGN) so Linux does not terminate the process */
    struct k_sigaction ign_act, old_act;
    c_zero(&ign_act, sizeof(ign_act));
    c_zero(&old_act, sizeof(old_act));
    ign_act.sa_handler = SIG_IGN;
    if (syscall6(SYS_rt_sigaction, SIGPIPE, (u64)&ign_act, (u64)&old_act, 8, 0, 0) != 0) {
        return 0;
    }
    u32 p2[2] = { 0, 0 };
    if (syscall6(SYS_pipe2, (u64)p2, 0, 0, 0, 0, 0) != 0) return 0;
    if (syscall6(SYS_close, p2[0], 0, 0, 0, 0, 0) != 0) return 0;
    i64 epipe_rc = syscall6(SYS_write, p2[1], (u64)"x", 1, 0, 0, 0);
    (void)syscall6(SYS_close, p2[1], 0, 0, 0, 0, 0);
    (void)syscall6(SYS_rt_sigaction, SIGPIPE, (u64)&old_act, 0, 8, 0, 0);
    if (epipe_rc != -EPIPE) return 0;
    return 1;
}

/* 7. openat + fstat + lseek(SEEK_SET/CUR/END) + read + close */
static int test_open_stat_lseek(void) {
    i64 fd = syscall6(SYS_openat, (u64)AT_FDCWD, (u64)"/etc/motd", 0, 0, 0, 0);
    if (fd == -ENOENT) {
        fd = syscall6(SYS_openat, (u64)AT_FDCWD, (u64)"/etc/passwd", 0, 0, 0, 0);
    }
    if (fd < 3) return 0;

    u64 st_words[20];
    c_zero(st_words, sizeof(st_words));
    if (syscall6(SYS_fstat, (u64)fd, (u64)st_words, 0, 0, 0, 0) != 0) return 0;
    i64 fsize = (i64)st_words[6]; /* st_size at offset 48 across x86_64/riscv64/aarch64 */
    if (fsize < 4) return 0;

    char b1[8], b2[8];
    c_zero(b1, sizeof(b1));
    c_zero(b2, sizeof(b2));
    if (syscall6(SYS_read, (u64)fd, (u64)b1, 4, 0, 0, 0) != 4) return 0;
    if (syscall6(SYS_lseek, (u64)fd, 0, SEEK_CUR, 0, 0, 0) != 4) return 0;
    if (syscall6(SYS_lseek, (u64)fd, 0, SEEK_SET, 0, 0, 0) != 0) return 0;
    if (syscall6(SYS_read, (u64)fd, (u64)b2, 4, 0, 0, 0) != 4) return 0;
    for (int i = 0; i < 4; i++) {
        if (b1[i] != b2[i]) return 0;
    }
    if (syscall6(SYS_lseek, (u64)fd, 0, SEEK_END, 0, 0, 0) != fsize) return 0;
    if (syscall6(SYS_read, (u64)fd, (u64)b2, 4, 0, 0, 0) != 0) return 0;
    if (syscall6(SYS_close, (u64)fd, 0, 0, 0, 0, 0) != 0) return 0;
    return 1;
}

/* 8. getcwd + chdir + getdents64 */
static int test_cwd_chdir_getdents(void) {
    char cwd[128];
    c_zero(cwd, sizeof(cwd));
    i64 r = syscall6(SYS_getcwd, (u64)cwd, sizeof(cwd), 0, 0, 0, 0);
    if (r < 2 || cwd[0] != '/') return 0;

    if (syscall6(SYS_chdir, (u64)"/", 0, 0, 0, 0, 0) != 0) return 0;
    c_zero(cwd, sizeof(cwd));
    r = syscall6(SYS_getcwd, (u64)cwd, sizeof(cwd), 0, 0, 0, 0);
    if (r != 2 || cwd[0] != '/' || cwd[1] != '\0') return 0;

    if (syscall6(SYS_chdir, (u64)"/no_such_dir_uabi", 0, 0, 0, 0, 0) != -ENOENT) return 0;

    i64 dfd = syscall6(SYS_openat, (u64)AT_FDCWD, (u64)"/", 0, 0, 0, 0);
    if (dfd < 3) return 0;

    u8 dbuf[512];
    i64 n = syscall6(SYS_getdents64, (u64)dfd, (u64)dbuf, sizeof(dbuf), 0, 0, 0);
    if (n <= 0) {
        (void)syscall6(SYS_close, (u64)dfd, 0, 0, 0, 0, 0);
        return 0;
    }
    int entries = 0;
    i64 pos = 0;
    while (pos + 20 <= n) {
        u16 reclen = (u16)((u16)dbuf[pos + 16] | ((u16)dbuf[pos + 17] << 8));
        if (reclen < 20 || pos + (i64)reclen > n) return 0;
        if (dbuf[pos + 19] == 0) return 0;
        entries++;
        pos += (i64)reclen;
    }
    if (syscall6(SYS_close, (u64)dfd, 0, 0, 0, 0, 0) != 0) return 0;
    return entries >= 1;
}

/* 9. brk + mmap + mprotect + munmap + W^X/bad-addr rejection */
static int test_vm_brk_mmap(void) {
    i64 brk0 = syscall6(SYS_brk, 0, 0, 0, 0, 0, 0);
    if (brk0 <= 0) return 0;
    i64 brk1 = syscall6(SYS_brk, (u64)brk0 + 4096, 0, 0, 0, 0, 0);
    if (brk1 != brk0 + 4096) return 0;
    volatile u64 *hp = (volatile u64 *)(u64)brk0;
    *hp = 0x1122334455667788ULL;
    if (*hp != 0x1122334455667788ULL) return 0;
    (void)syscall6(SYS_brk, (u64)brk0, 0, 0, 0, 0, 0);

    i64 va = syscall6(SYS_mmap, TEST_MMAP_HINT, 4096, PROT_READ | PROT_WRITE,
                      MAP_PRIVATE | MAP_ANON, (u64)(-1L), 0);
    if (va < 0 || ((u64)va & 4095UL) != 0) return 0;
    volatile u64 *mp = (volatile u64 *)(u64)va;
    *mp = 0xCAFEBABE12345678ULL;
    if (*mp != 0xCAFEBABE12345678ULL) return 0;

    if (syscall6(SYS_mprotect, (u64)va, 4096, PROT_READ, 0, 0, 0) != 0) return 0;
    if (*mp != 0xCAFEBABE12345678ULL) return 0;
    if (syscall6(SYS_munmap, (u64)va, 4096, 0, 0, 0, 0) != 0) return 0;

    /* Bad length == 0 -> -EINVAL on both Linux and DewOS */
    if (syscall6(SYS_mmap, TEST_MMAP_HINT, 0, PROT_READ | PROT_WRITE,
                 MAP_PRIVATE | MAP_ANON, (u64)(-1L), 0) != -EINVAL) return 0;
    /* Kernel/non-canonical fixed address -> negative error on both Linux and DewOS */
    i64 bad_va = syscall6(SYS_mmap, 0xFFFFFFFF80000000ULL, 4096, PROT_READ,
                          MAP_PRIVATE | MAP_ANON | MAP_FIXED, (u64)(-1L), 0);
    if (bad_va >= 0) return 0;

    /* Strict W^X check on DewOS (Linux may permit RWX unless restricted) */
    i64 wx_va = syscall6(SYS_mmap, TEST_MMAP_HINT, 4096, PROT_READ | PROT_WRITE | PROT_EXEC,
                         MAP_PRIVATE | MAP_ANON, (u64)(-1L), 0);
    if (g_is_dewos) {
        if (wx_va != -EINVAL) return 0;
    } else if (wx_va >= 0) {
        (void)syscall6(SYS_munmap, (u64)wx_va, 4096, 0, 0, 0, 0);
    }
    return 1;
}

/* 10. rt_sigprocmask (SIGKILL/SIGSTOP unmaskability!) + rt_sigaction */
static int test_signals(void) {
    u64 orig = 0, cur = 0;
    u64 req = (1ULL << (SIGKILL - 1)) | (1ULL << (SIGSTOP - 1)) | (1ULL << (SIGUSR1 - 1));

    /* Invalid sigsetsize must return -EINVAL */
    if (syscall6(SYS_rt_sigprocmask, SIG_BLOCK, (u64)&req, (u64)&orig, 4, 0, 0) != -EINVAL) {
        return 0;
    }
    if (syscall6(SYS_rt_sigprocmask, SIG_BLOCK, (u64)&req, (u64)&orig, 8, 0, 0) != 0) {
        return 0;
    }
    if (syscall6(SYS_rt_sigprocmask, SIG_BLOCK, 0, (u64)&cur, 8, 0, 0) != 0) {
        return 0;
    }
    /* SIGUSR1 must be blocked; SIGKILL and SIGSTOP must remain unblocked */
    if ((cur & (1ULL << (SIGUSR1 - 1))) == 0) return 0;
    if ((cur & (1ULL << (SIGKILL - 1))) != 0) return 0;
    if ((cur & (1ULL << (SIGSTOP - 1))) != 0) return 0;

    if (syscall6(SYS_rt_sigprocmask, SIG_SETMASK, (u64)&orig, 0, 8, 0, 0) != 0) {
        return 0;
    }

    struct k_sigaction act, oldact;
    c_zero(&act, sizeof(act));
    c_zero(&oldact, sizeof(oldact));
    act.sa_handler = SIG_IGN;
    /* SIGKILL and SIGSTOP cannot have handlers changed -> -EINVAL */
    if (syscall6(SYS_rt_sigaction, SIGKILL, (u64)&act, 0, 8, 0, 0) != -EINVAL) return 0;
    if (syscall6(SYS_rt_sigaction, SIGSTOP, (u64)&act, 0, 8, 0, 0) != -EINVAL) return 0;
    /* Set SIGUSR1 -> SIG_IGN and restore */
    if (syscall6(SYS_rt_sigaction, SIGUSR1, (u64)&act, (u64)&oldact, 8, 0, 0) != 0) return 0;
    act.sa_handler = SIG_DFL;
    if (syscall6(SYS_rt_sigaction, SIGUSR1, (u64)&act, 0, 8, 0, 0) != 0) return 0;
    return 1;
}

/* 11. futex(FUTEX_WAKE) + unaligned uaddr -> -EINVAL */
static int test_futex(void) {
    u32 word[2] = { 0, 0 };
    i64 woken = syscall6(SYS_futex, (u64)&word[0], FUTEX_WAKE, 1, 0, 0, 0);
    if (woken != 0) return 0;
    i64 bad = syscall6(SYS_futex, (u64)&word[0] + 1, FUTEX_WAKE, 1, 0, 0, 0);
    if (bad != -EINVAL) return 0;
    return 1;
}

/* 12. socket(AF_INET) + bind + listen + connect + accept + sendto/recvfrom + close */
static int test_sockets_tcp(void) {
    i64 srv = syscall6(SYS_socket, AF_INET, SOCK_STREAM, 0, 0, 0, 0);
    if (srv < 3) return 0;

    i64 pid = syscall6(SYS_getpid, 0, 0, 0, 0, 0, 0);
    u16 base_port = (u16)(24080 + ((u64)(pid > 0 ? pid : 1) % 1000));
    struct sockaddr_in sa;
    sa.sin_family = AF_INET;
    sa.sin_addr = ipv4_be(127, 0, 0, 1);
    sa.sin_zero0 = 0;
    sa.sin_zero1 = 0;

    int bound = 0;
    for (u16 off = 0; off < 64; off++) {
        sa.sin_port = htons16((u16)(base_port + off));
        i64 brc = syscall6(SYS_bind, (u64)srv, (u64)&sa, sizeof(sa), 0, 0, 0);
        if (brc == 0) {
            bound = 1;
            break;
        }
        if (brc != -EADDRINUSE && brc != -EBUSY) {
            (void)syscall6(SYS_close, (u64)srv, 0, 0, 0, 0, 0);
            return 0;
        }
    }
    if (!bound) {
        (void)syscall6(SYS_close, (u64)srv, 0, 0, 0, 0, 0);
        return 0;
    }

    if (syscall6(SYS_listen, (u64)srv, 4, 0, 0, 0, 0) != 0) return 0;
    i64 cli = syscall6(SYS_socket, AF_INET, SOCK_STREAM, 0, 0, 0, 0);
    if (cli < 3) return 0;
    if (syscall6(SYS_connect, (u64)cli, (u64)&sa, sizeof(sa), 0, 0, 0) != 0) return 0;
    i64 acc = syscall6(SYS_accept, (u64)srv, 0, 0, 0, 0, 0);
    if (acc < 3) return 0;

    if (syscall6(SYS_sendto, (u64)cli, (u64)"uabi-tcp", 8, 0, 0, 0) != 8) return 0;
    char sbuf[32];
    c_zero(sbuf, sizeof(sbuf));
    if (syscall6(SYS_recvfrom, (u64)acc, (u64)sbuf, sizeof(sbuf), 0, 0, 0) != 8) return 0;
    if (!c_streq(sbuf, "uabi-tcp")) return 0;

    if (syscall6(SYS_close, (u64)acc, 0, 0, 0, 0, 0) != 0) return 0;
    if (syscall6(SYS_close, (u64)cli, 0, 0, 0, 0, 0) != 0) return 0;
    if (syscall6(SYS_close, (u64)srv, 0, 0, 0, 0, 0) != 0) return 0;
    return 1;
}

typedef int (*test_fn)(void);

struct test_case {
    const char *name;
    test_fn fn;
};

void conformance_main(void) {
    const struct test_case tests[] = {
        { "errno_convention",   test_errno_convention },
        { "pid_sched_yield",    test_pid_sched },
        { "uname",              test_uname },
        { "clock_gettime",      test_clock_gettime },
        { "getrandom",          test_getrandom },
        { "pipe2_dup_eof_epipe",test_pipe_dup },
        { "openat_fstat_lseek", test_open_stat_lseek },
        { "cwd_chdir_getdents", test_cwd_chdir_getdents },
        { "brk_mmap_mprotect",  test_vm_brk_mmap },
        { "signals_sigmask",    test_signals },
        { "futex_wake_align",   test_futex },
        { "sockets_af_inet",    test_sockets_tcp },
    };

    u64 total = sizeof(tests) / sizeof(tests[0]);
    u64 passed = 0;

    for (u64 i = 0; i < total; i++) {
        int ok = tests[i].fn();
        if (ok) {
            passed++;
            puts_out("[PASS] ");
        } else {
            puts_out("[FAIL] ");
        }
        puts_out(tests[i].name);
        puts_out("\n");
    }

    if (passed == total) {
        puts_out("upstream_conformance: PASS (");
    } else {
        puts_out("upstream_conformance: FAIL (");
    }
    put_u64(passed);
    puts_out("/");
    put_u64(total);
    puts_out(")\n");

    (void)syscall6(SYS_exit_group, (passed == total) ? 0 : 1, 0, 0, 0, 0, 0);
    for (;;) {}
}

#if defined(__x86_64__)
__asm__(
    ".globl _start\n"
    "_start:\n"
    "  and $-16, %rsp\n"
    "  call conformance_main\n"
    "1: jmp 1b\n"
);
#elif defined(__riscv)
__asm__(
    ".globl _start\n"
    "_start:\n"
    "  andi sp, sp, -16\n"
    "  call conformance_main\n"
    "1: j 1b\n"
);
#elif defined(__aarch64__)
__asm__(
    ".globl _start\n"
    "_start:\n"
    "  mov x0, sp\n"
    "  and x0, x0, #-16\n"
    "  mov sp, x0\n"
    "  bl conformance_main\n"
    "1: b 1b\n"
);
#endif
