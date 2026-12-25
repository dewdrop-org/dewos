/* DewOS Real Linux-ABI Userspace `/sbin/init` Syscall Conformance & Smoke Test
 * Compiled statically with zero libc (`clang -nostdlib -Os`) for x86_64, riscv64, and aarch64.
 * Loaded from a real CPIO newc initramfs unpacked into tmpfs by DewOS, mapped via ELF64 PT_LOAD
 * with strict W^X, and executed in real hardware Ring 3 / U-mode / EL0.
 */

typedef unsigned char u8;
typedef unsigned short u16;
typedef unsigned int u32;
typedef unsigned long u64;
typedef long i64;

#define AT_NULL   0
#define AT_PAGESZ 6
#define AT_ENTRY  9
#define AT_RANDOM 25

#define CLOCK_MONOTONIC 1
#define PROT_READ   1
#define PROT_WRITE  2
#define MAP_PRIVATE 2
#define MAP_ANON    0x20
#define AT_FDCWD    (-100L)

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

#if defined(__x86_64__)
#define SYS_read          0
#define SYS_write         1
#define SYS_close         3
#define SYS_mmap          9
#define SYS_munmap        11
#define SYS_brk           12
#define SYS_getpid        39
#define SYS_uname         63
#define SYS_clock_gettime 228
#define SYS_exit_group    231
#define SYS_openat        257
#define SYS_pipe2         293
#define SYS_getrandom     318
#define EXPECTED_MACHINE  "x86_64"
#define EXPECTED_MMAP_VA  0x00410000UL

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
#define SYS_openat        56
#define SYS_close         57
#define SYS_pipe2         59
#define SYS_read          63
#define SYS_write         64
#define SYS_exit_group    94
#define SYS_clock_gettime 113
#define SYS_uname         160
#define SYS_getpid        172
#define SYS_brk           214
#define SYS_munmap        215
#define SYS_mmap          222
#define SYS_getrandom     278
#define EXPECTED_MACHINE  "riscv64"
#define EXPECTED_MMAP_VA  0x80410000UL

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
#define SYS_openat        56
#define SYS_close         57
#define SYS_pipe2         59
#define SYS_read          63
#define SYS_write         64
#define SYS_exit_group    94
#define SYS_clock_gettime 113
#define SYS_uname         160
#define SYS_getpid        172
#define SYS_brk           214
#define SYS_munmap        215
#define SYS_mmap          222
#define SYS_getrandom     278
#define EXPECTED_MACHINE  "aarch64"
#define EXPECTED_MMAP_VA  0x40410000UL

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

static void puts_stdout(const char *s) {
    (void)syscall6(SYS_write, 1, (u64)s, c_strlen(s), 0, 0, 0);
}

static void fail(const char *msg, u64 code) {
    puts_stdout("init FAIL: ");
    puts_stdout(msg);
    puts_stdout("\n");
    (void)syscall6(SYS_exit_group, code, 0, 0, 0, 0, 0);
    for (;;) {}
}

/* Verify static .bss zeroing and .data initialization (volatile keeps RW PT_LOAD live) */
volatile u64 g_bss_check;
volatile u64 g_data_check = 0xDEADBEEFCAFEBABEULL;

void init_main(u64 *sp) {
    /* 1. Verify .bss zeroing & .data preservation by ELF64 loader */
    if (g_bss_check != 0) fail("bss", 1);
    if (g_data_check != 0xDEADBEEFCAFEBABEULL) fail("data", 2);

    /* 2. Verify Linux initial stack layout: argc, argv[], NULL, envp[], NULL, auxv[] */
    u64 argc = sp[0];
    if (argc != 1) fail("argc", 3);
    const char *argv0 = (const char *)sp[1];
    if (!argv0 || !c_streq(argv0, "/sbin/init")) fail("argv0", 4);
    if (sp[2] != 0) fail("argv_null", 5);
    if (sp[3] != 0) fail("envp_null", 6);
    u64 *aux = &sp[4];
    u64 pagesz = 0;
    u64 got_entry = 0;
    for (u64 i = 0; i < 16 && aux[i * 2] != AT_NULL; i++) {
        if (aux[i * 2] == AT_PAGESZ) pagesz = aux[i * 2 + 1];
        if (aux[i * 2] == AT_ENTRY)  got_entry = aux[i * 2 + 1];
    }
    if (pagesz != 4096 || got_entry == 0) fail("auxv", 7);

    /* 3. SYS_getpid */
    if (syscall6(SYS_getpid, 0, 0, 0, 0, 0, 0) != 1) fail("getpid", 8);

    /* 4. SYS_uname */
    struct utsname uts;
    if (syscall6(SYS_uname, (u64)&uts, 0, 0, 0, 0, 0) != 0) fail("uname", 9);
    if (!c_streq(uts.sysname, "DewOS")) fail("uname_sys", 10);
    if (!c_streq(uts.machine, EXPECTED_MACHINE)) fail("uname_mach", 11);

    /* 5. SYS_clock_gettime */
    struct timespec ts;
    ts.tv_sec = -1;
    ts.tv_nsec = -1;
    if (syscall6(SYS_clock_gettime, CLOCK_MONOTONIC, (u64)&ts, 0, 0, 0, 0) != 0) fail("clock", 12);
    if (ts.tv_sec < 0 || ts.tv_nsec < 0 || ts.tv_nsec >= 1000000000L) fail("clock_range", 13);

    /* 6. SYS_getrandom + odd-length canary check (no OOB overwrite past requested len) */
    u8 rnd[24];
    for (int i = 0; i < 24; i++) rnd[i] = 0xCC;
    if (syscall6(SYS_getrandom, (u64)rnd, 16, 0, 0, 0, 0) != 16) fail("getrandom", 14);
    u8 acc = 0;
    for (int i = 0; i < 16; i++) acc |= rnd[i];
    if (acc == 0) fail("getrandom_zero", 15);
    for (int i = 16; i < 24; i++) {
        if (rnd[i] != 0xCC) fail("getrandom_c16", 35);
    }
    for (u64 n = 1; n <= 7; n += 2) {
        for (int i = 0; i < 16; i++) rnd[i] = 0xCC;
        if (syscall6(SYS_getrandom, (u64)rnd, n, 0, 0, 0, 0) != (i64)n) fail("getrandom_odd", 36);
        for (u64 i = n; i < n + 8; i++) {
            if (rnd[i] != 0xCC) fail("getrandom_oob", 37);
        }
    }

    /* 7. SYS_pipe2 + write + read + close */
    u32 pfd[2] = { 99, 99 };
    if (syscall6(SYS_pipe2, (u64)pfd, 0, 0, 0, 0, 0) != 0) fail("pipe2", 16);
    if (pfd[0] < 3 || pfd[1] < 3 || pfd[0] == pfd[1]) fail("pipe_fds", 17);
    if (syscall6(SYS_write, pfd[1], (u64)"dewos-ipc", 9, 0, 0, 0) != 9) fail("pipe_wr", 18);
    char rbuf[16];
    for (int i = 0; i < 16; i++) rbuf[i] = 0;
    if (syscall6(SYS_read, pfd[0], (u64)rbuf, 9, 0, 0, 0) != 9) fail("pipe_rd", 19);
    if (!c_streq(rbuf, "dewos-ipc")) fail("pipe_cmp", 20);
    if (syscall6(SYS_close, pfd[0], 0, 0, 0, 0, 0) != 0) fail("pipe_cl0", 21);
    if (syscall6(SYS_close, pfd[1], 0, 0, 0, 0, 0) != 0) fail("pipe_cl1", 22);

    /* 8. SYS_openat + read + close on /etc/motd unpacked from CPIO initramfs */
    i64 mfd = syscall6(SYS_openat, (u64)AT_FDCWD, (u64)"/etc/motd", 0, 0, 0, 0);
    if (mfd < 3) fail("openat_motd", 23);
    char mbuf[32];
    for (int i = 0; i < 32; i++) mbuf[i] = 0;
    i64 nread = syscall6(SYS_read, (u64)mfd, (u64)mbuf, 19, 0, 0, 0);
    if (nread != 19 || !c_streq(mbuf, "DewOS initramfs ok\n")) fail("read_motd", 24);
    if (syscall6(SYS_close, (u64)mfd, 0, 0, 0, 0, 0) != 0) fail("close_motd", 25);

    /* 9. SYS_brk heap allocation & write */
    i64 brk0 = syscall6(SYS_brk, 0, 0, 0, 0, 0, 0);
    if (brk0 <= 0) fail("brk0", 26);
    i64 brk1 = syscall6(SYS_brk, (u64)brk0 + 4096, 0, 0, 0, 0, 0);
    if (brk1 != brk0 + 4096) fail("brk1", 27);
    volatile u64 *heap = (volatile u64 *)(u64)brk0;
    heap[0] = 0x123456789ABCDEF0ULL;
    if (heap[0] != 0x123456789ABCDEF0ULL) fail("brk_rw", 28);

    /* 10. 6-argument SYS_mmap + SYS_munmap (RW and PROT_READ zero-check) */
    i64 m = syscall6(SYS_mmap, EXPECTED_MMAP_VA, 4096, PROT_READ | PROT_WRITE,
                     MAP_PRIVATE | MAP_ANON, (u64)(-1L), 0);
    if (m != (i64)EXPECTED_MMAP_VA) fail("mmap", 29);
    if (syscall6(SYS_munmap, EXPECTED_MMAP_VA, 4096, 0, 0, 0, 0) != 0) fail("munmap", 30);

    i64 ro = syscall6(SYS_mmap, EXPECTED_MMAP_VA, 4096, PROT_READ,
                      MAP_PRIVATE | MAP_ANON, (u64)(-1L), 0);
    if (ro != (i64)EXPECTED_MMAP_VA) fail("mmap_ro", 38);
    const volatile u64 *ro_p = (const volatile u64 *)(u64)EXPECTED_MMAP_VA;
    u64 ro_or = 0;
    for (int i = 0; i < 512; i++) ro_or |= ro_p[i];
    if (ro_or != 0) fail("mmap_ro_nz", 39);
    if (syscall6(SYS_munmap, EXPECTED_MMAP_VA, 4096, 0, 0, 0, 0) != 0) fail("munmap_ro", 40);

    /* 11. Security hardening checks: W^X reject, kernel pointer -EFAULT, live unmapped-page #PF -> -EFAULT */
    if (syscall6(SYS_mmap, EXPECTED_MMAP_VA, 4096, PROT_READ | PROT_WRITE | 4 /* PROT_EXEC */,
                 MAP_PRIVATE | MAP_ANON, (u64)(-1L), 0) != -22) fail("wx_reject", 31);
    if (syscall6(SYS_uname, 0xFFFFFFFF80200000ULL, 0, 0, 0, 0, 0) != -14) fail("kptr_efault", 32);
#if defined(__x86_64__)
    /* EXPECTED_MMAP_VA was just munmapped (P=0): uaccess MUST catch #PF via live IDT + .dew_extable -> -EFAULT */
    if (syscall6(SYS_uname, EXPECTED_MMAP_VA, 0, 0, 0, 0, 0) != -14) fail("unmapped_efault", 33);
    if (syscall6(SYS_write, 1, EXPECTED_MMAP_VA, 8, 0, 0, 0) != -14) fail("unmapped_wr_efault", 34);
#endif

    puts_stdout("init: elf64+cpio+auxv+syscalls=ok\n");
    (void)syscall6(SYS_exit_group, 0, 0, 0, 0, 0, 0);
    for (;;) {}
}

/* Raw entry point: pass initial SP to init_main(u64 *sp) */
#if defined(__x86_64__)
__asm__(
    ".globl _start\n"
    "_start:\n"
    "  mov %rsp, %rdi\n"
    "  and $-16, %rsp\n"
    "  call init_main\n"
    "1: jmp 1b\n"
);
#elif defined(__riscv)
__asm__(
    ".globl _start\n"
    "_start:\n"
    "  mv a0, sp\n"
    "  andi sp, sp, -16\n"
    "  call init_main\n"
    "1: j 1b\n"
);
#elif defined(__aarch64__)
__asm__(
    ".globl _start\n"
    "_start:\n"
    "  mov x0, sp\n"
    "  mov x1, x0\n"
    "  and x1, x1, #-16\n"
    "  mov sp, x1\n"
    "  bl init_main\n"
    "1: b 1b\n"
);
#endif
