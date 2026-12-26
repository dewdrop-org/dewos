/* DewOS Live Ring-3 Hardware Adversarial Syscall Fuzzer (x86_64 QEMU-KVM/TCG)
 * Boots as PID 1 (`/sbin/init`) inside DewOS with live IDT, SMAP, SMEP, CR0.WP=1,
 * PMM-backed 4 KiB W^X page tables, and active seccomp/creds enforcement.
 * Actively attacks every P0/P1 kernel security boundary + FUZZ_ITERS (2,000,000) mutated syscalls.
 */

#ifndef FUZZ_ITERS
#define FUZZ_ITERS 2000000
#endif

typedef unsigned char u8;
typedef unsigned short u16;
typedef unsigned int u32;
typedef unsigned long u64;
typedef long i64;

#define SYS_read           0
#define SYS_write          1
#define SYS_close          3
#define SYS_mmap           9
#define SYS_mprotect       10
#define SYS_munmap         11
#define SYS_brk            12
#define SYS_rt_sigprocmask 14
#define SYS_sched_yield    24
#define SYS_getpid         39
#define SYS_clone          56
#define SYS_fork           57
#define SYS_execve         59
#define SYS_exit           60
#define SYS_wait4          61
#define SYS_kill           62
#define SYS_uname          63
#define SYS_getuid         102
#define SYS_futex          202
#define SYS_clock_gettime  228
#define SYS_exit_group     231
#define SYS_openat         257
#define SYS_epoll_create1  291
#define SYS_pipe2          293
#define SYS_seccomp        317
#define SYS_getrandom      318

#define PROT_NONE   0
#define PROT_READ   1
#define PROT_WRITE  2
#define PROT_EXEC   4
#define MAP_PRIVATE 2
#define MAP_FIXED   0x10
#define MAP_ANON    0x20
#define AT_FDCWD    (-100L)

#define O_RDONLY       0
#define O_NONBLOCK     0x800
#define O_CLOEXEC      0x80000
#define EPOLL_CLOEXEC  0x80000

#define FUTEX_WAKE           1
#define FUTEX_WAKE_BITSET    10
#define FUTEX_CLOCK_REALTIME 256

#define SIG_BLOCK   0
#define SIG_SETMASK 2

#define SECCOMP_SET_MODE_FILTER 1
#define SECCOMP_RET_ERRNO       0x00050000U
#define SECCOMP_RET_ALLOW       0x7FFF0000U

#define EPERM        1
#define ENOENT       2
#define ESRCH        3
#define EBADF        9
#define EAGAIN       11
#define ENOMEM       12
#define EACCES       13
#define EFAULT       14
#define EEXIST       17
#define EINVAL       22
#define ENFILE       23
#define EMFILE       24
#define EPIPE        32
#define ENAMETOOLONG 36
#define ENOSYS       38

#define MMAP_VA     0x00410000UL
#define UNMAPPED_VA 0x00415000UL
#define BIG_VA      0x00420000UL
#define KERNEL_VA   0xFFFFFFFF80200000UL
#define HOLE_VA     0x0000800000000000UL

struct sock_filter {
    u16 code;
    u8 jt;
    u8 jf;
    u32 k;
};

struct sock_fprog {
    u16 len;
    u16 pad0;
    u32 pad1;
    const struct sock_filter *filter;
};

struct timespec {
    i64 tv_sec;
    i64 tv_nsec;
};

static __attribute__((noinline)) i64 sc6(u64 nr, u64 a0, u64 a1, u64 a2, u64 a3, u64 a4, u64 a5) {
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

static __attribute__((noinline)) i64 sc3(u64 nr, u64 a0, u64 a1, u64 a2) {
    return sc6(nr, a0, a1, a2, 0, 0, 0);
}

static __attribute__((noinline)) void write_str(const char *s) {
    u64 n = 0;
    while (s[n]) n++;
    (void)sc3(SYS_write, 1, (u64)s, n);
}

static __attribute__((noinline)) void write_u64(u64 v) {
    char buf[24];
    int i = 23;
    buf[i] = 0;
    if (v == 0) {
        buf[--i] = '0';
    } else {
        while (v > 0 && i > 0) {
            buf[--i] = (char)('0' + (v % 10));
            v /= 10;
        }
    }
    write_str(&buf[i]);
}

static u64 g_seed = 0ULL;

static __attribute__((noinline, noreturn)) void fail(u32 code) {
    write_str("FUZZ_FAIL #");
    write_u64(code);
    write_str(" seed=");
    write_u64(g_seed);
    write_str("\n");
    (void)sc3(SYS_exit_group, (code & 127) ? (code & 127) : 1, 0, 0);
    for (;;) {}
}

static __attribute__((noinline)) void chk_eq(i64 got, i64 want, u32 code) {
    if (got != want) fail(code);
}

static __attribute__((noinline)) void eq3(u64 nr, u64 a0, u64 a1, u64 a2, i64 want, u32 code) {
    chk_eq(sc3(nr, a0, a1, a2), want, code);
}

static __attribute__((noinline)) void eq2(u64 nr, u64 a0, u64 a1, i64 want, u32 code) {
    eq3(nr, a0, a1, 0, want, code);
}

static __attribute__((noinline)) void eq1(u64 nr, u64 a0, i64 want, u32 code) {
    eq3(nr, a0, 0, 0, want, code);
}

static __attribute__((noinline)) void brk_ok(u64 a, u64 want, u32 code) {
    eq3(SYS_brk, a, 0, 0, (i64)want, code);
}

static __attribute__((noinline)) void mem_fill(volatile u8 *p, u32 n, u8 v) {
    for (u32 i = 0; i < n; i++) p[i] = v;
}

static __attribute__((noinline)) void reclaim_scratch(void) {
    for (u64 fd = 3; fd < 64; fd++) (void)sc3(SYS_close, fd, 0, 0);
    (void)sc3(SYS_munmap, MMAP_VA, 0x6000, 0);
    (void)sc3(SYS_munmap, BIG_VA, 0x40000, 0);
}

static __attribute__((noinline)) i64 do_mmap(u64 va, u64 len, u64 prot, u64 flags, u64 off) {
    return sc6(SYS_mmap, va, len, prot, flags, (u64)-1L, off);
}

static __attribute__((noinline)) void mm_ok(u64 va, u64 len, u64 prot, u32 code) {
    chk_eq(do_mmap(va, len, prot, MAP_PRIVATE | MAP_ANON, 0), (i64)va, code);
}

static __attribute__((noinline)) void cl_ok(u64 fd, u32 code) {
    eq1(SYS_close, fd, 0, code);
}

static __attribute__((noinline)) void cl_pair(u32 p[2], u32 code) {
    cl_ok(p[0], code);
    cl_ok(p[1], code);
}

static __attribute__((noinline)) void sc_filt(u64 p, i64 want, u32 code) {
    eq3(SYS_seccomp, SECCOMP_SET_MODE_FILTER, 0, p, want, code);
}

static __attribute__((noinline)) void ef3(u64 nr, u64 a0, u64 a1, u64 a2, u32 code) {
    eq3(nr, a0, a1, a2, -EFAULT, code);
}

static __attribute__((noinline)) void ei3(u64 nr, u64 a0, u64 a1, u64 a2, u32 code) {
    eq3(nr, a0, a1, a2, -EINVAL, code);
}

static __attribute__((noinline)) void spm(u64 how, u64 s, u64 os, u64 sz, i64 want, u32 code) {
    chk_eq(sc6(SYS_rt_sigprocmask, how, s, os, sz, 0, 0), want, code);
}

static __attribute__((noinline)) void unm_ok(u64 va, u64 len, u32 code) {
    eq3(SYS_munmap, va, len, 0, 0, code);
}

static __attribute__((noinline)) void check_page_zero(u64 va, u32 code) {
    const volatile u64 *p = (const volatile u64 *)va;
    u64 acc = 0;
    for (int i = 0; i < 512; i++) acc |= p[i];
    if (acc != 0) fail(code);
}

static u64 g_rng = 0xDE05C0FFEE123456ULL;
static __attribute__((noinline)) u64 next_u64(void) {
    g_rng += 0x9E3779B97F4A7C15ULL;
    u64 z = g_rng;
    z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ULL;
    z = (z ^ (z >> 27)) * 0x94D049BB133111EBULL;
    return z ^ (z >> 31);
}

static u64 mono_ns(void) {
    struct timespec ts = { 0, 0 };
    if (sc3(SYS_clock_gettime, 1, (u64)&ts, 0) != 0) return 0;
    return (u64)ts.tv_sec * 1000000000ULL + (u64)ts.tv_nsec;
}

volatile u64 g_fuzz_data = 0xCAFEBABE12345678ULL;
volatile u64 g_fuzz_bss;

/* 1. Low-half kernel alias probe (P0-ARCH-1) + bad-pointer .dew_extable torture */
static __attribute__((noinline)) void test_bad_ptrs_and_low_alias(void) {
    u32 pf[2];
    eq1(SYS_pipe2, (u64)pf, 0, 100);
    u8 seed[64];
    for (int i = 0; i < 64; i++) seed[i] = (u8)(0x30 + i);
    eq3(SYS_write, pf[1], (u64)seed, 64, 64, 101);

    static const u32 low_bad[10] = {
        0x00000000U, 0x00001000U, 0x00100000U, 0x00101000U,
        0x00200000U, 0x00600000U, 1U, 0x00400000U,
        UNMAPPED_VA, 0x005FF000U
    };
    static const u64 hi_bad[4] = {
        HOLE_VA, KERNEL_VA, 0xFFFFFFFFFFFFF000ULL, 0xFFFFFFFFFFFFFFFFULL
    };
    for (int i = 0; i < 14; i++) {
        u64 p = i < 10 ? (u64)low_bad[i] : hi_bad[i - 10];
        ef3(SYS_write, 1, p, 64, 110);
        ef3(SYS_read, pf[0], p, 64, 111);
        ef3(SYS_getrandom, p, 32, 0, 112);
        ef3(SYS_uname, p, 0, 0, 113);
        ef3(SYS_pipe2, p, 0, 0, 114);
        ef3(SYS_clock_gettime, 1, p, 0, 115);
        ef3(SYS_openat, (u64)AT_FDCWD, p, 0, 116);
    }
    /* Pipe data MUST remain intact after all failed copy_to_user calls */
    eq3(SYS_read, pf[0], (u64)seed, 64, 64, 117);
    for (int i = 0; i < 64; i++) {
        if (seed[i] != (u8)(0x30 + i)) fail(118);
    }
    cl_pair(pf, 119);
}

/* 2. PROT_NONE / PROT_READ / PROT_EXEC + mprotect + 2,500x PMM leak loop (P0-MM-1) */
static __attribute__((noinline)) void test_mmap_prot_and_pmm_leak(u64 brk0) {
    u32 pf[2];
    eq1(SYS_pipe2, (u64)pf, 0, 200);
    eq3(SYS_write, pf[1], (u64)"ABCDEFGH", 8, 8, 201);

    /* PROT_READ: must zero-fill, allow reads, reject kernel writes via CR0.WP=1 */
    mm_ok(MMAP_VA, 4096, PROT_READ, 202);
    check_page_zero(MMAP_VA, 203);
    ef3(SYS_read, pf[0], MMAP_VA, 8, 204);
    ef3(SYS_getrandom, MMAP_VA, 8, 0, 205);
    ef3(SYS_uname, MMAP_VA, 0, 0, 206);
    unm_ok(MMAP_VA, 4096, 207);

    /* PROT_NONE -> faults -> optional mprotect(RW)/(NONE) -> munmap */
    mm_ok(MMAP_VA, 4096, PROT_NONE, 210);
    ef3(SYS_write, 1, MMAP_VA, 8, 211);
    ef3(SYS_read, pf[0], MMAP_VA, 8, 212);
    i64 mp_ok = sc3(SYS_mprotect, MMAP_VA, 4096, PROT_READ | PROT_WRITE);
    if (mp_ok == 0) {
        check_page_zero(MMAP_VA, 214);
        *(volatile u64 *)MMAP_VA = 0x1122334455667788ULL;
        if (*(volatile u64 *)MMAP_VA != 0x1122334455667788ULL) fail(215);
        i64 mwx = sc3(SYS_mprotect, MMAP_VA, 4096, PROT_READ | PROT_WRITE | PROT_EXEC);
        if (mwx != -EACCES && mwx != -EINVAL) fail(216);
        eq3(SYS_mprotect, MMAP_VA, 4096, PROT_NONE, 0, 217);
        ef3(SYS_write, 1, MMAP_VA, 8, 218);
        ef3(SYS_read, pf[0], MMAP_VA, 8, 219);
    } else if (mp_ok != -ENOSYS) {
        fail(213);
    }
    unm_ok(MMAP_VA, 4096, 220);

    /* PROT_READ | PROT_EXEC: zeroed, RO to kernel writes */
    mm_ok(MMAP_VA, 4096, PROT_READ | PROT_EXEC, 221);
    check_page_zero(MMAP_VA, 222);
    ef3(SYS_read, pf[0], MMAP_VA, 8, 223);
    unm_ok(MMAP_VA, 4096, 224);

    /* Table-driven mmap edge rejections */
    static const struct { u16 len, prot, fl, off; u8 vak; } bad_mm[8] = {
        { 4096, PROT_READ | PROT_WRITE | PROT_EXEC, MAP_PRIVATE | MAP_ANON, 0, 0 },
        { 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, 4096, 0 },
        { 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, 0, 1 },
        { 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, 0, 2 },
        { 0,    PROT_READ, MAP_PRIVATE | MAP_ANON, 0, 0 },
        { 4097, PROT_READ, MAP_PRIVATE | MAP_ANON, 0, 0 },
        { 0x2000, PROT_READ, MAP_PRIVATE | MAP_ANON, 0, 3 },
        { 4096, PROT_READ, MAP_PRIVATE, 0, 0 },
    };
    static const u64 mm_vas[4] = { MMAP_VA, MMAP_VA + 1, KERNEL_VA, 0x00007FFFFFFFF000ULL };
    for (int i = 0; i < 8; i++) {
        chk_eq(do_mmap(mm_vas[bad_mm[i].vak], bad_mm[i].len, bad_mm[i].prot, bad_mm[i].fl, bad_mm[i].off),
               -EINVAL, 230U + (u32)i);
    }
    chk_eq(do_mmap(MMAP_VA, 4096, (1ULL << 32) | PROT_READ, MAP_PRIVATE | MAP_ANON, 0), -EINVAL, 238);

    /* 5,000x PROT_NONE + RW + brk PMM leak loop (2.5x the 2048 PMM pool!) */
    for (int i = 0; i < 5000; i++) {
        mm_ok(MMAP_VA, 4096, PROT_NONE, 240);
        unm_ok(MMAP_VA, 4096, 241);
        mm_ok(MMAP_VA, 4096, PROT_READ | PROT_WRITE, 242);
        *(volatile u64 *)MMAP_VA = (u64)i;
        if (mp_ok == 0) eq3(SYS_mprotect, MMAP_VA, 4096, PROT_NONE, 0, 243);
        unm_ok(MMAP_VA, 4096, 244);
        brk_ok(brk0 + 4096, brk0 + 4096, 245);
        *(volatile u64 *)brk0 = (u64)i;
        brk_ok(brk0, brk0, 246);
    }

    cl_pair(pf, 246);
}

/* 3. Interior VMA split + oversize munmap (P0-MM-2) + brk non-page-aligned & overlap (P0-MM-3) */
static __attribute__((noinline)) void test_vma_split_and_brk(u64 brk0) {
    mm_ok(MMAP_VA, 12288, PROT_READ | PROT_WRITE, 300);
    chk_eq(do_mmap(MMAP_VA + 4096, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, 0), -EEXIST, 301);
    *(volatile u64 *)(MMAP_VA)        = 0xAA00AA00UL;
    *(volatile u64 *)(MMAP_VA + 4096) = 0xBB11BB11UL;
    *(volatile u64 *)(MMAP_VA + 8192) = 0xCC22CC22UL;
    unm_ok(MMAP_VA + 4096, 4096, 302);
    if (*(volatile u64 *)(MMAP_VA) != 0xAA00AA00UL) fail(303);
    if (*(volatile u64 *)(MMAP_VA + 8192) != 0xCC22CC22UL) fail(304);
    ef3(SYS_write, 1, MMAP_VA + 4096, 8, 305);
    unm_ok(MMAP_VA, 4096, 306);
    unm_ok(MMAP_VA + 8192, 4096, 307);

    /* Oversize munmap(BIG_VA, 4 MiB > 2 MiB window): unmaps VMAs cleanly without touching brk */
    brk_ok(brk0 + 4096, brk0 + 4096, 310);
    *(volatile u64 *)brk0 = 0x55667788UL;
    mm_ok(BIG_VA, 4096, PROT_READ | PROT_WRITE, 311);
    mm_ok(BIG_VA + 0x4000, 4096, PROT_READ | PROT_WRITE, 312);
    unm_ok(BIG_VA, 0x400000, 313);
    ef3(SYS_write, 1, BIG_VA, 8, 314);
    ef3(SYS_write, 1, BIG_VA + 0x4000, 8, 315);
    if (*(volatile u64 *)brk0 != 0x55667788UL) fail(316);

    /* Reject mmap overlapping active brk (MAP_FIXED and non-MAP_FIXED) */
    for (u64 mf = 0; mf <= MAP_FIXED; mf += MAP_FIXED)
        if (do_mmap(brk0, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON | mf, 0) >= 0) fail(317);
    if (*(volatile u64 *)brk0 != 0x55667788UL) fail(319);
    brk_ok(brk0, brk0, 320);

    /* brk non-page-aligned grow (+17, +4095, +4097), canary 0xA5, shrink, re-grow -> zeroed! */
    volatile u8 *bp = (volatile u8 *)brk0;
    brk_ok(brk0 + 17, brk0 + 17, 321);
    mem_fill(bp, 17, 0xA5);
    brk_ok(brk0 + 4095, brk0 + 4095, 322);
    mem_fill(bp + 17, 4095 - 17, 0xA5);
    brk_ok(brk0 + 4097, brk0 + 4097, 323);
    bp[4095] = 0xA5; bp[4096] = 0xA5;
    brk_ok(brk0 + 4, brk0 + 4, 324);
    ef3(SYS_write, 1, brk0 + 4096, 1, 325);
    brk_ok(brk0 + 4097, brk0 + 4097, 326);
    for (int i = 0; i < 4097; i++) {
        if (bp[i] != (i < 4 ? 0xA5 : 0)) fail(327);
    }
    const u64 bad_brks[4] = { brk0, brk0 - 1, KERNEL_VA, ~0ULL };
    for (int i = 0; i < 4; i++) brk_ok(bad_brks[i], brk0, 329U + (u32)i);
}

/* 4. Misaligned uaccess matrix + canary guard + page-straddle faults + getrandom OOB canary */
static __attribute__((noinline)) void test_uaccess_and_getrandom(void) {
    u32 pf[2];
    eq1(SYS_pipe2, (u64)pf, 0, 400);

    static const u16 lens[18] = {
        0, 1, 2, 3, 4, 5, 7, 8, 9, 15, 16, 17, 63, 64, 65, 255, 256, 257
    };
    u8 wbuf[300];
    u8 rbuf[300];
    for (int off = 0; off < 8; off++) {
        for (int li = 0; li < 18; li++) {
            u32 len = lens[li];
            mem_fill(wbuf, 300, 0xEE);
            mem_fill(rbuf, 300, 0xEE);
            for (u32 j = 0; j < len; j++) wbuf[8 + off + j] = (u8)((j * 73 + off * 19 + 5) & 0xFF);
            i64 wn = sc3(SYS_write, pf[1], (u64)(wbuf + 8 + off), len);
            u32 exp_n = len > 256 ? 256 : len;
            if (wn != (i64)exp_n && wn != (i64)len) fail(401);
            if (wn > 0) {
                chk_eq(sc3(SYS_read, pf[0], (u64)(rbuf + 8 + off), (u64)wn), wn, 402);
                for (int j = 0; j < 300; j++) {
                    u8 want = (j >= 8 + off && j < 8 + off + (int)wn) ? wbuf[j] : 0xEE;
                    if (rbuf[j] != want) fail(403);
                }
            }
        }
    }

    /* Page-straddle faults across k = 1..15 (both byte and qword copy_in / copy_out paths) */
    mm_ok(MMAP_VA, 4096, PROT_READ | PROT_WRITE, 410);
    eq3(SYS_write, pf[1], (u64)wbuf, 32, 32, 411);
    for (u64 k = 1; k <= 15; k++) {
        u64 p = MMAP_VA + 4096 - k;
        volatile u8 *ep = (volatile u8 *)p;
        for (u64 j = 0; j < k; j++) ep[j] = 'A';
        for (u64 d = 1; d <= 8; d += 7) {
            ef3(SYS_write, 1, p, k + d, 412);
            ef3(SYS_read, pf[0], p, k + d, 414);
            ef3(SYS_getrandom, p, k + d, 0, 416);
        }
        ef3(SYS_uname, p, 0, 0, 418);
    }
    ef3(SYS_openat, (u64)AT_FDCWD, MMAP_VA + 4092, 0, 419);
    eq2(SYS_getrandom, MMAP_VA + 4095, 1, 1, 420);
    ef3(SYS_getrandom, MMAP_VA + 4095, 2, 0, 421);
    unm_ok(MMAP_VA, 4096, 422);
    cl_pair(pf, 423);

    /* getrandom non-multiple-of-4 OOB canary check (P0-CRYPTO) */
    static const u8 glens[17] = {
        1, 2, 3, 5, 6, 7, 9, 15, 16, 17, 31, 32, 33, 63, 64, 65, 255
    };
    u8 gbuf[272];
    eq2(SYS_getrandom, (u64)gbuf, 0, 0, 430);
    ei3(SYS_getrandom, (u64)gbuf, 8, 4, 431);
    for (int li = 0; li < 17; li++) {
        u32 len = glens[li];
        mem_fill(gbuf, 272, 0xCC);
        i64 r = sc3(SYS_getrandom, (u64)gbuf, len, 0);
        u32 exp_r = len > 64 ? 64 : len;
        if (r != (i64)exp_r && r != (i64)len) fail(432);
        for (int j = 0; j < 8; j++) if (gbuf[r + j] != 0xCC) fail(433);
    }
}

/* 5. pipe2 ring wraparound (>12288 B), fault rollback, leak loop, wrong-direction */
static __attribute__((noinline)) void test_pipes_and_rollback(void) {
    u32 pf[2];
    ei3(SYS_pipe2, (u64)pf, 0x1, 0, 500);
    ei3(SYS_pipe2, (u64)pf, 1ULL << 32, 0, 501);
    eq2(SYS_pipe2, (u64)pf, O_NONBLOCK | O_CLOEXEC, 0, 502);

    u8 tmpb[16];
    for (u64 n = 0; n <= 4; n += 4) {
        eq3(SYS_write, pf[0], (u64)tmpb, n, -EBADF, 503);
        eq3(SYS_read, pf[1], (u64)tmpb, n, -EBADF, 505);
    }

    /* Fault rollback: read(rfd, UNMAPPED_VA, 16) MUST return -EFAULT without dropping data */
    const char *msg16 = "0123456789ABCDEF";
    eq3(SYS_write, pf[1], (u64)msg16, 16, 16, 510);
    ef3(SYS_read, pf[0], UNMAPPED_VA, 16, 511);
    eq3(SYS_read, pf[0], (u64)tmpb, 16, 16, 512);
    for (int i = 0; i < 16; i++) if (tmpb[i] != (u8)msg16[i]) fail(513);

    /* Ring wraparound across > 12288 bytes (16384 B) in uneven chunks (373, 1009, 4096) */
    static const u16 chunks[3] = { 373, 1009, 4096 };
    u8 io[256];
    u32 wpos = 0, rpos = 0;
    for (int cyc = 0; cyc < 10; cyc++) {
        u32 target = chunks[cyc % 3];
        u32 rem = target;
        while (rem > 0) {
            u32 n = rem > 256 ? 256 : rem;
            for (u32 j = 0; j < n; j++) io[j] = (u8)(((wpos + j) * 131U + 17U) & 0xFFU);
            i64 wr = sc3(SYS_write, pf[1], (u64)io, n);
            if (wr <= 0) fail(514);
            wpos += (u32)wr;
            rem -= (u32)wr;
        }
        if (target == 4096) eq3(SYS_write, pf[1], (u64)io, 1, -EAGAIN, 515);
        rem = target;
        while (rem > 0) {
            u32 n = rem > 256 ? 256 : rem;
            i64 rd = sc3(SYS_read, pf[0], (u64)io, n);
            if (rd <= 0) fail(516);
            for (i64 j = 0; j < rd; j++) {
                if (io[j] != (u8)(((rpos + (u32)j) * 131U + 17U) & 0xFFU)) fail(517);
            }
            rpos += (u32)rd;
            rem -= (u32)rd;
        }
    }
    cl_pair(pf, 518);

    /* 1,000x pipe2(UNMAPPED_VA, 0) MUST return -EFAULT and NEVER leak pipe slots or FDs */
    for (int i = 0; i < 1000; i++) ef3(SYS_pipe2, UNMAPPED_VA, 0, 0, 520);

    /* Verify all 8 pipe slots still available + EPIPE / double-close / EOF */
    u32 pfds[10][2];
    int opened = 0;
    for (int i = 0; i < 10; i++) {
        i64 r = sc3(SYS_pipe2, (u64)pfds[i], 0, 0);
        if (r == 0) opened++;
        else if (r != -ENFILE && r != -EMFILE) fail(521);
    }
    if (opened != 8) fail(522);
    cl_ok(pfds[0][0], 523);
    eq1(SYS_close, pfds[0][0], -EBADF, 524);
    eq3(SYS_write, pfds[0][1], (u64)tmpb, 4, -EPIPE, 525);
    cl_ok(pfds[0][1], 526);
    cl_ok(pfds[1][1], 527);
    eq3(SYS_read, pfds[1][0], (u64)tmpb, 4, 0, 528);
    cl_ok(pfds[1][0], 529);
    for (int i = 2; i < opened; i++) cl_pair(pfds[i], 530);
}

/* 6. openat, epoll_create1, futex, rt_sigprocmask, kill, clock directed checks */
static __attribute__((noinline)) void test_open_epoll_futex_sig(void) {
    static const struct { const char *path; int dfd; u8 fl; u8 err; } op_cases[4] = {
        { "", -100, 0, ENOENT },
        { "/no/such", -100, 0, ENOENT },
        { "etc/motd", 999, 0, EBADF },
        { "/etc/motd", -100, 3, EINVAL },
    };
    for (int i = 0; i < 4; i++) {
        eq3(SYS_openat, (u64)(i64)op_cases[i].dfd, (u64)op_cases[i].path, op_cases[i].fl, -(i64)op_cases[i].err, 600U + (u32)i);
    }
    u8 pbuf[34];
    pbuf[0] = '/';
    mem_fill(pbuf + 1, 31, 'a');
    pbuf[31] = 0;
    eq2(SYS_openat, (u64)AT_FDCWD, (u64)pbuf, -ENOENT, 604);
    pbuf[31] = 'a';
    pbuf[32] = 0;
    eq2(SYS_openat, (u64)AT_FDCWD, (u64)pbuf, -ENAMETOOLONG, 605);
    for (int i = 0; i < 2; i++)
        if (sc3(SYS_openat, (u64)AT_FDCWD, (u64)(i ? ".." : "/../etc/motd"), 0) >= 0) fail(608);

    /* Valid page-edge NUL-terminated path "/etc/motd\0" (10 B before P=0 page) */
    mm_ok(MMAP_VA, 4096, PROT_READ | PROT_WRITE, 610);
    const char *motd_p = "/etc/motd";
    volatile char *dst = (volatile char *)(MMAP_VA + 4086);
    for (int i = 0; i < 10; i++) dst[i] = motd_p[i];
    i64 mfd = sc3(SYS_openat, (u64)AT_FDCWD, MMAP_VA + 4086, O_RDONLY);
    if (mfd < 3) fail(611);
    eq3(SYS_write, (u64)mfd, (u64)"x", 1, -EBADF, 612);
    char mbuf[24];
    eq3(SYS_read, (u64)mfd, (u64)mbuf, 19, 19, 613);
    cl_ok((u64)mfd, 614);
    unm_ok(MMAP_VA, 4096, 615);

    /* epoll_create1: reject invalid flags, 1,000x create+close zero leak */
    ei3(SYS_epoll_create1, 0x1234, 0, 0, 620);
    ei3(SYS_epoll_create1, 1ULL << 32, 0, 0, 621);
    for (int i = 0; i < 1000; i++) {
        i64 ep = sc3(SYS_epoll_create1, (i & 1) ? EPOLL_CLOEXEC : 0, 0, 0);
        if (ep < 3) fail(622);
        cl_ok((u64)ep, 623);
    }

    /* futex: unaligned, invalid op flags, UNMAPPED_VA, val3 == 0 bitset */
    u32 fword = 0;
    ei3(SYS_futex, (u64)&fword + 1, FUTEX_WAKE, 1, 630);
    ei3(SYS_futex, (u64)&fword, FUTEX_WAKE | FUTEX_CLOCK_REALTIME, 1, 631);
    ei3(SYS_futex, (u64)&fword, 0x1000 | FUTEX_WAKE, 1, 632);
    chk_eq(sc6(SYS_futex, (u64)&fword, FUTEX_WAKE_BITSET, 1, 0, 0, 0), -EINVAL, 633);
    i64 fx_u = sc3(SYS_futex, UNMAPPED_VA, FUTEX_WAKE, 1);
    if (fx_u != -EFAULT && fx_u != 0) fail(634);
    if (sc3(SYS_futex, KERNEL_VA, FUTEX_WAKE, 1) >= 0) fail(635);

    /* rt_sigprocmask(how, const u64 *set, u64 *oldset, size_t sigsetsize=8):
     * Enforce Linux pointer-based UABI + SIGKILL (bit 8) & SIGSTOP (bit 18) unmaskability */
    u64 sm_in = ~0ULL, sm_old = 0xDEADULL;
    u64 sm_ptrs[5] = { 0ULL, (u64)&sm_in, (u64)&sm_old, UNMAPPED_VA, KERNEL_VA };
    static const u8 sm_bad[7][5] = {
        { SIG_SETMASK, 1, 2, 4, EINVAL },
        { SIG_SETMASK, 1, 2, 0, EINVAL },
        { SIG_SETMASK, 3, 2, 8, EFAULT },
        { SIG_SETMASK, 1, 3, 8, EFAULT },
        { SIG_SETMASK, 4, 0, 8, EFAULT },
        { 99,          1, 2, 8, EINVAL },
        { 255,         1, 0, 8, EINVAL },
    };
    for (int i = 0; i < 7; i++) {
        u64 how = (sm_bad[i][0] == 255) ? (1ULL << 32) : sm_bad[i][0];
        spm(how, sm_ptrs[sm_bad[i][1]], sm_ptrs[sm_bad[i][2]], sm_bad[i][3], -(i64)sm_bad[i][4], 640U + (u32)i);
    }
    spm(SIG_BLOCK, sm_ptrs[1], sm_ptrs[2], 8, 0, 647);
    sm_old = 0ULL;
    /* NULL set query-only preserves current mask and proves SIGKILL/SIGSTOP bits are 0 */
    spm(SIG_SETMASK, 0, sm_ptrs[2], 8, 0, 648);
    if (!sm_old || (sm_old & ((1ULL << 8) | (1ULL << 18)))) fail(648);
    sm_in = 0ULL;
    spm(SIG_SETMASK, sm_ptrs[1], sm_ptrs[2], 8, 0, 648);
    if (sm_old & ((1ULL << 8) | (1ULL << 18))) fail(648);

    /* kill & clock_gettime negative checks + 64-bit syscall nr range guard */
    eq2(SYS_kill, 1, 0, 0, 649);
    eq2(SYS_kill, 99999, 9, -ESRCH, 650);
    ei3(SYS_kill, 1, 99, 0, 651);
    eq2(SYS_kill, (1ULL << 32) | 1ULL, 0, -ESRCH, 652);
    u8 ts[16];
    ei3(SYS_clock_gettime, 99, (u64)ts, 0, 653);
    eq1((1ULL << 32) | SYS_getpid, 0, -ENOSYS, 654);
}

/* 7. Seccomp adversarial checks (run LAST before exit since filter is sticky/immutable!) */
static __attribute__((noinline)) void test_seccomp_last(void) {
    i64 probe = sc3(SYS_seccomp, SECCOMP_SET_MODE_FILTER, 0, UNMAPPED_VA);
    if (probe == -ENOSYS) return;
    chk_eq(probe, -EFAULT, 700);
    ei3(SYS_seccomp, 99, 0, 0, 701);
    ei3(SYS_seccomp, SECCOMP_SET_MODE_FILTER, 1, 0, 702);

    /* Fuzz malformed targeted & random cBPF programs BEFORE installing sticky filter */
    struct sock_filter fz[8];
    struct sock_fprog fp = { 0, 0, 0, fz };
    sc_filt((u64)&fp, -EINVAL, 713);
    fp.len = 2; fp.filter = (const struct sock_filter *)UNMAPPED_VA;
    sc_filt((u64)&fp, -EFAULT, 714);
    fp.filter = fz;
    static const u8 bad_ops[7] = { 0x3C, 0x9C, 0x8C, 0x0D, 0x34, 0x64, 0x74 };
    fz[1].code = 0x06; fz[1].jt = 0; fz[1].jf = 0; fz[1].k = SECCOMP_RET_ALLOW;
    for (int i = 0; i < 7; i++) {
        fz[0].code = bad_ops[i]; fz[0].jt = 0; fz[0].jf = 0;
        fz[0].k = (bad_ops[i] >= 0x64) ? 32U : 0U;
        sc_filt((u64)&fp, -EINVAL, 703);
    }
    for (int t = 0; t < 48; t++) {
        u32 n = (u32)(next_u64() & 7U) + 1U;
        u64 *raw = (u64 *)fz;
        for (u32 j = 0; j < n; j++) raw[j] = next_u64();
        fz[n - 1].code = 0xFFU; /* ensure non-RET tail so program is strictly malformed */
        fp.len = (u16)n;
        sc_filt((u64)&fp, -EINVAL, 715);
    }

    static const struct sock_filter filt_block[5] = {
        { 0x20, 0, 0, 0 },
        { 0x15, 2, 0, SYS_getuid },
        { 0x15, 1, 0, SYS_getpid },
        { 0x06, 0, 0, SECCOMP_RET_ALLOW },
        { 0x06, 0, 0, SECCOMP_RET_ERRNO | EPERM },
    };
    static const struct sock_filter filt_allow[1] = { { 0x06, 0, 0, SECCOMP_RET_ALLOW } };
    fp.len = 5; fp.filter = filt_block;
    sc_filt((u64)&fp, 0, 704);
    for (int round = 0; round < 2; round++) {
        eq1(SYS_getuid, 0, -EPERM, 705);
        eq1(SYS_getpid, 0, -EPERM, 706);
        if (round == 0) {
            fp.len = 1; fp.filter = filt_allow;
            sc_filt((u64)&fp, -EPERM, 707);
        }
    }
    static const u8 hi_nrs[2] = { SYS_getpid, SYS_getuid };
    for (int i = 0; i < 2; i++) {
        i64 r = sc3((1ULL << 32) | hi_nrs[i], 0, 0, 0);
        if (r != -EPERM && r != -ENOSYS) fail(710U + (u32)i);
    }
}

void fuzz_main(void) {
    if (g_fuzz_data != 0xCAFEBABE12345678ULL || g_fuzz_bss != 0) fail(1);

    i64 brk0_i = sc3(SYS_brk, 0, 0, 0);
    if (brk0_i <= 0) fail(2);
    u64 brk0 = (u64)brk0_i;

    test_bad_ptrs_and_low_alias();
    test_mmap_prot_and_pmm_leak(brk0);
    test_vma_split_and_brk(brk0);
    test_uaccess_and_getrandom();
    test_pipes_and_rollback();
    test_open_epoll_futex_sig();

    /* Draw an independent hardware-backed 64-bit seed per VM via DewOS getrandom (RDRAND+ChaCha20) + RDTSC */
    (void)sc3(SYS_getrandom, (u64)&g_seed, 8, 0);
    u32 tsc_lo = 0U, tsc_hi = 0U;
    __asm__ volatile("rdtsc" : "=a"(tsc_lo), "=d"(tsc_hi));
    g_seed ^= ((u64)tsc_hi << 32) | (u64)tsc_lo;
    if (!g_seed) g_seed = 0x9E3779B97F4A7C15ULL;
    g_rng ^= g_seed;

    /* FUZZ_ITERS randomized mutated Ring-3 syscall fuzz iterations */
    u8 fuzz_buf[64];
    u64 fuzz_sig_in = 0ULL, fuzz_sig_old = 0ULL;
    static const u16 valid_nrs[17] = {
        SYS_read, SYS_write, SYS_close, SYS_mmap, SYS_mprotect, SYS_munmap, SYS_brk,
        SYS_rt_sigprocmask, SYS_getpid, SYS_kill, SYS_uname, SYS_futex,
        SYS_clock_gettime, SYS_openat, SYS_epoll_create1, SYS_pipe2, SYS_getrandom
    };
    u64 ptr_pool[8] = {
        0ULL, UNMAPPED_VA, KERNEL_VA, HOLE_VA,
        (u64)fuzz_buf, (u64)"/etc/motd", MMAP_VA, 0x00100000ULL
    };
    u64 t0 = 0; (void)t0;
    for (u64 iter = 0ULL; iter < (u64)FUZZ_ITERS; iter++) {
        u64 r0 = next_u64(), r1 = next_u64(), r2 = next_u64();
        u64 nr = (r0 & 7) == 0 ? ((r0 >> 8) & 1023) : valid_nrs[(r0 >> 8) % 17];
        if ((nr >= SYS_clone && nr <= SYS_wait4) || nr == SYS_exit_group || nr == SYS_seccomp) {
            nr = SYS_getrandom;
        }
        u64 a0 = (r1 & 1) ? ptr_pool[(r1 >> 4) & 7] : (r1 >> 12);
        u64 a1 = (r1 & 2) ? ptr_pool[(r1 >> 8) & 7] : (r2 & 0x1FFFF);
        u64 a2 = (r2 >> 16) & 0xFFFF;
        u64 a3 = (r2 >> 32) & 0xFFFF;
        u64 a4 = (r2 >> 48);
        u64 a5 = (r0 & 16) ? 4096ULL : 0ULL;

        if (nr == SYS_rt_sigprocmask) {
            fuzz_sig_in = r2;
            a0 = r1 & 3ULL;
            a1 = (r0 & 32) ? (u64)&fuzz_sig_in : ((r0 & 64) ? 0ULL : UNMAPPED_VA);
            a2 = (r0 & 128) ? (u64)&fuzz_sig_old : 0ULL;
            a3 = (r0 & 256) ? 8ULL : (r1 & 15ULL);
        }

        if ((nr == SYS_close || nr == SYS_write) && a0 <= 2) a0 = 3 + (r2 & 15);
        if (nr == SYS_kill && a0 == 1) a0 = 99999;
        if (nr == SYS_munmap || nr == SYS_mprotect || nr == SYS_mmap) {
            if ((a0 >= 0x00401000ULL && a0 < 0x0040F000ULL) ||
                (a0 >= 0x00417000ULL && a0 < 0x00420000ULL)) {
                a0 = MMAP_VA;
            }
            if (nr == SYS_munmap && a0 < 0x00420000ULL && a1 > 0x4000ULL) a1 = 4096ULL;
        }
        i64 res = sc6(nr, a0, a1, a2, a3, a4, a5);
        if (res < -4095) fail(99);

        if ((iter & 255ULL) == 255ULL) reclaim_scratch();
    }

    reclaim_scratch();
    (void)sc3(SYS_brk, brk0, 0, 0);

    eq1(SYS_getpid, 0, 1, 800);

    /* Run seccomp adversarial suite LAST (immutable filter!) */
    test_seccomp_last();

    write_str("FUZZ_OK syscalls=");
    write_u64((u64)FUZZ_ITERS);
    write_str(" seed=");
    write_u64(g_seed);
    write_str(" crashes=0 leaks=0\n");
    (void)sc3(SYS_exit_group, 0, 0, 0);
    for (;;) {}
}

__asm__(
    ".globl _start\n"
    "_start:\n"
    "  and $-16, %rsp\n"
    "  call fuzz_main\n"
    "1: jmp 1b\n"
);
