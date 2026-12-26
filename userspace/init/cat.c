/* DewOS Standalone Static ELF64 `/bin/cat`
 * Zero-libc POSIX file & stdin-to-stdout cat utility for x86_64, riscv64, and aarch64.
 */

typedef unsigned char u8;
typedef unsigned long u64;
typedef long i64;

#define AT_FDCWD (-100L)

#if defined(__x86_64__)
#define SYS_read       0
#define SYS_write      1
#define SYS_close      3
#define SYS_exit_group 231
#define SYS_openat     257

static inline i64 syscall4(u64 nr, u64 a0, u64 a1, u64 a2, u64 a3) {
    i64 ret;
    register u64 r10 __asm__("r10") = a3;
    __asm__ volatile(
        "syscall"
        : "=a"(ret)
        : "a"(nr), "D"(a0), "S"(a1), "d"(a2), "r"(r10)
        : "rcx", "r11", "memory"
    );
    return ret;
}
#elif defined(__riscv)
#define SYS_openat     56
#define SYS_close      57
#define SYS_read       63
#define SYS_write      64
#define SYS_exit_group 94

static inline i64 syscall4(u64 nr, u64 a0, u64 a1, u64 a2, u64 a3) {
    register u64 x0 __asm__("a0") = a0;
    register u64 x1 __asm__("a1") = a1;
    register u64 x2 __asm__("a2") = a2;
    register u64 x3 __asm__("a3") = a3;
    register u64 x7 __asm__("a7") = nr;
    __asm__ volatile(
        "ecall"
        : "+r"(x0)
        : "r"(x1), "r"(x2), "r"(x3), "r"(x7)
        : "memory"
    );
    return (i64)x0;
}
#elif defined(__aarch64__)
#define SYS_openat     56
#define SYS_close      57
#define SYS_read       63
#define SYS_write      64
#define SYS_exit_group 94

static inline i64 syscall4(u64 nr, u64 a0, u64 a1, u64 a2, u64 a3) {
    register u64 x0 __asm__("x0") = a0;
    register u64 x1 __asm__("x1") = a1;
    register u64 x2 __asm__("x2") = a2;
    register u64 x3 __asm__("x3") = a3;
    register u64 x8 __asm__("x8") = nr;
    __asm__ volatile(
        "svc #0"
        : "+r"(x0)
        : "r"(x1), "r"(x2), "r"(x3), "r"(x8)
        : "memory"
    );
    return (i64)x0;
}
#else
#error "Unsupported architecture"
#endif

static int cat_stream_fd(u64 fd) {
    u8 buf[128];
    for (;;) {
        i64 n = syscall4(SYS_read, fd, (u64)buf, sizeof(buf), 0);
        if (n <= 0) {
            return 0;
        }
        i64 off = 0;
        while (off < n) {
            i64 w = syscall4(SYS_write, 1, (u64)(buf + off), (u64)(n - off), 0);
            if (w <= 0) {
                return 1;
            }
            off += w;
        }
    }
}

void cat_main(u64 *sp) {
    u64 argc = sp ? sp[0] : 0;
    if (argc >= 2 && sp[2] != 0) {
        for (u64 i = 1; i < argc; i++) {
            const char *path = (const char *)sp[1 + i];
            if (!path) {
                break;
            }
            i64 fd = syscall4(SYS_openat, (u64)AT_FDCWD, (u64)path, 0, 0);
            if (fd < 0) {
                (void)syscall4(SYS_exit_group, 1, 0, 0, 0);
                for (;;) {}
            }
            int rc = cat_stream_fd((u64)fd);
            (void)syscall4(SYS_close, (u64)fd, 0, 0, 0);
            if (rc != 0) {
                (void)syscall4(SYS_exit_group, 1, 0, 0, 0);
                for (;;) {}
            }
        }
        (void)syscall4(SYS_exit_group, 0, 0, 0, 0);
        for (;;) {}
    }
    int rc = cat_stream_fd(0);
    (void)syscall4(SYS_exit_group, (u64)rc, 0, 0, 0);
    for (;;) {}
}

#if defined(__x86_64__)
__asm__(
    ".globl _start\n"
    "_start:\n"
    "  mov %rsp, %rdi\n"
    "  and $-16, %rsp\n"
    "  call cat_main\n"
    "1: jmp 1b\n"
);
#elif defined(__riscv)
__asm__(
    ".globl _start\n"
    "_start:\n"
    "  mv a0, sp\n"
    "  andi sp, sp, -16\n"
    "  call cat_main\n"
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
    "  bl cat_main\n"
    "1: b 1b\n"
);
#endif
