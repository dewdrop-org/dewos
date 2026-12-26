/* DewOS Standalone Static ELF64 `/bin/wc`
 * Zero-libc POSIX byte & newline counter for x86_64, riscv64, and aarch64.
 */

typedef unsigned char u8;
typedef unsigned long u64;
typedef long i64;

#if defined(__x86_64__)
#define SYS_read       0
#define SYS_write      1
#define SYS_exit_group 231

static inline i64 syscall3(u64 nr, u64 a0, u64 a1, u64 a2) {
    i64 ret;
    __asm__ volatile(
        "syscall"
        : "=a"(ret)
        : "a"(nr), "D"(a0), "S"(a1), "d"(a2)
        : "rcx", "r11", "memory"
    );
    return ret;
}
#elif defined(__riscv)
#define SYS_read       63
#define SYS_write      64
#define SYS_exit_group 94

static inline i64 syscall3(u64 nr, u64 a0, u64 a1, u64 a2) {
    register u64 x0 __asm__("a0") = a0;
    register u64 x1 __asm__("a1") = a1;
    register u64 x2 __asm__("a2") = a2;
    register u64 x7 __asm__("a7") = nr;
    __asm__ volatile(
        "ecall"
        : "+r"(x0)
        : "r"(x1), "r"(x2), "r"(x7)
        : "memory"
    );
    return (i64)x0;
}
#elif defined(__aarch64__)
#define SYS_read       63
#define SYS_write      64
#define SYS_exit_group 94

static inline i64 syscall3(u64 nr, u64 a0, u64 a1, u64 a2) {
    register u64 x0 __asm__("x0") = a0;
    register u64 x1 __asm__("x1") = a1;
    register u64 x2 __asm__("x2") = a2;
    register u64 x8 __asm__("x8") = nr;
    __asm__ volatile(
        "svc #0"
        : "+r"(x0)
        : "r"(x1), "r"(x2), "r"(x8)
        : "memory"
    );
    return (i64)x0;
}
#else
#error "Unsupported architecture"
#endif

static u64 append_str(char *dst, u64 pos, const char *s) {
    while (*s) {
        dst[pos++] = *s++;
    }
    return pos;
}

static u64 append_u64(char *dst, u64 pos, u64 v) {
    char tmp[24];
    u64 n = 0;
    if (v == 0) {
        dst[pos++] = '0';
        return pos;
    }
    while (v > 0) {
        tmp[n++] = (char)('0' + (v % 10));
        v /= 10;
    }
    while (n > 0) {
        dst[pos++] = tmp[--n];
    }
    return pos;
}

void wc_main(void) {
    u8 buf[128];
    u64 bytes = 0;
    u64 lines = 0;

    for (;;) {
        i64 n = syscall3(SYS_read, 0, (u64)buf, sizeof(buf));
        if (n <= 0) {
            break;
        }
        bytes += (u64)n;
        for (i64 i = 0; i < n; i++) {
            if (buf[i] == (u8)'\n') {
                lines++;
            }
        }
    }

    char out[64];
    u64 pos = 0;
    pos = append_str(out, pos, "wc: bytes=");
    pos = append_u64(out, pos, bytes);
    pos = append_str(out, pos, " lines=");
    pos = append_u64(out, pos, lines);
    out[pos++] = '\n';

    (void)syscall3(SYS_write, 1, (u64)out, pos);
    (void)syscall3(SYS_exit_group, 0, 0, 0);
    for (;;) {}
}

#if defined(__x86_64__)
__asm__(
    ".globl _start\n"
    "_start:\n"
    "  and $-16, %rsp\n"
    "  call wc_main\n"
    "1: jmp 1b\n"
);
#elif defined(__riscv)
__asm__(
    ".globl _start\n"
    "_start:\n"
    "  andi sp, sp, -16\n"
    "  call wc_main\n"
    "1: j 1b\n"
);
#elif defined(__aarch64__)
__asm__(
    ".globl _start\n"
    "_start:\n"
    "  mov x0, sp\n"
    "  and x0, x0, #-16\n"
    "  mov sp, x0\n"
    "  bl wc_main\n"
    "1: b 1b\n"
);
#endif
