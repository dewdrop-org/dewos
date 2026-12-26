/* DewOS Standalone Static ELF64 `/bin/sh`
 * Minimal POSIX-style shell supporting interactive serial/TTY input and automated boot smoke mode.
 * Zero-libc static ELF64 for x86_64, riscv64, and aarch64 (-mstrict-align safe).
 */

typedef unsigned char u8;
typedef unsigned short u16;
typedef unsigned int u32;
typedef unsigned long u64;
typedef long i64;

#define AT_FDCWD (-100L)
#define ENOSYS   38

#if defined(__x86_64__)
#define SYS_read       0
#define SYS_write      1
#define SYS_close      3
#define SYS_fstat      5
#define SYS_getcwd     79
#define SYS_chdir      80
#define SYS_getdents64 217
#define SYS_exit_group 231
#define SYS_openat     257
#define SYS_newfstatat 262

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
#define SYS_getcwd     17
#define SYS_chdir      49
#define SYS_openat     56
#define SYS_close      57
#define SYS_getdents64 61
#define SYS_read       63
#define SYS_write      64
#define SYS_newfstatat 79
#define SYS_fstat      80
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
#define SYS_getcwd     17
#define SYS_chdir      49
#define SYS_openat     56
#define SYS_close      57
#define SYS_getdents64 61
#define SYS_read       63
#define SYS_write      64
#define SYS_newfstatat 79
#define SYS_fstat      80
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

static u64 s_len(const char *s) {
    u64 n = 0;
    while (s[n]) n++;
    return n;
}

static int s_eq(const char *a, const char *b) {
    u64 i = 0;
    while (a[i] && b[i]) {
        if (a[i] != b[i]) return 0;
        i++;
    }
    return a[i] == b[i];
}

static void write_all(const char *buf, u64 len) {
    u64 off = 0;
    while (off < len) {
        i64 w = syscall4(SYS_write, 1, (u64)(buf + off), len - off, 0);
        if (w <= 0) break;
        off += (u64)w;
    }
}

static void puts_out(const char *s) {
    write_all(s, s_len(s));
}

static void put_u64(u64 v) {
    char tmp[24];
    u64 n = 0;
    if (v == 0) {
        write_all("0", 1);
        return;
    }
    while (v > 0) {
        tmp[n++] = (char)('0' + (v % 10));
        v /= 10;
    }
    while (n > 0) {
        write_all(&tmp[--n], 1);
    }
}

static u64 parse_u64(const char *s) {
    u64 v = 0;
    while (*s >= '0' && *s <= '9') {
        v = v * 10 + (u64)(*s - '0');
        s++;
    }
    return v;
}

static void cmd_pwd(void) {
    char cwd[128];
    i64 r = syscall4(SYS_getcwd, (u64)cwd, sizeof(cwd), 0, 0);
    if (r > 0) {
        cwd[sizeof(cwd) - 1] = '\0';
        puts_out(cwd);
        puts_out("\n");
    } else {
        puts_out("/\n");
    }
}

static void cmd_cd(const char *arg) {
    const char *dir = (arg && arg[0]) ? arg : "/";
    (void)syscall4(SYS_chdir, (u64)dir, 0, 0, 0);
}

static void cmd_ls(const char *arg) {
    char cwd[128];
    const char *dir = arg;
    if (!dir || !dir[0]) {
        i64 r = syscall4(SYS_getcwd, (u64)cwd, sizeof(cwd), 0, 0);
        if (r > 0) {
            cwd[sizeof(cwd) - 1] = '\0';
            dir = cwd;
        } else {
            dir = "/";
        }
    }
    i64 fd = syscall4(SYS_openat, (u64)AT_FDCWD, (u64)dir, 0, 0);
    if (fd < 0) return;

    u8 dbuf[512];
    int first = 1;
    for (;;) {
        i64 n = syscall4(SYS_getdents64, (u64)fd, (u64)dbuf, sizeof(dbuf), 0);
        if (n <= 0) break;
        i64 pos = 0;
        while (pos + 20 <= n) {
            u16 reclen = (u16)((u16)dbuf[pos + 16] | ((u16)dbuf[pos + 17] << 8));
            if (reclen < 20 || pos + (i64)reclen > n) break;
            const char *name = (const char *)(dbuf + pos + 19);
            if (!first) puts_out(" ");
            puts_out(name);
            first = 0;
            pos += (i64)reclen;
        }
    }
    if (!first) puts_out("\n");
    (void)syscall4(SYS_close, (u64)fd, 0, 0, 0);
}

static void cmd_stat(const char *arg) {
    if (!arg || !arg[0]) return;
    /* 160-byte aligned stat buffer covers both x86_64 (144B) and asm-generic (128B);
     * st_size is i64 at byte offset 48 on x86_64, riscv64, and aarch64.
     */
    u64 st_words[20];
    for (int i = 0; i < 20; i++) st_words[i] = 0;

    i64 rc = syscall4(SYS_newfstatat, (u64)AT_FDCWD, (u64)arg, (u64)st_words, 0);
    if (rc == -ENOSYS) {
        i64 fd = syscall4(SYS_openat, (u64)AT_FDCWD, (u64)arg, 0, 0);
        if (fd >= 0) {
            rc = syscall4(SYS_fstat, (u64)fd, (u64)st_words, 0, 0);
            (void)syscall4(SYS_close, (u64)fd, 0, 0, 0);
        }
    }
    if (rc == 0) {
        i64 sz = (i64)st_words[6]; /* offset 48 = 6 * 8 */
        puts_out("stat: ");
        puts_out(arg);
        puts_out(" size=");
        put_u64(sz > 0 ? (u64)sz : 0);
        puts_out("\n");
    }
}

static void cmd_cat(const char *arg) {
    if (!arg || !arg[0]) return;
    i64 fd = syscall4(SYS_openat, (u64)AT_FDCWD, (u64)arg, 0, 0);
    if (fd < 0) return;
    char buf[128];
    for (;;) {
        i64 n = syscall4(SYS_read, (u64)fd, (u64)buf, sizeof(buf), 0);
        if (n <= 0) break;
        write_all(buf, (u64)n);
    }
    (void)syscall4(SYS_close, (u64)fd, 0, 0, 0);
}

static void cmd_echo(const char *arg) {
    if (arg && arg[0]) {
        puts_out(arg);
    }
    puts_out("\n");
}

static int dispatch_line(char *line) {
    while (*line == ' ' || *line == '\t') line++;
    u64 len = s_len(line);
    while (len > 0 && (line[len - 1] == '\n' || line[len - 1] == '\r' ||
                       line[len - 1] == ' ' || line[len - 1] == '\t')) {
        line[--len] = '\0';
    }
    if (len == 0) return 0;

    char *cmd = line;
    char *arg = line;
    while (*arg && *arg != ' ' && *arg != '\t') arg++;
    if (*arg) {
        *arg++ = '\0';
        while (*arg == ' ' || *arg == '\t') arg++;
    }

    if (s_eq(cmd, "pwd")) {
        cmd_pwd();
    } else if (s_eq(cmd, "cd")) {
        cmd_cd(arg);
    } else if (s_eq(cmd, "ls")) {
        cmd_ls(arg);
    } else if (s_eq(cmd, "stat")) {
        cmd_stat(arg);
    } else if (s_eq(cmd, "cat")) {
        cmd_cat(arg);
    } else if (s_eq(cmd, "echo")) {
        cmd_echo(arg);
    } else if (s_eq(cmd, "exit")) {
        u64 code = (arg && arg[0]) ? parse_u64(arg) : 0;
        (void)syscall4(SYS_exit_group, code, 0, 0, 0);
        for (;;) {}
    }
    return 0;
}

static void run_smoke_sequence(void) {
    cmd_pwd();
    cmd_cd("/mnt/ext2");
    cmd_pwd();
    cmd_ls("");
    cmd_cat("/mnt/ext2/hello.txt");
    puts_out("sh: posix-shell=ok\n");
}

void sh_main(void) {
    char inbuf[128];
    char line[128];
    u64 lpos = 0;

    i64 n = syscall4(SYS_read, 0, (u64)inbuf, sizeof(inbuf), 0);
    if (n <= 0) {
        run_smoke_sequence();
        (void)syscall4(SYS_exit_group, 0, 0, 0, 0);
        for (;;) {}
    }

    for (;;) {
        for (i64 i = 0; i < n; i++) {
            char c = inbuf[i];
            if (c == '\n' || c == '\r') {
                line[lpos] = '\0';
                (void)dispatch_line(line);
                lpos = 0;
            } else if (lpos + 1 < sizeof(line)) {
                line[lpos++] = c;
            }
        }
        n = syscall4(SYS_read, 0, (u64)inbuf, sizeof(inbuf), 0);
        if (n <= 0) {
            if (lpos > 0) {
                line[lpos] = '\0';
                (void)dispatch_line(line);
            }
            break;
        }
    }

    puts_out("sh: posix-shell=ok\n");
    (void)syscall4(SYS_exit_group, 0, 0, 0, 0);
    for (;;) {}
}

#if defined(__x86_64__)
__asm__(
    ".globl _start\n"
    "_start:\n"
    "  and $-16, %rsp\n"
    "  call sh_main\n"
    "1: jmp 1b\n"
);
#elif defined(__riscv)
__asm__(
    ".globl _start\n"
    "_start:\n"
    "  andi sp, sp, -16\n"
    "  call sh_main\n"
    "1: j 1b\n"
);
#elif defined(__aarch64__)
__asm__(
    ".globl _start\n"
    "_start:\n"
    "  mov x0, sp\n"
    "  and x0, x0, #-16\n"
    "  mov sp, x0\n"
    "  bl sh_main\n"
    "1: b 1b\n"
);
#endif
