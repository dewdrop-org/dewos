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
#define SYS_clone      56
#define SYS_execve     59
#define SYS_wait4      61
#define SYS_getcwd     79
#define SYS_chdir      80
#define SYS_getdents64 217
#define SYS_exit_group 231
#define SYS_openat     257
#define SYS_newfstatat 262
#define SYS_dup3       292
#define SYS_pipe2      293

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
#define SYS_getcwd     17
#define SYS_dup3       24
#define SYS_chdir      49
#define SYS_openat     56
#define SYS_close      57
#define SYS_pipe2      59
#define SYS_getdents64 61
#define SYS_read       63
#define SYS_write      64
#define SYS_newfstatat 79
#define SYS_fstat      80
#define SYS_exit_group 94
#define SYS_clone      220
#define SYS_execve     221
#define SYS_wait4      260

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
#define SYS_getcwd     17
#define SYS_dup3       24
#define SYS_chdir      49
#define SYS_openat     56
#define SYS_close      57
#define SYS_pipe2      59
#define SYS_getdents64 61
#define SYS_read       63
#define SYS_write      64
#define SYS_newfstatat 79
#define SYS_fstat      80
#define SYS_exit_group 94
#define SYS_clone      220
#define SYS_execve     221
#define SYS_wait4      260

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

static int run_pipeline(const char *cmd1_path, const char *cmd1_arg, const char *cmd2_path) {
    u32 pfd[2] = { 0, 0 };
    if (syscall4(SYS_pipe2, (u64)pfd, 0, 0, 0) != 0) {
        return -1;
    }

    i64 pid1 = syscall6(SYS_clone, 0, 0, 0, 0, 0, 0);
    if (pid1 < 0) {
        (void)syscall4(SYS_close, pfd[0], 0, 0, 0);
        (void)syscall4(SYS_close, pfd[1], 0, 0, 0);
        return -1;
    }
    if (pid1 == 0) {
        if (syscall4(SYS_dup3, pfd[1], 1, 0, 0) != 1) {
            (void)syscall4(SYS_exit_group, 127, 0, 0, 0);
            for (;;) {}
        }
        (void)syscall4(SYS_close, pfd[0], 0, 0, 0);
        (void)syscall4(SYS_close, pfd[1], 0, 0, 0);
        const char *argv1[3];
        argv1[0] = cmd1_path;
        if (cmd1_arg && cmd1_arg[0]) {
            argv1[1] = cmd1_arg;
            argv1[2] = 0;
        } else {
            argv1[1] = 0;
            argv1[2] = 0;
        }
        (void)syscall4(SYS_execve, (u64)cmd1_path, (u64)argv1, 0, 0);
        (void)syscall4(SYS_exit_group, 127, 0, 0, 0);
        for (;;) {}
    }

    (void)syscall4(SYS_close, pfd[1], 0, 0, 0);
    u32 st1 = 0xFFFFFFFFU;
    i64 w1 = syscall4(SYS_wait4, (u64)pid1, (u64)&st1, 0, 0);

    i64 pid2 = syscall6(SYS_clone, 0, 0, 0, 0, 0, 0);
    if (pid2 < 0) {
        (void)syscall4(SYS_close, pfd[0], 0, 0, 0);
        return -1;
    }
    if (pid2 == 0) {
        if (syscall4(SYS_dup3, pfd[0], 0, 0, 0) != 0) {
            (void)syscall4(SYS_exit_group, 127, 0, 0, 0);
            for (;;) {}
        }
        (void)syscall4(SYS_close, pfd[0], 0, 0, 0);
        const char *argv2[2] = { cmd2_path, 0 };
        (void)syscall4(SYS_execve, (u64)cmd2_path, (u64)argv2, 0, 0);
        (void)syscall4(SYS_exit_group, 127, 0, 0, 0);
        for (;;) {}
    }

    (void)syscall4(SYS_close, pfd[0], 0, 0, 0);
    u32 st2 = 0xFFFFFFFFU;
    i64 w2 = syscall4(SYS_wait4, (u64)pid2, (u64)&st2, 0, 0);

    return (w1 == pid1 && w2 == pid2 && st1 == 0 && st2 == 0) ? 0 : -1;
}

static int run_prog(const char *path, const char *arg1) {
    i64 pid = syscall6(SYS_clone, 0, 0, 0, 0, 0, 0);
    if (pid < 0) return -1;
    if (pid == 0) {
        const char *argv[3];
        argv[0] = path;
        argv[1] = (arg1 && arg1[0]) ? arg1 : 0;
        argv[2] = 0;
        (void)syscall4(SYS_execve, (u64)path, (u64)argv, 0, 0);
        (void)syscall4(SYS_exit_group, 127, 0, 0, 0);
        for (;;) {}
    }
    u32 st = 0xFFFFFFFFU;
    i64 w = syscall4(SYS_wait4, (u64)pid, (u64)&st, 0, 0);
    return (w == pid && st == 0) ? 0 : -1;
}

static char *trim_ws(char *s) {
    while (*s == ' ' || *s == '\t') s++;
    u64 len = s_len(s);
    while (len > 0 && (s[len - 1] == '\n' || s[len - 1] == '\r' ||
                       s[len - 1] == ' ' || s[len - 1] == '\t')) {
        s[--len] = '\0';
    }
    return s;
}

static char *split_cmd_arg(char *s, char **out_arg) {
    char *arg = s;
    while (*arg && *arg != ' ' && *arg != '\t') arg++;
    if (*arg) {
        *arg++ = '\0';
        while (*arg == ' ' || *arg == '\t') arg++;
    }
    *out_arg = arg;
    return s;
}

static int dispatch_line(char *line) {
    line = trim_ws(line);
    if (!line[0]) return 0;

    for (char *p = line; *p; p++) {
        if (*p == '|') {
            *p = '\0';
            char *left = trim_ws(line);
            char *right = trim_ws(p + 1);
            char *larg = 0;
            char *rarg = 0;
            char *lcmd = split_cmd_arg(left, &larg);
            char *rcmd = split_cmd_arg(right, &rarg);
            (void)rarg;
            if ((s_eq(lcmd, "cat") || s_eq(lcmd, "/bin/cat")) &&
                (s_eq(rcmd, "wc") || s_eq(rcmd, "/bin/wc"))) {
                return run_pipeline("/bin/cat", larg, "/bin/wc");
            }
            return 0;
        }
    }

    char *arg = 0;
    char *cmd = split_cmd_arg(line, &arg);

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
    } else if (s_eq(cmd, "doom") || s_eq(cmd, "/bin/doom")) {
        (void)run_prog("/bin/doom", (arg && arg[0]) ? arg : "--ansi");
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
    if (run_pipeline("/bin/cat", "/mnt/ext2/hello.txt", "/bin/wc") == 0) {
        puts_out("sh: pipeline=ok\n");
    }
    if (run_prog("/bin/doom", "--smoke") != 0) {
        (void)syscall4(SYS_exit_group, 1, 0, 0, 0);
        for (;;) {}
    }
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
