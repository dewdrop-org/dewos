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
#define PROT_EXEC   4
#define MAP_PRIVATE 2
#define MAP_ANON    0x20
#define AT_FDCWD    (-100L)

#define O_RDONLY    0
#define O_WRONLY    1
#define O_CREAT     0x40

#define SEEK_SET    0
#define SEEK_CUR    1
#define SEEK_END    2

#define EACCES      13
#define EINVAL      22

#define AF_INET     2
#define SOCK_STREAM 1
#define SOCK_DGRAM  2
#define SOL_SOCKET  1
#define SO_REUSEADDR 2
#define SO_ERROR    4
#define IPPROTO_TCP 6
#define TCP_NODELAY 1
#define SHUT_RDWR   2
#define POLLIN      0x0001
#define POLLOUT     0x0004
#define POLLNVAL    0x0020
#define F_DUPFD     0
#define F_GETFD     1
#define F_SETFD     2
#define FD_CLOEXEC  1
#define ARCH_SET_FS 0x1002UL
#define ARCH_GET_FS 0x1003UL
#define WNOHANG     1
#define SIGKILL     9
#define SIGUSR1     10
#define SIGTERM     15
#define SIGSTOP     19
#define SIG_DFL     0UL
#define SIG_IGN     1UL

#define TCGETS            0x5401UL
#define TIOCGWINSZ        0x5413UL
#define UIO_IOC_GET_INFO  0x5501UL
#define UIO_IOC_ALLOC_DMA 0x5502UL
#define UIO_IOC_MAP_BAR   0x5503UL
#define UIO_IOC_ACK_IRQ   0x5504UL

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

struct uio_info {
    u32 vendor_id;
    u32 device_id;
    u32 irq_num;
    u32 flags;
    u64 bar_phys;
    u64 bar_size;
    u64 dma_phys;
    u64 dma_size;
};

struct uio_map_req {
    u64 size;
    u64 user_va;
    u64 phys_addr;
};

struct k_sigaction {
    u64 sa_handler;
    u64 sa_flags;
    u64 sa_restorer;
    u64 sa_mask;
};

struct winsize {
    u16 ws_row;
    u16 ws_col;
    u16 ws_xpixel;
    u16 ws_ypixel;
};

struct pollfd {
    int fd;
    short events;
    short revents;
};

struct iovec {
    u64 iov_base;
    u64 iov_len;
};

#if defined(__x86_64__)
#define SYS_read            0
#define SYS_write           1
#define SYS_close           3
#define SYS_fstat           5
#define SYS_poll            7
#define SYS_lseek           8
#define SYS_mmap            9
#define SYS_mprotect        10
#define SYS_munmap          11
#define SYS_brk             12
#define SYS_rt_sigaction    13
#define SYS_ioctl           16
#define SYS_writev          20
#define SYS_sched_yield     24
#define SYS_dup2            33
#define SYS_nanosleep       35
#define SYS_getpid          39
#define SYS_socket          41
#define SYS_connect         42
#define SYS_accept          43
#define SYS_sendto          44
#define SYS_recvfrom        45
#define SYS_shutdown        48
#define SYS_bind            49
#define SYS_listen          50
#define SYS_getsockname     51
#define SYS_getpeername     52
#define SYS_setsockopt      54
#define SYS_getsockopt      55
#define SYS_clone           56
#define SYS_fork            57
#define SYS_execve          59
#define SYS_wait4           61
#define SYS_kill            62
#define SYS_uname           63
#define SYS_fcntl           72
#define SYS_getcwd          79
#define SYS_chdir           80
#define SYS_getuid          102
#define SYS_getgid          104
#define SYS_geteuid         107
#define SYS_getegid         108
#define SYS_getppid         110
#define SYS_arch_prctl      158
#define SYS_getdents64      217
#define SYS_set_tid_address 218
#define SYS_clock_gettime   228
#define SYS_exit_group      231
#define SYS_openat          257
#define SYS_newfstatat      262
#define SYS_dup3            292
#define SYS_pipe2           293
#define SYS_getrandom       318
#define EXPECTED_MACHINE    "x86_64"
#define EXPECTED_MMAP_VA    0x00410000UL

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
#define SYS_getcwd          17
#define SYS_dup3            24
#define SYS_fcntl           25
#define SYS_ioctl           29
#define SYS_chdir           49
#define SYS_openat          56
#define SYS_close           57
#define SYS_pipe2           59
#define SYS_getdents64      61
#define SYS_lseek           62
#define SYS_read            63
#define SYS_write           64
#define SYS_writev          66
#define SYS_ppoll           73
#define SYS_newfstatat      79
#define SYS_fstat           80
#define SYS_exit_group      94
#define SYS_set_tid_address 96
#define SYS_nanosleep       101
#define SYS_clock_gettime   113
#define SYS_sched_yield     124
#define SYS_kill            129
#define SYS_rt_sigaction    134
#define SYS_uname           160
#define SYS_getpid          172
#define SYS_getppid         173
#define SYS_getuid          174
#define SYS_geteuid         175
#define SYS_getgid          176
#define SYS_getegid         177
#define SYS_socket          198
#define SYS_bind            200
#define SYS_listen          201
#define SYS_accept          202
#define SYS_connect         203
#define SYS_getsockname     204
#define SYS_getpeername     205
#define SYS_sendto          206
#define SYS_recvfrom        207
#define SYS_setsockopt      208
#define SYS_getsockopt      209
#define SYS_shutdown        210
#define SYS_brk             214
#define SYS_munmap          215
#define SYS_clone           220
#define SYS_execve          221
#define SYS_mmap            222
#define SYS_mprotect        226
#define SYS_wait4           260
#define SYS_getrandom       278
#define EXPECTED_MACHINE    "riscv64"
#define EXPECTED_MMAP_VA    0x80410000UL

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
#define SYS_getcwd          17
#define SYS_dup3            24
#define SYS_fcntl           25
#define SYS_ioctl           29
#define SYS_chdir           49
#define SYS_openat          56
#define SYS_close           57
#define SYS_pipe2           59
#define SYS_getdents64      61
#define SYS_lseek           62
#define SYS_read            63
#define SYS_write           64
#define SYS_writev          66
#define SYS_ppoll           73
#define SYS_newfstatat      79
#define SYS_fstat           80
#define SYS_exit_group      94
#define SYS_set_tid_address 96
#define SYS_nanosleep       101
#define SYS_clock_gettime   113
#define SYS_sched_yield     124
#define SYS_kill            129
#define SYS_rt_sigaction    134
#define SYS_uname           160
#define SYS_getpid          172
#define SYS_getppid         173
#define SYS_getuid          174
#define SYS_geteuid         175
#define SYS_getgid          176
#define SYS_getegid         177
#define SYS_socket          198
#define SYS_bind            200
#define SYS_listen          201
#define SYS_accept          202
#define SYS_connect         203
#define SYS_getsockname     204
#define SYS_getpeername     205
#define SYS_sendto          206
#define SYS_recvfrom        207
#define SYS_setsockopt      208
#define SYS_getsockopt      209
#define SYS_shutdown        210
#define SYS_brk             214
#define SYS_munmap          215
#define SYS_clone           220
#define SYS_execve          221
#define SYS_mmap            222
#define SYS_mprotect        226
#define SYS_wait4           260
#define SYS_getrandom       278
#define EXPECTED_MACHINE    "aarch64"
#define EXPECTED_MMAP_VA    0x40410000UL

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

static int c_contains(const char *hay, const char *needle) {
    if (!needle[0]) return 1;
    for (u64 i = 0; hay[i]; i++) {
        u64 j = 0;
        while (needle[j] && hay[i + j] == needle[j]) j++;
        if (!needle[j]) return 1;
    }
    return 0;
}

static void puts_stdout(const char *s) {
    (void)syscall6(SYS_write, 1, (u64)s, c_strlen(s), 0, 0, 0);
}

static void c_zero(void *dst, u64 n) {
    volatile u8 *p = (volatile u8 *)dst;
    for (u64 i = 0; i < n; i++) p[i] = 0;
}

static inline u16 htons16(u16 x) {
    return (u16)((x << 8) | (x >> 8));
}

static inline u32 ipv4_be(u8 a, u8 b, u8 c, u8 d) {
    return (u32)a | ((u32)b << 8) | ((u32)c << 16) | ((u32)d << 24);
}

static void fail(u64 code) {
    char msg[17] = "init FAIL: #000\n";
    msg[12] = (char)('0' + ((code / 100) % 10));
    msg[13] = (char)('0' + ((code / 10) % 10));
    msg[14] = (char)('0' + (code % 10));
    (void)syscall6(SYS_write, 1, (u64)msg, 16, 0, 0, 0);
    (void)syscall6(SYS_exit_group, code, 0, 0, 0, 0, 0);
    for (;;) {}
}

static void check(int cond, u64 code) {
    if (!cond) fail(code);
}

static __attribute__((noinline)) i64 sc1(u64 nr, u64 a0) {
    return syscall6(nr, a0, 0, 0, 0, 0, 0);
}

static __attribute__((noinline)) i64 sc3(u64 nr, u64 a0, u64 a1, u64 a2) {
    return syscall6(nr, a0, a1, a2, 0, 0, 0);
}

static __attribute__((noinline)) i64 sc5(u64 nr, u64 a0, u64 a1, u64 a2, u64 a3, u64 a4) {
    return syscall6(nr, a0, a1, a2, a3, a4, 0);
}

static __attribute__((noinline)) void close_ok(i64 fd, u64 code) {
    check(sc1(SYS_close, (u64)fd) == 0, code);
}

static void init_sockaddr(struct sockaddr_in *sa, u16 port, u32 ip_be) {
    sa->sin_family = AF_INET;
    sa->sin_port = htons16(port);
    sa->sin_addr = ip_be;
    sa->sin_zero0 = 0;
    sa->sin_zero1 = 0;
}

static void check_read_file(const char *path, const char *expected, i64 exp_len, u64 err_base) {
    char buf[64];
    i64 fd = syscall6(SYS_openat, (u64)AT_FDCWD, (u64)path, 0, 0, 0, 0);
    check(fd >= 3, err_base);
    c_zero(buf, sizeof(buf));
    i64 n = syscall6(SYS_read, (u64)fd, (u64)buf, 63, 0, 0, 0);
    check(n == exp_len && c_streq(buf, expected), err_base + 1);
    check(syscall6(SYS_close, (u64)fd, 0, 0, 0, 0, 0) == 0, err_base + 2);
}

/* Verify static .bss zeroing and .data initialization (volatile keeps RW PT_LOAD live) */
volatile u64 g_bss_check;
volatile u64 g_data_check = 0xDEADBEEFCAFEBABEULL;

void init_main(u64 *sp) {
    /* 1. Verify .bss zeroing & .data preservation by ELF64 loader */
    check(g_bss_check == 0, 1);
    check(g_data_check == 0xDEADBEEFCAFEBABEULL, 2);

    /* 2. Verify Linux initial stack layout: argc, argv[], NULL, envp[], NULL, auxv[] */
    check(sp[0] == 1, 3);
    const char *argv0 = (const char *)sp[1];
    check(argv0 && c_streq(argv0, "/sbin/init"), 4);
    check(sp[2] == 0, 5);
    check(sp[3] == 0, 6);
    u64 *aux = &sp[4];
    u64 pagesz = 0;
    u64 got_entry = 0;
    for (u64 i = 0; i < 16 && aux[i * 2] != AT_NULL; i++) {
        if (aux[i * 2] == AT_PAGESZ) pagesz = aux[i * 2 + 1];
        if (aux[i * 2] == AT_ENTRY)  got_entry = aux[i * 2 + 1];
    }
    check(pagesz == 4096 && got_entry != 0, 7);

    /* 3. SYS_getpid */
    check(syscall6(SYS_getpid, 0, 0, 0, 0, 0, 0) == 1, 8);

    /* 4. SYS_uname */
    struct utsname uts;
    check(syscall6(SYS_uname, (u64)&uts, 0, 0, 0, 0, 0) == 0, 9);
    check(c_streq(uts.sysname, "DewOS"), 10);
    check(c_streq(uts.machine, EXPECTED_MACHINE), 11);

    /* 5. SYS_clock_gettime */
    struct timespec ts;
    ts.tv_sec = -1;
    ts.tv_nsec = -1;
    check(syscall6(SYS_clock_gettime, CLOCK_MONOTONIC, (u64)&ts, 0, 0, 0, 0) == 0, 12);
    check(ts.tv_sec >= 0 && ts.tv_nsec >= 0 && ts.tv_nsec < 1000000000L, 13);

    /* 6. SYS_getrandom + odd-length canary check (no OOB overwrite past requested len) */
    u8 rnd[24];
    for (int i = 0; i < 24; i++) rnd[i] = 0xCC;
    check(syscall6(SYS_getrandom, (u64)rnd, 16, 0, 0, 0, 0) == 16, 14);
    u8 acc = 0;
    for (int i = 0; i < 16; i++) acc |= rnd[i];
    check(acc != 0, 15);
    for (int i = 16; i < 24; i++) check(rnd[i] == 0xCC, 35);
    for (u64 n = 1; n <= 7; n += 2) {
        for (int i = 0; i < 16; i++) rnd[i] = 0xCC;
        check(syscall6(SYS_getrandom, (u64)rnd, n, 0, 0, 0, 0) == (i64)n, 36);
        for (u64 i = n; i < n + 8; i++) check(rnd[i] == 0xCC, 37);
    }

    /* 7. SYS_pipe2 + write + read + close */
    u32 pfd[2] = { 99, 99 };
    check(syscall6(SYS_pipe2, (u64)pfd, 0, 0, 0, 0, 0) == 0, 16);
    check(pfd[0] >= 3 && pfd[1] >= 3 && pfd[0] != pfd[1], 17);
    check(syscall6(SYS_write, pfd[1], (u64)"dewos-ipc", 9, 0, 0, 0) == 9, 18);
    char rbuf[16];
    c_zero(rbuf, sizeof(rbuf));
    check(syscall6(SYS_read, pfd[0], (u64)rbuf, 9, 0, 0, 0) == 9, 19);
    check(c_streq(rbuf, "dewos-ipc"), 20);
    check(syscall6(SYS_close, pfd[0], 0, 0, 0, 0, 0) == 0, 21);
    check(syscall6(SYS_close, pfd[1], 0, 0, 0, 0, 0) == 0, 22);

    /* 8. SYS_openat + read + close on /etc/motd unpacked from CPIO initramfs */
    check_read_file("/etc/motd", "DewOS initramfs ok\n", 19, 23);

    /* 9. SYS_brk heap allocation & write */
    i64 brk0 = syscall6(SYS_brk, 0, 0, 0, 0, 0, 0);
    check(brk0 > 0, 26);
    check(syscall6(SYS_brk, (u64)brk0 + 4096, 0, 0, 0, 0, 0) == brk0 + 4096, 27);
    volatile u64 *heap = (volatile u64 *)(u64)brk0;
    heap[0] = 0x123456789ABCDEF0ULL;
    check(heap[0] == 0x123456789ABCDEF0ULL, 28);

    /* 10. 6-argument SYS_mmap + SYS_munmap (RW and PROT_READ zero-check) */
    check(syscall6(SYS_mmap, EXPECTED_MMAP_VA, 4096, PROT_READ | PROT_WRITE,
                   MAP_PRIVATE | MAP_ANON, (u64)(-1L), 0) == (i64)EXPECTED_MMAP_VA, 29);
    check(syscall6(SYS_munmap, EXPECTED_MMAP_VA, 4096, 0, 0, 0, 0) == 0, 30);

    check(syscall6(SYS_mmap, EXPECTED_MMAP_VA, 4096, PROT_READ,
                   MAP_PRIVATE | MAP_ANON, (u64)(-1L), 0) == (i64)EXPECTED_MMAP_VA, 38);
    const volatile u64 *ro_p = (const volatile u64 *)(u64)EXPECTED_MMAP_VA;
    u64 ro_or = 0;
    for (int i = 0; i < 512; i++) ro_or |= ro_p[i];
    check(ro_or == 0, 39);
    check(syscall6(SYS_munmap, EXPECTED_MMAP_VA, 4096, 0, 0, 0, 0) == 0, 40);

    /* 11. Security hardening checks: W^X reject, kernel pointer -EFAULT, live unmapped-page #PF -> -EFAULT */
    check(syscall6(SYS_mmap, EXPECTED_MMAP_VA, 4096, PROT_READ | PROT_WRITE | 4 /* PROT_EXEC */,
                   MAP_PRIVATE | MAP_ANON, (u64)(-1L), 0) == -22, 31);
    check(syscall6(SYS_uname, 0xFFFFFFFF80200000ULL, 0, 0, 0, 0, 0) == -14, 32);
#if defined(__x86_64__)
    /* EXPECTED_MMAP_VA was just munmapped (P=0): uaccess MUST catch #PF via live IDT + .dew_extable -> -EFAULT */
    check(syscall6(SYS_uname, EXPECTED_MMAP_VA, 0, 0, 0, 0, 0) == -14, 33);
    check(syscall6(SYS_write, 1, EXPECTED_MMAP_VA, 8, 0, 0, 0) == -14, 34);
#endif

    /* 12. M1: Persistent ext2 over real VirtIO-Blk (/mnt/ext2/hello.txt & /mnt/ext2/ver.txt) */
    check_read_file("/mnt/ext2/hello.txt", "Hello from DewOS ext2 over VirtIO-Blk!\n", 39, 41);
    check_read_file("/mnt/ext2/ver.txt", "DewOS-ext2-v1\n", 14, 44);

    /* 13. M2: Preemptive Scheduler + clone + kill + wait4 + getppid + sched_yield + execve */
    {
        check(syscall6(SYS_getppid, 0, 0, 0, 0, 0, 0) == 0, 47);
        check(syscall6(SYS_sched_yield, 0, 0, 0, 0, 0, 0) == 0, 48);
        i64 child_pid = syscall6(SYS_clone, 0, 0, 0, 0, 0, 0);
        check(child_pid >= 2, 49);
        u32 wstatus = 0xFFFFFFFFU;
        check(syscall6(SYS_wait4, (u64)child_pid, (u64)&wstatus, WNOHANG, 0, 0, 0) == 0, 50);
        check(syscall6(SYS_kill, (u64)child_pid, SIGTERM, 0, 0, 0, 0) == 0, 51);
        check(syscall6(SYS_wait4, (u64)child_pid, (u64)&wstatus, 0, 0, 0, 0) == child_pid, 52);
        check(wstatus == ((128U + SIGTERM) << 8), 53);
        check(syscall6(SYS_wait4, (u64)child_pid, (u64)&wstatus, 0, 0, 0, 0) == -10, 54);
        check(syscall6(SYS_execve, (u64)"/nonexistent", 0, 0, 0, 0, 0) == -2, 55);
    }

    /* 14. M3: Linux Sockets AF_INET TCP + UDP loopback + live VirtIO-Net TX */
    {
        char sbuf[32];
        struct sockaddr_in sa;
        init_sockaddr(&sa, 8080, ipv4_be(127, 0, 0, 1));

        i64 srv = sc3(SYS_socket, AF_INET, SOCK_STREAM, 0);
        check(srv >= 3, 56);
        check(sc3(SYS_bind, (u64)srv, (u64)&sa, sizeof(sa)) == 0, 57);
        check(sc3(SYS_listen, (u64)srv, 4, 0) == 0, 58);
        i64 cli = sc3(SYS_socket, AF_INET, SOCK_STREAM, 0);
        check(cli >= 3, 59);
        check(sc3(SYS_connect, (u64)cli, (u64)&sa, sizeof(sa)) == 0, 60);
        i64 acc = sc3(SYS_accept, (u64)srv, 0, 0);
        check(acc >= 3, 61);
        check(sc3(SYS_sendto, (u64)cli, (u64)"dewos-tcp", 9) == 9, 62);
        c_zero(sbuf, sizeof(sbuf));
        check(sc3(SYS_recvfrom, (u64)acc, (u64)sbuf, 32) == 9 && c_streq(sbuf, "dewos-tcp"), 63);
        close_ok(acc, 64);
        close_ok(cli, 65);
        close_ok(srv, 66);

        init_sockaddr(&sa, 9090, ipv4_be(127, 0, 0, 1));
        i64 u1 = sc3(SYS_socket, AF_INET, SOCK_DGRAM, 0);
        check(u1 >= 3, 67);
        check(sc3(SYS_bind, (u64)u1, (u64)&sa, sizeof(sa)) == 0, 68);
        i64 u2 = sc3(SYS_socket, AF_INET, SOCK_DGRAM, 0);
        check(u2 >= 3, 69);
        check(syscall6(SYS_sendto, (u64)u2, (u64)"udp-ok", 6, 0, (u64)&sa, sizeof(sa)) == 6, 70);
        c_zero(sbuf, sizeof(sbuf));
        check(sc3(SYS_recvfrom, (u64)u1, (u64)sbuf, 32) == 6 && c_streq(sbuf, "udp-ok"), 71);

        init_sockaddr(&sa, 9999, ipv4_be(10, 0, 2, 2));
        check(syscall6(SYS_sendto, (u64)u2, (u64)"virtio-net-tx!", 14, 0, (u64)&sa, sizeof(sa)) == 14, 72);
        close_ok(u1, 73);
        close_ok(u2, 74);
    }

    /* 15. M4: Verified /dev/uio0 Userspace Driver (exclusive open, GET_INFO, DMA, BAR, IRQ, close) */
    {
        i64 ufd = sc3(SYS_openat, (u64)AT_FDCWD, (u64)"/dev/uio0", 0);
        check(ufd >= 0, 75);
        check(sc3(SYS_openat, (u64)AT_FDCWD, (u64)"/dev/uio0", 0) == -16, 76);

        struct uio_info uinfo;
        c_zero(&uinfo, sizeof(uinfo));
        check(sc3(SYS_ioctl, (u64)ufd, UIO_IOC_GET_INFO, (u64)&uinfo) == 0, 77);
        check(uinfo.vendor_id == 0x1AF4U && uinfo.bar_phys >= 0x01000000UL && uinfo.bar_size == 4096UL, 78);

        struct uio_map_req req;
        req.size = 4096UL;
        req.user_va = EXPECTED_MMAP_VA + 0x10000UL;
        req.phys_addr = 0UL;
        check(sc3(SYS_ioctl, (u64)ufd, UIO_IOC_ALLOC_DMA, (u64)&req) == 0, 79);
        check(req.phys_addr != 0UL && (req.phys_addr & 4095UL) == 0UL, 80);

        volatile u64 *dma = (volatile u64 *)req.user_va;
        check(*dma == 0ULL, 81);
        *dma = 0x4445574F5355494FULL;
        check(*dma == 0x4445574F5355494FULL, 82);

        req.size = 4096UL;
        req.user_va = EXPECTED_MMAP_VA + 0x20000UL;
        req.phys_addr = 0UL;
        check(sc3(SYS_ioctl, (u64)ufd, UIO_IOC_MAP_BAR, (u64)&req) == 0, 83);

        u32 irq_cnt = 0;
        check(sc3(SYS_read, (u64)ufd, (u64)&irq_cnt, 4) == 4 && irq_cnt >= 1U, 84);
        check(sc3(SYS_ioctl, (u64)ufd, UIO_IOC_ACK_IRQ, 0) == 0, 85);
        check(sc3(SYS_read, (u64)ufd, (u64)&irq_cnt, 4) == 4 && irq_cnt == 0U, 86);
        close_ok(ufd, 87);

        i64 ufd2 = sc3(SYS_openat, (u64)AT_FDCWD, (u64)"/dev/uio0", 0);
        check(ufd2 >= 0, 88);
        close_ok(ufd2, 89);
    }

    /* 16. Writable Persistent ext2 over VirtIO-Blk */
    {
        static const char persist_msg[] = "DewOS persistent ext2 write!\n";
        i64 wfd = sc5(SYS_openat, (u64)AT_FDCWD, (u64)"/mnt/ext2/persist.txt",
                      O_WRONLY | O_CREAT, 0644, 0);
        check(wfd >= 3, 90);
        check(sc3(SYS_write, (u64)wfd, (u64)persist_msg, 29) == 29, 91);
        close_ok(wfd, 92);
        check_read_file("/mnt/ext2/persist.txt", persist_msg, 29, 93);
    }

    /* 17. New POSIX syscalls: fstat, newfstatat, lseek, dup3/dup2, getcwd/chdir,
     *     getdents64, mprotect, rt_sigaction, set_tid_address, TTY ioctl
     */
    {
        i64 mfd = sc3(SYS_openat, (u64)AT_FDCWD, (u64)"/etc/motd", O_RDONLY);
        check(mfd >= 3, 96);
        u64 st_words[20];
        c_zero(st_words, sizeof(st_words));
        check(sc3(SYS_fstat, (u64)mfd, (u64)st_words, 0) == 0, 97);
        check((i64)st_words[6] == 19, 98);
        c_zero(st_words, sizeof(st_words));
        check(sc5(SYS_newfstatat, (u64)AT_FDCWD, (u64)"/etc/motd", (u64)st_words, 0, 0) == 0, 100);
        check((i64)st_words[6] == 19, 101);

        check(sc3(SYS_lseek, (u64)mfd, 6, SEEK_SET) == 6, 102);
        check(sc3(SYS_lseek, (u64)mfd, 3, SEEK_CUR) == 9, 103);
        check(sc3(SYS_lseek, (u64)mfd, 0, SEEK_END) == 19, 104);
        check(sc3(SYS_lseek, (u64)mfd, 0, SEEK_SET) == 0, 105);
        char lbuf[8];
        c_zero(lbuf, sizeof(lbuf));
        check(sc3(SYS_read, (u64)mfd, (u64)lbuf, 5) == 5 && c_streq(lbuf, "DewOS"), 106);
        close_ok(mfd, 107);

        u32 dpfd[2] = { 99, 99 };
        check(sc3(SYS_pipe2, (u64)dpfd, 0, 0) == 0, 108);
        check(sc3(SYS_dup3, dpfd[1], 20, 0) == 20, 109);
        check(sc3(SYS_dup3, dpfd[1], dpfd[1], 0) == -EINVAL, 110);
        check(sc3(SYS_write, 20, (u64)"dup3", 4) == 4, 111);
        char dbuf[16];
        c_zero(dbuf, sizeof(dbuf));
#if defined(__x86_64__)
        check(sc3(SYS_dup2, dpfd[1], 21, 0) == 21, 112);
        check(sc3(SYS_write, 21, (u64)"dup2", 4) == 4, 113);
        close_ok(21, 114);
        check(sc3(SYS_read, dpfd[0], (u64)dbuf, 8) == 8 && c_streq(dbuf, "dup3dup2"), 115);
#else
        check(sc3(SYS_read, dpfd[0], (u64)dbuf, 4) == 4 && c_streq(dbuf, "dup3"), 115);
#endif
        close_ok(20, 116);
        close_ok(dpfd[0], 117);
        close_ok(dpfd[1], 118);

        char cwd[64];
        c_zero(cwd, sizeof(cwd));
        check(sc3(SYS_getcwd, (u64)cwd, sizeof(cwd), 0) > 0 && cwd[0] == '/', 119);
        check(sc1(SYS_chdir, (u64)"/mnt/ext2") == 0, 120);
        c_zero(cwd, sizeof(cwd));
        check(sc3(SYS_getcwd, (u64)cwd, sizeof(cwd), 0) > 0 && c_streq(cwd, "/mnt/ext2"), 121);
        check(sc1(SYS_chdir, (u64)"/") == 0, 122);
        c_zero(cwd, sizeof(cwd));
        check(sc3(SYS_getcwd, (u64)cwd, sizeof(cwd), 0) > 0 && c_streq(cwd, "/"), 123);

        i64 dfd = sc3(SYS_openat, (u64)AT_FDCWD, (u64)"/mnt/ext2", O_RDONLY);
        check(dfd >= 3, 124);
        u8 dent_buf[512];
        int entries = 0;
        int found_file = 0;
        for (;;) {
            i64 n = sc3(SYS_getdents64, (u64)dfd, (u64)dent_buf, sizeof(dent_buf));
            check(n >= 0, 125);
            if (n == 0) break;
            i64 pos = 0;
            while (pos + 20 <= n) {
                u16 reclen = (u16)((u16)dent_buf[pos + 16] | ((u16)dent_buf[pos + 17] << 8));
                check(reclen >= 20 && pos + (i64)reclen <= n, 126);
                const char *name = (const char *)(dent_buf + pos + 19);
                if (c_streq(name, "hello.txt") || c_streq(name, "persist.txt")) {
                    found_file = 1;
                }
                entries++;
                pos += (i64)reclen;
            }
        }
        check(entries >= 2 && found_file, 127);
        close_ok(dfd, 128);

        i64 va = syscall6(SYS_mmap, EXPECTED_MMAP_VA, 4096, PROT_READ | PROT_WRITE,
                          MAP_PRIVATE | MAP_ANON, (u64)(-1L), 0);
        check(va == (i64)EXPECTED_MMAP_VA, 129);
        volatile u64 *mp = (volatile u64 *)(u64)va;
        *mp = 0x55AA123456789ABFULL;
        check(sc3(SYS_mprotect, (u64)va, 4096, PROT_READ) == 0, 130);
        check(*mp == 0x55AA123456789ABFULL, 131);
        i64 wx_rc = sc3(SYS_mprotect, (u64)va, 4096, PROT_READ | PROT_WRITE | PROT_EXEC);
        check(wx_rc == -EACCES || wx_rc == -EINVAL, 132);
        check(sc3(SYS_munmap, (u64)va, 4096, 0) == 0, 133);

        struct k_sigaction act, oldact;
        c_zero(&act, sizeof(act));
        c_zero(&oldact, sizeof(oldact));
        act.sa_handler = SIG_IGN;
        check(sc5(SYS_rt_sigaction, SIGKILL, (u64)&act, 0, 8, 0) == -EINVAL, 134);
        check(sc5(SYS_rt_sigaction, SIGSTOP, (u64)&act, 0, 8, 0) == -EINVAL, 135);
        check(sc5(SYS_rt_sigaction, SIGUSR1, (u64)&act, (u64)&oldact, 8, 0) == 0, 136);
        act.sa_handler = SIG_DFL;
        check(sc5(SYS_rt_sigaction, SIGUSR1, (u64)&act, 0, 8, 0) == 0, 137);

        u32 tid_clear = 0;
        check(sc1(SYS_set_tid_address, (u64)&tid_clear) == 1, 138);

        u8 termios_buf[64];
        c_zero(termios_buf, sizeof(termios_buf));
        check(sc3(SYS_ioctl, 1, TCGETS, (u64)termios_buf) == 0, 139);
        struct winsize ws;
        c_zero(&ws, sizeof(ws));
        check(sc3(SYS_ioctl, 1, TIOCGWINSZ, (u64)&ws) == 0, 140);
        check(ws.ws_row == 24 && ws.ws_col == 80, 141);
    }

    /* 18. Real Userspace Wire TCP/HTTP over virtio-net */
    {
        static const char http_req[] = "GET / HTTP/1.0\r\nHost: 10.0.2.2\r\n\r\n";
        i64 wfd = sc3(SYS_socket, AF_INET, SOCK_STREAM, 0);
        check(wfd >= 3, 150);
        struct sockaddr_in wsa;
        init_sockaddr(&wsa, 18080, ipv4_be(10, 0, 2, 2));
        check(sc3(SYS_connect, (u64)wfd, (u64)&wsa, sizeof(wsa)) == 0, 151);
        check(sc3(SYS_write, (u64)wfd, (u64)http_req, 34) == 34, 152);
        char hbuf[256];
        c_zero(hbuf, sizeof(hbuf));
        u64 htot = 0;
        while (htot < 255) {
            i64 n = sc3(SYS_read, (u64)wfd, (u64)(hbuf + htot), 255 - htot);
            if (n <= 0) break;
            htot += (u64)n;
        }
        hbuf[htot] = '\0';
        check(htot > 0 && c_contains(hbuf, "DewOS-Wire-TCP"), 153);
        close_ok(wfd, 154);
        puts_stdout("init: user-wire-tcp=ok\n");
    }

    /* 19. Real Multi-Process fork() + Memory Isolation + Pipe IPC + sched_yield() + wait4() */
    {
        u32 fpfd[2] = { 0, 0 };
        check(sc3(SYS_pipe2, (u64)fpfd, 0, 0) == 0, 155);
        volatile u64 iso = 0x1111222233334444ULL;
        i64 cpid = sc1(SYS_clone, 0);
        check(cpid >= 0, 156);
        if (cpid == 0) {
            check(sc1(SYS_getpid, 0) >= 2, 157);
            check(sc1(SYS_getppid, 0) == 1, 158);
            iso = 0xAAAABBBBCCCCDDDDULL;
            check(sc3(SYS_write, fpfd[1], (u64)"fork-child", 10) == 10, 159);
            close_ok(fpfd[1], 160);
            close_ok(fpfd[0], 161);
            (void)sc1(SYS_sched_yield, 0);
            (void)sc1(SYS_exit_group, 42);
            for (;;) {}
        } else {
            check(cpid >= 2, 162);
            close_ok(fpfd[1], 163);
            (void)sc1(SYS_sched_yield, 0);
            u32 wst = 0;
            check(sc5(SYS_wait4, (u64)cpid, (u64)&wst, 0, 0, 0) == cpid, 164);
            check(wst == (42U << 8), 165);
            check(iso == 0x1111222233334444ULL, 166);
            char fbuf[16];
            c_zero(fbuf, sizeof(fbuf));
            check(sc3(SYS_read, fpfd[0], (u64)fbuf, 10) == 10 &&
                  c_streq(fbuf, "fork-child"), 167);
            check(sc3(SYS_read, fpfd[0], (u64)fbuf, 10) == 0, 168);
            close_ok(fpfd[0], 169);
            puts_stdout("init: real-fork-cow=ok\n");
        }
    }

    /* 20. Full Sockets + POSIX: wire UDP echo, sockopts, sockname/peername, shutdown,
     *     poll/ppoll, writev, fcntl, nanosleep, uid/gid, auto-mmap, x86_64 arch_prctl
     */
    {
        struct sockaddr_in usa, got_sa;
        init_sockaddr(&usa, 18081, ipv4_be(10, 0, 2, 2));
        i64 ufd = sc3(SYS_socket, AF_INET, SOCK_DGRAM, 0);
        check(ufd >= 3, 170);
        check(syscall6(SYS_sendto, (u64)ufd, (u64)"dewos-udp-wire", 14, 0, (u64)&usa, 16) == 14, 171);
        char urx[24];
        c_zero(urx, sizeof(urx));
        i64 un = -1;
        for (int t = 0; t < 20; t++) {
            un = sc3(SYS_recvfrom, (u64)ufd, (u64)urx, 23);
            if (un == 14) break;
            struct timespec slp = { 0, 5000000L };
            (void)sc3(SYS_nanosleep, (u64)&slp, 0, 0);
        }
        check(un == 14 && c_streq(urx, "dewos-udp-wire"), 172);
        close_ok(ufd, 173);

        init_sockaddr(&usa, 19191, ipv4_be(127, 0, 0, 1));
        i64 s1 = sc3(SYS_socket, AF_INET, SOCK_STREAM, 0);
        i64 s2 = sc3(SYS_socket, AF_INET, SOCK_STREAM, 0);
        u32 one = 1, optv = 0, optl = 4;
        check(s1 >= 3 && s2 >= 3, 174);
        check(sc5(SYS_setsockopt, (u64)s1, SOL_SOCKET, SO_REUSEADDR, (u64)&one, 4) == 0, 175);
        check(sc5(SYS_getsockopt, (u64)s1, SOL_SOCKET, SO_REUSEADDR, (u64)&optv, (u64)&optl) == 0 && optv == 1, 176);
        check(sc5(SYS_setsockopt, (u64)s1, IPPROTO_TCP, TCP_NODELAY, (u64)&one, 4) == 0, 177);
        optv = 0; optl = 4;
        check(sc5(SYS_getsockopt, (u64)s1, IPPROTO_TCP, TCP_NODELAY, (u64)&optv, (u64)&optl) == 0 && optv == 1, 178);
        optv = 99; optl = 4;
        check(sc5(SYS_getsockopt, (u64)s1, SOL_SOCKET, SO_ERROR, (u64)&optv, (u64)&optl) == 0 && optv == 0, 179);
        check(sc3(SYS_bind, (u64)s1, (u64)&usa, 16) == 0, 180);
        check(sc3(SYS_listen, (u64)s1, 2, 0) == 0, 181);
        check(sc3(SYS_connect, (u64)s2, (u64)&usa, 16) == 0, 182);
        i64 s3 = sc3(SYS_accept, (u64)s1, 0, 0);
        check(s3 >= 3, 183);
        u32 salen = 16;
        c_zero(&got_sa, sizeof(got_sa));
        check(sc3(SYS_getsockname, (u64)s1, (u64)&got_sa, (u64)&salen) == 0 &&
              got_sa.sin_port == htons16(19191), 184);
        salen = 16;
        c_zero(&got_sa, sizeof(got_sa));
        check(sc3(SYS_getpeername, (u64)s2, (u64)&got_sa, (u64)&salen) == 0 &&
              got_sa.sin_port == htons16(19191), 185);
        check(sc3(SYS_shutdown, (u64)s2, SHUT_RDWR, 0) == 0, 186);
        close_ok(s3, 187); close_ok(s2, 187); close_ok(s1, 187);

        struct pollfd pfds[2] = { { 1, POLLOUT, 0 }, { 55, POLLIN, 0 } };
#if defined(__x86_64__)
        i64 prc = sc3(SYS_poll, (u64)pfds, 2, 0);
#else
        i64 prc = sc3(SYS_ppoll, (u64)pfds, 2, 0);
#endif
        check(prc == 2 && (pfds[0].revents & POLLOUT) && (pfds[1].revents & POLLNVAL), 188);

        u32 vp[2] = { 0, 0 };
        check(sc3(SYS_pipe2, (u64)vp, 0, 0) == 0, 189);
        struct iovec iov[2] = { { (u64)"dew", 3 }, { (u64)"os!", 3 } };
        check(sc3(SYS_writev, vp[1], (u64)iov, 2) == 6, 190);
        char vbuf[8];
        c_zero(vbuf, sizeof(vbuf));
        check(sc3(SYS_read, vp[0], (u64)vbuf, 6) == 6 && c_streq(vbuf, "dewos!"), 191);

        i64 dfd2 = sc3(SYS_fcntl, vp[1], F_DUPFD, 15);
        check(dfd2 >= 15, 192);
        check(sc3(SYS_fcntl, (u64)dfd2, F_GETFD, 0) == 0, 193);
        check(sc3(SYS_fcntl, (u64)dfd2, F_SETFD, FD_CLOEXEC) == 0, 194);
        check(sc3(SYS_fcntl, (u64)dfd2, F_GETFD, 0) == FD_CLOEXEC, 195);
        close_ok(dfd2, 196); close_ok(vp[0], 196); close_ok(vp[1], 196);

        struct timespec ns1 = { 0, 1000000L };
        check(sc3(SYS_nanosleep, (u64)&ns1, 0, 0) == 0, 197);
        check((sc1(SYS_getuid, 0) | sc1(SYS_geteuid, 0) |
               sc1(SYS_getgid, 0) | sc1(SYS_getegid, 0)) == 0, 198);

        i64 ava = syscall6(SYS_mmap, 0, 4096, PROT_READ | PROT_WRITE,
                           MAP_PRIVATE | MAP_ANON, (u64)(-1L), 0);
        check(ava > 0 && ((u64)ava & 4095UL) == 0, 199);
        *(volatile u64 *)(u64)ava = 0xCAFE1234567890ABULL;
        check(*(volatile u64 *)(u64)ava == 0xCAFE1234567890ABULL, 200);
        check(sc3(SYS_munmap, (u64)ava, 4096, 0) == 0, 201);

#if defined(__x86_64__)
        u64 tls_slot = 0, fs_out = 0;
        check(sc3(SYS_arch_prctl, ARCH_SET_FS, (u64)&tls_slot, 0) == 0, 202);
        check(sc3(SYS_arch_prctl, ARCH_GET_FS, (u64)&fs_out, 0) == 0 &&
              fs_out == (u64)&tls_slot, 203);
        (void)sc3(SYS_arch_prctl, ARCH_SET_FS, 0, 0);
#endif
        puts_stdout("init: full-sockets+posix=ok\n");
    }

    puts_stdout("init: ext2+fork+sockets+uio=ok\n");
    puts_stdout("init: elf64+cpio+auxv+syscalls=ok\n");
    (void)syscall6(SYS_execve, (u64)"/bin/sh", 0, 0, 0, 0, 0);
    fail(99);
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
