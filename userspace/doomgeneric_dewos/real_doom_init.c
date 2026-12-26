/* Tiny static ELF64 /sbin/init launcher for real upstream doomgeneric on DewOS.
 * Compiles to a minimal W^X ELF64 (< 1 KiB code/data) and immediately execve's
 * `/mnt/ext2/doom` (which defaults to `-iwad /mnt/ext2/freedoom1.wad -warp 1 1`).
 *
 * Optional compile-time flag:
 *   -DREAL_DOOM_EXTRA_ARG="\"-smoke\""   (automated 15-frame smoke check)
 *   -DREAL_DOOM_EXTRA_ARG="\"-ansi\""    (interactive /dev/fb0 + 24-bit ANSI mode)
 */

typedef unsigned long u64;
typedef long i64;

#define SYS_write      1UL
#define SYS_execve     59UL
#define SYS_exit_group 231UL

static inline i64 sys3(u64 nr, u64 a0, u64 a1, u64 a2) {
    i64 ret;
    __asm__ volatile(
        "syscall"
        : "=a"(ret)
        : "a"(nr), "D"(a0), "S"(a1), "d"(a2)
        : "rcx", "r11", "memory"
    );
    return ret;
}

void init_main(void) {
    static const char doom_path[] = "/mnt/ext2/doom";
#ifdef REAL_DOOM_EXTRA_ARG
    static const char extra_arg[] = REAL_DOOM_EXTRA_ARG;
    const char *argv[3];
    argv[0] = doom_path;
    argv[1] = extra_arg;
    argv[2] = (const char *)0;
#else
    const char *argv[2];
    argv[0] = doom_path;
    argv[1] = (const char *)0;
#endif
    (void)sys3(SYS_execve, (u64)doom_path, (u64)argv, 0UL);

    static const char err[] = "real-doom-init: execve /mnt/ext2/doom failed\n";
    (void)sys3(SYS_write, 1UL, (u64)err, sizeof(err) - 1UL);
    (void)sys3(SYS_exit_group, 1UL, 0UL, 0UL);
    for (;;) {}
}

__asm__(
    ".globl _start\n"
    "_start:\n"
    "  and $-16, %rsp\n"
    "  call init_main\n"
    "1: jmp 1b\n"
);
