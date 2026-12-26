#ifndef _DG_DEWOS_SYS_H
#define _DG_DEWOS_SYS_H

#include <stdint.h>

/* Linux x86_64 syscall numbers matching DewOS kernel/00_uabi/syscall_nr_x86_64.dew */
#define DG_SYS_read          0UL
#define DG_SYS_write         1UL
#define DG_SYS_close         3UL
#define DG_SYS_stat          4UL
#define DG_SYS_fstat         5UL
#define DG_SYS_poll          7UL
#define DG_SYS_lseek         8UL
#define DG_SYS_mmap          9UL
#define DG_SYS_munmap        11UL
#define DG_SYS_brk           12UL
#define DG_SYS_ioctl         16UL
#define DG_SYS_access        21UL
#define DG_SYS_nanosleep     35UL
#define DG_SYS_getpid        39UL
#define DG_SYS_execve        59UL
#define DG_SYS_getcwd        79UL
#define DG_SYS_chdir         80UL
#define DG_SYS_mkdir         83UL
#define DG_SYS_unlink        87UL
#define DG_SYS_clock_gettime 228UL
#define DG_SYS_exit_group    231UL
#define DG_SYS_openat        257UL

/* mmap prot/flags */
#define DG_PROT_READ         1UL
#define DG_PROT_WRITE        2UL
#define DG_MAP_SHARED        1UL
#define DG_MAP_PRIVATE       2UL
#define DG_MAP_ANONYMOUS     0x20UL

/* Linux / DewOS ioctl codes */
#define DG_FBIOGET_VSCREENINFO 0x4600UL
#define DG_TCGETS              0x5401UL
#define DG_TCSETS              0x5402UL

/* DewOS /dev/fb0 mapping constants (top of 64 MiB user window, 320x200x32) */
#define DEWOS_FB_VA          0x03F80000UL
#define DEWOS_FB_MAP_LEN     262144UL
#define DEWOS_FB_W           320U
#define DEWOS_FB_H           200U

static inline int64_t dg_syscall6(uint64_t nr, uint64_t a0, uint64_t a1,
                                  uint64_t a2, uint64_t a3, uint64_t a4,
                                  uint64_t a5) {
    int64_t ret;
    register uint64_t r10 __asm__("r10") = a3;
    register uint64_t r8  __asm__("r8")  = a4;
    register uint64_t r9  __asm__("r9")  = a5;
    __asm__ volatile(
        "syscall"
        : "=a"(ret)
        : "a"(nr), "D"(a0), "S"(a1), "d"(a2), "r"(r10), "r"(r8), "r"(r9)
        : "rcx", "r11", "memory"
    );
    return ret;
}

#endif
