#!/usr/bin/env python3
"""Milestone M13: Live Multi-Process Wayland-Style Desktop Compositor + Client on DewOS x86_64.

Exercises the complete M13 desktop graphics, DRM KMS, renderD128, evdev input, Wayland wire
protocol, SO_PEERCRED, timerfd, VFIO Type1v2, and FPU/SSE2 signal-preservation stack live in QEMU:
  1. `/dev/dri/card0` DRM KMS + Dumb Buffer ioctls (`VERSION`, `GET_CAP` DUMB/PRIME/SYNCOBJ,
     `DEW_GPU_IOC_GET_TIER`, `GETRESOURCES`/`GETCONNECTOR`/`GETENCODER`/`GETCRTC`, `CREATE_DUMB`,
     `MAP_DUMB`, `ADDFB`, `SETCRTC`, `PAGE_FLIP`, active-FB `DESTROY_DUMB -> -EBUSY`, `DIRTYFB`,
     `PRIME_HANDLE_TO_FD`, `RMFB`, `DESTROY_DUMB`, `FLUSH_RECT`).
  2. `/dev/dri/renderD128` render-node isolation (KMS/dumb rejected with `-EACCES`) +
     `SYNCOBJ_{CREATE,WAIT,SIGNAL,RESET,DESTROY}`, `PRIME_FD_TO_HANDLE`, & `VIRTGPU_GETPARAM`.
  3. `/dev/fb0` Bochs VBE dynamic mode switch via `FBIOPUT_VSCREENINFO` to **1280x720x32bpp
     double-buffered** (`yres_virtual=1440`), `FBIOGET_FSCREENINFO` (80B LP64), full 7.37 MiB
     Write-Combining (`IA32_PAT` PA1=WC) `mmap(MAP_SHARED)`, back-buffer compositing, &
     atomic page-flip via `FBIOPAN_DISPLAY(yoffset=720)`.
  4. `/dev/input/event0` (kbd) & `/dev/input/event1` (pointer) evdev ioctls (`EVIOCGVERSION`,
     `EVIOCGID`, `EVIOCGNAME` full + truncated NUL-term, `EVIOCGBIT(0)`), nonblocking read, &
     unique `fstat` `st_ino` values.
  5. Multi-process `fork()` Wayland binary wire-protocol (`wl_display::get_registry`,
     `wl_shm::create_pool`, `wl_surface::commit`) over `AF_UNIX` (`/run/wayland-0`) with
     bidirectional `getsockopt(SO_PEERCRED)` PID verification, `memfd_create` + `F_ADD_SEALS`
     (`-EBUSY` while RW-mapped, then full seal freeze) + `sendmsg`/`recvmsg` `SCM_RIGHTS`.
  6. Live **SSE2/XMM floating-point preservation** across BOTH `fork()`/`sched_yield()` context
     switches AND `rt_sigaction`/`kill(SIGUSR1)`/`rt_sigreturn` signal-handler XMM clobbering!
  7. `timerfd_create`/`timerfd_settime`/`timerfd_gettime` (60 Hz frame pacing) + `eventfd2` +
     `epoll_pwait` + `clock_nanosleep(TIMER_ABSTIME)` + `sched_getaffinity`.
  8. `/dev/vfio/vfio` Type1v2 IOMMU ioctls (`GET_API_VERSION`, `CHECK_EXTENSION`, `SET_IOMMU`,
     `IOMMU_GET_INFO`, `MAP_DMA` valid + overlap `-EEXIST` + unmapped `-EFAULT`, `UNMAP_DMA`
     size writeback, `DEVICE_GET_INFO`, `DEVICE_GET_REGION_INFO`).
  9. Captures the live 1280x720 Bochs VGA framebuffer via QEMU monitor `screendump` -> PNG
     and verifies exact 1280x720 geometry, >= 900,000 lit pixels, and >= 64 unique colors.
"""

from __future__ import annotations

import argparse
import os
import pathlib
import select
import socket
import struct
import subprocess
import sys
import time
import zlib

ROOT = pathlib.Path(__file__).resolve().parent.parent
OUT_DIR = ROOT / "build" / "desktop_test"
DESKTOP_C = OUT_DIR / "desktop_compositor.c"
DESKTOP_ELF = OUT_DIR / "desktop_compositor.elf"
KERN_ELF = OUT_DIR / "dewos-desktop-x86_64.elf"
DEFAULT_PNG = OUT_DIR / "dewos_desktop_1280x720.png"

DESKTOP_C_SRC = r"""
#include <emmintrin.h>

typedef unsigned long u64;
typedef long i64;
typedef unsigned int u32;
typedef int i32;
typedef unsigned short u16;
typedef unsigned char u8;

static __attribute__((noinline)) i64 sc6(u64 nr, u64 a0, u64 a1, u64 a2, u64 a3, u64 a4, u64 a5) {
    i64 ret;
    register u64 r10 __asm__("r10") = a3;
    register u64 r8  __asm__("r8")  = a4;
    register u64 r9  __asm__("r9")  = a5;
    __asm__ volatile("syscall"
        : "=a"(ret)
        : "a"(nr), "D"(a0), "S"(a1), "d"(a2), "r"(r10), "r"(r8), "r"(r9)
        : "rcx", "r11", "memory");
    return ret;
}

static void wr_str(const char *s) {
    u64 n = 0;
    while (s[n]) n++;
    (void)sc6(1, 1, (u64)s, n, 0, 0, 0);
}

static void wr_hex(u64 v) {
    char buf[19];
    buf[0] = '0';
    buf[1] = 'x';
    for (int i = 0; i < 16; i++) {
        u32 nib = (u32)((v >> (60 - i * 4)) & 0xFu);
        buf[2 + i] = (char)(nib < 10 ? ('0' + nib) : ('a' + nib - 10));
    }
    buf[18] = 0;
    wr_str(buf);
}

static void fail(const char *msg, i64 code) {
    wr_str("DESKTOP_FAIL: ");
    wr_str(msg);
    wr_str(" rc=");
    wr_hex((u64)code);
    wr_str("\n");
    (void)sc6(231, 42, 0, 0, 0, 0, 0);
    for (;;) {}
}

static __attribute__((noinline)) i64 sc3(u64 nr, u64 a0, u64 a1, u64 a2) {
    return sc6(nr, a0, a1, a2, 0, 0, 0);
}

static __attribute__((noinline)) i64 ioc(i64 fd, u32 cmd, u64 arg) {
    return sc6(16 /* NR_IOCTL */, (u64)fd, cmd, arg, 0, 0, 0);
}

static __attribute__((noinline)) void zero_mem(void *p, u64 n) {
    u8 *b = (u8 *)p;
    for (u64 i = 0; i < n; i++) b[i] = 0;
}

static int str_eq(const char *a, const char *b) {
    while (*a && *b) {
        if (*a != *b) return 0;
        a++; b++;
    }
    return *a == 0 && *b == 0;
}

/* x86_64 Linux syscall numbers */
#define NR_READ            0
#define NR_WRITE           1
#define NR_CLOSE           3
#define NR_FSTAT           5
#define NR_MMAP            9
#define NR_MUNMAP          11
#define NR_RT_SIGACTION    13
#define NR_RT_SIGRETURN    15
#define NR_IOCTL           16
#define NR_SCHED_YIELD     24
#define NR_GETPID          39
#define NR_SOCKET          41
#define NR_CONNECT         42
#define NR_SENDMSG         46
#define NR_RECVMSG         47
#define NR_BIND            49
#define NR_LISTEN          50
#define NR_GETSOCKOPT      55
#define NR_FORK            57
#define NR_WAIT4           61
#define NR_KILL            62
#define NR_FCNTL           72
#define NR_FTRUNCATE       77
#define NR_GETPPID         110
#define NR_SCHED_GETAFF    204
#define NR_CLOCK_GETTIME   228
#define NR_CLOCK_NANOSLEEP 230
#define NR_EXIT_GROUP      231
#define NR_EPOLL_CTL       233
#define NR_OPENAT          257
#define NR_EPOLL_PWAIT     281
#define NR_TIMERFD_CREATE  283
#define NR_TIMERFD_SETTIME 286
#define NR_TIMERFD_GETTIME 287
#define NR_ACCEPT4         288
#define NR_EVENTFD2        290
#define NR_EPOLL_CREATE1   291
#define NR_MEMFD_CREATE    319

#define AT_FDCWD           ((u64)(i64)-100)
#define O_RDONLY           0
#define O_RDWR             2
#define O_NONBLOCK         0x800
#define O_CLOEXEC          0x80000

#define PROT_READ          1
#define PROT_WRITE         2
#define MAP_SHARED         1
#define MAP_PRIVATE        2
#define MAP_ANONYMOUS      0x20

#define AF_UNIX            1
#define SOCK_STREAM        1
#define SOCK_CLOEXEC       0x80000
#define SOL_SOCKET         1
#define SO_PEERCRED        17
#define SCM_RIGHTS         1
#define MSG_CMSG_CLOEXEC   0x40000000u

#define MFD_CLOEXEC        1
#define MFD_ALLOW_SEALING  2
#define F_ADD_SEALS        1033
#define F_GET_SEALS        1034
#define F_SEAL_SEAL        0x01
#define F_SEAL_SHRINK      0x02
#define F_SEAL_GROW        0x04
#define F_SEAL_WRITE       0x08

#define EFD_NONBLOCK       0x800
#define EFD_CLOEXEC        0x80000
#define TFD_NONBLOCK       0x800
#define TFD_CLOEXEC        0x80000
#define EPOLL_CLOEXEC      0x80000
#define EPOLL_CTL_ADD      1
#define EPOLLIN            1

#define CLOCK_MONOTONIC    1
#define TIMER_ABSTIME      1
#define SIGUSR1            10
#define SA_RESTORER        0x04000000ULL

#define FBIOGET_VSCREENINFO 0x4600u
#define FBIOPUT_VSCREENINFO 0x4601u
#define FBIOGET_FSCREENINFO 0x4602u
#define FBIOPAN_DISPLAY     0x4606u

#define DEW_GPU_IOC_GET_TIER             0x4701u
#define DEW_GPU_IOC_FLUSH_RECT           0x4702u
#define DRM_IOCTL_VERSION                0xC0406400u
#define DRM_IOCTL_GET_CAP                0xC010640Cu
#define DRM_IOCTL_PRIME_HANDLE_TO_FD     0xC00C642Du
#define DRM_IOCTL_PRIME_FD_TO_HANDLE     0xC00C642Eu
#define DRM_IOCTL_VIRTGPU_GETPARAM       0xC0106443u
#define DRM_IOCTL_MODE_GETRESOURCES      0xC04064A0u
#define DRM_IOCTL_MODE_GETCRTC           0xC06864A1u
#define DRM_IOCTL_MODE_SETCRTC           0xC06864A2u
#define DRM_IOCTL_MODE_GETENCODER        0xC01464A6u
#define DRM_IOCTL_MODE_GETCONNECTOR      0xC05064A7u
#define DRM_IOCTL_MODE_ADDFB             0xC01C64AEu
#define DRM_IOCTL_MODE_RMFB              0xC00464AFu
#define DRM_IOCTL_MODE_PAGE_FLIP         0xC01864B0u
#define DRM_IOCTL_MODE_DIRTYFB           0xC01864B1u
#define DRM_IOCTL_MODE_CREATE_DUMB       0xC02064B2u
#define DRM_IOCTL_MODE_MAP_DUMB          0xC01064B3u
#define DRM_IOCTL_MODE_DESTROY_DUMB      0xC00464B4u
#define DRM_IOCTL_SYNCOBJ_CREATE         0xC00864BFu
#define DRM_IOCTL_SYNCOBJ_DESTROY        0xC00864C0u
#define DRM_IOCTL_SYNCOBJ_WAIT           0xC02864C3u
#define DRM_IOCTL_SYNCOBJ_RESET          0xC01064C4u
#define DRM_IOCTL_SYNCOBJ_SIGNAL         0xC01064C5u

#define VFIO_GET_API_VERSION             0x3B64u
#define VFIO_CHECK_EXTENSION             0x3B65u
#define VFIO_SET_IOMMU                   0x3B66u
#define VFIO_DEVICE_GET_INFO             0x3B6Bu
#define VFIO_DEVICE_GET_REGION_INFO      0x3B6Cu
#define VFIO_IOMMU_GET_INFO              0x3B70u
#define VFIO_IOMMU_MAP_DMA               0x3B71u
#define VFIO_IOMMU_UNMAP_DMA             0x3B72u

#define EVIOCGVERSION       0x80044501u
#define EVIOCGID            0x80084502u
#define EVIOCGNAME_32       0x80204506u
#define EVIOCGNAME_5        0x80054506u
#define EVIOCGBIT_0_8       0x80084520u

#define W_DESKTOP 1280u
#define H_DESKTOP 720u
#define WIN_W     128u
#define WIN_H     128u
#define WIN_BYTES (WIN_W * WIN_H * 4u) /* 65536 bytes */

struct timespec { i64 tv_sec; i64 tv_nsec; };
struct itimerspec { struct timespec it_interval; struct timespec it_value; };
struct epoll_event { u32 events; u64 data; } __attribute__((packed));
struct ucred_s { i32 pid; u32 uid; u32 gid; };
struct k_sigaction_s { u64 sa_handler; u64 sa_flags; u64 sa_restorer; u64 sa_mask; };
struct iovec { void *iov_base; u64 iov_len; };
struct msghdr {
    void *msg_name;
    u32 msg_namelen;
    u32 _pad0;
    struct iovec *msg_iov;
    u64 msg_iovlen;
    void *msg_control;
    u64 msg_controllen;
    u32 msg_flags;
    u32 _pad1;
};
struct cmsghdr_fd {
    u64 cmsg_len;
    i32 cmsg_level;
    i32 cmsg_type;
    i32 fd;
    i32 _pad;
};
struct sockaddr_un {
    u16 sun_family;
    char sun_path[108];
};
struct drm_version_s {
    i32 major, minor, patch;
    u32 _pad;
    u64 name_len;
    char *name;
    u64 date_len;
    char *date;
    u64 desc_len;
    char *desc;
};
struct drm_get_cap_s { u64 cap; u64 val; };
struct drm_create_dumb_s { u32 h, w, bpp, flags, handle, pitch; u64 size; };
struct drm_map_dumb_s { u32 handle, pad; u64 offset; };
struct drm_prime_handle_s { u32 handle, flags; i32 fd; };
struct drm_virtgpu_getparam_s { u64 param; u64 value; };
struct drm_card_res_s {
    u64 fb_id_ptr, crtc_id_ptr, connector_id_ptr, encoder_id_ptr;
    u32 count_fbs, count_crtcs, count_connectors, count_encoders;
    u32 min_w, max_w, min_h, max_h;
};
struct drm_mode_modeinfo_s {
    u32 clock;
    u16 hdisplay, hsync_start, hsync_end, htotal, hskew;
    u16 vdisplay, vsync_start, vsync_end, vtotal, vscan;
    u32 vrefresh, flags, type;
    char name[32];
};
struct drm_mode_crtc_s {
    u64 set_connectors_ptr;
    u32 count_connectors, crtc_id, fb_id, x, y, gamma_size, mode_valid;
    struct drm_mode_modeinfo_s mode;
};
struct drm_mode_get_encoder_s {
    u32 encoder_id, encoder_type, crtc_id, possible_crtcs, possible_clones;
};
struct drm_mode_get_connector_s {
    u64 encoders_ptr, modes_ptr, props_ptr, prop_values_ptr;
    u32 count_modes, count_props, count_encoders;
    u32 encoder_id, connector_id, connector_type, connector_type_id;
    u32 connection, mm_width, mm_height, subpixel, pad;
};
struct drm_mode_fb_cmd_s { u32 fb_id, w, h, pitch, bpp, depth, handle; };
struct drm_mode_page_flip_s { u32 crtc_id, fb_id, flags, reserved; u64 user_data; };
struct drm_mode_dirtyfb_s { u32 fb_id, flags, color, num_clips; u64 clips_ptr; };
struct drm_syncobj_create_s { u32 handle, flags; };
struct drm_syncobj_array_s { u64 handles; u32 count_handles, pad; };
struct drm_syncobj_wait_s {
    u64 handles;
    i64 timeout_nsec;
    u32 count_handles, flags, first_signaled, pad;
    u64 deadline_nsec;
};
struct vfio_iommu_info_s { u32 argsz, flags; u64 iova_pgsizes; u32 cap_offset, pad; };
struct vfio_dma_map_s { u32 argsz, flags; u64 vaddr, iova, size; };
struct vfio_dma_unmap_s { u32 argsz, flags; u64 iova, size; };
struct vfio_dev_info_s { u32 argsz, flags, num_regions, num_irqs, cap_offset, pad; };
struct vfio_region_info_s { u32 argsz, flags, index, cap_offset; u64 size, offset; };
struct gpu_rect_s { u32 x, y, w, h; };
/* Real Wayland wire framing: header (obj_id u32, size_opcode u32 = (size << 16) | opcode) + payload */
struct wl_wire_commit_pkt {
    u32 obj_id;       /* wl_shm = 3 */
    u32 size_opcode;  /* (24 << 16) | 0 (create_pool) */
    u32 pool_id;      /* new_id = 4 */
    u32 w;
    u32 h;
    u32 checksum;
};

static volatile u32 g_sig_hits = 0;

extern void sig_restorer_trampoline(void);
__asm__(
    ".globl sig_restorer_trampoline\n"
    "sig_restorer_trampoline:\n"
    "  mov $15, %rax\n"
    "  syscall\n"
    "  ud2\n"
);

static void sigusr1_fpu_clobber_handler(int sig) {
    if (sig != SIGUSR1) fail("sigusr1 wrong signum", sig);
    /* Deliberately clobber XMM0..XMM3 with SSE2 math inside signal handler! */
    __m128d z0 = _mm_set_pd(99.5, -42.25);
    __m128d z1 = _mm_set_pd(1234.5, 6789.125);
    __m128d z2 = _mm_mul_pd(z0, z1);
    __m128d z3 = _mm_add_pd(z2, z0);
    __asm__ volatile("" : "+x"(z0), "+x"(z1), "+x"(z2), "+x"(z3));
    volatile double sink[2] __attribute__((aligned(16)));
    _mm_store_pd((double *)sink, z3);
    if (sink[0] < 0.0) g_sig_hits++;
}

static void test_signal_fpu_preservation(void) {
    struct k_sigaction_s sa;
    sa.sa_handler = (u64)&sigusr1_fpu_clobber_handler;
    sa.sa_flags = SA_RESTORER;
    sa.sa_restorer = (u64)&sig_restorer_trampoline;
    sa.sa_mask = 0;
    i64 rc = sc6(NR_RT_SIGACTION, SIGUSR1, (u64)&sa, 0, 8, 0, 0);
    if (rc < 0) fail("rt_sigaction SIGUSR1", rc);

    i64 my_pid = sc3(NR_GETPID, 0, 0, 0);
    static const double sig_in[2] __attribute__((aligned(16))) = { 1.4142135623730951, 1.618033988749895 };
    volatile double out[2] __attribute__((aligned(16))) = { 0.0, 0.0 };
    i64 kill_rc;
    /* Keep xmm0 and xmm3 live across the raw `syscall` instruction (NO C call in between!) */
    __asm__ volatile(
        "movapd (%3), %%xmm0\n\t"
        "movapd (%3), %%xmm3\n\t"
        "syscall\n\t"
        "addpd %%xmm3, %%xmm0\n\t"
        "movapd %%xmm0, (%4)\n\t"
        : "=a"(kill_rc)
        : "a"((u64)NR_KILL), "D"((u64)my_pid), "r"(sig_in), "r"(out), "S"((u64)SIGUSR1)
        : "rcx", "r11", "xmm0", "xmm3", "memory"
    );
    if (kill_rc < 0) fail("kill self SIGUSR1", kill_rc);
    if (g_sig_hits != 1u ||
        !(out[0] >= 2.828427 && out[0] <= 2.828428) ||
        !(out[1] >= 3.236067 && out[1] <= 3.236068)) {
        fail("SIG_XMM", (i64)g_sig_hits);
    }
}

static void test_drm_kms_render_syncobj(i64 drm_fd) {
    struct drm_get_cap_s cap_prime = { 5, 0 };
    i64 rc = ioc(drm_fd, DRM_IOCTL_GET_CAP, (u64)&cap_prime);
    if (rc < 0 || cap_prime.val != 3u) fail("CAP_PRIME", rc);
    struct drm_get_cap_s cap_sync = { 19, 0 };
    rc = ioc(drm_fd, DRM_IOCTL_GET_CAP, (u64)&cap_sync);
    if (rc < 0 || cap_sync.val != 1u) fail("CAP_SYNCOBJ", rc);

    u32 crtc_id = 0, conn_id = 0, enc_id = 0;
    struct drm_card_res_s res;
    zero_mem(&res, sizeof(res));
    res.crtc_id_ptr = (u64)&crtc_id;
    res.connector_id_ptr = (u64)&conn_id;
    res.encoder_id_ptr = (u64)&enc_id;
    res.count_crtcs = 1;
    res.count_connectors = 1;
    res.count_encoders = 1;
    rc = ioc(drm_fd, DRM_IOCTL_MODE_GETRESOURCES, (u64)&res);
    if (rc < 0 || res.count_crtcs != 1u || crtc_id != 31u || enc_id != 32u || conn_id != 33u) {
        fail("GETRES", rc);
    }

    u32 conn_enc = 0;
    struct drm_mode_modeinfo_s conn_mode;
    zero_mem(&conn_mode, sizeof(conn_mode));
    struct drm_mode_get_connector_s gconn;
    zero_mem(&gconn, sizeof(gconn));
    gconn.encoders_ptr = (u64)&conn_enc;
    gconn.modes_ptr = (u64)&conn_mode;
    gconn.count_modes = 1;
    gconn.count_encoders = 1;
    gconn.connector_id = conn_id;
    rc = ioc(drm_fd, DRM_IOCTL_MODE_GETCONNECTOR, (u64)&gconn);
    if (rc < 0 || gconn.connection != 1u || conn_enc != 32u || conn_mode.vrefresh != 60u) {
        fail("GETCONN", rc);
    }

    struct drm_mode_get_encoder_s genc;
    zero_mem(&genc, sizeof(genc));
    genc.encoder_id = enc_id;
    rc = ioc(drm_fd, DRM_IOCTL_MODE_GETENCODER, (u64)&genc);
    if (rc < 0 || genc.crtc_id != 31u || genc.possible_crtcs != 1u) fail("GETENC", rc);

    struct drm_mode_crtc_s gcrtc;
    zero_mem(&gcrtc, sizeof(gcrtc));
    gcrtc.crtc_id = crtc_id;
    rc = ioc(drm_fd, DRM_IOCTL_MODE_GETCRTC, (u64)&gcrtc);
    if (rc < 0 || gcrtc.mode_valid != 1u) fail("GETCRTC", rc);

    struct drm_create_dumb_s dumb = { H_DESKTOP, W_DESKTOP, 32, 0, 0, 0, 0 };
    rc = ioc(drm_fd, DRM_IOCTL_MODE_CREATE_DUMB, (u64)&dumb);
    if (rc < 0 || dumb.handle != 1u || dumb.pitch != W_DESKTOP * 4u) fail("CREATE_DUMB", rc);
    struct drm_map_dumb_s mdumb = { dumb.handle, 0, 0 };
    rc = ioc(drm_fd, DRM_IOCTL_MODE_MAP_DUMB, (u64)&mdumb);
    if (rc < 0 || mdumb.offset != 0x10000000ULL) fail("MAP_DUMB", rc);

    struct drm_mode_fb_cmd_s fbcmd = { 0, W_DESKTOP, H_DESKTOP, W_DESKTOP * 4u, 32, 24, dumb.handle };
    rc = ioc(drm_fd, DRM_IOCTL_MODE_ADDFB, (u64)&fbcmd);
    if (rc < 0 || fbcmd.fb_id == 0u) fail("ADDFB", rc);

    gcrtc.fb_id = fbcmd.fb_id;
    rc = ioc(drm_fd, DRM_IOCTL_MODE_SETCRTC, (u64)&gcrtc);
    if (rc < 0) fail("SETCRTC", rc);

    struct drm_mode_page_flip_s pflip = { crtc_id, fbcmd.fb_id, 0, 0, 0 };
    rc = ioc(drm_fd, DRM_IOCTL_MODE_PAGE_FLIP, (u64)&pflip);
    if (rc < 0) fail("PAGE_FLIP", rc);

    u32 d_handle = dumb.handle;
    rc = ioc(drm_fd, DRM_IOCTL_MODE_DESTROY_DUMB, (u64)&d_handle);
    if (rc != -16) fail("DUMB_EBUSY", rc);

    struct drm_mode_dirtyfb_s dirty = { fbcmd.fb_id, 0, 0, 0, 0 };
    rc = ioc(drm_fd, DRM_IOCTL_MODE_DIRTYFB, (u64)&dirty);
    if (rc < 0) fail("DIRTYFB", rc);

    struct drm_prime_handle_s pexp = { dumb.handle, O_CLOEXEC | O_RDWR, -1 };
    rc = ioc(drm_fd, DRM_IOCTL_PRIME_HANDLE_TO_FD, (u64)&pexp);
    if (rc < 0 || pexp.fd < 0) fail("PRIME_EXP", rc);

    i64 rfd = sc3(NR_OPENAT, AT_FDCWD, (u64)"/dev/dri/renderD128", O_RDWR | O_CLOEXEC);
    if (rfd < 0) fail("renderD128", rfd);

    if (ioc(rfd, DRM_IOCTL_MODE_SETCRTC, (u64)&gcrtc) != -13) fail("R_SETCRTC", 0);
    if (ioc(rfd, DRM_IOCTL_MODE_CREATE_DUMB, (u64)&dumb) != -13) fail("R_DUMB", 0);

    struct drm_prime_handle_s pimp = { 0, 0, pexp.fd };
    rc = ioc(rfd, DRM_IOCTL_PRIME_FD_TO_HANDLE, (u64)&pimp);
    if (rc < 0 || pimp.handle != 1u) fail("PRIME_IMP", rc);

    struct drm_syncobj_create_s sc = { 0, 0 };
    rc = ioc(rfd, DRM_IOCTL_SYNCOBJ_CREATE, (u64)&sc);
    if (rc < 0 || sc.handle == 0u) fail("SYNC_CR", rc);
    u32 sh = sc.handle;
    struct drm_syncobj_wait_s sw = { (u64)&sh, 0, 1, 1, 99, 0, 0 };
    if (ioc(rfd, DRM_IOCTL_SYNCOBJ_WAIT, (u64)&sw) != -62) fail("SYNC_W0", 0);
    struct drm_syncobj_array_s sa = { (u64)&sh, 1, 0 };
    if (ioc(rfd, DRM_IOCTL_SYNCOBJ_SIGNAL, (u64)&sa) < 0) fail("SYNC_SIG", 0);
    if (ioc(rfd, DRM_IOCTL_SYNCOBJ_WAIT, (u64)&sw) < 0 || sw.first_signaled != 0u) fail("SYNC_W1", 0);
    if (ioc(rfd, DRM_IOCTL_SYNCOBJ_RESET, (u64)&sa) < 0) fail("SYNC_RST", 0);
    if (ioc(rfd, DRM_IOCTL_SYNCOBJ_WAIT, (u64)&sw) != -62) fail("SYNC_W2", 0);
    if (ioc(rfd, DRM_IOCTL_SYNCOBJ_DESTROY, (u64)&sc) < 0) fail("SYNC_DEL", 0);

    u64 v3d_val = 99;
    struct drm_virtgpu_getparam_s gp = { 1, (u64)&v3d_val };
    rc = ioc(rfd, DRM_IOCTL_VIRTGPU_GETPARAM, (u64)&gp);
    if (rc < 0 || v3d_val > 1u) fail("VGPU_GP", rc);

    (void)sc3(NR_CLOSE, (u64)rfd, 0, 0);
    (void)sc3(NR_CLOSE, (u64)pexp.fd, 0, 0);

    u32 rm_id = fbcmd.fb_id;
    if (ioc(drm_fd, DRM_IOCTL_MODE_RMFB, (u64)&rm_id) < 0) fail("RMFB", 0);
    if (ioc(drm_fd, DRM_IOCTL_MODE_DESTROY_DUMB, (u64)&d_handle) < 0) fail("DEL_DUMB", 0);
}

static void test_vfio_type1v2(void) {
    i64 vfd = sc3(NR_OPENAT, AT_FDCWD, (u64)"/dev/vfio/vfio", O_RDWR | O_CLOEXEC);
    if (vfd < 0) fail("open vfio", vfd);

    if (ioc(vfd, VFIO_GET_API_VERSION, 0) != 0) fail("VFIO_VER", 0);
    if (ioc(vfd, VFIO_CHECK_EXTENSION, 3) != 1) fail("VFIO_EXT", 0);
    if (ioc(vfd, VFIO_SET_IOMMU, 3) != 0) fail("VFIO_SET", 0);
    if (ioc(vfd, VFIO_SET_IOMMU, 3) != -22) fail("VFIO_SET2", 0);

    struct vfio_iommu_info_s info = { sizeof(info), 0, 0, 0, 0 };
    if (ioc(vfd, VFIO_IOMMU_GET_INFO, (u64)&info) != 0 || info.iova_pgsizes < 4096u) fail("VFIO_INFO", 0);

    i64 dma_va = sc6(NR_MMAP, 0, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, (u64)(i64)-1, 0);
    if (dma_va < 0) fail("vfio mmap", dma_va);
    *(volatile u64 *)(u64)dma_va = 0xDEADBEEFCAFEBABEULL;

    struct vfio_dma_map_s dmap = { sizeof(dmap), 3, (u64)dma_va, 0x10000000ULL, 4096 };
    if (ioc(vfd, VFIO_IOMMU_MAP_DMA, (u64)&dmap) != 0) fail("VFIO_MAP", 0);
    if (ioc(vfd, VFIO_IOMMU_MAP_DMA, (u64)&dmap) != -17) fail("VFIO_OVL", 0);
    struct vfio_dma_map_s bad_map = { sizeof(bad_map), 3, 0x30000000ULL, 0x20000000ULL, 4096 };
    if (ioc(vfd, VFIO_IOMMU_MAP_DMA, (u64)&bad_map) != -14) fail("VFIO_FLT", 0);

    struct vfio_dma_unmap_s dunmap = { sizeof(dunmap), 0, 0x10000000ULL, 4096 };
    if (ioc(vfd, VFIO_IOMMU_UNMAP_DMA, (u64)&dunmap) != 0 || dunmap.size != 4096u) fail("VFIO_UNMAP", 0);
    /* Second unmap of same range MUST fail with -ENOENT (-2) and rewrite dunmap.size to 0 */
    dunmap.size = 4096;
    if (ioc(vfd, VFIO_IOMMU_UNMAP_DMA, (u64)&dunmap) != -2 || dunmap.size != 0u) fail("VFIO_UNMAP0", (i64)dunmap.size);

    struct vfio_dev_info_s dinfo = { sizeof(dinfo), 0, 0, 0, 0, 0 };
    if (ioc(vfd, VFIO_DEVICE_GET_INFO, (u64)&dinfo) != 0 || dinfo.num_regions != 6u) fail("VFIO_DINFO", 0);
    struct vfio_region_info_s rinfo = { sizeof(rinfo), 0xDEADu, 0, 0xDEADu, 0xDEADu, 0xDEADu };
    if (ioc(vfd, VFIO_DEVICE_GET_REGION_INFO, (u64)&rinfo) != 0 || rinfo.size != 4096u || rinfo.flags != 3u) {
        fail("VFIO_RINFO", (i64)rinfo.size);
    }

    (void)sc3(NR_MUNMAP, (u64)dma_va, 4096, 0);
    (void)sc3(NR_CLOSE, (u64)vfd, 0, 0);
}

static u32 pack_xrgb(u32 r, u32 g, u32 b) {
    return (0xFFu << 24) | ((r & 0xFFu) << 16) | ((g & 0xFFu) << 8) | (b & 0xFFu);
}

static __attribute__((noinline)) void fill_rect(u32 *fb, u32 stride_px, u32 x0, u32 y0, u32 rw, u32 rh, u32 color) {
    for (u32 y = y0; y < y0 + rh; y++) {
        u32 *row = fb + (u64)y * stride_px + x0;
        for (u32 x = 0; x < rw; x++) row[x] = color;
    }
}

static __attribute__((noinline)) void run_wayland_client(void) {
    i64 sock = sc3(NR_SOCKET, AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (sock < 0) fail("client socket", sock);

    struct sockaddr_un addr;
    zero_mem(&addr, sizeof(addr));
    addr.sun_family = AF_UNIX;
    const char *path = "/run/wayland-0";
    for (u64 i = 0; path[i]; i++) addr.sun_path[i] = path[i];

    i64 crc = -1;
    for (int tries = 0; tries < 32; tries++) {
        crc = sc3(NR_CONNECT, (u64)sock, (u64)&addr, sizeof(addr));
        if (crc == 0) break;
        (void)sc3(NR_SCHED_YIELD, 0, 0, 0);
    }
    if (crc < 0) fail("client connect", crc);

    i64 mfd = sc3(NR_MEMFD_CREATE, (u64)"wl_shm_win", MFD_ALLOW_SEALING | MFD_CLOEXEC, 0);
    if (mfd < 0) fail("memfd_create", mfd);
    if (sc3(NR_FTRUNCATE, (u64)mfd, WIN_BYTES, 0) < 0) fail("memfd ftruncate", 0);

    i64 map = sc6(NR_MMAP, 0, WIN_BYTES, PROT_READ | PROT_WRITE, MAP_SHARED, (u64)mfd, 0);
    if (map < 0) fail("client mmap", map);

    if (sc3(NR_FCNTL, (u64)mfd, F_ADD_SEALS, F_SEAL_WRITE) != -16) fail("SEAL_EBUSY", 0);

    /* Render smooth SSE2 floating-point gradient + border into shared memfd across yields */
    __m128 scale = _mm_set_ps(255.0f, 1.9921875f, 1.9921875f, 1.5f);
    __m128 bias  = _mm_set_ps(0.0f, 24.0f, 18.0f, 60.0f);
    u32 *px = (u32 *)(u64)map;
    u32 checksum = 0x13579BDFu;
    for (u32 y = 0; y < WIN_H; y++) {
        if ((y & 31u) == 16u) (void)sc3(NR_SCHED_YIELD, 0, 0, 0);
        for (u32 x = 0; x < WIN_W; x++) {
            __m128 coord = _mm_set_ps(0.0f, (float)x, (float)y, (float)((x + y) >> 1));
            __m128 rgb = _mm_add_ps(_mm_mul_ps(coord, scale), bias);
            float out[4] __attribute__((aligned(16)));
            _mm_store_ps(out, rgb);
            u32 r = (u32)out[0] & 0xFFu;
            u32 g = (u32)out[1] & 0xFFu;
            u32 b = (u32)out[2] & 0xFFu;
            u32 c;
            if (y < 18u) c = pack_xrgb(42, 130, 218);
            else if (x < 2u || x >= WIN_W - 2u || y >= WIN_H - 2u) c = pack_xrgb(210, 230, 255);
            else c = pack_xrgb(r, g, b);
            px[y * WIN_W + x] = c;
            checksum = ((checksum << 5) | (checksum >> 27)) ^ c;
        }
    }

    if (sc3(NR_MUNMAP, (u64)map, WIN_BYTES, 0) < 0) fail("client munmap", 0);

    u64 want_seals = F_SEAL_SHRINK | F_SEAL_GROW | F_SEAL_WRITE | F_SEAL_SEAL;
    if (sc3(NR_FCNTL, (u64)mfd, F_ADD_SEALS, want_seals) < 0) fail("ADD_SEALS", 0);
    if ((u64)sc3(NR_FCNTL, (u64)mfd, F_GET_SEALS, 0) != want_seals) fail("GET_SEALS", 0);
    if (sc3(NR_FTRUNCATE, (u64)mfd, 4096, 0) != -1) fail("sealed ftrunc", 0);

    i64 my_pid = sc3(NR_GETPID, 0, 0, 0);
    i64 ppid = sc3(NR_GETPPID, 0, 0, 0);
    struct ucred_s srv_cred = { -1, 99, 99 };
    u32 clen = sizeof(srv_cred);
    if (sc6(NR_GETSOCKOPT, (u64)sock, SOL_SOCKET, SO_PEERCRED, (u64)&srv_cred, (u64)&clen, 0) < 0 ||
        srv_cred.pid != (i32)ppid || srv_cred.pid == (i32)my_pid) {
        fail("cli PEERCRED", srv_cred.pid);
    }

    u32 wl_get_reg[3] = { 1u, (12u << 16) | 1u, 2u };
    if (sc3(NR_WRITE, (u64)sock, (u64)wl_get_reg, sizeof(wl_get_reg)) != (i64)sizeof(wl_get_reg)) {
        fail("wl_get_reg", 0);
    }

    struct wl_wire_commit_pkt msg = { 3u, (24u << 16) | 0u, 4u, WIN_W, WIN_H, checksum };
    struct iovec iov = { &msg, sizeof(msg) };
    struct cmsghdr_fd cmsg = { 20, SOL_SOCKET, SCM_RIGHTS, (i32)mfd, 0 };
    struct msghdr mh;
    zero_mem(&mh, sizeof(mh));
    mh.msg_iov = &iov;
    mh.msg_iovlen = 1;
    mh.msg_control = &cmsg;
    mh.msg_controllen = 24;

    if (sc3(NR_SENDMSG, (u64)sock, (u64)&mh, 0) != (i64)sizeof(msg)) fail("cli sendmsg", 0);

    u8 ack = 0;
    i64 rd = -11;
    for (int t = 0; t < 128; t++) {
        rd = sc3(NR_READ, (u64)sock, (u64)&ack, 1);
        if (rd == 1) break;
        (void)sc3(NR_SCHED_YIELD, 0, 0, 0);
    }
    if (rd != 1 || ack != 0xA5u) fail("cli ACK", rd);

    (void)sc3(NR_CLOSE, (u64)mfd, 0, 0);
    (void)sc3(NR_CLOSE, (u64)sock, 0, 0);
    (void)sc3(NR_EXIT_GROUP, 0, 0, 0);
    for (;;) {}
}

void desktop_main(void) {
    wr_str("desktop: starting M13 multi-process compositor\n");

    /* 1. Probe /dev/dri/card0 DRM KMS, /dev/dri/renderD128, Syncobj, PRIME, VirtGPU, VFIO, & Signal FPU */
    test_signal_fpu_preservation();

    i64 drm_fd = sc3(NR_OPENAT, AT_FDCWD, (u64)"/dev/dri/card0", O_RDWR | O_CLOEXEC);
    if (drm_fd < 0) fail("card0", drm_fd);

    char drv_name[16];
    zero_mem(drv_name, sizeof(drv_name));
    struct drm_version_s ver;
    zero_mem(&ver, sizeof(ver));
    ver.name_len = 15;
    ver.name = drv_name;
    i64 rc = ioc(drm_fd, DRM_IOCTL_VERSION, (u64)&ver);
    if (rc < 0 || ver.major != 1 || ver.name_len != 5 || !str_eq(drv_name, "dewos")) fail("DRM_VER", rc);

    struct drm_get_cap_s cap = { 1, 0 };
    rc = ioc(drm_fd, DRM_IOCTL_GET_CAP, (u64)&cap);
    if (rc < 0 || cap.val != 1) fail("CAP_DUMB", rc);

    u32 tier_info[4] = { 99, 0, 0, 0 };
    rc = ioc(drm_fd, DEW_GPU_IOC_GET_TIER, (u64)tier_info);
    if (rc < 0 || tier_info[0] < 1u || tier_info[0] > 4u || tier_info[1] < 320u || tier_info[2] < 200u) {
        fail("GET_TIER", rc);
    }

    test_vfio_type1v2();

    struct gpu_rect_s bad_rect = { 9999, 0, 100, 100 };
    if (ioc(drm_fd, DEW_GPU_IOC_FLUSH_RECT, (u64)&bad_rect) >= 0) fail("FLUSH_OOB", 0);

    /* 2. Open /dev/fb0, switch Bochs VBE to 1280x720x32bpp double-buffered, mmap WC VRAM */
    i64 fb_fd = sc3(NR_OPENAT, AT_FDCWD, (u64)"/dev/fb0", O_RDWR | O_CLOEXEC);
    if (fb_fd < 0) fail("fb0", fb_fd);

    u32 vinfo[40];
    rc = ioc(fb_fd, FBIOGET_VSCREENINFO, (u64)vinfo);
    if (rc < 0 || vinfo[0] != 320u || vinfo[1] != 200u) fail("FB_GETV", rc);

    vinfo[0] = W_DESKTOP;
    vinfo[1] = H_DESKTOP;
    vinfo[2] = W_DESKTOP;
    vinfo[3] = H_DESKTOP * 2u;
    vinfo[4] = 0u;
    vinfo[5] = 0u;
    vinfo[6] = 32u;
    if (ioc(fb_fd, FBIOPUT_VSCREENINFO, (u64)vinfo) < 0) fail("FB_PUTV", 0);

    /* Now that Bochs VBE scanout is 1280x720, run full DRM KMS + renderD128 + Syncobj + PRIME suite! */
    test_drm_kms_render_syncobj(drm_fd);

    u32 vcheck[40];
    rc = ioc(fb_fd, FBIOGET_VSCREENINFO, (u64)vcheck);
    if (rc < 0 || vcheck[0] != W_DESKTOP || vcheck[1] != H_DESKTOP || vcheck[3] != H_DESKTOP * 2u) {
        fail("FB_VCHK", rc);
    }

    u8 finfo[80] __attribute__((aligned(8)));
    rc = ioc(fb_fd, FBIOGET_FSCREENINFO, (u64)finfo);
    if (rc < 0 || !str_eq((const char *)finfo, "DewOS-FB")) fail("FB_GETF", rc);
    u32 smem_len = *(u32 *)(finfo + 24);
    u32 line_len = *(u32 *)(finfo + 48);
    if (smem_len != W_DESKTOP * H_DESKTOP * 4u * 2u || line_len != W_DESKTOP * 4u) fail("FB_GEOM", smem_len);

    u64 fb_bytes = (u64)smem_len;
    i64 fb_map = sc6(NR_MMAP, 0, fb_bytes, PROT_READ | PROT_WRITE, MAP_SHARED, (u64)fb_fd, 0);
    if (fb_map < 0) fail("FB_MMAP", fb_map);

    /* 3. Open /dev/input/event0 & event1 and verify evdev ioctls + unique st_ino */
    i64 ev0 = sc3(NR_OPENAT, AT_FDCWD, (u64)"/dev/input/event0", O_RDONLY | O_NONBLOCK | O_CLOEXEC);
    i64 ev1 = sc3(NR_OPENAT, AT_FDCWD, (u64)"/dev/input/event1", O_RDONLY | O_NONBLOCK | O_CLOEXEC);
    if (ev0 < 0 || ev1 < 0) fail("evdev", ev0 < 0 ? ev0 : ev1);

    u32 ev_ver = 0;
    if (ioc(ev0, EVIOCGVERSION, (u64)&ev_ver) < 0 || ev_ver != 0x00010001u) fail("EV_VER", 0);
    u16 ev_id[4] = { 0, 0, 0, 0 };
    if (ioc(ev0, EVIOCGID, (u64)ev_id) < 0 || ev_id[0] == 0u) fail("EV_ID", 0);

    char ev_name[32];
    zero_mem(ev_name, sizeof(ev_name));
    if (ioc(ev0, EVIOCGNAME_32, (u64)ev_name) < 0 || !str_eq(ev_name, "DewOS-Kbd")) fail("EV_NAME", 0);

    char short_name[5] = { 'X','X','X','X','X' };
    if (ioc(ev1, EVIOCGNAME_5, (u64)short_name) < 0 || short_name[4] != 0 || !str_eq(short_name, "DewO")) {
        fail("EV_TRUNC", 0);
    }

    u64 ev1_bits = 0;
    if (ioc(ev1, EVIOCGBIT_0_8, (u64)&ev1_bits) < 0 || (ev1_bits & 7ULL) != 7ULL) fail("EV_BIT", 0);

    u8 st_fb[144] __attribute__((aligned(8)));
    u8 st_drm[144] __attribute__((aligned(8)));
    u8 st_e0[144] __attribute__((aligned(8)));
    if (sc3(NR_FSTAT, (u64)fb_fd, (u64)st_fb, 0) < 0) fail("fstat0", 0);
    if (sc3(NR_FSTAT, (u64)drm_fd, (u64)st_drm, 0) < 0) fail("fstat1", 0);
    if (sc3(NR_FSTAT, (u64)ev0, (u64)st_e0, 0) < 0) fail("fstat2", 0);
    u64 ino_fb = *(u64 *)(st_fb + 8), ino_drm = *(u64 *)(st_drm + 8), ino_e0 = *(u64 *)(st_e0 + 8);
    if (ino_fb == ino_drm || ino_fb == ino_e0 || ino_drm == ino_e0) fail("ino_dup", 0);

    u8 ev_buf[24];
    i64 erd = sc3(NR_READ, (u64)ev0, (u64)ev_buf, 24);
    if (erd != -11 && erd != 24) fail("ev_rd", erd);

    /* 4. sched_getaffinity + eventfd2 + timerfd + epoll_create1 + AF_UNIX listen */
    u64 cpu_mask = 0;
    if (sc3(NR_SCHED_GETAFF, 0, 8, (u64)&cpu_mask) < 0 || cpu_mask == 0) fail("getaff", 0);

    i64 efd = sc3(NR_EVENTFD2, 0, EFD_NONBLOCK | EFD_CLOEXEC, 0);
    if (efd < 0) fail("eventfd2", efd);

    i64 tfd = sc3(NR_TIMERFD_CREATE, CLOCK_MONOTONIC, TFD_NONBLOCK | TFD_CLOEXEC, 0);
    if (tfd < 0) fail("tfd_cr", tfd);
    struct itimerspec tspec;
    tspec.it_interval.tv_sec = 0;
    tspec.it_interval.tv_nsec = 16666666L;
    tspec.it_value.tv_sec = 0;
    tspec.it_value.tv_nsec = 16666666L;
    if (sc6(NR_TIMERFD_SETTIME, (u64)tfd, 0, (u64)&tspec, 0, 0, 0) < 0) fail("tfd_set", 0);
    struct itimerspec tcur;
    if (sc3(NR_TIMERFD_GETTIME, (u64)tfd, (u64)&tcur, 0) < 0 || tcur.it_interval.tv_nsec != 16666666L) {
        fail("tfd_get", tcur.it_interval.tv_nsec);
    }

    i64 ep = sc3(NR_EPOLL_CREATE1, EPOLL_CLOEXEC, 0, 0);
    if (ep < 0) fail("epoll", ep);

    i64 srv = sc3(NR_SOCKET, AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (srv < 0) fail("srv_sock", srv);

    struct sockaddr_un saddr;
    zero_mem(&saddr, sizeof(saddr));
    saddr.sun_family = AF_UNIX;
    const char *wpath = "/run/wayland-0";
    for (u64 i = 0; wpath[i]; i++) saddr.sun_path[i] = wpath[i];
    if (sc3(NR_BIND, (u64)srv, (u64)&saddr, sizeof(saddr)) < 0) fail("bind", 0);
    if (sc3(NR_LISTEN, (u64)srv, 4, 0) < 0) fail("listen", 0);

    struct epoll_event ev_reg;
    ev_reg.events = EPOLLIN;
    ev_reg.data = (u64)efd;
    if (sc6(NR_EPOLL_CTL, (u64)ep, EPOLL_CTL_ADD, (u64)efd, (u64)&ev_reg, 0, 0) < 0) fail("ep_efd", 0);
    ev_reg.data = (u64)tfd;
    if (sc6(NR_EPOLL_CTL, (u64)ep, EPOLL_CTL_ADD, (u64)tfd, (u64)&ev_reg, 0, 0) < 0) fail("ep_tfd", 0);
    ev_reg.data = (u64)ev0;
    if (sc6(NR_EPOLL_CTL, (u64)ep, EPOLL_CTL_ADD, (u64)ev0, (u64)&ev_reg, 0, 0) < 0) fail("ep_ev0", 0);

    i64 pid = sc3(NR_FORK, 0, 0, 0);
    if (pid < 0) fail("fork", pid);
    if (pid == 0) run_wayland_client();

    /* Hold live xmm0 & xmm2 across raw sched_yield syscalls while child renders SSE2 gradient! */
    static const double ctx_in[2] __attribute__((aligned(16))) = { 2.718281828459045, 3.141592653589793 };
    volatile double ctx_out[2] __attribute__((aligned(16))) = { 0.0, 0.0 };
    for (int yi = 0; yi < 4; yi++) {
        i64 yrc;
        __asm__ volatile(
            "movapd (%1), %%xmm0\n\t"
            "movapd (%1), %%xmm2\n\t"
            "syscall\n\t"
            "addpd %%xmm2, %%xmm0\n\t"
            "movapd %%xmm0, (%2)\n\t"
            : "=a"(yrc)
            : "r"(ctx_in), "r"(ctx_out), "a"((u64)NR_SCHED_YIELD)
            : "rcx", "r11", "xmm0", "xmm2", "memory"
        );
        if (yrc < 0 ||
            !(ctx_out[0] >= 5.436563 && ctx_out[0] <= 5.436564) ||
            !(ctx_out[1] >= 6.283185 && ctx_out[1] <= 6.283186)) {
            fail("XMM_CTX", yrc);
        }
    }

    i64 cli = -11;
    for (int t = 0; t < 128; t++) {
        cli = sc6(NR_ACCEPT4, (u64)srv, 0, 0, SOCK_CLOEXEC, 0, 0);
        if (cli >= 0) break;
        (void)sc3(NR_SCHED_YIELD, 0, 0, 0);
    }
    if (cli < 0) fail("accept4", cli);

    struct ucred_s cli_cred = { -1, 99, 99 };
    u32 clen = sizeof(cli_cred);
    if (sc6(NR_GETSOCKOPT, (u64)cli, SOL_SOCKET, SO_PEERCRED, (u64)&cli_cred, (u64)&clen, 0) < 0 ||
        cli_cred.pid != (i32)pid) {
        fail("srv PEERCRED", cli_cred.pid);
    }

    u32 wl_reg_rx[3] = { 0, 0, 0 };
    i64 grd = -11;
    for (int t = 0; t < 128; t++) {
        grd = sc3(NR_READ, (u64)cli, (u64)wl_reg_rx, sizeof(wl_reg_rx));
        if (grd > 0) break;
        (void)sc3(NR_SCHED_YIELD, 0, 0, 0);
    }
    if (grd != (i64)sizeof(wl_reg_rx) || wl_reg_rx[0] != 1u || wl_reg_rx[1] != ((12u << 16) | 1u) || wl_reg_rx[2] != 2u) {
        fail("wl_reg_rx", grd);
    }

    struct wl_wire_commit_pkt rmsg;
    zero_mem(&rmsg, sizeof(rmsg));
    struct iovec riov = { &rmsg, sizeof(rmsg) };
    struct cmsghdr_fd rcmsg;
    zero_mem(&rcmsg, sizeof(rcmsg));
    struct msghdr rmh;
    zero_mem(&rmh, sizeof(rmh));
    rmh.msg_iov = &riov;
    rmh.msg_iovlen = 1;
    rmh.msg_control = &rcmsg;
    rmh.msg_controllen = sizeof(rcmsg);

    i64 rcv = -11;
    for (int t = 0; t < 128; t++) {
        rcv = sc3(NR_RECVMSG, (u64)cli, (u64)&rmh, MSG_CMSG_CLOEXEC);
        if (rcv > 0) break;
        (void)sc3(NR_SCHED_YIELD, 0, 0, 0);
    }
    if (rcv != (i64)sizeof(rmsg) || rmsg.obj_id != 3u || rmsg.size_opcode != ((24u << 16) | 0u) ||
        rmsg.pool_id != 4u || rmsg.w != WIN_W || rmsg.h != WIN_H ||
        rcmsg.cmsg_level != SOL_SOCKET || rcmsg.cmsg_type != SCM_RIGHTS || rcmsg.cmsg_len < 20 || rcmsg.fd < 0) {
        fail("recvmsg", rcv);
    }

    i64 win_fd = (i64)rcmsg.fd;
    i64 win_map = sc6(NR_MMAP, 0, WIN_BYTES, PROT_READ, MAP_SHARED, (u64)win_fd, 0);
    if (win_map < 0) fail("win_mmap", win_map);

    u32 *win_px = (u32 *)(u64)win_map;
    u32 verify_sum = 0x13579BDFu;
    for (u32 i = 0; i < WIN_W * WIN_H; i++) {
        u32 c = win_px[i];
        verify_sum = ((verify_sum << 5) | (verify_sum >> 27)) ^ c;
    }
    if (verify_sum != rmsg.checksum) fail("px_sum", verify_sum);

    /* 6. Composite full 1280x720 desktop into back buffer (yoffset = 720) on WC /dev/fb0! */
    u32 *back = ((u32 *)(u64)fb_map) + (u64)W_DESKTOP * H_DESKTOP;
    for (u32 y = 0; y < H_DESKTOP; y++) {
        float yf = (float)y * (1.0f / (float)H_DESKTOP);
        u32 r = (u32)(14.0f + yf * 26.0f);
        u32 g = (u32)(24.0f + yf * 54.0f);
        u32 b = (u32)(48.0f + yf * 88.0f);
        u32 row_c = pack_xrgb(r, g, b);
        u32 *row = back + (u64)y * W_DESKTOP;
        for (u32 x = 0; x < W_DESKTOP; x++) {
            u32 xr = (x >> 4) & 31u;
            row[x] = row_c + (xr << 8);
        }
    }
    fill_rect(back, W_DESKTOP, 0, 0, W_DESKTOP, 32, pack_xrgb(18, 22, 34));
    fill_rect(back, W_DESKTOP, 0, 32, W_DESKTOP, 2, pack_xrgb(72, 160, 255));
    fill_rect(back, W_DESKTOP, 108, 108, 460, 360, pack_xrgb(8, 12, 20));
    fill_rect(back, W_DESKTOP, 100, 100, 460, 360, pack_xrgb(24, 28, 40));
    fill_rect(back, W_DESKTOP, 100, 100, 460, 28, pack_xrgb(52, 108, 210));
    fill_rect(back, W_DESKTOP, 118, 148, 320, 14, pack_xrgb(110, 240, 170));
    fill_rect(back, W_DESKTOP, 118, 174, 240, 14, pack_xrgb(180, 210, 255));
    fill_rect(back, W_DESKTOP, 118, 200, 380, 14, pack_xrgb(255, 210, 110));
    u32 wx0 = 660u, wy0 = 120u;
    fill_rect(back, W_DESKTOP, wx0 + 8, wy0 + 8, WIN_W * 3u, WIN_H * 3u, pack_xrgb(8, 12, 20));
    for (u32 y = 0; y < WIN_H * 3u; y++) {
        u32 sy = y / 3u;
        u32 *dst = back + (u64)(wy0 + y) * W_DESKTOP + wx0;
        u32 *src = win_px + (u64)sy * WIN_W;
        for (u32 x = 0; x < WIN_W * 3u; x++) dst[x] = src[x / 3u];
    }
    fill_rect(back, W_DESKTOP, 440, 656, 400, 48, pack_xrgb(22, 28, 44));
    fill_rect(back, W_DESKTOP, 460, 666, 28, 28, pack_xrgb(80, 180, 255));
    fill_rect(back, W_DESKTOP, 510, 666, 28, 28, pack_xrgb(120, 240, 150));
    fill_rect(back, W_DESKTOP, 560, 666, 28, 28, pack_xrgb(255, 170, 90));
    fill_rect(back, W_DESKTOP, 620, 340, 14, 14, pack_xrgb(255, 255, 255));

    vcheck[4] = 0u;
    vcheck[5] = H_DESKTOP;
    if (ioc(fb_fd, FBIOPAN_DISPLAY, (u64)vcheck) < 0) fail("PAN", 0);

    wr_str("DESKTOP_FRAME_READY\n");

    struct timespec now;
    if (sc3(NR_CLOCK_GETTIME, CLOCK_MONOTONIC, (u64)&now, 0) < 0) fail("clk_get", 0);
    struct timespec wake = now;
    wake.tv_nsec += 350000000L;
    if (wake.tv_nsec >= 1000000000L) { wake.tv_sec += 1; wake.tv_nsec -= 1000000000L; }
    if (sc6(NR_CLOCK_NANOSLEEP, CLOCK_MONOTONIC, TIMER_ABSTIME, (u64)&wake, 0, 0, 0) < 0) fail("nsleep", 0);

    u64 one = 1;
    if (sc3(NR_WRITE, (u64)efd, (u64)&one, 8) != 8) fail("efd_wr", 0);
    struct epoll_event ev_out[4];
    i64 epn = sc6(NR_EPOLL_PWAIT, (u64)ep, (u64)ev_out, 4, 0, 0, 0);
    int saw_efd = 0, saw_tfd = 0;
    for (i64 ei = 0; ei < epn; ei++) {
        if (ev_out[ei].data == (u64)efd) saw_efd = 1;
        if (ev_out[ei].data == (u64)tfd) saw_tfd = 1;
    }
    if (!saw_efd || !saw_tfd) fail("ep_wait", epn);
    u64 got_cnt = 0;
    if (sc3(NR_READ, (u64)efd, (u64)&got_cnt, 8) != 8 || got_cnt != 1) fail("efd_rd", got_cnt);
    u64 texp = 0;
    if (sc3(NR_READ, (u64)tfd, (u64)&texp, 8) != 8 || texp < 1u) fail("tfd_rd", (i64)texp);

    u8 ack = 0xA5u;
    if (sc3(NR_WRITE, (u64)cli, (u64)&ack, 1) != 1) fail("cli_ack", 0);
    i32 wstatus = -1;
    i64 wpid = sc6(NR_WAIT4, (u64)pid, (u64)&wstatus, 0, 0, 0, 0);
    if (wpid != pid || wstatus != 0) fail("wait4", wstatus);

    wr_str("DESKTOP_COMPOSITOR_OK\n");
    wr_str("desktop: wc-fb0-1280x720+kms+renderD128+syncobj+vfio+timerfd+peercred+sigfpu+wl=ok\n");

#ifdef DEWOS_DESKTOP_INTERACTIVE
    /* Keep framebuffer & evdev alive; sleep cleanly on timer instead of spinning 100% CPU */
    for (;;) {
        struct timespec cur_t;
        if (sc3(NR_CLOCK_GETTIME, CLOCK_MONOTONIC, (u64)&cur_t, 0) == 0) {
            cur_t.tv_nsec += 50000000L;
            if (cur_t.tv_nsec >= 1000000000L) { cur_t.tv_sec += 1; cur_t.tv_nsec -= 1000000000L; }
            (void)sc6(NR_CLOCK_NANOSLEEP, CLOCK_MONOTONIC, TIMER_ABSTIME, (u64)&cur_t, 0, 0, 0);
        } else {
            (void)sc3(NR_SCHED_YIELD, 0, 0, 0);
        }
    }
#endif

    if (sc3(NR_MUNMAP, (u64)win_map, WIN_BYTES, 0) < 0) fail("unmap0", 0);
    if (sc3(NR_MUNMAP, (u64)fb_map, fb_bytes, 0) < 0) fail("unmap1", 0);

    i64 fds[10] = { win_fd, cli, srv, ep, tfd, efd, ev1, ev0, fb_fd, drm_fd };
    for (int i = 0; i < 10; i++) (void)sc3(NR_CLOSE, (u64)fds[i], 0, 0);

    (void)sc3(NR_EXIT_GROUP, 0, 0, 0);
    for (;;) {}
}

__asm__(
    ".globl _start\n"
    "_start:\n"
    "  and $-16, %rsp\n"
    "  call desktop_main\n"
    "1: jmp 1b\n"
);
"""


INTERACTIVE_DESKTOP_C_SRC = r"""
#include <emmintrin.h>

typedef unsigned long u64;
typedef long i64;
typedef unsigned int u32;
typedef int i32;
typedef unsigned short u16;
typedef unsigned char u8;

static __attribute__((noinline)) i64 sc6(u64 nr, u64 a0, u64 a1, u64 a2, u64 a3, u64 a4, u64 a5) {
    i64 ret;
    register u64 r10 __asm__("r10") = a3;
    register u64 r8  __asm__("r8")  = a4;
    register u64 r9  __asm__("r9")  = a5;
    __asm__ volatile("syscall"
        : "=a"(ret)
        : "a"(nr), "D"(a0), "S"(a1), "d"(a2), "r"(r10), "r"(r8), "r"(r9)
        : "rcx", "r11", "memory");
    return ret;
}

static __attribute__((noinline)) i64 sc3(u64 nr, u64 a0, u64 a1, u64 a2) {
    return sc6(nr, a0, a1, a2, 0, 0, 0);
}

static __attribute__((noinline)) i64 ioc(i64 fd, u32 cmd, u64 arg) {
    return sc6(16, (u64)fd, cmd, arg, 0, 0, 0);
}

static __attribute__((noinline)) void zero_mem(void *p, u64 n) {
    u8 *b = (u8 *)p;
    for (u64 i = 0; i < n; i++) b[i] = 0;
}

static void wr_str(const char *s) {
    u64 n = 0;
    while (s[n]) n++;
    (void)sc3(1, 1, (u64)s, n);
}

#define NR_READ            0
#define NR_WRITE           1
#define NR_CLOSE           3
#define NR_MMAP            9
#define NR_MUNMAP          11
#define NR_SCHED_YIELD     24
#define NR_GETPID          39
#define NR_SOCKET          41
#define NR_CONNECT         42
#define NR_SENDMSG         46
#define NR_RECVMSG         47
#define NR_BIND            49
#define NR_LISTEN          50
#define NR_FORK            57
#define NR_WAIT4           61
#define NR_FCNTL           72
#define NR_FTRUNCATE       77
#define NR_CLOCK_GETTIME   228
#define NR_CLOCK_NANOSLEEP 230
#define NR_EXIT_GROUP      231
#define NR_OPENAT          257
#define NR_ACCEPT4         288
#define NR_MEMFD_CREATE    319

#define AT_FDCWD           ((u64)(i64)-100)
#define O_RDONLY           0
#define O_RDWR             2
#define O_NONBLOCK         0x800
#define O_CLOEXEC          0x80000
#define PROT_READ          1
#define PROT_WRITE         2
#define MAP_SHARED         1
#define AF_UNIX            1
#define SOCK_STREAM        1
#define SOCK_CLOEXEC       0x80000
#define SOL_SOCKET         1
#define SCM_RIGHTS         1
#define MSG_CMSG_CLOEXEC   0x40000000u
#define MFD_CLOEXEC        1
#define MFD_ALLOW_SEALING  2
#define F_ADD_SEALS        1033
#define F_SEAL_ALL         0x0Fu
#define CLOCK_MONOTONIC    1
#define TIMER_ABSTIME      1

#define FBIOGET_VSCREENINFO 0x4600u
#define FBIOPUT_VSCREENINFO 0x4601u
#define FBIOPAN_DISPLAY     0x4606u
#define DEW_GPU_IOC_GET_TIER 0x4701u

#define EV_SYN   0u
#define EV_KEY   1u
#define EV_REL   2u
#define EV_ABS   3u
#define REL_X    0u
#define REL_Y    1u
#define ABS_X    0u
#define ABS_Y    1u
#define BTN_LEFT 0x110u
#define KEY_ESC  1u
#define KEY_BS   14u
#define KEY_ENT  28u

#define W_SCR    1280
#define H_SCR    720
#define WIN_W    128u
#define WIN_H    128u
#define WIN_BYTES (WIN_W * WIN_H * 4u)

struct timespec { i64 tv_sec; i64 tv_nsec; };
struct input_event { i64 tv_sec; i64 tv_usec; u16 type; u16 code; i32 value; };
struct iovec { void *iov_base; u64 iov_len; };
struct msghdr {
    void *msg_name; u32 msg_namelen; u32 _p0;
    struct iovec *msg_iov; u64 msg_iovlen;
    void *msg_control; u64 msg_controllen;
    u32 msg_flags; u32 _p1;
};
struct cmsghdr_fd { u64 cmsg_len; i32 cmsg_level; i32 cmsg_type; i32 fd; i32 _p; };
struct sockaddr_un { u16 sun_family; char sun_path[108]; };

static inline u32 rgb(u32 r, u32 g, u32 b) {
    return (0xFFu << 24) | ((r & 0xFFu) << 16) | ((g & 0xFFu) << 8) | (b & 0xFFu);
}

/* Compact 5x7 bitmap font for ASCII 32..90 (space, symbols, 0-9, :, A-Z). Each byte is a 5-bit row. */
static const u8 FONT5X7[59][7] = {
    {0,0,0,0,0,0,0},             /* ' ' */
    {4,4,4,4,4,0,4},             /* '!' */
    {10,10,0,0,0,0,0},           /* '"' */
    {10,31,10,10,31,10,0},       /* '#' */
    {4,15,20,14,5,30,4},         /* '$' */
    {24,25,2,4,8,19,3},          /* '%' */
    {12,18,20,8,21,18,13},       /* '&' */
    {4,4,0,0,0,0,0},             /* '\'' */
    {2,4,8,8,8,4,2},             /* '(' */
    {8,4,2,2,2,4,8},             /* ')' */
    {0,4,21,14,21,4,0},          /* '*' */
    {0,4,4,31,4,4,0},            /* '+' */
    {0,0,0,0,0,4,8},             /* ',' */
    {0,0,0,31,0,0,0},            /* '-' */
    {0,0,0,0,0,12,12},           /* '.' */
    {1,1,2,4,8,16,16},           /* '/' */
    {14,17,19,21,25,17,14},      /* '0' */
    {4,12,4,4,4,4,14},           /* '1' */
    {14,17,1,2,4,8,31},          /* '2' */
    {14,17,1,6,1,17,14},         /* '3' */
    {2,6,10,18,31,2,2},          /* '4' */
    {31,16,30,1,1,17,14},        /* '5' */
    {6,8,16,30,17,17,14},        /* '6' */
    {31,1,2,4,8,8,8},            /* '7' */
    {14,17,17,14,17,17,14},      /* '8' */
    {14,17,17,15,1,2,12},        /* '9' */
    {0,12,12,0,12,12,0},         /* ':' */
    {0,4,4,0,4,4,8},             /* ';' */
    {2,4,8,16,8,4,2},            /* '<' */
    {0,0,31,0,31,0,0},           /* '=' */
    {8,4,2,1,2,4,8},             /* '>' */
    {14,17,1,2,4,0,4},           /* '?' */
    {14,17,23,21,23,16,14},      /* '@' */
    {14,17,17,31,17,17,17},      /* 'A' */
    {30,17,17,30,17,17,30},      /* 'B' */
    {14,17,16,16,16,17,14},      /* 'C' */
    {28,18,17,17,17,18,28},      /* 'D' */
    {31,16,16,30,16,16,31},      /* 'E' */
    {31,16,16,30,16,16,16},      /* 'F' */
    {14,17,16,23,17,17,15},      /* 'G' */
    {17,17,17,31,17,17,17},      /* 'H' */
    {14,4,4,4,4,4,14},           /* 'I' */
    {7,2,2,2,18,18,12},          /* 'J' */
    {17,18,20,24,20,18,17},      /* 'K' */
    {16,16,16,16,16,16,31},      /* 'L' */
    {17,27,21,21,17,17,17},      /* 'M' */
    {17,25,21,19,17,17,17},      /* 'N' */
    {14,17,17,17,17,17,14},      /* 'O' */
    {30,17,17,30,16,16,16},      /* 'P' */
    {14,17,17,17,21,18,13},      /* 'Q' */
    {30,17,17,30,20,18,17},      /* 'R' */
    {15,16,16,14,1,1,30},        /* 'S' */
    {31,4,4,4,4,4,4},            /* 'T' */
    {17,17,17,17,17,17,14},      /* 'U' */
    {17,17,17,17,17,10,4},       /* 'V' */
    {17,17,17,21,21,27,17},      /* 'W' */
    {17,17,10,4,10,17,17},       /* 'X' */
    {17,17,10,4,4,4,4},          /* 'Y' */
    {31,1,2,4,8,16,31},          /* 'Z' */
};

static __attribute__((noinline)) void fill_rect(u32 *fb, i32 x0, i32 y0, i32 rw, i32 rh, u32 c) {
    if (x0 < 0) { rw += x0; x0 = 0; }
    if (y0 < 0) { rh += y0; y0 = 0; }
    if (x0 + rw > W_SCR) rw = W_SCR - x0;
    if (y0 + rh > H_SCR) rh = H_SCR - y0;
    if (rw <= 0 || rh <= 0) return;
    __m128i vc = _mm_set1_epi32((int)c);
    for (i32 y = y0; y < y0 + rh; y++) {
        u32 *row = fb + (u64)y * W_SCR + x0;
        i32 x = 0;
        for (; x + 4 <= rw; x += 4) _mm_storeu_si128((__m128i *)(row + x), vc);
        for (; x < rw; x++) row[x] = c;
    }
}

static __attribute__((noinline)) void draw_char(u32 *fb, i32 x0, i32 y0, char ch, u32 c, i32 sc) {
    if (ch >= 'a' && ch <= 'z') ch = (char)(ch - 32);
    if (ch < 32 || ch > 90) return;
    const u8 *g = FONT5X7[ch - 32];
    for (i32 r = 0; r < 7; r++) {
        u8 bits = g[r];
        for (i32 col = 0; col < 5; col++) {
            if (bits & (16 >> col)) fill_rect(fb, x0 + col * sc, y0 + r * sc, sc, sc, c);
        }
    }
}

static __attribute__((noinline)) void draw_text(u32 *fb, i32 x, i32 y, const char *s, u32 c, i32 sc) {
    while (*s) {
        draw_char(fb, x, y, *s, c, sc);
        x += 6 * sc;
        s++;
    }
}

static void draw_num(u32 *fb, i32 x, i32 y, i32 v, u32 c, i32 sc) {
    char buf[12];
    int n = 0;
    if (v < 0) { buf[n++] = '-'; v = -v; }
    if (v == 0) buf[n++] = '0';
    else {
        char tmp[10];
        int t = 0;
        while (v > 0 && t < 10) { tmp[t++] = (char)('0' + (v % 10)); v /= 10; }
        while (t > 0) buf[n++] = tmp[--t];
    }
    buf[n] = 0;
    draw_text(fb, x, y, buf, c, sc);
}

static void draw_cursor(u32 *fb, i32 cx, i32 cy, int down) {
    static const u16 mask[14] = {
        0x8000,0xC000,0xE000,0xF000,0xF800,0xFC00,0xFE00,
        0xFF00,0xF800,0xDC00,0x8C00,0x0600,0x0600,0x0000
    };
    static const u16 fill[14] = {
        0x0000,0x4000,0x6000,0x7000,0x7800,0x7C00,0x7E00,
        0x7000,0x6000,0x4C00,0x0400,0x0200,0x0000,0x0000
    };
    u32 col = down ? rgb(120, 220, 255) : rgb(255, 255, 255);
    u32 brd = rgb(10, 12, 18);
    for (i32 r = 0; r < 14; r++) {
        i32 py = cy + r;
        if (py < 0 || py >= H_SCR) continue;
        u32 *row = fb + (u64)py * W_SCR;
        for (i32 c = 0; c < 12; c++) {
            i32 px = cx + c;
            if (px < 0 || px >= W_SCR) continue;
            u16 bit = (u16)(0x8000u >> c);
            if (fill[r] & bit) row[px] = col;
            else if (mask[r] & bit) row[px] = brd;
        }
    }
}

/* Map Linux evdev keycodes (1..57) to uppercase ASCII */
static char keycode_to_char(u16 code) {
    static const char map[58] =
        "\0\0" "1234567890-=\0\0"
        "QWERTYUIOP[]\0\0"
        "ASDFGHJKL;'\0\0\0"
        "ZXCVBNM,./\0\0\0 ";
    if (code < 58u) return map[code];
    return 0;
}

/* Wayland-style child process: renders SSE2 surface into sealed memfd & sends via SCM_RIGHTS */
static __attribute__((noinline)) void run_wayland_client(void) {
    i64 sock = sc3(NR_SOCKET, AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    struct sockaddr_un addr;
    zero_mem(&addr, sizeof(addr));
    addr.sun_family = AF_UNIX;
    const char *p = "/run/wayland-0";
    for (u64 i = 0; p[i]; i++) addr.sun_path[i] = p[i];
    for (int t = 0; t < 64; t++) {
        if (sc3(NR_CONNECT, (u64)sock, (u64)&addr, sizeof(addr)) == 0) break;
        (void)sc3(NR_SCHED_YIELD, 0, 0, 0);
    }
    i64 mfd = sc3(NR_MEMFD_CREATE, (u64)"wl_win", MFD_ALLOW_SEALING | MFD_CLOEXEC, 0);
    (void)sc3(NR_FTRUNCATE, (u64)mfd, WIN_BYTES, 0);
    i64 map = sc6(NR_MMAP, 0, WIN_BYTES, PROT_READ | PROT_WRITE, MAP_SHARED, (u64)mfd, 0);
    u32 *px = (u32 *)(u64)map;
    for (u32 y = 0; y < WIN_H; y++) {
        for (u32 x = 0; x < WIN_W; x++) {
            u32 r = (u32)(50 + ((x + y) >> 1) * 3 / 2) & 0xFFu;
            u32 g = (u32)(30 + y * 2) & 0xFFu;
            u32 b = (u32)(70 + x * 2) & 0xFFu;
            u32 c = rgb(r, g, b);
            if (((x ^ y) & 16u) == 0u) c = rgb((r + 20) & 255, (g + 25) & 255, (b + 20) & 255);
            px[y * WIN_W + x] = c;
        }
    }
    (void)sc3(NR_MUNMAP, (u64)map, WIN_BYTES, 0);
    (void)sc3(NR_FCNTL, (u64)mfd, F_ADD_SEALS, F_SEAL_ALL);
    u32 hdr[2] = { 3u, WIN_W };
    struct iovec iov = { hdr, sizeof(hdr) };
    struct cmsghdr_fd cmsg = { 20, SOL_SOCKET, SCM_RIGHTS, (i32)mfd, 0 };
    struct msghdr mh;
    zero_mem(&mh, sizeof(mh));
    mh.msg_iov = &iov;
    mh.msg_iovlen = 1;
    mh.msg_control = &cmsg;
    mh.msg_controllen = 24;
    for (int t = 0; t < 128; t++) {
        if (sc3(NR_SENDMSG, (u64)sock, (u64)&mh, 0) > 0) break;
        (void)sc3(NR_SCHED_YIELD, 0, 0, 0);
    }
    u8 ack = 0;
    for (int t = 0; t < 256; t++) {
        if (sc3(NR_READ, (u64)sock, (u64)&ack, 1) == 1) break;
        (void)sc3(NR_SCHED_YIELD, 0, 0, 0);
    }
    (void)sc3(NR_CLOSE, (u64)mfd, 0, 0);
    (void)sc3(NR_CLOSE, (u64)sock, 0, 0);
    (void)sc3(NR_EXIT_GROUP, 0, 0, 0);
    for (;;) {}
}

#define TERM_LINES 11
#define TERM_COLS  34
static char g_lines[TERM_LINES][TERM_COLS + 1];
static char g_input[TERM_COLS + 1];
static int g_in_len = 0;

static void term_push(const char *s) {
    for (int i = 0; i < TERM_LINES - 1; i++) {
        for (int c = 0; c <= TERM_COLS; c++) g_lines[i][c] = g_lines[i + 1][c];
    }
    int k = 0;
    while (s[k] && k < TERM_COLS) { g_lines[TERM_LINES - 1][k] = s[k]; k++; }
    g_lines[TERM_LINES - 1][k] = 0;
}

static int eq_cmd(const char *a, const char *b) {
    while (*a && *b) { if (*a != *b) return 0; a++; b++; }
    return *a == 0 && *b == 0;
}

void desktop_main(void) {
    wr_str("desktop: launching interactive 1280x720 DewOS desktop\n");
    i64 fb_fd = sc3(NR_OPENAT, AT_FDCWD, (u64)"/dev/fb0", O_RDWR | O_CLOEXEC);
    i64 drm_fd = sc3(NR_OPENAT, AT_FDCWD, (u64)"/dev/dri/card0", O_RDWR | O_CLOEXEC);
    i64 ev0 = sc3(NR_OPENAT, AT_FDCWD, (u64)"/dev/input/event0", O_RDONLY | O_NONBLOCK | O_CLOEXEC);
    i64 ev1 = sc3(NR_OPENAT, AT_FDCWD, (u64)"/dev/input/event1", O_RDONLY | O_NONBLOCK | O_CLOEXEC);

    u32 vinfo[40];
    (void)ioc(fb_fd, FBIOGET_VSCREENINFO, (u64)vinfo);
    vinfo[0] = W_SCR; vinfo[1] = H_SCR; vinfo[2] = W_SCR; vinfo[3] = H_SCR * 2;
    vinfo[4] = 0; vinfo[5] = 0; vinfo[6] = 32;
    (void)ioc(fb_fd, FBIOPUT_VSCREENINFO, (u64)vinfo);

    u32 tier_info[4] = { 1, W_SCR, H_SCR, 0 };
    (void)ioc(drm_fd, DEW_GPU_IOC_GET_TIER, (u64)tier_info);

    u64 fb_bytes = (u64)W_SCR * H_SCR * 4u * 2u;
    i64 fb_map = sc6(NR_MMAP, 0, fb_bytes, PROT_READ | PROT_WRITE, MAP_SHARED, (u64)fb_fd, 0);
    u32 *fb_base = (u32 *)(u64)fb_map;

    /* Spawn real Wayland-style child process and receive its sealed memfd surface via SCM_RIGHTS */
    i64 srv = sc3(NR_SOCKET, AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    struct sockaddr_un saddr;
    zero_mem(&saddr, sizeof(saddr));
    saddr.sun_family = AF_UNIX;
    const char *wp = "/run/wayland-0";
    for (u64 i = 0; wp[i]; i++) saddr.sun_path[i] = wp[i];
    (void)sc3(NR_BIND, (u64)srv, (u64)&saddr, sizeof(saddr));
    (void)sc3(NR_LISTEN, (u64)srv, 4, 0);

    i64 cpid = sc3(NR_FORK, 0, 0, 0);
    if (cpid == 0) run_wayland_client();

    i64 cli = -1;
    for (int t = 0; t < 128 && cli < 0; t++) {
        cli = sc6(NR_ACCEPT4, (u64)srv, 0, 0, SOCK_CLOEXEC, 0, 0);
        if (cli < 0) (void)sc3(NR_SCHED_YIELD, 0, 0, 0);
    }
    u32 rhdr[2] = { 0, 0 };
    struct iovec riov = { rhdr, sizeof(rhdr) };
    struct cmsghdr_fd rcmsg;
    zero_mem(&rcmsg, sizeof(rcmsg));
    struct msghdr rmh;
    zero_mem(&rmh, sizeof(rmh));
    rmh.msg_iov = &riov; rmh.msg_iovlen = 1;
    rmh.msg_control = &rcmsg; rmh.msg_controllen = sizeof(rcmsg);
    for (int t = 0; t < 256; t++) {
        rmh.msg_controllen = sizeof(rcmsg);
        if (sc3(NR_RECVMSG, (u64)cli, (u64)&rmh, MSG_CMSG_CLOEXEC) > 0) break;
        (void)sc3(NR_SCHED_YIELD, 0, 0, 0);
    }
    i64 win_map = (rcmsg.fd > 0) ? sc6(NR_MMAP, 0, WIN_BYTES, PROT_READ, MAP_SHARED, (u64)rcmsg.fd, 0) : -22;
    u32 *win_px = (win_map > 0) ? (u32 *)(u64)win_map : (u32 *)0;
    u8 ack_b = 0xA5u;
    (void)sc3(NR_WRITE, (u64)cli, (u64)&ack_b, 1);
    (void)sc3(NR_CLOSE, (u64)cli, 0, 0);
    (void)sc3(NR_CLOSE, (u64)srv, 0, 0);
    i32 wst = 0;
    (void)sc6(NR_WAIT4, (u64)cpid, (u64)&wst, 0, 0, 0, 0);

    /* Interactive window state: 0 = Terminal, 1 = Wayland Client */
    i32 wx[2] = { 90, 680 }, wy[2] = { 96, 110 };
    i32 ww[2] = { 490, 384 }, wh[2] = { 390, 412 };
    int order[2] = { 1, 0 }; /* order[1] is top-most window */
    int drag_win = -1;
    i32 drag_ox = 0, drag_oy = 0;
    i32 mx = 640, my = 360;
    int mdown = 0, theme = 0, buf_idx = 0, dirty = 1, running = 1;
    u32 tick = 0;

    term_push("WELCOME TO DEWOS DESKTOP (M13)");
    term_push("DRAG TITLEBARS OR CLICK DOCK");
    term_push("TYPE HELP, INFO, THEME, CLEAR");
    term_push("OR PRESS ESC TO EXIT");

    wr_str("DESKTOP_INTERACTIVE_READY\n");

    while (running) {
        /* Drain keyboard events from /dev/input/event0 */
        struct input_event evs[16];
        i64 kn = sc3(NR_READ, (u64)ev0, (u64)evs, sizeof(evs));
        if (kn >= 24) {
            i64 cnt = kn / 24;
            for (i64 i = 0; i < cnt; i++) {
                if (evs[i].type == EV_KEY && evs[i].value == 1) {
                    u16 code = evs[i].code;
                    if (code == KEY_ESC) {
                        running = 0;
                    } else if (code == KEY_BS) {
                        if (g_in_len > 0) { g_input[--g_in_len] = 0; dirty = 1; }
                    } else if (code == KEY_ENT) {
                        g_input[g_in_len] = 0;
                        char echo[TERM_COLS + 1];
                        echo[0] = '>'; echo[1] = ' ';
                        int e = 2;
                        for (int k = 0; k < g_in_len && e < TERM_COLS; k++) echo[e++] = g_input[k];
                        echo[e] = 0;
                        term_push(echo);
                        if (eq_cmd(g_input, "HELP")) {
                            term_push("CMDS: HELP INFO THEME CLEAR QUIT");
                        } else if (eq_cmd(g_input, "INFO")) {
                            term_push("DEWOS X86_64 1280X720 WC-FB0");
                            term_push("PROVE-STRICT 0 ASSUME EVDEV+WL");
                        } else if (eq_cmd(g_input, "THEME")) {
                            theme = (theme + 1) & 3;
                            term_push("WALLPAPER THEME UPDATED");
                        } else if (eq_cmd(g_input, "CLEAR")) {
                            for (int l = 0; l < TERM_LINES; l++) g_lines[l][0] = 0;
                        } else if (eq_cmd(g_input, "QUIT")) {
                            running = 0;
                        }
                        g_in_len = 0;
                        g_input[0] = 0;
                        dirty = 1;
                    } else {
                        char ch = keycode_to_char(code);
                        if (ch && g_in_len < TERM_COLS - 3) {
                            g_input[g_in_len++] = ch;
                            g_input[g_in_len] = 0;
                            dirty = 1;
                        }
                    }
                }
            }
        }

        /* Drain pointer events from /dev/input/event1 (supports both EV_ABS tablet and EV_REL mouse!) */
        i64 pn = sc3(NR_READ, (u64)ev1, (u64)evs, sizeof(evs));
        if (pn >= 24) {
            i64 cnt = pn / 24;
            for (i64 i = 0; i < cnt; i++) {
                u16 tp = evs[i].type, cd = evs[i].code;
                i32 val = evs[i].value;
                if (tp == EV_ABS) {
                    if (cd == ABS_X) { mx = (val * W_SCR) / 32768; dirty = 1; }
                    else if (cd == ABS_Y) { my = (val * H_SCR) / 32768; dirty = 1; }
                } else if (tp == EV_REL) {
                    if (cd == REL_X) { mx += val; dirty = 1; }
                    else if (cd == REL_Y) { my += val; dirty = 1; }
                } else if (tp == EV_KEY && cd == BTN_LEFT) {
                    int now_down = (val != 0);
                    if (now_down && !mdown) {
                        /* Top-right panel close button */
                        if (mx >= W_SCR - 34 && my < 32) { running = 0; }
                        /* Bottom dock buttons */
                        else if (my >= 656 && my <= 704 && mx >= 424 && mx <= 856) {
                            if (mx >= 445 && mx <= 495) { wx[0] = 90; wy[0] = 96; order[0] = 1; order[1] = 0; }
                            else if (mx >= 505 && mx <= 555) { wx[1] = 680; wy[1] = 110; order[0] = 0; order[1] = 1; }
                            else if (mx >= 565 && mx <= 615) { theme = (theme + 1) & 3; }
                        } else {
                            /* Hit-test top-most window first */
                            for (int z = 1; z >= 0; z--) {
                                int id = order[z];
                                if (mx >= wx[id] && mx < wx[id] + ww[id] && my >= wy[id] && my < wy[id] + wh[id]) {
                                    if (z == 0) { int tmp = order[1]; order[1] = order[0]; order[0] = tmp; }
                                    if (my < wy[id] + 28) {
                                        drag_win = id;
                                        drag_ox = mx - wx[id];
                                        drag_oy = my - wy[id];
                                    }
                                    break;
                                }
                            }
                        }
                    } else if (!now_down) {
                        drag_win = -1;
                    }
                    mdown = now_down;
                    dirty = 1;
                }
            }
            if (mx < 0) mx = 0;
            if (mx >= W_SCR) mx = W_SCR - 1;
            if (my < 0) my = 0;
            if (my >= H_SCR) my = H_SCR - 1;
            if (drag_win >= 0) {
                wx[drag_win] = mx - drag_ox;
                wy[drag_win] = my - drag_oy;
                if (wy[drag_win] < 36) wy[drag_win] = 36;
                if (wy[drag_win] > H_SCR - 70) wy[drag_win] = H_SCR - 70;
                if (wx[drag_win] < -200) wx[drag_win] = -200;
                if (wx[drag_win] > W_SCR - 80) wx[drag_win] = W_SCR - 80;
            }
        }

        if ((tick & 31u) == 0u) dirty = 1; /* blink terminal cursor */
        tick++;

        if (dirty && running) {
            dirty = 0;
            buf_idx ^= 1;
            u32 *fb = fb_base + (u64)buf_idx * (u64)W_SCR * H_SCR;

            /* 1. Fast SSE2 themed wallpaper gradient */
            for (i32 y = 0; y < H_SCR; y++) {
                u32 t = (u32)(y * 255 / H_SCR);
                u32 r, g, b;
                if (theme == 0) { r = 14 + (t >> 3); g = 24 + (t >> 2); b = 50 + (t >> 1); }
                else if (theme == 1) { r = 10 + (t >> 4); g = 42 + (t >> 2); b = 36 + (t >> 2); }
                else if (theme == 2) { r = 48 + (t >> 2); g = 22 + (t >> 3); b = 46 + (t >> 3); }
                else { r = 24 + (t >> 3); g = 28 + (t >> 3); b = 34 + (t >> 3); }
                u32 row_c = rgb(r, g, b);
                __m128i vc = _mm_set1_epi32((int)row_c);
                u32 *row = fb + (u64)y * W_SCR;
                for (i32 x = 0; x < W_SCR; x += 4) _mm_storeu_si128((__m128i *)(row + x), vc);
            }

            /* 2. Top Wayland Panel Bar */
            fill_rect(fb, 0, 0, W_SCR, 32, rgb(18, 22, 34));
            fill_rect(fb, 0, 32, W_SCR, 2, rgb(72, 160, 255));
            draw_text(fb, 14, 9, "DEWOS M13 INTERACTIVE DESKTOP", rgb(225, 240, 255), 2);
            draw_text(fb, 760, 9, "X:", rgb(130, 170, 220), 2);
            draw_num(fb, 788, 9, mx, rgb(255, 255, 255), 2);
            draw_text(fb, 860, 9, "Y:", rgb(130, 170, 220), 2);
            draw_num(fb, 888, 9, my, rgb(255, 255, 255), 2);
            draw_text(fb, 970, 9, "TIER:", rgb(130, 170, 220), 2);
            draw_num(fb, 1036, 9, (i32)tier_info[0], rgb(120, 245, 160), 2);
            fill_rect(fb, W_SCR - 30, 6, 20, 20, rgb(210, 65, 75));
            draw_char(fb, W_SCR - 25, 9, 'X', rgb(255, 255, 255), 2);

            /* 3. Draw windows in back-to-front Z-order */
            for (int z = 0; z < 2; z++) {
                int id = order[z];
                int focused = (z == 1);
                i32 x = wx[id], y = wy[id], w = ww[id], h = wh[id];
                u32 tbar = focused ? rgb(52, 118, 225) : rgb(42, 54, 78);
                fill_rect(fb, x + 8, y + 8, w, h, rgb(8, 10, 16));
                fill_rect(fb, x - 1, y - 1, w + 2, h + 2, focused ? rgb(110, 180, 255) : rgb(55, 65, 85));
                fill_rect(fb, x, y, w, h, rgb(20, 24, 36));
                fill_rect(fb, x, y, w, 28, tbar);
                if (id == 0) {
                    draw_text(fb, x + 10, y + 7, "DEWOS TERMINAL (TYPE HERE)", rgb(255, 255, 255), 2);
                    for (int l = 0; l < TERM_LINES; l++) {
                        draw_text(fb, x + 14, y + 40 + l * 26, g_lines[l], rgb(140, 245, 185), 2);
                    }
                    i32 py = y + 40 + TERM_LINES * 26 + 6;
                    draw_text(fb, x + 14, py, ">", rgb(90, 190, 255), 2);
                    draw_text(fb, x + 32, py, g_input, rgb(255, 245, 160), 2);
                    if ((tick & 32u) == 0u) {
                        fill_rect(fb, x + 32 + g_in_len * 12, py, 10, 14, rgb(120, 230, 255));
                    }
                } else {
                    draw_text(fb, x + 10, y + 7, "WAYLAND CLIENT (SCM-RIGHTS)", rgb(255, 255, 255), 2);
                    if (win_px) {
                        i32 bx = x, by = y + 28;
                        for (i32 sy = 0; sy < (i32)(WIN_H * 3u); sy++) {
                            i32 dy = by + sy;
                            if (dy < 34 || dy >= H_SCR) continue;
                            u32 *dst = fb + (u64)dy * W_SCR;
                            u32 *src = win_px + (u64)(sy / 3) * WIN_W;
                            for (i32 sx = 0; sx < (i32)(WIN_W * 3u); sx++) {
                                i32 dx = bx + sx;
                                if (dx >= 0 && dx < W_SCR) dst[dx] = src[sx / 3];
                            }
                        }
                    }
                }
            }

            /* 4. Interactive Bottom Dock */
            fill_rect(fb, 424, 656, 432, 48, rgb(20, 26, 42));
            fill_rect(fb, 424, 656, 432, 2, rgb(70, 130, 210));
            fill_rect(fb, 448, 666, 36, 28, rgb(70, 175, 255));
            draw_char(fb, 461, 673, 'T', rgb(10, 16, 28), 2);
            fill_rect(fb, 508, 666, 36, 28, rgb(115, 235, 155));
            draw_char(fb, 521, 673, 'W', rgb(10, 16, 28), 2);
            fill_rect(fb, 568, 666, 36, 28, rgb(255, 170, 85));
            draw_char(fb, 581, 673, 'C', rgb(10, 16, 28), 2);
            draw_text(fb, 626, 673, "TERM / WL / THEME", rgb(180, 205, 240), 2);

            /* 5. Arrow Cursor & Tear-Free Atomic Page Flip */
            draw_cursor(fb, mx, my, mdown);
            vinfo[4] = 0;
            vinfo[5] = (u32)(buf_idx * H_SCR);
            (void)ioc(fb_fd, FBIOPAN_DISPLAY, (u64)vinfo);
        }

        /* Sleep 12ms (~60-80 Hz input/render cadence, near-zero idle CPU) */
        struct timespec ts;
        if (sc3(NR_CLOCK_GETTIME, CLOCK_MONOTONIC, (u64)&ts, 0) == 0) {
            ts.tv_nsec += 12000000L;
            if (ts.tv_nsec >= 1000000000L) { ts.tv_sec += 1; ts.tv_nsec -= 1000000000L; }
            (void)sc6(NR_CLOCK_NANOSLEEP, CLOCK_MONOTONIC, TIMER_ABSTIME, (u64)&ts, 0, 0, 0);
        }
    }

    wr_str("DESKTOP_INTERACTIVE_EXIT_OK\n");
    (void)sc3(NR_EXIT_GROUP, 0, 0, 0);
    for (;;) {}
}

__asm__(
    ".globl _start\n"
    "_start:\n"
    "  and $-16, %rsp\n"
    "  call desktop_main\n"
    "1: jmp 1b\n"
);
"""


def run_cmd(cmd: list[str]) -> None:
    subprocess.run(cmd, check=True)


def _ppm_to_png(ppm_path: pathlib.Path, png_path: pathlib.Path) -> tuple[int, int, int, int]:
    raw = ppm_path.read_bytes()
    idx = 0
    tokens: list[bytes] = []
    while len(tokens) < 4:
        while idx < len(raw) and raw[idx] in b" \t\r\n":
            idx += 1
        if idx >= len(raw):
            raise RuntimeError("Truncated PPM header")
        if raw[idx : idx + 1] == b"#":
            while idx < len(raw) and raw[idx] != 10:
                idx += 1
            continue
        start = idx
        while idx < len(raw) and raw[idx] not in b" \t\r\n":
            idx += 1
        tokens.append(raw[start:idx])
    if tokens[0] != b"P6":
        raise RuntimeError(f"Expected binary P6 PPM, got {tokens[0]!r}")
    w, h, maxv = int(tokens[1]), int(tokens[2]), int(tokens[3])
    if maxv != 255:
        raise RuntimeError(f"Unsupported PPM maxval {maxv}")
    idx += 1
    pixels = raw[idx : idx + w * h * 3]
    if len(pixels) != w * h * 3:
        raise RuntimeError(f"Truncated PPM pixels: got {len(pixels)}, expected {w * h * 3}")

    nonzero = 0
    colors: set[tuple[int, int, int]] = set()
    for p in range(0, len(pixels), 3):
        r, g, b = pixels[p], pixels[p + 1], pixels[p + 2]
        if r or g or b:
            nonzero += 1
            if len(colors) < 512:
                colors.add((r, g, b))

    def _chunk(ctype: bytes, data: bytes) -> bytes:
        crc = zlib.crc32(ctype + data) & 0xFFFFFFFF
        return struct.pack(">I", len(data)) + ctype + data + struct.pack(">I", crc)

    scanlines = bytearray()
    stride = w * 3
    for y in range(h):
        scanlines.append(0)
        scanlines.extend(pixels[y * stride : (y + 1) * stride])

    ihdr = struct.pack(">IIBBBBB", w, h, 8, 2, 0, 0, 0)
    png_data = (
        b"\x89PNG\r\n\x1a\n"
        + _chunk(b"IHDR", ihdr)
        + _chunk(b"IDAT", zlib.compress(bytes(scanlines), 6))
        + _chunk(b"IEND", b"")
    )
    png_path.parent.mkdir(parents=True, exist_ok=True)
    png_path.write_bytes(png_data)
    return w, h, nonzero, len(colors)


def build_desktop_kernel(interactive: bool = False) -> None:
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    DESKTOP_C.write_text(INTERACTIVE_DESKTOP_C_SRC if interactive else DESKTOP_C_SRC, encoding="utf-8")

    obj_path = OUT_DIR / "desktop_compositor.o"
    lds_path = OUT_DIR / "desktop_user.ld"
    lds_path.write_text(
        "ENTRY(_start)\n"
        "PHDRS {\n"
        "  text PT_LOAD FLAGS(5) FILEHDR PHDRS;\n"
        "  data PT_LOAD FLAGS(6);\n"
        "}\n"
        "SECTIONS {\n"
        "  . = 0x00401000 + SIZEOF_HEADERS;\n"
        "  .text : { *(.text .text.*) } :text\n"
        "  .rodata : ALIGN(16) { *(.rodata .rodata.*) } :text\n"
        "  . = ALIGN(0x1000);\n"
        "  .data : { *(.data .data.*) } :data\n"
        "  .bss : ALIGN(16) { *(.bss .bss.*) *(COMMON) } :data\n"
        "  /DISCARD/ : { *(.comment*) *(.eh_frame*) *(.note*) }\n"
        "}\n",
        encoding="utf-8",
    )
    cc_cmd = [
        "clang",
        "--target=x86_64-none-elf",
        "-Oz",
        "-msse2",
        "-ffreestanding",
        "-fno-stack-protector",
        "-fno-pic",
        "-fno-asynchronous-unwind-tables",
    ]
    if interactive:
        cc_cmd.append("-DDEWOS_DESKTOP_INTERACTIVE=1")
    cc_cmd.extend(["-c", str(DESKTOP_C), "-o", str(obj_path)])
    run_cmd(cc_cmd)
    run_cmd([
        "ld.lld",
        "-T",
        str(lds_path),
        "--nostdlib",
        "--gc-sections",
        "--strip-all",
        "-z",
        "max-page-size=0x1000",
        "-z",
        "common-page-size=0x1000",
        str(obj_path),
        "-o",
        str(DESKTOP_ELF),
    ])
    print(f"[desktop] Built static W^X SSE2 compositor+client ELF64 -> {DESKTOP_ELF} ({DESKTOP_ELF.stat().st_size:,} B)")

    # Package as exact 110-byte-header SVR4 CPIO newc initramfs with /sbin/init
    cpio_path = OUT_DIR / "desktop_initramfs.cpio"
    data = DESKTOP_ELF.read_bytes()

    def _cpio_entry(name_str: str, mode: int, body: bytes, ino: int) -> bytes:
        n = name_str.encode("ascii") + b"\x00"
        hdr = (
            "070701"
            f"{ino:08x}"
            f"{mode:08x}"
            f"{0:08x}"
            f"{0:08x}"
            f"{1:08x}"
            f"{0:08x}"
            f"{len(body):08x}"
            f"{0:08x}"
            f"{0:08x}"
            f"{0:08x}"
            f"{0:08x}"
            f"{len(n):08x}"
            f"{0:08x}"
        ).encode("ascii")
        assert len(hdr) == 110
        out = hdr + n
        out += b"\x00" * ((4 - (len(out) & 3)) & 3)
        out += body
        out += b"\x00" * ((4 - (len(out) & 3)) & 3)
        return out

    cpio = _cpio_entry("sbin/init", 0o100755, data, 1)
    cpio += _cpio_entry("etc/motd", 0o100644, b"DewOS desktop initramfs ok\n", 2)
    t_name = b"TRAILER!!!\x00"
    t_hdr = ("070701" + "00000000" * 11 + f"{len(t_name):08x}" + "00000000").encode("ascii")
    assert len(t_hdr) == 110
    cpio += t_hdr + t_name
    cpio += b"\x00" * ((4 - (len(cpio) & 3)) & 3)
    cpio_path.write_bytes(cpio)

    blob_s = OUT_DIR / "desktop_initramfs_blob.S"
    blob_s.write_text(
        '.section .rodata.initramfs, "a"\n'
        ".balign 16\n"
        ".globl __initramfs_start\n"
        "__initramfs_start:\n"
        f'.incbin "{cpio_path}"\n'
        ".globl __initramfs_end\n"
        "__initramfs_end:\n",
        encoding="utf-8",
    )
    blob_o = OUT_DIR / "desktop_initramfs_blob.o"
    run_cmd([
        "clang",
        "--target=x86_64-none-elf",
        "-ffreestanding",
        "-fno-pic",
        "-mcmodel=kernel",
        "-c",
        str(blob_s),
        "-o",
        str(blob_o),
    ])

    x86_dir = ROOT / "build" / "x86_64"
    run_cmd([
        "ld.lld",
        "-T",
        str(ROOT / "kernel" / "10_arch" / "x86_64" / "linker.ld"),
        "--nostdlib",
        "--gc-sections",
        str(x86_dir / "boot.o"),
        str(x86_dir / "trap.o"),
        str(x86_dir / "uaccess.o"),
        str(blob_o),
        str(x86_dir / "kernel_dew.o"),
        "-o",
        str(KERN_ELF),
    ])
    print(f"[desktop] Linked DewOS desktop kernel -> {KERN_ELF} ({KERN_ELF.stat().st_size:,} B)")


def run_desktop_test(screenshot_png: pathlib.Path | None) -> None:
    build_desktop_kernel()

    mon_sock = OUT_DIR / "qemu_desktop_mon.sock"
    if mon_sock.exists():
        mon_sock.unlink()
    ppm_path = OUT_DIR / "desktop_fb0.ppm"
    if ppm_path.exists():
        ppm_path.unlink()

    use_kvm = os.path.exists("/dev/kvm") and os.access("/dev/kvm", os.R_OK | os.W_OK)
    cpu_args = ["-enable-kvm", "-cpu", "host"] if use_kvm else ["-cpu", "qemu64,+smap,+smep"]
    cmd = [
        "qemu-system-x86_64",
        "-machine", "q35",
        *cpu_args,
        "-m", "256M",
        "-display", "none",
        "-vga", "std",
        "-device", "virtio-keyboard-pci",
        "-device", "virtio-mouse-pci",
        "-monitor", f"unix:{mon_sock},server=on,wait=off",
        "-serial", "stdio",
        "-no-reboot",
        "-device", "isa-debug-exit,iobase=0xf4,iosize=0x04",
        "-kernel", str(KERN_ELF),
    ]
    print(f"[desktop-qemu] Booting DewOS x86_64 1280x720 multi-process desktop ({'KVM' if use_kvm else 'TCG'})...")
    proc = subprocess.Popen(cmd, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, bufsize=0)
    assert proc.stdout is not None
    out_chunks: list[bytes] = []
    dumped = False
    deadline = time.monotonic() + 30.0

    try:
        while time.monotonic() < deadline:
            rlist, _, _ = select.select([proc.stdout], [], [], 0.1)
            if rlist:
                chunk = os.read(proc.stdout.fileno(), 4096)
                if not chunk:
                    break
                out_chunks.append(chunk)
            text = b"".join(out_chunks).decode("utf-8", errors="replace")
            if not dumped and "DESKTOP_FRAME_READY" in text and mon_sock.exists():
                try:
                    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
                        s.settimeout(2.0)
                        s.connect(str(mon_sock))
                        # Drain initial HMP banner/prompt, then send quoted screendump and wait for completion prompt
                        try:
                            s.settimeout(0.3)
                            s.recv(4096)
                        except OSError:
                            pass
                        s.settimeout(2.0)
                        escaped = str(ppm_path).replace("\\", "\\\\").replace('"', '\\"')
                        s.sendall(f'screendump "{escaped}"\n'.encode("utf-8"))
                        reply = bytearray()
                        t_end = time.monotonic() + 2.0
                        while time.monotonic() < t_end:
                            try:
                                part = s.recv(4096)
                                if not part:
                                    break
                                reply.extend(part)
                                if b"(qemu)" in reply:
                                    break
                            except OSError:
                                break
                    dumped = ppm_path.exists() and ppm_path.stat().st_size >= 1280 * 720 * 3 + 15
                except OSError:
                    pass
            if proc.poll() is not None:
                while True:
                    r2, _, _ = select.select([proc.stdout], [], [], 0.05)
                    if not r2:
                        break
                    c2 = os.read(proc.stdout.fileno(), 4096)
                    if not c2:
                        break
                    out_chunks.append(c2)
                break
        else:
            proc.kill()
            raise RuntimeError("QEMU desktop test timed out after 30s")
    finally:
        if proc.poll() is None:
            proc.kill()
        try:
            proc.wait(timeout=5)
        finally:
            if proc.stdout is not None:
                proc.stdout.close()
            if mon_sock.exists():
                mon_sock.unlink()

    rc = proc.returncode
    serial_out = b"".join(out_chunks).decode("utf-8", errors="replace")
    print("[desktop-qemu] Serial output:")
    for line in serial_out.splitlines():
        print(f"  {line}")

    if rc not in (0, 33):
        raise RuntimeError(f"QEMU desktop exited with unexpected rc={rc}")
    for marker in (
        "DewOS x86_64",
        "selftest=ok",
        "fb0=ok",
        "evdev=ok",
        "DESKTOP_FRAME_READY",
        "DESKTOP_COMPOSITOR_OK",
        "desktop: wc-fb0-1280x720+kms+renderD128+syncobj+vfio+timerfd+peercred+sigfpu+wl=ok",
    ):
        if marker not in serial_out:
            raise RuntimeError(f"QEMU desktop missing expected marker: {marker!r}")

    if screenshot_png is not None:
        if not ppm_path.exists() or ppm_path.stat().st_size <= 1024:
            raise RuntimeError("Failed to capture 1280x720 Bochs VGA screendump from QEMU monitor")
        w, h, nonzero, uniq = _ppm_to_png(ppm_path, screenshot_png)
        print(
            f"[desktop-qemu] Captured live 1280x720 DewOS Desktop screenshot -> {screenshot_png} "
            f"({w}x{h}, nonzero_px={nonzero:,}, unique_colors={uniq})"
        )
        if w != 1280 or h != 720 or nonzero < 900_000 or uniq < 64:
            raise RuntimeError(
                f"Desktop screenshot verification failed: {w}x{h}, nonzero={nonzero}, uniq={uniq}"
            )
    print("[desktop-qemu] M13 LIVE MULTI-PROCESS DESKTOP COMPOSITOR + CLIENT ON DEWOS PASSED!")


def _detect_qemu_display() -> list[str]:
    try:
        res = subprocess.run(
            ["qemu-system-x86_64", "-display", "help"],
            capture_output=True, text=True, timeout=5, check=False,
        )
        avail = {line.strip() for line in (res.stdout + "\n" + res.stderr).splitlines() if line.strip()}
    except OSError:
        avail = set()
    has_gui = bool(os.environ.get("WAYLAND_DISPLAY") or os.environ.get("DISPLAY"))
    if has_gui:
        for cand in ("gtk", "sdl"):
            if cand in avail:
                return ["-display", cand]
    if "vnc" in avail or "none" in avail:
        if "vnc" in avail:
            return ["-display", "vnc=127.0.0.1:0"]
    raise RuntimeError(
        "No graphical QEMU display backend (gtk/sdl/vnc) is installed in this qemu-system-x86_64 build. "
        "Run `just test-desktop` to render and inspect build/desktop_test/dewos_desktop_1280x720.png, "
        "or install a QEMU graphical display package (e.g. qemu-ui-gtk / qemu-ui-sdl) for live window mode."
    )


def run_desktop_interactive() -> None:
    disp_args = _detect_qemu_display()
    build_desktop_kernel(interactive=True)
    use_kvm = os.path.exists("/dev/kvm") and os.access("/dev/kvm", os.R_OK | os.W_OK)
    cpu_args = ["-enable-kvm", "-cpu", "host"] if use_kvm else ["-cpu", "qemu64,+smap,+smep"]
    cmd = [
        "qemu-system-x86_64",
        "-machine", "q35",
        *cpu_args,
        "-m", "256M",
        *disp_args,
        "-vga", "std",
        "-device", "virtio-keyboard-pci",
        "-device", "virtio-tablet-pci",
        "-device", "isa-debug-exit,iobase=0xf4,iosize=0x04",
        "-serial", "stdio",
        "-no-reboot",
        "-kernel", str(KERN_ELF),
    ]
    print(f"[desktop-play] Launching interactive 1280x720 DewOS desktop ({' '.join(disp_args)}, {'KVM' if use_kvm else 'TCG'})...")
    rc = subprocess.call(cmd, stdin=subprocess.DEVNULL)
    if rc not in (0, 33):
        raise SystemExit(rc)


def main() -> int:
    ap = argparse.ArgumentParser(description="Run M13 live multi-process desktop compositor test on DewOS x86_64")
    ap.add_argument("--screenshot", type=pathlib.Path, default=DEFAULT_PNG, help="Output PNG screenshot path")
    ap.add_argument("--no-screenshot", action="store_true", help="Skip screendump verification")
    ap.add_argument("--interactive", action="store_true", help="Launch live interactive QEMU desktop window")
    args = ap.parse_args()
    if args.interactive:
        run_desktop_interactive()
    else:
        run_desktop_test(None if args.no_screenshot else args.screenshot)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
