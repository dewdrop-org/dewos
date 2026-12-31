#!/usr/bin/env python3
"""Milestone M13: Live Multi-Process Wayland-Style Desktop Compositor + Client on DewOS x86_64.

Exercises the complete M13 desktop graphics, evdev input, IPC, and FPU/SSE2 stack live inside QEMU:
  1. `/dev/dri/card0` DRM ioctls (`DRM_IOCTL_VERSION` driver name copy, `DRM_IOCTL_GET_CAP`,
     `UABI_DEW_GPU_IOC_GET_TIER`, `CREATE_DUMB`/`MAP_DUMB`/`DESTROY_DUMB`, `FLUSH_RECT`).
  2. `/dev/fb0` Bochs VBE dynamic mode switch via `FBIOPUT_VSCREENINFO` to **1280x720x32bpp
     double-buffered** (`yres_virtual=1440`), `FBIOGET_FSCREENINFO` (80B LP64), full 7.37 MiB
     Write-Combining (`IA32_PAT` PA1=WC) `mmap(MAP_SHARED)`, back-buffer compositing, &
     atomic page-flip via `FBIOPAN_DISPLAY(yoffset=720)`.
  3. `/dev/input/event0` (kbd) & `/dev/input/event1` (pointer) evdev ioctls (`EVIOCGVERSION`,
     `EVIOCGID`, `EVIOCGNAME` full + truncated NUL-term, `EVIOCGBIT(0)`), nonblocking read, &
     unique `fstat` `st_ino` values.
  4. Multi-process `fork()` Wayland-style compositor <-> client over `AF_UNIX` (`/run/wayland-0`),
     `memfd_create` + `ftruncate` + `mmap(MAP_SHARED)` + `F_ADD_SEALS` (`-EBUSY` while RW-mapped,
     then full seal freeze after `munmap`) + `sendmsg`/`recvmsg` `SCM_RIGHTS` FD passing.
  5. Live **SSE2/XMM floating-point & vector rendering** in BOTH compositor & client across
     `fork()` + `sched_yield()` context switches verifying full 1024-byte FPU/AVX state isolation.
  6. `eventfd2` + `epoll_create1`/`epoll_ctl`/`epoll_pwait` + `clock_nanosleep(TIMER_ABSTIME)`
     + `sched_getaffinity`.
  7. Captures the live 1280x720 Bochs VGA framebuffer via QEMU monitor `screendump` -> PNG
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

static inline i64 sc6(u64 nr, u64 a0, u64 a1, u64 a2, u64 a3, u64 a4, u64 a5) {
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
#define NR_IOCTL           16
#define NR_SCHED_YIELD     24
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
#define NR_SCHED_GETAFF    204
#define NR_CLOCK_GETTIME   228
#define NR_CLOCK_NANOSLEEP 230
#define NR_EXIT_GROUP      231
#define NR_EPOLL_CTL       233
#define NR_OPENAT          257
#define NR_EPOLL_PWAIT     281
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

#define AF_UNIX            1
#define SOCK_STREAM        1
#define SOCK_CLOEXEC       0x80000
#define SOL_SOCKET         1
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
#define EPOLL_CLOEXEC      0x80000
#define EPOLL_CTL_ADD      1
#define EPOLLIN            1

#define CLOCK_MONOTONIC    1
#define TIMER_ABSTIME      1

#define FBIOGET_VSCREENINFO 0x4600u
#define FBIOPUT_VSCREENINFO 0x4601u
#define FBIOGET_FSCREENINFO 0x4602u
#define FBIOPAN_DISPLAY     0x4606u

#define DEW_GPU_IOC_GET_TIER   0x4701u
#define DEW_GPU_IOC_FLUSH_RECT 0x4702u
#define DRM_IOCTL_VERSION           0xC0406400u
#define DRM_IOCTL_GET_CAP           0xC010640Cu
#define DRM_IOCTL_MODE_CREATE_DUMB  0xC02064B2u
#define DRM_IOCTL_MODE_MAP_DUMB     0xC01064B3u
#define DRM_IOCTL_MODE_DESTROY_DUMB 0xC00464B4u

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
struct epoll_event { u32 events; u64 data; } __attribute__((packed));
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
struct gpu_rect_s { u32 x, y, w, h; };
struct wl_commit_msg { u32 magic, w, h, checksum; };

static u32 pack_xrgb(u32 r, u32 g, u32 b) {
    return (0xFFu << 24) | ((r & 0xFFu) << 16) | ((g & 0xFFu) << 8) | (b & 0xFFu);
}

static void fill_rect(u32 *fb, u32 stride_px, u32 x0, u32 y0, u32 rw, u32 rh, u32 color) {
    for (u32 y = y0; y < y0 + rh; y++) {
        u32 *row = fb + (u64)y * stride_px + x0;
        for (u32 x = 0; x < rw; x++) row[x] = color;
    }
}

/* Client process: renders 128x128 surface with SSE2 floating-point/vector math into sealed memfd,
 * passes FD over AF_UNIX SCM_RIGHTS to compositor, and waits for frame-done ACK. */
static void run_wayland_client(void) {
    i64 sock = sc6(NR_SOCKET, AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, 0, 0, 0);
    if (sock < 0) fail("client socket", sock);

    struct sockaddr_un addr;
    for (u64 i = 0; i < sizeof(addr); i++) ((u8 *)&addr)[i] = 0;
    addr.sun_family = AF_UNIX;
    const char *path = "/run/wayland-0";
    for (u64 i = 0; path[i]; i++) addr.sun_path[i] = path[i];

    i64 crc = -1;
    for (int tries = 0; tries < 32; tries++) {
        crc = sc6(NR_CONNECT, (u64)sock, (u64)&addr, sizeof(addr), 0, 0, 0);
        if (crc == 0) break;
        (void)sc6(NR_SCHED_YIELD, 0, 0, 0, 0, 0, 0);
    }
    if (crc < 0) fail("client connect", crc);

    i64 mfd = sc6(NR_MEMFD_CREATE, (u64)"wl_shm_win", MFD_ALLOW_SEALING | MFD_CLOEXEC, 0, 0, 0, 0);
    if (mfd < 0) fail("memfd_create", mfd);

    i64 trc = sc6(NR_FTRUNCATE, (u64)mfd, WIN_BYTES, 0, 0, 0, 0);
    if (trc < 0) fail("memfd ftruncate", trc);

    i64 map = sc6(NR_MMAP, 0, WIN_BYTES, PROT_READ | PROT_WRITE, MAP_SHARED, (u64)mfd, 0);
    if (map < 0) fail("client memfd mmap", map);

    /* Verify F_SEAL_WRITE MUST fail with -EBUSY (-16) while RW MAP_SHARED mapping is live! */
    i64 busy_seal = sc6(NR_FCNTL, (u64)mfd, F_ADD_SEALS, F_SEAL_WRITE, 0, 0, 0);
    if (busy_seal != -16) fail("F_SEAL_WRITE expected -EBUSY while mapped", busy_seal);

    /* Render smooth SSE2 floating-point gradient + border into shared memfd across yields */
    __m128 scale = _mm_set_ps(255.0f, 1.9921875f, 1.9921875f, 1.5f);
    __m128 bias  = _mm_set_ps(0.0f, 24.0f, 18.0f, 60.0f);
    u32 *px = (u32 *)(u64)map;
    u32 checksum = 0x13579BDFu;
    for (u32 y = 0; y < WIN_H; y++) {
        if ((y & 31u) == 16u) (void)sc6(NR_SCHED_YIELD, 0, 0, 0, 0, 0, 0);
        for (u32 x = 0; x < WIN_W; x++) {
            __m128 coord = _mm_set_ps(0.0f, (float)x, (float)y, (float)((x + y) >> 1));
            __m128 rgb = _mm_add_ps(_mm_mul_ps(coord, scale), bias);
            float out[4] __attribute__((aligned(16)));
            _mm_store_ps(out, rgb);
            u32 r = (u32)out[0] & 0xFFu;
            u32 g = (u32)out[1] & 0xFFu;
            u32 b = (u32)out[2] & 0xFFu;
            u32 c;
            if (y < 18u) c = pack_xrgb(42, 130, 218); /* window titlebar */
            else if (x < 2u || x >= WIN_W - 2u || y >= WIN_H - 2u) c = pack_xrgb(210, 230, 255);
            else c = pack_xrgb(r, g, b);
            px[y * WIN_W + x] = c;
            checksum = ((checksum << 5) | (checksum >> 27)) ^ c;
        }
    }

    i64 umrc = sc6(NR_MUNMAP, (u64)map, WIN_BYTES, 0, 0, 0, 0);
    if (umrc < 0) fail("client memfd munmap", umrc);

    /* Now that RW mapping is gone, apply full seal freeze! */
    u64 want_seals = F_SEAL_SHRINK | F_SEAL_GROW | F_SEAL_WRITE | F_SEAL_SEAL;
    i64 s_rc = sc6(NR_FCNTL, (u64)mfd, F_ADD_SEALS, want_seals, 0, 0, 0);
    if (s_rc < 0) fail("F_ADD_SEALS after munmap", s_rc);
    i64 got_seals = sc6(NR_FCNTL, (u64)mfd, F_GET_SEALS, 0, 0, 0, 0);
    if ((u64)got_seals != want_seals) fail("F_GET_SEALS mismatch", got_seals);
    /* Sealed memfd MUST reject resize with -EPERM (-1) */
    if (sc6(NR_FTRUNCATE, (u64)mfd, 4096, 0, 0, 0, 0) != -1) fail("sealed ftruncate should fail", 0);

    struct wl_commit_msg msg = { 0x574C5348u, WIN_W, WIN_H, checksum };
    struct iovec iov = { &msg, sizeof(msg) };
    struct cmsghdr_fd cmsg;
    cmsg.cmsg_len = 20; /* CMSG_LEN(sizeof(int)) */
    cmsg.cmsg_level = SOL_SOCKET;
    cmsg.cmsg_type = SCM_RIGHTS;
    cmsg.fd = (i32)mfd;
    cmsg._pad = 0;

    struct msghdr mh;
    for (u64 i = 0; i < sizeof(mh); i++) ((u8 *)&mh)[i] = 0;
    mh.msg_iov = &iov;
    mh.msg_iovlen = 1;
    mh.msg_control = &cmsg;
    mh.msg_controllen = 24; /* CMSG_SPACE(sizeof(int)) */

    i64 snd = sc6(NR_SENDMSG, (u64)sock, (u64)&mh, 0, 0, 0, 0);
    if (snd != (i64)sizeof(msg)) fail("client sendmsg SCM_RIGHTS", snd);

    /* Wait for compositor frame-done ACK byte */
    u8 ack = 0;
    i64 rd = -11;
    for (int t = 0; t < 128; t++) {
        rd = sc6(NR_READ, (u64)sock, (u64)&ack, 1, 0, 0, 0);
        if (rd == 1) break;
        (void)sc6(NR_SCHED_YIELD, 0, 0, 0, 0, 0, 0);
    }
    if (rd != 1 || ack != 0xA5u) fail("client frame-done ACK", rd);

    (void)sc6(NR_CLOSE, (u64)mfd, 0, 0, 0, 0, 0);
    (void)sc6(NR_CLOSE, (u64)sock, 0, 0, 0, 0, 0);
    (void)sc6(NR_EXIT_GROUP, 0, 0, 0, 0, 0, 0);
    for (;;) {}
}

void desktop_main(void) {
    wr_str("desktop: starting M13 multi-process compositor\n");

    /* 1. Probe /dev/dri/card0 DRM ioctls & 3-tier graphics selector */
    i64 drm_fd = sc6(NR_OPENAT, AT_FDCWD, (u64)"/dev/dri/card0", O_RDWR | O_CLOEXEC, 0, 0, 0);
    if (drm_fd < 0) fail("open /dev/dri/card0", drm_fd);

    char drv_name[16];
    for (int i = 0; i < 16; i++) drv_name[i] = 0;
    struct drm_version_s ver;
    for (u64 i = 0; i < sizeof(ver); i++) ((u8 *)&ver)[i] = 0;
    ver.name_len = 15;
    ver.name = drv_name;
    i64 rc = sc6(NR_IOCTL, (u64)drm_fd, DRM_IOCTL_VERSION, (u64)&ver, 0, 0, 0);
    if (rc < 0 || ver.major != 1 || ver.name_len != 5 || !str_eq(drv_name, "dewos")) {
        fail("DRM_IOCTL_VERSION", rc);
    }

    struct drm_get_cap_s cap = { 1, 0 }; /* DRM_CAP_DUMB_BUFFER */
    rc = sc6(NR_IOCTL, (u64)drm_fd, DRM_IOCTL_GET_CAP, (u64)&cap, 0, 0, 0);
    if (rc < 0 || cap.val != 1) fail("DRM_CAP_DUMB_BUFFER", rc);

    u32 tier_info[4] = { 99, 0, 0, 0 };
    rc = sc6(NR_IOCTL, (u64)drm_fd, DEW_GPU_IOC_GET_TIER, (u64)tier_info, 0, 0, 0);
    if (rc < 0 || tier_info[0] < 1u || tier_info[0] > 4u || tier_info[1] < 320u || tier_info[2] < 200u) {
        fail("DEW_GPU_IOC_GET_TIER", rc);
    }

    struct drm_create_dumb_s dumb = { H_DESKTOP, W_DESKTOP, 32, 0, 0, 0, 0 };
    rc = sc6(NR_IOCTL, (u64)drm_fd, DRM_IOCTL_MODE_CREATE_DUMB, (u64)&dumb, 0, 0, 0);
    if (rc < 0 || dumb.handle != 1u || dumb.pitch != W_DESKTOP * 4u) fail("DRM_CREATE_DUMB", rc);
    struct drm_map_dumb_s mdumb = { dumb.handle, 0, 0 };
    rc = sc6(NR_IOCTL, (u64)drm_fd, DRM_IOCTL_MODE_MAP_DUMB, (u64)&mdumb, 0, 0, 0);
    if (rc < 0 || mdumb.offset != 0x10000000ULL) fail("DRM_MAP_DUMB", rc);
    u32 d_handle = dumb.handle;
    rc = sc6(NR_IOCTL, (u64)drm_fd, DRM_IOCTL_MODE_DESTROY_DUMB, (u64)&d_handle, 0, 0, 0);
    if (rc < 0) fail("DRM_DESTROY_DUMB", rc);

    struct gpu_rect_s bad_rect = { 9999, 0, 100, 100 };
    if (sc6(NR_IOCTL, (u64)drm_fd, DEW_GPU_IOC_FLUSH_RECT, (u64)&bad_rect, 0, 0, 0) >= 0) {
        fail("FLUSH_RECT OOB should fail", 0);
    }

    /* 2. Open /dev/fb0, switch Bochs VBE to 1280x720x32bpp double-buffered, mmap WC VRAM */
    i64 fb_fd = sc6(NR_OPENAT, AT_FDCWD, (u64)"/dev/fb0", O_RDWR | O_CLOEXEC, 0, 0, 0);
    if (fb_fd < 0) fail("open /dev/fb0", fb_fd);

    u32 vinfo[40];
    rc = sc6(NR_IOCTL, (u64)fb_fd, FBIOGET_VSCREENINFO, (u64)vinfo, 0, 0, 0);
    if (rc < 0 || vinfo[0] != 320u || vinfo[1] != 200u) fail("initial FBIOGET_VSCREENINFO", rc);

    vinfo[0] = W_DESKTOP;
    vinfo[1] = H_DESKTOP;
    vinfo[2] = W_DESKTOP;
    vinfo[3] = H_DESKTOP * 2u; /* double-buffered */
    vinfo[4] = 0u;             /* xoffset */
    vinfo[5] = 0u;             /* yoffset */
    vinfo[6] = 32u;            /* bpp */
    rc = sc6(NR_IOCTL, (u64)fb_fd, FBIOPUT_VSCREENINFO, (u64)vinfo, 0, 0, 0);
    if (rc < 0) fail("FBIOPUT_VSCREENINFO 1280x720x2", rc);

    u32 vcheck[40];
    rc = sc6(NR_IOCTL, (u64)fb_fd, FBIOGET_VSCREENINFO, (u64)vcheck, 0, 0, 0);
    if (rc < 0 || vcheck[0] != W_DESKTOP || vcheck[1] != H_DESKTOP || vcheck[3] != H_DESKTOP * 2u) {
        fail("FBIOGET_VSCREENINFO readback", rc);
    }

    u8 finfo[80] __attribute__((aligned(8)));
    rc = sc6(NR_IOCTL, (u64)fb_fd, FBIOGET_FSCREENINFO, (u64)finfo, 0, 0, 0);
    if (rc < 0 || !str_eq((const char *)finfo, "DewOS-FB")) fail("FBIOGET_FSCREENINFO", rc);
    u32 smem_len = *(u32 *)(finfo + 24);
    u32 line_len = *(u32 *)(finfo + 48);
    if (smem_len != W_DESKTOP * H_DESKTOP * 4u * 2u || line_len != W_DESKTOP * 4u) {
        fail("fscreeninfo geometry", smem_len);
    }

    u64 fb_bytes = (u64)smem_len;
    i64 fb_map = sc6(NR_MMAP, 0, fb_bytes, PROT_READ | PROT_WRITE, MAP_SHARED, (u64)fb_fd, 0);
    if (fb_map < 0) fail("mmap 1280x720x2 WC /dev/fb0", fb_map);

    /* 3. Open /dev/input/event0 & event1 and verify evdev ioctls + unique st_ino */
    i64 ev0 = sc6(NR_OPENAT, AT_FDCWD, (u64)"/dev/input/event0", O_RDONLY | O_NONBLOCK | O_CLOEXEC, 0, 0, 0);
    i64 ev1 = sc6(NR_OPENAT, AT_FDCWD, (u64)"/dev/input/event1", O_RDONLY | O_NONBLOCK | O_CLOEXEC, 0, 0, 0);
    if (ev0 < 0 || ev1 < 0) fail("open evdev", ev0 < 0 ? ev0 : ev1);

    u32 ev_ver = 0;
    rc = sc6(NR_IOCTL, (u64)ev0, EVIOCGVERSION, (u64)&ev_ver, 0, 0, 0);
    if (rc < 0 || ev_ver != 0x00010001u) fail("EVIOCGVERSION", rc);

    char ev_name[32];
    for (int i = 0; i < 32; i++) ev_name[i] = 0;
    rc = sc6(NR_IOCTL, (u64)ev0, EVIOCGNAME_32, (u64)ev_name, 0, 0, 0);
    if (rc < 0 || !str_eq(ev_name, "DewOS-Kbd")) fail("EVIOCGNAME kbd", rc);

    char short_name[5] = { 'X','X','X','X','X' };
    rc = sc6(NR_IOCTL, (u64)ev1, EVIOCGNAME_5, (u64)short_name, 0, 0, 0);
    if (rc < 0 || short_name[4] != 0 || !str_eq(short_name, "DewO")) fail("EVIOCGNAME trunc", rc);

    u64 ev1_bits = 0;
    rc = sc6(NR_IOCTL, (u64)ev1, EVIOCGBIT_0_8, (u64)&ev1_bits, 0, 0, 0);
    if (rc < 0 || (ev1_bits & 7ULL) != 7ULL) fail("EVIOCGBIT ptr", rc);

    u8 st_fb[144] __attribute__((aligned(8)));
    u8 st_drm[144] __attribute__((aligned(8)));
    u8 st_e0[144] __attribute__((aligned(8)));
    if (sc6(NR_FSTAT, (u64)fb_fd, (u64)st_fb, 0, 0, 0, 0) < 0) fail("fstat fb0", 0);
    if (sc6(NR_FSTAT, (u64)drm_fd, (u64)st_drm, 0, 0, 0, 0) < 0) fail("fstat drm", 0);
    if (sc6(NR_FSTAT, (u64)ev0, (u64)st_e0, 0, 0, 0, 0) < 0) fail("fstat ev0", 0);
    u64 ino_fb = *(u64 *)(st_fb + 8), ino_drm = *(u64 *)(st_drm + 8), ino_e0 = *(u64 *)(st_e0 + 8);
    if (ino_fb == ino_drm || ino_fb == ino_e0 || ino_drm == ino_e0) fail("non-unique device st_ino", 0);

    /* Non-blocking evdev read returns -EAGAIN (-11) when idle, or exact 24B event */
    u8 ev_buf[24];
    i64 erd = sc6(NR_READ, (u64)ev0, (u64)ev_buf, 24, 0, 0, 0);
    if (erd != -11 && erd != 24) fail("evdev nonblock read", erd);

    /* 4. sched_getaffinity + eventfd2 + epoll_create1 + AF_UNIX listen */
    u64 cpu_mask = 0;
    rc = sc6(NR_SCHED_GETAFF, 0, 8, (u64)&cpu_mask, 0, 0, 0);
    if (rc < 0 || cpu_mask == 0) fail("sched_getaffinity", rc);

    i64 efd = sc6(NR_EVENTFD2, 0, EFD_NONBLOCK | EFD_CLOEXEC, 0, 0, 0, 0);
    if (efd < 0) fail("eventfd2", efd);

    i64 ep = sc6(NR_EPOLL_CREATE1, EPOLL_CLOEXEC, 0, 0, 0, 0, 0);
    if (ep < 0) fail("epoll_create1", ep);

    i64 srv = sc6(NR_SOCKET, AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, 0, 0, 0);
    if (srv < 0) fail("server AF_UNIX socket", srv);

    struct sockaddr_un saddr;
    for (u64 i = 0; i < sizeof(saddr); i++) ((u8 *)&saddr)[i] = 0;
    saddr.sun_family = AF_UNIX;
    const char *wpath = "/run/wayland-0";
    for (u64 i = 0; wpath[i]; i++) saddr.sun_path[i] = wpath[i];
    rc = sc6(NR_BIND, (u64)srv, (u64)&saddr, sizeof(saddr), 0, 0, 0);
    if (rc < 0) fail("AF_UNIX bind", rc);
    rc = sc6(NR_LISTEN, (u64)srv, 4, 0, 0, 0, 0);
    if (rc < 0) fail("AF_UNIX listen", rc);

    struct epoll_event ev_reg;
    ev_reg.events = EPOLLIN;
    ev_reg.data = (u64)efd;
    if (sc6(NR_EPOLL_CTL, (u64)ep, EPOLL_CTL_ADD, (u64)efd, (u64)&ev_reg, 0, 0) < 0) fail("epoll_ctl efd", 0);
    ev_reg.data = (u64)ev0;
    if (sc6(NR_EPOLL_CTL, (u64)ep, EPOLL_CTL_ADD, (u64)ev0, (u64)&ev_reg, 0, 0) < 0) fail("epoll_ctl ev0", 0);

    /* Pin a live SSE2 canary in an XMM register across fork() + client SSE2 rendering + context switches! */
    __m128d xmm_canary = _mm_set_pd(3.141592653589793, 2.718281828459045);
    __asm__ volatile("" : "+x"(xmm_canary));

    /* 5. Fork Wayland-style client & accept connection + receive sealed memfd via SCM_RIGHTS */
    i64 pid = sc6(NR_FORK, 0, 0, 0, 0, 0, 0);
    if (pid < 0) fail("fork client", pid);
    if (pid == 0) {
        run_wayland_client();
    }

    i64 cli = -11;
    for (int t = 0; t < 128; t++) {
        cli = sc6(NR_ACCEPT4, (u64)srv, 0, 0, SOCK_CLOEXEC, 0, 0);
        if (cli >= 0) break;
        (void)sc6(NR_SCHED_YIELD, 0, 0, 0, 0, 0, 0);
    }
    if (cli < 0) fail("accept4", cli);

    struct wl_commit_msg rmsg = { 0, 0, 0, 0 };
    struct iovec riov = { &rmsg, sizeof(rmsg) };
    struct cmsghdr_fd rcmsg;
    for (u64 i = 0; i < sizeof(rcmsg); i++) ((u8 *)&rcmsg)[i] = 0;
    struct msghdr rmh;
    for (u64 i = 0; i < sizeof(rmh); i++) ((u8 *)&rmh)[i] = 0;
    rmh.msg_iov = &riov;
    rmh.msg_iovlen = 1;
    rmh.msg_control = &rcmsg;
    rmh.msg_controllen = sizeof(rcmsg);

    i64 rcv = -11;
    for (int t = 0; t < 128; t++) {
        rcv = sc6(NR_RECVMSG, (u64)cli, (u64)&rmh, MSG_CMSG_CLOEXEC, 0, 0, 0);
        if (rcv > 0) break;
        (void)sc6(NR_SCHED_YIELD, 0, 0, 0, 0, 0, 0);
    }
    if (rcv != (i64)sizeof(rmsg) || rmsg.magic != 0x574C5348u || rmsg.w != WIN_W || rmsg.h != WIN_H ||
        rcmsg.cmsg_level != SOL_SOCKET || rcmsg.cmsg_type != SCM_RIGHTS || rcmsg.cmsg_len < 20 || rcmsg.fd < 0) {
        fail("recvmsg SCM_RIGHTS", rcv);
    }

    /* Verify compositor's live pinned SSE2 XMM canary survived client's SSE2 rendering across context switches! */
    __asm__ volatile("" : "+x"(xmm_canary));
    volatile double canary_out[2] __attribute__((aligned(16)));
    _mm_store_pd((double *)canary_out, xmm_canary);
    if (canary_out[0] < 2.7182818 || canary_out[0] > 2.7182819 ||
        canary_out[1] < 3.1415926 || canary_out[1] > 3.1415927) {
        fail("SSE2 XMM context switch corruption!", 0);
    }

    i64 win_fd = (i64)rcmsg.fd;
    i64 win_map = sc6(NR_MMAP, 0, WIN_BYTES, PROT_READ, MAP_SHARED, (u64)win_fd, 0);
    if (win_map < 0) fail("compositor mmap received memfd", win_map);

    u32 *win_px = (u32 *)(u64)win_map;
    u32 verify_sum = 0x13579BDFu;
    for (u32 i = 0; i < WIN_W * WIN_H; i++) {
        u32 c = win_px[i];
        verify_sum = ((verify_sum << 5) | (verify_sum >> 27)) ^ c;
    }
    if (verify_sum != rmsg.checksum) fail("memfd shared pixel checksum mismatch", verify_sum);

    /* 6. Composite full 1280x720 desktop into back buffer (yoffset = 720) on WC /dev/fb0! */
    u32 *back = ((u32 *)(u64)fb_map) + (u64)W_DESKTOP * H_DESKTOP;
    /* Smooth SSE2 gradient wallpaper */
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
    /* Top Wayland panel bar */
    fill_rect(back, W_DESKTOP, 0, 0, W_DESKTOP, 32, pack_xrgb(18, 22, 34));
    fill_rect(back, W_DESKTOP, 0, 32, W_DESKTOP, 2, pack_xrgb(72, 160, 255));
    /* Left compositor terminal window (with shadow + titlebar + glowing content) */
    fill_rect(back, W_DESKTOP, 108, 108, 460, 360, pack_xrgb(8, 12, 20));
    fill_rect(back, W_DESKTOP, 100, 100, 460, 360, pack_xrgb(24, 28, 40));
    fill_rect(back, W_DESKTOP, 100, 100, 460, 28, pack_xrgb(52, 108, 210));
    fill_rect(back, W_DESKTOP, 118, 148, 320, 14, pack_xrgb(110, 240, 170));
    fill_rect(back, W_DESKTOP, 118, 174, 240, 14, pack_xrgb(180, 210, 255));
    fill_rect(back, W_DESKTOP, 118, 200, 380, 14, pack_xrgb(255, 210, 110));
    /* Blit live SCM_RIGHTS client memfd window scaled 3x (384x384) on right half! */
    u32 wx0 = 660u, wy0 = 120u;
    fill_rect(back, W_DESKTOP, wx0 + 8, wy0 + 8, WIN_W * 3u, WIN_H * 3u, pack_xrgb(8, 12, 20));
    for (u32 y = 0; y < WIN_H * 3u; y++) {
        u32 sy = y / 3u;
        u32 *dst = back + (u64)(wy0 + y) * W_DESKTOP + wx0;
        u32 *src = win_px + (u64)sy * WIN_W;
        for (u32 x = 0; x < WIN_W * 3u; x++) {
            dst[x] = src[x / 3u];
        }
    }
    /* Bottom dock + crisp cursor */
    fill_rect(back, W_DESKTOP, 440, 656, 400, 48, pack_xrgb(22, 28, 44));
    fill_rect(back, W_DESKTOP, 460, 666, 28, 28, pack_xrgb(80, 180, 255));
    fill_rect(back, W_DESKTOP, 510, 666, 28, 28, pack_xrgb(120, 240, 150));
    fill_rect(back, W_DESKTOP, 560, 666, 28, 28, pack_xrgb(255, 170, 90));
    fill_rect(back, W_DESKTOP, 620, 340, 14, 14, pack_xrgb(255, 255, 255));

    /* Atomic page-flip via FBIOPAN_DISPLAY(yoffset = 720)! */
    vcheck[4] = 0u;
    vcheck[5] = H_DESKTOP;
    rc = sc6(NR_IOCTL, (u64)fb_fd, FBIOPAN_DISPLAY, (u64)vcheck, 0, 0, 0);
    if (rc < 0) fail("FBIOPAN_DISPLAY", rc);

    wr_str("DESKTOP_FRAME_READY\n");

    /* 7. Test clock_nanosleep(CLOCK_MONOTONIC, TIMER_ABSTIME) (+350ms for live screendump capture!) */
    struct timespec now;
    if (sc6(NR_CLOCK_GETTIME, CLOCK_MONOTONIC, (u64)&now, 0, 0, 0, 0) < 0) fail("clock_gettime", 0);
    struct timespec wake = now;
    wake.tv_nsec += 350000000L;
    if (wake.tv_nsec >= 1000000000L) { wake.tv_sec += 1; wake.tv_nsec -= 1000000000L; }
    rc = sc6(NR_CLOCK_NANOSLEEP, CLOCK_MONOTONIC, TIMER_ABSTIME, (u64)&wake, 0, 0, 0);
    if (rc < 0) fail("clock_nanosleep TIMER_ABSTIME", rc);

    /* 8. Verify eventfd2 + epoll_pwait wakeup + client ACK + clean munmap of WC /dev/fb0! */
    u64 one = 1;
    if (sc6(NR_WRITE, (u64)efd, (u64)&one, 8, 0, 0, 0) != 8) fail("eventfd write", 0);
    struct epoll_event ev_out[2];
    i64 epn = sc6(NR_EPOLL_PWAIT, (u64)ep, (u64)ev_out, 2, 0, 0, 0);
    if (epn < 1 || ev_out[0].data != (u64)efd) fail("epoll_pwait eventfd", epn);
    u64 got_cnt = 0;
    if (sc6(NR_READ, (u64)efd, (u64)&got_cnt, 8, 0, 0, 0) != 8 || got_cnt != 1) fail("eventfd read", got_cnt);

    u8 ack = 0xA5u;
    if (sc6(NR_WRITE, (u64)cli, (u64)&ack, 1, 0, 0, 0) != 1) fail("write client ACK", 0);
    i32 wstatus = -1;
    i64 wpid = sc6(NR_WAIT4, (u64)pid, (u64)&wstatus, 0, 0, 0, 0);
    if (wpid != pid || wstatus != 0) fail("wait4 client", wstatus);

    if (sc6(NR_MUNMAP, (u64)win_map, WIN_BYTES, 0, 0, 0, 0) < 0) fail("munmap memfd", 0);
    if (sc6(NR_MUNMAP, (u64)fb_map, fb_bytes, 0, 0, 0, 0) < 0) fail("munmap WC /dev/fb0", 0);

    (void)sc6(NR_CLOSE, (u64)win_fd, 0, 0, 0, 0, 0);
    (void)sc6(NR_CLOSE, (u64)cli, 0, 0, 0, 0, 0);
    (void)sc6(NR_CLOSE, (u64)srv, 0, 0, 0, 0, 0);
    (void)sc6(NR_CLOSE, (u64)ep, 0, 0, 0, 0, 0);
    (void)sc6(NR_CLOSE, (u64)efd, 0, 0, 0, 0, 0);
    (void)sc6(NR_CLOSE, (u64)ev1, 0, 0, 0, 0, 0);
    (void)sc6(NR_CLOSE, (u64)ev0, 0, 0, 0, 0, 0);
    (void)sc6(NR_CLOSE, (u64)fb_fd, 0, 0, 0, 0, 0);
    (void)sc6(NR_CLOSE, (u64)drm_fd, 0, 0, 0, 0, 0);

    wr_str("DESKTOP_COMPOSITOR_OK\n");
    wr_str("desktop: wc-fb0-1280x720+drm+evdev+memfd+scm_rights+sse2=ok\n");
    (void)sc6(NR_EXIT_GROUP, 0, 0, 0, 0, 0, 0);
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


def build_desktop_kernel() -> None:
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    DESKTOP_C.write_text(DESKTOP_C_SRC, encoding="utf-8")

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
        "  . = 0x00404000;\n"
        "  .data : { *(.data .data.*) } :data\n"
        "  .bss : ALIGN(16) { *(.bss .bss.*) *(COMMON) } :data\n"
        "  /DISCARD/ : { *(.comment*) *(.eh_frame*) *(.note*) }\n"
        "}\n",
        encoding="utf-8",
    )
    run_cmd([
        "clang",
        "--target=x86_64-none-elf",
        "-Os",
        "-msse2",
        "-ffreestanding",
        "-fno-stack-protector",
        "-fno-pic",
        "-fno-asynchronous-unwind-tables",
        "-c",
        str(DESKTOP_C),
        "-o",
        str(obj_path),
    ])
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
    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, bufsize=0)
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
                            s.sendall(f"screendump {ppm_path}\n".encode("ascii"))
                            time.sleep(0.2)
                        dumped = ppm_path.exists() and ppm_path.stat().st_size > 1024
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
        "desktop: wc-fb0-1280x720+drm+evdev+memfd+scm_rights+sse2=ok",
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


def main() -> int:
    ap = argparse.ArgumentParser(description="Run M13 live multi-process desktop compositor test on DewOS x86_64")
    ap.add_argument("--screenshot", type=pathlib.Path, default=DEFAULT_PNG, help="Output PNG screenshot path")
    ap.add_argument("--no-screenshot", action="store_true", help="Skip screendump verification")
    args = ap.parse_args()
    run_desktop_test(None if args.no_screenshot else args.screenshot)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
