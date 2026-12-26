/* DewOS Playable 3D `/bin/doom` FPS Engine (E1M1 Hangar)
 * Zero-libc, zero-FP fixed-point DDA raycaster static ELF64 for x86_64, riscv64, and aarch64.
 * Renders 320x200x32 XRGB8888 directly to `/dev/fb0` (Bochs VGA BAR0 LFB / VMM) +
 * 24-bit ANSI truecolor half-block terminal mode (`--ansi`), automated smoke + UDP check (`--smoke`),
 * and interactive framebuffer hold mode (`--fb-hold`).
 */

typedef unsigned char u8;
typedef signed short i16;
typedef unsigned short u16;
typedef signed int i32;
typedef unsigned int u32;
typedef unsigned long u64;
typedef long i64;

#define AT_FDCWD            (-100L)
#define O_RDWR              2
#define PROT_READ           1
#define PROT_WRITE          2
#define MAP_SHARED          1
#define AF_INET             2
#define SOCK_DGRAM          2
#define FBIOGET_VSCREENINFO 0x4600UL
#define TCGETS              0x5401UL
#define TCSETS              0x5402UL

#define FB_W                320
#define FB_H                200
#define VIEW_H              168
#define FB_MAP_LEN          262144UL

#define FP_SHIFT            10
#define FP_ONE              1024

struct timespec {
    i64 tv_sec;
    i64 tv_nsec;
};

struct sockaddr_in {
    u16 sin_family;
    u16 sin_port;
    u32 sin_addr;
    u32 sin_zero0;
    u32 sin_zero1;
};

#if defined(__x86_64__)
#define SYS_read       0
#define SYS_write      1
#define SYS_close      3
#define SYS_mmap       9
#define SYS_munmap     11
#define SYS_ioctl      16
#define SYS_nanosleep  35
#define SYS_socket     41
#define SYS_sendto     44
#define SYS_recvfrom   45
#define SYS_exit_group 231
#define SYS_openat     257
#define EXPECTED_FB_VA 0x00480000UL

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
#define SYS_ioctl      29
#define SYS_openat     56
#define SYS_close      57
#define SYS_read       63
#define SYS_write      64
#define SYS_exit_group 94
#define SYS_nanosleep  101
#define SYS_socket     198
#define SYS_sendto     206
#define SYS_recvfrom   207
#define SYS_munmap     215
#define SYS_mmap       222
#define EXPECTED_FB_VA 0x80480000UL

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
#define SYS_ioctl      29
#define SYS_openat     56
#define SYS_close      57
#define SYS_read       63
#define SYS_write      64
#define SYS_exit_group 94
#define SYS_nanosleep  101
#define SYS_socket     198
#define SYS_sendto     206
#define SYS_recvfrom   207
#define SYS_munmap     215
#define SYS_mmap       222
#define EXPECTED_FB_VA 0x40480000UL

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

/* Quarter-wave sine LUT: round(sin(i * pi / 128) * 1024), i = 0..64 */
static const i16 SIN_Q[65] = {
      0,   25,   50,   75,  100,  125,  150,  175,
    200,  224,  249,  273,  297,  321,  345,  369,
    392,  415,  438,  460,  483,  505,  526,  548,
    569,  590,  610,  630,  650,  669,  688,  706,
    724,  742,  759,  775,  792,  807,  822,  837,
    851,  865,  878,  891,  903,  915,  926,  936,
    946,  955,  964,  972,  980,  987,  993,  999,
   1004, 1009, 1013, 1016, 1019, 1021, 1023, 1024, 1024
};

/* 16x16 E1M1 Hangar-inspired map:
 * 0 = concrete floor, 1 = stone wall, 2 = tech computer panel,
 * 3 = red-brick door, 4 = hazard/nukage pillar, 5 = glowing toxic nukage floor
 */
static const u8 E1M1_MAP[16][16] = {
    { 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1 },
    { 1, 0, 0, 0, 0, 0, 2, 0, 0, 0, 0, 0, 0, 0, 0, 1 },
    { 1, 0, 0, 0, 0, 0, 2, 0, 0, 5, 5, 5, 0, 0, 0, 1 },
    { 1, 0, 0, 0, 0, 0, 0, 0, 0, 5, 5, 5, 0, 4, 0, 1 },
    { 1, 0, 0, 0, 0, 0, 0, 0, 0, 5, 5, 5, 0, 0, 0, 1 },
    { 1, 0, 0, 4, 0, 0, 3, 0, 0, 0, 0, 0, 0, 2, 0, 1 },
    { 1, 2, 2, 1, 0, 0, 3, 3, 0, 0, 4, 0, 0, 2, 0, 1 },
    { 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1 },
    { 1, 0, 5, 5, 0, 0, 0, 0, 0, 3, 3, 0, 0, 0, 0, 1 },
    { 1, 0, 5, 5, 0, 1, 0, 0, 0, 3, 0, 0, 0, 1, 0, 1 },
    { 1, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 5, 5, 0, 1 },
    { 1, 2, 0, 0, 0, 0, 0, 4, 0, 0, 0, 0, 5, 5, 0, 1 },
    { 1, 2, 0, 3, 3, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1 },
    { 1, 0, 0, 3, 0, 0, 0, 2, 2, 0, 0, 1, 0, 0, 0, 1 },
    { 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1 },
    { 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1 }
};

/* 3x5 digit bitmaps (MSB top-left, 15 bits per digit) */
static const u16 DIGIT_FONT[10] = {
    0x7B6F, 0x2492, 0x73E7, 0x73CF, 0x5BC9,
    0x79CF, 0x79EF, 0x7249, 0x7BEF, 0x7BCF
};

/* Symmetric 16x16 Doom Imp sprite: 2 bits/px (0=trans, 1=dark brown, 2=tan, 3=red eyes/fire) */
static const u32 IMP_SPRITE[16] = {
    0x00000000U,
    0x00400100U,
    0x00555500U,
    0x00155400U,
    0x001D7400U,
    0x00169400U,
    0x005AA500U,
    0x015AA540U,
    0x035AA5C0U,
    0x031AA4C0U,
    0x00155400U,
    0x00151400U,
    0x00140400U,
    0x00500140U,
    0x00500140U,
    0x00000000U
};

struct imp_ent {
    i32 x;
    i32 y;
    i32 hp;
    i32 flash;
    u8 alive;
};

struct game_state {
    i32 px;
    i32 py;
    i32 ang;
    i32 health;
    i32 ammo;
    i32 kills;
    i32 fire_ticks;
    i32 step_bob;
    u32 tick;
    struct imp_ent imps[3];
};

/* Zero-initialized .bss buffers (zero file size overhead!) */
static struct game_state g_st;
static i32 g_zbuf[FB_W];
static char g_ansi_buf[4096];
static u32 g_ansi_len;

static int c_streq(const char *a, const char *b) {
    if (!a || !b) return 0;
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
        i64 w = syscall6(SYS_write, 1, (u64)(buf + off), len - off, 0, 0, 0);
        if (w <= 0) break;
        off += (u64)w;
    }
}

static void puts_out(const char *s) {
    u64 n = 0;
    while (s[n]) n++;
    write_all(s, n);
}

static void fail_doom(u64 code) {
    char msg[17] = "doom: FAIL #000\n";
    msg[12] = (char)('0' + ((code / 100) % 10));
    msg[13] = (char)('0' + ((code / 10) % 10));
    msg[14] = (char)('0' + (code % 10));
    write_all(msg, 16);
    (void)syscall6(SYS_exit_group, code, 0, 0, 0, 0, 0);
    for (;;) {}
}

static i32 fp_sin(i32 a) {
    a &= 255;
    if (a < 64) return (i32)SIN_Q[a];
    if (a < 128) return (i32)SIN_Q[128 - a];
    if (a < 192) return -(i32)SIN_Q[a - 128];
    return -(i32)SIN_Q[256 - a];
}

static i32 fp_cos(i32 a) {
    return fp_sin(a + 64);
}

static i32 iabs32(i32 x) {
    return (x < 0) ? -x : x;
}

static int is_wall(i32 mx, i32 my) {
    if (mx < 0 || my < 0 || mx >= 16 || my >= 16) return 1;
    u8 c = E1M1_MAP[my][mx];
    return (c >= 1 && c <= 4);
}

static u32 shade_rgb(u32 rgb, i32 dist, int side) {
    i32 scale = 256 - (dist >> 5);
    if (scale < 52) scale = 52;
    if (scale > 256) scale = 256;
    if (side) scale = (scale * 192) >> 8;
    u32 r = (((rgb >> 16) & 255U) * (u32)scale) >> 8;
    u32 g = (((rgb >> 8) & 255U) * (u32)scale) >> 8;
    u32 b = ((rgb & 255U) * (u32)scale) >> 8;
    return (r << 16) | (g << 8) | b;
}

static u32 sample_wall_tex(u8 wall, i32 u, i32 v) {
    u &= 15;
    v &= 15;
    if (wall == 1) {
        /* Grey UAC stone bricks */
        if (v == 0 || v == 8 || ((v < 8) ? (u == 0 || u == 8) : (u == 4 || u == 12))) {
            return 0x484C54U;
        }
        u32 speck = (u32)(((u * 13 + v * 7) & 3) * 8);
        return 0x7A7E86U + (speck << 16) + (speck << 8) + speck;
    }
    if (wall == 2) {
        /* Blue-steel tech computer panel with glowing LEDs */
        if (u == 0 || u == 15 || v == 0 || v == 15) return 0x263242U;
        if (v >= 3 && v <= 5 && u >= 3 && u <= 12) {
            return ((u & 3) == 1) ? 0x20F0E0U : 0x16384AU;
        }
        if (v == 10 && (u == 4 || u == 8 || u == 12)) return 0x38FF50U;
        return ((v & 1) == 0) ? 0x445C78U : 0x384C66U;
    }
    if (wall == 3) {
        /* Red-brick Hell / Mars door */
        if (u == 0 || u == 15 || v == 0 || v == 15) return 0xC89830U;
        if (v == 4 || v == 8 || v == 12 || ((u + ((v >> 2) & 1) * 4) & 7) == 0) {
            return 0x4A1818U;
        }
        return 0xB83028U;
    }
    /* wall == 4: Industrial yellow/black hazard pillar with glowing green core */
    if (v < 3 || v > 12) {
        return (((u + v) & 4) != 0) ? 0xE8C820U : 0x202226U;
    }
    if (u >= 5 && u <= 10) return 0x38D848U;
    return 0x525A56U;
}

static void game_init(void) {
    g_st.px = 2 * FP_ONE + 256;
    g_st.py = 3 * FP_ONE + 320;
    g_st.ang = 4;
    g_st.health = 100;
    g_st.ammo = 50;
    g_st.kills = 0;
    g_st.fire_ticks = 0;
    g_st.step_bob = 0;
    g_st.tick = 0;

    g_st.imps[0].x = 5 * FP_ONE + 400;
    g_st.imps[0].y = 3 * FP_ONE + 512;
    g_st.imps[0].hp = 2;
    g_st.imps[0].flash = 0;
    g_st.imps[0].alive = 1;

    g_st.imps[1].x = 8 * FP_ONE + 512;
    g_st.imps[1].y = 4 * FP_ONE + 768;
    g_st.imps[1].hp = 2;
    g_st.imps[1].flash = 0;
    g_st.imps[1].alive = 1;

    g_st.imps[2].x = 12 * FP_ONE + 512;
    g_st.imps[2].y = 11 * FP_ONE + 512;
    g_st.imps[2].hp = 3;
    g_st.imps[2].flash = 0;
    g_st.imps[2].alive = 1;
}

static void try_move(i32 dx, i32 dy) {
    i32 nx = g_st.px + dx;
    i32 ny = g_st.py + dy;
    i32 pad = 220;
    if (!is_wall((nx + ((dx >= 0) ? pad : -pad)) >> FP_SHIFT, g_st.py >> FP_SHIFT)) {
        g_st.px = nx;
    }
    if (!is_wall(g_st.px >> FP_SHIFT, (ny + ((dy >= 0) ? pad : -pad)) >> FP_SHIFT)) {
        g_st.py = ny;
    }
    g_st.step_bob = (g_st.step_bob + 1) & 15;
}

static void fire_shotgun(void) {
    if (g_st.ammo <= 0) return;
    g_st.ammo--;
    g_st.fire_ticks = 4;

    i32 dirX = fp_cos(g_st.ang);
    i32 dirY = fp_sin(g_st.ang);
    i32 planeX = (-dirY * 680) >> FP_SHIFT;
    i32 planeY = (dirX * 680) >> FP_SHIFT;
    i32 det = ((planeX * dirY) - (dirX * planeY)) >> FP_SHIFT;
    if (det == 0) return;

    i32 best_idx = -1;
    i32 best_ty = g_zbuf[FB_W / 2];
    for (int i = 0; i < 3; i++) {
        if (!g_st.imps[i].alive) continue;
        i32 sx = g_st.imps[i].x - g_st.px;
        i32 sy = g_st.imps[i].y - g_st.py;
        i32 ty = ((-planeY * sx + planeX * sy) / det);
        if (ty <= 128 || ty >= best_ty) continue;
        i32 tx = ((dirY * sx - dirX * sy) / det);
        i32 scrX = (FB_W / 2) + ((tx * (FB_W / 2)) / ty);
        i32 sprW = (VIEW_H * FP_ONE) / ty;
        if (iabs32(scrX - (FB_W / 2)) <= (sprW / 2) + 12) {
            best_ty = ty;
            best_idx = i;
        }
    }
    if (best_idx >= 0) {
        g_st.imps[best_idx].hp--;
        g_st.imps[best_idx].flash = 5;
        if (g_st.imps[best_idx].hp <= 0) {
            g_st.imps[best_idx].alive = 0;
            g_st.kills++;
        }
    }
}

static void draw_rect(u32 *fb, i32 x0, i32 y0, i32 w, i32 h, u32 col) {
    for (i32 y = y0; y < y0 + h; y++) {
        if (y < 0 || y >= FB_H) continue;
        u32 *row = fb + (u32)(y * FB_W);
        for (i32 x = x0; x < x0 + w; x++) {
            if (x >= 0 && x < FB_W) row[x] = col;
        }
    }
}

static void draw_digit(u32 *fb, i32 x0, i32 y0, int d, i32 scale, u32 col) {
    if (d < 0 || d > 9) return;
    u16 bits = DIGIT_FONT[d];
    for (int r = 0; r < 5; r++) {
        for (int c = 0; c < 3; c++) {
            int bit = 14 - (r * 3 + c);
            if ((bits >> bit) & 1U) {
                draw_rect(fb, x0 + c * scale, y0 + r * scale, scale, scale, col);
            }
        }
    }
}

static void draw_number(u32 *fb, i32 x0, i32 y0, i32 val, int digits, i32 scale, u32 col) {
    if (val < 0) val = 0;
    for (int i = digits - 1; i >= 0; i--) {
        draw_digit(fb, x0 + i * (scale * 4), y0, (int)(val % 10), scale, col);
        val /= 10;
    }
}

static void render_scene(u32 *fb) {
    i32 dirX = fp_cos(g_st.ang);
    i32 dirY = fp_sin(g_st.ang);
    i32 planeX = (-dirY * 680) >> FP_SHIFT;
    i32 planeY = (dirX * 680) >> FP_SHIFT;

    /* 1. Raycast 320 vertical columns (walls + dark slate ceiling + textured/nukage floor) */
    for (i32 x = 0; x < FB_W; x++) {
        i32 camX = ((x * 2 - FB_W) * FP_ONE) / FB_W;
        i32 rayX = dirX + ((planeX * camX) >> FP_SHIFT);
        i32 rayY = dirY + ((planeY * camX) >> FP_SHIFT);

        i32 mapX = g_st.px >> FP_SHIFT;
        i32 mapY = g_st.py >> FP_SHIFT;

        i32 deltaX = (rayX == 0) ? 1000000 : ((FP_ONE * FP_ONE) / iabs32(rayX));
        i32 deltaY = (rayY == 0) ? 1000000 : ((FP_ONE * FP_ONE) / iabs32(rayY));

        i32 stepX, sideX;
        if (rayX < 0) {
            stepX = -1;
            sideX = ((g_st.px - (mapX << FP_SHIFT)) * deltaX) >> FP_SHIFT;
        } else {
            stepX = 1;
            sideX = ((((mapX + 1) << FP_SHIFT) - g_st.px) * deltaX) >> FP_SHIFT;
        }

        i32 stepY, sideY;
        if (rayY < 0) {
            stepY = -1;
            sideY = ((g_st.py - (mapY << FP_SHIFT)) * deltaY) >> FP_SHIFT;
        } else {
            stepY = 1;
            sideY = ((((mapY + 1) << FP_SHIFT) - g_st.py) * deltaY) >> FP_SHIFT;
        }

        int side = 0;
        u8 wall = 1;
        for (int step = 0; step < 32; step++) {
            if (sideX < sideY) {
                sideX += deltaX;
                mapX += stepX;
                side = 0;
            } else {
                sideY += deltaY;
                mapY += stepY;
                side = 1;
            }
            if (mapX < 0 || mapY < 0 || mapX >= 16 || mapY >= 16) {
                wall = 1;
                break;
            }
            u8 cell = E1M1_MAP[mapY][mapX];
            if (cell >= 1 && cell <= 4) {
                wall = cell;
                break;
            }
        }

        i32 perp = (side == 0) ? (sideX - deltaX) : (sideY - deltaY);
        if (perp < 64) perp = 64;
        g_zbuf[x] = perp;

        i32 lineH = (VIEW_H * FP_ONE) / perp;
        if (lineH < 1) lineH = 1;
        i32 drawStart = (VIEW_H - lineH) / 2;
        i32 drawEnd = drawStart + lineH;

        i32 wallHit = (side == 0)
            ? (g_st.py + ((perp * rayY) >> FP_SHIFT))
            : (g_st.px + ((perp * rayX) >> FP_SHIFT));
        i32 texU = (wallHit >> 6) & 15;

        i32 y0 = (drawStart < 0) ? 0 : drawStart;
        i32 y1 = (drawEnd > VIEW_H) ? VIEW_H : drawEnd;

        /* Ceiling: dark slate gradient */
        for (i32 y = 0; y < y0; y++) {
            u32 g = 24U + (u32)((VIEW_H / 2 - y) / 4);
            fb[y * FB_W + x] = ((g - 4U) << 16) | (g << 8) | (g + 12U);
        }

        /* Wall strip with procedural texture & distance fog */
        for (i32 y = y0; y < y1; y++) {
            i32 texV = ((y - drawStart) * 16) / lineH;
            u32 base = sample_wall_tex(wall, texU, texV);
            fb[y * FB_W + x] = shade_rgb(base, perp, side);
        }

        /* Floor: concrete + perspective toxic green nukage pool */
        for (i32 y = y1; y < VIEW_H; y++) {
            i32 dy = y - (VIEW_H / 2);
            if (dy < 1) dy = 1;
            i32 rowDist = (VIEW_H * 512) / dy;
            i32 fx = g_st.px + ((rowDist * rayX) >> FP_SHIFT);
            i32 fy = g_st.py + ((rowDist * rayY) >> FP_SHIFT);
            i32 tx = fx >> FP_SHIFT;
            i32 ty = fy >> FP_SHIFT;
            u32 fcol = 0x3A3E44U;
            if (tx >= 0 && ty >= 0 && tx < 16 && ty < 16 && E1M1_MAP[ty][tx] == 5) {
                /* Toxic green nukage shimmer */
                u32 wave = ((u32)((fx >> 7) + (fy >> 7) + (i32)g_st.tick) & 3U);
                fcol = (wave == 0U) ? 0x38F048U : 0x1CC02CU;
            } else if ((((fx >> 8) ^ (fy >> 8)) & 1) != 0) {
                fcol = 0x2E3238U;
            }
            fb[y * FB_W + x] = shade_rgb(fcol, rowDist, 0);
        }
    }

    /* 2. 3D Imp Sprites with Z-buffer occlusion */
    i32 det = ((planeX * dirY) - (dirX * planeY)) >> FP_SHIFT;
    if (det != 0) {
        for (int i = 0; i < 3; i++) {
            if (!g_st.imps[i].alive) continue;
            i32 sx = g_st.imps[i].x - g_st.px;
            i32 sy = g_st.imps[i].y - g_st.py;
            i32 ty = (-planeY * sx + planeX * sy) / det;
            if (ty <= 128) continue;
            i32 tx = (dirY * sx - dirX * sy) / det;
            i32 scrX = (FB_W / 2) + ((tx * (FB_W / 2)) / ty);
            i32 sprH = (VIEW_H * FP_ONE) / ty;
            if (sprH < 2) continue;
            i32 sprW = sprH;
            i32 yStart = (VIEW_H - sprH) / 2 + (sprH >> 4);
            i32 xStart = scrX - sprW / 2;

            for (i32 x = xStart; x < xStart + sprW; x++) {
                if (x < 0 || x >= FB_W || ty >= g_zbuf[x]) continue;
                i32 u = ((x - xStart) * 16) / sprW;
                if (u < 0 || u >= 16) continue;
                for (i32 y = yStart; y < yStart + sprH; y++) {
                    if (y < 0 || y >= VIEW_H) continue;
                    i32 v = ((y - yStart) * 16) / sprH;
                    if (v < 0 || v >= 16) continue;
                    u32 px_code = (IMP_SPRITE[v] >> ((15 - u) * 2)) & 3U;
                    if (px_code == 0U) continue;
                    u32 col;
                    if (g_st.imps[i].flash > 0) {
                        col = (px_code == 3U) ? 0xFFFF80U : 0xFF4030U;
                    } else if (px_code == 1U) {
                        col = 0x6E381EU;
                    } else if (px_code == 2U) {
                        col = 0xA86034U;
                    } else {
                        col = 0xFF3010U;
                    }
                    fb[y * FB_W + x] = shade_rgb(col, ty, 0);
                }
            }
        }
    }

    /* 3. Crosshair + Animated Doom Shotgun + Muzzle Flash */
    draw_rect(fb, FB_W / 2 - 4, VIEW_H / 2, 9, 1, 0xE0FF80U);
    draw_rect(fb, FB_W / 2, VIEW_H / 2 - 4, 1, 9, 0xE0FF80U);

    i32 bobY = (g_st.step_bob & 4) ? 2 : 0;
    i32 recoil = (g_st.fire_ticks > 0) ? (g_st.fire_ticks * 3) : 0;
    i32 gx = FB_W / 2;
    i32 gy = VIEW_H - 46 + bobY + recoil;

    if (g_st.fire_ticks >= 2) {
        draw_rect(fb, gx - 20, gy - 22, 40, 22, 0xFF8810U);
        draw_rect(fb, gx - 12, gy - 30, 24, 24, 0xFFE840U);
        draw_rect(fb, gx - 6,  gy - 18, 12, 14, 0xFFFFFFU);
    }
    /* Double-barrel gunmetal + specular highlight + wood stock */
    draw_rect(fb, gx - 13, gy,      10, 32, 0x363A42U);
    draw_rect(fb, gx + 3,  gy,      10, 32, 0x363A42U);
    draw_rect(fb, gx - 10, gy + 2,   3, 28, 0x7A8290U);
    draw_rect(fb, gx + 6,  gy + 2,   3, 28, 0x7A8290U);
    draw_rect(fb, gx - 16, gy + 28, 32, 20, 0x6A3A1CU);
    draw_rect(fb, gx - 10, gy + 32, 20, 14, 0x8A4E28U);

    /* 4. Classic Doom Status Bar (y = 168..199) */
    draw_rect(fb, 0, VIEW_H, FB_W, FB_H - VIEW_H, 0x484A52U);
    draw_rect(fb, 0, VIEW_H, FB_W, 2, 0x787C86U);
    draw_rect(fb, 0, FB_H - 2, FB_W, 2, 0x24262AU);

    /* AMMO box */
    draw_rect(fb, 8, 173, 56, 22, 0x1A1C20U);
    draw_number(fb, 18, 177, g_st.ammo, 2, 3, 0xE83020U);

    /* HEALTH box */
    draw_rect(fb, 74, 173, 68, 22, 0x1A1C20U);
    draw_number(fb, 80, 177, g_st.health, 3, 3, 0xE83020U);

    /* Doomguy Portrait Box (center) */
    draw_rect(fb, 148, 171, 24, 26, 0x1C1E22U);
    draw_rect(fb, 152, 173, 16, 8,  0x2E7A32U); /* Marine helmet */
    draw_rect(fb, 153, 181, 14, 13, 0xDCA87CU); /* Face */
    draw_rect(fb, 155, 184, 3,  2,  0x181818U); /* Left eye */
    draw_rect(fb, 162, 184, 3,  2,  0x181818U); /* Right eye */
    draw_rect(fb, 156, 190, 8,  2, (g_st.fire_ticks > 0) ? 0xFFFFFFU : 0x7A3828U);

    /* KILLS box */
    draw_rect(fb, 182, 173, 54, 22, 0x1A1C20U);
    draw_number(fb, 194, 177, g_st.kills, 2, 3, 0xE8C020U);

    /* Live 16x16 Minimap (right: 32x32 at x=284..315, y=168..199) */
    for (int my = 0; my < 16; my++) {
        for (int mx = 0; mx < 16; mx++) {
            u8 c = E1M1_MAP[my][mx];
            u32 mc = 0x14161AU;
            if (c == 1) mc = 0x7A7E86U;
            else if (c == 2) mc = 0x3C6890U;
            else if (c == 3) mc = 0xB83028U;
            else if (c == 4) mc = 0xC8B020U;
            else if (c == 5) mc = 0x24C834U;
            draw_rect(fb, 284 + mx * 2, 168 + my * 2, 2, 2, mc);
        }
    }
    for (int i = 0; i < 3; i++) {
        if (g_st.imps[i].alive) {
            draw_rect(fb, 284 + (g_st.imps[i].x >> FP_SHIFT) * 2,
                      168 + (g_st.imps[i].y >> FP_SHIFT) * 2, 2, 2, 0xFF2820U);
        }
    }
    draw_rect(fb, 284 + (g_st.px >> FP_SHIFT) * 2,
              168 + (g_st.py >> FP_SHIFT) * 2, 2, 2, 0xFFEE20U);
}

/* Buffered ANSI truecolor emitter for --ansi mode */
static void ansi_flush(void) {
    if (g_ansi_len > 0U) {
        write_all(g_ansi_buf, g_ansi_len);
        g_ansi_len = 0U;
    }
}

static void ansi_ch(char c) {
    if (g_ansi_len >= sizeof(g_ansi_buf) - 64U) ansi_flush();
    g_ansi_buf[g_ansi_len++] = c;
}

static void ansi_str(const char *s) {
    while (*s) ansi_ch(*s++);
}

static void ansi_u8(u32 v) {
    if (v >= 100U) {
        ansi_ch((char)('0' + (v / 100U)));
        ansi_ch((char)('0' + ((v / 10U) % 10U)));
        ansi_ch((char)('0' + (v % 10U)));
    } else if (v >= 10U) {
        ansi_ch((char)('0' + (v / 10U)));
        ansi_ch((char)('0' + (v % 10U)));
    } else {
        ansi_ch((char)('0' + v));
    }
}

static void render_ansi_frame(const u32 *fb) {
    g_ansi_len = 0U;
    ansi_str("\x1b[H");
    for (int row = 0; row < 20; row++) {
        int y_top = row * 8 + 2;
        int y_bot = row * 8 + 6;
        u32 prev_fg = 0xFFFFFFFFU;
        u32 prev_bg = 0xFFFFFFFFU;
        for (int col = 0; col < 64; col++) {
            int x = col * 5 + 2;
            u32 fg = fb[y_top * FB_W + x] & 0x00FFFFFFU;
            u32 bg = fb[y_bot * FB_W + x] & 0x00FFFFFFU;
            if (fg != prev_fg) {
                ansi_str("\x1b[38;2;");
                ansi_u8((fg >> 16) & 255U); ansi_ch(';');
                ansi_u8((fg >> 8) & 255U);  ansi_ch(';');
                ansi_u8(fg & 255U);         ansi_ch('m');
                prev_fg = fg;
            }
            if (bg != prev_bg) {
                ansi_str("\x1b[48;2;");
                ansi_u8((bg >> 16) & 255U); ansi_ch(';');
                ansi_u8((bg >> 8) & 255U);  ansi_ch(';');
                ansi_u8(bg & 255U);         ansi_ch('m');
                prev_bg = bg;
            }
            /* UTF-8 U+2580 UPPER HALF BLOCK (▀) */
            ansi_ch((char)0xE2);
            ansi_ch((char)0x96);
            ansi_ch((char)0x80);
        }
        ansi_str("\x1b[0m\r\n");
    }
    ansi_str("DOOM E1M1 | HP:");
    ansi_u8((u32)g_st.health);
    ansi_str("% | AMMO:");
    ansi_u8((u32)g_st.ammo);
    ansi_str(" | KILLS:");
    ansi_u8((u32)g_st.kills);
    ansi_str("/3 | [WASD]Move [Space/F]Fire [Q]Quit  \r\n");
    ansi_flush();
}

static int open_and_map_fb(u32 **out_fb) {
    i64 fd = syscall6(SYS_openat, (u64)AT_FDCWD, (u64)"/dev/fb0", O_RDWR, 0, 0, 0);
    if (fd < 0) fail_doom(1);

    u32 vinfo[40];
    for (int i = 0; i < 40; i++) vinfo[i] = 0;
    if (syscall6(SYS_ioctl, (u64)fd, FBIOGET_VSCREENINFO, (u64)vinfo, 0, 0, 0) != 0) {
        fail_doom(2);
    }
    /* xres == 320, yres == 200, bits_per_pixel == 32 */
    if (vinfo[0] != (u32)FB_W || vinfo[1] != (u32)FB_H || vinfo[6] != 32U) {
        fail_doom(3);
    }
    i64 va = syscall6(SYS_mmap, EXPECTED_FB_VA, FB_MAP_LEN,
                      PROT_READ | PROT_WRITE, MAP_SHARED, (u64)fd, 0);
    if (va != (i64)EXPECTED_FB_VA) fail_doom(4);
    *out_fb = (u32 *)(u64)va;
    return (int)fd;
}

static void step_timers(void) {
    g_st.tick++;
    if (g_st.fire_ticks > 0) g_st.fire_ticks--;
    for (int i = 0; i < 3; i++) {
        if (g_st.imps[i].flash > 0) g_st.imps[i].flash--;
    }
}

static int handle_keys(const u8 *buf, i64 n, int *dirty) {
    for (i64 i = 0; i < n; i++) {
        u8 c = buf[i];
        if (c == 27) {
            if (i + 2 < n && buf[i + 1] == '[') {
                u8 dir = buf[i + 2];
                i += 2;
                if (dir == 'A') c = 'w';
                else if (dir == 'B') c = 's';
                else if (dir == 'D') c = 'a';
                else if (dir == 'C') c = 'd';
                else continue;
            } else {
                return 1; /* Quit on bare ESC */
            }
        }
        if (c == 'q' || c == 'Q') return 1;
        if (c == 'w' || c == 'W') {
            try_move((fp_cos(g_st.ang) * 240) >> FP_SHIFT, (fp_sin(g_st.ang) * 240) >> FP_SHIFT);
            *dirty = 1;
        } else if (c == 's' || c == 'S') {
            try_move((-fp_cos(g_st.ang) * 240) >> FP_SHIFT, (-fp_sin(g_st.ang) * 240) >> FP_SHIFT);
            *dirty = 1;
        } else if (c == 'a' || c == 'A') {
            g_st.ang = (g_st.ang - 8) & 255;
            *dirty = 1;
        } else if (c == 'd' || c == 'D') {
            g_st.ang = (g_st.ang + 8) & 255;
            *dirty = 1;
        } else if (c == ' ' || c == 'f' || c == 'F') {
            fire_shotgun();
            *dirty = 1;
        }
    }
    return 0;
}

static void run_smoke(u32 *fb) {
    /* Frame 1: initial view */
    render_scene(fb);
    /* Frame 2: move forward */
    try_move((fp_cos(g_st.ang) * 220) >> FP_SHIFT, (fp_sin(g_st.ang) * 220) >> FP_SHIFT);
    g_st.tick++;
    render_scene(fb);
    /* Frame 3: rotate slightly & fire shotgun */
    g_st.ang = (g_st.ang + 3) & 255;
    fire_shotgun();
    render_scene(fb);

    /* Verify framebuffer contains diverse non-zero pixels across ceiling, wall, floor, HUD */
    u32 seen[16];
    int n_seen = 0;
    int has_ceil = 0, has_wall = 0, has_floor = 0, has_hud = 0;
    for (int y = 4; y < FB_H; y += 8) {
        for (int x = 8; x < FB_W; x += 16) {
            u32 px = fb[y * FB_W + x] & 0x00FFFFFFU;
            if (px == 0U) continue;
            if (y < 32) has_ceil = 1;
            else if (y >= 64 && y < 112) has_wall = 1;
            else if (y >= 136 && y < VIEW_H) has_floor = 1;
            else if (y >= VIEW_H) has_hud = 1;

            int dup = 0;
            for (int k = 0; k < n_seen; k++) {
                if (seen[k] == px) { dup = 1; break; }
            }
            if (!dup && n_seen < 16) seen[n_seen++] = px;
        }
    }
    if (!has_ceil || !has_wall || !has_floor || !has_hud || n_seen < 6) {
        fail_doom(5);
    }

    /* Live AF_INET SOCK_DGRAM multiplayer state packet echo over virtio-net -> 10.0.2.2:18081 */
    i64 sock = syscall6(SYS_socket, AF_INET, SOCK_DGRAM, 0, 0, 0, 0);
    if (sock < 0) fail_doom(6);

    struct sockaddr_in dst;
    dst.sin_family = AF_INET;
    dst.sin_port = (u16)(((18081U & 0xFFU) << 8) | ((18081U >> 8) & 0xFFU));
    dst.sin_addr = 10U | (0U << 8) | (2U << 16) | (2U << 24);
    dst.sin_zero0 = 0;
    dst.sin_zero1 = 0;

    u8 pkt[16];
    pkt[0] = 'D'; pkt[1] = 'O'; pkt[2] = 'O'; pkt[3] = 'M'; pkt[4] = '1';
    pkt[5] = (u8)((g_st.px >> 8) & 0xFF);
    pkt[6] = (u8)(g_st.px & 0xFF);
    pkt[7] = (u8)((g_st.py >> 8) & 0xFF);
    pkt[8] = (u8)(g_st.py & 0xFF);
    pkt[9] = (u8)(g_st.ang & 0xFF);
    pkt[10] = (u8)(g_st.health & 0xFF);
    pkt[11] = (u8)(g_st.ammo & 0xFF);
    pkt[12] = (u8)(g_st.kills & 0xFF);
    pkt[13] = 0xE1;
    pkt[14] = 0x01;
    pkt[15] = 0x5A;

    if (syscall6(SYS_sendto, (u64)sock, (u64)pkt, 16, 0, (u64)&dst, sizeof(dst)) != 16) {
        fail_doom(7);
    }

    u8 rx[16];
    for (int i = 0; i < 16; i++) rx[i] = 0;
    i64 got = -1;
    for (int tries = 0; tries < 20; tries++) {
        got = syscall6(SYS_recvfrom, (u64)sock, (u64)rx, 16, 0, 0, 0);
        if (got == 16) break;
        struct timespec slp = { 0, 5000000L };
        (void)syscall6(SYS_nanosleep, (u64)&slp, 0, 0, 0, 0, 0);
    }
    if (got != 16) fail_doom(8);
    for (int i = 0; i < 16; i++) {
        if (rx[i] != pkt[i]) fail_doom(9);
    }
    if (syscall6(SYS_close, (u64)sock, 0, 0, 0, 0, 0) != 0) fail_doom(10);

    puts_out("doom: fb0+320x200+udp=ok\n");
}

static void run_interactive(u32 *fb, int ansi_mode) {
    u32 orig_tio[16];
    u32 raw_tio[16];
    for (int i = 0; i < 16; i++) { orig_tio[i] = 0; raw_tio[i] = 0; }
    int have_tty = (syscall6(SYS_ioctl, 1, TCGETS, (u64)orig_tio, 0, 0, 0) == 0);
    if (have_tty) {
        for (int i = 0; i < 16; i++) raw_tio[i] = orig_tio[i];
        raw_tio[3] = 0; /* Clear ICANON | ECHO | ISIG */
        (void)syscall6(SYS_ioctl, 1, TCSETS, (u64)raw_tio, 0, 0, 0);
    }

    render_scene(fb);
    if (ansi_mode) {
        puts_out("\x1b[?25l\x1b[2J");
        render_ansi_frame(fb);
    } else {
        puts_out("doom: fb0-ready\n");
    }

    for (;;) {
        u8 kbuf[16];
        int dirty = 0;
        i64 n = syscall6(SYS_read, 0, (u64)kbuf, sizeof(kbuf), 0, 0, 0);
        if (n > 0) {
            if (handle_keys(kbuf, n, &dirty)) break;
        }
        int animating = (g_st.fire_ticks > 0);
        for (int i = 0; i < 3; i++) {
            if (g_st.imps[i].flash > 0) animating = 1;
        }
        if (dirty || animating || ansi_mode) {
            render_scene(fb);
            if (ansi_mode) render_ansi_frame(fb);
            step_timers();
        }
        struct timespec ts = { 0, ansi_mode ? 33000000L : 20000000L };
        (void)syscall6(SYS_nanosleep, (u64)&ts, 0, 0, 0, 0, 0);
    }

    if (ansi_mode) {
        puts_out("\x1b[0m\x1b[?25h\r\n");
    }
    if (have_tty) {
        (void)syscall6(SYS_ioctl, 1, TCSETS, (u64)orig_tio, 0, 0, 0);
    }
}

void doom_main(u64 *sp) {
    u64 argc = sp ? sp[0] : 0;
    const char *arg1 = (argc >= 2 && sp[2] != 0) ? (const char *)sp[2] : 0;

    game_init();
    u32 *fb = 0;
    int fb_fd = open_and_map_fb(&fb);

    if (arg1 && c_streq(arg1, "--smoke")) {
        run_smoke(fb);
    } else if (arg1 && c_streq(arg1, "--fb-hold")) {
        run_interactive(fb, 0);
    } else {
        run_interactive(fb, 1);
    }

    (void)syscall6(SYS_munmap, EXPECTED_FB_VA, FB_MAP_LEN, 0, 0, 0, 0);
    (void)syscall6(SYS_close, (u64)fb_fd, 0, 0, 0, 0, 0);
    (void)syscall6(SYS_exit_group, 0, 0, 0, 0, 0, 0);
    for (;;) {}
}

#if defined(__x86_64__)
__asm__(
    ".globl _start\n"
    "_start:\n"
    "  mov %rsp, %rdi\n"
    "  and $-16, %rsp\n"
    "  call doom_main\n"
    "1: jmp 1b\n"
);
#elif defined(__riscv)
__asm__(
    ".globl _start\n"
    "_start:\n"
    "  mv a0, sp\n"
    "  andi sp, sp, -16\n"
    "  call doom_main\n"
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
    "  bl doom_main\n"
    "1: b 1b\n"
);
#endif
