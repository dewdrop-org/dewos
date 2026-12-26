/* DewOS platform backend for upstream ozkl/doomgeneric.
 * Renders authentic id Software Doom (with Freedoom Phase 1 WAD) directly into
 * DewOS's 320x200x32 Bochs VGA /dev/fb0 linear framebuffer + optional 24-bit ANSI
 * half-block terminal output (`-ansi`) and automated smoke verification (`-smoke`).
 */

#include <fcntl.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include <doomgeneric_dewos_sys.h>

#include "doomgeneric.h"
#include "doomkeys.h"

#define KEYQUEUE_SIZE 64

static int      g_fb_fd       = -1;
static uint32_t *g_fb         = NULL;
static int      g_fb_mapped   = 0;
static uint32_t g_fb_shadow[DEWOS_FB_W * DEWOS_FB_H];

static int      g_smoke_mode  = 0;
static int      g_ansi_mode   = 0;
static int      g_have_tty    = 0;
static uint32_t g_orig_tio[16];

static uint64_t g_start_ns    = 0;
static uint32_t g_frame_count = 0;

static unsigned short g_key_queue[KEYQUEUE_SIZE];
static unsigned int   g_kq_write = 0;
static unsigned int   g_kq_read  = 0;

static char     g_ansi_buf[4096];
static uint32_t g_ansi_len    = 0;

static uint64_t now_monotonic_ns(void) {
    struct timespec ts;
    ts.tv_sec = 0;
    ts.tv_nsec = 0;
    (void)clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

static void write_stdout_all(const char *buf, size_t len) {
    size_t off = 0;
    while (off < len) {
        ssize_t w = write(STDOUT_FILENO, buf + off, len - off);
        if (w <= 0) break;
        off += (size_t)w;
    }
}

static void cleanup_platform(void) {
    if (g_ansi_mode) {
        const char *rst = "\x1b[0m\x1b[?25h\r\n";
        write_stdout_all(rst, strlen(rst));
    }
    if (g_have_tty) {
        (void)dg_syscall6(DG_SYS_ioctl, 1, DG_TCSETS,
                          (uint64_t)(uintptr_t)g_orig_tio, 0, 0, 0);
        g_have_tty = 0;
    }
    if (g_fb_mapped && g_fb != NULL) {
        (void)dg_syscall6(DG_SYS_munmap, (uint64_t)(uintptr_t)g_fb,
                          DEWOS_FB_MAP_LEN, 0, 0, 0, 0);
        g_fb_mapped = 0;
        g_fb = NULL;
    }
    if (g_fb_fd >= 0) {
        close(g_fb_fd);
        g_fb_fd = -1;
    }
}

static void push_key(int pressed, unsigned char doom_key) {
    unsigned int next = (g_kq_write + 1U) % KEYQUEUE_SIZE;
    if (next == g_kq_read) return;
    g_key_queue[g_kq_write] = (unsigned short)(((pressed ? 1U : 0U) << 8) | doom_key);
    g_kq_write = next;
}

static void push_key_tap(unsigned char doom_key) {
    push_key(1, doom_key);
    push_key(0, doom_key);
}

/* Buffered 24-bit ANSI truecolor half-block (U+2580) renderer */
static void ansi_flush(void) {
    if (g_ansi_len > 0U) {
        write_stdout_all(g_ansi_buf, g_ansi_len);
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

static void ansi_u8(uint32_t v) {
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

static void render_ansi_preview(const uint32_t *fb) {
    g_ansi_len = 0U;
    ansi_str("\x1b[H");
    for (uint32_t row = 0; row < 20U; row++) {
        uint32_t y_top = row * 10U + 2U;
        uint32_t y_bot = row * 10U + 7U;
        uint32_t prev_fg = 0xFFFFFFFFU;
        uint32_t prev_bg = 0xFFFFFFFFU;
        for (uint32_t col = 0; col < 64U; col++) {
            uint32_t x = col * 5U + 2U;
            uint32_t fg = fb[y_top * DEWOS_FB_W + x] & 0x00FFFFFFU;
            uint32_t bg = fb[y_bot * DEWOS_FB_W + x] & 0x00FFFFFFU;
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
            /* UTF-8 U+2580 UPPER HALF BLOCK */
            ansi_ch((char)0xE2);
            ansi_ch((char)0x96);
            ansi_ch((char)0x80);
        }
        ansi_str("\x1b[0m\r\n");
    }
    ansi_str("REAL DOOM (doomgeneric+Freedoom) [WASD/Arrows] [Space]Use [F]Fire [Q]Quit\r\n");
    ansi_flush();
}

static int verify_smoke_framebuffer(const uint32_t *fb) {
    uint32_t seen[64];
    int n_seen = 0;
    uint32_t nonzero_px = 0;

    for (uint32_t y = 0; y < DEWOS_FB_H; y += 2U) {
        for (uint32_t x = 0; x < DEWOS_FB_W; x += 2U) {
            uint32_t px = fb[y * DEWOS_FB_W + x] & 0x00FFFFFFU;
            if (px == 0U) continue;
            nonzero_px++;
            int dup = 0;
            for (int k = 0; k < n_seen; k++) {
                if (seen[k] == px) {
                    dup = 1;
                    break;
                }
            }
            if (!dup && n_seen < 64) {
                seen[n_seen++] = px;
            }
        }
    }
    return (nonzero_px >= 1000U && n_seen >= 12) ? 1 : 0;
}

/* ============================================================================
 * doomgeneric Platform Hooks
 * ============================================================================ */

void DG_Init(void) {
    g_start_ns = now_monotonic_ns();
    g_frame_count = 0;

    g_fb_fd = openat(AT_FDCWD, "/dev/fb0", O_RDWR, 0);
    if (g_fb_fd >= 0) {
        uint32_t vinfo[40];
        memset(vinfo, 0, sizeof(vinfo));
        int64_t irc = dg_syscall6(DG_SYS_ioctl, (uint64_t)(long)g_fb_fd,
                                  DG_FBIOGET_VSCREENINFO,
                                  (uint64_t)(uintptr_t)vinfo, 0, 0, 0);
        if (irc != 0 || vinfo[0] != DEWOS_FB_W || vinfo[1] != DEWOS_FB_H || vinfo[6] != 32U) {
            fprintf(stderr, "real-doom: /dev/fb0 vscreeninfo mismatch (%u x %u x %u, rc=%ld)\n",
                    vinfo[0], vinfo[1], vinfo[6], (long)irc);
            cleanup_platform();
            exit(2);
        }

        int64_t va = dg_syscall6(DG_SYS_mmap, DEWOS_FB_VA, DEWOS_FB_MAP_LEN,
                                 DG_PROT_READ | DG_PROT_WRITE, DG_MAP_SHARED,
                                 (uint64_t)(long)g_fb_fd, 0);
        if (va < 0 && va >= -4095) {
            /* Fallback: let kernel pick VA if fixed address not available */
            va = dg_syscall6(DG_SYS_mmap, 0, DEWOS_FB_MAP_LEN,
                             DG_PROT_READ | DG_PROT_WRITE, DG_MAP_SHARED,
                             (uint64_t)(long)g_fb_fd, 0);
        }
        if (va <= 0 || (va < 0 && va >= -4095)) {
            fprintf(stderr, "real-doom: /dev/fb0 mmap failed (rc=%ld)\n", (long)va);
            cleanup_platform();
            exit(3);
        }
        g_fb = (uint32_t *)(uintptr_t)va;
        g_fb_mapped = 1;
        printf("real-doom: /dev/fb0 320x200x32 mapped at 0x%lx\n", (unsigned long)va);
    } else {
        /* Headless host fallback (never taken on DewOS where /dev/fb0 is always present) */
        g_fb = g_fb_shadow;
        g_fb_mapped = 0;
        memset(g_fb_shadow, 0, sizeof(g_fb_shadow));
        printf("real-doom: /dev/fb0 unavailable, using headless shadow fb\n");
    }

    if (g_ansi_mode) {
        memset(g_orig_tio, 0, sizeof(g_orig_tio));
        if (dg_syscall6(DG_SYS_ioctl, 1, DG_TCGETS,
                        (uint64_t)(uintptr_t)g_orig_tio, 0, 0, 0) == 0) {
            uint32_t raw_tio[16];
            memcpy(raw_tio, g_orig_tio, sizeof(raw_tio));
            raw_tio[3] = 0U; /* Clear ICANON | ECHO | ISIG */
            (void)dg_syscall6(DG_SYS_ioctl, 1, DG_TCSETS,
                              (uint64_t)(uintptr_t)raw_tio, 0, 0, 0);
            g_have_tty = 1;
        }
        const char *cls = "\x1b[?25l\x1b[2J";
        write_stdout_all(cls, strlen(cls));
    }

    atexit(cleanup_platform);
}

void DG_DrawFrame(void) {
    if (g_fb != NULL && DG_ScreenBuffer != NULL) {
#if (DOOMGENERIC_RESX == 320) && (DOOMGENERIC_RESY == 200)
        memcpy(g_fb, DG_ScreenBuffer, (size_t)DEWOS_FB_W * (size_t)DEWOS_FB_H * 4UL);
#else
        /* Clean integer nearest downscale to 320x200x32 */
        for (uint32_t y = 0; y < DEWOS_FB_H; y++) {
            uint32_t sy = (y * (uint32_t)DOOMGENERIC_RESY) / DEWOS_FB_H;
            const uint32_t *src_row = DG_ScreenBuffer + sy * (uint32_t)DOOMGENERIC_RESX;
            uint32_t *dst_row = g_fb + y * DEWOS_FB_W;
            for (uint32_t x = 0; x < DEWOS_FB_W; x++) {
                uint32_t sx = (x * (uint32_t)DOOMGENERIC_RESX) / DEWOS_FB_W;
                dst_row[x] = src_row[sx];
            }
        }
#endif
    }

    g_frame_count++;

    if (g_frame_count == 40U) {
        const char *msg = "REAL_DOOM_FRAME_OK\n";
        write_stdout_all(msg, strlen(msg));
    }

    if (g_ansi_mode && g_fb != NULL) {
        render_ansi_preview(g_fb);
    }

    if (g_smoke_mode && g_frame_count >= 50U) {
        if (g_fb != NULL && verify_smoke_framebuffer(g_fb)) {
            const char *ok_msg = "real-doom: doomgeneric+freedoom+fb0=ok\n";
            write_stdout_all(ok_msg, strlen(ok_msg));
            exit(0);
        } else {
            fprintf(stderr, "real-doom: smoke framebuffer verification failed at frame %u\n",
                    g_frame_count);
            exit(4);
        }
    }
}

void DG_SleepMs(uint32_t ms) {
    if (g_smoke_mode) {
        /* Keep smoke test brisk while still letting clock advance */
        if (ms > 1U) ms = 1U;
    }
    struct timespec ts;
    ts.tv_sec = (time_t)(ms / 1000U);
    ts.tv_nsec = (long)((ms % 1000U) * 1000000U);
    (void)nanosleep(&ts, NULL);
}

uint32_t DG_GetTicksMs(void) {
    uint64_t now = now_monotonic_ns();
    uint64_t elapsed = (now >= g_start_ns) ? (now - g_start_ns) : 0ULL;
    uint32_t ms = (uint32_t)(elapsed / 1000000ULL) + 1U;
    if (g_smoke_mode) {
        /* Ensure deterministic tic progression even on fast/coarse host/VM timers */
        static uint32_t smoke_virtual_ms = 0;
        smoke_virtual_ms += 30U;
        if (smoke_virtual_ms > ms) ms = smoke_virtual_ms;
    }
    return ms;
}

static void poll_input_keys(void) {
    if (g_smoke_mode) return;

    unsigned char buf[16];
    ssize_t n = read(STDIN_FILENO, buf, sizeof(buf));
    if (n <= 0) return;

    for (ssize_t i = 0; i < n; i++) {
        unsigned char c = buf[i];
        if (c == 27U) {
            if (i + 2 < n && buf[i + 1] == '[') {
                unsigned char dir = buf[i + 2];
                i += 2;
                if (dir == 'A')      push_key_tap(KEY_UPARROW);
                else if (dir == 'B') push_key_tap(KEY_DOWNARROW);
                else if (dir == 'D') push_key_tap(KEY_LEFTARROW);
                else if (dir == 'C') push_key_tap(KEY_RIGHTARROW);
                continue;
            }
            push_key_tap(KEY_ESCAPE);
            continue;
        }
        if (c == 'q' || c == 'Q') {
            exit(0);
        } else if (c == 'w' || c == 'W') {
            push_key_tap(KEY_UPARROW);
        } else if (c == 's' || c == 'S') {
            push_key_tap(KEY_DOWNARROW);
        } else if (c == 'a' || c == 'A') {
            push_key_tap(KEY_LEFTARROW);
        } else if (c == 'd' || c == 'D') {
            push_key_tap(KEY_RIGHTARROW);
        } else if (c == ' ') {
            push_key_tap(KEY_USE);
        } else if (c == 'f' || c == 'F' || c == 0x06U) {
            push_key_tap(KEY_FIRE);
        } else if (c == '\r' || c == '\n') {
            push_key_tap(KEY_ENTER);
        } else if (c == 'y' || c == 'Y') {
            push_key_tap('y');
        } else if (c == 'n' || c == 'N') {
            push_key_tap('n');
        } else if (c >= '1' && c <= '7') {
            push_key_tap(c);
        } else if (c == '\t') {
            push_key_tap(KEY_TAB);
        } else if (c == '=' || c == '+') {
            push_key_tap(KEY_EQUALS);
        } else if (c == '-') {
            push_key_tap(KEY_MINUS);
        }
    }
}

int DG_GetKey(int *pressed, unsigned char *doom_key) {
    if (g_kq_read == g_kq_write) {
        poll_input_keys();
    }
    if (g_kq_read == g_kq_write) {
        return 0;
    }
    unsigned short ev = g_key_queue[g_kq_read];
    g_kq_read = (g_kq_read + 1U) % KEYQUEUE_SIZE;
    *pressed = (int)(ev >> 8);
    *doom_key = (unsigned char)(ev & 0xFFU);
    return 1;
}

void DG_SetWindowTitle(const char *title) {
    (void)title;
}

/* ============================================================================
 * Entry Point
 * ============================================================================ */

int main(int argc, char **argv) {
    static char *clean_argv[64];
    int clean_argc = 0;
    int has_iwad = 0;
    int has_nogui = 0;
    int has_nosound = 0;

    clean_argv[clean_argc++] = (argc > 0 && argv[0]) ? argv[0] : "doom";

    for (int i = 1; i < argc && clean_argc < 56; i++) {
        const char *a = argv[i];
        if (!a) continue;
        if (strcmp(a, "-smoke") == 0 || strcmp(a, "--smoke") == 0) {
            g_smoke_mode = 1;
            continue;
        }
        if (strcmp(a, "-ansi") == 0 || strcmp(a, "--ansi") == 0) {
            g_ansi_mode = 1;
            continue;
        }
        if (strcmp(a, "-iwad") == 0) has_iwad = 1;
        if (strcmp(a, "-nogui") == 0) has_nogui = 1;
        if (strcmp(a, "-nosound") == 0) has_nosound = 1;
        clean_argv[clean_argc++] = argv[i];
    }

    /* When launched with no game args (e.g. /mnt/ext2/doom or /mnt/ext2/doom -smoke),
     * default straight into Freedoom E1M1 Hangar! */
    if (clean_argc <= 1) {
        clean_argv[clean_argc++] = "-iwad";
        clean_argv[clean_argc++] = "/mnt/ext2/freedoom1.wad";
        clean_argv[clean_argc++] = "-warp";
        clean_argv[clean_argc++] = "1";
        clean_argv[clean_argc++] = "1";
        has_iwad = 1;
    } else if (!has_iwad) {
        clean_argv[clean_argc++] = "-iwad";
        clean_argv[clean_argc++] = "/mnt/ext2/freedoom1.wad";
    }

    if (!has_nogui && clean_argc < 62) {
        clean_argv[clean_argc++] = "-nogui";
    }
    if (!has_nosound && clean_argc < 63) {
        clean_argv[clean_argc++] = "-nosound";
    }
    clean_argv[clean_argc] = NULL;

    doomgeneric_Create(clean_argc, clean_argv);

    for (;;) {
        doomgeneric_Tick();
    }

    return 0;
}
