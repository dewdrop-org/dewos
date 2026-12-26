/* Minimal freestanding POSIX/Linux x86_64 C runtime for upstream doomgeneric on DewOS.
 * Uses only raw Linux x86_64 syscalls (zero host libc, zero dynamic linker).
 */

#include <assert.h>
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <math.h>
#include <signal.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>
#include <doomgeneric_dewos_sys.h>

int errno = 0;

static long set_sys_err(int64_t rc) {
    if (rc < 0 && rc >= -4095) {
        errno = (int)(-rc);
        return -1;
    }
    return (long)rc;
}

/* ============================================================================
 * 1. Raw POSIX syscall wrappers
 * ============================================================================ */

ssize_t read(int fd, void *buf, size_t count) {
    int64_t rc = dg_syscall6(DG_SYS_read, (uint64_t)(long)fd, (uint64_t)(uintptr_t)buf,
                             (uint64_t)count, 0, 0, 0);
    return (ssize_t)set_sys_err(rc);
}

ssize_t write(int fd, const void *buf, size_t count) {
    int64_t rc = dg_syscall6(DG_SYS_write, (uint64_t)(long)fd, (uint64_t)(uintptr_t)buf,
                             (uint64_t)count, 0, 0, 0);
    return (ssize_t)set_sys_err(rc);
}

int close(int fd) {
    int64_t rc = dg_syscall6(DG_SYS_close, (uint64_t)(long)fd, 0, 0, 0, 0, 0);
    return (int)set_sys_err(rc);
}

off_t lseek(int fd, off_t offset, int whence) {
    int64_t rc = dg_syscall6(DG_SYS_lseek, (uint64_t)(long)fd, (uint64_t)offset,
                             (uint64_t)(long)whence, 0, 0, 0);
    return (off_t)set_sys_err(rc);
}

int openat(int dirfd, const char *path, int flags, ...) {
    mode_t mode = 0;
    if (flags & O_CREAT) {
        va_list ap;
        va_start(ap, flags);
        mode = (mode_t)va_arg(ap, unsigned int);
        va_end(ap);
    }
    int64_t rc = dg_syscall6(DG_SYS_openat, (uint64_t)(long)dirfd,
                             (uint64_t)(uintptr_t)path, (uint64_t)(long)flags,
                             (uint64_t)mode, 0, 0);
    return (int)set_sys_err(rc);
}

int open(const char *path, int flags, ...) {
    mode_t mode = 0;
    if (flags & O_CREAT) {
        va_list ap;
        va_start(ap, flags);
        mode = (mode_t)va_arg(ap, unsigned int);
        va_end(ap);
    }
    return openat(AT_FDCWD, path, flags, mode);
}

int stat(const char *path, struct stat *st) {
    int64_t rc = dg_syscall6(DG_SYS_stat, (uint64_t)(uintptr_t)path,
                             (uint64_t)(uintptr_t)st, 0, 0, 0, 0);
    return (int)set_sys_err(rc);
}

int fstat(int fd, struct stat *st) {
    int64_t rc = dg_syscall6(DG_SYS_fstat, (uint64_t)(long)fd,
                             (uint64_t)(uintptr_t)st, 0, 0, 0, 0);
    return (int)set_sys_err(rc);
}

int mkdir(const char *path, mode_t mode) {
    int64_t rc = dg_syscall6(DG_SYS_mkdir, (uint64_t)(uintptr_t)path,
                             (uint64_t)mode, 0, 0, 0, 0);
    if (rc == -ENOSYS) {
        return 0;
    }
    return (int)set_sys_err(rc);
}

int access(const char *path, int mode) {
    int64_t rc = dg_syscall6(DG_SYS_access, (uint64_t)(uintptr_t)path,
                             (uint64_t)(long)mode, 0, 0, 0, 0);
    if (rc == -ENOSYS) {
        struct stat st;
        if (stat(path, &st) == 0) return 0;
        int fd = openat(AT_FDCWD, path, O_RDONLY, 0);
        if (fd >= 0) {
            close(fd);
            return 0;
        }
        return -1;
    }
    return (int)set_sys_err(rc);
}

int unlink(const char *path) {
    int64_t rc = dg_syscall6(DG_SYS_unlink, (uint64_t)(uintptr_t)path, 0, 0, 0, 0, 0);
    if (rc == -ENOSYS) {
        errno = ENOSYS;
        return -1;
    }
    return (int)set_sys_err(rc);
}

int remove(const char *pathname) {
    return unlink(pathname);
}

int rename(const char *oldpath, const char *newpath) {
    (void)oldpath;
    (void)newpath;
    errno = ENOSYS;
    return -1;
}

int isatty(int fd) {
    uint32_t tio[16];
    int64_t rc = dg_syscall6(DG_SYS_ioctl, (uint64_t)(long)fd, DG_TCGETS,
                             (uint64_t)(uintptr_t)tio, 0, 0, 0);
    return (rc == 0) ? 1 : 0;
}

int clock_gettime(clockid_t clk_id, struct timespec *tp) {
    int64_t rc = dg_syscall6(DG_SYS_clock_gettime, (uint64_t)(long)clk_id,
                             (uint64_t)(uintptr_t)tp, 0, 0, 0, 0);
    return (int)set_sys_err(rc);
}

int nanosleep(const struct timespec *req, struct timespec *rem) {
    int64_t rc = dg_syscall6(DG_SYS_nanosleep, (uint64_t)(uintptr_t)req,
                             (uint64_t)(uintptr_t)rem, 0, 0, 0, 0);
    return (int)set_sys_err(rc);
}

int gettimeofday(struct timeval *tv, void *tz) {
    (void)tz;
    if (!tv) return 0;
    struct timespec ts;
    if (clock_gettime(CLOCK_REALTIME, &ts) != 0) {
        if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
            tv->tv_sec = 0;
            tv->tv_usec = 0;
            return -1;
        }
    }
    tv->tv_sec = ts.tv_sec;
    tv->tv_usec = ts.tv_nsec / 1000L;
    return 0;
}

time_t time(time_t *tloc) {
    struct timespec ts;
    ts.tv_sec = 0;
    ts.tv_nsec = 0;
    (void)clock_gettime(CLOCK_REALTIME, &ts);
    if (tloc) *tloc = ts.tv_sec;
    return ts.tv_sec;
}

int usleep(unsigned int usec) {
    struct timespec ts;
    ts.tv_sec = (time_t)(usec / 1000000U);
    ts.tv_nsec = (long)((usec % 1000000U) * 1000U);
    return nanosleep(&ts, NULL);
}

unsigned int sleep(unsigned int sec) {
    struct timespec ts;
    ts.tv_sec = (time_t)sec;
    ts.tv_nsec = 0;
    (void)nanosleep(&ts, NULL);
    return 0;
}

char *getcwd(char *buf, size_t size) {
    int64_t rc = dg_syscall6(DG_SYS_getcwd, (uint64_t)(uintptr_t)buf,
                             (uint64_t)size, 0, 0, 0, 0);
    if (rc < 0 && rc >= -4095) {
        errno = (int)(-rc);
        return NULL;
    }
    return buf;
}

int chdir(const char *path) {
    int64_t rc = dg_syscall6(DG_SYS_chdir, (uint64_t)(uintptr_t)path, 0, 0, 0, 0, 0);
    return (int)set_sys_err(rc);
}

pid_t getpid(void) {
    return (pid_t)dg_syscall6(DG_SYS_getpid, 0, 0, 0, 0, 0, 0);
}

void _exit(int status) {
    (void)dg_syscall6(DG_SYS_exit_group, (uint64_t)(long)status, 0, 0, 0, 0, 0);
    for (;;) {}
}

void _Exit(int status) {
    _exit(status);
}

/* ============================================================================
 * 2. Memory & String functions
 * ============================================================================ */

void *memcpy(void *dst, const void *src, size_t n) {
    unsigned char *d = (unsigned char *)dst;
    const unsigned char *s = (const unsigned char *)src;
    if ((((uintptr_t)d | (uintptr_t)s) & 7UL) == 0UL) {
        uint64_t *dw = (uint64_t *)d;
        const uint64_t *sw = (const uint64_t *)s;
        while (n >= 8) {
            *dw++ = *sw++;
            n -= 8;
        }
        d = (unsigned char *)dw;
        s = (const unsigned char *)sw;
    }
    while (n--) {
        *d++ = *s++;
    }
    return dst;
}

void *memmove(void *dst, const void *src, size_t n) {
    unsigned char *d = (unsigned char *)dst;
    const unsigned char *s = (const unsigned char *)src;
    if (d == s || n == 0) return dst;
    if (d < s) {
        return memcpy(dst, src, n);
    }
    d += n;
    s += n;
    while (n--) {
        *--d = *--s;
    }
    return dst;
}

void *memset(void *dst, int c, size_t n) {
    unsigned char *d = (unsigned char *)dst;
    unsigned char v = (unsigned char)c;
    if ((((uintptr_t)d) & 7UL) == 0UL && n >= 8) {
        uint64_t w = (uint64_t)v;
        w |= w << 8;
        w |= w << 16;
        w |= w << 32;
        uint64_t *dw = (uint64_t *)d;
        while (n >= 8) {
            *dw++ = w;
            n -= 8;
        }
        d = (unsigned char *)dw;
    }
    while (n--) {
        *d++ = v;
    }
    return dst;
}

int memcmp(const void *a, const void *b, size_t n) {
    const unsigned char *pa = (const unsigned char *)a;
    const unsigned char *pb = (const unsigned char *)b;
    for (size_t i = 0; i < n; i++) {
        if (pa[i] != pb[i]) return (int)pa[i] - (int)pb[i];
    }
    return 0;
}

void *memchr(const void *s, int c, size_t n) {
    const unsigned char *p = (const unsigned char *)s;
    unsigned char ch = (unsigned char)c;
    for (size_t i = 0; i < n; i++) {
        if (p[i] == ch) return (void *)(p + i);
    }
    return NULL;
}

size_t strlen(const char *s) {
    size_t n = 0;
    while (s[n]) n++;
    return n;
}

size_t strnlen(const char *s, size_t maxlen) {
    size_t n = 0;
    while (n < maxlen && s[n]) n++;
    return n;
}

int strcmp(const char *a, const char *b) {
    while (*a && *a == *b) {
        a++;
        b++;
    }
    return (int)(unsigned char)*a - (int)(unsigned char)*b;
}

int strncmp(const char *a, const char *b, size_t n) {
    for (size_t i = 0; i < n; i++) {
        if (a[i] != b[i] || a[i] == '\0') {
            return (int)(unsigned char)a[i] - (int)(unsigned char)b[i];
        }
    }
    return 0;
}

int tolower(int c) {
    if (c >= 'A' && c <= 'Z') return c + ('a' - 'A');
    return c;
}

int toupper(int c) {
    if (c >= 'a' && c <= 'z') return c - ('a' - 'A');
    return c;
}

int isupper(int c)  { return c >= 'A' && c <= 'Z'; }
int islower(int c)  { return c >= 'a' && c <= 'z'; }
int isalpha(int c)  { return isupper(c) || islower(c); }
int isdigit(int c)  { return c >= '0' && c <= '9'; }
int isalnum(int c)  { return isalpha(c) || isdigit(c); }
int isspace(int c)  { return c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\v' || c == '\f'; }
int isprint(int c)  { return c >= 0x20 && c <= 0x7E; }
int isgraph(int c)  { return c >= 0x21 && c <= 0x7E; }
int iscntrl(int c)  { return (c >= 0 && c < 0x20) || c == 0x7F; }
int ispunct(int c)  { return isgraph(c) && !isalnum(c); }
int isxdigit(int c) { return isdigit(c) || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F'); }

int strcasecmp(const char *a, const char *b) {
    while (*a && tolower((unsigned char)*a) == tolower((unsigned char)*b)) {
        a++;
        b++;
    }
    return tolower((unsigned char)*a) - tolower((unsigned char)*b);
}

int strncasecmp(const char *a, const char *b, size_t n) {
    for (size_t i = 0; i < n; i++) {
        int ca = tolower((unsigned char)a[i]);
        int cb = tolower((unsigned char)b[i]);
        if (ca != cb || a[i] == '\0') {
            return ca - cb;
        }
    }
    return 0;
}

char *strcpy(char *dst, const char *src) {
    char *r = dst;
    while ((*dst++ = *src++) != '\0') {}
    return r;
}

char *strncpy(char *dst, const char *src, size_t n) {
    size_t i = 0;
    for (; i < n && src[i] != '\0'; i++) dst[i] = src[i];
    for (; i < n; i++) dst[i] = '\0';
    return dst;
}

char *strcat(char *dst, const char *src) {
    char *p = dst + strlen(dst);
    while ((*p++ = *src++) != '\0') {}
    return dst;
}

char *strncat(char *dst, const char *src, size_t n) {
    char *p = dst + strlen(dst);
    size_t i = 0;
    for (; i < n && src[i] != '\0'; i++) p[i] = src[i];
    p[i] = '\0';
    return dst;
}

char *strchr(const char *s, int c) {
    char ch = (char)c;
    for (;;) {
        if (*s == ch) return (char *)s;
        if (*s == '\0') return NULL;
        s++;
    }
}

char *strrchr(const char *s, int c) {
    char ch = (char)c;
    const char *last = NULL;
    for (;;) {
        if (*s == ch) last = s;
        if (*s == '\0') return (char *)last;
        s++;
    }
}

char *strstr(const char *haystack, const char *needle) {
    if (!*needle) return (char *)haystack;
    size_t nlen = strlen(needle);
    for (; *haystack; haystack++) {
        if (*haystack == *needle && strncmp(haystack, needle, nlen) == 0) {
            return (char *)haystack;
        }
    }
    return NULL;
}

char *strdup(const char *s) {
    size_t n = strlen(s) + 1;
    char *p = (char *)malloc(n);
    if (p) memcpy(p, s, n);
    return p;
}

char *strerror(int errnum) {
    switch (errnum) {
        case 0:      return "Success";
        case ENOENT: return "No such file or directory";
        case EIO:    return "I/O error";
        case EBADF:  return "Bad file descriptor";
        case ENOMEM: return "Out of memory";
        case EACCES: return "Permission denied";
        case EEXIST: return "File exists";
        case EISDIR: return "Is a directory";
        case EINVAL: return "Invalid argument";
        case ENOSYS: return "Function not implemented";
        default:     return "Error";
    }
}

/* ============================================================================
 * 3. brk-backed Heap Allocator (16-byte aligned, coalescing freelist, 32 MiB+)
 * ============================================================================ */

typedef struct blk_hdr {
    size_t size;
    size_t is_free;
    struct blk_hdr *next;
    struct blk_hdr *prev;
} blk_hdr_t;

static blk_hdr_t *g_heap_head = NULL;
static blk_hdr_t *g_heap_tail = NULL;
static uintptr_t  g_brk_cur   = 0;
static uintptr_t  g_brk_limit = 0;

static size_t align16(size_t n) {
    return (n + 15UL) & ~15UL;
}

static size_t align4k(size_t n) {
    return (n + 4095UL) & ~4095UL;
}

static void *sbrk_grow(size_t bytes) {
    if (g_brk_cur == 0) {
        int64_t cur = dg_syscall6(DG_SYS_brk, 0, 0, 0, 0, 0, 0);
        if (cur <= 0) return NULL;
        g_brk_cur = (uintptr_t)cur;
        g_brk_limit = g_brk_cur;
    }
    uintptr_t start = (g_brk_cur + 15UL) & ~15UL;
    if (bytes > UINTPTR_MAX - start) return NULL;
    uintptr_t need_end = start + bytes;
    if (need_end > g_brk_limit) {
        size_t grow = align4k(need_end - g_brk_limit);
        if (grow < 65536UL) grow = 65536UL;
        uintptr_t req = g_brk_limit + grow;
        int64_t got = dg_syscall6(DG_SYS_brk, (uint64_t)req, 0, 0, 0, 0, 0);
        if (got < 0 || (uintptr_t)got < need_end) {
            /* Retry with exact page-aligned size */
            req = align4k(need_end);
            got = dg_syscall6(DG_SYS_brk, (uint64_t)req, 0, 0, 0, 0, 0);
            if (got < 0 || (uintptr_t)got < need_end) {
                return NULL;
            }
        }
        g_brk_limit = (uintptr_t)got;
    }
    g_brk_cur = need_end;
    return (void *)start;
}

void *malloc(size_t size) {
    if (size == 0) size = 16;
    size = align16(size);

    /* First-fit scan over freelist */
    for (blk_hdr_t *b = g_heap_head; b != NULL; b = b->next) {
        if (b->is_free && b->size >= size) {
            if (b->size >= size + sizeof(blk_hdr_t) + 32UL) {
                blk_hdr_t *split = (blk_hdr_t *)((unsigned char *)(b + 1) + size);
                split->size = b->size - size - sizeof(blk_hdr_t);
                split->is_free = 1;
                split->next = b->next;
                split->prev = b;
                if (b->next) b->next->prev = split;
                else g_heap_tail = split;
                b->next = split;
                b->size = size;
            }
            b->is_free = 0;
            return (void *)(b + 1);
        }
    }

    size_t total = sizeof(blk_hdr_t) + size;
    if (total < size) return NULL;
    blk_hdr_t *b = (blk_hdr_t *)sbrk_grow(total);
    if (!b) {
        errno = ENOMEM;
        return NULL;
    }
    b->size = size;
    b->is_free = 0;
    b->next = NULL;
    b->prev = g_heap_tail;
    if (g_heap_tail) g_heap_tail->next = b;
    else g_heap_head = b;
    g_heap_tail = b;
    return (void *)(b + 1);
}

void *calloc(size_t nmemb, size_t size) {
    if (nmemb != 0 && size > SIZE_MAX / nmemb) {
        errno = ENOMEM;
        return NULL;
    }
    size_t total = nmemb * size;
    void *p = malloc(total);
    if (p) memset(p, 0, total);
    return p;
}

void free(void *ptr) {
    if (!ptr) return;
    blk_hdr_t *b = ((blk_hdr_t *)ptr) - 1;
    b->is_free = 1;

    /* Coalesce with next if physically adjacent and free */
    if (b->next && b->next->is_free) {
        unsigned char *end = (unsigned char *)(b + 1) + b->size;
        if (end == (unsigned char *)b->next) {
            b->size += sizeof(blk_hdr_t) + b->next->size;
            b->next = b->next->next;
            if (b->next) b->next->prev = b;
            else g_heap_tail = b;
        }
    }
    /* Coalesce with prev if physically adjacent and free */
    if (b->prev && b->prev->is_free) {
        blk_hdr_t *p = b->prev;
        unsigned char *pend = (unsigned char *)(p + 1) + p->size;
        if (pend == (unsigned char *)b) {
            p->size += sizeof(blk_hdr_t) + b->size;
            p->next = b->next;
            if (p->next) p->next->prev = p;
            else g_heap_tail = p;
        }
    }
}

void *realloc(void *ptr, size_t size) {
    if (!ptr) return malloc(size);
    if (size == 0) {
        free(ptr);
        return NULL;
    }
    blk_hdr_t *b = ((blk_hdr_t *)ptr) - 1;
    size_t aligned = align16(size);
    if (b->size >= aligned) {
        return ptr;
    }
    void *np = malloc(aligned);
    if (!np) return NULL;
    memcpy(np, ptr, b->size);
    free(ptr);
    return np;
}

/* ============================================================================
 * 4. Buffered FILE* stdio layer (4 KiB read cache per stream)
 * ============================================================================ */

#define DG_F_READ   1
#define DG_F_WRITE  2
#define DG_F_EOF    4
#define DG_F_ERR    8
#define DG_F_STATIC 16
#define DG_MAX_FILES 32

struct dg_file {
    int fd;
    int used;
    int flags;
    int unget_ch;
    int64_t pos;
    int64_t kern_pos;
    int64_t rbuf_off;
    size_t rbuf_len;
    unsigned char rbuf[BUFSIZ];
};

static struct dg_file g_stdin_f  = { 0, 1, DG_F_READ | DG_F_STATIC, -1, 0, 0, -1, 0, {0} };
static struct dg_file g_stdout_f = { 1, 1, DG_F_WRITE | DG_F_STATIC, -1, 0, 0, -1, 0, {0} };
static struct dg_file g_stderr_f = { 2, 1, DG_F_WRITE | DG_F_STATIC, -1, 0, 0, -1, 0, {0} };
static struct dg_file g_file_pool[DG_MAX_FILES];

FILE *stdin  = &g_stdin_f;
FILE *stdout = &g_stdout_f;
FILE *stderr = &g_stderr_f;

static int file_sync_kern_pos(FILE *f) {
    if (f->kern_pos == f->pos) return 0;
    off_t r = lseek(f->fd, (off_t)f->pos, SEEK_SET);
    if (r < 0) {
        f->flags |= DG_F_ERR;
        return -1;
    }
    f->kern_pos = (int64_t)r;
    f->pos = f->kern_pos;
    return 0;
}

static FILE *file_alloc_slot(void) {
    for (int i = 0; i < DG_MAX_FILES; i++) {
        if (!g_file_pool[i].used) {
            memset(&g_file_pool[i], 0, sizeof(struct dg_file));
            g_file_pool[i].used = 1;
            g_file_pool[i].unget_ch = -1;
            g_file_pool[i].rbuf_off = -1;
            return &g_file_pool[i];
        }
    }
    errno = EMFILE;
    return NULL;
}

FILE *fopen(const char *path, const char *mode) {
    if (!path || !mode) {
        errno = EINVAL;
        return NULL;
    }
    int oflags = 0;
    int fflags = 0;
    char m0 = mode[0];
    bool has_plus = (strchr(mode, '+') != NULL);
    if (m0 == 'r') {
        oflags = has_plus ? O_RDWR : O_RDONLY;
        fflags = DG_F_READ | (has_plus ? DG_F_WRITE : 0);
    } else if (m0 == 'w') {
        oflags = (has_plus ? O_RDWR : O_WRONLY) | O_CREAT | O_TRUNC;
        fflags = DG_F_WRITE | (has_plus ? DG_F_READ : 0);
    } else if (m0 == 'a') {
        oflags = (has_plus ? O_RDWR : O_WRONLY) | O_CREAT | O_APPEND;
        fflags = DG_F_WRITE | (has_plus ? DG_F_READ : 0);
    } else {
        errno = EINVAL;
        return NULL;
    }

    int fd = openat(AT_FDCWD, path, oflags, 0644);
    if (fd < 0) return NULL;

    FILE *f = file_alloc_slot();
    if (!f) {
        close(fd);
        return NULL;
    }
    f->fd = fd;
    f->flags = fflags;
    f->pos = 0;
    f->kern_pos = 0;
    f->rbuf_off = -1;
    f->rbuf_len = 0;
    f->unget_ch = -1;
    return f;
}

FILE *freopen(const char *path, const char *mode, FILE *stream) {
    if (stream && !(stream->flags & DG_F_STATIC)) {
        fclose(stream);
    }
    return fopen(path, mode);
}

int fclose(FILE *stream) {
    if (!stream) return EOF;
    int rc = 0;
    if (stream->fd >= 0 && !(stream->flags & DG_F_STATIC)) {
        rc = close(stream->fd);
        stream->fd = -1;
        stream->used = 0;
    }
    return (rc == 0) ? 0 : EOF;
}

int fflush(FILE *stream) {
    (void)stream;
    return 0;
}

size_t fread(void *ptr, size_t size, size_t nmemb, FILE *stream) {
    if (!ptr || !stream || size == 0 || nmemb == 0) return 0;
    if (nmemb > SIZE_MAX / size) return 0;
    size_t want = size * nmemb;
    unsigned char *dst = (unsigned char *)ptr;
    size_t done = 0;

    if (stream->unget_ch >= 0 && done < want) {
        dst[done++] = (unsigned char)stream->unget_ch;
        stream->unget_ch = -1;
        stream->pos++;
    }

    while (done < want) {
        /* Hit inside 4 KiB read buffer? */
        if (stream->rbuf_off >= 0 &&
            stream->pos >= stream->rbuf_off &&
            stream->pos < stream->rbuf_off + (int64_t)stream->rbuf_len) {
            size_t boff = (size_t)(stream->pos - stream->rbuf_off);
            size_t avail = stream->rbuf_len - boff;
            size_t rem = want - done;
            size_t chunk = (avail < rem) ? avail : rem;
            memcpy(dst + done, stream->rbuf + boff, chunk);
            done += chunk;
            stream->pos += (int64_t)chunk;
            continue;
        }

        size_t rem = want - done;
        if (file_sync_kern_pos(stream) != 0) {
            break;
        }

        if (rem >= BUFSIZ) {
            /* Direct read for large WAD lumps (avoids extra copy) */
            ssize_t n = read(stream->fd, dst + done, rem);
            if (n < 0) {
                stream->flags |= DG_F_ERR;
                break;
            }
            if (n == 0) {
                stream->flags |= DG_F_EOF;
                break;
            }
            done += (size_t)n;
            stream->pos += (int64_t)n;
            stream->kern_pos += (int64_t)n;
        } else {
            /* Refill 4 KiB read cache */
            ssize_t n = read(stream->fd, stream->rbuf, BUFSIZ);
            if (n < 0) {
                stream->flags |= DG_F_ERR;
                break;
            }
            if (n == 0) {
                stream->flags |= DG_F_EOF;
                break;
            }
            stream->rbuf_off = stream->pos;
            stream->rbuf_len = (size_t)n;
            stream->kern_pos += (int64_t)n;
        }
    }

    return done / size;
}

size_t fwrite(const void *ptr, size_t size, size_t nmemb, FILE *stream) {
    if (!ptr || !stream || size == 0 || nmemb == 0) return 0;
    if (nmemb > SIZE_MAX / size) return 0;
    size_t want = size * nmemb;
    const unsigned char *src = (const unsigned char *)ptr;
    size_t done = 0;

    if (stream->fd != 1 && stream->fd != 2) {
        if (file_sync_kern_pos(stream) != 0) return 0;
    }
    stream->rbuf_off = -1;
    stream->rbuf_len = 0;
    stream->unget_ch = -1;

    while (done < want) {
        ssize_t n = write(stream->fd, src + done, want - done);
        if (n <= 0) {
            stream->flags |= DG_F_ERR;
            break;
        }
        done += (size_t)n;
        stream->pos += (int64_t)n;
        stream->kern_pos += (int64_t)n;
    }

    return done / size;
}

int fseek(FILE *stream, long offset, int whence) {
    if (!stream) return -1;
    stream->flags &= ~DG_F_EOF;
    stream->unget_ch = -1;

    int64_t target = 0;
    if (whence == SEEK_SET) {
        target = (int64_t)offset;
    } else if (whence == SEEK_CUR) {
        target = stream->pos + (int64_t)offset;
    } else if (whence == SEEK_END) {
        off_t end = lseek(stream->fd, (off_t)offset, SEEK_END);
        if (end < 0) {
            struct stat st;
            if (fstat(stream->fd, &st) == 0 && st.st_size >= 0) {
                target = st.st_size + (int64_t)offset;
                if (target < 0) return -1;
                stream->pos = target;
                return 0;
            }
            stream->flags |= DG_F_ERR;
            return -1;
        }
        stream->pos = (int64_t)end;
        stream->kern_pos = (int64_t)end;
        return 0;
    } else {
        errno = EINVAL;
        return -1;
    }

    if (target < 0) {
        errno = EINVAL;
        return -1;
    }
    stream->pos = target;
    return 0;
}

long ftell(FILE *stream) {
    if (!stream) return -1L;
    return (long)stream->pos;
}

void rewind(FILE *stream) {
    if (!stream) return;
    stream->flags &= ~(DG_F_EOF | DG_F_ERR);
    (void)fseek(stream, 0L, SEEK_SET);
}

int feof(FILE *stream) {
    return (stream && (stream->flags & DG_F_EOF)) ? 1 : 0;
}

int ferror(FILE *stream) {
    return (stream && (stream->flags & DG_F_ERR)) ? 1 : 0;
}

void clearerr(FILE *stream) {
    if (stream) stream->flags &= ~(DG_F_EOF | DG_F_ERR);
}

int fileno(FILE *stream) {
    return stream ? stream->fd : -1;
}

int fgetc(FILE *stream) {
    unsigned char c = 0;
    if (fread(&c, 1, 1, stream) != 1) return EOF;
    return (int)c;
}

int getc(FILE *stream) {
    return fgetc(stream);
}

int getchar(void) {
    return fgetc(stdin);
}

int ungetc(int c, FILE *stream) {
    if (!stream || c == EOF) return EOF;
    stream->unget_ch = (unsigned char)c;
    if (stream->pos > 0) stream->pos--;
    stream->flags &= ~DG_F_EOF;
    return (unsigned char)c;
}

char *fgets(char *s, int size, FILE *stream) {
    if (!s || size <= 0 || !stream) return NULL;
    int i = 0;
    while (i + 1 < size) {
        int c = fgetc(stream);
        if (c == EOF) {
            if (i == 0) return NULL;
            break;
        }
        s[i++] = (char)c;
        if (c == '\n') break;
    }
    s[i] = '\0';
    return s;
}

int fputc(int c, FILE *stream) {
    unsigned char ch = (unsigned char)c;
    if (fwrite(&ch, 1, 1, stream) != 1) return EOF;
    return (int)ch;
}

int putc(int c, FILE *stream) {
    return fputc(c, stream);
}

int putchar(int c) {
    return fputc(c, stdout);
}

int fputs(const char *s, FILE *stream) {
    size_t n = strlen(s);
    if (n == 0) return 0;
    return (fwrite(s, 1, n, stream) == n) ? 0 : EOF;
}

int puts(const char *s) {
    if (fputs(s, stdout) == EOF) return EOF;
    return (fputc('\n', stdout) == EOF) ? EOF : 0;
}

void perror(const char *s) {
    if (s && *s) {
        fprintf(stderr, "%s: %s\n", s, strerror(errno));
    } else {
        fprintf(stderr, "%s\n", strerror(errno));
    }
}

/* ============================================================================
 * 5. printf / snprintf / vfprintf formatting engine
 * ============================================================================ */

typedef struct {
    char *buf;
    size_t cap;
    size_t len;
} fmt_out_t;

static void fmt_emit(fmt_out_t *o, char c) {
    if (o->buf && o->len + 1 < o->cap) {
        o->buf[o->len] = c;
    }
    o->len++;
}

static void fmt_emit_n(fmt_out_t *o, const char *s, size_t n) {
    for (size_t i = 0; i < n; i++) fmt_emit(o, s[i]);
}

static void fmt_pad(fmt_out_t *o, char c, int count) {
    while (count-- > 0) fmt_emit(o, c);
}

static void fmt_uint(fmt_out_t *o, uint64_t val, int base, bool upper,
                     int neg, int width, int prec, bool left, bool zero,
                     bool plus, bool space, bool alt) {
    const char *digits = upper ? "0123456789ABCDEF" : "0123456789abcdef";
    char tmp[64];
    int n = 0;

    if (val == 0) {
        if (prec != 0) tmp[n++] = '0';
    } else {
        while (val > 0) {
            tmp[n++] = digits[val % (uint64_t)base];
            val /= (uint64_t)base;
        }
    }

    const char *prefix = "";
    if (neg) prefix = "-";
    else if (plus) prefix = "+";
    else if (space) prefix = " ";
    else if (alt && base == 16 && (n > 0 && !(n == 1 && tmp[0] == '0'))) {
        prefix = upper ? "0X" : "0x";
    } else if (alt && base == 8 && (n == 0 || tmp[n - 1] != '0')) {
        prefix = "0";
    }

    int plen = (int)strlen(prefix);
    int zprec = (prec > n) ? (prec - n) : 0;
    int total = plen + zprec + n;
    int pad = (width > total) ? (width - total) : 0;

    if (!left && (!zero || prec >= 0)) fmt_pad(o, ' ', pad);
    fmt_emit_n(o, prefix, (size_t)plen);
    if (!left && zero && prec < 0) fmt_pad(o, '0', pad);
    fmt_pad(o, '0', zprec);
    while (n > 0) fmt_emit(o, tmp[--n]);
    if (left) fmt_pad(o, ' ', pad);
}

static void fmt_double(fmt_out_t *o, double val, int width, int prec, bool left, bool zero) {
    if (prec < 0) prec = 6;
    if (prec > 9) prec = 9;
    int neg = 0;
    if (val < 0.0) {
        neg = 1;
        val = -val;
    }
    uint64_t scale = 1;
    for (int i = 0; i < prec; i++) scale *= 10;
    uint64_t ipart = (uint64_t)val;
    double frac = (val - (double)ipart) * (double)scale + 0.5;
    uint64_t fpart = (uint64_t)frac;
    if (fpart >= scale) {
        ipart++;
        fpart -= scale;
    }

    char buf[64];
    int pos = 0;
    if (neg) buf[pos++] = '-';
    char ibuf[32];
    int in = 0;
    if (ipart == 0) ibuf[in++] = '0';
    else {
        while (ipart > 0) {
            ibuf[in++] = (char)('0' + (ipart % 10));
            ipart /= 10;
        }
    }
    while (in > 0) buf[pos++] = ibuf[--in];
    if (prec > 0) {
        buf[pos++] = '.';
        for (int i = prec - 1; i >= 0; i--) {
            buf[pos + i] = (char)('0' + (fpart % 10));
            fpart /= 10;
        }
        pos += prec;
    }
    int pad = (width > pos) ? (width - pos) : 0;
    if (!left) fmt_pad(o, zero ? '0' : ' ', pad);
    fmt_emit_n(o, buf, (size_t)pos);
    if (left) fmt_pad(o, ' ', pad);
}

int vsnprintf(char *str, size_t size, const char *fmt, va_list ap) {
    fmt_out_t o = { str, size, 0 };
    const char *p = fmt;

    while (*p) {
        if (*p != '%') {
            fmt_emit(&o, *p++);
            continue;
        }
        p++;
        if (*p == '%') {
            fmt_emit(&o, '%');
            p++;
            continue;
        }

        bool left = false, plus = false, space = false, zero = false, alt = false;
        for (;;) {
            if (*p == '-') { left = true; p++; }
            else if (*p == '+') { plus = true; p++; }
            else if (*p == ' ') { space = true; p++; }
            else if (*p == '0') { zero = true; p++; }
            else if (*p == '#') { alt = true; p++; }
            else break;
        }

        int width = 0;
        if (*p == '*') {
            width = va_arg(ap, int);
            if (width < 0) { left = true; width = -width; }
            p++;
        } else {
            while (isdigit((unsigned char)*p)) {
                width = width * 10 + (*p - '0');
                p++;
            }
        }

        int prec = -1;
        if (*p == '.') {
            p++;
            prec = 0;
            if (*p == '*') {
                prec = va_arg(ap, int);
                p++;
            } else {
                while (isdigit((unsigned char)*p)) {
                    prec = prec * 10 + (*p - '0');
                    p++;
                }
            }
        }

        int lmod = 0; /* 0=int, 1=long, 2=long long, 3=size_t */
        if (*p == 'l') {
            p++;
            if (*p == 'l') { lmod = 2; p++; }
            else lmod = 1;
        } else if (*p == 'h') {
            p++;
            if (*p == 'h') p++;
        } else if (*p == 'z' || *p == 't') {
            lmod = 3;
            p++;
        }

        char spec = *p ? *p++ : '\0';
        switch (spec) {
            case 'd':
            case 'i': {
                int64_t v = (lmod == 2) ? va_arg(ap, long long)
                          : (lmod >= 1) ? va_arg(ap, long)
                                        : (int64_t)va_arg(ap, int);
                int neg = (v < 0);
                uint64_t uv = neg ? (uint64_t)(-(v + 1)) + 1ULL : (uint64_t)v;
                fmt_uint(&o, uv, 10, false, neg, width, prec, left, zero, plus, space, false);
                break;
            }
            case 'u':
            case 'x':
            case 'X':
            case 'o': {
                uint64_t uv = (lmod == 2) ? va_arg(ap, unsigned long long)
                            : (lmod == 3) ? (uint64_t)va_arg(ap, size_t)
                            : (lmod == 1) ? va_arg(ap, unsigned long)
                                          : (uint64_t)va_arg(ap, unsigned int);
                int base = (spec == 'u') ? 10 : (spec == 'o') ? 8 : 16;
                fmt_uint(&o, uv, base, (spec == 'X'), 0, width, prec, left, zero, false, false, alt);
                break;
            }
            case 'p': {
                uintptr_t pv = (uintptr_t)va_arg(ap, void *);
                fmt_emit_n(&o, "0x", 2);
                fmt_uint(&o, (uint64_t)pv, 16, false, 0, 0, -1, false, false, false, false, false);
                break;
            }
            case 's': {
                const char *s = va_arg(ap, const char *);
                if (!s) s = "(null)";
                size_t slen = (prec >= 0) ? strnlen(s, (size_t)prec) : strlen(s);
                int pad = (width > (int)slen) ? (width - (int)slen) : 0;
                if (!left) fmt_pad(&o, ' ', pad);
                fmt_emit_n(&o, s, slen);
                if (left) fmt_pad(&o, ' ', pad);
                break;
            }
            case 'c': {
                char c = (char)va_arg(ap, int);
                int pad = (width > 1) ? (width - 1) : 0;
                if (!left) fmt_pad(&o, ' ', pad);
                fmt_emit(&o, c);
                if (left) fmt_pad(&o, ' ', pad);
                break;
            }
            case 'f':
            case 'F':
            case 'g':
            case 'G': {
                double dv = va_arg(ap, double);
                fmt_double(&o, dv, width, prec, left, zero);
                break;
            }
            default:
                if (spec) {
                    fmt_emit(&o, '%');
                    fmt_emit(&o, spec);
                }
                break;
        }
    }

    if (o.buf && o.cap > 0) {
        size_t nul = (o.len < o.cap) ? o.len : (o.cap - 1);
        o.buf[nul] = '\0';
    }
    return (int)o.len;
}

int snprintf(char *str, size_t size, const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    int r = vsnprintf(str, size, fmt, ap);
    va_end(ap);
    return r;
}

int vsprintf(char *str, const char *fmt, va_list ap) {
    return vsnprintf(str, (size_t)0x7FFFFFFF, fmt, ap);
}

int sprintf(char *str, const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    int r = vsnprintf(str, (size_t)0x7FFFFFFF, fmt, ap);
    va_end(ap);
    return r;
}

int vfprintf(FILE *stream, const char *fmt, va_list ap) {
    char stack_buf[1024];
    va_list ap2;
    va_copy(ap2, ap);
    int n = vsnprintf(stack_buf, sizeof(stack_buf), fmt, ap);
    if (n < 0) {
        va_end(ap2);
        return n;
    }
    if ((size_t)n < sizeof(stack_buf)) {
        va_end(ap2);
        (void)fwrite(stack_buf, 1, (size_t)n, stream);
        return n;
    }
    char *dyn = (char *)malloc((size_t)n + 1);
    if (!dyn) {
        va_end(ap2);
        (void)fwrite(stack_buf, 1, sizeof(stack_buf) - 1, stream);
        return (int)(sizeof(stack_buf) - 1);
    }
    vsnprintf(dyn, (size_t)n + 1, fmt, ap2);
    va_end(ap2);
    (void)fwrite(dyn, 1, (size_t)n, stream);
    free(dyn);
    return n;
}

int fprintf(FILE *stream, const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    int r = vfprintf(stream, fmt, ap);
    va_end(ap);
    return r;
}

int vprintf(const char *fmt, va_list ap) {
    return vfprintf(stdout, fmt, ap);
}

int printf(const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    int r = vfprintf(stdout, fmt, ap);
    va_end(ap);
    return r;
}

/* ============================================================================
 * 6. Minimal sscanf / fscanf (supports %d, %i, %u, %x, %o, %s, %c, %[...])
 * ============================================================================ */

static int digit_val(int c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return 10 + (c - 'a');
    if (c >= 'A' && c <= 'F') return 10 + (c - 'A');
    return -1;
}

int vsscanf(const char *str, const char *fmt, va_list ap) {
    const char *s = str;
    const char *f = fmt;
    int assigned = 0;

    while (*f) {
        if (isspace((unsigned char)*f)) {
            while (isspace((unsigned char)*f)) f++;
            while (isspace((unsigned char)*s)) s++;
            continue;
        }
        if (*f != '%') {
            if (*s != *f) return assigned;
            s++;
            f++;
            continue;
        }
        f++;
        if (*f == '%') {
            if (*s != '%') return assigned;
            s++;
            f++;
            continue;
        }

        bool suppress = false;
        if (*f == '*') { suppress = true; f++; }

        int width = 0;
        while (isdigit((unsigned char)*f)) {
            width = width * 10 + (*f - '0');
            f++;
        }

        int lmod = 0;
        if (*f == 'l') {
            f++;
            if (*f == 'l') { lmod = 2; f++; }
            else lmod = 1;
        } else if (*f == 'h') {
            f++;
            if (*f == 'h') f++;
        }

        char spec = *f++;
        if (spec == 'c') {
            int cnt = (width > 0) ? width : 1;
            char *out = suppress ? NULL : va_arg(ap, char *);
            for (int i = 0; i < cnt; i++) {
                if (*s == '\0') return (assigned > 0) ? assigned : EOF;
                if (out) out[i] = *s;
                s++;
            }
            if (!suppress) assigned++;
        } else if (spec == 's') {
            while (isspace((unsigned char)*s)) s++;
            if (*s == '\0') return (assigned > 0) ? assigned : EOF;
            char *out = suppress ? NULL : va_arg(ap, char *);
            int n = 0;
            while (*s && !isspace((unsigned char)*s) && (width == 0 || n < width)) {
                if (out) out[n] = *s;
                s++;
                n++;
            }
            if (out) out[n] = '\0';
            if (!suppress) assigned++;
        } else if (spec == '[') {
            bool invert = false;
            if (*f == '^') { invert = true; f++; }
            unsigned char set[256];
            memset(set, 0, sizeof(set));
            if (*f == ']') { set[(unsigned char)']'] = 1; f++; }
            while (*f && *f != ']') {
                set[(unsigned char)*f] = 1;
                f++;
            }
            if (*f == ']') f++;
            if (*s == '\0') return (assigned > 0) ? assigned : EOF;
            char *out = suppress ? NULL : va_arg(ap, char *);
            int n = 0;
            while (*s && (width == 0 || n < width)) {
                bool in = set[(unsigned char)*s] != 0;
                if (invert ? in : !in) break;
                if (out) out[n] = *s;
                s++;
                n++;
            }
            if (n == 0) return assigned;
            if (out) out[n] = '\0';
            if (!suppress) assigned++;
        } else if (spec == 'd' || spec == 'i' || spec == 'u' || spec == 'x' || spec == 'X' || spec == 'o') {
            while (isspace((unsigned char)*s)) s++;
            if (*s == '\0') return (assigned > 0) ? assigned : EOF;
            int neg = 0;
            int consumed = 0;
            if (*s == '-' || *s == '+') {
                neg = (*s == '-');
                s++;
                consumed++;
            }
            int base = 10;
            if (spec == 'x' || spec == 'X') base = 16;
            else if (spec == 'o') base = 8;
            else if (spec == 'i') base = 0;

            if (base == 0 || base == 16) {
                if (s[0] == '0' && (s[1] == 'x' || s[1] == 'X')) {
                    base = 16;
                    s += 2;
                    consumed += 2;
                } else if (base == 0 && s[0] == '0') {
                    base = 8;
                } else if (base == 0) {
                    base = 10;
                }
            }

            uint64_t val = 0;
            int digits = 0;
            while (*s && (width == 0 || consumed < width)) {
                int dv = digit_val((unsigned char)*s);
                if (dv < 0 || dv >= base) break;
                val = val * (uint64_t)base + (uint64_t)dv;
                s++;
                consumed++;
                digits++;
            }
            if (digits == 0) return assigned;
            int64_t sval = neg ? -(int64_t)val : (int64_t)val;
            if (!suppress) {
                if (spec == 'u' || spec == 'x' || spec == 'X' || spec == 'o') {
                    if (lmod == 2) *va_arg(ap, unsigned long long *) = (unsigned long long)(neg ? -val : val);
                    else if (lmod == 1) *va_arg(ap, unsigned long *) = (unsigned long)(neg ? -val : val);
                    else *va_arg(ap, unsigned int *) = (unsigned int)(neg ? -val : val);
                } else {
                    if (lmod == 2) *va_arg(ap, long long *) = (long long)sval;
                    else if (lmod == 1) *va_arg(ap, long *) = (long)sval;
                    else *va_arg(ap, int *) = (int)sval;
                }
                assigned++;
            }
        } else {
            return assigned;
        }
    }
    return assigned;
}

int sscanf(const char *str, const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    int r = vsscanf(str, fmt, ap);
    va_end(ap);
    return r;
}

int fscanf(FILE *stream, const char *fmt, ...) {
    char line[512];
    if (!fgets(line, (int)sizeof(line), stream)) {
        return EOF;
    }
    va_list ap;
    va_start(ap, fmt);
    int r = vsscanf(line, fmt, ap);
    va_end(ap);
    return r;
}

/* ============================================================================
 * 7. Conversions, qsort, math, atexit, exit, CRT _start
 * ============================================================================ */

long strtol(const char *nptr, char **endptr, int base) {
    const char *s = nptr;
    while (isspace((unsigned char)*s)) s++;
    int neg = 0;
    if (*s == '-' || *s == '+') {
        neg = (*s == '-');
        s++;
    }
    if (base == 0) {
        if (s[0] == '0' && (s[1] == 'x' || s[1] == 'X')) {
            base = 16;
            s += 2;
        } else if (s[0] == '0') {
            base = 8;
        } else {
            base = 10;
        }
    } else if (base == 16 && s[0] == '0' && (s[1] == 'x' || s[1] == 'X')) {
        s += 2;
    }

    const char *start = s;
    unsigned long acc = 0;
    while (*s) {
        int dv = digit_val((unsigned char)*s);
        if (dv < 0 || dv >= base) break;
        acc = acc * (unsigned long)base + (unsigned long)dv;
        s++;
    }
    if (endptr) *endptr = (char *)((s == start) ? nptr : s);
    return neg ? -(long)acc : (long)acc;
}

unsigned long strtoul(const char *nptr, char **endptr, int base) {
    return (unsigned long)strtol(nptr, endptr, base);
}

long long strtoll(const char *nptr, char **endptr, int base) {
    return (long long)strtol(nptr, endptr, base);
}

int atoi(const char *nptr) {
    return (int)strtol(nptr, NULL, 10);
}

long atol(const char *nptr) {
    return strtol(nptr, NULL, 10);
}

double strtod(const char *nptr, char **endptr) {
    const char *s = nptr;
    while (isspace((unsigned char)*s)) s++;
    int neg = 0;
    if (*s == '-' || *s == '+') {
        neg = (*s == '-');
        s++;
    }
    double val = 0.0;
    while (isdigit((unsigned char)*s)) {
        val = val * 10.0 + (double)(*s - '0');
        s++;
    }
    if (*s == '.') {
        s++;
        double frac = 0.1;
        while (isdigit((unsigned char)*s)) {
            val += (double)(*s - '0') * frac;
            frac *= 0.1;
            s++;
        }
    }
    if (endptr) *endptr = (char *)s;
    return neg ? -val : val;
}

double atof(const char *nptr) {
    return strtod(nptr, NULL);
}

int abs(int x) { return (x < 0) ? -x : x; }
long labs(long x) { return (x < 0) ? -x : x; }

double fabs(double x) { return (x < 0.0) ? -x : x; }

double floor(double x) {
    long i = (long)x;
    return (x < (double)i) ? (double)(i - 1) : (double)i;
}

double ceil(double x) {
    long i = (long)x;
    return (x > (double)i) ? (double)(i + 1) : (double)i;
}

double sqrt(double x) {
    if (x <= 0.0) return 0.0;
    double r = x;
    for (int i = 0; i < 20; i++) r = 0.5 * (r + x / r);
    return r;
}

double sin(double x) {
    const double pi = 3.14159265358979323846;
    const double twopi = 6.28318530717958647692;
    while (x > pi) x -= twopi;
    while (x < -pi) x += twopi;
    double x2 = x * x;
    double term = x;
    double sum = x;
    for (int k = 1; k <= 7; k++) {
        term = -term * x2 / (double)((2 * k) * (2 * k + 1));
        sum += term;
    }
    return sum;
}

double cos(double x) {
    return sin(x + 1.57079632679489661923);
}

double tan(double x) {
    double c = cos(x);
    return (fabs(c) < 1e-12) ? 0.0 : (sin(x) / c);
}

/* Heapsort qsort: O(n log n) worst-case, O(1) stack space */
static void swap_bytes(unsigned char *a, unsigned char *b, size_t sz) {
    while (sz--) {
        unsigned char t = *a;
        *a++ = *b;
        *b++ = t;
    }
}

void qsort(void *base, size_t nmemb, size_t size,
           int (*compar)(const void *, const void *)) {
    if (!base || nmemb < 2 || size == 0 || !compar) return;
    unsigned char *arr = (unsigned char *)base;

    /* Build max-heap */
    for (size_t start = nmemb / 2; start > 0; start--) {
        size_t root = start - 1;
        while (root * 2 + 1 < nmemb) {
            size_t child = root * 2 + 1;
            if (child + 1 < nmemb &&
                compar(arr + child * size, arr + (child + 1) * size) < 0) {
                child++;
            }
            if (compar(arr + root * size, arr + child * size) < 0) {
                swap_bytes(arr + root * size, arr + child * size, size);
                root = child;
            } else {
                break;
            }
        }
    }

    /* Extract max repeatedly */
    for (size_t end = nmemb - 1; end > 0; end--) {
        swap_bytes(arr, arr + end * size, size);
        size_t root = 0;
        while (root * 2 + 1 < end) {
            size_t child = root * 2 + 1;
            if (child + 1 < end &&
                compar(arr + child * size, arr + (child + 1) * size) < 0) {
                child++;
            }
            if (compar(arr + root * size, arr + child * size) < 0) {
                swap_bytes(arr + root * size, arr + child * size, size);
                root = child;
            } else {
                break;
            }
        }
    }
}

char *getenv(const char *name) {
    (void)name;
    return NULL;
}

int system(const char *command) {
    (void)command;
    return -1;
}

static unsigned int g_rand_state = 1U;

void srand(unsigned int seed) {
    g_rand_state = seed ? seed : 1U;
}

int rand(void) {
    g_rand_state = g_rand_state * 1103515245U + 12345U;
    return (int)((g_rand_state >> 16) & 0x7FFFU);
}

sighandler_t signal(int signum, sighandler_t handler) {
    (void)signum;
    (void)handler;
    return SIG_DFL;
}

void dg_assert_fail(const char *expr, const char *file, int line) {
    fprintf(stderr, "ASSERT FAILED: %s (%s:%d)\n", expr, file, line);
    abort();
}

#define DG_MAX_ATEXIT 32
static void (*g_atexit_fns[DG_MAX_ATEXIT])(void);
static int g_atexit_count = 0;

int atexit(void (*func)(void)) {
    if (!func || g_atexit_count >= DG_MAX_ATEXIT) return -1;
    g_atexit_fns[g_atexit_count++] = func;
    return 0;
}

void exit(int status) {
    while (g_atexit_count > 0) {
        g_atexit_fns[--g_atexit_count]();
    }
    fflush(stdout);
    fflush(stderr);
    _exit(status);
}

void abort(void) {
    fprintf(stderr, "abort()\n");
    _exit(134);
}

extern int main(int argc, char **argv);

void dg_crt_start(uint64_t *sp) {
    int argc = 0;
    char **argv = NULL;
    static char *fallback_argv[2] = { "doom", NULL };

    if (sp != NULL) {
        uint64_t raw_argc = sp[0];
        if (raw_argc <= 64UL) {
            argc = (int)raw_argc;
            argv = (char **)&sp[1];
        }
    }
    if (argc <= 0 || argv == NULL || argv[0] == NULL) {
        argc = 1;
        argv = fallback_argv;
    }

    int rc = main(argc, argv);
    exit(rc);
}

__asm__(
    ".section .text._start, \"ax\"\n"
    ".globl _start\n"
    "_start:\n"
    "  xor %rbp, %rbp\n"
    "  mov %rsp, %rdi\n"
    "  and $-16, %rsp\n"
    "  call dg_crt_start\n"
    "1: jmp 1b\n"
);
