#ifndef _DG_DEWOS_STRINGS_H
#define _DG_DEWOS_STRINGS_H

#include <stddef.h>
#include <string.h>

static inline void bzero(void *s, size_t n) {
    memset(s, 0, n);
}

static inline void bcopy(const void *src, void *dst, size_t n) {
    memmove(dst, src, n);
}

#endif
