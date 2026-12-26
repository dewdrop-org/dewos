#ifndef _DG_DEWOS_ASSERT_H
#define _DG_DEWOS_ASSERT_H

void dg_assert_fail(const char *expr, const char *file, int line);

#ifdef NDEBUG
#define assert(expr) ((void)0)
#else
#define assert(expr) ((expr) ? (void)0 : dg_assert_fail(#expr, __FILE__, __LINE__))
#endif

#endif
