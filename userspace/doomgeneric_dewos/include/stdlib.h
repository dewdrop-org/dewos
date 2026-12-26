#ifndef _DG_DEWOS_STDLIB_H
#define _DG_DEWOS_STDLIB_H

#include <stddef.h>

#define EXIT_SUCCESS 0
#define EXIT_FAILURE 1
#define RAND_MAX     2147483647

void *malloc(size_t size);
void *calloc(size_t nmemb, size_t size);
void *realloc(void *ptr, size_t size);
void free(void *ptr);

void exit(int status);
void _Exit(int status);
void abort(void);
int atexit(void (*func)(void));

int atoi(const char *nptr);
long atol(const char *nptr);
double atof(const char *nptr);
long strtol(const char *nptr, char **endptr, int base);
unsigned long strtoul(const char *nptr, char **endptr, int base);
long long strtoll(const char *nptr, char **endptr, int base);
double strtod(const char *nptr, char **endptr);

int abs(int x);
long labs(long x);
void qsort(void *base, size_t nmemb, size_t size,
           int (*compar)(const void *, const void *));

char *getenv(const char *name);
int system(const char *command);
int rand(void);
void srand(unsigned int seed);

#endif
