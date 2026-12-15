#pragma once
/* <linux/string.h> for the bitmap-str port: libc string prototypes plus
 * the upstream lib/string.c helpers this port defines in shims.c.
 *
 * The strncasecmp/strnchrnul declarations are hidden-visibility (same
 * discipline as ports/lib-string): glibc defines strncasecmp with
 * different NUL/fold order, so references inside original.so must bind
 * to our verbatim upstream copies in shims.c, never to libc's.  The
 * definitions in shims.c follow these declarations and inherit the
 * hidden visibility.
 *
 * memdup_user_nul is declared in upstream include/linux/string.h
 * (v7.4-rc3, lines 18-20); the definition in shims.c is the verbatim
 * mm/util.c body over the harness copy_from_user (never faults). */
#include <linux/types.h>

void *memset(void *s, int c, size_t n);
void *memcpy(void *dest, const void *src, size_t n);
void *memmove(void *dest, const void *src, size_t n);
int memcmp(const void *s1, const void *s2, size_t n);
size_t strlen(const char *s);
size_t strnlen(const char *s, size_t n);

#pragma GCC visibility push(hidden)
int strncasecmp(const char *s1, const char *s2, size_t len);
char *strnchrnul(const char *s, size_t count, int c);
#pragma GCC visibility pop

extern void *memdup_user_nul(const void __user *src, size_t);
