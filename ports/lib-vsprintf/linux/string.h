#pragma once
/* Userspace <linux/string.h>: libc string ops plus the prototypes for the
 * helpers that live in lib/string.c / lib/string_helpers.c. */
#include <string.h>
#include <strings.h>
#include <linux/types.h>

/* glibc's <string.h> pulls in <endian.h>, which defines BOTH
 * __LITTLE_ENDIAN and __BIG_ENDIAN as numeric constants. The real
 * kernel's <uapi/linux/byteorder/little_endian.h> defines only
 * __LITTLE_ENDIAN, so `#ifdef __BIG_ENDIAN` is false there. Undefine
 * it here so lib/vsprintf.c ip4_string treats %pI4h as little-endian
 * (same as %pI4l) on this host, as the kernel does; without this the
 * C reference printed %pI4h like %pI4n. <endian.h> is include-guarded,
 * so no later header redefines it. */
#undef __BIG_ENDIAN

extern char *skip_spaces(const char *);
extern char *strim(char *);

extern bool sysfs_streq(const char *s1, const char *s2);
extern int match_string(const char * const *array, size_t n,
			const char *string);
extern int __sysfs_match_string(const char * const *array, size_t n,
				const char *s);
#define sysfs_match_string(_a, _s) __sysfs_match_string(_a, ARRAY_SIZE(_a))

extern char *strreplace(char *str, char old, char new);
extern void memcpy_and_pad(void *dest, size_t dest_len, const void *src,
			   size_t count, int pad);
