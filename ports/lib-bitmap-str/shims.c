/* shims.c — leaf helpers the bitmap-str unit needs, plus harness glue.
 *
 * Every function in sections 1-4 is VERBATIM upstream code (tag v7.4-rc3,
 * single files fetched from kernel.org; the full tree was NOT cloned):
 *   1. hex_asc[] / hex_asc_upper[] / hex_to_bin() — lib/hexdump.c:15,17,47-54
 *   2. strncasecmp() / strnchrnul() — lib/string.c:41-63,349-355
 *   3. memory_read_from_buffer() — fs/libfs.c:1186-1201
 *   4. memdup_user_nul() — mm/util.c:299-314 (allocator call adapted: the
 *      harness kmalloc stands in for kmem_buckets_alloc_track_caller;
 *      same NULL -> -ENOMEM contract, and copy_from_user never faults
 *      under the linux/uaccess.h shim)
 * Section 5, kasprintf(), is harness glue written for this port: it
 * implements exactly the two formats bitmap_print_to_buf() uses
 * ("%*pb\n", "%*pbl\n") by dispatching to the verbatim %*pb/%*pbl
 * formatters in vsprintf-bitmap.c.  The digit logic is upstream's; only
 * the format-string dispatch is new.  kasprintf() measures first with
 * buf == end (all stores in the formatters are `if (buf < end)`-guarded
 * and number() formats into its own tmp[]), then fills a malloc'd buffer.
 */
#include <stdint.h>
#include <stddef.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdlib.h>
#include <string.h>
#include <sys/types.h>
#include <linux/types.h>
#include <linux/ctype.h>
#include <linux/err.h>
#include <linux/errno.h>
#include <linux/hex.h>
#include <linux/slab.h>
#include <linux/string.h>
#include <linux/uaccess.h>
#include "vsprintf-bitmap.h"

/* ---- 1. lib/hexdump.c ---- */

const char hex_asc[] = "0123456789abcdef";
const char hex_asc_upper[] = "0123456789ABCDEF";

int hex_to_bin(unsigned char ch)
{
	unsigned char cu = ch & 0xdf;
	return -1 +
		((ch - '0' +  1) & (unsigned)((ch - '9' - 1) & ('0' - 1 - ch)) >> 8) +
		((cu - 'A' + 11) & (unsigned)((cu - 'F' - 1) & ('A' - 1 - cu)) >> 8);
}

/* ---- 2. lib/string.c ---- */

int strncasecmp(const char *s1, const char *s2, size_t len)
{
	/* Yes, Virginia, it had better be unsigned */
	unsigned char c1, c2;

	if (!len)
		return 0;

	do {
		c1 = *s1++;
		c2 = *s2++;
		if (!c1 || !c2)
			break;
		if (c1 == c2)
			continue;
		c1 = tolower(c1);
		c2 = tolower(c2);
		if (c1 != c2)
			break;
	} while (--len);
	return (int)c1 - (int)c2;
}

char *strnchrnul(const char *s, size_t count, int c)
{
	while (count-- && *s && *s != (char)c)
		s++;
	return (char *)s;
}

/* ---- 3. fs/libfs.c ---- */

ssize_t memory_read_from_buffer(void *to, size_t count, loff_t *ppos,
				const void *from, size_t available)
{
	loff_t pos = *ppos;

	if (pos < 0)
		return -EINVAL;
	if (pos >= available)
		return 0;
	if (count > available - pos)
		count = available - pos;
	memcpy(to, from + pos, count);
	*ppos = pos + count;

	return count;
}

/* ---- 4. mm/util.c ---- */

void *memdup_user_nul(const void __user *src, size_t len)
{
	char *p;

	/* Harness: kmalloc stands in for kmem_buckets_alloc_track_caller
	 * (user_buckets, len + 1, GFP_USER | __GFP_NOWARN). */
	p = kmalloc(len + 1, GFP_KERNEL);
	if (!p)
		return ERR_PTR(-ENOMEM);

	if (copy_from_user(p, src, len)) {
		kfree(p);
		return ERR_PTR(-EFAULT);
	}
	p[len] = '\0';

	return p;
}

/* ---- 5. kasprintf() glue (see header comment) ---- */

char *kasprintf(gfp_t gfp, const char *fmt, ...)
{
	va_list ap;
	int width;
	const unsigned long *bitmap;
	bool list = false;
	struct printf_spec spec;
	char probe;
	char *out, *p;
	size_t len;

	(void)gfp;
	/* Only the two formats bitmap_print_to_buf() uses occur here. */
	if (fmt[0] != '%' || fmt[1] != '*' || fmt[2] != 'p' || fmt[3] != 'b')
		return NULL;
	if (fmt[4] == 'l') {
		list = true;
		if (fmt[5] != '\n' || fmt[6] != '\0')
			return NULL;
	} else if (fmt[4] != '\n' || fmt[5] != '\0') {
		return NULL;
	}

	va_start(ap, fmt);
	width = va_arg(ap, int);
	bitmap = va_arg(ap, const unsigned long *);
	va_end(ap);

	spec = (struct printf_spec){ .field_width = width };
	if (list)
		len = (size_t)(bitmap_list_string(&probe, &probe, bitmap, spec, fmt) - &probe);
	else
		len = (size_t)(bitmap_string(&probe, &probe, bitmap, spec, fmt) - &probe);

	out = malloc(len + 2); /* formatted text + '\n' + NUL */
	if (!out)
		return NULL;
	if (list)
		p = bitmap_list_string(out, out + len, bitmap, spec, fmt);
	else
		p = bitmap_string(out, out + len, bitmap, spec, fmt);
	*p++ = '\n';
	*p = '\0';
	return out;
}
