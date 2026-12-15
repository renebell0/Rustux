/* vsprintf-bitmap.h — shared declarations for vsprintf-bitmap.c.
 *
 * struct printf_spec and the number() flags are verbatim from
 * lib/vsprintf.c v7.4-rc3, lines 425-456.  bitmap_string() /
 * bitmap_list_string() are the %*pb / %*pbl formatters (vsprintf.c
 * 1224-1295); their `static` is dropped in vsprintf-bitmap.c so the
 * harness kasprintf() in shims.c can call them (linkage only). */
#ifndef _BITMAP_STR_VSPRINTF_BITMAP_H
#define _BITMAP_STR_VSPRINTF_BITMAP_H

#define SIGN	1		/* unsigned/signed */
#define LEFT	2		/* left justified */
#define PLUS	4		/* show plus */
#define SPACE	8		/* space if plus */
#define ZEROPAD	16		/* pad with zero, must be 16 == '0' - ' ' */
#define SMALL	32		/* use lowercase in hex (must be 32 == 0x20) */
#define SPECIAL	64		/* prefix hex with "0x", octal with "0" */

struct printf_spec {
	unsigned char	flags;		/* flags to number() */
	unsigned char	base;		/* number base, 8, 10 or 16 only */
	short		precision;	/* # of digits/chars */
	int		field_width;	/* width of output field */
} __packed;

char *bitmap_string(char *buf, char *end, const unsigned long *bitmap,
		    struct printf_spec spec, const char *fmt);
char *bitmap_list_string(char *buf, char *end, const unsigned long *bitmap,
			 struct printf_spec spec, const char *fmt);

#endif /* _BITMAP_STR_VSPRINTF_BITMAP_H */
