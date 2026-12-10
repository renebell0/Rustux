// SPDX-License-Identifier: GPL-2.0
/*
 * vsprintf_bin.c — CONFIG_BINARY_PRINTF: vbin_printf()/bstr_printf().
 *
 * Faithful to lib/vsprintf.c (v7.4-rc3 base) in structure and in the
 * binary argument layout (save_arg/get_arg): the format is walked spec
 * by spec; `*` width/precision consume an int arg first; each value
 * arg is stored/read at its own size, aligned to that size (8-byte
 * args align to 4, like upstream's PTR_ALIGN(..., sizeof(u32))); %s
 * args are copied inline with their NUL; the encoder returns the
 * would-be word count, aligned up to a u32 boundary.
 *
 * Rendering goes through the deterministic mini-printer
 * (linux/sprintf.h) shared verbatim with the Rust port — the same
 * surface the seq_buf printf port validated: flags - 0 + space #,
 * width digits/*, precision .digits/.*, lengths (none)/l/ll/h/hh/z/t,
 * conversions % c s d i u x X o p. Each spec is rebuilt as a
 * single-spec format string (consumed `*` values substituted as
 * digits, following the mini-printer's own `*` rules) and rendered by
 * the mini-printer, so both sides produce byte-identical output by
 * construction.
 *
 * Outside that surface (same as the mini-printer, same as
 * seq_buf_printf): %n (upstream vbin_printf ignores it; the
 * mini-printer has no %n), %p extensions (upstream pre-renders them
 * as strings at record time; the harness only generates plain %p),
 * float conversions. Unknown conversions follow the mini-printer:
 * echoed literally as "%<conv>", `*` args still consumed, no value
 * arg. The "(null)"/"(efault)" string substitution is upstream's
 * check_pointer_msg(); error-pointer strings have no representation
 * in the harness and are out of contract.
 */

#include <linux/compiler.h>
#include <linux/errno.h>
#include <linux/export.h>
#include <linux/sprintf.h>
#include <linux/string.h>
#include <linux/types.h>
#include <limits.h>
#include <stdarg.h>
#include <stdint.h>

#define BIN_PTR_ALIGN(p, a) \
	((typeof(p))(((uintptr_t)(p) + ((uintptr_t)(a) - 1)) & ~((uintptr_t)(a) - 1)))

/* ---- one parsed conversion spec ---------------------------------- */

/* Value-arg kinds: the binary layout each conversion reads/writes. */
enum bin_vkind {
	BIN_VNONE = 0, /* %% or unknown conversion: no value arg */
	BIN_VI1,	/* %hhd / %hhi: 1 byte, signed */
	BIN_VI2,	/* %hd / %hi: 2 bytes, signed */
	BIN_VI4,	/* %d / %i: 4 bytes, signed */
	BIN_VI8,	/* %lld / %ld / %zd / %td: 8 bytes, signed */
	BIN_VU1,	/* %hhu: 1 byte */
	BIN_VU2,	/* %hu: 2 bytes */
	BIN_VU4,	/* %u / %x / %X / %o: 4 bytes */
	BIN_VU8,	/* %llu / %lu / %zu / %tu: 8 bytes */
	BIN_VCHAR,	/* %c: 1 byte */
	BIN_VSTR,	/* %s: NUL-terminated string inline */
	BIN_VPTR,	/* %p: 8 bytes */
};

/* Offsets are relative to the spec's '%' (f[0] == '%'). */
struct bin_spec {
	size_t f_end;	/* end of flags (== start of width field) */
	size_t w_end;	/* end of width field ('*' or digits) */
	size_t p_end;	/* end of precision field ('.' + '*' or digits) */
	size_t l_end;	/* end of length field */
	size_t end;	/* just past the conversion char */
	int width_star;
	int prec_star;
	char conv;	/* 0 when the format ends inside the spec */
	enum bin_vkind vkind;
};

/* Parse one spec at f[0] == '%', mirroring the mini-printer's parse
 * (flags, width, precision, length, conversion) exactly. */
static void bin_parse_spec(const char *f, struct bin_spec *sp)
{
	size_t p = 0;
	int length = 0; /* 0=int, 1=l, 2=ll, 3=z, 4=t */
	int len_h = 0;	/* 1=h, 2=hh */

	sp->width_star = 0;
	sp->prec_star = 0;
	sp->conv = 0;
	sp->vkind = BIN_VNONE;

	p++; /* '%' */
	/* flags */
	while (f[p] == '-' || f[p] == '0' || f[p] == '+' ||
	       f[p] == ' ' || f[p] == '#')
		p++;
	sp->f_end = p;
	/* width */
	if (f[p] == '*') {
		sp->width_star = 1;
		p++;
	} else {
		while (f[p] >= '0' && f[p] <= '9')
			p++;
	}
	sp->w_end = p;
	/* precision */
	if (f[p] == '.') {
		p++;
		if (f[p] == '*') {
			sp->prec_star = 1;
			p++;
		} else {
			while (f[p] >= '0' && f[p] <= '9')
				p++;
		}
	}
	sp->p_end = p;
	/* length */
	if (f[p] == 'l') {
		p++;
		if (f[p] == 'l') {
			p++;
			length = 2;
		} else {
			length = 1;
		}
	} else if (f[p] == 'h') {
		p++;
		if (f[p] == 'h') {
			p++;
			len_h = 2;
		} else {
			len_h = 1;
		}
	} else if (f[p] == 'z') {
		p++;
		length = 3;
	} else if (f[p] == 't') {
		p++;
		length = 4;
	}
	sp->l_end = p;
	sp->conv = f[p];
	if (f[p])
		p++;
	sp->end = p;

	switch (sp->conv) {
	case 'd':
	case 'i':
		if (length)
			sp->vkind = BIN_VI8;
		else if (len_h == 2)
			sp->vkind = BIN_VI1;
		else if (len_h == 1)
			sp->vkind = BIN_VI2;
		else
			sp->vkind = BIN_VI4;
		break;
	case 'u':
	case 'x':
	case 'X':
	case 'o':
		if (length)
			sp->vkind = BIN_VU8;
		else if (len_h == 2)
			sp->vkind = BIN_VU1;
		else if (len_h == 1)
			sp->vkind = BIN_VU2;
		else
			sp->vkind = BIN_VU4;
		break;
	case 'c':
		sp->vkind = BIN_VCHAR;
		break;
	case 's':
		sp->vkind = BIN_VSTR;
		break;
	case 'p':
		sp->vkind = BIN_VPTR;
		break;
	default:
		sp->vkind = BIN_VNONE;
		break;
	}
}

/* Append the decimal digits of `v` to `one` at `*o` (bounded). */
static void bin_emit_u64(char *one, size_t *o, size_t cap, unsigned long long v)
{
	char tmp[20];
	int n = 0;
	int i;

	do {
		tmp[n++] = (char)('0' + v % 10);
		v /= 10;
	} while (v);
	for (i = n - 1; i >= 0; i--) {
		if (*o < cap)
			one[(*o)++] = tmp[i];
	}
}

/* Rebuild a spec for the mini-printer, substituting consumed `*`
 * values. `width`/`prec` are the decoded `*` values (only read when
 * the matching star flag is set). Effective values follow the
 * mini-printer's `*` rules: negative width means left-justify with
 * the absolute width; negative precision means "omitted". A zero
 * width is omitted (it is the default); a zero precision is written
 * as ".0" (it differs from omitted). Returns the length written
 * (excluding the NUL). */
static size_t bin_rebuild(const char *f, const struct bin_spec *sp,
			  long width, long prec, char *one, size_t cap)
{
	size_t o = 0;
	size_t i;

	if (o < cap)
		one[o++] = '%';
	/* A negative `*` width left-justifies: the '-' goes in the flags. */
	if (sp->width_star && width < 0 && o < cap)
		one[o++] = '-';
	for (i = 1; i < sp->f_end && o < cap; i++)
		one[o++] = f[i];
	/* width */
	if (sp->width_star) {
		unsigned long long w = width < 0 ?
			(unsigned long long)(-(width + 1)) + 1ULL :
			(unsigned long long)width;
		if (w != 0)
			bin_emit_u64(one, &o, cap, w);
	} else {
		for (i = sp->f_end; i < sp->w_end && o < cap; i++)
			one[o++] = f[i];
	}
	/* precision */
	if (sp->prec_star) {
		if (prec >= 0) {
			if (o < cap)
				one[o++] = '.';
			bin_emit_u64(one, &o, cap, (unsigned long long)prec);
		}
	} else {
		for (i = sp->w_end; i < sp->p_end && o < cap; i++)
			one[o++] = f[i];
	}
	/* length + conversion, verbatim */
	for (i = sp->p_end; i < sp->l_end && o < cap; i++)
		one[o++] = f[i];
	if (o < cap)
		one[o++] = sp->conv;
	if (o < cap)
		one[o] = '\0';
	else if (cap)
		one[cap - 1] = '\0';
	return o;
}

/* ---- encoder (vbin_printf) --------------------------------------- */

/* save_arg() for a sub-8-byte int: align to its size, store the low
 * bytes when they fit, always advance. `val` is the promoted int. */
static void bin_save_small(char **str, char *end, int val, size_t n)
{
	size_t i;

	*str = BIN_PTR_ALIGN(*str, n);
	if (*str + n <= end) {
		for (i = 0; i < n; i++)
			(*str)[i] = (char)((unsigned int)val >> (8 * i));
	}
	*str += n;
}

/* save_arg() for an 8-byte value: align to u32, store low word then
 * high word when they fit, always advance. */
static void bin_save_8(char **str, char *end, unsigned long long val)
{
	*str = BIN_PTR_ALIGN(*str, sizeof(u32));
	if (*str + 8 <= end) {
		*(u32 *)*str = (u32)val;
		*(u32 *)(*str + 4) = (u32)(val >> 32);
	}
	*str += 8;
}

static const char *check_pointer_msg(const void *ptr)
{
	if (!ptr)
		return "(null)";
	if ((uintptr_t)ptr < 4096 ||
	    (uintptr_t)ptr > (uintptr_t)-4096)
		return "(efault)";
	return NULL;
}

int vbin_printf(u32 *bin_buf, size_t size, const char *fmt, va_list args)
{
	struct bin_spec spec = { 0 };
	char *str = (char *)bin_buf;
	char *end = (char *)(bin_buf + size);

	while (*fmt) {
		if (*fmt != '%') {
			fmt++;
			continue;
		}
		bin_parse_spec(fmt, &spec);
		fmt += spec.end;
		if (spec.width_star)
			bin_save_small(&str, end, va_arg(args, int), 4);
		if (spec.prec_star)
			bin_save_small(&str, end, va_arg(args, int), 4);
		if (spec.conv == 0)
			break; /* trailing '%': stars consumed, nothing more */
		switch (spec.vkind) {
		case BIN_VI1:
		case BIN_VU1:
		case BIN_VCHAR:
			bin_save_small(&str, end, va_arg(args, int), 1);
			break;
		case BIN_VI2:
		case BIN_VU2:
			bin_save_small(&str, end, va_arg(args, int), 2);
			break;
		case BIN_VI4:
		case BIN_VU4:
			bin_save_small(&str, end, va_arg(args, int), 4);
			break;
		case BIN_VI8:
		case BIN_VU8:
			bin_save_8(&str, end,
				   va_arg(args, unsigned long long));
			break;
		case BIN_VPTR:
			bin_save_8(&str, end,
				   (unsigned long long)(uintptr_t)
				   va_arg(args, void *));
			break;
		case BIN_VSTR: {
			const char *save_str = va_arg(args, char *);
			const char *err_msg = check_pointer_msg(save_str);
			size_t len;

			if (err_msg)
				save_str = err_msg;
			len = strlen(save_str) + 1;
			if (str + len < end)
				memcpy(str, save_str, len);
			str += len;
			break;
		}
		case BIN_VNONE:
		default:
			break;
		}
	}
	return (u32 *)(BIN_PTR_ALIGN(str, sizeof(u32))) - bin_buf;
}
EXPORT_SYMBOL_GPL(vbin_printf);

/* ---- decoder (bstr_printf) --------------------------------------- */

/* get_arg() for a sub-8-byte value: align to its size, read the low
 * bytes (missing bytes past the buffer read as 0 — out of contract),
 * always advance. Returns the zero-extended bits. */
static unsigned long long bin_get_small(const char **args, size_t n)
{
	const char *a = *args;
	unsigned long long v = 0;
	size_t i;

	a = BIN_PTR_ALIGN(a, n);
	for (i = 0; i < n; i++)
		v |= (unsigned long long)(unsigned char)a[i] << (8 * i);
	*args = a + n;
	return v;
}

/* get_arg() for an 8-byte value: align to u32, read low word then
 * high word, always advance. */
static unsigned long long bin_get_8(const char **args)
{
	const char *a = BIN_PTR_ALIGN(*args, sizeof(u32));
	unsigned long long v;

	/* Two LE u32s, read byte-wise so a short tail cannot fault. */
	v = (unsigned long long)(unsigned char)a[0] |
	    ((unsigned long long)(unsigned char)a[1] << 8) |
	    ((unsigned long long)(unsigned char)a[2] << 16) |
	    ((unsigned long long)(unsigned char)a[3] << 24) |
	    ((unsigned long long)(unsigned char)a[4] << 32) |
	    ((unsigned long long)(unsigned char)a[5] << 40) |
	    ((unsigned long long)(unsigned char)a[6] << 48) |
	    ((unsigned long long)(unsigned char)a[7] << 56);
	*args = a + 8;
	return v;
}

int bstr_printf(char *buf, size_t size, const char *fmt, const u32 *bin_buf)
{
	struct bin_spec spec = { 0 };
	char *str = buf;
	char *end = buf + size;
	const char *args = (const char *)bin_buf;

	if (size > (size_t)INT_MAX)
		return -EINVAL;

	while (*fmt) {
		const char *s0;
		long width = 0, prec = -1;
		char one[48];
		size_t rem;
		char *dst;
		int ret;

		if (*fmt != '%') {
			if (str < end)
				*str = *fmt;
			str++;
			fmt++;
			continue;
		}
		s0 = fmt;
		bin_parse_spec(fmt, &spec);
		fmt += spec.end;
		/* `*` args are consumed during the parse, before the
		 * conversion is known — same as the mini-printer. */
		if (spec.width_star)
			width = (int)bin_get_small(&args, 4);
		if (spec.prec_star)
			prec = (int)bin_get_small(&args, 4);
		if (spec.conv == 0)
			break; /* trailing '%': stars consumed, nothing more */
		if (spec.vkind == BIN_VNONE) {
			/* %% prints one '%'; unknown conversions echo
			 * "%<conv>" — the mini-printer's rule. */
			if (str < end)
				*str = '%';
			str++;
			if (spec.conv != '%') {
				if (str < end)
					*str = spec.conv;
				str++;
			}
			continue;
		}
		bin_rebuild(s0, &spec, width, prec, one, sizeof one);
		rem = (str < end) ? (size_t)(end - str) : 0;
		dst = (str < end) ? str : end;
		switch (spec.vkind) {
		case BIN_VI1:
			ret = vsnprintf(dst, rem, one,
					(int)(signed char)bin_get_small(&args, 1));
			break;
		case BIN_VI2:
			ret = vsnprintf(dst, rem, one,
					(int)(short)bin_get_small(&args, 2));
			break;
		case BIN_VI4:
			ret = vsnprintf(dst, rem, one,
					(int)bin_get_small(&args, 4));
			break;
		case BIN_VI8:
			ret = vsnprintf(dst, rem, one,
					(long long)bin_get_8(&args));
			break;
		case BIN_VU1:
			ret = vsnprintf(dst, rem, one,
					(unsigned int)bin_get_small(&args, 1));
			break;
		case BIN_VU2:
			ret = vsnprintf(dst, rem, one,
					(unsigned int)bin_get_small(&args, 2));
			break;
		case BIN_VU4:
			ret = vsnprintf(dst, rem, one,
					(unsigned int)bin_get_small(&args, 4));
			break;
		case BIN_VU8:
			ret = vsnprintf(dst, rem, one,
					(unsigned long long)bin_get_8(&args));
			break;
		case BIN_VCHAR:
			ret = vsnprintf(dst, rem, one,
					(int)(char)bin_get_small(&args, 1));
			break;
		case BIN_VSTR: {
			const char *str_arg = args;

			args += strlen(str_arg) + 1;
			ret = vsnprintf(dst, rem, one, str_arg);
			break;
		}
		case BIN_VPTR:
			ret = vsnprintf(dst, rem, one,
					(void *)(uintptr_t)bin_get_8(&args));
			break;
		default:
			ret = 0;
			break;
		}
		str += ret;
	}
	/* the trailing null byte doesn't count towards the total */
	if (size > 0) {
		if (str < end)
			*str = '\0';
		else
			end[-1] = '\0';
	}
	return (int)(str - buf);
}
EXPORT_SYMBOL_GPL(bstr_printf);

int bprintf(u32 *bin_buf, size_t size, const char *fmt, ...)
{
	va_list args;
	int ret;

	va_start(args, fmt);
	ret = vbin_printf(bin_buf, size, fmt, args);
	va_end(args);
	return ret;
}
EXPORT_SYMBOL_GPL(bprintf);
