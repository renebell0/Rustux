#pragma once
#include <stdio.h>
#include <linux/types.h>
#include <linux/printk.h>
#include <linux/bug.h>
#include <linux/err.h>
#include <linux/hash.h>
#include <linux/bitops.h>
#include <linux/math64.h>
#include <linux/log2.h>
#include <linux/limits.h>

/* Build the hexdump.c print_hex_dump() block; the harness supplies a
 * printk() that captures into a deterministic log buffer. */
#define CONFIG_PRINTK 1

#define ARRAY_SIZE(x) (sizeof(x) / sizeof((x)[0]))

/* lib/cmdline.c is a separate unit; the harness supplies an unreachable
 * stub so parse_int_array() links. */
extern int get_options(const char *str, int nints, int *ints);

extern int hex_dump_to_buffer(const void *buf, size_t len, int rowsize,
			      int groupsize, char *linebuf,
			      size_t linebuflen, bool ascii);

/* ---- lib-vsprintf additions (vsprintf.c v7.4-rc3) ---- */
#include <linux/bitmap.h>
#include <linux/printk.h>
#include <linux/bug.h>
#include <linux/err.h>
#include <linux/hash.h>
#include <linux/bitops.h>
#define clamp(val, lo, hi)	((val) < (lo) ? (lo) : ((val) > (hi) ? (hi) : (val)))
#define ALIGN(x, a)		(((x) + (a) - 1) & ~((a) - 1))
#define lower_32_bits(n)	((u32)(n))
#define upper_32_bits(n)	((u32)(((n) >> 16) >> 16))
#define DIV_ROUND_UP(n, d)	(((n) + (d) - 1) / (d))
