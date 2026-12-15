/* Scalar wrappers around lib/bitmap-str.c (v7.4-rc3), so the standard
 * scalar bridge can drive it.
 *
 * The bridge cannot take pointer or string arguments, so every wrapper
 * takes scalars and rebuilds its inputs deterministically from a seed,
 * exactly like ports/lib-bitmap and ports/lib-strtox-helpers:
 *   - sbuf[] holds the input string.  The whole 256-byte buffer is filled
 *     from the seeded xorshift64 first, then the generated string is
 *     written at [0..len) with a NUL at len — so bytes past the NUL (which
 *     memdup_user_nul copies when ulen > len) are deterministic too.
 *   - Curated boundary strings are selected when seed % 8 == 0 (the
 *     record corpus then hits every curated case many times over);
 *     otherwise the string is assembled from a seeded pool.
 *   - nmaskbits comes from a 17-entry table (0..1024: every word/chunk
 *     residue that matters, incl. 33/65 for the partial top chunk).
 *   - buflen/ulen/off/count are mapped from scalars onto boundary sets
 *     (0, 1, len/2, len, len+1, 8, 64, UINT_MAX, negatives for off).
 *   - dst is always junk-filled (0xA5) first, so untouched-tail behavior
 *     is observable; every wrapper returns one FNV-1a digest over the
 *     return code plus the whole observable output (dst words, or the
 *     bytes written to obuf), so the diff sees everything.
 *
 * Contract (same as upstream): nmaskbits >= 0; the parse input buffer is
 * NUL-terminated within SBUF bytes; the _user ulen never exceeds the
 * buffer.  Negative nmaskbits is out of contract (upstream's chunk math
 * is only defined for nbits >= 0).
 */
#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include <linux/types.h>
#include <linux/bitmap.h>
#include <linux/bitmap-str.h>
#include <linux/errno.h>
#include <linux/string.h>
#include <linux/device.h>
#include <linux/random.h>

#define SBUF 256	/* input string buffer: body + forced NUL */
#define NW 16		/* unsigned longs per bitmap = 1024 bits */
#define OUTBUF 4096	/* print output buffer; count is capped here */

static char sbuf[SBUF] __aligned(16);
static unsigned long dst[NW];
static char obuf[OUTBUF];

/* Harness backing for bitmap.c/find_bit.c (same as ports/lib-bitmap
 * wrappers.c): devm action log + xorshift state for find_random_bit. */
u64 __harness_rand_state;
struct devm_action __harness_devm_actions[DEVM_MAX_ACTIONS];
int __harness_devm_nactions;

static uint64_t rng_state;
static uint64_t xs64(void)
{
	uint64_t x = rng_state;
	x ^= x >> 12; x ^= x << 25; x ^= x >> 27;
	rng_state = x;
	return x * 2685821657736338717ULL;
}

static uint64_t uabs64(int64_t v)
{
	return v < 0 ? 0ULL - (uint64_t)v : (uint64_t)v;
}

/* ---- exports ---- */
static uint64_t pack_parse(int ret)
{
	uint64_t h = 14695981039346656037ULL;
	uint32_t r = (uint32_t)ret;
	size_t i;

	h ^= (uint8_t)(r & 0xff); h *= 1099511628211ULL;
	h ^= (uint8_t)((r >> 8) & 0xff); h *= 1099511628211ULL;
	h ^= (uint8_t)((r >> 16) & 0xff); h *= 1099511628211ULL;
	h ^= (uint8_t)((r >> 24) & 0xff); h *= 1099511628211ULL;
	for (i = 0; i < NW; i++) {
		uint64_t w = dst[i];
		int k;
		for (k = 0; k < 8; k++) {
			h ^= (uint8_t)((w >> (8 * k)) & 0xff);
			h *= 1099511628211ULL;
		}
	}
	return h;
}

/* FNV over the return code plus exactly the bytes written to obuf. */
static uint64_t pack_print(int ret)
{
	uint64_t h = 14695981039346656037ULL;
	uint64_t r = (uint64_t)(int64_t)ret;
	size_t i;
	int k;

	for (k = 0; k < 8; k++) {
		h ^= (uint8_t)((r >> (8 * k)) & 0xff);
		h *= 1099511628211ULL;
	}
	if (ret > 0) {
		for (i = 0; i < (size_t)ret; i++) {
			h ^= (uint8_t)obuf[i];
			h *= 1099511628211ULL;
		}
	}
	return h;
}

/* Deterministic junk fill of the whole input buffer from the seed. */
static void fill_raw(uint64_t seed)
{
	size_t i;

	rng_state = seed | 1;
	for (i = 0; i < SBUF; i++)
		sbuf[i] = (char)(xs64() & 0xff);
}

/* ---- input-string generators ---- */

/* Curated bitmap_parse() boundary strings. */
static const char *const hex_cases[] = {
	"", ",", ",,", "1,,5", ",44", "f", "F", "ff", "FF", "0", "00",
	"00000000", "ffffffff", "FFFFFFFF", "fffffffff",
	"1,00000000", "00000000,00000000", "00000000,00000001",
	"  f  ", "\tf\n", "f\nff", "f\n", "\n", " ", "  ",
	"g", "fg", "gf", "0x10", "0xg", "f-z", "1,2,3",
	"deadBEEF", "DeAdBeEf,01234567",
	"00000001,00000000,00000000,00000000",
	"ffffffff,ffffffff,ffffffff,ffffffff",
	"100000000",
	"00000000,00000000,00000000,00000000,00000000,00000000,00000000,00000000",
	"a,b,c", "12 34", "12\t34", "12\r34", "12\v34", "12\f34",
	"f,", ",f", "f,,", ",,f,,",
	"\x80\xff", "f\x80",
	"f\xa0" "f", "f\xa0", "\xa0" "f",
};
#define NHEX (sizeof(hex_cases) / sizeof(hex_cases[0]))

/* Random hex-parse alphabet: digits, separators, whitespace, junk.
 * 0xa0 is in here on purpose: the kernel _ctype table marks it _S, so
 * kernel isspace(0xa0) is true (klib::string documents the same set). */
static const char hex_pool[] =
	"0123456789abcdefABCDEF, \t\n\r\x0b\x0cgGz-.:x;\x80\xff\xa0";

static size_t mkhex(uint64_t seed)
{
	size_t len, i;

	fill_raw(seed);
	if ((seed % 8) == 0) {
		const char *s = hex_cases[seed % NHEX];

		len = strlen(s);
		memcpy(sbuf, s, len);
		sbuf[len] = '\0';
		return len;
	}
	len = (size_t)(xs64() % 65);
	for (i = 0; i < len; i++)
		sbuf[i] = hex_pool[xs64() % (sizeof(hex_pool) - 1)];
	sbuf[len] = '\0';
	return len;
}

/* Curated bitmap_parselist() boundary strings. */
static const char *const list_cases[] = {
	"", " ", ",", ",,", "\n", "0", "1", "0-0", "0-1", "0-7", "0-1023",
	"0-1023:2/256", "0-1023:1/1", "0-5:0/3", "0-5:6/3", "0-5:3/3",
	"5-3", "3-3", "N", "0-N", "N-N", "N-0", "0-5,8,10-12",
	"all", "ALL", "All", "aLl", "all:1/2", "all:2/4", "all,", "all ",
	"allx", "all:", "all:1", "all:1/", "all:1/2x",
	"0-99999999999999999999999", "4294967295", "4294967296", "2147483647",
	"0-4294967295", "0-4294967296",
	"0-5:", "0-5/", "0-5:/", "0-5:1", "0-5:1/", "0-5:/2", "0-5:1/2/3",
	"-5", "5-", "5--7", "5-7-9", "5 - 7", "5- 7", "5 -7",
	"0-5 : 1 / 2", "0-5: 1/2", "0-5 :1/2",
	"0,1,2,3,4,5,6,7,8,9,10", "1023", "1024", "0-1024",
	"00", "007", "0-007", "  0  ,  1  ", "\t0\t,\t1\t",
	"0\n1", "0\n", "0-1\n5", "0-1,",
	"x", "0-x", "0-5x", "0-5:1/2x", "n", "0-n", "0-Nx",
	"0-5:2/0", "0-5:0/0", "5:2/3", "5,6:1/2",
	"18446744073709551615", "18446744073709551616",
	"0-100000000000000000000000000",
	"1-2:3/4,5-6:7/8,9",
	"0-3, 5, 7-9, 11-13:2/3",
	"0\xa0" "1", "0-3\xa0" ",8",
};
#define NLIST (sizeof(list_cases) / sizeof(list_cases[0]))

/* Token pool for random list strings: numbers, N, all, separators, junk. */
static const char *const list_tokens[] = {
	"0", "1", "2", "5", "7", "9", "10", "17", "31", "63", "100", "127",
	"255", "256", "511", "1023", "1024", "1500",
	"4294967290", "4294967295", "4294967296",
	"18446744073709551615", "18446744073709551616",
	"99999999999999999999999",
	"N", "all", "ALL", "All", "n",
	"-", ":", "/", ",", " ", "\t", "\n", "\xa0",
	"x", "g", ";", ".", "+", "0x10",
};
#define NTOK (sizeof(list_tokens) / sizeof(list_tokens[0]))

static size_t mklist(uint64_t seed)
{
	size_t len, i, ntok;

	fill_raw(seed);
	if ((seed % 8) == 0) {
		const char *s = list_cases[seed % NLIST];

		len = strlen(s);
		memcpy(sbuf, s, len);
		sbuf[len] = '\0';
		return len;
	}
	len = 0;
	ntok = 1 + (size_t)(xs64() % 8);
	for (i = 0; i < ntok; i++) {
		const char *t = list_tokens[xs64() % NTOK];
		size_t tl = strlen(t);

		if (len + tl >= SBUF - 1)
			break;
		memcpy(sbuf + len, t, tl);
		len += tl;
	}
	sbuf[len] = '\0';
	return len;
}

/* nmaskbits table: every word/chunk residue that matters, 0..1024. */
static const unsigned int nbits_tab[] = {
	0, 1, 2, 7, 8, 31, 32, 33, 63, 64, 65, 96, 100, 127, 128, 256, 1024
};
#define NNBITS (sizeof(nbits_tab) / sizeof(nbits_tab[0]))

static unsigned int mknbits(int64_t sel)
{
	return nbits_tab[uabs64(sel) % NNBITS];
}

/* buflen for bitmap_parse(): exact, truncated, 0/1, small, UINT_MAX. */
static unsigned int mkbuflen(int64_t sel, size_t len)
{
	switch (uabs64(sel) % 8) {
	case 0: return 0xFFFFFFFFu;
	case 1: return (unsigned int)len;
	case 2: return (unsigned int)(len / 2);
	case 3: return 0;
	case 4: return 1;
	case 5: return (unsigned int)(len > 0 ? len - 1 : 0);
	case 6: return 8;
	default: return 64;
	}
}

/* ulen for the _user wrappers: exact, over-long, truncated, 0/1. */
static unsigned int mkulen(int64_t sel, size_t len)
{
	switch (uabs64(sel) % 6) {
	case 0: return (unsigned int)len;
	case 1: return (unsigned int)(len + 1);
	case 2: return (unsigned int)(len / 2);
	case 3: return 0;
	case 4: return 1;
	default: return 64;
	}
}

/* off for the print wrappers: inside, at the edges, past the end, < 0. */
static int64_t mkoff(int64_t sel)
{
	static const int64_t off_tab[] = {
		0, 1, 2, 3, 7, 8, 15, 16, 31, 32, 100, 287, 288, 289,
		1000, 4096, -1, -2, -1000, (-9223372036854775807LL - 1)
	};

	return off_tab[uabs64(sel) % (sizeof(off_tab) / sizeof(off_tab[0]))];
}

/* count for the print wrappers: 0..OUTBUF. */
static size_t mkcount(int64_t sel)
{
	static const size_t cnt_tab[] = {
		0, 1, 2, 3, 7, 8, 16, 31, 32, 100, 288, 1000, 4096
	};

	return cnt_tab[uabs64(sel) % (sizeof(cnt_tab) / sizeof(cnt_tab[0]))];
}

/* Source bitmap for the print wrappers: random, zero, ones, one bit, invert. */
static void fill_bitmap(uint64_t seed)
{
	size_t i;

	rng_state = seed | 1;
	for (i = 0; i < NW; i++)
		dst[i] = xs64();
	switch (seed % 5) {
	case 0:
		memset(dst, 0, sizeof(dst));
		break;
	case 1:
		memset(dst, 0xff, sizeof(dst));
		break;
	case 2:
		memset(dst, 0, sizeof(dst));
		dst[(seed >> 3) % NW] = 1ULL << ((seed >> 7) % 64);
		break;
	case 4:
		for (i = 0; i < NW; i++)
			dst[i] = ~dst[i];
		break;
	default:
		break;
	}
}

/* ---- exports ---- */

uint64_t wrap_bitmap_parse(uint64_t seed, int64_t nbits_sel, int64_t buflen_sel)
{
	size_t len = mkhex(seed);
	unsigned int nbits = mknbits(nbits_sel);
	unsigned int buflen = mkbuflen(buflen_sel, len);
	int ret;

	memset(dst, 0xA5, sizeof(dst));
	ret = bitmap_parse(sbuf, buflen, dst, (int)nbits);
	return pack_parse(ret);
}

uint64_t wrap_bitmap_parselist(uint64_t seed, int64_t nbits_sel)
{
	size_t len = mklist(seed);
	unsigned int nbits = mknbits(nbits_sel);
	int ret;

	(void)len;
	memset(dst, 0xA5, sizeof(dst));
	ret = bitmap_parselist(sbuf, dst, (int)nbits);
	return pack_parse(ret);
}

uint64_t wrap_bitmap_parse_user(uint64_t seed, int64_t nbits_sel, int64_t ulen_sel)
{
	size_t len = mkhex(seed);
	unsigned int nbits = mknbits(nbits_sel);
	unsigned int ulen = mkulen(ulen_sel, len);
	int ret;

	memset(dst, 0xA5, sizeof(dst));
	ret = bitmap_parse_user(sbuf, ulen, dst, (int)nbits);
	return pack_parse(ret);
}

uint64_t wrap_bitmap_parselist_user(uint64_t seed, int64_t nbits_sel, int64_t ulen_sel)
{
	size_t len = mklist(seed);
	unsigned int nbits = mknbits(nbits_sel);
	unsigned int ulen = mkulen(ulen_sel, len);
	int ret;

	memset(dst, 0xA5, sizeof(dst));
	ret = bitmap_parselist_user(sbuf, ulen, dst, (int)nbits);
	return pack_parse(ret);
}

uint64_t wrap_bitmap_print_bitmask_to_buf(uint64_t seed, int64_t nbits_sel,
					 int64_t off_sel, int64_t count_sel)
{
	unsigned int nbits = mknbits(nbits_sel);
	int64_t off = mkoff(off_sel);
	size_t count = mkcount(count_sel);
	int ret;

	fill_bitmap(seed);
	memset(obuf, 0xA5, sizeof(obuf));
	ret = bitmap_print_bitmask_to_buf(obuf, dst, (int)nbits,
					  (loff_t)off, count);
	return pack_print(ret);
}

uint64_t wrap_bitmap_print_list_to_buf(uint64_t seed, int64_t nbits_sel,
				      int64_t off_sel, int64_t count_sel)
{
	unsigned int nbits = mknbits(nbits_sel);
	int64_t off = mkoff(off_sel);
	size_t count = mkcount(count_sel);
	int ret;

	fill_bitmap(seed);
	memset(obuf, 0xA5, sizeof(obuf));
	ret = bitmap_print_list_to_buf(obuf, dst, (int)nbits,
				       (loff_t)off, count);
	return pack_print(ret);
}
