/* selftest.c — host selftest for the bitmap-str port.
 *
 * Direct vectors against the real C functions (not just the wrappers):
 * every return code and every output bitmap/string below was computed
 * from the upstream semantics by hand.  Also prints a few wrapper
 * digests for eyeballing.  Exit 0 iff all checks pass.
 *
 * Build: gcc -O1 -w -I. -o /tmp/lib-bitmap-str-selftest selftest.c \
 *        wrappers.c bitmap-str.c bitmap.c find_bit.c kstrtox.c ctype.c \
 *        shims.c vsprintf-bitmap.c
 */
#include <stdint.h>
#include <stddef.h>
#include <stdio.h>
#include <string.h>
#include <linux/types.h>
#include <linux/bitmap.h>
#include <linux/bitmap-str.h>

static int fails;

#define CHECK(cond) do { \
	if (!(cond)) { \
		printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); \
		fails++; \
	} \
} while (0)

static unsigned long dst[16];
static char obuf[4096];

static void zero_dst(void)
{
	memset(dst, 0, sizeof(dst));
}

uint64_t wrap_bitmap_parse(uint64_t seed, int64_t nbits_sel, int64_t buflen_sel);
uint64_t wrap_bitmap_parselist(uint64_t seed, int64_t nbits_sel);
uint64_t wrap_bitmap_parse_user(uint64_t seed, int64_t nbits_sel, int64_t ulen_sel);
uint64_t wrap_bitmap_parselist_user(uint64_t seed, int64_t nbits_sel, int64_t ulen_sel);
uint64_t wrap_bitmap_print_bitmask_to_buf(uint64_t seed, int64_t nbits_sel,
					 int64_t off_sel, int64_t count_sel);
uint64_t wrap_bitmap_print_list_to_buf(uint64_t seed, int64_t nbits_sel,
				      int64_t off_sel, int64_t count_sel);

int main(void)
{
	int ret;

	/* ---- bitmap_parse ---- */
	zero_dst();
	ret = bitmap_parse("ff", 0xFFFFFFFFu, dst, 32);
	CHECK(ret == 0 && dst[0] == 0xffUL && dst[1] == 0);

	zero_dst();
	ret = bitmap_parse("1,00000000", 0xFFFFFFFFu, dst, 64);
	CHECK(ret == 0 && dst[0] == 0x100000000UL);

	zero_dst();
	ret = bitmap_parse("fffffffff", 0xFFFFFFFFu, dst, 32);
	CHECK(ret == -75); /* -EOVERFLOW: 9 hex digits in one chunk */

	zero_dst();
	ret = bitmap_parse("g", 0xFFFFFFFFu, dst, 32);
	CHECK(ret == -22); /* -EINVAL */

	zero_dst();
	ret = bitmap_parse("", 0xFFFFFFFFu, dst, 32);
	CHECK(ret == 0 && dst[0] == 0);

	zero_dst();
	ret = bitmap_parse("f", 0, dst, 32);
	CHECK(ret == 0 && dst[0] == 0); /* buflen 0: empty input, cleared */

	zero_dst();
	ret = bitmap_parse("ffffffff,ffffffff", 0xFFFFFFFFu, dst, 33);
	CHECK(ret == -75); /* bits above 33 set in the top chunk */

	zero_dst();
	ret = bitmap_parse("00000001,ffffffff", 0xFFFFFFFFu, dst, 33);
	CHECK(ret == 0 && dst[0] == 0x1ffffffffUL);

	zero_dst();
	ret = bitmap_parse("f\nff", 0xFFFFFFFFu, dst, 32);
	CHECK(ret == 0 && dst[0] == 0xf); /* '\n' terminates the string */

	zero_dst();
	ret = bitmap_parse("1,,5", 0xFFFFFFFFu, dst, 64);
	CHECK(ret == 0 && dst[0] == 0x100000005UL);

	/* ---- bitmap_parselist ---- */
	zero_dst();
	ret = bitmap_parselist("0-3,8", dst, 32);
	CHECK(ret == 0 && dst[0] == 0x10fUL);

	zero_dst();
	ret = bitmap_parselist("0-1023:2/256", dst, 1024);
	CHECK(ret == 0 && dst[0] == 0x3UL && dst[4] == 0x3UL &&
	      dst[8] == 0x3UL && dst[12] == 0x3UL);

	zero_dst();
	ret = bitmap_parselist("all", dst, 8);
	CHECK(ret == 0 && dst[0] == 0xffUL);

	zero_dst();
	ret = bitmap_parselist("N", dst, 8);
	CHECK(ret == 0 && dst[0] == 0x80UL);

	zero_dst();
	ret = bitmap_parselist("5-3", dst, 32);
	CHECK(ret == -22); /* -EINVAL: start > end */

	zero_dst();
	ret = bitmap_parselist("0-32", dst, 32);
	CHECK(ret == -34); /* -ERANGE: end >= nbits */

	zero_dst();
	ret = bitmap_parselist("0-4294967296", dst, 32);
	CHECK(ret == -75); /* -EOVERFLOW */

	zero_dst();
	ret = bitmap_parselist("0-5:6/3", dst, 32);
	CHECK(ret == -22); /* -EINVAL: off > group_len */

	zero_dst();
	ret = bitmap_parselist("0-5:2/0", dst, 32);
	CHECK(ret == -22); /* -EINVAL: group_len == 0 */

	zero_dst();
	ret = bitmap_parselist("0-5:0/3", dst, 32);
	CHECK(ret == 0 && dst[0] == 0); /* off 0: nothing set per group */

	/* ---- _user wrappers ---- */
	zero_dst();
	ret = bitmap_parse_user("ff", 2, dst, 32);
	CHECK(ret == 0 && dst[0] == 0xffUL);

	zero_dst();
	ret = bitmap_parse_user("ff", 1, dst, 32);
	CHECK(ret == 0 && dst[0] == 0xfUL); /* truncated copy + NUL */

	zero_dst();
	ret = bitmap_parse_user("ff", 0, dst, 32);
	CHECK(ret == 0 && dst[0] == 0); /* empty copy */

	zero_dst();
	ret = bitmap_parselist_user("0-3,8", 6, dst, 32);
	CHECK(ret == 0 && dst[0] == 0x10fUL);

	zero_dst();
	ret = bitmap_parselist_user("0-3,8", 2, dst, 32);
	CHECK(ret == -22); /* truncated to "0-" */

	/* ---- print wrappers ---- */
	zero_dst();
	dst[0] = 0xffUL;
	memset(obuf, 0, sizeof(obuf));
	ret = bitmap_print_bitmask_to_buf(obuf, dst, 32, 0, 4096);
	CHECK(ret == 10 && memcmp(obuf, "000000ff\n\0", 10) == 0); /* %*pb zero-pads each 32-bit chunk to 8 hex digits */

	zero_dst();
	dst[0] = 0x100000000UL;
	memset(obuf, 0, sizeof(obuf));
	ret = bitmap_print_bitmask_to_buf(obuf, dst, 64, 0, 4096);
	CHECK(ret == 19 && memcmp(obuf, "00000001,00000000\n\0", 19) == 0);

	zero_dst();
	dst[0] = 0x10fUL;
	memset(obuf, 0, sizeof(obuf));
	ret = bitmap_print_list_to_buf(obuf, dst, 32, 0, 4096);
	CHECK(ret == 7 && memcmp(obuf, "0-3,8\n\0", 7) == 0);

	zero_dst();
	dst[0] = 0x10fUL;
	memset(obuf, 0, sizeof(obuf));
	ret = bitmap_print_list_to_buf(obuf, dst, 32, 2, 4096);
	CHECK(ret == 5 && memcmp(obuf, "3,8\n\0", 5) == 0);

	zero_dst();
	dst[0] = 0x10fUL;
	memset(obuf, 0, sizeof(obuf));
	ret = bitmap_print_list_to_buf(obuf, dst, 32, -1, 4096);
	CHECK(ret == -22); /* -EINVAL: off < 0 */

	zero_dst();
	dst[0] = 0x10fUL;
	memset(obuf, 0, sizeof(obuf));
	ret = bitmap_print_list_to_buf(obuf, dst, 32, 100, 4096);
	CHECK(ret == 0); /* off past the end */

	zero_dst();
	dst[0] = 0x10fUL;
	memset(obuf, 0, sizeof(obuf));
	ret = bitmap_print_bitmask_to_buf(obuf, dst, 32, 0, 0);
	CHECK(ret == 0); /* count 0 */

	zero_dst();
	dst[0] = 0x10fUL;
	memset(obuf, 0, sizeof(obuf));
	ret = bitmap_print_list_to_buf(obuf, dst, 32, 0, 3);
	CHECK(ret == 3 && memcmp(obuf, "0-3", 3) == 0);

	zero_dst();
	memset(obuf, 0, sizeof(obuf));
	ret = bitmap_print_bitmask_to_buf(obuf, dst, 0, 0, 4096);
	CHECK(ret == 2 && memcmp(obuf, "\n\0", 2) == 0);

	/* ---- wrapper digests (eyeball: deterministic across runs) ---- */
	printf("wrap_bitmap_parse(1,2,3) = %llu\n",
	       (unsigned long long)wrap_bitmap_parse(1, 2, 3));
	printf("wrap_bitmap_parselist(1,2) = %llu\n",
	       (unsigned long long)wrap_bitmap_parselist(1, 2));
	printf("wrap_bitmap_parse_user(1,2,3) = %llu\n",
	       (unsigned long long)wrap_bitmap_parse_user(1, 2, 3));
	printf("wrap_bitmap_parselist_user(1,2,3) = %llu\n",
	       (unsigned long long)wrap_bitmap_parselist_user(1, 2, 3));
	printf("wrap_bitmap_print_bitmask_to_buf(1,2,3,4) = %llu\n",
	       (unsigned long long)wrap_bitmap_print_bitmask_to_buf(1, 2, 3, 4));
	printf("wrap_bitmap_print_list_to_buf(1,2,3,4) = %llu\n",
	       (unsigned long long)wrap_bitmap_print_list_to_buf(1, 2, 3, 4));

	if (fails == 0)
		printf("selftest: PASS\n");
	else
		printf("selftest: %d FAILURES\n", fails);
	return fails != 0;
}
