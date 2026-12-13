/* selftest.c -- hand-verified expectations for the lib/vsprintf.c harness.
 *
 * Links the same translation units as the .so (wrappers.c supplies
 * get_random_bytes / printk / fwnode stubs / %pG placeholder tables).
 *
 * Expectations below were computed BY HAND / with an independent Python
 * SipHash-2-4 (see the %p case), never copied from the C output:
 *  - %p of 0x1234: SipHash-2-4 with the fixed harness key
 *    (xorshift stream from seed 0x7673707269665f6b, byte i = (s>>32)&0xff)
 *    gives low32 3c085115 -> "000000003c085115" (no 0x prefix: pointer_string
 *    only adds 0x when the SPECIAL flag is set, which %p does not set).
 *  - %px prints the raw value, 16 hex digits, no 0x prefix.
 *  - negative * precision is clamped to 0 by set_precision (%.*s -> "").
 *  - %n / %f / %q / trailing % are FORMAT_STATE_INVALID: vsnprintf stops.
 */
#include <stdio.h>
#include <string.h>
#include <stdint.h>

/* kernel snprintf (from lib/vsprintf.c); glibc printf is used for reporting */
int snprintf(char *buf, size_t size, const char *fmt, ...);

static int failures;
static int checks;

#define CHECK(fmt, expected, ...) do { \
		char buf[256]; \
		int ret = snprintf(buf, sizeof buf, fmt, ##__VA_ARGS__); \
		(void)ret; \
		checks++; \
		if (strcmp(buf, expected) != 0) { \
			failures++; \
			printf("FAIL: fmt=[%s] got=[%s] want=[%s]\n", \
			       fmt, buf, expected); \
		} \
	} while (0)

int main(void)
{
	unsigned char ip4[4] = { 192, 168, 0, 1 };
	unsigned char mac[6] = { 0x00, 0x11, 0x22, 0x33, 0x44, 0x55 };
	unsigned char uuid[16] = { 0x00, 0x01, 0x02, 0x03, 0x04, 0x05,
				   0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b,
				   0x0c, 0x0d, 0x0e, 0x0f };
	unsigned char hx[4] = { 0xde, 0xad, 0xbe, 0xef };
	unsigned long bits[1] = { 0x23 }; /* bits 0,1,5 */
	unsigned long gv = 0x1234; /* %pG dereferences: pass its address */

	/* basics */
	CHECK("%d", "-42", -42);
	CHECK("%u", "4294967295", 4294967295u);
	CHECK("%x", "dead", 0xdead);
	CHECK("%X", "DEAD", 0xdead);
	CHECK("%#x", "0xdead", 0xdead);
	CHECK("%o", "777", 0777);
	CHECK("%lld|%llu", "-1|18446744073709551615", -1LL, ~0ULL);
	CHECK("%5d|%-5d|%05d", "   42|42   |00042", 42, 42, 42);
	CHECK("%s|%c|%%", "hi|A|%", "hi", 'A');
	CHECK("%.3s|%5.2s", "hel|   he", "hello", "hello");
	CHECK("%*d|%.*s", "  42|hel", 4, 42, 3, "hello");

	/* pointer: hashed %p (Python SipHash-2-4, fixed key), raw %px */
	CHECK("%p", "000000003c085115", (void *)0x1234);
	CHECK("%px", "0000000000001234", (void *)0x1234);
	CHECK("%p", "0000000000000000", (void *)0);
	CHECK("%pe", "-EINVAL", (void *)(uintptr_t)-22);
	CHECK("%pe", "-ENOENT", (void *)(uintptr_t)-2);
	CHECK("%s", "(null)", (char *)0);
	CHECK("%s", "(efault)", (char *)(uintptr_t)0x100);

	/* negative * precision clamps to 0 (real kernel, unlike glibc) */
	CHECK("%.*s", "", -1, "hello");
	CHECK("%.*d", "42", -1, 42); /* prec 0 still prints nonzero digits */

	/* invalid conversions stop the format */
	CHECK("ab%nf", "ab", 5);
	CHECK("ab%f", "ab", 1.5);
	CHECK("ab%", "ab");
	CHECK("ab%q", "ab");

	/* %p extensions with fixed content */
	CHECK("%pI4", "192.168.0.1", ip4);
	CHECK("%pM", "00:11:22:33:44:55", mac);
	CHECK("%pUl", "03020100-0504-0706-0809-0a0b0c0d0e0f", uuid);
	CHECK("%pUb", "00010203-0405-0607-0809-0a0b0c0d0e0f", uuid);
	CHECK("%4ph", "de ad be ef", hx);
	CHECK("%4phN", "deadbeef", hx);
	CHECK("%8pb", "23", bits); /* %pb prints hex chunks, not ranges */
	CHECK("%8pbl", "0-1,5", bits);

	/* %pG placeholder tables: %pGp prints 0x<flags>() via
	 * format_page_flags (empty tables, zero widths); %pGg prints
	 * 0x<flags> via format_flags (empty table, flags fall through). */
	CHECK("%pGp", "0x1234()", &gv);
	CHECK("%pGg", "0x1234", &gv);

	printf("selftest: %d checks, %d failures\n", checks, failures);
	return failures ? 1 : 0;
}
