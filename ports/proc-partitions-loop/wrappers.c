/* Scalar wrappers around loop_name.c (upstream loop.c:2012 +
 * genhd.c show_partition, ~/linux-ref HEAD b3b75d4f1), so the
 * standard scalar bridge can drive it.
 *
 * The bridge cannot take pointer or string arguments, so every
 * wrapper takes scalars and returns one FNV-1a digest over the
 * snprintf return value plus the whole observable output buffer —
 * exactly like ports/lib-bitmap-str's wrappers.c. The output
 * buffers are junk-filled (0xA5) first, so untouched-tail behavior
 * is observable: the digest distinguishes "loop0" from "loop\0" +
 * '0' (the shape a bare nm[..4] fix would emit through the
 * length-based putmem) and from any other byte-level deviation.
 *
 * Contract (same as the kernel's iteration domain): the loop index
 * is 0..7 — kernel/src/user.rs iterates `for i in 0..8` and skips
 * unbound slots. Any int64 selector maps onto that domain with
 * ((i % 8) + 8) % 8, identically on both sides; the mapping is
 * harness logic, documented here, not upstream behavior.
 * Sectors are an unsigned 64-bit count; the row prints sectors>>1
 * (1KiB blocks) per upstream. Major is fixed 7 (loop), minor is
 * the loop index.
 */
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "loop_name.h"

#define NAMEBUF 16
#define ROWBUF 64

static uint64_t fnv(const unsigned char *p, unsigned long n)
{
	uint64_t h = 14695981039346656037ULL;
	unsigned long i;

	for (i = 0; i < n; i++) {
		h ^= p[i];
		h *= 1099511628211ULL;
	}
	return h;
}

static uint64_t pack(int ret, const char *buf, unsigned long n)
{
	uint64_t h = 14695981039346656037ULL;
	int i;

	for (i = 0; i < 4; i++) {
		h ^= (uint8_t)((ret >> (8 * i)) & 0xff);
		h *= 1099511628211ULL;
	}
	for (i = 0; (unsigned long)i < n; i++) {
		h ^= (uint8_t)buf[i];
		h *= 1099511628211ULL;
	}
	return h;
}

static int loop_idx(int64_t i)
{
	int r = (int)(i % 8);

	if (r < 0)
		r += 8;
	return r;
}

uint64_t wrap_loop_name(int64_t i)
{
	static char buf[NAMEBUF];
	int idx = loop_idx(i);
	int ret;

	memset(buf, 0xA5, sizeof(buf));
	ret = loop_disk_name(idx, buf, sizeof(buf));
	return pack(ret, buf, sizeof(buf));
}

uint64_t wrap_part_row(int64_t i, uint64_t sectors)
{
	static char nm[NAMEBUF];
	static char row[ROWBUF];
	int idx = loop_idx(i);
	int ret;

	memset(nm, 0xA5, sizeof(nm));
	memset(row, 0xA5, sizeof(row));
	loop_disk_name(idx, nm, sizeof(nm));
	ret = part_row(7, idx, sectors, nm, row, sizeof(row));
	return pack(ret, row, sizeof(row));
}
