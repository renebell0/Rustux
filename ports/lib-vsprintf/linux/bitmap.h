/* SPDX-License-Identifier: GPL-2.0 */
/* lib-vsprintf harness: <linux/bitmap.h> shim.
 * Only the bit-scan surface vsprintf.c (v7.4-rc3) uses:
 * for_each_set_bitrange() (bitmap_list_string, %pbl) and
 * __set_bit/__clear_bit (vsscanf). The find_next_* loops are
 * bit-at-a-time but semantically exact (first set/clear bit >=
 * offset, or size); the upstream word-at-a-time form in
 * lib/find_bit.c is an optimization, not a behavior difference. */
#pragma once
#include <linux/types.h>

#define BITS_TO_LONGS(nr)	(((nr) + BITS_PER_LONG - 1) / BITS_PER_LONG)
#define DECLARE_BITMAP(name, bits) \
	unsigned long name[BITS_TO_LONGS(bits)]
#include <linux/bits.h>

static inline void __set_bit(unsigned int nr, volatile unsigned long *addr)
{
	addr[nr / BITS_PER_LONG] |= BIT(nr % BITS_PER_LONG);
}

static inline void __clear_bit(unsigned int nr, volatile unsigned long *addr)
{
	addr[nr / BITS_PER_LONG] &= ~BIT(nr % BITS_PER_LONG);
}

static inline int test_bit(unsigned int nr, const volatile unsigned long *addr)
{
	return (addr[nr / BITS_PER_LONG] >> (nr % BITS_PER_LONG)) & 1UL;
}

static inline unsigned long find_next_bit(const unsigned long *addr,
					  unsigned long size,
					  unsigned long offset)
{
	unsigned long i;
	for (i = offset; i < size; i++)
		if (test_bit((unsigned int)i, addr))
			return i;
	return size;
}

static inline unsigned long find_next_zero_bit(const unsigned long *addr,
					       unsigned long size,
					       unsigned long offset)
{
	unsigned long i;
	for (i = offset; i < size; i++)
		if (!test_bit((unsigned int)i, addr))
			return i;
	return size;
}

static inline void bitmap_complement(unsigned long *dst,
					     const unsigned long *src,
					     unsigned int nbits)
{
	unsigned int i, lim = BITS_TO_LONGS(nbits);
	for (i = 0; i < lim; i++)
		dst[i] = ~src[i];
	if (nbits % BITS_PER_LONG)
		dst[lim - 1] &= ((1UL << (nbits % BITS_PER_LONG)) - 1);
}

#define for_each_set_bitrange(b, e, addr, size) \
	for ((b) = find_next_bit((addr), (size), 0), \
	     (e) = find_next_zero_bit((addr), (size), (b)); \
	     (b) < (size); \
	     (b) = find_next_bit((addr), (size), (e)), \
	     (e) = find_next_zero_bit((addr), (size), (b)))
