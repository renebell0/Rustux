#ifndef SHIM_LINUX_FIND_H
#define SHIM_LINUX_FIND_H

#include "types.h"
#include "kernel.h"

/* generic _find_* implementations live in core/genalloc.inc */
extern unsigned long _find_first_bit(const unsigned long *addr, unsigned long size);
extern unsigned long _find_next_bit(const unsigned long *addr, unsigned long nbits, unsigned long start);
extern unsigned long _find_next_zero_bit(const unsigned long *addr, unsigned long nbits, unsigned long start);
extern unsigned long _find_last_bit(const unsigned long *addr, unsigned long size);

/* find.h static inlines (verbatim semantics; small_const_nbits branch kept) */
static __always_inline
unsigned long find_next_bit(const unsigned long *addr, unsigned long size,
			    unsigned long offset)
{
	if (small_const_nbits(size)) {
		unsigned long val;

		if (unlikely(offset >= size))
			return size;

		val = *addr & GENMASK(size - 1, offset);
		return val ? __ffs(val) : size;
	}

	return _find_next_bit(addr, size, offset);
}

static __always_inline
unsigned long find_next_zero_bit(const unsigned long *addr, unsigned long size,
				 unsigned long offset)
{
	if (small_const_nbits(size)) {
		unsigned long val;

		if (unlikely(offset >= size))
			return size;

		val = ~*addr & GENMASK(size - 1, offset);
		return val ? __ffs(val) : size;
	}

	return _find_next_zero_bit(addr, size, offset);
}

static __always_inline
unsigned long find_first_bit(const unsigned long *addr, unsigned long size)
{
	if (small_const_nbits(size)) {
		unsigned long val = *addr & GENMASK(size - 1, 0);

		return val ? __ffs(val) : size;
	}

	return _find_first_bit(addr, size);
}

static __always_inline
unsigned long find_last_bit(const unsigned long *addr, unsigned long size)
{
	if (small_const_nbits(size)) {
		unsigned long val = *addr & GENMASK(size - 1, 0);

		return val ? __fls(val) : size;
	}

	return _find_last_bit(addr, size);
}

/* same as for_each_clear_bit() but use bit as value to start with */
#define for_each_clear_bit_from(bit, addr, size) \
	for (; (bit) = find_next_zero_bit((addr), (size), (bit)), (bit) < (size); (bit)++)

#endif
