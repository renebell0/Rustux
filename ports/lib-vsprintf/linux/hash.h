/* SPDX-License-Identifier: GPL-2.0 */
/* lib-vsprintf harness: <linux/hash.h> shim.
 * hash_long() is the upstream algorithm (include/linux/hash.h),
 * used only by the debug_boot_weak_hash path of ptr_to_id(). */
#pragma once
#include <linux/types.h>

#define GOLDEN_RATIO_32	0x61C88647
#define GOLDEN_RATIO_64	0x61C8864680B583EBULL

static inline unsigned long hash_long(unsigned long val, unsigned int bits)
{
	unsigned long hash = val * GOLDEN_RATIO_64;
	return hash >> (64 - bits);
}
