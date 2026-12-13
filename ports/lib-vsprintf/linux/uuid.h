/* SPDX-License-Identifier: GPL-2.0 */
/* lib-vsprintf harness: <linux/uuid.h> shim.
 * uuid_index/guid_index are defined by uuid.c (lib/uuid.c, v7.4-rc3,
 * vendored); UUID_STRING_LEN is the upstream value. */
#pragma once
#include <linux/types.h>

#define UUID_STRING_LEN	36

struct uuid {
	u8 b[16];
};
typedef struct uuid uuid_t;
typedef struct uuid guid_t;

extern const u8 uuid_index[16];
extern const u8 guid_index[16];

static inline bool uuid_is_null(const uuid_t *uu)
{
	const u32 *u = (const u32 *)uu->b;
	return (u[0] | u[1] | u[2] | u[3]) == 0;
}
