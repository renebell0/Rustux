/* SPDX-License-Identifier: GPL-2.0 */
/* lib-vsprintf harness: <asm/byteorder.h> shim (little-endian x86-64).
 * Only the byteorder helpers vsprintf.c (v7.4-rc3) uses. */
#pragma once
#include <linux/types.h>

/* Only __LITTLE_ENDIAN is defined, like the real kernel's
 * <uapi/linux/byteorder/little_endian.h>: defining __BIG_ENDIAN too
 * made `#ifdef __BIG_ENDIAN` true, so lib/vsprintf.c ip4_string
 * treated %pI4h as big-endian (same as %pI4n) on this little-endian
 * host instead of same as %pI4l. */
#define __LITTLE_ENDIAN	1234
#define __BYTE_ORDER		__LITTLE_ENDIAN

static inline u16 __swab16(u16 x) { return __builtin_bswap16(x); }
static inline u32 __swab32(u32 x) { return __builtin_bswap32(x); }
static inline u64 __swab64(u64 x) { return __builtin_bswap64(x); }
#define swab16(x) __swab16(x)
#define swab32(x) __swab32(x)
#define swab64(x) __swab64(x)

#define cpu_to_le16(x)	((__force __le16)(x))
#define cpu_to_le32(x)	((__force __le32)(x))
#define cpu_to_le64(x)	((__force __le64)(x))
#define le16_to_cpu(x)	((__force u16)(x))
#define le32_to_cpu(x)	((__force u32)(x))
#define le64_to_cpu(x)	((__force u64)(x))
#define cpu_to_be16(x)	((__force __be16)__swab16(x))
#define cpu_to_be32(x)	((__force __be32)__swab32(x))
#define cpu_to_be64(x)	((__force __be64)__swab64(x))
#define be16_to_cpu(x)	((__force u16)__swab16((__force u16)(x)))
#define be32_to_cpu(x)	((__force u32)__swab32((__force u32)(x)))
#define be64_to_cpu(x)	((__force u64)__swab64((__force u64)(x)))

#define ntohs(x) be16_to_cpu(x)
#define ntohl(x) be32_to_cpu(x)
#define htons(x) cpu_to_be16(x)
#define htonl(x) cpu_to_be32(x)
