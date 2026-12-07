#ifndef _SHIM_TYPES_H
#define _SHIM_TYPES_H
#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>
#include <string.h>
/* memcmp's return value is unspecified by C (only the sign is); ASan's
 * interceptor returns different magnitudes than glibc. Pin a deterministic
 * first-differing-byte delta so digests are portable across libcs. */
static inline int rustux_memcmp(const void *a, const void *b, size_t n) {
    const unsigned char *x = a, *y = b;
    for (size_t i = 0; i < n; i++)
        if (x[i] != y[i]) return (int)x[i] - (int)y[i];
    return 0;
}
#define memcmp rustux_memcmp
typedef uint8_t u8; typedef uint16_t u16; typedef uint32_t u32; typedef uint64_t u64;
typedef int8_t s8; typedef int16_t s16; typedef int32_t s32; typedef int64_t s64;
typedef uint16_t __u16; typedef uint32_t __u32; typedef uint64_t __u64;
typedef int16_t __s16; typedef int32_t __s32; typedef int64_t __s64;
#define U8_MAX 0xff
#define U16_MAX 0xffff
#define U32_MAX 0xffffffffU
#define U64_MAX 0xffffffffffffffffULL
#define S8_MIN (-128)
#define S16_MIN (-32768)
#define S32_MIN (-2147483647L-1)
#define S64_MIN (-9223372036854775807LL-1)
#define S8_MAX 127
#define S16_MAX 32767
#define S32_MAX 2147483647
#define S64_MAX 9223372036854775807LL
#define UINT_MAX 0xffffffffU
typedef uint16_t __be16; typedef uint32_t __be32; typedef uint64_t __be64;
typedef uint16_t __le16; typedef uint32_t __le32; typedef uint64_t __le64;
typedef int gfp_t;
typedef long ssize_t;
#define GFP_KERNEL 0
#define GFP_ATOMIC 1
#define GFP_NOWAIT 2
#define __user
#define __iomem
#define __percpu
#define __rcu
#define __latent_entropy
#define noinline
#define __packed __attribute__((packed))
#define __aligned(x) __attribute__((aligned(x)))
#define ntohs(x) __builtin_bswap16(x)
#define htons(x) __builtin_bswap16(x)
#define ntohl(x) __builtin_bswap32(x)
#define htonl(x) __builtin_bswap32(x)
#define fallthrough __attribute__((fallthrough))
#define ____cacheline_aligned __attribute__((aligned(64)))
#define likely(x) __builtin_expect(!!(x), 1)
#define unlikely(x) __builtin_expect(!!(x), 0)
#define min_t(t, a, b) ({ t _a = (a); t _b = (b); _a < _b ? _a : _b; })
#define max_t(t, a, b) ({ t _a = (a); t _b = (b); _a > _b ? _a : _b; })
#define ARRAY_SIZE(x) (sizeof(x) / sizeof((x)[0]))
#endif
