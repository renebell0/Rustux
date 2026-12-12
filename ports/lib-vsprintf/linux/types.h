#pragma once
/* Minimal userspace types shim for the lib-strtox-helpers harness.
 * LP64 only: the recorded reference behavior is the x86-64 build. */
#if defined(__LP64__) || defined(_LP64)
/* ok */
#else
#error "lib-strtox-helpers harness is LP64-only"
#endif
#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>
#include <sys/types.h>
#include <linux/compiler.h>

_Static_assert(sizeof(unsigned long) == 8,
	       "lib-strtox-helpers harness requires a 64-bit unsigned long");

typedef uint8_t u8;
typedef uint16_t u16;
typedef uint32_t u32;
typedef uint64_t u64;
typedef int8_t s8;
typedef int16_t s16;
typedef int32_t s32;
typedef int64_t s64;

typedef u8 __u8;
typedef u16 __u16;
typedef u32 __u32;
typedef u64 __u64;
typedef s8 __s8;
typedef s16 __s16;
typedef s32 __s32;
typedef s64 __s64;
typedef u16 __le16;
typedef u32 __le32;
typedef u64 __le64;
typedef u16 __be16;
typedef u32 __be32;
typedef u64 __be64;

typedef unsigned int gfp_t;

#define BITS_PER_LONG 64
#define BITS_PER_LONG_LONG 64

/* ---- lib-vsprintf additions (vsprintf.c v7.4-rc3) ---- */
typedef u64 phys_addr_t;
typedef u64 dma_addr_t;
typedef u64 netdev_features_t;
