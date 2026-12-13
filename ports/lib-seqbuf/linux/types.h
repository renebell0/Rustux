#pragma once
/* Minimal userspace types shim for the lib-seqbuf harness.
 * LP64 only: the recorded reference behavior is the x86-64 build. */
#if defined(__LP64__) || defined(_LP64)
/* ok */
#else
#error "lib-seqbuf harness is LP64-only: pointer width differs on ILP32"
#endif
#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdarg.h>
#include <sys/types.h>

typedef uint8_t u8;
typedef uint16_t u16;
typedef uint32_t u32;
typedef uint64_t u64;
typedef int8_t s8;
typedef int16_t s16;
typedef int32_t s32;
typedef int64_t s64;

typedef u16 __le16;
typedef u32 __le32;
typedef u64 __le64;
typedef u16 __be16;
typedef u32 __be32;
typedef u64 __be64;

/* seq_buf.h prototypes reference this VFS type; the harness models it
 * as a resolved-path string in linux/seq_file.h (seq_buf_path's
 * d_path() model). */
struct path;

/* Harness config: the binary-printf pair is ON — seq_buf_bprintf()
 * and vbin/bstr_printf() are compiled in (lib/vsprintf.c's
 * CONFIG_BINARY_PRINTF). Other ports put their CONFIG_ here too. */
#define CONFIG_BINARY_PRINTF 1

#define BITS_PER_LONG 64
