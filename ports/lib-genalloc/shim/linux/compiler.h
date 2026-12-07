#ifndef SHIM_LINUX_COMPILER_H
#define SHIM_LINUX_COMPILER_H

#ifndef __always_inline
#define __always_inline inline __attribute__((always_inline))
#endif
#ifndef __attribute_const__
#define __attribute_const__ __attribute__((const))
#endif
#define __user
#define __kernel
#define __iomem
#define __percpu
#define noinline __attribute__((noinline))
#define __maybe_unused __attribute__((unused))

#define likely(x) __builtin_expect(!!(x), 1)
#define unlikely(x) __builtin_expect(!!(x), 0)

#define __compiletime_assert(condition, msg) _Static_assert(condition, msg)
#define BUILD_BUG_ON_ZERO(e) ((int)sizeof(struct { int : -(e) ? 1 : 0; }))

#endif
