#pragma once
/* Userspace compiler-attr shim for the lib-strtox-helpers harness. */
#define noinline		__attribute__((noinline))
#define __must_check		__attribute__((warn_unused_result))
#define likely(x)		__builtin_expect(!!(x), 1)
#define unlikely(x)		__builtin_expect(!!(x), 0)
#define __user
#define __aligned(x)		__attribute__((aligned(x)))
#define __printf(a, b)		__attribute__((format(printf, a, b)))
#define __counted_by_ptr(x)
#define fallthrough		__attribute__((__fallthrough__))
/* Token-identical to glibc's <sys/cdefs.h> definition so fortified libc
 * headers can re-#define it without a conflict. */
#define __always_inline		__inline __attribute__((__always_inline__))

/* ---- lib-vsprintf additions (vsprintf.c v7.4-rc3) ---- */
#define __force
#define noinline_for_stack	__attribute__((__noinline__))
#define READ_ONCE(x)		(*(volatile __typeof__(x) *)&(x))
#define smp_load_acquire(p)	(*(p))
#define smp_store_release(p, v)	do { *(p) = (v); } while (0)
/* Upstream linux/kconfig.h IS_ENABLED mechanism. */
#define __ARG_PLACEHOLDER_1 0,
#define __take_second_arg(__ignored, val, ...) val
#define __is_defined(x) ___is_defined(x)
#define ___is_defined(val) ____is_defined(__ARG_PLACEHOLDER_##val)
#define ____is_defined(arg1_or_junk) __take_second_arg(arg1_or_junk 1, 0)
#define IS_ENABLED(option) __is_defined(option)
#define IS_BUILTIN(option) __is_defined(option)
