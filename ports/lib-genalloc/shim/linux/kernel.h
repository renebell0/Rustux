#ifndef SHIM_LINUX_KERNEL_H
#define SHIM_LINUX_KERNEL_H

#include "types.h"
#include "compiler.h"

#include <stdlib.h>
#include <string.h>
#include <stdio.h>
#include <assert.h>
#include <errno.h>

#define BITS_PER_LONG 64
#define BITS_PER_TYPE(t) (sizeof(t) * 8)
#define BITS_TO_LONGS(nr) (((nr) + BITS_PER_LONG - 1) / BITS_PER_LONG)

#define BIT(nr) (1UL << (nr))
#define BIT_WORD(nr) ((nr) / BITS_PER_LONG)

#define min(x, y) ({ \
	typeof(x) _x = (x); typeof(y) _y = (y); \
	(void)(&_x == &_y); _x < _y ? _x : _y; })
#define max(x, y) ({ \
	typeof(x) _x = (x); typeof(y) _y = (y); \
	(void)(&_x == &_y); _x > _y ? _x : _y; })

#define GENMASK(h, l) \
	(((~0UL) << (l)) & (~0UL >> (BITS_PER_LONG - 1 - (h))))

#define small_const_nbits(nbits) \
	(__builtin_constant_p(nbits) && (nbits) <= BITS_PER_LONG && (nbits) > 0)

/* bitops */
static __always_inline __attribute_const__ unsigned int __ffs(unsigned long word)
{
	return __builtin_ctzl(word);
}

static __always_inline __attribute_const__ unsigned int __fls(unsigned long word)
{
	return BITS_PER_LONG - 1 - __builtin_clzl(word);
}

static __always_inline __attribute_const__ int fls_long(unsigned long l)
{
	return l ? (int)(BITS_PER_LONG - __builtin_clzl(l)) : 0;
}

static __always_inline __attribute_const__ unsigned long hweight_long(unsigned long w)
{
	return (unsigned long)__builtin_popcountl(w);
}

/* log2 / rounding */
static __always_inline unsigned long __roundup_pow_of_two(unsigned long n)
{
	return 1UL << fls_long(n - 1);
}

/* nr is always a runtime value in the genalloc call graph */
#define roundup_pow_of_two(n) __roundup_pow_of_two(n)

#define __round_mask(x, y) ((__typeof__(x))((y) - 1))
#define round_down(x, y) ((x) & ~__round_mask(x, y))

/* vdso align helpers */
#define __ALIGN_KERNEL(x, a) __ALIGN_KERNEL_MASK((x), (typeof(x))(a) - 1)
#define __ALIGN_KERNEL_MASK(x, mask) (((x) + (mask)) & ~(mask))
#define __ALIGN_MASK(x, mask) __ALIGN_KERNEL_MASK((x), (mask))

/* atomics (single-threaded faithful semantics) */
typedef struct { volatile long v; } atomic_long_t;
static __always_inline void atomic_long_set(atomic_long_t *v, long i) { v->v = i; }
static __always_inline long atomic_long_read(const atomic_long_t *v) { return v->v; }
static __always_inline void atomic_long_add(long i, atomic_long_t *v) { v->v += i; }
static __always_inline void atomic_long_sub(long i, atomic_long_t *v) { v->v -= i; }

/* RCU / locking no-ops (single-threaded harness) */
#define rcu_read_lock() do { } while (0)
#define rcu_read_unlock() do { } while (0)
typedef struct { int _x; } spinlock_t;
#define spin_lock_init(l) do { } while (0)
#define spin_lock(l) do { } while (0)
#define spin_unlock(l) do { } while (0)

/* memory access / cmpxchg */
#define READ_ONCE(x) (*(volatile __typeof__(x) *)&(x))
#define WRITE_ONCE(x, val) (*(volatile __typeof__(x) *)&(x) = (val))
#define smp_load_acquire(p) READ_ONCE(*(p))
#define smp_store_release(p, v) WRITE_ONCE(*(p), (v))
#define cpu_relax() do { } while (0)

/* faithful single-threaded try_cmpxchg: succeeds iff *ptr == *pold */
#define try_cmpxchg(ptr, pold, new) ({ \
	__typeof__(*(ptr)) __old = READ_ONCE(*(ptr)); \
	bool __ret = false; \
	if (__old == *(pold)) { WRITE_ONCE(*(ptr), (new)); __ret = true; } \
	else *(pold) = __old; \
	__ret; })

/* allocators */
#define kmalloc_node(size, gfp, nid) malloc(size)
#define kmalloc(size, gfp) malloc(size)
#define kzalloc(size, gfp) calloc(1, size)
#define vzalloc_node(size, nid) calloc(1, size)
#define vzalloc(size) calloc(1, size)
#define kfree(p) free(p)
#define kfree_const(p) free((void *)(p))
#define kvfree(p) free(p)
#define vfree(p) free(p)

/* bug/warn: loud abort so harness never silently diverges */
#define BUG_ON(condition) do { if (unlikely(condition)) { \
	fprintf(stderr, "BUG_ON %s:%d: %s\n", __FILE__, __LINE__, #condition); \
	abort(); } } while (0)
#define BUG() do { \
	fprintf(stderr, "BUG %s:%d\n", __FILE__, __LINE__); abort(); } while (0)
#define WARN_ON(condition) ({ int __ret = !!(condition); if (__ret) \
	fprintf(stderr, "WARN_ON %s:%d: %s\n", __FILE__, __LINE__, #condition); __ret; })
#define WARN(condition, format, ...) ({ int __ret = !!(condition); if (__ret) \
	fprintf(stderr, "WARN %s:%d: " format "\n", __FILE__, __LINE__, ##__VA_ARGS__); __ret; })

#define in_nmi() 0
#define CONFIG_ARCH_HAVE_NMI_SAFE_CMPXCHG 1

/* exports */
#define EXPORT_SYMBOL(x)
#define EXPORT_SYMBOL_GPL(x)

#endif
