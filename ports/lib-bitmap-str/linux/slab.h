#pragma once
/* linux/slab.h shim: kmalloc family over malloc. gfp_t is in types.h.
 * Pulls kernel.h the way upstream slab.h drags in the core helpers —
 * bitmap.c gets round_down()/DIV_ROUND_UP() transitively through it. */
#include <linux/types.h>
#include <linux/kernel.h>
#include <stdlib.h>
#include <stdarg.h>

#define __GFP_ZERO ((gfp_t)0x8000u)
#define GFP_KERNEL ((gfp_t)0)

static inline void *kmalloc_array(size_t n, size_t size, gfp_t flags)
{
	if (size && n > (size_t)-1 / size)
		return NULL;
	if (flags & __GFP_ZERO)
		return calloc(n, size);
	return malloc(n * size);
}

static inline void *kmalloc(size_t size, gfp_t flags)
{
	return kmalloc_array(1, size, flags);
}

static inline void *kzalloc(size_t size, gfp_t flags)
{
	return kmalloc_array(1, size, flags | __GFP_ZERO);
}

static inline void *kmalloc_array_node(size_t n, size_t size, gfp_t flags,
				       int node)
{
	(void)node;
	return kmalloc_array(n, size, flags);
}

/* kasprintf() is harness glue in shims.c; declared here the way
 * upstream linux/slab.h declares it, so callers see the real
 * pointer return instead of an implicit-int truncation. */
char *kasprintf(gfp_t gfp, const char *fmt, ...);

static inline void kfree(const void *p)
{
	free((void *)p);
}
