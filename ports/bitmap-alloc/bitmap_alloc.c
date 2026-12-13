/* bitmap_{alloc,zalloc,free,devm_*} — the kmalloc glue of lib/bitmap.c.
 *
 * Extracted unit: the allocator-glue span of lib/bitmap.c
 * (ports/lib-bitmap/bitmap.c lines 753-816, base v7.4-rc3 as extracted
 * there), byte-identical — see check-sources.sh. The rest of
 * lib/bitmap.c (bit logic, finders, parse helpers) lives in
 * ports/lib-bitmap and is already adopted in klib::bitmap; this unit
 * is only the allocation glue that lands with the allocator port.
 *
 * The kmalloc/devm shims are the harness models from ports/lib-bitmap:
 * linux/slab.h (kmalloc_array[_node]/kfree over malloc, overflow ->
 * NULL, __GFP_ZERO honoured) and linux/device.h (devm_add_action_or_reset
 * over a 64-entry static action table; overflow runs the action
 * immediately and returns -ENOMEM, matching upstream).
 *
 * Upstream note: there is no nbits sanity check. BITS_TO_LONGS is
 * __KERNEL_DIV_ROUND_UP(nbits, BITS_PER_TYPE(long)), and BITS_PER_TYPE
 * is size_t, so the division runs in 64-bit: BITS_TO_LONGS(UINT_MAX) is
 * 67108864 words (512 MiB), NOT a wrap to 0 — verified against the shim
 * (see wrap_bitmap_alloc_edge). kmalloc_array then fails the request
 * (NULL on OOM upstream; NULL via the MODEL_MAX_BYTES cap here).
 */
#include <linux/bitmap.h>
#include <linux/bitops.h>
#include <linux/device.h>
#include <linux/export.h>
#include <linux/slab.h>

unsigned long *bitmap_alloc(unsigned int nbits, gfp_t flags)
{
	return kmalloc_array(BITS_TO_LONGS(nbits), sizeof(unsigned long),
			     flags);
}
EXPORT_SYMBOL(bitmap_alloc);

unsigned long *bitmap_zalloc(unsigned int nbits, gfp_t flags)
{
	return bitmap_alloc(nbits, flags | __GFP_ZERO);
}
EXPORT_SYMBOL(bitmap_zalloc);

unsigned long *bitmap_alloc_node(unsigned int nbits, gfp_t flags, int node)
{
	return kmalloc_array_node(BITS_TO_LONGS(nbits), sizeof(unsigned long),
				  flags, node);
}
EXPORT_SYMBOL(bitmap_alloc_node);

unsigned long *bitmap_zalloc_node(unsigned int nbits, gfp_t flags, int node)
{
	return bitmap_alloc_node(nbits, flags | __GFP_ZERO, node);
}
EXPORT_SYMBOL(bitmap_zalloc_node);

void bitmap_free(const unsigned long *bitmap)
{
	kfree(bitmap);
}
EXPORT_SYMBOL(bitmap_free);

static void devm_bitmap_free(void *data)
{
	unsigned long *bitmap = data;

	bitmap_free(bitmap);
}

unsigned long *devm_bitmap_alloc(struct device *dev,
				 unsigned int nbits, gfp_t flags)
{
	unsigned long *bitmap;
	int ret;

	bitmap = bitmap_alloc(nbits, flags);
	if (!bitmap)
		return NULL;

	ret = devm_add_action_or_reset(dev, devm_bitmap_free, bitmap);
	if (ret)
		return NULL;

	return bitmap;
}
EXPORT_SYMBOL_GPL(devm_bitmap_alloc);

unsigned long *devm_bitmap_zalloc(struct device *dev,
				  unsigned int nbits, gfp_t flags)
{
	return devm_bitmap_alloc(dev, nbits, flags | __GFP_ZERO);
}
EXPORT_SYMBOL_GPL(devm_bitmap_zalloc);

