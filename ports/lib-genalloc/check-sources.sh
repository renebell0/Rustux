#!/bin/sh
set -e
LINUX_REF=${LINUX_REF:-$HOME/linux-ref}
fails=0
check() {
    file=$1; needle=$2; label=$3
    if ! grep -qF -- "$needle" "$LINUX_REF/$file" 2>/dev/null; then
        echo "DRIFT: $label ($file)"
        fails=$((fails + 1))
    fi
}
check lib/genalloc.c 'bitmap_set_ll(unsigned long *map, unsigned long start, unsigned long nr)' 'bitmap_set_ll'
check lib/genalloc.c 'bitmap_clear_ll(unsigned long *map, unsigned long start, unsigned long nr)' 'bitmap_clear_ll'
check lib/genalloc.c 'struct gen_pool *gen_pool_create(int min_alloc_order, int nid)' 'gen_pool_create'
check lib/genalloc.c 'int gen_pool_add_owner(struct gen_pool *pool, unsigned long virt, phys_addr_t phys,' 'gen_pool_add_owner'
check lib/genalloc.c 'phys_addr_t gen_pool_virt_to_phys(struct gen_pool *pool, unsigned long addr)' 'virt_to_phys'
check lib/genalloc.c 'void gen_pool_destroy(struct gen_pool *pool)' 'gen_pool_destroy'
check lib/genalloc.c 'unsigned long gen_pool_alloc_algo_owner(struct gen_pool *pool, size_t size,' 'alloc_algo_owner'
check lib/genalloc.c '	start_bit = algo(chunk->bits, end_bit, start_bit,' 'alloc retry loop'
check lib/genalloc.c '	remain = bitmap_set_ll(chunk->bits, start_bit, nbits);' 'set_ll call'
check lib/genalloc.c '	remain = bitmap_clear_ll(chunk->bits, start_bit,' 'clear_ll retry'
check lib/genalloc.c 'void gen_pool_free_owner(struct gen_pool *pool, unsigned long addr, size_t size,' 'free_owner'
check lib/genalloc.c '	BUG_ON(addr + size - 1 > chunk->end_addr);' 'free overrun BUG'
check lib/genalloc.c '	BUG_ON(bit < end_bit);' 'destroy live-alloc BUG'
check lib/genalloc.c 'unsigned long gen_pool_first_fit(unsigned long *map, unsigned long size,' 'first_fit'
check lib/genalloc.c 'unsigned long gen_pool_first_fit_align(unsigned long *map, unsigned long size,' 'first_fit_align'
check lib/genalloc.c 'unsigned long gen_pool_fixed_alloc(unsigned long *map, unsigned long size,' 'fixed_alloc'
check lib/genalloc.c '	if (WARN_ON(fixed_data->offset & ((1UL << order) - 1)))' 'fixed WARN_ON'
check lib/genalloc.c 'unsigned long gen_pool_first_fit_order_align(unsigned long *map,' 'order_align'
check lib/genalloc.c '	unsigned long align_mask = roundup_pow_of_two(nr) - 1;' 'order_align mask'
check lib/genalloc.c 'unsigned long gen_pool_best_fit(unsigned long *map, unsigned long size,' 'best_fit'
check lib/genalloc.c '		if ((next_bit - index) < len) {' 'best_fit inner'
check lib/bitmap.c 'unsigned long bitmap_find_next_zero_area_off(unsigned long *map,' 'find_zero_area_off'
check lib/bitmap.c '	for_each_clear_bit_from(start, map, size) {' 'clear_bit_from loop'
check lib/bitmap.c '		i = find_last_bit(map + start / BITS_PER_LONG, end - off) + off;' 'find_last_bit use'
check lib/find_bit.c 'unsigned long _find_next_bit(const unsigned long *addr, unsigned long nbits, unsigned long start)' '_find_next_bit'
check lib/find_bit.c 'unsigned long _find_next_zero_bit(const unsigned long *addr, unsigned long nbits,' '_find_next_zero_bit'
check lib/find_bit.c 'unsigned long _find_last_bit(const unsigned long *addr, unsigned long size)' '_find_last_bit'
check include/linux/genalloc.h '	struct list_head chunks;	/* list of chunks in this pool */' 'pool chunks'
check include/linux/genalloc.h '	atomic_long_t avail;' 'chunk avail'
if [ "$fails" -eq 0 ]; then
    echo "check-sources: upstream anchors intact"
fi
exit $fails
