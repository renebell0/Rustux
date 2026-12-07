/*
 * lib-genalloc differential harness.
 * Verbatim core: core/genalloc.inc (lib/genalloc.c + genalloc.h inlines +
 * lib/bitmap.c bitmap_find_next_zero_area_off + lib/find_bit.c/find.h).
 * Shim layer: shim/linux/*.h (single-threaded faithful semantics).
 *
 * Chunk "memory" is a real backing buffer so dma_zalloc's memset(vaddr)
 * is legal; digests mix addr->offset (addr - chunk->start_addr), never
 * raw pointers.
 */
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <stdlib.h>

#include "shim/linux/types.h"
#include "shim/linux/kernel.h"
#include "shim/linux/list.h"
#include "shim/linux/rculist.h"
#include "shim/linux/find.h"
#include "shim/linux/bitmap.h"
#include "shim/linux/genalloc.h"

#include "core/genalloc.inc"

static uint64_t rng;
static uint64_t acc;

static uint64_t xr(void)
{
	uint64_t x = rng;
	x ^= x << 13;
	x ^= x >> 7;
	x ^= x << 17;
	rng = x;
	return x;
}

static void mix(uint64_t v)
{
	acc ^= v + 0x9e3779b97f4a7c15ULL + (acc << 6) + (acc >> 2);
	acc = (acc << 7) | (acc >> 57);
	acc ^= v * 0xbf58476d1ce4e5b9ULL;
}

/* ---------- pool/chunk/alloc tables ---------- */

#define MAXPOOLS 4
#define MAXALLOCS 512
#define MAXCHUNKS 32

struct AllocRec {
	struct gen_pool *pool;
	unsigned long addr;
	size_t size;
	int used;
};

struct ChunkRec {
	struct gen_pool *pool;
	unsigned long start;
	unsigned long end;
	void *buf;
	size_t csz;
	int used;
};

static struct gen_pool *pools[MAXPOOLS];
static struct AllocRec allocs[MAXALLOCS];
static struct ChunkRec chunks[MAXCHUNKS];
static int nallocs;

/* phys addresses are harness constants; virt addrs are real buffer addrs */
#define PHYS_BASE 0x400000UL
#define OWNER_BASE 0x7fff0000UL

static struct genpool_data_align align_data[8];
static struct genpool_data_fixed fixed_data[8];

/* map a pool virtual addr to its offset inside its chunk; ~0 if outside */
static uint64_t addr_off(struct gen_pool *p, unsigned long addr)
{
	for (int i = 0; i < MAXCHUNKS; i++) {
		if (chunks[i].used && chunks[i].pool == p &&
		    addr >= chunks[i].start && addr <= chunks[i].end)
			return addr - chunks[i].start;
	}
	return ~0ULL;
}

static void track_alloc(struct gen_pool *p, unsigned long addr, size_t size)
{
	if (!addr)
		return;
	for (int i = 0; i < MAXALLOCS; i++) {
		if (!allocs[i].used) {
			allocs[i].used = 1;
			allocs[i].pool = p;
			allocs[i].addr = addr;
			allocs[i].size = size;
			nallocs++;
			return;
		}
	}
}

static void untrack_alloc(struct gen_pool *p, unsigned long addr)
{
	for (int i = 0; i < MAXALLOCS; i++) {
		if (allocs[i].used && allocs[i].pool == p && allocs[i].addr == addr) {
			allocs[i].used = 0;
			nallocs--;
			return;
		}
	}
}

static void free_all(struct gen_pool *p)
{
	for (int i = 0; i < MAXALLOCS; i++) {
		if (allocs[i].used && allocs[i].pool == p) {
			gen_pool_free(p, allocs[i].addr, allocs[i].size);
			allocs[i].used = 0;
			nallocs--;
		}
	}
}

static unsigned long chunk_count_sum;
static unsigned long chunk_avail_sum;
static void chunk_cb(struct gen_pool *pool, struct gen_pool_chunk *chunk, void *data)
{
	(void)pool; (void)data;
	chunk_count_sum++;
	chunk_avail_sum += (unsigned long)atomic_long_read(&chunk->avail);
	/* chunk->start_addr is a real pointer: mix offset within buffer = 0 base
	 * by mixing phys (constant) and size instead of raw addrs */
	mix((unsigned long)chunk->phys_addr);
	mix(chunk_size(chunk));
	mix((unsigned long)chunk->owner);
}

static unsigned long pick_size(void)
{
	uint64_t r = xr();
	switch (r % 8) {
	case 0: return 0;
	case 1: return (r >> 8) % 64;
	case 2: return (r >> 8) % 256;
	case 3: return (r >> 8) % 1024;
	case 4: return (r >> 8) % 4096;
	case 5: return (r >> 8) % 65536;
	case 6: return ((r >> 8) % 16) << 16;
	default: return ((r >> 8) % 4) << 20;
	}
}

/* charged size = nbits << order, matching alloc_algo_owner's accounting */
static size_t charged(struct gen_pool *p, size_t size)
{
	if (!size)
		return 0;
	return ((size + ((1UL << p->min_alloc_order)) - 1)
		>> p->min_alloc_order) << p->min_alloc_order;
}

static void add_chunk(struct gen_pool *p, int pi, int ci)
{
	unsigned long pbase = PHYS_BASE + (unsigned long)(pi * 4 + ci) * 0x40000UL
			      + (xr() % 0x1000);
	size_t csz = 4096 + (size_t)(xr() % (1 << 18));
	csz = (csz + ((1UL << p->min_alloc_order) - 1))
		& ~((1UL << p->min_alloc_order) - 1);
	void *buf = NULL;
	if (posix_memalign(&buf, 64, csz) != 0)
		buf = NULL;
	void *owner = (void *)(uintptr_t)(OWNER_BASE + pi * 16 + ci);
	int rc = gen_pool_add_owner(p, (unsigned long)(uintptr_t)buf, pbase,
				    csz, -1, owner);
	mix(rc); mix(pbase); mix(csz);
	for (int i = 0; i < MAXCHUNKS; i++) {
		if (!chunks[i].used) {
			chunks[i].used = 1;
			chunks[i].pool = p;
			chunks[i].start = (unsigned long)(uintptr_t)buf;
			chunks[i].end = chunks[i].start + csz - 1;
			chunks[i].buf = buf;
			chunks[i].csz = csz;
			break;
		}
	}
}

static void do_alloc(int pi, genpool_algo_t algo, void *data, int with_owner)
{
	struct gen_pool *p = pools[pi];
	if (!p)
		return;
	size_t size = pick_size();
	unsigned long addr;
	void *owner = NULL;
	if (with_owner)
		addr = gen_pool_alloc_algo_owner(p, size, algo, data, &owner);
	else
		addr = gen_pool_alloc_algo(p, size, algo, data);
	mix(addr ? addr_off(p, addr) : ~0ULL);
	mix(size);
	if (with_owner)
		mix((unsigned long)owner);
	track_alloc(p, addr, charged(p, size));
}

uint64_t wrap_genalloc(int sel, int spare)
{
	rng = 0x9e3779b97f4a7c15ULL ^ ((uint64_t)(sel + 1) * 0xbf58476d1ce4e5b9ULL)
	      ^ ((uint64_t)(spare + 1) << 32);
	acc = 0x123456789abcdef0ULL ^ (uint64_t)sel;

	memset(pools, 0, sizeof(pools));
	memset(allocs, 0, sizeof(allocs));
	memset(chunks, 0, sizeof(chunks));
	nallocs = 0;
	for (int i = 0; i < 8; i++) {
		align_data[i].align = 1 << (i % 6);
		fixed_data[i].offset = (unsigned long)(i * 977) * 16;
	}

	int npools = 1 + (int)(xr() % MAXPOOLS);
	mix(npools);
	for (int pi = 0; pi < npools; pi++) {
		int order = (int)(xr() % 7); /* 0..6 */
		pools[pi] = gen_pool_create(order, -1);
		mix(pools[pi] ? 1 : 0);
		mix(order);
		int nchunks = 1 + (int)(xr() % 3);
		for (int ci = 0; ci < nchunks; ci++)
			add_chunk(pools[pi], pi, ci);
	}

	int nops = 24 + (int)(xr() % 40);
	for (int op = 0; op < nops; op++) {
		int pi = (int)(xr() % (uint64_t)npools);
		struct gen_pool *p = pools[pi];
		if (!p)
			continue;
		unsigned long r = xr();
		switch (r % 20) {
		case 0: case 1: case 2:
			do_alloc(pi, p->algo, p->data, 0);
			break;
		case 3:
			do_alloc(pi, gen_pool_first_fit, NULL, 0);
			break;
		case 4: {
			int ai = (int)(xr() % 8);
			do_alloc(pi, gen_pool_first_fit_align, &align_data[ai], 0);
			break;
		}
		case 5: {
			int fi = (int)(xr() % 8);
			do_alloc(pi, gen_pool_fixed_alloc, &fixed_data[fi], 0);
			break;
		}
		case 6:
			do_alloc(pi, gen_pool_first_fit_order_align, NULL, 0);
			break;
		case 7:
			do_alloc(pi, gen_pool_best_fit, NULL, 0);
			break;
		case 8:
			do_alloc(pi, p->algo, p->data, 1);
			break;
		case 9: {
			size_t size = pick_size();
			dma_addr_t dma = 0;
			void *v = gen_pool_dma_alloc(p, size, &dma);
			mix(v ? addr_off(p, (unsigned long)(uintptr_t)v) : ~0ULL);
			mix(dma);
			track_alloc(p, (unsigned long)(uintptr_t)v, charged(p, size));
			break;
		}
		case 10: {
			size_t size = pick_size();
			dma_addr_t dma = 0;
			int ai = (int)(xr() % 8);
			void *v = gen_pool_dma_alloc_align(p, size, &dma, align_data[ai].align);
			mix(v ? addr_off(p, (unsigned long)(uintptr_t)v) : ~0ULL);
			mix(dma);
			track_alloc(p, (unsigned long)(uintptr_t)v, charged(p, size));
			break;
		}
		case 11: {
			size_t size = pick_size();
			dma_addr_t dma = 0;
			void *v = gen_pool_dma_zalloc(p, size, &dma);
			mix(v ? addr_off(p, (unsigned long)(uintptr_t)v) : ~0ULL);
			mix(dma);
			track_alloc(p, (unsigned long)(uintptr_t)v, charged(p, size));
			break;
		}
		case 12: case 13: {
			if (nallocs == 0)
				break;
			int idx = (int)(xr() % (uint64_t)nallocs);
			int seen = -1;
			for (int i = 0; i < MAXALLOCS; i++) {
				if (!allocs[i].used)
					continue;
				seen++;
				if (seen == idx) {
					void *owner = NULL;
					gen_pool_free_owner(allocs[i].pool, allocs[i].addr,
							    allocs[i].size, &owner);
					mix((unsigned long)owner);
					allocs[i].used = 0;
					nallocs--;
					break;
				}
			}
			break;
		}
		case 14: {
			/* virt_to_phys: pick an address inside a random chunk of p */
			unsigned long a = 0;
			for (int i = 0; i < MAXCHUNKS; i++) {
				if (chunks[i].used && chunks[i].pool == p &&
				    (xr() & 1)) {
					a = chunks[i].start + (xr() % (chunks[i].end - chunks[i].start + 1));
					break;
				}
			}
			if (!a)
				a = PHYS_BASE + (xr() % 0x80000UL); /* outside: -1 path */
			phys_addr_t pa = gen_pool_virt_to_phys(p, a);
			mix(pa);
			break;
		}
		case 15: {
			unsigned long a = 0;
			for (int i = 0; i < MAXCHUNKS; i++) {
				if (chunks[i].used && chunks[i].pool == p &&
				    (xr() & 1)) {
					a = chunks[i].start + (xr() % (chunks[i].end - chunks[i].start + 1));
					break;
				}
			}
			if (!a)
				a = PHYS_BASE + (xr() % 0x80000UL);
			size_t sz = 1 + (xr() % 4096);
			mix(gen_pool_has_addr(p, a, sz));
			break;
		}
		case 16:
			mix(gen_pool_avail(p));
			mix(gen_pool_size(p));
			break;
		case 17: {
			int ai = (int)(xr() % 8);
			int which = (int)(xr() % 5);
			genpool_algo_t a;
			void *d = NULL;
			unsigned long dcode = 0;
			switch (which) {
			case 0: a = gen_pool_first_fit; break;
			case 1: a = gen_pool_first_fit_align; d = &align_data[ai]; dcode = 100 + ai; break;
			case 2: a = gen_pool_fixed_alloc; d = &fixed_data[ai]; dcode = 200 + ai; break;
			case 3: a = gen_pool_first_fit_order_align; break;
			default: a = gen_pool_best_fit; break;
			}
			gen_pool_set_algo(p, a, d);
			mix(which + 1);
			mix(dcode);
			break;
		}
		case 18: {
			chunk_count_sum = 0;
			chunk_avail_sum = 0;
			gen_pool_for_each_chunk(p, chunk_cb, NULL);
			mix(chunk_count_sum);
			mix(chunk_avail_sum);
			break;
		}
		default: {
			add_chunk(p, pi, 8);
			break;
		}
		}
	}

	/* teardown: free everything, then destroy (all bits clear => no BUG) */
	for (int pi = 0; pi < npools; pi++) {
		if (!pools[pi])
			continue;
		free_all(pools[pi]);
		gen_pool_destroy(pools[pi]);
		pools[pi] = NULL;
	}
	for (int i = 0; i < MAXCHUNKS; i++) {
		if (chunks[i].used) {
			free(chunks[i].buf);
			chunks[i].used = 0;
		}
	}
	mix(nallocs);

	return acc;
}
