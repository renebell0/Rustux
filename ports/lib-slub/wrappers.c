/* Scalar harness for the slub extraction. Digest folds: per-slab state
 * (active/objects/inuse/on_partial), freelist chains as object-index
 * sequences for c_freelist and each slab->freelist, partial list order,
 * live-object registry. */
#include <stdint.h>
#include <stddef.h>
#include "slub_core.c"

struct kmem_cache cache;
struct slab slabs[MAXSLABS];
int slabs_used;

#define MAXLIVE	128
static void *live[MAXLIVE];

static uint64_t xs;
static uint64_t xnext(void)
{
	xs ^= xs << 13; xs ^= xs >> 7; xs ^= xs << 17;
	return xs;
}

static uint64_t fnv;
static void fold(uint64_t v)
{
	int i;
	for (i = 0; i < 8; i++) {
		fnv ^= (v >> (i * 8)) & 0xff;
		fnv *= 1099511628211ULL;
	}
}

static int obj_index(struct slab *slab, void *p)
{
	if (!p) return -1;
	return (int)(((unsigned char *)p - slab->mem) / cache.size);
}

static void fold_chain(struct slab *owner_for_index, void *head)
{
	void *cur = head;
	int cnt = 0;
	while (cur && cnt < 80) {
		struct slab *owner = slab_of(&cache, cur);
		fold(0x3000 + obj_index(owner, cur) + (owner - slabs) * 100);
		cur = get_freepointer(&cache, cur);
		cnt++;
	}
	fold(0x4000 + cnt);
}

static void dump_state(void)
{
	int i;
	fold(slabs_used);
	for (i = 0; i < MAXSLABS; i++) {
		fold(slabs[i].active);
		fold(slabs[i].inuse);
		fold(slabs[i].objects);
		fold(slabs[i].on_partial);
	}
	fold(0x1111);
	fold(cache.nr_partial);
	for (i = 0; i < cache.nr_partial; i++)
		fold(0x2000 + (cache.partial[i] - slabs));
	fold(0x2222);
	fold(cache.c_page ? (cache.c_page - slabs) + 1 : 0);
	fold_chain(NULL, cache.c_freelist);
	fold(0x3333);
	for (i = 0; i < MAXSLABS; i++) {
		if (slabs[i].active)
			fold_chain(&slabs[i], slabs[i].freelist);
	}
	fold(0x4444);
	for (i = 0; i < MAXLIVE; i++)
		fold(live[i] ? 1 + obj_index(slab_of(&cache, live[i]), live[i]) + (slab_of(&cache, live[i]) - slabs) * 100 : 0);
	fold(0xBEEF);
}

static void reset_world(int objsize, int min_partial)
{
	int i;
	for (i = 0; i < MAXSLABS; i++) {
		slabs[i].active = 0;
		slabs[i].freelist = NULL;
		slabs[i].inuse = 0;
		slabs[i].objects = 0;
		slabs[i].on_partial = 0;
	}
	slabs_used = 0;
	cache.size = objsize;
	cache.min_partial = min_partial;
	cache.c_page = NULL;
	cache.c_freelist = NULL;
	cache.nr_partial = 0;
	for (i = 0; i < MAXLIVE; i++) live[i] = NULL;
}

static uint64_t run_scenario(uint64_t seed, int nops, int objsize, int minp)
{
	int k;
	xs = seed ? seed : 0x9E3779B97F4A7C15ULL;
	fnv = 1469598103934665603ULL;
	reset_world(objsize, minp);

	for (k = 0; k < nops; k++) {
		uint64_t r = xnext();
		int op = r % 5;

		if (op <= 2) {
			/* allocate into first empty live slot */
			int i;
			for (i = 0; i < MAXLIVE; i++) {
				if (!live[i]) {
					void *p = slab_alloc(&cache);
					if (p) {
						live[i] = p;
						fold(0xA000 + obj_index(slab_of(&cache, p), p) + (slab_of(&cache, p) - slabs) * 100);
					} else {
						fold(0xFFFF);
					}
					break;
				}
			}
		} else {
			/* free a random live object */
			int n = 0, i, pick;
			for (i = 0; i < MAXLIVE; i++)
				if (live[i]) n++;
			if (!n) { dump_state(); continue; }
			pick = (r >> 8) % n;
			n = 0;
			for (i = 0; i < MAXLIVE; i++) {
				if (!live[i]) continue;
				if (n++ == pick) {
					fold(0xB000 + obj_index(slab_of(&cache, live[i]), live[i]) + (slab_of(&cache, live[i]) - slabs) * 100);
					slab_free(&cache, live[i]);
					live[i] = NULL;
					break;
				}
			}
		}
		dump_state();
	}
	return fnv;
}

uint64_t wrap_slub_seq(int64_t seed, int64_t nops_i, int64_t seed2)
{
	/* vary object size and min_partial across the two scenarios to
	 * exercise geometry + retention policy */
	uint64_t a = run_scenario((uint64_t)seed, (int)(nops_i & 0xff) + 40, 64, 2);
	uint64_t b = run_scenario((uint64_t)seed2, (int)((nops_i >> 8) & 0xff) + 40, 128, 1);
	return a ^ (b * 0x9E3779B97F4A7C15ULL);
}

/* focused probe: churn alloc/free cycles driving slabs through
 * full->partial->empty transitions */
uint64_t wrap_slub_churn(int64_t seed, int64_t nops_i, int64_t seed2)
{
	int round, i;
	fnv = 1469598103934665603ULL;
	reset_world(64, 1);
	for (round = 0; round < 8; round++) {
		/* fill several slabs completely */
		void *objs[100];
		int n = 0;
		for (i = 0; i < 100; i++) {
			void *p = slab_alloc(&cache);
			if (!p) break;
			objs[n++] = p;
		}
		dump_state();
		/* free in reverse (LIFO) half the rounds, forward others */
		if (round % 2) {
			for (i = n - 1; i >= 0; i--) { slab_free(&cache, objs[i]); dump_state(); }
		} else {
			for (i = 0; i < n; i++) { slab_free(&cache, objs[i]); dump_state(); }
		}
	}
	(void)seed; (void)nops_i; (void)seed2;
	return fnv;
}
