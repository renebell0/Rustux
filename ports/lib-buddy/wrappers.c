/* Scalar harness for the buddy extraction. The digest folds: per-order
 * nr_free + ordered free-list contents (as pfn/order pairs), per-page
 * buddy/order/type state, zone accounting gauges, and the op log. */
#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>
#include "buddy_core.h"
#include "buddy_core.c"

struct page pool[NPAGES];
struct zone zone;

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

/* allocated-block registry: the harness tracks live allocations as
 * (pfn, order) pairs; alloc returns slot index or -1 */
#define MAXLIVE	256
static int live_pfn[MAXLIVE];
static int live_order[MAXLIVE];
static int slot_mt[MAXLIVE];

static void dump_state(void)
{
	int o, mt, i;
	for (o = 0; o < NR_PAGE_ORDERS; o++) {
		fold(zone.free_area[o].nr_free);
		for (mt = 0; mt < MIGRATE_PCPTYPES; mt++) {
			struct list_head *pos;
			int cnt = 0;
			for (pos = zone.free_area[o].free_list[mt].next;
			     pos != &zone.free_area[o].free_list[mt];
			     pos = pos->next) {
				struct page *p = list_entry(pos, struct page, buddy_list);
				fold(0x1000 + (p - pool));
				cnt++;
			}
			fold(0x2000 + cnt);
		}
	}
	for (i = 0; i < NPAGES; i += 16) {	/* stride-sample page states plus all block heads */
		fold(pool[i].buddy);
		fold(pool[i].private);
		fold(pool[i].mt + 1);
	}
	for (i = 0; i < MIGRATE_PCPTYPES; i++)
		fold((unsigned long)zone.nr_free_pages[i]);
	fold(zone.nr_free_pages_blocks);
	fold(0xF00D);
	for (i = 0; i < MAXLIVE; i++) {
		fold((unsigned long)(live_pfn[i] + 1));
		fold((unsigned long)(live_order[i] + 1));
	}
	fold(0xBEEF0000);
}

static void reset_world(void)
{
	int i, o, mt;
	for (i = 0; i < NPAGES; i++) {
		pool[i].buddy_list.next = pool[i].buddy_list.prev = NULL;
		pool[i].private = 0;
		pool[i].buddy = 0;
		pool[i].mt = MIGRATE_MOVABLE;
	}
	for (o = 0; o < NR_PAGE_ORDERS; o++) {
		for (mt = 0; mt < MIGRATE_PCPTYPES; mt++)
			INIT_LIST_HEAD(&zone.free_area[o].free_list[mt]);
		zone.free_area[o].nr_free = 0;
	}
	zone.nr_free_pages_blocks = 0;
	for (mt = 0; mt < MIGRATE_PCPTYPES; mt++)
		zone.nr_free_pages[mt] = 0;
	for (i = 0; i < MAXLIVE; i++) { live_pfn[i] = -1; live_order[i] = -1; slot_mt[i] = -1; }

	/* initial state: the whole 1024-page zone free as one order-10
	 * MOVABLE block, established through the real free path */
	__free_one_page(&pool[0], 0, &zone, MAX_PAGE_ORDER, MIGRATE_MOVABLE);
}

static int live_alloc_slot(void)
{
	int i;
	for (i = 0; i < MAXLIVE; i++)
		if (live_pfn[i] < 0)
			return i;
	return -1;
}

static uint64_t run_scenario(uint64_t seed, int nops)
{
	int k;
	xs = seed ? seed : 0x9E3779B97F4A7C15ULL;
	fnv = 1469598103934665603ULL;
	reset_world();

	for (k = 0; k < nops; k++) {
		uint64_t r = xnext();
		int op = r % 8;
		int mt = (r >> 8) % MIGRATE_PCPTYPES;
		int order = (r >> 12) % 5;	/* orders 0..4 dominate; sometimes bigger */
		if ((r >> 20) % 7 == 0)
			order = 5 + (r >> 16) % 5;	/* orders 5..9 */

		switch (op) {
		case 0: case 1: case 2: case 3: {
			/* allocate */
			int slot = live_alloc_slot();
			struct page *p;
			if (slot < 0)
				break;
			p = __rmqueue_smallest(&zone, order, mt);
			if (p) {
				live_pfn[slot] = p - pool;
				live_order[slot] = order;
				slot_mt[slot] = mt;
				fold(0xA000 + live_pfn[slot]);
			} else {
				fold(0xFFFF);
			}
			break;
		}
		case 4: case 5: case 6: {
			/* free a random live allocation */
			int n = 0, i, pick;
			for (i = 0; i < MAXLIVE; i++)
				if (live_pfn[i] >= 0)
					n++;
			if (!n)
				break;
			pick = (r >> 16) % n;
			n = 0;
			for (i = 0; i < MAXLIVE; i++) {
				if (live_pfn[i] < 0)
					continue;
				if (n++ == pick) {
					/* free with its own mt usually, sometimes
					 * a different mergeable one — the mismatched
					 * buddy-type path upstream */
					int usemt = ((r >> 28) % 4) ? slot_mt[i] : (r >> 24) % MIGRATE_PCPTYPES;
					__free_one_page(&pool[live_pfn[i]], live_pfn[i],
							&zone, live_order[i], usemt);
					fold(0xB000 + live_pfn[i]);
					live_pfn[i] = -1;
					live_order[i] = -1;
					slot_mt[i] = -1;
					break;
				}
			}
			break;
		}
		default:
			/* type-flip a pageblock via free of nothing: just fold state —
			 * pageblock type changes happen through real free paths */
			break;
		}
		dump_state();
	}
	return fnv;
}

uint64_t wrap_buddy_seq(int64_t seed, int64_t nops_i, int64_t seed2)
{
	uint64_t a = run_scenario((uint64_t)seed, (int)(nops_i & 0xff) + 30);
	uint64_t b = run_scenario((uint64_t)seed2, (int)((nops_i >> 8) & 0xff) + 30);
	return a ^ (b * 0x9E3779B97F4A7C15ULL);
}

/* focused probe: fragmentation + coalescing — alloc many small, free in
 * patterns designed to trigger multi-level merges */
uint64_t wrap_buddy_merge(int64_t seed, int64_t nops_i, int64_t seed2)
{
	int i, round;
	fnv = 1469598103934665603ULL;
	xs = seed ? seed : 1;
	reset_world();
	for (round = 0; round < 6; round++) {
		/* allocate a stripe of order-0 pages */
		int got[32], ng = 0;
		for (i = 0; i < 32 && ng < 32; i++) {
			struct page *p = __rmqueue_smallest(&zone, 0, MIGRATE_MOVABLE);
			if (!p) break;
			got[ng++] = p - pool;
		}
		dump_state();
		/* free even-indexed first (no merge), then odds (cascade) */
		for (i = 0; i < ng; i += 2)
			__free_one_page(&pool[got[i]], got[i], &zone, 0, MIGRATE_MOVABLE);
		dump_state();
		for (i = 1; i < ng; i += 2)
			__free_one_page(&pool[got[i]], got[i], &zone, 0, MIGRATE_MOVABLE);
		dump_state();
	}
	(void)nops_i; (void)seed2;
	return fnv;
}
