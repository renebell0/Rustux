/* Behavior-verifying selftest — catches cases where extraction and port
 * are wrong in the SAME way (digest equality can't). */
#include <stdio.h>
#include <stdint.h>
#include "wrappers.c"

static int fails = 0;
#define check(cond, msg) do { if (!(cond)) { printf("FAIL: %s\n", msg); fails++; } } while (0)

static long total_free_pages(void)
{
	long n = 0;
	for (int o = 0; o < NR_PAGE_ORDERS; o++)
		for (int mt = 0; mt < MIGRATE_PCPTYPES; mt++) {
			struct list_head *pos;
			for (pos = zone.free_area[o].free_list[mt].next;
			     pos != &zone.free_area[o].free_list[mt];
			     pos = pos->next)
				n += 1 << o;
		}
	return n;
}

static int count_blocks(int order, int mt)
{
	int n = 0;
	struct list_head *pos;
	for (pos = zone.free_area[order].free_list[mt].next;
	     pos != &zone.free_area[order].free_list[mt];
	     pos = pos->next)
		n++;
	return n;
}

int main(void)
{
	/* 1. initial state: one order-10 block, everything free */
	reset_world();
	check(count_blocks(10, MIGRATE_MOVABLE) == 1, "init: single order-10 block");
	check(total_free_pages() == 1024, "init: 1024 pages free");
	check(zone.nr_free_pages[MIGRATE_MOVABLE] == 1024, "init: accounting 1024 movable");

	/* 2. alloc order-0: expand leaves one fragment at each order 0..9 */
	struct page *p0 = __rmqueue_smallest(&zone, 0, MIGRATE_MOVABLE);
	check(p0 == &pool[0], "alloc: first page is pfn 0");
	for (int o = 1; o < 10; o++)
		check(count_blocks(o, MIGRATE_MOVABLE) == 1, "alloc: expand leaves one fragment per order");
	check(total_free_pages() == 1023, "alloc: 1023 remain");

	/* 3. freeing it must cascade back to a single order-10 block */
	__free_one_page(p0, 0, &zone, 0, MIGRATE_MOVABLE);
	check(count_blocks(10, MIGRATE_MOVABLE) == 1, "free: full cascade to order-10");
	check(total_free_pages() == 1024, "free: conservation");
	for (int o = 0; o < 10; o++)
		check(count_blocks(o, MIGRATE_MOVABLE) == 0, "free: no stragglers");

	/* 4. fragmentation: two adjacent order-0 allocs don't merge until both freed */
	struct page *a = __rmqueue_smallest(&zone, 0, MIGRATE_MOVABLE);
	struct page *b = __rmqueue_smallest(&zone, 0, MIGRATE_MOVABLE);
	check(a - pool == 0 && b - pool == 1, "frag: adjacent allocations");
	__free_one_page(a, 0, &zone, 0, MIGRATE_MOVABLE);
	check(count_blocks(10, MIGRATE_MOVABLE) == 0, "frag: no premature merge");
	check(count_blocks(0, MIGRATE_MOVABLE) >= 1, "frag: order-0 entry exists");
	__free_one_page(b, 1, &zone, 0, MIGRATE_MOVABLE);
	check(count_blocks(10, MIGRATE_MOVABLE) == 1, "frag: merge after buddy freed");

	/* 5. non-buddy doesn't merge: alloc order-0 pages 0 and 2, free both */
	struct page *x = __rmqueue_smallest(&zone, 0, MIGRATE_MOVABLE);
	struct page *y = __rmqueue_smallest(&zone, 0, MIGRATE_MOVABLE);
	struct page *z2 = __rmqueue_smallest(&zone, 0, MIGRATE_MOVABLE);
	(void)x; (void)y;
	check(z2 - pool == 2, "nonbuddy: third alloc at pfn 2");
	__free_one_page(z2, 2, &zone, 0, MIGRATE_MOVABLE);
	/* pfn 2's buddy is pfn 3 (still allocated) — no merge possible */
	check(count_blocks(10, MIGRATE_MOVABLE) == 0, "nonbuddy: no merge with allocated buddy");

	/* 6. accounting conservation under mixed-type churn */
	reset_world();
	long allocated = 0;
	struct page *live[64]; int lord[64], nl = 0;
	uint64_t s = 12345;
	for (int round = 0; round < 200; round++) {
		s = s * 6364136223846793005ULL + 1442695040888963407ULL;
		if ((s >> 60) % 2 && nl < 60) {
			int ord = (s >> 32) % 3;
			int mt = (s >> 40) % MIGRATE_PCPTYPES;
			struct page *p = __rmqueue_smallest(&zone, ord, mt);
			if (p) { live[nl] = p; lord[nl] = ord; nl++; allocated += 1 << ord; }
		} else if (nl > 0) {
			nl--;
			int mt = (s >> 40) % MIGRATE_PCPTYPES;
			allocated -= 1 << lord[nl];
			__free_one_page(live[nl], live[nl] - pool, &zone, lord[nl], mt);
		}
		long tf = total_free_pages();
		if (tf + allocated != 1024) {
			printf("FAIL: conservation round %d: free %ld + alloc %ld != 1024\n", round, tf, allocated);
			fails++;
			break;
		}
	}
	check(total_free_pages() + allocated == 1024, "churn: conservation holds");

	/* 7. exhaustion: allocate everything, further allocs must fail */
	reset_world();
	struct page *big = __rmqueue_smallest(&zone, 10, MIGRATE_MOVABLE);
	check(big == &pool[0], "exhaust: order-10 alloc");
	check(__rmqueue_smallest(&zone, 0, MIGRATE_MOVABLE) == NULL, "exhaust: alloc fails when empty");
	check(total_free_pages() == 0, "exhaust: nothing free");
	__free_one_page(big, 0, &zone, 10, MIGRATE_MOVABLE);
	check(total_free_pages() == 1024, "exhaust: full recovery");

	/* 8. type separation: no fallback in scope — an UNMOVABLE alloc must
	 * FAIL while only MOVABLE blocks exist (upstream would steal via
	 * rmqueue_fallback; documented out of scope) */
	reset_world();
	check(__rmqueue_smallest(&zone, 0, MIGRATE_UNMOVABLE) == NULL,
	      "types: no cross-type allocation without fallback");
	check(total_free_pages() == 1024, "types: failed alloc changes nothing");
	/* but once an UNMOVABLE block exists, it is used, and expand fragments
	 * land on the UNMOVABLE list */
	struct page *ub = __rmqueue_smallest(&zone, 2, MIGRATE_MOVABLE);
	check(ub != NULL, "types: movable alloc for setup");
	__free_one_page(ub, ub - pool, &zone, 2, MIGRATE_UNMOVABLE);
	struct page *u = __rmqueue_smallest(&zone, 0, MIGRATE_UNMOVABLE);
	check(u != NULL, "types: unmovable alloc succeeds from unmovable list");
	check(count_blocks(1, MIGRATE_UNMOVABLE) == 1, "types: split fragment on unmovable list");
	check(count_blocks(1, MIGRATE_MOVABLE) == 0 || u - pool < 4, "types: movable small lists untouched");

	if (!fails) printf("selftest: PASS\n");
	return fails;
}
