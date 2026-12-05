/* buddy_core.c — distilled extraction of mm/page_alloc.c's buddy
 * allocator core (torvalds/master @ 28a23309c). Verbatim bodies minus:
 * zone-spanning memmap validation (single contiguous zone), compaction
 * capture, page reporting/shuffle, guard pages, CMA/isolate types,
 * rmqueue fallbacks (alloc fails when the preferred type's lists are
 * empty — documented scope), HWPoison/KASAN/init-on-free. What remains
 * IS the buddy algorithm: XOR buddy math, merge-while-free with
 * pageblock type rules, split-while-alloc expand, exact accounting.
 * Harness constants: pageblock_order=4 (upstream x86 uses 9 — denser
 * pageblock interaction for testing), MAX_PAGE_ORDER=10 (upstream). */
#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>
#include "buddy_core.h"

#define MAX_PAGE_ORDER	10
#define NR_PAGE_ORDERS	(MAX_PAGE_ORDER + 1)
#define pageblock_order	4
#define pageblock_nr_pages (1 << pageblock_order)

#define MIGRATE_UNMOVABLE	0
#define MIGRATE_MOVABLE		1
#define MIGRATE_RECLAIMABLE	2
#define MIGRATE_PCPTYPES	3

/* list machinery — index-free, pointer-form like upstream; the harness
 * canonicalizes. */
struct list_head { struct list_head *next, *prev; };
static inline void INIT_LIST_HEAD(struct list_head *l) { l->next = l; l->prev = l; }
static inline void __list_add(struct list_head *n, struct list_head *p, struct list_head *x)
{ x->prev = n; n->next = x; n->prev = p; p->next = n; }
static inline void list_add(struct list_head *n, struct list_head *h) { __list_add(n, h, h->next); }
static inline void list_add_tail(struct list_head *n, struct list_head *h) { __list_add(n, h->prev, h); }
static inline void list_del(struct list_head *e)
{ e->next->prev = e->prev; e->prev->next = e->next; e->next = NULL; e->prev = NULL; }
#define list_entry(p,t,m) ((t*)((char*)(p) - offsetof(t,m)))
#define list_first_entry_or_null(h,t,m) \
	((h)->next == (h) ? NULL : list_entry((h)->next, t, m))

struct free_area {
	struct list_head	free_list[MIGRATE_PCPTYPES];
	unsigned long		nr_free;
};

struct zone {
	struct free_area	free_area[NR_PAGE_ORDERS];
	unsigned long		nr_free_pages_blocks;	/* zone NR_FREE_PAGES_BLOCKS gauge */
	long			nr_free_pages[MIGRATE_PCPTYPES]; /* account_freepages totals */
};

/* page model: index-addressed pool; page pointers are pool+idx */
struct page {
	struct list_head buddy_list;
	unsigned long	private;	/* buddy order when PageBuddy */
	int		buddy;		/* PageBuddy flag */
	int		mt;		/* pageblock migratetype (per-page for harness simplicity;
					   upstream stores per-pageblock bits — behaviorally
					   identical since all ops are pageblock-aligned) */
};

extern struct page pool[];
extern struct zone zone;
#define NPAGES	1024

static inline void set_page_private(struct page *p, unsigned long v) { p->private = v; }
static inline void __SetPageBuddy(struct page *p) { p->buddy = 1; }
static inline void __ClearPageBuddy(struct page *p) { p->buddy = 0; }
#define PageBuddy(p) ((p)->buddy)

static inline void account_freepages(struct zone *z, int nr, int mt)
{
	z->nr_free_pages[mt] += nr;
}

static inline void __mod_zone_page_state_blocks(struct zone *z, int nr)
{
	z->nr_free_pages_blocks += nr;
}

static inline int get_pageblock_migratetype(struct page *p) { return p->mt; }
static inline void set_pageblock_migratetype(struct page *p, int mt) { p->mt = mt; }
static inline int get_pfnblock_migratetype(struct page *p, unsigned long pfn)
{ (void)pfn; return p->mt; }
#define migratetype_is_mergeable(mt) ((mt) < MIGRATE_PCPTYPES)

static inline void set_buddy_order(struct page *page, unsigned int order)
{
	set_page_private(page, order);
	__SetPageBuddy(page);
}

/* ---- verbatim extraction below ---- */

static inline void __add_to_free_list(struct page *page, struct zone *zone,
				      unsigned int order, int migratetype,
				      bool tail)
{
	struct free_area *area = &zone->free_area[order];
	int nr_pages = 1 << order;

	if (tail)
		list_add_tail(&page->buddy_list, &area->free_list[migratetype]);
	else
		list_add(&page->buddy_list, &area->free_list[migratetype]);
	area->nr_free++;

	if (order >= pageblock_order)
		__mod_zone_page_state_blocks(zone, nr_pages);
}

static inline void __del_page_from_free_list(struct page *page, struct zone *zone,
					     unsigned int order, int migratetype)
{
	int nr_pages = 1 << order;

	list_del(&page->buddy_list);
	__ClearPageBuddy(page);
	set_page_private(page, 0);
	zone->free_area[order].nr_free--;

	if (order >= pageblock_order)
		__mod_zone_page_state_blocks(zone, -nr_pages);
}

static inline void del_page_from_free_list(struct page *page, struct zone *zone,
					   unsigned int order, int migratetype)
{
	__del_page_from_free_list(page, zone, order, migratetype);
	account_freepages(zone, -(1 << order), migratetype);
}

static inline struct page *get_page_from_free_area(struct free_area *area,
					    int migratetype)
{
	return list_first_entry_or_null(&area->free_list[migratetype],
					struct page, buddy_list);
}

static inline unsigned long
__find_buddy_pfn(unsigned long page_pfn, unsigned int order)
{
	return page_pfn ^ (1 << order);
}

static inline int page_is_buddy(struct page *page, struct page *buddy, unsigned int order)
{
	long idx = buddy - pool;
	if (idx < 0 || idx >= NPAGES)
		return 0;
	if (!PageBuddy(buddy))
		return 0;
	if (buddy->private != order)
		return 0;
	return 1;
}

static inline struct page *find_buddy_page_pfn(struct page *page,
			unsigned long pfn, unsigned int order, unsigned long *buddy_pfn)
{
	unsigned long __buddy_pfn = __find_buddy_pfn(pfn, order);
	struct page *buddy;

	buddy = page + (__buddy_pfn - pfn);
	if (buddy_pfn)
		*buddy_pfn = __buddy_pfn;

	if (page_is_buddy(page, buddy, order))
		return buddy;
	return NULL;
}

static inline bool
buddy_merge_likely(unsigned long pfn, unsigned long buddy_pfn,
		   struct page *page, unsigned int order)
{
	unsigned long higher_page_pfn;
	struct page *higher_page;

	if (order >= MAX_PAGE_ORDER - 1)
		return false;

	higher_page_pfn = buddy_pfn & pfn;
	higher_page = page + (higher_page_pfn - pfn);

	return find_buddy_page_pfn(higher_page, higher_page_pfn, order + 1,
			NULL) != NULL;
}

static void change_pageblock_range(struct page *pageblock_page,
				   int start_order, int migratetype)
{
	int nr_pageblocks = 1 << (start_order - pageblock_order);

	while (nr_pageblocks--) {
		set_pageblock_migratetype(pageblock_page, migratetype);
		pageblock_page += pageblock_nr_pages;
	}
}

static void __free_one_page(struct page *page,
		unsigned long pfn,
		struct zone *zone, unsigned int order,
		int migratetype)
{
	unsigned long buddy_pfn = 0;
	unsigned long combined_pfn;
	struct page *buddy;
	bool to_tail;

	account_freepages(zone, 1 << order, migratetype);

	while (order < MAX_PAGE_ORDER) {
		int buddy_mt = migratetype;

		buddy = find_buddy_page_pfn(page, pfn, order, &buddy_pfn);
		if (!buddy)
			goto done_merging;

		if (order >= pageblock_order) {
			buddy_mt = get_pfnblock_migratetype(buddy, buddy_pfn);

			if (migratetype != buddy_mt &&
			    (!migratetype_is_mergeable(migratetype) ||
			     !migratetype_is_mergeable(buddy_mt)))
				goto done_merging;
		}

		__del_page_from_free_list(buddy, zone, order, buddy_mt);

		if (buddy_mt != migratetype) {
			change_pageblock_range(buddy, order, migratetype);
		}

		combined_pfn = buddy_pfn & pfn;
		page = page + (combined_pfn - pfn);
		pfn = combined_pfn;
		order++;
	}

done_merging:
	set_buddy_order(page, order);

	to_tail = buddy_merge_likely(pfn, buddy_pfn, page, order);

	__add_to_free_list(page, zone, order, migratetype, to_tail);
}

static inline unsigned int expand(struct zone *zone, struct page *page, int low,
				  int high, int migratetype)
{
	unsigned int size = 1 << high;
	unsigned int nr_added = 0;

	while (high > low) {
		high--;
		size >>= 1;

		__add_to_free_list(&page[size], zone, high, migratetype, false);
		set_buddy_order(&page[size], high);
		nr_added += size;
	}

	return nr_added;
}

static void page_del_and_expand(struct zone *zone,
						struct page *page, int low,
						int high, int migratetype)
{
	int nr_pages = 1 << high;

	__del_page_from_free_list(page, zone, high, migratetype);
	nr_pages -= expand(zone, page, low, high, migratetype);
	account_freepages(zone, -nr_pages, migratetype);
}

static struct page *__rmqueue_smallest(struct zone *zone, unsigned int order,
						int migratetype)
{
	unsigned int current_order;
	struct free_area *area;
	struct page *page;

	for (current_order = order; current_order < NR_PAGE_ORDERS; ++current_order) {
		area = &(zone->free_area[current_order]);
		page = get_page_from_free_area(area, migratetype);
		if (!page)
			continue;

		page_del_and_expand(zone, page, order, current_order,
				    migratetype);
		return page;
	}

	return NULL;
}
