/* slub_core.c — distilled extraction of mm/slub.c's classic slab-page
 * machinery (torvalds/master 28a23309c). Verbatim where the upstream
 * shape survives: get/set_freepointer, build_slab_freelist ordering,
 * the __slab_free full/partial/empty state machine incl. min_partial
 * retention. Distilled-classic where sheaves replaced the shape: the
 * c->freelist/c->page fastpath and partial-slab activation. Stripped:
 * locking/cmpxchg (single-threaded harness), sheaves/barn, debug,
 * random, NUMA, memcg, kfence. Single kmem_cache, single node. */
#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>

#define PAGE_SIZE	4096
#define MAXSLABS	16

struct slab {
	void		*freelist;
	int		inuse;
	int		objects;
	int		on_partial;
	int		active;
	unsigned char	mem[PAGE_SIZE];
};

struct kmem_cache {
	int		size;
	int		min_partial;
	struct slab	*c_page;
	void		*c_freelist;
	struct slab	*partial[MAXSLABS];
	int		nr_partial;
};

extern struct kmem_cache cache;
extern struct slab slabs[MAXSLABS];
extern int slabs_used;

/* verbatim freepointer primitives: fp lives in the free object itself */
static inline void *get_freepointer(struct kmem_cache *s, void *object)
{
	(void)s;
	return *(void **)object;
}

static inline void set_freepointer(struct kmem_cache *s, void *object, void *fp)
{
	(void)s;
	*(void **)object = fp;
}

static inline void *obj_at(struct kmem_cache *s, struct slab *slab, int idx)
{
	return slab->mem + idx * s->size;
}

/* build_slab_freelist — verbatim ordering: chains objects in layout
 * order, last points to NULL */
static inline void build_slab_freelist(struct kmem_cache *s, struct slab *slab, int start)
{
	int i;
	void *cur, *next;

	if (start >= slab->objects) {
		slab->freelist = NULL;
		return;
	}
	cur = obj_at(s, slab, start);
	slab->freelist = cur;
	for (i = start + 1; i < slab->objects; i++) {
		next = obj_at(s, slab, i);
		set_freepointer(s, cur, next);
		cur = next;
	}
	set_freepointer(s, cur, NULL);
}

static inline struct slab *slab_of(struct kmem_cache *s, void *object)
{
	int i;
	(void)s;
	for (i = 0; i < slabs_used; i++) {
		unsigned char *p = (unsigned char *)object;
		if (slabs[i].active && p >= slabs[i].mem && p < slabs[i].mem + PAGE_SIZE)
			return &slabs[i];
	}
	return NULL;
}

static inline void add_partial(struct kmem_cache *s, struct slab *slab, int tail)
{
	int i;
	if (slab->on_partial)
		return;
	if (tail) {
		s->partial[s->nr_partial++] = slab;
	} else {
		for (i = s->nr_partial; i > 0; i--)
			s->partial[i] = s->partial[i-1];
		s->partial[0] = slab;
		s->nr_partial++;
	}
	slab->on_partial = 1;
}

static inline void remove_partial(struct kmem_cache *s, struct slab *slab)
{
	int i, j;
	for (i = 0; i < s->nr_partial; i++) {
		if (s->partial[i] == slab) {
			for (j = i; j + 1 < s->nr_partial; j++)
				s->partial[j] = s->partial[j+1];
			s->nr_partial--;
			break;
		}
	}
	slab->on_partial = 0;
}

static inline struct slab *new_slab(struct kmem_cache *s)
{
	struct slab *slab;
	if (slabs_used >= MAXSLABS)
		return NULL;
	slab = &slabs[slabs_used++];
	slab->active = 1;
	slab->objects = PAGE_SIZE / s->size;
	slab->inuse = 0;
	slab->on_partial = 0;
	build_slab_freelist(s, slab, 0);
	return slab;
}

static inline void discard_slab(struct kmem_cache *s, struct slab *slab)
{
	(void)s;
	slab->active = 0;
	slab->freelist = NULL;
}

/* verbatim-distilled __slab_free state machine (cnt=1 single-threaded) */
static inline void __slab_free(struct kmem_cache *s, struct slab *slab, void *object)
{
	bool was_full;
	int new_inuse;

	was_full = (slab->freelist == NULL);

	set_freepointer(s, object, slab->freelist);
	slab->freelist = object;
	new_inuse = --slab->inuse;

	/* partial->partial, no list handling needed */
	if (!was_full && new_inuse)
		return;

	/* full/partial->empty with enough partials already: release slab */
	if (!new_inuse && s->nr_partial >= s->min_partial) {
		if (!was_full)
			remove_partial(s, slab);
		discard_slab(s, slab);
		return;
	}

	/* full->partial (or full->empty below retention): joins partial */
	if (was_full)
		add_partial(s, slab, 1);
	/* partial->empty onlist under retention: stays on partial */
}

static inline void activate_slab(struct kmem_cache *s, struct slab *slab)
{
	s->c_page = slab;
	s->c_freelist = slab->freelist;
	slab->freelist = NULL;	/* frozen while active */
	if (slab->on_partial)
		remove_partial(s, slab);
}

static inline void *alloc_from_current(struct kmem_cache *s)
{
	void *object = s->c_freelist;
	if (!object)
		return NULL;
	s->c_freelist = get_freepointer(s, object);
	s->c_page->inuse++;
	return object;
}

static inline void *slab_alloc(struct kmem_cache *s)
{
	void *object;

	object = alloc_from_current(s);
	if (object)
		return object;

	/* current slab exhausted: drop as current (full, on no list) */
	s->c_page = NULL;

	/* try partial list first */
	if (s->nr_partial > 0) {
		activate_slab(s, s->partial[0]);
		object = alloc_from_current(s);
		if (object)
			return object;
	}

	/* fresh slab */
	{
		struct slab *slab = new_slab(s);
		if (!slab)
			return NULL;
		activate_slab(s, slab);
		return alloc_from_current(s);
	}
}

static inline void slab_free(struct kmem_cache *s, void *object)
{
	struct slab *slab = slab_of(s, object);

	if (slab == s->c_page) {
		set_freepointer(s, object, s->c_freelist);
		s->c_freelist = object;
		slab->inuse--;
		return;
	}
	__slab_free(s, slab, object);
}
