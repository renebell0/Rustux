/* timer_wheel.c — distilled extraction of kernel/time/timer.c's
 * algorithmic wheel core (torvalds/master @ 28a23309c).
 *
 * Extraction contract: every function body is verbatim upstream except
 * for the environmental machinery that cannot exist in userspace:
 *   - spinlock/irq locking (single-threaded harness)
 *   - per-cpu bases, TIMER_MIGRATING migration path (single base, cpu 0)
 *   - nohz/dyntick trigger, deferrable wheel (single wheel)
 *   - debugobjects, tracepoints, lockdep, static keys
 *   - TIMER_IRQSAFE unlock/relock dance around callbacks
 * What remains IS the algorithm: wheel geometry, bucket index math,
 * cascade-on-collect, pending bitmap, next_expiry tracking with
 * recalc, the __mod_timer same-bucket fast path, delete/shutdown.
 *
 * jiffies is a harness-controlled global; __run_timers is driven
 * exactly like run_timer_softirq does.
 */
#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>
#include "timer_wheel.h"

/* ---- wheel geometry (verbatim include/linux/timer.h + timer.c) ---- */

extern unsigned long jiffies;	/* harness-controlled */

#define time_before(a,b)	((long)((b)-(a)) > 0)
#define time_after(a,b)		((long)((a)-(b)) > 0)
#define time_before_eq(a,b)	((long)((b)-(a)) >= 0)
#define time_after_eq(a,b)	((long)((a)-(b)) >= 0)

#define WRITE_ONCE(x,v)		((x) = (v))
#define READ_ONCE(x)		(x)
#define WARN_ON_ONCE(x)		(0)

#define HLIST_HEAD_INIT { NULL }
#define hlist_entry(ptr,type,member) \
	((type *)((char *)(ptr) - offsetof(type, member)))
#define hlist_entry_safe(ptr,type,member) \
	({ typeof(ptr) ____ptr = (ptr); \
	   ____ptr ? hlist_entry(____ptr, type, member) : NULL; })

static inline void INIT_HLIST_NODE(struct hlist_node *h)
{
	h->next = NULL;
	h->pprev = NULL;
}

static inline void INIT_HLIST_HEAD(struct hlist_head *h)
{
	h->first = NULL;
}

static inline int hlist_unhashed(const struct hlist_node *h)
{
	return !h->pprev;
}

static inline int hlist_empty(const struct hlist_head *h)
{
	return !h->first;
}

static inline void __hlist_del(struct hlist_node *n)
{
	struct hlist_node *next = n->next;
	struct hlist_node **pprev = n->pprev;

	*pprev = next;
	if (next)
		next->pprev = pprev;
}

static inline void hlist_add_head(struct hlist_node *n, struct hlist_head *h)
{
	struct hlist_node *first = h->first;

	n->next = first;
	if (first)
		first->pprev = &n->next;
	h->first = n;
	n->pprev = &h->first;
}

static inline bool hlist_is_singular_node(struct hlist_node *n,
					  struct hlist_head *h)
{
	return !n->next && n->pprev == &h->first;
}

static inline void hlist_move_list(struct hlist_head *old,
				   struct hlist_head *new)
{
	new->first = old->first;
	if (new->first)
		new->first->pprev = &new->first;
	old->first = NULL;
}

/* bitmap over pending_map */
static inline void __set_bit(int nr, unsigned long *addr)
{
	addr[nr / 64] |= 1UL << (nr % 64);
}
static inline void __clear_bit(int nr, unsigned long *addr)
{
	addr[nr / 64] &= ~(1UL << (nr % 64));
}
static inline int __test_and_clear_bit(int nr, unsigned long *addr)
{
	unsigned long old = addr[nr / 64];
	addr[nr / 64] = old & ~(1UL << (nr % 64));
	return !!(old & (1UL << (nr % 64)));
}
static unsigned long find_next_bit(const unsigned long *addr,
				   unsigned long size, unsigned long offset)
{
	unsigned long i;
	for (i = offset; i < size; i++)
		if (addr[i / 64] & (1UL << (i % 64)))
			return i;
	return size;
}

/* ---- upstream include/linux/timer.h interface bits ---- */

#define TIMER_CPUMASK		0x0003FFFF
#define TIMER_MIGRATING		0x00040000
#define TIMER_DEFERRABLE	0x00080000
#define TIMER_PINNED		0x00100000
#define TIMER_IRQSAFE		0x00200000
#define TIMER_INIT_FLAGS	(TIMER_DEFERRABLE | TIMER_PINNED | TIMER_IRQSAFE)
#define TIMER_ARRAYSHIFT	22
#define TIMER_ARRAYMASK		0xFFC00000
#define TIMER_NEXT_MAX_DELTA	((1UL << 30) - 1)

/* ---- upstream kernel/time/timer.c wheel geometry (verbatim) ---- */

#define LVL_CLK_SHIFT	3
#define LVL_CLK_DIV	(1UL << LVL_CLK_SHIFT)
#define LVL_CLK_MASK	(LVL_CLK_DIV - 1)
#define LVL_SHIFT(n)	((n) * LVL_CLK_SHIFT)
#define LVL_GRAN(n)	(1UL << LVL_SHIFT(n))
#define LVL_START(n)	((LVL_SIZE - 1) << (((n) - 1) * LVL_CLK_SHIFT))
#define LVL_BITS	6
#define LVL_SIZE	(1UL << LVL_BITS)
#define LVL_MASK	(LVL_SIZE - 1)
#define LVL_OFFS(n)	((n) * LVL_SIZE)
#define LVL_DEPTH	9	/* HZ > 100 */
#define WHEEL_TIMEOUT_CUTOFF	(LVL_START(LVL_DEPTH))
#define WHEEL_TIMEOUT_MAX	(WHEEL_TIMEOUT_CUTOFF - LVL_GRAN(LVL_DEPTH - 1))
#define WHEEL_SIZE	(LVL_SIZE * LVL_DEPTH)

struct timer_base {
	struct hlist_head	vectors[WHEEL_SIZE];
	unsigned long		pending_map[(WHEEL_SIZE + 63) / 64];
	unsigned long		clk;
	unsigned long		next_expiry;
	bool			next_expiry_recalc;
	bool			timers_pending;
	struct timer_list	*running_timer;
};

/* ================= upstream functions, verbatim-modulo-environment ================= */

static inline unsigned int timer_get_idx(struct timer_list *timer)
{
	return (timer->flags & TIMER_ARRAYMASK) >> TIMER_ARRAYSHIFT;
}

static inline void timer_set_idx(struct timer_list *timer, unsigned int idx)
{
	timer->flags = (timer->flags & ~TIMER_ARRAYMASK) |
			idx << TIMER_ARRAYSHIFT;
}

static inline unsigned calc_index(unsigned long expires, unsigned lvl,
				  unsigned long *bucket_expiry)
{
	expires = (expires >> LVL_SHIFT(lvl)) + 1;
	*bucket_expiry = expires << LVL_SHIFT(lvl);
	return LVL_OFFS(lvl) + (expires & LVL_MASK);
}

static int calc_wheel_index(unsigned long expires, unsigned long clk,
			    unsigned long *bucket_expiry)
{
	unsigned long delta = expires - clk;
	unsigned int idx;

	if (delta < LVL_START(1)) {
		idx = calc_index(expires, 0, bucket_expiry);
	} else if (delta < LVL_START(2)) {
		idx = calc_index(expires, 1, bucket_expiry);
	} else if (delta < LVL_START(3)) {
		idx = calc_index(expires, 2, bucket_expiry);
	} else if (delta < LVL_START(4)) {
		idx = calc_index(expires, 3, bucket_expiry);
	} else if (delta < LVL_START(5)) {
		idx = calc_index(expires, 4, bucket_expiry);
	} else if (delta < LVL_START(6)) {
		idx = calc_index(expires, 5, bucket_expiry);
	} else if (delta < LVL_START(7)) {
		idx = calc_index(expires, 6, bucket_expiry);
	} else if (LVL_DEPTH > 8 && delta < LVL_START(8)) {
		idx = calc_index(expires, 7, bucket_expiry);
	} else if ((long) delta < 0) {
		idx = clk & LVL_MASK;
		*bucket_expiry = clk;
	} else {
		if (delta >= WHEEL_TIMEOUT_CUTOFF)
			expires = clk + WHEEL_TIMEOUT_MAX;

		idx = calc_index(expires, LVL_DEPTH - 1, bucket_expiry);
	}
	return idx;
}

static void
enqueue_timer(struct timer_base *base, struct timer_list *timer,
	      unsigned int idx, unsigned long bucket_expiry)
{

	hlist_add_head(&timer->entry, base->vectors + idx);
	__set_bit(idx, base->pending_map);
	timer_set_idx(timer, idx);

	if (time_before(bucket_expiry, base->next_expiry)) {
		WRITE_ONCE(base->next_expiry, bucket_expiry);
		base->timers_pending = true;
		base->next_expiry_recalc = false;
	}
}

static void internal_add_timer(struct timer_base *base, struct timer_list *timer)
{
	unsigned long bucket_expiry;
	unsigned int idx;

	idx = calc_wheel_index(timer->expires, base->clk, &bucket_expiry);
	enqueue_timer(base, timer, idx, bucket_expiry);
}

static inline void detach_timer(struct timer_list *timer, bool clear_pending)
{
	struct hlist_node *entry = &timer->entry;

	__hlist_del(entry);
	if (clear_pending)
		WRITE_ONCE(entry->pprev, NULL);
	entry->next = (void *)0xDEAD0001;
}

static int detach_if_pending(struct timer_list *timer, struct timer_base *base,
			     bool clear_pending)
{
	unsigned idx = timer_get_idx(timer);

	if (!timer_pending(timer))
		return 0;

	if (hlist_is_singular_node(&timer->entry, base->vectors + idx)) {
		__clear_bit(idx, base->pending_map);
		base->next_expiry_recalc = true;
	}

	detach_timer(timer, clear_pending);
	return 1;
}

static inline void __forward_timer_base(struct timer_base *base,
					unsigned long basej)
{
	if (time_before_eq(basej, base->clk))
		return;

	if (time_after(base->next_expiry, basej)) {
		base->clk = basej;
	} else {
		if (WARN_ON_ONCE(time_before(base->next_expiry, base->clk)))
			return;
		base->clk = base->next_expiry;
	}

}

static inline void forward_timer_base(struct timer_base *base)
{
	__forward_timer_base(base, READ_ONCE(jiffies));
}

/* Single-base __mod_timer: in the harness there is exactly one base, so
 * lock_timer_base is a no-op grab of THE base and the migration branch
 * is unreachable (base == new_base always). */
#define MOD_TIMER_NOTPENDING	0x04
#define MOD_TIMER_REDUCE	0x02
#define MOD_TIMER_PENDING_ONLY	0x01

extern struct timer_base tw_base;

static int __mod_timer(struct timer_list *timer, unsigned long expires,
		       unsigned int options)
{
	unsigned long clk = 0, bucket_expiry;
	struct timer_base *base;
	unsigned int idx = ~0u;
	int ret = 0;

	if (!(options & MOD_TIMER_NOTPENDING) && timer_pending(timer)) {
		long diff = timer->expires - expires;

		if (!diff)
			return 1;
		if (options & MOD_TIMER_REDUCE && diff <= 0)
			return 1;

		base = &tw_base;
		if (!timer->function)
			goto out_unlock;

		forward_timer_base(base);

		if (timer_pending(timer) && (options & MOD_TIMER_REDUCE) &&
		    time_before_eq(timer->expires, expires)) {
			ret = 1;
			goto out_unlock;
		}

		clk = base->clk;
		idx = calc_wheel_index(expires, clk, &bucket_expiry);

		if (idx == timer_get_idx(timer)) {
			if (!(options & MOD_TIMER_REDUCE))
				timer->expires = expires;
			else if (time_after(timer->expires, expires))
				timer->expires = expires;
			ret = 1;
			goto out_unlock;
		}
	} else {
		base = &tw_base;
		if (!timer->function)
			goto out_unlock;

		forward_timer_base(base);
	}

	ret = detach_if_pending(timer, base, false);
	if (!ret && (options & MOD_TIMER_PENDING_ONLY))
		goto out_unlock;

	timer->expires = expires;
	if (idx != ~0u && clk == base->clk)
		enqueue_timer(base, timer, idx, bucket_expiry);
	else
		internal_add_timer(base, timer);

out_unlock:
	return ret;
}

static int mod_timer(struct timer_list *timer, unsigned long expires)
{
	return __mod_timer(timer, expires, 0);
}

static int mod_timer_pending(struct timer_list *timer, unsigned long expires)
{
	return __mod_timer(timer, expires, MOD_TIMER_PENDING_ONLY);
}

static int timer_reduce(struct timer_list *timer, unsigned long expires)
{
	return __mod_timer(timer, expires, MOD_TIMER_REDUCE);
}

static void add_timer(struct timer_list *timer)
{
	if (WARN_ON_ONCE(timer_pending(timer)))
		return;
	__mod_timer(timer, timer->expires, MOD_TIMER_NOTPENDING);
}

static int __timer_delete(struct timer_list *timer, bool shutdown)
{
	int ret = 0;

	if (timer_pending(timer) || shutdown) {
		ret = detach_if_pending(timer, &tw_base, true);
		if (shutdown)
			timer->function = NULL;
	}

	return ret;
}

static int timer_delete(struct timer_list *timer)
{
	return __timer_delete(timer, false);
}

static int timer_shutdown(struct timer_list *timer)
{
	return __timer_delete(timer, true);
}

static void expire_timers(struct timer_base *base, struct hlist_head *head)
{
	while (!hlist_empty(head)) {
		struct timer_list *timer;
		void (*fn)(struct timer_list *);

		timer = hlist_entry(head->first, struct timer_list, entry);

		base->running_timer = timer;
		detach_timer(timer, true);

		fn = timer->function;

		if (WARN_ON_ONCE(!fn)) {
			base->running_timer = NULL;
			continue;
		}

		fn(timer);
		base->running_timer = NULL;
	}
}

static int collect_expired_timers(struct timer_base *base,
				  struct hlist_head *heads)
{
	unsigned long clk = base->clk = base->next_expiry;
	struct hlist_head *vec;
	int i, levels = 0;
	unsigned int idx;

	for (i = 0; i < LVL_DEPTH; i++) {
		idx = (clk & LVL_MASK) + i * LVL_SIZE;

		if (__test_and_clear_bit(idx, base->pending_map)) {
			vec = base->vectors + idx;
			hlist_move_list(vec, heads++);
			levels++;
		}
		if (clk & LVL_CLK_MASK)
			break;
		clk >>= LVL_CLK_SHIFT;
	}
	return levels;
}

static int next_pending_bucket(struct timer_base *base, unsigned offset,
			       unsigned clk)
{
	unsigned pos, start = offset + clk;
	unsigned end = offset + LVL_SIZE;

	pos = find_next_bit(base->pending_map, end, start);
	if (pos < end)
		return pos - start;

	pos = find_next_bit(base->pending_map, start, offset);
	return pos < start ? pos + LVL_SIZE - start : -1;
}

static void timer_recalc_next_expiry(struct timer_base *base)
{
	unsigned long clk, next, adj;
	unsigned lvl, offset = 0;

	next = base->clk + TIMER_NEXT_MAX_DELTA;
	clk = base->clk;
	for (lvl = 0; lvl < LVL_DEPTH; lvl++, offset += LVL_SIZE) {
		int pos = next_pending_bucket(base, offset, clk & LVL_MASK);
		unsigned long lvl_clk = clk & LVL_CLK_MASK;

		if (pos >= 0) {
			unsigned long tmp = clk + (unsigned long) pos;

			tmp <<= LVL_SHIFT(lvl);
			if (time_before(tmp, next))
				next = tmp;

			if (pos <= ((LVL_CLK_DIV - lvl_clk) & LVL_CLK_MASK))
				break;
		}
		adj = lvl_clk ? 1 : 0;
		clk >>= LVL_CLK_SHIFT;
		clk += adj;
	}

	WRITE_ONCE(base->next_expiry, next);
	base->next_expiry_recalc = false;
	base->timers_pending = !(next == base->clk + TIMER_NEXT_MAX_DELTA);
}

/* Harness-adapted __run_timers: verbatim except 'jiffies' is our global
 * (in upstream it is the real one) and the WARN_ON_ONCE. */
static inline void __run_timers(struct timer_base *base)
{
	struct hlist_head heads[LVL_DEPTH];
	int levels;

	if (base->running_timer)
		return;

	while (time_after_eq(jiffies, base->clk) &&
	       time_after_eq(jiffies, base->next_expiry)) {
		levels = collect_expired_timers(base, heads);

		base->clk++;
		timer_recalc_next_expiry(base);

		while (levels--)
			expire_timers(base, heads + levels);
	}
}

/* upstream init_timers (single-base variant) */
static void tw_init_base(struct timer_base *base)
{
	int i;

	for (i = 0; i < WHEEL_SIZE; i++)
		INIT_HLIST_HEAD(base->vectors + i);
	for (i = 0; i < (int)((WHEEL_SIZE + 63) / 64); i++)
		base->pending_map[i] = 0;
	base->clk = jiffies;
	base->next_expiry = jiffies + TIMER_NEXT_MAX_DELTA;
	base->next_expiry_recalc = false;
	base->timers_pending = false;
	base->running_timer = NULL;
}
