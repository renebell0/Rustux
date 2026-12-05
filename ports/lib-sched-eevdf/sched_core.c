/*
 * Distilled extraction of kernel/sched/fair.c EEVDF vruntime/deadline
 * accounting core (master 28a23309c). Single flat cfs_rq, no group
 * scheduling (h_load.weight == weight), no PELT, no migration, no
 * bandwidth control, no delayed dequeue, no buddies, no protect-slice.
 * Curr is NOT in the timeline tree while running — set_next dequeues it,
 * put_prev re-enqueues without re-placement (upstream lines 15551/10362);
 * sum_w_vruntime membership follows tree membership exactly.
 * Timeline is a sequence ordered by (deadline, insertion seq) — the
 * rbtree in-order ordering exactly (rotations preserve in-order).
 * TICK_NSEC assumes HZ=1000. All sched_feat() defaults as upstream.
 */
#include <stdint.h>
#include <stddef.h>

typedef uint64_t u64; typedef int64_t s64; typedef uint32_t u32;
typedef unsigned long ulong;

#define SCHED_FIXEDPOINT_SHIFT 10
#define NICE_0_LOAD_SHIFT (SCHED_FIXEDPOINT_SHIFT + SCHED_FIXEDPOINT_SHIFT)
#define NICE_0_LOAD (1L << NICE_0_LOAD_SHIFT)
#define WMULT_SHIFT 32
#define WMULT_CONST (~0U)
#define TICK_NSEC 1000000ULL
#define BASE_SLICE 700000ULL

#define ENQUEUE_WAKEUP  0x0001
#define ENQUEUE_INITIAL 0x00080000
#define ENQUEUE_QUEUED  0x00200000

static inline ulong scale_load_down(ulong w)
{
	if (w)
		w = w >> SCHED_FIXEDPOINT_SHIFT;
	if (w < 2)
		w = 2;
	if (w == 0) /* unreachable when input nonzero; matches max(2UL, ...) */
		w = 2;
	return w;
}
/* upstream: if (__w) __w = max(2UL, __w >> SHIFT); -- zero stays zero */
static inline ulong scale_load_down_upstream(ulong w)
{
	if (w) {
		w = w >> SCHED_FIXEDPOINT_SHIFT;
		if (w < 2)
			w = 2;
	}
	return w;
}

struct load_weight {
	ulong weight;
	u32 inv_weight;
};

static inline int fls64(u64 x)
{
	int r = 0;
	while (x) { r++; x >>= 1; }
	return r;
}

static void update_inv_weight(struct load_weight *lw)
{
	ulong w;
	if (lw->inv_weight)
		return;
	w = scale_load_down_upstream(lw->weight);
	if (w >= WMULT_CONST)
		lw->inv_weight = 1;
	else if (!w)
		lw->inv_weight = WMULT_CONST;
	else
		lw->inv_weight = WMULT_CONST / w;
}

static inline u64 mul_u32_u32(u32 a, u32 b) { return (u64)a * b; }
static inline u64 mul_u64_u32_shr(u64 a, u32 mul, unsigned int shift)
{
	return (u64)(((__uint128_t)a * mul) >> shift);
}

static s64 div64_long(s64 x, s64 y) { return x / y; } /* trunc toward zero, same as kernel */

static u64 eevdf_calc_delta(u64 delta_exec, ulong weight, struct load_weight *lw)
{
	u64 fact = scale_load_down_upstream(weight);
	u32 fact_hi = (u32)(fact >> 32);
	int shift = WMULT_SHIFT;
	int fs;
	update_inv_weight(lw);
	if (fact_hi) {
		fs = fls64(fact_hi);
		shift -= fs;
		fact >>= fs;
	}
	fact = mul_u32_u32((u32)fact, lw->inv_weight);
	fact_hi = (u32)(fact >> 32);
	if (fact_hi) {
		fs = fls64(fact_hi);
		shift -= fs;
		fact >>= fs;
	}
	return mul_u64_u32_shr(delta_exec, (u32)fact, shift);
}

#define MAX_ENTITIES 16

struct sched_entity {
	u64 vruntime;
	u64 deadline;
	u64 slice;
	s64 vlag;
	struct load_weight h_load;
	int on_rq;
	int in_tree;
	u64 ins_seq;	/* insertion sequence for rbtree-equal-key ordering */
	int present;	/* harness: entity exists */
};

struct cfs_rq {
	u64 zero_vruntime;
	s64 sum_w_vruntime;
	long sum_weight;
	unsigned int sum_shift;	/* stays 0: PARANOID_AVG is default-off */
	unsigned int nr_queued;	/* h_nr_queued: entities in tree */
	struct sched_entity *curr;
};

/* ---- verbatim-core extraction ---- */

static inline ulong avg_vruntime_weight(struct cfs_rq *cfs_rq, ulong w)
{
	if (cfs_rq->sum_shift) {
		w = w >> cfs_rq->sum_shift;
		if (w < 2)
			w = 2;
	}
	return w;
}

static inline s64 entity_key(struct cfs_rq *cfs_rq, struct sched_entity *se)
{
	return (s64)(se->vruntime - cfs_rq->zero_vruntime);
}

static void sum_w_vruntime_add(struct cfs_rq *cfs_rq, struct sched_entity *se)
{
	ulong weight = avg_vruntime_weight(cfs_rq, se->h_load.weight);
	s64 key = entity_key(cfs_rq, se);
	/* wrapping signed arithmetic matches kernel behavior in practice */
	cfs_rq->sum_w_vruntime += key * (s64)weight;
	cfs_rq->sum_weight += (long)weight;
}

static void sum_w_vruntime_sub(struct cfs_rq *cfs_rq, struct sched_entity *se)
{
	ulong weight = avg_vruntime_weight(cfs_rq, se->h_load.weight);
	s64 key = entity_key(cfs_rq, se);
	cfs_rq->sum_w_vruntime -= key * (s64)weight;
	cfs_rq->sum_weight -= (long)weight;
}

static void update_zero_vruntime(struct cfs_rq *cfs_rq, s64 delta)
{
	cfs_rq->sum_w_vruntime -= cfs_rq->sum_weight * delta;
	cfs_rq->zero_vruntime += (u64)delta;
}

static u64 avg_vruntime(struct cfs_rq *cfs_rq)
{
	struct sched_entity *curr = cfs_rq->curr;
	long weight = cfs_rq->sum_weight;
	s64 delta = 0;
	if (curr && !curr->on_rq)
		curr = NULL;
	if (weight) {
		s64 runtime = cfs_rq->sum_w_vruntime;
		if (curr) {
			ulong w = avg_vruntime_weight(cfs_rq, curr->h_load.weight);
			runtime += entity_key(cfs_rq, curr) * (s64)w;
			weight += (long)w;
		}
		if (runtime < 0)
			runtime -= (weight - 1);
		delta = div64_long(runtime, weight);
	} else if (curr) {
		delta = (s64)(curr->vruntime - cfs_rq->zero_vruntime);
	}
	update_zero_vruntime(cfs_rq, delta);
	return cfs_rq->zero_vruntime;
}

static u64 calc_delta_fair(u64 delta, struct sched_entity *se)
{
	if (se->h_load.weight != NICE_0_LOAD)
		delta = eevdf_calc_delta(delta, NICE_0_LOAD, &se->h_load);
	return delta;
}

static u64 clamp_s64(s64 v, s64 lo, s64 hi)
{
	if (v < lo) return (u64)lo;
	if (v > hi) return (u64)hi;
	return (u64)v;
}

/* cfs_rq_max_slice: max slice over tree entities and curr (flat model scan) */
static struct sched_entity entities[MAX_ENTITIES];
static struct sched_entity *tree[MAX_ENTITIES]; /* deadline-ordered */
static int tree_n;
static u64 seq_counter;

static u64 cfs_rq_max_slice(struct cfs_rq *cfs_rq)
{
	u64 max_slice = 0;
	int i;
	if (cfs_rq->curr && cfs_rq->curr->on_rq)
		max_slice = cfs_rq->curr->slice;
	for (i = 0; i < tree_n; i++)
		if (tree[i]->slice > max_slice)
			max_slice = tree[i]->slice;
	return max_slice;
}

static s64 entity_lag(struct cfs_rq *cfs_rq, struct sched_entity *se, u64 avruntime)
{
	u64 max_slice = cfs_rq_max_slice(cfs_rq) + TICK_NSEC;
	s64 vlag, limit;
	vlag = (s64)(avruntime - se->vruntime);
	limit = (s64)calc_delta_fair(max_slice, se);
	if (vlag < -limit) vlag = -limit;
	if (vlag > limit) vlag = limit;
	return vlag;
}

/* sched_delayed is never set in the distilled model */
static int update_entity_lag(struct cfs_rq *cfs_rq, struct sched_entity *se)
{
	u64 avruntime = avg_vruntime(cfs_rq);
	s64 vlag = entity_lag(cfs_rq, se, avruntime);
	se->vlag = vlag;
	return (s64)(avruntime - (u64)vlag) != (s64)se->vruntime;
}

static int update_deadline(struct cfs_rq *cfs_rq, struct sched_entity *se)
{
	if ((s64)(se->vruntime - se->deadline) < 0)
		return 0;
	se->slice = BASE_SLICE; /* custom_slice never set in distilled model */
	se->deadline = se->vruntime + calc_delta_fair(se->slice, se);
	avg_vruntime(cfs_rq);
	return 1;
}

static void place_entity(struct cfs_rq *cfs_rq, struct sched_entity *se, int flags)
{
	u64 vslice, vruntime = avg_vruntime(cfs_rq);
	unsigned int nr_queued = cfs_rq->nr_queued;
	int update_zero = 0;
	s64 lag = 0;
	se->slice = BASE_SLICE;
	vslice = calc_delta_fair(se->slice, se);
	if (flags & ENQUEUE_QUEUED)
		nr_queued -= 1;
	if (nr_queued && se->vlag) { /* PLACE_LAG default true */
		struct sched_entity *curr = cfs_rq->curr;
		long load;
		ulong weight;
		lag = se->vlag;
		load = cfs_rq->sum_weight;
		if (curr && curr->on_rq)
			load += (long)avg_vruntime_weight(cfs_rq, curr->h_load.weight);
		if (!load)
			load = 1;
		weight = avg_vruntime_weight(cfs_rq, se->h_load.weight);
		lag += div64_long(lag * (s64)weight, load);
		if ((long)weight > load)
			update_zero = 1;
	}
	se->vruntime = vruntime - (u64)lag;
	if (update_zero)
		update_zero_vruntime(cfs_rq, -lag);
	if (flags & ENQUEUE_INITIAL) /* PLACE_DEADLINE_INITIAL default true */
		vslice /= 2;
	se->deadline = se->vruntime + vslice;
}

static int vruntime_eligible(struct cfs_rq *cfs_rq, u64 vruntime)
{
	struct sched_entity *curr = cfs_rq->curr;
	s64 key, avg = cfs_rq->sum_w_vruntime;
	long load = cfs_rq->sum_weight;
	if (curr && curr->on_rq) {
		ulong weight = avg_vruntime_weight(cfs_rq, curr->h_load.weight);
		avg += entity_key(cfs_rq, curr) * (s64)weight;
		load += (long)weight;
	}
	key = (s64)(vruntime - cfs_rq->zero_vruntime);
	/* CONFIG_ARCH_SUPPORTS_INT128 on x86_64: exact 128-bit compare */
	return (__int128)avg >= (__int128)key * load;
}

static int entity_before(struct sched_entity *a, struct sched_entity *b)
{
	return (s64)(a->deadline - b->deadline) < 0;
}

/* timeline ordered by (deadline, ins_seq): rbtree in-order equivalent */
static void tree_insert(struct sched_entity *se)
{
	int i = tree_n;
	se->ins_seq = seq_counter++;
	while (i > 0 && entity_before(se, tree[i - 1]))
		i--;
	/* shift right */
	{
		int j;
		for (j = tree_n; j > i; j--)
			tree[j] = tree[j - 1];
	}
	tree[i] = se;
	tree_n++;
	se->in_tree = 1;
}

static void tree_remove(struct sched_entity *se)
{
	int i, j;
	for (i = 0; i < tree_n; i++)
		if (tree[i] == se)
			break;
	if (i == tree_n)
		return;
	for (j = i; j + 1 < tree_n; j++)
		tree[j] = tree[j + 1];
	tree_n--;
	se->in_tree = 0;
}

static void enqueue_entity_core(struct cfs_rq *cfs_rq, struct sched_entity *se, int flags)
{
	place_entity(cfs_rq, se, flags);
	sum_w_vruntime_add(cfs_rq, se);
	tree_insert(se);
	se->on_rq = 1;
	cfs_rq->nr_queued++;
}

static void dequeue_entity_core(struct cfs_rq *cfs_rq, struct sched_entity *se)
{
	update_entity_lag(cfs_rq, se);
	if (se->in_tree) {
		tree_remove(se);
		sum_w_vruntime_sub(cfs_rq, se);
	}
	se->on_rq = 0;
	cfs_rq->nr_queued--;
}

/*
 * Upstream invariant: the running entity is NOT in the timeline tree.
 * set_next_task_fair __dequeue_entity's the picked entity; put_prev_task_fair
 * re-enqueues the outgoing curr WITHOUT re-placement (vruntime/deadline
 * frozen as-is). sum_w_vruntime membership follows tree membership exactly,
 * so curr is never double-counted in avg_vruntime.
 * Re-enqueue helper: insert + sum-add at current key, no placement.
 */
static void reenqueue_no_place(struct cfs_rq *cfs_rq, struct sched_entity *se)
{
	sum_w_vruntime_add(cfs_rq, se);
	tree_insert(se);
}

static struct sched_entity *pick_eevdf_core(struct cfs_rq *cfs_rq);
/* switch curr to the pick winner, maintaining the invariant */
static struct sched_entity *pick_and_switch(struct cfs_rq *cfs_rq)
{
	struct sched_entity *next = pick_eevdf_core(cfs_rq);
	struct sched_entity *curr = cfs_rq->curr;
	if (!next)
		return NULL;
	if (next == curr)
		return curr;
	if (curr && curr->on_rq && !curr->in_tree)
		reenqueue_no_place(cfs_rq, curr);
	if (next->in_tree) {
		tree_remove(next);
		sum_w_vruntime_sub(cfs_rq, next);
	}
	return next;
}

/* pick: earliest-deadline eligible entity; curr tiebreak via entity_before */
static struct sched_entity *pick_eevdf_core(struct cfs_rq *cfs_rq)
{
	struct sched_entity *curr = cfs_rq->curr;
	struct sched_entity *best = NULL;
	int i;
	if (cfs_rq->nr_queued == 1)
		return (curr && curr->on_rq) ? curr : (tree_n ? tree[0] : NULL);
	if (curr && (!curr->on_rq || !vruntime_eligible(cfs_rq, curr->vruntime)))
		curr = NULL;
	for (i = 0; i < tree_n; i++) {
		if (vruntime_eligible(cfs_rq, tree[i]->vruntime)) {
			best = tree[i];
			break;
		}
	}
	if (!best || (curr && entity_before(curr, best)))
		best = curr;
	return best;
}
