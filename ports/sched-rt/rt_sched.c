/* Distilled SCHED_FIFO/SCHED_RR class logic (run-654) plus
 * root-group RT bandwidth throttling (run-660), from
 * kernel/sched/rt.c + kernel/sched/syscalls.c, v7.4-rc3.
 * See UPSTREAM.md for the source quotes. */
#include <stdint.h>

typedef uint32_t u32;
typedef uint64_t u64;
typedef int32_t s32;
typedef int64_t s64;

#define SCHED_OTHER 0
#define SCHED_FIFO 1
#define SCHED_RR 2
#define SCHED_BATCH 3
#define SCHED_IDLE 5
#define SCHED_DEADLINE 6
#define MAX_RT_PRIORITY 99
#define RR_TIMESLICE_TICKS 10
#define RR_INTERVAL_NS 100000000ULL

static int is_rt(u32 policy)
{
	return policy == SCHED_FIFO || policy == SCHED_RR;
}

static int valid_priority(u32 policy, s32 priority)
{
	if (priority < 0 || priority > MAX_RT_PRIORITY)
		return 0;
	return is_rt(policy) == (priority != 0);
}

static u64 rr_interval_ns(u32 policy)
{
	return policy == SCHED_RR ? RR_INTERVAL_NS : 0;
}

static int needs_privilege(u32 old_policy, s32 old_priority,
			   u32 new_policy, s32 new_priority,
			   int old_reset, int new_reset, int same_owner)
{
	if (is_rt(new_policy)) {
		if (new_policy != old_policy)
			return 1;
		if (new_priority > old_priority)
			return 1;
	}
	if (!same_owner)
		return 1;
	if (old_reset && !new_reset)
		return 1;
	return 0;
}

static u32 class_rank(u32 policy)
{
	if (policy == SCHED_DEADLINE)
		return 3;
	if (is_rt(policy))
		return 2;
	return 1;
}

struct candidate {
	u32 policy;
	s32 priority;
	u64 seq;
};

static int beats(const struct candidate *a, const struct candidate *b)
{
	u32 ra = class_rank(a->policy), rb = class_rank(b->policy);

	if (ra != rb)
		return ra > rb;
	if (a->priority != b->priority)
		return a->priority > b->priority;
	return a->seq < b->seq;
}

/* Returns new slice; *requeue set when the task goes to the tail. */
static u32 rr_tick(u32 policy, u32 slice, int has_equal_peer, int *requeue)
{
	u32 left;

	*requeue = 0;
	if (policy != SCHED_RR)
		return slice;
	left = slice ? slice - 1 : 0;
	if (left != 0)
		return left;
	*requeue = has_equal_peer;
	return RR_TIMESLICE_TICKS;
}

/* ---- RT bandwidth throttling (run-660) ---- */
#define RT_PERIOD_DEFAULT_US 1000000
#define RT_RUNTIME_DEFAULT_US 950000
#define RT_RUNTIME_INF (-1)

static int valid_rt_period(s32 period_us)
{
	return period_us >= 1;
}

static int valid_rt_runtime(s32 runtime_us, s32 period_us)
{
	return runtime_us == RT_RUNTIME_INF ||
		(runtime_us >= 0 && runtime_us <= period_us);
}

static int valid_rt_pair(s32 period_us, s32 runtime_us)
{
	return valid_rt_period(period_us) &&
		valid_rt_runtime(runtime_us, period_us);
}

struct rt_bw {
	s32 period_us;
	s32 runtime_us;
	u64 time_us;
	u64 anchor_us;
};

static void rt_bw_init(struct rt_bw *bw)
{
	bw->period_us = RT_PERIOD_DEFAULT_US;
	bw->runtime_us = RT_RUNTIME_DEFAULT_US;
	bw->time_us = 0;
	bw->anchor_us = 0;
}

/* do_sched_rt_period_timer: subtract one runtime per whole
 * period elapsed, saturating; INF clears the accrual. */
static void rt_bw_replenish(struct rt_bw *bw, u64 now_us)
{
	u64 period, periods, credit;

	if (bw->period_us < 1 || now_us <= bw->anchor_us)
		return;
	period = (u64)bw->period_us;
	periods = (now_us - bw->anchor_us) / period;
	if (periods == 0)
		return;
	bw->anchor_us += periods * period;
	if (bw->runtime_us == RT_RUNTIME_INF) {
		bw->time_us = 0;
		return;
	}
	credit = periods * (u64)(bw->runtime_us > 0 ? bw->runtime_us : 0);
	bw->time_us = bw->time_us > credit ? bw->time_us - credit : 0;
}

/* sched_rt_runtime_exceeded: strict >, finite runtime below
 * the period only. */
static int rt_bw_throttled(struct rt_bw *bw, u64 now_us)
{
	rt_bw_replenish(bw, now_us);
	return bw->runtime_us >= 0 && bw->runtime_us < bw->period_us &&
		bw->time_us > (u64)bw->runtime_us;
}

/* update_curr_rt: accrue, then answer exceeded. */
static int rt_bw_charge(struct rt_bw *bw, u64 now_us, u64 delta_us)
{
	rt_bw_replenish(bw, now_us);
	if (bw->runtime_us == RT_RUNTIME_INF)
		bw->time_us = 0;
	else if (bw->time_us > ~(u64)0 - delta_us)
		bw->time_us = ~(u64)0;
	else
		bw->time_us += delta_us;
	return bw->runtime_us >= 0 && bw->runtime_us < bw->period_us &&
		bw->time_us > (u64)bw->runtime_us;
}

/* sched_rt_handler write side: validate pair, apply, reset
 * accrual; 0 = EINVAL with state untouched (undo). */
static int rt_bw_set_period(struct rt_bw *bw, s32 period_us, u64 now_us)
{
	if (!valid_rt_pair(period_us, bw->runtime_us))
		return 0;
	bw->period_us = period_us;
	bw->time_us = 0;
	bw->anchor_us = now_us;
	return 1;
}

static int rt_bw_set_runtime(struct rt_bw *bw, s32 runtime_us, u64 now_us)
{
	if (!valid_rt_pair(bw->period_us, runtime_us))
		return 0;
	bw->runtime_us = runtime_us;
	bw->time_us = 0;
	bw->anchor_us = now_us;
	return 1;
}
