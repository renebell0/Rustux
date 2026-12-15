/* Distilled SCHED_FIFO/SCHED_RR class logic (run-654), from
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
