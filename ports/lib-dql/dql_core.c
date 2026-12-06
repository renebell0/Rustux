/* lib/dynamic_queue_limits.c + header inlines — verbatim logic.
   jiffies modeled as a settable unsigned long; BITS_PER_LONG=64.
   READ_ONCE/WRITE_ONCE/smp_* collapse in single-threaded model. */
#include <stdint.h>
#include <string.h>
#include <stdbool.h>
#include <limits.h>

#define BITS_PER_LONG 64
#define DQL_HIST_LEN 4
#define DQL_HIST_ENT(dql, idx) ((dql)->history[(idx) % DQL_HIST_LEN])
#define DQL_MAX_OBJECT (UINT_MAX / 16)
#define DQL_MAX_LIMIT ((UINT_MAX / 2) - DQL_MAX_OBJECT)
#define BIT_MASK(nr) (1UL << ((nr) % BITS_PER_LONG))

#define POSDIFF(A, B) ((int)((A) - (B)) > 0 ? (A) - (B) : 0)
#define AFTER_EQ(A, B) ((int)((A) - (B)) >= 0)
#define time_after_eq(a, b) ((long)((a) - (b)) >= 0)
#define time_before(a, b) ((long)((a) - (b)) < 0)
#define time_before_eq(a, b) ((long)((a) - (b)) <= 0)
#define time_after(a, b) time_before(b, a)
#define max_t(t, a, b) (((t)(a)) > ((t)(b)) ? ((t)(a)) : ((t)(b)))
/* upstream minmax.h: clamp = min(max(val, lo), hi) — max first, so lo>hi yields hi */
#define clamp(v, lo, hi) ((v) > (lo) ? ((v) > (hi) ? (hi) : (v)) : ((lo) > (hi) ? (hi) : (lo)))
#define unlikely(x) (x)
#define READ_ONCE(x) (x)
#define WRITE_ONCE(x, v) ((x) = (v))
#define smp_rmb()
#define smp_wmb()
#define barrier()
#define WARN_ON_ONCE(c) (c)

typedef unsigned short u16;

struct dql {
	unsigned int	num_queued;
	unsigned int	adj_limit;
	unsigned int	last_obj_cnt;
	unsigned short	stall_thrs;
	unsigned long	history_head;
	unsigned long	history[DQL_HIST_LEN];
	unsigned int	limit;
	unsigned int	num_completed;
	unsigned int	prev_ovlimit;
	unsigned int	prev_num_queued;
	unsigned int	prev_last_obj_cnt;
	unsigned int	lowest_slack;
	unsigned long	slack_start_time;
	unsigned int	max_limit;
	unsigned int	min_limit;
	unsigned int	slack_hold_time;
	unsigned short	stall_max;
	unsigned long	last_reap;
	unsigned long	stall_cnt;
};

static unsigned long JIFFIES;
static void set_jiffies(unsigned long j) { JIFFIES = j; }
#define jiffies JIFFIES

static int test_bit(unsigned long nr, const unsigned long *addr) {
    return (addr[nr / BITS_PER_LONG] >> (nr % BITS_PER_LONG)) & 1;
}

static void dql_queue_stall(struct dql *dql)
{
	unsigned long map, now, now_hi, i;

	now = jiffies;
	now_hi = now / BITS_PER_LONG;

	if (unlikely(now_hi != dql->history_head)) {
		for (i = 0; i < DQL_HIST_LEN; i++) {
			if (now_hi * BITS_PER_LONG ==
			    (dql->history_head + i) * BITS_PER_LONG)
				break;
			DQL_HIST_ENT(dql, dql->history_head + i + 1) = 0;
		}
		smp_wmb();
		WRITE_ONCE(dql->history_head, now_hi);
	}

	map = DQL_HIST_ENT(dql, now_hi);

	if (!(map & BIT_MASK(now)))
		WRITE_ONCE(DQL_HIST_ENT(dql, now_hi), map | BIT_MASK(now));
}

static void dql_queued(struct dql *dql, unsigned int count)
{
	if (WARN_ON_ONCE(count > DQL_MAX_OBJECT))
		return;

	WRITE_ONCE(dql->last_obj_cnt, count);
	barrier();
	dql->num_queued += count;

	if (READ_ONCE(dql->stall_thrs))
		dql_queue_stall(dql);
}

static int dql_avail(const struct dql *dql)
{
	return (int)READ_ONCE(dql->adj_limit) - (int)READ_ONCE(dql->num_queued);
}

static void dql_check_stall(struct dql *dql, unsigned short stall_thrs)
{
	unsigned long now;

	if (!stall_thrs)
		return;

	now = jiffies;
	if (time_after_eq(now, dql->last_reap + stall_thrs)) {
		unsigned long hist_head, t, start, end;

dqs_again:
		hist_head = READ_ONCE(dql->history_head);
		smp_rmb();

		start = (hist_head - DQL_HIST_LEN + 1) * BITS_PER_LONG;

		if (time_before(start, dql->last_reap + 1))
			start = dql->last_reap + 1;

		end = hist_head * BITS_PER_LONG + (BITS_PER_LONG - 1);

		if (time_before(now, end + stall_thrs / 2))
			end = now - stall_thrs / 2;

		for (t = start; time_before_eq(t, end); t++)
			if (test_bit(t % (DQL_HIST_LEN * BITS_PER_LONG),
				     dql->history))
				break;

		if (!time_before_eq(t, end))
			goto no_stall;

		if (hist_head != READ_ONCE(dql->history_head))
			goto dqs_again;

		dql->stall_cnt++;
		dql->stall_max = max_t(unsigned short, dql->stall_max, now - t);
	}
no_stall:
	dql->last_reap = now;
}

static void dql_completed(struct dql *dql, unsigned int count)
{
	unsigned int inprogress, prev_inprogress, limit;
	unsigned int ovlimit, completed, num_queued;
	unsigned short stall_thrs;
	bool all_prev_completed;

	num_queued = READ_ONCE(dql->num_queued);
	stall_thrs = READ_ONCE(dql->stall_thrs);

	completed = dql->num_completed + count;
	limit = dql->limit;
	ovlimit = POSDIFF(num_queued - dql->num_completed, limit);
	inprogress = num_queued - completed;
	prev_inprogress = dql->prev_num_queued - dql->num_completed;
	all_prev_completed = AFTER_EQ(completed, dql->prev_num_queued);

	if ((ovlimit && !inprogress) ||
	    (dql->prev_ovlimit && all_prev_completed)) {
		limit += POSDIFF(completed, dql->prev_num_queued) +
		     dql->prev_ovlimit;
		dql->slack_start_time = jiffies;
		dql->lowest_slack = UINT_MAX;
	} else if (inprogress && prev_inprogress && !all_prev_completed) {
		unsigned int slack, slack_last_objs;

		slack = POSDIFF(limit + dql->prev_ovlimit,
		    2 * (completed - dql->num_completed));
		slack_last_objs = dql->prev_ovlimit ?
		    POSDIFF(dql->prev_last_obj_cnt, dql->prev_ovlimit) : 0;

		slack = slack > slack_last_objs ? slack : slack_last_objs;

		if (slack < dql->lowest_slack)
			dql->lowest_slack = slack;

		if (time_after(jiffies,
			       dql->slack_start_time + dql->slack_hold_time)) {
			limit = POSDIFF(limit, dql->lowest_slack);
			dql->slack_start_time = jiffies;
			dql->lowest_slack = UINT_MAX;
		}
	}

	limit = clamp(limit, dql->min_limit, dql->max_limit);

	if (limit != dql->limit) {
		dql->limit = limit;
		ovlimit = 0;
	}

	dql->adj_limit = limit + completed;
	dql->prev_ovlimit = ovlimit;
	dql->prev_last_obj_cnt = READ_ONCE(dql->last_obj_cnt);
	dql->num_completed = completed;
	dql->prev_num_queued = num_queued;

	dql_check_stall(dql, stall_thrs);
}

static void dql_reset(struct dql *dql)
{
	dql->limit = dql->min_limit;
	dql->num_queued = 0;
	dql->num_completed = 0;
	dql->last_obj_cnt = 0;
	dql->prev_num_queued = 0;
	dql->prev_last_obj_cnt = 0;
	dql->prev_ovlimit = 0;
	dql->lowest_slack = UINT_MAX;
	dql->slack_start_time = jiffies;
	dql->last_reap = jiffies;
	dql->history_head = jiffies / BITS_PER_LONG;
	memset(dql->history, 0, sizeof(dql->history));
}

static void dql_init(struct dql *dql, unsigned int hold_time)
{
	dql->max_limit = DQL_MAX_LIMIT;
	dql->min_limit = 0;
	dql->slack_hold_time = hold_time;
	dql->stall_thrs = 0;
	dql_reset(dql);
}
