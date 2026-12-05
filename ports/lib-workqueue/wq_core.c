/* wq_core.c — distilled extraction of kernel/workqueue.c's work-item
 * lifecycle core (torvalds/master 28a23309c). Verbatim-shaped: the
 * queue fastpath state machine (PENDING test-and-set, active vs
 * inactive insertion with max_active throttling), insert_work tail
 * ordering, process_one_work pop-and-clear ordering, dec-and-promote
 * on completion. Stripped: locking/cmpxchg (single-threaded harness),
 * actual worker execution context, unbound/node machinery, flush
 * colors, BH pools, CPU intensiveness, hotplug. Single pool, single
 * pwq — concurrency management reduces to the nr_active/max_active
 * throttle, which IS the algorithmic content. */
#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>

#define WORK_STRUCT_PENDING	(1UL << 0)
#define WORK_STRUCT_INACTIVE	(1UL << 1)
#define WORK_STRUCT_PWQ		(1UL << 2)
#define MAXWORKS	64

struct work_struct {
	unsigned long	data;
	int		func_id;
	int		queued;
};

struct pool_workqueue;
struct worker_pool {
	int		worklist[MAXWORKS];
	int		worklist_len;
	int		nr_running;
};

struct pool_workqueue {
	struct worker_pool	*pool;
	int			nr_active;
	int			max_active;
	int			inactive_works[MAXWORKS];
	int			inactive_len;
	int			nr_in_flight;
	int			nr_started;
};

extern struct worker_pool pool;
extern struct pool_workqueue pwq;
extern struct work_struct works[MAXWORKS];

static inline bool work_pending(struct work_struct *work)
{
	return work->data & WORK_STRUCT_PENDING;
}

static inline bool work_grab_pending(struct work_struct *work)
{
	if (work->data & WORK_STRUCT_PENDING)
		return false;
	work->data |= WORK_STRUCT_PENDING;
	return true;
}

static inline void insert_work(struct pool_workqueue *pwqp, struct work_struct *work,
			       int *list, int *len, unsigned int extra_flags, int widx)
{
	work->data |= WORK_STRUCT_PWQ | extra_flags;
	list[(*len)++] = widx;
	work->queued = 1;
	pwq.nr_in_flight++;
	(void)pwqp;
}

static inline bool pwq_tryinc_nr_active(struct pool_workqueue *pwqp)
{
	if (pwqp->nr_active < pwqp->max_active) {
		pwqp->nr_active++;
		return true;
	}
	return false;
}

static inline bool wq_queue(int widx)
{
	struct work_struct *work = &works[widx];

	if (!work_grab_pending(work))
		return false;

	if (pwq.inactive_len == 0 && pwq_tryinc_nr_active(&pwq)) {
		insert_work(&pwq, work, pool.worklist, &pool.worklist_len, 0, widx);
	} else {
		work->data |= WORK_STRUCT_INACTIVE;
		insert_work(&pwq, work, pwq.inactive_works, &pwq.inactive_len, 0, widx);
	}
	return true;
}

static inline int wq_pop_work(void)
{
	int i, widx;
	if (pool.worklist_len == 0)
		return -1;
	widx = pool.worklist[0];
	for (i = 1; i < pool.worklist_len; i++)
		pool.worklist[i-1] = pool.worklist[i];
	pool.worklist_len--;
	works[widx].queued = 0;
	works[widx].data &= ~(WORK_STRUCT_PENDING | WORK_STRUCT_PWQ | WORK_STRUCT_INACTIVE);
	pwq.nr_started++;
	pool.nr_running++;
	return widx;
}

static inline bool pwq_activate_first_inactive(struct pool_workqueue *pwqp)
{
	int i, widx;
	if (pwqp->inactive_len == 0)
		return false;
	if (pwqp->nr_active >= pwqp->max_active)
		return false;
	widx = pwqp->inactive_works[0];
	for (i = 1; i < pwqp->inactive_len; i++)
		pwqp->inactive_works[i-1] = pwqp->inactive_works[i];
	pwqp->inactive_len--;
	pwqp->nr_active++;
	works[widx].data &= ~WORK_STRUCT_INACTIVE;
	pool.worklist[pool.worklist_len++] = widx;
	return true;
}

static inline void wq_complete_work(void)
{
	pool.nr_running--;
	pwq.nr_active--;
	pwq.nr_in_flight--;
	pwq_activate_first_inactive(&pwq);
}
