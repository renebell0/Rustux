/*
 * Distilled extraction of kernel/locking/semaphore.c + kernel/sched/completion.c
 * (+ kernel/sched/swait.c) algorithmic cores, master 28a23309c.
 * Stripped: raw_spinlock, wake_q batching, signaling/timeout abort paths,
 * hung-task tracing, scheduler proper. Single-threaded interleaving model:
 * "blocking" is instantaneous enqueue; wakeups are delivered by the harness.
 * What remains is the exact FIFO/handoff/counter state machine.
 */
#include <stdint.h>
#include <stddef.h>

typedef uint64_t u64; typedef int64_t s64;
#define UINT_MAX_C 0xffffffffU

/* ---------------- semaphore core ---------------- */

#define MAX_WAITERS 8
#define MAX_SEMS 4

struct sem_waiter {
	int next, prev;		/* circular list linkage, -1 = unlinked */
	int task;
	int up;
};

struct semaphore {
	unsigned int count;
	int first_waiter;	/* waiter index or -1 */
	struct sem_waiter waiters[MAX_WAITERS];
};

static inline int list_empty_pair(struct sem_waiter *w)
{
	return w->next == -1 || (w->next == -2); /* -2 used as self-list-head-empty sentinel */
}

/* waiter list anchored AT the first waiter: the first waiter's own
   linkage is the circular list head. -1 means no list at all. */
static void sem_init(struct semaphore *sem, unsigned int count)
{
	int i;
	sem->count = count;
	sem->first_waiter = -1;
	for (i = 0; i < MAX_WAITERS; i++) {
		sem->waiters[i].next = -1;
		sem->waiters[i].prev = -1;
		sem->waiters[i].task = -1;
		sem->waiters[i].up = 0;
	}
}

/* verbatim logic of the upstream insertion:
   first = sem->first_waiter;
   if (first) list_add_tail(&waiter.list, &first->list);
   else { INIT_LIST_HEAD(&waiter.list); sem->first_waiter = &waiter; }
   list_add_tail(new, head): insert before head (at tail). */
static void sem_add_waiter(struct semaphore *sem, int wi)
{
	struct sem_waiter *w = &sem->waiters[wi];
	int fi = sem->first_waiter;
	if (fi >= 0) {
		struct sem_waiter *first = &sem->waiters[fi];
		/* add_tail before first: splice into circular list */
		int tail = first->prev;
		w->next = fi;
		w->prev = tail;
		sem->waiters[tail].next = wi;
		first->prev = wi;
	} else {
		w->next = wi;
		w->prev = wi;
		sem->first_waiter = wi;
	}
	w->up = 0;
}

/* verbatim logic of sem_del_waiter:
   if (list_empty(&waiter->list)) first_waiter = NULL  [self-linked]
   else { if first==waiter: first = next entry; list_del } */
static void sem_del_waiter(struct semaphore *sem, int wi)
{
	struct sem_waiter *w = &sem->waiters[wi];
	if (w->next == wi) {
		/* self-linked: list_empty */
		sem->first_waiter = -1;
		w->next = -1;
		w->prev = -1;
		return;
	}
	if (sem->first_waiter == wi)
		sem->first_waiter = w->next;
	/* list_del */
	sem->waiters[w->prev].next = w->next;
	sem->waiters[w->next].prev = w->prev;
	w->next = -1;
	w->prev = -1;
}

/* down fastpath/slowpath decision */
static int sem_down(struct semaphore *sem, int wi)
{
	if (sem->count > 0) {
		sem->count--;	/* __sem_acquire fastpath */
		return 0;	/* acquired immediately */
	}
	sem_add_waiter(sem, wi);
	return 1;	/* blocked */
}

/* up: verbatim decision — handoff to first waiter or count++ */
static int sem_up(struct semaphore *sem)
{
	if (sem->first_waiter < 0) {
		sem->count++;
		return -1;	/* nobody woken */
	}
	{
		int fi = sem->first_waiter;
		sem_del_waiter(sem, fi);
		sem->waiters[fi].up = 1;
		return fi;	/* woken waiter index */
	}
	/* note: count NOT incremented — direct handoff, key invariant */
}

/* down_trylock: verbatim — count-1 >= 0 test, no queue interaction */
static int sem_down_trylock(struct semaphore *sem)
{
	int count = (int)sem->count - 1;
	if (count >= 0)
		sem->count--;
	return count < 0;
}

/* abort path (timeout/signal): waiter removes itself — the count/waiter
   bookkeeping stays exactly as-is, matching upstream. Returns nothing. */
static void sem_abort_wait(struct semaphore *sem, int wi)
{
	sem_del_waiter(sem, wi);
}

/* ---------------- completion core ---------------- */

#define MAX_CWAITERS 8
#define MAX_COMPS 4

struct completion {
	unsigned int done;
	int waiters[MAX_CWAITERS];	/* FIFO task order, swait task_list */
	int nwaiters;
};

static void completion_init(struct completion *x)
{
	int i;
	x->done = 0;
	x->nwaiters = 0;
	for (i = 0; i < MAX_CWAITERS; i++)
		x->waiters[i] = -1;
}

/* complete: verbatim — done++ unless UINT_MAX, wake first swaiter */
static int complete_one(struct completion *x)
{
	if (x->done != UINT_MAX_C)
		x->done++;
	if (x->nwaiters == 0)
		return -1;
	/* swake_up_locked: first entry only */
	{
		int t = x->waiters[0];
		int i;
		for (i = 0; i + 1 < x->nwaiters; i++)
			x->waiters[i] = x->waiters[i + 1];
		x->nwaiters--;
		return t;
	}
}

/* complete_all: done = UINT_MAX, wake ALL waiters in FIFO order.
   Returns count woken; order recorded by harness. */
static int complete_all_c(struct completion *x, int *order)
{
	int n = x->nwaiters;
	int i;
	x->done = UINT_MAX_C;
	for (i = 0; i < n; i++)
		order[i] = x->waiters[i];
	x->nwaiters = 0;
	return n;
}

/* wait_for_completion entry: if done, consume credit; else enqueue.
   On wake the harness calls completion_consume to finish the loop exit. */
static int completion_wait(struct completion *x, int task)
{
	if (x->done) {
		if (x->done != UINT_MAX_C)
			x->done--;
		return 1;	/* completed immediately */
	}
	if (x->nwaiters < MAX_CWAITERS)
		x->waiters[x->nwaiters++] = task;
	return 0;	/* blocked */
}

/* post-wake completion path: the do-while loop re-exits because done != 0;
   the woken task consumes credit exactly like the immediate path */
static void completion_consume(struct completion *x)
{
	if (x->done != UINT_MAX_C)
		x->done--;
}
