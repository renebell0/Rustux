/*
 * Harness for lib-locking-core: deterministic op sequencer over the
 * semaphore/completion cores. Tasks are indices; blocking is modeled
 * as instantaneous — a blocked task is simply absent from the running
 * set until a wake delivers. Digest: order-sensitive FNV-1a over the
 * full visible state after every op.
 */
#include <stdio.h>
#include <stdint.h>
#include <string.h>

#include "lock_core.c"

#define MAX_TASKS 8

static struct semaphore sems[MAX_SEMS];
static struct completion comps[MAX_COMPS];
/* per-task blocked state: 0=running/free, 1=blocked-on-sem, 2=blocked-on-completion */
static int task_state[MAX_TASKS];
static int task_sem[MAX_TASKS];		/* which sem waiter slot task occupies */
static int task_comp[MAX_TASKS];
/* waiter slot allocation per sem: wi == task index in this model */
static int wake_order[MAX_CWAITERS];	/* scratch for complete_all ordering */

static void reset_world(void)
{
	int i;
	for (i = 0; i < MAX_SEMS; i++)
		sem_init(&sems[i], 1);
	for (i = 0; i < MAX_COMPS; i++)
		completion_init(&comps[i]);
	memset(task_state, 0, sizeof(task_state));
	memset(task_sem, -1, sizeof(task_sem));
	memset(task_comp, -1, sizeof(task_comp));
}

static uint64_t fnv1a_u64(uint64_t h, uint64_t v)
{
	int i;
	for (i = 0; i < 8; i++) {
		h ^= (v >> (i * 8)) & 0xff;
		h *= 0x100000001b3ULL;
	}
	return h;
}

static uint64_t snapshot(void)
{
	uint64_t h = 0xcbf29ce484222325ULL;
	int i, j;
	for (i = 0; i < MAX_SEMS; i++) {
		h = fnv1a_u64(h, sems[i].count);
		h = fnv1a_u64(h, (uint64_t)(sems[i].first_waiter + 2));
		for (j = 0; j < MAX_WAITERS; j++) {
			h = fnv1a_u64(h, (uint64_t)(sems[i].waiters[j].next + 2));
			h = fnv1a_u64(h, (uint64_t)(sems[i].waiters[j].prev + 2));
			h = fnv1a_u64(h, (uint64_t)(sems[i].waiters[j].up + 1));
		}
	}
	for (i = 0; i < MAX_COMPS; i++) {
		h = fnv1a_u64(h, comps[i].done);
		h = fnv1a_u64(h, (uint64_t)comps[i].nwaiters);
		for (j = 0; j < MAX_CWAITERS; j++)
			h = fnv1a_u64(h, (uint64_t)(comps[i].waiters[j] + 2));
	}
	for (i = 0; i < MAX_TASKS; i++)
		h = fnv1a_u64(h, (uint64_t)(task_state[i] + (task_sem[i] + 2) * 4 + (task_comp[i] + 2) * 32));
	return h;
}

/* ops return small tags folded into the digest by the driver */
static int op_down(int t, int si)
{
	struct semaphore *sem = &sems[si & (MAX_SEMS - 1)];
	int r;
	if (task_state[t])
		return -9;	/* already blocked — harness discipline */
	r = sem_down(sem, t);
	if (r) {
		task_state[t] = 1;
		task_sem[t] = si & (MAX_SEMS - 1);
		sem->waiters[t].task = t;
	}
	return r;
}

static int op_trydown(int t, int si)
{
	if (task_state[t])
		return -9;
	return sem_down_trylock(&sems[si & (MAX_SEMS - 1)]);
}

static int op_up(int si)
{
	int si2 = si & (MAX_SEMS - 1);
	int w = sem_up(&sems[si2]);
	if (w >= 0) {
		/* deliver the wake: task unblocks */
		task_state[w] = 0;
		task_sem[w] = -1;
	}
	return w + 1;
}

/* abort a blocked waiter (timeout/signal path) */
static int op_abort(int t)
{
	if (task_state[t] != 1)
		return -9;
	sem_abort_wait(&sems[task_sem[t]], t);
	task_state[t] = 0;
	task_sem[t] = -1;
	return 0;
}

static int op_waitcomp(int t, int ci)
{
	struct completion *x = &comps[ci & (MAX_COMPS - 1)];
	int r;
	if (task_state[t])
		return -9;
	r = completion_wait(x, t);
	if (!r) {
		task_state[t] = 2;
		task_comp[t] = ci & (MAX_COMPS - 1);
	}
	return r;
}

static int op_complete(int ci)
{
	struct completion *x = &comps[ci & (MAX_COMPS - 1)];
	int t = complete_one(x);
	if (t >= 0) {
		completion_consume(x);
		task_state[t] = 0;
		task_comp[t] = -1;
	}
	return t + 1;
}

static int op_complete_all(int ci)
{
	struct completion *x = &comps[ci & (MAX_COMPS - 1)];
	int n = complete_all_c(x, wake_order);
	int i;
	for (i = 0; i < n; i++) {
		int t = wake_order[i];
		task_state[t] = 0;
		task_comp[t] = -1;
	}
	return n;
}

/* semaphore init with arbitrary count */
static int op_seminit(int si, unsigned int count)
{
	int i;
	struct semaphore *sem = &sems[si & (MAX_SEMS - 1)];
	/* only legal when no waiters — harness discipline */
	if (sem->first_waiter >= 0)
		return -9;
	sem_init(sem, count);
	for (i = 0; i < MAX_TASKS; i++)
		if (task_sem[i] == (si & (MAX_SEMS - 1)) && task_state[i] == 1)
			return -9;	/* shouldn't happen, guarded above */
	return 0;
}

static uint64_t lcg_state;
static uint64_t lcg(void)
{
	lcg_state = lcg_state * 6364136223846793005ULL + 1442695040888963407ULL;
	return lcg_state >> 11;
}

static uint64_t run_scenario(uint64_t seed, int ops)
{
	uint64_t h = 0xcbf29ce484222325ULL;
	int i;
	reset_world();
	lcg_state = seed;
	for (i = 0; i < ops; i++) {
		uint64_t r = lcg();
		int op = (int)(r % 12);
		int t = (int)((r / 12) % MAX_TASKS);
		int obj = (int)((r / 96) % 4);
		int rc = 0;
		switch (op) {
		case 0: case 1: case 2:
			rc = op_down(t, obj); break;
		case 3:
			rc = op_trydown(t, obj); break;
		case 4: case 5:
			rc = op_up(obj); break;
		case 6:
			rc = op_abort(t); break;
		case 7: case 8:
			rc = op_waitcomp(t, obj); break;
		case 9:
			rc = op_complete(obj); break;
		case 10:
			rc = op_complete_all(obj); break;
		default:
			rc = op_seminit(obj, (unsigned int)((r / 384) % 4)); break;
		}
		h ^= snapshot();
		h *= 0x100000001b3ULL;
		h = fnv1a_u64(h, (uint64_t)(rc + 16));
	}
	return h;
}

uint64_t wrap_lock_fuzz(int64_t seed, int64_t nops_i, int64_t seed2)
{
	int n1 = (int)((nops_i & 0xff) + 40);
	int n2 = (int)(((nops_i >> 8) & 0xff) + 40);
	uint64_t a = run_scenario((uint64_t)seed, n1);
	uint64_t b = run_scenario((uint64_t)seed2, n2);
	return a ^ (b * 0x9E3779B97F4A7C15ULL);
}

/* ---- directed scenarios ---- */

/* FIFO handoff: 3 tasks block on a binary sem, ups must wake in order */
static uint64_t d_fifo(void)
{
	uint64_t h = 0xcbf29ce484222325ULL;
	reset_world();
	op_down(0, 0);	/* acquires */
	op_down(1, 0);	/* blocks */
	op_down(2, 0);	/* blocks */
	op_down(3, 0);	/* blocks */
	h ^= snapshot(); h *= 0x100000001b3ULL;
	h = fnv1a_u64(h, (uint64_t)(op_up(0) + 16));	/* must wake 1 */
	h ^= snapshot(); h *= 0x100000001b3ULL;
	h = fnv1a_u64(h, (uint64_t)(op_up(0) + 16));	/* must wake 2 */
	h ^= snapshot(); h *= 0x100000001b3ULL;
	h = fnv1a_u64(h, (uint64_t)(op_up(0) + 16));	/* must wake 3 */
	h ^= snapshot(); h *= 0x100000001b3ULL;
	h = fnv1a_u64(h, (uint64_t)(op_up(0) + 16));	/* nobody: count++ */
	h ^= snapshot(); h *= 0x100000001b3ULL;
	return h;
}

/* handoff preserves count: binary sem never exceeds 1 even under mixed ops */
static uint64_t d_handoff_count(void)
{
	uint64_t h = 0xcbf29ce484222325ULL;
	int i;
	reset_world();
	op_down(0, 0);
	op_down(1, 0);
	op_down(2, 0);
	for (i = 0; i < 20; i++) {
		op_up(0);
		if (i % 2)
			op_down(1, 0);
		else
			op_down(2, 0);
		h ^= snapshot(); h *= 0x100000001b3ULL;
		h = fnv1a_u64(h, sems[0].count);	/* must be 0 or 1 always */
	}
	return h;
}

/* abort ordering: middle waiter aborts, FIFO preserved for the rest */
static uint64_t d_abort_mid(void)
{
	uint64_t h = 0xcbf29ce484222325ULL;
	reset_world();
	op_down(0, 0);
	op_down(1, 0);
	op_down(2, 0);
	op_down(3, 0);
	op_abort(2);	/* middle waiter leaves */
	h ^= snapshot(); h *= 0x100000001b3ULL;
	h = fnv1a_u64(h, (uint64_t)(op_up(0) + 16));	/* must wake 1 */
	h = fnv1a_u64(h, (uint64_t)(op_up(0) + 16));	/* must wake 3, not 2 */
	h ^= snapshot(); h *= 0x100000001b3ULL;
	return h;
}

/* first waiter abort: head-of-line removal exercises first_waiter relink */
static uint64_t d_abort_head(void)
{
	uint64_t h = 0xcbf29ce484222325ULL;
	reset_world();
	op_down(0, 0);
	op_down(1, 0);
	op_down(2, 0);
	op_abort(1);	/* first waiter leaves */
	h ^= snapshot(); h *= 0x100000001b3ULL;
	h = fnv1a_u64(h, (uint64_t)(op_up(0) + 16));	/* must wake 2 */
	h ^= snapshot(); h *= 0x100000001b3ULL;
	return h;
}

/* all waiters abort: first_waiter must return to NULL, count path resumes */
static uint64_t d_abort_all(void)
{
	uint64_t h = 0xcbf29ce484222325ULL;
	reset_world();
	op_down(0, 0);
	op_down(1, 0);
	op_down(2, 0);
	op_abort(1);
	op_abort(2);
	h ^= snapshot(); h *= 0x100000001b3ULL;
	h = fnv1a_u64(h, (uint64_t)(op_up(0) + 16));	/* nobody: count++ */
	h = fnv1a_u64(h, sems[0].count);
	h ^= snapshot(); h *= 0x100000001b3ULL;
	return h;
}

/* counting sem: count=3 admits exactly 3 before blocking */
static uint64_t d_counting(void)
{
	uint64_t h = 0xcbf29ce484222325ULL;
	reset_world();
	op_seminit(0, 3);
	h = fnv1a_u64(h, (uint64_t)(op_down(0, 0) + 16));	/* acquires */
	h = fnv1a_u64(h, (uint64_t)(op_down(1, 0) + 16));	/* acquires */
	h = fnv1a_u64(h, (uint64_t)(op_down(2, 0) + 16));	/* acquires */
	h = fnv1a_u64(h, (uint64_t)(op_down(3, 0) + 16));	/* blocks */
	h ^= snapshot(); h *= 0x100000001b3ULL;
	return h;
}

/* trylock: fails iff count exhausted, never blocks */
static uint64_t d_trylock(void)
{
	uint64_t h = 0xcbf29ce484222325ULL;
	reset_world();
	h = fnv1a_u64(h, (uint64_t)(op_trydown(0, 0) + 16));	/* 0 success */
	h = fnv1a_u64(h, (uint64_t)(op_trydown(1, 0) + 16));	/* 1 fail */
	op_up(0);
	h = fnv1a_u64(h, (uint64_t)(op_trydown(2, 0) + 16));	/* 0 success */
	h ^= snapshot(); h *= 0x100000001b3ULL;
	return h;
}

/* completion credit conservation: N completes admit exactly N waiters */
static uint64_t d_comp_credits(void)
{
	uint64_t h = 0xcbf29ce484222325ULL;
	reset_world();
	op_complete(0);	/* done=1, no waiters */
	op_complete(0);	/* done=2 */
	h = fnv1a_u64(h, (uint64_t)(op_waitcomp(0, 0) + 16));	/* immediate, done=1 */
	h = fnv1a_u64(h, (uint64_t)(op_waitcomp(1, 0) + 16));	/* immediate, done=0 */
	h = fnv1a_u64(h, (uint64_t)(op_waitcomp(2, 0) + 16));	/* blocks */
	h ^= snapshot(); h *= 0x100000001b3ULL;
	return h;
}

/* complete wakes exactly one, FIFO */
static uint64_t d_comp_fifo(void)
{
	uint64_t h = 0xcbf29ce484222325ULL;
	reset_world();
	op_waitcomp(0, 0);
	op_waitcomp(1, 0);
	op_waitcomp(2, 0);
	h = fnv1a_u64(h, (uint64_t)(op_complete(0) + 16));	/* wakes 0 */
	h = fnv1a_u64(h, (uint64_t)(op_complete(0) + 16));	/* wakes 1 */
	h ^= snapshot(); h *= 0x100000001b3ULL;
	return h;
}

/* complete_all wakes all in FIFO order, done pinned at UINT_MAX;
   subsequent waits complete immediately forever */
static uint64_t d_comp_all(void)
{
	uint64_t h = 0xcbf29ce484222325ULL;
	reset_world();
	op_waitcomp(0, 0);
	op_waitcomp(1, 0);
	op_waitcomp(2, 0);
	h = fnv1a_u64(h, (uint64_t)(op_complete_all(0) + 16));	/* wakes 3 */
	h ^= snapshot(); h *= 0x100000001b3ULL;
	h = fnv1a_u64(h, (uint64_t)(op_waitcomp(3, 0) + 16));	/* immediate */
	h = fnv1a_u64(h, (uint64_t)(op_waitcomp(4, 0) + 16));	/* immediate */
	h = fnv1a_u64(h, comps[0].done);				/* still UINT_MAX */
	h ^= snapshot(); h *= 0x100000001b3ULL;
	return h;
}

uint64_t wrap_lock_directed(int64_t seed, int64_t nops_i, int64_t sel)
{
	uint64_t reps = (uint64_t)(seed & 3) + 1;
	uint64_t h = 0xcbf29ce484222325ULL;
	uint64_t r = 0;
	uint64_t i;
	(void)nops_i;
	for (i = 0; i < reps; i++) {
		switch ((int)(sel & 15)) {
		case 0: r = d_fifo(); break;
		case 1: r = d_handoff_count(); break;
		case 2: r = d_abort_mid(); break;
		case 3: r = d_abort_head(); break;
		case 4: r = d_abort_all(); break;
		case 5: r = d_counting(); break;
		case 6: r = d_trylock(); break;
		case 7: r = d_comp_credits(); break;
		case 8: r = d_comp_fifo(); break;
		default: r = d_comp_all(); break;
		}
		h ^= r + i;
		h *= 0x100000001b3ULL;
	}
	return h;
}
