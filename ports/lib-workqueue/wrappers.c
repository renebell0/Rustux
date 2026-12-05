/* Scalar harness: ops queue/run/complete work items with varying
 * max_active. Digest folds worklist order, inactive order, per-work
 * data bits, counters. */
#include <stdint.h>
#include <stddef.h>
#include "wq_core.c"

struct worker_pool pool;
struct pool_workqueue pwq;
struct work_struct works[MAXWORKS];

static uint64_t xs;
static uint64_t xnext(void)
{
	xs ^= xs << 13; xs ^= xs >> 7; xs ^= xs << 17;
	return xs;
}

static uint64_t fnv;
static void fold(uint64_t v)
{
	int i;
	for (i = 0; i < 8; i++) {
		fnv ^= (v >> (i * 8)) & 0xff;
		fnv *= 1099511628211ULL;
	}
}

#define MAXRUN	8
static int running[MAXRUN];	/* in-flight executed-but-not-completed */

static void reset_world(int max_active)
{
	int i;
	pool.worklist_len = 0;
	pool.nr_running = 0;
	pwq.pool = &pool;
	pwq.nr_active = 0;
	pwq.max_active = max_active;
	pwq.inactive_len = 0;
	pwq.nr_in_flight = 0;
	pwq.nr_started = 0;
	for (i = 0; i < MAXWORKS; i++) {
		works[i].data = 0;
		works[i].func_id = i;
		works[i].queued = 0;
	}
	for (i = 0; i < MAXRUN; i++)
		running[i] = -1;
}

static void dump_state(void)
{
	int i;
	fold(pool.worklist_len);
	for (i = 0; i < pool.worklist_len; i++)
		fold(0x1000 + pool.worklist[i]);
	fold(pwq.inactive_len);
	for (i = 0; i < pwq.inactive_len; i++)
		fold(0x2000 + pwq.inactive_works[i]);
	fold(pwq.nr_active);
	fold(pwq.nr_in_flight);
	fold(pwq.nr_started);
	fold(pool.nr_running);
	for (i = 0; i < MAXWORKS; i++)
		fold(works[i].data);
	for (i = 0; i < MAXRUN; i++)
		fold(running[i] + 1);
	fold(0xBEEF);
}

static uint64_t run_scenario(uint64_t seed, int nops, int max_active)
{
	int k;
	xs = seed ? seed : 0x9E3779B97F4A7C15ULL;
	fnv = 1469598103934665603ULL;
	reset_world(max_active);

	for (k = 0; k < nops; k++) {
		uint64_t r = xnext();
		int op = r % 6;
		int widx = (r >> 4) % 32;	/* use 32 of the 64 works */

		switch (op) {
		case 0: case 1: case 2: {
			int ok = wq_queue(widx);
			fold(0xA000 + ok);
			break;
		}
		case 3: {
			/* worker pops a work into running */
			int w = wq_pop_work();
			if (w >= 0) {
				int i;
				for (i = 0; i < MAXRUN; i++) {
					if (running[i] < 0) {
						running[i] = w;
						break;
					}
				}
				if (i == MAXRUN) {
					/* no running slot: shouldn't happen with
					   max_active <= MAXRUN; treat as instant complete */
					wq_complete_work();
				}
			}
			fold(0xB000 + w + 1);
			break;
		}
		default: {
			/* complete oldest running */
			int i;
			for (i = 0; i < MAXRUN; i++) {
				if (running[i] >= 0) {
					running[i] = -1;
					wq_complete_work();
					fold(0xC000 + i);
					break;
				}
			}
			break;
		}
		}
		dump_state();
	}
	return fnv;
}

uint64_t wrap_wq_seq(int64_t seed, int64_t nops_i, int64_t seed2)
{
	uint64_t a = run_scenario((uint64_t)seed, (int)(nops_i & 0xff) + 40, 1);
	uint64_t b = run_scenario((uint64_t)seed2, (int)((nops_i >> 8) & 0xff) + 40, 4);
	return a ^ (b * 0x9E3779B97F4A7C15ULL);
}

/* focused probe: ordered workqueue semantics — max_active 1 means strict
 * serial execution even under heavy queue pressure; also double-queue
 * rejection */
uint64_t wrap_wq_ordered(int64_t seed, int64_t nops_i, int64_t seed2)
{
	int i;
	fnv = 1469598103934665603ULL;
	reset_world(1);
	/* queue same work twice — second must fail */
	fold(wq_queue(0));
	fold(wq_queue(0));
	dump_state();
	/* queue 16 distinct works, then run the queue dry */
	for (i = 1; i < 17; i++)
		wq_queue(i);
	dump_state();
	for (i = 0; i < 30; i++) {
		int w = wq_pop_work();
		fold(0xD000 + w + 1);
		if (w >= 0)
			wq_complete_work();
		dump_state();
	}
	(void)seed; (void)nops_i; (void)seed2;
	return fnv;
}
