/* Scalar wrappers around the timer-wheel extraction.
 *
 * Model: N timer handles in a static pool, one base, harness jiffies.
 * Ops are driven by an xorshift PRNG off (seed, nops, seed2) exactly
 * like the other ports; the digest folds CANONICAL state only:
 *   - base clk / next_expiry / timers_pending / next_expiry_recalc
 *   - the 9 pending_map words
 *   - per-bucket: list length + ordered handle ids
 *   - per-timer: expires, arrayidx bits, pending-or-not, fn tag
 *   - the expiry log (ordered handle ids as callbacks fired)
 * Handles are small ints; nothing address-shaped ever enters the digest.
 */
#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>
#include "timer_wheel.h"

#define N		192
#define LOGBUF		4096

/* pull in the extraction's internals: we compile timer_wheel.c textually
 * so the harness can reach the static functions/state. */
#include "timer_wheel.c"

unsigned long jiffies;
struct timer_base tw_base;

static struct timer_list pool[N];
static uint8_t inited[N];
static unsigned long xlog[LOGBUF];
static int xlog_len;

/* expiry callbacks: two distinct tags so function==NULL vs fn-a vs fn-b
 * is observable; both log the handle id via container order scan. */
static void log_expiry(struct timer_list *t)
{
	int i;
	for (i = 0; i < N; i++)
		if (&pool[i] == t)
			break;
	if (xlog_len < LOGBUF)
		xlog[xlog_len++] = (unsigned long)i;
}
static void fn_a(struct timer_list *t) { log_expiry(t); }
static void fn_b(struct timer_list *t) { log_expiry(t); }

static void tw_timer_init(int h, int which)
{
	pool[h].entry.pprev = NULL;
	pool[h].entry.next = NULL;
	pool[h].function = which ? (void*)fn_b : (void*)fn_a;
	pool[h].flags = 0;
	pool[h].expires = 0;
}

static uint64_t xs;
static uint64_t xnext(void)
{
	xs ^= xs << 13; xs ^= xs >> 7; xs ^= xs << 17;
	return xs;
}

/* expiry-delta distribution: exercise every wheel level plus the
 * past-due and obscene-timeout edges. */
static unsigned long pick_delta(uint64_t r)
{
	switch (r % 12) {
	case 0: return 0;			/* expires == now -> next tick */
	case 1: return 1 + (r >> 8) % 8;	/* level 0 tight */
	case 2: return 1 + (r >> 8) % 63;
	case 3: return 64 + (r >> 8) % 448;	/* level 1 */
	case 4: return 512 + (r >> 8) % 3500;	/* level 2 */
	case 5: return 4096 + (r >> 8) % 28000;	/* level 3 */
	case 6: return 32768 + (r >> 8) % 200000;	/* level 4 */
	case 7: return 262144 + (r >> 8) % 1500000;	/* level 5 */
	case 8: return 2097152 + (r >> 8) % 12000000;	/* level 6 */
	case 9: return (unsigned long)(-(long)(1 + (r >> 8) % 500)); /* past */
	case 10: return WHEEL_TIMEOUT_CUTOFF + (r >> 8) % 100000; /* obscene */
	default: return 1 + (r >> 8) % 1000;
	}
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

/* canonical state dump: everything the algorithm controls, in fixed order */
static void dump_state(void)
{
	int i, j;
	fold(tw_base.clk);
	fold(tw_base.next_expiry);
	fold(tw_base.timers_pending);
	fold(tw_base.next_expiry_recalc);
	fold(jiffies);
	for (i = 0; i < (int)((WHEEL_SIZE + 63) / 64); i++)
		fold(tw_base.pending_map[i]);
	for (i = 0; i < WHEEL_SIZE; i++) {
		struct hlist_node *n;
		int cnt = 0;
		for (n = tw_base.vectors[i].first; n; n = n->next) {
			struct timer_list *t =
				hlist_entry(n, struct timer_list, entry);
			for (j = 0; j < N; j++)
				if (&pool[j] == t)
					break;
			fold(0xB0 + j);
			cnt++;
		}
		fold(0xE0 + cnt);
	}
	for (i = 0; i < N; i++) {
		fold(pool[i].expires);
		fold((pool[i].flags & TIMER_ARRAYMASK) >> TIMER_ARRAYSHIFT);
		fold(timer_pending(&pool[i]));
		fold(pool[i].function == (void*)fn_a ? 1 :
		     pool[i].function == (void*)fn_b ? 2 : 0);
	}
	fold(0xF00D);
	for (i = 0; i < xlog_len; i++)
		fold(xlog[i]);
	fold(0xDEAD0000 + xlog_len);
}

static void reset_world(void)
{
	int i;
	jiffies = 0x1000 + (xs % 0x400);
	for (i = 0; i < N; i++) {
		tw_timer_init(i, 0);
		inited[i] = 0;
	}
	xlog_len = 0;
	tw_init_base(&tw_base);
}

/* one scenario: nops operations from the PRNG stream */
static uint64_t run_scenario(uint64_t seed, int nops)
{
	int k;
	xs = seed ? seed : 0x9E3779B97F4A7C15ULL;
	fnv = 1469598103934665603ULL;
	reset_world();

	for (k = 0; k < nops; k++) {
		uint64_t r = xnext();
		int op = r % 16;
		int h = (r >> 6) % N;
		unsigned long delta = pick_delta(r >> 12);

		if (!inited[h] && op > 1) {
			tw_timer_init(h, (r >> 20) & 1);
			inited[h] = 1;
		}

		switch (op) {
		case 0:
		case 1:
			/* fresh init occasionally, then add */
			if (!inited[h]) {
				tw_timer_init(h, (r >> 20) & 1);
				inited[h] = 1;
			}
			if (!timer_pending(&pool[h])) {
				pool[h].expires = jiffies + delta;
				add_timer(&pool[h]);
			}
			break;
		case 2:
		case 3:
			fold(0xA000 + mod_timer(&pool[h], jiffies + delta));
			break;
		case 4:
			fold(0xB000 + mod_timer_pending(&pool[h], jiffies + delta));
			break;
		case 5:
			fold(0xC000 + timer_reduce(&pool[h], jiffies + delta));
			break;
		case 6:
		case 7:
			fold(0xD000 + timer_delete(&pool[h]));
			break;
		case 8:
			/* shutdown then re-init: exercises function==NULL path */
			fold(0xE000 + timer_shutdown(&pool[h]));
			fold(0xE100 + mod_timer(&pool[h], jiffies + delta));
			tw_timer_init(h, (r >> 21) & 1);
			break;
		case 9:
		case 10:
		case 11:
			/* tick forward a little, run the wheel */
			jiffies += 1 + (r >> 24) % 6;
			__run_timers(&tw_base);
			break;
		case 12:
			/* bigger jump: cascade territory */
			jiffies += 30 + (r >> 24) % 400;
			__run_timers(&tw_base);
			break;
		case 13:
			/* huge jump: multi-level cascade */
			jiffies += 5000 + (r >> 24) % 300000;
			__run_timers(&tw_base);
			break;
		case 14:
			/* add with expiry deep in the past */
			if (!timer_pending(&pool[h]) && inited[h]) {
				pool[h].expires = jiffies - (1 + (r >> 24) % 200);
				add_timer(&pool[h]);
			}
			break;
		default:
			/* run without advancing: nothing should fire early */
			__run_timers(&tw_base);
			break;
		}
		dump_state();
	}
	return fnv;
}

/* ================= scalar bridge exports ================= */

uint64_t wrap_tw_seq(int64_t seed, int64_t nops_i, int64_t seed2)
{
	uint64_t a = run_scenario((uint64_t)seed, (int)(nops_i & 0xff) + 40);
	uint64_t b = run_scenario((uint64_t)seed2, (int)((nops_i >> 8) & 0xff) + 40);
	return a ^ (b * 0x9E3779B97F4A7C15ULL);
}

/* focused probes for edge geometry */
uint64_t wrap_tw_levels(int64_t seed, int64_t nops_i, int64_t seed2)
{
	uint64_t acc = 1469598103934665603ULL;
	int lvl, off;
	(void)nops_i;
	xs = seed ? seed : 1;
	fnv = acc;
	reset_world();
	/* one timer per level boundary: verify bucket selection + expiry order */
	for (lvl = 0; lvl < 8; lvl++) {
		for (off = 0; off < 3; off++) {
			int h = lvl * 3 + off;
			unsigned long d;
			tw_timer_init(h, 0);
			inited[h] = 1;
			d = (lvl == 0) ? (1 + off) :
				(LVL_START(lvl) + (unsigned long)off * LVL_GRAN(lvl) + seed2 % 7);
			pool[h].expires = jiffies + d;
			add_timer(&pool[h]);
		}
	}
	dump_state();
	/* walk forward until everything fired (bounded) */
	{
		int guard = 0;
		while (tw_base.timers_pending && guard < 4000) {
			jiffies += 1 + (xs++ % 37);
			__run_timers(&tw_base);
			dump_state();
			guard++;
		}
	}
	return fnv;
}

/* same-bucket mod fast path + reduce semantics probe */
uint64_t wrap_tw_modpath(int64_t seed, int64_t nops_i, int64_t seed2)
{
	int k;
	xs = seed2 ? seed2 : 7;
	fnv = 1469598103934665603ULL;
	reset_world();
	for (k = 0; k < 90; k++) {
		uint64_t r = xnext();
		int h = (r >> 6) % 24;
		unsigned long d = pick_delta(r >> 12);
		if (!inited[h]) { tw_timer_init(h, 0); inited[h] = 1; }
		if (!timer_pending(&pool[h])) {
			pool[h].expires = jiffies + d;
			add_timer(&pool[h]);
		} else {
			switch (r % 3) {
			case 0: fold(mod_timer(&pool[h], pool[h].expires)); break; /* same expiry */
			case 1: fold(mod_timer(&pool[h], jiffies + (d % 64) + 1)); break; /* likely same bucket */
			default: fold(timer_reduce(&pool[h], jiffies + d)); break;
			}
		}
		if (k % 9 == 8) { jiffies += 3 + seed % 5; __run_timers(&tw_base); }
		dump_state();
	}
	(void)nops_i;
	return fnv;
}
