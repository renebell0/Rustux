/* Harness for sched-rt: deterministic op sequencer over the
 * distilled RT class logic. Entities carry policy/priority/seq/
 * slice/runnable; ops set policy (validation + privilege), tick
 * the running entity, yield, block/wake, and pick. Digest:
 * FNV-1a over the full visible state after every op. The Rust
 * port must reproduce this sequencer bit-exactly. */
#include <stdint.h>
#include <string.h>

#include "rt_sched.c"

#define MAX_ENTS 6

struct ent {
	u32 policy;
	s32 priority;
	u64 seq; /* 0 = unstamped */
	u32 slice;
	int runnable;
	int reset_on_fork;
};

static struct ent E[MAX_ENTS];
static u64 seq_counter;
static int running;
static u64 rng_state;
static struct rt_bw bw; /* run-660: one cpu's RT bandwidth */
static u64 now_us;

static u64 rng_next(void)
{
	u64 x = rng_state;
	x ^= x >> 12;
	x ^= x << 25;
	x ^= x >> 27;
	rng_state = x;
	return x * 0x2545F4914F6CDD1DULL;
}

static u64 fnv(u64 h, u64 v)
{
	int i;
	for (i = 0; i < 8; i++) {
		h ^= (v >> (i * 8)) & 0xff;
		h *= 0x100000001b3ULL;
	}
	return h;
}

static void stamp(int i)
{
	if (E[i].seq == 0)
		E[i].seq = ++seq_counter;
}

static int pick(void)
{
	int i, best = -1;
	/* Blocked entities lose their stamp (wake goes to tail);
	 * runnable unstamped ones stamp in slot order. */
	for (i = 0; i < MAX_ENTS; i++) {
		if (!E[i].runnable)
			E[i].seq = 0;
	}
	for (i = 0; i < MAX_ENTS; i++) {
		if (E[i].runnable && class_rank(E[i].policy) > 1)
			stamp(i);
	}
	for (i = 0; i < MAX_ENTS; i++) {
		struct candidate a, b;
		if (!E[i].runnable || class_rank(E[i].policy) <= 1)
			continue;
		/* Throttled RT class is dequeued; DL still picks. */
		if (is_rt(E[i].policy) && rt_bw_throttled(&bw, now_us))
			continue;
		if (best < 0) {
			best = i;
			continue;
		}
		a.policy = E[i].policy; a.priority = E[i].priority; a.seq = E[i].seq;
		b.policy = E[best].policy; b.priority = E[best].priority; b.seq = E[best].seq;
		if (beats(&a, &b))
			best = i;
	}
	return best;
}

static int has_equal_peer(int self)
{
	int i;
	for (i = 0; i < MAX_ENTS; i++) {
		if (i != self && E[i].runnable && is_rt(E[i].policy)
		    && E[i].priority == E[self].priority)
			return 1;
	}
	return 0;
}

static u64 digest(u64 h, int last_pick, int last_err)
{
	int i;
	h = fnv(h, (u64)(last_pick + 2));
	h = fnv(h, (u64)(last_err + 2));
	h = fnv(h, seq_counter);
	h = fnv(h, (u64)(running + 2));
	for (i = 0; i < MAX_ENTS; i++) {
		h = fnv(h, E[i].policy);
		h = fnv(h, (u64)(s64)E[i].priority);
		h = fnv(h, E[i].seq);
		h = fnv(h, E[i].slice);
		h = fnv(h, (u64)E[i].runnable);
		h = fnv(h, (u64)E[i].reset_on_fork);
		h = fnv(h, rr_interval_ns(E[i].policy));
	}
	h = fnv(h, (u64)(s64)bw.period_us);
	h = fnv(h, (u64)(s64)bw.runtime_us);
	h = fnv(h, bw.time_us);
	h = fnv(h, bw.anchor_us);
	h = fnv(h, now_us);
	h = fnv(h, (u64)rt_bw_throttled(&bw, now_us));
	return h;
}

static const u32 POLICIES[] = { 0, 1, 2, 3, 5, 6, 4, 7 };
static const s32 PRIOS[] = { 0, 1, 10, 50, 99, 100, -1, 5 };
static const s32 PERIODS[] = { 1000000, 100000, 50000, 0,
			       -1, 2000000, 950000, 1 };
static const s32 RUNTIMES[] = { 950000, 20000, -1, 0,
				-2, 1000001, 50000, 100000 };

static u64 run_scenario(u64 seed, int nops)
{
	u64 h = 0xcbf29ce484222325ULL;
	int op;
	memset(E, 0, sizeof(E));
	seq_counter = 0;
	running = -1;
	rt_bw_init(&bw);
	now_us = 0;
	rng_state = seed ? seed : 0x9E3779B97F4A7C15ULL;
	for (op = 0; op < nops; op++) {
		u64 r = rng_next();
		int i = (int)(r % MAX_ENTS);
		int last_pick = -1, last_err = 0;
		switch ((r >> 8) % 8) {
		case 0: { /* setscheduler */
			u32 pol = POLICIES[(r >> 16) % 8];
			s32 pri = PRIOS[(r >> 24) % 8];
			int priv = (int)((r >> 32) & 1);
			int reset = (int)((r >> 33) & 1);
			int same = (int)((r >> 34) & 1);
			if (pol == 4 || pol == 7 || !valid_priority(pol, pri))
				last_err = -22; /* EINVAL */
			else if (!priv && needs_privilege(E[i].policy, E[i].priority,
							  pol, pri, E[i].reset_on_fork,
							  reset, same))
				last_err = -1; /* EPERM */
			else {
				E[i].policy = pol;
				E[i].priority = pri;
				E[i].reset_on_fork = reset;
				E[i].slice = RR_TIMESLICE_TICKS;
				E[i].seq = 0;
				E[i].runnable = 1;
			}
			break;
		}
		case 1: /* tick running: 10 ms passes, RT accrues */
			now_us += 10000;
			if (running >= 0 && E[running].runnable &&
			    is_rt(E[running].policy))
				rt_bw_charge(&bw, now_us, 10000);
			if (running >= 0 && E[running].runnable) {
				int rq = 0;
				E[running].slice = rr_tick(E[running].policy,
							   E[running].slice,
							   has_equal_peer(running), &rq);
				if (rq)
					E[running].seq = ++seq_counter;
			}
			break;
		case 2: /* yield running: tail of its priority */
			if (running >= 0 && is_rt(E[running].policy)) {
				E[running].seq = ++seq_counter;
				E[running].slice = RR_TIMESLICE_TICKS;
			}
			break;
		case 3: /* block / wake */
			E[i].runnable = !E[i].runnable;
			if (!E[i].runnable && running == i)
				running = -1;
			break;
		case 4: /* fork: reset_on_fork child is OTHER */
			{
				int j = (i + 1) % MAX_ENTS;
				if (E[i].reset_on_fork) {
					E[j].policy = SCHED_OTHER;
					E[j].priority = 0;
				} else {
					E[j].policy = E[i].policy;
					E[j].priority = E[i].priority;
				}
				E[j].reset_on_fork = 0;
				E[j].slice = RR_TIMESLICE_TICKS;
				E[j].seq = 0;
				E[j].runnable = 1;
			}
			break;
		case 6: { /* sysctl write: period or runtime */
			int ok;
			if ((r >> 40) & 1)
				ok = rt_bw_set_period(&bw,
					PERIODS[(r >> 16) % 8], now_us);
			else
				ok = rt_bw_set_runtime(&bw,
					RUNTIMES[(r >> 16) % 8], now_us);
			if (!ok)
				last_err = -22; /* EINVAL */
			break;
		}
		case 7: /* time passes without RT running */
			now_us += ((r >> 16) % 20) * 10000;
			rt_bw_replenish(&bw, now_us);
			break;
		default: /* pick */
			last_pick = pick();
			running = last_pick;
			break;
		}
		h = digest(h, last_pick, last_err);
	}
	return h;
}

uint64_t wrap_rt_fuzz(int64_t seed, int64_t nops_i, int64_t seed2)
{
	int n1 = (int)((nops_i & 0xff) + 40);
	int n2 = (int)(((nops_i >> 8) & 0xff) + 40);
	u64 a = run_scenario((u64)seed, n1);
	u64 b = run_scenario((u64)seed2, n2);
	return a ^ b * 0x9E3779B97F4A7C15ULL;
}
