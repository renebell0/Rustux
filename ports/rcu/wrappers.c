/* Scalar wrappers around rcu.c, so the standard scalar bridge can drive
 * the RCU core: the state machine is not scalar, so every wrapper runs a
 * whole scripted session and returns one order-sensitive FNV-1a checksum:
 *   h = (h ^ v) * 0x100000001b3
 * folded over each op's result (return codes, dereferenced values,
 * gp_seq snapshots, fired-callback log) and finally over the full state.
 * Raw pointers are never folded, so the checksum is address-independent.
 *
 * wrap_rcu_run(seed, nops, seed2): a seeded pseudo-random op mix
 * (xorshift64*, same PRNG as ports/lib-rbtree) over the whole API.
 * wrap_rcu_scenario(id, _, _): ten hand-written deterministic scenarios,
 * one per semantic guarantee in rcu.h (S0..S9).
 */
#include <stdint.h>
#include <stddef.h>
#include "rcu.h"

static uint64_t rng_state;
static uint64_t g_h;

static uint64_t xs64(void)
{
	uint64_t x = rng_state;
	x ^= x >> 12; x ^= x << 25; x ^= x >> 27;
	rng_state = x;
	return x * 2685821657736338717ULL;
}

static void fold(uint64_t v)
{
	g_h = (g_h ^ v) * 0x100000001b3ULL;
}

static int64_t iabs64(int64_t x)
{
	/* Defined for INT64_MIN too (unlike plain -x): -x mod 2^64. */
	uint64_t u = (uint64_t)x;
	if (x < 0)
		u = ~u + 1;
	return (int64_t)u;
}

static void fold_state(struct rcu_state *s)
{
	uint32_t i;
	fold(s->gp_seq);
	fold(s->gp_active);
	fold(s->gp_blockers);
	fold(s->readers);
	fold(s->pub_seq);
	fold(s->ptr);
	fold(s->warn);
	fold(s->cb_len);
	fold(s->fired_n);
	for (i = 0; i < s->fired_n; i++) {
		fold(s->fired_id[i]);
		fold(s->fired_arg[i]);
		fold(s->fired_kind[i]);
	}
}

/* ================= seeded op-mix driver ================= */

uint64_t wrap_rcu_run(uint64_t seed, int64_t nops_i, int64_t seed2)
{
	/* Op mixes: cumulative thresholds over r%100.
	 * 0 = balanced, 1 = reader-heavy, 2 = writer-heavy. */
	static const int mix0[13] = {15, 30, 40, 50, 55, 65, 70, 80, 85, 90, 95, 98, 100};
	static const int mix1[13] = {30, 55, 60, 75, 85, 90, 90, 95, 95, 97, 99, 99, 100};
	static const int mix2[13] = {5, 10, 30, 35, 35, 55, 65, 80, 90, 95, 100, 100, 100};
	const int *m = mix0;
	int64_t nops = iabs64(nops_i) % 200;
	int64_t i;
	struct rcu_state s;
	uint64_t seen[8];
	int nseen = 0;

	switch (iabs64(seed2) % 3) {
	case 1: m = mix1; break;
	case 2: m = mix2; break;
	default: m = mix0; break;
	}

	rcu_init(&s);
	rng_state = seed | 1;
	g_h = 0xcbf29ce484222325ULL;

	for (i = 0; i < nops; i++) {
		uint64_t r = xs64();
		int t = (int)(r % 100);
		fold((uint64_t)t);
		if (t < m[0]) {
			rcu_read_lock(&s);
			fold(s.readers);
		} else if (t < m[1]) {
			fold((uint64_t)(int64_t)rcu_read_unlock(&s));
		} else if (t < m[2]) {
			uint64_t v = xs64() % 1000003;
			rcu_assign_pointer(&s, v);
			fold(v);
		} else if (t < m[3]) {
			fold(rcu_dereference(&s));
			fold(s.readers);
		} else if (t < m[4]) {
			fold(rcu_access_pointer(&s));
		} else if (t < m[5]) {
			uint32_t id = (uint32_t)(xs64() % 8);
			uint64_t arg = xs64() % 1000;
			fold((uint64_t)(int64_t)rcu_call(&s, id, arg, RCU_CB_CALL));
			fold(id);
			fold(arg);
		} else if (t < m[6]) {
			uint32_t obj = (uint32_t)(xs64() % 8);
			fold((uint64_t)(int64_t)rcu_kfree(&s, obj));
			fold(obj);
		} else if (t < m[7]) {
			int rc = rcu_synchronize(&s);
			fold((uint64_t)rc);
			if (nseen < 8)
				seen[nseen++] = s.gp_seq;
		} else if (t < m[8]) {
			fold((uint64_t)rcu_barrier(&s));
		} else if (t < m[9]) {
			uint64_t st = rcu_get_state(&s);
			fold(st);
			if (nseen < 8)
				seen[nseen++] = st;
		} else if (t < m[10]) {
			uint64_t old = (nseen > 0) ? seen[xs64() % (uint64_t)nseen] : 0;
			fold((uint64_t)rcu_cond_synchronize(&s, old));
			fold(old);
		} else if (t < m[11]) {
			uint64_t out = 0;
			int cond = (int)(xs64() % 2);
			int rc = rcu_dereference_protected(&s, cond, &out);
			fold((uint64_t)(int64_t)rc);
			fold(out);
			fold((uint64_t)cond);
		} else {
			fold(rcu_pending(&s));
		}
	}
	fold_state(&s);
	return g_h;
}

/* ================= deterministic scenarios ================= */

static uint64_t scen0(void)
{
	struct rcu_state s;
	rcu_init(&s);
	g_h = 0xcbf29ce484222325ULL;
	fold((uint64_t)(int64_t)rcu_call(&s, 3, 100, RCU_CB_CALL));
	fold((uint64_t)rcu_synchronize(&s));
	fold(s.fired_n);
	fold(s.fired_id[0]);
	fold(s.fired_arg[0]);
	fold(s.fired_kind[0]);
	fold_state(&s);
	return g_h;
}

static uint64_t scen1(void)
{
	struct rcu_state s;
	rcu_init(&s);
	g_h = 0xcbf29ce484222325ULL;
	rcu_read_lock(&s);
	fold((uint64_t)(int64_t)rcu_call(&s, 1, 10, RCU_CB_CALL));
	fold((uint64_t)rcu_synchronize(&s));
	fold(s.fired_n);
	fold((uint64_t)(int64_t)rcu_read_unlock(&s));
	fold(s.fired_n);
	fold(s.fired_id[0]);
	fold_state(&s);
	return g_h;
}

static uint64_t scen2(void)
{
	struct rcu_state s;
	rcu_init(&s);
	g_h = 0xcbf29ce484222325ULL;
	rcu_read_lock(&s);
	rcu_read_lock(&s);
	fold((uint64_t)(int64_t)rcu_call(&s, 2, 20, RCU_CB_CALL));
	fold((uint64_t)rcu_synchronize(&s));
	fold((uint64_t)(int64_t)rcu_read_unlock(&s));
	fold(s.fired_n);
	fold(s.gp_active);
	fold((uint64_t)(int64_t)rcu_read_unlock(&s));
	fold(s.fired_n);
	fold(s.fired_id[0]);
	fold_state(&s);
	return g_h;
}

static uint64_t scen3(void)
{
	struct rcu_state s;
	rcu_init(&s);
	g_h = 0xcbf29ce484222325ULL;
	rcu_assign_pointer(&s, 7);
	rcu_read_lock(&s);
	fold(rcu_dereference(&s));
	rcu_assign_pointer(&s, 9);
	fold(rcu_dereference(&s));
	fold((uint64_t)(int64_t)rcu_read_unlock(&s));
	fold(rcu_dereference(&s));
	fold(s.warn);
	fold_state(&s);
	return g_h;
}

static uint64_t scen4(void)
{
	struct rcu_state s;
	uint64_t s0, s1;
	rcu_init(&s);
	g_h = 0xcbf29ce484222325ULL;
	s0 = rcu_get_state(&s);
	fold(s0);
	fold((uint64_t)(int64_t)rcu_call(&s, 4, 40, RCU_CB_CALL));
	fold((uint64_t)rcu_synchronize(&s));
	fold((uint64_t)rcu_cond_synchronize(&s, s0));
	s1 = rcu_get_state(&s);
	fold(s1);
	fold((uint64_t)rcu_cond_synchronize(&s, s1));
	fold_state(&s);
	return g_h;
}

static uint64_t scen5(void)
{
	struct rcu_state s;
	int i;
	rcu_init(&s);
	g_h = 0xcbf29ce484222325ULL;
	for (i = 0; i < 32; i++)
		fold((uint64_t)(int64_t)rcu_call(&s, (uint32_t)i, (uint64_t)(i * 10), RCU_CB_CALL));
	fold((uint64_t)(int64_t)rcu_call(&s, 99, 990, RCU_CB_CALL));
	fold(rcu_pending(&s));
	fold((uint64_t)rcu_barrier(&s));
	fold(s.fired_n);
	fold(rcu_pending(&s));
	fold_state(&s);
	return g_h;
}

static uint64_t scen6(void)
{
	struct rcu_state s;
	rcu_init(&s);
	g_h = 0xcbf29ce484222325ULL;
	fold((uint64_t)(int64_t)rcu_read_unlock(&s));
	fold(s.warn);
	rcu_read_lock(&s);
	fold((uint64_t)(int64_t)rcu_read_unlock(&s));
	fold(s.warn);
	fold_state(&s);
	return g_h;
}

static uint64_t scen7(void)
{
	struct rcu_state s;
	uint64_t out = 0;
	rcu_init(&s);
	g_h = 0xcbf29ce484222325ULL;
	fold((uint64_t)(int64_t)rcu_dereference_protected(&s, 0, &out));
	fold(s.warn);
	fold((uint64_t)(int64_t)rcu_dereference_protected(&s, 1, &out));
	fold(out);
	rcu_assign_pointer(&s, 5);
	fold((uint64_t)(int64_t)rcu_dereference_protected(&s, 1, &out));
	fold(out);
	fold_state(&s);
	return g_h;
}

static uint64_t scen8(void)
{
	struct rcu_state s;
	int i;
	rcu_init(&s);
	g_h = 0xcbf29ce484222325ULL;
	fold((uint64_t)(int64_t)rcu_call(&s, 5, 50, RCU_CB_CALL));
	fold((uint64_t)(int64_t)rcu_kfree(&s, 7));
	fold((uint64_t)(int64_t)rcu_call(&s, 5, 51, RCU_CB_CALL));
	fold((uint64_t)rcu_synchronize(&s));
	fold(s.fired_n);
	for (i = 0; i < 3; i++) {
		fold(s.fired_id[i]);
		fold(s.fired_arg[i]);
		fold(s.fired_kind[i]);
	}
	fold_state(&s);
	return g_h;
}

static uint64_t scen9(void)
{
	struct rcu_state s;
	rcu_init(&s);
	g_h = 0xcbf29ce484222325ULL;
	rcu_read_lock(&s);
	fold((uint64_t)(int64_t)rcu_call(&s, 6, 60, RCU_CB_CALL));
	fold((uint64_t)rcu_synchronize(&s));
	fold((uint64_t)(int64_t)rcu_call(&s, 7, 70, RCU_CB_CALL));
	fold((uint64_t)(int64_t)rcu_read_unlock(&s));
	fold(s.fired_n);
	fold(s.fired_id[0]);
	fold(rcu_pending(&s));
	fold((uint64_t)rcu_synchronize(&s));
	fold(s.fired_n);
	fold(s.fired_id[1]);
	fold_state(&s);
	return g_h;
}

uint64_t wrap_rcu_scenario(uint64_t id, int64_t unused_a, int64_t unused_b)
{
	(void)unused_a;
	(void)unused_b;
	switch (id % 10) {
	case 0: return scen0();
	case 1: return scen1();
	case 2: return scen2();
	case 3: return scen3();
	case 4: return scen4();
	case 5: return scen5();
	case 6: return scen6();
	case 7: return scen7();
	case 8: return scen8();
	default: return scen9();
	}
}
