/*
 * Harness for sched-deadline: deterministic op sequencer over the
 * distilled deadline math. Time is explicit: tick ops advance `now`
 * and account the running entity (no real clock). Digest: FNV-1a
 * over the full visible state after every op.
 *
 * The Rust port (rust/wrappers-rs/src/port.rs) must reproduce this
 * sequencer bit-exactly: same PRNG, same op decode, same tables.
 */
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <stdlib.h>

#include "dl_math.c"

#define MAX_ENTS 8
#define MS(x) ((u64)(x) * 1000000ULL)

struct world {
	u64 now;
	struct dl_book book;
	struct dl_ent ents[MAX_ENTS];
	int present[MAX_ENTS];
	int running; /* -1 = none */
};

static struct world W;
static u64 rng_state;

static u64 rng_next(void)
{
	u64 x = rng_state;
	x ^= x >> 12;
	x ^= x << 25;
	x ^= x >> 27;
	rng_state = x;
	return x * 0x2545F4914F6CDD1DULL;
}

/* (runtime, deadline, period) rows in ns. Rows 5-9 are invalid
 * (__checkparam_dl rejects them); row 10 is period-0 implicit. */
static const u64 PARAMS[][3] = {
	{ MS(10), MS(20), MS(100) },	/* 10% */
	{ MS(40), MS(100), MS(100) },	/* 40% */
	{ MS(50), MS(50), MS(100) },	/* 50% implicit */
	{ MS(5), MS(7), MS(1000) },	/* constrained, density 5/7 */
	{ 1024, 1024, 1024 },		/* minimum runtime */
	{ 1023, 1024, 1024 },		/* invalid: runtime < 2^10 */
	{ 0, MS(10), MS(100) },	/* invalid: runtime 0 */
	{ MS(10), 0, MS(100) },	/* invalid: deadline 0 */
	{ MS(10), MS(5), MS(100) },	/* invalid: deadline < runtime */
	{ MS(10), MS(20), MS(15) },	/* invalid: period < deadline */
	{ MS(10), MS(20), 0 },		/* period 0 -> implicit */
	{ MS(950), MS(1000), MS(1000) }, /* 95%: exactly the 1-cpu cap */
	{ MS(960), MS(1000), MS(1000) }, /* 96%: over the 1-cpu cap */
	{ MS(1), MS(1), MS(1) },	/* 100% */
	{ MS(10), 1ULL << 63, MS(100) }, /* invalid: deadline MSB */
	{ MS(10), MS(20), 1ULL << 63 },  /* invalid: period MSB */
};
#define NPARAMS (sizeof(PARAMS) / sizeof(PARAMS[0]))

static const u64 DELTAS[] = { MS(1), MS(5), MS(10), MS(33), MS(100) };
#define NDELTAS (sizeof(DELTAS) / sizeof(DELTAS[0]))

static void reset_world(u64 seed, u64 cpus)
{
	memset(&W, 0, sizeof(W));
	W.now = 1000000000ULL; /* 1 s: deadlines stay well-defined */
	W.book.bw = (s64)dl_default_bw();
	W.book.cpus = cpus;
	W.book.total_bw = 0;
	W.running = -1;
	rng_state = seed ? seed : 0x9E3779B97F4A7C15ULL;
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
	int i;
	h = fnv1a_u64(h, W.now);
	h = fnv1a_u64(h, (u64)W.book.bw);
	h = fnv1a_u64(h, W.book.cpus);
	h = fnv1a_u64(h, W.book.total_bw);
	h = fnv1a_u64(h, (u64)(W.running + 1));
	for (i = 0; i < MAX_ENTS; i++) {
		struct dl_ent *e = &W.ents[i];
		h = fnv1a_u64(h, (u64)W.present[i]);
		h = fnv1a_u64(h, e->dl_runtime);
		h = fnv1a_u64(h, e->dl_deadline);
		h = fnv1a_u64(h, e->dl_period);
		h = fnv1a_u64(h, e->dl_bw);
		h = fnv1a_u64(h, e->dl_density);
		h = fnv1a_u64(h, e->deadline);
		h = fnv1a_u64(h, (u64)e->runtime);
		h = fnv1a_u64(h, (u64)e->throttled);
	}
	return h;
}

static void op_admit(int slot, int row)
{
	u64 rt = PARAMS[row][0], dl = PARAMS[row][1], per = PARAMS[row][2];
	u64 bw;
	struct dl_ent *e;
	if (W.present[slot])
		return;
	if (!dl_checkparam(rt, dl, per))
		return; /* rejected: no state change */
	bw = dl_bw_of(per, rt, dl);
	if (dl_admit(&W.book, 0, 0, bw) != 0)
		return; /* EBUSY: no state change */
	e = &W.ents[slot];
	memset(e, 0, sizeof(*e));
	e->dl_runtime = rt;
	e->dl_deadline = dl;
	e->dl_period = dl_stored_period(per, dl);
	e->dl_bw = bw;
	e->dl_density = dl_density_of(dl, rt);
	dl_replenish_new_period(e, W.now);
	W.present[slot] = 1;
}

static void op_change(int slot, int row)
{
	u64 rt = PARAMS[row][0], dl = PARAMS[row][1], per = PARAMS[row][2];
	u64 bw;
	struct dl_ent *e;
	if (!W.present[slot])
		return;
	if (!dl_checkparam(rt, dl, per))
		return;
	bw = dl_bw_of(per, rt, dl);
	e = &W.ents[slot];
	if (dl_admit(&W.book, 1, e->dl_bw, bw) != 0)
		return; /* EBUSY: old params stay */
	/* Live runtime/deadline are kept across a param change
	 * (upstream a649f237db18); only the static params move. */
	e->dl_runtime = rt;
	e->dl_deadline = dl;
	e->dl_period = dl_stored_period(per, dl);
	e->dl_bw = bw;
	e->dl_density = dl_density_of(dl, rt);
}

static void op_leave(int slot)
{
	struct dl_ent *e;
	if (!W.present[slot])
		return;
	e = &W.ents[slot];
	dl_leave(&W.book, e->dl_bw);
	memset(e, 0, sizeof(*e));
	W.present[slot] = 0;
	if (W.running == slot)
		W.running = -1;
}

static void op_tick(void)
{
	u64 d = DELTAS[rng_next() % NDELTAS];
	int ov = 0;
	W.now += d;
	if (W.running >= 0 && W.present[W.running] &&
	    !W.ents[W.running].throttled)
		dl_account(&W.ents[W.running], d, &ov);
}

static void op_wake(int slot)
{
	if (!W.present[slot] || W.ents[slot].throttled)
		return;
	if (dl_constrained_throttle(&W.ents[slot], W.now))
		return;
	dl_update_entity(&W.ents[slot], W.now);
}

static void op_timer(int slot)
{
	if (!W.present[slot] || !W.ents[slot].throttled)
		return;
	dl_replenish_forward(&W.ents[slot], W.now);
}

static void op_pick(void)
{
	int slot = (int)(rng_next() % MAX_ENTS);
	if (W.present[slot] && !W.ents[slot].throttled)
		W.running = slot;
	else
		W.running = -1;
}

static void op_burst(void)
{
	u64 d;
	int ov = 0;
	if (W.running < 0 || !W.present[W.running] ||
	    W.ents[W.running].throttled)
		return;
	d = DELTAS[rng_next() % NDELTAS];
	dl_account(&W.ents[W.running], d, &ov);
}

static uint64_t run_scenario(uint64_t seed, int nops)
{
	uint64_t h = 0xcbf29ce484222325ULL;
	int i;
	u64 cpus = 1 + (seed % 4);
	reset_world(seed, cpus);
	for (i = 0; i < nops; i++) {
		u64 w = rng_next();
		int slot = (int)(rng_next() % MAX_ENTS);
		int row = (int)(rng_next() % NPARAMS);
		switch (w % 8) {
		case 0: op_admit(slot, row); break;
		case 1: op_change(slot, row); break;
		case 2: op_leave(slot); break;
		case 3: op_tick(); break;
		case 4: op_wake(slot); break;
		case 5: op_timer(slot); break;
		case 6: op_pick(); break;
		default: op_burst(); break;
		}
		h ^= snapshot();
		h *= 0x100000001b3ULL;
	}
	return h;
}

/* directed: admission storm on 1 cpu (cap 95%) */
static uint64_t dl_admit_storm(void)
{
	uint64_t h = 0xcbf29ce484222325ULL;
	int i;
	reset_world(11, 1);
	for (i = 0; i < 60; i++) {
		op_admit(i % MAX_ENTS, (i / 3) % 4);
		if (i % 4 == 3)
			op_leave((i / 4) % MAX_ENTS);
		h ^= snapshot();
		h *= 0x100000001b3ULL;
	}
	return h;
}

/* directed: one constrained entity, tick/wake cycles (revised CBS) */
static uint64_t dl_cbs_walk(void)
{
	uint64_t h = 0xcbf29ce484222325ULL;
	int i;
	reset_world(7, 1);
	op_admit(0, 3); /* 5ms/7ms/1000ms */
	W.running = 0;
	for (i = 0; i < 80; i++) {
		op_tick();
		if (i % 3 == 1)
			op_wake(0);
		if (i % 5 == 4)
			op_timer(0);
		h ^= snapshot();
		h *= 0x100000001b3ULL;
	}
	return h;
}

/* directed: run to throttle, timer replenish, repeat */
static uint64_t dl_throttle_cycle(void)
{
	uint64_t h = 0xcbf29ce484222325ULL;
	int i;
	reset_world(3, 1);
	op_admit(0, 2); /* 50ms/50ms/100ms implicit */
	W.running = 0;
	for (i = 0; i < 120; i++) {
		op_burst();
		if (W.ents[0].throttled) {
			W.now += MS(100);
			op_timer(0);
		}
		h ^= snapshot();
		h *= 0x100000001b3ULL;
	}
	return h;
}

/* directed: param change to a shorter deadline (the 2026 cap case) */
static uint64_t dl_cap_case(void)
{
	uint64_t h = 0xcbf29ce484222325ULL;
	reset_world(5, 1);
	op_admit(0, 2); /* 50ms every 100ms */
	W.ents[0].runtime = MS(49);
	W.ents[0].deadline = W.now + MS(99);
	/* change to 8ms in 20ms every 100ms (manual param change) */
	{
		struct dl_ent *e = &W.ents[0];
		u64 bw = dl_bw_of(MS(100), MS(8), MS(20));
		if (dl_admit(&W.book, 1, e->dl_bw, bw) == 0) {
			e->dl_runtime = MS(8);
			e->dl_deadline = MS(20);
			e->dl_period = MS(100);
			e->dl_bw = bw;
			e->dl_density = dl_density_of(MS(20), MS(8));
		}
	}
	op_wake(0); /* capped to 8ms, KEEP — not 39.6ms revised */
	h ^= snapshot();
	h *= 0x100000001b3ULL;
	return h;
}

/* directed: unlimited bandwidth (bw = -1) admits everything */
static uint64_t dl_unlimited(void)
{
	uint64_t h = 0xcbf29ce484222325ULL;
	int i;
	reset_world(9, 1);
	W.book.bw = -1;
	for (i = 0; i < MAX_ENTS; i++)
		op_admit(i, 13); /* 100% each */
	h ^= snapshot();
	h *= 0x100000001b3ULL;
	return h;
}

/* corpus exports: standard (int64, int64, int64) -> u64 shape */
uint64_t wrap_dl_fuzz(int64_t seed, int64_t nops_i, int64_t seed2)
{
	int n1 = (int)((nops_i & 0xff) + 40);
	int n2 = (int)(((nops_i >> 8) & 0xff) + 40);
	uint64_t a = run_scenario((uint64_t)seed, n1);
	uint64_t b = run_scenario((uint64_t)seed2, n2);
	return a ^ (b * 0x9E3779B97F4A7C15ULL);
}

uint64_t wrap_dl_directed(int64_t seed, int64_t nops_i, int64_t sel)
{
	uint64_t reps = (uint64_t)(seed & 3) + 1;
	uint64_t h = 0xcbf29ce484222325ULL;
	uint64_t r = 0;
	uint64_t i;
	(void)nops_i;
	for (i = 0; i < reps; i++) {
		switch ((int)(sel & 7)) {
		case 0: r = dl_admit_storm(); break;
		case 1: r = dl_cbs_walk(); break;
		case 2: r = dl_throttle_cycle(); break;
		case 3: r = dl_cap_case(); break;
		case 4: r = dl_unlimited(); break;
		default: r = run_scenario((uint64_t)seed + i, 60); break;
		}
		h ^= r + i;
		h *= 0x100000001b3ULL;
	}
	return h;
}

#ifdef HARNESS_MAIN
struct { const char *name; uint64_t (*fn)(void); } scenarios[] = {
	{ "admit_storm", dl_admit_storm },
	{ "cbs_walk", dl_cbs_walk },
	{ "throttle_cycle", dl_throttle_cycle },
	{ "cap_case", dl_cap_case },
	{ "unlimited", dl_unlimited },
	{ "fuzz7", NULL },
};
int main(void)
{
	unsigned i;
	for (i = 0; i < sizeof(scenarios) / sizeof(scenarios[0]); i++) {
		if (scenarios[i].fn)
			printf("%-14s %016lx\n", scenarios[i].name,
			       scenarios[i].fn());
		else
			printf("%-14s %016lx\n", scenarios[i].name,
			       run_scenario(7, 100));
	}
	return 0;
}
#endif
