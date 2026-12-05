/*
 * Harness for lib-sched-eevdf: deterministic op sequencer over the
 * distilled EEVDF core. Time is explicit: tick ops advance the current
 * entity by a supplied delta_exec (no real clock). Digest: order-sensitive
 * FNV-1a over the full visible state after every op.
 */
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <stdlib.h>

#include "sched_core.c"

static struct cfs_rq rq;

static void reset_world(void)
{
	memset(&rq, 0, sizeof(rq));
	memset(entities, 0, sizeof(entities));
	memset(tree, 0, sizeof(tree));
	tree_n = 0;
	seq_counter = 0;
	rq.curr = NULL;
}

/* canonical weights: nice0 scaled, heavy, light — exercising inv_weight paths */
static const ulong weight_tab[8] = {
	NICE_0_LOAD,		/* 1<<20 */
	NICE_0_LOAD * 2,
	NICE_0_LOAD / 2,
	3 * NICE_0_LOAD / 4,
	NICE_0_LOAD * 5,
	NICE_0_LOAD / 8,
	NICE_0_LOAD + 1,	/* odd: exercises division remainder */
	1024,			/* small raw weight: scale_load_down edge */
};

/* FNV-1a order-sensitive folding */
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
	h = fnv1a_u64(h, rq.zero_vruntime);
	h = fnv1a_u64(h, (uint64_t)rq.sum_w_vruntime);
	h = fnv1a_u64(h, (uint64_t)rq.sum_weight);
	h = fnv1a_u64(h, rq.nr_queued);
	h = fnv1a_u64(h, rq.curr ? (uint64_t)(rq.curr - entities) + 1 : 0);
	h = fnv1a_u64(h, (uint64_t)tree_n);
	for (i = 0; i < MAX_ENTITIES; i++) {
		struct sched_entity *se = &entities[i];
		h = fnv1a_u64(h, se->vruntime);
		h = fnv1a_u64(h, se->deadline);
		h = fnv1a_u64(h, se->slice);
		h = fnv1a_u64(h, (uint64_t)se->vlag);
		h = fnv1a_u64(h, se->h_load.weight);
		h = fnv1a_u64(h, se->h_load.inv_weight);
		h = fnv1a_u64(h, (uint64_t)((se->present << 3) | (se->on_rq << 2) | (se->in_tree << 1)));
	}
	/* tree order matters: fold sequence of entity ids */
	for (i = 0; i < tree_n; i++)
		h = fnv1a_u64(h, (uint64_t)(tree[i] - entities) + 0x1000);
	return h;
}

/*
 * tick: advance current entity by delta_exec nanoseconds of runtime.
 * Mirrors update_curr: vruntime += calc_delta_fair(delta), then
 * update_deadline; on slice expiry the entity moves in the timeline.
 * Then pick next (earliest eligible deadline) — one scheduling decision.
 * Returns picked entity index or -1.
 */
static int op_tick(uint64_t delta)
{
	struct sched_entity *curr = rq.curr;
	struct sched_entity *next;
	if (curr && curr->on_rq && delta) {
		curr->vruntime += calc_delta_fair(delta, curr);
		update_deadline(&rq, curr);
		/* curr is not in the tree while running: no repositioning */
	}
	next = pick_and_switch(&rq);
	rq.curr = next;
	return next ? (int)(next - entities) : -1;
}

static int op_spawn(int id, ulong weight)
{
	struct sched_entity *se = &entities[id];
	if (se->present)
		return -1;
	memset(se, 0, sizeof(*se));
	se->h_load.weight = weight;
	se->h_load.inv_weight = 0;
	se->present = 1;
	se->vlag = 0;
	enqueue_entity_core(&rq, se, ENQUEUE_INITIAL);
	if (!rq.curr)
		rq.curr = pick_and_switch(&rq);
	return id;
}

static int op_wake(int id)
{
	struct sched_entity *se = &entities[id];
	if (!se->present || se->on_rq)
		return -1;
	enqueue_entity_core(&rq, se, ENQUEUE_WAKEUP);
	if (!rq.curr)
		rq.curr = pick_and_switch(&rq);
	return id;
}

static int op_block(int id)
{
	struct sched_entity *se = &entities[id];
	if (!se->present || !se->on_rq)
		return -1;
	dequeue_entity_core(&rq, se);
	if (rq.curr == se)
		rq.curr = pick_and_switch(&rq);
	return id;
}

static int op_exit(int id)
{
	struct sched_entity *se = &entities[id];
	if (!se->present)
		return -1;
	if (se->on_rq)
		dequeue_entity_core(&rq, se);
	if (rq.curr == se)
		rq.curr = pick_and_switch(&rq);
	se->present = 0;
	return id;
}

/* LCG fuzz driver: reproducible pseudo-random op streams */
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
		int op = (int)(r % 10);
		int id = (int)((r / 10) % MAX_ENTITIES);
		if (op < 2)
			op_spawn(id, weight_tab[(r / 200) & 7]);
		else if (op < 5)
			op_tick(1 + (r / 173) % 2000000); /* up to 2ms per tick */
		else if (op == 5 || op == 6)
			op_wake(id);
		else if (op == 7)
			op_block(id);
		else if (op == 8)
			op_exit(id);
		else
			op_tick(1 + (r / 91) % 100000); /* short tick */
		h ^= snapshot();
		h *= 0x100000001b3ULL;
	}
	return h;
}

/* directed: single entity monotonic vruntime/deadline advance */
uint64_t eevdf_single(void)
{
	uint64_t h = 0xcbf29ce484222325ULL;
	int i;
	reset_world();
	op_spawn(0, NICE_0_LOAD);
	for (i = 0; i < 40; i++) {
		op_tick(350000); /* half slice each time: deadline crosses every 2 */
		h ^= snapshot();
		h *= 0x100000001b3ULL;
	}
	return h;
}

/* directed: two entities, heavy vs light weight interleaving */
uint64_t eevdf_two_weight(void)
{
	uint64_t h = 0xcbf29ce484222325ULL;
	int i;
	reset_world();
	op_spawn(0, NICE_0_LOAD);
	op_spawn(1, NICE_0_LOAD * 4);
	for (i = 0; i < 60; i++) {
		op_tick(200000);
		h ^= snapshot();
		h *= 0x100000001b3ULL;
	}
	return h;
}

/* directed: wake/block churn with lag accumulation */
uint64_t eevdf_churn(void)
{
	uint64_t h = 0xcbf29ce484222325ULL;
	int i;
	reset_world();
	op_spawn(0, NICE_0_LOAD);
	op_spawn(1, NICE_0_LOAD);
	op_spawn(2, NICE_0_LOAD / 2);
	for (i = 0; i < 90; i++) {
		op_tick(150000);
		if (i % 5 == 2)
			op_block(i % 3);
		if (i % 5 == 4)
			op_wake(i % 3);
		h ^= snapshot();
		h *= 0x100000001b3ULL;
	}
	return h;
}

/* directed: odd weights stressing __calc_delta precision paths */
uint64_t eevdf_odd_weights(void)
{
	uint64_t h = 0xcbf29ce484222325ULL;
	int i;
	reset_world();
	op_spawn(0, NICE_0_LOAD + 1);
	op_spawn(1, 1024);
	op_spawn(2, NICE_0_LOAD / 8);
	for (i = 0; i < 80; i++) {
		op_tick(99991); /* odd delta */
		h ^= snapshot();
		h *= 0x100000001b3ULL;
	}
	return h;
}

/* directed: mass spawn/exit churn */
uint64_t eevdf_spawnstorm(void)
{
	uint64_t h = 0xcbf29ce484222325ULL;
	int i;
	reset_world();
	for (i = 0; i < 100; i++) {
		int id = i % MAX_ENTITIES;
		if (!entities[id].present)
			op_spawn(id, weight_tab[i & 7]);
		else if (entities[id].on_rq && (i % 3 == 0))
			op_exit(id);
		op_tick(120000);
		h ^= snapshot();
		h *= 0x100000001b3ULL;
	}
	return h;
}

/* directed: big ticks forcing multi-slice expiry per tick */
uint64_t eevdf_bigtick(void)
{
	uint64_t h = 0xcbf29ce484222325ULL;
	int i;
	reset_world();
	op_spawn(0, NICE_0_LOAD);
	op_spawn(1, NICE_0_LOAD * 2);
	for (i = 0; i < 30; i++) {
		op_tick(5000000); /* 5ms >> slice: multi-deadline crossing */
		h ^= snapshot();
		h *= 0x100000001b3ULL;
	}
	return h;
}

/* directed: spawn mid-run with initial halved vslice */
uint64_t eevdf_initial_placement(void)
{
	uint64_t h = 0xcbf29ce484222325ULL;
	int i;
	reset_world();
	op_spawn(0, NICE_0_LOAD);
	for (i = 0; i < 20; i++)
		op_tick(300000);
	op_spawn(1, NICE_0_LOAD); /* placed with lag vs averaged vruntime */
	h ^= snapshot();
	h *= 0x100000001b3ULL;
	for (i = 0; i < 40; i++) {
		op_tick(250000);
		h ^= snapshot();
		h *= 0x100000001b3ULL;
	}
	return h;
}

/* corpus exports: standard (int64, int64, int64) -> u64 shape */

/* fuzz stream: seed drives ops, nops_i scales length, seed2 mixes a second run */
uint64_t wrap_eevdf_fuzz(int64_t seed, int64_t nops_i, int64_t seed2)
{
	int n1 = (int)((nops_i & 0xff) + 40);
	int n2 = (int)(((nops_i >> 8) & 0xff) + 40);
	uint64_t a = run_scenario((uint64_t)seed, n1);
	uint64_t b = run_scenario((uint64_t)seed2, n2);
	return a ^ (b * 0x9E3779B97F4A7C15ULL);
}

/* directed scenarios selected by seed2 */
uint64_t wrap_eevdf_directed(int64_t seed, int64_t nops_i, int64_t sel)
{
	uint64_t reps = (uint64_t)(seed & 3) + 1;
	uint64_t h = 0xcbf29ce484222325ULL;
	uint64_t r = 0;
	uint64_t i;
	(void)nops_i;
	for (i = 0; i < reps; i++) {
		switch ((int)(sel & 7)) {
		case 0: r = eevdf_single(); break;
		case 1: r = eevdf_two_weight(); break;
		case 2: r = eevdf_churn(); break;
		case 3: r = eevdf_odd_weights(); break;
		case 4: r = eevdf_spawnstorm(); break;
		case 5: r = eevdf_bigtick(); break;
		default: r = eevdf_initial_placement(); break;
		}
		h ^= r + i;
		h *= 0x100000001b3ULL;
	}
	return h;
}

#ifdef HARNESS_MAIN
struct { const char *name; uint64_t (*fn)(void); } scenarios[] = {
	{ "seq0", eevdf_seq0 }, { "seq1", eevdf_seq1 }, { "seq2", eevdf_seq2 },
	{ "seq3", eevdf_seq3 }, { "seq4", eevdf_seq4 }, { "single", eevdf_single },
	{ "two_weight", eevdf_two_weight }, { "churn", eevdf_churn },
	{ "odd_weights", eevdf_odd_weights }, { "spawnstorm", eevdf_spawnstorm },
	{ "bigtick", eevdf_bigtick }, { "initial", eevdf_initial_placement },
};
int main(void)
{
	unsigned i;
	for (i = 0; i < sizeof(scenarios)/sizeof(scenarios[0]); i++)
		printf("%-14s %016lx\n", scenarios[i].name, scenarios[i].fn());
	return 0;
}
#endif
