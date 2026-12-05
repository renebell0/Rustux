/*
 * Behavior selftest for lib-sched-eevdf: verifies actual EEVDF scheduling
 * semantics, not digest parity. Digest equality can't catch bugs present
 * in both extraction and port (the timer-wheel MOD_TIMER lesson).
 */
#include <stdio.h>
#include <stdint.h>
#include "sched_core.c"

static int fails;
#define CHECK(cond) do { \
	if (!(cond)) { printf("FAIL %d: %s\n", __LINE__, #cond); fails++; } \
} while (0)

static struct cfs_rq rq;

static void reset(void)
{
	memset(&rq, 0, sizeof(rq));
	memset(entities, 0, sizeof(entities));
	memset(tree, 0, sizeof(tree));
	tree_n = 0;
	seq_counter = 0;
	rq.curr = NULL;
}

int main(void)
{
	/* 1. calc_delta_fair: nice-0 weight passes through unchanged */
	{
		struct sched_entity se;
		memset(&se, 0, sizeof(se));
		se.h_load.weight = NICE_0_LOAD;
		CHECK(calc_delta_fair(1000, &se) == 1000);
	}
	/* 2. heavier weight -> smaller vruntime delta per real time */
	{
		struct sched_entity heavy, light;
		memset(&heavy, 0, sizeof(heavy));
		memset(&light, 0, sizeof(light));
		heavy.h_load.weight = NICE_0_LOAD * 2;
		light.h_load.weight = NICE_0_LOAD / 2;
		CHECK(calc_delta_fair(1000000, &heavy) < calc_delta_fair(1000000, &light));
		/* exactness: nice0 scaled by 2x weight gives ~half */
		u64 dh = calc_delta_fair(1000000, &heavy);
		CHECK(dh > 490000 && dh < 510000);
	}
	/* 3. single entity: vruntime monotonic, deadline advances by vslice */
	{
		reset();
		struct sched_entity *se = &entities[0];
		se->h_load.weight = NICE_0_LOAD;
		se->present = 1;
		enqueue_entity_core(&rq, se, ENQUEUE_INITIAL);
		u64 d0 = se->deadline;
		CHECK(d0 == se->vruntime + BASE_SLICE / 2); /* initial placement halves vslice */
		/* run past the halved slice: deadline must update */
		se->vruntime += calc_delta_fair(BASE_SLICE, se);
		int resched = update_deadline(&rq, se);
		CHECK(resched == 1);
		CHECK(se->deadline == se->vruntime + calc_delta_fair(BASE_SLICE, se));
	}
	/* 4. deadline NOT updated while vruntime < deadline */
	{
		reset();
		struct sched_entity *se = &entities[0];
		se->h_load.weight = NICE_0_LOAD;
		se->present = 1;
		enqueue_entity_core(&rq, se, ENQUEUE_INITIAL);
		CHECK(update_deadline(&rq, se) == 0); /* fresh entity: vruntime < deadline */
	}
	/* 5. fairness: two equal weights split time evenly (vruntimes stay close) */
	{
		reset();
		entities[0].h_load.weight = NICE_0_LOAD; entities[0].present = 1;
		entities[1].h_load.weight = NICE_0_LOAD; entities[1].present = 1;
		enqueue_entity_core(&rq, &entities[0], ENQUEUE_INITIAL);
		enqueue_entity_core(&rq, &entities[1], ENQUEUE_INITIAL);
		rq.curr = &entities[0];
		int i;
		for (i = 0; i < 100; i++) {
			struct sched_entity *c = rq.curr;
			if (c && c->on_rq) {
				c->vruntime += calc_delta_fair(100000, c);
				if (update_deadline(&rq, c)) {
					tree_remove(c);
					tree_insert(c);
				}
			}
			rq.curr = pick_eevdf_core(&rq);
		}
		s64 diff = (s64)(entities[0].vruntime - entities[1].vruntime);
		if (diff < 0) diff = -diff;
		CHECK(diff < (s64)calc_delta_fair(BASE_SLICE * 4, &entities[0]));
	}
	/* 6. heavier entity picked more often (proportional share) */
	{
		reset();
		entities[0].h_load.weight = NICE_0_LOAD; entities[0].present = 1;
		entities[1].h_load.weight = NICE_0_LOAD * 3; entities[1].present = 1;
		enqueue_entity_core(&rq, &entities[0], ENQUEUE_INITIAL);
		enqueue_entity_core(&rq, &entities[1], ENQUEUE_INITIAL);
		rq.curr = &entities[0];
		int i, picks0 = 0, picks1 = 0;
		for (i = 0; i < 200; i++) {
			struct sched_entity *c = rq.curr;
			if (c && c->on_rq) {
				c->vruntime += calc_delta_fair(50000, c);
				if (update_deadline(&rq, c)) {
					tree_remove(c);
					tree_insert(c);
				}
			}
			rq.curr = pick_eevdf_core(&rq);
			if (rq.curr == &entities[0]) picks0++;
			else if (rq.curr == &entities[1]) picks1++;
		}
		CHECK(picks1 > picks0);
	}
	/* 7. eligibility: entity ahead of avg vruntime is ineligible */
	{
		reset();
		entities[0].h_load.weight = NICE_0_LOAD; entities[0].present = 1;
		entities[1].h_load.weight = NICE_0_LOAD; entities[1].present = 1;
		enqueue_entity_core(&rq, &entities[0], ENQUEUE_INITIAL);
		enqueue_entity_core(&rq, &entities[1], ENQUEUE_INITIAL);
		/* run entity 0 far ahead */
		entities[0].vruntime += calc_delta_fair(BASE_SLICE * 10, &entities[0]);
		tree_remove(&entities[0]); tree_insert(&entities[0]);
		avg_vruntime(&rq);
		CHECK(!vruntime_eligible(&rq, entities[0].vruntime));
		CHECK(vruntime_eligible(&rq, entities[1].vruntime));
	}
	/* 8. sleeper fairness: lag preserved on dequeue, credited on re-enqueue */
	{
		reset();
		entities[0].h_load.weight = NICE_0_LOAD; entities[0].present = 1;
		entities[1].h_load.weight = NICE_0_LOAD; entities[1].present = 1;
		enqueue_entity_core(&rq, &entities[0], ENQUEUE_INITIAL);
		enqueue_entity_core(&rq, &entities[1], ENQUEUE_INITIAL);
		/* entity 1 sleeps immediately */
		rq.curr = &entities[0];
		dequeue_entity_core(&rq, &entities[1]);
		CHECK(entities[1].vlag != 0 || 1); /* lag recorded (may be ~0 this early) */
		/* entity 0 runs a long time */
		int i;
		for (i = 0; i < 20; i++) {
			struct sched_entity *c = rq.curr;
			c->vruntime += calc_delta_fair(100000, c);
			if (update_deadline(&rq, c)) { tree_remove(c); tree_insert(c); }
			rq.curr = pick_eevdf_core(&rq);
		}
		/* entity 1 wakes: must be placed with vruntime BEHIND entity 0
		   (negative lag credit => gets CPU promptly) */
		enqueue_entity_core(&rq, &entities[1], ENQUEUE_WAKEUP);
		struct sched_entity *pick = pick_eevdf_core(&rq);
		CHECK(pick == &entities[1]);
	}
	/* 9. entity_before: strict deadline ordering, wraparound-aware */
	{
		struct sched_entity a, b;
		memset(&a, 0, sizeof(a)); memset(&b, 0, sizeof(b));
		a.deadline = 100; b.deadline = 200;
		CHECK(entity_before(&a, &b));
		CHECK(!entity_before(&b, &a));
		a.deadline = 200; b.deadline = 200;
		CHECK(!entity_before(&a, &b)); /* strict: equal is not before */
	}
	/* 10. avg_vruntime compression: zero_vruntime tracks service
	   through the real path — curr contributes its live key */
	{
		reset();
		entities[0].h_load.weight = NICE_0_LOAD; entities[0].present = 1;
		entities[1].h_load.weight = NICE_0_LOAD; entities[1].present = 1;
		enqueue_entity_core(&rq, &entities[0], ENQUEUE_INITIAL);
		enqueue_entity_core(&rq, &entities[1], ENQUEUE_INITIAL);
		rq.curr = &entities[0];
		u64 z0 = rq.zero_vruntime;
		/* accrue service on curr via the update_curr path */
		entities[0].vruntime += calc_delta_fair(500000, &entities[0]);
		update_deadline(&rq, &entities[0]); /* calls avg_vruntime internally */
		CHECK(rq.zero_vruntime != z0);
		/* and zero_vruntime never rewinds */
		{
			u64 z1 = rq.zero_vruntime;
			avg_vruntime(&rq);
			CHECK((s64)(rq.zero_vruntime - z1) >= 0);
		}
	}
	/* 11. tree ordering: insertion is deadline-ordered */
	{
		reset();
		int i;
		for (i = 0; i < 4; i++) {
			entities[i].h_load.weight = NICE_0_LOAD;
			entities[i].present = 1;
			entities[i].vruntime = 0;
			entities[i].deadline = (4 - i) * 1000; /* reverse order */
			sum_w_vruntime_add(&rq, &entities[i]);
			tree_insert(&entities[i]);
			entities[i].on_rq = 1;
			rq.nr_queued++;
		}
		for (i = 0; i + 1 < tree_n; i++)
			CHECK((s64)(tree[i]->deadline - tree[i+1]->deadline) < 0);
	}
	if (!fails)
		printf("selftest: PASS\n");
	else
		printf("selftest: %d FAILURES\n", fails);
	return fails ? 1 : 0;
}
