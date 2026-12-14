/*
 * selftest.c — invariant groups over dl_math.c. Each group pins a
 * value from the upstream formulas (see UPSTREAM.md); the numbers
 * below are hand-computed from those formulas, not copied from a
 * run. Exit code = number of failed checks.
 */
#include <stdio.h>
#include <stdint.h>
#include <string.h>

#include "dl_math.c"

#define MS(x) ((u64)(x) * 1000000ULL)

static int fails;
static int checks;

#define CHECK(cond) do { \
	checks++; \
	if (!(cond)) { \
		fails++; \
		printf("FAIL line %d: %s\n", __LINE__, #cond); \
	} \
} while (0)

static void group_checkparam(void)
{
	/* valid */
	CHECK(dl_checkparam(1024, 1024, 1024));
	CHECK(dl_checkparam(MS(10), MS(20), MS(100)));
	CHECK(dl_checkparam(MS(10), MS(20), 0)); /* period 0: implicit */
	CHECK(dl_checkparam(MS(10), MS(10), MS(10)));
	/* invalid */
	CHECK(!dl_checkparam(1023, 1024, 1024)); /* runtime < 2^10 */
	CHECK(!dl_checkparam(0, MS(10), MS(100))); /* runtime 0 */
	CHECK(!dl_checkparam(MS(10), 0, MS(100))); /* deadline 0 */
	CHECK(!dl_checkparam(MS(10), MS(5), MS(100))); /* dl < rt */
	CHECK(!dl_checkparam(MS(10), MS(20), MS(15))); /* per < dl */
	CHECK(!dl_checkparam(MS(10), 1ULL << 63, MS(100))); /* dl MSB */
	CHECK(!dl_checkparam(MS(10), MS(20), 1ULL << 63)); /* per MSB */
	CHECK(!dl_checkparam(1, 1, 1)); /* below 1 us */
}

static void group_ratio(void)
{
	/* 95% default cap: 950000000<<20 / 1000000000 = 996147 */
	CHECK(dl_default_bw() == 996147);
	CHECK(dl_to_ratio(MS(100), MS(10)) == 104857);
	CHECK(dl_to_ratio(MS(7), MS(5)) == 748982); /* density 5/7 */
	CHECK(dl_to_ratio(0, MS(10)) == 0); /* period 0 -> 0 */
	CHECK(dl_to_ratio(MS(100), RUNTIME_INF) == (1ULL << 20));
	CHECK(dl_to_ratio(MS(100), MS(100)) == (1ULL << 20));
	CHECK(dl_stored_period(0, MS(20)) == MS(20));
	CHECK(dl_stored_period(MS(100), MS(20)) == MS(100));
	CHECK(dl_bw_of(0, MS(10), MS(20)) == 524288); /* 10/20 */
	CHECK(dl_density_of(MS(20), MS(10)) == 524288);
}

static void group_admission(void)
{
	struct dl_book b;
	/* 1 cpu, 95% cap: 40% + 40% fits, a third 40% does not. */
	b.bw = (s64)dl_default_bw(); b.cpus = 1; b.total_bw = 0;
	CHECK(dl_admit(&b, 0, 0, 419430) == 0);
	CHECK(b.total_bw == 419430);
	CHECK(dl_admit(&b, 0, 0, 419430) == 0);
	CHECK(b.total_bw == 838860);
	CHECK(dl_admit(&b, 0, 0, 419430) == -16);
	CHECK(b.total_bw == 838860); /* EBUSY leaves the book alone */
	dl_leave(&b, 419430);
	CHECK(b.total_bw == 419430);
	CHECK(dl_admit(&b, 0, 0, 419430) == 0);
	/* staying, same bw: no-op admit */
	CHECK(dl_admit(&b, 1, 419430, 419430) == 0);
	CHECK(b.total_bw == 838860);
	/* staying, grow past the cap: EBUSY, old bw kept */
	CHECK(dl_admit(&b, 1, 419430, 996147) == -16);
	CHECK(b.total_bw == 838860);
	/* staying, shrink: total follows */
	CHECK(dl_admit(&b, 1, 419430, 104857) == 0);
	CHECK(b.total_bw == 524287);
	/* a single 96% task never fits on 1 cpu; 95% exactly fits */
	b.bw = (s64)dl_default_bw(); b.cpus = 1; b.total_bw = 0;
	CHECK(dl_admit(&b, 0, 0, 1006632) == -16);
	CHECK(dl_admit(&b, 0, 0, 996147) == 0);
	CHECK(dl_admit(&b, 0, 0, 996147) == -16);
	/* 4 cpus: four 95% tasks fit, the fifth does not */
	b.bw = (s64)dl_default_bw(); b.cpus = 4; b.total_bw = 0;
	CHECK(dl_admit(&b, 0, 0, 996147) == 0);
	CHECK(dl_admit(&b, 0, 0, 996147) == 0);
	CHECK(dl_admit(&b, 0, 0, 996147) == 0);
	CHECK(dl_admit(&b, 0, 0, 996147) == 0);
	CHECK(b.total_bw == 3984588);
	CHECK(dl_admit(&b, 0, 0, 996147) == -16);
	/* bw == -1 disables admission entirely */
	b.bw = -1; b.cpus = 1; b.total_bw = 0;
	CHECK(dl_admit(&b, 0, 0, 1ULL << 20) == 0);
	CHECK(dl_admit(&b, 0, 0, 1ULL << 20) == 0);
	CHECK(dl_admit(&b, 0, 0, 1ULL << 20) == 0);
}

static struct dl_ent mk_ent(u64 rt, u64 dl, u64 per, u64 now,
			    s64 runtime_left, u64 abs_deadline)
{
	struct dl_ent e;
	memset(&e, 0, sizeof(e));
	e.dl_runtime = rt;
	e.dl_deadline = dl;
	e.dl_period = dl_stored_period(per, dl);
	e.dl_bw = dl_bw_of(per, rt, dl);
	e.dl_density = dl_density_of(dl, rt);
	e.deadline = abs_deadline;
	e.runtime = runtime_left;
	(void)now;
	return e;
}

static void group_cbs(void)
{
	u64 now = 1000000000ULL;
	struct dl_ent e;
	enum dl_wake_out o;
	int ov = 0;

	/* implicit 50/100, 49ms left, 99ms laxity: 49/99 < 50/100: KEEP */
	e = mk_ent(MS(50), MS(100), MS(100), now, (s64)MS(49), now + MS(99));
	o = dl_update_entity(&e, now);
	CHECK(o == DL_WAKE_KEEP);
	CHECK(e.runtime == (s64)MS(49));
	CHECK(e.deadline == now + MS(99));
	/* implicit 50/100, 50ms left, 99ms laxity: overflow -> NEW_PERIOD */
	e = mk_ent(MS(50), MS(100), MS(100), now, (s64)MS(50), now + MS(99));
	o = dl_update_entity(&e, now);
	CHECK(o == DL_WAKE_NEW_PERIOD);
	CHECK(e.runtime == (s64)MS(50));
	CHECK(e.deadline == now + MS(100));
	/* constrained 5/7/1000 (2017 example): 4ms left, 5ms laxity:
	 * 4/5 = 0.80 > 5/7 = 0.71 -> REVISED to 3.57ms (3571424 ns:
	 * density 748982 truncates, so it is 4 ns short of 3.571428ms) */
	e = mk_ent(MS(5), MS(7), MS(1000), now, (s64)MS(4), now + MS(5));
	o = dl_update_entity(&e, now);
	CHECK(o == DL_WAKE_REVISED);
	CHECK(e.runtime == 3571424);
	CHECK(e.deadline == now + MS(5));
	/* same, 3ms left: 3/5 = 0.60 < 0.71 -> KEEP */
	e = mk_ent(MS(5), MS(7), MS(1000), now, (s64)MS(3), now + MS(5));
	o = dl_update_entity(&e, now);
	CHECK(o == DL_WAKE_KEEP);
	CHECK(e.runtime == (s64)MS(3));
	/* deadline in the past: new period whatever the runtime */
	e = mk_ent(MS(5), MS(7), MS(1000), now, (s64)MS(5), now - MS(1));
	o = dl_update_entity(&e, now);
	CHECK(o == DL_WAKE_NEW_PERIOD);
	CHECK(e.deadline == now + MS(7));
	CHECK(e.runtime == (s64)MS(5));
	/* 2026 cap case: 50/100 -> 8/20/100, 49ms left, 99ms ahead.
	 * Capped to 8ms first, 8/99 < 8/20, so KEEP at 8ms — not the
	 * 39.6ms the uncapped revised rule would compute. */
	e = mk_ent(MS(8), MS(20), MS(100), now, (s64)MS(49), now + MS(99));
	o = dl_update_entity(&e, now);
	CHECK(o == DL_WAKE_KEEP);
	CHECK(e.runtime == (s64)MS(8));
	/* revised value itself is bounded by dl_runtime when the
	 * deadline is at most dl_deadline ahead: 8/20/100, 8ms left,
	 * 10ms laxity: 8/10 > 8/20 -> REVISED to 0.4*10ms = 4ms
	 * (3999996 ns: density 419430 truncates 4 ns) */
	e = mk_ent(MS(8), MS(20), MS(100), now, (s64)MS(8), now + MS(10));
	o = dl_update_entity(&e, now);
	CHECK(o == DL_WAKE_REVISED);
	CHECK(e.runtime == (s64)3999996);
	/* dl_next_period: deadline - dl_deadline + dl_period */
	CHECK(dl_next_period(now + MS(100), MS(20), MS(100)) ==
	      now + MS(180));
	/* dl_time_before wraparound */
	CHECK(dl_time_before(0xFFFFFFFFFFFFFFFBULL, 5));
	CHECK(!dl_time_before(5, 0xFFFFFFFFFFFFFFFBULL));
	CHECK(dl_time_before(100, 200));
	CHECK(!dl_time_before(200, 100));
	/* accounting: exact depletion throttles without overrun */
	e = mk_ent(MS(50), MS(100), MS(100), now, (s64)MS(10), now + MS(90));
	CHECK(dl_account(&e, MS(10), &ov) == 1);
	CHECK(e.runtime == 0 && ov == 0 && e.throttled == 1);
	/* 1ms past the budget: overrun, negative runtime */
	e = mk_ent(MS(50), MS(100), MS(100), now, (s64)MS(10), now + MS(90));
	CHECK(dl_account(&e, MS(11), &ov) == 1);
	CHECK(e.runtime == -(s64)MS(1) && ov == 1);
	/* inside the budget: no throttle */
	e = mk_ent(MS(50), MS(100), MS(100), now, (s64)MS(10), now + MS(90));
	CHECK(dl_account(&e, MS(9), &ov) == 0);
	CHECK(e.runtime == (s64)MS(1) && ov == 0 && e.throttled == 0);
	/* replenish from cleared params bails out, no refill */
	memset(&e, 0, sizeof(e));
	e.dl_runtime = 0; e.dl_deadline = MS(20); e.dl_period = MS(100);
	e.deadline = now; e.runtime = 0;
	CHECK(dl_replenish_entity(&e, now) == 1);
	CHECK(e.runtime == 0 && e.deadline == now);
	/* constrained wakeup: past deadline, before next period */
	e = mk_ent(MS(10), MS(20), MS(100), now, (s64)MS(5), now - MS(10));
	CHECK(dl_constrained_throttle(&e, now) == 1);
	CHECK(e.throttled == 1 && e.runtime == 0);
	e = mk_ent(MS(10), MS(20), MS(100), now, (s64)MS(5), now + MS(10));
	CHECK(dl_constrained_throttle(&e, now) == 0);
	CHECK(e.runtime == (s64)MS(5));
	e = mk_ent(MS(10), MS(20), MS(100), now, (s64)MS(5), now - MS(90));
	CHECK(dl_constrained_throttle(&e, now) == 0);
	/* forward replenish carries the overrun: -5ms -> 15ms */
	e = mk_ent(MS(20), MS(100), MS(100), now, -(s64)MS(5), now);
	e.throttled = 1;
	CHECK(dl_replenish_forward(&e, now) == 0);
	CHECK(e.deadline == now + MS(100));
	CHECK(e.runtime == (s64)MS(15) && e.throttled == 0);
	/* overrun over one runtime: three periods forward */
	e = mk_ent(MS(20), MS(100), MS(100), now, -(s64)MS(45), now);
	e.throttled = 1;
	CHECK(dl_replenish_forward(&e, now) == 0);
	CHECK(e.deadline == now + MS(300));
	CHECK(e.runtime == (s64)MS(15));
	/* lagged too much: fresh period from now */
	e = mk_ent(MS(20), MS(100), MS(100), now, 0, now - MS(500));
	e.throttled = 1;
	CHECK(dl_replenish_forward(&e, now) == 0);
	CHECK(e.deadline == now + MS(100));
	CHECK(e.runtime == (s64)MS(20));
	/* normal replenish: new deadline + full runtime */
	e = mk_ent(MS(50), MS(100), MS(100), now, 0, now);
	e.throttled = 1;
	CHECK(dl_replenish_entity(&e, now) == 0);
	CHECK(e.deadline == now + MS(100));
	CHECK(e.runtime == (s64)MS(50) && e.throttled == 0);
}

int main(void)
{
	group_checkparam();
	group_ratio();
	group_admission();
	group_cbs();
	printf("dl selftest: %d/%d checks passed\n",
	       checks - fails, checks);
	return fails;
}
