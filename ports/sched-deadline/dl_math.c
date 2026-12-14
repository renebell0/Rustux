/*
 * dl_math.c — distilled SCHED_DEADLINE math from Linux
 * kernel/sched/deadline.c + kernel/sched/core.c (base tag v7.4-rc3).
 *
 * No ~/linux-ref tree exists on this machine (see ports/sched-deadline/
 * UPSTREAM.md for the verbatim upstream snippets this file was distilled
 * from, with sources). Every function below is a line-faithful
 * transcription of the quoted upstream body, except where the header
 * comment says otherwise:
 *
 *  - dl_entity_overflow(): upstream's exact spelling was not
 *    retrievable without the tree; the function implements the density
 *    invariant stated verbatim in deadline.c's own comment block
 *    ("a task may overrun the density if: runtime / (deadline - t) >
 *    dl_runtime / dl_deadline"), as applied by commit 2317d5f1c349
 *    ("sched/deadline: Use deadline instead of period when calculating
 *    overflow" — "We care about if the runtime can make its deadline,
 *    not its period."). Computed in __uint128_t so the cross product
 *    cannot overflow where upstream's 64-bit forms can.
 *  - dl_update_entity(): includes the Nov-Dec 2026 Desnoyers fix
 *    ("Cap the runtime left of a constrained task at dl_runtime",
 *    v12 35/43): a constrained task keeps no more than dl_runtime
 *    before the overflow check. The base tag predates the merge, so
 *    this is a deliberate forward-fix, pinned by record cases.
 *  - dl_replenish_entity(): the Nov 2026 fix ("Do not replenish a
 *    boost from cleared parameters", 08/16) is folded in: params are
 *    read once and a zero in any of them bails out instead of
 *    refilling from 0 (which looped forever under the rq lock).
 *    dl_server/defer/PI-boost paths are out of scope (no servers,
 *    no rt_mutex in this kernel); the port models the plain task.
 *
 * Time is explicit (ns, u64 wraparound like rq_clock): no clock is
 * read here, so the harness is deterministic.
 */
#include <stdint.h>
#include <stdbool.h>

typedef uint64_t u64;
typedef int64_t s64;

#define DL_SCALE 10
#define BW_SHIFT 20
#define RUNTIME_INF (~(u64)0)

/* sched_rt_runtime_us / sched_rt_period_us defaults (95% of a CPU). */
#define DL_RT_RUNTIME_US 950000ULL
#define DL_RT_PERIOD_US 1000000ULL

/* dl_time_before(): (s64)(a - b) < 0 — wraparound-safe. */
static inline bool dl_time_before(u64 a, u64 b)
{
	return (s64)(a - b) < 0;
}

/*
 * __checkparam_dl() (kernel/sched/core.c), verbatim:
 * deadline != 0; runtime >= 2^DL_SCALE (1 us: the internal
 * resolution, "we truncate DL_SCALE bits"); MSB of deadline/period
 * clear (period may be 0); runtime <= deadline <= period (if
 * period != 0).
 */
static inline bool dl_checkparam(u64 runtime, u64 deadline, u64 period)
{
	if (deadline == 0)
		return false;
	if (runtime < (1ULL << DL_SCALE))
		return false;
	if ((deadline & (1ULL << 63)) || (period & (1ULL << 63)))
		return false;
	if ((period != 0 && period < deadline) || deadline < runtime)
		return false;
	return true;
}

/*
 * to_ratio() (kernel/sched/deadline.c), verbatim:
 * RUNTIME_INF maps to the full 2^20 scale; period 0 maps to 0
 * (the caller never passes 0 for a deadline task — see dl_bw_of);
 * otherwise (runtime << 20) / period.
 */
static inline u64 dl_to_ratio(u64 period, u64 runtime)
{
	if (runtime == RUNTIME_INF)
		return 1ULL << 20;
	if (period == 0)
		return 0;
	return (runtime << 20) / period;
}

/* __setparam_dl(): period 0 means implicit (period = deadline). */
static inline u64 dl_stored_period(u64 period, u64 deadline)
{
	return period ? period : deadline;
}

/* __setparam_dl(): dl_bw = runtime / period; dl_density = runtime / deadline. */
static inline u64 dl_bw_of(u64 period, u64 runtime, u64 deadline)
{
	return dl_to_ratio(dl_stored_period(period, deadline), runtime);
}

static inline u64 dl_density_of(u64 deadline, u64 runtime)
{
	return dl_to_ratio(deadline, runtime);
}

static inline bool dl_is_implicit(u64 dl_deadline, u64 dl_period)
{
	return dl_deadline == dl_period;
}

/*
 * __dl_overflow() (kernel/sched/deadline.c), classic form:
 * bw is the per-CPU cap in 2^20 units (-1 = unlimited, i.e. the
 * sysctl was written -1); the root domain holds cpus * bw.
 * total_bw is the sum of admitted dl_bw values; old_bw is the
 * bandwidth this task already holds (0 when entering the class).
 */
static inline bool dl_overflow_check(s64 bw, u64 cpus, u64 total_bw,
				      u64 old_bw, u64 new_bw)
{
	return bw != -1 &&
		(u64)bw * cpus < total_bw - old_bw + new_bw;
}

/* Per-CPU DL cap from the sysctl defaults, in 2^20 units. */
static inline u64 dl_default_bw(void)
{
	return dl_to_ratio(DL_RT_PERIOD_US * 1000ULL,
			    DL_RT_RUNTIME_US * 1000ULL);
}

/*
 * dl_entity_overflow(): density invariant (see header). A task may
 * overrun iff runtime_left / laxity > dl_runtime / dl_deadline,
 * i.e. runtime_left * dl_deadline > dl_runtime * laxity.
 * Caller guarantees laxity > 0 (deadline in the future); a
 * deadline at or before now is overflow by definition here so the
 * caller replenishes instead of dividing by a stale window.
 */
static inline bool dl_entity_overflow(u64 runtime_left, u64 dl_runtime,
				      u64 dl_deadline, u64 laxity)
{
	if (laxity == 0)
		return true;
	return (__uint128_t)runtime_left * dl_deadline >
	       (__uint128_t)dl_runtime * laxity;
}

/*
 * update_dl_revised_wakeup(): runtime = density * laxity >> BW_SHIFT.
 * density is dl_runtime / dl_deadline in 2^20 units.
 */
static inline u64 dl_revised_wakeup(u64 dl_density, u64 laxity)
{
	return (dl_density * laxity) >> BW_SHIFT;
}

/* dl_next_period(): the replenishment-timer instant (start_dl_timer). */
static inline u64 dl_next_period(u64 abs_deadline, u64 dl_deadline,
				 u64 dl_period)
{
	return abs_deadline - dl_deadline + dl_period;
}

/*
 * replenish_dl_new_period(): deadline = now + dl_deadline,
 * runtime = dl_runtime (throttle cleared by the caller).
 */
struct dl_ent {
	u64 dl_runtime;	/* static: max runtime per instance (ns) */
	u64 dl_deadline;	/* static: relative deadline (ns) */
	u64 dl_period;	/* static: period, 0 stored as dl_deadline */
	u64 dl_bw;		/* static: to_ratio(period, runtime) */
	u64 dl_density;	/* static: to_ratio(deadline, runtime) */
	u64 deadline;	/* live: absolute deadline (ns, rq_clock) */
	s64 runtime;	/* live: runtime left in this period (ns, signed) */
	int throttled;	/* live: out of runtime until replenishment */
};

static inline void dl_replenish_new_period(struct dl_ent *e, u64 now)
{
	e->deadline = now + e->dl_deadline;
	e->runtime = (s64)e->dl_runtime;
	e->throttled = 0;
}

/*
 * dl_replenish_entity(): timer-fire / enqueue replenish. Params are
 * read once; a zero in any of them bails out with no refill (the
 * Nov 2026 cleared-params fix). Otherwise this is a new period.
 * Returns 0 on refill, 1 on bail-out.
 */
static inline int dl_replenish_entity(struct dl_ent *e, u64 now)
{
	u64 runtime = e->dl_runtime;
	u64 deadline = e->dl_deadline;
	u64 period = e->dl_period;

	if (runtime == 0 || deadline == 0 || period == 0)
		return 1;
	(void)period;
	dl_replenish_new_period(e, now);
	return 0;
}

/*
 * dl_check_constrained_dl(): a constrained task activated after
 * its deadline but before the next period is throttled until
 * that period, positive runtime discarded (replenishing here
 * would run it at runtime/deadline, over its admitted
 * runtime/period). Returns 1 when it throttles. The boosted /
 * timer-start-failed escapes do not exist in this kernel.
 */
static inline int dl_constrained_throttle(struct dl_ent *e, u64 now)
{
	if (dl_time_before(e->deadline, now) &&
	    dl_time_before(now, dl_next_period(e->deadline,
					       e->dl_deadline,
					       e->dl_period))) {
		e->throttled = 1;
		if (e->runtime > 0)
			e->runtime = 0;
		return 1;
	}
	return 0;
}

/*
 * replenish_dl_entity() forward form (throttle-timer fire):
 * move the deadline a period at a time, adding dl_runtime per
 * period, until runtime is positive — a negative overrun is
 * carried, not forgiven. Still lagging after that resets to a
 * fresh period. Cleared params bail out. The period count is
 * computed in one step instead of upstream's loop (identical
 * result). Returns 0 on refill, 1 on bail-out.
 */
static inline int dl_replenish_forward(struct dl_ent *e, u64 now)
{
	u64 need;

	if (e->dl_runtime == 0 || e->dl_deadline == 0 || e->dl_period == 0)
		return 1;
	if (e->deadline == 0) {
		dl_replenish_new_period(e, now);
		return 0;
	}
	if (e->runtime <= 0) {
		need = (u64)(-e->runtime) / e->dl_runtime + 1;
		e->deadline += need * e->dl_period;
		e->runtime += (s64)(need * e->dl_runtime);
	}
	if (dl_time_before(e->deadline, now)) {
		dl_replenish_new_period(e, now);
		return 0;
	}
	e->throttled = 0;
	return 0;
}

enum dl_wake_out {
	DL_WAKE_KEEP = 0,	/* keep runtime + deadline */
	DL_WAKE_REVISED,	/* revised CBS: runtime cut to density*laxity */
	DL_WAKE_NEW_PERIOD,	/* original CBS: replenish, new deadline */
};

/*
 * update_dl_entity() (kernel/sched/deadline.c), non-boosted,
 * non-server form. now is rq_clock. The constrained-task runtime
 * cap (Desnoyers v12 35/43) runs before the overflow check.
 */
static inline enum dl_wake_out dl_update_entity(struct dl_ent *e, u64 now)
{
	/*
	 * Desnoyers v12 35/43: a constrained task keeps no more than
	 * dl_runtime before the check (signed compare — the runtime
	 * can be negative under a boost). Without this, a shorter
	 * dl_deadline leaves a deadline farther ahead than dl_deadline
	 * and the density check below would keep (or compute) more
	 * than dl_runtime.
	 */
	if (!dl_is_implicit(e->dl_deadline, e->dl_period) &&
	    e->runtime > (s64)e->dl_runtime)
		e->runtime = (s64)e->dl_runtime;
	if (dl_time_before(e->deadline, now) ||
	    dl_entity_overflow((u64)e->runtime, e->dl_runtime,
			       e->dl_deadline, e->deadline - now)) {
		if (!dl_is_implicit(e->dl_deadline, e->dl_period) &&
		    !dl_time_before(e->deadline, now)) {
			/* Constrained, deadline still ahead: revised CBS. */
			e->runtime = (s64)dl_revised_wakeup(e->dl_density,
							    e->deadline - now);
			return DL_WAKE_REVISED;
		}
		dl_replenish_new_period(e, now);
		return DL_WAKE_NEW_PERIOD;
	}
	return DL_WAKE_KEEP;
}

/*
 * update_curr_dl() accounting: runtime -= delta_exec (signed).
 * throttled iff runtime <= 0 (dl_runtime_exceeded); overrun iff
 * runtime < 0 (the SCHED_FLAG_DL_OVERRUN / SIGXCPU case).
 * Returns 1 when the entity throttles, 0 otherwise; overrun is
 * reported through *overrun_out.
 */
static inline int dl_account(struct dl_ent *e, u64 delta_exec,
			     int *overrun_out)
{
	e->runtime -= (s64)delta_exec;
	if (overrun_out)
		*overrun_out = (e->runtime < 0);
	if (e->runtime <= 0) {
		e->throttled = 1;
		return 1;
	}
	return 0;
}

/* Admission book: one root domain. bw < 0 disables the check. */
struct dl_book {
	s64 bw;		/* per-CPU cap, 2^20 units (-1 = unlimited) */
	u64 cpus;	/* CPUs in the root domain */
	u64 total_bw;	/* sum of admitted dl_bw values */
};

/*
 * dl_overflow() (kernel/sched/core.c, three branches): entering
 * the class adds new_bw; staying replaces old_bw; leaving clears
 * old_bw (always succeeds). Returns 0 on admit, -EBUSY (-16) on
 * overflow. new_bw == old_bw while staying is a no-op admit.
 */
static inline int dl_admit(struct dl_book *b, int staying,
			   u64 old_bw, u64 new_bw)
{
	if (staying && new_bw == old_bw)
		return 0;
	if (staying) {
		if (dl_overflow_check(b->bw, b->cpus, b->total_bw,
				       old_bw, new_bw))
			return -16;
		b->total_bw = b->total_bw - old_bw + new_bw;
		return 0;
	}
	/* entering */
	if (dl_overflow_check(b->bw, b->cpus, b->total_bw, 0, new_bw))
		return -16;
	b->total_bw += new_bw;
	return 0;
}

static inline void dl_leave(struct dl_book *b, u64 old_bw)
{
	b->total_bw -= old_bw;
}
