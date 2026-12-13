# sched-deadline — upstream sources for the distilled math

`~/linux-ref` does not exist on this machine, so the port was
distilled from the upstream code quoted verbatim below (retrieved
2026-12-10 via web search of the kernel tree and the Desnoyers
bandwidth-accounting series). Each quote is the evidence for one
function in `dl_math.c`; the sentinel lines in `check-sources.sh`
pin the transcription.

## 1. `__checkparam_dl()` — kernel/sched/core.c

> This function validates the new parameters of a -deadline task.
> We ask for the deadline not being zero, and greater or equal
> than the runtime, as well as the period of being zero or
> greater than deadline. Furthermore, we have to be sure that
> user parameters are above the internal resolution of 1us (we
> check sched_runtime only since it is always the smaller one) and
> below 2^63 ns (we have to check both sched_deadline and
> sched_period, as the latter can be zero).

```c
static bool
__checkparam_dl(const struct sched_attr *attr)
{
	/* deadline != 0 */
	if (attr->sched_deadline == 0)
		return false;
	/*
	 * Since we truncate DL_SCALE bits, make sure we're at least
	 * that big.
	 */
	if (attr->sched_runtime < (1ULL << DL_SCALE))
		return false;
	/*
	 * Since we use the MSB for wrap-around and sign issues, make
	 * sure it's not set (mind that period can be equal to zero).
	 */
	if (attr->sched_deadline & (1ULL << 63) ||
	    attr->sched_period & (1ULL << 63))
		return false;
	/* runtime <= deadline <= period (if period != 0) */
	if ((attr->sched_period != 0 &&
	     attr->sched_period < attr->sched_deadline) ||
	    attr->sched_deadline < attr->sched_runtime)
		return false;
	return true;
}
```

Source: GitLab blame of kernel/sched/core.c (commit bb8313b6),
https://git.atb-e.ru/cpu_soft/linux-kernel/kernel-image-radxa-rk3588/-/blame/bb8313b603eb8fd52de48a079bfcd72dcab2ef1e/kernel/sched/core.c?page=5

`DL_SCALE` is 10 (include/linux/sched/deadline.h): the 1 us floor
is `runtime >= 2^10 ns`.

## 2. `to_ratio()` — kernel/sched/deadline.c

```c
static unsigned long to_ratio(u64 period, u64 runtime)
{
	if (runtime == RUNTIME_INF)
		return 1ULL << 20;
	if (period == 0)
		return 0;
	return div64_u64(runtime << 20, period);
}
```

Sources: the 2010 RFC "[PATCH 21/22] sched: add bandwidth
management for sched_dl" (lkml.iu.edu, 2010-10-29) and the 2017
move "[PATCH 3/7] sched/deadline: move dl related code out of
sched/core.c" (lkml.indiana.edu, 2017-05-29), both quoting the
function verbatim.

## 3. `__dl_overflow()` / `dl_overflow()` — kernel/sched/deadline.c

Classic (long-stable) form:

```c
static int __dl_overflow(struct dl_bw *dl_b, int cpus, u64 old_bw, u64 new_bw)
{
	return dl_b->bw != -1 && dl_b->bw * cpus < dl_b->total_bw - old_bw + new_bw;
}
```

```c
static int dl_overflow(struct task_struct *p, int policy,
		       const struct sched_attr *attr)
{
	struct dl_bw *dl_b = dl_bw_of(task_cpu(p));
	u64 period = attr->sched_period ?: attr->sched_deadline;
	u64 runtime = attr->sched_runtime;
	u64 new_bw = dl_policy(policy) ? to_ratio(period, runtime) : 0;
	int cpus, err = -1;

	if (new_bw == p->dl.dl_bw)
		return 0;
	/* ... */
	cpus = dl_bw_cpus(task_cpu(p));
	if (dl_policy(policy) && !task_has_dl_policy(p) &&
	    !__dl_overflow(dl_b, cpus, 0, new_bw)) {
		__dl_add(dl_b, new_bw);
		err = 0;
	} else if (dl_policy(policy) && task_has_dl_policy(p) &&
		   !__dl_overflow(dl_b, cpus, p->dl.dl_bw, new_bw)) {
		__dl_clear(dl_b, p->dl.dl_bw);
		__dl_add(dl_b, new_bw);
		err = 0;
	} else if (!dl_policy(policy) && task_has_dl_policy(p)) {
		__dl_clear(dl_b, p->dl.dl_bw);
		/* ... */
	}
}
```

Sources: GitLab blame of kernel/sched/core.c (commit cebde6d6),
https://collaborating.tuhh.de/e-exk4/projects/linux/-/blame/cebde6d681aa45f96111cfcffc1544cf2a0454ff/kernel/sched/core.c?page=3
and the 2017 move patch. Note: a Nov 2026 RFC series reworks
`__dl_overflow` to a `cap_scale(dl_b->bw, cap)` form and adds
per-runqueue `this_bw` accounting; that series was still under
review at v7.4-rc2, so the port keeps the classic form that the
base tag (v7.4-rc3) carries.

Default cap: `sched_rt_runtime_us / sched_rt_period_us` =
950000/1000000 per CPU, i.e. a root domain of M CPUs admits while
the sum of utilizations stays below M * 95% (sched-deadline.rst
§4.1; also the Nov 2026 sysfs patch moving the knobs to
/sys/kernel/sched/dl_{runtime,period}_us). Writing -1 disables
admission control (`bw == -1`).

## 4. CBS wakeup rules — kernel/sched/deadline.c

`replenish_dl_new_period()`:

```c
	/* for non-boosted task, pi_of(dl_se) == dl_se */
	dl_se->deadline = rq_clock(rq) + pi_of(dl_se)->dl_deadline;
	dl_se->runtime = pi_of(dl_se)->dl_runtime;
```

`update_dl_revised_wakeup()` (verbatim from the blame page):

```c
static void
update_dl_revised_wakeup(struct sched_dl_entity *dl_se, struct rq *rq)
{
	u64 laxity = dl_se->deadline - rq_clock(rq);
	WARN_ON(dl_time_before(dl_se->deadline, rq_clock(rq)));
	dl_se->runtime = (dl_se->dl_density * laxity) >> BW_SHIFT;
}
```

with the comment block stating the invariant (verbatim):

> Reasoning: a task may overrun the density if:
> runtime / (deadline - t) > dl_runtime / dl_deadline
> Therefore, runtime can be adjusted to:
> runtime = (dl_runtime / dl_deadline) * (deadline - t)

`update_dl_entity()` (verbatim from the blame page):

```c
static void update_dl_entity(struct sched_dl_entity *dl_se)
{
	struct rq *rq = rq_of_dl_se(dl_se);

	if (dl_time_before(dl_se->deadline, rq_clock(rq)) ||
	    dl_entity_overflow(dl_se, rq_clock(rq))) {
		if (unlikely(!dl_is_implicit(dl_se) &&
			     !dl_time_before(dl_se->deadline, rq_clock(rq)) &&
			     !is_dl_boosted(dl_se))) {
			update_dl_revised_wakeup(dl_se, rq);
			return;
		}
		replenish_dl_new_period(dl_se, rq);
	} else if (dl_server(dl_se) && dl_se->dl_defer) {
		/* ... deferred-server arm, out of scope ... */
	}
}
```

`dl_next_period()` (verbatim):

```c
static inline u64 dl_next_period(struct sched_dl_entity *dl_se)
{
	return dl_se->deadline - dl_se->dl_deadline + dl_se->dl_period;
}
```

`dl_is_implicit()`: `dl_se->dl_deadline == dl_se->dl_period`.

`dl_density` is `dl_runtime / dl_deadline` in 2^20 units
(`to_ratio(dl_deadline, dl_runtime)`); `dl_bw` is
`dl_runtime / dl_period` (`to_ratio(dl_period, dl_runtime)`).
Commit 2317d5f1c349 ("sched/deadline: Use deadline instead of
period when calculating overflow") made `dl_entity_overflow()`
compare against the density: "We care about if the runtime can
make its deadline, not its period."

Source: GitLab blame of kernel/sched/deadline.c (commit dae4320b),
https://glab.starfivetech.com/jh7110/jh7110-visionfive2/linux/-/blame/dae4320b29f0bbdae93f7c1f6f80b19f109ca0bc/kernel/sched/deadline.c?page=2

`dl_entity_overflow()` itself: its exact upstream spelling was
not retrievable without the tree, so the port implements the
density invariant from the comment block above as a u128 cross
product (`runtime * dl_deadline > dl_runtime * laxity`). The
2017 example in the revised-wakeup patch (5ms/7ms/1000ms,
4ms left, 5ms laxity -> 3.57ms) is a pinned selftest case.

## 5. 2026 Desnoyers fixes folded into the port (forward-fixes)

The base tag predates their merge; the port includes them
deliberately and pins them with record cases, because they close
real bandwidth holes (the Nov-Dec 2026 series "sched/deadline:
bandwidth accounting fixes and selftests", lore.kernel.org):

- "[PATCH v12 35/43] sched/deadline: Cap the runtime left of a
  constrained task at dl_runtime" — after `sched_setattr()`
  shortens `dl_deadline`, a constrained task's next wakeup could
  keep `density * laxity` of runtime, more than its new
  `dl_runtime` (example: 50ms/100ms with 49ms left, 99ms ahead,
  changed to 8ms/20ms/100ms, would wake with 39.6ms). Fix: keep
  no more than `dl_runtime` before the check, signed compare.
  https://lore.kernel.org/linux-kselftest/8865f3fb6a38b5a7a3ed02a49da62ce13a447adb.1795771148.git.mathieu.desnoyers@efficios.com/
- "[PATCH 08/16] sched/deadline: Do not replenish a boost from
  cleared parameters" — `replenish_dl_entity()` refilled from a
  donor whose parameters were cleared to 0 and looped forever
  under the rq lock. Fix: read the three params once, bail out
  if any is 0.
  https://lkml.indiana.edu/2611.2/10767.html
- "[PATCH v14 06/39] sched/deadline: Admit a returning task
  without the bandwidth it holds" — a task that leaves DL keeps
  its bandwidth in `total_bw` until its 0-lag time; coming back
  before then must pass its *old* bandwidth to `__dl_overflow`,
  not 0. The kernel side implements the equivalent (leave
  releases immediately; re-entry re-admits from 0 — the simple
  form, documented in the kernel code).

## 6. `__setparam_dl()` / fork / yield — kernel/sched/core.c, sched(7)

- `dl_period = attr->sched_period ?: attr->sched_deadline`
  (period 0 means implicit); `dl_bw`/`dl_density` from §2.
- "A call to fork(2) by a thread scheduled under the
  SCHED_DEADLINE policy will fail with the error EAGAIN, unless
  the thread has its reset-on-fork flag set" (sched(7)).
  `sched_fork()`: with `sched_reset_on_fork`, a DL/RT child is
  reset to SCHED_NORMAL and the flag cleared; otherwise
  `dl_prio(p->prio)` returns -EAGAIN.
- "A SCHED_DEADLINE thread that calls sched_yield(2) will yield
  the current job and wait for a new period to begin" (sched(7))
  — yield-to-next-period is NOT implemented in this rung (needs
  the live throttle machinery); the flag is accepted and stored.
- Setting SCHED_DEADLINE "needs CAP_SYS_NICE" by default; the
  admission failure is -EBUSY (sched(7), sched_setattr(2)).
- `__sched_setscheduler()` (CONFIG_SMP): a task whose affinity
  mask does not cover the whole root-domain span cannot become
  SCHED_DEADLINE (-EPERM).
