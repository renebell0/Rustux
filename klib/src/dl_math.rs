//! SCHED_DEADLINE math — port of the distilled deadline core in
//! `ports/sched-deadline/dl_math.c` (kernel/sched/deadline.c +
//! kernel/sched/core.c, base tag v7.4-rc3).
//!
//! `no_std`, no allocator, `forbid(unsafe_code)`. Pure functions
//! only: time is an explicit u64 nanosecond clock (rq_clock), the
//! admission book is plain state the caller owns. Proven
//! behavior-identical against the C reference by
//! `ports/sched-deadline` (record/diff/gate; see that port's
//! README.md for the case counts).
//!
//! The live scheduler (sched-deadline-live rung) wires this math
//! into the EDF pick, tick accounting, throttle and replenishment.
//! Still out of scope: PI boosting (no PI futex/rtmutex exists in
//! this kernel) and dl_server deferral / GRUB reclaim accounting.

/// DL_SCALE (include/linux/sched/deadline.h): the 1 us floor is 2^10 ns.
pub const DL_SCALE: u32 = 10;
/// BW_SHIFT: bandwidth/density are in 2^20 units.
pub const BW_SHIFT: u32 = 20;
/// RUNTIME_INF: to_ratio maps it to the full 2^20 scale.
pub const RUNTIME_INF: u64 = u64::MAX;

/// sched_rt_runtime_us / sched_rt_period_us defaults (95% of a CPU).
pub const DL_RT_RUNTIME_US: u64 = 950_000;
pub const DL_RT_PERIOD_US: u64 = 1_000_000;

/// dl_time_before(): (a - b) as s64 < 0 — wraparound-safe.
pub fn dl_time_before(a: u64, b: u64) -> bool {
    (a.wrapping_sub(b) as i64) < 0
}

/// __checkparam_dl(), verbatim: deadline != 0; runtime >= 2^10 ns;
/// MSB of deadline/period clear; runtime <= deadline <= period
/// (period may be 0, meaning implicit).
pub fn dl_checkparam(runtime: u64, deadline: u64, period: u64) -> bool {
    if deadline == 0 {
        return false;
    }
    if runtime < (1u64 << DL_SCALE) {
        return false;
    }
    if (deadline & (1u64 << 63)) != 0 || (period & (1u64 << 63)) != 0 {
        return false;
    }
    if (period != 0 && period < deadline) || deadline < runtime {
        return false;
    }
    true
}

/// to_ratio(), verbatim: (runtime << 20) / period; RUNTIME_INF
/// maps to 1<<20, period 0 maps to 0.
pub fn dl_to_ratio(period: u64, runtime: u64) -> u64 {
    if runtime == RUNTIME_INF {
        return 1u64 << 20;
    }
    if period == 0 {
        return 0;
    }
    runtime.wrapping_shl(20) / period
}

/// __setparam_dl(): period 0 means implicit (period = deadline).
pub fn dl_stored_period(period: u64, deadline: u64) -> u64 {
    if period != 0 {
        period
    } else {
        deadline
    }
}

/// __setparam_dl(): dl_bw = runtime / period; dl_density = runtime / deadline.
pub fn dl_bw_of(period: u64, runtime: u64, deadline: u64) -> u64 {
    dl_to_ratio(dl_stored_period(period, deadline), runtime)
}

pub fn dl_density_of(deadline: u64, runtime: u64) -> u64 {
    dl_to_ratio(deadline, runtime)
}

pub fn dl_is_implicit(dl_deadline: u64, dl_period: u64) -> bool {
    dl_deadline == dl_period
}

/// __dl_overflow(), classic form: bw is the per-CPU cap in 2^20
/// units (-1 = unlimited); the root domain holds cpus * bw.
/// total_bw is the sum of admitted dl_bw values; old_bw is the
/// bandwidth the task already holds (0 when entering the class).
pub fn dl_overflow_check(bw: i64, cpus: u64, total_bw: u64, old_bw: u64, new_bw: u64) -> bool {
    bw != -1 && (bw as u64).wrapping_mul(cpus) < total_bw.wrapping_sub(old_bw).wrapping_add(new_bw)
}

/// Per-CPU DL cap from the sysctl defaults, in 2^20 units (996147).
pub fn dl_default_bw() -> u64 {
    dl_to_ratio(DL_RT_PERIOD_US * 1000, DL_RT_RUNTIME_US * 1000)
}

/// dl_entity_overflow(): the density invariant from deadline.c's
/// own comment block — runtime_left / laxity > dl_runtime /
/// dl_deadline, as a u128 cross product so it cannot overflow.
/// A laxity of 0 (deadline at or before now) is overflow.
pub fn dl_entity_overflow(
    runtime_left: u64,
    dl_runtime: u64,
    dl_deadline: u64,
    laxity: u64,
) -> bool {
    if laxity == 0 {
        return true;
    }
    (runtime_left as u128) * (dl_deadline as u128) > (dl_runtime as u128) * (laxity as u128)
}

/// update_dl_revised_wakeup(): runtime = density * laxity >> BW_SHIFT.
pub fn dl_revised_wakeup(dl_density: u64, laxity: u64) -> u64 {
    dl_density.wrapping_mul(laxity) >> BW_SHIFT
}

/// dl_next_period(): the replenishment-timer instant.
pub fn dl_next_period(abs_deadline: u64, dl_deadline: u64, dl_period: u64) -> u64 {
    abs_deadline
        .wrapping_sub(dl_deadline)
        .wrapping_add(dl_period)
}

/// A deadline entity's static parameters plus its live CBS state.
/// `runtime` is signed: it can go negative on an overrun (the
/// SCHED_FLAG_DL_OVERRUN case); plain tasks never feed a negative
/// runtime into `dl_update_entity` (throttled entities are not
/// enqueued — only a PI boost can do that, out of scope).
#[derive(Clone, Copy, Default, PartialEq, Eq, Debug)]
pub struct DlEnt {
    pub dl_runtime: u64,
    pub dl_deadline: u64,
    pub dl_period: u64,
    pub dl_bw: u64,
    pub dl_density: u64,
    pub deadline: u64,
    pub runtime: i64,
    pub throttled: bool,
}

/// replenish_dl_new_period(): deadline = now + dl_deadline,
/// runtime = dl_runtime.
pub fn dl_replenish_new_period(e: &mut DlEnt, now: u64) {
    e.deadline = now.wrapping_add(e.dl_deadline);
    e.runtime = e.dl_runtime as i64;
    e.throttled = false;
}

/// dl_replenish_entity(): params read once; a zero in any of them
/// bails out with no refill (Nov 2026 cleared-params fix).
/// Returns 0 on refill, 1 on bail-out.
pub fn dl_replenish_entity(e: &mut DlEnt, now: u64) -> i32 {
    let runtime = e.dl_runtime;
    let deadline = e.dl_deadline;
    let period = e.dl_period;
    if runtime == 0 || deadline == 0 || period == 0 {
        return 1;
    }
    dl_replenish_new_period(e, now);
    0
}

/// dl_check_constrained_dl(): a constrained task (deadline <
/// period) activated after its absolute deadline but before the
/// next period is throttled until that period begins, and any
/// positive runtime left is discarded — replenishing it here
/// would let it run at runtime/deadline, over its admitted
/// runtime/period bandwidth. Returns true when it throttles.
/// (The boosted / timer-start-failed escapes are the caller's:
/// this kernel has no PI boost, and its replenishment service
/// always runs, so neither escape exists here.)
pub fn dl_constrained_throttle(e: &mut DlEnt, now: u64) -> bool {
    if dl_time_before(e.deadline, now)
        && dl_time_before(now, dl_next_period(e.deadline, e.dl_deadline, e.dl_period))
    {
        e.throttled = true;
        if e.runtime > 0 {
            e.runtime = 0;
        }
        return true;
    }
    false
}

/// replenish_dl_entity() forward form (the throttle-timer fire):
/// keep moving the deadline one period at a time, adding one
/// dl_runtime per period, until the runtime is positive again —
/// a negative overrun is carried, not forgiven, so an entity
/// cannot gain bandwidth by overrunning. If the deadline is
/// still in the past after that (lagged too much), reset to a
/// fresh period from now, like upstream. A zero in any static
/// param bails out with no refill (the cleared-params fix).
/// Returns 0 on refill, 1 on bail-out.
pub fn dl_replenish_forward(e: &mut DlEnt, now: u64) -> i32 {
    if e.dl_runtime == 0 || e.dl_deadline == 0 || e.dl_period == 0 {
        return 1;
    }
    if e.deadline == 0 {
        dl_replenish_new_period(e, now);
        return 0;
    }
    if e.runtime <= 0 {
        // Periods needed for runtime to become positive, computed
        // in one step instead of upstream's loop (identical
        // result; the loop count is unbounded for a tiny
        // dl_runtime against a tick-sized overrun).
        let need = ((-e.runtime) as u64) / e.dl_runtime + 1;
        e.deadline = e.deadline.wrapping_add(need.wrapping_mul(e.dl_period));
        e.runtime = e
            .runtime
            .wrapping_add(need.wrapping_mul(e.dl_runtime) as i64);
    }
    if dl_time_before(e.deadline, now) {
        dl_replenish_new_period(e, now);
        return 0;
    }
    e.throttled = false;
    0
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum DlWakeOut {
    Keep,
    Revised,
    NewPeriod,
}

/// update_dl_entity(), non-boosted, non-server form, including the
/// Nov-Dec 2026 constrained-task runtime cap before the check: a
/// constrained task keeps no more than dl_runtime, so a shorter
/// dl_deadline cannot leave it more runtime than its new budget.
pub fn dl_update_entity(e: &mut DlEnt, now: u64) -> DlWakeOut {
    if !dl_is_implicit(e.dl_deadline, e.dl_period) && e.runtime > e.dl_runtime as i64 {
        e.runtime = e.dl_runtime as i64;
    }
    if dl_time_before(e.deadline, now)
        || dl_entity_overflow(
            e.runtime as u64,
            e.dl_runtime,
            e.dl_deadline,
            e.deadline.wrapping_sub(now),
        )
    {
        if !dl_is_implicit(e.dl_deadline, e.dl_period) && !dl_time_before(e.deadline, now) {
            e.runtime = dl_revised_wakeup(e.dl_density, e.deadline.wrapping_sub(now)) as i64;
            return DlWakeOut::Revised;
        }
        dl_replenish_new_period(e, now);
        return DlWakeOut::NewPeriod;
    }
    DlWakeOut::Keep
}

/// update_curr_dl() accounting: runtime -= delta_exec (signed).
/// Throttled iff runtime <= 0 (dl_runtime_exceeded); overrun iff
/// runtime < 0 (the SCHED_FLAG_DL_OVERRUN / SIGXCPU case).
/// Returns true when the entity throttles.
pub fn dl_account(e: &mut DlEnt, delta_exec: u64, overrun: &mut bool) -> bool {
    e.runtime = e.runtime.wrapping_sub(delta_exec as i64);
    *overrun = e.runtime < 0;
    if e.runtime <= 0 {
        e.throttled = true;
        return true;
    }
    false
}

/// Admission book: one root domain. bw < 0 disables the check.
#[derive(Clone, Copy, Default)]
pub struct DlBook {
    pub bw: i64,
    pub cpus: u64,
    pub total_bw: u64,
}

/// dl_overflow(), three branches: entering adds new_bw, staying
/// replaces old_bw (same bw is a no-op admit), leaving always
/// succeeds and is done by `dl_leave`. Returns 0 on admit,
/// -16 (EBUSY) on overflow; an EBUSY leaves the book untouched.
pub fn dl_admit(b: &mut DlBook, staying: bool, old_bw: u64, new_bw: u64) -> i32 {
    if staying && new_bw == old_bw {
        return 0;
    }
    if staying {
        if dl_overflow_check(b.bw, b.cpus, b.total_bw, old_bw, new_bw) {
            return -16;
        }
        b.total_bw = b.total_bw.wrapping_sub(old_bw).wrapping_add(new_bw);
        return 0;
    }
    if dl_overflow_check(b.bw, b.cpus, b.total_bw, 0, new_bw) {
        return -16;
    }
    b.total_bw = b.total_bw.wrapping_add(new_bw);
    0
}

pub fn dl_leave(b: &mut DlBook, old_bw: u64) {
    b.total_bw = b.total_bw.wrapping_sub(old_bw);
}

#[cfg(test)]
mod tests {
    use super::*;

    const MS: u64 = 1_000_000;

    #[test]
    fn checkparam_boundaries() {
        assert!(dl_checkparam(1024, 1024, 1024));
        assert!(dl_checkparam(10 * MS, 20 * MS, 100 * MS));
        assert!(dl_checkparam(10 * MS, 20 * MS, 0));
        assert!(!dl_checkparam(1023, 1024, 1024));
        assert!(!dl_checkparam(0, 10 * MS, 100 * MS));
        assert!(!dl_checkparam(10 * MS, 0, 100 * MS));
        assert!(!dl_checkparam(10 * MS, 5 * MS, 100 * MS));
        assert!(!dl_checkparam(10 * MS, 20 * MS, 15 * MS));
        assert!(!dl_checkparam(10 * MS, 1u64 << 63, 100 * MS));
    }

    #[test]
    fn ratio_values() {
        assert_eq!(dl_default_bw(), 996147);
        assert_eq!(dl_to_ratio(100 * MS, 10 * MS), 104857);
        assert_eq!(dl_to_ratio(7 * MS, 5 * MS), 748982);
        assert_eq!(dl_to_ratio(0, 10 * MS), 0);
        assert_eq!(dl_to_ratio(100 * MS, RUNTIME_INF), 1u64 << 20);
        assert_eq!(dl_stored_period(0, 20 * MS), 20 * MS);
    }

    #[test]
    fn admission_sequence() {
        let mut b = DlBook {
            bw: dl_default_bw() as i64,
            cpus: 1,
            total_bw: 0,
        };
        assert_eq!(dl_admit(&mut b, false, 0, 419430), 0);
        assert_eq!(dl_admit(&mut b, false, 0, 419430), 0);
        assert_eq!(dl_admit(&mut b, false, 0, 419430), -16);
        assert_eq!(b.total_bw, 838860);
        dl_leave(&mut b, 419430);
        assert_eq!(dl_admit(&mut b, false, 0, 419430), 0);
        // A single 96% task never fits on 1 cpu; 95% exactly fits.
        let mut b = DlBook {
            bw: dl_default_bw() as i64,
            cpus: 1,
            total_bw: 0,
        };
        assert_eq!(dl_admit(&mut b, false, 0, 1006632), -16);
        assert_eq!(dl_admit(&mut b, false, 0, 996147), 0);
        assert_eq!(dl_admit(&mut b, false, 0, 996147), -16);
        // 4 cpus: four 95% tasks fit, the fifth does not.
        let mut b = DlBook {
            bw: dl_default_bw() as i64,
            cpus: 4,
            total_bw: 0,
        };
        for _ in 0..4 {
            assert_eq!(dl_admit(&mut b, false, 0, 996147), 0);
        }
        assert_eq!(b.total_bw, 3984588);
        assert_eq!(dl_admit(&mut b, false, 0, 996147), -16);
    }

    fn mk_ent(rt: u64, dl: u64, per: u64, _now: u64, runtime_left: i64, abs_deadline: u64) -> DlEnt {
        DlEnt {
            dl_runtime: rt,
            dl_deadline: dl,
            dl_period: dl_stored_period(per, dl),
            dl_bw: dl_bw_of(per, rt, dl),
            dl_density: dl_density_of(dl, rt),
            deadline: abs_deadline,
            runtime: runtime_left,
            throttled: false,
        }
    }

    #[test]
    fn cbs_cases() {
        let now = 1_000_000_000u64;
        // Implicit 50/100, 49ms left, 99ms laxity: KEEP.
        let mut e = mk_ent(
            50 * MS,
            100 * MS,
            100 * MS,
            now,
            (49 * MS) as i64,
            now + 99 * MS,
        );
        assert_eq!(dl_update_entity(&mut e, now), DlWakeOut::Keep);
        assert_eq!(e.runtime, (49 * MS) as i64);
        // Same, 50ms left: overflow -> new period.
        e.runtime = (50 * MS) as i64;
        assert_eq!(dl_update_entity(&mut e, now), DlWakeOut::NewPeriod);
        assert_eq!(e.deadline, now + 100 * MS);
        // Constrained 5/7/1000 (2017 example): revised to 3571424 ns.
        let mut e2 = mk_ent(
            5 * MS,
            7 * MS,
            1000 * MS,
            now,
            (4 * MS) as i64,
            now + 5 * MS,
        );
        assert_eq!(dl_update_entity(&mut e2, now), DlWakeOut::Revised);
        assert_eq!(e2.runtime, 3571424);
        // 2026 cap case: 49ms left capped to 8ms, KEEP (not 39.6ms).
        let mut e3 = mk_ent(
            8 * MS,
            20 * MS,
            100 * MS,
            now,
            (49 * MS) as i64,
            now + 99 * MS,
        );
        assert_eq!(dl_update_entity(&mut e3, now), DlWakeOut::Keep);
        assert_eq!(e3.runtime, (8 * MS) as i64);
        // Revised bounded by dl_runtime: 8/20/100, 8ms left, 10ms laxity.
        let mut e4 = mk_ent(
            8 * MS,
            20 * MS,
            100 * MS,
            now,
            (8 * MS) as i64,
            now + 10 * MS,
        );
        assert_eq!(dl_update_entity(&mut e4, now), DlWakeOut::Revised);
        assert_eq!(e4.runtime, 3999996);
        // Deadline in the past: new period whatever the runtime.
        let mut e5 = mk_ent(5 * MS, 7 * MS, 1000 * MS, now, (5 * MS) as i64, now - MS);
        assert_eq!(dl_update_entity(&mut e5, now), DlWakeOut::NewPeriod);
        assert_eq!(
            dl_next_period(now + 100 * MS, 20 * MS, 100 * MS),
            now + 180 * MS
        );
        assert!(dl_time_before(0xFFFF_FFFF_FFFF_FFFB, 5));
        assert!(!dl_time_before(5, 0xFFFF_FFFF_FFFF_FFFB));
    }

    #[test]
    fn account_and_replenish() {
        let now = 1_000_000_000u64;
        let mut e = mk_ent(
            50 * MS,
            100 * MS,
            100 * MS,
            now,
            (10 * MS) as i64,
            now + 90 * MS,
        );
        let mut ov = false;
        assert!(dl_account(&mut e, 10 * MS, &mut ov));
        assert_eq!(e.runtime, 0);
        assert!(!ov);
        assert_eq!(dl_replenish_entity(&mut e, now), 0);
        assert_eq!(e.runtime, (50 * MS) as i64);
        assert_eq!(e.deadline, now + 100 * MS);
        // Cleared params bail out with no refill.
        let mut e2 = DlEnt {
            dl_runtime: 0,
            dl_deadline: 20 * MS,
            dl_period: 100 * MS,
            ..Default::default()
        };
        e2.deadline = now;
        assert_eq!(dl_replenish_entity(&mut e2, now), 1);
        assert_eq!(e2.runtime, 0);
    }

    #[test]
    fn constrained_wakeup_throttle() {
        let now = 1_000_000_000u64;
        // Constrained 10/20/100, deadline 10ms past, next period
        // 70ms ahead: throttled, positive runtime discarded.
        let mut e = mk_ent(
            10 * MS,
            20 * MS,
            100 * MS,
            now,
            (5 * MS) as i64,
            now - 10 * MS,
        );
        assert!(dl_constrained_throttle(&mut e, now));
        assert!(e.throttled);
        assert_eq!(e.runtime, 0);
        // Deadline still ahead: no throttle, state untouched.
        let mut e2 = mk_ent(
            10 * MS,
            20 * MS,
            100 * MS,
            now,
            (5 * MS) as i64,
            now + 10 * MS,
        );
        assert!(!dl_constrained_throttle(&mut e2, now));
        assert_eq!(e2.runtime, (5 * MS) as i64);
        // Past the next period too: no throttle (update_dl_entity
        // replenishes a fresh period instead).
        let mut e3 = mk_ent(
            10 * MS,
            20 * MS,
            100 * MS,
            now,
            (5 * MS) as i64,
            now - 90 * MS,
        );
        assert!(!dl_constrained_throttle(&mut e3, now));
        // Implicit deadline == period: next period == deadline, so
        // the window is empty and it never throttles here.
        let mut e4 = mk_ent(
            10 * MS,
            100 * MS,
            100 * MS,
            now,
            (5 * MS) as i64,
            now - 10 * MS,
        );
        assert!(!dl_constrained_throttle(&mut e4, now));
    }

    #[test]
    fn replenish_forward_carries_overrun() {
        let now = 1_000_000_000u64;
        // 20/100/100 throttled at runtime -5ms, deadline now:
        // one period forward, runtime 15ms (overrun carried).
        let mut e = mk_ent(20 * MS, 100 * MS, 100 * MS, now, -(5 * MS as i64), now);
        e.throttled = true;
        assert_eq!(dl_replenish_forward(&mut e, now), 0);
        assert_eq!(e.deadline, now + 100 * MS);
        assert_eq!(e.runtime, (15 * MS) as i64);
        assert!(!e.throttled);
        // Overrun larger than one runtime: 20/100/100 at -45ms
        // needs three periods, landing at runtime 15ms.
        let mut e2 = mk_ent(20 * MS, 100 * MS, 100 * MS, now, -(45 * MS as i64), now);
        e2.throttled = true;
        assert_eq!(dl_replenish_forward(&mut e2, now), 0);
        assert_eq!(e2.deadline, now + 300 * MS);
        assert_eq!(e2.runtime, (15 * MS) as i64);
        // Lagged too much: deadline far past even after the
        // forward step resets to a fresh period from now.
        let mut e3 = mk_ent(20 * MS, 100 * MS, 100 * MS, now, 0, now - 500 * MS);
        e3.throttled = true;
        assert_eq!(dl_replenish_forward(&mut e3, now), 0);
        assert_eq!(e3.deadline, now + 100 * MS);
        assert_eq!(e3.runtime, (20 * MS) as i64);
        // Cleared params bail out untouched.
        let mut e4 = DlEnt {
            dl_runtime: 0,
            dl_deadline: 20 * MS,
            dl_period: 100 * MS,
            deadline: now,
            throttled: true,
            ..Default::default()
        };
        assert_eq!(dl_replenish_forward(&mut e4, now), 1);
        assert!(e4.throttled);
    }
}
