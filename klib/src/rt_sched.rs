//! SCHED_FIFO / SCHED_RR class logic (run-654) — distilled from
//! kernel/sched/rt.c + kernel/sched/syscalls.c (v7.4-rc3).
//!
//! Pure decision core: priority validation, the privilege rule
//! (user_check_sched_setscheduler with RLIMIT_RTPRIO == 0, the
//! unstored-rlimit model), class order DL > RT > normal, FIFO
//! order among equal priorities (enqueue sequence), and the RR
//! timeslice (RR_TIMESLICE = 100 * HZ / 1000; HZ = 100 here, so
//! 10 ticks = 100 ms). Proven behavior-identical against the C
//! reference by `ports/sched-rt` (record/diff/gate).
//!
//! Run-660 adds the root-group bandwidth throttle
//! (sched_rt_runtime_us / sched_rt_period_us): per-CPU rt_time
//! accounting, period replenishment, and the sysctl validation
//! ranges. Out of scope: RT cgroup hierarchies / runtime
//! sharing between CPUs, PI boosting, push/pull balancing.

pub const SCHED_OTHER: u32 = 0;
pub const SCHED_FIFO: u32 = 1;
pub const SCHED_RR: u32 = 2;
pub const SCHED_BATCH: u32 = 3;
pub const SCHED_IDLE: u32 = 5;
pub const SCHED_DEADLINE: u32 = 6;
/// Legacy policy bit (uapi sched.h).
pub const SCHED_RESET_ON_FORK: u32 = 0x4000_0000;
/// MAX_RT_PRIO - 1.
pub const MAX_RT_PRIORITY: i32 = 99;
/// RR_TIMESLICE in kernel ticks (100 ms at HZ=100).
pub const RR_TIMESLICE_TICKS: u32 = 10;
pub const RR_INTERVAL_NS: u64 = 100_000_000;

pub fn is_rt(policy: u32) -> bool {
    policy == SCHED_FIFO || policy == SCHED_RR
}

pub fn valid_policy(policy: u32) -> bool {
    matches!(
        policy,
        SCHED_OTHER | SCHED_FIFO | SCHED_RR | SCHED_BATCH | SCHED_IDLE | SCHED_DEADLINE
    )
}

/// __sched_setscheduler priority rule: RT priorities are
/// 1..=MAX_RT_PRIO-1, every other policy takes exactly 0
/// (`rt_policy(policy) != (attr->sched_priority != 0)` EINVALs,
/// and priority > MAX_RT_PRIO-1 EINVALs for any policy).
pub fn valid_priority(policy: u32, priority: i32) -> bool {
    if !(0..=MAX_RT_PRIORITY).contains(&priority) {
        return false;
    }
    is_rt(policy) == (priority != 0)
}

/// sched_get_priority_max/min answers; None = EINVAL.
pub fn priority_bound(policy: u32, lo: bool) -> Option<i32> {
    match policy {
        SCHED_FIFO | SCHED_RR => Some(if lo { 1 } else { MAX_RT_PRIORITY }),
        SCHED_OTHER | SCHED_BATCH | SCHED_IDLE | SCHED_DEADLINE => Some(0),
        _ => None,
    }
}

/// get_rr_interval_rt: RR reports the timeslice, FIFO (and every
/// non-RT class) reports 0 = infinity.
pub fn rr_interval_ns(policy: u32) -> u64 {
    if policy == SCHED_RR {
        RR_INTERVAL_NS
    } else {
        0
    }
}

/// user_check_sched_setscheduler, RT-relevant branches, with
/// RLIMIT_RTPRIO == 0 (this kernel stores no rlimit): entering or
/// changing an RT policy, raising RT priority, clearing a set
/// reset_on_fork flag, or touching another owner's task all need
/// CAP_SYS_NICE. Lowering priority within the same RT policy and
/// leaving RT for a normal policy do not.
pub fn needs_privilege(
    old_policy: u32,
    old_priority: i32,
    new_policy: u32,
    new_priority: i32,
    old_reset_on_fork: bool,
    new_reset_on_fork: bool,
    same_owner: bool,
) -> bool {
    if is_rt(new_policy) {
        if new_policy != old_policy {
            return true; // rlim_rtprio == 0: can't set/change RT policy
        }
        if new_priority > old_priority {
            return true; // can't increase priority past the rlimit
        }
    }
    if !same_owner {
        return true;
    }
    if old_reset_on_fork && !new_reset_on_fork {
        return true;
    }
    false
}

/// Class rank for pick order: DL > RT > normal. Normal-class
/// internal order (OTHER/BATCH/IDLE) is the existing FIFO queue's
/// business; this rank only lifts DL/RT above it.
pub fn class_rank(policy: u32) -> u32 {
    match policy {
        SCHED_DEADLINE => 3,
        SCHED_FIFO | SCHED_RR => 2,
        _ => 1,
    }
}

/// One pick candidate. `seq` is the enqueue sequence: smaller ran
/// (or queued) first, so equal-priority FIFO tasks keep order and
/// a yielded/expired task re-stamped to the tail goes behind its
/// equals.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Candidate {
    pub policy: u32,
    pub priority: i32,
    pub seq: u64,
}

/// True when `a` must be picked before `b`: higher class, then
/// higher RT priority, then earlier enqueue sequence.
pub fn beats(a: &Candidate, b: &Candidate) -> bool {
    let (ra, rb) = (class_rank(a.policy), class_rank(b.policy));
    if ra != rb {
        return ra > rb;
    }
    if a.priority != b.priority {
        return a.priority > b.priority;
    }
    a.seq < b.seq
}

/// task_tick_rt: FIFO has no timeslice. RR decrements; on expiry
/// the slice refills and the task requeues behind its equals —
/// but only when an equal-priority peer is queued (upstream
/// requeues only when the queue holds another element).
/// Returns (new_slice, requeue_to_tail).
pub fn rr_tick(policy: u32, slice: u32, has_equal_peer: bool) -> (u32, bool) {
    if policy != SCHED_RR {
        return (slice, false);
    }
    let left = slice.saturating_sub(1);
    if left != 0 {
        return (left, false);
    }
    (RR_TIMESLICE_TICKS, has_equal_peer)
}

/// sched_rt_period_us default: 1 s (Documentation/scheduler/
/// sched-rt-group.rst section 2.2).
pub const RT_PERIOD_DEFAULT_US: i32 = 1_000_000;
/// sched_rt_runtime_us default: 0.95 s, leaving 5% of each
/// period to SCHED_OTHER so a runaway RT task cannot lock the
/// machine. (The v7.4-rc3 code initialises the sysctl to
/// 1000000 in the fair-server era; the documented default this
/// rung implements is 950000.)
pub const RT_RUNTIME_DEFAULT_US: i32 = 950_000;
/// RUNTIME_INF: runtime == -1 means no limit.
pub const RT_RUNTIME_INF: i32 = -1;

/// sched_rt_period_us range (rt.c sched_rt_sysctls extra1/2):
/// SYSCTL_ONE..=SYSCTL_INT_MAX.
pub fn valid_rt_period(period_us: i32) -> bool {
    period_us >= 1
}

/// sched_rt_runtime_us range: SYSCTL_NEG_ONE..=period, plus
/// sched_rt_global_validate (runtime must not exceed period).
pub fn valid_rt_runtime(runtime_us: i32, period_us: i32) -> bool {
    runtime_us == RT_RUNTIME_INF || (0..=period_us).contains(&runtime_us)
}

/// A (period, runtime) pair the handler would accept; a period
/// write that would strand runtime above it is undone EINVAL.
pub fn valid_rt_pair(period_us: i32, runtime_us: i32) -> bool {
    valid_rt_period(period_us) && valid_rt_runtime(runtime_us, period_us)
}

/// do_sched_rt_period_timer replenishment, distilled: every
/// whole period elapsed since `anchor_us` subtracts one
/// runtime from the accrued `time_us` (saturating), and the
/// anchor advances by those periods. Runtime -1 (INF) clears
/// the accrual; runtime 0 replenishes nothing. Returns the
/// new (time_us, anchor_us).
pub fn rt_replenish(
    time_us: u64,
    anchor_us: u64,
    now_us: u64,
    period_us: i32,
    runtime_us: i32,
) -> (u64, u64) {
    if period_us < 1 || now_us <= anchor_us {
        return (time_us, anchor_us);
    }
    let period = period_us as u64;
    let periods = (now_us - anchor_us) / period;
    if periods == 0 {
        return (time_us, anchor_us);
    }
    let anchor = anchor_us + periods * period;
    if runtime_us == RT_RUNTIME_INF {
        return (0, anchor);
    }
    let credit = periods.saturating_mul(runtime_us.max(0) as u64);
    (time_us.saturating_sub(credit), anchor)
}

/// sched_rt_runtime_exceeded, distilled: throttled exactly
/// when a finite runtime below the period has been exceeded
/// (strictly greater, upstream `rt_time > runtime`); runtime
/// -1 or runtime >= period never throttles.
pub fn rt_throttled(time_us: u64, period_us: i32, runtime_us: i32) -> bool {
    runtime_us >= 0 && runtime_us < period_us && time_us > runtime_us as u64
}

/// One CPU's root-group RT bandwidth state (rt_rq rt_time +
/// the period timer anchor). The kernel keeps one per CPU;
/// there is no runtime sharing between CPUs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RtBandwidth {
    pub period_us: i32,
    pub runtime_us: i32,
    pub time_us: u64,
    pub anchor_us: u64,
}

impl RtBandwidth {
    pub const fn new() -> Self {
        RtBandwidth {
            period_us: RT_PERIOD_DEFAULT_US,
            runtime_us: RT_RUNTIME_DEFAULT_US,
            time_us: 0,
            anchor_us: 0,
        }
    }

    /// Period-timer replenishment up to `now_us`.
    pub fn replenish(&mut self, now_us: u64) {
        let (t, a) = rt_replenish(
            self.time_us,
            self.anchor_us,
            now_us,
            self.period_us,
            self.runtime_us,
        );
        self.time_us = t;
        self.anchor_us = a;
    }

    /// update_curr_rt: accrue `delta_us` of RT runtime on this
    /// CPU, then answer sched_rt_runtime_exceeded.
    pub fn charge(&mut self, now_us: u64, delta_us: u64) -> bool {
        self.replenish(now_us);
        if self.runtime_us == RT_RUNTIME_INF {
            self.time_us = 0;
        } else {
            self.time_us = self.time_us.saturating_add(delta_us);
        }
        rt_throttled(self.time_us, self.period_us, self.runtime_us)
    }

    /// Is the RT class throttled on this CPU at `now_us`
    /// (replenishing first, like the period timer firing)?
    pub fn throttled(&mut self, now_us: u64) -> bool {
        self.replenish(now_us);
        rt_throttled(self.time_us, self.period_us, self.runtime_us)
    }

    /// sched_rt_handler write side: validate the new pair,
    /// apply, and reset accrual (the __enable_runtime shape:
    /// rt_time = 0, rt_throttled = 0). False = EINVAL, state
    /// untouched (the handler's undo).
    pub fn set_period(&mut self, period_us: i32, now_us: u64) -> bool {
        if !valid_rt_pair(period_us, self.runtime_us) {
            return false;
        }
        self.period_us = period_us;
        self.time_us = 0;
        self.anchor_us = now_us;
        true
    }

    pub fn set_runtime(&mut self, runtime_us: i32, now_us: u64) -> bool {
        if !valid_rt_pair(self.period_us, runtime_us) {
            return false;
        }
        self.runtime_us = runtime_us;
        self.time_us = 0;
        self.anchor_us = now_us;
        true
    }
}

impl Default for RtBandwidth {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn priority_validation() {
        assert!(valid_priority(SCHED_FIFO, 1));
        assert!(valid_priority(SCHED_RR, 99));
        assert!(!valid_priority(SCHED_FIFO, 0));
        assert!(!valid_priority(SCHED_RR, 100));
        assert!(!valid_priority(SCHED_FIFO, -1));
        assert!(valid_priority(SCHED_OTHER, 0));
        assert!(!valid_priority(SCHED_OTHER, 1));
        assert!(!valid_priority(SCHED_DEADLINE, 1));
    }

    #[test]
    fn bounds_and_interval() {
        assert_eq!(priority_bound(SCHED_FIFO, false), Some(99));
        assert_eq!(priority_bound(SCHED_RR, true), Some(1));
        assert_eq!(priority_bound(SCHED_OTHER, false), Some(0));
        assert_eq!(priority_bound(4, false), None);
        assert_eq!(rr_interval_ns(SCHED_RR), 100_000_000);
        assert_eq!(rr_interval_ns(SCHED_FIFO), 0);
        assert_eq!(rr_interval_ns(SCHED_OTHER), 0);
    }

    #[test]
    fn privilege_rule() {
        // Entering RT needs privilege; lowering inside RT does not.
        assert!(needs_privilege(0, 0, 1, 10, false, false, true));
        assert!(!needs_privilege(1, 10, 1, 5, false, false, true));
        assert!(needs_privilege(1, 10, 1, 11, false, false, true));
        assert!(needs_privilege(1, 10, 2, 10, false, false, true));
        // Leaving RT is free; cross-owner and reset-clear are not.
        assert!(!needs_privilege(1, 10, 0, 0, false, false, true));
        assert!(needs_privilege(0, 0, 0, 0, false, false, false));
        assert!(needs_privilege(1, 10, 1, 10, true, false, true));
        assert!(!needs_privilege(1, 10, 1, 10, false, true, true));
    }

    #[test]
    fn pick_order() {
        let dl = Candidate { policy: 6, priority: 0, seq: 9 };
        let rt_hi = Candidate { policy: 1, priority: 50, seq: 9 };
        let rt_lo = Candidate { policy: 2, priority: 10, seq: 1 };
        let other = Candidate { policy: 0, priority: 0, seq: 1 };
        assert!(beats(&dl, &rt_hi));
        assert!(beats(&rt_hi, &rt_lo));
        assert!(beats(&rt_lo, &other));
        let a = Candidate { policy: 1, priority: 10, seq: 3 };
        let b = Candidate { policy: 1, priority: 10, seq: 4 };
        assert!(beats(&a, &b) && !beats(&b, &a));
    }

    #[test]
    fn rr_slice() {
        assert_eq!(rr_tick(SCHED_FIFO, 0, true), (0, false));
        assert_eq!(rr_tick(SCHED_RR, 5, true), (4, false));
        assert_eq!(rr_tick(SCHED_RR, 1, true), (RR_TIMESLICE_TICKS, true));
        assert_eq!(rr_tick(SCHED_RR, 1, false), (RR_TIMESLICE_TICKS, false));
    }
    #[test]
    fn rt_bandwidth_validation() {
        assert!(valid_rt_period(1));
        assert!(valid_rt_period(i32::MAX));
        assert!(!valid_rt_period(0));
        assert!(!valid_rt_period(-1));
        assert!(valid_rt_runtime(-1, 1_000_000));
        assert!(valid_rt_runtime(0, 1_000_000));
        assert!(valid_rt_runtime(950_000, 1_000_000));
        assert!(valid_rt_runtime(1_000_000, 1_000_000));
        assert!(!valid_rt_runtime(1_000_001, 1_000_000));
        assert!(!valid_rt_runtime(-2, 1_000_000));
        // A period write stranding runtime above it is EINVAL.
        let mut bw = RtBandwidth::new();
        assert!(!bw.set_period(100_000, 0));
        assert_eq!(bw.period_us, RT_PERIOD_DEFAULT_US);
        assert!(bw.set_runtime(50_000, 0));
        assert!(bw.set_period(100_000, 0));
        assert!(!bw.set_runtime(100_001, 0));
        assert!(bw.set_runtime(-1, 0));
        assert!(bw.set_period(1, 0));
    }

    #[test]
    fn rt_bandwidth_throttle_and_replenish() {
        let mut bw = RtBandwidth::new();
        assert_eq!(
            (bw.period_us, bw.runtime_us),
            (RT_PERIOD_DEFAULT_US, RT_RUNTIME_DEFAULT_US)
        );
        // 95% of 1 s: charge in 10 ms ticks; throttled only
        // once accrued time strictly exceeds the runtime.
        let mut now = 0u64;
        for _ in 0..95 {
            now += 10_000;
            assert!(!bw.charge(now, 10_000));
        }
        now += 10_000;
        assert!(bw.charge(now, 10_000));
        assert!(bw.throttled(now));
        // Next period boundary replenishes one runtime:
        // 960000 - 950000 = 10000 accrued, unthrottled.
        assert!(!bw.throttled(1_000_000));
        assert_eq!(bw.time_us, 10_000);
        // Long idle: accrual saturates at zero, anchor tracks.
        assert!(!bw.throttled(10_000_000));
        assert_eq!(bw.time_us, 0);
        assert_eq!(bw.anchor_us, 10_000_000);
    }

    #[test]
    fn rt_bandwidth_unlimited_and_zero() {
        let mut bw = RtBandwidth::new();
        assert!(bw.set_runtime(-1, 0));
        for i in 1..=200u64 {
            assert!(!bw.charge(i * 10_000, 10_000));
        }
        assert_eq!(bw.time_us, 0);
        // runtime == period never throttles (exceeded check).
        assert!(bw.set_runtime(1_000_000, 0));
        assert!(!bw.charge(10_000, 5_000_000));
        // runtime 0: first charge throttles, replenishment
        // credits nothing.
        assert!(bw.set_runtime(0, 0));
        assert!(bw.charge(10_000, 10_000));
        assert!(bw.throttled(5_000_000));
    }
}
