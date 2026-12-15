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
//! Out of scope: RT group bandwidth throttling
//! (sched_rt_runtime_us), PI boosting, push/pull load balancing.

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
}
