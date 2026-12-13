//! Per-CPU load metric + imbalance detection (run-584, rung 16).
//!
//! Standalone layer feeding the SMP balancer (rung 03, landed as
//! run-561 — single global run queue with a 100 ms balance pass).
//! This module is pure: no alloc, no unsafe, no kernel state. The
//! kernel glue in `user.rs` snapshots the task table into plain
//! numbers and calls these functions; the balancer calls
//! `find_imbalance` + `migratable_count` and migrates one of the
//! counted tasks.
//!
//! Semantics follow Linux (v7.4-rc3, checked against
//! `~/linux-ref` on the rebase — see the record/diff note in
//! `ports/load-metric/README.md`):
//! * Load average — `kernel/sched/loadavg.c`: fixed-point with
//!   `FSHIFT = 11`, decay constants `EXP_1/5/15`, one sample every
//!   `LOAD_FREQ = 5 * HZ` ticks. `calc_load(load, exp, active)` is
//!   verbatim `include/linux/sched/loadavg.h`: a single division
//!   over the summed product, rounding up by `FIXED_1 - 1` when
//!   `active >= load`. Upstream's `LOAD_FREQ` is `5*HZ+1` ticks;
//!   the `+1` is a jiffy-aliasing fudge for the 10-tick window
//!   check and has no observable effect on the averages, so the
//!   lazy scheme samples every 500 ticks at 100 Hz.
//!   Active = runnable tasks (Runnable state, which in Rustux also
//!   covers the currently-running task — there is no separate
//!   `Running` state). Linux also counts uninterruptible (D-state)
//!   tasks; Rustux has no D-state tracking, so the average
//!   undercounts I/O-wait load vs upstream — an honest, documented
//!   gap, not a silent one.
//! * Per-CPU load — `kernel/sched/core.c`'s `cpu_load()` is the
//!   weighted load queued on that cpu's runqueue. This base has no
//!   per-cpu runqueues (rung 15, not landed), so the demand a cpu
//!   faces is measured by affinity: `load[cpu]` = the number of
//!   Runnable tasks whose `cpu_mask` allows `cpu`, times
//!   `SCHED_CAPACITY_SCALE` (1024). An unpinned task counts toward
//!   every cpu equally — it creates no skew, which is correct: the
//!   global queue can already place it anywhere. Skew comes from
//!   pinned tasks and from the running task's own mask. When
//!   per-cpu runqueues land, the snapshot switches to counting
//!   queued tasks per runqueue and this formula stays the same.
//! * Imbalance — `find_busiest_group()`'s margin: the busiest cpu
//!   is imbalanced iff its load exceeds the idlest by more than
//!   `IMBALANCE_PCT` (117, i.e. 17% — the v7.4-rc3 default
//!   `sd->imbalance_pct` in `kernel/sched/topology.c` `sd_init`;
//!   110 when `SD_SHARE_CPUCAPACITY`, 117 when `SD_SHARE_LLC`)
//!   *and* the gap is at least one task-equivalent (1024).
//!   `migratable_count` counts the Runnable
//!   tasks affine to both the busiest and the idlest cpu, excluding
//!   the task currently running on the busiest cpu (mid-timeslice;
//!   the balancer moves queued tasks first, like Linux's
//!   non-forced path).

/// Fixed-point shift for load averages (Linux `FSHIFT`).
pub const FSHIFT: u32 = 11;
/// 1.0 in load-average fixed point (Linux `FIXED_1`).
pub const FIXED_1: u64 = 1 << FSHIFT;
/// Load-average decay constants (Linux `EXP_1/5/15`, `FSHIFT = 11`).
pub const EXP_1: u64 = 1884;
pub const EXP_5: u64 = 2014;
pub const EXP_15: u64 = 2037;
/// Ticks between load-average samples: 5 s at 100 Hz (Linux `LOAD_FREQ`).
pub const LOAD_FREQ_TICKS: u64 = 5 * 100;
/// One task's worth of capacity (Linux `SCHED_CAPACITY_SCALE`).
pub const SCHED_CAPACITY_SCALE: u64 = 1024;
/// Imbalance margin in percent (Linux `sd->imbalance_pct` default
/// in v7.4-rc3, `kernel/sched/topology.c` `sd_init`).
pub const IMBALANCE_PCT: u64 = 117;
/// CPUs in the machine: BSP + MAX_APS (must match `smp::WORK_SLOTS`).
pub const MAX_CPUS: usize = 9;

/// One load-average sample step, verbatim Linux `calc_load`
/// (`include/linux/sched/loadavg.h`): a single division over the
/// summed product, rounding up by `FIXED_1 - 1` when
/// `active >= load`. `active` is the instantaneous runnable count,
/// already in fixed point by the caller (`active << FSHIFT`).
/// Wrapping arithmetic: the products are bounded by the task table
/// in-kernel, and the function stays total on arbitrary inputs.
pub fn calc_load(load: u64, exp: u64, active_fixed: u64) -> u64 {
    let mut newload = load
        .wrapping_mul(exp)
        .wrapping_add(active_fixed.wrapping_mul(FIXED_1 - exp));
    if active_fixed >= load {
        newload = newload.wrapping_add(FIXED_1 - 1);
    }
    newload / FIXED_1
}

/// Advance the three averages by `steps` 5 s samples at a constant
/// `active` runnable count. More than 1800 steps (~2.5 h) is
/// converged for all three windows, so snap straight to `active`.
pub fn advance_load(avenrun: &mut [u64; 3], steps: u64, active: u64) {
    if steps == 0 {
        return;
    }
    if steps > 1800 {
        let v = active.saturating_mul(FIXED_1);
        avenrun[0] = v;
        avenrun[1] = v;
        avenrun[2] = v;
        return;
    }
    let active_fixed = active.saturating_mul(FIXED_1);
    for _ in 0..steps {
        avenrun[0] = calc_load(avenrun[0], EXP_1, active_fixed);
        avenrun[1] = calc_load(avenrun[1], EXP_5, active_fixed);
        avenrun[2] = calc_load(avenrun[2], EXP_15, active_fixed);
    }
}

/// Split a fixed-point load value into (integer, hundredths), the
/// pair `/proc/loadavg` and `sysinfo` print — no floats in the kernel.
pub fn load_parts(fixed: u64) -> (u64, u64) {
    (fixed >> FSHIFT, (fixed & (FIXED_1 - 1)) * 100 / FIXED_1)
}

/// Per-CPU demand from a runnable count: one task = one capacity unit.
pub fn cpu_load(runnable_affine: u64) -> u64 {
    runnable_affine.saturating_mul(SCHED_CAPACITY_SCALE)
}

/// Imbalance verdict: (busiest cpu, idlest cpu, load gap).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Imbalance {
    pub busiest: usize,
    pub idlest: usize,
    pub delta: u64,
}

/// Find the busiest/idle cpu pair, or `None` when balanced.
/// Only the first `ncpu` entries of `loads` are considered; a
/// single cpu can never be imbalanced.
pub fn find_imbalance(loads: &[u64; MAX_CPUS], ncpu: usize) -> Option<Imbalance> {
    if ncpu < 2 {
        return None;
    }
    let n = ncpu.min(MAX_CPUS);
    let (mut busiest, mut idlest) = (0usize, 0usize);
    for c in 1..n {
        if loads[c] > loads[busiest] {
            busiest = c;
        }
        if loads[c] < loads[idlest] {
            idlest = c;
        }
    }
    let delta = loads[busiest].saturating_sub(loads[idlest]);
    if delta < SCHED_CAPACITY_SCALE {
        return None;
    }
    // busiest > idlest * 117% — the Linux find_busiest_group margin
    // (`sd->imbalance_pct`, v7.4-rc3 default).
    // Saturating: loads are bounded by the task table in-kernel, but
    // the function takes arbitrary inputs and must not wrap.
    if loads[busiest].saturating_mul(100) <= loads[idlest].saturating_mul(IMBALANCE_PCT) {
        return None;
    }
    Some(Imbalance {
        busiest,
        idlest,
        delta,
    })
}

/// How many of the Runnable tasks affine to the busiest cpu could
/// move to the idle cpu: `masks` are the `cpu_mask`s of the Runnable
/// tasks affine to the busiest cpu, `idle_cpu` the destination,
/// `running_on_busiest` the slot index of the task currently running
/// there (excluded — mid-timeslice) or `usize::MAX` when idle.
/// `slots` are the TASKS slot indices parallel to `masks`.
pub fn migratable_count(
    masks: &[u64],
    slots: &[usize],
    idle_cpu: u32,
    running_on_busiest: usize,
) -> usize {
    if idle_cpu >= 64 {
        return 0;
    }
    let bit = 1u64 << idle_cpu;
    masks
        .iter()
        .zip(slots.iter())
        .filter(|(m, s)| **m & bit != 0 && **s != running_on_busiest)
        .count()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn calc_load_converges_to_active() {
        // 1 min of 5 s samples at active=4: the 1-min window keeps
        // a 0.92 residual per step, so after 12 steps it sits at
        // 4*(1-0.92^12) ~= 2.53; the 15-min window barely moved.
        // (This is the Linux decay — same numbers as calc_load
        // in kernel/sched/loadavg.c.)
        let mut avg = [0u64; 3];
        advance_load(&mut avg, 12, 4);
        assert!(avg[0] > 2 * FIXED_1, "1-min avg {avg:?}");
        assert!(avg[0] < 4 * FIXED_1);
        assert!(avg[2] < FIXED_1, "15-min avg {avg:?}");
    }

    #[test]
    fn calc_load_decay_to_zero() {
        let mut avg = [4 * FIXED_1; 3];
        advance_load(&mut avg, 12, 0);
        assert!(avg[0] < 4 * FIXED_1 && avg[0] > 0);
        assert!(avg[2] > 3 * FIXED_1, "15-min decays slowest {avg:?}");
    }

    #[test]
    fn calc_load_steps_capped() {
        let mut avg = [0u64; 3];
        advance_load(&mut avg, 100_000, 2);
        assert_eq!(avg, [2 * FIXED_1; 3]);
        let mut same = [0u64; 3];
        advance_load(&mut same, 0, 2);
        assert_eq!(same, [0; 3]);
    }

    #[test]
    fn load_parts_roundtrip() {
        assert_eq!(load_parts(0), (0, 0));
        assert_eq!(load_parts(FIXED_1), (1, 0));
        // 1884/2048 = 0.9199... -> 91 hundredths (truncated, like %u).
        assert_eq!(load_parts(1884), (0, 91));
        assert_eq!(load_parts(3 * FIXED_1 + FIXED_1 / 2), (3, 50));
    }

    #[test]
    fn imbalance_needs_skew_and_margin() {
        let mut loads = [0u64; MAX_CPUS];
        // 9584 vs 8192: one task of gap, but just under the 17%
        // margin (9584*100 = 958400 <= 8192*117 = 958464) — not
        // imbalanced. One unit more (9585*100 = 958500) fires.
        // (The boundary needs an 8-task idlest cpu: the delta rule
        // requires a gap of at least one task, 1024.)
        loads[0] = 9584;
        loads[1] = cpu_load(8);
        loads[2] = cpu_load(8);
        loads[3] = cpu_load(8);
        assert_eq!(find_imbalance(&loads, 4), None);
        loads[0] = 9585;
        assert_eq!(
            find_imbalance(&loads, 4),
            Some(Imbalance {
                busiest: 0,
                idlest: 1,
                delta: 1393
            })
        );
        // 5 vs 4 tasks: a 25% skew, over the 17% margin — imbalanced.
        loads[0] = cpu_load(5);
        loads[1] = cpu_load(4);
        loads[2] = cpu_load(4);
        loads[3] = cpu_load(4);
        assert_eq!(
            find_imbalance(&loads, 4),
            Some(Imbalance {
                busiest: 0,
                idlest: 1,
                delta: cpu_load(1)
            })
        );
        // 3 pinned on cpu0, nothing elsewhere: imbalanced.
        loads = [0u64; MAX_CPUS];
        loads[0] = cpu_load(3);
        assert_eq!(
            find_imbalance(&loads, 4),
            Some(Imbalance {
                busiest: 0,
                idlest: 1,
                delta: cpu_load(3)
            })
        );
        // Single cpu never imbalanced; all-equal never imbalanced.
        assert_eq!(find_imbalance(&loads, 1), None);
        loads = [cpu_load(2); MAX_CPUS];
        assert_eq!(find_imbalance(&loads, 4), None);
    }

    #[test]
    fn migratable_counts_affine_only() {
        // Tasks affine to cpu0: one pinned {0}, two floating {0,1}.
        let masks = [0b001u64, 0b011, 0b011];
        let slots = [10usize, 11, 12];
        // Running task is slot 10 (pinned) — excluded, and not
        // affine to cpu1 anyway; the two floaters can move.
        assert_eq!(migratable_count(&masks, &slots, 1, 10), 2);
        assert_eq!(migratable_count(&masks, &slots, 2, 10), 0);
        // No running task: the pinned one still can't move to cpu1.
        assert_eq!(migratable_count(&masks, &slots, 1, usize::MAX), 2);
    }
}
