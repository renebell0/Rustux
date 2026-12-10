//! smp_balance — SMP load-balancer decision core (run-561).
//!
//! Pure, `no_std`, zero-`unsafe` decision logic for the automatic
//! SMP load balancer. The kernel keeps a single global run queue
//! (no per-CPU runqueues yet), so the balancer balances *placement*:
//! every task carries a preferred `home` CPU; `pick_next` prefers
//! home tasks on their own CPU and steals foreign ones when idle.
//! This module decides, from a snapshot of the task table, which
//! single migration best corrects the imbalance — or none.
//!
//! Decision rules (the record — Linux `kernel/sched/fair.c`
//! `load_balance()` / `can_migrate_task()`, adapted to a global
//! queue; there is no C reference tree on this machine, so the
//! rules below ARE the recorded spec and the unit tests are the
//! diff that proves the port implements them):
//!
//! 1. No balancing on a single CPU (`ncpus < 2`): nothing to move.
//! 2. Load of a CPU = number of Runnable tasks homed to it.
//!    (Running tasks count toward their home — a task running
//!    away from home is transient, mid-migration.)
//! 3. Imbalance = busiest load − idlest load. Migrate only when
//!    it is ≥ 2: moving one task then strictly shrinks the gap
//!    (Linux's "imbalance must exceed one task" shape for the
//!    unweighted case; moving on a gap of 1 would just flip which
//!    CPU is busiest and ping-pong forever).
//! 4. The candidate is the lowest-index Runnable task homed to
//!    the busiest CPU that `can_migrate_task`: it is not running
//!    (never move a task off a CPU's live context — the CUR_I /
//!    HELD_PREV pin) and its affinity mask allows the idlest CPU.
//!    Ties break toward the lowest CPU id and the lowest task
//!    index, matching `pick_next`'s scan order — deterministic.
//! 5. One migration per balance pass: bounded work under the BKL,
//!    and the next pass re-measures instead of acting on stale
//!    loads. If the busiest CPU has no migratable task (all
//!    running, or all pinned elsewhere), the pass is a no-op —
//!    Linux likewise gives up on that busiest group for the pass
//!    rather than raiding the second-busiest.
//! 6. Spawn placement (`least_loaded_cpu`): a newborn task homes
//!    to the least-loaded CPU its affinity mask allows (ties to
//!    the lowest id) — the wake-time placement half of balancing,
//!    so a spawn burst spreads at birth instead of waiting for
//!    the periodic pass to drain it.
//!
//! The kernel wires this in `kernel/src/user.rs`: `Task.home_cpu`,
//! `pick_next`'s two-pass home preference, `balance_load()` from
//! the BSP tick, and `least_loaded_cpu` at spawn. The C proof is
//! `kernel/user/baltest.c` (tasks spread across CPUs under load).

/// Maximum CPUs the balancer reasons about — one slot per
/// `smp::WORK_SLOTS` (BSP + `MAX_APS` = 9). Snapshots longer than
/// this are truncated to the first `MAX_CPUS` slots.
pub const MAX_CPUS: usize = 9;

/// One task's balancer-visible state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BalanceTask {
    /// Affinity mask (`cpus_allowed`, one bit per CPU slot).
    pub mask: u64,
    /// Preferred CPU — the placement the balancer owns.
    pub home: u8,
    /// `TaskState::Runnable`.
    pub runnable: bool,
    /// Currently on a CPU's live context (CUR_I / HELD_PREV pin):
    /// never a migration candidate.
    pub running: bool,
}

impl BalanceTask {
    /// Convenience constructor for tests and the kernel snapshot.
    pub const fn new(mask: u64, home: u8, runnable: bool, running: bool) -> Self {
        BalanceTask {
            mask,
            home,
            runnable,
            running,
        }
    }
}

/// Runnable-task counts per CPU, indexed by slot. Slots `>= ncpus`
/// are always zero.
pub fn cpu_loads(ncpus: usize, tasks: &[BalanceTask]) -> [u32; MAX_CPUS] {
    let mut loads = [0u32; MAX_CPUS];
    let n = ncpus.min(MAX_CPUS);
    for t in tasks {
        if t.runnable && (t.home as usize) < n {
            loads[t.home as usize] += 1;
        }
    }
    loads
}

/// Pick the single migration that best corrects the imbalance:
/// returns `(task_index, destination_cpu)` or `None` when the
/// loads are balanced, only one CPU is online, or the busiest CPU
/// has no migratable task. Pure and deterministic.
pub fn pick_migration(ncpus: usize, tasks: &[BalanceTask]) -> Option<(usize, u8)> {
    let n = ncpus.min(MAX_CPUS);
    if n < 2 {
        return None;
    }
    let loads = cpu_loads(n, tasks);
    // Busiest / idlest with lowest-id tie-breaks (strict `>`
    // keeps the first — lowest — id on ties for busiest; strict
    // `<` keeps the first for idlest).
    let (mut busiest, mut idlest) = (0usize, 0usize);
    for c in 1..n {
        if loads[c] > loads[busiest] {
            busiest = c;
        }
        if loads[c] < loads[idlest] {
            idlest = c;
        }
    }
    if loads[busiest] - loads[idlest] < 2 {
        return None;
    }
    let dst = idlest as u8;
    let dst_bit = 1u64 << dst;
    // Lowest-index migratable task homed to the busiest CPU.
    for (i, t) in tasks.iter().enumerate() {
        if t.runnable && !t.running && t.home as usize == busiest && t.mask & dst_bit != 0 {
            return Some((i, dst));
        }
    }
    None
}

/// Spawn placement: the least-loaded CPU the mask allows (`None`
/// when the mask names no online CPU). Ties break to the lowest
/// CPU id. `loads` is a `cpu_loads` snapshot; callers pass the
/// table as it stands before the newborn task is inserted.
pub fn least_loaded_cpu(ncpus: usize, mask: u64, loads: &[u32; MAX_CPUS]) -> Option<u8> {
    let n = ncpus.min(MAX_CPUS);
    let mut best: Option<u8> = None;
    for c in 0..n {
        if mask & (1u64 << c) == 0 {
            continue;
        }
        let better = match best {
            None => true,
            Some(b) => loads[c] < loads[b as usize],
        };
        if better {
            best = Some(c as u8);
        }
    }
    best
}

#[cfg(test)]
mod tests {
    use super::*;
    include!("smp_balance_tests.inc");
}
