//! Migration predicates (run-593): the pure decision core of
//! cross-CPU task-migration hardening.
//!
//! Linux's model (`kernel/sched/core.c`): a task may only run on a
//! cpu in its `cpus_allowed` mask. The scheduler paths that pick a
//! task to resume must never resume a Runnable task on a cpu outside
//! its mask — when no affine task is pickable locally the cpu parks
//! instead, so an allowed cpu can steal the stranded task. A
//! `sched_setaffinity` that strands a task already running on a cpu
//! kicks that cpu so its next tick parks it promptly instead of
//! letting it finish a full quantum on a disallowed cpu.
//!
//! These are the exact predicates the kernel's tick/yield/
//! setaffinity paths evaluate; the decision table is recorded and
//! diffed against the independent C reference in
//! `ports/migration-hardening/` (no `~/linux-ref` on this machine —
//! the reference is written from the Linux semantics, not from a
//! kernel-tree copy). Pure, `no_std`, `forbid(unsafe_code)`.

#![forbid(unsafe_code)]

/// True when `cpu` is in the `cpus_allowed` mask. Slots are dense
/// `0..64`; a slot `>= 64` can never be affine (fail-closed: the
/// caller parks instead of resuming a task nowhere).
pub fn affine(mask: u64, cpu: u32) -> bool {
    cpu < 64 && (mask & (1u64 << cpu)) != 0
}

/// True when a Runnable task with this mask must NOT resume on
/// `cpu` — it is stranded there and the cpu must park so an
/// allowed cpu can steal it.
pub fn must_park(mask: u64, cpu: u32) -> bool {
    !affine(mask, cpu)
}

/// What the timer tick / `sched_yield` does with the current task
/// when the local pick finds nothing else.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum TickAction {
    /// Current task is Runnable and affine here: keep running it.
    ResumeCur,
    /// Nothing affine to run here: park (hlt) until a pick lands.
    /// This is the migration-hardening arm: a Runnable-but-stranded
    /// task is NOT resumed on a disallowed cpu.
    ParkIdle,
    /// Another affine task is pickable locally: switch to it.
    SwitchLocal,
}

/// The tick/yield decision: a local pick always wins; otherwise
/// resume only an affine Runnable task, else park.
pub fn tick_action(runnable: bool, mask: u64, cpu: u32, local_pick: bool) -> TickAction {
    if local_pick {
        return TickAction::SwitchLocal;
    }
    if runnable && affine(mask, cpu) {
        TickAction::ResumeCur
    } else {
        TickAction::ParkIdle
    }
}

/// `sched_setaffinity` kick: when the target is currently running
/// on `running_cpu` and the new mask strands it there, that cpu
/// needs a resched kick. `None` when the target is not running
/// anywhere (blocked / runnable-but-unclaimed) or still affine
/// where it runs — no kick owed.
pub fn stranded_kick(new_mask: u64, running_cpu: Option<u32>) -> Option<u32> {
    match running_cpu {
        Some(c) if must_park(new_mask, c) => Some(c),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    include!("mig_tests.inc");
}
