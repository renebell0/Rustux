// klib::smp_balance tests — the diff for the run-561 decision
// core. Each test pins one rule from the module doc against a
// hand-built snapshot (task index = table order, like pick_next's
// scan). No reference tree exists on this machine, so these cases
// ARE the recorded behavior: the kernel wiring must match them.

use std::vec;

fn t(mask: u64, home: u8) -> BalanceTask {
    BalanceTask::new(mask, home, true, false)
}

fn idle(mask: u64, home: u8) -> BalanceTask {
    BalanceTask::new(mask, home, false, false)
}

fn running(mask: u64, home: u8) -> BalanceTask {
    BalanceTask::new(mask, home, true, true)
}

#[test]
fn loads_count_runnable_by_home_only() {
    let tasks = vec![
        t(0b1111, 0),
        t(0b1111, 0),
        idle(0b1111, 0),
        t(0b1111, 1),
        running(0b1111, 2),
    ];
    // Blocked tasks don't load a CPU; a running task still counts
    // toward its home (it is Runnable-state).
    assert_eq!(cpu_loads(4, &tasks), [2, 1, 1, 0, 0, 0, 0, 0, 0]);
}

#[test]
fn up_never_migrates() {
    let tasks = vec![t(0b1, 0), t(0b1, 0), t(0b1, 0)];
    assert_eq!(pick_migration(1, &tasks), None);
}

#[test]
fn balanced_loads_are_a_noop() {
    // 2/2 — gap 0.
    let tasks = vec![t(0b11, 0), t(0b11, 0), t(0b11, 1), t(0b11, 1)];
    assert_eq!(pick_migration(2, &tasks), None);
    // 2/1 — gap 1: moving one would just flip the busiest side.
    let tasks = vec![t(0b11, 0), t(0b11, 0), t(0b11, 1)];
    assert_eq!(pick_migration(2, &tasks), None);
}

#[test]
fn gap_two_migrates_lowest_index_to_idlest() {
    // Loads 3/0: busiest 0, idlest 1 — first migratable task (idx 0).
    let tasks = vec![t(0b11, 0), t(0b11, 0), t(0b11, 0)];
    assert_eq!(pick_migration(2, &tasks), Some((0, 1)));
}

#[test]
fn migration_respects_affinity() {
    // Loads 3/0, but tasks 0-1 are pinned to cpu 0; only task 2
    // may run on cpu 1 — it is the candidate, not task 0.
    let tasks = vec![t(0b01, 0), t(0b01, 0), t(0b11, 0)];
    assert_eq!(pick_migration(2, &tasks), Some((2, 1)));
}

#[test]
fn all_pinned_busiest_is_a_noop() {
    // Loads 3/0 but every task is pinned to cpu 0: no legal move,
    // and the pass must NOT raid the second-busiest (there is none
    // here) or move a pinned task.
    let tasks = vec![t(0b01, 0), t(0b01, 0), t(0b01, 0)];
    assert_eq!(pick_migration(2, &tasks), None);
}

#[test]
fn running_tasks_are_never_candidates() {
    // Loads 3/0; the only unpinned task (idx 2) is running, the
    // other two are pinned — no candidate at all.
    let tasks = vec![t(0b01, 0), t(0b01, 0), running(0b11, 0)];
    assert_eq!(pick_migration(2, &tasks), None);
    // Same loads, but now idx 1 is runnable-and-idle and unpinned:
    // it migrates even though idx 0 comes first (idx 0 is pinned).
    let tasks = vec![t(0b01, 0), t(0b11, 0), running(0b11, 0)];
    assert_eq!(pick_migration(2, &tasks), Some((1, 1)));
}

#[test]
fn blocked_tasks_neither_load_nor_migrate() {
    // Three tasks homed to 0, but two are Blocked: load is 1/0,
    // gap 1 — no migration, and the blocked ones are invisible.
    let tasks = vec![t(0b11, 0), idle(0b11, 0), idle(0b11, 0)];
    assert_eq!(pick_migration(2, &tasks), None);
}

#[test]
fn idlest_is_the_emptiest_not_the_first() {
    // Loads 4/2/0 across 3 CPUs: busiest 0, idlest 2 (not 1).
    let tasks = vec![
        t(0b111, 0),
        t(0b111, 0),
        t(0b111, 0),
        t(0b111, 0),
        t(0b111, 1),
        t(0b111, 1),
    ];
    assert_eq!(pick_migration(3, &tasks), Some((0, 2)));
}

#[test]
fn busiest_tie_breaks_to_lowest_cpu() {
    // Loads 2/2/0: busiest ties 0/1 — cpu 0 wins, its task moves.
    let tasks = vec![t(0b111, 0), t(0b111, 0), t(0b111, 1), t(0b111, 1)];
    assert_eq!(pick_migration(3, &tasks), Some((0, 2)));
}

#[test]
fn migration_is_affine_to_idlest_only() {
    // Loads 3/1/0: idlest is 2, but the busiest tasks only allow
    // cpus 0-1 — no legal move to cpu 2, so no migration even
    // though cpu 1 could take one (the rule moves busiest->idlest
    // only, like Linux's busiest-group pass).
    let tasks = vec![t(0b011, 0), t(0b011, 0), t(0b011, 0), t(0b111, 1)];
    assert_eq!(pick_migration(3, &tasks), None);
}

#[test]
fn repeated_passes_converge() {
    // Simulate the periodic pass: apply each migration and
    // re-decide until None. 6 tasks homed to 0 across 3 CPUs must
    // end 2/2/2 with exactly 4 migrations, and never oscillate.
    let mut tasks = vec![t(0b111, 0); 6];
    let mut moves = 0;
    for _ in 0..10 {
        match pick_migration(3, &tasks) {
            Some((i, dst)) => {
                tasks[i].home = dst;
                moves += 1;
            }
            None => break,
        }
    }
    assert_eq!(moves, 4);
    assert_eq!(cpu_loads(3, &tasks), [2, 2, 2, 0, 0, 0, 0, 0, 0]);
    assert_eq!(pick_migration(3, &tasks), None);
}

#[test]
fn least_loaded_picks_emptiest_allowed_cpu() {
    let loads = [3u32, 1, 0, 2, 0, 0, 0, 0, 0];
    // Mask allows 0-2: cpu 2 (load 0) wins over cpu 1 (load 1).
    assert_eq!(least_loaded_cpu(4, 0b0111, &loads), Some(2));
    // Mask allows only 0-1: cpu 1 wins.
    assert_eq!(least_loaded_cpu(4, 0b0011, &loads), Some(1));
    // Mask names no online CPU: no placement.
    assert_eq!(least_loaded_cpu(4, 0b10000, &loads), None);
    // Ties break to the lowest id.
    let loads = [1u32, 1, 1, 1, 0, 0, 0, 0, 0];
    assert_eq!(least_loaded_cpu(4, 0b1111, &loads), Some(0));
    // A newborn's own home never counts: the caller snapshots
    // before inserting, so this is just the pure argmin.
    let loads = [0u32; 9];
    assert_eq!(least_loaded_cpu(2, 0b11, &loads), Some(0));
}
