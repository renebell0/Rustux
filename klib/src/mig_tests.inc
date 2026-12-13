// Unit tests for `mig.rs` (run-593). Hand-computed decision-table
// cases first (the interesting corners), then exhaustive consistency
// sweeps against the bare bit test — the cross-implementation proof
// is the C-reference diff in `ports/migration-hardening/`
// (`record.py`/`diff.py`, 100% of generated cases).

use super::*;

#[test]
fn affine_bit_corners() {
    assert!(affine(1, 0));
    assert!(!affine(1, 1));
    assert!(affine(2, 1));
    assert!(affine(3, 0) && affine(3, 1) && !affine(3, 2));
    assert!(affine(u64::MAX, 63));
    assert!(!affine(u64::MAX, 64));
    assert!(!affine(0, 0));
    assert!(!affine(1u64 << 40, 0));
    assert!(affine(1u64 << 40, 40));
    // A mask naming only an offline/high cpu is affine nowhere low.
    assert!(!affine(1u64 << 63, 0));
}

#[test]
fn must_park_is_affine_negation() {
    for mask in [0u64, 1, 2, 3, 0xff, 1 << 40, u64::MAX] {
        for cpu in [0u32, 1, 7, 8, 40, 63, 64, 100] {
            assert_eq!(must_park(mask, cpu), !affine(mask, cpu));
        }
    }
}

#[test]
fn tick_action_table() {
    // (runnable, mask, cpu, local_pick) -> action.
    assert_eq!(tick_action(true, 1, 0, false), TickAction::ResumeCur);
    assert_eq!(tick_action(true, 2, 0, false), TickAction::ParkIdle);
    assert_eq!(tick_action(true, 2, 1, false), TickAction::ResumeCur);
    assert_eq!(tick_action(true, 2, 0, true), TickAction::SwitchLocal);
    assert_eq!(tick_action(true, 1, 0, true), TickAction::SwitchLocal);
    assert_eq!(tick_action(false, 1, 0, false), TickAction::ParkIdle);
    assert_eq!(tick_action(false, 1, 0, true), TickAction::SwitchLocal);
    assert_eq!(tick_action(false, 0, 0, false), TickAction::ParkIdle);
    // cpu >= 64 is never affine: even a runnable task parks.
    assert_eq!(tick_action(true, u64::MAX, 64, false), TickAction::ParkIdle);
    // Stranded sole-runnable task: the run-593 hole — before the
    // fix the tick resumed it on the disallowed cpu forever.
    assert_eq!(tick_action(true, 0b10, 0, false), TickAction::ParkIdle);
    assert_eq!(tick_action(true, 0b01, 1, false), TickAction::ParkIdle);
}

#[test]
fn tick_action_sweep_matches_bit_test() {
    // Exhaustive over the interesting mask/corners: the action must
    // equal the direct bit test in every cell.
    let masks = [
        0u64,
        1,
        2,
        3,
        5,
        0xa,
        0xff,
        0x100,
        1 << 40,
        1 << 63,
        u64::MAX,
    ];
    for &mask in &masks {
        for cpu in 0..=8u32 {
            let bit = (mask & (1u64 << cpu)) != 0;
            assert_eq!(
                tick_action(true, mask, cpu, false),
                if bit {
                    TickAction::ResumeCur
                } else {
                    TickAction::ParkIdle
                }
            );
            assert_eq!(tick_action(false, mask, cpu, false), TickAction::ParkIdle);
            assert_eq!(tick_action(true, mask, cpu, true), TickAction::SwitchLocal);
            assert_eq!(tick_action(false, mask, cpu, true), TickAction::SwitchLocal);
        }
    }
}

#[test]
fn stranded_kick_table() {
    // Running on cpu 0, new mask {1}: kick cpu 0.
    assert_eq!(stranded_kick(2, Some(0)), Some(0));
    // Running on cpu 1, new mask {1}: still affine, no kick.
    assert_eq!(stranded_kick(2, Some(1)), None);
    // Multi-bit mask still containing the running cpu: no kick.
    assert_eq!(stranded_kick(3, Some(0)), None);
    // Not running anywhere: no kick whatever the mask.
    assert_eq!(stranded_kick(2, None), None);
    // Empty new mask strands every cpu (unreachable via the
    // syscall — EINVAL — but the predicate stays fail-closed).
    assert_eq!(stranded_kick(0, Some(0)), Some(0));
    // Running cpu >= 64: never affine, kick owed.
    assert_eq!(stranded_kick(u64::MAX, Some(64)), Some(64));
}
