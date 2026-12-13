//! The Rust port of `wrappers.c` (run-593): the migration predicates
//! behind `wrap_mig_affine` / `wrap_mig_tick` / `wrap_mig_kick`.
//!
//! Same decisions as `klib/src/mig.rs`, with one deliberate mirror of
//! the C wrappers: the C side narrows the `uint64_t` cpu argument to
//! `uint32_t` before the bit test, so a cpu above `u32::MAX` wraps
//! (`cpu as u32`, exactly C's conversion). The port does the same
//! narrowing, so `record`/`diff`/`gate` compare identical behavior
//! on every generated input, including the wrap-around corners.
//! C has no error channel: return what the C code returns, and
//! never panic (a panic aborts at the C boundary).

#![forbid(unsafe_code)]

fn affine(mask: u64, cpu: u32) -> bool {
    cpu < 64 && (mask & (1u64 << cpu)) != 0
}

/// Port of `uint64_t wrap_mig_affine(uint64_t mask, uint64_t cpu)`
/// (`wrappers.c:17`): 1 when `cpu` is in the mask, else 0.
pub fn wrap_mig_affine(mask: u64, cpu: u64) -> u64 {
    u64::from(affine(mask, cpu as u32))
}

/// Port of `uint64_t wrap_mig_tick(uint64_t mask, uint64_t cpu,
/// uint64_t runnable, uint64_t local_pick)` (`wrappers.c:22`):
/// 2 = SwitchLocal, 0 = ResumeCur, 1 = ParkIdle.
pub fn wrap_mig_tick(mask: u64, cpu: u64, runnable: u64, local_pick: u64) -> u64 {
    if local_pick != 0 {
        return 2;
    }
    if runnable != 0 && affine(mask, cpu as u32) {
        0
    } else {
        1
    }
}

/// Port of `uint64_t wrap_mig_kick(uint64_t new_mask, int64_t
/// running_cpu)` (`wrappers.c:32`): the stranded cpu, or
/// `u64::MAX` when no kick is owed.
pub fn wrap_mig_kick(new_mask: u64, running_cpu: i64) -> u64 {
    if running_cpu >= 0 && !affine(new_mask, running_cpu as u32) {
        running_cpu as u64
    } else {
        u64::MAX
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn affine_corners() {
        assert_eq!(wrap_mig_affine(0b101, 0), 1);
        assert_eq!(wrap_mig_affine(0b101, 1), 0);
        assert_eq!(wrap_mig_affine(0b101, 2), 1);
        assert_eq!(wrap_mig_affine(0b101, 64), 0);
        // C narrows cpu to u32: 2^32 wraps to cpu 0.
        assert_eq!(wrap_mig_affine(0b101, 1u64 << 32), 1);
        assert_eq!(wrap_mig_affine(0b101, (1u64 << 32) | 1), 0);
    }

    #[test]
    fn tick_table() {
        assert_eq!(wrap_mig_tick(0b1, 0, 1, 0), 0);
        assert_eq!(wrap_mig_tick(0b1, 0, 1, 1), 2);
        assert_eq!(wrap_mig_tick(0b1, 1, 1, 0), 1);
        assert_eq!(wrap_mig_tick(0b1, 0, 0, 0), 1);
    }

    #[test]
    fn kick_table() {
        assert_eq!(wrap_mig_kick(0b1, 1), 1);
        assert_eq!(wrap_mig_kick(0b1, 0), u64::MAX);
        assert_eq!(wrap_mig_kick(0b1, -1), u64::MAX);
    }
}
