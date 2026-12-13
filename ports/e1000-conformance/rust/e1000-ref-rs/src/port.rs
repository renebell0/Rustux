//! The Rust port of `e1000_ref.c`: safe Rust; `lib.rs` exports each function under its C name.
//!
//! Every formula mirrors the C reference exactly, including its
//! two's-complement `&` masking on i64 inputs (Rust `&` on i64 is the
//! same operation C performs) and its -1 domain guard in
//! `e1000_ring_next`. The kernel's `e1000.rs` helpers
//! (rctl_val/tctl_val/tipg_val/ivar_val/rx_desc_ok/msix_msg/tx_cmd)
//! are the same formulas with typed (u8/u32) arguments.

#![forbid(unsafe_code)]

/// Port of `int64_t e1000_rctl(void)` (`e1000_ref.c:16`).
pub fn e1000_rctl() -> i64 {
    (1 << 1) | (1 << 3) | (1 << 4) | (1 << 15) | (1 << 26)
}

/// Port of `int64_t e1000_tctl(void)` (`e1000_ref.c:21`).
pub fn e1000_tctl() -> i64 {
    (1 << 1) | (1 << 3) | (0x10 << 4) | (0x40 << 12)
}

/// Port of `int64_t e1000_tipg(void)` (`e1000_ref.c:26`).
pub fn e1000_tipg() -> i64 {
    10 | (8 << 10) | (6 << 20)
}

/// Port of `int64_t e1000_tx_cmd(void)` (`e1000_ref.c:31`).
pub fn e1000_tx_cmd() -> i64 {
    0x01 | 0x02 | 0x08
}

/// Port of `int64_t e1000_ivar(int64_t rx_vec, int64_t other_vec)` (`e1000_ref.c:38`).
pub fn e1000_ivar(rx_vec: i64, other_vec: i64) -> i64 {
    (rx_vec & 7) | 0x8 | ((other_vec & 7) << 16) | (1 << 19)
}

/// Port of `int64_t e1000_msix_addr_lo(int64_t dest)` (`e1000_ref.c:44`).
pub fn e1000_msix_addr_lo(dest: i64) -> i64 {
    0xFEE0_0000 | ((dest & 0xFF) << 12)
}

/// Port of `int64_t e1000_msix_data(int64_t vec)` (`e1000_ref.c:49`).
pub fn e1000_msix_data(vec: i64) -> i64 {
    vec & 0xFF
}

/// Port of `int64_t e1000_rx_ok(int64_t sta, int64_t len)` (`e1000_ref.c:55`).
pub fn e1000_rx_ok(sta: i64, len: i64) -> i64 {
    i64::from((sta & 0x02) != 0 && (14..=2048).contains(&len))
}

/// Port of `int64_t e1000_ring_next(int64_t tail, int64_t n)` (`e1000_ref.c:60`).
pub fn e1000_ring_next(tail: i64, n: i64) -> i64 {
    if n <= 0 || tail < 0 || tail >= n {
        return -1;
    }
    (tail + 1) % n
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn constants_match_the_datasheet_tables() {
        assert_eq!(e1000_rctl(), 0x0400_801A);
        assert_eq!(e1000_tctl(), 0x0004_010A);
        assert_eq!(e1000_tipg(), 10 | (8 << 10) | (6 << 20));
        assert_eq!(e1000_tx_cmd(), 0x0B);
        assert_eq!(e1000_ivar(0, 0), 0x8_0008);
        assert_eq!(e1000_msix_addr_lo(0), 0xFEE0_0000);
        assert_eq!(e1000_msix_addr_lo(3), 0xFEE0_3000);
        assert_eq!(e1000_msix_data(243), 243);
    }

    #[test]
    fn rx_ok_boundaries() {
        assert_eq!(e1000_rx_ok(2, 14), 1);
        assert_eq!(e1000_rx_ok(2, 2048), 1);
        assert_eq!(e1000_rx_ok(2, 13), 0);
        assert_eq!(e1000_rx_ok(2, 2049), 0);
        assert_eq!(e1000_rx_ok(0, 60), 0);
        assert_eq!(e1000_rx_ok(3, 60), 1);
    }

    #[test]
    fn ring_next_wraps_and_rejects() {
        assert_eq!(e1000_ring_next(7, 8), 0);
        assert_eq!(e1000_ring_next(0, 1), 0);
        assert_eq!(e1000_ring_next(8, 8), -1);
        assert_eq!(e1000_ring_next(-1, 8), -1);
        assert_eq!(e1000_ring_next(0, 0), -1);
    }
}
