//! The Rust port of `uart16550.c`: safe Rust; `lib.rs` exports each function under its C name.
//!
//! These are the pure 16550 computations from the PC16550D datasheet
//! tables; the kernel driver (`kernel/src/uart.rs`) carries the same
//! logic against the live hardware (divisor latch, termios, IIR
//! decode, LCR, TIOCM). The divisor uses u64 math in both the C
//! reference and this port, so the function is total: no input can
//! wrap the arithmetic or trap on division by zero.

#![forbid(unsafe_code)]

/// Port of `uint32_t uart_divisor(uint32_t baud)` (`uart16550.c:19`).
/// Divisor = (1843200 + 8*baud) / (16*baud), rounded to nearest;
/// 0 when the rate is 0 or unachievable (divisor > 0xffff); rates
/// above the 115200 maximum clamp to 1. u64 math keeps it total —
/// the C reference does the same, so no input can wrap or trap.
pub fn uart_divisor(baud: u32) -> u32 {
    if baud == 0 {
        return 0;
    }
    let d = (1_843_200u64 + 8 * baud as u64) / (16 * baud as u64);
    if d == 0 {
        return 1;
    }
    if d > 0xffff {
        return 0;
    }
    d as u32
}

/// Port of `int32_t uart_baud_from_cflag(uint32_t cflag)` (`uart16550.c:31`).
/// Baud for a termios CBAUD code; 0 = B0 hangup, -1 = unmapped code.
pub fn uart_baud_from_cflag(cflag: u32) -> i32 {
    match cflag & 0x100f {
        0 => 0,
        1 => 50,
        2 => 75,
        3 => 110,
        4 => 134,
        5 => 150,
        6 => 200,
        7 => 300,
        8 => 600,
        9 => 1200,
        10 => 1800,
        11 => 2400,
        12 => 4800,
        13 => 9600,
        14 => 19200,
        15 => 38400,
        0x1001 => 57600,
        0x1002 => 115200,
        0x1003 => 230400,
        0x1004 => 460800,
        0x1005 => 500000,
        0x1006 => 576000,
        0x1007 => 921600,
        0x1008 => 1000000,
        0x1009 => 1152000,
        0x100a => 1500000,
        0x100b => 2000000,
        0x100c => 2500000,
        0x100d => 3000000,
        0x100e => 3500000,
        0x100f => 4000000,
        _ => -1,
    }
}

/// Port of `uint32_t uart_iir_decode(uint8_t iir)` (`uart16550.c:103`).
/// 0 = no interrupt, 1 = modem, 2 = THRE, 3 = received data,
/// 4 = line status, 5 = RX timeout.
pub fn uart_iir_decode(iir: u8) -> u32 {
    if iir & 0x01 != 0 {
        return 0;
    }
    match (iir >> 1) & 0x03 {
        0 => 1,
        1 => 2,
        2 => {
            if iir & 0x08 != 0 {
                5
            } else {
                3
            }
        }
        _ => 4,
    }
}

/// Port of `uint8_t uart_lcr_build(uint32_t data_bits, uint32_t parity, uint32_t stop_bits)` (`uart16550.c:121`).
/// LCR byte: word length 5..8 (clamped), parity 0 none / 1 odd /
/// 2 even / 3 mark / 4 space, stop bits 1 or 2.
pub fn uart_lcr_build(data_bits: u32, parity: u32, stop_bits: u32) -> u8 {
    let data_bits = data_bits.clamp(5, 8);
    let mut lcr = ((data_bits - 5) & 0x03) as u8;
    lcr |= match parity {
        1 => 0x08,
        2 => 0x18,
        3 => 0x28,
        4 => 0x38,
        _ => 0x00,
    };
    if stop_bits >= 2 {
        lcr |= 0x04;
    }
    lcr
}

/// Port of `uint32_t uart_tiocm_from_regs(uint8_t mcr, uint8_t msr)` (`uart16550.c:151`).
/// Linux TIOCM_* bits from MCR (DTR/RTS) + MSR (CTS/DCD/RI/DSR).
pub fn uart_tiocm_from_regs(mcr: u8, msr: u8) -> u32 {
    let mut b = 0u32;
    if mcr & 0x01 != 0 {
        b |= 0x002;
    }
    if mcr & 0x02 != 0 {
        b |= 0x004;
    }
    if msr & 0x10 != 0 {
        b |= 0x020;
    }
    if msr & 0x80 != 0 {
        b |= 0x040;
    }
    if msr & 0x40 != 0 {
        b |= 0x080;
    }
    if msr & 0x20 != 0 {
        b |= 0x100;
    }
    b
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn divisor_standard_rates() {
        for (baud, want) in [
            (50, 2304),
            (110, 1047),
            (300, 384),
            (1200, 96),
            (9600, 12),
            (19200, 6),
            (38400, 3),
            (57600, 2),
            (115200, 1),
            (230400, 1), // above max: clamps to closest achievable
            (4000000, 1),
            (u32::MAX, 1),
            (2, 57600),
            (1, 0), // below min: divisor would exceed 0xffff
            (0, 0),
        ] {
            assert_eq!(uart_divisor(baud), want, "divisor({baud})");
        }
    }

    #[test]
    fn cflag_baud_round_trip() {
        // Every CBAUD code maps to its rate; B0 is hangup (0);
        // an unmapped code (0x1000) is -1.
        assert_eq!(uart_baud_from_cflag(0x1002), 115200);
        assert_eq!(uart_baud_from_cflag(0x000f), 38400);
        assert_eq!(uart_baud_from_cflag(0x000d), 9600);
        assert_eq!(uart_baud_from_cflag(0), 0);
        assert_eq!(uart_baud_from_cflag(0x1000), -1);
        assert_eq!(uart_baud_from_cflag(0x100f), 4000000);
    }

    #[test]
    fn iir_decode_all_classes() {
        assert_eq!(uart_iir_decode(0x01), 0); // none pending
        assert_eq!(uart_iir_decode(0x00), 1); // modem
        assert_eq!(uart_iir_decode(0x02), 2); // THRE
        assert_eq!(uart_iir_decode(0x04), 3); // RDA
        assert_eq!(uart_iir_decode(0x0c), 5); // RDA + timeout
        assert_eq!(uart_iir_decode(0x06), 4); // line status
        assert_eq!(uart_iir_decode(0xc4), 3); // FIFO bits don't change it
    }

    #[test]
    fn lcr_build_matrix() {
        assert_eq!(uart_lcr_build(8, 0, 1), 0x03); // 8N1
        assert_eq!(uart_lcr_build(7, 2, 1), 0x1a); // 7E1
        assert_eq!(uart_lcr_build(8, 1, 2), 0x0f); // 8O2
        assert_eq!(uart_lcr_build(5, 0, 1), 0x00); // 5N1
        assert_eq!(uart_lcr_build(9, 9, 9), 0x07); // clamped: 8N2
    }

    #[test]
    fn tiocm_loopback() {
        // Loopback maps MCR outputs to MSR inputs: DTR->DSR,
        // RTS->CTS, OUT2->DCD. MCR 0x0b + MSR 0xb0 (CTS|DSR|DCD)
        // is exactly the loopback state with DTR+RTS+OUT2 set.
        assert_eq!(
            uart_tiocm_from_regs(0x0b, 0xb0),
            0x002 | 0x004 | 0x020 | 0x040 | 0x100
        );
        assert_eq!(uart_tiocm_from_regs(0x00, 0x00), 0);
        // All four modem inputs live: RI joins the set.
        assert_eq!(
            uart_tiocm_from_regs(0x03, 0xf0),
            0x002 | 0x004 | 0x020 | 0x040 | 0x080 | 0x100
        );
    }
}
