//! C ABI for `uart16550.c`: drop-in replacements with the original names and signatures, generated
//! by rust-anything from `rust-anything.json`. All of the crate's `unsafe` code lives in this file.

pub mod port;

/// `uint32_t uart_divisor(uint32_t baud)` (`uart16550.c:19`).
#[cfg(not(feature = "shadow"))]
// SAFETY: exported under the C name it replaces: link it instead of the original object.
#[unsafe(no_mangle)]
pub extern "C" fn uart_divisor(baud: u32) -> u32 {
    port::uart_divisor(baud)
}

/// `uart_divisor` as `rust_anything_uart_divisor`, for shadow builds beside the original.
// SAFETY: a name no C code defines.
#[unsafe(no_mangle)]
pub extern "C" fn rust_anything_uart_divisor(baud: u32) -> u32 {
    port::uart_divisor(baud)
}

/// `int32_t uart_baud_from_cflag(uint32_t cflag)` (`uart16550.c:31`).
#[cfg(not(feature = "shadow"))]
// SAFETY: exported under the C name it replaces: link it instead of the original object.
#[unsafe(no_mangle)]
pub extern "C" fn uart_baud_from_cflag(cflag: u32) -> i32 {
    port::uart_baud_from_cflag(cflag)
}

/// `uart_baud_from_cflag` as `rust_anything_uart_baud_from_cflag`, for shadow builds beside the original.
// SAFETY: a name no C code defines.
#[unsafe(no_mangle)]
pub extern "C" fn rust_anything_uart_baud_from_cflag(cflag: u32) -> i32 {
    port::uart_baud_from_cflag(cflag)
}

/// `uint32_t uart_iir_decode(uint8_t iir)` (`uart16550.c:103`).
#[cfg(not(feature = "shadow"))]
// SAFETY: exported under the C name it replaces: link it instead of the original object.
#[unsafe(no_mangle)]
pub extern "C" fn uart_iir_decode(iir: u8) -> u32 {
    port::uart_iir_decode(iir)
}

/// `uart_iir_decode` as `rust_anything_uart_iir_decode`, for shadow builds beside the original.
// SAFETY: a name no C code defines.
#[unsafe(no_mangle)]
pub extern "C" fn rust_anything_uart_iir_decode(iir: u8) -> u32 {
    port::uart_iir_decode(iir)
}

/// `uint8_t uart_lcr_build(uint32_t data_bits, uint32_t parity, uint32_t stop_bits)` (`uart16550.c:121`).
#[cfg(not(feature = "shadow"))]
// SAFETY: exported under the C name it replaces: link it instead of the original object.
#[unsafe(no_mangle)]
pub extern "C" fn uart_lcr_build(data_bits: u32, parity: u32, stop_bits: u32) -> u8 {
    port::uart_lcr_build(data_bits, parity, stop_bits)
}

/// `uart_lcr_build` as `rust_anything_uart_lcr_build`, for shadow builds beside the original.
// SAFETY: a name no C code defines.
#[unsafe(no_mangle)]
pub extern "C" fn rust_anything_uart_lcr_build(data_bits: u32, parity: u32, stop_bits: u32) -> u8 {
    port::uart_lcr_build(data_bits, parity, stop_bits)
}

/// `uint32_t uart_tiocm_from_regs(uint8_t mcr, uint8_t msr)` (`uart16550.c:151`).
#[cfg(not(feature = "shadow"))]
// SAFETY: exported under the C name it replaces: link it instead of the original object.
#[unsafe(no_mangle)]
pub extern "C" fn uart_tiocm_from_regs(mcr: u8, msr: u8) -> u32 {
    port::uart_tiocm_from_regs(mcr, msr)
}

/// `uart_tiocm_from_regs` as `rust_anything_uart_tiocm_from_regs`, for shadow builds beside the original.
// SAFETY: a name no C code defines.
#[unsafe(no_mangle)]
pub extern "C" fn rust_anything_uart_tiocm_from_regs(mcr: u8, msr: u8) -> u32 {
    port::uart_tiocm_from_regs(mcr, msr)
}
