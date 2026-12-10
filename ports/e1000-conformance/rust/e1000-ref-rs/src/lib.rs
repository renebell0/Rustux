//! C ABI for `e1000_ref.c`: drop-in replacements with the original names and signatures, generated
//! by rust-anything from `rust-anything.json`. All of the crate's `unsafe` code lives in this file.

pub mod port;

/// `int64_t e1000_rctl(void)` (`e1000_ref.c:16`).
#[cfg(not(feature = "shadow"))]
// SAFETY: exported under the C name it replaces: link it instead of the original object.
#[unsafe(no_mangle)]
pub extern "C" fn e1000_rctl() -> i64 {
    port::e1000_rctl()
}

/// `e1000_rctl` as `rust_anything_e1000_rctl`, for shadow builds beside the original.
// SAFETY: a name no C code defines.
#[unsafe(no_mangle)]
pub extern "C" fn rust_anything_e1000_rctl() -> i64 {
    port::e1000_rctl()
}

/// `int64_t e1000_tctl(void)` (`e1000_ref.c:21`).
#[cfg(not(feature = "shadow"))]
// SAFETY: exported under the C name it replaces: link it instead of the original object.
#[unsafe(no_mangle)]
pub extern "C" fn e1000_tctl() -> i64 {
    port::e1000_tctl()
}

/// `e1000_tctl` as `rust_anything_e1000_tctl`, for shadow builds beside the original.
// SAFETY: a name no C code defines.
#[unsafe(no_mangle)]
pub extern "C" fn rust_anything_e1000_tctl() -> i64 {
    port::e1000_tctl()
}

/// `int64_t e1000_tipg(void)` (`e1000_ref.c:26`).
#[cfg(not(feature = "shadow"))]
// SAFETY: exported under the C name it replaces: link it instead of the original object.
#[unsafe(no_mangle)]
pub extern "C" fn e1000_tipg() -> i64 {
    port::e1000_tipg()
}

/// `e1000_tipg` as `rust_anything_e1000_tipg`, for shadow builds beside the original.
// SAFETY: a name no C code defines.
#[unsafe(no_mangle)]
pub extern "C" fn rust_anything_e1000_tipg() -> i64 {
    port::e1000_tipg()
}

/// `int64_t e1000_tx_cmd(void)` (`e1000_ref.c:31`).
#[cfg(not(feature = "shadow"))]
// SAFETY: exported under the C name it replaces: link it instead of the original object.
#[unsafe(no_mangle)]
pub extern "C" fn e1000_tx_cmd() -> i64 {
    port::e1000_tx_cmd()
}

/// `e1000_tx_cmd` as `rust_anything_e1000_tx_cmd`, for shadow builds beside the original.
// SAFETY: a name no C code defines.
#[unsafe(no_mangle)]
pub extern "C" fn rust_anything_e1000_tx_cmd() -> i64 {
    port::e1000_tx_cmd()
}

/// `int64_t e1000_ivar(int64_t rx_vec, int64_t other_vec)` (`e1000_ref.c:38`).
#[cfg(not(feature = "shadow"))]
// SAFETY: exported under the C name it replaces: link it instead of the original object.
#[unsafe(no_mangle)]
pub extern "C" fn e1000_ivar(rx_vec: i64, other_vec: i64) -> i64 {
    port::e1000_ivar(rx_vec, other_vec)
}

/// `e1000_ivar` as `rust_anything_e1000_ivar`, for shadow builds beside the original.
// SAFETY: a name no C code defines.
#[unsafe(no_mangle)]
pub extern "C" fn rust_anything_e1000_ivar(rx_vec: i64, other_vec: i64) -> i64 {
    port::e1000_ivar(rx_vec, other_vec)
}

/// `int64_t e1000_msix_addr_lo(int64_t dest)` (`e1000_ref.c:44`).
#[cfg(not(feature = "shadow"))]
// SAFETY: exported under the C name it replaces: link it instead of the original object.
#[unsafe(no_mangle)]
pub extern "C" fn e1000_msix_addr_lo(dest: i64) -> i64 {
    port::e1000_msix_addr_lo(dest)
}

/// `e1000_msix_addr_lo` as `rust_anything_e1000_msix_addr_lo`, for shadow builds beside the original.
// SAFETY: a name no C code defines.
#[unsafe(no_mangle)]
pub extern "C" fn rust_anything_e1000_msix_addr_lo(dest: i64) -> i64 {
    port::e1000_msix_addr_lo(dest)
}

/// `int64_t e1000_msix_data(int64_t vec)` (`e1000_ref.c:49`).
#[cfg(not(feature = "shadow"))]
// SAFETY: exported under the C name it replaces: link it instead of the original object.
#[unsafe(no_mangle)]
pub extern "C" fn e1000_msix_data(vec: i64) -> i64 {
    port::e1000_msix_data(vec)
}

/// `e1000_msix_data` as `rust_anything_e1000_msix_data`, for shadow builds beside the original.
// SAFETY: a name no C code defines.
#[unsafe(no_mangle)]
pub extern "C" fn rust_anything_e1000_msix_data(vec: i64) -> i64 {
    port::e1000_msix_data(vec)
}

/// `int64_t e1000_rx_ok(int64_t sta, int64_t len)` (`e1000_ref.c:55`).
#[cfg(not(feature = "shadow"))]
// SAFETY: exported under the C name it replaces: link it instead of the original object.
#[unsafe(no_mangle)]
pub extern "C" fn e1000_rx_ok(sta: i64, len: i64) -> i64 {
    port::e1000_rx_ok(sta, len)
}

/// `e1000_rx_ok` as `rust_anything_e1000_rx_ok`, for shadow builds beside the original.
// SAFETY: a name no C code defines.
#[unsafe(no_mangle)]
pub extern "C" fn rust_anything_e1000_rx_ok(sta: i64, len: i64) -> i64 {
    port::e1000_rx_ok(sta, len)
}

/// `int64_t e1000_ring_next(int64_t tail, int64_t n)` (`e1000_ref.c:60`).
#[cfg(not(feature = "shadow"))]
// SAFETY: exported under the C name it replaces: link it instead of the original object.
#[unsafe(no_mangle)]
pub extern "C" fn e1000_ring_next(tail: i64, n: i64) -> i64 {
    port::e1000_ring_next(tail, n)
}

/// `e1000_ring_next` as `rust_anything_e1000_ring_next`, for shadow builds beside the original.
// SAFETY: a name no C code defines.
#[unsafe(no_mangle)]
pub extern "C" fn rust_anything_e1000_ring_next(tail: i64, n: i64) -> i64 {
    port::e1000_ring_next(tail, n)
}
