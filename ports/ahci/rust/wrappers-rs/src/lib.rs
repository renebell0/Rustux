//! C ABI for `wrappers.c`: drop-in replacements with the original names and signatures, generated
//! by rust-anything from `rust-anything.json`. All of the crate's `unsafe` code lives in this file.

pub mod port;

/// `uint64_t wrap_ahci_seq(int64_t seed, int64_t ncases_i, int64_t seed2)` (`wrappers.c:125`).
#[cfg(not(feature = "shadow"))]
// SAFETY: exported under the C name it replaces: link it instead of the original object.
#[unsafe(no_mangle)]
pub extern "C" fn wrap_ahci_seq(seed: i64, ncases_i: i64, seed2: i64) -> u64 {
    port::wrap_ahci_seq(seed, ncases_i, seed2)
}

/// `wrap_ahci_seq` as `rust_anything_wrap_ahci_seq`, for shadow builds beside the original.
// SAFETY: a name no C code defines.
#[unsafe(no_mangle)]
pub extern "C" fn rust_anything_wrap_ahci_seq(seed: i64, ncases_i: i64, seed2: i64) -> u64 {
    port::wrap_ahci_seq(seed, ncases_i, seed2)
}
