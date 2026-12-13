//! C ABI for `wrappers.c`: drop-in replacements with the original names and signatures, generated
//! by rust-anything from `rust-anything.json`. All of the crate's `unsafe` code lives in this file.

pub mod port;

/// `uint64_t wrap_vsprintf_seq(uint64_t seed, int64_t bsz_i, int64_t nops_i)` (`wrappers.c:678`).
#[cfg(not(feature = "shadow"))]
// SAFETY: exported under the C name it replaces: link it instead of the original object.
#[unsafe(no_mangle)]
pub extern "C" fn wrap_vsprintf_seq(seed: u64, bsz_i: i64, nops_i: i64) -> u64 {
    port::wrap_vsprintf_seq(seed, bsz_i, nops_i)
}

/// `wrap_vsprintf_seq` as `rust_anything_wrap_vsprintf_seq`, for shadow builds beside the original.
// SAFETY: a name no C code defines.
#[unsafe(no_mangle)]
pub extern "C" fn rust_anything_wrap_vsprintf_seq(seed: u64, bsz_i: i64, nops_i: i64) -> u64 {
    port::wrap_vsprintf_seq(seed, bsz_i, nops_i)
}

/// `uint64_t wrap_vsprintf_fmt(uint64_t seed, int64_t bsz_i)` (`wrappers.c:795`).
#[cfg(not(feature = "shadow"))]
// SAFETY: exported under the C name it replaces: link it instead of the original object.
#[unsafe(no_mangle)]
pub extern "C" fn wrap_vsprintf_fmt(seed: u64, bsz_i: i64) -> u64 {
    port::wrap_vsprintf_fmt(seed, bsz_i)
}

/// `wrap_vsprintf_fmt` as `rust_anything_wrap_vsprintf_fmt`, for shadow builds beside the original.
// SAFETY: a name no C code defines.
#[unsafe(no_mangle)]
pub extern "C" fn rust_anything_wrap_vsprintf_fmt(seed: u64, bsz_i: i64) -> u64 {
    port::wrap_vsprintf_fmt(seed, bsz_i)
}

/// `uint64_t wrap_vsprintf_strtox(uint64_t seed, int64_t bsz_i)` (`wrappers.c:816`).
#[cfg(not(feature = "shadow"))]
// SAFETY: exported under the C name it replaces: link it instead of the original object.
#[unsafe(no_mangle)]
pub extern "C" fn wrap_vsprintf_strtox(seed: u64, bsz_i: i64) -> u64 {
    port::wrap_vsprintf_strtox(seed, bsz_i)
}

/// `wrap_vsprintf_strtox` as `rust_anything_wrap_vsprintf_strtox`, for shadow builds beside the original.
// SAFETY: a name no C code defines.
#[unsafe(no_mangle)]
pub extern "C" fn rust_anything_wrap_vsprintf_strtox(seed: u64, bsz_i: i64) -> u64 {
    port::wrap_vsprintf_strtox(seed, bsz_i)
}
