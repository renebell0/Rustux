//! C ABI for `wrappers.c`: drop-in replacements with the original names and signatures, generated
//! by rust-anything from `rust-anything.json`. All of the crate's `unsafe` code lives in this file.

pub mod port;

/// `uint64_t wrap_vgpu_seq(int64_t seed, int64_t nops_i, int64_t seed2)` (`wrappers.c:289`).
#[cfg(not(feature = "shadow"))]
// SAFETY: exported under the C name it replaces: link it instead of the original object.
#[unsafe(no_mangle)]
pub extern "C" fn wrap_vgpu_seq(seed: i64, nops_i: i64, seed2: i64) -> u64 {
    port::wrap_vgpu_seq(seed, nops_i, seed2)
}

/// `wrap_vgpu_seq` as `rust_anything_wrap_vgpu_seq`, for shadow builds beside the original.
// SAFETY: a name no C code defines.
#[unsafe(no_mangle)]
pub extern "C" fn rust_anything_wrap_vgpu_seq(seed: i64, nops_i: i64, seed2: i64) -> u64 {
    port::wrap_vgpu_seq(seed, nops_i, seed2)
}

/// `uint64_t wrap_drm_auth_seq(int64_t seed, int64_t nops_i, int64_t seed2)` (run-661).
#[cfg(not(feature = "shadow"))]
// SAFETY: exported under the C name it replaces.
#[unsafe(no_mangle)]
pub extern "C" fn wrap_drm_auth_seq(seed: i64, nops_i: i64, seed2: i64) -> u64 {
    port::wrap_drm_auth_seq(seed, nops_i, seed2)
}

/// `wrap_drm_auth_seq` as `rust_anything_wrap_drm_auth_seq`, for shadow builds.
// SAFETY: a name no C code defines.
#[unsafe(no_mangle)]
pub extern "C" fn rust_anything_wrap_drm_auth_seq(seed: i64, nops_i: i64, seed2: i64) -> u64 {
    port::wrap_drm_auth_seq(seed, nops_i, seed2)
}

/// `uint64_t wrap_prime_seq(int64_t seed, int64_t nops_i, int64_t seed2)` (run-677).
#[cfg(not(feature = "shadow"))]
// SAFETY: exported under the C name it replaces.
#[unsafe(no_mangle)]
pub extern "C" fn wrap_prime_seq(seed: i64, nops_i: i64, seed2: i64) -> u64 {
    port::wrap_prime_seq(seed, nops_i, seed2)
}

/// `wrap_prime_seq` as `rust_anything_wrap_prime_seq`, for shadow builds.
// SAFETY: a name no C code defines.
#[unsafe(no_mangle)]
pub extern "C" fn rust_anything_wrap_prime_seq(seed: i64, nops_i: i64, seed2: i64) -> u64 {
    port::wrap_prime_seq(seed, nops_i, seed2)
}
