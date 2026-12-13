//! C ABI for `wrappers.c`: drop-in replacements with the original names and signatures, generated
//! by rust-anything from `rust-anything.json`. All of the crate's `unsafe` code lives in this file.

pub mod port;

/// `uint64_t wrap_mig_affine(uint64_t mask, uint64_t cpu)` (`wrappers.c:17`).
#[cfg(not(feature = "shadow"))]
// SAFETY: exported under the C name it replaces: link it instead of the original object.
#[unsafe(no_mangle)]
pub extern "C" fn wrap_mig_affine(mask: u64, cpu: u64) -> u64 {
    port::wrap_mig_affine(mask, cpu)
}

/// `wrap_mig_affine` as `rust_anything_wrap_mig_affine`, for shadow builds beside the original.
// SAFETY: a name no C code defines.
#[unsafe(no_mangle)]
pub extern "C" fn rust_anything_wrap_mig_affine(mask: u64, cpu: u64) -> u64 {
    port::wrap_mig_affine(mask, cpu)
}

/// `uint64_t wrap_mig_tick(uint64_t mask, uint64_t cpu, uint64_t runnable, uint64_t local_pick)` (`wrappers.c:22`).
#[cfg(not(feature = "shadow"))]
// SAFETY: exported under the C name it replaces: link it instead of the original object.
#[unsafe(no_mangle)]
pub extern "C" fn wrap_mig_tick(mask: u64, cpu: u64, runnable: u64, local_pick: u64) -> u64 {
    port::wrap_mig_tick(mask, cpu, runnable, local_pick)
}

/// `wrap_mig_tick` as `rust_anything_wrap_mig_tick`, for shadow builds beside the original.
// SAFETY: a name no C code defines.
#[unsafe(no_mangle)]
pub extern "C" fn rust_anything_wrap_mig_tick(
    mask: u64,
    cpu: u64,
    runnable: u64,
    local_pick: u64,
) -> u64 {
    port::wrap_mig_tick(mask, cpu, runnable, local_pick)
}

/// `uint64_t wrap_mig_kick(uint64_t new_mask, int64_t running_cpu)` (`wrappers.c:32`).
#[cfg(not(feature = "shadow"))]
// SAFETY: exported under the C name it replaces: link it instead of the original object.
#[unsafe(no_mangle)]
pub extern "C" fn wrap_mig_kick(new_mask: u64, running_cpu: i64) -> u64 {
    port::wrap_mig_kick(new_mask, running_cpu)
}

/// `wrap_mig_kick` as `rust_anything_wrap_mig_kick`, for shadow builds beside the original.
// SAFETY: a name no C code defines.
#[unsafe(no_mangle)]
pub extern "C" fn rust_anything_wrap_mig_kick(new_mask: u64, running_cpu: i64) -> u64 {
    port::wrap_mig_kick(new_mask, running_cpu)
}
