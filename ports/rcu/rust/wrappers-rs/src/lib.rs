//! C ABI for `wrappers.c`: drop-in replacements with the original names and signatures, generated
//! by rust-anything from `rust-anything.json`. All of the crate's `unsafe` code lives in this file.

pub mod port;

/// `uint64_t wrap_rcu_run(uint64_t seed, int64_t nops_i, int64_t seed2)` (`wrappers.c:64`).
#[cfg(not(feature = "shadow"))]
// SAFETY: exported under the C name it replaces: link it instead of the original object.
#[unsafe(no_mangle)]
pub extern "C" fn wrap_rcu_run(seed: u64, nops_i: i64, seed2: i64) -> u64 {
    port::wrap_rcu_run(seed, nops_i, seed2)
}

/// `wrap_rcu_run` as `rust_anything_wrap_rcu_run`, for shadow builds beside the original.
// SAFETY: a name no C code defines.
#[unsafe(no_mangle)]
pub extern "C" fn rust_anything_wrap_rcu_run(seed: u64, nops_i: i64, seed2: i64) -> u64 {
    port::wrap_rcu_run(seed, nops_i, seed2)
}

/// `uint64_t wrap_rcu_scenario(uint64_t id, int64_t unused_a, int64_t unused_b)` (`wrappers.c:322`).
#[cfg(not(feature = "shadow"))]
// SAFETY: exported under the C name it replaces: link it instead of the original object.
#[unsafe(no_mangle)]
pub extern "C" fn wrap_rcu_scenario(id: u64, unused_a: i64, unused_b: i64) -> u64 {
    port::wrap_rcu_scenario(id, unused_a, unused_b)
}

/// `wrap_rcu_scenario` as `rust_anything_wrap_rcu_scenario`, for shadow builds beside the original.
// SAFETY: a name no C code defines.
#[unsafe(no_mangle)]
pub extern "C" fn rust_anything_wrap_rcu_scenario(id: u64, unused_a: i64, unused_b: i64) -> u64 {
    port::wrap_rcu_scenario(id, unused_a, unused_b)
}
