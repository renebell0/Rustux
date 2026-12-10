//! C ABI for `wrappers.c`: drop-in replacements with the original names and signatures, generated
//! by rust-anything from `rust-anything.json`. All of the crate's `unsafe` code lives in this file.

pub mod port;

/// `uint64_t wrap_snd_refine(uint64_t seed, int64_t caps_i, int64_t req_i)` (`wrappers.c:1067`).
#[cfg(not(feature = "shadow"))]
// SAFETY: exported under the C name it replaces: link it instead of the original object.
#[unsafe(no_mangle)]
pub extern "C" fn wrap_snd_refine(seed: u64, caps_i: i64, req_i: i64) -> u64 {
    port::wrap_snd_refine(seed, caps_i, req_i)
}

/// `wrap_snd_refine` as `rust_anything_wrap_snd_refine`, for shadow builds beside the original.
// SAFETY: a name no C code defines.
#[unsafe(no_mangle)]
pub extern "C" fn rust_anything_wrap_snd_refine(seed: u64, caps_i: i64, req_i: i64) -> u64 {
    port::wrap_snd_refine(seed, caps_i, req_i)
}

/// `uint64_t wrap_snd_runtime(uint64_t seed, int64_t caps_i, int64_t req_i, int64_t stream_i)` (`wrappers.c:1083`).
#[cfg(not(feature = "shadow"))]
// SAFETY: exported under the C name it replaces: link it instead of the original object.
#[unsafe(no_mangle)]
pub extern "C" fn wrap_snd_runtime(seed: u64, caps_i: i64, req_i: i64, stream_i: i64) -> u64 {
    port::wrap_snd_runtime(seed, caps_i, req_i, stream_i)
}

/// `wrap_snd_runtime` as `rust_anything_wrap_snd_runtime`, for shadow builds beside the original.
// SAFETY: a name no C code defines.
#[unsafe(no_mangle)]
pub extern "C" fn rust_anything_wrap_snd_runtime(
    seed: u64,
    caps_i: i64,
    req_i: i64,
    stream_i: i64,
) -> u64 {
    port::wrap_snd_runtime(seed, caps_i, req_i, stream_i)
}
