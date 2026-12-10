//! C ABI for `wrappers.c`: drop-in replacements with the original names and signatures, generated
//! by rust-anything from `rust-anything.json`. All of the crate's `unsafe` code lives in this file.

pub mod port;

/// `uint64_t wrap_shash_desc(uint64_t alg, int64_t mode)` (`wrappers.c:237`).
#[cfg(not(feature = "shadow"))]
// SAFETY: exported under the C name it replaces: link it instead of the original object.
#[unsafe(no_mangle)]
pub extern "C" fn wrap_shash_desc(alg: u64, mode: i64) -> u64 {
    port::wrap_shash_desc(alg, mode)
}

/// `wrap_shash_desc` as `rust_anything_wrap_shash_desc`, for shadow builds beside the original.
// SAFETY: a name no C code defines.
#[unsafe(no_mangle)]
pub extern "C" fn rust_anything_wrap_shash_desc(alg: u64, mode: i64) -> u64 {
    port::wrap_shash_desc(alg, mode)
}

/// `uint64_t wrap_shash_stream(uint64_t alg, uint64_t seed, int64_t len, int64_t chunk, int64_t mode)` (`wrappers.c:277`).
#[cfg(not(feature = "shadow"))]
// SAFETY: exported under the C name it replaces: link it instead of the original object.
#[unsafe(no_mangle)]
pub extern "C" fn wrap_shash_stream(alg: u64, seed: u64, len: i64, chunk: i64, mode: i64) -> u64 {
    port::wrap_shash_stream(alg, seed, len, chunk, mode)
}

/// `wrap_shash_stream` as `rust_anything_wrap_shash_stream`, for shadow builds beside the original.
// SAFETY: a name no C code defines.
#[unsafe(no_mangle)]
pub extern "C" fn rust_anything_wrap_shash_stream(
    alg: u64,
    seed: u64,
    len: i64,
    chunk: i64,
    mode: i64,
) -> u64 {
    port::wrap_shash_stream(alg, seed, len, chunk, mode)
}

/// `uint64_t wrap_shash_digest(uint64_t alg, uint64_t seed, int64_t len, int64_t mode)` (`wrappers.c:307`).
#[cfg(not(feature = "shadow"))]
// SAFETY: exported under the C name it replaces: link it instead of the original object.
#[unsafe(no_mangle)]
pub extern "C" fn wrap_shash_digest(alg: u64, seed: u64, len: i64, mode: i64) -> u64 {
    port::wrap_shash_digest(alg, seed, len, mode)
}

/// `wrap_shash_digest` as `rust_anything_wrap_shash_digest`, for shadow builds beside the original.
// SAFETY: a name no C code defines.
#[unsafe(no_mangle)]
pub extern "C" fn rust_anything_wrap_shash_digest(alg: u64, seed: u64, len: i64, mode: i64) -> u64 {
    port::wrap_shash_digest(alg, seed, len, mode)
}

/// `uint64_t wrap_shash_export_import(uint64_t alg, uint64_t seed, int64_t len, int64_t mode)` (`wrappers.c:338`).
#[cfg(not(feature = "shadow"))]
// SAFETY: exported under the C name it replaces: link it instead of the original object.
#[unsafe(no_mangle)]
pub extern "C" fn wrap_shash_export_import(alg: u64, seed: u64, len: i64, mode: i64) -> u64 {
    port::wrap_shash_export_import(alg, seed, len, mode)
}

/// `wrap_shash_export_import` as `rust_anything_wrap_shash_export_import`, for shadow builds beside the original.
// SAFETY: a name no C code defines.
#[unsafe(no_mangle)]
pub extern "C" fn rust_anything_wrap_shash_export_import(
    alg: u64,
    seed: u64,
    len: i64,
    mode: i64,
) -> u64 {
    port::wrap_shash_export_import(alg, seed, len, mode)
}

/// `uint64_t wrap_shash_hmac(uint64_t kseed, int64_t klen, uint64_t seed, int64_t len, int64_t chunk, int64_t mode)` (`wrappers.c:405`).
#[cfg(not(feature = "shadow"))]
// SAFETY: exported under the C name it replaces: link it instead of the original object.
#[unsafe(no_mangle)]
pub extern "C" fn wrap_shash_hmac(
    kseed: u64,
    klen: i64,
    seed: u64,
    len: i64,
    chunk: i64,
    mode: i64,
) -> u64 {
    port::wrap_shash_hmac(kseed, klen, seed, len, chunk, mode)
}

/// `wrap_shash_hmac` as `rust_anything_wrap_shash_hmac`, for shadow builds beside the original.
// SAFETY: a name no C code defines.
#[unsafe(no_mangle)]
pub extern "C" fn rust_anything_wrap_shash_hmac(
    kseed: u64,
    klen: i64,
    seed: u64,
    len: i64,
    chunk: i64,
    mode: i64,
) -> u64 {
    port::wrap_shash_hmac(kseed, klen, seed, len, chunk, mode)
}

/// `uint64_t wrap_shash_zero_hashes(uint64_t mode)` (`wrappers.c:488`).
#[cfg(not(feature = "shadow"))]
// SAFETY: exported under the C name it replaces: link it instead of the original object.
#[unsafe(no_mangle)]
pub extern "C" fn wrap_shash_zero_hashes(mode: u64) -> u64 {
    port::wrap_shash_zero_hashes(mode)
}

/// `wrap_shash_zero_hashes` as `rust_anything_wrap_shash_zero_hashes`, for shadow builds beside the original.
// SAFETY: a name no C code defines.
#[unsafe(no_mangle)]
pub extern "C" fn rust_anything_wrap_shash_zero_hashes(mode: u64) -> u64 {
    port::wrap_shash_zero_hashes(mode)
}
