//! C ABI for `uidmap.c`: drop-in replacements with the original names and signatures, generated
//! by rust-anything from `rust-anything.json`. All of the crate's `unsafe` code lives in this file.

pub mod port;

/// `int64_t wrap_parse_digest(uint64_t seed, int64_t len, int64_t mode)` (`uidmap.c:187`).
#[cfg(not(feature = "shadow"))]
// SAFETY: exported under the C name it replaces: link it instead of the original object.
#[unsafe(no_mangle)]
pub extern "C" fn wrap_parse_digest(seed: u64, len: i64, mode: i64) -> i64 {
    port::wrap_parse_digest(seed, len, mode)
}

/// `wrap_parse_digest` as `rust_anything_wrap_parse_digest`, for shadow builds beside the original.
// SAFETY: a name no C code defines.
#[unsafe(no_mangle)]
pub extern "C" fn rust_anything_wrap_parse_digest(seed: u64, len: i64, mode: i64) -> i64 {
    port::wrap_parse_digest(seed, len, mode)
}

/// `int64_t wrap_map_id(uint64_t id, uint64_t first, uint64_t lower, uint64_t count)` (`uidmap.c:222`).
#[cfg(not(feature = "shadow"))]
// SAFETY: exported under the C name it replaces: link it instead of the original object.
#[unsafe(no_mangle)]
pub extern "C" fn wrap_map_id(id: u64, first: u64, lower: u64, count: u64) -> i64 {
    port::wrap_map_id(id, first, lower, count)
}

/// `wrap_map_id` as `rust_anything_wrap_map_id`, for shadow builds beside the original.
// SAFETY: a name no C code defines.
#[unsafe(no_mangle)]
pub extern "C" fn rust_anything_wrap_map_id(id: u64, first: u64, lower: u64, count: u64) -> i64 {
    port::wrap_map_id(id, first, lower, count)
}

/// `int64_t wrap_unmap_id(uint64_t id, uint64_t first, uint64_t lower, uint64_t count)` (`uidmap.c:228`).
#[cfg(not(feature = "shadow"))]
// SAFETY: exported under the C name it replaces: link it instead of the original object.
#[unsafe(no_mangle)]
pub extern "C" fn wrap_unmap_id(id: u64, first: u64, lower: u64, count: u64) -> i64 {
    port::wrap_unmap_id(id, first, lower, count)
}

/// `wrap_unmap_id` as `rust_anything_wrap_unmap_id`, for shadow builds beside the original.
// SAFETY: a name no C code defines.
#[unsafe(no_mangle)]
pub extern "C" fn rust_anything_wrap_unmap_id(id: u64, first: u64, lower: u64, count: u64) -> i64 {
    port::wrap_unmap_id(id, first, lower, count)
}

/// `int64_t wrap_write_ok(uint64_t first, uint64_t lower, uint64_t count, uint64_t plower, uint64_t pcount, int64_t privileged, int64_t already_written, int64_t is_gid, int64_t setgroups_deny, uint64_t own_id)` (`uidmap.c:236`).
#[cfg(not(feature = "shadow"))]
// SAFETY: exported under the C name it replaces: link it instead of the original object.
#[unsafe(no_mangle)]
pub extern "C" fn wrap_write_ok(
    first: u64,
    lower: u64,
    count: u64,
    plower: u64,
    pcount: u64,
    privileged: i64,
    already_written: i64,
    is_gid: i64,
    setgroups_deny: i64,
    own_id: u64,
) -> i64 {
    port::wrap_write_ok(
        first,
        lower,
        count,
        plower,
        pcount,
        privileged,
        already_written,
        is_gid,
        setgroups_deny,
        own_id,
    )
}

/// `wrap_write_ok` as `rust_anything_wrap_write_ok`, for shadow builds beside the original.
// SAFETY: a name no C code defines.
#[unsafe(no_mangle)]
pub extern "C" fn rust_anything_wrap_write_ok(
    first: u64,
    lower: u64,
    count: u64,
    plower: u64,
    pcount: u64,
    privileged: i64,
    already_written: i64,
    is_gid: i64,
    setgroups_deny: i64,
    own_id: u64,
) -> i64 {
    port::wrap_write_ok(
        first,
        lower,
        count,
        plower,
        pcount,
        privileged,
        already_written,
        is_gid,
        setgroups_deny,
        own_id,
    )
}
