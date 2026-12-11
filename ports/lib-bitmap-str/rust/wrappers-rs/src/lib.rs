//! C ABI for `wrappers.c`: drop-in replacements with the original names and signatures, generated
//! by rust-anything from `rust-anything.json`. All of the crate's `unsafe` code lives in this file.

pub mod port;

/// `uint64_t wrap_bitmap_parse(uint64_t seed, int64_t nbits_sel, int64_t buflen_sel)` (`wrappers.c:315`).
#[cfg(not(feature = "shadow"))]
// SAFETY: exported under the C name it replaces: link it instead of the original object.
#[unsafe(no_mangle)]
pub extern "C" fn wrap_bitmap_parse(seed: u64, nbits_sel: i64, buflen_sel: i64) -> u64 {
    port::wrap_bitmap_parse(seed, nbits_sel, buflen_sel)
}

/// `wrap_bitmap_parse` as `rust_anything_wrap_bitmap_parse`, for shadow builds beside the original.
// SAFETY: a name no C code defines.
#[unsafe(no_mangle)]
pub extern "C" fn rust_anything_wrap_bitmap_parse(
    seed: u64,
    nbits_sel: i64,
    buflen_sel: i64,
) -> u64 {
    port::wrap_bitmap_parse(seed, nbits_sel, buflen_sel)
}

/// `uint64_t wrap_bitmap_parselist(uint64_t seed, int64_t nbits_sel)` (`wrappers.c:327`).
#[cfg(not(feature = "shadow"))]
// SAFETY: exported under the C name it replaces: link it instead of the original object.
#[unsafe(no_mangle)]
pub extern "C" fn wrap_bitmap_parselist(seed: u64, nbits_sel: i64) -> u64 {
    port::wrap_bitmap_parselist(seed, nbits_sel)
}

/// `wrap_bitmap_parselist` as `rust_anything_wrap_bitmap_parselist`, for shadow builds beside the original.
// SAFETY: a name no C code defines.
#[unsafe(no_mangle)]
pub extern "C" fn rust_anything_wrap_bitmap_parselist(seed: u64, nbits_sel: i64) -> u64 {
    port::wrap_bitmap_parselist(seed, nbits_sel)
}

/// `uint64_t wrap_bitmap_parse_user(uint64_t seed, int64_t nbits_sel, int64_t ulen_sel)` (`wrappers.c:339`).
#[cfg(not(feature = "shadow"))]
// SAFETY: exported under the C name it replaces: link it instead of the original object.
#[unsafe(no_mangle)]
pub extern "C" fn wrap_bitmap_parse_user(seed: u64, nbits_sel: i64, ulen_sel: i64) -> u64 {
    port::wrap_bitmap_parse_user(seed, nbits_sel, ulen_sel)
}

/// `wrap_bitmap_parse_user` as `rust_anything_wrap_bitmap_parse_user`, for shadow builds beside the original.
// SAFETY: a name no C code defines.
#[unsafe(no_mangle)]
pub extern "C" fn rust_anything_wrap_bitmap_parse_user(
    seed: u64,
    nbits_sel: i64,
    ulen_sel: i64,
) -> u64 {
    port::wrap_bitmap_parse_user(seed, nbits_sel, ulen_sel)
}

/// `uint64_t wrap_bitmap_parselist_user(uint64_t seed, int64_t nbits_sel, int64_t ulen_sel)` (`wrappers.c:351`).
#[cfg(not(feature = "shadow"))]
// SAFETY: exported under the C name it replaces: link it instead of the original object.
#[unsafe(no_mangle)]
pub extern "C" fn wrap_bitmap_parselist_user(seed: u64, nbits_sel: i64, ulen_sel: i64) -> u64 {
    port::wrap_bitmap_parselist_user(seed, nbits_sel, ulen_sel)
}

/// `wrap_bitmap_parselist_user` as `rust_anything_wrap_bitmap_parselist_user`, for shadow builds beside the original.
// SAFETY: a name no C code defines.
#[unsafe(no_mangle)]
pub extern "C" fn rust_anything_wrap_bitmap_parselist_user(
    seed: u64,
    nbits_sel: i64,
    ulen_sel: i64,
) -> u64 {
    port::wrap_bitmap_parselist_user(seed, nbits_sel, ulen_sel)
}

/// `uint64_t wrap_bitmap_print_bitmask_to_buf(uint64_t seed, int64_t nbits_sel, int64_t off_sel, int64_t count_sel)` (`wrappers.c:363`).
#[cfg(not(feature = "shadow"))]
// SAFETY: exported under the C name it replaces: link it instead of the original object.
#[unsafe(no_mangle)]
pub extern "C" fn wrap_bitmap_print_bitmask_to_buf(
    seed: u64,
    nbits_sel: i64,
    off_sel: i64,
    count_sel: i64,
) -> u64 {
    port::wrap_bitmap_print_bitmask_to_buf(seed, nbits_sel, off_sel, count_sel)
}

/// `wrap_bitmap_print_bitmask_to_buf` as `rust_anything_wrap_bitmap_print_bitmask_to_buf`, for shadow builds beside the original.
// SAFETY: a name no C code defines.
#[unsafe(no_mangle)]
pub extern "C" fn rust_anything_wrap_bitmap_print_bitmask_to_buf(
    seed: u64,
    nbits_sel: i64,
    off_sel: i64,
    count_sel: i64,
) -> u64 {
    port::wrap_bitmap_print_bitmask_to_buf(seed, nbits_sel, off_sel, count_sel)
}

/// `uint64_t wrap_bitmap_print_list_to_buf(uint64_t seed, int64_t nbits_sel, int64_t off_sel, int64_t count_sel)` (`wrappers.c:378`).
#[cfg(not(feature = "shadow"))]
// SAFETY: exported under the C name it replaces: link it instead of the original object.
#[unsafe(no_mangle)]
pub extern "C" fn wrap_bitmap_print_list_to_buf(
    seed: u64,
    nbits_sel: i64,
    off_sel: i64,
    count_sel: i64,
) -> u64 {
    port::wrap_bitmap_print_list_to_buf(seed, nbits_sel, off_sel, count_sel)
}

/// `wrap_bitmap_print_list_to_buf` as `rust_anything_wrap_bitmap_print_list_to_buf`, for shadow builds beside the original.
// SAFETY: a name no C code defines.
#[unsafe(no_mangle)]
pub extern "C" fn rust_anything_wrap_bitmap_print_list_to_buf(
    seed: u64,
    nbits_sel: i64,
    off_sel: i64,
    count_sel: i64,
) -> u64 {
    port::wrap_bitmap_print_list_to_buf(seed, nbits_sel, off_sel, count_sel)
}
