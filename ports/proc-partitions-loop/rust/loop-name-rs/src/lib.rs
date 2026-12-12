//! C ABI for `wrappers.c`: drop-in replacements with the original names and signatures, generated
//! by rust-anything from `rust-anything.json`. All of the crate's `unsafe` code lives in this file.

pub mod port;

/// `uint64_t wrap_loop_name(int64_t i)` (`wrappers.c:69`).
#[cfg(not(feature = "shadow"))]
// SAFETY: exported under the C name it replaces: link it instead of the original object.
#[unsafe(no_mangle)]
pub extern "C" fn wrap_loop_name(i: i64) -> u64 {
    port::wrap_loop_name(i)
}

/// `wrap_loop_name` as `rust_anything_wrap_loop_name`, for shadow builds beside the original.
// SAFETY: a name no C code defines.
#[unsafe(no_mangle)]
pub extern "C" fn rust_anything_wrap_loop_name(i: i64) -> u64 {
    port::wrap_loop_name(i)
}

/// `uint64_t wrap_part_row(int64_t i, uint64_t sectors)` (`wrappers.c:80`).
#[cfg(not(feature = "shadow"))]
// SAFETY: exported under the C name it replaces: link it instead of the original object.
#[unsafe(no_mangle)]
pub extern "C" fn wrap_part_row(i: i64, sectors: u64) -> u64 {
    port::wrap_part_row(i, sectors)
}

/// `wrap_part_row` as `rust_anything_wrap_part_row`, for shadow builds beside the original.
// SAFETY: a name no C code defines.
#[unsafe(no_mangle)]
pub extern "C" fn rust_anything_wrap_part_row(i: i64, sectors: u64) -> u64 {
    port::wrap_part_row(i, sectors)
}
