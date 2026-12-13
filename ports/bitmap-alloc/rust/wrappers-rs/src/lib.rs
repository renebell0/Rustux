//! C ABI for `wrappers.c`: drop-in replacements with the original names and signatures, generated
//! by rust-anything from `rust-anything.json`. All of the crate's `unsafe` code lives in this file.

pub mod port;

/// `uint64_t wrap_bitmap_alloc(int64_t a, uint64_t flags)` (`wrappers.c:109`).
#[cfg(not(feature = "shadow"))]
// SAFETY: exported under the C name it replaces: link it instead of the original object.
#[unsafe(no_mangle)]
pub extern "C" fn wrap_bitmap_alloc(a: i64, flags: u64) -> u64 {
    port::wrap_bitmap_alloc(a, flags)
}

/// `wrap_bitmap_alloc` as `rust_anything_wrap_bitmap_alloc`, for shadow builds beside the original.
// SAFETY: a name no C code defines.
#[unsafe(no_mangle)]
pub extern "C" fn rust_anything_wrap_bitmap_alloc(a: i64, flags: u64) -> u64 {
    port::wrap_bitmap_alloc(a, flags)
}

/// `uint64_t wrap_bitmap_zalloc(int64_t a, uint64_t flags)` (`wrappers.c:121`).
#[cfg(not(feature = "shadow"))]
// SAFETY: exported under the C name it replaces: link it instead of the original object.
#[unsafe(no_mangle)]
pub extern "C" fn wrap_bitmap_zalloc(a: i64, flags: u64) -> u64 {
    port::wrap_bitmap_zalloc(a, flags)
}

/// `wrap_bitmap_zalloc` as `rust_anything_wrap_bitmap_zalloc`, for shadow builds beside the original.
// SAFETY: a name no C code defines.
#[unsafe(no_mangle)]
pub extern "C" fn rust_anything_wrap_bitmap_zalloc(a: i64, flags: u64) -> u64 {
    port::wrap_bitmap_zalloc(a, flags)
}

/// `uint64_t wrap_bitmap_alloc_node(int64_t a, uint64_t flags, int64_t node)` (`wrappers.c:134`).
#[cfg(not(feature = "shadow"))]
// SAFETY: exported under the C name it replaces: link it instead of the original object.
#[unsafe(no_mangle)]
pub extern "C" fn wrap_bitmap_alloc_node(a: i64, flags: u64, node: i64) -> u64 {
    port::wrap_bitmap_alloc_node(a, flags, node)
}

/// `wrap_bitmap_alloc_node` as `rust_anything_wrap_bitmap_alloc_node`, for shadow builds beside the original.
// SAFETY: a name no C code defines.
#[unsafe(no_mangle)]
pub extern "C" fn rust_anything_wrap_bitmap_alloc_node(a: i64, flags: u64, node: i64) -> u64 {
    port::wrap_bitmap_alloc_node(a, flags, node)
}

/// `uint64_t wrap_bitmap_zalloc_node(int64_t a, uint64_t flags, int64_t node)` (`wrappers.c:148`).
#[cfg(not(feature = "shadow"))]
// SAFETY: exported under the C name it replaces: link it instead of the original object.
#[unsafe(no_mangle)]
pub extern "C" fn wrap_bitmap_zalloc_node(a: i64, flags: u64, node: i64) -> u64 {
    port::wrap_bitmap_zalloc_node(a, flags, node)
}

/// `wrap_bitmap_zalloc_node` as `rust_anything_wrap_bitmap_zalloc_node`, for shadow builds beside the original.
// SAFETY: a name no C code defines.
#[unsafe(no_mangle)]
pub extern "C" fn rust_anything_wrap_bitmap_zalloc_node(a: i64, flags: u64, node: i64) -> u64 {
    port::wrap_bitmap_zalloc_node(a, flags, node)
}

/// `uint64_t wrap_bitmap_free_null(int64_t seed)` (`wrappers.c:161`).
#[cfg(not(feature = "shadow"))]
// SAFETY: exported under the C name it replaces: link it instead of the original object.
#[unsafe(no_mangle)]
pub extern "C" fn wrap_bitmap_free_null(seed: i64) -> u64 {
    port::wrap_bitmap_free_null(seed)
}

/// `wrap_bitmap_free_null` as `rust_anything_wrap_bitmap_free_null`, for shadow builds beside the original.
// SAFETY: a name no C code defines.
#[unsafe(no_mangle)]
pub extern "C" fn rust_anything_wrap_bitmap_free_null(seed: i64) -> u64 {
    port::wrap_bitmap_free_null(seed)
}

/// `uint64_t wrap_bitmap_free_seq(int64_t seed)` (`wrappers.c:171`).
#[cfg(not(feature = "shadow"))]
// SAFETY: exported under the C name it replaces: link it instead of the original object.
#[unsafe(no_mangle)]
pub extern "C" fn wrap_bitmap_free_seq(seed: i64) -> u64 {
    port::wrap_bitmap_free_seq(seed)
}

/// `wrap_bitmap_free_seq` as `rust_anything_wrap_bitmap_free_seq`, for shadow builds beside the original.
// SAFETY: a name no C code defines.
#[unsafe(no_mangle)]
pub extern "C" fn rust_anything_wrap_bitmap_free_seq(seed: i64) -> u64 {
    port::wrap_bitmap_free_seq(seed)
}

/// `uint64_t wrap_devm_bitmap_alloc(int64_t a, uint64_t flags)` (`wrappers.c:202`).
#[cfg(not(feature = "shadow"))]
// SAFETY: exported under the C name it replaces: link it instead of the original object.
#[unsafe(no_mangle)]
pub extern "C" fn wrap_devm_bitmap_alloc(a: i64, flags: u64) -> u64 {
    port::wrap_devm_bitmap_alloc(a, flags)
}

/// `wrap_devm_bitmap_alloc` as `rust_anything_wrap_devm_bitmap_alloc`, for shadow builds beside the original.
// SAFETY: a name no C code defines.
#[unsafe(no_mangle)]
pub extern "C" fn rust_anything_wrap_devm_bitmap_alloc(a: i64, flags: u64) -> u64 {
    port::wrap_devm_bitmap_alloc(a, flags)
}

/// `uint64_t wrap_devm_bitmap_zalloc(int64_t a, uint64_t flags)` (`wrappers.c:217`).
#[cfg(not(feature = "shadow"))]
// SAFETY: exported under the C name it replaces: link it instead of the original object.
#[unsafe(no_mangle)]
pub extern "C" fn wrap_devm_bitmap_zalloc(a: i64, flags: u64) -> u64 {
    port::wrap_devm_bitmap_zalloc(a, flags)
}

/// `wrap_devm_bitmap_zalloc` as `rust_anything_wrap_devm_bitmap_zalloc`, for shadow builds beside the original.
// SAFETY: a name no C code defines.
#[unsafe(no_mangle)]
pub extern "C" fn rust_anything_wrap_devm_bitmap_zalloc(a: i64, flags: u64) -> u64 {
    port::wrap_devm_bitmap_zalloc(a, flags)
}

/// `uint64_t wrap_devm_overflow(int64_t a, uint64_t flags)` (`wrappers.c:240`).
#[cfg(not(feature = "shadow"))]
// SAFETY: exported under the C name it replaces: link it instead of the original object.
#[unsafe(no_mangle)]
pub extern "C" fn wrap_devm_overflow(a: i64, flags: u64) -> u64 {
    port::wrap_devm_overflow(a, flags)
}

/// `wrap_devm_overflow` as `rust_anything_wrap_devm_overflow`, for shadow builds beside the original.
// SAFETY: a name no C code defines.
#[unsafe(no_mangle)]
pub extern "C" fn rust_anything_wrap_devm_overflow(a: i64, flags: u64) -> u64 {
    port::wrap_devm_overflow(a, flags)
}

/// `uint64_t wrap_bitmap_alloc_edge(int64_t nbits_raw, uint64_t flags)` (`wrappers.c:266`).
#[cfg(not(feature = "shadow"))]
// SAFETY: exported under the C name it replaces: link it instead of the original object.
#[unsafe(no_mangle)]
pub extern "C" fn wrap_bitmap_alloc_edge(nbits_raw: i64, flags: u64) -> u64 {
    port::wrap_bitmap_alloc_edge(nbits_raw, flags)
}

/// `wrap_bitmap_alloc_edge` as `rust_anything_wrap_bitmap_alloc_edge`, for shadow builds beside the original.
// SAFETY: a name no C code defines.
#[unsafe(no_mangle)]
pub extern "C" fn rust_anything_wrap_bitmap_alloc_edge(nbits_raw: i64, flags: u64) -> u64 {
    port::wrap_bitmap_alloc_edge(nbits_raw, flags)
}

/// `uint64_t wrap_bitmap_zalloc_edge(int64_t nbits_raw, uint64_t flags)` (`wrappers.c:278`).
#[cfg(not(feature = "shadow"))]
// SAFETY: exported under the C name it replaces: link it instead of the original object.
#[unsafe(no_mangle)]
pub extern "C" fn wrap_bitmap_zalloc_edge(nbits_raw: i64, flags: u64) -> u64 {
    port::wrap_bitmap_zalloc_edge(nbits_raw, flags)
}

/// `wrap_bitmap_zalloc_edge` as `rust_anything_wrap_bitmap_zalloc_edge`, for shadow builds beside the original.
// SAFETY: a name no C code defines.
#[unsafe(no_mangle)]
pub extern "C" fn rust_anything_wrap_bitmap_zalloc_edge(nbits_raw: i64, flags: u64) -> u64 {
    port::wrap_bitmap_zalloc_edge(nbits_raw, flags)
}
