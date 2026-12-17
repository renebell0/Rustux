//! C ABI for `wrappers.c`, generated pattern from pi-futex.
pub mod port;
#[cfg(not(feature = "shadow"))]
// SAFETY: exported under the C name it replaces.
#[unsafe(no_mangle)]
pub extern "C" fn wrap_ext2w_seq(seed: i64, nops_i: i64, seed2: i64) -> u64 {
    port::wrap_ext2w_seq(seed, nops_i, seed2)
}
// SAFETY: a name no C code defines.
#[unsafe(no_mangle)]
pub extern "C" fn rust_anything_wrap_ext2w_seq(seed: i64, nops_i: i64, seed2: i64) -> u64 {
    port::wrap_ext2w_seq(seed, nops_i, seed2)
}
