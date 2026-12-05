//! C ABI for `wrappers.c`: drop-in replacements with the original names.

pub mod port;

macro_rules! export {
    ($name:ident) => {
        #[cfg(not(feature = "shadow"))]
        // SAFETY: exported under the C name it replaces: link it instead of the original object.
        #[unsafe(no_mangle)]
        pub extern "C" fn $name(seed: i64, nops_i: i64, seed2: i64) -> u64 {
            port::$name(seed, nops_i, seed2)
        }
    };
}

export!(wrap_wq_seq);
export!(wrap_wq_order);
