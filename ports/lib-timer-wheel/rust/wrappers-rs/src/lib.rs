//! C ABI for `wrappers.c`: drop-in replacements with the original names and signatures.
//! All of the crate's `unsafe` code lives in this file.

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

export!(wrap_tw_seq);
export!(wrap_tw_levels);
export!(wrap_tw_modpath);
