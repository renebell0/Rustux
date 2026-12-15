//! C ABI for `verdict.c`: drop-in replacements with the original names.

pub mod port;

macro_rules! export {
    ($name:ident, $($arg:ident),+) => {
        #[cfg(not(feature = "shadow"))]
        // SAFETY: exported under the C name it replaces.
        #[unsafe(no_mangle)]
        pub extern "C" fn $name($($arg: std::ffi::c_ulong),+) -> std::ffi::c_ulong {
            port::$name($($arg),+)
        }
    };
}

export!(
    surgeon_decide,
    mode,
    policy_plus1,
    has_rep,
    class_general,
    has_lock,
    store_safe
);
export!(surgeon_poll_revents, head, tail);
export!(surgeond_verdict, action, insn_len, flags);

#[cfg(feature = "shadow")]
// SAFETY: exported under the C name it replaces.
#[unsafe(no_mangle)]
pub extern "C" fn rust_anything_surgeon_decide(
    mode: std::ffi::c_ulong,
    policy_plus1: std::ffi::c_ulong,
    has_rep: std::ffi::c_ulong,
    class_general: std::ffi::c_ulong,
    has_lock: std::ffi::c_ulong,
    store_safe: std::ffi::c_ulong,
) -> std::ffi::c_ulong {
    port::surgeon_decide(
        mode,
        policy_plus1,
        has_rep,
        class_general,
        has_lock,
        store_safe,
    )
}
#[cfg(feature = "shadow")]
// SAFETY: exported under the C name it replaces.
#[unsafe(no_mangle)]
pub extern "C" fn rust_anything_surgeon_poll_revents(
    head: std::ffi::c_ulong,
    tail: std::ffi::c_ulong,
) -> std::ffi::c_ulong {
    port::surgeon_poll_revents(head, tail)
}
#[cfg(feature = "shadow")]
// SAFETY: exported under the C name it replaces.
#[unsafe(no_mangle)]
pub extern "C" fn rust_anything_surgeond_verdict(
    action: std::ffi::c_ulong,
    insn_len: std::ffi::c_ulong,
    flags: std::ffi::c_ulong,
) -> std::ffi::c_ulong {
    port::surgeond_verdict(action, insn_len, flags)
}
