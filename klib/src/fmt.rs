//! `vsnprintf` for in-kernel callers: thin compatibility layer over the
//! real printf engine in [`crate::vsprintf`] (a port of Linux
//! `lib/vsprintf.c`, v7.4-rc3).
//!
//! This used to be an interim mini-printer (glibc-flavoured); it now
//! delegates to the kernel engine, so the semantics are the kernel's:
//!
//! * Negative `*` precision is clamped to 0 (the old shim kept it as
//!   "omitted", glibc semantics).
//! * Unknown conversions (`%n`, `%f`, `%q`, trailing `%`) STOP the format
//!   and return the chars so far (the old shim printed them literally).
//! * `%p` is the SipHash-2-4 of the pointer, 16 hex digits, NO `0x`
//!   prefix (the old shim printed `0x<hex>`). Callers that log addresses
//!   (e.g. `seq_buf` hexdump `DUMP_PREFIX_ADDRESS`) now print hashes,
//!   exactly like the kernel.
//! * `%s` of a NULL pointer prints `(null)`; the `Arg` enum cannot express
//!   NULL, so it is unreachable from here.
//!
//! Compatibility limits (fail loud, never silent garbage):
//!
//! * At most [`MAX_ARGS`] arguments per call; more panics. In-tree
//!   callers pass at most 5.
//! * `%s` arguments are copied into the engine's 1024-byte string pool
//!   (up to the first NUL each); a string that does not fit is truncated
//!   to the remaining pool space, further strings print empty. In-tree
//!   callers pass at most ~200 bytes total per call.
//! * A format that consumes more arguments than supplied panics
//!   (the engine indexes the arg slice); the C would read garbage.
//!   Callers must pass exactly the arguments the format consumes.

use crate::vsprintf::{self, Arg as VArg, Env, Out};

/// Format argument — models the promoted varargs the C call sites
/// pass. `S` is a byte slice treated like `const char *` (stops at the
/// first NUL or the slice end). `P` is the `%p` argument.
#[derive(Clone, Copy)]
pub enum Arg<'a> {
    /// `%d`/`%i`/`%u`/`%o`/`%x`/`%X`/`%c` numeric argument.
    I(i64),
    /// unsigned numeric argument.
    U(u64),
    /// `%c` character argument.
    C(i64),
    /// `%s` string argument (NUL-terminated convention).
    S(&'a [u8]),
    /// `%p` pointer argument (hashed by the engine, 16 hex digits).
    P(u64),
}

/// Max arguments per `vsnprintf` call; more panics (see module docs).
const MAX_ARGS: usize = 32;

/// `vsnprintf(dst, fmt, args)` — writes at most `dst.len()-1` chars plus
/// a NUL (when `dst` is nonempty) and returns the would-be length, like
/// the C library function. `fmt` is read as a C string (stops at NUL).
pub fn vsnprintf(dst: &mut [u8], fmt: &[u8], args: &[Arg]) -> i64 {
    // The engine reads `fmt` as a byte slice; the C format string ends
    // at the first NUL, so slice it there first.
    let fmt = match fmt.iter().position(|&b| b == 0) {
        Some(n) => &fmt[..n],
        None => fmt,
    };
    if args.len() > MAX_ARGS {
        panic!("klib::fmt::vsnprintf: more than {MAX_ARGS} args");
    }
    let mut env = Env::new();
    let mut vargs = [VArg::I(0); MAX_ARGS];
    // `%s` arguments live in the engine's string pool: copy each slice
    // (up to its first NUL) and point the arg at its pool offset.
    let mut pool = 0usize;
    for (i, a) in args.iter().enumerate() {
        vargs[i] = match *a {
            Arg::I(v) => VArg::I(v),
            Arg::U(v) => VArg::U(v),
            Arg::C(v) => VArg::C(v),
            Arg::P(v) => VArg::P(v),
            Arg::S(s) => {
                let mut len = 0usize;
                while len < s.len() && s[len] != 0 && pool + len < vsprintf::SPSZ - 1 {
                    env.strpool[pool + len] = s[len];
                    len += 1;
                }
                env.strpool[pool + len] = 0;
                let off = pool;
                pool += len + 1;
                VArg::S(off)
            }
        };
    }
    let mut out = Out::new(dst, dst.len());
    vsprintf::vsnprintf(&mut out, fmt, &vargs[..args.len()], &env) as i64
}
