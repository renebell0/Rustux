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
//! * `%s` of a NULL pointer (`Arg::Null`, added by the seq_buf rung on
//!   main after this rung branched) prints `(null)`, like the kernel's
//!   `check_pointer_msg`.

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

//! `vbin_printf`/`bstr_printf` (CONFIG_BINARY_PRINTF, added on main by
//! the seq_buf rung run-581 after this rung branched) are kept and now
//! render through the real engine: `%p` hashes, negative `*` precision
//! clamps to 0, and an unknown conversion stops the format — the
//! kernel's semantics, not the interim mini-printer's.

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
    /// NULL pointer argument: `%s` renders "(null)" (upstream's
    /// `check_pointer_msg` in lib/vsprintf.c).
    Null,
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
            Arg::Null => {
                // check_pointer_msg: NULL %s prints "(null)".
                let s: &[u8] = b"(null)";
                let mut len = 0usize;
                while len < s.len() && pool + len < vsprintf::SPSZ - 1 {
                    env.strpool[pool + len] = s[len];
                    len += 1;
                }
                env.strpool[pool + len] = 0;
                let off = pool;
                pool += len + 1;
                VArg::S(off)
            }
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

struct FmtBuf<'a> {
    buf: &'a mut [u8],
    pos: usize, // would-be length
}

impl<'a> FmtBuf<'a> {
    fn putc(&mut self, c: u8) {
        if self.pos + 1 < self.buf.len() {
            self.buf[self.pos] = c;
        }
        self.pos += 1;
    }
    fn emitn(&mut self, c: u8, n: i64) {
        for _ in 0..n.max(0) {
            self.putc(c);
        }
    }
}

fn arg_i(args: &[Arg], i: &mut usize) -> i64 {
    let v = match args.get(*i) {
        Some(Arg::I(v)) | Some(Arg::C(v)) => *v,
        Some(Arg::U(v)) => *v as i64,
        _ => 0,
    };
    *i += 1;
    v
}

fn peek(s: &[u8], p: usize) -> u8 {
    s.get(p).copied().unwrap_or(0)
}

/// Kernel clamps from lib/vsprintf.c (`set_field_width`/`set_precision`).
const FIELD_WIDTH_MAX: i64 = (1 << 23) - 1;
const PRECISION_MAX: i64 = (1 << 15) - 1;

/// NUL-terminated length of `b` (bounded by the slice end).
fn cstrlen(b: &[u8]) -> usize {
    let mut n = 0usize;
    while n < b.len() && b[n] != 0 {
        n += 1;
    }
    n
}

/// Byte `off` of the binary stream, or 0 past the end.
fn bin_byte(binary: &[u32], off: usize) -> u8 {
    let (w, b) = (off / 4, off % 4);
    binary.get(w).map(|v| (v >> (8 * b)) as u8).unwrap_or(0)
}

/// NUL-terminated length of the string starting at byte offset `off`
/// in the binary stream (bounded by the stream end).
fn cstrlen_bin(binary: &[u32], off: usize) -> usize {
    let mut n = 0usize;
    while bin_byte(binary, off + n) != 0 {
        n += 1;
    }
    n
}

/// Value-arg kinds: the binary layout each conversion reads/writes.
#[derive(Clone, Copy, PartialEq)]
enum BinVKind {
    None, // %% or unknown conversion: no value arg
    I1,   // %hhd / %hhi: 1 byte, signed
    I2,   // %hd / %hi: 2 bytes, signed
    I4,   // %d / %i: 4 bytes, signed
    I8,   // %lld / %ld / %zd / %td: 8 bytes, signed
    U1,   // %hhu: 1 byte
    U2,   // %hu: 2 bytes
    U4,   // %u / %x / %X / %o: 4 bytes
    U8,   // %llu / %lu / %zu / %tu: 8 bytes
    Chr,  // %c: 1 byte
    Str,  // %s: NUL-terminated string inline
    Ptr,  // %p: 8 bytes
}

/// One parsed conversion spec; offsets are relative to the fmt slice
/// passed to bin_parse_spec, `start` is the spec's '%' offset.
struct BinSpec {
    start: usize, // offset of '%'
    f_end: usize, // end of flags (== start of width field)
    w_end: usize, // end of width field ('*' or digits)
    p_end: usize, // end of precision field ('.' + '*' or digits)
    l_end: usize, // end of length field
    end: usize,   // just past the conversion char
    width_star: bool,
    prec_star: bool,
    conv: u8, // 0 when the format ends inside the spec
    vkind: BinVKind,
}

/// Parse one spec at fmt[at] == b'%' (flags, width, precision,
/// length, conversion).
fn bin_parse_spec(fmt: &[u8], at: usize) -> BinSpec {
    let mut p = at;
    let mut length = 0; // 0=int, 1=l, 2=ll, 3=z, 4=t
    let mut len_h = 0; // 1=h, 2=hh
    let mut sp = BinSpec {
        start: at,
        f_end: 0,
        w_end: 0,
        p_end: 0,
        l_end: 0,
        end: 0,
        width_star: false,
        prec_star: false,
        conv: 0,
        vkind: BinVKind::None,
    };
    p += 1; // '%'
    while matches!(peek(fmt, p), b'-' | b'0' | b'+' | b' ' | b'#') {
        p += 1;
    }
    sp.f_end = p;
    if peek(fmt, p) == b'*' {
        sp.width_star = true;
        p += 1;
    } else {
        while peek(fmt, p).is_ascii_digit() {
            p += 1;
        }
    }
    sp.w_end = p;
    if peek(fmt, p) == b'.' {
        p += 1;
        if peek(fmt, p) == b'*' {
            sp.prec_star = true;
            p += 1;
        } else {
            while peek(fmt, p).is_ascii_digit() {
                p += 1;
            }
        }
    }
    sp.p_end = p;
    match peek(fmt, p) {
        b'l' => {
            p += 1;
            if peek(fmt, p) == b'l' {
                p += 1;
                length = 2;
            } else {
                length = 1;
            }
        }
        b'h' => {
            p += 1;
            if peek(fmt, p) == b'h' {
                p += 1;
                len_h = 2;
            } else {
                len_h = 1;
            }
        }
        b'z' => {
            p += 1;
            length = 3;
        }
        b't' => {
            p += 1;
            length = 4;
        }
        _ => {}
    }
    sp.l_end = p;
    sp.conv = peek(fmt, p);
    if sp.conv != 0 {
        p += 1;
    }
    sp.end = p;
    sp.vkind = match sp.conv {
        b'd' | b'i' => {
            if length != 0 {
                BinVKind::I8
            } else if len_h == 2 {
                BinVKind::I1
            } else if len_h == 1 {
                BinVKind::I2
            } else {
                BinVKind::I4
            }
        }
        b'u' | b'x' | b'X' | b'o' => {
            if length != 0 {
                BinVKind::U8
            } else if len_h == 2 {
                BinVKind::U1
            } else if len_h == 1 {
                BinVKind::U2
            } else {
                BinVKind::U4
            }
        }
        b'c' => BinVKind::Chr,
        b's' => BinVKind::Str,
        b'p' => BinVKind::Ptr,
        _ => BinVKind::None,
    };
    sp
}

/// Append the decimal digits of `v` to `one` at `o` (bounded).
fn bin_emit_u64(one: &mut [u8], o: &mut usize, cap: usize, mut v: u64) {
    let mut tmp = [0u8; 20];
    let mut n = 0usize;
    loop {
        tmp[n] = b'0' + (v % 10) as u8;
        n += 1;
        v /= 10;
        if v == 0 {
            break;
        }
    }
    for i in (0..n).rev() {
        if *o < cap {
            one[*o] = tmp[i];
            *o += 1;
        }
    }
}

/// Rebuild a spec for vsnprintf, substituting consumed `*` values.
/// Effective values follow the kernel's `*` rules (lib/vsprintf.c
/// format_decode): negative width means left-justify with the
/// absolute width; negative precision clamps to 0 (`set_precision`
/// clamps to [0, PRECISION_MAX] — the interim mini-printer kept it
/// as "omitted", glibc semantics). A zero width is omitted (it
/// is the default); a zero precision is written as ".0" (it differs
/// from omitted). Returns the length written (excluding the NUL).
/// Copy fmt[from..to] into `one` at `o` (bounded by `cap`).
fn bin_copy(one: &mut [u8], o: &mut usize, cap: usize, fmt: &[u8], from: usize, to: usize) {
    for &b in &fmt[from..to] {
        if *o < cap {
            one[*o] = b;
            *o += 1;
        }
    }
}

fn bin_rebuild(fmt: &[u8], sp: &BinSpec, width: i64, prec: i64, one: &mut [u8]) -> usize {
    let cap = one.len();
    let mut o = 0usize;
    if o < cap {
        one[o] = b'%';
        o += 1;
    }
    // A negative `*` width left-justifies: the '-' goes in the flags.
    if sp.width_star && width < 0 && o < cap {
        one[o] = b'-';
        o += 1;
    }
    bin_copy(one, &mut o, cap, fmt, sp.start + 1, sp.f_end); // flags
    if sp.width_star {
        let w = width.unsigned_abs();
        if w != 0 {
            bin_emit_u64(one, &mut o, cap, w);
        }
    } else {
        bin_copy(one, &mut o, cap, fmt, sp.f_end, sp.w_end); // numeric width
    }
    if sp.prec_star {
        // set_precision clamps negative precision to 0: always ".N".
        if o < cap {
            one[o] = b'.';
            o += 1;
        }
        bin_emit_u64(one, &mut o, cap, prec.max(0) as u64);
    } else {
        bin_copy(one, &mut o, cap, fmt, sp.w_end, sp.p_end); // ".digits" or nothing
    }
    bin_copy(one, &mut o, cap, fmt, sp.p_end, sp.l_end); // length
    if o < cap {
        one[o] = sp.conv;
        o += 1;
    }
    o
}

/// save_arg() for a sub-8-byte int: align the cursor to its size,
/// store the low bytes when they fit, always advance. `val` is the
/// promoted int.
fn bin_save_small(cur: &mut usize, bin: &mut [u32], val: i64, n: usize) {
    let cap = bin.len() * 4;
    *cur = (*cur).div_ceil(n) * n; // align to n
    if *cur + n <= cap {
        for i in 0..n {
            let off = *cur + i;
            let shift = 8 * (off % 4);
            let byte = ((val as u64 >> (8 * i)) as u32) & 0xff;
            // Overwrite the byte lane: the C side assigns (*str)[i],
            // so stale bits from an earlier encoding of a reused
            // buffer must not survive (|= kept them and corrupted
            // later encodings at the same offsets).
            bin[off / 4] = (bin[off / 4] & !(0xffu32 << shift)) | (byte << shift);
        }
    }
    *cur += n;
}

/// save_arg() for an 8-byte value: align the cursor to u32, store the
/// low word then the high word when they fit, always advance.
fn bin_save_8(cur: &mut usize, bin: &mut [u32], val: u64) {
    let cap = bin.len() * 4;
    *cur = (*cur).div_ceil(4) * 4; // align to u32
    if *cur + 8 <= cap {
        bin[*cur / 4] = val as u32;
        bin[*cur / 4 + 1] = (val >> 32) as u32;
    }
    *cur += 8;
}

/// get_arg() for a sub-8-byte value: align the cursor to its size,
/// read the low bytes (missing bytes past the end read as 0 — the
/// sbyte model), always advance. Returns the zero-extended bits.
fn bin_get_small(cur: &mut usize, binary: &[u32], n: usize) -> u64 {
    *cur = (*cur).div_ceil(n) * n; // align to n
    let mut v = 0u64;
    for i in 0..n {
        v |= (bin_byte(binary, *cur + i) as u64) << (8 * i);
    }
    *cur += n;
    v
}

/// get_arg() for an 8-byte value: align the cursor to u32, read the
/// low word then the high word, always advance.
fn bin_get_8(cur: &mut usize, binary: &[u32]) -> u64 {
    *cur = (*cur).div_ceil(4) * 4; // align to u32
    let mut v = 0u64;
    for i in 0..8 {
        v |= (bin_byte(binary, *cur + i) as u64) << (8 * i);
    }
    *cur += 8;
    v
}

/// Effective (left-justify, width, precision) for a spec, mirroring
/// how the kernel engine parses the rebuilt spec: a '-' flag
/// or a negative `*` width left-justifies; numeric width/precision
/// come from the spec text; `*` values replace them (negative width
/// means left + absolute; negative precision clamps to 0).
/// Width is clamped to FIELD_WIDTH_MAX and precision to
/// PRECISION_MAX, exactly like vsnprintf above.
fn bin_eff_spec(fmt: &[u8], sp: &BinSpec, width: i64, prec: i64) -> (bool, i64, i64) {
    let mut left = false;
    if fmt[sp.start + 1..sp.f_end].contains(&b'-') {
        left = true;
    }
    let mut w: i64;
    if sp.width_star {
        w = width;
        if w < 0 {
            left = true;
            w = w.unsigned_abs() as i64;
        }
    } else {
        w = 0;
        for &d in &fmt[sp.f_end..sp.w_end] {
            w = w.saturating_mul(10).saturating_add((d - b'0') as i64);
        }
    }
    w = w.min(FIELD_WIDTH_MAX);
    let pr: i64 = if sp.prec_star {
        prec.max(0)
    } else if sp.p_end > sp.w_end {
        let mut p = 0i64;
        for &d in &fmt[sp.w_end + 1..sp.p_end] {
            p = p.saturating_mul(10).saturating_add((d - b'0') as i64);
        }
        p
    } else {
        -1
    };
    (left, w, pr.min(PRECISION_MAX))
}

/// `vbin_printf` (lib/vsprintf.c): parse `fmt` and place the args'
/// binary values into `bin`. `args` are the promoted varargs; each
/// arg's size comes from the spec (length + conversion), exactly like
/// upstream's save_arg switch. Returns the number of u32 words the
/// encoding would use (aligned up to a word), even when `bin` is too
/// small — then the buffer is NOT valid for bstr_printf().
pub fn vbin_printf(bin: &mut [u32], fmt: &[u8], args: &[Arg]) -> usize {
    let mut cur = 0usize; // byte cursor
    let mut ai = 0usize; // arg index
    let mut p = 0usize;
    while p < fmt.len() && fmt[p] != 0 {
        if fmt[p] != b'%' {
            p += 1;
            continue;
        }
        let sp = bin_parse_spec(fmt, p);
        p = sp.end;
        if sp.width_star {
            let v = arg_i(args, &mut ai);
            bin_save_small(&mut cur, bin, v, 4);
        }
        if sp.prec_star {
            let v = arg_i(args, &mut ai);
            bin_save_small(&mut cur, bin, v, 4);
        }
        if sp.conv == 0 {
            break; // trailing '%': stars consumed, nothing more
        }
        match sp.vkind {
            BinVKind::I1 | BinVKind::U1 | BinVKind::Chr => {
                let v = arg_i(args, &mut ai);
                bin_save_small(&mut cur, bin, v, 1);
            }
            BinVKind::I2 | BinVKind::U2 => {
                let v = arg_i(args, &mut ai);
                bin_save_small(&mut cur, bin, v, 2);
            }
            BinVKind::I4 | BinVKind::U4 => {
                let v = arg_i(args, &mut ai);
                bin_save_small(&mut cur, bin, v, 4);
            }
            BinVKind::I8 | BinVKind::U8 => {
                let v = match args.get(ai) {
                    Some(Arg::U(v)) => *v,
                    Some(Arg::I(v)) | Some(Arg::C(v)) => *v as u64,
                    _ => 0,
                };
                ai += 1;
                bin_save_8(&mut cur, bin, v);
            }
            BinVKind::Ptr => {
                let v = match args.get(ai) {
                    Some(Arg::P(v)) => *v,
                    _ => 0,
                };
                ai += 1;
                bin_save_8(&mut cur, bin, v);
            }
            BinVKind::Str => {
                // check_pointer_msg: NULL -> "(null)".
                let s: &[u8] = match args.get(ai) {
                    Some(Arg::S(s)) => s,
                    Some(Arg::Null) => b"(null)",
                    _ => &[],
                };
                ai += 1;
                let len = cstrlen(s) + 1;
                if cur + len < bin.len() * 4 {
                    for (i, b) in s
                        .iter()
                        .take(len - 1)
                        .copied()
                        .chain(core::iter::once(0u8))
                        .enumerate()
                    {
                        let off = cur + i;
                        let shift = 8 * (off % 4);
                        // Overwrite the byte lane, like the C memcpy:
                        // no stale bits from an earlier encoding.
                        bin[off / 4] = (bin[off / 4] & !(0xffu32 << shift)) | ((b as u32) << shift);
                    }
                }
                cur += len;
            }
            BinVKind::None => {}
        }
    }
    cur.div_ceil(4)
}

/// `bstr_printf` (lib/vsprintf.c): format a string from binary
/// arguments. Walks `fmt`; literals are copied, each spec pulls its
/// args from the binary stream per get_arg and renders through
/// vsnprintf (one rebuilt spec at a time), except %s, which is
/// rendered inline byte-at-a-time from the binary stream (the string
/// has no contiguous slice in a &[u32] view). Returns the would-be
/// length, like vsnprintf. `dst.len() > i32::MAX` is -EINVAL, like
/// upstream's WARN_ON_ONCE guard (unreachable in-contract).
pub fn bstr_printf(dst: &mut [u8], fmt: &[u8], binary: &[u32]) -> i64 {
    if dst.len() > i32::MAX as usize {
        return -22; // -EINVAL
    }
    let mut out = FmtBuf { buf: dst, pos: 0 };
    let mut cur = 0usize; // byte cursor into the binary stream
    let mut p = 0usize;
    while p < fmt.len() && fmt[p] != 0 {
        if fmt[p] != b'%' {
            out.putc(fmt[p]);
            p += 1;
            continue;
        }
        let sp = bin_parse_spec(fmt, p);
        p = sp.end;
        // `*` args are consumed during the parse, before the
        // conversion is known.
        let mut width: i64 = 0;
        let mut prec: i64 = -1;
        if sp.width_star {
            width = bin_get_small(&mut cur, binary, 4) as i32 as i64;
        }
        if sp.prec_star {
            prec = bin_get_small(&mut cur, binary, 4) as i32 as i64;
        }
        if sp.conv == 0 {
            break; // trailing '%': stars consumed, nothing more
        }
        if sp.vkind == BinVKind::None {
            // %% prints one '%'; an unknown conversion is
            // FORMAT_STATE_INVALID upstream: bstr_printf stops there
            // (goto out), printing nothing for the spec. The interim
            // mini-printer echoed "%<conv>" instead.
            if sp.conv == b'%' {
                out.putc(b'%');
                continue;
            }
            break;
        }
        if sp.vkind == BinVKind::Str {
            // Inline %s: the string starts at `cur` in the binary
            // stream; the cursor advances past the full
            // NUL-terminated string. The effective (left, width,
            // prec) come from the whole spec — flags, numeric fields
            // and `*` values — exactly like the engine parses
            // the rebuilt spec (the C side renders %s through
            // vsnprintf, so a "%10s" or "%-s" must pad here too).
            let soff = cur;
            let full = cstrlen_bin(binary, soff);
            cur = soff + full + 1;
            let (lj, ew, eprec) = bin_eff_spec(fmt, &sp, width, prec);
            let mut slen = 0usize;
            while (eprec < 0 || (slen as i64) < eprec) && slen < full {
                slen += 1;
            }
            // padding + bytes, like the engine's %s arm
            if !lj {
                out.emitn(b' ', ew - slen as i64);
            }
            for i in 0..slen {
                out.putc(bin_byte(binary, soff + i));
            }
            if lj {
                out.emitn(b' ', ew - slen as i64);
            }
            continue;
        }
        let mut one = [0u8; 48];
        let olen = bin_rebuild(fmt, &sp, width, prec, &mut one);
        // Render the single spec into the remaining tail. When the
        // output is already past the end, the tail is empty and the
        // call only counts the would-be length.
        let tail: &mut [u8] = if out.pos < out.buf.len() {
            &mut out.buf[out.pos..]
        } else {
            &mut []
        };
        let ret = match sp.vkind {
            BinVKind::I1 => {
                let v = bin_get_small(&mut cur, binary, 1) as i8 as i64;
                vsnprintf(tail, &one[..olen], &[Arg::I(v)])
            }
            BinVKind::I2 => {
                let v = bin_get_small(&mut cur, binary, 2) as i16 as i64;
                vsnprintf(tail, &one[..olen], &[Arg::I(v)])
            }
            BinVKind::I4 => {
                let v = bin_get_small(&mut cur, binary, 4) as i32 as i64;
                vsnprintf(tail, &one[..olen], &[Arg::I(v)])
            }
            BinVKind::I8 => {
                let v = bin_get_8(&mut cur, binary) as i64;
                vsnprintf(tail, &one[..olen], &[Arg::I(v)])
            }
            BinVKind::U1 => {
                let v = bin_get_small(&mut cur, binary, 1);
                vsnprintf(tail, &one[..olen], &[Arg::U(v)])
            }
            BinVKind::U2 => {
                let v = bin_get_small(&mut cur, binary, 2);
                vsnprintf(tail, &one[..olen], &[Arg::U(v)])
            }
            BinVKind::U4 => {
                let v = bin_get_small(&mut cur, binary, 4);
                vsnprintf(tail, &one[..olen], &[Arg::U(v)])
            }
            BinVKind::U8 => {
                let v = bin_get_8(&mut cur, binary);
                vsnprintf(tail, &one[..olen], &[Arg::U(v)])
            }
            BinVKind::Chr => {
                let v = bin_get_small(&mut cur, binary, 1) as i8 as i64;
                vsnprintf(tail, &one[..olen], &[Arg::C(v)])
            }
            BinVKind::Ptr => {
                let v = bin_get_8(&mut cur, binary);
                vsnprintf(tail, &one[..olen], &[Arg::P(v)])
            }
            BinVKind::Str | BinVKind::None => unreachable!(),
        };
        out.pos += ret as usize;
    }
    if !out.buf.is_empty() {
        let end = if out.pos < out.buf.len() {
            out.pos
        } else {
            out.buf.len() - 1
        };
        out.buf[end] = 0;
    }
    out.pos as i64
}
