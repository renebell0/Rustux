//! Minimal `snprintf`-subset formatter — interim shim semantics.
//!
//! This is NOT a port of `lib/vsprintf.c` (that unit is still unported).
//! It is the deterministic mini-printer that the seq_buf differential
//! harness validated end-to-end: libc `snprintf` semantics for
//! `%c %s %p %d %i %u %x %X %o %%` with `-0+ #` flags, `*`/numeric
//! width and precision, and `l ll h hh z t` length modifiers consumed.
//! Until the real vsprintf lands, `seq_buf_printf` and friends run on
//! this engine.

/// Format argument — models the promoted varargs the C call sites
/// pass. `S` is a byte slice treated like `const char *` (stops at the
/// first NUL or the slice end). `P` is the `%p` argument. `Null` is a
/// NULL pointer argument: `%s` renders "(null)" (upstream's
/// `check_pointer_msg` in lib/vsprintf.c); other conversions read it
/// as zero.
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
    /// `%p` pointer argument, printed as `0x<hex>`.
    P(u64),
    /// NULL pointer argument.
    Null,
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
    fn emitstr(&mut self, s: &[u8], prec: i64) {
        let mut i = 0usize;
        while i < s.len() && s[i] != 0 && (prec < 0 || (i as i64) < prec) {
            let c = s[i];
            self.putc(c);
            i += 1;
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

/// Least-significant digits of `m` in `base` into `tmp`; returns count.
fn to_digits(mut m: u64, base: u64, digits: &[u8], tmp: &mut [u8]) -> usize {
    let mut n = 0;
    loop {
        tmp[n] = digits[(m % base) as usize];
        n += 1;
        m /= base;
        if m == 0 {
            return n;
        }
    }
}

/// `vsnprintf(dst, fmt, args)` — writes at most `dst.len()-1` chars plus
/// a NUL (when `dst` is nonempty) and returns the would-be length, like
/// the C library function. `fmt` is read as a C string (stops at NUL).
/// Out-of-args reads yield zero; unknown conversions print literally.
pub fn vsnprintf(dst: &mut [u8], fmt: &[u8], args: &[Arg]) -> i64 {
    let mut f = FmtBuf { buf: dst, pos: 0 };
    let mut ai = 0usize;
    let mut p = 0usize;

    while p < fmt.len() && fmt[p] != 0 {
        if fmt[p] != b'%' {
            f.putc(fmt[p]);
            p += 1;
            continue;
        }
        p += 1;
        // flags
        let (mut left, mut zero, mut plus, mut space, mut alt) =
            (false, false, false, false, false);
        while p < fmt.len() {
            match fmt[p] {
                b'-' => left = true,
                b'0' => zero = true,
                b'+' => plus = true,
                b' ' => space = true,
                b'#' => alt = true,
                _ => break,
            }
            p += 1;
        }
        // width (kernel clamps to FIELD_WIDTH_MAX via set_field_width)
        let mut width: i64 = 0;
        if peek(fmt, p) == b'*' {
            width = arg_i(args, &mut ai) as i32 as i64;
            if width < 0 {
                left = true;
                width = -width;
            }
            p += 1;
        } else {
            while peek(fmt, p).is_ascii_digit() {
                width = width
                    .saturating_mul(10)
                    .saturating_add((fmt[p] - b'0') as i64);
                p += 1;
            }
        }
        width = width.min(FIELD_WIDTH_MAX);
        // precision: kernel's set_precision clamps to [0, PRECISION_MAX];
        // this shim keeps negative `*` precision as "omitted" (glibc
        // semantics), clamping only the upper end.
        let mut prec: i64 = -1;
        if peek(fmt, p) == b'.' {
            p += 1;
            if peek(fmt, p) == b'*' {
                prec = arg_i(args, &mut ai) as i32 as i64;
                p += 1;
            } else {
                prec = 0;
                while peek(fmt, p).is_ascii_digit() {
                    prec = prec
                        .saturating_mul(10)
                        .saturating_add((fmt[p] - b'0') as i64);
                    p += 1;
                }
            }
            prec = prec.min(PRECISION_MAX);
        }
        // length modifiers: l ll h hh z t — consumed, Arg carries width
        match peek(fmt, p) {
            b'l' => {
                p += 1;
                if peek(fmt, p) == b'l' {
                    p += 1;
                }
            }
            b'h' => {
                p += 1;
                if peek(fmt, p) == b'h' {
                    p += 1;
                }
            }
            b'z' | b't' => p += 1,
            _ => {}
        }
        let conv = peek(fmt, p);
        p += 1;
        match conv {
            b'c' => {
                let c = arg_i(args, &mut ai);
                if !left {
                    f.emitn(b' ', width - 1);
                }
                f.putc(c as i32 as u8);
                if left {
                    f.emitn(b' ', width - 1);
                }
            }
            b's' => {
                let s = match args.get(ai) {
                    Some(Arg::S(s)) => *s,
                    Some(Arg::Null) => b"(null)",
                    _ => &[],
                };
                ai += 1;
                let mut slen = 0usize;
                while slen < s.len() && s[slen] != 0 && (prec < 0 || (slen as i64) < prec) {
                    slen += 1;
                }
                if !left {
                    f.emitn(b' ', width - slen as i64);
                }
                f.emitstr(s, prec);
                if left {
                    f.emitn(b' ', width - slen as i64);
                }
            }
            b'p' => {
                let mag = match args.get(ai) {
                    Some(Arg::P(v)) => *v,
                    _ => 0,
                };
                ai += 1;
                let mut tmp = [0u8; 32];
                let ndig = to_digits(mag, 16, b"0123456789abcdef", &mut tmp);
                if !left {
                    f.emitn(b' ', width - ndig as i64 - 2);
                }
                f.putc(b'0');
                f.putc(b'x');
                for i in (0..ndig).rev() {
                    f.putc(tmp[i]);
                }
                if left {
                    f.emitn(b' ', width - ndig as i64 - 2);
                }
            }
            b'd' | b'i' | b'u' | b'x' | b'X' | b'o' => {
                let signed = conv == b'd' || conv == b'i';
                let base: u64 = match conv {
                    b'o' => 8,
                    b'd' | b'i' | b'u' => 10,
                    _ => 16,
                };
                let digits: &[u8] = if conv == b'X' {
                    b"0123456789ABCDEF"
                } else {
                    b"0123456789abcdef"
                };
                let (mag, sign): (u64, u8) = if signed {
                    let v = arg_i(args, &mut ai);
                    let neg = v < 0;
                    let sgn = if neg {
                        b'-'
                    } else if plus {
                        b'+'
                    } else if space {
                        b' '
                    } else {
                        0
                    };
                    (
                        if neg {
                            (v as u64).wrapping_neg()
                        } else {
                            v as u64
                        },
                        sgn,
                    )
                } else {
                    let v = match args.get(ai) {
                        Some(Arg::U(v)) => *v,
                        Some(Arg::I(v)) | Some(Arg::C(v)) => *v as u64,
                        _ => 0,
                    };
                    ai += 1;
                    (v, if alt && v != 0 { b'#' } else { 0 })
                };
                let mut tmp = [0u8; 32];
                let ndig = to_digits(mag, base, digits, &mut tmp);
                let pad = (prec - ndig as i64).max(0);
                // '#' means 0x/0X/0 prefix for x/X/o
                let prefix = if sign == b'#' {
                    if base == 16 {
                        2i64
                    } else {
                        1
                    }
                } else {
                    (sign != 0) as i64
                };
                let total = ndig as i64 + pad + prefix;
                if !left && !(zero && prec < 0) {
                    f.emitn(b' ', width - total);
                }
                if sign == b'#' {
                    f.putc(b'0');
                    if base == 16 {
                        f.putc(conv); // 'x' or 'X'
                    }
                } else if sign != 0 {
                    f.putc(sign);
                }
                if !left && zero && prec < 0 {
                    f.emitn(b'0', width - total);
                }
                f.emitn(b'0', pad);
                for i in (0..ndig).rev() {
                    f.putc(tmp[i]);
                }
                if left {
                    f.emitn(b' ', width - total);
                }
            }
            b'%' => f.putc(b'%'),
            0 => break, // trailing % at NUL: loop exits like C's p--
            _ => {
                // unknown conversion: emit it literally
                f.putc(b'%');
                f.putc(conv);
            }
        }
    }
    if !f.buf.is_empty() {
        let end = if f.pos < f.buf.len() {
            f.pos
        } else {
            f.buf.len() - 1
        };
        f.buf[end] = 0;
    }
    f.pos as i64
}

// ---- binary printf (CONFIG_BINARY_PRINTF, lib/vsprintf.c) -------------
//
// The binary layout (save_arg/get_arg) is upstream's; rendering goes
// through the shared mini-printer above. The binary buffer is &[u32]
// on both sides; byte access goes through bin_byte() (missing bytes
// past the end read as 0 — the sbyte model; in-contract reads never
// go past the valid region). Out of scope, same as the mini-printer:
// %n, %p extensions, floats.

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

/// Parse one spec at fmt[at] == b'%', mirroring the mini-printer's
/// parse (flags, width, precision, length, conversion) exactly.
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

/// Rebuild a spec for the mini-printer, substituting consumed `*`
/// values. Effective values follow the mini-printer's `*` rules:
/// negative width means left-justify with the absolute width;
/// negative precision means "omitted". A zero width is omitted (it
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
        if prec >= 0 {
            if o < cap {
                one[o] = b'.';
                o += 1;
            }
            bin_emit_u64(one, &mut o, cap, prec as u64);
        }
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
/// how this file's mini-printer parses the rebuilt spec: a '-' flag
/// or a negative `*` width left-justifies; numeric width/precision
/// come from the spec text; `*` values replace them (negative width
/// means left + absolute; negative precision means "omitted").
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
        prec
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
/// args from the binary stream per get_arg and renders through the
/// mini-printer (one rebuilt spec at a time), except %s, which is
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
        // conversion is known — same as the mini-printer.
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
            // %% prints one '%'; unknown conversions echo "%<conv>"
            // — the mini-printer's rule.
            out.putc(b'%');
            if sp.conv != b'%' {
                out.putc(sp.conv);
            }
            continue;
        }
        if sp.vkind == BinVKind::Str {
            // Inline %s: the string starts at `cur` in the binary
            // stream; the cursor advances past the full
            // NUL-terminated string. The effective (left, width,
            // prec) come from the whole spec — flags, numeric fields
            // and `*` values — exactly like the mini-printer parses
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
            // padding + bytes, exactly like the mini-printer's %s arm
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
