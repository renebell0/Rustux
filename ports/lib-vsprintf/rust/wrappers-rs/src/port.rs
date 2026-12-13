//! Rust port of Linux `lib/vsprintf.c` (v7.4-rc3) plus the `simple_strto*`
//! helpers and the small pieces of `lib/kstrtox.c`, `lib/string_helpers.c`
//! (`string_escape_mem`), `kernel/time/timeconv.c` (`time64_to_tm`),
//! `lib/crypto/siphash.c` (`siphash_1u64`) and `lib/errname.c` it needs.
//!
//! Faithful to the C: same clamping, same early stops, same (absence of a)
//! `0x` prefix on `%p`/`%px`, same SipHash-2-4 of the pointer for `%p`.
//! The only deliberate divergences are the harness ones documented in
//! `wrappers.c` / the port README: no `CONFIG_KALLSYMS` (symbols print as
//! hex), no `CONFIG_BLOCK`/`CONFIG_HAVE_CLK`/`CONFIG_OF`/`CONFIG_RUST`
//! (those `%p` extensions print error strings), and the `%pG` flag tables
//! are empty placeholders.
//!
//! `#![forbid(unsafe_code)]`: this file is safe-only; the C ABI surface
//! lives in `lib.rs`.

#![forbid(unsafe_code)]

// ---------------------------------------------------------------------------
// constants
// ---------------------------------------------------------------------------

pub const OUTSZ: usize = 512;
pub const SPSZ: usize = 1024;
pub const DSZ: usize = 256;
pub const PAGE_SIZE: u64 = 4096;
pub const MAX_ERRNO: u64 = 4095;

pub const SIGN: u8 = 1;
pub const LEFT: u8 = 2;
pub const PLUS: u8 = 4;
pub const SPACE: u8 = 8;
pub const ZEROPAD: u8 = 16;
pub const SMALL: u8 = 32;
pub const SPECIAL: u8 = 64;

pub const FIELD_WIDTH_MAX: i32 = (1 << 23) - 1;
pub const PRECISION_MAX: i32 = (1 << 15) - 1;

/// Fixed `%p` hash key stream seed (`wrappers.c` `get_random_bytes`).
pub const PTR_KEY_STREAM_SEED: u64 = 0x7673707269665f6b;

/// The 16 `%p` key bytes: xorshift stream from `PTR_KEY_STREAM_SEED`,
/// byte `i = (s >> 32) & 0xff` after each step.
pub const PTR_KEY: [u8; 16] = ptr_key_bytes();

const fn ptr_key_bytes() -> [u8; 16] {
    let mut s = PTR_KEY_STREAM_SEED;
    let mut key = [0u8; 16];
    let mut i = 0;
    while i < 16 {
        s ^= s >> 12;
        s ^= s << 25;
        s ^= s >> 27;
        s = s.wrapping_mul(2685821657736338717);
        key[i] = (s >> 32) as u8;
        i += 1;
    }
    key
}

// ---------------------------------------------------------------------------
// printf_spec
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PrintfSpec {
    pub flags: u8,
    pub base: u8,
    pub precision: i16,
    pub field_width: i32,
}

impl PrintfSpec {
    pub const fn new(flags: u8, base: u8, precision: i16, field_width: i32) -> Self {
        PrintfSpec {
            flags,
            base,
            precision,
            field_width,
        }
    }
    pub const fn zero() -> Self {
        PrintfSpec {
            flags: 0,
            base: 0,
            precision: 0,
            field_width: 0,
        }
    }
}

pub const DEFAULT_STR_SPEC: PrintfSpec = PrintfSpec::new(0, 0, -1, -1);
pub const DEFAULT_FLAG_SPEC: PrintfSpec = PrintfSpec::new(SPECIAL | SMALL, 16, -1, 0);
pub const DEFAULT_DEC_SPEC: PrintfSpec = PrintfSpec::new(0, 10, -1, 0);
pub const DEFAULT_DEC02_SPEC: PrintfSpec = PrintfSpec::new(ZEROPAD, 10, -1, 2);
pub const DEFAULT_DEC04_SPEC: PrintfSpec = PrintfSpec::new(ZEROPAD, 10, -1, 4);
pub const DEFAULT_DEC09_SPEC: PrintfSpec = PrintfSpec::new(ZEROPAD, 10, -1, 9);

fn set_field_width(spec: &mut PrintfSpec, width: i32) {
    spec.field_width = width.clamp(-FIELD_WIDTH_MAX, FIELD_WIDTH_MAX);
}

fn set_precision(spec: &mut PrintfSpec, prec: i32) {
    spec.precision = prec.clamp(0, PRECISION_MAX) as i16;
}

// ---------------------------------------------------------------------------
// bounded output cursor: `buf` is the whole destination, `size` the
// vsnprintf size, `pos` the would-be position (advances past `size`).
// ---------------------------------------------------------------------------

pub struct Out<'a> {
    pub buf: &'a mut [u8],
    pub size: usize,
    pub pos: usize,
}

impl<'a> Out<'a> {
    pub fn new(buf: &'a mut [u8], size: usize) -> Self {
        Out { buf, size, pos: 0 }
    }
    /// Write limit: the C `end = buf + size`, never past the real buffer.
    pub fn cap(&self) -> usize {
        self.size.min(self.buf.len())
    }
    pub fn remaining(&self) -> usize {
        self.cap().saturating_sub(self.pos)
    }
    pub fn put(&mut self, b: u8) {
        if self.pos < self.cap() {
            self.buf[self.pos] = b;
        }
        self.pos += 1;
    }
    pub fn put_slice(&mut self, s: &[u8]) {
        for &b in s {
            self.put(b);
        }
    }
    /// Write `min(len, remaining)` bytes but advance by the full length
    /// (the C literal-run copy and `string_escape_mem` accounting).
    pub fn put_counted(&mut self, s: &[u8]) {
        let n = s.len().min(self.remaining());
        self.buf[self.pos..self.pos + n].copy_from_slice(&s[..n]);
        self.pos += s.len();
    }
    /// C `move_right(buf, end, len, spaces)` with `buf` at `start`.
    pub fn move_right(&mut self, start: usize, len: usize, spaces: usize) {
        let cap = self.cap();
        if start >= cap {
            return;
        }
        let size = cap - start;
        if size <= spaces {
            self.buf[start..cap].fill(b' ');
            return;
        }
        let mut len = len;
        if len > 0 {
            if len > size - spaces {
                len = size - spaces;
            }
            self.buf.copy_within(start..start + len, start + spaces);
        }
        self.buf[start..start + spaces].fill(b' ');
    }
    /// C final NUL: `if (size > 0) { if (str < end) *str = 0; else end[-1] = 0; }`.
    pub fn terminate(&mut self) {
        if self.size > 0 {
            let idx = if self.pos < self.size {
                self.pos
            } else {
                self.size - 1
            };
            if idx < self.buf.len() {
                self.buf[idx] = 0;
            }
        }
    }
}

// ---------------------------------------------------------------------------
// SBuf: append-only fixed stack buffer.
//
// The port used `Vec<u8>` scratch in the pointer-string builders; klib is
// `#![no_std]` with no allocator, so the scratch is a fixed array instead.
// Every size below is exact for the port's inputs (the C builds these
// strings into fixed temp buffers too): `format_number` formats into a
// 64-byte `Out`, MAC is 17 chars, IPv4 15 (+6 with `:port`), IPv6 39
// (+6 port, +11 `%scope`), UUID 36, fourcc 32, resource 62, range 45,
// `%pE` escaped input is at most the 256-byte data pool -> 4x256.
// A push past the end is dropped, never a panic, so a bound
// miscalculation degrades to a truncated string; the differential gate
// (531 cases) pins the outputs, so any such truncation would fail loud.
// ---------------------------------------------------------------------------

/// Append-only fixed stack buffer; derefs to the written bytes.
pub struct SBuf<const N: usize> {
    buf: [u8; N],
    len: usize,
}

impl<const N: usize> Default for SBuf<N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const N: usize> SBuf<N> {
    pub const fn new() -> Self {
        SBuf {
            buf: [0; N],
            len: 0,
        }
    }
    pub fn push(&mut self, b: u8) {
        if self.len < N {
            self.buf[self.len] = b;
            self.len += 1;
        }
    }
    pub fn extend_from_slice(&mut self, s: &[u8]) {
        for &b in s {
            self.push(b);
        }
    }
    pub fn as_slice(&self) -> &[u8] {
        &self.buf[..self.len]
    }
}

impl<const N: usize> core::ops::Deref for SBuf<N> {
    type Target = [u8];
    fn deref(&self) -> &[u8] {
        self.as_slice()
    }
}

// ---------------------------------------------------------------------------
// hex helpers (lib/hexdump.c: hex_asc / hex_asc_upper)
// ---------------------------------------------------------------------------

pub const HEX_ASC: &[u8; 16] = b"0123456789abcdef";
pub const HEX_ASC_UPPER: &[u8; 16] = b"0123456789ABCDEF";

fn hex_asc_lo(x: u8) -> u8 {
    HEX_ASC[(x & 0x0f) as usize]
}
fn hex_asc_hi(x: u8) -> u8 {
    HEX_ASC[((x & 0xf0) >> 4) as usize]
}
fn hex_byte_pack<const N: usize>(out: &mut SBuf<N>, byte: u8) {
    out.push(hex_asc_hi(byte));
    out.push(hex_asc_lo(byte));
}
fn hex_byte_pack_upper<const N: usize>(out: &mut SBuf<N>, byte: u8) {
    out.push(HEX_ASC_UPPER[((byte & 0xf0) >> 4) as usize]);
    out.push(HEX_ASC_UPPER[(byte & 0x0f) as usize]);
}

// ---------------------------------------------------------------------------
// put_dec (lib/vsprintf.c): two digits at a time via decpair.
// decpair[r] as u16 LE = ('0' + r%10) | (('0' + r/10) << 8).
// ---------------------------------------------------------------------------

fn decpair(r: u32) -> (u8, u8) {
    (b'0' + (r % 10) as u8, b'0' + (r / 10) as u8)
}

fn put_dec_pair(buf: &mut [u8], pos: &mut usize, r: u32) {
    let (lo, hi) = decpair(r);
    buf[*pos] = lo;
    buf[*pos + 1] = hi;
    *pos += 2;
}

/// `put_dec_trunc8`: 1 <= r < 10^8. Returns the number of bytes advanced.
/// The last pair is always written as 2 bytes but only 1 counted when
/// r < 10, exactly like the C (the stale second byte is never read).
fn put_dec_trunc8(buf: &mut [u8], mut r: u32) -> usize {
    let mut pos = 0usize;
    if r < 100 {
        put_dec_pair(buf, &mut pos, r);
        return if r < 10 { pos - 1 } else { pos };
    }
    let mut q = ((r as u64).wrapping_mul(0x28f5c29) >> 32) as u32;
    put_dec_pair(buf, &mut pos, r - 100 * q);
    if q < 100 {
        r = q;
        put_dec_pair(buf, &mut pos, r);
        return if r < 10 { pos - 1 } else { pos };
    }
    r = ((q as u64).wrapping_mul(0x28f5c29) >> 32) as u32;
    put_dec_pair(buf, &mut pos, q - 100 * r);
    if r < 100 {
        put_dec_pair(buf, &mut pos, r);
        return if r < 10 { pos - 1 } else { pos };
    }
    q = (r.wrapping_mul(0x147b)) >> 19;
    put_dec_pair(buf, &mut pos, r - 100 * q);
    put_dec_pair(buf, &mut pos, q);
    if q < 10 { pos - 1 } else { pos }
}

/// `put_dec_full8`: 0 <= r < 10^8, always 8 bytes.
fn put_dec_full8(buf: &mut [u8], r: u32) -> usize {
    let mut pos = 0usize;
    let mut q = ((r as u64).wrapping_mul(0x28f5c29) >> 32) as u32;
    put_dec_pair(buf, &mut pos, r - 100 * q);
    let r2 = ((q as u64).wrapping_mul(0x28f5c29) >> 32) as u32;
    put_dec_pair(buf, &mut pos, q - 100 * r2);
    q = (r2.wrapping_mul(0x147b)) >> 19;
    put_dec_pair(buf, &mut pos, r2 - 100 * q);
    put_dec_pair(buf, &mut pos, q);
    pos
}

/// `put_dec`: decimal digits of `n` into `buf` (reversed in `tmp`, like the
/// C: the caller reverses them). Returns the digit count.
fn put_dec(buf: &mut [u8], mut n: u64) -> usize {
    let mut pos = 0usize;
    if n >= 100_000_000 {
        let rem = (n % 100_000_000) as u32;
        n /= 100_000_000;
        pos += put_dec_full8(&mut buf[pos..], rem);
    }
    if n >= 100_000_000 {
        let rem = (n % 100_000_000) as u32;
        n /= 100_000_000;
        pos += put_dec_full8(&mut buf[pos..], rem);
    }
    pos += put_dec_trunc8(&mut buf[pos..], n as u32);
    pos
}

// ---------------------------------------------------------------------------
// number()
// ---------------------------------------------------------------------------

pub fn number(out: &mut Out, num: u64, spec: PrintfSpec) {
    let mut tmp = [0u8; 24];
    let mut sign: u8 = 0;
    let locase: u8 = spec.flags & SMALL;
    let need_pfx = (spec.flags & SPECIAL) != 0 && spec.base != 10;
    let is_zero = num == 0;
    let mut field_width = spec.field_width;
    let mut precision = spec.precision as i32;
    let mut num = num;

    if (spec.flags & SIGN) != 0 {
        if (num as i64) < 0 {
            sign = b'-';
            num = (num as i64).wrapping_neg() as u64;
            field_width -= 1;
        } else if (spec.flags & PLUS) != 0 {
            sign = b'+';
            field_width -= 1;
        } else if (spec.flags & SPACE) != 0 {
            sign = b' ';
            field_width -= 1;
        }
    }
    if need_pfx {
        if spec.base == 16 {
            field_width -= 2;
        } else if !is_zero {
            field_width -= 1;
        }
    }

    // Generate the digits in tmp[] in reverse order.
    let mut i: usize = 0;
    if num < spec.base as u64 {
        tmp[i] = HEX_ASC_UPPER[num as usize] | locase;
        i += 1;
    } else if spec.base != 10 {
        let mask: u64 = spec.base as u64 - 1;
        let shift: u32 = if spec.base == 16 { 4 } else { 3 };
        loop {
            tmp[i] = HEX_ASC_UPPER[((num as u8) as u64 & mask) as usize] | locase;
            i += 1;
            num >>= shift;
            if num == 0 {
                break;
            }
        }
    } else {
        i = put_dec(&mut tmp, num);
    }

    if (i as i32) > precision {
        precision = i as i32;
    }
    field_width -= precision;
    if (spec.flags & (ZEROPAD | LEFT)) == 0 {
        while {
            field_width -= 1;
            field_width >= 0
        } {
            out.put(b' ');
        }
    }
    if sign != 0 {
        out.put(sign);
    }
    if need_pfx {
        if spec.base == 16 || !is_zero {
            out.put(b'0');
        }
        if spec.base == 16 {
            out.put(b'X' | locase);
        }
    }
    if (spec.flags & LEFT) == 0 {
        let c = b' ' + (spec.flags & ZEROPAD);
        while {
            field_width -= 1;
            field_width >= 0
        } {
            out.put(c);
        }
    }
    while (i as i32) <= {
        precision -= 1;
        precision
    } {
        out.put(b'0');
    }
    while i > 0 {
        i -= 1;
        out.put(tmp[i]);
    }
    while {
        field_width -= 1;
        field_width >= 0
    } {
        out.put(b' ');
    }
}

fn special_hex_spec(size: i32) -> PrintfSpec {
    PrintfSpec::new(SPECIAL | SMALL | ZEROPAD, 16, -1, 2 + 2 * size)
}

pub fn special_hex_number(out: &mut Out, num: u64, size: i32) {
    number(out, num, special_hex_spec(size));
}

/// Format a number into a fresh scratch (like the C helpers that build into
/// a fixed temp buffer and then copy it out).
fn format_number(num: u64, spec: PrintfSpec) -> SBuf<64> {
    let mut buf = [0u8; 64];
    let n = {
        let mut out = Out::new(&mut buf, 64);
        number(&mut out, num, spec);
        out.pos.min(64)
    };
    let mut s = SBuf::<64>::new();
    s.extend_from_slice(&buf[..n]);
    s
}

/// `num_to_str(buf, size, num, width)`: returns the chars written, 0 if it
/// does not fit. `buf` is the caller's scratch; only the first `n` bytes
/// are defined (the C writes at most `size` bytes).
pub fn num_to_str(buf: &mut [u8], size: i32, num: u64, width: u32) -> i32 {
    let mut tmp = [0u8; 24];
    let len: i32 = if num <= 9 {
        tmp[0] = b'0' + num as u8;
        1
    } else {
        put_dec(&mut tmp, num) as i32
    };
    let width = width as i32;
    if len > size || width > size {
        return 0;
    }
    let mut w = 0i32;
    if width > len {
        w = width - len;
        for idx in 0..w {
            buf[idx as usize] = b' ';
        }
    }
    for idx in 0..len {
        buf[(idx + w) as usize] = tmp[(len - idx - 1) as usize];
    }
    len + w
}

// ---------------------------------------------------------------------------
// move_right / widen_string / string* / check_pointer
// ---------------------------------------------------------------------------

pub fn widen_string(out: &mut Out, n: i32, spec: PrintfSpec) {
    if n >= spec.field_width {
        return;
    }
    let spaces = (spec.field_width - n) as usize;
    if (spec.flags & LEFT) == 0 {
        let start = out.pos - n as usize;
        out.move_right(start, n as usize, spaces);
        out.pos += spaces;
    } else {
        for _ in 0..spaces {
            out.put(b' ');
        }
    }
}

/// C `string_nocheck`: copy up to `precision` chars (precision -1 means
/// "until NUL"), then field-width padding. `s` must contain a NUL (all
/// our slices do: pool slices end at the pool NUL, temps are NUL
/// terminated); running off the end is treated as NUL.
pub fn string_nocheck(out: &mut Out, s: &[u8], spec: PrintfSpec) {
    let mut len: i32 = 0;
    let mut lim = spec.precision as i32;
    let mut i = 0usize;
    while lim != 0 {
        lim -= 1;
        if i >= s.len() {
            break;
        }
        let c = s[i];
        i += 1;
        if c == 0 {
            break;
        }
        out.put(c);
        len += 1;
    }
    widen_string(out, len, spec);
}

pub fn error_string(out: &mut Out, s: &[u8], spec: PrintfSpec) {
    let mut spec = spec;
    if spec.precision == -1 {
        spec.precision = 2 * 8; // 2 * sizeof(void *)
    }
    string_nocheck(out, s, spec);
}

fn is_err_value(ptr: u64) -> bool {
    ptr >= (0u64.wrapping_sub(MAX_ERRNO))
}

fn check_pointer_msg(ptr: u64) -> Option<&'static [u8]> {
    if ptr == 0 {
        return Some(b"(null)");
    }
    if ptr < PAGE_SIZE || is_err_value(ptr) {
        return Some(b"(efault)");
    }
    None
}

/// Returns true when the pointer was bad (message already written).
fn check_pointer(out: &mut Out, ptr: u64, spec: PrintfSpec) -> bool {
    if let Some(msg) = check_pointer_msg(ptr) {
        error_string(out, msg, spec);
        true
    } else {
        false
    }
}

// errname tables, generated from errname.c (x86-64, asm-generic errno names).
// errname(err) returns the name WITH a leading '-' for err <= 0,
// without it for err > 0; NULL (None) when the number has no name.
const ERRNAME_0: [Option<&str>; 301] = [
    None,
    Some("-EPERM"),
    Some("-ENOENT"),
    Some("-ESRCH"),
    Some("-EINTR"),
    Some("-EIO"),
    Some("-ENXIO"),
    Some("-E2BIG"),
    Some("-ENOEXEC"),
    Some("-EBADF"),
    Some("-ECHILD"),
    Some("-EAGAIN"),
    Some("-ENOMEM"),
    Some("-EACCES"),
    Some("-EFAULT"),
    Some("-ENOTBLK"),
    Some("-EBUSY"),
    Some("-EEXIST"),
    Some("-EXDEV"),
    Some("-ENODEV"),
    Some("-ENOTDIR"),
    Some("-EISDIR"),
    Some("-EINVAL"),
    Some("-ENFILE"),
    Some("-EMFILE"),
    Some("-ENOTTY"),
    Some("-ETXTBSY"),
    Some("-EFBIG"),
    Some("-ENOSPC"),
    Some("-ESPIPE"),
    Some("-EROFS"),
    Some("-EMLINK"),
    Some("-EPIPE"),
    Some("-EDOM"),
    Some("-ERANGE"),
    Some("-EDEADLK"),
    Some("-ENAMETOOLONG"),
    Some("-ENOLCK"),
    Some("-ENOSYS"),
    Some("-ENOTEMPTY"),
    Some("-ELOOP"),
    None,
    Some("-ENOMSG"),
    Some("-EIDRM"),
    Some("-ECHRNG"),
    Some("-EL2NSYNC"),
    Some("-EL3HLT"),
    Some("-EL3RST"),
    Some("-ELNRNG"),
    Some("-EUNATCH"),
    Some("-ENOCSI"),
    Some("-EL2HLT"),
    Some("-EBADE"),
    Some("-EBADR"),
    Some("-EXFULL"),
    Some("-ENOANO"),
    Some("-EBADRQC"),
    Some("-EBADSLT"),
    None,
    Some("-EBFONT"),
    Some("-ENOSTR"),
    Some("-ENODATA"),
    Some("-ETIME"),
    Some("-ENOSR"),
    Some("-ENONET"),
    Some("-ENOPKG"),
    Some("-EREMOTE"),
    Some("-ENOLINK"),
    Some("-EADV"),
    Some("-ESRMNT"),
    Some("-ECOMM"),
    Some("-EPROTO"),
    Some("-EMULTIHOP"),
    Some("-EDOTDOT"),
    Some("-EBADMSG"),
    Some("-EOVERFLOW"),
    Some("-ENOTUNIQ"),
    Some("-EBADFD"),
    Some("-EREMCHG"),
    Some("-ELIBACC"),
    Some("-ELIBBAD"),
    Some("-ELIBSCN"),
    Some("-ELIBMAX"),
    Some("-ELIBEXEC"),
    Some("-EILSEQ"),
    Some("-ERESTART"),
    Some("-ESTRPIPE"),
    Some("-EUSERS"),
    Some("-ENOTSOCK"),
    Some("-EDESTADDRREQ"),
    Some("-EMSGSIZE"),
    Some("-EPROTOTYPE"),
    Some("-ENOPROTOOPT"),
    Some("-EPROTONOSUPPORT"),
    Some("-ESOCKTNOSUPPORT"),
    Some("-EOPNOTSUPP"),
    Some("-EPFNOSUPPORT"),
    Some("-EAFNOSUPPORT"),
    Some("-EADDRINUSE"),
    Some("-EADDRNOTAVAIL"),
    Some("-ENETDOWN"),
    Some("-ENETUNREACH"),
    Some("-ENETRESET"),
    Some("-ECONNABORTED"),
    Some("-ECONNRESET"),
    Some("-ENOBUFS"),
    Some("-EISCONN"),
    Some("-ENOTCONN"),
    Some("-ESHUTDOWN"),
    Some("-ETOOMANYREFS"),
    Some("-ETIMEDOUT"),
    Some("-ECONNREFUSED"),
    Some("-EHOSTDOWN"),
    Some("-EHOSTUNREACH"),
    Some("-EALREADY"),
    Some("-EINPROGRESS"),
    Some("-ESTALE"),
    Some("-EUCLEAN"),
    Some("-ENOTNAM"),
    Some("-ENAVAIL"),
    Some("-EISNAM"),
    Some("-EREMOTEIO"),
    Some("-EDQUOT"),
    Some("-ENOMEDIUM"),
    Some("-EMEDIUMTYPE"),
    Some("-ECANCELED"),
    Some("-ENOKEY"),
    Some("-EKEYEXPIRED"),
    Some("-EKEYREVOKED"),
    Some("-EKEYREJECTED"),
    Some("-EOWNERDEAD"),
    Some("-ENOTRECOVERABLE"),
    Some("-ERFKILL"),
    Some("-EHWPOISON"),
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
];
const ERRNAME_512: [Option<&str>; 39] = [
    Some("-ERESTARTSYS"),
    Some("-ERESTARTNOINTR"),
    Some("-ERESTARTNOHAND"),
    Some("-ENOIOCTLCMD"),
    Some("-ERESTART_RESTARTBLOCK"),
    Some("-EPROBE_DEFER"),
    Some("-EOPENSTALE"),
    Some("-ENOPARAM"),
    None,
    Some("-EBADHANDLE"),
    Some("-ENOTSYNC"),
    Some("-EBADCOOKIE"),
    Some("-ENOTSUPP"),
    Some("-ETOOSMALL"),
    Some("-ESERVERFAULT"),
    Some("-EBADTYPE"),
    Some("-EJUKEBOX"),
    Some("-EIOCBQUEUED"),
    Some("-ERECALLCONFLICT"),
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
];

fn errname(err: i32) -> Option<&'static str> {
    let aerr = err.unsigned_abs();
    let name = if (aerr as usize) < ERRNAME_0.len() {
        ERRNAME_0[aerr as usize]
    } else if aerr >= 512 && ((aerr - 512) as usize) < ERRNAME_512.len() {
        ERRNAME_512[(aerr - 512) as usize]
    } else {
        None
    }?;
    if err > 0 {
        Some(&name[1..])
    } else {
        Some(name)
    }
}

/// `siphash_1u64` (SipHash-2-4) over the 8 little-endian bytes of `v`.
fn siphash_1u64(v: u64, k0: u64, k1: u64) -> u64 {
    let mut v0: u64 = 0x736f6d6570736575 ^ k0;
    let mut v1: u64 = 0x646f72616e646f6d ^ k1;
    let mut v2: u64 = 0x6c7967656e657261 ^ k0;
    let mut v3: u64 = 0x7465646279746573 ^ k1;
    let m = v;
    v3 ^= m;
    for _ in 0..2 {
        (v0, v1, v2, v3) = sipround(v0, v1, v2, v3);
    }
    v0 ^= m;
    let b: u64 = 8 << 56;
    v3 ^= b;
    for _ in 0..2 {
        (v0, v1, v2, v3) = sipround(v0, v1, v2, v3);
    }
    v0 ^= b;
    v2 ^= 0xff;
    for _ in 0..4 {
        (v0, v1, v2, v3) = sipround(v0, v1, v2, v3);
    }
    v0 ^ v1 ^ v2 ^ v3
}

fn sipround(mut v0: u64, mut v1: u64, mut v2: u64, mut v3: u64) -> (u64, u64, u64, u64) {
    v0 = v0.wrapping_add(v1);
    v1 = v1.rotate_left(13);
    v1 ^= v0;
    v0 = v0.rotate_left(32);
    v2 = v2.wrapping_add(v3);
    v3 = v3.rotate_left(16);
    v3 ^= v2;
    v0 = v0.wrapping_add(v3);
    v3 = v3.rotate_left(21);
    v3 ^= v0;
    v2 = v2.wrapping_add(v1);
    v1 = v1.rotate_left(17);
    v1 ^= v2;
    v2 = v2.rotate_left(32);
    (v0, v1, v2, v3)
}

/// `__ptr_to_hashval`: SipHash-2-4 of the pointer with the fixed harness
/// key, masked to 32 bits. (The key is always filled in the harness: the
/// constructor runs at load.)
fn ptr_to_hashval(ptr: u64) -> u64 {
    let k0 = u64::from_le_bytes(PTR_KEY[0..8].try_into().unwrap());
    let k1 = u64::from_le_bytes(PTR_KEY[8..16].try_into().unwrap());
    siphash_1u64(ptr, k0, k1) & 0xffff_ffff
}

fn pointer_string(out: &mut Out, ptr: u64, spec: PrintfSpec) {
    let mut spec = spec;
    spec.base = 16;
    spec.flags |= SMALL;
    if spec.field_width == -1 {
        spec.field_width = 2 * 8;
        spec.flags |= ZEROPAD;
    }
    number(out, ptr, spec);
}

fn ptr_to_id(out: &mut Out, ptr: u64, spec: PrintfSpec) {
    if ptr == 0 || is_err_value(ptr) {
        pointer_string(out, ptr, spec);
        return;
    }
    // debug_boot_weak_hash is never enabled in the harness (early_param
    // is a no-op), so the hash_long path is dead here.
    let hashval = ptr_to_hashval(ptr);
    pointer_string(out, hashval, spec);
}

fn default_pointer(out: &mut Out, ptr: u64, spec: PrintfSpec, env: &Env) {
    if env.no_hash_pointers {
        pointer_string(out, ptr, spec);
    } else {
        ptr_to_id(out, ptr, spec);
    }
}

fn restricted_pointer(out: &mut Out, ptr: u64, spec: PrintfSpec, env: &Env) {
    match env.kptr_restrict {
        0 => default_pointer(out, ptr, spec, env),
        1 => {
            // in_hardirq() / in_serving_softirq() / in_nmi() are all
            // false in the harness, so the "pK-error" path is dead;
            // has_capability_noaudit() is always false, and the
            // harness cred has euid == uid and egid == gid, so the
            // pointer is always hidden.
            pointer_string(out, 0, spec);
        }
        _ => pointer_string(out, 0, spec),
    }
}

fn err_ptr(out: &mut Out, ptr: u64, spec: PrintfSpec) {
    let err = ptr as i64 as i32;
    if let Some(sym) = errname(err) {
        string_nocheck(out, sym.as_bytes(), spec);
        return;
    }
    let mut spec = spec;
    spec.flags |= SIGN;
    spec.base = 10;
    number(out, err as i64 as u64, spec);
}

// ---------------------------------------------------------------------------
// argument model: the C drivers pass typed va_args; the Rust drivers build
// the same sequence from the same rng stream. Pool pointers are offsets
// (the C pointers are never printed, only dereferenced for content).
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug)]
pub enum VaFmt {
    /// "in=%d/%x" with (int)a, (unsigned)b
    InDx(i64, i64),
    /// "s=%s" with strpool+soff
    Str(usize),
    /// "%5.2s|%c" with strpool+soff, (int)(a & 0x7f)
    StrC(usize, i64),
}

#[derive(Clone, Copy, Debug)]
pub enum Arg {
    I(i64),
    U(u64),
    C(i64),
    /// %s / %pus / %pks: offset into strpool (slice runs to the pool end,
    /// which is NUL terminated).
    S(usize),
    /// %s with NULL
    SNull,
    /// %s with a low (< PAGE_SIZE) or ERR_PTR pointer
    SBad,
    /// value pointer (%p / %px / %pK / %pe / %pS / %ps / %pB)
    P(u64),
    /// offset into env.data (deref extensions: %pM/%pI/%ph/%pb/%pE/%pU/...)
    Pool(usize),
    /// struct sockaddr (env picks sa4/sa6 by family)
    Sock,
    Resource,
    Range,
    Rtc,
    Timespec,
    Time64,
    /// leaf dentry (env holds the leaf-to-root chain)
    Dentry,
    /// leaf fwnode (env holds the leaf-to-root chain)
    Fwnode,
    VaFmt(VaFmt),
}

#[derive(Clone, Copy, Debug, Default)]
pub struct Rtc {
    pub sec: i32,
    pub min: i32,
    pub hour: i32,
    pub mday: i32,
    pub mon: i32,
    pub year: i32,
    pub wday: i32,
    pub yday: i32,
    pub isdst: i32,
}

#[derive(Clone, Copy, Debug, Default)]
pub struct Timespec {
    pub sec: i64,
    pub nsec: i64,
}

/// The harness environment: pools, fake objects, and the two globals
/// (`kptr_restrict`, `no_hash_pointers`) the drivers mutate.
pub struct Env {
    pub data: [u8; DSZ],
    pub strpool: [u8; SPSZ],
    pub kptr_restrict: i32,
    pub no_hash_pointers: bool,
    /// sockaddr family: AF_INET (2), AF_INET6 (10), or 99 (unknown)
    pub sa_family: u16,
    pub sa4_port: u16,
    pub sa4_addr: [u8; 4],
    pub sa6_port: u16,
    pub sa6_flowinfo: u32,
    pub sa6_addr: [u8; 16],
    pub sa6_scope: u32,
    pub res_start: u64,
    pub res_end: u64,
    pub res_flags: u64,
    pub range_start: u64,
    pub range_end: u64,
    pub rtc: Rtc,
    pub ts: Timespec,
    pub t64: i64,
    /// dentry chain, leaf first; [3] is the root (empty name). These are
    /// strpool OFFSETS, not copies: the C keeps `d_name.name` as a live
    /// pointer into strpool, so a later `lay_str` that overwrites the
    /// region changes (or truncates/extends) the name. A snapshot copy
    /// diverged from the C after 56 seq ops (seed -1: leaf "kvVBBRi"
    /// became "Mkcxv" in the C, the copy still said "kvVBBRi").
    /// [3] is SPSZ (past the end) so the live read yields "".
    pub dentry_offs: [usize; 4],
    /// fwnode chain, leaf first: name strpool offsets (live, same reason).
    pub fwnode_name_offs: [usize; 3],
    pub fwnode_prefixes: [[u8; 2]; 3],
    pub fwnode_prefix_lens: [usize; 3],
}

impl Default for Env {
    fn default() -> Self {
        Self::new()
    }
}

impl Env {
    pub fn new() -> Self {
        Env {
            data: [0; DSZ],
            strpool: [0; SPSZ],
            kptr_restrict: 0,
            no_hash_pointers: false,
            sa_family: 2,
            sa4_port: 0,
            sa4_addr: [0; 4],
            sa6_port: 0,
            sa6_flowinfo: 0,
            sa6_addr: [0; 16],
            sa6_scope: 0,
            res_start: 0,
            res_end: 0,
            res_flags: 0,
            range_start: 0,
            range_end: 0,
            rtc: Rtc::default(),
            ts: Timespec::default(),
            t64: 0,
            dentry_offs: [0; 4],
            fwnode_name_offs: [0; 3],
            fwnode_prefixes: [[0; 2]; 3],
            fwnode_prefix_lens: [0; 3],
        }
    }
    /// A data-pool byte; past the end reads 0 (the C reads into the
    /// zero-filled memory that follows `data` in .bss; the corpus never
    /// goes there: max doff+len is 232 < 256).
    pub fn data_byte(&self, off: usize) -> u8 {
        self.data.get(off).copied().unwrap_or(0)
    }
    pub fn data_u64(&self, off: usize) -> u64 {
        let mut b = [0u8; 8];
        for (i, slot) in b.iter_mut().enumerate() {
            *slot = self.data_byte(off + i);
        }
        u64::from_le_bytes(b)
    }
    pub fn data_u32(&self, off: usize) -> u32 {
        let mut b = [0u8; 4];
        for (i, slot) in b.iter_mut().enumerate() {
            *slot = self.data_byte(off + i);
        }
        u32::from_le_bytes(b)
    }
}

// ---------------------------------------------------------------------------
// ctype: the kernel `_ctype[]` table (lib/ctype.c, v7.4-rc3), NOT the C
// locale. The table below was generated mechanically from the vendored
// `ctype.c`; the predicates match `linux/ctype.h` bit for bit.
//
// This matters: the kernel table marks bytes 160-255 printable (_P/_U/_L)
// and 128-159 not printable (0), while ASCII-only predicates return false
// for every high byte. The ASCII-only `isprint` made `%pE` octal-escape
// Latin-1 bytes the kernel passes through raw (20/531 diff mismatches,
// all in `wrap_vsprintf_seq` via fidx 29 `%*pE`; e.g. 0xEC is printable
// per the table but 0x8D is not). `tolower` is the kernel `__tolower`
// (only A-Z folds), not the `_tolower` bit-5 shortcut.
// ---------------------------------------------------------------------------

/// Kernel `_ctype` class bits (`linux/ctype.h`); only the bits the
/// predicates below use are named (cntrl 0x08 and white space 0x20
/// appear in the table as literals, no predicate needs them).
const CTYPE_U: u8 = 0x01; // upper
const CTYPE_L: u8 = 0x02; // lower
const CTYPE_D: u8 = 0x04; // digit
const CTYPE_P: u8 = 0x10; // punct
const CTYPE_X: u8 = 0x40; // hex digit
const CTYPE_SP: u8 = 0x80; // hard space (0x20)

/// `_ctype[]` from `lib/ctype.c` (v7.4-rc3), transcribed mechanically.
const CTYPE: [u8; 256] = [
    0x08, 0x08, 0x08, 0x08, 0x08, 0x08, 0x08, 0x08, 0x08, 0x28, 0x28, 0x28, 0x28, 0x28, 0x08, 0x08,
    0x08, 0x08, 0x08, 0x08, 0x08, 0x08, 0x08, 0x08, 0x08, 0x08, 0x08, 0x08, 0x08, 0x08, 0x08, 0x08,
    0xa0, 0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x10,
    0x04, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04, 0x10, 0x10, 0x10, 0x10, 0x10, 0x10,
    0x10, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01,
    0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x10, 0x10, 0x10, 0x10, 0x10,
    0x10, 0x42, 0x42, 0x42, 0x42, 0x42, 0x42, 0x02, 0x02, 0x02, 0x02, 0x02, 0x02, 0x02, 0x02, 0x02,
    0x02, 0x02, 0x02, 0x02, 0x02, 0x02, 0x02, 0x02, 0x02, 0x02, 0x02, 0x10, 0x10, 0x10, 0x10, 0x08,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0xa0, 0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x10,
    0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x10,
    0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01,
    0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x10, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x02,
    0x02, 0x02, 0x02, 0x02, 0x02, 0x02, 0x02, 0x02, 0x02, 0x02, 0x02, 0x02, 0x02, 0x02, 0x02, 0x02,
    0x02, 0x02, 0x02, 0x02, 0x02, 0x02, 0x02, 0x10, 0x02, 0x02, 0x02, 0x02, 0x02, 0x02, 0x02, 0x02,
];

fn isdigit(c: u8) -> bool {
    // The kernel's isdigit is the plain range check, never the table.
    c.is_ascii_digit()
}
fn isalpha(c: u8) -> bool {
    CTYPE[c as usize] & (CTYPE_U | CTYPE_L) != 0
}
fn isalnum(c: u8) -> bool {
    CTYPE[c as usize] & (CTYPE_U | CTYPE_L | CTYPE_D) != 0
}
fn isxdigit(c: u8) -> bool {
    CTYPE[c as usize] & (CTYPE_D | CTYPE_X) != 0
}
fn isprint(c: u8) -> bool {
    CTYPE[c as usize] & (CTYPE_P | CTYPE_U | CTYPE_L | CTYPE_D | CTYPE_SP) != 0
}
fn isascii(c: u8) -> bool {
    c <= 0x7f
}
fn tolower(c: u8) -> u8 {
    if CTYPE[c as usize] & CTYPE_U != 0 {
        c - b'A' + b'a'
    } else {
        c
    }
}

/// Read a format byte; past the end is the NUL terminator.
fn fb_at(fb: &[u8], pos: usize) -> u8 {
    fb.get(pos).copied().unwrap_or(0)
}

fn skip_atoi(fb: &[u8], pos: &mut usize) -> i32 {
    let mut i: i32 = 0;
    loop {
        i = i
            .wrapping_mul(10)
            .wrapping_add((fb_at(fb, *pos).wrapping_sub(b'0')) as i32);
        *pos += 1;
        if !isdigit(fb_at(fb, *pos)) {
            break;
        }
    }
    i
}

fn spec_flag(c: u8) -> u8 {
    // spec_flag_array indexed by (c - 32); size 17.
    let idx = c.wrapping_sub(32);
    match idx {
        0 => SPACE,
        3 => SPECIAL,
        11 => PLUS,
        13 => LEFT,
        16 => ZEROPAD,
        _ => 0,
    }
}

// ---------------------------------------------------------------------------
// format_decode
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum FmtState {
    None,
    Num,
    Width,
    Precision,
    Char,
    Str,
    Ptr,
    PercentChar,
    Invalid,
}

#[derive(Clone, Copy)]
struct Fmt {
    pos: usize,
    state: FmtState,
    size: usize,
}

/// lookup_state entry: (state, size, flags_or_double_size, base).
/// state is `FmtState::None` for length modifiers (size != 0) and for
/// invalid conversions (size == 0).
fn lookup(c: u8) -> (FmtState, usize, u8, u8) {
    use FmtState::*;
    match c {
        b'l' => (None, 8, 8, 0),
        b'L' => (None, 8, 0, 0),
        b'h' => (None, 2, 1, 0),
        b'H' => (None, 1, 0, 0),
        b'z' => (None, 8, 0, 0),
        b't' => (None, 8, 0, 0),
        b'c' => (Char, 0, 0, 0),
        b's' => (Str, 0, 0, 0),
        b'p' => (Ptr, 0, 0, 0),
        b'%' => (PercentChar, 0, 0, 0),
        b'o' => (Num, 0, 0, 8),
        b'x' => (Num, 0, SMALL, 16),
        b'X' => (Num, 0, 0, 16),
        b'd' => (Num, 0, SIGN, 10),
        b'i' => (Num, 0, SIGN, 10),
        b'u' => (Num, 0, 0, 10),
        _ => (None, 0, 0, 0),
    }
}

fn format_decode_qualifier(f: &mut Fmt, spec: &mut PrintfSpec, fb: &[u8]) {
    spec.base = 10;
    f.state = FmtState::Num;
    f.size = 4; // sizeof(int)
    let c = fb_at(fb, f.pos);
    let mut e = lookup(c);
    if e.1 != 0 {
        f.size = e.1;
        if e.2 != 0 && fb_at(fb, f.pos) == fb_at(fb, f.pos + 1) {
            f.size = e.2 as usize;
            f.pos += 1;
        }
        f.pos += 1;
        e = lookup(fb_at(fb, f.pos));
    }
    if e.0 != FmtState::None {
        if e.3 != 0 {
            spec.base = e.3;
        }
        spec.flags |= e.2;
        f.state = e.0;
        f.pos += 1;
        return;
    }
    f.state = FmtState::Invalid;
}

fn format_decode_precision(f: &mut Fmt, spec: &mut PrintfSpec, fb: &[u8]) {
    spec.precision = -1;
    if fb_at(fb, f.pos) == b'.' {
        f.pos += 1;
        if isdigit(fb_at(fb, f.pos)) {
            set_precision(spec, skip_atoi(fb, &mut f.pos));
        } else if fb_at(fb, f.pos) == b'*' {
            f.state = FmtState::Precision;
            f.pos += 1;
            return;
        }
    }
    format_decode_qualifier(f, spec, fb);
}

fn format_decode(f: &mut Fmt, spec: &mut PrintfSpec, fb: &[u8]) {
    // we finished early by reading the field width
    if f.state == FmtState::Width {
        if spec.field_width < 0 {
            spec.field_width = -spec.field_width;
            spec.flags |= LEFT;
        }
        f.state = FmtState::None;
        format_decode_precision(f, spec, fb);
        return;
    }
    // we finished early by reading the precision
    if f.state == FmtState::Precision {
        if spec.precision < 0 {
            spec.precision = 0;
        }
        f.state = FmtState::None;
        format_decode_qualifier(f, spec, fb);
        return;
    }

    f.state = FmtState::None;
    let start = f.pos;
    while f.pos < fb.len() && fb[f.pos] != b'%' {
        f.pos += 1;
    }
    // Return the current non-format string.
    if f.pos != start || f.pos >= fb.len() {
        return;
    }

    // Process flags. This also skips the first '%'.
    spec.flags = 0;
    loop {
        f.pos += 1;
        let flag = spec_flag(fb_at(fb, f.pos));
        spec.flags |= flag;
        if flag == 0 {
            break;
        }
    }

    // get field width
    spec.field_width = -1;
    if isdigit(fb_at(fb, f.pos)) {
        set_field_width(spec, skip_atoi(fb, &mut f.pos));
    } else if fb_at(fb, f.pos) == b'*' {
        f.state = FmtState::Width;
        f.pos += 1;
        return;
    }

    format_decode_precision(f, spec, fb);
}

fn convert_num_spec(val: u32, size: usize, spec: PrintfSpec) -> u64 {
    let shift = 32 - size * 8;
    let v = val.wrapping_shl(shift as u32);
    if (spec.flags & SIGN) == 0 {
        (v >> shift) as u64
    } else {
        ((v as i32) >> shift) as i64 as u64
    }
}

// ---------------------------------------------------------------------------
// vsnprintf engine
// ---------------------------------------------------------------------------

fn arg_i32(a: Arg) -> i32 {
    match a {
        Arg::I(v) => v as i32,
        Arg::U(v) => v as i32,
        Arg::C(v) => v as i32,
        _ => 0,
    }
}

fn arg_u64(a: Arg) -> u64 {
    match a {
        Arg::I(v) => v as u64,
        Arg::U(v) => v,
        Arg::C(v) => v as u64,
        Arg::P(v) => v,
        _ => 0,
    }
}

/// `%s` / `%pus` / `%pks` argument: the string, after check_pointer.
fn arg_string(out: &mut Out, a: Arg, spec: PrintfSpec, env: &Env) {
    match a {
        Arg::S(off) => {
            string_nocheck(out, &env.strpool[off..], spec);
        }
        Arg::SNull => {
            check_pointer(out, 0, spec);
        }
        Arg::SBad => {
            // (char *)0x100 and (char *)-14 both print "(efault)".
            check_pointer(out, 0x100, spec);
        }
        _ => {}
    }
}

pub fn vsnprintf(out: &mut Out, fmt: &[u8], args: &[Arg], env: &Env) -> i32 {
    if out.size > i32::MAX as usize {
        return 0;
    }
    let mut spec = PrintfSpec::zero();
    let mut f = Fmt {
        pos: 0,
        state: FmtState::None,
        size: 4,
    };
    let mut argi = 0usize;

    while f.pos < fmt.len() {
        let old_pos = f.pos;
        format_decode(&mut f, &mut spec, fmt);
        match f.state {
            FmtState::None => {
                out.put_counted(&fmt[old_pos..f.pos]);
            }
            FmtState::Num => {
                let num: u64 = if f.size > 4 {
                    let a = args[argi];
                    argi += 1;
                    arg_u64(a)
                } else {
                    let a = args[argi];
                    argi += 1;
                    convert_num_spec(arg_i32(a) as u32, f.size, spec)
                };
                number(out, num, spec);
            }
            FmtState::Width => {
                let w = arg_i32(args[argi]);
                argi += 1;
                set_field_width(&mut spec, w);
            }
            FmtState::Precision => {
                let p = arg_i32(args[argi]);
                argi += 1;
                set_precision(&mut spec, p);
            }
            FmtState::Char => {
                if (spec.flags & LEFT) == 0 {
                    while {
                        spec.field_width -= 1;
                        spec.field_width > 0
                    } {
                        out.put(b' ');
                    }
                }
                let c = arg_i32(args[argi]) as u8;
                argi += 1;
                out.put(c);
                while {
                    spec.field_width -= 1;
                    spec.field_width > 0
                } {
                    out.put(b' ');
                }
            }
            FmtState::Str => {
                let a = args[argi];
                argi += 1;
                arg_string(out, a, spec, env);
            }
            FmtState::Ptr => {
                let a = args[argi];
                argi += 1;
                pointer(out, fmt, f.pos, a, spec, env);
                while f.pos < fmt.len() && isalnum(fmt[f.pos]) {
                    f.pos += 1;
                }
            }
            FmtState::PercentChar => {
                out.put(b'%');
            }
            FmtState::Invalid => {
                break;
            }
        }
    }

    out.terminate();
    let ret = out.pos;
    if ret > i32::MAX as usize {
        i32::MAX
    } else {
        ret as i32
    }
}

/// `vscnprintf`: chars actually written (size 0 -> 0).
pub fn vscnprintf(out: &mut Out, fmt: &[u8], args: &[Arg], env: &Env) -> i32 {
    if out.size == 0 {
        return 0;
    }
    let i = vsnprintf(out, fmt, args, env);
    if (i as usize) < out.size {
        i
    } else {
        (out.size - 1) as i32
    }
}

/// `vsprintf` / `sprintf`: unbounded (INT_MAX); the caller's buffer is the
/// real limit, exactly as in the C (the corpus formats are bounded).
pub fn vsprintf(out: &mut Out, fmt: &[u8], args: &[Arg], env: &Env) -> i32 {
    let saved = out.size;
    out.size = i32::MAX as usize;
    let r = vsnprintf(out, fmt, args, env);
    out.size = saved;
    r
}

// ---------------------------------------------------------------------------
// string_escape_mem (lib/string_helpers.c)
// ---------------------------------------------------------------------------

const ESCAPE_SPACE: u32 = 1;
const ESCAPE_SPECIAL: u32 = 2;
const ESCAPE_NULL: u32 = 4;
const ESCAPE_OCTAL: u32 = 8;
const ESCAPE_ANY: u32 = ESCAPE_SPACE | ESCAPE_OCTAL | ESCAPE_SPECIAL | ESCAPE_NULL;
const ESCAPE_NP: u32 = 16;
const ESCAPE_ANY_NP: u32 = ESCAPE_ANY | ESCAPE_NP;
const ESCAPE_HEX: u32 = 32;

/// Full escaped output for `src` (the C writes it bounded and returns the
/// total length; the caller advances by the total).
fn string_escape_mem(src: &[u8], flags: u32) -> SBuf<1024> {
    let mut out = SBuf::<1024>::new();
    for &c in src {
        if isascii(c) && isprint(c) && (flags & 128) != 0 {
            out.push(c);
            continue;
        }
        if isprint(c) && (flags & ESCAPE_NP) != 0 {
            out.push(c);
            continue;
        }
        if isascii(c) && (flags & 64) != 0 {
            out.push(c);
            continue;
        }
        if (flags & ESCAPE_SPACE) != 0 {
            let to = match c {
                b'\n' => Some(b'n'),
                b'\r' => Some(b'r'),
                b'\t' => Some(b't'),
                0x0b => Some(b'v'),
                0x0c => Some(b'f'),
                _ => None,
            };
            if let Some(to) = to {
                out.push(b'\\');
                out.push(to);
                continue;
            }
        }
        if (flags & ESCAPE_SPECIAL) != 0 {
            let to = match c {
                b'\\' => Some(b'\\'),
                0x07 => Some(b'a'),
                0x1b => Some(b'e'),
                b'"' => Some(b'"'),
                _ => None,
            };
            if let Some(to) = to {
                out.push(b'\\');
                out.push(to);
                continue;
            }
        }
        if (flags & ESCAPE_NULL) != 0 && c == 0 {
            out.push(b'\\');
            out.push(b'0');
            continue;
        }
        if (flags & ESCAPE_OCTAL) != 0 {
            out.push(b'\\');
            out.push(((c >> 6) & 0x07) + b'0');
            out.push(((c >> 3) & 0x07) + b'0');
            out.push((c & 0x07) + b'0');
            continue;
        }
        if (flags & ESCAPE_HEX) != 0 {
            out.push(b'\\');
            out.push(b'x');
            out.push(hex_asc_hi(c));
            out.push(hex_asc_lo(c));
            continue;
        }
        out.push(c);
    }
    out
}

fn escaped_string(out: &mut Out, data: &[u8], spec: PrintfSpec, ext: &[u8]) {
    if spec.field_width == 0 {
        return;
    }
    let mut flags: u32 = 0;
    let mut count = 1usize;
    loop {
        match fb_at(ext, count) {
            b'a' => flags |= ESCAPE_ANY,
            b'c' => flags |= ESCAPE_SPECIAL,
            b'h' => flags |= ESCAPE_HEX,
            b'n' => flags |= ESCAPE_NULL,
            b'o' => flags |= ESCAPE_OCTAL,
            b'p' => flags |= ESCAPE_NP,
            b's' => flags |= ESCAPE_SPACE,
            _ => break,
        }
        count += 1;
    }
    if flags == 0 {
        flags = ESCAPE_ANY_NP;
    }
    let len = if spec.field_width < 0 {
        1
    } else {
        spec.field_width as usize
    };
    let input = &data[..len.min(data.len())];
    let escaped = string_escape_mem(input, flags);
    out.put_counted(&escaped);
}

// ---------------------------------------------------------------------------
// time64_to_tm (kernel/time/timeconv.c) + time/date extensions
// ---------------------------------------------------------------------------

fn div_s64_rem(a: i64, b: i64) -> (i64, i64) {
    (a / b, a % b)
}

#[derive(Clone, Copy, Default)]
struct Tm {
    sec: i32,
    min: i32,
    hour: i32,
    mday: i32,
    mon: i32,
    year: i64,
    wday: i32,
    yday: i32,
}

fn time64_to_tm(totalsecs: i64) -> Tm {
    const SECS_PER_DAY: i64 = 86400;
    const SECS_PER_HOUR: i64 = 3600;
    let (mut days, remainder) = div_s64_rem(totalsecs, SECS_PER_DAY);
    let mut rem = remainder;
    while rem < 0 {
        rem += SECS_PER_DAY;
        days -= 1;
    }
    while rem >= SECS_PER_DAY {
        rem -= SECS_PER_DAY;
        days += 1;
    }
    let hour = (rem / SECS_PER_HOUR) as i32;
    let rem = rem % SECS_PER_HOUR;
    let min = (rem / 60) as i32;
    let sec = (rem % 60) as i32;

    let (_, mut wday_rem) = div_s64_rem(days.wrapping_add(4), 7);
    if wday_rem < 0 {
        wday_rem += 7;
    }
    let wday = wday_rem as i32;

    let udays: u64 = (days as u64).wrapping_add(2305843009213814918);
    let mut u64tmp: u64 = (4u64).wrapping_mul(udays).wrapping_add(3);
    let century: u64 = u64tmp / 146097;
    u64tmp %= 146097;
    let day_of_century: u32 = (u64tmp / 4) as u32;
    let u32tmp: u32 = (4u32).wrapping_mul(day_of_century).wrapping_add(3);
    u64tmp = (2939745u64).wrapping_mul(u32tmp as u64);
    let year_of_century: u32 = (u64tmp >> 32) as u32;
    let day_of_year: u32 = ((u64tmp as u32) / 2939745) / 4;
    let mut year: u64 = (100u64)
        .wrapping_mul(century)
        .wrapping_add(year_of_century as u64);
    let is_leap_year = if year_of_century != 0 {
        year_of_century.is_multiple_of(4)
    } else {
        century.is_multiple_of(4)
    };
    let u32tmp2: u32 = (2141u32).wrapping_mul(day_of_year).wrapping_add(132377);
    let month: u32 = u32tmp2 >> 16;
    let day: u32 = ((u32tmp2 as u16) as u32) / 2141;
    let is_jan_or_feb = day_of_year >= 306;
    year = year
        .wrapping_add(is_jan_or_feb as u64)
        .wrapping_sub(6313183731940000);
    let month = if is_jan_or_feb {
        month.wrapping_sub(12)
    } else {
        month
    };
    let day = day + 1;
    let day_of_year = if is_jan_or_feb {
        day_of_year.wrapping_add((-306i32) as u32)
    } else {
        day_of_year.wrapping_add(59 + is_leap_year as u32)
    };
    Tm {
        sec,
        min,
        hour,
        mday: day as i32,
        mon: month as i32,
        year: (year.wrapping_sub(1900)) as i64,
        wday,
        yday: day_of_year as i32,
    }
}

fn date_str(out: &mut Out, tm: &Rtc, raw: bool) {
    let year = tm.year + if raw { 0 } else { 1900 };
    let mon = tm.mon + if raw { 0 } else { 1 };
    number(out, year as i64 as u64, DEFAULT_DEC04_SPEC);
    out.put(b'-');
    number(out, mon as i64 as u64, DEFAULT_DEC02_SPEC);
    out.put(b'-');
    number(out, tm.mday as i64 as u64, DEFAULT_DEC02_SPEC);
}

fn time_str(out: &mut Out, tm: &Rtc) {
    number(out, tm.hour as i64 as u64, DEFAULT_DEC02_SPEC);
    out.put(b':');
    number(out, tm.min as i64 as u64, DEFAULT_DEC02_SPEC);
    out.put(b':');
    number(out, tm.sec as i64 as u64, DEFAULT_DEC02_SPEC);
}

fn rtc_str(out: &mut Out, tm: &Rtc, ext: &[u8]) {
    // ext starts at 't'; fmt[1] is 'R', the options start at ext[2].
    let mut have_t = true;
    let mut have_d = true;
    let mut raw = false;
    let mut iso = true;
    let mut count = 2usize;
    match fb_at(ext, count) {
        b'd' => {
            have_t = false;
            count += 1;
        }
        b't' => {
            have_d = false;
            count += 1;
        }
        _ => {}
    }
    loop {
        match fb_at(ext, count) {
            b'r' => raw = true,
            b's' => iso = false,
            _ => break,
        }
        count += 1;
    }
    if have_d {
        date_str(out, tm, raw);
    }
    if have_d && have_t {
        out.put(if iso { b'T' } else { b' ' });
    }
    if have_t {
        time_str(out, tm);
    }
}

fn time64_str(out: &mut Out, time: i64, ext: &[u8]) {
    let tm = time64_to_tm(time);
    let rtc = Rtc {
        sec: tm.sec,
        min: tm.min,
        hour: tm.hour,
        mday: tm.mday,
        mon: tm.mon,
        year: tm.year as i32,
        wday: tm.wday,
        yday: tm.yday,
        isdst: 0,
    };
    rtc_str(out, &rtc, ext);
}

fn timespec64_str(out: &mut Out, ts: &Timespec, ext: &[u8]) {
    if fb_at(ext, 2) == b'p' {
        number(out, ts.sec as u64, DEFAULT_DEC_SPEC);
    } else {
        time64_str(out, ts.sec, ext);
    }
    out.put(b'.');
    number(out, ts.nsec as u64, DEFAULT_DEC09_SPEC);
}

fn time_and_date(out: &mut Out, arg: Arg, spec: PrintfSpec, ext: &[u8], env: &Env) {
    match fb_at(ext, 1) {
        b'R' => rtc_str(out, &env.rtc, ext),
        b'S' => timespec64_str(out, &env.ts, ext),
        b'T' => time64_str(out, env.t64, ext),
        _ => error_string(out, b"(%pt?)", spec),
    }
    let _ = arg;
}

// ---------------------------------------------------------------------------
// mac / ip
// ---------------------------------------------------------------------------

fn mac_address_string(out: &mut Out, addr: &[u8], spec: PrintfSpec, ext: &[u8]) {
    let mut mac = SBuf::<18>::new();
    let mut separator = b':';
    let mut reversed = false;
    let mut uc = false;
    match fb_at(ext, 1) {
        b'F' => {
            uc = fb_at(ext, 2) == b'U';
            separator = b'-';
        }
        b'R' => {
            uc = fb_at(ext, 2) == b'U';
            reversed = true;
        }
        b'U' => uc = true,
        _ => {}
    }
    for i in 0..6 {
        let byte = if reversed { addr[5 - i] } else { addr[i] };
        if uc {
            hex_byte_pack_upper(&mut mac, byte);
        } else {
            hex_byte_pack(&mut mac, byte);
        }
        if fb_at(ext, 0) == b'M' && i != 5 {
            mac.push(separator);
        }
    }
    string_nocheck(out, &mac, spec);
}

fn ip4_string<const N: usize>(p: &mut SBuf<N>, addr: &[u8], fmt: &[u8]) {
    let leading_zeros = fb_at(fmt, 0) == b'i';
    let (mut index, step): (i32, i32) = match fb_at(fmt, 2) {
        b'h' => (3, -1), // little-endian host
        b'l' => (3, -1),
        _ => (0, 1),
    };
    for i in 0..4 {
        let mut temp = [0u8; 4];
        let digits = put_dec_trunc8(&mut temp, addr[index as usize] as u32);
        if leading_zeros {
            if digits < 3 {
                p.push(b'0');
            }
            if digits < 2 {
                p.push(b'0');
            }
        }
        for d in (0..digits).rev() {
            p.push(temp[d]);
        }
        if i < 3 {
            p.push(b'.');
        }
        index += step;
    }
}

fn ipv6_addr_v4mapped(addr: &[u8]) -> bool {
    addr[0..10].iter().all(|&b| b == 0) && addr[10] == 0xff && addr[11] == 0xff
}

fn ipv6_addr_is_isatap(addr: &[u8]) -> bool {
    (addr[8] == 0x00 || addr[8] == 0x02) && addr[9] == 0x00 && addr[10] == 0x5e && addr[11] == 0xfe
}

fn ip6_compressed_string<const N: usize>(p: &mut SBuf<N>, addr: &[u8]) {
    let use_ipv4 = ipv6_addr_v4mapped(addr) || ipv6_addr_is_isatap(addr);
    let range = if use_ipv4 { 6 } else { 8 };
    let mut zerolength = [0u8; 8];
    for (i, z) in zerolength.iter_mut().take(range).enumerate() {
        let mut j = i;
        while j < range {
            let word = u16::from_be_bytes([addr[2 * j], addr[2 * j + 1]]);
            if word != 0 {
                break;
            }
            *z += 1;
            j += 1;
        }
    }
    let mut longest: i32 = 1;
    let mut colonpos: i32 = -1;
    for (i, &z) in zerolength.iter().take(range).enumerate() {
        if (z as i32) > longest {
            longest = z as i32;
            colonpos = i as i32;
        }
    }
    if longest == 1 {
        colonpos = -1;
    }
    let mut needcolon = false;
    let mut i: i32 = 0;
    while i < range as i32 {
        if i == colonpos {
            if needcolon || i == 0 {
                p.push(b':');
            }
            p.push(b':');
            needcolon = false;
            i += longest - 1;
            i += 1;
            continue;
        }
        if needcolon {
            p.push(b':');
        }
        let word = u16::from_be_bytes([addr[2 * i as usize], addr[2 * i as usize + 1]]);
        let hi = (word >> 8) as u8;
        let lo = (word & 0xff) as u8;
        if hi != 0 {
            if hi > 0x0f {
                hex_byte_pack(p, hi);
            } else {
                p.push(hex_asc_lo(hi));
            }
            hex_byte_pack(p, lo);
        } else if lo > 0x0f {
            hex_byte_pack(p, lo);
        } else {
            p.push(hex_asc_lo(lo));
        }
        needcolon = true;
        i += 1;
    }
    if use_ipv4 {
        if needcolon {
            p.push(b':');
        }
        ip4_string(p, &addr[12..16], b"I4");
    }
}

fn ip6_string<const N: usize>(p: &mut SBuf<N>, addr: &[u8], fmt: &[u8]) {
    for i in 0..8 {
        hex_byte_pack(p, addr[2 * i]);
        hex_byte_pack(p, addr[2 * i + 1]);
        if fb_at(fmt, 0) == b'I' && i != 7 {
            p.push(b':');
        }
    }
}

fn ip6_addr_string(out: &mut Out, addr: &[u8], spec: PrintfSpec, ext: &[u8]) {
    let mut ip6 = SBuf::<48>::new();
    if fb_at(ext, 0) == b'I' && fb_at(ext, 2) == b'c' {
        ip6_compressed_string(&mut ip6, addr);
    } else {
        ip6_string(&mut ip6, addr, ext);
    }
    string_nocheck(out, &ip6, spec);
}

fn ip4_addr_string(out: &mut Out, addr: &[u8], spec: PrintfSpec, ext: &[u8]) {
    let mut ip4 = SBuf::<16>::new();
    ip4_string(&mut ip4, addr, ext);
    string_nocheck(out, &ip4, spec);
}

fn ip6_addr_string_sa(out: &mut Out, spec: PrintfSpec, ext: &[u8], env: &Env) {
    let mut have_p = false;
    let mut have_s = false;
    let mut have_f = false;
    let mut have_c = false;
    // ext starts at 'I'/'i'; the option scan starts at ext[2].
    let mut k = 2usize;
    while isalpha(fb_at(ext, k)) {
        match fb_at(ext, k) {
            b'p' => have_p = true,
            b'f' => have_f = true,
            b's' => have_s = true,
            b'c' => have_c = true,
            _ => {}
        }
        k += 1;
    }
    let mut ip6 = SBuf::<64>::new();
    let off: usize = if have_p || have_s || have_f {
        ip6.push(b'[');
        1
    } else {
        0
    };
    let _ = off;
    let fmt6 = [fb_at(ext, 0), b'6'];
    if fb_at(ext, 0) == b'I' && have_c {
        ip6_compressed_string(&mut ip6, &env.sa6_addr);
    } else {
        ip6_string(&mut ip6, &env.sa6_addr, &fmt6);
    }
    if have_p || have_s || have_f {
        ip6.push(b']');
    }
    if have_p {
        ip6.push(b':');
        ip6.extend_from_slice(&format_number(env.sa6_port.swap_bytes() as u64, spec));
    }
    if have_f {
        ip6.push(b'/');
        ip6.extend_from_slice(&format_number(
            (env.sa6_flowinfo & 0x0fff_ffff).swap_bytes() as u64,
            spec,
        ));
    }
    if have_s {
        ip6.push(b'%');
        ip6.extend_from_slice(&format_number(env.sa6_scope as u64, spec));
    }
    string_nocheck(out, &ip6, spec);
}

fn ip4_addr_string_sa(out: &mut Out, spec: PrintfSpec, ext: &[u8], env: &Env) {
    let mut have_p = false;
    let mut fmt4 = [fb_at(ext, 0), b'4', 0u8];
    let mut k = 2usize;
    while isalpha(fb_at(ext, k)) {
        match fb_at(ext, k) {
            b'p' => have_p = true,
            b'h' | b'l' | b'n' | b'b' => fmt4[2] = fb_at(ext, k),
            _ => {}
        }
        k += 1;
    }
    let mut ip4 = SBuf::<24>::new();
    ip4_string(&mut ip4, &env.sa4_addr, &fmt4);
    if have_p {
        ip4.push(b':');
        ip4.extend_from_slice(&format_number(env.sa4_port.swap_bytes() as u64, spec));
    }
    string_nocheck(out, &ip4, spec);
}

fn ip_addr_string(out: &mut Out, arg: Arg, spec: PrintfSpec, ext: &[u8], env: &Env) {
    match fb_at(ext, 1) {
        b'6' => {
            if let Arg::Pool(off) = arg {
                let mut addr = [0u8; 16];
                for (i, slot) in addr.iter_mut().enumerate() {
                    *slot = env.data_byte(off + i);
                }
                ip6_addr_string(out, &addr, spec, ext);
            }
        }
        b'4' => {
            if let Arg::Pool(off) = arg {
                let mut addr = [0u8; 4];
                for (i, slot) in addr.iter_mut().enumerate() {
                    *slot = env.data_byte(off + i);
                }
                ip4_addr_string(out, &addr, spec, ext);
            }
        }
        b'S' => match env.sa_family {
            2 => ip4_addr_string_sa(out, spec, ext, env),
            10 => ip6_addr_string_sa(out, spec, ext, env),
            _ => error_string(out, b"(einval)", spec),
        },
        _ => {
            let msg = if fb_at(ext, 0) == b'i' {
                b"(%pi?)".as_slice()
            } else {
                b"(%pI?)".as_slice()
            };
            error_string(out, msg, spec);
        }
    }
}

// ---------------------------------------------------------------------------
// uuid / hex / bitmap / fourcc / netdev / address
// ---------------------------------------------------------------------------

const UUID_INDEX: [usize; 16] = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15];
const GUID_INDEX: [usize; 16] = [3, 2, 1, 0, 5, 4, 7, 6, 8, 9, 10, 11, 12, 13, 14, 15];

fn uuid_string(out: &mut Out, addr: &[u8], spec: PrintfSpec, ext: &[u8]) {
    let mut uuid = SBuf::<37>::new();
    let mut index = UUID_INDEX;
    let mut uc = false;
    match fb_at(ext, 1) {
        b'L' => {
            uc = true;
            index = GUID_INDEX;
        }
        b'l' => index = GUID_INDEX,
        b'B' => uc = true,
        _ => {}
    }
    for i in 0..16 {
        if uc {
            hex_byte_pack_upper(&mut uuid, addr[index[i]]);
        } else {
            hex_byte_pack(&mut uuid, addr[index[i]]);
        }
        match i {
            3 | 5 | 7 | 9 => uuid.push(b'-'),
            _ => {}
        }
    }
    string_nocheck(out, &uuid, spec);
}

fn hex_string(out: &mut Out, addr: &[u8], spec: PrintfSpec, ext: &[u8]) {
    if spec.field_width == 0 {
        return;
    }
    let separator: u8 = match fb_at(ext, 1) {
        b'C' => b':',
        b'D' => b'-',
        b'N' => 0,
        _ => b' ',
    };
    let len = if spec.field_width > 0 {
        (spec.field_width as usize).min(64)
    } else {
        1
    };
    for (i, &byte) in addr[..len].iter().enumerate() {
        out.put(hex_asc_hi(byte));
        out.put(hex_asc_lo(byte));
        if separator != 0 && i != len - 1 {
            out.put(separator);
        }
    }
}

fn bitmap_string(out: &mut Out, bitmap: &[u8], spec: PrintfSpec) {
    const CHUNKSZ: i32 = 32;
    let nr_bits = spec.field_width.max(0);
    let word = |i: i32| -> u64 {
        // bitmap[word] as unsigned long (LE u64), word = i / 64
        let w = (i / 64) as usize;
        let mut b = [0u8; 8];
        for (k, slot) in b.iter_mut().enumerate() {
            *slot = bitmap.get(w * 8 + k).copied().unwrap_or(0);
        }
        u64::from_le_bytes(b)
    };
    let mut chunksz = nr_bits & (CHUNKSZ - 1);
    if chunksz == 0 {
        chunksz = CHUNKSZ;
    }
    let mut first = true;
    let mut i = (nr_bits + CHUNKSZ - 1) / CHUNKSZ * CHUNKSZ - CHUNKSZ;
    while i >= 0 {
        let chunkmask: u64 = (1u64 << chunksz) - 1;
        let bit = i % 64;
        let val = (word(i) >> bit) & chunkmask;
        if !first {
            out.put(b',');
        }
        first = false;
        let nspec = PrintfSpec::new(SMALL | ZEROPAD, 16, 0, (chunksz + 3) / 4);
        number(out, val, nspec);
        chunksz = CHUNKSZ;
        i -= CHUNKSZ;
    }
}

fn find_next_bit(bitmap: &[u8], size: usize, offset: usize) -> usize {
    let mut i = offset;
    while i < size {
        let byte = bitmap.get(i / 8).copied().unwrap_or(0);
        if (byte >> (i % 8)) & 1 == 1 {
            return i;
        }
        i += 1;
    }
    size
}

fn find_next_zero_bit(bitmap: &[u8], size: usize, offset: usize) -> usize {
    let mut i = offset;
    while i < size {
        let byte = bitmap.get(i / 8).copied().unwrap_or(0);
        if (byte >> (i % 8)) & 1 == 0 {
            return i;
        }
        i += 1;
    }
    size
}

fn bitmap_list_string(out: &mut Out, bitmap: &[u8], spec: PrintfSpec) {
    let nr_bits = spec.field_width.max(0) as usize;
    let mut first = true;
    let mut rbot = find_next_bit(bitmap, nr_bits, 0);
    let mut rtop = find_next_zero_bit(bitmap, nr_bits, rbot);
    while rbot < nr_bits {
        if !first {
            out.put(b',');
        }
        first = false;
        number(out, rbot as u64, DEFAULT_DEC_SPEC);
        if rtop != rbot + 1 {
            out.put(b'-');
            number(out, (rtop - 1) as u64, DEFAULT_DEC_SPEC);
        }
        rbot = find_next_bit(bitmap, nr_bits, rtop);
        rtop = find_next_zero_bit(bitmap, nr_bits, rbot);
    }
}

fn netdev_bits(out: &mut Out, pool: u64, spec: PrintfSpec, ext: &[u8]) {
    match fb_at(ext, 1) {
        b'F' => special_hex_number(out, pool, 8),
        _ => error_string(out, b"(%pN?)", spec),
    }
}

fn fourcc_string(out: &mut Out, data: &[u8], spec: PrintfSpec, ext: &[u8]) {
    if fb_at(ext, 1) != b'c' {
        error_string(out, b"(%p4?)", spec);
        return;
    }
    let mut orig = u32::from_le_bytes([data[0], data[1], data[2], data[3]]);
    let mut pixel_fmt = false;
    match fb_at(ext, 2) {
        b'h' => {
            if fb_at(ext, 3) == b'R' {
                orig = orig.swap_bytes();
            }
        }
        b'l' => {}
        b'b' => orig = orig.swap_bytes(),
        b'c' => pixel_fmt = true,
        _ => {
            error_string(out, b"(%p4?)", spec);
            return;
        }
    }
    let val = if pixel_fmt {
        (orig & !(1u32 << 31)).swap_bytes()
    } else {
        orig
    };
    let mut output = SBuf::<32>::new();
    for i in 0..4 {
        let c = (val >> ((3 - i) * 8)) as u8;
        output.push(if isascii(c) && isprint(c) { c } else { b'.' });
    }
    if pixel_fmt {
        output.push(b' ');
        if orig & (1u32 << 31) != 0 {
            output.extend_from_slice(b"big-endian");
        } else {
            output.extend_from_slice(b"little-endian");
        }
    }
    output.push(b' ');
    output.push(b'(');
    output.extend_from_slice(&format_number(orig as u64, special_hex_spec(4)));
    output.push(b')');
    string_nocheck(out, &output, spec);
}

fn address_val(out: &mut Out, pool: u64, spec: PrintfSpec) {
    // fmt[1] 'd' (dma) and default (phys) both read 8 bytes on LP64.
    special_hex_number(out, pool, 8);
    let _ = spec;
}

// ---------------------------------------------------------------------------
// resource / range
// ---------------------------------------------------------------------------

const IORESOURCE_IO: u64 = 0x0000_0100;
const IORESOURCE_MEM: u64 = 0x0000_0200;
const IORESOURCE_IRQ: u64 = 0x0000_0400;
const IORESOURCE_DMA: u64 = 0x0000_0800;
const IORESOURCE_BUS: u64 = 0x0000_1000;
const IORESOURCE_PREFETCH: u64 = 0x0000_2000;
const IORESOURCE_MEM_64: u64 = 0x0010_0000;
const IORESOURCE_WINDOW: u64 = 0x0020_0000;
const IORESOURCE_DISABLED: u64 = 0x1000_0000;
const IORESOURCE_UNSET: u64 = 0x2000_0000;

fn hex_range<const N: usize>(sym: &mut SBuf<N>, start_val: u64, end_val: u64, spec: PrintfSpec) {
    sym.extend_from_slice(&format_number(start_val, spec));
    if start_val != end_val {
        sym.push(b'-');
        sym.extend_from_slice(&format_number(end_val, spec));
    }
}

fn resource_string(out: &mut Out, spec: PrintfSpec, ext: &[u8], env: &Env) {
    let io_spec = PrintfSpec::new(SPECIAL | SMALL | ZEROPAD, 16, -1, 6);
    let mem_spec = PrintfSpec::new(SPECIAL | SMALL | ZEROPAD, 16, -1, 10);
    let bus_spec = PrintfSpec::new(SMALL | ZEROPAD, 16, -1, 2);
    let flags = env.res_flags;
    let mut sym = SBuf::<75>::new();
    let mut decode = fb_at(ext, 0) == b'R';
    let specp: PrintfSpec;
    sym.push(b'[');
    if (flags & IORESOURCE_IO) != 0 {
        sym.extend_from_slice(b"io  ");
        specp = io_spec;
    } else if (flags & IORESOURCE_MEM) != 0 {
        sym.extend_from_slice(b"mem ");
        specp = mem_spec;
    } else if (flags & IORESOURCE_IRQ) != 0 {
        sym.extend_from_slice(b"irq ");
        specp = DEFAULT_DEC_SPEC;
    } else if (flags & IORESOURCE_DMA) != 0 {
        sym.extend_from_slice(b"dma ");
        specp = DEFAULT_DEC_SPEC;
    } else if (flags & IORESOURCE_BUS) != 0 {
        sym.extend_from_slice(b"bus ");
        specp = bus_spec;
    } else {
        sym.extend_from_slice(b"??? ");
        specp = mem_spec;
        decode = false;
    }
    // The C writes the labels with string_nocheck(str_spec) where
    // str_spec is { precision: 10, LEFT, width: -1 }: verbatim, since
    // every label is shorter than 10 chars.
    let size = env.res_end.wrapping_sub(env.res_start).wrapping_add(1);
    if decode && (flags & IORESOURCE_UNSET) != 0 {
        sym.extend_from_slice(b"size ");
        hex_range(&mut sym, size, size, specp);
    } else {
        hex_range(&mut sym, env.res_start, env.res_end, specp);
    }
    if decode {
        if (flags & IORESOURCE_MEM_64) != 0 {
            sym.extend_from_slice(b" 64bit");
        }
        if (flags & IORESOURCE_PREFETCH) != 0 {
            sym.extend_from_slice(b" pref");
        }
        if (flags & IORESOURCE_WINDOW) != 0 {
            sym.extend_from_slice(b" window");
        }
        if (flags & IORESOURCE_DISABLED) != 0 {
            sym.extend_from_slice(b" disabled");
        }
    } else {
        sym.extend_from_slice(b" flags ");
        sym.extend_from_slice(&format_number(flags, DEFAULT_FLAG_SPEC));
    }
    sym.push(b']');
    string_nocheck(out, &sym, spec);
}

fn range_string(out: &mut Out, spec: PrintfSpec, env: &Env) {
    let mut sym = SBuf::<46>::new();
    sym.extend_from_slice(b"[range ");
    hex_range(
        &mut sym,
        env.range_start,
        env.range_end,
        special_hex_spec(8),
    );
    sym.push(b']');
    string_nocheck(out, &sym, spec);
}

// ---------------------------------------------------------------------------
// dentry / fwnode
// ---------------------------------------------------------------------------

/// NUL-terminated string at a strpool offset, read live: the C keeps
/// dentry/fwnode names as pointers into strpool, so the bytes are whatever
/// `lay_str` last left there, up to the next NUL (or the end of the pool;
/// past the end reads as NUL, like the C reading into zero-filled .bss).
fn live_str(env: &Env, off: usize) -> &[u8] {
    let start = off.min(SPSZ);
    let mut end = start;
    while end < SPSZ && env.strpool[end] != 0 {
        end += 1;
    }
    &env.strpool[start..end]
}

fn dentry_name(out: &mut Out, spec: PrintfSpec, ext: &[u8], env: &Env) {
    let depth: usize = match fb_at(ext, 1) {
        b'2' | b'3' | b'4' => (fb_at(ext, 1) - b'0') as usize,
        _ => 1,
    };
    // Collect leaf-to-root names; the root (index 3) ends the walk.
    let mut collected: [&[u8]; 4] = [&[]; 4];
    let mut ncollected = 0usize;
    for i in 0..depth.min(4) {
        collected[ncollected] = live_str(env, env.dentry_offs[i]);
        ncollected += 1;
        if i == 3 {
            break;
        }
    }
    let mut idx = ncollected - 1;
    let mut s = collected[idx];
    let mut spos = 0usize;
    let mut n: i32 = 0;
    while n != spec.precision as i32 {
        let c = if spos < s.len() {
            let c = s[spos];
            spos += 1;
            c
        } else {
            0
        };
        if c == 0 {
            if idx == 0 {
                break;
            }
            idx -= 1;
            s = collected[idx];
            spos = 0;
            out.put(b'/');
        } else {
            out.put(c);
        }
        n += 1;
    }
    widen_string(out, n, spec);
}

fn fwnode_full_name_string(out: &mut Out, env: &Env) {
    // root first: chain is stored leaf-first.
    for i in (0..3).rev() {
        let prefix = &env.fwnode_prefixes[i][..env.fwnode_prefix_lens[i]];
        let name = live_str(env, env.fwnode_name_offs[i]);
        string_nocheck(out, prefix, DEFAULT_STR_SPEC);
        string_nocheck(out, name, DEFAULT_STR_SPEC);
    }
}

fn fwnode_string(out: &mut Out, spec: PrintfSpec, ext: &[u8], env: &Env) {
    // ext starts at 'f'; the sub-format starts at ext[1].
    if fb_at(ext, 1) != b'w' {
        error_string(out, b"(%pf?)", spec);
        return;
    }
    let start = out.pos;
    match fb_at(ext, 2) {
        b'P' => {
            let name = live_str(env, env.fwnode_name_offs[0]);
            let mut str_spec = spec;
            str_spec.field_width = -1;
            string_nocheck(out, name, str_spec);
        }
        _ => fwnode_full_name_string(out, env),
    }
    let total = (out.pos - start) as i32;
    widen_string(out, total, spec);
}

fn device_node_string(out: &mut Out, spec: PrintfSpec, ext: &[u8]) {
    // ext starts at 'O'; the sub-format starts at ext[1].
    if fb_at(ext, 1) != b'F' {
        error_string(out, b"(%pO?)", spec);
        return;
    }
    // CONFIG_OF is off in the harness.
    error_string(out, b"(%pOF?)", spec);
}

// ---------------------------------------------------------------------------
// flags (%pG, placeholder tables)
// ---------------------------------------------------------------------------

fn format_flags(out: &mut Out, flags: u64) {
    // Empty tables: the loop never runs; a nonzero value falls through
    // to the plain number.
    if flags != 0 {
        number(out, flags, DEFAULT_FLAG_SPEC);
    }
}

fn format_page_flags(out: &mut Out, flags: u64) {
    number(out, flags, DEFAULT_FLAG_SPEC);
    out.put(b'(');
    // main_flags = flags & PAGEFLAGS_MASK (0); all pff widths are 0.
    out.put(b')');
}

fn flags_string(out: &mut Out, pool_off: usize, spec: PrintfSpec, ext: &[u8], env: &Env) {
    match fb_at(ext, 1) {
        b'p' => format_page_flags(out, env.data_u64(pool_off)),
        b'v' => format_flags(out, env.data_u64(pool_off)),
        b'g' => format_flags(out, env.data_u32(pool_off) as u64),
        _ => error_string(out, b"(%pG?)", spec),
    }
}

// ---------------------------------------------------------------------------
// va_format (%pV): recursive vsnprintf into the same Out.
// ---------------------------------------------------------------------------

fn va_format(out: &mut Out, vafmt: VaFmt, env: &Env) {
    match vafmt {
        VaFmt::InDx(a, b) => {
            let args = [Arg::I(a), Arg::I(b)];
            vsnprintf(out, b"in=%d/%x", &args, env);
        }
        VaFmt::Str(soff) => {
            let args = [Arg::S(soff)];
            vsnprintf(out, b"s=%s", &args, env);
        }
        VaFmt::StrC(soff, c) => {
            let args = [Arg::S(soff), Arg::C(c)];
            vsnprintf(out, b"%5.2s|%c", &args, env);
        }
    }
}

// ---------------------------------------------------------------------------
// symbol_string (no CONFIG_KALLSYMS: plain hex) + pointer() dispatch
// ---------------------------------------------------------------------------

fn symbol_string(out: &mut Out, ptr: u64, spec: PrintfSpec) {
    let _ = spec;
    special_hex_number(out, ptr, 8);
}

fn resource_or_range(out: &mut Out, spec: PrintfSpec, ext: &[u8], env: &Env) {
    if fb_at(ext, 0) == b'r' && fb_at(ext, 1) == b'a' {
        range_string(out, spec, env);
    } else {
        resource_string(out, spec, ext, env);
    }
}

/// The `%p` extension dispatch. `ext` is the format text after `%p`
/// (ext[0] is the extension letter, or 0 for a bare `%p`).
fn pointer(out: &mut Out, fmt: &[u8], ext_pos: usize, arg: Arg, spec: PrintfSpec, env: &Env) {
    let ext = &fmt[ext_pos..];
    let pval = match arg {
        Arg::P(v) => v,
        _ => 0,
    };
    match fb_at(ext, 0) {
        b'S' | b's' | b'B' => symbol_string(out, pval, spec),
        b'R' | b'r' => resource_or_range(out, spec, ext, env),
        b'h' => {
            if let Arg::Pool(off) = arg {
                hex_string(out, &env.data[off..], spec, ext);
            }
        }
        b'b' => {
            if let Arg::Pool(off) = arg {
                if fb_at(ext, 1) == b'l' {
                    bitmap_list_string(out, &env.data[off..], spec);
                } else {
                    bitmap_string(out, &env.data[off..], spec);
                }
            }
        }
        b'M' | b'm' => {
            if let Arg::Pool(off) = arg {
                mac_address_string(out, &env.data[off..off + 6], spec, ext);
            }
        }
        b'I' | b'i' => ip_addr_string(out, arg, spec, ext, env),
        b'E' => {
            if let Arg::Pool(off) = arg {
                escaped_string(out, &env.data[off..], spec, ext);
            }
        }
        b'U' => {
            if let Arg::Pool(off) = arg {
                uuid_string(out, &env.data[off..off + 16], spec, ext);
            }
        }
        b'V' => {
            if let Arg::VaFmt(v) = arg {
                va_format(out, v, env);
            }
        }
        b'K' => restricted_pointer(out, pval, spec, env),
        b'N' => {
            if let Arg::Pool(off) = arg {
                netdev_bits(out, env.data_u64(off), spec, ext);
            }
        }
        b'4' => {
            if let Arg::Pool(off) = arg {
                fourcc_string(out, &env.data[off..off + 4], spec, ext);
            }
        }
        b'a' => {
            if let Arg::Pool(off) = arg {
                address_val(out, env.data_u64(off), spec);
            }
        }
        b'd' => dentry_name(out, spec, ext, env),
        b't' => time_and_date(out, arg, spec, ext, env),
        b'C' => error_string(out, b"(%pC?)", spec),
        b'D' => dentry_name(out, spec, ext, env),
        b'G' => {
            if let Arg::Pool(off) = arg {
                flags_string(out, off, spec, ext, env);
            }
        }
        b'O' => device_node_string(out, spec, ext),
        b'f' => fwnode_string(out, spec, ext, env),
        b'A' => error_string(out, b"(%pA?)", spec),
        b'x' => pointer_string(out, pval, spec),
        b'e' => {
            // %pe with a non-ERR_PTR gets treated as plain %p.
            if !is_err_value(pval) {
                default_pointer(out, pval, spec, env);
            } else {
                err_ptr(out, pval, spec);
            }
        }
        b'u' | b'k' => {
            if fb_at(ext, 1) == b's' {
                arg_string(out, arg, spec, env);
            } else {
                error_string(out, b"(einval)", spec);
            }
        }
        _ => default_pointer(out, pval, spec, env),
    }
}

// ---------------------------------------------------------------------------
// _parse_integer / simple_strto* (lib/kstrtox.c + lib/vsprintf.c)
// ---------------------------------------------------------------------------

const KSTRTOX_OVERFLOW: u32 = 1 << 31;

/// Returns the offset where the digits start (0 or 2 for a 0x prefix).
fn parse_integer_fixup_radix(s: &[u8], base: &mut u32) -> usize {
    if *base == 0 {
        if s.first().copied().unwrap_or(0) == b'0' {
            if tolower(s.get(1).copied().unwrap_or(0)) == b'x'
                && isxdigit(s.get(2).copied().unwrap_or(0))
            {
                *base = 16;
            } else {
                *base = 8;
            }
        } else {
            *base = 10;
        }
    }
    if *base == 16
        && s.first().copied().unwrap_or(0) == b'0'
        && tolower(s.get(1).copied().unwrap_or(0)) == b'x'
    {
        2
    } else {
        0
    }
}

/// Returns (rv | overflow, result). `rv` is the chars consumed.
fn parse_integer_limit(s: &[u8], base: u32, max_chars: usize, init: u64) -> (u32, u64) {
    let mut res = init;
    let mut overflow = 0u32;
    let mut rv = 0usize;
    while rv < max_chars {
        let c = match s.get(rv) {
            Some(&c) => c,
            None => break,
        };
        let lc = tolower(c);
        let val: u32 = if isdigit(c) {
            (c - b'0') as u32
        } else if (b'a'..=b'f').contains(&lc) {
            (lc - b'a' + 10) as u32
        } else {
            break;
        };
        if val >= base {
            break;
        }
        if res & (!0u64 << 60) != 0 {
            let (r1, o1) = res.overflowing_mul(base as u64);
            let (r2, o2) = r1.overflowing_add(val as u64);
            if o1 || o2 {
                res = u64::MAX;
                overflow = KSTRTOX_OVERFLOW;
            } else {
                res = r2;
            }
        } else {
            res = res.wrapping_mul(base as u64).wrapping_add(val as u64);
        }
        rv += 1;
    }
    ((rv as u32) | overflow, res)
}

/// Returns (value, end offset relative to the input start).
fn simple_strntoull(startp: &[u8], base: u32, max_chars: usize) -> (u64, usize) {
    let mut base = base;
    let skip = parse_integer_fixup_radix(startp, &mut base);
    if skip < max_chars {
        let (rv, result) = parse_integer_limit(&startp[skip..], base, max_chars - skip, 0);
        (result, skip + (rv & !KSTRTOX_OVERFLOW) as usize)
    } else {
        (0, max_chars)
    }
}

pub fn simple_strtoull(s: &[u8], base: u32) -> (u64, usize) {
    simple_strntoull(s, base, i32::MAX as usize)
}

pub fn simple_strtoul(s: &[u8], base: u32) -> (u64, usize) {
    simple_strtoull(s, base)
}

pub fn simple_strtol(s: &[u8], base: u32) -> (i64, usize) {
    if s.first().copied().unwrap_or(0) == b'-' {
        let (v, e) = simple_strtoul(&s[1..], base);
        (0u64.wrapping_sub(v) as i64, e + 1)
    } else {
        let (v, e) = simple_strtoul(s, base);
        (v as i64, e)
    }
}

pub fn simple_strtoll(s: &[u8], base: u32) -> (i64, usize) {
    simple_strntoll(s, base, i32::MAX as usize)
}

fn simple_strntoll(s: &[u8], base: u32, max_chars: usize) -> (i64, usize) {
    if s.first().copied().unwrap_or(0) == b'-' && max_chars > 0 {
        let (v, e) = simple_strntoull(&s[1..], base, max_chars - 1);
        (0u64.wrapping_sub(v) as i64, e + 1)
    } else {
        let (v, e) = simple_strntoull(s, base, max_chars);
        (v as i64, e)
    }
}

// ---------------------------------------------------------------------------
// harness: rng, pools, digest, drivers (mirror of wrappers.c)
// ---------------------------------------------------------------------------

const FNV_OFFSET: u64 = 0x9e3779b97f4a7c15;
const FNV_PRIME: u64 = 0x100000001b3;

pub struct Harness {
    pub env: Env,
    pub out: [u8; OUTSZ],
    pub g_h: u64,
    rng_state: u64,
}

fn fnv1a(bytes: &[u8]) -> u64 {
    let mut h: u64 = 14695981039346656037;
    for &b in bytes {
        h ^= b as u64;
        h = h.wrapping_mul(1099511628211);
    }
    h
}

impl Default for Harness {
    fn default() -> Self {
        Self::new()
    }
}

impl Harness {
    pub fn new() -> Self {
        Harness {
            env: Env::new(),
            out: [0; OUTSZ],
            g_h: FNV_OFFSET,
            rng_state: 0,
        }
    }

    fn xs64(&mut self) -> u64 {
        let mut x = self.rng_state;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.rng_state = x;
        x.wrapping_mul(2685821657736338717)
    }

    fn fold(&mut self, v: u64) {
        self.g_h = (self.g_h ^ v).wrapping_mul(FNV_PRIME);
    }

    fn fold_all(&mut self) {
        let h = fnv1a(&self.out);
        self.fold(h);
        self.fold(fnv1a(&[])); // klog is empty in the corpus (printk never runs)
        self.fold(0); // klog_len
    }

    /// `lay_str`: `n` body bytes + NUL into strpool at off; returns off.
    /// Body bytes are 'A' + (xs64() % 58).
    fn lay_str(&mut self, off: usize, n: usize) -> usize {
        for i in 0..n {
            self.env.strpool[off + i] = b'A' + (self.xs64() % 58) as u8;
        }
        self.env.strpool[off + n] = 0;
        off
    }

    fn reset_all(&mut self) {
        self.out = [0; OUTSZ];
        self.env.data = [0; DSZ];
        self.env.strpool = [0; SPSZ];
        self.g_h = FNV_OFFSET;
        self.env.kptr_restrict = 0;
        self.env.no_hash_pointers = false;
        for (i, slot) in self.out.iter_mut().enumerate() {
            *slot = 0x40 + ((i * 37 % 59) as u8);
        }
        for i in 0..DSZ {
            self.env.data[i] = self.xs64() as u8;
        }
        for i in 0..SPSZ {
            self.env.strpool[i] = self.xs64() as u8;
        }
        self.env.strpool[SPSZ - 1] = 0;
    }

    fn build_fakes(&mut self) {
        // fwnode chain: leaf [0] -> parent [1] -> root [2]
        for i in (0..3).rev() {
            let n = 3 + (self.xs64() % 10) as usize;
            let off = self.lay_str((i * 29 + 7) % (SPSZ - 64), n);
            self.env.fwnode_name_offs[i] = off;
            let prefix: &[u8] = if (self.xs64() & 1) != 0 { b"/" } else { b"" };
            self.env.fwnode_prefixes[i][..prefix.len()].copy_from_slice(prefix);
            self.env.fwnode_prefix_lens[i] = prefix.len();
        }
        // dentry chain: root [0] (name "") then children; stored leaf-first
        // in env (index 0 = dents[3], index 3 = root dents[0]).
        self.env.dentry_offs[3] = SPSZ; // root: live read yields ""
        for i in 1..4 {
            let n = 2 + (self.xs64() % 8) as usize;
            let off = self.lay_str((i * 41 + 13) % (SPSZ - 64), n);
            // env index: dents[i] is at chain position (3 - i).
            let idx = 3 - i;
            self.env.dentry_offs[idx] = off;
        }
        // sockaddrs
        let fam = if self.xs64().is_multiple_of(3) {
            10u16
        } else {
            2u16
        };
        let fam = if self.xs64().is_multiple_of(5) {
            99u16
        } else {
            fam
        };
        self.env.sa_family = fam;
        self.env.sa4_port = self.xs64() as u16;
        self.env.sa4_addr = (self.xs64() as u32).to_le_bytes();
        self.env.sa6_port = self.xs64() as u16;
        self.env.sa6_flowinfo = self.xs64() as u32;
        for i in 0..16 {
            self.env.sa6_addr[i] = self.xs64() as u8;
        }
        self.env.sa6_scope = self.xs64() as u32;
        // resource / range
        self.env.res_start = self.xs64();
        self.env.res_end = self.env.res_start.wrapping_add(self.xs64() % 4096);
        self.env.res_flags = self.xs64();
        self.env.range_start = self.xs64();
        self.env.range_end = self.env.range_start.wrapping_add(self.xs64() % 4096);
        // time
        self.env.rtc.sec = (self.xs64() % 60) as i32;
        self.env.rtc.min = (self.xs64() % 60) as i32;
        self.env.rtc.hour = (self.xs64() % 24) as i32;
        self.env.rtc.mday = (1 + self.xs64() % 28) as i32;
        self.env.rtc.mon = (self.xs64() % 12) as i32;
        self.env.rtc.year = (self.xs64() % 200) as i32;
        self.env.rtc.wday = (self.xs64() % 7) as i32;
        self.env.rtc.yday = (self.xs64() % 365) as i32;
        self.env.rtc.isdst = 0;
        self.env.ts.sec = self.xs64() as i64;
        self.env.ts.nsec = (self.xs64() % 1_000_000_000) as i64;
        self.env.t64 = self.xs64() as i64;
    }

    // -- engine call helpers (split borrows: out vs env) --

    fn call_vsnprintf(&mut self, size: usize, fmt: &[u8], args: &[Arg]) -> i32 {
        let Self { env, out, .. } = self;
        let mut o = Out::new(out, size);
        vsnprintf(&mut o, fmt, args, env)
    }

    fn call_vscnprintf(&mut self, size: usize, fmt: &[u8], args: &[Arg]) -> i32 {
        let Self { env, out, .. } = self;
        let mut o = Out::new(out, size);
        vscnprintf(&mut o, fmt, args, env)
    }

    fn call_vsprintf(&mut self, fmt: &[u8], args: &[Arg]) -> i32 {
        let Self { env, out, .. } = self;
        let mut o = Out::new(out, usize::MAX);
        vsprintf(&mut o, fmt, args, env)
    }

    fn do_pv(&mut self, size: usize, a: u64, b: u64, soff: usize, which: u32) -> i32 {
        let v = match which % 3 {
            0 => VaFmt::InDx(a as i64, b as i64),
            1 => VaFmt::Str(soff),
            _ => VaFmt::StrC(soff, (a & 0x7f) as i64),
        };
        self.call_vsnprintf(size, b"V[%pV]", &[Arg::VaFmt(v)])
    }

    // Mirrors the C do_printf(fidx, a, b, soff, doff, size, safe) signature.
    #[allow(clippy::too_many_arguments)]
    fn do_printf(
        &mut self,
        fidx: u32,
        a: u64,
        b: u64,
        soff: usize,
        doff: usize,
        size: usize,
        safe: bool,
    ) -> i32 {
        match fidx % 48 {
            0 => self.call_vsnprintf(size, b"%d", &[Arg::I(a as i32 as i64)]),
            1 => self.call_vsnprintf(
                size,
                b"%5d|%-8x|%c",
                &[
                    Arg::I(a as i32 as i64),
                    Arg::I(b as u32 as i32 as i64),
                    Arg::C((a & 0x7f) as i64),
                ],
            ),
            2 => self.call_vsnprintf(
                size,
                b"s=%s n=%x",
                &[Arg::S(soff), Arg::I(b as u32 as i32 as i64)],
            ),
            3 => self.call_vsnprintf(
                size,
                b"%.3s:%.*s",
                &[Arg::S(soff), Arg::I((b % 40) as i64), Arg::S(soff)],
            ),
            4 => self.call_vsnprintf(size, b"p=%p", &[Arg::P(a & 0xffff)]),
            5 => self.call_vsnprintf(size, b"%08lx", &[Arg::U(a | 1)]),
            6 => self.call_vsnprintf(size, b"%%done %04u", &[Arg::I((b % 10000) as i64)]),
            7 => self.call_vsnprintf(
                size,
                b"%*d",
                &[Arg::I((b % 12) as i64), Arg::I(a as i32 as i64)],
            ),
            8 => self.call_vsnprintf(size, b"%-+6i", &[Arg::I(a as i32 as i64)]),
            9 => self.call_vsnprintf(
                size,
                b"%#x %#o",
                &[
                    Arg::I(a as u32 as i32 as i64),
                    Arg::I(b as u32 as i32 as i64),
                ],
            ),
            10 => self.call_vsnprintf(size, b"%llu/%llx", &[Arg::U(a), Arg::U(b)]),
            11 => self.call_vsnprintf(
                size,
                b"%.8x:%-10.5s|",
                &[Arg::I(b as u32 as i32 as i64), Arg::S(soff)],
            ),
            12 => self.call_vsnprintf(
                size,
                b"%hhd %hd %ld %lld %zd %td",
                &[
                    Arg::I(a as i8 as i64),
                    Arg::I(a as i16 as i64),
                    Arg::I(a as i64),
                    Arg::I(a as i64),
                    Arg::U(a),
                    Arg::I(a as i64),
                ],
            ),
            13 => self.call_vsnprintf(
                size,
                b"%u %o %X",
                &[
                    Arg::I(a as u32 as i32 as i64),
                    Arg::I(b as u32 as i32 as i64),
                    Arg::I((a ^ b) as u32 as i32 as i64),
                ],
            ),
            14 => self.call_vsnprintf(
                size,
                b"%#08x|%#o|% 6d|%+d",
                &[
                    Arg::I(a as u32 as i32 as i64),
                    Arg::I(b as u32 as i32 as i64),
                    Arg::I(a as i32 as i64),
                    Arg::I(b as i32 as i64),
                ],
            ),
            15 => self.call_vsnprintf(
                size,
                b"%*.*d",
                &[
                    Arg::I((((a % 20) as i32) - 10) as i64),
                    Arg::I((((b % 10) as i32) - 5) as i64),
                    Arg::I(a as i32 as i64),
                ],
            ),
            16 => {
                if safe {
                    self.call_vsnprintf(size, b"%100d", &[Arg::I(a as i32 as i64)])
                } else {
                    self.call_vsnprintf(size, b"%10000000d", &[Arg::I(a as i32 as i64)])
                }
            }
            17 => {
                if safe {
                    self.call_vsnprintf(size, b"%.40s", &[Arg::S(soff)])
                } else {
                    self.call_vsnprintf(size, b"%.40000s", &[Arg::S(soff)])
                }
            }
            18 => self.call_vsnprintf(size, b"ab%ncd%d", &[Arg::I(a as i32 as i64)]),
            19 => self.call_vsnprintf(size, b"ab%fcd%d", &[Arg::I(a as i32 as i64)]),
            20 => self.call_vsnprintf(size, b"abc%", &[]),
            21 => self.call_vsnprintf(size, b"ab%qcd%d", &[Arg::I(a as i32 as i64)]),
            22 => {
                self.env.kptr_restrict = (a % 3) as i32;
                self.env.no_hash_pointers = (b & 1) != 0;
                self.call_vsnprintf(
                    size,
                    b"%p|%px|%pK",
                    &[
                        Arg::P(a & 0xffff),
                        Arg::P(b & 0xffff),
                        Arg::P((a >> 16) & 0xffff),
                    ],
                )
            }
            23 => {
                if (a & 1) == 0 {
                    self.call_vsnprintf(size, b"%pe", &[Arg::P(0u64.wrapping_sub((b % 300) + 1))])
                } else {
                    self.call_vsnprintf(size, b"%pe", &[Arg::P(a & 0xffff)])
                }
            }
            24 => self.call_vsnprintf(
                size,
                b"%pS|%ps|%pB",
                &[
                    Arg::P(a & 0xffff),
                    Arg::P(b & 0xffff),
                    Arg::P((a >> 32) & 0xffff),
                ],
            ),
            25 => {
                let p = Arg::Pool(doff);
                self.call_vsnprintf(size, b"%pM|%pm|%pMF|%pMR|%pMRU|%pmU", &[p, p, p, p, p, p])
            }
            26 => {
                let p = Arg::Pool(doff);
                self.call_vsnprintf(
                    size,
                    b"%pI4|%pi4|%pI4h|%pI4l|%pI4n|%pI4b",
                    &[p, p, p, p, p, p],
                )
            }
            27 => {
                let p = Arg::Pool(doff);
                self.call_vsnprintf(size, b"%pI6|%pi6|%pI6c", &[p, p, p])
            }
            28 => {
                // Sockaddr variant is selected inside ip_addr_string from
                // env.sa_family (AF_INET6 vs AF_INET vs unknown).
                self.call_vsnprintf(size, b"%pIS|%pISp|%pISf|%pISs|%pISpc", &[Arg::Sock; 5])
            }
            29 => self.call_vsnprintf(
                size,
                b"%*pE|%*pEa|%*pEch|%*pEo",
                &[
                    Arg::I((a % 12) as i64),
                    Arg::Pool(doff),
                    Arg::I((b % 12) as i64),
                    Arg::Pool(doff),
                    Arg::I(((a >> 8) % 12) as i64),
                    Arg::Pool(doff),
                    Arg::I(((b >> 8) % 12) as i64),
                    Arg::Pool(doff),
                ],
            ),
            30 => {
                let p = Arg::Pool(doff);
                self.call_vsnprintf(size, b"%pU|%pUb|%pUB|%pUl|%pUL", &[p, p, p, p, p])
            }
            31 => self.call_vsnprintf(
                size,
                b"%*ph|%*phC|%*phD|%*phN",
                &[
                    Arg::I((a % 10) as i64),
                    Arg::Pool(doff),
                    Arg::I((b % 10) as i64),
                    Arg::Pool(doff),
                    Arg::I(((a >> 8) % 10) as i64),
                    Arg::Pool(doff),
                    Arg::I(((b >> 8) % 10) as i64),
                    Arg::Pool(doff),
                ],
            ),
            32 => self.call_vsnprintf(
                size,
                b"%*pb|%*pbl",
                &[
                    Arg::I((a % 70) as i64),
                    Arg::Pool(doff),
                    Arg::I((b % 70) as i64),
                    Arg::Pool(doff),
                ],
            ),
            33 => {
                let p = Arg::Pool(doff);
                self.call_vsnprintf(size, b"%p4c|%p4ch|%p4chl|%p4chR|%p4cb", &[p, p, p, p, p])
            }
            34 => {
                let p = Arg::Pool(doff);
                self.call_vsnprintf(size, b"%pa|%pad", &[p, p])
            }
            35 => self.call_vsnprintf(size, b"%pNF", &[Arg::Pool(doff)]),
            36 => {
                let r = Arg::Rtc;
                self.call_vsnprintf(size, b"%ptR|%ptRd|%ptRt|%ptRr|%ptRs", &[r, r, r, r, r])
            }
            37 => {
                let s = Arg::Timespec;
                self.call_vsnprintf(size, b"%ptS|%ptSp", &[s, s])
            }
            38 => self.call_vsnprintf(size, b"%ptT", &[Arg::Time64]),
            39 => self.call_vsnprintf(
                size,
                b"%pR|%pr|%pra",
                &[Arg::Resource, Arg::Resource, Arg::Range],
            ),
            40 => {
                let d = Arg::Dentry;
                self.call_vsnprintf(size, b"%pd|%pd2|%pd3|%pd4|%pD", &[d, d, d, d, d])
            }
            41 => {
                let f = Arg::Fwnode;
                self.call_vsnprintf(size, b"%pf|%pfP|%pff", &[f, f, f])
            }
            42 => {
                let p = Arg::Pool(doff);
                self.call_vsnprintf(size, b"%pOF|%pOx", &[p, p])
            }
            43 => {
                let p = Arg::Pool(doff);
                self.call_vsnprintf(size, b"%pC|%pA|%pGp|%pGg|%pGv", &[p, p, p, p, p])
            }
            44 => {
                let s = Arg::S(soff);
                self.call_vsnprintf(size, b"%pus|%pks", &[s, s])
            }
            45 => self.do_pv(size, a, b, soff, (a >> 16) as u32),
            46 => match a % 3 {
                0 => self.call_vsnprintf(size, b"[%s]", &[Arg::SNull]),
                1 => self.call_vsnprintf(size, b"[%s]", &[Arg::SBad]),
                _ => self.call_vsnprintf(size, b"[%s]", &[Arg::SBad]),
            },
            _ => self.call_vsnprintf(
                size,
                b"%5c|%-5c|%3.0s|%0*d",
                &[
                    Arg::C((a & 0x7f) as i64),
                    Arg::C((b & 0x7f) as i64),
                    Arg::S(soff),
                    Arg::I((b % 8) as i64),
                    Arg::I(a as i32 as i64),
                ],
            ),
        }
    }

    fn iabs(v: i64) -> u64 {
        if v < 0 {
            (0u64).wrapping_sub(v as u64)
        } else {
            v as u64
        }
    }

    pub fn wrap_vsprintf_seq(&mut self, seed: u64, bsz_i: i64, nops_i: i64) -> u64 {
        let _ = Self::iabs(bsz_i) % (OUTSZ as u64 + 1);
        let nops = (Self::iabs(nops_i) % 150) as usize;
        self.rng_state = seed | 1;
        self.reset_all();
        self.build_fakes();
        for _ in 0..nops {
            let r = self.xs64();
            let op = (r % 20) as usize;
            let a = self.xs64();
            let b = self.xs64();
            let soff = ((r >> 8) % (SPSZ as u64 - 64)) as usize;
            let doff = ((r >> 16) % (DSZ as u64 - 32)) as usize;
            let sz = ((r >> 24) % (OUTSZ as u64 + 1)) as usize;
            match op {
                0..=3 => {
                    let ret = self.do_printf(((r >> 28) % 48) as u32, a, b, soff, doff, sz, false);
                    self.fold(ret as u64);
                }
                4 => {
                    let ret = self.call_vscnprintf(
                        sz,
                        b"%d-%s-%x",
                        &[
                            Arg::I(a as i32 as i64),
                            Arg::S(soff),
                            Arg::I(b as u32 as i32 as i64),
                        ],
                    );
                    self.fold(ret as u64);
                }
                5 => {
                    let ret = self.call_vsnprintf(
                        sz,
                        b"%5.3s|%#o",
                        &[Arg::S(soff), Arg::I(b as u32 as i32 as i64)],
                    );
                    self.fold(ret as u64);
                }
                6 => {
                    let ret = self.call_vscnprintf(sz, b"x=%llu", &[Arg::U(a)]);
                    self.fold(ret as u64);
                }
                7 => {
                    let ret =
                        self.call_vsprintf(b"%d/%.20s", &[Arg::I(a as i32 as i64), Arg::S(soff)]);
                    self.fold(ret as u64);
                }
                8 => {
                    let ret =
                        self.call_vsprintf(b"%d/%.20s", &[Arg::I(a as i32 as i64), Arg::S(soff)]);
                    self.fold(ret as u64);
                }
                9 => {
                    let mut tmp = [0u8; 64];
                    let n = num_to_str(&mut tmp, (sz % 64) as i32, a, (b % 30) as u32);
                    self.fold(n as u64);
                    self.fold(fnv1a(&tmp[..n as usize]));
                }
                10 | 11 => {
                    let off =
                        self.lay_str(((r >> 32) % (SPSZ as u64 - 64)) as usize, (b % 24) as usize);
                    let (v, e) = simple_strtoul(&self.env.strpool[off..], (a % 37) as u32);
                    self.fold(v);
                    self.fold(e as u64);
                }
                12 => {
                    let off =
                        self.lay_str(((r >> 32) % (SPSZ as u64 - 64)) as usize, (b % 24) as usize);
                    let (v, e) = simple_strtol(&self.env.strpool[off..], (a % 37) as u32);
                    self.fold(v as u64);
                    self.fold(e as u64);
                }
                13 => {
                    self.env.kptr_restrict = (a % 3) as i32;
                    self.env.no_hash_pointers = (b & 1) != 0;
                    let ret = self.call_vsnprintf(sz, b"%pK", &[Arg::P(a & 0xffff)]);
                    self.fold(ret as u64);
                }
                14 => {
                    let ret =
                        self.call_vsnprintf(0, b"%d-%s", &[Arg::I(a as i32 as i64), Arg::S(soff)]);
                    self.fold(ret as u64);
                }
                15 => {
                    let ret =
                        self.call_vsnprintf(1, b"%d-%s", &[Arg::I(a as i32 as i64), Arg::S(soff)]);
                    self.fold(ret as u64);
                }
                16 => {
                    let ret = self.do_pv(sz, a, b, soff, (a >> 16) as u32);
                    self.fold(ret as u64);
                }
                17 => {
                    let ret = self.call_vsnprintf(
                        sz,
                        b"%pISp|%pISf|%pISs|%pISc",
                        &[Arg::Sock, Arg::Sock, Arg::Sock, Arg::Sock],
                    );
                    self.fold(ret as u64);
                }
                18 => {
                    let ret = self.call_vsnprintf(
                        sz,
                        b"%*.*s|%-*.*s",
                        &[
                            Arg::I((((a % 30) as i32) - 5) as i64),
                            Arg::I((((b % 12) as i32) - 2) as i64),
                            Arg::S(soff),
                            Arg::I(((((a >> 8) % 30) as i32) - 5) as i64),
                            Arg::I(((((b >> 8) % 12) as i32) - 2) as i64),
                            Arg::S(soff),
                        ],
                    );
                    self.fold(ret as u64);
                }
                _ => {
                    let ret = self.call_vsnprintf(
                        sz,
                        b"%*d",
                        &[Arg::I((a % 5000) as i64), Arg::I(b as i32 as i64)],
                    );
                    self.fold(ret as u64);
                }
            }
        }
        self.fold_all();
        self.g_h
    }

    pub fn wrap_vsprintf_fmt(&mut self, seed: u64, bsz_i: i64) -> u64 {
        let size = (Self::iabs(bsz_i) % (OUTSZ as u64 + 1)) as usize;
        self.rng_state = seed | 1;
        self.reset_all();
        self.build_fakes();
        for i in 0..48 {
            let a = self.xs64();
            let b = self.xs64();
            let soff = (i * 17) % (SPSZ - 64);
            let doff = (i * 13) % (DSZ - 32);
            let sz = if size != 0 {
                size
            } else {
                (i * 7) % (OUTSZ + 1)
            };
            let ret = self.do_printf(i as u32, a, b, soff, doff, sz, false);
            self.fold(ret as u64);
        }
        self.fold_all();
        self.g_h
    }

    pub fn wrap_vsprintf_strtox(&mut self, seed: u64, _bsz_i: i64) -> u64 {
        const PREFIXES: [&str; 10] = ["", "", "", "0x", "0X", "0", "-", "+", "  ", "0b"];
        const BODIES: [&str; 17] = [
            "0",
            "1",
            "42",
            "123456789",
            "99999999999999999999999999",
            "ff",
            "FF",
            "deadBEEF",
            "777",
            "101010",
            "12a34",
            "z",
            "",
            "  17  ",
            "18446744073709551616",
            "7fffffff",
            "0",
        ];
        self.rng_state = seed | 1;
        self.reset_all();
        for _ in 0..48 {
            let r = self.xs64();
            let pre = PREFIXES[((r >> 8) % 10) as usize];
            let body = BODIES[((r >> 16) % 17) as usize];
            let base = ((r >> 24) % 37) as u32;
            let mut tmp = SBuf::<96>::new();
            tmp.extend_from_slice(pre.as_bytes());
            tmp.extend_from_slice(body.as_bytes());
            tmp.extend_from_slice(&[0, 0, 0, 0]);
            let (v, e) = match (r >> 32) % 4 {
                0 => {
                    let (v, e) = simple_strtoull(&tmp, base);
                    (v, e)
                }
                1 => {
                    let (v, e) = simple_strtoul(&tmp, base);
                    (v, e)
                }
                2 => {
                    let (v, e) = simple_strtol(&tmp, base);
                    (v as u64, e)
                }
                _ => {
                    let (v, e) = simple_strtoll(&tmp, base);
                    (v as u64, e)
                }
            };
            self.fold(v);
            self.fold(e as u64);
        }
        self.fold_all();
        self.g_h
    }
}

/// `uint64_t wrap_vsprintf_seq(uint64_t seed, int64_t bsz_i, int64_t nops_i)`
pub fn wrap_vsprintf_seq(seed: u64, bsz_i: i64, nops_i: i64) -> u64 {
    Harness::new().wrap_vsprintf_seq(seed, bsz_i, nops_i)
}

/// `uint64_t wrap_vsprintf_fmt(uint64_t seed, int64_t bsz_i)`
pub fn wrap_vsprintf_fmt(seed: u64, bsz_i: i64) -> u64 {
    Harness::new().wrap_vsprintf_fmt(seed, bsz_i)
}

/// `uint64_t wrap_vsprintf_strtox(uint64_t seed, int64_t bsz_i)`
pub fn wrap_vsprintf_strtox(seed: u64, bsz_i: i64) -> u64 {
    Harness::new().wrap_vsprintf_strtox(seed, bsz_i)
}

// ---------------------------------------------------------------------------
// unit tests: mirror the C selftest expectations (hand-derived, checked
// against the C code, not copied from C output).
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    fn fmt_to_string(fmt: &[u8], args: &[Arg], env: &Env) -> (String, i32) {
        let mut buf = [0u8; 512];
        let (r, n) = {
            let mut out = Out::new(&mut buf, 512);
            let r = vsnprintf(&mut out, fmt, args, env);
            (r, out.pos.min(512))
        };
        let s = String::from_utf8_lossy(&buf[..n]).into_owned();
        (s, r)
    }

    fn env_with_str(s: &str) -> Env {
        let mut e = Env::new();
        e.strpool[..s.len()].copy_from_slice(s.as_bytes());
        e
    }

    #[test]
    fn ints_and_flags() {
        let e = Env::new();
        assert_eq!(fmt_to_string(b"%d", &[Arg::I(-42)], &e).0, "-42");
        assert_eq!(
            fmt_to_string(b"%5d|%-8x|%c", &[Arg::I(42), Arg::I(255), Arg::C(65)], &e).0,
            "   42|ff      |A"
        );
        assert_eq!(fmt_to_string(b"%08lx", &[Arg::U(0xabc)], &e).0, "00000abc");
        assert_eq!(
            fmt_to_string(b"%#x %#o", &[Arg::I(255), Arg::I(8)], &e).0,
            "0xff 010"
        );
        // width -3 -> LEFT, width 3; precision -1 -> 0 (nonzero still prints).
        assert_eq!(
            fmt_to_string(b"%*.*d", &[Arg::I(-3), Arg::I(-1), Arg::I(42)], &e).0,
            "42 "
        );
        // width clamps to FIELD_WIDTH_MAX 8388607; the 512-byte test buffer truncates the string.
        let (s, r) = fmt_to_string(b"%10000000d", &[Arg::I(7)], &e);
        assert_eq!(r, 8388607);
        assert_eq!(s.len(), 512);
    }

    #[test]
    fn strings_and_precision() {
        let e = env_with_str("hello world");
        assert_eq!(
            fmt_to_string(b"s=%s n=%x", &[Arg::S(0), Arg::I(255)], &e).0,
            "s=hello world n=ff"
        );
        assert_eq!(
            fmt_to_string(b"%.3s:%.*s", &[Arg::S(0), Arg::I(2), Arg::S(0)], &e).0,
            "hel:he"
        );
        assert_eq!(
            fmt_to_string(b"%.40000s", &[Arg::S(0)], &e).0,
            "hello world"
        );
        assert_eq!(fmt_to_string(b"[%s]", &[Arg::SNull], &e).0, "[(null)]");
        assert_eq!(fmt_to_string(b"[%s]", &[Arg::SBad], &e).0, "[(efault)]");
    }

    #[test]
    fn invalid_conversions_stop() {
        let e = Env::new();
        assert_eq!(fmt_to_string(b"ab%ncd%d", &[Arg::I(1)], &e).0, "ab");
        assert_eq!(fmt_to_string(b"ab%fcd%d", &[Arg::I(1)], &e).0, "ab");
        assert_eq!(fmt_to_string(b"abc%", &[], &e).0, "abc");
        assert_eq!(fmt_to_string(b"ab%qcd%d", &[Arg::I(1)], &e).0, "ab");
    }

    #[test]
    fn pointer_hash_and_err() {
        let e = Env::new();
        assert_eq!(
            fmt_to_string(b"p=%p", &[Arg::P(0)], &e).0,
            "p=0000000000000000"
        );
        assert_eq!(
            fmt_to_string(b"%pe", &[Arg::P(0u64.wrapping_sub(22))], &e).0,
            "-EINVAL"
        );
        assert_eq!(
            fmt_to_string(b"%pe", &[Arg::P(0u64.wrapping_sub(2))], &e).0,
            "-ENOENT"
        );
        // %pe of a non-ERR_PTR is plain %p: hashed, 000000003c085115.
        assert_eq!(
            fmt_to_string(b"%pe", &[Arg::P(0x1234)], &e).0,
            "000000003c085115"
        );
    }

    #[test]
    fn uuid_and_hex() {
        let mut e = Env::new();
        for (i, slot) in e.data.iter_mut().take(16).enumerate() {
            *slot = i as u8;
        }
        assert_eq!(
            fmt_to_string(b"%pUl", &[Arg::Pool(0)], &e).0,
            "03020100-0504-0706-0809-0a0b0c0d0e0f"
        );
        assert_eq!(
            fmt_to_string(b"%pUb", &[Arg::Pool(0)], &e).0,
            "00010203-0405-0607-0809-0a0b0c0d0e0f"
        );
        e.data[0] = 0xde;
        e.data[1] = 0xad;
        e.data[2] = 0xbe;
        e.data[3] = 0xef;
        assert_eq!(fmt_to_string(b"%4ph", &[Arg::Pool(0)], &e).0, "de ad be ef");
        assert_eq!(fmt_to_string(b"%4phN", &[Arg::Pool(0)], &e).0, "deadbeef");
    }

    #[test]
    fn bitmaps() {
        let mut e = Env::new();
        e.data[0] = 0x23;
        assert_eq!(fmt_to_string(b"%8pb", &[Arg::Pool(0)], &e).0, "23");
        assert_eq!(fmt_to_string(b"%8pbl", &[Arg::Pool(0)], &e).0, "0-1,5");
        assert_eq!(fmt_to_string(b"%pb", &[Arg::Pool(0)], &e).0, "");
    }

    #[test]
    fn strtox() {
        let s = b"0xdeadBEEF\0\0\0\0";
        let (v, e) = simple_strtoull(s, 0);
        assert_eq!((v, e), (0xdeadbeef, 10));
        let (v, e) = simple_strtoull(b"777\0\0\0\0", 0);
        assert_eq!((v, e), (777, 3));
        // base 0, "0777" has a leading 0 -> base 8.
        let (v, e) = simple_strtoull(b"0777\0\0\0\0", 0);
        assert_eq!((v, e), (511, 4));
        let (v, e) = simple_strtoull(b"99999999999999999999999999\0\0\0\0", 10);
        assert_eq!(v, u64::MAX);
        assert!(e > 0);
        let (v, e) = simple_strtol(b"-42\0\0\0\0", 10);
        assert_eq!((v, e), (-42, 3));
    }

    #[test]
    fn dentry_names_are_live_strpool_reads() {
        // Regression: the C keeps dentry/fwnode names as live pointers
        // into strpool, so a later `lay_str` overwriting the region
        // changes the name. Snapshot copies diverged (seed -1, op 56:
        // leaf "kvVBBRi" became "Mkcxv" in the C).
        let mut h = Harness::new();
        h.env.strpool[100..107].copy_from_slice(b"abcdef\0");
        h.env.dentry_offs = [100, SPSZ, SPSZ, SPSZ];
        let d = Arg::Dentry;
        let ret = h.call_vsnprintf(64, b"%pd", &[d]);
        assert_eq!(ret, 6);
        assert_eq!(&h.out[..6], b"abcdef");
        // Overwrite the region: the name changes with it, and a NUL
        // written inside truncates it.
        h.env.strpool[100..103].copy_from_slice(b"XY\0");
        let ret = h.call_vsnprintf(64, b"%pd", &[d]);
        assert_eq!(ret, 2);
        assert_eq!(&h.out[..2], b"XY");
        // Same for fwnode names.
        h.env.strpool[200..205].copy_from_slice(b"node\0");
        h.env.fwnode_name_offs = [200, SPSZ, SPSZ];
        h.env.fwnode_prefixes[0] = [b'/', 0];
        h.env.fwnode_prefix_lens[0] = 1;
        // %pfwP is the name-only leg; %pfP (no 'w') is an error "(%pf?)".
        let f = Arg::Fwnode;
        let ret = h.call_vsnprintf(64, b"%pfwP", &[f]);
        assert_eq!(ret, 4);
        assert_eq!(&h.out[..4], b"node");
    }

    #[test]
    fn kernel_ctype_high_bytes() {
        // lib/ctype.c table (v7.4-rc3): 128-159 not printable, 160-255
        // printable. The ASCII-only isprint used to octal-escape Latin-1
        // bytes the kernel passes through raw (%pE regression, 20/531).
        assert!(!isprint(0x8d));
        assert!(isprint(0xec));
        assert!(isprint(0xa0));
        assert!(isprint(0xff));
        assert!(!isprint(0x7f));
        assert!(isprint(b' '));
        assert!(isalpha(0xc7)); // _U
        assert!(!isalpha(0xd7)); // _P (multiplication sign)
        assert!(isalpha(0xdf)); // _L (sharp s)
        assert!(!isalnum(0xb2)); // _P (superscript two)
        assert!(isalnum(0xe9)); // _L
        assert!(!isxdigit(0xc7));
        assert_eq!(tolower(b'['), b'['); // not the |0x20 shortcut
        assert_eq!(tolower(b'X'), b'x');
    }

    #[test]
    fn harness_determinism() {
        let a = wrap_vsprintf_seq(12345, 512, 50);
        let b = wrap_vsprintf_seq(12345, 512, 50);
        assert_eq!(a, b);
        let c = wrap_vsprintf_fmt(999, 0);
        let d = wrap_vsprintf_fmt(999, 0);
        assert_eq!(c, d);
        let e = wrap_vsprintf_strtox(7, 0);
        let f = wrap_vsprintf_strtox(7, 0);
        assert_eq!(e, f);
    }
}
