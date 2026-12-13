//! The Rust port of `wrappers.c`: safe Rust; `lib.rs` exports each function under its C name.
//!
//! Faithful port of lib/seq_buf.c and the include/linux/seq_buf.h inline
//! layer, driven through the same seeded harness as the C wrappers.
//!
//! Pointer model: `s->buffer` is a fixed backing array inside `SeqBuf`;
//! putmem/hex_dump source data and printf/puts/prefix strings are offsets
//! into `data`/`strpool` pools, and `%p` arguments carry a plain `u64`
//! offset (the C shim prints `arg - data_base`, identical by construction).
//! `copy_to_user` is the deterministic fault model (kshim_uaccess_ok).
//!
//! The vsnprintf/vscnprintf family is a DETERMINISTIC MINI-PRINTER shared
//! verbatim with the C shim (linux/sprintf.h) — same supported subset,
//! same output bytes by construction; real printf formatting is a
//! separate unported unit.
//!
//! Out of scope, same as the C harness: nothing — the three skipped
//! functions are ported here: seq_buf_print_seq (SeqFile sink model),
//! seq_buf_path (d_path model + seq_mangle_path), seq_buf_bprintf
//! (vbin/bstr_printf over the mini-printer surface).

#![forbid(unsafe_code)]
// pub fn names mirror the wrappers.c export names verbatim.
#![allow(non_snake_case)]

const BSZ: usize = 256;
const MSZ: usize = 256;
const DSZ: usize = 192;
const SPSZ: usize = 512;
const USZ: usize = 128;
const KLOG: usize = 4096;
const BINW: usize = 64;

// ---- harness mirror --------------------------------------------------------

/// `struct seq_buf`: `buffer` is a fixed backing store (the C harness's
/// static `sbuf`); `size`/`len` mirror the C fields.
struct SeqBuf {
    buf: [u8; BSZ],
    size: usize,
    len: usize,
}

/// `struct seq_file` buffer triple (linux/seq_file.h): only what
/// seq_write() observes. The full kernel struct carries lock/op/file
/// etc.; none of that is observable here.
struct SeqFile {
    buf: [u8; MSZ],
    size: usize,
    count: usize,
}

struct Rig {
    s: SeqBuf,
    m: SeqFile,
    data: [u8; DSZ],
    strpool: [u8; SPSZ],
    ubuf: [u8; USZ],
    klog: [u8; KLOG],
    klog_len: usize,
    uaccess_ok: usize, // kshim_uaccess_ok: usize::MAX = copy never faults
    binbuf: [u32; BINW],
    rng: u64,
    h: u64,
}

fn fill(pool: &mut [u8], rng: &mut u64) {
    for b in pool.iter_mut() {
        *b = xs64(rng) as u8;
    }
}

/// Shared wrapper prologue: reset_all + rng = seed|1 + pool fills +
/// seq_buf_init(size). `strpool_first` covers wrap_seqbuf_printf's fill
/// order (strpool then data); the others fill data then strpool.
fn rig_seeded(seed: u64, size: usize, strpool_first: bool) -> Rig {
    let mut r = rig_new();
    reset_all(&mut r);
    r.rng = seed | 1;
    if strpool_first {
        fill(&mut r.strpool, &mut r.rng);
        r.strpool[SPSZ - 1] = 0;
        fill(&mut r.data, &mut r.rng);
    } else {
        fill(&mut r.data, &mut r.rng);
        fill(&mut r.strpool, &mut r.rng);
        r.strpool[SPSZ - 1] = 0;
    }
    seq_buf_init(&mut r.s, size);
    r
}

fn xs64(r: &mut u64) -> u64 {
    let mut x = *r;
    x ^= x >> 12;
    x ^= x << 25;
    x ^= x >> 27;
    *r = x;
    x.wrapping_mul(2685821657736338717)
}

fn iabs(v: i64) -> u64 {
    v.unsigned_abs()
}

fn fold(h: &mut u64, v: u64) {
    *h = (*h ^ v).wrapping_mul(0x100000001b3);
}

fn fnv1a(b: &[u8]) -> u64 {
    let mut h = 14695981039346656037_u64;
    for &x in b {
        h ^= x as u64;
        h = h.wrapping_mul(1099511628211);
    }
    h
}

fn rig_new() -> Rig {
    Rig {
        s: SeqBuf {
            buf: [0; BSZ],
            size: 0,
            len: 0,
        },
        m: SeqFile {
            buf: [0; MSZ],
            size: 0,
            count: 0,
        },
        data: [0; DSZ],
        strpool: [0; SPSZ],
        ubuf: [0; USZ],
        klog: [0; KLOG],
        klog_len: 0,
        uaccess_ok: usize::MAX,
        binbuf: [0; BINW],
        rng: 0,
        h: 0x9e3779b97f4a7c15,
    }
}

/// C `reset_all()`: memset pools, deterministic stale sbuf bytes, fold seed.
fn reset_all(r: &mut Rig) {
    r.rng = 0;
    r.data = [0; DSZ];
    r.strpool = [0; SPSZ];
    r.ubuf = [0; USZ];
    r.klog = [0; KLOG];
    r.klog_len = 0;
    r.uaccess_ok = usize::MAX;
    r.binbuf = [0; BINW];
    r.h = 0x9e3779b97f4a7c15;
    for (i, b) in r.s.buf.iter_mut().enumerate() {
        *b = (0x40 + (i * 37 % 59)) as u8;
    }
    for (i, b) in r.m.buf.iter_mut().enumerate() {
        *b = (0x61 + (i * 53 % 47)) as u8;
    }
    r.m.size = 0;
    r.m.count = 0;
}

/// C `lay_str()`: n seeded body bytes + NUL at `off`, returns off.
/// Draws one xs64 per body byte — keep the draw count identical.
fn lay_str(r: &mut Rig, off: usize, n: usize) -> usize {
    for i in 0..n {
        r.strpool[off + i] = b'A' + (xs64(&mut r.rng) % 58) as u8;
    }
    r.strpool[off + n] = 0;
    off
}

/// strlen over a pool slice: index of first NUL, or slice len (the C
/// pools always hold a NUL within bounds, so this stays in-contract).
fn cstrlen(b: &[u8]) -> usize {
    b.iter().position(|&c| c == 0).unwrap_or(b.len())
}

// ---- deterministic mini-printer (linux/sprintf.h, shared semantics) ------

/// Format argument: models the promoted varargs the harness call sites
/// pass. `S` is a byte slice containing a NUL (read like `const char *`);
/// `P` is the %p arg — already a pool offset (C prints `p - data_base`).
/// `Null` is a NULL pointer argument: %s renders "(null)" (upstream's
/// check_pointer_msg), other conversions read it as zero. Never
/// constructed by the wrappers (no wrapper passes a NULL arg); kept
/// so the Arg model covers the check_pointer_msg case.
#[derive(Clone, Copy)]
enum Arg<'a> {
    I(i64),
    U(u64),
    C(i64),
    S(&'a [u8]),
    P(u64),
    #[allow(dead_code)]
    Null,
}

struct FmtBuf<'a> {
    buf: &'a mut [u8], // dst; size = buf.len() like C's (buf, size) pair
    pos: usize,        // would-be length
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
    let v = match args[*i] {
        Arg::I(v) | Arg::C(v) => v,
        Arg::U(v) => v as i64,
        Arg::S(_) | Arg::P(_) | Arg::Null => 0,
    };
    *i += 1;
    v
}

fn peek(s: &[u8], p: usize) -> u8 {
    s.get(p).copied().unwrap_or(0)
}

/// Least-significant digits of m in `base` into tmp, returns count.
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

/// Port of kshim_vsnprintf(): libc snprintf semantics for the shim
/// subset — at most dst.len()-1 chars + NUL (when dst nonempty),
/// returns the would-be length. Length modifiers are consumed but
/// unneeded: each Arg already carries the width the C va_arg would read.
fn kshim_vsnprintf(dst: &mut [u8], fmt: &[u8], args: &[Arg]) -> i64 {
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
        // width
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
                width = width * 10 + (fmt[p] - b'0') as i64;
                p += 1;
            }
        }
        // precision
        let mut prec: i64 = -1;
        if peek(fmt, p) == b'.' {
            p += 1;
            if peek(fmt, p) == b'*' {
                prec = arg_i(args, &mut ai) as i32 as i64;
                p += 1;
            } else {
                prec = 0;
                while peek(fmt, p).is_ascii_digit() {
                    prec = prec * 10 + (fmt[p] - b'0') as i64;
                    p += 1;
                }
            }
        }
        // length modifiers: l ll h hh z t — skip (see doc comment)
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
                let s = match args[ai] {
                    Arg::S(s) => s,
                    Arg::Null => b"(null)",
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
                let mag = match args[ai] {
                    Arg::P(v) => v,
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
                    let v = match args[ai] {
                        Arg::U(v) => v,
                        Arg::I(v) | Arg::C(v) => v as u64,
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
                    if base == 16 { 2i64 } else { 1 }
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
            0 => break, // trailing % at NUL: C's p-- just lets the loop exit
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

/// Port of kshim_printk(): format into the klog sink, bounded like C.
fn kshim_printk(klog: &mut [u8], klog_len: &mut usize, fmt: &[u8], args: &[Arg]) -> i64 {
    let rem = KLOG - *klog_len;
    let ret = kshim_vsnprintf(&mut klog[*klog_len..], fmt, args);
    let add = if (ret as usize) < rem {
        ret as usize
    } else if rem != 0 {
        rem - 1
    } else {
        0
    };
    *klog_len += add;
    ret
}

// ---- lib/seq_buf.c + include/linux/seq_buf.h ------------------------------

fn seq_buf_clear(s: &mut SeqBuf) {
    s.len = 0;
    if s.size != 0 {
        s.buf[0] = 0;
    }
}

fn seq_buf_init(s: &mut SeqBuf, size: usize) {
    // s.buffer is the fixed backing store; seq_buf_init sets size + clear.
    s.size = size;
    seq_buf_clear(s);
}

fn seq_buf_has_overflowed(s: &SeqBuf) -> bool {
    s.len > s.size
}

fn seq_buf_set_overflow(s: &mut SeqBuf) {
    if s.len < s.size {
        s.buf[s.len..s.size].fill(0);
    }
    s.len = s.size + 1;
}

fn seq_buf_init_append(s: &mut SeqBuf, size: usize) {
    s.size = size;
    s.len = cstrlen(&s.buf[..size]); // strnlen(buf, size)
    if s.len == size {
        seq_buf_set_overflow(s);
    }
}

fn seq_buf_buffer_left(s: &SeqBuf) -> u64 {
    if seq_buf_has_overflowed(s) {
        0
    } else {
        (s.size - s.len) as u64
    }
}

fn seq_buf_used(s: &SeqBuf) -> u64 {
    s.len.min(s.size) as u64
}

/// __seq_buf_terminate: write the NUL, return its offset. Callers guard
/// s.size != 0 exactly like the C inline wrappers do.
fn seq_buf_terminate_off(s: &mut SeqBuf) -> usize {
    let end = if seq_buf_buffer_left(s) != 0 {
        s.len
    } else {
        s.size - 1
    };
    s.buf[end] = 0;
    end
}

fn seq_buf_get_buf(s: &SeqBuf) -> Option<(usize, usize)> {
    // WARN_ON(len > size + 1) — never fires in-contract.
    if s.len < s.size {
        Some((s.len, s.size - s.len))
    } else {
        None
    }
}

fn seq_buf_commit(s: &mut SeqBuf, num: i64) {
    if num < 0 {
        seq_buf_set_overflow(s);
    } else {
        // BUG_ON(len + num > size) — harness stays in contract.
        s.len += num as usize;
    }
}

fn seq_buf_pop(s: &mut SeqBuf) -> i64 {
    if s.len == 0 || seq_buf_has_overflowed(s) {
        return -1;
    }
    s.len -= 1;
    // upstream: (unsigned int)s->buffer[s->len] — buffer is char*, and
    // char is signed on the reference build, so the byte sign-extends.
    (s.buf[s.len] as i8) as i64
}

fn seq_buf_can_fit(s: &SeqBuf, len: usize) -> bool {
    s.len + len <= s.size
}

fn seq_buf_putc(s: &mut SeqBuf, c: u8) -> i64 {
    if seq_buf_can_fit(s, 1) {
        s.buf[s.len] = c;
        s.len += 1;
        return 0;
    }
    seq_buf_set_overflow(s);
    -1
}

/// sized_strscpy(dst, src, dst.len()): copies the NUL-terminated src,
/// at most dst.len() bytes with the last forced NUL. Return value is
/// unused by seq_buf_puts (it only cares what landed in the buffer).
fn sized_strscpy(dst: &mut [u8], src: &[u8]) {
    let count = dst.len();
    if count == 0 {
        return; // C: -E2BIG, return value unused by the caller
    }
    let mut res = 0usize;
    while res + 1 < count {
        let c = src.get(res).copied().unwrap_or(0);
        dst[res] = c;
        if c == 0 {
            return;
        }
        res += 1;
    }
    dst[res] = 0;
}

fn seq_buf_puts(s: &mut SeqBuf, str_: &[u8]) -> i64 {
    // +1 for the trailing NUL which must be there
    let len = cstrlen(str_) + 1;
    if seq_buf_can_fit(s, len) {
        s.buf[s.len..s.len + len].copy_from_slice(&str_[..len]);
        s.len += len - 1; // don't count the NUL against capacity
        return 0;
    }
    // copy what fits, so the buffer never holds stale bytes (strscpy)
    if s.len < s.size {
        sized_strscpy(&mut s.buf[s.len..s.size], str_);
        s.len = s.size;
    }
    seq_buf_set_overflow(s);
    -1
}

fn seq_buf_putmem(s: &mut SeqBuf, mem: &[u8]) -> i64 {
    let len = mem.len();
    if seq_buf_can_fit(s, len) {
        s.buf[s.len..s.len + len].copy_from_slice(mem);
        s.len += len;
        return 0;
    }
    if s.len < s.size {
        let n = s.size - s.len;
        s.buf[s.len..s.len + n].copy_from_slice(&mem[..n]);
        s.len = s.size;
    }
    seq_buf_set_overflow(s);
    -1
}

fn hex_asc_hi(x: u8) -> u8 {
    b"0123456789abcdef"[(x >> 4) as usize]
}

fn hex_asc_lo(x: u8) -> u8 {
    b"0123456789abcdef"[(x & 0x0f) as usize]
}

const MAX_MEMHEX_BYTES: usize = 8;
const HEX_CHARS: usize = MAX_MEMHEX_BYTES * 2 + 1;

fn seq_buf_putmem_hex(s: &mut SeqBuf, data: &[u8]) -> i64 {
    let mut hex = [0u8; HEX_CHARS];
    let mut off = 0usize;
    let mut len = data.len();

    while len != 0 {
        let start_len = len.min(MAX_MEMHEX_BYTES);
        let mut j = 0usize;
        // little-endian build: bytes reversed within the chunk
        for i in (0..start_len).rev() {
            hex[j] = hex_asc_hi(data[off + i]);
            j += 1;
            hex[j] = hex_asc_lo(data[off + i]);
            j += 1;
        }
        // WARN_ON_ONCE(j == 0 || j/2 > len) — never fires in-contract
        hex[j] = b' ';
        j += 1;

        if seq_buf_putmem(s, &hex[..j]) != 0 {
            return -1;
        }
        if seq_buf_has_overflowed(s) {
            return -1;
        }
        len -= start_len;
        off += start_len;
    }
    0
}

fn seq_buf_vprintf(s: &mut SeqBuf, fmt: &[u8], args: &[Arg]) -> i64 {
    // WARN_ON(s->size == 0) — statement, no control flow.
    if s.len < s.size {
        let len = kshim_vsnprintf(&mut s.buf[s.len..s.size], fmt, args);
        if (s.len as i64 + len) < s.size as i64 {
            s.len += len as usize;
            return 0;
        }
        // vsnprintf wrote as much as fits, so none of it is stale
        s.len = s.size;
    }
    seq_buf_set_overflow(s);
    -1
}

fn seq_buf_printf(s: &mut SeqBuf, fmt: &[u8], args: &[Arg]) -> i64 {
    seq_buf_vprintf(s, fmt, args)
}

// ---- seq_file + the two skipped functions that need it ---------------

fn seq_set_overflow(m: &mut SeqFile) {
    m.count = m.size;
}

/// `seq_write` (fs/seq_file.c, verbatim): strict `<` — an exact fill
/// overflows, the seq_file buffer always keeps one byte spare.
fn seq_write(m: &mut SeqFile, data: &[u8]) -> i64 {
    if m.count + data.len() < m.size {
        m.buf[m.count..m.count + data.len()].copy_from_slice(data);
        m.count += data.len();
        0
    } else {
        seq_set_overflow(m);
        -1
    }
}

/// `seq_buf_print_seq`: move the used bytes of `s` into `m`.
fn seq_buf_print_seq(m: &mut SeqFile, s: &SeqBuf) -> i64 {
    let used = seq_buf_used(s) as usize;
    seq_write(m, &s.buf[..used])
}

/// `seq_mangle_path` (fs/seq_file.c, verbatim): copy the path from
/// `p_off` to `s_off` inside `buf`, escaping each byte found in `esc`
/// as `\ooo`. `buf` is the whole seq_buf backing store; `s_off` is the
/// tail start and `p_off` the d_path() result within it. Returns the
/// end offset, or None when the path runs out of room to expand into.
/// Indices stand in for the C pointers; the `s <= p` loop guard and
/// the `s + 4 > p` escape-room check are the upstream ones.
fn seq_mangle_path(buf: &mut [u8], mut s: usize, mut p: usize, esc: &[u8]) -> Option<usize> {
    let esc_len = cstrlen(esc);
    let esc = &esc[..esc_len];
    while s <= p {
        let c = *buf.get(p).unwrap_or(&0);
        p += 1;
        if c == 0 {
            return Some(s);
        } else if !esc.contains(&c) {
            buf[s] = c;
            s += 1;
        } else if s + 4 > p {
            break;
        } else {
            buf[s] = b'\\';
            buf[s + 1] = b'0' + ((c & 0o300) >> 6);
            buf[s + 2] = b'0' + ((c & 0o070) >> 3);
            buf[s + 3] = b'0' + (c & 0o007);
            s += 4;
        }
    }
    None
}

/// d_path() MODEL (see seq_file.c): place the resolved path `path`
/// end-anchored in the tail `[off, off + size)` — the string's NUL
/// lands at the last tail byte, like __d_path() leaves it — and return
/// its start offset, or None for ENAMETOOLONG.
fn d_path_model(tail: &mut [u8], path: &[u8]) -> Option<usize> {
    let len = cstrlen(path) + 1; // including the NUL
    if len > tail.len() {
        return None;
    }
    let p = tail.len() - len;
    tail[p..p + len - 1].copy_from_slice(&path[..len - 1]);
    tail[p + len - 1] = 0;
    Some(p)
}

/// `seq_buf_path`: copy a path into the sequence buffer, escaping the
/// `esc` set. `path` is the already-resolved absolute path (the VFS
/// d_path() walk itself is another unit's job). Returns the bytes
/// written, or -1 on overflow (and marks the seq_buf overflowed).
fn seq_buf_path(s: &mut SeqBuf, path: &[u8], esc: &[u8]) -> i64 {
    // WARN_ON(s->size == 0) — statement, no control flow.
    let mut res: i64 = -1;
    if let Some((off, size)) = seq_buf_get_buf(s) {
        // d_path() writes into the tail; mangle works on the tail
        // slice with offsets relative to it.
        let tail = &mut s.buf[off..off + size];
        if let Some(p) = d_path_model(tail, path)
            && let Some(end) = seq_mangle_path(tail, 0, p, esc)
        {
            res = end as i64;
        }
    }
    seq_buf_commit(s, res);
    res
}

// ---- binary printf (CONFIG_BINARY_PRINTF) ----------------------------
//
// Mirror of vsprintf_bin.c: the binary layout (save_arg/get_arg) is
// upstream's; rendering goes through the shared mini-printer. The
// binary buffer is &[u32] on both sides; byte access goes through
// bin_byte() (missing bytes past the end read as 0 — the sbyte model;
// in-contract reads never go past the valid region).

/// Byte `off` of the binary stream, or 0 past the end.
fn bin_byte(binary: &[u32], off: usize) -> u8 {
    let (w, b) = (off / 4, off % 4);
    binary.get(w).map(|v| (v >> (8 * b)) as u8).unwrap_or(0)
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

/// `vbin_printf` (lib/vsprintf.c): parse `fmt` and place the args'
/// binary values into `bin`. `args` are the promoted varargs; each
/// arg's size comes from the spec (length + conversion), exactly like
/// upstream's save_arg switch. Returns the number of u32 words the
/// encoding would use (aligned up to a word), even when `bin` is too
/// small — then the buffer is NOT valid for bstr_printf().
fn vbin_printf(bin: &mut [u32], fmt: &[u8], args: &[Arg]) -> usize {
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
                        .chain(std::iter::once(0u8))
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
fn bstr_printf(dst: &mut [u8], fmt: &[u8], binary: &[u32]) -> i64 {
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
                kshim_vsnprintf(tail, &one[..olen], &[Arg::I(v)])
            }
            BinVKind::I2 => {
                let v = bin_get_small(&mut cur, binary, 2) as i16 as i64;
                kshim_vsnprintf(tail, &one[..olen], &[Arg::I(v)])
            }
            BinVKind::I4 => {
                let v = bin_get_small(&mut cur, binary, 4) as i32 as i64;
                kshim_vsnprintf(tail, &one[..olen], &[Arg::I(v)])
            }
            BinVKind::I8 => {
                let v = bin_get_8(&mut cur, binary) as i64;
                kshim_vsnprintf(tail, &one[..olen], &[Arg::I(v)])
            }
            BinVKind::U1 => {
                let v = bin_get_small(&mut cur, binary, 1);
                kshim_vsnprintf(tail, &one[..olen], &[Arg::U(v)])
            }
            BinVKind::U2 => {
                let v = bin_get_small(&mut cur, binary, 2);
                kshim_vsnprintf(tail, &one[..olen], &[Arg::U(v)])
            }
            BinVKind::U4 => {
                let v = bin_get_small(&mut cur, binary, 4);
                kshim_vsnprintf(tail, &one[..olen], &[Arg::U(v)])
            }
            BinVKind::U8 => {
                let v = bin_get_8(&mut cur, binary);
                kshim_vsnprintf(tail, &one[..olen], &[Arg::U(v)])
            }
            BinVKind::Chr => {
                let v = bin_get_small(&mut cur, binary, 1) as i8 as i64;
                kshim_vsnprintf(tail, &one[..olen], &[Arg::C(v)])
            }
            BinVKind::Ptr => {
                let v = bin_get_8(&mut cur, binary);
                kshim_vsnprintf(tail, &one[..olen], &[Arg::P(v)])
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

/// NUL-terminated length of the string starting at byte offset `off`
/// in the binary stream (bounded by the stream end).
fn cstrlen_bin(binary: &[u32], off: usize) -> usize {
    let mut n = 0usize;
    while bin_byte(binary, off + n) != 0 {
        n += 1;
    }
    n
}

/// Effective (left-justify, width, precision) for a spec, mirroring
/// how this file's mini-printer parses the rebuilt spec: a '-' flag
/// or a negative `*` width left-justifies; numeric width/precision
/// come from the spec text; `*` values replace them (negative width
/// means left + absolute; negative precision means "omitted"). No
/// clamps here — the mini-printer in this file has none either (the
/// C shim does not clamp; klib's fmt.rs does — see its own copy).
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
            w = w * 10 + (d - b'0') as i64;
        }
    }
    let pr: i64 = if sp.prec_star {
        prec
    } else if sp.p_end > sp.w_end {
        let mut p = 0i64;
        for &d in &fmt[sp.w_end + 1..sp.p_end] {
            p = p * 10 + (d - b'0') as i64;
        }
        p
    } else {
        -1
    };
    (left, w, pr)
}

/// `seq_buf_bprintf` (lib/seq_buf.c): format from binary arguments
/// into the sequence buffer.
fn seq_buf_bprintf(s: &mut SeqBuf, fmt: &[u8], binary: &[u32]) -> i64 {
    // WARN_ON(s->size == 0) — statement, no control flow.
    if s.len < s.size {
        let len = bstr_printf(&mut s.buf[s.len..s.size], fmt, binary);
        if (s.len as i64 + len) < s.size as i64 {
            s.len += len as usize;
            return 0;
        }
        // bstr_printf wrote as much as fits, so none of it is stale
        s.len = s.size;
    }
    seq_buf_set_overflow(s);
    -1
}

fn seq_buf_to_user(s: &SeqBuf, ubuf: &mut [u8], start: usize, cnt: i64, uaccess_ok: usize) -> i64 {
    if cnt == 0 {
        return 0;
    }
    let mut len = seq_buf_used(s) as i64;
    if len <= start as i64 {
        return -16; // -EBUSY
    }
    len -= start as i64;
    let mut c = cnt;
    if c > len {
        c = len;
    }
    // copy_to_user: copies uaccess_ok bytes max, returns uncopied count
    let ok = (c as usize).min(uaccess_ok);
    ubuf[..ok].copy_from_slice(&s.buf[start..start + ok]);
    let ret = c as usize - ok;
    if ret == c as usize {
        return -14; // -EFAULT
    }
    c - ret as i64
}

// ---- hex shim (linux/hex.h): hex_dump_to_buffer -----------------------------

fn is_power_of_2(n: u64) -> bool {
    n != 0 && (n & (n - 1)) == 0
}

// isascii(ch) && isprint(ch): printable implies ASCII on the u8 range.
fn isprint(c: u8) -> bool {
    (0x20..=0x7e).contains(&c)
}

/// Port of hex_dump_to_buffer(): same control flow as the C shim; buf is
/// the data slice (ptr), linebuf the caller's 131-byte scratch.
fn hex_dump_to_buffer(
    buf: &[u8],
    mut len: usize,
    mut rowsize: i64,
    mut groupsize: i64,
    linebuf: &mut [u8],
    ascii: bool,
) -> i64 {
    let linebuflen = linebuf.len();
    let mut lx: usize = 0;

    if rowsize != 16 && rowsize != 32 {
        rowsize = 16;
    }
    if len > rowsize as usize {
        len = rowsize as usize; // limit to one line at a time
    }
    if !is_power_of_2(groupsize as u64) || groupsize > 8 {
        groupsize = 1;
    }
    if (len as i64 % groupsize) != 0 {
        groupsize = 1; // no mixed size output
    }

    let ngroups = len as i64 / groupsize;
    let ascii_column = rowsize * 2 + rowsize / groupsize + 1;

    // overflow1: the C goto target's return value
    let overflow = |ascii: bool| -> i64 {
        if ascii {
            ascii_column + len as i64
        } else {
            (groupsize * 2 + 1) * ngroups - 1
        }
    };

    if linebuflen == 0 {
        return overflow(ascii);
    }
    if len == 0 {
        // nil
        linebuf[lx] = 0;
        return lx as i64;
    }

    if matches!(groupsize, 8 | 4 | 2) {
        let (gs, fmt): (usize, &[u8]) = match groupsize {
            8 => (8, b"%s%16.16llx"),
            4 => (4, b"%s%8.8x"),
            _ => (2, b"%s%4.4x"),
        };
        for j in 0..ngroups as usize {
            let o = j * gs;
            // get_unaligned: native LE load (x86-64 reference build)
            let v = match gs {
                8 => u64::from_le_bytes(buf[o..o + 8].try_into().unwrap_or([0; 8])),
                4 => u32::from_le_bytes(buf[o..o + 4].try_into().unwrap_or([0; 4])) as u64,
                _ => u16::from_le_bytes(buf[o..o + 2].try_into().unwrap_or([0; 2])) as u64,
            };
            let ret = kshim_vsnprintf(
                &mut linebuf[lx..],
                fmt,
                &[Arg::S(if j != 0 { b" " } else { b"" }), Arg::U(v)],
            );
            if ret as usize >= linebuflen - lx {
                return overflow(ascii); // overflow1: no NUL write
            }
            lx += ret as usize;
        }
    } else {
        let mut j = 0usize;
        while j < len {
            // each write checks overflow2: NUL at lx, then overflow1's return
            if linebuflen < lx + 2 {
                linebuf[lx] = 0;
                return overflow(ascii);
            }
            let ch = buf[j];
            linebuf[lx] = hex_asc_hi(ch);
            lx += 1;
            if linebuflen < lx + 2 {
                linebuf[lx] = 0;
                return overflow(ascii);
            }
            linebuf[lx] = hex_asc_lo(ch);
            lx += 1;
            if linebuflen < lx + 2 {
                linebuf[lx] = 0;
                return overflow(ascii);
            }
            linebuf[lx] = b' ';
            lx += 1;
            j += 1;
        }
        if j != 0 {
            lx -= 1;
        }
    }
    if !ascii {
        linebuf[lx] = 0;
        return lx as i64;
    }
    while (lx as i64) < ascii_column {
        if linebuflen < lx + 2 {
            linebuf[lx] = 0;
            return overflow(ascii);
        }
        linebuf[lx] = b' ';
        lx += 1;
    }
    for &ch in buf.iter().take(len) {
        if linebuflen < lx + 2 {
            linebuf[lx] = 0;
            return overflow(ascii);
        }
        linebuf[lx] = if isprint(ch) { ch } else { b'.' };
        lx += 1;
    }
    linebuf[lx] = 0;
    lx as i64
}

/// Port of seq_buf_hex_dump(). `buf` is the data slice; `prefix` the
/// prefix string bytes; `data_off` is the pool offset of `buf` (for %p).
#[allow(clippy::too_many_arguments)] // mirrors the C signature verbatim
fn seq_buf_hex_dump(
    s: &mut SeqBuf,
    prefix: &[u8],
    prefix_type: i64,
    mut rowsize: i64,
    groupsize: i64,
    buf: &[u8],
    data_off: usize,
    len: usize,
    ascii: bool,
) -> i64 {
    let mut linebuf = [0u8; 32 * 3 + 2 + 32 + 1];
    if rowsize != 16 && rowsize != 32 {
        rowsize = 16;
    }
    let mut remaining = len as i64;
    let mut i = 0usize;
    while (i as i64) < len as i64 {
        let linelen = (remaining.min(rowsize)) as usize;
        remaining -= rowsize;

        hex_dump_to_buffer(&buf[i..], linelen, rowsize, groupsize, &mut linebuf, ascii);

        let ret = match prefix_type {
            1 => {
                // DUMP_PREFIX_ADDRESS: "%s%p: %s\n", prefix, ptr + i, linebuf
                seq_buf_printf(
                    s,
                    b"%s%p: %s\n",
                    &[
                        Arg::S(prefix),
                        Arg::P((data_off + i) as u64),
                        Arg::S(&linebuf),
                    ],
                )
            }
            2 => {
                // DUMP_PREFIX_OFFSET: "%s%.8x: %s\n"
                seq_buf_printf(
                    s,
                    b"%s%.8x: %s\n",
                    &[Arg::S(prefix), Arg::U(i as u64), Arg::S(&linebuf)],
                )
            }
            _ => {
                // DUMP_PREFIX_NONE and everything else: "%s%s\n"
                seq_buf_printf(s, b"%s%s\n", &[Arg::S(prefix), Arg::S(&linebuf)])
            }
        };
        if ret != 0 {
            return ret;
        }
        i += rowsize as usize;
    }
    0
}

// ---- fold helpers ----------------------------------------------------------

fn fold_state(r: &mut Rig) {
    let (len, size) = (r.s.len as u64, r.s.size as u64);
    fold(&mut r.h, len);
    fold(&mut r.h, size);
    let ov = seq_buf_has_overflowed(&r.s) as u64;
    fold(&mut r.h, ov);
    let left = seq_buf_buffer_left(&r.s);
    fold(&mut r.h, left);
    let used = seq_buf_used(&r.s);
    fold(&mut r.h, used);
}

fn fold_all(r: &mut Rig) {
    fold_state(r);
    let h1 = fnv1a(&r.s.buf);
    fold(&mut r.h, h1);
    let h2 = fnv1a(&r.ubuf);
    fold(&mut r.h, h2);
    let h3 = fnv1a(&r.klog[..r.klog_len]);
    fold(&mut r.h, h3);
    let kl = r.klog_len as u64;
    fold(&mut r.h, kl);
}

fn fold_mstate(r: &mut Rig) {
    let (count, size) = (r.m.count as u64, r.m.size as u64);
    fold(&mut r.h, count);
    fold(&mut r.h, size);
}

/// fold_all() plus the seq_file sink state and its buffer, for the
/// print_seq/path/bprintf wrappers.
fn fold_all_m(r: &mut Rig) {
    fold_all(r);
    fold_mstate(r);
    let h4 = fnv1a(&r.m.buf);
    fold(&mut r.h, h4);
}

/// C `do_printf()`: the 12 format call sites, same arg types/order.
/// `p` is seq_buf_printf, `sp` the strpool slice at `soff`.
fn do_printf(s: &mut SeqBuf, strpool: &[u8], fidx: u64, a: u64, b: u64, soff: usize) -> i64 {
    let sp = &strpool[soff..];
    let (i, u) = (a as i32 as i64, b as u32 as u64); // common (int)a, (unsigned)b
    match fidx % 12 {
        0 => seq_buf_printf(s, b"x=%d y=%u", &[Arg::I(i), Arg::U(u)]),
        1 => seq_buf_printf(s, b"s=%s n=%x", &[Arg::S(sp), Arg::U(u)]),
        2 => seq_buf_printf(
            s,
            b"%5d|%-8x|%c",
            &[Arg::I(i), Arg::U(u), Arg::C((a & 0x7f) as i64)],
        ),
        3 => seq_buf_printf(
            s,
            b"%.3s:%.*s",
            &[Arg::S(sp), Arg::I((b % 40) as i64), Arg::S(sp)],
        ),
        4 => seq_buf_printf(s, b"p=%p", &[Arg::P(a % DSZ as u64)]),
        5 => seq_buf_printf(s, b"%08lx", &[Arg::U(a | 1)]),
        6 => seq_buf_printf(s, b"%%done %04u", &[Arg::U(b % 10000)]),
        7 => seq_buf_printf(s, b"%*d", &[Arg::I((b % 12) as i64), Arg::I(i)]),
        8 => seq_buf_printf(s, b"%-+6i", &[Arg::I(i)]),
        9 => seq_buf_printf(s, b"%#x %#o", &[Arg::U(a as u32 as u64), Arg::U(u)]),
        10 => seq_buf_printf(s, b"%llu/%llx", &[Arg::U(a), Arg::U(b)]),
        _ => seq_buf_printf(s, b"%.8x:%-10.5s|", &[Arg::U(u), Arg::S(sp)]),
    }
}

/// C `do_bprintf()`: the same 12 format call sites, but encoded with
/// vbin_printf into `bin` and rendered with seq_buf_bprintf. Same arg
/// types/order as do_printf; the `*` args range wider here (b%41,
/// b%45) to exercise negative `*` width/precision. Returns
/// (words, ret): the vbin_printf word count and the seq_buf_bprintf
/// return — the wrapper folds both, in that order, like the C side
/// (which folds words inside do_bprintf). When the encoding needs
/// more than BINW words, the render is skipped and ret is -99.
/// Note the two-switch shape mirrors the C function exactly.
fn do_bprintf(
    s: &mut SeqBuf,
    strpool: &[u8],
    bin: &mut [u32],
    fidx: u64,
    a: u64,
    b: u64,
    soff: usize,
) -> (usize, i64) {
    let sp = &strpool[soff..];
    let (i, u) = (a as i32 as i64, b as u32 as u64); // common (int)a, (unsigned)b
    let words = match fidx % 12 {
        0 => vbin_printf(bin, b"x=%d y=%u", &[Arg::I(i), Arg::U(u)]),
        1 => vbin_printf(bin, b"s=%s n=%x", &[Arg::S(sp), Arg::U(u)]),
        2 => vbin_printf(
            bin,
            b"%5d|%-8x|%c",
            &[Arg::I(i), Arg::U(u), Arg::C((a & 0x7f) as i64)],
        ),
        3 => vbin_printf(
            bin,
            b"%.3s:%.*s",
            &[Arg::S(sp), Arg::I((b % 45) as i64 - 5), Arg::S(sp)],
        ),
        4 => vbin_printf(bin, b"p=%p", &[Arg::P(a % DSZ as u64)]),
        5 => vbin_printf(bin, b"%08lx", &[Arg::U(a | 1)]),
        6 => vbin_printf(bin, b"%%done %04u", &[Arg::U(b % 10000)]),
        7 => vbin_printf(bin, b"%*d", &[Arg::I((b % 41) as i64 - 20), Arg::I(i)]),
        8 => vbin_printf(bin, b"%-+6i", &[Arg::I(i)]),
        9 => vbin_printf(bin, b"%#x %#o", &[Arg::U(a as u32 as u64), Arg::U(u)]),
        10 => vbin_printf(bin, b"%llu/%llx", &[Arg::U(a), Arg::U(b)]),
        _ => vbin_printf(bin, b"%.8x:%-10.5s|", &[Arg::U(u), Arg::S(sp)]),
    };
    if words > BINW {
        return (words, -99);
    }
    let ret = match fidx % 12 {
        0 => seq_buf_bprintf(s, b"x=%d y=%u", bin),
        1 => seq_buf_bprintf(s, b"s=%s n=%x", bin),
        2 => seq_buf_bprintf(s, b"%5d|%-8x|%c", bin),
        3 => seq_buf_bprintf(s, b"%.3s:%.*s", bin),
        4 => seq_buf_bprintf(s, b"p=%p", bin),
        5 => seq_buf_bprintf(s, b"%08lx", bin),
        6 => seq_buf_bprintf(s, b"%%done %04u", bin),
        7 => seq_buf_bprintf(s, b"%*d", bin),
        8 => seq_buf_bprintf(s, b"%-+6i", bin),
        9 => seq_buf_bprintf(s, b"%#x %#o", bin),
        10 => seq_buf_bprintf(s, b"%llu/%llx", bin),
        _ => seq_buf_bprintf(s, b"%.8x:%-10.5s|", bin),
    };
    (words, ret)
}

// ---- exported wrappers -----------------------------------------------------

/// Port of `wrap_seqbuf_seq`: seeded op-mix driver.
pub fn wrap_seqbuf_seq(seed: u64, bsz_i: i64, nops_i: i64) -> u64 {
    let size = (iabs(bsz_i) % (BSZ as u64 + 1)) as usize;
    let nops = (iabs(nops_i) % 150) as usize;
    let mut r = rig_seeded(seed, size, false);

    for _ in 0..nops {
        let x = xs64(&mut r.rng);
        let op = (x % 16) as u32;

        match op {
            0 | 1 => {
                // putc
                let c = (x >> 8) as u8;
                let v = seq_buf_putc(&mut r.s, c);
                fold(&mut r.h, v as u64);
            }
            2 => {
                // puts
                let n = ((x >> 8) % 40) as usize;
                let off = lay_str(&mut r, ((x >> 16) as usize) % (SPSZ - 64), n);
                let v = seq_buf_puts(&mut r.s, &r.strpool[off..]);
                fold(&mut r.h, v as u64);
            }
            3 | 4 => {
                // putmem
                let off = ((x >> 8) % DSZ as u64) as usize;
                let mut n = ((x >> 20) % 24) as usize;
                if n > DSZ - off {
                    n = DSZ - off;
                }
                let v = seq_buf_putmem(&mut r.s, &r.data[off..off + n]);
                fold(&mut r.h, v as u64);
            }
            5 => {
                // putmem_hex
                let off = ((x >> 8) % DSZ as u64) as usize;
                let mut n = ((x >> 20) % 20) as usize;
                if n > DSZ - off {
                    n = DSZ - off;
                }
                let v = seq_buf_putmem_hex(&mut r.s, &r.data[off..off + n]);
                fold(&mut r.h, v as u64);
            }
            6 => {
                // printf. C is `do_printf(idx, xs64(), xs64(), off)` and GCC
                // evaluates call args right-to-left: the param-a xs64() draws
                // SECOND. Match: b draws first, then a.
                let off = lay_str(
                    &mut r,
                    ((x >> 8) as usize) % (SPSZ - 64),
                    ((x >> 20) % 40) as usize,
                );
                let b = xs64(&mut r.rng);
                let a = xs64(&mut r.rng);
                let v = do_printf(&mut r.s, &r.strpool, (x >> 28) % 12, a, b, off);
                fold(&mut r.h, v as u64);
            }
            7 => {
                // get_buf + commit
                let gb = seq_buf_get_buf(&r.s);
                let (n, poff) = match gb {
                    Some((o, n)) => (n, o as u64),
                    None => (0, 0xffff),
                };
                fold(&mut r.h, n as u64);
                fold(&mut r.h, poff);
                let k = if n != 0 {
                    ((x >> 8) % (n as u64 + 1)) as usize
                } else {
                    0
                };
                if let Some((o, _)) = gb {
                    for j in 0..k {
                        r.s.buf[o + j] = xs64(&mut r.rng) as u8;
                    }
                }
                if seq_buf_has_overflowed(&r.s) || (x & 0x20 != 0) {
                    seq_buf_commit(&mut r.s, -1);
                } else {
                    seq_buf_commit(&mut r.s, k as i64);
                }
            }
            8 => {
                let v = seq_buf_pop(&mut r.s);
                fold(&mut r.h, v as u64);
            }
            9 => {
                seq_buf_clear(&mut r.s);
                fold_state(&mut r);
            }
            10 => {
                // init_append with seeded content
                let k = ((x >> 8) % (size as u64 + 2)) as usize;
                for (j, b) in r.s.buf.iter_mut().enumerate().take(size) {
                    *b = b'a' + ((x + j as u64) % 26) as u8;
                }
                if k < size {
                    r.s.buf[k] = 0;
                }
                seq_buf_init_append(&mut r.s, size);
                fold_state(&mut r);
            }
            11 => {
                if x & 0x40 != 0 {
                    seq_buf_set_overflow(&mut r.s);
                }
                let a = seq_buf_has_overflowed(&r.s) as u64;
                fold(&mut r.h, a);
                let b = seq_buf_buffer_left(&r.s);
                fold(&mut r.h, b);
                let c = seq_buf_used(&r.s);
                fold(&mut r.h, c);
            }
            12 => match (x >> 8) % 3 {
                0 => {
                    // seq_buf_str
                    if r.s.size == 0 {
                        let e = fnv1a(b"");
                        fold(&mut r.h, e);
                        fold(&mut r.h, 0);
                    } else {
                        seq_buf_terminate_off(&mut r.s);
                        let n = cstrlen(&r.s.buf[..r.s.size]);
                        let fh = fnv1a(&r.s.buf[..n]);
                        fold(&mut r.h, fh);
                        fold(&mut r.h, n as u64);
                    }
                }
                1 => {
                    // seq_buf_strlen
                    let v = if r.s.size == 0 {
                        0
                    } else {
                        seq_buf_terminate_off(&mut r.s)
                    };
                    fold(&mut r.h, v as u64);
                }
                _ => {
                    if r.s.size != 0 {
                        seq_buf_terminate_off(&mut r.s);
                    }
                    fold(&mut r.h, 0x5e);
                }
            },
            13 => {
                // to_user
                let start = ((x >> 8) % (size as u64 + 2)) as usize;
                let cnt = ((x >> 20) % (USZ as u64 + 1)) as i64;
                if x & 0x40 != 0 {
                    r.uaccess_ok = ((x >> 28) % (cnt as u64 + 1)) as usize;
                } else {
                    r.uaccess_ok = usize::MAX;
                }
                let v = seq_buf_to_user(&r.s, &mut r.ubuf, start, cnt, r.uaccess_ok);
                r.uaccess_ok = usize::MAX;
                fold(&mut r.h, v as u64);
                let fh = fnv1a(&r.ubuf);
                fold(&mut r.h, fh);
            }
            14 => {
                // hex_dump
                const ROWS: [i64; 4] = [16, 32, 8, 24];
                const GRPS: [i64; 6] = [1, 2, 4, 8, 3, 16];
                let off = ((x >> 8) % DSZ as u64) as usize;
                let mut n = ((x >> 20) % 48) as usize;
                let poff = lay_str(&mut r, ((x >> 32) as usize) % (SPSZ - 64), 4);
                if n > DSZ - off {
                    n = DSZ - off;
                }
                let v = seq_buf_hex_dump(
                    &mut r.s,
                    &r.strpool[poff..],
                    ((x >> 40) % 4) as i64,
                    ROWS[((x >> 44) % 4) as usize],
                    GRPS[((x >> 48) % 6) as usize],
                    &r.data[off..off + n],
                    off,
                    n,
                    (x >> 52) & 1 != 0,
                );
                fold(&mut r.h, v as u64);
            }
            _ => {
                // do_printk + state
                lay_str(&mut r, 0, 4); // lvl string
                // seq_buf_do_printk: line-split the terminated buffer.
                if r.s.size != 0 && r.s.len != 0 {
                    seq_buf_terminate_off(&mut r.s);
                    let mut start = 0usize;
                    loop {
                        // strchr(start, '\n'): stops at NUL too — find the
                        // first byte that is 0 or '\n' and match only '\n'.
                        let lf = {
                            let mut hit = None;
                            for (i, &c) in r.s.buf[start..].iter().enumerate() {
                                if c == 0 {
                                    break;
                                }
                                if c == b'\n' {
                                    hit = Some(start + i);
                                    break;
                                }
                            }
                            hit
                        };
                        match lf {
                            Some(l) => {
                                let llen = l - start + 1;
                                kshim_printk(
                                    &mut r.klog,
                                    &mut r.klog_len,
                                    b"%s%.*s",
                                    &[
                                        Arg::S(&r.strpool[..]),
                                        Arg::I(llen as i64),
                                        Arg::S(&r.s.buf[start..start + llen]),
                                    ],
                                );
                                start = l + 1;
                            }
                            None => break,
                        }
                    }
                    if r.s.buf[start] != 0 {
                        kshim_printk(
                            &mut r.klog,
                            &mut r.klog_len,
                            b"%s%s\n",
                            &[Arg::S(&r.strpool[..]), Arg::S(&r.s.buf[start..])],
                        );
                    }
                }
                let fh = fnv1a(&r.klog[..r.klog_len]);
                fold(&mut r.h, fh);
                fold_state(&mut r);
            }
        }
        if op == 12 {
            fold_state(&mut r);
        }
    }
    fold_all(&mut r);
    r.h
}

/// Port of `wrap_seqbuf_printf`: printf/puts mix over the format table.
pub fn wrap_seqbuf_printf(seed: u64, bsz_i: i64) -> u64 {
    let size = (iabs(bsz_i) % (BSZ as u64 + 1)) as usize;
    let mut r = rig_seeded(seed, size, true);

    for i in 0..24usize {
        let a = xs64(&mut r.rng);
        let b = xs64(&mut r.rng);
        let off = lay_str(&mut r, i * 17 % (SPSZ - 64), (b % 48) as usize);
        let v = do_printf(&mut r.s, &r.strpool, a % 12, a, b, off);
        fold(&mut r.h, v as u64);
        let v = seq_buf_puts(&mut r.s, &r.strpool[i * 13 % (SPSZ - 64)..]);
        fold(&mut r.h, v as u64);
    }
    fold_all(&mut r);
    r.h
}

/// Port of `wrap_seqbuf_hexdump`: all prefixes/row/group/ascii combos.
pub fn wrap_seqbuf_hexdump(seed: u64, bsz_i: i64, n_i: i64) -> u64 {
    let size = (iabs(bsz_i) % (BSZ as u64 + 1)) as usize;
    let n = (iabs(n_i) % 24) as usize;
    let mut r = rig_seeded(seed, size, false);

    const ROWS: [i64; 4] = [16, 32, 8, 48];
    const GRPS: [i64; 6] = [1, 2, 4, 8, 3, 16];
    for i in 0..n {
        let x = xs64(&mut r.rng);
        let off = ((x >> 8) % DSZ as u64) as usize;
        let mut len = ((x >> 20) % 80) as usize;
        let poff = lay_str(
            &mut r,
            ((x >> 32) as usize) % (SPSZ - 64),
            ((x >> 52) % 12) as usize,
        );
        if len > DSZ - off {
            len = DSZ - off;
        }
        let v = seq_buf_hex_dump(
            &mut r.s,
            &r.strpool[poff..],
            (i % 4) as i64,
            ROWS[((x >> 40) % 4) as usize],
            GRPS[((x >> 44) % 6) as usize],
            &r.data[off..off + len],
            off,
            len,
            (x >> 48) & 1 != 0,
        );
        fold(&mut r.h, v as u64);
    }
    fold_all(&mut r);
    r.h
}

/// C `lay_path()`: an absolute path in the strpool at `off`: '/' first,
/// then `n - 1` chars drawn from "ab12 /\\_.-", then NUL. Returns off.
/// (n == 0 writes just the NUL: the '/' is overwritten.)
fn lay_path(r: &mut Rig, off: usize, n: usize) -> usize {
    const SEGS: &[u8] = b"ab12 /\\_.-";
    r.strpool[off] = b'/';
    for i in 1..n {
        r.strpool[off + i] = SEGS[(xs64(&mut r.rng) % SEGS.len() as u64) as usize];
    }
    r.strpool[off + n] = 0;
    off
}

/// Port of `wrap_seqbuf_printseq`: seeded op-mix driver for
/// seq_buf_print_seq() (sink = seq_file model `m`).
pub fn wrap_seqbuf_printseq(seed: u64, msz_i: i64, bsz_i: i64, nops_i: i64) -> u64 {
    let msize = (iabs(msz_i) % (MSZ as u64 + 1)) as usize;
    let size = (iabs(bsz_i) % (BSZ as u64 + 1)) as usize;
    let nops = (iabs(nops_i) % 40) as usize;
    let mut r = rig_seeded(seed, size, false);
    r.m.size = msize;
    r.m.count = 0;

    for _ in 0..nops {
        let x = xs64(&mut r.rng);
        let op = (x % 6) as u32;

        match op {
            0 => {
                // putc into the source
                let c = (x >> 8) as u8;
                let v = seq_buf_putc(&mut r.s, c);
                fold(&mut r.h, v as u64);
            }
            1 => {
                // puts into the source
                let n = ((x >> 8) % 40) as usize;
                let off = lay_str(&mut r, ((x >> 16) as usize) % (SPSZ - 64), n);
                let v = seq_buf_puts(&mut r.s, &r.strpool[off..]);
                fold(&mut r.h, v as u64);
            }
            2 => {
                // printf into the source. C is `do_printf(idx,
                // xs64(), xs64(), off)` and GCC evaluates call args
                // right-to-left: the param-a xs64() draws SECOND.
                // Match: b draws first, then a.
                let off = lay_str(
                    &mut r,
                    ((x >> 8) as usize) % (SPSZ - 64),
                    ((x >> 20) % 40) as usize,
                );
                let b = xs64(&mut r.rng);
                let a = xs64(&mut r.rng);
                let v = do_printf(&mut r.s, &r.strpool, (x >> 28) % 12, a, b, off);
                fold(&mut r.h, v as u64);
            }
            3 => {
                // print_seq: move the source into the sink
                let v = seq_buf_print_seq(&mut r.m, &r.s);
                fold(&mut r.h, v as u64);
                fold_mstate(&mut r);
                let h4 = fnv1a(&r.m.buf);
                fold(&mut r.h, h4);
            }
            4 => {
                // drain the sink, keep the source
                r.m.count = 0;
                fold_mstate(&mut r);
            }
            _ => {
                // overflow the source, then print it
                if x & 0x40 != 0 {
                    seq_buf_set_overflow(&mut r.s);
                }
                let v = seq_buf_print_seq(&mut r.m, &r.s);
                fold(&mut r.h, v as u64);
                fold_mstate(&mut r);
                let h4 = fnv1a(&r.m.buf);
                fold(&mut r.h, h4);
            }
        }
    }
    fold_all_m(&mut r);
    r.h
}

/// Port of `wrap_seqbuf_path`: seeded op-mix driver for
/// seq_buf_path() (d_path model + seq_mangle_path).
pub fn wrap_seqbuf_path(seed: u64, bsz_i: i64, nops_i: i64) -> u64 {
    const ESCS: [&[u8]; 5] = [b"", b" ", b"\\", b" \t", b"/\\ "];
    let size = (iabs(bsz_i) % (BSZ as u64 + 1)) as usize;
    let nops = (iabs(nops_i) % 40) as usize;
    let mut r = rig_seeded(seed, size, false);

    for _ in 0..nops {
        let x = xs64(&mut r.rng);
        let op = (x % 6) as u32;

        match op {
            0 => {
                // puts: prefix content in s
                let off = lay_str(
                    &mut r,
                    ((x >> 8) as usize) % (SPSZ - 64),
                    ((x >> 20) % 12) as usize,
                );
                let v = seq_buf_puts(&mut r.s, &r.strpool[off..]);
                fold(&mut r.h, v as u64);
            }
            1 | 2 => {
                // seq_buf_path: the rung's function
                let n = ((x >> 8) % 70) as usize;
                let poff = lay_path(&mut r, ((x >> 16) as usize) % (SPSZ - 96), n);
                let esc = ESCS[((x >> 28) % 5) as usize];
                let v = seq_buf_path(&mut r.s, &r.strpool[poff..], esc);
                fold(&mut r.h, v as u64);
                fold_state(&mut r);
                let h1 = fnv1a(&r.s.buf);
                fold(&mut r.h, h1);
            }
            3 => {
                // clear the source
                seq_buf_clear(&mut r.s);
                fold_state(&mut r);
            }
            4 => {
                // empty path: d_path of ""
                let off = lay_str(&mut r, ((x >> 8) as usize) % (SPSZ - 64), 0);
                let v = seq_buf_path(&mut r.s, &r.strpool[off..], b"");
                fold(&mut r.h, v as u64);
                fold_state(&mut r);
                let h1 = fnv1a(&r.s.buf);
                fold(&mut r.h, h1);
            }
            _ => {
                // overflow the source, then path
                if x & 0x40 != 0 {
                    seq_buf_set_overflow(&mut r.s);
                }
                let poff = lay_path(
                    &mut r,
                    ((x >> 8) as usize) % (SPSZ - 96),
                    ((x >> 20) % 24) as usize,
                );
                let v = seq_buf_path(&mut r.s, &r.strpool[poff..], b"\\");
                fold(&mut r.h, v as u64);
                fold_state(&mut r);
                let h1 = fnv1a(&r.s.buf);
                fold(&mut r.h, h1);
            }
        }
    }
    fold_all(&mut r);
    r.h
}

/// Port of `wrap_seqbuf_bprintf`: seeded op-mix driver for
/// seq_buf_bprintf() (vbin/bstr_printf over the mini-printer).
pub fn wrap_seqbuf_bprintf(seed: u64, bsz_i: i64, nops_i: i64) -> u64 {
    let size = (iabs(bsz_i) % (BSZ as u64 + 1)) as usize;
    let nops = (iabs(nops_i) % 40) as usize;
    let mut r = rig_seeded(seed, size, true);

    for _ in 0..nops {
        let x = xs64(&mut r.rng);
        let op = (x % 6) as u32;

        match op {
            0 => {
                // puts: prefix content in s
                let off = lay_str(
                    &mut r,
                    ((x >> 8) as usize) % (SPSZ - 64),
                    ((x >> 20) % 12) as usize,
                );
                let v = seq_buf_puts(&mut r.s, &r.strpool[off..]);
                fold(&mut r.h, v as u64);
            }
            1 | 2 => {
                // bprintf: the rung's function
                let off = lay_str(
                    &mut r,
                    ((x >> 8) as usize) % (SPSZ - 64),
                    ((x >> 20) % 40) as usize,
                );
                let b = xs64(&mut r.rng);
                let a = xs64(&mut r.rng);
                let (words, v) = do_bprintf(
                    &mut r.s,
                    &r.strpool,
                    &mut r.binbuf,
                    (x >> 28) % 12,
                    a,
                    b,
                    off,
                );
                fold(&mut r.h, words as u64);
                fold(&mut r.h, v as u64);
                fold_state(&mut r);
                let h1 = fnv1a(&r.s.buf);
                fold(&mut r.h, h1);
            }
            3 => {
                // plain printf, for contrast. C passes lay_str()
                // inline as the last call arg; GCC evaluates args
                // right-to-left, so lay_str draws first, then b, a.
                let off = lay_str(
                    &mut r,
                    ((x >> 8) as usize) % (SPSZ - 64),
                    ((x >> 20) % 40) as usize,
                );
                let b = xs64(&mut r.rng);
                let a = xs64(&mut r.rng);
                let v = do_printf(&mut r.s, &r.strpool, (x >> 28) % 12, a, b, off);
                fold(&mut r.h, v as u64);
            }
            4 => {
                // encoder into a tiny buffer: the would-be word
                // count is the point
                let nwords = ((x >> 8) % 3) as usize;
                let off = lay_str(&mut r, ((x >> 40) as usize) % (SPSZ - 64), 5);
                let words = vbin_printf(
                    &mut r.binbuf[..nwords],
                    b"x=%d y=%u %s",
                    &[
                        Arg::I((x >> 16) as i32 as i64),
                        Arg::U((x >> 32) as u32 as u64),
                        Arg::S(&r.strpool[off..]),
                    ],
                );
                fold(&mut r.h, words as u64);
            }
            _ => {
                // clear, then bprintf from empty
                seq_buf_clear(&mut r.s);
                let off = lay_str(
                    &mut r,
                    ((x >> 8) as usize) % (SPSZ - 64),
                    ((x >> 20) % 40) as usize,
                );
                let b = xs64(&mut r.rng);
                let a = xs64(&mut r.rng);
                let (words, v) = do_bprintf(
                    &mut r.s,
                    &r.strpool,
                    &mut r.binbuf,
                    (x >> 28) % 12,
                    a,
                    b,
                    off,
                );
                fold(&mut r.h, words as u64);
                fold(&mut r.h, v as u64);
                fold_state(&mut r);
                let h1 = fnv1a(&r.s.buf);
                fold(&mut r.h, h1);
            }
        }
    }
    fold_all(&mut r);
    r.h
}
