//! The Rust port of `wrappers.c`: safe Rust; `lib.rs` exports each function under its C name.
//!
//! Faithful port of lib/bitmap-str.c (v7.4-rc3), driven through the same
//! seeded-string harness as the C wrappers. `unsigned long` = u64 (LP64),
//! `unsigned int` = u32, `int` = i32, `loff_t` = i64.
//!
//! The `_user` functions take a caller-provided `scratch` buffer for the
//! memdup_user_nul copy (klib has no allocator; the kernel's kmalloc is
//! the only thing that differs — a too-small scratch answers -ENOMEM,
//! mirroring a failed kmalloc).  The print functions format through a
//! windowed sink instead of materializing the whole string: the sink
//! reproduces memory_read_from_buffer's [off, off+count) window over the
//! formatted text plus its terminating NUL, with no allocation.
//!
//! Leaf helpers shared with already-verified klib code are copied here so
//! this crate stays self-contained; klib adoption uses the real ones:
//! `_parse_integer` (klib::kstrtox), `hex_to_bin` (klib::seqbuf),
//! `strncasecmp`/`strnchrnul` (klib::string), the `bitmap_*`/`find_*`
//! helpers (klib::bitmap).

#![forbid(unsafe_code)]
// pub fn names mirror the wrappers.c export names verbatim.
#![allow(non_snake_case)]

const SBUF: usize = 256;
const NW: usize = 16; // unsigned longs per bitmap = 1024 bits
const OUTBUF: usize = 4096;

const EINVAL: i32 = 22;
const ERANGE: i32 = 34;
const EOVERFLOW: i32 = 75;
const ENOMEM: i32 = 12;
const EFAULT: i32 = 14;

/// `_parse_integer_limit`'s overflow bit, ORed into the returned count.
const KSTRTOX_OVERFLOW: u32 = 1 << 31;

// ---- harness mirror (byte-identical to wrappers.c) --------------------------

fn xs64(r: &mut u64) -> u64 {
    let mut x = *r;
    x ^= x >> 12;
    x ^= x << 25;
    x ^= x >> 27;
    *r = x;
    x.wrapping_mul(2685821657736338717)
}

fn uabs64(v: i64) -> u64 {
    if v < 0 {
        0u64.wrapping_sub(v as u64)
    } else {
        v as u64
    }
}

fn fnv1a_bytes(mut h: u64, b: &[u8]) -> u64 {
    for &x in b {
        h ^= x as u64;
        h = h.wrapping_mul(1099511628211);
    }
    h
}

fn pack_parse(ret: i32, dst: &[u64; NW]) -> u64 {
    let mut h = 14695981039346656037u64;
    h = fnv1a_bytes(h, &ret.to_le_bytes());
    for w in dst.iter() {
        h = fnv1a_bytes(h, &w.to_le_bytes());
    }
    h
}

fn pack_print(ret: i32, obuf: &[u8; OUTBUF]) -> u64 {
    let mut h = 14695981039346656037u64;
    h = fnv1a_bytes(h, &(ret as i64).to_le_bytes());
    if ret > 0 {
        h = fnv1a_bytes(h, &obuf[..ret as usize]);
    }
    h
}

/// Deterministic junk fill of the whole input buffer; draws from the
/// caller's xorshift64 state exactly like wrappers.c's fill_raw().
fn fill_raw(sbuf: &mut [u8; SBUF], rng_state: &mut u64) {
    for b in sbuf.iter_mut() {
        *b = (xs64(rng_state) & 0xff) as u8;
    }
}

/// NUL-packed form of the HEX_BLOB corpus (mirrors wrappers.c):
/// one entry per boundary string, separated by \x00; see blob_entry().
/// To add an entry, append `\x00<escaped entry>` before the closing quote
/// and bump HEX_N.
const HEX_BLOB: &[u8] =
    b"\x00,\x00,,\x001,,5\x00,44\x00f\x00F\x00ff\x00FF\x000\x0000\x0000000000\x00ffffffff\x00FFFFFFFF\x00fffffffff\x00\
    1,00000000\x0000000000,00000000\x0000000000,00000001\x00  f  \x00\tf\n\x00f\nff\x00f\n\x00\n\x00 \x00\
    \x20\x20\x00g\x00fg\x00gf\x000x10\x000xg\x00f-z\x001,2,3\x00deadBEEF\x00DeAdBeEf,01234567\x00\
    00000001,00000000,00000000,00000000\x00ffffffff,ffffffff,ffffffff,ffffffff\x00\
    100000000\x0000000000,00000000,00000000,00000000,00000000,00000000,00000000,00000000\x00\
    a,b,c\x0012 34\x0012\t34\x0012\r34\x0012\x0b34\x0012\x0c34\x00f,\x00,f\x00f,,\x00,,f,,\x00\x80\xff\x00\
    f\x80\x00f\xa0f\x00f\xa0\x00\xa0f";
const HEX_N: usize = 53;

/// Random hex-parse alphabet (mirrors wrappers.c).
const HEX_POOL: &[u8] = b"0123456789abcdefABCDEF, \t\n\r\x0b\x0cgGz-.:x;\x80\xff\xa0";

/// Entry `i` of a NUL-separated corpus blob (the *_BLOB consts above).
/// The last entry has no trailing separator, so the fallthrough covers it.
fn blob_entry(blob: &[u8], mut i: usize) -> &[u8] {
    let mut start = 0usize;
    for (j, &b) in blob.iter().enumerate() {
        if b == 0 {
            if i == 0 {
                return &blob[start..j];
            }
            i -= 1;
            start = j + 1;
        }
    }
    &blob[start..]
}

/// Curated-case branch shared by mkhex()/mklist() (mirrors wrappers.c):
/// one seed in eight takes a hand-picked boundary string.
fn mk_curated(sbuf: &mut [u8; SBUF], seed: u64, blob: &[u8], n: usize) -> Option<usize> {
    if seed.is_multiple_of(8) {
        let s = blob_entry(blob, (seed % n as u64) as usize);
        sbuf[..s.len()].copy_from_slice(s);
        sbuf[s.len()] = 0;
        Some(s.len())
    } else {
        None
    }
}

fn mkhex(sbuf: &mut [u8; SBUF], seed: u64) -> usize {
    let mut rng_state = seed | 1;
    fill_raw(sbuf, &mut rng_state);
    if let Some(n) = mk_curated(sbuf, seed, HEX_BLOB, HEX_N) {
        return n;
    }
    let len = (xs64(&mut rng_state) % 65) as usize;
    for b in sbuf.iter_mut().take(len) {
        *b = HEX_POOL[(xs64(&mut rng_state) % HEX_POOL.len() as u64) as usize];
    }
    sbuf[len] = 0;
    len
}

/// NUL-packed form of the LIST_BLOB corpus (mirrors wrappers.c):
/// one entry per boundary string, separated by \x00; see blob_entry().
/// To add an entry, append `\x00<escaped entry>` before the closing quote
/// and bump LIST_N.
const LIST_BLOB: &[u8] =
    b"\x00 \x00,\x00,,\x00\n\x000\x001\x000-0\x000-1\x000-7\x000-1023\x000-1023:2/256\x000-1023:1/1\x000-5:0/3\x00\
    0-5:6/3\x000-5:3/3\x005-3\x003-3\x00N\x000-N\x00N-N\x00N-0\x000-5,8,10-12\x00all\x00ALL\x00All\x00aLl\x00\
    all:1/2\x00all:2/4\x00all,\x00all \x00allx\x00all:\x00all:1\x00all:1/\x00all:1/2x\x00\
    0-99999999999999999999999\x004294967295\x004294967296\x002147483647\x000-4294967295\x00\
    0-4294967296\x000-5:\x000-5/\x000-5:/\x000-5:1\x000-5:1/\x000-5:/2\x000-5:1/2/3\x00-5\x005-\x005--7\x00\
    5-7-9\x005 - 7\x005- 7\x005 -7\x000-5 : 1 / 2\x000-5: 1/2\x000-5 :1/2\x000,1,2,3,4,5,6,7,8,9,10\x00\
    1023\x001024\x000-1024\x0000\x00007\x000-007\x00  0  ,  1  \x00\t0\t,\t1\t\x000\n1\x000\n\x000-1\n5\x00\
    0-1,\x00x\x000-x\x000-5x\x000-5:1/2x\x00n\x000-n\x000-Nx\x000-5:2/0\x000-5:0/0\x005:2/3\x005,6:1/2\x00\
    18446744073709551615\x0018446744073709551616\x000-100000000000000000000000000\x00\
    1-2:3/4,5-6:7/8,9\x000-3, 5, 7-9, 11-13:2/3\x000\xa01\x000-3\xa0,8";
const LIST_N: usize = 90;

/// NUL-packed form of the TOK_BLOB corpus (mirrors wrappers.c):
/// one entry per boundary string, separated by \x00; see blob_entry().
/// To add an entry, append `\x00<escaped entry>` before the closing quote
/// and bump TOK_N.
const TOK_BLOB: &[u8] =
    b"0\x001\x002\x005\x007\x009\x0010\x0017\x0031\x0063\x00100\x00127\x00255\x00256\x00511\x001023\x001024\x001500\x00\
    4294967290\x004294967295\x004294967296\x0018446744073709551615\x0018446744073709551616\x00\
    99999999999999999999999\x00N\x00all\x00ALL\x00All\x00n\x00-\x00:\x00/\x00,\x00 \x00\t\x00\n\x00\xa0\x00x\x00g\x00;\x00\
    .\x00+\x000x10";
const TOK_N: usize = 43;

fn mklist(sbuf: &mut [u8; SBUF], seed: u64) -> usize {
    let mut rng_state = seed | 1;
    fill_raw(sbuf, &mut rng_state);
    if let Some(n) = mk_curated(sbuf, seed, LIST_BLOB, LIST_N) {
        return n;
    }
    let mut len = 0usize;
    let ntok = 1 + (xs64(&mut rng_state) % 8) as usize;
    for _ in 0..ntok {
        let t = blob_entry(TOK_BLOB, (xs64(&mut rng_state) % TOK_N as u64) as usize);
        if len + t.len() >= SBUF - 1 {
            break;
        }
        sbuf[len..len + t.len()].copy_from_slice(t);
        len += t.len();
    }
    sbuf[len] = 0;
    len
}

/// Boundary-table selector shared by mknbits()/mkoff()/mkcount()
/// (mirrors wrappers.c's uabs64(sel) % len indexing).
fn pick<T: Copy>(tab: &[T], sel: i64) -> T {
    tab[(uabs64(sel) % tab.len() as u64) as usize]
}

/// nmaskbits table (mirrors wrappers.c).
const NBITS_TAB: &[u32] = &[
    0, 1, 2, 7, 8, 31, 32, 33, 63, 64, 65, 96, 100, 127, 128, 256, 1024,
];

fn mknbits(sel: i64) -> u32 {
    pick(NBITS_TAB, sel)
}

/// buflen for bitmap_parse() (mirrors wrappers.c).
fn mkbuflen(sel: i64, len: usize) -> u32 {
    match uabs64(sel) % 8 {
        0 => 0xFFFF_FFFFu32,
        1 => len as u32,
        2 => (len / 2) as u32,
        3 => 0,
        4 => 1,
        5 => (if len > 0 { len - 1 } else { 0 }) as u32,
        6 => 8,
        _ => 64,
    }
}

/// ulen for the _user wrappers (mirrors wrappers.c).
fn mkulen(sel: i64, len: usize) -> u32 {
    match uabs64(sel) % 6 {
        0 => len as u32,
        1 => (len + 1) as u32,
        2 => (len / 2) as u32,
        3 => 0,
        4 => 1,
        _ => 64,
    }
}

/// off for the print wrappers (mirrors wrappers.c).
const OFF_TAB: &[i64] = &[
    0,
    1,
    2,
    3,
    7,
    8,
    15,
    16,
    31,
    32,
    100,
    287,
    288,
    289,
    1000,
    4096,
    -1,
    -2,
    -1000,
    i64::MIN,
];

fn mkoff(sel: i64) -> i64 {
    pick(OFF_TAB, sel)
}

/// count for the print wrappers (mirrors wrappers.c).
const CNT_TAB: &[usize] = &[0, 1, 2, 3, 7, 8, 16, 31, 32, 100, 288, 1000, 4096];

fn mkcount(sel: i64) -> usize {
    pick(CNT_TAB, sel)
}

/// Source bitmap for the print wrappers (mirrors wrappers.c).
fn fill_bitmap(dst: &mut [u64; NW], seed: u64) {
    let mut rng_state = seed | 1;
    for w in dst.iter_mut() {
        *w = xs64(&mut rng_state);
    }
    match seed % 5 {
        0 => dst.fill(0),
        1 => dst.fill(!0),
        2 => {
            dst.fill(0);
            dst[((seed >> 3) % NW as u64) as usize] = 1u64 << ((seed >> 7) % 64);
        }
        4 => {
            for w in dst.iter_mut() {
                *w = !*w;
            }
        }
        _ => {}
    }
}

// ---- leaf helpers -----------------------------------------------------------

/// Byte read of a C string that tolerates reaching the end of the slice:
/// an absent byte reads as the NUL tail.
fn sbyte(s: &[u8], i: usize) -> u8 {
    if i < s.len() { s[i] } else { 0 }
}

/// Kernel `isspace` — the `_ctype` `_S` set: \t-\r, ' ', and 0xa0
/// (klib::string documents the same set; the C harness uses the
/// byte-identical _ctype[] table from lib/ctype.c).
fn isspace(c: u8) -> bool {
    matches!(c, 0x09..=0x0d | 0x20 | 0xa0)
}

/// Kernel `tolower` — the `_ctype` `_U` set: A-Z plus Latin-1 0xc0-0xd6
/// and 0xd8-0xde (same as klib::string's tolower).
fn tolower(c: u8) -> u8 {
    if matches!(c, 0x41..=0x5a | 0xc0..=0xd6 | 0xd8..=0xde) {
        c + 32
    } else {
        c
    }
}

/// `strncasecmp` — lib/string.c, verbatim loop shape.
fn strncasecmp(s1: &[u8], s2: &[u8], len: usize) -> i32 {
    if len == 0 {
        return 0;
    }
    let mut len = len;
    let mut i = 0usize;
    let mut c1: u8;
    let mut c2: u8;
    loop {
        c1 = sbyte(s1, i);
        c2 = sbyte(s2, i);
        if c1 == 0 || c2 == 0 {
            break;
        }
        if c1 != c2 {
            c1 = tolower(c1);
            c2 = tolower(c2);
            if c1 != c2 {
                break;
            }
        }
        len -= 1;
        if len == 0 {
            break;
        }
        i += 1;
    }
    c1 as i32 - c2 as i32
}

/// `strnchrnul` — lib/string.c: first `c` or NUL within `count` bytes,
/// else the `count` position (bounded by the slice here; callers
/// guarantee a NUL within the readable region, as in C).
fn strnchrnul(s: &[u8], count: usize, c: u8) -> usize {
    let lim = count.min(s.len());
    let mut i = 0usize;
    while i < lim {
        if s[i] == 0 || s[i] == c {
            break;
        }
        i += 1;
    }
    i
}

/// `hex_to_bin` — lib/hexdump.c's branch-free decode (same formula as
/// klib::seqbuf::hex_to_bin).
fn hex_to_bin(ch: u8) -> i32 {
    let c = ch as i32;
    let cu = (ch & 0xdf) as i32;
    let d = ((c - 0x39 - 1) & (0x30 - 1 - c)) as u32 >> 8;
    let e = ((cu - 0x46 - 1) & (0x41 - 1 - cu)) as u32 >> 8;
    (-1i32)
        .wrapping_add((c - 0x30 + 1) & (d as i32))
        .wrapping_add((cu - 0x41 + 11) & (e as i32))
}

/// `_parse_integer_limit` — lib/kstrtox.c, same shape as
/// klib::kstrtox::_parse_integer_limit (verified 11667 cases).
fn parse_integer_limit(s: &[u8], base: u32, max_chars: u64, init: u64) -> (u32, u64) {
    let mut res = init;
    let mut overflow = 0u32;
    let mut rv = 0u32;
    while (rv as u64) < max_chars {
        // `unsigned int c = *s` on a signed-char target sign-extends.
        let c = sbyte(s, rv as usize) as i8 as i32;
        let lc = c | 0x20; // _tolower()
        let val = if (0x30..=0x39).contains(&c) {
            (c - 0x30) as u32
        } else if (0x61..=0x66).contains(&lc) {
            (lc - 0x61 + 10) as u32
        } else {
            break;
        };
        if val >= base {
            break;
        }
        if res & (u64::MAX << 60) != 0 {
            let (m, o1) = res.overflowing_mul(base as u64);
            let (a, o2) = m.overflowing_add(val as u64);
            res = a;
            if o1 || o2 {
                res = u64::MAX;
                overflow = KSTRTOX_OVERFLOW;
            }
        } else {
            res = res.wrapping_mul(base as u64).wrapping_add(val as u64);
        }
        rv += 1;
    }
    (rv | overflow, res)
}

/// `_parse_integer(s, base)` — base 10 here, so the fixup_radix step is a
/// no-op (it only acts for base 0 / base 16 with a 0x prefix).
fn parse_integer(s: &[u8], base: u32) -> (u32, u64) {
    parse_integer_limit(s, base, i32::MAX as u64, 0)
}

// ---- bitmap helpers (same shape as klib::bitmap, verified 30915 cases) ------

const BITS_PER_LONG: usize = 64;

fn bits_to_longs(nbits: usize) -> usize {
    nbits.div_ceil(BITS_PER_LONG)
}

fn bitmap_first_word_mask(start: usize) -> u64 {
    !0u64 << (start % BITS_PER_LONG)
}

fn bitmap_last_word_mask(nbits: usize) -> u64 {
    !0u64 >> (nbits.wrapping_neg() & 63)
}

fn bitmap_zero(dst: &mut [u64], nbits: usize) {
    dst[..bits_to_longs(nbits)].fill(0);
}

/// Shared body of bitmap_set()/bitmap_clear() (lib/bitmap.c): the two
/// differ only in the word operation, so one loop serves both.
fn bitmap_set_clear(map: &mut [u64], start: usize, len: usize, set: bool) {
    let mut p = start / BITS_PER_LONG;
    let size = start.wrapping_add(len);
    let mut len = len as i64;
    let mut bits_to_set = (BITS_PER_LONG - start % BITS_PER_LONG) as i64;
    let mut mask = bitmap_first_word_mask(start);
    while len - bits_to_set >= 0 {
        if set {
            map[p] |= mask;
        } else {
            map[p] &= !mask;
        }
        len -= bits_to_set;
        bits_to_set = BITS_PER_LONG as i64;
        mask = !0;
        p += 1;
    }
    if len != 0 {
        if set {
            map[p] |= mask & bitmap_last_word_mask(size);
        } else {
            map[p] &= !(mask & bitmap_last_word_mask(size));
        }
    }
}

fn bitmap_set(map: &mut [u64], start: usize, len: usize) {
    bitmap_set_clear(map, start, len, true)
}

fn bitmap_clear(map: &mut [u64], start: usize, len: usize) {
    bitmap_set_clear(map, start, len, false)
}

fn find_next_bit(addr: &[u64], size: usize, offset: usize) -> usize {
    find_next_g(|i| addr[i], size, offset)
}

fn find_next_zero_bit(addr: &[u64], size: usize, offset: usize) -> usize {
    find_next_g(|i| !addr[i], size, offset)
}

fn find_next_g(f: impl Fn(usize) -> u64, size: usize, start: usize) -> usize {
    if start >= size {
        return size;
    }
    let mask = bitmap_first_word_mask(start);
    let mut idx = start / BITS_PER_LONG;
    let mut tmp = f(idx) & mask;
    while tmp == 0 {
        if (idx + 1) * BITS_PER_LONG >= size {
            return size;
        }
        idx += 1;
        tmp = f(idx);
    }
    (idx * BITS_PER_LONG + tmp.trailing_zeros() as usize).min(size)
}

// ---- lib/bitmap-str.c: the region parser ------------------------------------

/// `struct region` — lib/bitmap-str.c.
struct Region {
    start: u32,
    off: u32,
    group_len: u32,
    end: u32,
    nbits: u32,
}

fn bitmap_set_region(r: &Region, bitmap: &mut [u64]) {
    let mut start = r.start;
    loop {
        let len = (r.end.wrapping_sub(start).wrapping_add(1)).min(r.off);
        bitmap_set(bitmap, start as usize, len as usize);
        match start.checked_add(r.group_len) {
            Some(n) => {
                start = n;
                if start > r.end {
                    break;
                }
            }
            None => break,
        }
    }
}

fn bitmap_check_region(r: &Region) -> i32 {
    if r.start > r.end || r.group_len == 0 || r.off > r.group_len {
        return -EINVAL;
    }
    if r.end >= r.nbits {
        return -ERANGE;
    }
    0
}

fn bitmap_getnum(s: &[u8], pos: usize, lastbit: u32) -> Result<(usize, u32), i32> {
    if sbyte(s, pos) == b'N' {
        return Ok((pos + 1, lastbit));
    }
    let (rv, n) = parse_integer(&s[pos.min(s.len())..], 10);
    if rv == 0 {
        return Err(-EINVAL);
    }
    if rv & KSTRTOX_OVERFLOW != 0 || n != (n as u32 as u64) {
        return Err(-EOVERFLOW);
    }
    let len = (rv & !KSTRTOX_OVERFLOW) as usize;
    Ok((pos + len, n as u32))
}

fn end_of_str(c: u8) -> bool {
    c == 0 || c == b'\n'
}

fn end_of_region_char(c: u8) -> bool {
    isspace(c) || c == b','
}

fn end_of_region(c: u8) -> bool {
    end_of_region_char(c) || end_of_str(c)
}

/// `bitmap_find_region` — first non-separator at or after `pos`, or None
/// at end of string.
fn bitmap_find_region(s: &[u8], mut pos: usize) -> Option<usize> {
    while pos < s.len() && end_of_region_char(s[pos]) {
        pos += 1;
    }
    if pos >= s.len() || end_of_str(s[pos]) {
        None
    } else {
        Some(pos)
    }
}

fn bitmap_find_region_reverse(s: &[u8], mut end: isize) -> isize {
    while end >= 0 && end_of_region_char(s[end as usize]) {
        end -= 1;
    }
    end
}

/// `bitmap_parse_region` — parses one `start[-end][:off/group_len]` (or
/// `all`) at `pos`. Returns the position after the region (None at end
/// of string) or an errno.
fn bitmap_parse_region(s: &[u8], mut pos: usize, r: &mut Region) -> Result<Option<usize>, i32> {
    let lastbit = r.nbits.wrapping_sub(1);

    if strncasecmp(&s[pos.min(s.len())..], b"all", 3) == 0 {
        r.start = 0;
        r.end = lastbit;
        pos += 3;
        return bitmap_parse_region_pattern(s, pos, r);
    }

    let (npos, start) = bitmap_getnum(s, pos, lastbit)?;
    r.start = start;
    pos = npos;

    if end_of_region(sbyte(s, pos)) {
        r.end = r.start;
        r.off = r.end.wrapping_add(1);
        r.group_len = r.end.wrapping_add(1);
        return Ok(if end_of_str(sbyte(s, pos)) {
            None
        } else {
            Some(pos)
        });
    }

    if sbyte(s, pos) != b'-' {
        return Err(-EINVAL);
    }

    let (npos, end) = bitmap_getnum(s, pos + 1, lastbit)?;
    r.end = end;
    pos = npos;

    bitmap_parse_region_pattern(s, pos, r)
}

/// The `check_pattern:` half of bitmap_parse_region.
fn bitmap_parse_region_pattern(
    s: &[u8],
    mut pos: usize,
    r: &mut Region,
) -> Result<Option<usize>, i32> {
    if end_of_region(sbyte(s, pos)) {
        r.off = r.end.wrapping_add(1);
        r.group_len = r.end.wrapping_add(1);
        return Ok(if end_of_str(sbyte(s, pos)) {
            None
        } else {
            Some(pos)
        });
    }

    if sbyte(s, pos) != b':' {
        return Err(-EINVAL);
    }

    let (npos, off) = bitmap_getnum(s, pos + 1, r.nbits.wrapping_sub(1))?;
    r.off = off;
    pos = npos;

    if sbyte(s, pos) != b'/' {
        return Err(-EINVAL);
    }

    let (npos, group_len) = bitmap_getnum(s, pos + 1, r.nbits.wrapping_sub(1))?;
    r.group_len = group_len;
    pos = npos;

    if !end_of_region(sbyte(s, pos)) {
        return Err(-EINVAL);
    }

    Ok(if end_of_str(sbyte(s, pos)) {
        None
    } else {
        Some(pos)
    })
}

// ---- public API: lib/bitmap-str.c --------------------------------------------

fn bits_to_u32(nbits: i32) -> i32 {
    (nbits + 31) / 32
}

/// Write one u32 chunk into the u64 bitmap at u32 index `chunk`
/// (little-endian: chunk 2k is the low half of word k, as in C's
/// `(u32 *)maskp` writes).
fn set_u32_chunk(maskp: &mut [u64], chunk: usize, val: u32) {
    let w = chunk / 2;
    if chunk.is_multiple_of(2) {
        maskp[w] = (maskp[w] & 0xFFFF_FFFF_0000_0000) | val as u64;
    } else {
        maskp[w] = (maskp[w] & 0x0000_0000_FFFF_FFFF) | ((val as u64) << 32);
    }
}

fn sbyte_at(s: &[u8], end: isize) -> u8 {
    s[end as usize]
}

/// `bitmap_get_x32_reverse` — parses up to 8 hex digits backwards from
/// `end`, returning the new end position, or -EINVAL/-EOVERFLOW.
fn bitmap_get_x32_reverse(s: &[u8], mut end: isize, num: &mut u32) -> Result<isize, i32> {
    let mut ret: u32 = 0;
    let mut i: u32 = 0;
    while i < 32 {
        let c = hex_to_bin(sbyte_at(s, end));
        if c < 0 {
            return Err(-EINVAL);
        }
        ret |= (c as u32) << i;
        end -= 1;
        if end < 0 || end_of_region_char(sbyte_at(s, end)) {
            *num = ret;
            return Ok(end);
        }
        i += 4;
    }
    // Eight digits consumed and the next character is not a separator:
    // another hex digit means the chunk does not fit in 32 bits.
    Err(if hex_to_bin(sbyte_at(s, end)) >= 0 {
        -EOVERFLOW
    } else {
        -EINVAL
    })
}

/// `bitmap_parse` — convert an ASCII hex string into a bitmap.
pub fn bitmap_parse(start: &[u8], buflen: u32, maskp: &mut [u64], nbits: i32) -> i32 {
    let end0 = strnchrnul(start, buflen as usize, b'\n');
    let mut end: isize = end0 as isize - 1;
    let chunks_total = bits_to_u32(nbits);
    let mut chunks = chunks_total;
    let mut chunk: i32 = 0;
    loop {
        end = bitmap_find_region_reverse(start, end);
        if end < 0 {
            break;
        }
        if chunks == 0 {
            return -EOVERFLOW;
        }
        chunks -= 1;
        let mut num: u32 = 0;
        match bitmap_get_x32_reverse(start, end, &mut num) {
            Err(e) => return e,
            Ok(nend) => end = nend,
        }
        set_u32_chunk(maskp, chunk as usize, num);
        chunk += 1;
    }
    let unset_bit = (chunks_total - chunks) * 32;
    if unset_bit < nbits {
        bitmap_clear(maskp, unset_bit as usize, (nbits - unset_bit) as usize);
        return 0;
    }
    if find_next_bit(maskp, unset_bit as usize, nbits as usize) != unset_bit as usize {
        return -EOVERFLOW;
    }
    0
}

/// `bitmap_parselist` — convert list format ASCII string to bitmap.
pub fn bitmap_parselist(buf: &[u8], maskp: &mut [u64], nbits: i32) -> i32 {
    let mut r = Region {
        start: 0,
        off: 0,
        group_len: 0,
        end: 0,
        nbits: nbits as u32,
    };
    bitmap_zero(maskp, nbits as usize);
    let mut pos = match bitmap_find_region(buf, 0) {
        Some(p) => p,
        None => return 0,
    };
    loop {
        let next = match bitmap_parse_region(buf, pos, &mut r) {
            Err(e) => return e,
            Ok(n) => n,
        };
        let ret = bitmap_check_region(&r);
        if ret != 0 {
            return ret;
        }
        bitmap_set_region(&r, maskp);
        match next {
            None => return 0,
            Some(p) => match bitmap_find_region(buf, p) {
                Some(p2) => pos = p2,
                None => return 0,
            },
        }
    }
}

/// `memdup_user_nul` — copy `ulen` bytes from the user buffer plus a
/// NUL into `scratch` (mm/util.c, over a never-faulting copy).  None is
/// the EFAULT case (klib::kstrtox's `Option<&[u8]>` convention); a
/// too-small scratch is -ENOMEM, mirroring a failed kmalloc.
fn memdup_user_nul(ubuf: Option<&[u8]>, ulen: usize, scratch: &mut [u8]) -> Result<(), i32> {
    let u = match ubuf {
        None => return Err(-EFAULT),
        Some(u) => u,
    };
    if scratch.len() < ulen + 1 {
        return Err(-ENOMEM);
    }
    for (i, b) in scratch.iter_mut().take(ulen).enumerate() {
        *b = sbyte(u, i);
    }
    scratch[ulen] = 0;
    Ok(())
}

/// Shared body of bitmap_parse_user()/bitmap_parselist_user(): memdup
/// the user buffer into scratch, then run the plain parser on it.
fn bitmap_parse_user_with(
    ubuf: Option<&[u8]>,
    ulen: usize,
    maskp: &mut [u64],
    nbits: i32,
    scratch: &mut [u8],
    parse: impl FnOnce(&[u8], &mut [u64], i32) -> i32,
) -> i32 {
    match memdup_user_nul(ubuf, ulen, scratch) {
        Err(e) => e,
        Ok(()) => parse(scratch, maskp, nbits),
    }
}

/// `bitmap_parse_user` — convert an ASCII hex string in a user buffer
/// into a bitmap.
pub fn bitmap_parse_user(
    ubuf: Option<&[u8]>,
    ulen: usize,
    maskp: &mut [u64],
    nbits: i32,
    scratch: &mut [u8],
) -> i32 {
    bitmap_parse_user_with(ubuf, ulen, maskp, nbits, scratch, |s, m, n| {
        bitmap_parse(s, u32::MAX, m, n)
    })
}

/// `bitmap_parselist_user` — convert a user buffer's list format ASCII
/// string to bitmap.
pub fn bitmap_parselist_user(
    ubuf: Option<&[u8]>,
    ulen: usize,
    maskp: &mut [u64],
    nbits: i32,
    scratch: &mut [u8],
) -> i32 {
    bitmap_parse_user_with(ubuf, ulen, maskp, nbits, scratch, bitmap_parselist)
}

// ---- public API: the print path (vsprintf %*pb / %*pbl) ---------------------

/// Windowed sink for bitmap_print_to_buf: receives the formatted string
/// byte by byte and copies exactly the [off, off+count) window into
/// `buf`, reproducing memory_read_from_buffer (whose `available` is the
/// formatted length plus the terminating NUL, pushed last) with no
/// allocation.
struct PrintWindow<'a> {
    buf: &'a mut [u8],
    off: usize,
    count: usize,
    pos: usize,
    written: usize,
}

impl<'a> PrintWindow<'a> {
    fn push(&mut self, b: u8) {
        if self.pos >= self.off && self.written < self.count {
            self.buf[self.written] = b;
            self.written += 1;
        }
        self.pos += 1;
    }

    fn push_slice(&mut self, s: &[u8]) {
        for &b in s {
            self.push(b);
        }
    }

    /// number() with default_dec_spec: plain decimal digits, no padding.
    fn push_decimal(&mut self, mut v: usize) {
        if v == 0 {
            self.push(b'0');
            return;
        }
        let mut tmp = [0u8; 20];
        let mut i = tmp.len();
        while v > 0 {
            i -= 1;
            tmp[i] = b'0' + (v % 10) as u8;
            v /= 10;
        }
        self.push_slice(&tmp[i..]);
    }

    /// number() with SMALL|ZEROPAD, base 16, field_width `digits`:
    /// lowercase hex, zero-padded to at least `digits` chars.
    fn push_hex_chunk(&mut self, val: u32, digits: usize) {
        let mut tmp = [0u8; 8];
        let mut i = tmp.len();
        let mut v = val;
        loop {
            i -= 1;
            tmp[i] = b"0123456789abcdef"[(v & 0xf) as usize];
            v >>= 4;
            if v == 0 {
                break;
            }
        }
        let n = tmp.len() - i;
        for _ in n..digits {
            self.push(b'0');
        }
        self.push_slice(&tmp[i..]);
    }
}

/// `bitmap_string` — the %*pb formatter (lib/vsprintf.c): 32-bit chunks
/// from the top, comma-separated, each zero-padded to its hex width.
fn bitmap_format_hex(maskp: &[u64], nbits: i32, w: &mut PrintWindow) {
    let nr_bits = nbits as usize;
    let mut chunksz = nr_bits & 31;
    if chunksz == 0 {
        chunksz = 32;
    }
    let mut i: i64 = ((nr_bits as i64 + 31) / 32) * 32 - 32;
    let mut first = true;
    while i >= 0 {
        let ii = i as usize;
        let chunkmask: u64 = (1u64 << chunksz) - 1;
        let word = ii / BITS_PER_LONG;
        let bit = ii % BITS_PER_LONG;
        let val = ((maskp[word] >> bit) & chunkmask) as u32;
        if !first {
            w.push(b',');
        }
        first = false;
        let digits = chunksz.div_ceil(4);
        w.push_hex_chunk(val, digits);
        chunksz = 32;
        i -= 32;
    }
}

/// `bitmap_list_string` — the %*pbl formatter (lib/vsprintf.c):
/// comma-separated `rbot` or `rbot-rtop-1` ranges of set bits.
fn bitmap_format_list(maskp: &[u64], nbits: i32, w: &mut PrintWindow) {
    let nr_bits = nbits as usize;
    let mut first = true;
    let mut b = 0usize;
    loop {
        b = find_next_bit(maskp, nr_bits, b);
        let e = find_next_zero_bit(maskp, nr_bits, b + 1);
        if b >= nr_bits {
            break;
        }
        if !first {
            w.push(b',');
        }
        first = false;
        w.push_decimal(b);
        if e != b + 1 {
            w.push(b'-');
            w.push_decimal(e - 1);
        }
        b = e + 1;
    }
}

/// `bitmap_print_to_buf` — the shared body of the two print functions:
/// format (with trailing '\n'), then the memory_read_from_buffer window.
fn bitmap_print_to_buf(
    list: bool,
    buf: &mut [u8],
    maskp: &[u64],
    nbits: i32,
    off: i64,
    count: usize,
) -> i32 {
    if off < 0 {
        return -EINVAL;
    }
    let mut w = PrintWindow {
        buf,
        off: off as usize,
        count,
        pos: 0,
        written: 0,
    };
    if list {
        bitmap_format_list(maskp, nbits, &mut w);
    } else {
        bitmap_format_hex(maskp, nbits, &mut w);
    }
    w.push(b'\n');
    w.push(0); // the NUL: memory_read_from_buffer's available is strlen+1
    w.written as i32
}

/// `bitmap_print_bitmask_to_buf` — convert bitmap to hex bitmask format
/// ASCII string, windowed by (off, count).
pub fn bitmap_print_bitmask_to_buf(
    buf: &mut [u8],
    maskp: &[u64],
    nbits: i32,
    off: i64,
    count: usize,
) -> i32 {
    bitmap_print_to_buf(false, buf, maskp, nbits, off, count)
}

/// `bitmap_print_list_to_buf` — convert bitmap to decimal list format
/// ASCII string, windowed by (off, count).
pub fn bitmap_print_list_to_buf(
    buf: &mut [u8],
    maskp: &[u64],
    nbits: i32,
    off: i64,
    count: usize,
) -> i32 {
    bitmap_print_to_buf(true, buf, maskp, nbits, off, count)
}

// ---- exports (mirrors wrappers.c) -------------------------------------------
//
// The six wrappers share three prologues (plain parse, _user parse,
// print), factored into wrap_plain()/wrap_user()/wrap_print() so the
// entry points stay one-liners over the same deterministic inputs.

/// Shared prologue of the plain-parse wrappers: fresh junk dst, seeded
/// input string, table nbits; `run` gets (sbuf, input len, dst, nbits).
fn wrap_plain(
    seed: u64,
    nbits_sel: i64,
    mk: fn(&mut [u8; SBUF], u64) -> usize,
    run: impl FnOnce(&[u8; SBUF], usize, &mut [u64; NW], i32) -> i32,
) -> u64 {
    let mut sbuf = [0u8; SBUF];
    let mut dst = [0xA5A5A5A5A5A5A5A5u64; NW];
    let len = mk(&mut sbuf, seed);
    let nbits = mknbits(nbits_sel);
    let ret = run(&sbuf, len, &mut dst, nbits as i32);
    pack_parse(ret, &dst)
}

/// The `_user` parser shape: (user buffer, ulen, bitmap, nbits, scratch).
type UserParseFn = fn(Option<&[u8]>, usize, &mut [u64], i32, &mut [u8]) -> i32;

/// Shared prologue of the _user wrappers: same as wrap_plain plus the
/// memdup scratch buffer and table ulen.
fn wrap_user(
    seed: u64,
    nbits_sel: i64,
    ulen_sel: i64,
    mk: fn(&mut [u8; SBUF], u64) -> usize,
    parse: UserParseFn,
) -> u64 {
    let mut sbuf = [0u8; SBUF];
    let mut dst = [0xA5A5A5A5A5A5A5A5u64; NW];
    let mut scratch = [0u8; SBUF + 1];
    let len = mk(&mut sbuf, seed);
    let nbits = mknbits(nbits_sel);
    let ulen = mkulen(ulen_sel, len);
    let ret = parse(
        Some(&sbuf),
        ulen as usize,
        &mut dst,
        nbits as i32,
        &mut scratch,
    );
    pack_parse(ret, &dst)
}

/// Shared prologue of the print wrappers: fresh junk obuf, seeded
/// source bitmap, table (nbits, off, count); `list` picks the formatter.
fn wrap_print(seed: u64, nbits_sel: i64, off_sel: i64, count_sel: i64, list: bool) -> u64 {
    let mut dst = [0u64; NW];
    let mut obuf = [0xA5u8; OUTBUF];
    let nbits = mknbits(nbits_sel);
    let off = mkoff(off_sel);
    let count = mkcount(count_sel);
    fill_bitmap(&mut dst, seed);
    let ret = if list {
        bitmap_print_list_to_buf(&mut obuf, &dst, nbits as i32, off, count)
    } else {
        bitmap_print_bitmask_to_buf(&mut obuf, &dst, nbits as i32, off, count)
    };
    pack_print(ret, &obuf)
}

pub fn wrap_bitmap_parse(seed: u64, nbits_sel: i64, buflen_sel: i64) -> u64 {
    wrap_plain(seed, nbits_sel, mkhex, |sbuf, len, dst, nbits| {
        bitmap_parse(sbuf, mkbuflen(buflen_sel, len), dst, nbits)
    })
}

pub fn wrap_bitmap_parselist(seed: u64, nbits_sel: i64) -> u64 {
    wrap_plain(seed, nbits_sel, mklist, |sbuf, _len, dst, nbits| {
        bitmap_parselist(sbuf, dst, nbits)
    })
}

pub fn wrap_bitmap_parse_user(seed: u64, nbits_sel: i64, ulen_sel: i64) -> u64 {
    wrap_user(seed, nbits_sel, ulen_sel, mkhex, bitmap_parse_user)
}

pub fn wrap_bitmap_parselist_user(seed: u64, nbits_sel: i64, ulen_sel: i64) -> u64 {
    wrap_user(seed, nbits_sel, ulen_sel, mklist, bitmap_parselist_user)
}

pub fn wrap_bitmap_print_bitmask_to_buf(
    seed: u64,
    nbits_sel: i64,
    off_sel: i64,
    count_sel: i64,
) -> u64 {
    wrap_print(seed, nbits_sel, off_sel, count_sel, false)
}

pub fn wrap_bitmap_print_list_to_buf(
    seed: u64,
    nbits_sel: i64,
    off_sel: i64,
    count_sel: i64,
) -> u64 {
    wrap_print(seed, nbits_sel, off_sel, count_sel, true)
}
