//! `lib/bitmap-str.c` (Linux v7.4-rc3) — bitmap string parse/print.
//!
//! The six exports `bitmap_parse`, `bitmap_parselist`,
//! `bitmap_parse_user`, `bitmap_parselist_user`,
//! `bitmap_print_bitmask_to_buf`, `bitmap_print_list_to_buf`, plus their
//! static helpers. Ported from `ports/lib-bitmap-str/` and proven
//! behavior-identical against the original with rust-anything
//! (record → diff → gate, run-575).
//!
//! The print functions format through vsnprintf's `%*pb` / `%*pbl`
//! (`bitmap_string` / `bitmap_list_string` in `lib/vsprintf.c`): 32-bit
//! chunks from the top, comma-separated, each zero-padded to its hex
//! width (`%*pb`); comma-separated `rbot` / `rbot-rtop` ranges
//! (`%*pbl`). That formatting is reproduced here by a windowed sink
//! (`PrintWindow`): the full text is streamed and exactly the
//! `[off, off+count)` window is copied out, plus the terminating NUL
//! that `memory_read_from_buffer` counts in `available`.
//!
//! Kernel `isspace` includes 0xa0 (the `_ctype` `_S` set: `\t`–`\r`,
//! `' '`, 0xa0); `strncasecmp` folds A–Z plus Latin-1 0xc0–0xd6,
//! 0xd8–0xde, as in `klib::string`.
//!
//! Contract (as upstream): `nmaskbits >= 0`; parse inputs are
//! NUL-terminated within the buffer; `ulen` never exceeds the user
//! buffer; the bitmap passed to a parse/print holds at least
//! `bits_to_longs(nmaskbits)` words; the print output buffer holds at
//! least `count` bytes. Negative `nmaskbits` is out of contract
//! (upstream's chunk math is only defined for `nbits >= 0`).

use crate::bitmap::{bitmap_clear, bitmap_set, bitmap_zero, find_next_bit, find_next_zero_bit};
use crate::bitops::BITS_PER_LONG;
use crate::kstrtox::{_parse_integer, KSTRTOX_OVERFLOW};
use crate::seqbuf::hex_to_bin;
use crate::string::strncasecmp;

const EINVAL: i32 = 22;
const ERANGE: i32 = 34;
const EOVERFLOW: i32 = 75;
const ENOMEM: i32 = 12;
const EFAULT: i32 = 14;

/// `strnchrnul`, bounded by the slice (as in the verified port):
/// first `\n` or NUL within `count` bytes, else `min(count, len)`.
/// Upstream C reads a NUL-terminated buffer; the slice form has no
/// terminator, so the bound is the slice end — `crate::string`'s
/// unbounded version would read past a short slice.
fn strnchrnul(s: &[u8], count: usize, c: u8) -> usize {
    let lim = count.min(s.len());
    let mut i = 0;
    while i < lim && s[i] != 0 && s[i] != c {
        i += 1;
    }
    i
}

fn sbyte(s: &[u8], i: usize) -> u8 {
    *s.get(i).unwrap_or(&0)
}

/// Kernel `isspace` — the `_ctype` `_S` set: `\t`–`\r`, `' '`, 0xa0.
fn isspace(c: u8) -> bool {
    matches!(c, 0x09..=0x0d | b' ' | 0xa0)
}

// ---- region machinery (bitmap_parse_region and friends) ---------------------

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

/// `bitmap_getnum` — parse a decimal number (or `N` = lastbit).
/// Returns `Err(-EINVAL)` (no digits), `Err(-EOVERFLOW)` (accumulation
/// overflow, or value wider than u32), or `Ok((end_index, num))`. The
/// range check against `lastbit` is NOT done here — upstream leaves it
/// to `bitmap_check_region`.
fn bitmap_getnum(s: &[u8], pos: usize, lastbit: u32) -> Result<(usize, u32), i32> {
    if sbyte(s, pos) == b'N' {
        return Ok((pos + 1, lastbit));
    }
    let (rv, n) = _parse_integer(&s[pos.min(s.len())..], 10);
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

/// `bitmap_find_region` — first non-separator at or after `pos`, or
/// None at end of string.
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

/// `bitmap_find_region_reverse` — skip separators backwards from
/// `end`; returns the end of the last region (possibly -1).
fn bitmap_find_region_reverse(s: &[u8], mut end: isize) -> isize {
    while end >= 0 && end_of_region_char(s[end as usize]) {
        end -= 1;
    }
    end
}

/// `bitmap_parse_region` — parses one `start[-end][:off/group_len]`
/// (or `all`) at `pos`. Returns the position after the region (None
/// at end of string) or an errno. The range check is the caller's
/// (`bitmap_check_region`, as in `bitmap_parselist`).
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

/// The `check_pattern:` half of `bitmap_parse_region`.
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

// ---- bitmap_parse -----------------------------------------------------------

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

/// `bitmap_get_x32_reverse` — parses up to 8 hex digits backwards
/// from `end`, returning the new end position, or `-EINVAL` /
/// `-EOVERFLOW` (a 9th hex digit means the chunk does not fit in 32
/// bits).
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

/// `bitmap_parse` — ASCII hex string to bitmap. Chunks are 32-bit,
/// comma-separated, most significant first; `buflen` bounds the scan
/// (UINT_MAX in the `_user` wrapper). Returns 0 or `-EINVAL` /
/// `-EOVERFLOW`.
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

// ---- bitmap_parselist -------------------------------------------------------

/// `bitmap_parselist` — decimal list string to bitmap. Returns 0 or
/// `-EINVAL` / `-ERANGE` / `-EOVERFLOW`.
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

// ---- _user wrappers ---------------------------------------------------------

/// `memdup_user_nul` (mm/util.c) — copy `ulen` bytes from the user
/// buffer into `scratch`, NUL-terminating at index `ulen`. `None`
/// user buffer is `-EFAULT`; too-small scratch is `-ENOMEM`,
/// mirroring a failed kmalloc.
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

/// `bitmap_parse_user`.
pub fn bitmap_parse_user(
    ubuf: Option<&[u8]>,
    ulen: usize,
    maskp: &mut [u64],
    nbits: i32,
    scratch: &mut [u8],
) -> i32 {
    match memdup_user_nul(ubuf, ulen, scratch) {
        Err(e) => e,
        Ok(()) => bitmap_parse(scratch, u32::MAX, maskp, nbits),
    }
}

/// `bitmap_parselist_user`.
pub fn bitmap_parselist_user(
    ubuf: Option<&[u8]>,
    ulen: usize,
    maskp: &mut [u64],
    nbits: i32,
    scratch: &mut [u8],
) -> i32 {
    match memdup_user_nul(ubuf, ulen, scratch) {
        Err(e) => e,
        Ok(()) => bitmap_parselist(scratch, maskp, nbits),
    }
}

// ---- print path (vsprintf %*pb / %*pbl) -------------------------------------

/// Windowed sink for `bitmap_print_to_buf`: receives the formatted
/// string byte by byte and copies exactly the `[off, off+count)`
/// window into `buf`, reproducing `memory_read_from_buffer` (whose
/// `available` is the formatted length plus the terminating NUL,
/// pushed last) with no allocation.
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

    /// `number()` with `default_dec_spec`: plain decimal digits, no
    /// padding.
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

    /// `number()` with SMALL|ZEROPAD, base 16, field_width `digits`:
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

/// `bitmap_string` — the `%*pb` formatter (lib/vsprintf.c): 32-bit
/// chunks from the top, comma-separated, each zero-padded to its hex
/// width.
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

/// `bitmap_list_string` — the `%*pbl` formatter (lib/vsprintf.c):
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

/// `bitmap_print_to_buf` — the shared body of the two print
/// functions: format (with trailing `'\n'`), then the
/// `memory_read_from_buffer` window.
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

/// `bitmap_print_bitmask_to_buf`.
pub fn bitmap_print_bitmask_to_buf(
    buf: &mut [u8],
    maskp: &[u64],
    nbits: i32,
    off: i64,
    count: usize,
) -> i32 {
    bitmap_print_to_buf(false, buf, maskp, nbits, off, count)
}

/// `bitmap_print_list_to_buf`.
pub fn bitmap_print_list_to_buf(
    buf: &mut [u8],
    maskp: &[u64],
    nbits: i32,
    off: i64,
    count: usize,
) -> i32 {
    bitmap_print_to_buf(true, buf, maskp, nbits, off, count)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::vec;
    use std::vec::Vec;

    fn w64(n: usize) -> Vec<u64> {
        vec![0u64; n]
    }

    #[test]
    fn parse_hex_basic() {
        let mut dst = w64(2);
        assert_eq!(bitmap_parse(b"ff", u32::MAX, &mut dst, 64), 0);
        assert_eq!(dst[0], 0xff);
        assert_eq!(dst[1], 0);
        // buflen 0: empty input, cleared.
        let mut dst = w64(2);
        dst[0] = 0xdead;
        assert_eq!(bitmap_parse(b"f", 0, &mut dst, 32), 0);
        assert_eq!(dst[0], 0);
    }

    #[test]
    fn parse_hex_chunks() {
        let mut dst = w64(2);
        assert_eq!(bitmap_parse(b"1,00000000", u32::MAX, &mut dst, 64), 0);
        assert_eq!(dst[0], 0x100000000);
        let mut dst = w64(2);
        assert_eq!(
            bitmap_parse(b"ffffffff,ffffffff", u32::MAX, &mut dst, 64),
            0
        );
        assert_eq!(dst[0], u64::MAX);
        // 9 hex digits in one chunk.
        let mut dst = w64(2);
        assert_eq!(
            bitmap_parse(b"fffffffff", u32::MAX, &mut dst, 32),
            -EOVERFLOW
        );
        // Illegal character.
        let mut dst = w64(2);
        assert_eq!(bitmap_parse(b"g", u32::MAX, &mut dst, 32), -EINVAL);
        // Empty string clears.
        let mut dst = w64(2);
        dst[0] = 0xdead;
        assert_eq!(bitmap_parse(b"", u32::MAX, &mut dst, 32), 0);
        assert_eq!(dst[0], 0);
        // '\n' terminates the string.
        let mut dst = w64(2);
        assert_eq!(bitmap_parse(b"f\nff", u32::MAX, &mut dst, 32), 0);
        assert_eq!(dst[0], 0xf);
        // Grouping with empty chunks is allowed.
        let mut dst = w64(2);
        assert_eq!(bitmap_parse(b"1,,5", u32::MAX, &mut dst, 64), 0);
        assert_eq!(dst[0], 0x100000005);
    }

    #[test]
    fn parse_hex_mask_overflow() {
        // Bits above nmaskbits set in the top chunk.
        let mut dst = w64(2);
        assert_eq!(
            bitmap_parse(b"ffffffff,ffffffff", u32::MAX, &mut dst, 33),
            -EOVERFLOW
        );
        // Top chunk within the mask.
        let mut dst = w64(2);
        assert_eq!(
            bitmap_parse(b"00000001,ffffffff", u32::MAX, &mut dst, 33),
            0
        );
        assert_eq!(dst[0], 0x1ffffffff);
    }

    #[test]
    fn parselist_basic() {
        let mut dst = w64(2);
        assert_eq!(bitmap_parselist(b"0-3,8", &mut dst, 32), 0);
        assert_eq!(dst[0], 0x10f);
        // Empty list clears.
        let mut dst = w64(2);
        dst[0] = 0xdead;
        assert_eq!(bitmap_parselist(b"", &mut dst, 32), 0);
        assert_eq!(dst[0], 0);
        // Region pattern from the kerneldoc example.
        let mut dst = w64(16);
        assert_eq!(bitmap_parselist(b"0-1023:2/256", &mut dst, 1024), 0);
        assert_eq!(dst[0], 0x3);
        assert_eq!(dst[4], 0x3);
        assert_eq!(dst[8], 0x3);
        assert_eq!(dst[12], 0x3);
    }

    #[test]
    fn parselist_all_and_n() {
        let mut dst = w64(2);
        assert_eq!(bitmap_parselist(b"all", &mut dst, 8), 0);
        assert_eq!(dst[0], 0xff);
        let mut dst = w64(2);
        assert_eq!(bitmap_parselist(b"N", &mut dst, 8), 0);
        assert_eq!(dst[0], 0x80);
        let mut dst = w64(2);
        assert_eq!(bitmap_parselist(b"0-N", &mut dst, 64), 0);
        assert_eq!(dst[0], u64::MAX);
        let mut dst = w64(2);
        assert_eq!(bitmap_parselist(b"N-7", &mut dst, 8), 0);
        assert_eq!(dst[0], 0x80);
        // "all" takes a region pattern too.
        let mut dst = w64(2);
        assert_eq!(bitmap_parselist(b"all:1/2", &mut dst, 8), 0);
        assert_eq!(dst[0], 0x55);
    }

    #[test]
    fn parselist_errors() {
        let mut dst = w64(2);
        assert_eq!(bitmap_parselist(b"5-3", &mut dst, 32), -EINVAL);
        let mut dst = w64(2);
        assert_eq!(bitmap_parselist(b"0-32", &mut dst, 32), -ERANGE);
        // Value wider than u32 is -EOVERFLOW, not -ERANGE.
        let mut dst = w64(2);
        assert_eq!(bitmap_parselist(b"0-4294967296", &mut dst, 32), -EOVERFLOW);
        // Accumulated overflow is -EOVERFLOW too.
        let mut dst = w64(2);
        assert_eq!(
            bitmap_parselist(b"99999999999999999999999", &mut dst, 32),
            -EOVERFLOW
        );
        // Start past the end of the mask is caught by check_region,
        // not by getnum: -EINVAL (start > end), not -ERANGE.
        let mut dst = w64(2);
        assert_eq!(bitmap_parselist(b"64-63", &mut dst, 64), -EINVAL);
        // Bad region: off > group_len.
        let mut dst = w64(2);
        assert_eq!(bitmap_parselist(b"0-5:6/3", &mut dst, 32), -EINVAL);
        // Bad region: group_len == 0.
        let mut dst = w64(2);
        assert_eq!(bitmap_parselist(b"0-5:2/0", &mut dst, 32), -EINVAL);
        // off 0: nothing set per group, but the region is valid.
        let mut dst = w64(2);
        assert_eq!(bitmap_parselist(b"0-5:0/3", &mut dst, 32), 0);
        assert_eq!(dst[0], 0);
        // Trailing junk after a pattern.
        let mut dst = w64(2);
        assert_eq!(bitmap_parselist(b"0-3:1/2x", &mut dst, 32), -EINVAL);
    }

    #[test]
    fn parselist_region_pattern() {
        let mut dst = w64(2);
        // 0-7, take 1 of every 2 starting at 0: bits 0, 2, 4, 6.
        assert_eq!(bitmap_parselist(b"0-7:1/2", &mut dst, 32), 0);
        assert_eq!(dst[0], 0x55);
    }

    #[test]
    fn parse_user_wrappers() {
        let mut dst = w64(2);
        let mut scratch = [0u8; 257];
        assert_eq!(
            bitmap_parse_user(Some(b"ff"), 2, &mut dst, 32, &mut scratch),
            0
        );
        assert_eq!(dst[0], 0xff);
        let mut dst = w64(2);
        let mut scratch = [0u8; 257];
        // ulen 1 truncates the copy to "f".
        assert_eq!(
            bitmap_parse_user(Some(b"ff"), 1, &mut dst, 32, &mut scratch),
            0
        );
        assert_eq!(dst[0], 0xf);
        // ulen 0: empty copy.
        let mut dst = w64(2);
        let mut scratch = [0u8; 257];
        assert_eq!(
            bitmap_parse_user(Some(b"ff"), 0, &mut dst, 32, &mut scratch),
            0
        );
        assert_eq!(dst[0], 0);
        let mut dst = w64(2);
        let mut scratch = [0u8; 257];
        assert_eq!(
            bitmap_parselist_user(Some(b"0-3,8"), 6, &mut dst, 32, &mut scratch),
            0
        );
        assert_eq!(dst[0], 0x10f);
        // ulen 2 truncates "0-3,8" to "0-" -> -EINVAL.
        let mut dst = w64(2);
        let mut scratch = [0u8; 257];
        assert_eq!(
            bitmap_parselist_user(Some(b"0-3,8"), 2, &mut dst, 32, &mut scratch),
            -EINVAL
        );
        // None user buffer is -EFAULT.
        let mut dst = w64(2);
        let mut scratch = [0u8; 257];
        assert_eq!(
            bitmap_parse_user(None, 2, &mut dst, 32, &mut scratch),
            -EFAULT
        );
        // Scratch too small is -ENOMEM.
        let mut dst = w64(2);
        let mut scratch = [0u8; 2];
        assert_eq!(
            bitmap_parse_user(Some(b"ff"), 2, &mut dst, 32, &mut scratch),
            -ENOMEM
        );
    }

    #[test]
    fn print_hex_and_list() {
        let mut mask = w64(2);
        mask[0] = 0xff;
        let mut buf = [0xA5u8; 64];
        assert_eq!(bitmap_print_bitmask_to_buf(&mut buf, &mask, 32, 0, 64), 10);
        assert_eq!(&buf[..10], b"000000ff\n\0");
        let mut mask = w64(2);
        mask[0] = 0x100000000;
        let mut buf = [0xA5u8; 64];
        assert_eq!(bitmap_print_bitmask_to_buf(&mut buf, &mask, 64, 0, 64), 19);
        assert_eq!(&buf[..19], b"00000001,00000000\n\0");
        // Partial top chunk: 16 bits -> 4 hex digits.
        let mut mask = w64(2);
        mask[0] = 0x10f;
        let mut buf = [0xA5u8; 64];
        assert_eq!(bitmap_print_bitmask_to_buf(&mut buf, &mask, 16, 0, 64), 6);
        assert_eq!(&buf[..6], b"010f\n\0");
        let mut mask = w64(2);
        mask[0] = 0x10f;
        let mut buf = [0xA5u8; 64];
        assert_eq!(bitmap_print_list_to_buf(&mut buf, &mask, 32, 0, 64), 7);
        assert_eq!(&buf[..7], b"0-3,8\n\0");
    }

    #[test]
    fn print_window_and_empty() {
        let mut mask = w64(2);
        mask[0] = 0x10f;
        // Window starting at off=2 of "0-3,8\n\0".
        let mut buf = [0xA5u8; 64];
        assert_eq!(bitmap_print_list_to_buf(&mut buf, &mask, 32, 2, 100), 5);
        assert_eq!(&buf[..5], b"3,8\n\0");
        // off < 0 is -EINVAL.
        let mut buf = [0xA5u8; 64];
        assert_eq!(
            bitmap_print_list_to_buf(&mut buf, &mask, 32, -1, 100),
            -EINVAL
        );
        // Empty mask, zero bits: just the newline.
        let mask = w64(2);
        let mut buf = [0xA5u8; 64];
        assert_eq!(bitmap_print_bitmask_to_buf(&mut buf, &mask, 0, 0, 64), 2);
        assert_eq!(&buf[..2], b"\n\0");
        // off past the end: nothing copied, ret 0.
        let mut buf = [0xA5u8; 64];
        assert_eq!(bitmap_print_list_to_buf(&mut buf, &mask, 0, 100, 64), 0);
        // count 0: nothing copied, ret 0.
        let mut buf = [0xA5u8; 64];
        assert_eq!(bitmap_print_bitmask_to_buf(&mut buf, &mask, 32, 0, 0), 0);
        // count smaller than the text: only the window.
        // (Non-empty mask again: "0-3,8\n\0" truncated to 3 is "0-3".)
        let mut mask = w64(2);
        mask[0] = 0x10f;
        let mut buf = [0xA5u8; 64];
        assert_eq!(bitmap_print_list_to_buf(&mut buf, &mask, 32, 0, 3), 3);
        assert_eq!(&buf[..3], b"0-3");
    }
}
