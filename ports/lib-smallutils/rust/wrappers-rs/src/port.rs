//! lib-smallutils: bundled port of lib/bsearch.c, lib/bcd.c,
//! lib/bitrev.c (generic path), lib/base64.c — all pure algorithms.

pub fn bsearch_index<T: Copy + Ord>(key: &T, base: &[T]) -> Option<usize> {
    // verbatim __inline_bsearch on an index domain
    let mut num = base.len();
    let mut lo = 0usize;
    while num > 0 {
        let pivot = lo + (num >> 1);
        match key.cmp(&base[pivot]) {
            core::cmp::Ordering::Equal => return Some(pivot),
            core::cmp::Ordering::Greater => {
                lo = pivot + 1;
                num -= 1;
            }
            _ => {}
        }
        num >>= 1;
    }
    None
}

pub fn bcd2bin(val: u8) -> u32 {
    (val as u32 & 0x0f) + (val as u32 >> 4) * 10
}
pub fn bin2bcd(val: u32) -> u8 {
    let t = (val * 103) >> 10;
    ((t << 4) | (val - t * 10)) as u8
}

pub const BYTE_REV_TABLE: [u8; 256] = {
    let mut t = [0u8; 256];
    let mut i = 0;
    while i < 256 {
        t[i] = (i as u8).reverse_bits();
        i += 1;
    }
    t
};
pub fn bitrev8(b: u8) -> u8 {
    BYTE_REV_TABLE[b as usize]
}
pub fn bitrev16(x: u16) -> u16 {
    (bitrev8((x & 0xff) as u8) as u16) << 8 | bitrev8((x >> 8) as u8) as u16
}
pub fn bitrev32(x: u32) -> u32 {
    (bitrev16((x & 0xffff) as u16) as u32) << 16 | bitrev16((x >> 16) as u16) as u32
}

const B64_TABLES: [&[u8; 64]; 3] = [
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/",
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_",
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+,",
];

fn b64_rev_map(variant: usize) -> [i8; 256] {
    let ch = [*b"+/", *b"-_", *b"+,"][variant];
    let mut m = [-1i8; 256];
    let mut i = 0usize;
    while i < 256 {
        let c = i as u8;
        m[i] = match c {
            b'A'..=b'Z' => (c - b'A') as i8,
            b'a'..=b'z' => (c - b'a' + 26) as i8,
            b'0'..=b'9' => (c - b'0' + 52) as i8,
            _ if c == ch[0] => 62,
            _ if c == ch[1] => 63,
            _ => -1,
        };
        i += 1;
    }
    m
}

pub fn base64_encode(src: &[u8], dst: &mut [u8], padding: bool, variant: usize) -> usize {
    let mut srclen = src.len();
    let mut s = 0usize;
    let mut outlen = 0usize;
    let table = B64_TABLES[variant];
    while srclen >= 3 {
        let ac = (src[s] as u32) << 16 | (src[s + 1] as u32) << 8 | src[s + 2] as u32;
        dst[outlen] = table[(ac >> 18) as usize];
        dst[outlen + 1] = table[((ac >> 12) & 0x3f) as usize];
        dst[outlen + 2] = table[((ac >> 6) & 0x3f) as usize];
        dst[outlen + 3] = table[(ac & 0x3f) as usize];
        outlen += 4;
        s += 3;
        srclen -= 3;
    }
    match srclen {
        2 => {
            let ac = (src[s] as u32) << 16 | (src[s + 1] as u32) << 8;
            dst[outlen] = table[(ac >> 18) as usize];
            dst[outlen + 1] = table[((ac >> 12) & 0x3f) as usize];
            dst[outlen + 2] = table[((ac >> 6) & 0x3f) as usize];
            outlen += 3;
            if padding {
                dst[outlen] = b'=';
                outlen += 1;
            }
        }
        1 => {
            let ac = (src[s] as u32) << 16;
            dst[outlen] = table[(ac >> 18) as usize];
            dst[outlen + 1] = table[((ac >> 12) & 0x3f) as usize];
            outlen += 2;
            if padding {
                dst[outlen] = b'=';
                dst[outlen + 1] = b'=';
                outlen += 2;
            }
        }
        _ => {}
    }
    outlen
}

/// Returns decoded length or -1 — exact upstream semantics incl. the
/// low-bit validity masks.
pub fn base64_decode(src: &[u8], dst: &mut [u8], padding: bool, variant: usize) -> i32 {
    let rev = b64_rev_map(variant);
    let mut srclen = src.len();
    let mut s = 0usize;
    let mut outlen = 0usize;
    let mut padding = padding;
    while srclen >= 4 {
        let input = [
            rev[src[s] as usize] as i32,
            rev[src[s + 1] as usize] as i32,
            rev[src[s + 2] as usize] as i32,
            rev[src[s + 3] as usize] as i32,
        ];
        let val = input[0] << 18 | input[1] << 12 | input[2] << 6 | input[3];
        if val < 0 {
            if !padding || srclen != 4 || src[s + 3] != b'=' {
                return -1;
            }
            padding = false;
            srclen = if src[s + 2] == b'=' { 2 } else { 3 };
            break;
        }
        dst[outlen] = (val >> 16) as u8;
        dst[outlen + 1] = (val >> 8) as u8;
        dst[outlen + 2] = val as u8;
        outlen += 3;
        s += 4;
        srclen -= 4;
    }
    if srclen == 0 {
        return outlen as i32;
    }
    if padding || srclen == 1 {
        return -1;
    }
    let mut val = (rev[src[s] as usize] as i32) << 12 | (rev[src[s + 1] as usize] as i32) << 6;
    if srclen == 2 {
        if val & 0x800003ffu32 as i32 != 0 {
            return -1;
        }
        dst[outlen] = (val >> 10) as u8;
        outlen += 1;
    } else {
        val |= rev[src[s + 2] as usize] as i32;
        if val & 0x80000003u32 as i32 != 0 {
            return -1;
        }
        dst[outlen] = (val >> 10) as u8;
        dst[outlen + 1] = (val >> 2) as u8;
        outlen += 2;
    }
    outlen as i32
}
