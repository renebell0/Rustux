//! lib/checksum.c — IP/TCP/UDP checksumming, verbatim little-endian port.
//! The C code reads possibly-unaligned u16/u32 words; modeled as
//! little-endian byte loads. Buffer alignment is carried by the offset.

pub type Sum16 = u16;
pub type Wsum = u32;

/// net/checksum.h csum_from32to16
pub fn csum_from32to16(sum: u32) -> u16 {
    // upstream OR-trick `(sum >> 16) | (sum << 16)` == rotate_left(16)
    let sum = sum.wrapping_add(sum.rotate_left(16));
    (sum >> 16) as u16
}

/// do_csum over `buf[off..]` for `len` bytes; `off` supplies the address
/// alignment (buf base assumed 8-aligned, matching the C harness static).
pub fn do_csum(buf: &[u8], off: usize, len: i32) -> u32 {
    let mut result: u32 = 0;
    if len <= 0 {
        return result;
    }
    let mut len = len as usize;
    let mut pos = off;
    let odd = 1 & off;
    if odd == 1 {
        result = result.wrapping_add((buf[pos] as u32) << 8);
        len -= 1;
        pos += 1;
    }
    if len >= 2 {
        // C tests `2 & (unsigned long)buff` AFTER the odd-byte increment; testing
        // the original `off` repartitions the word stream for odd off but
        // preserves every byte's high/low parity position (output-equivalent,
        // grid-verified for off 1,3,5,7).
        if 2 & off != 0 {
            result = result.wrapping_add(u16::from_le_bytes([buf[pos], buf[pos + 1]]) as u32);
            len -= 2;
            pos += 2;
        }
        if len >= 4 {
            let end = pos + (len & !3);
            let mut carry: u32 = 0;
            loop {
                let w = u32::from_le_bytes([buf[pos], buf[pos + 1], buf[pos + 2], buf[pos + 3]]);
                pos += 4;
                result = result.wrapping_add(carry);
                result = result.wrapping_add(w);
                carry = (w > result) as u32;
                if pos >= end {
                    break;
                }
            }
            result = result.wrapping_add(carry);
            result = (result & 0xffff) + (result >> 16);
        }
        if len & 2 != 0 {
            result = result.wrapping_add(u16::from_le_bytes([buf[pos], buf[pos + 1]]) as u32);
            pos += 2;
        }
    }
    if len & 1 != 0 {
        result = result.wrapping_add(buf[pos] as u32);
    }
    let result = csum_from32to16(result) as u32;
    if odd == 1 {
        ((result >> 8) & 0xff) | ((result & 0xff) << 8)
    } else {
        result
    }
}

/// ip_fast_csum: IP headers, always 4-octet boundaries.
pub fn ip_fast_csum(buf: &[u8], off: usize, ihl: u32) -> Sum16 {
    // C: ihl*4 in unsigned int wraps for ihl >= 2^30 (kernel ihl is 4-bit)
    !(do_csum(buf, off, ihl.wrapping_mul(4) as i32)) as Sum16
}

/// csum_partial: checksum of a block, folded with a running 32-bit sum.
pub fn csum_partial(buf: &[u8], off: usize, len: i32, wsum: Wsum) -> Wsum {
    let sum = wsum;
    let mut result = do_csum(buf, off, len);
    result = result.wrapping_add(sum);
    if sum > result {
        result = result.wrapping_add(1);
    }
    result
}

/// ip_compute_csum: miscellaneous IP-like checksums (icmp.c).
pub fn ip_compute_csum(buf: &[u8], off: usize, len: i32) -> Sum16 {
    !(do_csum(buf, off, len)) as Sum16
}

fn from64to32(x: u64) -> u32 {
    let x = (x & 0xffffffff).wrapping_add(x >> 32);
    let x = (x & 0xffffffff).wrapping_add(x >> 32);
    x as u32
}

/// csum_tcpudp_nofold: pseudo-header sum for TCP/UDP.
pub fn csum_tcpudp_nofold(saddr: u32, daddr: u32, len: u32, proto: u8, sum: Wsum) -> Wsum {
    let mut s = sum as u64;
    s = s.wrapping_add(saddr as u64);
    s = s.wrapping_add(daddr as u64);
    s = s.wrapping_add(((proto as u32).wrapping_add(len) << 8) as u64);
    from64to32(s)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn bswap16(v: u16) -> u16 {
        v.rotate_right(8)
    }

    /// reference: fold of big-endian 16-bit words, zero-pad-high, no complement
    fn ref_fold_be(p: &[u8]) -> u16 {
        let mut sum: u32 = 0;
        let mut i = 0;
        while i < p.len() {
            let mut w = (p[i] as u32) << 8;
            if i + 1 < p.len() {
                w |= p[i + 1] as u32;
            }
            sum = (sum & 0xffff).wrapping_add(sum >> 16).wrapping_add(w);
            sum = (sum & 0xffff).wrapping_add(sum >> 16);
            i += 2;
        }
        while sum >> 16 != 0 {
            sum = (sum & 0xffff).wrapping_add(sum >> 16);
        }
        sum as u16
    }

    #[test]
    fn oracle_all_offsets_and_lengths() {
        let mut buf = [0u8; 128];
        let mut rng: u32 = 0x12345678;
        for b in buf.iter_mut() {
            rng ^= rng << 13;
            rng ^= rng >> 17;
            rng ^= rng << 5;
            *b = rng as u8;
        }
        for off in 0..8usize {
            for len in 0..=64usize {
                let got = do_csum(&buf, off, len as i32);
                let want = bswap16(ref_fold_be(&buf[off..off + len])) as u32;
                assert_eq!(got, want, "off={off} len={len}");
            }
        }
    }

    #[test]
    fn nonpositive_len_is_zero() {
        let buf = [1u8, 2, 3];
        assert_eq!(do_csum(&buf, 0, 0), 0);
        assert_eq!(do_csum(&buf, 0, -5), 0);
    }

    #[test]
    fn csum_partial_zero_wsum_matches_do_csum() {
        let buf = [7u8; 64];
        for len in 0..=40usize {
            assert_eq!(
                csum_partial(&buf, 2, len as i32, 0),
                do_csum(&buf, 2, len as i32)
            );
        }
    }

    #[test]
    fn chain_associativity_even_pieces() {
        let mut buf = [0u8; 128];
        let mut rng: u32 = 0xdeadbeef;
        for b in buf.iter_mut() {
            rng ^= rng << 13;
            rng ^= rng >> 17;
            rng ^= rng << 5;
            *b = rng as u8;
        }
        for l1 in (2..=20usize).step_by(2) {
            for l2 in (0..=20usize).step_by(2) {
                let chained = csum_partial(
                    &buf,
                    30 + l1,
                    l2 as i32,
                    csum_partial(&buf, 30, l1 as i32, 0x1234),
                );
                let direct = csum_partial(&buf, 30, (l1 + l2) as i32, 0x1234);
                assert_eq!(
                    csum_from32to16(chained),
                    csum_from32to16(direct),
                    "l1={l1} l2={l2}"
                );
            }
        }
    }

    #[test]
    fn classic_ipv4_header() {
        let hdr: [u8; 20] = [
            0x45, 0x00, 0x00, 0x73, 0x00, 0x00, 0x40, 0x00, 0x40, 0x11, 0x00, 0x00, 0xc0, 0xa8,
            0x00, 0x01, 0xc0, 0xa8, 0x00, 0xc7,
        ];
        // host-order rendering of wire checksum 0xB861
        assert_eq!(ip_fast_csum(&hdr, 0, 5), 0x61B8);
        let mut hbuf = [0xAAu8; 32];
        hbuf[3..23].copy_from_slice(&hdr);
        assert_eq!(ip_fast_csum(&hbuf, 3, 5), 0x61B8);
        assert_eq!(ip_compute_csum(&hdr, 0, 20), ip_fast_csum(&hdr, 0, 5));
    }

    #[test]
    fn tcpudp_nofold_known_vector() {
        assert_eq!(
            csum_tcpudp_nofold(0xC0A80001, 0xC0A800C7, 115, 17, 0),
            0x815084C9
        );
    }

    #[test]
    fn pseudo_header_chain_matches_direct() {
        let mut buf = [0u8; 256];
        let mut rng: u32 = 0xfeedface;
        for b in buf.iter_mut() {
            rng ^= rng << 13;
            rng ^= rng >> 17;
            rng ^= rng << 5;
            *b = rng as u8;
        }
        let payload_len = 20usize;
        let ph = csum_tcpudp_nofold(0xC0A80001, 0xC0A800C7, payload_len as u32, 17, 0);
        let chained = csum_from32to16(csum_partial(&buf, 100, payload_len as i32, ph));
        let direct = (bswap16(ref_fold_be(&buf[100..100 + payload_len])) as u32).wrapping_add(ph);
        let direct = (direct & 0xffff).wrapping_add(direct >> 16);
        let direct = (direct & 0xffff).wrapping_add(direct >> 16);
        assert_eq!(chained, direct as u16);
        assert_eq!(!chained, !(direct as u16));
    }

    #[test]
    fn alignment_semantics() {
        let two = [0x01u8, 0x02];
        assert_eq!(do_csum(&two, 0, 2), 0x0201); // bswap16(BE word 0x0102)
        assert_eq!(do_csum(&two, 1, 1), 0x0002); // odd start: byte is HIGH of its word
    }

    #[test]
    fn from32to16_folds() {
        assert_eq!(csum_from32to16(0xFFFF), 0xFFFF);
        assert_eq!(csum_from32to16(0x0000_FFFF), 0xFFFF);
        assert_eq!(csum_from32to16(0x0001_FFFE), 0xFFFF);
        assert_eq!(csum_from32to16(0x1234_5678), 0x68AC);
        assert_eq!(csum_from32to16(0xFFFF_FFFF), 0xFFFF);
    }
}
