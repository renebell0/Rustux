//! The Rust port of `wrappers.c`: the run-625 fix for the
//! /proc/partitions loop-name panic, pinned against upstream.
//!
//! `wrap_loop_name` ports the fixed kernel lines verbatim
//! (kernel/src/user.rs, loop branch of the `partitions` arm):
//! ```ignore
//! let mut nm = [0u8; 7];
//! nm[..4].copy_from_slice(b"loop");
//! nm[4] = b'0' + i as u8;
//! proc_part_row(s, 7, i as u32, i as u8, 0, &nm[..5], loop_capacity(i));
//! ```
//! `wrap_part_row` ports upstream's row format (block/genhd.c
//! `show_partition`): `"%4d  %7d %10llu %pg\n"` with sectors >> 1.
//! The FNV-1a packing mirrors `wrappers.c` byte for byte, including
//! the 0xA5 junk fill and the snprintf NUL at the end of the
//! written string — so the digest distinguishes the fixed "loop0"
//! from the "loop\0" + digit shape a bare `nm[..4]` fix would emit
//! through the length-based `SeqBuf::putmem`.

#![forbid(unsafe_code)]

const FNV_OFFSET: u64 = 14695981039346656037;
const FNV_PRIME: u64 = 1099511628211;

/// The kernel's loop-index domain: `for i in 0..8`, unbound slots
/// skipped. Same mapping as the C wrapper (`(i % 8)` then `+ 8` if
/// negative): `rem_euclid(8)` is exactly that, for every i64.
fn loop_idx(i: i64) -> i64 {
    i.rem_euclid(8)
}

/// The fixed name build: "loop" + one decimal digit, exactly 5
/// bytes, no NUL inside — the byte string `proc_part_row` receives.
fn loop_name_bytes(idx: i64) -> [u8; 5] {
    let mut nm = [0u8; 5];
    nm[..4].copy_from_slice(b"loop");
    nm[4] = b'0' + idx as u8;
    nm
}

/// pack() from wrappers.c: FNV over the 4 little-endian bytes of
/// the snprintf return value, then the whole output buffer.
fn pack(ret: i32, buf: &[u8]) -> u64 {
    let mut h = FNV_OFFSET;
    for k in 0..4 {
        h ^= ((ret >> (8 * k)) & 0xff) as u64;
        h = h.wrapping_mul(FNV_PRIME);
    }
    for &b in buf {
        h ^= b as u64;
        h = h.wrapping_mul(FNV_PRIME);
    }
    h
}

/// Port of `uint64_t wrap_loop_name(int64_t i)` (`wrappers.c:69`).
pub fn wrap_loop_name(i: i64) -> u64 {
    let idx = loop_idx(i);
    let nm = loop_name_bytes(idx);
    // snprintf(buf, 16, "loop%d", idx): 5 bytes + NUL, rest 0xA5.
    let mut buf = [0xA5u8; 16];
    buf[..5].copy_from_slice(&nm);
    buf[5] = 0;
    pack(5, &buf)
}

/// Port of `uint64_t wrap_part_row(int64_t i, uint64_t sectors)`
/// (`wrappers.c:80`).
pub fn wrap_part_row(i: i64, sectors: u64) -> u64 {
    let idx = loop_idx(i);
    let nm = loop_name_bytes(idx);
    let name = core::str::from_utf8(&nm).unwrap_or("?????");
    // Upstream: "%4d  %7d %10llu %s\n", major 7, minor idx,
    // #blocks = sectors >> 1.
    let row = format!("{:4}  {:7} {:10} {}\n", 7, idx, sectors >> 1, name);
    let ret = row.len() as i32;
    let mut buf = [0xA5u8; 64];
    buf[..row.len()].copy_from_slice(row.as_bytes());
    buf[row.len()] = 0;
    pack(ret, &buf)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_are_loop_digit_no_nul() {
        for idx in 0..8i64 {
            let nm = loop_name_bytes(idx);
            assert_eq!(&nm[..4], b"loop");
            assert_eq!(nm[4], b'0' + idx as u8);
            assert!(!nm.contains(&0), "no NUL in loop{idx} name");
        }
    }

    #[test]
    fn row_format_matches_upstream() {
        // "%4d  %7d %10llu %pg\n" for major 7, minor 0, 2048 sectors.
        let idx = 0i64;
        let nm = loop_name_bytes(idx);
        let name = core::str::from_utf8(&nm).unwrap();
        let row = format!("{:4}  {:7} {:10} {}\n", 7, idx, 2048u64 >> 1, name);
        assert_eq!(row, "   7        0       1024 loop0\n");
    }
}
