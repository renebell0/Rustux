//! Rust port of `wrappers.c` + `sysfs_fmt.c`: pure /sys attribute
//! formatters. Every function mirrors its C twin byte for byte —
//! same output, same -1-on-truncation contract (nothing written).
//! The kernel carries a textual copy of these formatters in
//! `kernel/src/sysfmt.rs`; `rust-anything diff` proves this port
//! matches the C reference over the PRNG-driven op sequence.

#![forbid(unsafe_code)]

/// Write `src` into `out` when it fits, else -1 without writing.
fn emit(out: &mut [u8], src: &[u8]) -> i64 {
    if src.len() > out.len() {
        return -1;
    }
    out[..src.len()].copy_from_slice(src);
    src.len() as i64
}

/// Decimal digits of `v` (no NUL), returns the digit count.
fn dec_digits(mut v: u64, tmp: &mut [u8; 20]) -> usize {
    if v == 0 {
        tmp[0] = b'0';
        return 1;
    }
    let mut rev = [0u8; 20];
    let mut r = 0usize;
    while v > 0 {
        rev[r] = b'0' + (v % 10) as u8;
        v /= 10;
        r += 1;
    }
    let mut n = 0usize;
    while r > 0 {
        r -= 1;
        tmp[n] = rev[r];
        n += 1;
    }
    n
}

/// Lowercase hex digits of `v` (no NUL, no 0x), returns the count.
fn hex_digits(mut v: u64, tmp: &mut [u8; 16]) -> usize {
    const H: &[u8; 16] = b"0123456789abcdef";
    if v == 0 {
        tmp[0] = b'0';
        return 1;
    }
    let mut rev = [0u8; 16];
    let mut r = 0usize;
    while v > 0 {
        rev[r] = H[(v & 0xf) as usize];
        v >>= 4;
        r += 1;
    }
    let mut n = 0usize;
    while r > 0 {
        r -= 1;
        tmp[n] = rev[r];
        n += 1;
    }
    n
}

/// `"%llu\n"`.
pub fn sys_fmt_u64(out: &mut [u8], v: u64) -> i64 {
    let mut tmp = [0u8; 20];
    let n = dec_digits(v, &mut tmp);
    if n + 1 > out.len() {
        return -1;
    }
    out[..n].copy_from_slice(&tmp[..n]);
    out[n] = b'\n';
    (n + 1) as i64
}

/// `"0x%llx\n"`.
pub fn sys_fmt_hex(out: &mut [u8], v: u64) -> i64 {
    let mut tmp = [0u8; 16];
    let n = hex_digits(v, &mut tmp);
    if n + 3 > out.len() {
        return -1;
    }
    out[0] = b'0';
    out[1] = b'x';
    out[2..2 + n].copy_from_slice(&tmp[..n]);
    out[2 + n] = b'\n';
    (n + 3) as i64
}

/// `"0x%0*llx\n"` — width 2/4/6 for revision/vendor/class.
pub fn sys_fmt_hexw(out: &mut [u8], v: u64, w: u32) -> i64 {
    let mut tmp = [0u8; 16];
    let n = hex_digits(v, &mut tmp);
    let pad = if (n as u32) < w { (w as usize) - n } else { 0 };
    if pad + n + 3 > out.len() {
        return -1;
    }
    out[0] = b'0';
    out[1] = b'x';
    out[2..2 + pad].fill(b'0');
    out[2 + pad..2 + pad + n].copy_from_slice(&tmp[..n]);
    out[2 + pad + n] = b'\n';
    (pad + n + 3) as i64
}

/// `"%02x:%02x:%02x:%02x:%02x:%02x\n"`.
pub fn sys_fmt_mac(out: &mut [u8], mac: &[u8; 6]) -> i64 {
    const H: &[u8; 16] = b"0123456789abcdef";
    if 18 > out.len() {
        return -1;
    }
    for i in 0..6 {
        out[i * 3] = H[(mac[i] >> 4) as usize];
        out[i * 3 + 1] = H[(mac[i] & 0xf) as usize];
        if i < 5 {
            out[i * 3 + 2] = b':';
        }
    }
    out[17] = b'\n';
    18
}

/// `"0000:%02x:%02x.%u"` — PCI domain:bus:device.function, no newline.
pub fn sys_fmt_bdf(out: &mut [u8], bus: u32, dev: u32, func: u32) -> i64 {
    const H: &[u8; 16] = b"0123456789abcdef";
    if 12 > out.len() {
        return -1;
    }
    out[..5].copy_from_slice(b"0000:");
    out[5] = H[((bus >> 4) & 0xf) as usize];
    out[6] = H[(bus & 0xf) as usize];
    out[7] = b':';
    out[8] = H[((dev >> 4) & 0xf) as usize];
    out[9] = H[(dev & 0xf) as usize];
    out[10] = b'.';
    out[11] = b'0' + (func & 0xf) as u8;
    12
}

/// `"%u:%u\n"`.
pub fn sys_fmt_devnum(out: &mut [u8], major: u32, minor: u32) -> i64 {
    let mut a = [0u8; 20];
    let mut b = [0u8; 20];
    let na = dec_digits(major as u64, &mut a);
    let nb = dec_digits(minor as u64, &mut b);
    if na + 1 + nb + 1 > out.len() {
        return -1;
    }
    out[..na].copy_from_slice(&a[..na]);
    out[na] = b':';
    out[na + 1..na + 1 + nb].copy_from_slice(&b[..nb]);
    out[na + 1 + nb] = b'\n';
    (na + 1 + nb + 1) as i64
}

/// `"0\n"` for one CPU, `"0-%u\n"` otherwise.
pub fn sys_fmt_cpu_range(out: &mut [u8], ncpu: u32) -> i64 {
    if ncpu <= 1 {
        return emit(out, b"0\n");
    }
    let mut tmp = [0u8; 20];
    let n = dec_digits((ncpu - 1) as u64, &mut tmp);
    if n + 3 > out.len() {
        return -1;
    }
    out[0] = b'0';
    out[1] = b'-';
    out[2..2 + n].copy_from_slice(&tmp[..n]);
    out[2 + n] = b'\n';
    (n + 3) as i64
}

/// `"sd%c"` — idx 0 -> sda. No newline (a directory name).
pub fn sys_fmt_sdname(out: &mut [u8], idx: u32) -> i64 {
    if 3 > out.len() {
        return -1;
    }
    out[0] = b's';
    out[1] = b'd';
    out[2] = b'a' + (idx & 0x1f) as u8;
    3
}

/// `"nvme0n%u"` — idx is 0-based, the name is 1-based. No newline.
pub fn sys_fmt_nvme(out: &mut [u8], idx: u32) -> i64 {
    let mut tmp = [0u8; 20];
    let n = dec_digits((idx + 1) as u64, &mut tmp);
    if 6 + n > out.len() {
        return -1;
    }
    out[..6].copy_from_slice(b"nvme0n");
    out[6..6 + n].copy_from_slice(&tmp[..n]);
    (6 + n) as i64
}

/// `"loop%u"` — no newline.
pub fn sys_fmt_loop(out: &mut [u8], idx: u32) -> i64 {
    let mut tmp = [0u8; 20];
    let n = dec_digits(idx as u64, &mut tmp);
    if 4 + n > out.len() {
        return -1;
    }
    out[..4].copy_from_slice(b"loop");
    out[4..4 + n].copy_from_slice(&tmp[..n]);
    (4 + n) as i64
}

struct Xs {
    x: u64,
}

impl Xs {
    fn next(&mut self) -> u64 {
        self.x ^= self.x << 13;
        self.x ^= self.x >> 7;
        self.x ^= self.x << 17;
        self.x
    }
}

struct Fnv {
    h: u64,
}

impl Fnv {
    fn fold(&mut self, v: u64) {
        for i in 0..8 {
            self.h ^= (v >> (i * 8)) & 0xff;
            self.h = self.h.wrapping_mul(1099511628211);
        }
    }
    fn fold_bytes(&mut self, out: &[u8], n: i64) {
        if n < 0 {
            self.fold(0xffffffffffffffff);
            return;
        }
        self.fold(n as u64);
        for &b in &out[..n as usize] {
            self.h ^= b as u64;
            self.h = self.h.wrapping_mul(1099511628211);
        }
    }
}

/// One digest over `nops` formatter calls — the exact replay of
/// `wrap_sysfs_seq` in wrappers.c (same xorshift, same op order).
pub fn wrap_sysfs_seq(seed: i64, nops_i: i64, seed2: i64) -> u64 {
    let mut out = [0u8; 64];
    let nops = nops_i as u64;
    let mut xs = Xs {
        x: (seed as u64)
            .wrapping_mul(0x9e3779b97f4a7c15)
            .wrapping_add(seed2 as u64)
            .wrapping_add(0x12345),
    };
    let mut fnv = Fnv {
        h: 1469598103934665603,
    };
    for i in 0..nops {
        let op = (xs.next() % 10) as u32;
        // Every 7th op uses a 3-byte scratch to force the -1 path.
        let cap = if i % 7 == 6 { 3 } else { 64 };
        let mut v = xs.next();
        let n: i64;
        match op {
            0 => {
                if i % 5 == 0 {
                    v = 0;
                } else if i % 5 == 1 {
                    v = 1;
                } else if i % 5 == 2 {
                    v = 0xffffffffffffffff;
                } else if i % 5 == 3 {
                    v = 512;
                }
                n = sys_fmt_u64(&mut out[..cap], v);
            }
            1 => {
                if i % 4 == 0 {
                    v = 0x8086;
                } else if i % 4 == 1 {
                    v = 0x100e;
                } else if i % 4 == 2 {
                    v = 0;
                }
                n = sys_fmt_hex(&mut out[..cap], v);
            }
            2 => {
                let w = 2 + 2 * ((xs.next() % 3) as u32);
                n = sys_fmt_hexw(&mut out[..cap], v & 0xffffff, w);
            }
            3 => {
                let mut mac = [0u8; 6];
                for k in 0..6 {
                    mac[k] = (xs.next() & 0xff) as u8;
                }
                if i % 3 == 0 {
                    mac = [0x52, 0x54, 0x00, 0x12, 0x34, 0x56];
                } else if i % 3 == 1 {
                    mac = [0; 6];
                }
                n = sys_fmt_mac(&mut out[..cap], &mac);
            }
            4 => {
                n = sys_fmt_bdf(
                    &mut out[..cap],
                    (xs.next() % 256) as u32,
                    (xs.next() % 32) as u32,
                    (xs.next() % 8) as u32,
                );
            }
            5 => {
                n = sys_fmt_devnum(
                    &mut out[..cap],
                    (xs.next() % 300) as u32,
                    (xs.next() % 256) as u32,
                );
            }
            6 => {
                n = sys_fmt_cpu_range(&mut out[..cap], 1 + ((xs.next() % 8) as u32));
            }
            7 => {
                n = sys_fmt_sdname(&mut out[..cap], (xs.next() % 26) as u32);
            }
            8 => {
                n = sys_fmt_nvme(&mut out[..cap], (xs.next() % 4) as u32);
            }
            _ => {
                n = sys_fmt_loop(&mut out[..cap], (xs.next() % 8) as u32);
            }
        }
        fnv.fold_bytes(&out, n);
    }
    fnv.h
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(n: i64, out: &[u8]) -> String {
        assert!(n >= 0);
        String::from_utf8_lossy(&out[..n as usize]).into_owned()
    }

    #[test]
    fn fmt_u64() {
        let mut o = [0u8; 64];
        assert_eq!(s(sys_fmt_u64(&mut o, 0), &o), "0\n");
        assert_eq!(s(sys_fmt_u64(&mut o, 2097152), &o), "2097152\n");
        assert_eq!(
            s(sys_fmt_u64(&mut o, u64::MAX), &o),
            "18446744073709551615\n"
        );
        assert_eq!(sys_fmt_u64(&mut o[..2], 12345), -1);
    }

    #[test]
    fn fmt_hex() {
        let mut o = [0u8; 64];
        assert_eq!(s(sys_fmt_hex(&mut o, 0x8086), &o), "0x8086\n");
        assert_eq!(s(sys_fmt_hex(&mut o, 0x10049), &o), "0x10049\n");
        assert_eq!(s(sys_fmt_hexw(&mut o, 3, 2), &o), "0x03\n");
        assert_eq!(s(sys_fmt_hexw(&mut o, 0x20000, 6), &o), "0x020000\n");
        assert_eq!(s(sys_fmt_hexw(&mut o, 0x1234, 2), &o), "0x1234\n");
    }

    #[test]
    fn fmt_mac_bdf() {
        let mut o = [0u8; 64];
        assert_eq!(
            s(sys_fmt_mac(&mut o, &[0x52, 0x54, 0, 0x12, 0x34, 0x56]), &o),
            "52:54:00:12:34:56\n"
        );
        assert_eq!(s(sys_fmt_mac(&mut o, &[0; 6]), &o), "00:00:00:00:00:00\n");
        assert_eq!(s(sys_fmt_bdf(&mut o, 0, 2, 0), &o), "0000:00:02.0");
        assert_eq!(s(sys_fmt_bdf(&mut o, 0, 0x1f, 3), &o), "0000:00:1f.3");
        assert_eq!(sys_fmt_mac(&mut o[..17], &[0; 6]), -1);
    }

    #[test]
    fn fmt_names_ranges() {
        let mut o = [0u8; 64];
        assert_eq!(s(sys_fmt_devnum(&mut o, 7, 0), &o), "7:0\n");
        assert_eq!(s(sys_fmt_devnum(&mut o, 259, 16), &o), "259:16\n");
        assert_eq!(s(sys_fmt_cpu_range(&mut o, 1), &o), "0\n");
        assert_eq!(s(sys_fmt_cpu_range(&mut o, 4), &o), "0-3\n");
        assert_eq!(s(sys_fmt_sdname(&mut o, 0), &o), "sda");
        assert_eq!(s(sys_fmt_nvme(&mut o, 2), &o), "nvme0n3");
        assert_eq!(s(sys_fmt_loop(&mut o, 7), &o), "loop7");
    }

    #[test]
    fn seq_deterministic() {
        assert_eq!(wrap_sysfs_seq(1, 64, 2), wrap_sysfs_seq(1, 64, 2));
        assert_ne!(wrap_sysfs_seq(1, 64, 2), wrap_sysfs_seq(2, 64, 2));
    }
}
