//! Pure /sys attribute formatters — textual copy of the rust-anything
//! port in `ports/sysfs/rust/wrappers-rs/src/port.rs` (which `diff`
//! proves against the C reference in `ports/sysfs/sysfs_fmt.c`).
//! Every leaf under /sys renders through one of these: same input,
//! same bytes. Each returns the byte count written, or -1 when the
//! buffer is too small — nothing is written in that case.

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
pub fn fmt_u64(out: &mut [u8], v: u64) -> i64 {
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
pub fn fmt_hex(out: &mut [u8], v: u64) -> i64 {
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
pub fn fmt_hexw(out: &mut [u8], v: u64, w: u32) -> i64 {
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
pub fn fmt_mac(out: &mut [u8], mac: &[u8; 6]) -> i64 {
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
pub fn fmt_bdf(out: &mut [u8], bus: u32, dev: u32, func: u32) -> i64 {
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
pub fn fmt_devnum(out: &mut [u8], major: u32, minor: u32) -> i64 {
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
pub fn fmt_cpu_range(out: &mut [u8], ncpu: u32) -> i64 {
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
pub fn fmt_sdname(out: &mut [u8], idx: u32) -> i64 {
    if 3 > out.len() {
        return -1;
    }
    out[0] = b's';
    out[1] = b'd';
    out[2] = b'a' + (idx & 0x1f) as u8;
    3
}

/// `"nvme0n%u"` — idx is 0-based, the name is 1-based. No newline.
pub fn fmt_nvme(out: &mut [u8], idx: u32) -> i64 {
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
pub fn fmt_loop(out: &mut [u8], idx: u32) -> i64 {
    let mut tmp = [0u8; 20];
    let n = dec_digits(idx as u64, &mut tmp);
    if 4 + n > out.len() {
        return -1;
    }
    out[..4].copy_from_slice(b"loop");
    out[4..4 + n].copy_from_slice(&tmp[..n]);
    (4 + n) as i64
}
