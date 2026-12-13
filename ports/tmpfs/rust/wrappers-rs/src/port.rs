//! Rust port of `tmpfs_opts.c` (ports/tmpfs): tmpfs/ramfs
//! mount-option parsing + page/inode accounting, plus the digest
//! harness `wrap_tmpfs_seq` that `rust-anything diff` replays
//! against the C original.
//!
//! Behaviour recorded against real Linux (host kernel, user+mount
//! namespace, MemTotal 8189844 KiB = 2047461 pages) — see
//! ports/tmpfs/host-record.txt and tmpfs_opts.h for the rules.
//! Core-only on purpose: this file is copied verbatim into the
//! kernel as `kernel/src/tmpfs.rs` (same logic, same tests).
//!
//! C has no error channel: return what the C code returns, and
//! never panic (a panic aborts at the C boundary).

#![forbid(unsafe_code)]

pub const EINVAL: i64 = -22;
pub const ENOSPC: i64 = -28;

// Kernel copy (`kernel/src/tmpfs.rs`) leaves these unused: the kernel
// computes statfs from its own mount table instead. Kept (not deleted)
// so the two files stay in sync; the port's harness uses all four.
#[allow(dead_code)]
pub const TOTALRAM_PAGES: u64 = 2047461;
#[allow(dead_code)]
pub const NFILES: usize = 8;

/// Parsed mount options for one tmpfs/ramfs superblock.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TmpfsOpts {
    /// u64::MAX = unlimited (ramfs, or no size bound).
    pub max_blocks: u64,
    /// u64::MAX = unlimited (ramfs).
    pub max_inodes: u64,
    /// Root mode, already & 0o7777. tmpfs default 0o1777, ramfs 0o755.
    pub mode: u32,
    pub uid: u32,
    pub gid: u32,
    pub has_uid: bool,
    pub has_gid: bool,
    pub is_ramfs: bool,
}

fn digit_val(c: u8, base: u32) -> i32 {
    if c.is_ascii_digit() {
        let d = (c - b'0') as i32;
        if d < base as i32 {
            return d;
        }
        return -1;
    }
    if base == 16 {
        if (b'a'..=b'f').contains(&c) {
            return (c - b'a' + 10) as i32;
        }
        if (b'A'..=b'F').contains(&c) {
            return (c - b'A' + 10) as i32;
        }
    }
    -1
}

/// Base-0 number scan, mirroring simple_strtoull(..., 0) + the
/// caller's trailing-junk check. Returns (value, consumed) or
/// None when no digit was consumed ("0x" with no hex digits).
/// Saturates on overflow, like simple_strtoull.
fn scan_base0(s: &[u8]) -> Option<(u64, usize)> {
    let mut v: u64 = 0;
    let mut base: u32 = 10;
    let mut ndig: usize = 0;
    let mut p: usize = 0;
    if s.len() >= 2 && s[0] == b'0' && (s[1] == b'x' || s[1] == b'X') {
        base = 16;
        p = 2;
    } else if !s.is_empty() && s[0] == b'0' {
        base = 8;
        p = 1;
        // The leading zero itself is a digit even with no followers
        // ("0", "0K"): count it, then consume octal followers.
        ndig = 1;
    }
    while p < s.len() {
        let d = digit_val(s[p], base);
        if d < 0 {
            break;
        }
        let d = d as u64;
        if v > (u64::MAX - d) / (base as u64) {
            v = u64::MAX;
        } else {
            v = v * (base as u64) + d;
        }
        ndig += 1;
        p += 1;
    }
    if ndig == 0 {
        return None;
    }
    Some((v, p))
}

/// Strict base-N parse of a whole token: at least one digit, no
/// sign/space/junk; overflow is an error (mode's octal parse).
fn parse_uint_base(s: &[u8], base: u32) -> Option<u64> {
    if s.is_empty() {
        return None;
    }
    let mut v: u64 = 0;
    for &c in s {
        let d = digit_val(c, base);
        if d < 0 {
            return None;
        }
        let d = d as u64;
        if v > (u64::MAX - d) / (base as u64) {
            return None;
        }
        v = v * (base as u64) + d;
    }
    Some(v)
}

/// Base-0 u64 of a whole token (nr_blocks/nr_inodes/uid/gid).
pub fn parse_u64_base0(s: &[u8]) -> Option<u64> {
    let (v, n) = scan_base0(s)?;
    if n != s.len() {
        return None;
    }
    Some(v)
}

/// memparse: base-0 number + optional single suffix
/// [kKmMgGtTpPeE] (1024^n, saturating); no suffix = bytes.
pub fn memparse(s: &[u8]) -> Option<u64> {
    let (mut v, n) = scan_base0(s)?;
    let p = &s[n..];
    if p.is_empty() {
        return Some(v);
    }
    if p.len() != 1 {
        return None;
    }
    let shift: u32 = match p[0] {
        b'k' | b'K' => 10,
        b'm' | b'M' => 20,
        b'g' | b'G' => 30,
        b't' | b'T' => 40,
        b'p' | b'P' => 50,
        b'e' | b'E' => 60,
        _ => return None,
    };
    if v > (u64::MAX >> shift) {
        v = u64::MAX;
    } else {
        v <<= shift;
    }
    Some(v)
}

/// Wrapping DIV_ROUND_UP(bytes, 4096): (bytes+4095)>>12 in u64, so
/// U64_MAX wraps to 0 — the host-observed quirk.
pub fn bytes_to_blocks(bytes: u64) -> u64 {
    bytes.wrapping_add(4095) >> 12
}

/// ceil(totalram_pages * pct / 100), saturating.
pub fn pct_blocks(totalram_pages: u64, pct: u64) -> u64 {
    let v = (totalram_pages as u128 * pct as u128).div_ceil(100);
    if v > u64::MAX as u128 {
        u64::MAX
    } else {
        v as u64
    }
}

fn mpol_ok(s: &[u8]) -> bool {
    if s == b"default" || s == b"local" {
        return true;
    }
    for mode in [
        b"bind:".as_slice(),
        b"interleave:".as_slice(),
        b"prefer:".as_slice(),
    ] {
        if let Some(rest) = s.strip_prefix(mode) {
            if rest.is_empty() {
                return false;
            }
            // Comma-separated single decimal node ids, no ranges.
            let mut p = rest;
            loop {
                if p.is_empty() || !p[0].is_ascii_digit() {
                    return false;
                }
                while !p.is_empty() && p[0].is_ascii_digit() {
                    p = &p[1..];
                }
                if p.is_empty() {
                    return true;
                }
                if p[0] != b',' {
                    return false;
                }
                p = &p[1..];
                if p.is_empty() {
                    return false;
                }
            }
        }
    }
    false
}

/// Fresh-mount defaults: half of RAM for both ceilings (tmpfs),
/// unlimited for ramfs; root mode 0o1777 (tmpfs) / 0o755 (ramfs).
pub fn defaults(totalram_pages: u64, is_ramfs: bool) -> TmpfsOpts {
    let mut o = TmpfsOpts {
        max_blocks: totalram_pages / 2,
        max_inodes: totalram_pages / 2,
        mode: if is_ramfs { 0o755 } else { 0o1777 },
        uid: 0,
        gid: 0,
        has_uid: false,
        has_gid: false,
        is_ramfs,
    };
    if is_ramfs {
        o.max_blocks = u64::MAX;
        o.max_inodes = u64::MAX;
    }
    o
}

/// Parse `data` (empty = defaults) for tmpfs (`is_ramfs` false) or
/// ramfs. Returns Err(EINVAL) on any bad tmpfs option; ramfs parses
/// mode/uid/gid strictly and ignores every other key.
pub fn parse_opts(data: &[u8], totalram_pages: u64, is_ramfs: bool) -> Result<TmpfsOpts, i64> {
    parse_opts_from(
        data,
        totalram_pages,
        is_ramfs,
        defaults(totalram_pages, is_ramfs),
    )
}

/// Parse `data` over `base`: keys present in `data` override the
/// base, absent keys keep it. This is the remount form — Linux
/// remount keeps every option it is not given, so a flag-only
/// remount (empty `data`) must NOT reset a small tmpfs to the
/// half-of-RAM defaults (the discarded-limits class of
/// CVE-2026-99741). On Err the caller keeps `base` untouched.
/// `base.is_ramfs` must match `is_ramfs`; the result records
/// `is_ramfs` either way.
pub fn parse_opts_from(
    data: &[u8],
    totalram_pages: u64,
    is_ramfs: bool,
    base: TmpfsOpts,
) -> Result<TmpfsOpts, i64> {
    let mut o = base;
    o.is_ramfs = is_ramfs;
    if data.is_empty() {
        return Ok(o);
    }
    let mut seen_mpol = false;
    let mut p = 0usize;
    loop {
        let comma = data[p..].iter().position(|&c| c == b',').map(|i| p + i);
        let tend = comma.unwrap_or(data.len());
        let tok = &data[p..tend];
        // Empty segments are skipped (trailing comma is legal).
        if tok.is_empty() {
            match comma {
                None => break,
                Some(c) => {
                    p = c + 1;
                    continue;
                }
            }
        }
        let eq = tok.iter().position(|&c| c == b'=');
        let eq = match eq {
            Some(e) => e,
            // ramfs ignores bare keys; tmpfs rejects a token with no '='.
            None => {
                if is_ramfs {
                    match comma {
                        None => break,
                        Some(c) => {
                            p = c + 1;
                            continue;
                        }
                    }
                }
                return Err(EINVAL);
            }
        };
        let key = &tok[..eq];
        let val = &tok[eq + 1..];
        if key.len() >= 16 || val.len() >= 256 {
            return Err(EINVAL);
        }
        if is_ramfs {
            // ramfs parses mode/uid/gid strictly, ignores the rest.
            if key == b"mode" {
                let v = parse_uint_base(val, 8).ok_or(EINVAL)?;
                o.mode = (v & 0o7777) as u32;
            } else if key == b"uid" {
                let v = parse_u64_base0(val).ok_or(EINVAL)?;
                if v > 0xFFFF_FFFF {
                    return Err(EINVAL);
                }
                o.uid = v as u32;
                o.has_uid = true;
            } else if key == b"gid" {
                let v = parse_u64_base0(val).ok_or(EINVAL)?;
                if v > 0xFFFF_FFFF {
                    return Err(EINVAL);
                }
                o.gid = v as u32;
                o.has_gid = true;
            }
        } else if key == b"size" {
            if !val.is_empty() && val[val.len() - 1] == b'%' {
                let pct = parse_uint_base(&val[..val.len() - 1], 10).ok_or(EINVAL)?;
                o.max_blocks = pct_blocks(totalram_pages, pct);
            } else {
                let bytes = memparse(val).ok_or(EINVAL)?;
                o.max_blocks = bytes_to_blocks(bytes);
            }
        } else if key == b"nr_blocks" {
            let v = parse_u64_base0(val).ok_or(EINVAL)?;
            if v > i64::MAX as u64 {
                return Err(EINVAL);
            }
            o.max_blocks = v;
        } else if key == b"nr_inodes" {
            let v = parse_u64_base0(val).ok_or(EINVAL)?;
            if v > (u64::MAX >> 10) {
                return Err(EINVAL);
            }
            o.max_inodes = v;
        } else if key == b"mode" {
            let v = parse_uint_base(val, 8).ok_or(EINVAL)?;
            o.mode = (v & 0o7777) as u32;
        } else if key == b"uid" {
            let v = parse_u64_base0(val).ok_or(EINVAL)?;
            if v > 0xFFFF_FFFF {
                return Err(EINVAL);
            }
            o.uid = v as u32;
            o.has_uid = true;
        } else if key == b"gid" {
            let v = parse_u64_base0(val).ok_or(EINVAL)?;
            if v > 0xFFFF_FFFF {
                return Err(EINVAL);
            }
            o.gid = v as u32;
            o.has_gid = true;
        } else if key == b"mpol" {
            if seen_mpol || !mpol_ok(val) {
                return Err(EINVAL);
            }
            seen_mpol = true;
        } else {
            return Err(EINVAL);
        }
        match comma {
            None => break,
            Some(c) => p = c + 1,
        }
    }
    Ok(o)
}

/// Sum of ceil(len/4096) over the live names, saturating.
#[allow(dead_code)]
pub fn used_blocks(lens: &[u64]) -> u64 {
    let mut sum: u64 = 0;
    for &len in lens {
        let pages = len.wrapping_add(4095) / 4096;
        sum = sum.saturating_add(pages);
    }
    sum
}

/// Bytes of a write at `pos` of length `wlen` into a file of length
/// `file_len` that the size limit admits (0..wlen). 0 with wlen > 0
/// means the caller must answer ENOSPC.
pub fn write_cap(used_blocks: u64, max_blocks: u64, file_len: u64, pos: u64, wlen: u64) -> u64 {
    if wlen == 0 {
        return 0;
    }
    if max_blocks == u64::MAX {
        return wlen;
    }
    let cur_pages = file_len.wrapping_add(4095) / 4096;
    let free_pages = max_blocks.saturating_sub(used_blocks);
    // Largest end whose page count fits: current pages + free ones.
    // Overwriting inside the file is free, so the end may always
    // reach file_len.
    let mut max_end = if cur_pages + free_pages > (u64::MAX / 4096) {
        u64::MAX
    } else {
        (cur_pages + free_pages) * 4096
    };
    if max_end < file_len {
        max_end = file_len;
    }
    let mut end = pos.wrapping_add(wlen);
    if end > max_end {
        end = max_end;
    }
    if end <= pos {
        return 0;
    }
    end - pos
}

/// 0 if one more name fits under the inode limit, ENOSPC else.
pub fn can_create(used_inodes: u64, max_inodes: u64) -> i64 {
    if max_inodes == u64::MAX {
        return 0;
    }
    if used_inodes < max_inodes { 0 } else { ENOSPC }
}

/// statfs view: (blocks, bfree, files, ffree). ramfs reports zeros.
/// `used_inodes` includes the mount root.
#[allow(dead_code)]
pub fn statfs(o: &TmpfsOpts, used_blocks: u64, used_inodes: u64) -> (u64, u64, u64, u64) {
    if o.is_ramfs {
        return (0, 0, 0, 0);
    }
    let bfree = o.max_blocks.saturating_sub(used_blocks);
    let ffree = o.max_inodes.saturating_sub(used_inodes);
    (o.max_blocks, bfree, o.max_inodes, ffree)
}

// ---- digest harness (mirrors wrappers.c) ----

const KOPTS: &[&[u8]] = &[
    b"",
    b"size=1M",
    b"size=1024k",
    b"size=1048576",
    b"size=1g",
    b"size=1%",
    b"size=50%",
    b"size=0",
    b"size=1x",
    b"size=",
    b"size=-1M",
    b"size=1M ",
    b"size= 1M",
    b"size=1MM",
    b"size=1.5M",
    b"size=+1M",
    b"size=010M",
    b"size=4097",
    b"size=4096",
    b"size=1K",
    b"size=0K",
    b"size=08",
    b"size=09",
    b"size=00M",
    b"size=0x",
    b"size=0x10",
    b"size=0x10M",
    b"size=010",
    b"size=08M",
    b"size=0b10M",
    b"size=18446744073709551615",
    b"size=18446744073709551616",
    b"size=1T",
    b"size=1P",
    b"size=1E",
    b"nr_inodes=7",
    b"nr_inodes=0",
    b"nr_inodes=010",
    b"nr_inodes=0x10",
    b"nr_inodes=100",
    b"nr_inodes=08",
    b"nr_inodes=0x",
    b"nr_inodes=18014398509481983",
    b"nr_inodes=18014398509481984",
    b"nr_inodes=18446744073709551615",
    b"nr_blocks=256",
    b"nr_blocks=256,size=2M",
    b"size=2M,nr_blocks=256",
    b"nr_blocks=0x100",
    b"nr_blocks=9223372036854775807",
    b"nr_blocks=9223372036854775808",
    b"nr_blocks=18446744073709551614",
    b"mode=0700",
    b"mode=777",
    b"mode=07777",
    b"mode=010000",
    b"mode=077777",
    b"mode=888",
    b"mode=abc",
    b"mode=0x1ff",
    b"mode=08",
    b"uid=0,gid=0",
    b"uid=0,uid=0",
    b"uid=0x0",
    b"uid=4294967296",
    b"uid=-1",
    b"uid=abc",
    b"unknown=1",
    b"huge=1",
    b"nosuid",
    b"size=1M,mode=0700,nr_inodes=10",
    b"size=1M,size=2M",
    b"size=1M,",
    b"mpol=bind:0",
    b"mpol=interleave:0",
    b"mpol=prefer:0",
    b"mpol=default",
    b"mpol=local",
    b"mpol=preferred:0",
    b"mpol=preferred",
    b"mpol=bind:",
    b"mpol=",
    b"mpol=bind:0,mpol=bind:1",
    b"mpol=bind:0-1",
    b"size=1M,mpol=bind:0",
    b"size=64K,nr_inodes=4",
    b"nr_inodes=4,size=8192",
    b"size=8192",
    b"mode=0700,size=1M",
    b"gid=0",
    b"gid=4294967295",
    b"size=100%",
    b"size=200%",
    b"size=3%",
];

struct Harness {
    xs: u64,
    fnv: u64,
    cur: TmpfsOpts,
    flen: [u64; NFILES],
    alive: [bool; NFILES],
    isdir: [bool; NFILES],
}

impl Harness {
    fn xnext(&mut self) -> u64 {
        self.xs ^= self.xs << 13;
        self.xs ^= self.xs >> 7;
        self.xs ^= self.xs << 17;
        self.xs
    }

    fn fold(&mut self, v: u64) {
        for i in 0..8 {
            self.fnv ^= (v >> (i * 8)) & 0xff;
            self.fnv = self.fnv.wrapping_mul(1099511628211);
        }
    }

    fn used_inodes(&self) -> u64 {
        1 + self.alive.iter().filter(|&&a| a).count() as u64
    }

    fn used_blocks(&self) -> u64 {
        let mut lens = [0u64; NFILES];
        for i in 0..NFILES {
            lens[i] = if self.alive[i] && !self.isdir[i] {
                self.flen[i]
            } else {
                0
            };
        }
        used_blocks(&lens)
    }

    fn dump_state(&mut self) {
        let (b, bf, f, ff) = statfs(&self.cur, self.used_blocks(), self.used_inodes());
        self.fold(self.cur.max_blocks);
        self.fold(self.cur.max_inodes);
        self.fold(self.cur.mode as u64);
        self.fold(self.cur.uid as u64);
        self.fold(self.cur.gid as u64);
        self.fold(self.cur.is_ramfs as u64);
        for i in 0..NFILES {
            self.fold(self.alive[i] as u64);
            self.fold(self.isdir[i] as u64);
            self.fold(self.flen[i]);
        }
        self.fold(self.used_blocks());
        self.fold(self.used_inodes());
        self.fold(b);
        self.fold(bf);
        self.fold(f);
        self.fold(ff);
    }

    fn reset_world(&mut self) {
        self.cur = parse_opts(b"", TOTALRAM_PAGES, false).unwrap();
        self.flen = [0; NFILES];
        self.alive = [false; NFILES];
        self.isdir = [false; NFILES];
    }

    fn run_scenario(&mut self, seed: u64, nops: usize) -> u64 {
        self.xs = if seed != 0 { seed } else { 0x9E3779B97F4A7C15 };
        self.fnv = 1469598103934665603;
        self.reset_world();
        for _ in 0..nops {
            let r = self.xnext();
            let op = r % 7;
            let slot = ((r >> 8) % NFILES as u64) as usize;
            match op {
                0 => {
                    let r2 = self.xnext();
                    let s = KOPTS[(r2 % KOPTS.len() as u64) as usize];
                    let ramfs = (r2 >> 16).is_multiple_of(5);
                    let rc = match parse_opts(s, TOTALRAM_PAGES, ramfs) {
                        Ok(o) => {
                            self.cur = o;
                            0
                        }
                        Err(e) => e,
                    };
                    self.fold((rc + 100) as u64);
                }
                1 => {
                    if !self.alive[slot] {
                        let rc = can_create(self.used_inodes(), self.cur.max_inodes);
                        self.fold((rc + 100) as u64);
                        if rc == 0 {
                            self.alive[slot] = true;
                            self.isdir[slot] = false;
                            self.flen[slot] = 0;
                        }
                    }
                }
                2 => {
                    if self.alive[slot] && !self.isdir[slot] {
                        let pos = self.xnext() % 20000;
                        let wlen = 1 + self.xnext() % 20000;
                        let cap = write_cap(
                            self.used_blocks(),
                            self.cur.max_blocks,
                            self.flen[slot],
                            pos,
                            wlen,
                        );
                        self.fold(cap);
                        if pos.wrapping_add(cap) > self.flen[slot] {
                            self.flen[slot] = pos.wrapping_add(cap);
                        }
                    }
                }
                3 => {
                    if self.alive[slot] && !self.isdir[slot] {
                        let nl = self.xnext() % 40000;
                        if nl > self.flen[slot] {
                            let curp = self.flen[slot].wrapping_add(4095) / 4096;
                            let newp = nl.wrapping_add(4095) / 4096;
                            let need = newp - curp;
                            if self.cur.max_blocks != u64::MAX
                                && self.used_blocks() + need > self.cur.max_blocks
                            {
                                self.fold((ENOSPC + 100) as u64);
                            } else {
                                self.flen[slot] = nl;
                                self.fold(nl);
                            }
                        } else {
                            self.flen[slot] = nl;
                            self.fold(nl);
                        }
                    }
                }
                4 => {
                    if self.alive[slot] {
                        self.alive[slot] = false;
                        self.isdir[slot] = false;
                        self.flen[slot] = 0;
                        self.fold(0xB000 + slot as u64);
                    }
                }
                5 => {
                    if !self.alive[slot] {
                        let rc = can_create(self.used_inodes(), self.cur.max_inodes);
                        self.fold((rc + 100) as u64);
                        if rc == 0 {
                            self.alive[slot] = true;
                            self.isdir[slot] = true;
                            self.flen[slot] = 0;
                        }
                    }
                }
                _ => {
                    self.fold(0xF00D);
                }
            }
            self.dump_state();
        }
        self.fnv
    }
}

/// Port of `uint64_t wrap_tmpfs_seq(int64_t seed, int64_t nops_i, int64_t seed2)` (`wrappers.c`).
pub fn wrap_tmpfs_seq(seed: i64, nops_i: i64, seed2: i64) -> u64 {
    let mut h = Harness {
        xs: 0,
        fnv: 0,
        cur: parse_opts(b"", TOTALRAM_PAGES, false).unwrap(),
        flen: [0; NFILES],
        alive: [false; NFILES],
        isdir: [false; NFILES],
    };
    let a = h.run_scenario(seed as u64, ((nops_i & 0xff) + 30) as usize);
    let mut h2 = Harness {
        xs: 0,
        fnv: 0,
        cur: parse_opts(b"", TOTALRAM_PAGES, false).unwrap(),
        flen: [0; NFILES],
        alive: [false; NFILES],
        isdir: [false; NFILES],
    };
    let b = h2.run_scenario(seed2 as u64, (((nops_i >> 8) & 0xff) + 30) as usize);
    a ^ b.wrapping_mul(0x9E3779B97F4A7C15)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn opts(data: &[u8]) -> TmpfsOpts {
        parse_opts(data, TOTALRAM_PAGES, false).unwrap()
    }

    #[test]
    fn defaults_are_half_ram() {
        let o = opts(b"");
        assert_eq!(o.max_blocks, 1023730);
        assert_eq!(o.max_inodes, 1023730);
        assert_eq!(o.mode, 0o1777);
    }

    #[test]
    fn size_forms() {
        assert_eq!(opts(b"size=1M").max_blocks, 256);
        assert_eq!(opts(b"size=010M").max_blocks, 2048);
        assert_eq!(opts(b"size=0x10M").max_blocks, 4096);
        assert_eq!(opts(b"size=1%").max_blocks, 20475);
        assert_eq!(opts(b"size=50%").max_blocks, 1023731);
        assert_eq!(opts(b"size=4097").max_blocks, 2);
        assert_eq!(opts(b"size=18446744073709551615").max_blocks, 0);
        assert_eq!(opts(b"size=1E").max_blocks, 281474976710656);
    }

    #[test]
    fn bad_options_fail() {
        for s in [
            b"size=1x".as_slice(),
            b"size=".as_slice(),
            b"size=-1M".as_slice(),
            b"size=08".as_slice(),
            b"size=09".as_slice(),
            b"size=0x".as_slice(),
            b"size=08M".as_slice(),
            b"size=1M ".as_slice(),
            b"size= 1M".as_slice(),
            b"size=+1M".as_slice(),
            b"unknown=1".as_slice(),
            b"nosuid".as_slice(),
            b"nr_inodes=18014398509481984".as_slice(),
            b"nr_inodes=18446744073709551615".as_slice(),
            b"nr_blocks=9223372036854775808".as_slice(),
            b"mode=888".as_slice(),
            b"mode=0x1ff".as_slice(),
            b"mpol=preferred:0".as_slice(),
            b"mpol=bind:".as_slice(),
            b"mpol=bind:0,mpol=bind:1".as_slice(),
        ] {
            assert_eq!(parse_opts(s, TOTALRAM_PAGES, false), Err(EINVAL), "{s:?}");
        }
    }

    #[test]
    fn last_wins_and_octal() {
        assert_eq!(opts(b"nr_blocks=256,size=2M").max_blocks, 512);
        assert_eq!(opts(b"size=2M,nr_blocks=256").max_blocks, 256);
        assert_eq!(opts(b"nr_inodes=010").max_inodes, 8);
        assert_eq!(opts(b"nr_inodes=0x10").max_inodes, 16);
        assert_eq!(opts(b"mode=010000").mode, 0);
        assert_eq!(opts(b"mode=077777").mode, 0o7777);
    }

    #[test]
    fn remount_overlay_keeps_unspecified() {
        // Base = a small tmpfs: size=8192, nr_inodes=4, mode=700.
        let base = opts(b"size=8192,nr_inodes=4,mode=700");
        assert_eq!(base.max_blocks, 2);
        // Empty remount (flag-only) keeps everything.
        let o = parse_opts_from(b"", TOTALRAM_PAGES, false, base).unwrap();
        assert_eq!(o, base);
        // Only size given: the rest is kept.
        let o = parse_opts_from(b"size=1M", TOTALRAM_PAGES, false, base).unwrap();
        assert_eq!(o.max_blocks, 256);
        assert_eq!(o.max_inodes, 4);
        assert_eq!(o.mode, 0o700);
        // Only mode given: size/inodes kept.
        let o = parse_opts_from(b"mode=755", TOTALRAM_PAGES, false, base).unwrap();
        assert_eq!(o.max_blocks, 2);
        assert_eq!(o.max_inodes, 4);
        assert_eq!(o.mode, 0o755);
        // A bad remount option fails (the caller keeps base).
        assert_eq!(
            parse_opts_from(b"bogus=1", TOTALRAM_PAGES, false, base),
            Err(EINVAL)
        );
        assert_eq!(
            parse_opts_from(b"size=xx", TOTALRAM_PAGES, false, base),
            Err(EINVAL)
        );
        // ramfs base stays unlimited under any size key.
        let rbase = parse_opts(b"mode=700", TOTALRAM_PAGES, true).unwrap();
        let o = parse_opts_from(b"size=1M", TOTALRAM_PAGES, true, rbase).unwrap();
        assert_eq!(o.max_blocks, u64::MAX);
        assert_eq!(o.mode, 0o700);
    }

    #[test]
    fn ramfs_rules() {
        let o = parse_opts(b"size=1M", TOTALRAM_PAGES, true).unwrap();
        assert_eq!(o.max_blocks, u64::MAX);
        assert_eq!(o.max_inodes, u64::MAX);
        assert_eq!(o.mode, 0o755);
        assert!(parse_opts(b"size=bad", TOTALRAM_PAGES, true).is_ok());
        assert!(parse_opts(b"unknown", TOTALRAM_PAGES, true).is_ok());
        assert_eq!(parse_opts(b"mode=888", TOTALRAM_PAGES, true), Err(EINVAL));
        assert_eq!(
            parse_opts(b"mode=0700", TOTALRAM_PAGES, true).unwrap().mode,
            0o700
        );
        assert_eq!(statfs(&o, 123, 45), (0, 0, 0, 0));
    }

    #[test]
    fn accounting_matches_host() {
        assert_eq!(used_blocks(&[0, 1, 4096, 4097, 8192]), 6);
        // Host: size=8192, file 6000 bytes, write 6000 at 6000 -> 2192.
        assert_eq!(write_cap(2, 2, 6000, 6000, 6000), 2192);
        assert_eq!(write_cap(2, 2, 8192, 8192, 100), 0);
        assert_eq!(write_cap(2, 2, 8192, 0, 8192), 8192);
        assert_eq!(can_create(3, 4), 0);
        assert_eq!(can_create(4, 4), ENOSPC);
        let o = opts(b"size=64K,nr_inodes=4");
        assert_eq!(statfs(&o, 16, 4), (16, 0, 4, 0));
        assert_eq!(statfs(&o, 0, 1), (16, 16, 4, 3));
    }
}
