//! tmpfs/ramfs mount-option parsing + page/inode accounting.
//!
//! Verbatim copy of the logic portion of
//! `ports/tmpfs/rust/wrappers-rs/src/port.rs` (same code, same
//! tests) — that file is the rust-anything port, gated 221/221
//! against the C reference in `ports/tmpfs/tmpfs_opts.c`, which
//! itself is verified against live host-Linux mounts by
//! `ports/tmpfs/selftest.c` (see `ports/tmpfs/host-record.txt`).
//! Keep the two in sync: change the port first, re-run
//! `rust-anything diff` + `gate` there, then copy the logic here.
//! The digest harness (`wrap_tmpfs_seq`) lives only in the port
//! crate; the kernel needs just the parser + accounting.
//!
//! Behaviour recorded against real Linux (host kernel, user+mount
//! namespace, MemTotal 8189844 KiB = 2047461 pages). Rules:
//! defaults are half of RAM (blocks = files = totalram_pages/2);
//! size= is memparse (base-0 + k/m/g/t/p/e suffix, saturating,
//! "%" = ceil percent of RAM); nr_blocks last-wins with size;
//! nr_inodes <= 2^54-1; mode= octal & 07777; uid/gid base-0 u32;
//! mpol= bind/interleave/prefer/default/local only; unknown key =
//! EINVAL; ramfs parses mode/uid/gid strictly and ignores the
//! rest, reports statfs zeros, and has no limits. The size limit
//! counts allocated pages (sum ceil(len/4096)); the inode limit
//! counts names (every dentry incl. hardlink aliases) + the root.
//! Writes are partial up to the remaining pages, then ENOSPC.
//! Remount is an overlay: keys given replace the mount's current
//! values, absent keys keep them (a flag-only remount must not
//! reset a small tmpfs to the half-of-RAM defaults — the
//! discarded-limits class of CVE-2026-99741).
//! Divergences from Linux (documented, safe direction): truncate
//! growth past the limit answers ENOSPC (Linux grows lazily, no
//! pages allocated; Rustux buffers are eager, so the limit bites
//! at truncate time instead of at first write into the hole);
//! uid/gid values are not checked against a user-namespace id
//! mapping (Rustux has none); mpol node ranges are rejected
//! (the 1-node host rejects them too — NUMA-dependent).

pub const EINVAL: i64 = -22;
pub const ENOSPC: i64 = -28;

// The kernel leaves these unused: it computes statfs from its own
// mount table instead. Kept (not deleted) so the two files stay
// in sync; the port's harness uses all four.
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
    if used_inodes < max_inodes {
        0
    } else {
        ENOSPC
    }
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
