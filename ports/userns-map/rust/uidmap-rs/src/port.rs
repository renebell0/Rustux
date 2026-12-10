//! The Rust port of `uidmap.c`: safe Rust; `lib.rs` exports each function under its C name.
//!
//! Byte-exact mirror of the C reference (same xorshift64star PRNG,
//! same seeded text generator, same parser, same FNV-1a digest), so
//! `rust-anything record/diff` compares identical behavior. This
//! module is ALSO the logic the kernel's UserTab uses (copied into
//! kernel/src/user.rs with the same rules; the QEMU suite test
//! userns test.c proves the kernel integration end to end).

#![forbid(unsafe_code)]

const EPERM: i64 = -1;
const EINVAL: i64 = -22;
const MAX_EXTENTS: usize = 8;
const OVERFLOW: i64 = -1;

#[derive(Clone, Copy, Default)]
struct Extent {
    first: u32,
    lower: u32,
    count: u32,
}

fn xs64(rng: &mut u64) -> u64 {
    let mut x = *rng;
    x ^= x >> 12;
    x ^= x << 25;
    x ^= x >> 27;
    *rng = x;
    x.wrapping_mul(2685821657736338717)
}

/// Parse a map text. Returns (status, n_extents): on failure the
/// status is -EINVAL and n is the PARTIAL count stored before the
/// failing line — the C reference hashes the partial extents too,
/// so the port must report them, not zero them.
fn parse_map(text: &[u8], ext: &mut [Extent; MAX_EXTENTS]) -> (i64, usize) {
    let len = text.len();
    if len == 0 {
        return (EINVAL, 0);
    }
    let mut n = 0usize;
    let mut pos = 0usize;
    while pos < len {
        let mut eol = pos;
        while eol < len && text[eol] != b'\n' {
            eol += 1;
        }
        let (mut ls, le) = (pos, eol);
        while ls < le && (text[ls] == b' ' || text[ls] == b'\t') {
            ls += 1;
        }
        if ls == le {
            return (EINVAL, n); // blank line
        }
        let mut v = [0u32; 3];
        for (f, slot) in v.iter_mut().enumerate() {
            if ls >= le || !text[ls].is_ascii_digit() {
                return (EINVAL, n);
            }
            let mut acc: u64 = 0;
            while ls < le && text[ls].is_ascii_digit() {
                acc = acc * 10 + (text[ls] - b'0') as u64;
                if acc > 0xffff_ffff {
                    return (EINVAL, n);
                }
                ls += 1;
            }
            *slot = acc as u32;
            if f < 2 {
                if ls >= le || (text[ls] != b' ' && text[ls] != b'\t') {
                    return (EINVAL, n);
                }
                while ls < le && (text[ls] == b' ' || text[ls] == b'\t') {
                    ls += 1;
                }
            }
        }
        while ls < le && (text[ls] == b' ' || text[ls] == b'\t') {
            ls += 1;
        }
        if ls != le {
            return (EINVAL, n); // trailing junk / 4th number
        }
        if v[2] == 0 {
            return (EINVAL, n);
        }
        if v[0] as u64 + v[2] as u64 > 0x1_0000_0000 {
            return (EINVAL, n);
        }
        if v[1] as u64 + v[2] as u64 > 0x1_0000_0000 {
            return (EINVAL, n);
        }
        if n >= MAX_EXTENTS {
            return (EINVAL, n);
        }
        for e in &ext[..n] {
            let f0 = e.first as u64;
            let f1 = f0 + e.count as u64;
            let l0 = e.lower as u64;
            let l1 = l0 + e.count as u64;
            let nf0 = v[0] as u64;
            let nf1 = nf0 + v[2] as u64;
            let nl0 = v[1] as u64;
            let nl1 = nl0 + v[2] as u64;
            if nf0 < f1 && f0 < nf1 {
                return (EINVAL, n);
            }
            if nl0 < l1 && l0 < nl1 {
                return (EINVAL, n);
            }
        }
        ext[n] = Extent {
            first: v[0],
            lower: v[1],
            count: v[2],
        };
        n += 1;
        pos = if eol < len { eol + 1 } else { len };
    }
    if n == 0 {
        return (EINVAL, n);
    }
    (0, n)
}

fn map_one(id: i64, ext: &[Extent], forward: bool) -> i64 {
    for e in ext {
        let a = if forward { e.first } else { e.lower };
        let b = if forward { e.lower } else { e.first };
        if id >= a as i64 && (id as u64) < a as u64 + e.count as u64 {
            return (b as u64 + (id as u64 - a as u64)) as i64;
        }
    }
    OVERFLOW
}

fn range_covered(lo: u32, count: u32, par: &[Extent]) -> bool {
    let end = lo as u64 + count as u64;
    let mut cur = lo as u64;
    while cur < end {
        let mut adv = false;
        for p in par {
            let s = p.lower as u64;
            let e = s + p.count as u64;
            if cur >= s && cur < e {
                cur = e;
                adv = true;
                break;
            }
        }
        if !adv {
            return false;
        }
    }
    true
}

fn write_ok(
    ext: &[Extent],
    par: &[Extent],
    privileged: bool,
    is_gid: bool,
    setgroups_deny: bool,
    own_id: u32,
) -> i64 {
    if is_gid && !setgroups_deny && !privileged {
        return EPERM;
    }
    if !privileged {
        if ext.len() != 1 || ext[0].count != 1 || ext[0].lower != own_id {
            return EPERM;
        }
        return 0;
    }
    for e in ext {
        if !range_covered(e.lower, e.count, par) {
            return EPERM;
        }
    }
    0
}

fn fnv_mix(mut h: u64, bytes: &[u8]) -> u64 {
    for &b in bytes {
        h ^= b as u64;
        h = h.wrapping_mul(1099511628211);
    }
    h
}

const POOL: [u64; 15] = [
    0,
    1,
    2,
    3,
    5,
    10,
    65533,
    65534,
    65535,
    65536,
    0x7fff_ffff,
    0x8000_0000,
    0xffff_fffe,
    0xffff_ffff,
    0x1_0000_0000,
];

fn gen_text(buf: &mut [u8], seed: u64, mode: i64) -> usize {
    let mut r = seed | 1;
    let mut n = 0usize;
    let cap = buf.len();
    if mode == 0 {
        let lines = 1 + (xs64(&mut r) % 3) as usize;
        for l in 0..lines {
            for f in 0..3 {
                let v = POOL[(xs64(&mut r) % POOL.len() as u64) as usize];
                let s = format!("{v}");
                for &b in s.as_bytes() {
                    if n < cap {
                        buf[n] = b;
                        n += 1;
                    }
                }
                if f < 2 && n < cap {
                    buf[n] = b' ';
                    n += 1;
                }
            }
            if (l + 1 < lines || (xs64(&mut r) & 1) == 1) && n < cap {
                buf[n] = b'\n';
                n += 1;
            }
        }
    } else if mode == 1 {
        let want = 1 + (xs64(&mut r) % 64) as usize;
        for _ in 0..want {
            if n < cap {
                buf[n] = xs64(&mut r) as u8;
                n += 1;
            }
        }
    } else {
        const TPL: [&str; 16] = [
            "",
            "0 0 0",
            "0 0 1 xyz",
            "0 0 1\n\n",
            "4294967295 0 1",
            "0 0 4294967296",
            "-1 0 1",
            "  0   0   1  ",
            "0\t0\t1\n",
            "0 0 1",
            "0 0 1\n1 1 1\n0 0 1\n",
            "10 10 1\n0 0 1\n",
            "0 5 2\n2 5 2\n",
            "0 0 1\n1 1 1\n2 2 1\n3 3 1\n4 4 1\n5 5 1\n6 6 1\n7 7 1\n8 8 1\n",
            "0 65534 1\n",
            "0 0 1\n1 1 1\n",
        ];
        let t = TPL[(xs64(&mut r) % TPL.len() as u64) as usize];
        for &b in t.as_bytes() {
            if n < cap {
                buf[n] = b;
                n += 1;
            }
        }
    }
    n
}

/// Port of `int64_t wrap_parse_digest(uint64_t seed, int64_t len, int64_t mode)` (`uidmap.c:187`).
pub fn wrap_parse_digest(seed: u64, len: i64, mode: i64) -> i64 {
    let _ = len;
    let mut text = [0u8; 512];
    let mut m = mode % 3;
    if m < 0 {
        m += 3;
    }
    let n = gen_text(&mut text, seed, m);
    let mut ext = [Extent::default(); MAX_EXTENTS];
    let (st64, ne_usize) = parse_map(&text[..n], &mut ext);
    let (st, ne) = (st64 as i32, ne_usize as i32);
    let mut r = (seed ^ 0x9e37_79b9_7f4a_7c15) | 1;
    let par = [Extent {
        first: 0,
        lower: (POOL[(xs64(&mut r) % POOL.len() as u64) as usize] & 0xffff_ffff) as u32,
        count: (1 + xs64(&mut r) % 70000) as u32,
    }];
    let own = (POOL[(xs64(&mut r) % POOL.len() as u64) as usize] & 0xffff_ffff) as u32;
    let privileged = (xs64(&mut r) & 1) == 1;
    let is_gid = (xs64(&mut r) & 1) == 1;
    let deny = (xs64(&mut r) & 1) == 1;
    let wst = if st == 0 {
        write_ok(&ext[..ne as usize], &par, privileged, is_gid, deny, own) as i32
    } else {
        st
    };
    const PROBES: [i64; 6] = [0, 1, 2, 65534, 65535, 0xffff_ffff];
    let mut h: u64 = 14695981039346656037;
    h = fnv_mix(h, &st.to_le_bytes());
    h = fnv_mix(h, &wst.to_le_bytes());
    h = fnv_mix(h, &ne.to_le_bytes());
    for e in &ext[..ne as usize] {
        h = fnv_mix(h, &e.first.to_le_bytes());
        h = fnv_mix(h, &e.lower.to_le_bytes());
        h = fnv_mix(h, &e.count.to_le_bytes());
    }
    for &p in &PROBES {
        let fwd = if st == 0 {
            map_one(p, &ext[..ne as usize], true)
        } else {
            OVERFLOW
        };
        let rev = if st == 0 {
            map_one(p, &ext[..ne as usize], false)
        } else {
            OVERFLOW
        };
        h = fnv_mix(h, &fwd.to_le_bytes());
        h = fnv_mix(h, &rev.to_le_bytes());
    }
    h = fnv_mix(h, &par[0].first.to_le_bytes());
    h = fnv_mix(h, &par[0].lower.to_le_bytes());
    h = fnv_mix(h, &par[0].count.to_le_bytes());
    h = fnv_mix(h, &own.to_le_bytes());
    h as i64
}

/// Port of `int64_t wrap_map_id(uint64_t id, uint64_t first, uint64_t lower, uint64_t count)` (`uidmap.c:222`).
pub fn wrap_map_id(id: u64, first: u64, lower: u64, count: u64) -> i64 {
    let e = [Extent {
        first: (first % 70000) as u32,
        lower: (lower % 70000) as u32,
        count: (count % 5) as u32,
    }];
    map_one((id % 70000) as i64, &e, true)
}

/// Port of `int64_t wrap_unmap_id(uint64_t id, uint64_t first, uint64_t lower, uint64_t count)` (`uidmap.c:228`).
pub fn wrap_unmap_id(id: u64, first: u64, lower: u64, count: u64) -> i64 {
    let e = [Extent {
        first: (first % 70000) as u32,
        lower: (lower % 70000) as u32,
        count: (count % 5) as u32,
    }];
    map_one((id % 70000) as i64, &e, false)
}

/// Port of `int64_t wrap_write_ok(...)` (`uidmap.c:236`).
/// The 10-arg shape is the record surface the bridge generated.
#[allow(clippy::too_many_arguments)]
pub fn wrap_write_ok(
    first: u64,
    lower: u64,
    count: u64,
    plower: u64,
    pcount: u64,
    privileged: i64,
    already_written: i64,
    is_gid: i64,
    setgroups_deny: i64,
    own_id: u64,
) -> i64 {
    if already_written != 0 {
        return EPERM;
    }
    let e = [Extent {
        first: (first % 70000) as u32,
        lower: (lower % 70000) as u32,
        count: (count % 5) as u32,
    }];
    let p = [Extent {
        first: 0,
        lower: (plower % 70000) as u32,
        count: (1 + (pcount % 70000)) as u32,
    }];
    if e[0].count == 0 {
        return EINVAL;
    }
    if e[0].first as u64 + e[0].count as u64 > 0x1_0000_0000 {
        return EINVAL;
    }
    if e[0].lower as u64 + e[0].count as u64 > 0x1_0000_0000 {
        return EINVAL;
    }
    write_ok(
        &e,
        &p,
        privileged != 0,
        is_gid != 0,
        setgroups_deny != 0,
        (own_id % 70000) as u32,
    )
}
