//! Harness mirror for lib-sort — pattern-driven sorts over sort_core.
mod port;

use port::sort_core;

const SORTMAX: usize = 48;

fn cmp32(base: &[u8], a: usize, b: usize) -> i32 {
    let x = u32::from_ne_bytes(base[a..a + 4].try_into().unwrap());
    let y = u32::from_ne_bytes(base[b..b + 4].try_into().unwrap());
    if x < y {
        -1
    } else if x > y {
        1
    } else {
        0
    }
}
fn cmp64(base: &[u8], a: usize, b: usize) -> i32 {
    let x = u64::from_ne_bytes(base[a..a + 8].try_into().unwrap());
    let y = u64::from_ne_bytes(base[b..b + 8].try_into().unwrap());
    if x < y {
        -1
    } else if x > y {
        1
    } else {
        0
    }
}

fn fnv_mix(mut h: u64, x: u64) -> u64 {
    for i in 0..8 {
        h ^= (x >> (i * 8)) & 0xff;
        h = h.wrapping_mul(1099511628211);
    }
    h
}

fn run_one(seed: u64, nel_in: i32, width: usize, pattern: i32) -> u64 {
    let mut h: u64 = 1469598103934665603;
    let mut cmpcount: u64 = 0;
    let mut rng = seed.wrapping_mul(2654435761).wrapping_add(1);
    if rng == 0 {
        rng = 1;
    }
    let mut nel = nel_in as usize;
    if nel > SORTMAX {
        nel = SORTMAX;
    }
    let mut buf = vec![0u8; SORTMAX * 8];
    for i in 0..nel {
        rng ^= rng << 13;
        rng ^= rng >> 7;
        rng ^= rng << 17;
        let r = (rng >> 11) as u32;
        let v: u64 = match pattern {
            0 => i as u64,
            1 => (nel - i) as u64,
            2 => (r % (nel as u32 * 2 + 2)) as u64,
            3 => (r % 3) as u64,
            4 => ((i * 2) % (nel | 1)) as u64,
            5 => {
                if i < nel / 2 {
                    i as u64
                } else {
                    (nel - i) as u64
                }
            }
            _ => r as u64,
        };
        if width == 4 {
            buf[i * 4..i * 4 + 4].copy_from_slice(&(v as u32).to_ne_bytes());
        } else {
            buf[i * 8..i * 8 + 8].copy_from_slice(&v.to_ne_bytes());
        }
    }
    h = fnv_mix(h, nel as u64);
    h = fnv_mix(h, width as u64);
    h = fnv_mix(h, pattern as u64);
    if width == 4 {
        sort_core(&mut buf, nel, 4, &mut cmp32, &mut cmpcount);
        for i in 0..nel {
            h = fnv_mix(
                h,
                u32::from_ne_bytes(buf[i * 4..i * 4 + 4].try_into().unwrap()) as u64,
            );
        }
    } else {
        sort_core(&mut buf, nel, 8, &mut cmp64, &mut cmpcount);
        for i in 0..nel {
            h = fnv_mix(
                h,
                u64::from_ne_bytes(buf[i * 8..i * 8 + 8].try_into().unwrap()),
            );
        }
    }
    h = fnv_mix(h, cmpcount);
    h
}

/// Corpus export mirroring the C harness.
///
/// # Safety
///
/// Pure computation, no unsafe — safe to call with any args.
#[no_mangle]
pub extern "C" fn wrap_sort_fuzz(seed: i64, nel_i: i64, seed2: i64) -> u64 {
    let mut nel = (nel_i % (SORTMAX as i64 + 1)) as i32;
    if nel < 0 {
        nel += SORTMAX as i32 + 1;
    }
    let width = if seed & 1 != 0 { 8usize } else { 4 };
    let mut pat1 = (seed % 6) as i32;
    if pat1 < 0 {
        pat1 += 6;
    }
    let mut pat2 = (seed2 % 6) as i32;
    if pat2 < 0 {
        pat2 += 6;
    }
    let a = run_one(seed as u64, nel, width, pat1);
    let mut nel2 = (seed2 % (SORTMAX as i64 + 1)) as i32;
    if nel2 < 0 {
        nel2 += SORTMAX as i32 + 1;
    }
    let b = run_one(seed2 as u64, nel2, if width == 8 { 4 } else { 8 }, pat2);
    a ^ b.wrapping_mul(0x9E3779B97F4A7C15)
}

/// Corpus export mirroring the C harness.
///
/// # Safety
///
/// Pure computation, no unsafe — safe to call with any args.
#[no_mangle]
pub extern "C" fn wrap_sort_directed(seed: i64, nel_i: i64, sel: i64) -> u64 {
    let _ = (seed, nel_i);
    const SCENARIOS: [(i32, usize, i32, u64); 12] = [
        (1, 8, 0, 11),
        (2, 8, 1, 12),
        (3, 8, 1, 13),
        (4, 4, 1, 14),
        (8, 8, 2, 15),
        (16, 4, 3, 16),
        (48, 8, 2, 17),
        (48, 4, 5, 18),
        (31, 8, 4, 19),
        (7, 4, 2, 20),
        (15, 8, 0, 21),
        (15, 8, 1, 22),
    ];
    // C: (int)(sel % 12) then negative correction — equivalent to rem_euclid(12)
    let i = sel.rem_euclid(12) as usize;
    let (nel, width, pat, s) = SCENARIOS[i];
    run_one(s, nel, width, pat)
}
