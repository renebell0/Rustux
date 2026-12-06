//! Harness mirror for lib-list-sort.
mod port;

use port::{Rig, LMAXN, LSENT};

fn fnv_mix(mut h: u64, x: u64) -> u64 {
    for i in 0..8 {
        h ^= (x >> (i * 8)) & 0xff;
        h = h.wrapping_mul(1099511628211);
    }
    h
}

fn build_list(rig: &mut Rig, seed: u64, nel: i32, pattern: i32, cmpcount: &mut u64) {
    rig.ls_reset();
    *cmpcount = 0;
    let mut rng = seed.wrapping_mul(2654435761).wrapping_add(1);
    if rng == 0 {
        rng = 1;
    }
    let mut prev = LSENT;
    for i in 0..nel {
        rng ^= rng << 13;
        rng ^= rng >> 7;
        rng ^= rng << 17;
        let r = (rng >> 11) as u32;
        let v: u32 = match pattern {
            0 => i as u32,
            1 => (nel - i) as u32,
            2 => r % (nel as u32 * 2 + 2),
            3 => r % 3,
            4 => ((i * 2) as u32) % ((nel as u32) | 1),
            5 => {
                if i < nel / 2 {
                    i as u32
                } else {
                    (nel - i) as u32
                }
            }
            _ => r,
        };
        rig.ln.n[i as usize].key = v;
        rig.ln.n[i as usize].inuse = 1;
        rig.ln.n[prev as usize].next = i;
        rig.ln.n[i as usize].prev = prev;
        prev = i;
    }
    rig.ln.n[prev as usize].next = LSENT;
    rig.ln.n[LSENT as usize].prev = prev;
}

fn run_one(seed: u64, nel_in: i32, pattern: i32) -> u64 {
    let mut h: u64 = 1469598103934665603;
    let mut rig = Rig::new();
    let mut nel = nel_in;
    if nel as usize > LMAXN - 1 {
        nel = (LMAXN - 1) as i32;
    }
    let mut cmpcount: u64 = 0;
    build_list(&mut rig, seed, nel, pattern, &mut cmpcount);
    h = fnv_mix(h, nel as u64);
    h = fnv_mix(h, pattern as u64);
    {
        let mut cmp = |a: u32, b: u32| -> i32 {
            cmpcount += 1;
            if a < b {
                -1
            } else if a > b {
                1
            } else {
                0
            }
        };
        rig.list_sort_core(&mut cmp);
    }
    let mut c = rig.ln.n[LSENT as usize].next;
    let mut steps = 0;
    while c != LSENT && steps < LMAXN as i32 {
        h = fnv_mix(h, c as u64);
        h = fnv_mix(h, rig.ln.n[c as usize].key as u64);
        let nxt = rig.ln.n[c as usize].next;
        let consistent = rig.ln.n[nxt as usize].prev == c;
        h = fnv_mix(h, if consistent { 1 } else { 0 });
        c = nxt;
        steps += 1;
    }
    h = fnv_mix(h, 0xFE);
    h = fnv_mix(h, cmpcount);
    h
}

/// Corpus export mirroring the C harness.
///
/// # Safety
///
/// Pure computation, no unsafe — safe to call with any args.
#[no_mangle]
pub extern "C" fn wrap_listsort_fuzz(seed: i64, nel_i: i64, seed2: i64) -> u64 {
    let mut nel = (nel_i % LMAXN as i64) as i32;
    if nel < 0 {
        nel += LMAXN as i32;
    }
    let mut pat1 = (seed % 6) as i32;
    if pat1 < 0 {
        pat1 += 6;
    }
    let mut pat2 = (seed2 % 6) as i32;
    if pat2 < 0 {
        pat2 += 6;
    }
    let a = run_one(seed as u64, nel, pat1);
    let mut nel2 = (seed2 % LMAXN as i64) as i32;
    if nel2 < 0 {
        nel2 += LMAXN as i32;
    }
    let b = run_one(seed2 as u64, nel2, pat2);
    a ^ b.wrapping_mul(0x9E3779B97F4A7C15)
}

/// Corpus export mirroring the C harness.
///
/// # Safety
///
/// Pure computation, no unsafe — safe to call with any args.
#[no_mangle]
pub extern "C" fn wrap_listsort_directed(seed: i64, nel_i: i64, sel: i64) -> u64 {
    let _ = (seed, nel_i);
    const SCENARIOS: [(i32, i32, u64); 12] = [
        (0, 0, 31),
        (1, 0, 32),
        (2, 1, 33),
        (4, 2, 34),
        (8, 2, 35),
        (16, 2, 36),
        (3, 2, 37),
        (7, 3, 38),
        (15, 3, 39),
        (32, 2, 40),
        (63, 2, 41),
        (13, 5, 42),
    ];
    let i = sel.rem_euclid(12) as usize;
    let (nel, pat, s) = SCENARIOS[i];
    run_one(s, nel, pat)
}
