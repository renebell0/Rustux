#![allow(clippy::all)]
mod port;

use port::*;

#[no_mangle]
pub extern "C" fn wrap_dl_fuzz(seed: i64, nops_i: i64, seed2: i64) -> u64 {
    let n1 = ((nops_i & 0xff) + 40) as usize;
    let n2 = (((nops_i >> 8) & 0xff) + 40) as usize;
    let a = run_scenario(seed as u64, n1);
    let b = run_scenario(seed2 as u64, n2);
    a ^ b.wrapping_mul(0x9E3779B97F4A7C15)
}

#[no_mangle]
pub extern "C" fn wrap_dl_directed(seed: i64, _nops_i: i64, sel: i64) -> u64 {
    let reps = (seed & 3) as u64 + 1;
    let mut h = 0xcbf29ce484222325u64;
    for i in 0..reps {
        let r = match sel & 7 {
            0 => dl_admit_storm(),
            1 => dl_cbs_walk(),
            2 => dl_throttle_cycle(),
            3 => dl_cap_case(),
            4 => dl_unlimited(),
            _ => run_scenario(seed as u64 + i, 60),
        };
        h ^= r.wrapping_add(i);
        h = h.wrapping_mul(0x100000001b3);
    }
    h
}
