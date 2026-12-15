#![allow(clippy::all)]
mod port;
use port::*;
#[no_mangle]
pub extern "C" fn wrap_rt_fuzz(seed: i64, nops_i: i64, seed2: i64) -> u64 {
    let n1 = ((nops_i & 0xff) + 40) as usize;
    let n2 = (((nops_i >> 8) & 0xff) + 40) as usize;
    let a = run_scenario(seed as u64, n1);
    let b = run_scenario(seed2 as u64, n2);
    a ^ b.wrapping_mul(0x9E3779B97F4A7C15)
}
