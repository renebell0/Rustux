mod port;
use port::*;

static mut D: u64 = 0;
fn mix(v: u64) {
    // SAFETY: single-threaded harness; D is a plain static u64.
    unsafe {
        D ^= v
            .wrapping_add(0x9e3779b97f4a7c15)
            .wrapping_add(D << 6)
            .wrapping_add(D >> 2)
    }
}
static mut R: u32 = 0;
fn xr() -> u32 {
    // SAFETY: single-threaded harness; R is a plain static u32.
    unsafe {
        R ^= R << 13;
        R ^= R >> 17;
        R ^= R << 5;
        R
    }
}

#[no_mangle]
pub extern "C" fn wrap_errseq(sel: i64, n: i64, seed: i64, cellmask: i64) -> i64 {
    let mut cells = [0u32; 4];
    let mut since = [0u32; 4];
    let mut errs = [0i32; 8];
    // SAFETY: single-threaded harness; initializing plain statics.
    unsafe {
        D = 0xcbf29ce484222325;
        R = (seed as u32) | 1;
    }
    let ncells = 1 + (cellmask & 3) as usize;
    let nn = if n < 0 { -(n % 128) } else { n % 128 };
    for e in errs.iter_mut() {
        *e = (xr() % 4100) as i32;
    }
    errs[7] = if sel & 3 != 0 {
        0
    } else {
        (xr() % 4100) as i32
    };
    mix(sel as u64);
    mix(ncells as u64);
    mix(nn as u64);
    for _ in 0..nn {
        let c = (xr() % ncells as u32) as usize;
        match xr() % 5 {
            0 | 4 => {
                let e = errs[(xr() & 7) as usize];
                let (cur, warned) = errseq_set(&mut cells[c], e);
                mix(cur as u64);
                mix(warned as u64);
                mix(cells[c] as u64);
            }
            1 => {
                since[c] = errseq_sample(&cells[c]);
                mix(since[c] as u64);
            }
            2 => mix(errseq_check(&cells[c], since[c]) as u32 as u64),
            _ => {
                mix(errseq_check_and_advance(&mut cells[c], &mut since[c]) as u32 as u64);
                mix(since[c] as u64);
                mix(cells[c] as u64);
            }
        }
    }
    for c in 0..ncells {
        mix(cells[c] as u64);
        mix(since[c] as u64);
    }
    // SAFETY: single-threaded harness; reading a static set above.
    unsafe { D as i64 }
}
