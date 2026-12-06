pub mod port;
use port::*;

static mut D: u64 = 0;
static mut R: u32 = 0;
fn mix(v: u64) {
    // SAFETY: single-threaded harness; no concurrent access.
    unsafe {
        D ^= v
            .wrapping_add(0x9e3779b97f4a7c15)
            .wrapping_add(D << 6)
            .wrapping_add(D >> 2);
    }
}
fn xr() -> u32 {
    // SAFETY: single-threaded harness; no concurrent access.
    unsafe {
        R ^= R << 13;
        R ^= R >> 17;
        R ^= R << 5;
        R
    }
}

fn mixstr(s: Option<&str>) -> u64 {
    let mut h: u64 = 0xcbf29ce484222325;
    match s {
        None => h ^ 0xdeadbeef,
        Some(s) => {
            for b in s.bytes() {
                h ^= b as u64;
                h = h.wrapping_mul(0x100000001b3);
            }
            h
        }
    }
}

#[no_mangle]
pub extern "C" fn wrap_errname(sel: i64, n: i64, seed: i64, _spare: i64) -> i64 {
    // SAFETY: single-threaded FFI harness.
    unsafe {
        D = 0xcbf29ce484222325;
        R = (seed as u32) | 1;
    }
    mix(seed as u64);
    let ncase = if n < 0 { -(n % 16) } else { n % 16 } as i32;
    mix(sel as u64);
    mix(ncase as u32 as u64);
    for _ in 0..ncase {
        match sel {
            0 => {
                for e in -600..=600i32 {
                    mix(mixstr(errname(e)));
                }
            }
            1 => {
                for e in 495..=560i32 {
                    mix(mixstr(errname(e)));
                    mix(mixstr(errname(-e)));
                }
                mix(mixstr(errname(0)));
                mix(mixstr(errname(2147483647)));
                mix(mixstr(errname(-2147483647 - 1)));
            }
            _ => {
                for _ in 0..64 {
                    let e: i32 = match xr() % 4 {
                        0 => xr() as i32,
                        1 => (xr() as i32).wrapping_neg(),
                        2 => (xr() % 1200) as i32 - 600,
                        _ => (xr() % 64) as i32 - 32,
                    };
                    mix(mixstr(errname(e)));
                }
            }
        }
    }
    // SAFETY: read of harness-local static.
    unsafe { D as i64 }
}
