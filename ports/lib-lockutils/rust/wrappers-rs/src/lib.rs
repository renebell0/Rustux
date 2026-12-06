pub mod port;
use port::*;

static mut D: u64 = 0;
static mut R: u32 = 0;
fn mix(v: u64) {
    // SAFETY: single-threaded harness; no concurrent access.
    unsafe {
        eprintln!("mix {}", v);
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

const STARTS: [i32; 10] = [0, 1, 2, 3, -1, -2, 7, i32::MIN, 100, -100];

#[no_mangle]
pub extern "C" fn wrap_lockutils(sel: i64, n: i64, seed: i64, spare: i64) -> i64 {
    // SAFETY: single-threaded FFI harness.
    unsafe {
        D = 0xcbf29ce484222325;
        R = (seed as u32) | 1;
    }
    let alloc_fail_pct = spare as i32;
    let mut arena = [0u8; 1024];
    let ncase = if n < 0 { -(n % 32) } else { n % 32 } as i32;
    mix(sel as u64);
    mix(ncase as u32 as u64);
    for i in 0..ncase as usize {
        match sel {
            0 => {
                let mut a = STARTS[i % 10];
                let mut l = 0u8;
                let r = atomic_dec_and_lock(&mut a, &mut l);
                mix(r as u32 as u64);
                mix(a as u32 as u64);
                mix(l as u64);
                if r == 0 {
                    let r2 = atomic_dec_and_lock(&mut a, &mut l);
                    mix(r2 as u32 as u64);
                    mix(a as u32 as u64);
                    mix(l as u64);
                }
            }
            1 => {
                let mut a = (xr() % 5) as i32 - 1;
                let mut l = 0u8;
                let mut f = 0u64;
                let r = atomic_dec_and_lock_irqsave(&mut a, &mut l, &mut f);
                mix(r as u32 as u64);
                mix(a as u32 as u64);
                mix(f as u32 as u64);
                mix(l as u64);
                let mut b = (xr() % 3) as i32;
                let r2 = atomic_dec_and_raw_lock(&mut b, &mut l);
                mix(r2 as u32 as u64);
                mix(b as u32 as u64);
                mix(l as u64);
                let mut c = (xr() % 3) as i32;
                let r3 = atomic_dec_and_raw_lock_irqsave(&mut c, &mut l, &mut f);
                mix(r3 as u32 as u64);
                mix(c as u32 as u64);
                mix(l as u64);
            }
            2 => {
                let nr_pcpus = 1 + xr() % 128;
                let max_size = (xr() % 512) as usize;
                let mult = xr() % 4;
                let fails = ((xr() % 100) as i32) < alloc_fail_pct;
                match alloc_bucket_spinlocks(nr_pcpus, max_size, mult, fails, &mut arena) {
                    Err(e) => {
                        mix(e as u32 as u64);
                        mix(0);
                    }
                    Ok(mask) => {
                        mix(0);
                        mix(mask as u64);
                        let size = mask.wrapping_add(1) as usize; // C: unsigned int wraps to 0 when size was 0
                        mix(size as u64);
                        for &lv in arena.iter().take(size.min(1024)) {
                            mix(lv as u64);
                        }
                    }
                }
            }
            _ => {
                let mut a = (xr() % 20) as i32 - 5;
                let mut l = 0u8;
                let mut f = 0u64;
                let k = (xr() % 8) + 1;
                for _ in 0..k {
                    let r = match xr() % 4 {
                        0 => atomic_dec_and_lock(&mut a, &mut l),
                        1 => atomic_dec_and_lock_irqsave(&mut a, &mut l, &mut f),
                        2 => atomic_dec_and_raw_lock(&mut a, &mut l),
                        _ => atomic_dec_and_raw_lock_irqsave(&mut a, &mut l, &mut f),
                    };
                    mix(r as u32 as u64);
                    mix(a as u32 as u64);
                    mix(l as u64);
                }
                let nr_pcpus = 1 + xr() % 96;
                let mult = xr() % 3; // GCC evaluates C call args right-to-left
                let msz = (xr() % 256) as usize;
                let fails = ((xr() % 100) as i32) < alloc_fail_pct; // roll inside alloc, after args
                match alloc_bucket_spinlocks(nr_pcpus, msz, mult, fails, &mut arena) {
                    Err(e) => {
                        mix(e as u32 as u64);
                        mix(0);
                    }
                    Ok(mask) => {
                        mix(0);
                        mix(mask as u64);
                    }
                }
            }
        }
    }
    // SAFETY: read of harness-local static.
    unsafe { D as i64 }
}
