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

#[no_mangle]
pub extern "C" fn wrap_checksum(sel: i64, n: i64, seed: i64, spare: i64) -> i64 {
    // SAFETY: single-threaded FFI harness.
    unsafe {
        D = 0xcbf29ce484222325;
        R = (seed as u32) | 1;
    }
    let ncase = if n < 0 { -(n % 16) } else { n % 16 } as i32;
    mix(sel as u64);
    mix(ncase as u32 as u64);
    let mut buf = [0u8; 512];
    for _ in 0..ncase {
        match sel {
            0 => {
                for off in 0..8usize {
                    for len in 0..=17i32 {
                        let fill = (len as usize + off + 4).min(512);
                        for b in buf[..fill].iter_mut() {
                            *b = xr() as u8;
                        }
                        mix(do_csum(&buf, off, len) as u64);
                    }
                }
            }
            1 => {
                for b in buf.iter_mut() {
                    *b = xr() as u8;
                }
                let mut acc = spare as u32;
                let mut off = 0usize;
                while off < 480 {
                    let len = 1 + (xr() % 64) as usize;
                    if off + len > 512 {
                        break;
                    }
                    acc = csum_partial(&buf, off, len as i32, acc);
                    mix(acc as u64);
                    off += 1 + (xr() % 64) as usize;
                }
            }
            2 => {
                buf[..4].fill(0x45);
                for b in buf[4..64].iter_mut() {
                    *b = xr() as u8;
                }
                for ihl in 0..=15u32 {
                    mix(ip_fast_csum(&buf, 0, ihl) as u64);
                }
                for len in -2..=40i32 {
                    mix(ip_compute_csum(&buf, 0, len) as u64);
                }
            }
            3 => {
                for _ in 0..8 {
                    // GCC evaluates call args right-to-left: sum, proto, len, daddr, saddr
                    let sum = xr();
                    let proto = xr() as u8;
                    let len = xr();
                    let daddr = xr();
                    let saddr = xr();
                    mix(csum_tcpudp_nofold(saddr, daddr, len, proto, sum) as u64);
                }
            }
            _ => {
                for (k, b) in buf.iter_mut().enumerate() {
                    *b = if spare == 0 {
                        xr() as u8
                    } else {
                        (spare as u32).wrapping_add(k as u32) as u8
                    };
                }
                let off = (xr() % 8) as usize;
                let mut len = (xr() % 200) as i32 - 4;
                if off as i32 + len > 512 {
                    len = 512 - off as i32;
                }
                mix(do_csum(&buf, off, len) as u64);
                mix(csum_partial(&buf, off, if len > 0 { len } else { 0 }, xr()) as u64);
                mix(ip_fast_csum(&buf, 0, xr() % 16) as u64);
                mix(ip_compute_csum(&buf, 0, len) as u64);
                // GCC right-to-left: sum, proto, len, daddr, saddr
                let sum = xr();
                let proto = xr() as u8;
                let len = xr();
                let daddr = xr();
                let saddr = xr();
                mix(csum_tcpudp_nofold(saddr, daddr, len, proto, sum) as u64);
            }
        }
    }
    // SAFETY: read of harness-local static.
    unsafe { D as i64 }
}
