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

static mut BUF: [u8; 1024] = [0; 1024];

#[no_mangle]
pub extern "C" fn wrap_argv(sel: i64, n: i64, seed: i64, _u: i64) -> i64 {
    const CASES: [&[u8]; 16] = [
        b"",
        b"a",
        b"  a",
        b"a  ",
        b"  ",
        b"a b c",
        b"one  two\tthree\nfour\x0bfive\x0csix\rseven",
        b"\t\n\x0b\x0c\r mixed \t seps \r\n",
        b"x",
        b"word",
        b"a b",
        b"lead trail  mid   ",
        b"a  b   c    d",
        b"nospaceatall",
        b"\r\n",
        b" ",
    ];
    let mut offs = [0i32; 128];
    // SAFETY: single-threaded harness; initializing plain statics.
    unsafe {
        D = 0xcbf29ce484222325;
        R = (seed as u32) | 1;
    }
    let ncase = if n < 0 { -(n % 32) } else { n % 32 };
    mix(sel as u64);
    mix(ncase as u64);
    for i in 0..ncase {
        // SAFETY: BUF is a private 1024-byte static; all writes bounded below.
        let buf = unsafe { &mut *core::ptr::addr_of_mut!(BUF) };
        let blen = if sel == 0 {
            let c = CASES[(i % 16) as usize];
            buf[..c.len()].copy_from_slice(c);
            buf[c.len()] = 0;
            c.len()
        } else {
            let len = (xr() % 200) as usize;
            for b in buf.iter_mut().take(len) {
                let r = xr() % 10;
                *b = if r < 5 {
                    b'a' + (xr() % 26) as u8
                } else if r < 9 {
                    b" \t\n\x0b\x0c\r"[(xr() % 6) as usize]
                } else {
                    b'A' + (xr() % 26) as u8
                };
            }
            buf[len] = 0;
            len
        };
        let pre = count_argc(&buf[..=blen]);
        let na = argv_split_core(buf, &mut offs);
        mix(pre as u32 as u64);
        mix(na as u32 as u64);
        for &off in offs.iter().take(na.min(128) as usize) {
            mix(off as u32 as u64);
            let mut j = off as usize;
            while buf[j] != 0 {
                mix(buf[j] as u64);
                j += 1;
            }
        }
        for (j, &byte) in buf.iter().enumerate().take(blen + 1) {
            mix(byte as u64 + ((j as u64) << 8));
        }
    }
    // SAFETY: single-threaded harness; reading a static set above.
    unsafe { D as i64 }
}
