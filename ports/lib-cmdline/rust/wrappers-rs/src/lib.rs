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
fn dig() -> u64 {
    // SAFETY: read of harness-local static.
    unsafe { D }
}

const OCASES: [&str; 20] = [
    "",
    "5",
    "5,6,7",
    "1-4",
    "-3",
    "-3,2",
    "0",
    "255",
    "0x10,0xff",
    "010,08",
    "4294967295",
    "-2147483648",
    "3-",
    "5-x",
    "9-9",
    "1-0",
    "a",
    ",5",
    "5,,6",
    "1,2,",
];
const MCASES: [&str; 20] = [
    "0",
    "1K",
    "2M",
    "3G",
    "1T",
    "1P",
    "1E",
    "4k",
    "16m",
    "18446744073709551615",
    "18446744073709551616",
    "99999999999999999999E",
    "K",
    "1KB",
    "5x",
    "-1K",
    "0x1000G",
    "010M",
    "1Z",
    "1024",
];
const NCASES: [&str; 13] = [
    "foo",
    "foo=bar",
    "foo=bar baz=qux",
    "foo=\"a b\" rest",
    "foo= \"x\" y",
    "a-b_c=1",
    "no_val,other=1",
    "=v",
    "f=",
    "foo=bar=baz",
    "x=\"y\"",
    "\"arg with space\"",
    "  lead",
];
const PCASES: [&str; 6] = [
    "opt",
    "opt=x,o2",
    "a,b,opt,c",
    "optio",
    "xopt,opt2",
    ",opt,",
];

fn nulify(src: &str, dst: &mut [u8]) -> usize {
    let b = src.as_bytes();
    dst[..b.len()].copy_from_slice(b);
    dst[b.len()] = 0;
    b.len()
}

#[no_mangle]
pub extern "C" fn wrap_cmdline(sel: i64, n: i64, seed: i64, _spare: i64) -> i64 {
    // SAFETY: single-threaded FFI harness; the statics are written
    // before any other access in this call.
    unsafe {
        D = 0xcbf29ce484222325;
        R = (seed as u32) | 1;
    }
    let mut buf = [0u8; 1024];
    let mut ints;
    let ncase = if n < 0 { -(n % 32) } else { n % 32 } as i32;
    mix(sel as u64);
    mix(ncase as u32 as u64);
    for i in 0..ncase as usize {
        match sel {
            0 => {
                let blen = nulify(OCASES[i % 20], &mut buf);
                let mut p = 0usize;
                for _ in 0..8 {
                    let mut v = -777i32;
                    let r = get_option(&buf, &mut p, Some(&mut v));
                    mix(r as u32 as u64);
                    mix(v as u32 as u64);
                    mix(p as u32 as u64);
                    if r <= 1 {
                        break;
                    }
                }
                let _ = blen;
            }
            1 => {
                nulify(OCASES[i % 20], &mut buf);
                ints = [-1431655766; 64];
                let nb = 1 + (xr() % 32) as i32;
                let end = get_options(&buf, 0, nb, &mut ints);
                mix(end as u32 as u64);
                mix(if buf[end] != 0 {
                    buf[end] as u64
                } else {
                    0xdead
                });
                for &iv in ints.iter().take((nb as usize).min(64)) {
                    mix(iv as u32 as u64);
                }
            }
            2 => {
                nulify(OCASES[i % 20], &mut buf);
                ints = [-1431655766; 64];
                let end = get_options(&buf, 0, 0, &mut ints);
                mix(end as u32 as u64);
                mix(ints[0] as u32 as u64);
            }
            3 => {
                nulify(MCASES[i % 20], &mut buf);
                let (v, rp) = memparse(&buf, 0);
                mix(v);
                mix(rp as u32 as u64);
            }
            4 => {
                nulify(PCASES[i % 6], &mut buf);
                for o in ["opt", "o2", "a", "b", "xopt", "c"] {
                    mix(parse_option_str(&buf, 0, o.as_bytes()) as u64);
                }
            }
            5 => {
                let slen = nulify(NCASES[i % 13], &mut buf);
                let mut rest = 0usize;
                for _ in 0..4 {
                    let (nr, param, val) = next_arg(&mut buf, rest);
                    rest = nr;
                    mix(rest as u32 as u64);
                    let mut q = param;
                    while buf[q] != 0 {
                        mix(buf[q] as u64);
                        q += 1;
                    }
                    mix(0x5eed);
                    match val {
                        Some(mut v) => {
                            while buf[v] != 0 {
                                mix(buf[v] as u64);
                                v += 1;
                            }
                            mix(0xbeef);
                        }
                        None => mix(0),
                    }
                    if buf[rest] == 0 {
                        break;
                    }
                }
                let mut j = 0usize;
                while buf[j] != 0 || j < slen {
                    mix(buf[j] as u64 + ((j as u64) << 8));
                    j += 1;
                }
            }
            _ => {
                let len = (xr() % 80) as usize;
                for cell in buf.iter_mut().take(len) {
                    let r = xr() % 12;
                    *cell = if r < 3 {
                        b'0' + (xr() % 10) as u8
                    } else if r < 5 {
                        b'a' + (xr() % 26) as u8
                    } else if r < 6 {
                        b','
                    } else if r < 7 {
                        b'-'
                    } else if r < 8 {
                        b'='
                    } else if r < 9 {
                        b'"'
                    } else if r < 10 {
                        b" \t"[(xr() % 2) as usize]
                    } else if r < 11 {
                        b"KMGTPE"[(xr() % 6) as usize]
                    } else {
                        b'x'
                    };
                }
                buf[len] = 0;
                let mut p = 0usize;
                for _ in 0..6 {
                    let mut v = -777i32;
                    let r = get_option(&buf, &mut p, Some(&mut v));
                    mix(r as u32 as u64);
                    mix(v as u32 as u64);
                    if r <= 1 {
                        break;
                    }
                }
                ints = [-1431655766; 64];
                let mut buf2 = [0u8; 128];
                buf2[..len + 1].copy_from_slice(&buf[..len + 1]);
                let end = get_options(&buf2, 0, 16, &mut ints);
                mix(end as u32 as u64);
                mix(ints[0] as u32 as u64);
                for &iv in ints.iter().take((ints[0].min(15) + 1) as usize).skip(1) {
                    mix(iv as u32 as u64);
                }
                let (mv, rp) = memparse(&buf, 0);
                mix(mv);
                mix(rp as u32 as u64);
                let mut buf3 = [0u8; 128];
                buf3[..len + 1].copy_from_slice(&buf[..len + 1]);
                let (rest, param, val) = next_arg(&mut buf3, 0);
                mix(rest as u32 as u64);
                let mut q = param;
                while buf3[q] != 0 {
                    mix(buf3[q] as u64);
                    q += 1;
                }
                if let Some(mut v) = val {
                    while buf3[v] != 0 {
                        mix(buf3[v] as u64);
                        v += 1;
                    }
                }
            }
        }
    }
    dig() as i64
}
