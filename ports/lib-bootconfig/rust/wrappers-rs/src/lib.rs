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

fn mix_bytes(b: &[u8]) {
    for c in b {
        mix(*c as u64);
    }
}

fn mix_tree(x: &Xbc) {
    let (ns, ds) = x.get_info();
    mix(0); // xbc_get_info return value (0 = initialized)
    mix(ns.unwrap_or(0) as u64);
    mix(ds.unwrap_or(0) as u64);
    let n = ns.unwrap_or(0);
    for nd in &x.nodes[..n] {
        mix(nd.next as u64);
        mix(nd.child as u64);
        mix(nd.parent as u64);
        mix(nd.data as u64);
    }
    let mut knode: Option<usize> = None;
    let mut buf = [0u8; 512];
    loop {
        let val = x.find_next_key_value(x.root_node(), &mut knode);
        match knode {
            None => break,
            Some(k) => {
                let v = val.unwrap_or_default();
                mix(v.len() as u64);
                mix_bytes(&v[..v.len().min(32)]);
                let kl = x.compose_key_after(None, Some(k), &mut buf);
                mix(kl as u64);
                if kl > 0 {
                    mix_bytes(&buf[..(kl as usize).min(48)]);
                }
            }
        }
    }
    let mut cl = [0u8; 1024];
    let cln = x.snprint_cmdline_filter(&mut cl, x.root_node());
    mix(cln as u64);
    if cln > 0 {
        mix_bytes(&cl[..(cln as usize).min(96)]);
    }
}

fn run(text: &[u8]) -> i32 {
    let mut x = Xbc::new();
    let ret = x.init(text);
    mix(ret as u64);
    if ret < 0 {
        mix_bytes(x.err_msg.as_bytes());
    }
    mix(x.err_pos as u64);
    if ret > 0 {
        mix_tree(&x);
    }
    x.exit();
    ret
}

#[no_mangle]
pub extern "C" fn wrap_xbc(sel: i64, n: i64, seed: i64, _spare: i64) -> i64 {
    // SAFETY: single-threaded FFI harness.
    unsafe {
        D = 0xcbf29ce484222325;
        R = (seed as u32) | 1;
    }
    mix(seed as u64);
    let ncase = if n < 0 { -(n % 16) } else { n % 16 } as i32;
    mix(sel as u64);
    mix(ncase as u32 as u64);
    let mut text = vec![0u8; 33000];
    for _ in 0..ncase {
        match sel {
            0 => {
                const CFGS: [&[u8]; 26] = [
                    b"key = value",
                    b"key = value\n",
                    b"a.b.c = 1",
                    b"a.b.c = 1\na.b.d = 2",
                    b"key = \"quoted value\"",
                    b"key = 'single'",
                    b"key = v1, v2, v3",
                    b"key += v2\nkey += v3",
                    b"key = 1\nkey += 2\nkey += 3",
                    b"a {\n b = 1\n c = 2\n}",
                    b"a { b = 1 }\nc = 2",
                    b"a.b { c = 1\nd = 2 }",
                    b"key = # comment only value\n",
                    b"# full line comment\nkey = value\n",
                    b"key = value ; trailing\n",
                    b"a = 1\nb = 2\nc = 3\n",
                    b"key =\n",
                    b"key\n",
                    b"a { b { c { d = 1 } } }",
                    b"x = a, b, c, d, e, f",
                    b"key = value\nkey = other",
                    b"key = v\nkey : v2",
                    b"key = v\nkey : v2, v3",
                    b"open {\nkey = v\n",
                    b"key = \"unterminated",
                    b"key = 'unterminated",
                ];
                for c in CFGS {
                    mix(run(c) as u64);
                }
            }
            1 => {
                const ERRS: [&[u8]; 12] = [
                    b"",
                    b"key = \x01\x02",
                    b"1key = v",
                    b"k-ey_1 = v",
                    b"key = v extra",
                    b"a { b = 1",
                    b"a }\n",
                    b"a { b { c = 1 } }\n}",
                    b"key = v\n\x01",
                    b"key = v\x7f\n",
                    b"a.b.c.d.e.f.g.h.i.j.k.l = 1",
                    b"a { b { c { d { e { f { g { h { i { j { k = 1 } } } } } } } } } }",
                ];
                for c in ERRS {
                    mix(run(c) as u64);
                }
                for b in text[..32000].iter_mut() {
                    *b = b'a';
                }
                text[31999] = b'\n';
                mix(run(&text[..32000]) as u64);
            }
            2 => {
                const BASE: &[u8] = b"a.b = 1\nc { d = \"two\", three\n e += 4 }\nf = 5\n";
                for _ in 0..40 {
                    let bl = BASE.len();
                    text[..bl].copy_from_slice(BASE);
                    let nmut = 1 + (xr() % 4) as usize;
                    for _ in 0..nmut {
                        let pos = (xr() % bl as u32) as usize;
                        match xr() % 3 {
                            0 => {
                                text[pos] = b"{}=+;:\n#\"'"[(xr() % 10) as usize];
                            }
                            1 => {
                                text[pos] = xr() as u8;
                            }
                            _ => {
                                text[pos] = b' ';
                            }
                        }
                    }
                    mix(run(&text[..bl]) as u64);
                }
            }
            _ => {
                const ALPHA: &[u8] = b"abcdefghijklmnopqrstuvwxyz=.,{};:'\" \n#-_";
                for _ in 0..24 {
                    let len = 1 + (xr() % 200) as usize;
                    for b in text[..len].iter_mut() {
                        let v = xr() % 100;
                        *b = if v < 55 {
                            ALPHA[(xr() % 39) as usize]
                        } else if v < 70 {
                            b'0' + (xr() % 10) as u8
                        } else if v < 85 {
                            b'A' + (xr() % 26) as u8
                        } else {
                            xr() as u8
                        };
                    }
                    text[len] = 0;
                    mix(run(&text[..len]) as u64);
                }
            }
        }
    }
    // SAFETY: read of harness-local static.
    unsafe { D as i64 }
}
