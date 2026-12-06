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

const PAT_LEN: usize = 128;
const STR_LEN: usize = 256;

/// C harness fill(): write n random nonzero bytes + NUL; the rest of the
/// static buffer keeps its previous (zero-initialized) content.
fn fill(buf: &mut [u8], max: usize, nz: bool) {
    let n = 1 + (xr() as usize) % (max - 1);
    for b in buf[..n].iter_mut() {
        let mut v = xr() as u8;
        while nz && v == 0 {
            v = xr() as u8;
        }
        *b = v;
    }
    buf[n] = 0;
}

#[no_mangle]
pub extern "C" fn wrap_glob(sel: i64, n: i64, seed: i64, _spare: i64) -> i64 {
    // SAFETY: single-threaded FFI harness.
    unsafe {
        D = 0xcbf29ce484222325;
        R = (seed as u32) | 1;
    }
    mix(seed as u64);
    let ncase = if n < 0 { -(n % 16) } else { n % 16 } as i32;
    mix(sel as u64);
    mix(ncase as u32 as u64);
    let mut pat = [0u8; PAT_LEN];
    let mut s = [0u8; STR_LEN];
    for _ in 0..ncase {
        match sel {
            0 => {
                const PATS: [&[u8]; 34] = [
                    b"", b"*", b"?", b"a", b"abc", b"*a*", b"a*b", b"*abc", b"abc*", b"a?c", b"??",
                    b"[abc]", b"[!abc]", b"[a-z]", b"[!a-z]", b"[]]", b"[!]", b"[-a]", b"[a-]",
                    b"*[ab]*", b"a*b*c*", b"*.*", b"\\*", b"\\\\", b"?\\?", b"[a-c-e]", b"*[!x]*",
                    b"**", b"*?*", b"\\[", b"[[]", b"*\\", b"[]a]", b"[z-a]",
                ];
                const STRS: [&[u8]; 21] = [
                    b"",
                    b"a",
                    b"abc",
                    b"x",
                    b"aaaaa",
                    b"aaaab",
                    b"abcabc",
                    b"a.c",
                    b"]",
                    b"-",
                    b"ab",
                    b"xyz",
                    b"*.c",
                    b"a*b*c",
                    b"[",
                    b"\\",
                    b"z",
                    b"aaaaaaaaaa",
                    b"aaaaaaaaaab",
                    b"abcX",
                    b"ABC",
                ];
                for p in PATS {
                    for st in STRS {
                        mix(glob_match(p, st) as u64);
                    }
                }
            }
            1 => {
                for _ in 0..40 {
                    fill(&mut pat, 64, true);
                    fill(&mut s, 128, true);
                    let mut j = 0;
                    while pat[j] != 0 {
                        if xr().is_multiple_of(3) {
                            pat[j] = b"*?[]\\!"[(xr() % 6) as usize];
                        }
                        j += 1;
                    }
                    mix(glob_match(&pat, &s) as u64);
                }
            }
            2 => {
                for k in 0..=40usize {
                    s[0] = b'*';
                    s[1] = 0;
                    pat[0] = b'*';
                    for j in 0..k {
                        pat[1 + j] = b'a';
                    }
                    pat[k + 1] = 0;
                    for j in 0..k {
                        s[2 + j] = b'a';
                    }
                    s[2 + k] = 0;
                    mix(glob_match(&s[..2 + k + 1], &pat[1..k + 1]) as u64);
                    mix(glob_match(&pat[..k + 2], &s) as u64);
                }
            }
            _ => {
                for _ in 0..30 {
                    fill(&mut s, 128, false);
                    fill(&mut pat, 64, true);
                    let len = (xr() % 40) as usize;
                    mix(glob_match_len(&pat, &s, len) as u64);
                    mix(glob_match(&pat, &s) as u64);
                }
            }
        }
    }
    // SAFETY: read of harness-local static.
    unsafe { D as i64 }
}
