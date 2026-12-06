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
pub extern "C" fn wrap_bsearch(sel: i64, n: i64, seed: i64, _u: i64) -> i64 {
    let mut arr = [0i32; 64];
    // SAFETY: single-threaded harness; initializing plain statics.
    unsafe {
        D = 0xcbf29ce484222325;
        R = (seed as u32) | 1;
    }
    let len = (if n < 0 { -(n % 64) } else { n % 64 }) as usize;
    for (i, e) in arr.iter_mut().enumerate().take(len) {
        *e = (i as i32) * 2 + (sel as i32 & 1);
    }
    mix(sel as u64);
    mix(len as u64);
    let nq = if sel == 0 {
        len
    } else if sel == 1 {
        len * 2 + 2
    } else {
        16
    };
    for q in 0..nq {
        let key = if sel == 0 {
            q as i32
        } else if sel == 1 {
            q as i32 - 1
        } else if sel == 2 {
            len as i32 * 2 + q as i32
        } else {
            (xr() % (len as u32 * 2 + 4)) as i32
        };
        match bsearch_index(&key, &arr[..len]) {
            Some(i) => {
                mix(i as u64);
                mix(arr[i] as u64)
            }
            None => {
                mix(0xffff);
                mix(0xdead)
            }
        }
    }
    mix(bsearch_index(&arr[0], &arr[..0]).is_none() as u64);
    if len > 0 {
        mix(bsearch_index(&arr[0], &arr[..1]).is_some() as u64);
    }
    // SAFETY: single-threaded harness; reading a static set above.
    unsafe { D as i64 }
}

#[no_mangle]
pub extern "C" fn wrap_bcd(_sel: i64, a: i64, _b: i64, _c: i64) -> i64 {
    // SAFETY: single-threaded harness; initializing plain static.
    unsafe { D = 0xcbf29ce484222325 }
    for i in 0..256u32 {
        mix(bcd2bin((i.wrapping_add(a as u32 & 0xff)) as u8) as u64);
        mix(bin2bcd((i.wrapping_add(a as u32 & 0x3f)) % 100) as u64);
    }
    let mut v = 0u32;
    while v < 260 {
        mix(bin2bcd(v) as u64);
        v += 37;
    }
    // SAFETY: single-threaded harness; reading a static set above.
    unsafe { D as i64 }
}

#[no_mangle]
pub extern "C" fn wrap_bitrev(_s: i64, a: i64, _b: i64, _c: i64) -> i64 {
    // SAFETY: single-threaded harness; initializing plain static.
    unsafe { D = 0xcbf29ce484222325 }
    for i in 0..256u32 {
        mix(bitrev8(i.wrapping_add(a as u32 & 0xff) as u8) as u64);
    }
    let mut i = 0u32;
    while i < 4096 {
        mix(bitrev16(i.wrapping_add(a as u32 & 0xfff) as u16) as u64);
        i += 13;
    }
    let mut i = 0u32;
    while i < 65536 {
        mix(bitrev32(i.wrapping_add(a as u32)) as u64);
        i += 977;
    }
    mix((bitrev8(0x01) == 0x80) as u64);
    mix((bitrev8(0x80) == 0x01) as u64);
    mix((bitrev16(0x0001) == 0x8000) as u64);
    mix((bitrev32(1) == 0x80000000) as u64);
    mix(bitrev32(0x89abcdef) as u64);
    // SAFETY: single-threaded harness; reading a static set above.
    unsafe { D as i64 }
}

#[no_mangle]
pub extern "C" fn wrap_base64(sel: i64, len_in: i64, padvar: i64, seed: i64) -> i64 {
    let mut out = [0u8; 2048];
    let mut dec = [0u8; 1024];
    let mut s = [0u8; 256];
    // SAFETY: single-threaded harness; initializing plain statics.
    unsafe {
        D = 0xcbf29ce484222325;
        R = (seed as u32) | 1;
    }
    let len = (if len_in < 0 {
        -(len_in % 200)
    } else {
        len_in % 200
    }) as usize;
    let pad = padvar & 1 != 0;
    let mut var = (padvar & 3) as usize;
    if var > 2 {
        var = 0;
    }
    for (i, e) in s.iter_mut().enumerate().take(len) {
        *e = if sel != 0 {
            xr() as u8
        } else {
            (i as u8).wrapping_mul(7)
        };
    }
    let el = base64_encode(&s[..len], &mut out, pad, var);
    mix(sel as u64);
    mix(len as u64);
    mix(pad as u64);
    mix(var as u64);
    mix(el as u64);
    for e in out.iter().take(el) {
        mix(*e as u64);
    }
    let dl = base64_decode(&out[..el], &mut dec, pad, var);
    mix(dl as u64);
    if dl > 0 {
        for e in dec.iter().take(dl as usize) {
            mix(*e as u64);
        }
    }
    if el >= 4 {
        out[1] = b'!';
        mix(base64_decode(&out[..el], &mut dec, pad, var) as u64);
        out[el - 1] = b'!';
        mix(base64_decode(&out[..el], &mut dec, pad, var) as u64);
    }
    mix(base64_decode(b"A", &mut dec, pad, var) as u64);
    mix(base64_decode(b"AB=", &mut dec, false, var) as u64);
    mix(base64_decode(b"AB==", &mut dec, true, var) as u64);
    mix(base64_decode(b"ABC=", &mut dec, true, var) as u64);
    mix(base64_decode(b"AB-A", &mut dec, false, 0) as u64);
    mix(base64_decode(b"AB-A", &mut dec, false, 1) as u64);
    mix(base64_decode(b"AR", &mut dec, false, var) as u64);
    mix(base64_decode(b"AS", &mut dec, false, var) as u64);
    // SAFETY: single-threaded harness; reading a static set above.
    unsafe { D as i64 }
}
