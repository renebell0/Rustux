mod blobdata;
mod fixedtables;
pub mod port;

use blobdata::*;
use port::*;
use std::cell::UnsafeCell;

const INMAX: usize = 4608;
const OUTCAP: usize = 70000;
const NBLOBS: usize = 12;

// C harness uses static inbuf/outbuf that persist across wrap_inflate calls
// (scenario 10's digest reads bytes left by earlier scenarios). Mirror with
// process-lifetime buffers.
struct Buf {
    inbuf: UnsafeCell<[u8; INMAX]>,
    outbuf: UnsafeCell<[u8; OUTCAP]>,
}
// SAFETY: Buf is only accessed from the single-threaded digest harness;
// UnsafeCell provides the interior mutability, Sync is safe because no
// concurrent access is possible in practice.
unsafe impl Sync for Buf {}
static BUFS: Buf = Buf {
    inbuf: UnsafeCell::new([0; INMAX]),
    outbuf: UnsafeCell::new([0; OUTCAP]),
};

#[inline]
fn inbuf() -> &'static mut [u8; INMAX] {
    // SAFETY: harness is single-threaded; no two accesses overlap.
    unsafe { &mut *BUFS.inbuf.get() }
}
#[inline]
fn outbuf() -> &'static mut [u8; OUTCAP] {
    // SAFETY: harness is single-threaded; no two accesses overlap.
    unsafe { &mut *BUFS.outbuf.get() }
}

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
}

struct Acc(u64);
impl Acc {
    fn mix(&mut self, v: u64) {
        self.0 ^= v.wrapping_add(0x9e3779b97f4a7c15);
        self.0 = self.0.wrapping_mul(0x100000001b3);
        self.0 = self.0.rotate_left(27);
    }
}

fn smod(v: i64, m: i64) -> i64 {
    ((v % m) + m) % m
}

fn mixmsg(strm: &ZStream, acc: &mut Acc) {
    match &strm.msg {
        None => acc.mix(0),
        Some(m) => {
            let mut h = 0u64;
            for &c in m.as_bytes() {
                h = h.wrapping_mul(131).wrapping_add(c as u64);
            }
            acc.mix(h);
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn run_stream(
    inlen: usize,
    wbits: i32,
    inchmod: u64,
    outmod: u64,
    flusharg: i32,
    outcap: usize,
    rng: &mut Rng,
    acc: &mut Acc,
) {
    let mut strm = ZStream::new();
    let ret = zlib_inflateInit2(&mut strm, wbits);
    acc.mix(ret as u64);
    if ret != Z_OK {
        return;
    }
    let mut fed = 0usize; // bytes offered so far (next_in + avail_in)
    let mut done = false;
    let mut iter = 0i64;
    while iter < 20000 && !done {
        iter += 1;
        if strm.avail_in == 0 && fed < inlen {
            let mut chunk = 1 + (rng.next() % inchmod) as usize;
            if chunk > inlen - fed {
                chunk = inlen - fed;
            }
            strm.avail_in = chunk as u64;
            fed += chunk;
        }
        if strm.avail_out == 0 {
            let mut och = 1 + (rng.next() % outmod) as usize;
            let room = outcap.saturating_sub(strm.total_out as usize);
            if och > room {
                och = room;
            }
            if och == 0 {
                acc.mix(0xcccc);
                break;
            }
            strm.next_out = strm.total_out as usize;
            strm.avail_out = och as u64;
        }
        let ret = {
            let ib = inbuf();
            let ob = outbuf();
            zlib_inflate(&mut strm, flusharg, &ib[..INMAX], &mut ob[..OUTCAP])
        };
        acc.mix(ret as u64);
        acc.mix(strm.avail_in);
        acc.mix(strm.avail_out);
        acc.mix(strm.total_in);
        acc.mix(strm.total_out);
        acc.mix(strm.adler);
        mixmsg(&strm, acc);
        if ret == Z_STREAM_END
            || ret == Z_STREAM_ERROR
            || ret == Z_DATA_ERROR
            || ret == Z_MEM_ERROR
            || ret == Z_NEED_DICT
            || (strm.avail_in == 0 && fed >= inlen && ret != Z_OK)
        {
            done = true;
        } else if strm.avail_in == 0 && fed >= inlen && strm.avail_out != 0 {
            let ret2 = {
                let ib = inbuf();
                let ob = outbuf();
                zlib_inflate(&mut strm, Z_FINISH, &ib[..INMAX], &mut ob[..OUTCAP])
            };
            acc.mix(ret2 as u64);
            acc.mix(strm.avail_in);
            acc.mix(strm.avail_out);
            acc.mix(strm.total_in);
            acc.mix(strm.total_out);
            acc.mix(strm.adler);
            mixmsg(&strm, acc);
            done = true;
        }
    }
    acc.mix(iter as u64);
    let n = (strm.total_out as usize).min(outcap);
    let mut h = 1469598103934665603u64;
    {
        let ob = outbuf();
        for &bb in &ob[..n] {
            h ^= bb as u64;
            h = h.wrapping_mul(1099511628211);
        }
    }
    acc.mix(h);
    zlib_inflateEnd(&mut strm);
}

fn load_blob(idx: usize, trunc: bool, corrupt: bool, rng: &mut Rng, acc: &mut Acc) -> usize {
    let (data, _len, _plain) = BLOBTAB[idx];
    let len0 = data.len();
    {
        let ib = inbuf();
        ib[..len0].copy_from_slice(data);
    }
    let mut len = len0;
    if trunc {
        len = (rng.next() % (len0 as u64 + 1)) as usize;
    }
    if corrupt && len > 0 {
        let pos = (rng.next() % len as u64) as usize;
        let bit = (rng.next() % 8) as u32;
        inbuf()[pos] ^= 1u8 << bit;
        acc.mix(pos as u64);
        acc.mix(bit as u64);
    }
    len
}

const RAWIDX: [usize; 8] = [0, 1, 2, 3, 4, 5, 9, 10];

#[no_mangle]
pub extern "C" fn wrap_inflate(sel: i64, a: i64, b: i64, c: i64) -> i64 {
    let mut rng = Rng((sel
        .wrapping_mul(1000003)
        .wrapping_add(a.wrapping_mul(999983))
        .wrapping_add(b.wrapping_mul(999979))
        .wrapping_add(c.wrapping_mul(999331))) as u64
        | 1);
    let mut acc = Acc(0xcbf29ce484222325);
    let scen = smod(sel, 16) as usize;
    acc.mix(scen as u64);
    match scen {
        0 => {
            let idx = RAWIDX[smod(a, 8) as usize];
            let len = load_blob(idx, false, false, &mut rng, &mut acc);
            run_stream(len, -15, 16, 64, Z_NO_FLUSH, OUTCAP, &mut rng, &mut acc);
        }
        1 => {
            let idx = RAWIDX[smod(a, 8) as usize];
            let len = load_blob(idx, false, false, &mut rng, &mut acc);
            run_stream(len, -15, 1, 512, Z_NO_FLUSH, OUTCAP, &mut rng, &mut acc);
        }
        2 => {
            let idx = RAWIDX[smod(a, 8) as usize];
            let len = load_blob(idx, false, false, &mut rng, &mut acc);
            run_stream(len, -15, 8, 3, Z_NO_FLUSH, OUTCAP, &mut rng, &mut acc);
        }
        3 => {
            let idx = if smod(a, 3) == 0 {
                smod(a, NBLOBS as i64) as usize
            } else {
                6
            };
            let len = load_blob(idx, false, false, &mut rng, &mut acc);
            run_stream(len, 15, 16, 64, Z_NO_FLUSH, OUTCAP, &mut rng, &mut acc);
        }
        4 => {
            let idx = if smod(a, 3) == 0 {
                smod(a, NBLOBS as i64) as usize
            } else {
                7
            };
            let len = load_blob(idx, false, false, &mut rng, &mut acc);
            run_stream(len, 15, 16, 64, Z_NO_FLUSH, OUTCAP, &mut rng, &mut acc);
        }
        5 => {
            let idx = if smod(a, 4) == 0 {
                smod(a, NBLOBS as i64) as usize
            } else {
                8
            };
            let len = load_blob(idx, false, false, &mut rng, &mut acc);
            run_stream(len, 15, 16, 64, Z_NO_FLUSH, OUTCAP, &mut rng, &mut acc);
            let wbb = [0i32, 7, 8, 16, 31, -1];
            for &wb in &wbb {
                let mut strm = ZStream::new();
                let r = zlib_inflateInit2(&mut strm, wb);
                acc.mix(r as u64);
                zlib_inflateEnd(&mut strm);
            }
        }
        6 => {
            let idx = RAWIDX[smod(a, 8) as usize];
            let len = load_blob(idx, true, false, &mut rng, &mut acc);
            run_stream(len, -15, 16, 64, Z_NO_FLUSH, OUTCAP, &mut rng, &mut acc);
        }
        7 => {
            let idx = RAWIDX[smod(a, 8) as usize];
            let len = load_blob(idx, false, true, &mut rng, &mut acc);
            run_stream(len, -15, 16, 64, Z_NO_FLUSH, OUTCAP, &mut rng, &mut acc);
        }
        8 => {
            let idx = RAWIDX[smod(a, 8) as usize];
            let (_data, blen, _plain) = BLOBTAB[idx];
            {
                let ib = inbuf();
                ib[..blen].copy_from_slice(_data);
            }
            let mut strm = ZStream::new();
            let mut ret = zlib_inflateInit2(&mut strm, -15);
            acc.mix(ret as u64);
            for round in 0..2 {
                if round == 1 {
                    ret = zlib_inflateReset(&mut strm);
                    acc.mix(ret as u64);
                }
                strm.next_in = 0;
                strm.avail_in = blen as u64;
                strm.next_out = 0;
                strm.avail_out = OUTCAP as u64;
                ret = {
                    let ib = inbuf();
                    let ob = outbuf();
                    zlib_inflate(&mut strm, Z_FINISH, &ib[..INMAX], &mut ob[..OUTCAP])
                };
                acc.mix(ret as u64);
                acc.mix(strm.avail_in);
                acc.mix(strm.avail_out);
                acc.mix(strm.total_in);
                acc.mix(strm.total_out);
                acc.mix(strm.adler);
                mixmsg(&strm, &mut acc);
                let n = (strm.total_out as usize).min(OUTCAP);
                let mut h = 1469598103934665603u64;
                {
                    let ob = outbuf();
                    for &bb in &ob[..n] {
                        h ^= bb as u64;
                        h = h.wrapping_mul(1099511628211);
                    }
                }
                acc.mix(h);
            }
            zlib_inflateEnd(&mut strm);
        }
        9 => {
            let idx = RAWIDX[smod(a, 8) as usize];
            let (data, _blen, plain) = BLOBTAB[idx];
            let cap = (plain + smod(b, 5) as usize).min(OUTCAP);
            let mut dst = vec![0u8; cap];
            let rc = zlib_inflate_blob(&mut dst, data);
            acc.mix(rc as u64);
            if rc > 0 {
                let mut h = 1469598103934665603u64;
                for &bb in &dst[..rc as usize] {
                    h ^= bb as u64;
                    h = h.wrapping_mul(1099511628211);
                }
                acc.mix(h);
            }
        }
        10 => {
            let len = 1 + (rng.next() % 256) as usize;
            for i in 0..len {
                inbuf()[i] = (rng.next() & 0xff) as u8;
            }
            let mut strm = ZStream::new();
            let ret = zlib_inflateInit2(&mut strm, -15);
            acc.mix(ret as u64);
            strm.next_in = 0;
            strm.avail_in = len as u64;
            strm.next_out = 0;
            strm.avail_out = OUTCAP as u64;
            let ret = {
                let ib = inbuf();
                let ob = outbuf();
                zlib_inflateIncomp(&mut strm, &ib[..INMAX], &mut ob[..OUTCAP])
            };
            acc.mix(ret as u64);
            acc.mix(strm.total_out);
            acc.mix(strm.adler);
            let n = (strm.total_out as usize).min(OUTCAP);
            let mut h = 1469598103934665603u64;
            {
                let ob = outbuf();
                for &bb in &ob[..n] {
                    h ^= bb as u64;
                    h = h.wrapping_mul(1099511628211);
                }
            }
            acc.mix(h);
            zlib_inflateEnd(&mut strm);
        }
        11 => {
            let idx = RAWIDX[smod(a, 8) as usize];
            let len = load_blob(idx, false, false, &mut rng, &mut acc);
            let mut wb = 9 + smod(b, 7) as i32;
            if smod(c, 2) != 0 {
                wb = -wb;
            }
            acc.mix(wb as u64);
            run_stream(len, wb, 16, 64, Z_NO_FLUSH, OUTCAP, &mut rng, &mut acc);
        }
        12 => {
            let len = load_blob(11, false, false, &mut rng, &mut acc);
            run_stream(len, 15, 16, 64, Z_NO_FLUSH, OUTCAP, &mut rng, &mut acc);
        }
        13 => {
            let mut strm = ZStream::new();
            let mut ret = zlib_inflateInit2(&mut strm, -15);
            acc.mix(ret as u64);
            for round in 0..3i64 {
                if round != 0 {
                    ret = zlib_inflateReset(&mut strm);
                    acc.mix(ret as u64);
                }
                let idx = RAWIDX[smod(a + round, 8) as usize];
                let (_data, blen, _p) = BLOBTAB[idx];
                {
                    let ib = inbuf();
                    ib[..blen].copy_from_slice(_data);
                }
                strm.next_in = 0;
                strm.avail_in = blen as u64;
                strm.next_out = 0;
                strm.avail_out = OUTCAP as u64;
                ret = {
                    let ib = inbuf();
                    let ob = outbuf();
                    zlib_inflate(&mut strm, Z_FINISH, &ib[..INMAX], &mut ob[..OUTCAP])
                };
                acc.mix(ret as u64);
                acc.mix(strm.total_in);
                acc.mix(strm.total_out);
                acc.mix(strm.adler);
                mixmsg(&strm, &mut acc);
            }
            zlib_inflateEnd(&mut strm);
        }
        14 => {
            let len = load_blob(5, smod(a, 2) != 0, smod(b, 2) != 0, &mut rng, &mut acc);
            run_stream(len, -15, 16, 64, Z_NO_FLUSH, OUTCAP, &mut rng, &mut acc);
        }
        _ => {
            let idx = 2 + smod(a, 2) as usize;
            let len = load_blob(idx, false, false, &mut rng, &mut acc);
            run_stream(len, -15, 4, 16, Z_FINISH, OUTCAP, &mut rng, &mut acc);
        }
    }
    acc.0 as i64
}
