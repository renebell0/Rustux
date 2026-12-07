pub mod port;

use port::*;
use std::cell::UnsafeCell;

/* The C harness keeps nbuf/tbuf/cmpbuf/tb/ex as file-statics that
 * persist across wrap_nlattr calls; stale bytes are part of the
 * observable behavior, so mirror with process-lifetime cells. */
struct Buf {
    nbuf: UnsafeCell<[u8; 8192]>,
    tbuf: UnsafeCell<[u8; 512]>,
    cmpbuf: UnsafeCell<[u8; 512]>,
    tb: UnsafeCell<[Option<usize>; 64]>,
    ex: UnsafeCell<ExtAck>,
}
// SAFETY: single-threaded digest harness; no concurrent access.
unsafe impl Sync for Buf {}

static BUFS: Buf = Buf {
    nbuf: UnsafeCell::new([0; 8192]),
    tbuf: UnsafeCell::new([0; 512]),
    cmpbuf: UnsafeCell::new([0; 512]),
    tb: UnsafeCell::new([None; 64]),
    ex: UnsafeCell::new(ExtAck {
        msg: None,
        bad_attr: None,
        pol: None,
    }),
};

fn nbuf_ref() -> &'static [u8] {
    // SAFETY: harness is single-threaded; the reference is used only
    // within one statement/iteration, matching the C static lifetime.
    unsafe { &*BUFS.nbuf.get() }
}
fn nbuf_mut() -> &'static mut [u8; 8192] {
    // SAFETY: harness is single-threaded; same lifetime argument as nbuf_ref.
    unsafe { &mut *BUFS.nbuf.get() }
}
fn tbuf() -> &'static mut [u8; 512] {
    // SAFETY: harness is single-threaded; same lifetime argument as nbuf_ref.
    unsafe { &mut *BUFS.tbuf.get() }
}
fn cmpbuf() -> &'static mut [u8; 512] {
    // SAFETY: harness is single-threaded; same lifetime argument as nbuf_ref.
    unsafe { &mut *BUFS.cmpbuf.get() }
}
fn tb() -> &'static mut [Option<usize>; 64] {
    // SAFETY: harness is single-threaded; same lifetime argument as nbuf_ref.
    unsafe { &mut *BUFS.tb.get() }
}
fn ex() -> &'static mut ExtAck {
    // SAFETY: harness is single-threaded; same lifetime argument as nbuf_ref.
    unsafe { &mut *BUFS.ex.get() }
}

const BUFMAX: usize = 8192;
const SLENMAX: usize = BUFMAX - 16;
const POLN: usize = 38;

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

/* ---------------- policy pools (mirror wrappers.c) ---------------- */

static POL_NESTED_LEAF: [NlaPolicy; 4] = [
    NlaPolicy {
        typ: NLA_U32,
        vt: NLA_VALIDATE_NONE,
        len: 0,
        u: PolU::Scalar(0),
    },
    NlaPolicy {
        typ: NLA_STRING,
        vt: NLA_VALIDATE_NONE,
        len: 8,
        u: PolU::Scalar(0),
    },
    NlaPolicy {
        typ: NLA_FLAG,
        vt: NLA_VALIDATE_NONE,
        len: 0,
        u: PolU::Scalar(0),
    },
    NlaPolicy {
        typ: NLA_U16,
        vt: NLA_VALIDATE_RANGE,
        len: 0,
        u: PolU::Scalar(sp(10, 5000)),
    },
];
static RANGE_SMALL: RangeU = RangeU { min: 5, max: 1000 };
static RANGE_SNEG: RangeS = RangeS {
    min: -500,
    max: 500,
};

const fn pol(typ: u8, vt: u8, len: u16, u: PolU) -> NlaPolicy {
    NlaPolicy { typ, vt, len, u }
}
const S0: PolU = PolU::Scalar(0);

static POL_POOL: [NlaPolicy; POLN] = [
    pol(NLA_UNSPEC, 0, 0, S0),
    pol(NLA_U8, 0, 0, S0),
    pol(NLA_U16, 0, 0, S0),
    pol(NLA_U32, 0, 0, S0),
    pol(NLA_U64, 0, 0, S0),
    pol(NLA_STRING, 0, 16, S0),
    pol(NLA_FLAG, 0, 0, S0),
    pol(NLA_MSECS, 0, 0, S0),
    pol(NLA_NESTED, 0, 3, PolU::Nested(&POL_NESTED_LEAF)),
    pol(NLA_NESTED_ARRAY, 0, 3, PolU::Nested(&POL_NESTED_LEAF)),
    pol(NLA_NUL_STRING, 0, 12, S0),
    pol(NLA_BINARY, 0, 24, S0),
    pol(NLA_S8, 0, 0, S0),
    pol(NLA_S16, 0, 0, S0),
    pol(NLA_S32, 0, 0, S0),
    pol(NLA_S64, 0, 0, S0),
    pol(NLA_BITFIELD32, 0, 0, PolU::Scalar(0x00ff_00ff)),
    pol(NLA_REJECT, 0, 0, PolU::Reject("rejected-by-policy")),
    pol(NLA_BE16, 0, 0, S0),
    pol(NLA_BE32, 0, 0, S0),
    pol(NLA_SINT, 0, 0, S0),
    pol(NLA_UINT, 0, 0, S0),
    // validation_type variants
    // C: .min=100, .max=60000 — 60000 wraps s16 to -5536 (stored u16 60000)
    pol(NLA_U32, NLA_VALIDATE_RANGE, 0, PolU::Scalar(sp(100, -5536))),
    pol(
        NLA_U64,
        NLA_VALIDATE_RANGE_PTR,
        0,
        PolU::RangeU(RANGE_SMALL),
    ),
    pol(NLA_U16, NLA_VALIDATE_MIN, 0, PolU::Scalar(sp(7, 0))),
    pol(NLA_U8, NLA_VALIDATE_MAX, 0, PolU::Scalar(200u64 << 16)),
    pol(NLA_U32, NLA_VALIDATE_MASK, 0, PolU::Scalar(0x0f0f)),
    pol(
        NLA_S32,
        NLA_VALIDATE_RANGE,
        0,
        PolU::Scalar(sp(-1000, 1000)),
    ),
    pol(NLA_S64, NLA_VALIDATE_RANGE_PTR, 0, PolU::RangeS(RANGE_SNEG)),
    pol(NLA_BINARY, NLA_VALIDATE_RANGE, 0, PolU::Scalar(sp(4, 40))),
    pol(NLA_U32, NLA_VALIDATE_RANGE_WARN_TOO_LONG, 0, S0),
    pol(NLA_U8, 0, 4, S0),
    pol(NLA_NESTED, 0, 0, S0),
    pol(NLA_NESTED_ARRAY, 0, 0, S0),
    pol(NLA_U16, 0, 100, S0),
    pol(NLA_STRING, 0, 0, S0),
    pol(NLA_UNSPEC, 0, 0, PolU::Scalar(8)), // strict_start_type = 8
    pol(NLA_U32, NLA_VALIDATE_FUNCTION, 0, S0),
];

/* pol0_ptrish: pool slots whose union first-u16 aliases a pointer (or
 * the FUNCTION slot, conservatively) — mirrors wrappers.c exactly,
 * including index 37 whose union is actually zero. */
fn pol0_ptrish(i: usize) -> bool {
    matches!(i, 8 | 9 | 17 | 23 | 28 | 37)
}
fn safe_shift(mut shift: usize, span: usize) -> usize {
    while pol0_ptrish(shift) {
        shift = (shift + 1) % span;
    }
    shift
}

/* ---------------- stream generation ---------------- */

fn gen_stream(buf: &mut [u8; BUFMAX], maxattrs: u64, corrupt_pct: u64, rng: &mut Rng) -> usize {
    let mut len = 0usize;
    let n = 1 + (rng.next() % maxattrs) as usize;
    for _ in 0..n {
        if len + 8 > SLENMAX {
            break;
        }
        let a = len;
        let typ = 1 + (rng.next() % 24) as u16;
        let paylen = (rng.next() % 40) as usize;
        let roll = (rng.next() % 100) as usize;
        let field: u16 = if roll < corrupt_pct as usize {
            match rng.next() % 4 {
                0 => 0,
                1 => 1 + (rng.next() % 3) as u16,
                2 => (rng.next() % 65536) as u16,
                _ => (4 + paylen + (rng.next() % 3) as usize) as u16,
            }
        } else {
            4 + paylen as u16
        };
        buf[a] = field as u8;
        buf[a + 1] = (field >> 8) as u8;
        let mut t = typ;
        if (rng.next() & 7) == 0 {
            t |= NLA_F_NESTED;
        }
        if (rng.next() & 15) == 0 {
            t |= NLA_F_NET_BYTEORDER;
        }
        buf[a + 2] = t as u8;
        buf[a + 3] = (t >> 8) as u8;
        for j in 0..paylen {
            if len + NLA_HDRLEN + j >= SLENMAX {
                break;
            }
            buf[len + NLA_HDRLEN + j] = (rng.next() & 0xff) as u8;
        }
        if paylen > 2 && (rng.next() & 3) == 0 {
            let ni = len + NLA_HDRLEN + (rng.next() % paylen as u64) as usize;
            if ni < SLENMAX {
                buf[ni] = 0;
            }
        }
        let mut tot = nla_align(field as usize);
        if len + tot > SLENMAX {
            tot = SLENMAX - len;
        }
        let mut j = field as usize;
        while j < tot && len + j < SLENMAX {
            buf[len + j] = 0;
            j += 1;
        }
        len += tot;
    }
    len
}

fn fill_cmp(buf: &mut [u8; 512], n: usize, rng: &mut Rng) {
    for b in buf.iter_mut().take(n) {
        *b = (rng.next() & 0xff) as u8;
    }
}

fn mix_extack(acc: &mut Acc, e: &mut ExtAck) {
    acc.mix(if e.msg.is_some() { 1 } else { 0 });
    if let Some(m) = e.msg {
        let mut h = 0u64;
        for &c in m.as_bytes() {
            h = h.wrapping_mul(131).wrapping_add(c as u64);
        }
        acc.mix(h);
    }
    acc.mix(match e.bad_attr {
        Some(off) => off as u64,
        None => 0xdead,
    });
    acc.mix(match e.pol {
        Some((t, v)) => t as u64 | ((v as u64) << 8),
        None => 0xbeef,
    });
    *e = ExtAck::default();
}

fn mix_tb(acc: &mut Acc, t: &[Option<usize>; 64], maxtype: i64) {
    let b = nbuf_ref();
    for i in 0..=maxtype.min(63) {
        match t[i as usize] {
            None => acc.mix(0x11111111),
            Some(off) => {
                acc.mix(off as u64);
                acc.mix(nla_len_field(b, off) as u64);
                acc.mix(nla_type_field(b, off) as u64);
            }
        }
    }
}

const VALIDATE_FLAGS_POOL: [u32; 10] = [
    NL_VALIDATE_LIBERAL,
    NL_VALIDATE_TRAILING,
    NL_VALIDATE_MAXTYPE,
    NL_VALIDATE_UNSPEC,
    NL_VALIDATE_STRICT_ATTRS,
    NL_VALIDATE_NESTED,
    NL_VALIDATE_DEPRECATED_STRICT,
    NL_VALIDATE_STRICT,
    NL_VALIDATE_TRAILING | NL_VALIDATE_UNSPEC,
    NL_VALIDATE_MAXTYPE | NL_VALIDATE_STRICT_ATTRS,
];

#[no_mangle]
pub extern "C" fn wrap_nlattr(sel: i64, a: i64, b: i64, c: i64) -> i64 {
    let mut rng = Rng(0x9e3779b97f4a7c15u64
        ^ (sel as u64).wrapping_mul(0xbf58476d1ce4e5b9)
        ^ (a as u64).wrapping_mul(0x94d049bb133111eb)
        ^ b as u64
        ^ ((c as u64) << 32));
    let mut acc = Acc(0xcbf29ce484222325);
    let s = smod(sel, 14);

    match s {
        0..=2 => {
            for _ in 0..40 {
                let slen = gen_stream(nbuf_mut(), 8, rng.next() % 40, &mut rng);
                let maxtype = (rng.next() % 40) as i64;
                let mut pol_slice: &[NlaPolicy] = &[];
                if (rng.next() & 1) == 1 && maxtype < POLN as i64 {
                    let poln = maxtype + 1;
                    let span = POLN as i64 - poln + 1;
                    let shift = safe_shift((rng.next() % span as u64) as usize, span as usize);
                    pol_slice = &POL_POOL[shift..];
                    acc.mix(shift as u64);
                } else {
                    acc.mix(0x5555);
                }
                let pol_opt = if pol_slice.is_empty() {
                    None
                } else {
                    Some(pol_slice)
                };
                let vf = VALIDATE_FLAGS_POOL[(rng.next() % 10) as usize];
                let ret = nla_validate(nbuf_ref(), 0, slen as i64, maxtype, pol_opt, vf, ex());
                acc.mix(ret as i64 as u64);
                acc.mix(slen as u64);
                acc.mix(maxtype as u64);
                acc.mix(vf as u64);
                mix_extack(&mut acc, ex());
            }
        }
        3..=4 => {
            for _ in 0..30 {
                let slen = gen_stream(nbuf_mut(), 8, rng.next() % 30, &mut rng);
                let maxtype = (rng.next() % 36) as i64;
                let span = (POLN as i64 - maxtype) as usize;
                let shift = safe_shift((rng.next() % span as u64) as usize, span);
                let pol_slice: &[NlaPolicy] = if maxtype < POLN as i64 {
                    &POL_POOL[shift..]
                } else {
                    &POL_POOL
                };
                for e in tb().iter_mut() {
                    *e = None;
                }
                let vf = VALIDATE_FLAGS_POOL[(rng.next() % 10) as usize];
                let ret = nla_parse(
                    nbuf_ref(),
                    tb(),
                    maxtype,
                    0,
                    slen as i64,
                    Some(pol_slice),
                    vf,
                    ex(),
                );
                acc.mix(ret as i64 as u64);
                acc.mix(maxtype as u64);
                mix_extack(&mut acc, ex());
                mix_tb(&mut acc, tb(), maxtype.min(63));
            }
        }
        5 => {
            for _ in 0..60 {
                let slen = gen_stream(nbuf_mut(), 10, 20, &mut rng);
                let want = 1 + (rng.next() % 30) as i64;
                let f = nla_find(nbuf_ref(), 0, slen as i64, want);
                match f {
                    Some(off) => {
                        acc.mix(off as u64);
                        let b = nbuf_ref();
                        acc.mix(nla_len_field(b, off) as u64);
                        acc.mix(nla_type_field(b, off) as u64);
                    }
                    None => acc.mix(0x9999),
                }
            }
        }
        6 => {
            for _ in 0..50 {
                let slen = gen_stream(nbuf_mut(), 6, 10, &mut rng);
                // C: nla_for_each_attr + conditional early break
                let mut pos = 0usize;
                let mut rem = slen as i64;
                loop {
                    let b = nbuf_ref();
                    if !nla_ok(b, pos, rem) {
                        break;
                    }
                    if nla_len(b, pos) > 0 && (rng.next() & 1) == 1 {
                        break;
                    }
                    let t = nla_align(nla_len_field(b, pos) as usize);
                    rem -= t as i64;
                    pos += t;
                }
                if !nla_ok(nbuf_ref(), pos, rem) {
                    acc.mix(0x4242);
                    continue;
                }
                let a_off = pos;
                tbuf().fill(0xAA);
                let ds = 1 + (rng.next() % 300) as usize;
                let r1 = nla_strscpy(tbuf(), nbuf_ref(), a_off, ds);
                acc.mix(r1 as u64);
                acc.mix(tbuf()[0] as u64);
                acc.mix(tbuf()[ds - 1] as u64);
                match nla_strdup(nbuf_ref(), a_off) {
                    Some(d) => {
                        // C: strlen(dup) and the hash loop both stop at
                        // the first NUL — embedded NULs truncate.
                        let n = d.iter().position(|&c| c == 0).unwrap_or(d.len());
                        acc.mix(n as u64);
                        let mut h = 0u64;
                        for &ch in &d[..n] {
                            h = h.wrapping_mul(131).wrapping_add(ch as u64);
                        }
                        acc.mix(h);
                    }
                    None => acc.mix(0xdeadbeef),
                }
                let cnt = (rng.next() % 200) as i32;
                tbuf().fill(0);
                let r2 = nla_memcpy(tbuf(), nbuf_ref(), a_off, cnt);
                acc.mix(r2 as u64);
                acc.mix(tbuf()[0] as u64);
                acc.mix(tbuf()[if cnt > 0 { cnt as usize - 1 } else { 0 }] as u64);
                let nfill = (rng.next() % 200 + 1) as usize;
                fill_cmp(cmpbuf(), nfill, &mut rng);
                let size = (rng.next() % 200) as usize;
                let r3 = nla_memcmp(nbuf_ref(), a_off, cmpbuf(), size);
                acc.mix(r3 as i64 as u64);
                let mut strbuf = [0u8; 64];
                let sl = (rng.next() % 40) as usize;
                for b in strbuf.iter_mut().take(sl) {
                    *b = (32 + (rng.next() % 95)) as u8;
                }
                strbuf[sl] = 0;
                let r4 = nla_strcmp(nbuf_ref(), a_off, &strbuf);
                acc.mix(r4 as i64 as u64);
            }
        }
        7 => {
            for _ in 0..40 {
                let mut off = (rng.next() % (POLN as i64 - 20) as u64) as usize;
                let mut n = 1 + (rng.next() % 20) as usize;
                if off + n > POLN {
                    off = 0;
                    n = POLN;
                }
                let r = nla_policy_len(&POL_POOL[off..off + n], n as i64);
                acc.mix(r as i64 as u64);
                acc.mix(off as u64);
                acc.mix(n as u64);
            }
        }
        8 => {
            for _ in 0..60 {
                let pi = (rng.next() % POLN as u64) as usize;
                let pt = POL_POOL[pi];
                let mut slen = gen_stream(nbuf_mut(), 4, 15, &mut rng);
                if slen < NLA_HDRLEN {
                    let b = nbuf_mut();
                    b[0] = NLA_HDRLEN as u8;
                    b[1] = 0;
                    b[2] = pi as u8;
                    b[3] = 0;
                    slen = NLA_HDRLEN;
                }
                let _ = slen;
                let ru = get_range_unsigned(&pt);
                let rs = get_range_signed(&pt);
                acc.mix(ru.min);
                acc.mix(ru.max);
                acc.mix(rs.min as u64);
                acc.mix(rs.max as u64);
            }
        }
        9 => {
            for _ in 0..25 {
                let slen = gen_stream(nbuf_mut(), 4, 5, &mut rng);
                let vf = NL_VALIDATE_STRICT | NL_VALIDATE_NESTED;
                let ret = nla_validate(nbuf_ref(), 0, slen as i64, 35, Some(&POL_POOL), vf, ex());
                acc.mix(ret as i64 as u64);
                mix_extack(&mut acc, ex());
            }
        }
        10 => {
            for _ in 0..40 {
                let slen = gen_stream(nbuf_mut(), 6, 25, &mut rng);
                let mut rem = slen as i64;
                let mut p = 0usize;
                loop {
                    if !nla_ok(nbuf_ref(), p, rem) {
                        break;
                    }
                    if (rng.next() & 1) == 1 {
                        let raw = nla_type_field(nbuf_ref(), p);
                        let nw = raw ^ NLA_F_NESTED;
                        let b = nbuf_mut();
                        b[p + 2] = nw as u8;
                        b[p + 3] = (nw >> 8) as u8;
                    }
                    let t = nla_align(nla_len_field(nbuf_ref(), p) as usize);
                    rem -= t as i64;
                    p += t;
                }
                let vf = NL_VALIDATE_NESTED | (rng.next() % 8) as u32;
                let ret = nla_validate(nbuf_ref(), 0, slen as i64, 35, Some(&POL_POOL), vf, ex());
                acc.mix(ret as i64 as u64);
                acc.mix(vf as u64);
                mix_extack(&mut acc, ex());
            }
        }
        11 => {
            for _ in 0..40 {
                let slen = gen_stream(nbuf_mut(), 6, 20, &mut rng);
                let sst = (rng.next() % 20) as u16;
                let mut p0 = POL_POOL;
                p0[0] = pol(NLA_UNSPEC, 0, 0, PolU::Scalar(sst as u64));
                let vf = NL_VALIDATE_STRICT_ATTRS | NL_VALIDATE_UNSPEC | (rng.next() % 4) as u32;
                let ret = nla_validate(nbuf_ref(), 0, slen as i64, 35, Some(&p0), vf, ex());
                acc.mix(ret as i64 as u64);
                acc.mix(sst as u64);
                acc.mix(vf as u64);
                mix_extack(&mut acc, ex());
            }
        }
        12 => {
            let slen = gen_stream(nbuf_mut(), 8, 30, &mut rng);
            let mts = [0i64, 1, 5, 19, 21, 22, 35, 63, 64, 127];
            for &mt in mts.iter() {
                for e in tb().iter_mut() {
                    *e = None;
                }
                let mtp = if mt < 64 { mt } else { 63 };
                let vf = VALIDATE_FLAGS_POOL[(rng.next() % 10) as usize];
                let ret = nla_parse(
                    nbuf_ref(),
                    tb(),
                    mtp,
                    0,
                    slen as i64,
                    Some(&POL_POOL),
                    vf,
                    ex(),
                );
                acc.mix(ret as i64 as u64);
                acc.mix(mt as u64);
                mix_extack(&mut acc, ex());
                mix_tb(&mut acc, tb(), mt.min(63));
            }
        }
        13 => {
            for _ in 0..60 {
                let slen = {
                    let mode = (rng.next() % 5) as usize;
                    match mode {
                        0 => 0,
                        1 => 1 + (rng.next() % 4) as usize,
                        2 => gen_stream(nbuf_mut(), 2, 50, &mut rng),
                        3 => {
                            let mut slen = 0usize;
                            let n = 1 + (rng.next() % 3) as usize;
                            for _ in 0..n {
                                if slen + 8 > SLENMAX {
                                    break;
                                }
                                let field = 4 + (rng.next() % 8) as u16;
                                let t = 1 + (rng.next() % 30) as u16;
                                let fill = (rng.next() & 0xff) as u8;
                                let b = nbuf_mut();
                                b[slen] = field as u8;
                                b[slen + 1] = (field >> 8) as u8;
                                b[slen + 2] = t as u8;
                                b[slen + 3] = (t >> 8) as u8;
                                let pl = (field - 4) as usize;
                                for i in 0..pl {
                                    b[slen + NLA_HDRLEN + i] = fill;
                                }
                                let tot = nla_align(field as usize);
                                for i in 0..(tot - field as usize) {
                                    b[slen + field as usize + i] = 0;
                                }
                                slen += tot;
                            }
                            slen
                        }
                        _ => gen_stream(nbuf_mut(), 12, 60, &mut rng),
                    }
                };
                let vf = VALIDATE_FLAGS_POOL[(rng.next() % 10) as usize];
                let mt = (rng.next() % 36) as i64;
                let ret = nla_validate(nbuf_ref(), 0, slen as i64, mt, Some(&POL_POOL), vf, ex());
                acc.mix(ret as i64 as u64);
                acc.mix(slen as u64);
                acc.mix(mt as u64);
                acc.mix(vf as u64);
                mix_extack(&mut acc, ex());
            }
        }
        _ => {}
    }
    acc.0 as i64
}

#[cfg(test)]
mod tests {
    use super::*;

    fn put_attr(b: &mut [u8], len: usize, typ: u16, pay: &[u8]) -> usize {
        let field = (NLA_HDRLEN + pay.len()) as u16;
        b[len..len + 2].copy_from_slice(&field.to_le_bytes());
        b[len + 2..len + 4].copy_from_slice(&typ.to_le_bytes());
        b[len + NLA_HDRLEN..len + NLA_HDRLEN + pay.len()].copy_from_slice(pay);
        let al = nla_align(field as usize);
        for x in &mut b[len + field as usize..len + al] {
            *x = 0;
        }
        len + al
    }

    fn exack() -> ExtAck {
        ExtAck {
            msg: None,
            bad_attr: None,
            pol: None,
        }
    }

    #[test]
    fn getters_and_find() {
        let mut b = [0u8; 256];
        let pay = [1u8, 2, 3, 4, 5];
        let l = put_attr(&mut b, 0, 1, &pay);
        assert_eq!(nla_len(&b, 0), 5);
        assert_eq!(nla_type(&b, 0), 1);
        assert_eq!(nla_get_u8(&b, 0), 1);
        assert_eq!(nla_get_u16(&b, 0), 0x0201);
        assert_eq!(nla_get_u32(&b, 0), 0x04030201);
        assert_eq!(nla_get_u64(&b, 0), 0x0000_0005_0403_0201);
        assert_eq!(nla_get_s32(&b, 0), 0x04030201);
        assert_eq!(nla_get_uint(&b, 0), 0x0000_0005_0403_0201);
        /* raw BE loads; callers apply the byte swap */
        assert_eq!(nla_get_be16(&b, 0), 0x0201);
        assert_eq!(nla_get_be32(&b, 0), 0x04030201);
        let _ = l;

        let mut s = [0u8; 256];
        let mut sl = 0;
        sl = put_attr(&mut s, sl, 5, b"hello\0");
        sl = put_attr(&mut s, sl, 9, b"x\0");
        sl = put_attr(&mut s, sl, 5, b"world\0");
        assert_eq!(nla_find(&s, 0, sl as i64, 5), Some(0));
        assert_eq!(nla_find(&s, 0, sl as i64, 77), None);
    }

    #[test]
    fn policy_len_and_ranges() {
        // mirrors the C selftest's pol_pool window checks
        let p = &POL_POOL;
        // U8,U16,U32,U64 -> sum of aligned totals
        let want = (nla_align(NLA_HDRLEN + 1)
            + nla_align(NLA_HDRLEN + 2)
            + nla_align(NLA_HDRLEN + 4)
            + nla_align(NLA_HDRLEN + 8)) as i32;
        assert_eq!(nla_policy_len(&p[1..5], 4), want);
        // STRING len=16
        assert_eq!(
            nla_policy_len(&p[5..6], 1),
            nla_align(NLA_HDRLEN + 16) as i32
        );
        // UNSPEC no len -> 0
        assert_eq!(nla_policy_len(&p[0..1], 1), 0);
    }

    #[test]
    fn validate_happy_and_range() {
        let mut b = [0u8; 256];
        let l = put_attr(&mut b, 0, 3, &42u32.to_le_bytes());
        let l = put_attr(&mut b, l, 6, &[]);
        let mut e = exack();
        assert_eq!(
            nla_validate(
                &b,
                0,
                l as i64,
                35,
                Some(&POL_POOL),
                NL_VALIDATE_STRICT,
                &mut e
            ),
            0
        );

        // U32 RANGE [100, huge]: 50 -> ERANGE with full extack
        let mut b = [0u8; 256];
        let l = put_attr(&mut b, 0, 22, &50u32.to_le_bytes());
        let mut e = exack();
        let r = nla_validate(
            &b,
            0,
            l as i64,
            35,
            Some(&POL_POOL),
            NL_VALIDATE_LIBERAL,
            &mut e,
        );
        assert_eq!(r, -34); // -ERANGE
        assert_eq!(e.msg, Some("integer out of range"));
        assert_eq!(e.bad_attr, Some(0));
        assert!(e.pol.is_some());
        let l = put_attr(&mut b, 0, 22, &500u32.to_le_bytes());
        let mut e = exack();
        assert_eq!(
            nla_validate(
                &b,
                0,
                l as i64,
                35,
                Some(&POL_POOL),
                NL_VALIDATE_LIBERAL,
                &mut e
            ),
            0
        );
    }

    #[test]
    fn strict_attrs_and_minlen() {
        // type 3 -> U32 policy; 3-byte payload trips the fixed-len table
        let mut b = [0u8; 256];
        let l = put_attr(&mut b, 0, 3, &[1, 2, 3]);
        let mut e = exack();
        let r = nla_validate(
            &b,
            0,
            l as i64,
            35,
            Some(&POL_POOL),
            NL_VALIDATE_STRICT_ATTRS,
            &mut e,
        );
        assert_eq!(r, -22); // -EINVAL
        assert_eq!(e.msg, Some("invalid attribute length"));
        let mut e = exack();
        let r = nla_validate(
            &b,
            0,
            l as i64,
            35,
            Some(&POL_POOL),
            NL_VALIDATE_LIBERAL,
            &mut e,
        );
        assert_eq!(r, -34); // minlen fallback -> ERANGE
        assert_eq!(e.msg, Some("Attribute failed policy validation"));
    }

    #[test]
    fn nul_string_and_reject() {
        let mut b = [0u8; 256];
        let l = put_attr(&mut b, 0, 10, b"ab\0x");
        let mut e = exack();
        assert_eq!(
            nla_validate(
                &b,
                0,
                l as i64,
                35,
                Some(&POL_POOL),
                NL_VALIDATE_LIBERAL,
                &mut e
            ),
            0
        );
        let mut b2 = [0u8; 256];
        let l2 = put_attr(&mut b2, 0, 10, b"abcd");
        let mut e = exack();
        let r = nla_validate(
            &b2,
            0,
            l2 as i64,
            35,
            Some(&POL_POOL),
            NL_VALIDATE_LIBERAL,
            &mut e,
        );
        assert_eq!(r, -22); // -EINVAL
        let mut e = exack();
        let l3 = put_attr(&mut b2, 0, 17, b"x");
        let r = nla_validate(
            &b2,
            0,
            l3 as i64,
            35,
            Some(&POL_POOL),
            NL_VALIDATE_LIBERAL,
            &mut e,
        );
        assert_eq!(r, -22);
        assert_eq!(e.msg, Some("rejected-by-policy"));
        assert_eq!(e.bad_attr, Some(0));
    }

    #[test]
    fn nested_flag_enforced() {
        let mut b = [0u8; 256];
        // inner: type 1 -> leaf[1] STRING len 8, payload "hi\0"
        let mut inner = [0u8; 64];
        let il = put_attr(&mut inner, 0, 1, b"hi\0");
        let field = (NLA_HDRLEN + il) as u16;
        b[0..2].copy_from_slice(&field.to_le_bytes());
        b[2..4].copy_from_slice(&(8u16 | NLA_F_NESTED).to_le_bytes());
        b[NLA_HDRLEN..NLA_HDRLEN + il].copy_from_slice(&inner[..il]);
        let al = nla_align(field as usize);
        let l = al;
        let mut e = exack();
        assert_eq!(
            nla_validate(
                &b,
                0,
                l as i64,
                35,
                Some(&POL_POOL),
                NL_VALIDATE_NESTED,
                &mut e
            ),
            0
        );
        // same stream without the flag -> EINVAL
        b[2..4].copy_from_slice(&(8u16).to_le_bytes());
        let mut e = exack();
        let r = nla_validate(
            &b,
            0,
            l as i64,
            35,
            Some(&POL_POOL),
            NL_VALIDATE_NESTED,
            &mut e,
        );
        assert_eq!(r, -22);
        assert_eq!(e.msg, Some("NLA_F_NESTED is missing"));
        // nested type carrying flag under NESTED: ok; non-nested with flag: rejected
        let mut c = [0u8; 64];
        let cl = put_attr(&mut c, 0, 3 | NLA_F_NESTED, &[1, 0, 0, 0]);
        let mut e = exack();
        let r = nla_validate(
            &c,
            0,
            cl as i64,
            35,
            Some(&POL_POOL),
            NL_VALIDATE_NESTED,
            &mut e,
        );
        assert_eq!(r, -22);
        assert_eq!(e.msg, Some("NLA_F_NESTED not expected"));
    }

    #[test]
    fn parse_fills_tb() {
        let mut b = [0u8; 256];
        let l = put_attr(&mut b, 0, 3, &9u32.to_le_bytes());
        let l = put_attr(&mut b, l, 5, b"abc\0");
        let mut tb = [None; 64];
        let mut e = exack();
        assert_eq!(
            nla_parse(
                &b,
                &mut tb,
                35,
                0,
                l as i64,
                Some(&POL_POOL),
                NL_VALIDATE_LIBERAL,
                &mut e
            ),
            0
        );
        assert_eq!(tb[3], Some(0));
        assert_eq!(tb[5], Some(nla_align(NLA_HDRLEN + 4)));
        assert_eq!(tb[4], None);
    }

    #[test]
    fn trailing_and_corrupt() {
        let mut b = [0u8; 256];
        let l = put_attr(&mut b, 0, 3, &[1, 0, 0, 0]);
        b[l] = 0xAA;
        b[l + 1] = 0xBB;
        b[l + 2] = 0xCC;
        let mut e = exack();
        let r = nla_validate(
            &b,
            0,
            (l + 3) as i64,
            35,
            Some(&POL_POOL),
            NL_VALIDATE_TRAILING,
            &mut e,
        );
        assert_eq!(r, -22);
        assert_eq!(e.msg, Some("bytes leftover after parsing attributes"));
        let mut e = exack();
        assert_eq!(
            nla_validate(
                &b,
                0,
                (l + 3) as i64,
                35,
                Some(&POL_POOL),
                NL_VALIDATE_LIBERAL,
                &mut e
            ),
            0
        );
        // corrupt attr (field < hdr) stops the loop -> leftover warn
        let mut c = [0u8; 256];
        let cl = put_attr(&mut c, 0, 3, &[1, 0, 0, 0]);
        c[cl..cl + 2].copy_from_slice(&2u16.to_le_bytes());
        c[cl + 2..cl + 4].copy_from_slice(&3u16.to_le_bytes());
        let mut e = exack();
        assert_eq!(
            nla_validate(
                &c,
                0,
                (cl + 8) as i64,
                35,
                Some(&POL_POOL),
                NL_VALIDATE_LIBERAL,
                &mut e
            ),
            0
        );
        assert_eq!(e.msg, Some("bytes leftover after parsing attributes"));
    }

    #[test]
    fn bitfield_mask_signed_binary() {
        // BITFIELD32 {value=5, selector=7} ok; {0x100, 0x200} -> EINVAL
        let mut b = [0u8; 256];
        let bf_ok = [5u32, 7].map(|v| v.to_le_bytes()).concat();
        let l = put_attr(&mut b, 0, 16, &bf_ok);
        let mut e = exack();
        assert_eq!(
            nla_validate(
                &b,
                0,
                l as i64,
                35,
                Some(&POL_POOL),
                NL_VALIDATE_LIBERAL,
                &mut e
            ),
            0
        );
        let bf_bad = [0x100u32, 0x200].map(|v| v.to_le_bytes()).concat();
        let l = put_attr(&mut b, 0, 16, &bf_bad);
        let mut e = exack();
        assert_eq!(
            nla_validate(
                &b,
                0,
                l as i64,
                35,
                Some(&POL_POOL),
                NL_VALIDATE_LIBERAL,
                &mut e
            ),
            -22
        );
        // MASK: 0x1000 outside 0x0f0f -> "reserved bit set"
        let mut m = [0u8; 256];
        let l = put_attr(&mut m, 0, 26, &0x1000u32.to_le_bytes());
        let mut e = exack();
        let r = nla_validate(
            &m,
            0,
            l as i64,
            35,
            Some(&POL_POOL),
            NL_VALIDATE_LIBERAL,
            &mut e,
        );
        assert_eq!(r, -22);
        assert_eq!(e.msg, Some("reserved bit set"));
        let l = put_attr(&mut m, 0, 26, &0x0f0fu32.to_le_bytes());
        let mut e = exack();
        assert_eq!(
            nla_validate(
                &m,
                0,
                l as i64,
                35,
                Some(&POL_POOL),
                NL_VALIDATE_LIBERAL,
                &mut e
            ),
            0
        );
        // S32 RANGE [-1000,1000]
        let l = put_attr(&mut m, 0, 27, &(-500i32).to_le_bytes());
        let mut e = exack();
        assert_eq!(
            nla_validate(
                &m,
                0,
                l as i64,
                35,
                Some(&POL_POOL),
                NL_VALIDATE_LIBERAL,
                &mut e
            ),
            0
        );
        let l = put_attr(&mut m, 0, 27, &5000i32.to_le_bytes());
        let mut e = exack();
        assert_eq!(
            nla_validate(
                &m,
                0,
                l as i64,
                35,
                Some(&POL_POOL),
                NL_VALIDATE_LIBERAL,
                &mut e
            ),
            -34
        );
        // BINARY RANGE [4,40]: payload len is the value
        let mut d = [0u8; 256];
        let l = put_attr(&mut d, 0, 29, b"abcd");
        let mut e = exack();
        assert_eq!(
            nla_validate(
                &d,
                0,
                l as i64,
                35,
                Some(&POL_POOL),
                NL_VALIDATE_LIBERAL,
                &mut e
            ),
            0
        );
        let l = put_attr(&mut d, 0, 29, b"ab");
        let mut e = exack();
        let r = nla_validate(
            &d,
            0,
            l as i64,
            35,
            Some(&POL_POOL),
            NL_VALIDATE_LIBERAL,
            &mut e,
        );
        assert_eq!(r, -34);
        assert_eq!(e.msg, Some("binary attribute size out of range"));
        // UINT len rule: 8 ok, 3 -> EINVAL
        let mut u = [0u8; 256];
        let l = put_attr(&mut u, 0, 21, &0x0102_0304_0506_0708u64.to_le_bytes());
        let mut e = exack();
        assert_eq!(
            nla_validate(
                &u,
                0,
                l as i64,
                35,
                Some(&POL_POOL),
                NL_VALIDATE_LIBERAL,
                &mut e
            ),
            0
        );
        let l = put_attr(&mut u, 0, 21, &[1, 2, 3]);
        let mut e = exack();
        assert_eq!(
            nla_validate(
                &u,
                0,
                l as i64,
                35,
                Some(&POL_POOL),
                NL_VALIDATE_LIBERAL,
                &mut e
            ),
            -22
        );
    }

    #[test]
    fn strict_start_type() {
        // copy pool, set policy[0].sst = 5; type-22 attr with bad U32 len
        let mut p = POL_POOL;
        p[0] = pol(NLA_UNSPEC, 0, 0, PolU::Scalar(5));
        let mut b = [0u8; 256];
        // hand-craft: field=6 (2 payload bytes), type 22
        b[0..2].copy_from_slice(&6u16.to_le_bytes());
        b[2..4].copy_from_slice(&22u16.to_le_bytes());
        b[4..6].copy_from_slice(&[0, 0]);
        let mut e = exack();
        // sst makes types>=5 STRICT: U32 len mismatch -> EINVAL
        let r = nla_validate(&b, 0, 8, 35, Some(&p[..]), NL_VALIDATE_LIBERAL, &mut e);
        assert_eq!(r, -22);
        // plain pool: liberal warn only, then range on u32 -> ERANGE
        let mut e = exack();
        let r = nla_validate(&b, 0, 8, 35, Some(&POL_POOL), NL_VALIDATE_LIBERAL, &mut e);
        assert_eq!(r, -34);
    }

    #[test]
    fn string_helpers() {
        let mut b = [0u8; 256];
        let l = put_attr(&mut b, 0, 5, b"hello\0");
        assert!(l > 0);
        let mut dst = [0xAAu8; 16];
        let r = nla_strscpy(&mut dst, &b, 0, 4);
        assert_eq!(r, -7); // -E2BIG
        assert_eq!(&dst[..4], b"hel\0");
        let mut dst = [0xAAu8; 16];
        let r = nla_strscpy(&mut dst, &b, 0, 10);
        assert_eq!(r, 5);
        assert_eq!(&dst[..6], b"hello\0");
        let dup = nla_strdup(&b, 0).unwrap();
        assert_eq!(&dup[..], b"hello\0");
        let mut db = [0u8; 16];
        assert_eq!(nla_memcpy(&mut db, &b, 0, 3), 3);
        assert_eq!(&db[..3], b"hel");
        let cd = b"hello\0\0\0";
        assert_eq!(nla_memcmp(&b, 0, cd, 6), 0);
        assert_ne!(nla_memcmp(&b, 0, b"jello\0\0\0", 6), 0);
        // payload 6 vs size 3 -> d=3 ; vs 9 -> d=-3
        assert_eq!(nla_memcmp(&b, 0, b"x\0\0\0\0\0\0\0\0", 3), 3);
        assert_eq!(nla_memcmp(&b, 0, &[0u8; 9], 9), -3);
        assert_eq!(nla_strcmp(&b, 0, b"hello\0"), 0);
        assert_ne!(nla_strcmp(&b, 0, b"hellp\0"), 0);
        assert_ne!(nla_strcmp(&b, 0, b"hi\0"), 0);
        // trailing-NUL strip: "hi\0\0" payload compares equal to "hi"
        let mut s2 = [0u8; 64];
        let hi = [b'h', b'i', 0, 0];
        put_attr(&mut s2, 0, 5, &hi);
        assert_eq!(nla_strcmp(&s2, 0, b"hi\0"), 0);
    }

    #[test]
    fn empty_and_maxtype() {
        let mut e = exack();
        let b = [0u8; 64];
        assert_eq!(
            nla_validate(&b, 0, 0, 35, Some(&POL_POOL), NL_VALIDATE_STRICT, &mut e),
            0
        );
        let mut s = [0u8; 64];
        let l = put_attr(&mut s, 0, 5, b"x\0");
        let mut e = exack();
        assert_eq!(
            nla_validate(
                &s,
                0,
                l as i64,
                0,
                Some(&POL_POOL),
                NL_VALIDATE_LIBERAL,
                &mut e
            ),
            0
        );
        let mut e = exack();
        let r = nla_validate(
            &s,
            0,
            l as i64,
            0,
            Some(&POL_POOL),
            NL_VALIDATE_MAXTYPE,
            &mut e,
        );
        assert_eq!(r, -22);
        assert_eq!(e.msg, Some("Unknown attribute type"));
    }
}
