// Rust port of lib/zlib_inflate (inftrees.c + inffast.c + inflate.c + infutil.c).
// Verbatim-faithful state machine; IO modeled as indices into caller buffers.

pub const Z_NO_FLUSH: i32 = 0;
pub const Z_PARTIAL_FLUSH: i32 = 1;
pub const Z_PACKET_FLUSH: i32 = 2;
pub const Z_SYNC_FLUSH: i32 = 3;
pub const Z_FULL_FLUSH: i32 = 4;
pub const Z_FINISH: i32 = 5;
pub const Z_BLOCK: i32 = 6;
pub const Z_OK: i32 = 0;
pub const Z_STREAM_END: i32 = 1;
pub const Z_NEED_DICT: i32 = 2;
pub const Z_ERRNO: i32 = -1;
pub const Z_STREAM_ERROR: i32 = -2;
pub const Z_DATA_ERROR: i32 = -3;
pub const Z_MEM_ERROR: i32 = -4;
pub const Z_BUF_ERROR: i32 = -5;

pub const MAX_WBITS: i32 = 15;
pub const DEF_WBITS: i32 = MAX_WBITS;

const ENOUGH: usize = 2048;
const MAXD: usize = 592;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u8)]
pub enum Mode {
    Head = 0,
    Flags,
    Time,
    Os,
    Exlen,
    Extra,
    Name,
    Comment,
    Hcrc,
    Dictid,
    Dict,
    Type,
    Typedo,
    Stored,
    Copy,
    Table,
    Lenlens,
    Codelens,
    Len,
    Lenext,
    Dist,
    Distext,
    Match,
    Lit,
    Check,
    Length,
    Done,
    Bad,
    Mem,
    Sync,
}
// CHECK comparison in C is `state->mode < CHECK`; replicate via discriminant.
impl Mode {
    fn lt_check(self) -> bool {
        (self as u8) < Mode::Check as u8
    }
}

#[derive(Clone, Copy, Default)]
pub struct Code {
    pub op: u8,
    pub bits: u8,
    pub val: u16,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Tab {
    FixedLen,
    FixedDist,
    Dyn(usize), // base index into codes[]
}

pub struct InflateState {
    pub mode: Mode,
    pub last: u32,
    pub wrap: u32,
    pub havedict: u32,
    pub flags: u32,
    pub dmax: u32,
    pub check: u64,
    pub total: u64,
    pub wbits: u32,
    pub wsize: u32,
    pub whave: u32,
    pub write: u32,
    pub window: Box<[u8; 32768]>,
    pub hold: u64,
    pub bits: u32,
    pub length: u32,
    pub offset: u32,
    pub extra: u32,
    pub lencode: Tab,
    pub distcode: Tab,
    pub lenbits: u32,
    pub distbits: u32,
    pub ncode: u32,
    pub nlen: u32,
    pub ndist: u32,
    pub have: u32,
    pub next_idx: usize,
    pub lens: [u16; 320],
    pub work: [u16; 288],
    pub codes: [Code; ENOUGH],
}

impl InflateState {
    fn new() -> Self {
        InflateState {
            mode: Mode::Head,
            last: 0,
            wrap: 0,
            havedict: 0,
            flags: 0,
            dmax: 32768,
            check: 0,
            total: 0,
            wbits: 0,
            wsize: 0,
            whave: 0,
            write: 0,
            window: Box::new([0u8; 32768]),
            hold: 0,
            bits: 0,
            length: 0,
            offset: 0,
            extra: 0,
            lencode: Tab::Dyn(0),
            distcode: Tab::Dyn(0),
            lenbits: 0,
            distbits: 0,
            ncode: 0,
            nlen: 0,
            ndist: 0,
            have: 0,
            next_idx: 0,
            lens: [0; 320],
            work: [0; 288],
            codes: [Code::default(); ENOUGH],
        }
    }
}

type ULong = u64;

const NMAX: usize = 5552;
const BASE: u64 = 65521;

pub fn zlib_adler32(adler: ULong, buf: Option<&[u8]>) -> ULong {
    let mut s1 = adler & 0xffff;
    let mut s2 = (adler >> 16) & 0xffff;
    let b = match buf {
        None => return 1,
        Some(b) => b,
    };
    let mut i = 0usize;
    let mut len = b.len();
    while len > 0 {
        let k = len.min(NMAX);
        len -= k;
        let mut kk = k;
        while kk >= 16 {
            for j in 0..16 {
                s1 += b[i + j] as u64;
                s2 += s1;
            }
            i += 16;
            kk -= 16;
        }
        while kk > 0 {
            s1 += b[i] as u64;
            s2 += s1;
            i += 1;
            kk -= 1;
        }
        s1 %= BASE;
        s2 %= BASE;
    }
    (s2 << 16) | s1
}

pub struct ZStream {
    pub next_in: usize,
    pub avail_in: ULong,
    pub total_in: ULong,
    pub next_out: usize,
    pub avail_out: ULong,
    pub total_out: ULong,
    pub msg: Option<&'static str>,
    pub state: Option<InflateState>,
    pub data_type: i32,
    pub adler: ULong,
}

impl ZStream {
    pub fn new() -> Self {
        ZStream {
            next_in: 0,
            avail_in: 0,
            total_in: 0,
            next_out: 0,
            avail_out: 0,
            total_out: 0,
            msg: None,
            state: None,
            data_type: 0,
            adler: 0,
        }
    }
}

impl Default for ZStream {
    fn default() -> Self {
        Self::new()
    }
}

pub fn zlib_inflate_workspacesize() -> usize {
    std::mem::size_of::<InflateState>()
}

#[allow(non_snake_case)]
pub fn zlib_inflateReset(strm: &mut ZStream) -> i32 {
    let state = match strm.state.as_mut() {
        None => return Z_STREAM_ERROR,
        Some(s) => s,
    };
    strm.total_in = 0;
    strm.total_out = 0;
    state.total = 0;
    strm.msg = None;
    strm.adler = 1;
    state.mode = Mode::Head;
    state.last = 0;
    state.havedict = 0;
    state.dmax = 32768;
    state.hold = 0;
    state.bits = 0;
    state.lencode = Tab::Dyn(0);
    state.distcode = Tab::Dyn(0);
    state.next_idx = 0;
    state.wsize = 1u32 << state.wbits;
    state.write = 0;
    state.whave = 0;
    Z_OK
}

#[allow(non_snake_case)]
pub fn zlib_inflateInit2(strm: &mut ZStream, window_bits: i32) -> i32 {
    if strm.state.is_none() {
        strm.state = Some(InflateState::new());
    }
    strm.msg = None;
    let mut wb = window_bits;
    {
        let state = strm.state.as_mut().unwrap();
        if wb < 0 {
            state.wrap = 0;
            wb = -wb;
        } else {
            state.wrap = ((wb >> 4) + 1) as u32;
        }
        if !(8..=15).contains(&wb) {
            return Z_STREAM_ERROR;
        }
        state.wbits = wb as u32;
    }
    zlib_inflateReset(strm)
}

fn zlib_fixedtables(state: &mut InflateState) {
    state.lencode = Tab::FixedLen;
    state.lenbits = 9;
    state.distcode = Tab::FixedDist;
    state.distbits = 5;
}

fn zlib_updatewindow(strm: &mut ZStream, out: ULong, output: &[u8]) {
    let state = strm.state.as_mut().unwrap();
    let copy0 = out.wrapping_sub(strm.avail_out);
    let copy = copy0.min(0xffff_ffff) as u32;
    let wsize = state.wsize as usize;
    let nout = strm.next_out;
    if copy as usize >= wsize {
        let src = nout - wsize;
        state.window[..wsize].copy_from_slice(&output[src..src + wsize]);
        state.write = 0;
        state.whave = state.wsize;
    } else {
        let mut copy = copy as usize;
        let mut dist = wsize - state.write as usize;
        if dist > copy {
            dist = copy;
        }
        let src = nout - copy;
        state.window[state.write as usize..state.write as usize + dist]
            .copy_from_slice(&output[src..src + dist]);
        copy -= dist;
        if copy != 0 {
            state.window[..copy].copy_from_slice(&output[nout - copy..nout]);
            state.write = copy as u32;
            state.whave = state.wsize;
        } else {
            state.write += dist as u32;
            if state.write as usize == wsize {
                state.write = 0;
            }
            if (state.whave as usize) < wsize {
                state.whave += dist as u32;
            }
        }
    }
}

#[allow(non_snake_case)]
fn zlib_inflateSyncPacket(strm: &mut ZStream) -> i32 {
    let state = match strm.state.as_mut() {
        None => return Z_STREAM_ERROR,
        Some(s) => s,
    };
    if state.mode == Mode::Stored && state.bits == 0 {
        state.mode = Mode::Type;
        return Z_OK;
    }
    Z_DATA_ERROR
}

// ---- inftrees.c ----
const CODES_T: u8 = 0;
const LENS_T: u8 = 1;
const DISTS_T: u8 = 2;

const LBASE: [u16; 31] = [
    3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115, 131,
    163, 195, 227, 258, 0, 0,
];
const LEXT: [u16; 31] = [
    16, 16, 16, 16, 16, 16, 16, 16, 17, 17, 17, 17, 18, 18, 18, 18, 19, 19, 19, 19, 20, 20, 20, 20,
    21, 21, 21, 21, 16, 201, 196,
];
const DBASE: [u16; 32] = [
    1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537,
    2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577, 0, 0,
];
const DEXT: [u16; 32] = [
    16, 16, 16, 16, 17, 17, 18, 18, 19, 19, 20, 20, 21, 21, 22, 22, 23, 23, 24, 24, 25, 25, 26, 26,
    27, 27, 28, 28, 29, 29, 64, 64,
];

fn inflate_table(
    ty: u8,
    lens: &[u16],
    codes_count: usize,
    table: &mut usize,
    bits: &mut u32,
    work: &mut [u16; 288],
    codes: &mut [Code; ENOUGH],
) -> i32 {
    const MAXBITS: usize = 15;
    let mut count = [0u16; MAXBITS + 1];
    let mut offs = [0u16; MAXBITS + 1];
    count.fill(0);
    for s in 0..codes_count {
        count[lens[s] as usize] += 1;
    }

    let mut root = *bits as usize;
    let mut max = MAXBITS;
    while max >= 1 {
        if count[max] != 0 {
            break;
        }
        max -= 1;
    }
    if root > max {
        root = max;
    }
    if max == 0 {
        let this = Code {
            op: 64,
            bits: 1,
            val: 0,
        };
        codes[*table] = this;
        *table += 1;
        codes[*table] = this;
        *table += 1;
        *bits = 1;
        return 0;
    }
    let mut min = 1usize;
    while min < MAXBITS {
        if count[min] != 0 {
            break;
        }
        min += 1;
    }
    if root < min {
        root = min;
    }

    let mut left: i32 = 1;
    for &cl in count.iter().skip(1) {
        left <<= 1;
        left -= cl as i32;
        if left < 0 {
            return -1;
        }
    }
    if left > 0 && (ty == CODES_T || max != 1) {
        return -1;
    }

    offs[1] = 0;
    for l in 1..MAXBITS {
        offs[l + 1] = offs[l] + count[l];
    }
    for s in 0..codes_count {
        if lens[s] != 0 {
            work[offs[lens[s] as usize] as usize] = s as u16;
            offs[lens[s] as usize] += 1;
        }
    }

    let end: i32 = match ty {
        CODES_T => 19,
        LENS_T => 256,
        _ => -1,
    };

    let mut huff: u64 = 0;
    let mut sym = 0usize;
    let mut len = min;
    let mut next = *table;
    let mut curr = root;
    let mut drop: u64 = 0;
    let mut low: u64 = u64::MAX;
    let mut used: u64 = 1u64 << root;
    let mask: u64 = used - 1;

    if ty == LENS_T && (used as usize) >= ENOUGH - MAXD {
        return 1;
    }

    loop {
        let wsym = work[sym] as usize;
        let (op, val) = if (wsym as i32) < end {
            (0u8, work[sym])
        } else if (wsym as i32) > end {
            (
                match ty {
                    LENS_T => LEXT[wsym - 257] as u8,
                    _ => DEXT[wsym] as u8,
                },
                match ty {
                    LENS_T => LBASE[wsym - 257],
                    _ => DBASE[wsym],
                },
            )
        } else {
            ((32 + 64) as u8, 0)
        };
        let this = Code {
            bits: (len as u64 - drop) as u8,
            op,
            val,
        };

        let incr = 1usize << (len as u64 - drop) as usize;
        let fill0 = 1usize << curr;
        let mut fill = fill0;
        loop {
            fill -= incr;
            codes[next + (((huff >> drop) as usize) + fill)] = this;
            if fill == 0 {
                break;
            }
        }

        // backwards increment huff
        let mut incr2 = 1usize << (len - 1);
        while huff as usize & incr2 != 0 {
            incr2 >>= 1;
        }
        if incr2 != 0 {
            huff = ((huff as usize & (incr2 - 1)) + incr2) as u64;
        } else {
            huff = 0;
        }

        sym += 1;
        count[len] -= 1;
        if count[len] == 0 {
            if len == max {
                break;
            }
            len = lens[work[sym] as usize] as usize;
        }

        if len > root && (huff & mask) != low {
            if drop == 0 {
                drop = root as u64;
            }
            next += fill0; // C: next += min  (min == 1 << curr, the old curr)
            curr = len - drop as usize;
            let mut left2 = (1i64) << curr;
            while curr + (drop as usize) < max {
                left2 -= count[curr + drop as usize] as i64;
                if left2 <= 0 {
                    break;
                }
                curr += 1;
                left2 <<= 1;
            }
            used += 1u64 << curr;
            if ty == LENS_T && (used as usize) >= ENOUGH - MAXD {
                return 1;
            }
            low = huff & mask;
            codes[*table + (low as usize)] = Code {
                op: curr as u8,
                bits: root as u8,
                val: (next - *table) as u16,
            };
        }
    }

    // fill rest with invalid markers
    let mut this = Code {
        op: 64,
        bits: (len as u64 - drop) as u8,
        val: 0,
    };
    while huff != 0 {
        if drop != 0 && (huff & mask) != low {
            drop = 0;
            len = root;
            next = *table;
            this.bits = len as u8;
        }
        codes[next + (huff >> drop) as usize] = this;
        let mut incr2 = 1usize << (len - 1);
        while huff as usize & incr2 != 0 {
            incr2 >>= 1;
        }
        if incr2 != 0 {
            huff = ((huff as usize & (incr2 - 1)) + incr2) as u64;
        } else {
            huff = 0;
        }
    }

    *table += used as usize;
    *bits = root as u32;
    0
}

// ---- inffast.c ----
// Positions are indices into caller input/output buffers. Table lookups go
// through Tab (fixed statics or the dynamic codes arena).
fn tab_get(state: &InflateState, t: Tab, idx: usize) -> Code {
    match t {
        Tab::FixedLen => crate::fixedtables::LENFIX[idx],
        Tab::FixedDist => crate::fixedtables::DISTFIX[idx],
        Tab::Dyn(base) => state.codes[base + idx],
    }
}

fn inflate_fast(strm: &mut ZStream, start: u32, input: &[u8], output: &mut [u8]) {
    let state = strm.state.as_mut().unwrap();
    let mut i = strm.next_in;
    let last = i + (strm.avail_in as usize - 5);
    let mut o = strm.next_out;
    let beg = o - (start as usize - strm.avail_out as usize);
    let end = o + (strm.avail_out as usize - 257);
    let wsize = state.wsize as usize;
    let whave = state.whave as usize;
    let write = state.write as usize;
    let mut hold = state.hold;
    let mut bits = state.bits;
    let lmask = (1u32 << state.lenbits) - 1;
    let dmask = (1u32 << state.distbits) - 1;
    let ltab = state.lencode;
    let dtab = state.distcode;

    macro_rules! epilogue {
        () => {{
            let len = (bits >> 3) as usize;
            i -= len;
            bits -= (len as u32) << 3;
            hold &= (1u64 << bits) - 1;
            strm.next_in = i;
            strm.next_out = o;
            strm.avail_in = (5i64 + (last as i64 - i as i64)) as u64;
            strm.avail_out = (257i64 + (end as i64 - o as i64)) as u64;
            state.hold = hold;
            state.bits = bits;
            state.whave = whave as u32;
            state.write = write as u32;
            return;
        }};
    }

    // do { ... } while (in < last && out < end);
    while i < last && o < end {
        if bits < 15 {
            hold += (input[i] as u64) << bits;
            i += 1;
            bits += 8;
            hold += (input[i] as u64) << bits;
            i += 1;
            bits += 8;
        }
        let mut this = tab_get(state, ltab, (hold & lmask as u64) as usize);
        // dolen:
        'dolen: loop {
            let op0 = this.bits as u32;
            hold >>= op0;
            bits -= op0;
            let mut op = this.op as u32;
            if op == 0 {
                output[o] = this.val as u8;
                o += 1;
                break; // next do-while iteration
            } else if op & 16 != 0 {
                let mut len = this.val as u32;
                op &= 15;
                if op != 0 {
                    if bits < op {
                        hold += (input[i] as u64) << bits;
                        i += 1;
                        bits += 8;
                    }
                    len += (hold & ((1u64 << op) - 1)) as u32;
                    hold >>= op;
                    bits -= op;
                }
                if bits < 15 {
                    hold += (input[i] as u64) << bits;
                    i += 1;
                    bits += 8;
                    hold += (input[i] as u64) << bits;
                    i += 1;
                    bits += 8;
                }
                this = tab_get(state, dtab, (hold & dmask as u64) as usize);
                // dodist:
                loop {
                    let op0 = this.bits as u32;
                    hold >>= op0;
                    bits -= op0;
                    op = this.op as u32;
                    if op & 16 != 0 {
                        let mut dist = this.val as u32;
                        op &= 15;
                        if bits < op {
                            hold += (input[i] as u64) << bits;
                            i += 1;
                            bits += 8;
                            if bits < op {
                                hold += (input[i] as u64) << bits;
                                i += 1;
                                bits += 8;
                            }
                        }
                        dist += (hold & ((1u64 << op) - 1)) as u32;
                        hold >>= op;
                        bits -= op;
                        let maxd_out = (o - beg) as u32;
                        if (dist as usize) > maxd_out as usize {
                            // copy from window
                            let mut opw = dist - maxd_out; // distance back in window
                            if opw as usize > whave {
                                state.mode = Mode::Bad;
                                strm.msg = Some("invalid distance too far back");
                                epilogue!();
                            }
                            // determine window source; `from` is either a window
                            // index or a flag meaning "output history"
                            // C structure: each branch copies some bytes, adjusts
                            // len, possibly sets from=out-dist, then shared tail.
                            // We model `from` as an enum resolved at copy time.
                            #[derive(Clone, Copy)]
                            enum Src {
                                Win(usize),
                                Out(usize),
                            }
                            let mut from: Src;
                            if write == 0 {
                                from = Src::Win(wsize - opw as usize);
                                if (opw as usize) < len as usize {
                                    let mut c = opw as usize;
                                    let mut f = match from {
                                        Src::Win(x) => x,
                                        _ => 0,
                                    };
                                    len -= opw;
                                    while c > 0 {
                                        output[o] = state.window[f];
                                        o += 1;
                                        f += 1;
                                        c -= 1;
                                    }
                                    from = Src::Out(o - dist as usize);
                                }
                            } else if write < opw as usize {
                                from = Src::Win(wsize + write - opw as usize);
                                opw -= write as u32;
                                if (opw as usize) < len as usize {
                                    let mut c = opw as usize;
                                    let mut f = match from {
                                        Src::Win(x) => x,
                                        _ => 0,
                                    };
                                    len -= opw;
                                    while c > 0 {
                                        output[o] = state.window[f];
                                        o += 1;
                                        f += 1;
                                        c -= 1;
                                    }
                                    from = Src::Win(0);
                                    if write < len as usize {
                                        let mut c2 = write;
                                        let mut f2 = 0usize;
                                        len -= write as u32;
                                        while c2 > 0 {
                                            output[o] = state.window[f2];
                                            o += 1;
                                            f2 += 1;
                                            c2 -= 1;
                                        }
                                        from = Src::Out(o - dist as usize);
                                    }
                                }
                            } else {
                                from = Src::Win(write - opw as usize);
                                if (opw as usize) < len as usize {
                                    let mut c = opw as usize;
                                    let mut f = match from {
                                        Src::Win(x) => x,
                                        _ => 0,
                                    };
                                    len -= opw;
                                    while c > 0 {
                                        output[o] = state.window[f];
                                        o += 1;
                                        f += 1;
                                        c -= 1;
                                    }
                                    from = Src::Out(o - dist as usize);
                                }
                            }
                            // shared tail: copy remaining len bytes from `from`
                            {
                                let mut f = match from {
                                    Src::Win(x) => x,
                                    Src::Out(x) => x,
                                };
                                let is_win = matches!(from, Src::Win(_));
                                let mut c = len as usize;
                                while c > 0 {
                                    let b = if is_win { state.window[f] } else { output[f] };
                                    output[o] = b;
                                    o += 1;
                                    f += 1;
                                    c -= 1;
                                }
                            }
                        } else {
                            // direct copy from output history (byte loop == u16 path)
                            let mut f = o - dist as usize;
                            let mut c = len as usize;
                            while c > 0 {
                                output[o] = output[f];
                                o += 1;
                                f += 1;
                                c -= 1;
                            }
                        }
                        break 'dolen; // match copy complete -> next do-while iteration
                    } else if (op & 64) == 0 {
                        this = tab_get(
                            state,
                            dtab,
                            (this.val as usize) + ((hold & ((1u64 << op) - 1)) as usize),
                        );
                        continue;
                    } else {
                        state.mode = Mode::Bad;
                        strm.msg = Some("invalid distance code");
                        epilogue!();
                    }
                }
            } else if (op & 64) == 0 {
                this = tab_get(
                    state,
                    ltab,
                    (this.val as usize) + ((hold & ((1u64 << op) - 1)) as usize),
                );
                continue;
            } else if op & 32 != 0 {
                state.mode = Mode::Type;
                epilogue!();
            } else {
                state.mode = Mode::Bad;
                strm.msg = Some("invalid literal/length code");
                epilogue!();
            }
        }
    }
    epilogue!();
}

// ---- inflate.c ----

fn reverse32(q: u64) -> u64 {
    ((q >> 24) & 0xff) + ((q >> 8) & 0xff00) + ((q & 0xff00) << 8) + ((q & 0xff) << 24)
}

const ORDER: [usize; 19] = [
    16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15,
];

#[allow(non_snake_case)]
pub fn zlib_inflateEnd(strm: &mut ZStream) -> i32 {
    if strm.state.is_none() {
        return Z_STREAM_ERROR;
    }
    Z_OK
}

// strm + caller buffers; mirrors zlib_inflate(strm, flush)
pub fn zlib_inflate(strm: &mut ZStream, flush: i32, input: &[u8], output: &mut [u8]) -> i32 {
    // C: strm == NULL || strm->state == NULL || (next_in == NULL && avail_in != 0)
    // -> Z_STREAM_ERROR. Index model has no NULL next_in; state check only.
    if strm.state.is_none() {
        return Z_STREAM_ERROR;
    }

    // if (state->mode == TYPE) state->mode = TYPEDO;  /* skip check */
    if strm.state.as_ref().unwrap().mode == Mode::Type {
        strm.state.as_mut().unwrap().mode = Mode::Typedo;
    }

    // LOAD
    let state = strm.state.as_mut().unwrap();
    let mut put = strm.next_out;
    let mut left = strm.avail_out as u32;
    let mut next = strm.next_in;
    let mut have = strm.avail_in as u32;
    let mut hold = state.hold;
    let mut bits = state.bits;
    let in0 = have;
    let mut out_cur = left; // C `out`: entry avail_out; CHECK reassigns to left
    let out0 = left;
    let mut ret = Z_OK;

    macro_rules! restore {
        () => {{
            strm.next_out = put;
            strm.avail_out = left as u64;
            strm.next_in = next;
            strm.avail_in = have as u64;
            strm.state.as_mut().unwrap().hold = hold;
            strm.state.as_mut().unwrap().bits = bits;
        }};
    }
    macro_rules! load {
        () => {{
            put = strm.next_out;
            left = strm.avail_out as u32;
            next = strm.next_in;
            have = strm.avail_in as u32;
            hold = strm.state.as_ref().unwrap().hold;
            bits = strm.state.as_ref().unwrap().bits;
        }};
    }
    macro_rules! initbits {
        () => {{
            hold = 0;
            bits = 0;
        }};
    }
    macro_rules! pullbyte {
        ($l:lifetime) => {{
            if have == 0 {
                break $l;
            }
            have -= 1;
            hold += (input[next] as u64) << bits;
            next += 1;
            bits += 8;
        }};
    }
    macro_rules! needbits {
        ($n:expr, $l:lifetime) => {{
            while bits < ($n as u32) {
                pullbyte!($l);
            }
        }};
    }
    macro_rules! bitsn {
        ($n:expr) => {{
            (hold & ((1u64 << ($n as u32)) - 1)) as u32
        }};
    }
    macro_rules! dropbits {
        ($n:expr) => {{
            hold >>= ($n as u32);
            bits -= ($n as u32);
        }};
    }
    macro_rules! bytebits {
        () => {{
            hold >>= bits & 7;
            bits -= bits & 7;
        }};
    }

    'sm: loop {
        let mode = strm.state.as_ref().unwrap().mode;
        // case TYPE: Z_BLOCK check then fallthrough to TYPEDO
        let eff_mode = if mode == Mode::Type {
            if flush == Z_BLOCK {
                break 'sm;
            }
            Mode::Typedo
        } else {
            mode
        };
        match eff_mode {
            Mode::Head => {
                let st = strm.state.as_mut().unwrap();
                if st.wrap == 0 {
                    st.mode = Mode::Typedo;
                    continue 'sm;
                }
                needbits!(16, 'sm);
                if !(((bitsn!(8) as u64) << 8) + (hold >> 8)).is_multiple_of(31) {
                    strm.msg = Some("incorrect header check");
                    strm.state.as_mut().unwrap().mode = Mode::Bad;
                    continue 'sm;
                }
                if bitsn!(4) != 8 {
                    strm.msg = Some("unknown compression method");
                    strm.state.as_mut().unwrap().mode = Mode::Bad;
                    continue 'sm;
                }
                dropbits!(4);
                let len = bitsn!(4) + 8;
                if len > strm.state.as_ref().unwrap().wbits {
                    strm.msg = Some("invalid window size");
                    strm.state.as_mut().unwrap().mode = Mode::Bad;
                    continue 'sm;
                }
                let st = strm.state.as_mut().unwrap();
                st.dmax = 1u32 << len;
                {
                    let a = zlib_adler32(0, None);
                    strm.adler = a;
                    st.check = a;
                }
                st.mode = if hold & 0x200 != 0 {
                    Mode::Dictid
                } else {
                    Mode::Type
                };
                initbits!();
                continue 'sm;
            }
            Mode::Dictid => {
                needbits!(32, 'sm);
                let st = strm.state.as_mut().unwrap();
                {
                    let a = reverse32(hold);
                    strm.adler = a;
                    st.check = a;
                }
                initbits!();
                st.mode = Mode::Dict;
                // fallthrough to DICT
                let st = strm.state.as_mut().unwrap();
                if st.havedict == 0 {
                    restore!();
                    return Z_NEED_DICT;
                }
                {
                    let a = zlib_adler32(0, None);
                    strm.adler = a;
                    st.check = a;
                }
                st.mode = Mode::Type;
                // fallthrough to TYPE->TYPEDO handling next iteration
                continue 'sm;
            }
            Mode::Dict => {
                let st = strm.state.as_mut().unwrap();
                if st.havedict == 0 {
                    restore!();
                    return Z_NEED_DICT;
                }
                {
                    let a = zlib_adler32(0, None);
                    strm.adler = a;
                    st.check = a;
                }
                st.mode = Mode::Type;
                continue 'sm;
            }
            Mode::Typedo => {
                let st = strm.state.as_mut().unwrap();
                if st.last != 0 {
                    bytebits!();
                    st.mode = Mode::Check;
                    continue 'sm;
                }
                needbits!(3, 'sm);
                st.last = bitsn!(1);
                dropbits!(1);
                match bitsn!(2) {
                    0 => st.mode = Mode::Stored,
                    1 => {
                        zlib_fixedtables(st);
                        st.mode = Mode::Len;
                    }
                    2 => st.mode = Mode::Table,
                    _ => {
                        strm.msg = Some("invalid block type");
                        st.mode = Mode::Bad;
                    }
                }
                dropbits!(2);
                continue 'sm;
            }
            Mode::Stored => {
                bytebits!();
                needbits!(32, 'sm);
                if (hold & 0xffff) != ((hold >> 16) ^ 0xffff) {
                    strm.msg = Some("invalid stored block lengths");
                    strm.state.as_mut().unwrap().mode = Mode::Bad;
                    continue 'sm;
                }
                strm.state.as_mut().unwrap().length = (hold & 0xffff) as u32;
                initbits!();
                strm.state.as_mut().unwrap().mode = Mode::Copy;
                continue 'sm;
            }
            Mode::Copy => {
                let copy0 = strm.state.as_ref().unwrap().length;
                if copy0 != 0 {
                    let mut copy = copy0;
                    if copy > have {
                        copy = have;
                    }
                    if copy > left {
                        copy = left;
                    }
                    if copy == 0 {
                        break 'sm;
                    }
                    let n = copy as usize;
                    output[put..put + n].copy_from_slice(&input[next..next + n]);
                    have -= copy;
                    next += n;
                    left -= copy;
                    put += n;
                    strm.state.as_mut().unwrap().length -= copy;
                    continue 'sm;
                }
                strm.state.as_mut().unwrap().mode = Mode::Type;
                continue 'sm;
            }
            Mode::Table => {
                needbits!(14, 'sm);
                let st = strm.state.as_mut().unwrap();
                st.nlen = bitsn!(5) + 257;
                dropbits!(5);
                st.ndist = bitsn!(5) + 1;
                dropbits!(5);
                st.ncode = bitsn!(4) + 4;
                dropbits!(4);
                if st.nlen > 286 || st.ndist > 30 {
                    strm.msg = Some("too many length or distance symbols");
                    st.mode = Mode::Bad;
                    continue 'sm;
                }
                st.have = 0;
                st.mode = Mode::Lenlens;
                continue 'sm;
            }
            Mode::Lenlens => {
                loop {
                    if strm.state.as_ref().unwrap().have >= strm.state.as_ref().unwrap().ncode {
                        break;
                    }
                    needbits!(3, 'sm);
                    let st = strm.state.as_mut().unwrap();
                    let h = st.have as usize;
                    st.lens[ORDER[h]] = bitsn!(3) as u16;
                    st.have += 1;
                    dropbits!(3);
                }
                {
                    let st = strm.state.as_mut().unwrap();
                    while st.have < 19 {
                        st.lens[ORDER[st.have as usize]] = 0;
                        st.have += 1;
                    }
                    st.next_idx = 0;
                    st.lencode = Tab::Dyn(0);
                    st.lenbits = 7;
                }
                let ret2 = {
                    let st = strm.state.as_mut().unwrap();
                    // inflate_table reads lens[] while writing work[]/codes[] —
                    // disjoint fields, safe to borrow together.
                    let codes_ptr = &mut st.codes;
                    let work_ptr = &mut st.work;
                    let next_ptr = &mut st.next_idx;
                    let bits_ptr = &mut st.lenbits;
                    let lens_ref: &[u16] = &st.lens;
                    inflate_table(
                        CODES_T, lens_ref, 19, next_ptr, bits_ptr, work_ptr, codes_ptr,
                    )
                };
                if ret2 != 0 {
                    strm.msg = Some("invalid code lengths set");
                    strm.state.as_mut().unwrap().mode = Mode::Bad;
                    continue 'sm;
                }
                {
                    let st = strm.state.as_mut().unwrap();
                    st.have = 0;
                    st.mode = Mode::Codelens;
                }
                continue 'sm;
            }
            Mode::Codelens => {
                // while have < nlen+ndist { decode one length symbol }
                loop {
                    let (hn, nd) = {
                        let st = strm.state.as_ref().unwrap();
                        (st.have, st.nlen + st.ndist)
                    };
                    if hn >= nd {
                        break;
                    }
                    // decode this = lencode[BITS(lenbits)] with sub-table chase
                    let mut this;
                    loop {
                        let (lt, lb) = {
                            let st = strm.state.as_ref().unwrap();
                            (st.lencode, st.lenbits)
                        };
                        this = tab_get(
                            strm.state.as_ref().unwrap(),
                            lt,
                            (hold & ((1u64 << lb) - 1)) as usize,
                        );
                        if (this.bits as u32) <= bits {
                            break;
                        }
                        pullbyte!('sm);
                    }
                    if this.val < 16 {
                        needbits!(this.bits as u32, 'sm);
                        dropbits!(this.bits as u32);
                        let st = strm.state.as_mut().unwrap();
                        st.lens[st.have as usize] = this.val;
                        st.have += 1;
                    } else {
                        let (copy, lenv);
                        if this.val == 16 {
                            needbits!((this.bits + 2) as u32, 'sm);
                            dropbits!(this.bits as u32);
                            if strm.state.as_ref().unwrap().have == 0 {
                                strm.msg = Some("invalid bit length repeat");
                                strm.state.as_mut().unwrap().mode = Mode::Bad;
                                break;
                            }
                            let st = strm.state.as_ref().unwrap();
                            lenv = st.lens[st.have as usize - 1];
                            copy = 3 + bitsn!(2);
                            dropbits!(2);
                        } else if this.val == 17 {
                            needbits!((this.bits + 3) as u32, 'sm);
                            dropbits!(this.bits as u32);
                            lenv = 0;
                            copy = 3 + bitsn!(3);
                            dropbits!(3);
                        } else {
                            needbits!((this.bits + 7) as u32, 'sm);
                            dropbits!(this.bits as u32);
                            lenv = 0;
                            copy = 11 + bitsn!(7);
                            dropbits!(7);
                        }
                        let st = strm.state.as_ref().unwrap();
                        if (st.have + copy) > st.nlen + st.ndist {
                            strm.msg = Some("invalid bit length repeat");
                            strm.state.as_mut().unwrap().mode = Mode::Bad;
                            break;
                        }
                        let st = strm.state.as_mut().unwrap();
                        for _ in 0..copy {
                            st.lens[st.have as usize] = lenv;
                            st.have += 1;
                        }
                    }
                }
                if strm.state.as_ref().unwrap().mode == Mode::Bad {
                    continue 'sm;
                }
                // build code tables
                {
                    let st = strm.state.as_mut().unwrap();
                    st.next_idx = 0;
                    st.lencode = Tab::Dyn(0);
                    st.lenbits = 9;
                }
                let nlen_v;
                let ret2 = {
                    let st = strm.state.as_mut().unwrap();
                    nlen_v = st.nlen as usize;
                    inflate_table(
                        LENS_T,
                        &st.lens[..],
                        st.nlen as usize,
                        &mut st.next_idx,
                        &mut st.lenbits,
                        &mut st.work,
                        &mut st.codes,
                    )
                };
                if ret2 != 0 {
                    strm.msg = Some("invalid literal/lengths set");
                    strm.state.as_mut().unwrap().mode = Mode::Bad;
                    continue 'sm;
                }
                let ret3;
                {
                    let st = strm.state.as_mut().unwrap();
                    st.distcode = Tab::Dyn(st.next_idx);
                    st.distbits = 6;
                    ret3 = inflate_table(
                        DISTS_T,
                        &st.lens[nlen_v..],
                        st.ndist as usize,
                        &mut st.next_idx,
                        &mut st.distbits,
                        &mut st.work,
                        &mut st.codes,
                    );
                }
                if ret3 != 0 {
                    strm.msg = Some("invalid distances set");
                    strm.state.as_mut().unwrap().mode = Mode::Bad;
                    continue 'sm;
                }
                strm.state.as_mut().unwrap().mode = Mode::Len;
                continue 'sm;
            }
            Mode::Len => {
                if have >= 6 && left >= 258 {
                    restore!();
                    inflate_fast(strm, out0, input, output);
                    load!();
                    continue 'sm;
                }
                let mut this;
                loop {
                    let (lt, lb) = {
                        let st = strm.state.as_ref().unwrap();
                        (st.lencode, st.lenbits)
                    };
                    this = tab_get(
                        strm.state.as_ref().unwrap(),
                        lt,
                        (hold & ((1u64 << lb) - 1)) as usize,
                    );
                    if (this.bits as u32) <= bits {
                        break;
                    }
                    pullbyte!('sm);
                }
                if this.op != 0 && (this.op & 0xf0) == 0 {
                    let last_ent = this;
                    loop {
                        let lt = strm.state.as_ref().unwrap().lencode;
                        let idx = (last_ent.val as usize)
                            + (((hold & ((1u64 << (last_ent.bits + last_ent.op)) - 1))
                                >> last_ent.bits) as usize);
                        this = tab_get(strm.state.as_ref().unwrap(), lt, idx);
                        if ((last_ent.bits + this.bits) as u32) <= bits {
                            break;
                        }
                        pullbyte!('sm);
                    }
                    dropbits!(last_ent.bits as u32);
                }
                dropbits!(this.bits as u32);
                strm.state.as_mut().unwrap().length = this.val as u32;
                if (this.op as i32) == 0 {
                    strm.state.as_mut().unwrap().mode = Mode::Lit;
                    continue 'sm;
                }
                if this.op & 32 != 0 {
                    strm.state.as_mut().unwrap().mode = Mode::Type;
                    continue 'sm;
                }
                if this.op & 64 != 0 {
                    strm.msg = Some("invalid literal/length code");
                    strm.state.as_mut().unwrap().mode = Mode::Bad;
                    continue 'sm;
                }
                strm.state.as_mut().unwrap().extra = (this.op & 15) as u32;
                strm.state.as_mut().unwrap().mode = Mode::Lenext;
                continue 'sm;
            }
            Mode::Lenext => {
                let ex = strm.state.as_ref().unwrap().extra;
                if ex != 0 {
                    needbits!(ex, 'sm);
                    let st = strm.state.as_mut().unwrap();
                    st.length += bitsn!(ex);
                    dropbits!(ex);
                }
                strm.state.as_mut().unwrap().mode = Mode::Dist;
                continue 'sm;
            }
            Mode::Dist => {
                let mut this;
                loop {
                    let (dt, db) = {
                        let st = strm.state.as_ref().unwrap();
                        (st.distcode, st.distbits)
                    };
                    this = tab_get(
                        strm.state.as_ref().unwrap(),
                        dt,
                        (hold & ((1u64 << db) - 1)) as usize,
                    );
                    if (this.bits as u32) <= bits {
                        break;
                    }
                    pullbyte!('sm);
                }
                if (this.op & 0xf0) == 0 {
                    let last_ent = this;
                    loop {
                        let dt = strm.state.as_ref().unwrap().distcode;
                        let idx = (last_ent.val as usize)
                            + (((hold & ((1u64 << (last_ent.bits + last_ent.op)) - 1))
                                >> last_ent.bits) as usize);
                        this = tab_get(strm.state.as_ref().unwrap(), dt, idx);
                        if ((last_ent.bits + this.bits) as u32) <= bits {
                            break;
                        }
                        pullbyte!('sm);
                    }
                    dropbits!(last_ent.bits as u32);
                }
                dropbits!(this.bits as u32);
                if this.op & 64 != 0 {
                    strm.msg = Some("invalid distance code");
                    strm.state.as_mut().unwrap().mode = Mode::Bad;
                    continue 'sm;
                }
                let st = strm.state.as_mut().unwrap();
                st.offset = this.val as u32;
                st.extra = (this.op & 15) as u32;
                st.mode = Mode::Distext;
                continue 'sm;
            }
            Mode::Distext => {
                let ex = strm.state.as_ref().unwrap().extra;
                if ex != 0 {
                    needbits!(ex, 'sm);
                    let st = strm.state.as_mut().unwrap();
                    st.offset += bitsn!(ex);
                    dropbits!(ex);
                }
                let st = strm.state.as_ref().unwrap();
                if (st.offset as u64) > (st.whave as u64 + (out_cur - left) as u64) {
                    strm.msg = Some("invalid distance too far back");
                    strm.state.as_mut().unwrap().mode = Mode::Bad;
                    continue 'sm;
                }
                strm.state.as_mut().unwrap().mode = Mode::Match;
                continue 'sm;
            }
            Mode::Match => {
                if left == 0 {
                    break 'sm;
                }
                let mut copy = out_cur - left; // produced this call (C: out - left)
                let (offset, length0) = {
                    let st = strm.state.as_ref().unwrap();
                    (st.offset, st.length)
                };
                // from: window index or output index
                enum Src2 {
                    Win(usize),
                    Out(usize),
                }
                let from: Src2;
                if offset > copy {
                    copy = offset - copy;
                    let st = strm.state.as_ref().unwrap();
                    if copy > st.write {
                        copy -= st.write;
                        from = Src2::Win((st.wsize as usize) - copy as usize);
                    } else {
                        from = Src2::Win((st.write as usize) - copy as usize);
                    }
                    if copy > st.length {
                        copy = st.length;
                    }
                } else {
                    from = Src2::Out(put - offset as usize);
                    copy = length0;
                }
                if copy > left {
                    copy = left;
                }
                left -= copy;
                {
                    let st = strm.state.as_mut().unwrap();
                    st.length -= copy;
                }
                let mut c = copy as usize;
                match from {
                    Src2::Win(mut f) => {
                        while c > 0 {
                            let b = strm.state.as_ref().unwrap().window[f];
                            output[put] = b;
                            put += 1;
                            f += 1;
                            c -= 1;
                        }
                    }
                    Src2::Out(mut f) => {
                        while c > 0 {
                            let b = output[f];
                            output[put] = b;
                            put += 1;
                            f += 1;
                            c -= 1;
                        }
                    }
                }
                if strm.state.as_ref().unwrap().length == 0 {
                    strm.state.as_mut().unwrap().mode = Mode::Len;
                }
                continue 'sm;
            }
            Mode::Lit => {
                if left == 0 {
                    break 'sm;
                }
                let b = strm.state.as_ref().unwrap().length as u8;
                output[put] = b;
                put += 1;
                left -= 1;
                strm.state.as_mut().unwrap().mode = Mode::Len;
                continue 'sm;
            }
            Mode::Check => {
                let wrap = strm.state.as_ref().unwrap().wrap;
                if wrap != 0 {
                    needbits!(32, 'sm);
                    // out -= left; total_out += out; adler; out = left
                    out_cur -= left;
                    let produced_chk = out_cur as u64;
                    strm.total_out += produced_chk;
                    strm.state.as_mut().unwrap().total += produced_chk;
                    if produced_chk != 0 {
                        let st = strm.state.as_ref().unwrap();
                        let start_idx = put - produced_chk as usize;
                        let ad = zlib_adler32(st.check, Some(&output[start_idx..put]));
                        strm.adler = ad;
                        strm.state.as_mut().unwrap().check = ad;
                    }
                    out_cur = left;
                    if reverse32(hold) != strm.state.as_ref().unwrap().check {
                        strm.msg = Some("incorrect data check");
                        strm.state.as_mut().unwrap().mode = Mode::Bad;
                        continue 'sm;
                    }
                    initbits!();
                }
                strm.state.as_mut().unwrap().mode = Mode::Done;
                continue 'sm;
            }
            Mode::Done => {
                ret = Z_STREAM_END;
                break 'sm;
            }
            Mode::Bad => {
                ret = Z_DATA_ERROR;
                break 'sm;
            }
            Mode::Mem => {
                return Z_MEM_ERROR;
            }
            _ => {
                return Z_STREAM_ERROR;
            }
        }
    }

    // inf_leave
    restore!();
    let need_update = {
        let st = strm.state.as_ref().unwrap();
        st.wsize != 0 || (st.mode.lt_check() && out_cur as u64 != strm.avail_out)
    };
    if need_update {
        zlib_updatewindow(strm, out_cur as u64, output);
    }
    let consumed = (in0 as u64).wrapping_sub(strm.avail_in) as u32;
    let produced = (out_cur as u64).wrapping_sub(strm.avail_out) as u32;
    strm.total_in += consumed as u64;
    strm.total_out += produced as u64;
    strm.state.as_mut().unwrap().total += produced as u64;
    let wrap_now = strm.state.as_ref().unwrap().wrap;
    if wrap_now != 0 && produced != 0 {
        let st = strm.state.as_ref().unwrap();
        let start_idx = strm.next_out - produced as usize;
        let ad = zlib_adler32(st.check, Some(&output[start_idx..strm.next_out]));
        strm.adler = ad;
        strm.state.as_mut().unwrap().check = ad;
    }
    strm.data_type = {
        let st = strm.state.as_ref().unwrap();
        (st.bits + if st.last != 0 { 64 } else { 0 } + if st.mode == Mode::Type { 128 } else { 0 })
            as i32
    };
    if flush == Z_PACKET_FLUSH && ret == Z_OK && strm.avail_out != 0 && strm.avail_in == 0 {
        return zlib_inflateSyncPacket(strm);
    }
    if ((consumed == 0 && produced == 0) || flush == Z_FINISH) && ret == Z_OK {
        ret = Z_BUF_ERROR;
    }
    ret
}

#[allow(non_snake_case)]
pub fn zlib_inflateIncomp(z: &mut ZStream, input: &[u8], _output: &mut [u8]) -> i32 {
    let mode_ok = matches!(
        z.state.as_ref().map(|s| s.mode),
        Some(Mode::Type) | Some(Mode::Head)
    );
    if !mode_ok {
        return Z_DATA_ERROR;
    }
    let saved_no = z.next_out;
    let saved_ao = z.avail_out;
    z.avail_out = 0;
    z.next_out = z.next_in + z.avail_in as usize;
    zlib_updatewindow(z, z.avail_in, input);
    z.avail_out = saved_ao;
    z.next_out = saved_no;
    let check_in = &input[z.next_in..z.next_in + z.avail_in as usize];
    let ad = {
        let st = z.state.as_ref().unwrap();
        zlib_adler32(st.check, Some(check_in))
    };
    z.adler = ad;
    z.state.as_mut().unwrap().check = ad;
    z.total_out += z.avail_in;
    z.total_in += z.avail_in;
    z.next_in += z.avail_in as usize;
    z.state.as_mut().unwrap().total += z.avail_in;
    z.avail_in = 0;
    Z_OK
}

// ---- infutil.c ----
pub fn zlib_inflate_blob(dst: &mut [u8], src: &[u8]) -> i32 {
    // kernel: init2(-MAX_WBITS) raw deflate, Z_FINISH one-shot.
    // returns produced length or -EINVAL(-22)/-ENOMEM(-12).
    let mut strm = ZStream::new();
    strm.state = Some(InflateState::new());
    let rc = zlib_inflateInit2(&mut strm, -MAX_WBITS);
    if rc != Z_OK {
        return -22;
    }
    strm.next_in = 0;
    strm.avail_in = src.len() as u64;
    strm.next_out = 0;
    strm.avail_out = dst.len() as u64;
    let rc = zlib_inflate(&mut strm, Z_FINISH, src, dst);
    let result = if rc == Z_STREAM_END {
        (dst.len() as u64 - strm.avail_out) as i32
    } else {
        -22
    };
    zlib_inflateEnd(&mut strm);
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    const RAWV: &[u8] = &[
        213, 204, 225, 17, 64, 48, 12, 6, 208, 85, 190, 5, 24, 192, 24, 54, 40, 82, 74, 52, 52, 41,
        173, 233, 221, 217, 194, 239, 119, 247, 250, 172, 150, 11, 54, 74, 145, 24, 28, 134, 38,
        68, 207, 206, 8, 74, 236, 141, 212, 112, 184, 202, 226, 166, 14, 182, 16, 206, 28, 198, 13,
        67, 146, 59, 194, 75, 193, 154, 247, 67, 33, 23, 165, 143, 217, 61, 21, 147, 204, 45, 250,
        223, 197, 47,
    ];
    const PLAIN: &[u8] = b"Rustux kernel lib-inflate selftest payload: the quick brown fox jumps over the lazy dog. Rustux kernel lib-inflate selftest payload: the quick brown fox jumps over the lazy dog. Rustux kernel lib-inflate selftest payload: the quick brown fox jumps over the lazy dog. ";
    const ZLIBV: &[u8] = &[
        120, 156, 213, 204, 225, 17, 64, 48, 12, 6, 208, 85, 190, 5, 24, 192, 24, 54, 40, 82, 74,
        52, 52, 41, 173, 233, 221, 217, 194, 239, 119, 247, 250, 172, 150, 11, 54, 74, 145, 24, 28,
        134, 38, 68, 207, 206, 8, 74, 236, 141, 212, 112, 184, 202, 226, 166, 14, 182, 16, 206, 28,
        198, 13, 67, 146, 59, 194, 75, 193, 154, 247, 67, 33, 23, 165, 143, 217, 61, 21, 147, 204,
        45, 250, 223, 197, 47, 251, 94, 98, 137,
    ];

    fn oneshot(src: &[u8], wbits: i32, out: &mut [u8]) -> (i32, ZStream) {
        let mut s = ZStream::new();
        assert_eq!(zlib_inflateInit2(&mut s, wbits), Z_OK);
        s.next_in = 0;
        s.avail_in = src.len() as u64;
        s.next_out = 0;
        s.avail_out = out.len() as u64;
        let ret = zlib_inflate(&mut s, Z_FINISH, src, out);
        (ret, s)
    }

    #[test]
    fn raw_roundtrip() {
        let mut out = vec![0u8; 8192];
        let (ret, s) = oneshot(RAWV, -15, &mut out);
        assert_eq!(ret, Z_STREAM_END);
        assert_eq!(s.total_out, 267);
        assert_eq!(&out[..267], PLAIN);
        assert_eq!(s.adler, 1); // wrap=0: check never updated
    }

    #[test]
    fn zlib_roundtrip_adler() {
        let mut out = vec![0u8; 8192];
        let (ret, s) = oneshot(ZLIBV, 15, &mut out);
        assert_eq!(ret, Z_STREAM_END);
        assert_eq!(s.total_out, 267);
        assert_eq!(&out[..267], PLAIN);
        assert_eq!(s.adler, 0xfb5e6289);
    }

    #[test]
    fn stored_block() {
        let mut st = vec![0u8; 105];
        st[..5].copy_from_slice(&[1, 100, 0, 155, 255]);
        st[5..105].fill(b'A');
        let mut out = vec![0u8; 8192];
        let (ret, s) = oneshot(&st, -15, &mut out);
        assert_eq!(ret, Z_STREAM_END);
        assert_eq!(s.total_out, 100);
        assert!(out[..100].iter().all(|&b| b == b'A'));
    }

    #[test]
    fn truncation_no_end() {
        let mut out = vec![0u8; 8192];
        let (ret, _s) = oneshot(&RAWV[..RAWV.len() / 2], -15, &mut out);
        assert!(ret == Z_OK || ret == Z_BUF_ERROR);
    }

    #[test]
    fn corruption_detected() {
        let mut bad = ZLIBV.to_vec();
        bad[80] ^= 0x01;
        let mut out = vec![0u8; 8192];
        let (ret, _s) = oneshot(&bad, 15, &mut out);
        assert!(ret == Z_DATA_ERROR || ret == Z_STREAM_END);
        if ret == Z_STREAM_END {
            assert_ne!(&out[..267], PLAIN);
        }
    }

    #[test]
    fn windowbits_validation() {
        for wb in [31, 0, 7, -1] {
            let mut s = ZStream::new();
            assert_eq!(zlib_inflateInit2(&mut s, wb), Z_STREAM_ERROR);
        }
        for wb in [8, -15] {
            let mut s = ZStream::new();
            assert_eq!(zlib_inflateInit2(&mut s, wb), Z_OK);
        }
    }

    #[test]
    fn incomp_passthrough() {
        let raw: Vec<u8> = (0..300).map(|i| (i * 37 + 11) as u8).collect();
        let mut s = ZStream::new();
        assert_eq!(zlib_inflateInit2(&mut s, -15), Z_OK);
        s.next_in = 0;
        s.avail_in = 300;
        let mut out = vec![0u8; 8192];
        s.next_out = 0;
        s.avail_out = out.len() as u64;
        assert_eq!(zlib_inflateIncomp(&mut s, &raw, &mut out), Z_OK);
        assert_eq!(s.total_out, 300);
        assert_eq!(s.total_in, 300);
        assert_eq!(s.avail_in, 0);
        // kernel adler32(0, buf, len): s1=s2=0
        let (mut s1, mut s2) = (0u64, 0u64);
        for &b in &raw {
            s1 = (s1 + b as u64) % 65521;
            s2 = (s2 + s1) % 65521;
        }
        assert_eq!(s.adler, (s2 << 16) | s1);
    }

    #[test]
    fn blob_oneshot() {
        let mut dst = vec![0u8; 512];
        let rc = zlib_inflate_blob(&mut dst, RAWV);
        assert_eq!(rc, 267);
        assert_eq!(&dst[..267], PLAIN);
        let mut small = vec![0u8; 100];
        assert!(zlib_inflate_blob(&mut small, RAWV) < 0);
    }

    #[test]
    fn byte_at_a_time() {
        let mut s = ZStream::new();
        assert_eq!(zlib_inflateInit2(&mut s, -15), Z_OK);
        let mut out = vec![0u8; 8192];
        s.next_out = 0;
        s.avail_out = out.len() as u64;
        let mut pos = 0usize;
        let mut ret = Z_OK;
        while ret == Z_OK && pos < RAWV.len() {
            s.next_in = pos;
            s.avail_in = 1;
            pos += 1;
            ret = zlib_inflate(&mut s, Z_NO_FLUSH, RAWV, &mut out);
        }
        while ret == Z_OK {
            s.next_in = pos;
            s.avail_in = 0;
            ret = zlib_inflate(&mut s, Z_FINISH, RAWV, &mut out);
            if ret == Z_BUF_ERROR {
                break;
            }
        }
        assert_eq!(s.total_out, 267);
        assert_eq!(&out[..267], PLAIN);
    }
}
