//! The Rust port of `wrappers.c`: safe Rust; `lib.rs` exports each
//! function under its C name.
//!
//! The refine/runtime logic is the real klib module (`snd_pcm`,
//! byte-identical to klib/src/snd_pcm.rs — verify-all.sh diffs
//! it); this file only reproduces wrappers.c's seeded harness
//! around it: same xorshift, same preset tables, same draw order,
//! same FNV-1a folds. Any divergence between the C reference and
//! the klib code shows up as a diff failure, not a silent pass.

#![forbid(unsafe_code)]
// pub fn names mirror the wrappers.c export names verbatim.
#![allow(non_snake_case)]

/// The vendored klib module: most of its pub items are used by the
/// kernel, not by this harness — dead_code would warn on all of them.
#[allow(dead_code)]
#[path = "snd_pcm.rs"]
mod snd_pcm;

use snd_pcm as sp;

const FNV_OFFSET: u64 = 14695981039346656037;
const FNV_PRIME: u64 = 1099511628211;

/// xorshift64 — the same generator wrappers.c uses.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(2685821657736338717)
    }
}

fn fnv(mut h: u64, bytes: &[u8]) -> u64 {
    for &b in bytes {
        h ^= b as u64;
        h = h.wrapping_mul(FNV_PRIME);
    }
    h
}

fn fold_u8(h: u64, v: u8) -> u64 {
    fnv(h, &[v])
}

fn fold_u32(h: u64, v: u32) -> u64 {
    fnv(h, &v.to_le_bytes())
}

fn fold_u64(h: u64, v: u64) -> u64 {
    fnv(h, &v.to_le_bytes())
}

fn fold_i64(h: u64, v: i64) -> u64 {
    fold_u64(h, v as u64)
}

/// ((i % n) + n) % n — record generates negative indices too.
fn norm(i: i64, n: i64) -> i64 {
    let r = i % n;
    if r < 0 {
        r + n
    } else {
        r
    }
}

fn build_caps(idx: i64) -> sp::Caps {
    match idx {
        0 => sp::Caps {
            // everyday stereo card
            formats: (1 << 3) | (1 << 4) | (1 << 5) | (1 << 6) | (1 << 15) | (1 << 17) | (1 << 19),
            rates: (1 << 6) | (1 << 7) | (1 << 10),
            ch_min: 1,
            ch_max: 2,
        },
        1 => sp::Caps {
            // S16/48k/stereo only
            formats: 1 << 5,
            rates: 1 << 7,
            ch_min: 2,
            ch_max: 2,
        },
        2 => sp::Caps {
            // everything
            formats: u64::MAX,
            rates: u64::MAX,
            ch_min: 1,
            ch_max: 8,
        },
        _ => {
            // narrow odd set
            let mut rates = 0u64;
            for i in 1..=12 {
                rates |= 1 << i;
            }
            sp::Caps {
                formats: (1 << 11) | (1 << 17) | (1 << 21),
                rates,
                ch_min: 1,
                ch_max: 6,
            }
        }
    }
}

fn w32(b: &mut [u8; 608], off: usize, v: u32) {
    b[off..off + 4].copy_from_slice(&v.to_le_bytes());
}

fn set_mask(b: &mut [u8; 608], which: usize, bit: u32) {
    let off = 4 + which * 32 + (bit / 32) as usize * 4;
    let cur = u32::from_le_bytes(b[off..off + 4].try_into().unwrap());
    w32(b, off, cur | (1u32 << (bit % 32)));
}

fn clear_mask(b: &mut [u8; 608], which: usize) {
    b[4 + which * 32..4 + which * 32 + 32].fill(0);
}

fn set_iv(b: &mut [u8; 608], idx: usize, mn: u32, mx: u32) {
    w32(b, 260 + idx * 12, mn);
    w32(b, 260 + idx * 12 + 4, mx);
    w32(b, 260 + idx * 12 + 8, 0);
}

fn unset_iv(b: &mut [u8; 608], idx: usize) {
    set_iv(b, idx, 0, u32::MAX);
}

/// Build a 608-byte hw_params request: preset + seed perturbation.
/// The draw order is part of the contract — wrappers.c repeats it.
fn build_req(preset: i64, rng: &mut Rng) -> [u8; 608] {
    let mut out = [0u8; 608];
    for i in 0..12 {
        unset_iv(&mut out, i);
    }
    match preset {
        0 => {
            // broad valid
            set_mask(&mut out, 0, 3);
            set_mask(&mut out, 1, 2);
            set_mask(&mut out, 2, 0);
        }
        1 => {
            // constrained valid
            set_mask(&mut out, 0, 3);
            set_mask(&mut out, 1, 2);
            set_mask(&mut out, 1, 10);
            set_mask(&mut out, 2, 0);
            set_iv(&mut out, 2, 1, 2);
            set_iv(&mut out, 3, 44100, 48000);
            set_iv(&mut out, 5, 512, 2048);
            set_iv(&mut out, 7, 2, 8);
        }
        2 => {
            // bad format: S16_BE has no LE peer
            set_mask(&mut out, 0, 3);
            set_mask(&mut out, 1, 3);
            set_mask(&mut out, 2, 0);
        }
        _ => {
            // bad rate
            set_mask(&mut out, 0, 3);
            set_mask(&mut out, 1, 2);
            set_mask(&mut out, 2, 0);
            set_iv(&mut out, 3, 12345, 12345);
        }
    }
    let d0 = rng.next() % 4;
    if d0 == 0 {
        clear_mask(&mut out, 1);
    } else if d0 == 1 {
        clear_mask(&mut out, 1);
        set_mask(&mut out, 1, sp::FMTS[(rng.next() % 22) as usize].alsa);
    } else if d0 == 2 {
        clear_mask(&mut out, 1);
        set_mask(&mut out, 1, 2);
        set_mask(&mut out, 1, 10);
    }
    let d1 = rng.next() % 3;
    if d1 == 0 {
        unset_iv(&mut out, 2);
    } else if d1 == 1 {
        set_iv(&mut out, 2, 1, 2);
    } else {
        set_iv(&mut out, 2, 2, 2);
    }
    let d2 = rng.next() % 4;
    if d2 == 0 {
        unset_iv(&mut out, 3);
    } else if d2 == 1 {
        set_iv(&mut out, 3, 44100, 48000);
    } else if d2 == 2 {
        set_iv(&mut out, 3, 8000, 8000);
    } else {
        set_iv(&mut out, 3, 12345, 12345);
    }
    let d3 = rng.next() % 3;
    if d3 == 0 {
        unset_iv(&mut out, 5);
    } else if d3 == 1 {
        set_iv(&mut out, 5, 512, 2048);
    } else {
        set_iv(&mut out, 5, 1024, 1024);
    }
    let d4 = rng.next() % 2;
    if d4 == 1 {
        set_iv(&mut out, 7, 2, 8);
    }
    out
}

fn build_sw(variant: i64, c: Option<&sp::Chosen>) -> [u8; 136] {
    let mut out = [0u8; 136];
    let w32s = |b: &mut [u8; 136], off: usize, v: u32| {
        b[off..off + 4].copy_from_slice(&v.to_le_bytes());
    };
    w32s(&mut out, 4, 1); // period_step
    w32s(&mut out, 24, 1); // xfer_align
    if variant == 1 {
        if let Some(c) = c {
            w32s(&mut out, 16, c.period_size); // avail_min
            out[32..40].copy_from_slice(&1u64.to_le_bytes());
            out[40..48].copy_from_slice(&(c.buffer_size as u64).to_le_bytes());
            out[64..72].copy_from_slice(&((c.buffer_size as u64) << 20).to_le_bytes());
        }
    }
    out
}

fn fold_chosen(mut h: u64, c: &sp::Chosen) -> u64 {
    h = fold_u32(h, c.format);
    h = fold_u32(h, c.channels);
    h = fold_u32(h, c.rate);
    h = fold_u32(h, c.sample_bits);
    h = fold_u32(h, c.frame_bits);
    h = fold_u32(h, c.frame_bytes);
    h = fold_u32(h, c.period_size);
    h = fold_u32(h, c.period_bytes);
    h = fold_u32(h, c.periods);
    h = fold_u32(h, c.buffer_size);
    h = fold_u32(h, c.buffer_bytes);
    h = fold_u8(h, c.virtio_format);
    h = fold_u8(h, c.virtio_rate);
    h
}

fn conv_unit(r: Result<(), i32>) -> i64 {
    match r {
        Ok(()) => 0,
        Err(e) => -(e as i64),
    }
}

fn conv_frames(r: Result<u64, i32>) -> i64 {
    match r {
        Ok(v) => v as i64,
        Err(e) => -(e as i64),
    }
}

/// Refine one seeded request against one caps preset.
pub fn wrap_snd_refine(seed: u64, caps_i: i64, req_i: i64) -> u64 {
    let caps = build_caps(norm(caps_i, 4));
    let mut rng = Rng(seed);
    let reqb = build_req(norm(req_i, 4), &mut rng);
    let mut h = FNV_OFFSET;
    h = fnv(h, &reqb);
    let req = sp::HwReq::parse(&reqb);
    match sp::refine(&caps, &req) {
        Ok(c) => {
            h = fold_i64(h, 0);
            h = fold_chosen(h, &c);
        }
        Err(e) => {
            h = fold_i64(h, -(e as i64));
        }
    }
    h
}

/// Refine, then drive the runtime through a seeded 16-op sequence.
pub fn wrap_snd_runtime(seed: u64, caps_i: i64, req_i: i64, stream_i: i64) -> u64 {
    let caps = build_caps(norm(caps_i, 4));
    let mut rng = Rng(seed);
    let reqb = build_req(norm(req_i, 4), &mut rng);
    let mut h = FNV_OFFSET;
    h = fnv(h, &reqb);
    let req = sp::HwReq::parse(&reqb);
    match sp::refine(&caps, &req) {
        Ok(c) => {
            h = fold_i64(h, 0);
            h = fold_chosen(h, &c);
        }
        Err(e) => {
            h = fold_i64(h, -(e as i64));
            return fold_u32(h, 0xDEAD);
        }
    };
    let mut rt = sp::Runtime::new(norm(stream_i, 2) as usize);
    h = fold_i64(h, conv_unit(rt.hw_params(&caps, &req).map(|_| ())));
    /* The rng continues from build_req's draws — same order in C. */
    for _ in 0..16 {
        let op = rng.next() % 16;
        let n = 1 + rng.next() % 2048;
        let ret: i64 = match op {
            0 => conv_unit(rt.prepare()),
            1 => conv_unit(rt.start(1700000000, 0)),
            2 => conv_frames(rt.write_frames(n, 1700000000, 0)),
            3 => {
                rt.hw_advance(n);
                0
            }
            4 => conv_frames(rt.read_frames(n)),
            5 => conv_unit(rt.pause(true)),
            6 => conv_unit(rt.pause(false)),
            7 => conv_unit(rt.drain()),
            8 => conv_unit(rt.stop()),
            9 => conv_frames(rt.rewind(n)),
            10 => conv_frames(rt.forward(n)),
            11 => conv_unit(rt.xrun()),
            12 => conv_unit(rt.reset()),
            13 => {
                let swb = build_sw((rng.next() % 2) as i64, rt.chosen.as_ref());
                conv_unit(rt.sw_params(&swb))
            }
            14 => conv_unit(rt.resume()),
            _ => conv_unit(rt.hw_free()),
        };
        let sw = rt.sw();
        h = fold_u8(h, op as u8);
        h = fold_i64(h, ret);
        h = fold_u8(h, rt.state);
        h = fold_u64(h, rt.appl);
        h = fold_u64(h, rt.hw);
        h = fold_u64(h, rt.avail());
        h = fold_u64(h, rt.delay());
        h = fold_u64(h, rt.avail_max);
        h = fold_u32(h, sw.avail_min);
        h = fold_u64(h, sw.start_threshold);
        h = fold_u8(h, rt.drain_done() as u8);
    }
    h
}
