//! Rust port of `ahci_model.c` (ports/ahci): AHCI/SATA pure model
//! (CAP decode, IDENTIFY parse, PRDT byte count, Register-H2D FIS,
//! ATA model string) plus the digest harness `wrap_ahci_seq` that
//! `rust-anything diff` replays against the C original.
//!
//! The model functions here are the same logic as
//! `klib/src/ahci_parse.rs` (the adopted copy the kernel runs);
//! the harness below must stay call-for-call identical to
//! `wrappers.c:run_scenario` — same PRNG, same draw order, same
//! folds — or `diff` fails on the first case.
//!
//! C has no error channel: return what the C code returns, and
//! never panic (a panic aborts at the C boundary).

#![forbid(unsafe_code)]

/// Decoded HBA Capabilities register (AHCI 1.3.1 §3.1.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CapInfo {
    pub n_ports: u32,
    pub n_cmd_slots: u32,
    pub sss: bool,
    pub s64a: bool,
    pub ncq: bool,
    pub clo: bool,
    pub pmp: bool,
    pub boh: bool,
}

pub fn cap_decode(cap: u32, cap2: u32) -> CapInfo {
    CapInfo {
        n_ports: (cap & 0x1f) + 1,
        n_cmd_slots: ((cap >> 8) & 0x1f) + 1,
        sss: cap & (1 << 27) != 0,
        s64a: cap & (1 << 31) != 0,
        ncq: cap & (1 << 30) != 0,
        clo: cap & (1 << 24) != 0,
        pmp: cap & (1 << 17) != 0,
        boh: cap2 & 1 != 0,
    }
}

pub fn parse_identify(ident: &[u8; 512]) -> Option<u64> {
    let w = |i: usize| u16::from_le_bytes([ident[i * 2], ident[i * 2 + 1]]) as u64;
    if w(83) & (1 << 10) != 0 {
        let lba48 = w(100) | (w(101) << 16) | (w(102) << 32) | (w(103) << 48);
        if lba48 != 0 {
            return Some(lba48);
        }
    }
    let lba28 = w(60) | (w(61) << 16);
    if lba28 != 0 { Some(lba28) } else { None }
}

pub fn prdt_dbc(count_sectors: u32) -> u32 {
    if count_sectors == 0 {
        0
    } else {
        count_sectors.wrapping_mul(512).wrapping_sub(1) & 0x3f_ffff
    }
}

pub fn fis_reg_h2d(cmd: u8, lba: u64, count: u16) -> [u8; 20] {
    let mut f = [0u8; 20];
    f[0] = 0x27;
    f[1] = 0x80;
    f[2] = cmd;
    f[4] = (lba & 0xff) as u8;
    f[5] = ((lba >> 8) & 0xff) as u8;
    f[6] = ((lba >> 16) & 0xff) as u8;
    f[7] = 0x40;
    f[8] = ((lba >> 24) & 0xff) as u8;
    f[9] = ((lba >> 32) & 0xff) as u8;
    f[10] = ((lba >> 40) & 0xff) as u8;
    f[12] = (count & 0xff) as u8;
    f[13] = ((count >> 8) & 0xff) as u8;
    f
}

pub fn model_string(ident: &[u8; 512]) -> [u8; 40] {
    let mut out = [0u8; 40];
    for i in 0..20 {
        let w = 27 + i;
        out[i * 2] = ident[w * 2 + 1];
        out[i * 2 + 1] = ident[w * 2];
    }
    out
}

// ---- digest harness (must mirror wrappers.c call-for-call) ----

struct Harness {
    xs: u64,
    fnv: u64,
}

impl Harness {
    fn xnext(&mut self) -> u64 {
        self.xs ^= self.xs << 13;
        self.xs ^= self.xs >> 7;
        self.xs ^= self.xs << 17;
        self.xs
    }

    fn fold_u64(&mut self, v: u64) {
        for i in 0..8 {
            self.fnv ^= (v >> (i * 8)) & 0xff;
            self.fnv = self.fnv.wrapping_mul(1_099_511_628_211);
        }
    }

    fn fold_byte(&mut self, b: u8) {
        self.fnv ^= b as u64;
        self.fnv = self.fnv.wrapping_mul(1_099_511_628_211);
    }

    fn fold_bool(&mut self, b: bool) {
        self.fold_u64(if b { 1 } else { 0 });
    }

    fn run_scenario(seed: u64, n: i32) -> u64 {
        let mut h = Harness {
            xs: seed ^ 0x9E37_79B9_7F4A_7C15,
            fnv: 14_695_981_039_346_656_037,
        };
        if h.xs == 0 {
            h.xs = 0x853c_49e6_748f_ea9b;
        }
        for _ in 0..n {
            let op = h.xnext() % 5;
            if op == 0 {
                let cap = h.xnext() as u32;
                let cap2 = h.xnext() as u32;
                let c = cap_decode(cap, cap2);
                h.fold_u64(c.n_ports as u64);
                h.fold_u64(c.n_cmd_slots as u64);
                h.fold_bool(c.sss);
                h.fold_bool(c.s64a);
                h.fold_bool(c.ncq);
                h.fold_bool(c.clo);
                h.fold_bool(c.pmp);
                h.fold_bool(c.boh);
            } else if op == 1 {
                let mut ident = [0u8; 512];
                let mut w83 = h.xnext() as u16;
                let r = h.xnext() % 3;
                if r == 0 {
                    w83 |= 1 << 10;
                } else if r == 1 {
                    w83 &= !(1 << 10);
                }
                ident[83 * 2] = (w83 & 0xff) as u8;
                ident[83 * 2 + 1] = (w83 >> 8) as u8;
                let idx = [60, 61, 100, 101, 102, 103];
                for k in 0..6 {
                    let w = h.xnext() as u16;
                    ident[idx[k] * 2] = (w & 0xff) as u8;
                    ident[idx[k] * 2 + 1] = (w >> 8) as u8;
                }
                let res = parse_identify(&ident);
                h.fold_bool(res.is_some());
                h.fold_u64(res.unwrap_or(0));
            } else if op == 2 {
                let mut count = (h.xnext() % 9) as u32;
                if h.xnext().is_multiple_of(8) {
                    count = 65536;
                }
                h.fold_u64(prdt_dbc(count) as u64);
            } else if op == 3 {
                let cmd = h.xnext() as u8;
                let lba = h.xnext();
                let count = h.xnext() as u16;
                let fis = fis_reg_h2d(cmd, lba, count);
                for b in fis {
                    h.fold_byte(b);
                }
            } else {
                let mut ident = [0u8; 512];
                for k in 0..20 {
                    let w = h.xnext() as u16;
                    ident[(27 + k) * 2] = (w & 0xff) as u8;
                    ident[(27 + k) * 2 + 1] = (w >> 8) as u8;
                }
                let model = model_string(&ident);
                for b in model {
                    h.fold_byte(b);
                }
            }
        }
        h.fnv
    }
}

pub fn wrap_ahci_seq(seed: i64, ncases_i: i64, seed2: i64) -> u64 {
    let mut n = ncases_i as i32;
    if n < 1 {
        n = 30;
    }
    if n > 1000 {
        n = 1000;
    }
    let a = Harness::run_scenario(seed as u64, n);
    let b = Harness::run_scenario(seed2 as u64, n);
    a ^ b.wrapping_mul(0x9E37_79B9_7F4A_7C15)
}
