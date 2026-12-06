pub mod port;

use port::*;

#[no_mangle]
pub extern "C" fn wrap_bch(sel: i64, n: i64, seed: i64, spare: i64) -> i64 {
    harness(sel, n, seed, spare)
}

const NCFG: i64 = 11;
const CFGS: [(u32, u32, u32); 11] = [
    (5, 2, 0x25),
    (6, 4, 0x43),
    (7, 4, 0x83),
    (8, 5, 0x11d),
    (9, 5, 0x211),
    (10, 6, 0x409),
    (11, 6, 0x805),
    (12, 7, 0x1053),
    (13, 8, 0x201b),
    (14, 9, 0x402b),
    (15, 9, 0x8003),
];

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

fn roundtrip(bch: &Bch, len: usize, nerr: usize, rng: &mut Rng, acc: &mut Acc) {
    let mut data = vec![0u8; len];
    for b in data.iter_mut() {
        *b = (rng.next() & 0xff) as u8;
    }
    let ecc = bch.encode(&data, None);
    acc.mix(ecc[0] as u64);
    acc.mix(ecc[bch.ecc_bytes as usize - 1] as u64);
    let mut recv = data.clone();
    let mut eccr = ecc.clone();
    for _ in 0..nerr {
        let bit = (rng.next() % (8 * len as u64 + bch.ecc_bits as u64)) as usize;
        if bit < 8 * len {
            recv[bit / 8] ^= 1u8 << (bit % 8);
        } else {
            let eb = bit - 8 * len;
            eccr[eb / 8] ^= 1u8 << (eb % 8);
        }
    }
    let res = bch.decode(Some(&recv), len, Some(&eccr), None, None);
    match res {
        Ok(locs) => {
            acc.mix(locs.len() as u64);
            for &l in &locs {
                acc.mix(l as u64);
            }
            if !locs.is_empty() {
                let mut fixed_recv = recv.clone();
                let mut fixed_ecc = eccr.clone();
                for &loc in &locs {
                    let loc = loc as usize;
                    if loc >= 8 * len {
                        let eb = loc - 8 * len;
                        fixed_ecc[eb / 8] ^= 1u8 << (eb % 8);
                    } else {
                        fixed_recv[loc / 8] ^= 1u8 << (loc % 8);
                    }
                }
                acc.mix((fixed_recv == data) as u64);
            }
        }
        Err(e) => acc.mix(e as i64 as u64),
    }
}

fn harness(sel: i64, n: i64, seed: i64, spare: i64) -> i64 {
    let mut rng = Rng(if seed != 0 { seed as u64 } else { 1 });
    let mut acc = Acc(0xcbf29ce484222325);
    let ncfg = (((sel % NCFG) + NCFG) % NCFG) as usize; /* matches C harness well-defined modulo */
    let c = CFGS[ncfg];
    let swap = (spare & 1) != 0;
    let bch = Bch::init(c.0 as i32, c.1 as i32, c.2, swap);
    acc.mix(bch.is_some() as u64);
    if let Some(b) = &bch {
        acc.mix(b.m as u64);
        acc.mix(b.n as u64);
        acc.mix(b.t as u64);
        acc.mix(b.ecc_bits as u64);
        acc.mix(b.ecc_bytes as u64);
    }
    match (((sel / NCFG) % 4) + 4) % 4 {
        0 => {
            if let Some(b) = &bch {
                let nc = n % 16;
                let mut maxlen = ((b.n - b.ecc_bits) / 8) as usize;
                if maxlen == 0 {
                    maxlen = 1;
                }
                for _ in 0..nc {
                    let len = 1 + (rng.next() % maxlen as u64) as usize;
                    roundtrip(b, len, 0, &mut rng, &mut acc);
                }
            }
        }
        1 => {
            if let Some(b) = &bch {
                let nc = n % 16;
                let mut maxlen = ((b.n - b.ecc_bits) / 8) as usize;
                if maxlen == 0 {
                    maxlen = 1;
                }
                for _ in 0..nc {
                    let len = 1 + (rng.next() % maxlen as u64) as usize;
                    let nerr = 1 + (rng.next() % c.1 as u64) as usize;
                    roundtrip(b, len, nerr, &mut rng, &mut acc);
                }
            }
        }
        2 => {
            if let Some(b) = &bch {
                let nc = n % 16;
                let mut maxlen = ((b.n - b.ecc_bits) / 8) as usize;
                if maxlen == 0 {
                    maxlen = 1;
                }
                for _ in 0..nc {
                    let len = 1 + (rng.next() % maxlen as u64) as usize;
                    let nerr = (c.1 + 1) as usize + (rng.next() % 3) as usize;
                    roundtrip(b, len, nerr, &mut rng, &mut acc);
                }
            }
        }
        _ => {
            if let Some(b) = &bch {
                let nc = n % 16;
                let mut maxlen = ((b.n - b.ecc_bits) / 8) as usize;
                if maxlen == 0 {
                    maxlen = 1;
                }
                for _ in 0..nc {
                    let len = 1 + (rng.next() % maxlen as u64) as usize;
                    let mut data = vec![0u8; len];
                    for bb in data.iter_mut() {
                        *bb = (rng.next() & 0xff) as u8;
                    }
                    let ecc = b.encode(&data, None);
                    let mut recv = data.clone();
                    let nerr = (rng.next() % (c.1 as u64 + 2)) as usize;
                    for _ in 0..nerr {
                        let bit = (rng.next() % (8 * len as u64)) as usize;
                        recv[bit / 8] ^= 1u8 << (bit % 8);
                    }
                    let calc = ecc.clone();
                    match b.decode(None, len, Some(&ecc), Some(&calc), None) {
                        Ok(locs) => {
                            acc.mix(locs.len() as u64);
                            for &l in locs.iter().take(64) {
                                acc.mix(l as u64);
                            }
                        }
                        Err(e) => acc.mix(e as i64 as u64),
                    }
                    // oversized len -> EINVAL
                    let biglen = ((b.n - b.ecc_bits) / 8 + 2) as usize;
                    let big = vec![0u8; biglen];
                    let zeroecc = vec![0u8; b.ecc_bytes as usize];
                    match b.decode(Some(&big), biglen, Some(&zeroecc), None, None) {
                        Ok(v) => acc.mix(1000 + v.len() as u64),
                        Err(e) => acc.mix(((e as i64) + 1000) as u64),
                    }
                }
            }
            // invalid params
            acc.mix(Bch::init(4, 2, 0x13, false).is_some() as u64);
            acc.mix(Bch::init(16, 2, 0x1000b, false).is_some() as u64);
            acc.mix(Bch::init(5, 0, 0x25, false).is_some() as u64);
            acc.mix(Bch::init(5, 65, 0x25, false).is_some() as u64);
            acc.mix(Bch::init(5, 2, 0x3f, false).is_some() as u64);
        }
    }
    acc.0 as i64
}
