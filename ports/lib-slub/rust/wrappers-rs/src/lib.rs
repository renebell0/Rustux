#![allow(clippy::all)]
mod port;

use port::*;

const MAXLIVE: usize = 128;

fn fold(fnv: &mut u64, v: u64) {
    for i in 0..8 {
        *fnv ^= (v >> (i * 8)) & 0xff;
        *fnv = fnv.wrapping_mul(1099511628211);
    }
}

fn xnext(xs: &mut u64) -> u64 {
    *xs ^= *xs << 13;
    *xs ^= *xs >> 7;
    *xs ^= *xs << 17;
    *xs
}

struct Harness {
    cache: Cache,
    live: Vec<Option<(usize, i32)>>,
}

impl Harness {
    fn new() -> Self {
        Harness {
            cache: Cache::new(),
            live: vec![None; MAXLIVE],
        }
    }

    fn reset_world(&mut self, objsize: usize, minp: i32) {
        self.cache.reset(objsize, minp);
        for l in self.live.iter_mut() {
            *l = None;
        }
    }

    fn fold_chain(&self, fnv: &mut u64, slab: usize, mut cur: i32) {
        let mut cnt = 0u64;
        while cur >= 0 && cnt < 80 {
            fold(fnv, 0x3000 + cur as u64 + slab as u64 * 100);
            cur = self.cache.slabs[slab].fp[cur as usize];
            cnt += 1;
        }
        fold(fnv, 0x4000 + cnt);
    }

    fn dump_state(&self, fnv: &mut u64) {
        fold(fnv, self.cache.slabs_used as u64);
        for i in 0..MAXSLABS {
            fold(fnv, self.cache.slabs[i].active as u64);
            fold(fnv, self.cache.slabs[i].inuse as u64);
            fold(fnv, self.cache.slabs[i].objects as u64);
            fold(fnv, self.cache.slabs[i].on_partial as u64);
        }
        fold(fnv, 0x1111);
        fold(fnv, self.cache.partial.len() as u64);
        for i in 0..self.cache.partial.len() {
            fold(fnv, 0x2000 + self.cache.partial[i] as u64);
        }
        fold(fnv, 0x2222);
        fold(
            fnv,
            if self.cache.c_page >= 0 {
                self.cache.c_page as u64 + 1
            } else {
                0
            },
        );
        // c_freelist chain — chains live in c_page's fp array
        if self.cache.c_page >= 0 {
            self.fold_chain(fnv, self.cache.c_page as usize, self.cache.c_freelist);
        } else {
            // empty chain fold: matches C fold_chain(NULL-ish empty) — head NULL gives count 0
            fold(fnv, 0x4000);
        }
        fold(fnv, 0x3333);
        for i in 0..MAXSLABS {
            if self.cache.slabs[i].active {
                self.fold_chain(fnv, i, self.cache.slabs[i].freelist_head);
            }
        }
        fold(fnv, 0x4444);
        for i in 0..MAXLIVE {
            match self.live[i] {
                Some((si, obj)) => fold(fnv, 1 + obj as u64 + si as u64 * 100),
                None => fold(fnv, 0),
            }
        }
        fold(fnv, 0xBEEF);
    }

    fn run_scenario(&mut self, seed: u64, nops: usize, objsize: usize, minp: i32) -> u64 {
        let mut xs = if seed != 0 { seed } else { 0x9E3779B97F4A7C15 };
        let mut fnv = 1469598103934665603u64;
        self.reset_world(objsize, minp);

        for _ in 0..nops {
            let r = xnext(&mut xs);
            let op = r % 5;

            if op <= 2 {
                for i in 0..MAXLIVE {
                    if self.live[i].is_none() {
                        match self.cache.slab_alloc() {
                            Some((si, obj)) => {
                                self.live[i] = Some((si, obj));
                                fold(&mut fnv, 0xA000 + obj as u64 + si as u64 * 100);
                            }
                            None => fold(&mut fnv, 0xFFFF),
                        }
                        break;
                    }
                }
            } else {
                let n = self.live.iter().filter(|l| l.is_some()).count();
                if n == 0 {
                    self.dump_state(&mut fnv);
                    continue;
                }
                let pick = ((r >> 8) % n as u64) as usize;
                let mut cnt = 0usize;
                for i in 0..MAXLIVE {
                    if self.live[i].is_none() {
                        continue;
                    }
                    if cnt == pick {
                        let (si, obj) = self.live[i].unwrap();
                        fold(&mut fnv, 0xB000 + obj as u64 + si as u64 * 100);
                        self.cache.slab_free(si, obj);
                        self.live[i] = None;
                        break;
                    }
                    cnt += 1;
                }
            }
            self.dump_state(&mut fnv);
        }
        fnv
    }
}

#[no_mangle]
pub extern "C" fn wrap_slub_seq(seed: i64, nops_i: i64, seed2: i64) -> u64 {
    let mut h = Harness::new();
    let a = h.run_scenario(seed as u64, ((nops_i & 0xff) + 40) as usize, 64, 2);
    let mut h2 = Harness::new();
    let b = h2.run_scenario(seed2 as u64, (((nops_i >> 8) & 0xff) + 40) as usize, 128, 1);
    a ^ b.wrapping_mul(0x9E3779B97F4A7C15)
}

#[no_mangle]
pub extern "C" fn wrap_slub_churn(_seed: i64, _nops_i: i64, _seed2: i64) -> u64 {
    let mut fnv = 1469598103934665603u64;
    let mut h = Harness::new();
    h.reset_world(64, 1);
    for round in 0..8 {
        let mut objs: Vec<(usize, i32)> = Vec::new();
        for _ in 0..100 {
            match h.cache.slab_alloc() {
                Some(r) => objs.push(r),
                None => break,
            }
        }
        h.dump_state(&mut fnv);
        if round % 2 == 1 {
            for i in (0..objs.len()).rev() {
                let (si, obj) = objs[i];
                h.cache.slab_free(si, obj);
                h.dump_state(&mut fnv);
            }
        } else {
            for i in 0..objs.len() {
                let (si, obj) = objs[i];
                h.cache.slab_free(si, obj);
                h.dump_state(&mut fnv);
            }
        }
    }
    fnv
}
