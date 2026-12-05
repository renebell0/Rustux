#![allow(clippy::all)]
mod port;

use port::*;

const MAXLIVE: usize = 256;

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
    pool: Pool,
    live_pfn: [i64; MAXLIVE],
    live_order: [i64; MAXLIVE],
    slot_mt: [i64; MAXLIVE],
}

impl Harness {
    fn new() -> Self {
        Harness {
            pool: Pool::new(),
            live_pfn: [-1; MAXLIVE],
            live_order: [-1; MAXLIVE],
            slot_mt: [-1; MAXLIVE],
        }
    }

    fn reset_world(&mut self) {
        *self = Harness::new();
        self.pool.free_one_page(0, MAX_PAGE_ORDER, 1);
    }

    fn dump_state(&self, fnv: &mut u64) {
        for o in 0..NR_PAGE_ORDERS {
            fold(fnv, self.pool.zone.free_area[o].nr_free);
            for mt in 0..MIGRATE_PCPTYPES {
                let mut cnt = 0u64;
                for &p in &self.pool.zone.free_area[o].free_list[mt] {
                    fold(fnv, 0x1000 + p as u64);
                    cnt += 1;
                }
                fold(fnv, 0x2000 + cnt);
            }
        }
        let mut i = 0;
        while i < NPAGES {
            fold(fnv, self.pool.pages[i].buddy as u64);
            fold(fnv, self.pool.pages[i].private);
            fold(fnv, self.pool.pages[i].mt as u64 + 1);
            i += 16;
        }
        for mt in 0..MIGRATE_PCPTYPES {
            fold(fnv, self.pool.zone.nr_free_pages[mt] as u64);
        }
        fold(fnv, self.pool.zone.nr_free_pages_blocks as u64);
        fold(fnv, 0xF00D);
        for i in 0..MAXLIVE {
            fold(fnv, (self.live_pfn[i] + 1) as u64);
            fold(fnv, (self.live_order[i] + 1) as u64);
        }
        fold(fnv, 0xBEEF0000);
    }

    fn live_alloc_slot(&self) -> Option<usize> {
        (0..MAXLIVE).find(|&i| self.live_pfn[i] < 0)
    }

    fn run_scenario(&mut self, seed: u64, nops: usize) -> u64 {
        let mut xs = if seed != 0 { seed } else { 0x9E3779B97F4A7C15 };
        let mut fnv = 1469598103934665603u64;
        self.reset_world();

        for _ in 0..nops {
            let r = xnext(&mut xs);
            let op = r % 8;
            let mt = ((r >> 8) % MIGRATE_PCPTYPES as u64) as usize;
            let mut order = ((r >> 12) % 5) as usize;
            if (r >> 20) % 7 == 0 {
                order = 5 + ((r >> 16) % 5) as usize;
            }

            match op {
                0..=3 => {
                    if let Some(slot) = self.live_alloc_slot() {
                        if let Some(pfn) = self.pool.rmqueue_smallest(order, mt) {
                            self.live_pfn[slot] = pfn as i64;
                            self.live_order[slot] = order as i64;
                            self.slot_mt[slot] = mt as i64;
                            fold(&mut fnv, 0xA000 + pfn as u64);
                        } else {
                            fold(&mut fnv, 0xFFFF);
                        }
                    }
                }
                4..=6 => {
                    let n = (0..MAXLIVE).filter(|&i| self.live_pfn[i] >= 0).count();
                    if n > 0 {
                        let pick = ((r >> 16) % n as u64) as usize;
                        let mut cnt = 0usize;
                        for i in 0..MAXLIVE {
                            if self.live_pfn[i] < 0 {
                                continue;
                            }
                            if cnt == pick {
                                let usemt = if (r >> 28) % 4 != 0 {
                                    self.slot_mt[i] as usize
                                } else {
                                    ((r >> 24) % MIGRATE_PCPTYPES as u64) as usize
                                };
                                let pfn = self.live_pfn[i] as usize;
                                let ord = self.live_order[i] as usize;
                                self.pool.free_one_page(pfn, ord, usemt);
                                fold(&mut fnv, 0xB000 + pfn as u64);
                                self.live_pfn[i] = -1;
                                self.live_order[i] = -1;
                                self.slot_mt[i] = -1;
                                break;
                            }
                            cnt += 1;
                        }
                    }
                }
                _ => {}
            }
            self.dump_state(&mut fnv);
        }
        fnv
    }
}

#[no_mangle]
pub extern "C" fn wrap_buddy_seq(seed: i64, nops_i: i64, seed2: i64) -> u64 {
    let mut h = Harness::new();
    let a = h.run_scenario(seed as u64, ((nops_i & 0xff) + 30) as usize);
    let mut h2 = Harness::new();
    let b = h2.run_scenario(seed2 as u64, (((nops_i >> 8) & 0xff) + 30) as usize);
    a ^ b.wrapping_mul(0x9E3779B97F4A7C15)
}

#[no_mangle]
pub extern "C" fn wrap_buddy_merge(seed: i64, _nops_i: i64, _seed2: i64) -> u64 {
    let mut fnv = 1469598103934665603u64;
    let mut h = Harness::new();
    h.reset_world();
    let _ = seed;
    for _round in 0..6 {
        let mut got = Vec::new();
        for _ in 0..32 {
            match h.pool.rmqueue_smallest(0, 1) {
                Some(pfn) => got.push(pfn),
                None => break,
            }
        }
        h.dump_state(&mut fnv);
        let mut i = 0;
        while i < got.len() {
            h.pool.free_one_page(got[i], 0, 1);
            i += 2;
        }
        h.dump_state(&mut fnv);
        let mut i = 1;
        while i < got.len() {
            h.pool.free_one_page(got[i], 0, 1);
            i += 2;
        }
        h.dump_state(&mut fnv);
    }
    fnv
}
