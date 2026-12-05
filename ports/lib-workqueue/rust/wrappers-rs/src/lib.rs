#![allow(clippy::all)]
mod port;

use port::*;

const MAXRUN: usize = 8;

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
    wq: Wq,
    running: [i64; MAXRUN],
}

impl Harness {
    fn new(max_active: i32) -> Self {
        Harness {
            wq: Wq::new(max_active),
            running: [-1; MAXRUN],
        }
    }

    fn dump_state(&self, fnv: &mut u64) {
        fold(fnv, self.wq.pool.worklist.len() as u64);
        for &w in &self.wq.pool.worklist {
            fold(fnv, 0x1000 + w as u64);
        }
        fold(fnv, self.wq.pwq.inactive.len() as u64);
        for &w in &self.wq.pwq.inactive {
            fold(fnv, 0x2000 + w as u64);
        }
        fold(fnv, self.wq.pwq.nr_active as u64);
        fold(fnv, self.wq.pwq.nr_in_flight as u64);
        fold(fnv, self.wq.pwq.nr_started as u64);
        fold(fnv, self.wq.pool.nr_running as u64);
        for i in 0..MAXWORKS {
            fold(fnv, self.wq.works[i].data);
        }
        for i in 0..MAXRUN {
            fold(fnv, (self.running[i] + 1) as u64);
        }
        fold(fnv, 0xBEEF);
    }

    fn run_scenario(&mut self, seed: u64, nops: usize) -> u64 {
        let mut xs = if seed != 0 { seed } else { 0x9E3779B97F4A7C15 };
        let mut fnv = 1469598103934665603u64;

        for _ in 0..nops {
            let r = xnext(&mut xs);
            let op = r % 6;
            let widx = ((r >> 4) % 32) as usize;

            match op {
                0..=2 => {
                    let ok = self.wq.queue(widx);
                    fold(&mut fnv, 0xA000 + ok as u64);
                }
                3 => {
                    let w = self.wq.pop_work();
                    if let Some(wi) = w {
                        let mut placed = false;
                        for i in 0..MAXRUN {
                            if self.running[i] < 0 {
                                self.running[i] = wi as i64;
                                placed = true;
                                break;
                            }
                        }
                        if !placed {
                            self.wq.complete_work();
                        }
                    }
                    fold(&mut fnv, 0xB000 + w.map(|x| x as u64 + 1).unwrap_or(0));
                }
                _ => {
                    for i in 0..MAXRUN {
                        if self.running[i] >= 0 {
                            self.running[i] = -1;
                            self.wq.complete_work();
                            fold(&mut fnv, 0xC000 + i as u64);
                            break;
                        }
                    }
                }
            }
            self.dump_state(&mut fnv);
        }
        fnv
    }
}

#[no_mangle]
pub extern "C" fn wrap_wq_seq(seed: i64, nops_i: i64, seed2: i64) -> u64 {
    let mut h = Harness::new(1);
    let a = h.run_scenario(seed as u64, ((nops_i & 0xff) + 40) as usize);
    let mut h2 = Harness::new(4);
    let b = h2.run_scenario(seed2 as u64, (((nops_i >> 8) & 0xff) + 40) as usize);
    a ^ b.wrapping_mul(0x9E3779B97F4A7C15)
}

#[no_mangle]
pub extern "C" fn wrap_wq_ordered(_seed: i64, _nops_i: i64, _seed2: i64) -> u64 {
    let mut fnv = 1469598103934665603u64;
    let mut h = Harness::new(1);
    fold(&mut fnv, h.wq.queue(0) as u64);
    fold(&mut fnv, h.wq.queue(0) as u64);
    h.dump_state(&mut fnv);
    for i in 1..17 {
        h.wq.queue(i);
    }
    h.dump_state(&mut fnv);
    for _ in 0..30 {
        let w = h.wq.pop_work();
        fold(&mut fnv, 0xD000 + w.map(|x| x as u64 + 1).unwrap_or(0));
        if w.is_some() {
            h.wq.complete_work();
        }
        h.dump_state(&mut fnv);
    }
    fnv
}
