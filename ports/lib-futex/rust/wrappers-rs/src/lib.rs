#![allow(clippy::all)]
mod port;

use port::*;

const NKEYS: usize = 8;
const NPROC: usize = 32;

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
    world: FutexWorld,
    keys: Vec<FutexKey>,
}

impl Harness {
    fn new() -> Self {
        let mut keys = Vec::new();
        for i in 0..NKEYS {
            keys.push(FutexKey {
                word: 0x1000 + (i as u64) * 0x39,
                offset: (i * 7) as u32,
            });
        }
        Harness {
            world: FutexWorld::new(NPROC),
            keys,
        }
    }

    fn reset_world(&mut self) {
        *self = Harness::new();
        for i in 0..NPROC {
            self.world.q_prio[i] = 100 + i as i32;
        }
    }

    fn dump_state(&self, fnv: &mut u64) {
        for b in &self.world.buckets {
            fold(fnv, b.waiters as u64);
            if !b.chain.is_empty() {
                let mut cnt = 0u64;
                for e in &b.chain {
                    fold(fnv, 0x5000 + e.task_id as u64);
                    fold(fnv, e.prio as u32 as u64);
                    cnt += 1;
                }
                fold(fnv, 0x6000 + cnt);
            } else {
                fold(fnv, 0x6000);
            }
        }
        for i in 0..NPROC {
            fold(fnv, self.world.q_woken[i] as u64);
            fold(fnv, self.world.q_lock[i] as u64);
        }
        fold(fnv, 0xF00DF00D);
    }

    fn run_scenario(&mut self, seed: u64, nops: usize) -> u64 {
        let mut xs = if seed != 0 { seed } else { 0x9E3779B97F4A7C15 };
        let mut fnv = 1469598103934665603u64;
        self.reset_world();

        for _ in 0..nops {
            let r = xnext(&mut xs);
            let op = r % 6;
            let kidx = ((r >> 4) % NKEYS as u64) as usize;
            let tidx = ((r >> 8) % NPROC as u64) as usize;

            match op {
                0..=2 => {
                    if !self.world.q_lock[tidx] {
                        self.world.q_prio[tidx] = ((r >> 16) % 140) as i32;
                        let key = self.keys[kidx];
                        self.world.queue(tidx, key);
                        fold(&mut fnv, 0xA000 + tidx as u64);
                    }
                }
                3 | 4 => {
                    let nr = 1 + ((r >> 12) % 4) as usize;
                    let key = self.keys[kidx];
                    let w = self.world.wake_scan(&key, nr);
                    fold(&mut fnv, 0xB000 + w as u64);
                }
                _ => {
                    if self.world.q_lock[tidx] {
                        let wasq = self.world.unqueue(tidx);
                        self.world.q_lock[tidx] = false;
                        fold(&mut fnv, 0xC000 + wasq as u64);
                    }
                }
            }
            self.dump_state(&mut fnv);
        }
        fnv
    }
}

#[no_mangle]
pub extern "C" fn wrap_futex_seq(seed: i64, nops_i: i64, seed2: i64) -> u64 {
    let mut h = Harness::new();
    let a = h.run_scenario(seed as u64, ((nops_i & 0xff) + 30) as usize);
    let mut h2 = Harness::new();
    let b = h2.run_scenario(seed2 as u64, (((nops_i >> 8) & 0xff) + 30) as usize);
    a ^ b.wrapping_mul(0x9E3779B97F4A7C15)
}

#[no_mangle]
pub extern "C" fn wrap_futex_prio(seed: i64, _nops_i: i64, _seed2: i64) -> u64 {
    let mut fnv = 1469598103934665603u64;
    let mut h = Harness::new();
    h.reset_world();
    let mut xs = if seed != 0 { seed as u64 } else { 1 };
    for i in 0..NPROC {
        let r = xnext(&mut xs);
        h.world.q_prio[i] = ((r >> 3) % 140) as i32;
        let key = h.keys[0];
        h.world.queue(i, key);
    }
    h.dump_state(&mut fnv);
    for _ in 0..NPROC + 2 {
        let key = h.keys[0];
        h.world.wake_scan(&key, 1);
        h.dump_state(&mut fnv);
    }
    fnv
}
