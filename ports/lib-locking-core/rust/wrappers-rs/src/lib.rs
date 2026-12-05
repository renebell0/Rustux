#![allow(clippy::all)]
mod port;

use port::*;

fn d_fifo() -> u64 {
    let mut h = 0xcbf29ce484222325u64;
    let mut w = World::new();
    w.op_down(0, 0);
    w.op_down(1, 0);
    w.op_down(2, 0);
    w.op_down(3, 0);
    h ^= snapshot(&w);
    h = h.wrapping_mul(0x100000001b3);
    h = fnv1a_pub(h, (w.op_up(0) + 16) as u64);
    h ^= snapshot(&w);
    h = h.wrapping_mul(0x100000001b3);
    h = fnv1a_pub(h, (w.op_up(0) + 16) as u64);
    h ^= snapshot(&w);
    h = h.wrapping_mul(0x100000001b3);
    h = fnv1a_pub(h, (w.op_up(0) + 16) as u64);
    h ^= snapshot(&w);
    h = h.wrapping_mul(0x100000001b3);
    h = fnv1a_pub(h, (w.op_up(0) + 16) as u64);
    h ^= snapshot(&w);
    h = h.wrapping_mul(0x100000001b3);
    h
}

fn fnv1a_pub(mut h: u64, v: u64) -> u64 {
    for i in 0..8 {
        h ^= (v >> (i * 8)) & 0xff;
        h = h.wrapping_mul(0x100000001b3);
    }
    h
}

fn d_handoff_count() -> u64 {
    let mut h = 0xcbf29ce484222325u64;
    let mut w = World::new();
    w.op_down(0, 0);
    w.op_down(1, 0);
    w.op_down(2, 0);
    for i in 0..20 {
        w.op_up(0);
        if i % 2 == 1 {
            w.op_down(1, 0);
        } else {
            w.op_down(2, 0);
        }
        h ^= snapshot(&w);
        h = h.wrapping_mul(0x100000001b3);
        h = fnv1a_pub(h, w.sems[0].count as u64);
    }
    h
}

fn d_abort_mid() -> u64 {
    let mut h = 0xcbf29ce484222325u64;
    let mut w = World::new();
    w.op_down(0, 0);
    w.op_down(1, 0);
    w.op_down(2, 0);
    w.op_down(3, 0);
    w.op_abort(2);
    h ^= snapshot(&w);
    h = h.wrapping_mul(0x100000001b3);
    h = fnv1a_pub(h, (w.op_up(0) + 16) as u64);
    h = fnv1a_pub(h, (w.op_up(0) + 16) as u64);
    h ^= snapshot(&w);
    h = h.wrapping_mul(0x100000001b3);
    h
}

fn d_abort_head() -> u64 {
    let mut h = 0xcbf29ce484222325u64;
    let mut w = World::new();
    w.op_down(0, 0);
    w.op_down(1, 0);
    w.op_down(2, 0);
    w.op_abort(1);
    h ^= snapshot(&w);
    h = h.wrapping_mul(0x100000001b3);
    h = fnv1a_pub(h, (w.op_up(0) + 16) as u64);
    h ^= snapshot(&w);
    h = h.wrapping_mul(0x100000001b3);
    h
}

fn d_abort_all() -> u64 {
    let mut h = 0xcbf29ce484222325u64;
    let mut w = World::new();
    w.op_down(0, 0);
    w.op_down(1, 0);
    w.op_down(2, 0);
    w.op_abort(1);
    w.op_abort(2);
    h ^= snapshot(&w);
    h = h.wrapping_mul(0x100000001b3);
    h = fnv1a_pub(h, (w.op_up(0) + 16) as u64);
    h = fnv1a_pub(h, w.sems[0].count as u64);
    h ^= snapshot(&w);
    h = h.wrapping_mul(0x100000001b3);
    h
}

fn d_counting() -> u64 {
    let mut h = 0xcbf29ce484222325u64;
    let mut w = World::new();
    w.op_seminit(0, 3);
    h = fnv1a_pub(h, (w.op_down(0, 0) + 16) as u64);
    h = fnv1a_pub(h, (w.op_down(1, 0) + 16) as u64);
    h = fnv1a_pub(h, (w.op_down(2, 0) + 16) as u64);
    h = fnv1a_pub(h, (w.op_down(3, 0) + 16) as u64);
    h ^= snapshot(&w);
    h = h.wrapping_mul(0x100000001b3);
    h
}

fn d_trylock() -> u64 {
    let mut h = 0xcbf29ce484222325u64;
    let mut w = World::new();
    h = fnv1a_pub(h, (w.op_trydown(0, 0) + 16) as u64);
    h = fnv1a_pub(h, (w.op_trydown(1, 0) + 16) as u64);
    w.op_up(0);
    h = fnv1a_pub(h, (w.op_trydown(2, 0) + 16) as u64);
    h ^= snapshot(&w);
    h = h.wrapping_mul(0x100000001b3);
    h
}

fn d_comp_credits() -> u64 {
    let mut h = 0xcbf29ce484222325u64;
    let mut w = World::new();
    w.op_complete(0);
    w.op_complete(0);
    h = fnv1a_pub(h, (w.op_waitcomp(0, 0) + 16) as u64);
    h = fnv1a_pub(h, (w.op_waitcomp(1, 0) + 16) as u64);
    h = fnv1a_pub(h, (w.op_waitcomp(2, 0) + 16) as u64);
    h ^= snapshot(&w);
    h = h.wrapping_mul(0x100000001b3);
    h
}

fn d_comp_fifo() -> u64 {
    let mut h = 0xcbf29ce484222325u64;
    let mut w = World::new();
    w.op_waitcomp(0, 0);
    w.op_waitcomp(1, 0);
    w.op_waitcomp(2, 0);
    h = fnv1a_pub(h, (w.op_complete(0) + 16) as u64);
    h = fnv1a_pub(h, (w.op_complete(0) + 16) as u64);
    h ^= snapshot(&w);
    h = h.wrapping_mul(0x100000001b3);
    h
}

fn d_comp_all() -> u64 {
    let mut h = 0xcbf29ce484222325u64;
    let mut w = World::new();
    w.op_waitcomp(0, 0);
    w.op_waitcomp(1, 0);
    w.op_waitcomp(2, 0);
    h = fnv1a_pub(h, (w.op_complete_all(0) + 16) as u64);
    h ^= snapshot(&w);
    h = h.wrapping_mul(0x100000001b3);
    h = fnv1a_pub(h, (w.op_waitcomp(3, 0) + 16) as u64);
    h = fnv1a_pub(h, (w.op_waitcomp(4, 0) + 16) as u64);
    h = fnv1a_pub(h, w.comps[0].done as u64);
    h ^= snapshot(&w);
    h = h.wrapping_mul(0x100000001b3);
    h
}

#[no_mangle]
pub extern "C" fn wrap_lock_fuzz(seed: i64, nops_i: i64, seed2: i64) -> u64 {
    let n1 = ((nops_i & 0xff) + 40) as usize;
    let n2 = (((nops_i >> 8) & 0xff) + 40) as usize;
    let a = run_scenario(seed as u64, n1);
    let b = run_scenario(seed2 as u64, n2);
    a ^ b.wrapping_mul(0x9E3779B97F4A7C15)
}

#[no_mangle]
pub extern "C" fn wrap_lock_directed(seed: i64, _nops_i: i64, sel: i64) -> u64 {
    let reps = (seed & 3) as u64 + 1;
    let mut h = 0xcbf29ce484222325u64;
    for i in 0..reps {
        let r = match sel & 15 {
            0 => d_fifo(),
            1 => d_handoff_count(),
            2 => d_abort_mid(),
            3 => d_abort_head(),
            4 => d_abort_all(),
            5 => d_counting(),
            6 => d_trylock(),
            7 => d_comp_credits(),
            8 => d_comp_fifo(),
            _ => d_comp_all(),
        };
        h ^= r.wrapping_add(i);
        h = h.wrapping_mul(0x100000001b3);
    }
    h
}
