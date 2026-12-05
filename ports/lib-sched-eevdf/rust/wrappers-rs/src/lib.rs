#![allow(clippy::all)]
mod port;

use port::*;

fn eevdf_single() -> u64 {
    let mut h = 0xcbf29ce484222325u64;
    let mut w = World::new();
    op_spawn(&mut w, 0, NICE_0_LOAD);
    for _ in 0..40 {
        op_tick(&mut w, 350000);
        h ^= snapshot(&w);
        h = h.wrapping_mul(0x100000001b3);
    }
    h
}

fn eevdf_two_weight() -> u64 {
    let mut h = 0xcbf29ce484222325u64;
    let mut w = World::new();
    op_spawn(&mut w, 0, NICE_0_LOAD);
    op_spawn(&mut w, 1, NICE_0_LOAD * 4);
    for _ in 0..60 {
        op_tick(&mut w, 200000);
        h ^= snapshot(&w);
        h = h.wrapping_mul(0x100000001b3);
    }
    h
}

fn eevdf_churn() -> u64 {
    let mut h = 0xcbf29ce484222325u64;
    let mut w = World::new();
    op_spawn(&mut w, 0, NICE_0_LOAD);
    op_spawn(&mut w, 1, NICE_0_LOAD);
    op_spawn(&mut w, 2, NICE_0_LOAD / 2);
    for i in 0..90 {
        op_tick(&mut w, 150000);
        if i % 5 == 2 {
            op_block(&mut w, i % 3);
        }
        if i % 5 == 4 {
            op_wake(&mut w, i % 3);
        }
        h ^= snapshot(&w);
        h = h.wrapping_mul(0x100000001b3);
    }
    h
}

fn eevdf_odd_weights() -> u64 {
    let mut h = 0xcbf29ce484222325u64;
    let mut w = World::new();
    op_spawn(&mut w, 0, NICE_0_LOAD + 1);
    op_spawn(&mut w, 1, 1024);
    op_spawn(&mut w, 2, NICE_0_LOAD / 8);
    for _ in 0..80 {
        op_tick(&mut w, 99991);
        h ^= snapshot(&w);
        h = h.wrapping_mul(0x100000001b3);
    }
    h
}

fn eevdf_spawnstorm() -> u64 {
    let mut h = 0xcbf29ce484222325u64;
    let mut w = World::new();
    const WEIGHTS: [u64; 8] = [
        NICE_0_LOAD,
        NICE_0_LOAD * 2,
        NICE_0_LOAD / 2,
        3 * NICE_0_LOAD / 4,
        NICE_0_LOAD * 5,
        NICE_0_LOAD / 8,
        NICE_0_LOAD + 1,
        1024,
    ];
    for i in 0..100usize {
        let id = i % MAX_ENTITIES;
        if !w.entities[id].present {
            op_spawn(&mut w, id, WEIGHTS[i & 7]);
        } else if w.entities[id].on_rq && i % 3 == 0 {
            op_exit(&mut w, id);
        }
        op_tick(&mut w, 120000);
        h ^= snapshot(&w);
        h = h.wrapping_mul(0x100000001b3);
    }
    h
}

fn eevdf_bigtick() -> u64 {
    let mut h = 0xcbf29ce484222325u64;
    let mut w = World::new();
    op_spawn(&mut w, 0, NICE_0_LOAD);
    op_spawn(&mut w, 1, NICE_0_LOAD * 2);
    for _ in 0..30 {
        op_tick(&mut w, 5000000);
        h ^= snapshot(&w);
        h = h.wrapping_mul(0x100000001b3);
    }
    h
}

fn eevdf_initial_placement() -> u64 {
    let mut h = 0xcbf29ce484222325u64;
    let mut w = World::new();
    op_spawn(&mut w, 0, NICE_0_LOAD);
    for _ in 0..20 {
        op_tick(&mut w, 300000);
    }
    op_spawn(&mut w, 1, NICE_0_LOAD);
    h ^= snapshot(&w);
    h = h.wrapping_mul(0x100000001b3);
    for _ in 0..40 {
        op_tick(&mut w, 250000);
        h ^= snapshot(&w);
        h = h.wrapping_mul(0x100000001b3);
    }
    h
}

#[no_mangle]
pub extern "C" fn wrap_eevdf_fuzz(seed: i64, nops_i: i64, seed2: i64) -> u64 {
    let n1 = ((nops_i & 0xff) + 40) as usize;
    let n2 = (((nops_i >> 8) & 0xff) + 40) as usize;
    let a = run_scenario(seed as u64, n1);
    let b = run_scenario(seed2 as u64, n2);
    a ^ b.wrapping_mul(0x9E3779B97F4A7C15)
}

#[no_mangle]
pub extern "C" fn wrap_eevdf_directed(seed: i64, _nops_i: i64, sel: i64) -> u64 {
    let reps = (seed & 3) as u64 + 1;
    let mut h = 0xcbf29ce484222325u64;
    for i in 0..reps {
        let r = match sel & 7 {
            0 => eevdf_single(),
            1 => eevdf_two_weight(),
            2 => eevdf_churn(),
            3 => eevdf_odd_weights(),
            4 => eevdf_spawnstorm(),
            5 => eevdf_bigtick(),
            _ => eevdf_initial_placement(),
        };
        h ^= r.wrapping_add(i);
        h = h.wrapping_mul(0x100000001b3);
    }
    h
}
