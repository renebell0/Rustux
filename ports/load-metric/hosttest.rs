//! Host harness for the run-584 load metric: includes the kernel's
//! own `kernel/src/load.rs` verbatim and answers the same case
//! lines as the C reference (`loadavg_ref.c`), so `verify-all.sh`
//! can diff the two outputs 1:1. Compiled with plain `rustc`
//! (no cargo project — the module is pure and dependency-free).
//! With `--test` the `#[cfg(test)]` unit tests inside `load.rs`
//! run instead of `main`.
#[path = "../../kernel/src/load.rs"]
mod load;

use std::io::{self, BufRead};

fn main() {
    let stdin = io::stdin();
    for line in stdin.lock().lines() {
        let line = match line {
            Ok(l) => l,
            Err(_) => continue,
        };
        let mut it = line.split_whitespace();
        match it.next() {
            Some("AVG") => {
                let v: Vec<u64> = it.map(|s| s.parse().unwrap_or(0)).collect();
                if v.len() != 5 {
                    continue;
                }
                let mut avg = [v[2], v[3], v[4]];
                load::advance_load(&mut avg, v[0], v[1]);
                println!("AVG {} {} {}", avg[0], avg[1], avg[2]);
            }
            Some("PART") => {
                let v: u64 = it.next().and_then(|s| s.parse().ok()).unwrap_or(0);
                let (a, b) = load::load_parts(v);
                println!("PART {a} {b}");
            }
            Some("IMB") => {
                let v: Vec<u64> = it.map(|s| s.parse().unwrap_or(0)).collect();
                if v.len() < 2 {
                    continue;
                }
                let ncpu = v[0] as usize;
                let mut loads = [0u64; load::MAX_CPUS];
                for (i, x) in v[1..].iter().enumerate().take(load::MAX_CPUS) {
                    loads[i] = *x;
                }
                match load::find_imbalance(&loads, ncpu) {
                    Some(imb) => println!("IMB {} {} {}", imb.busiest, imb.idlest, imb.delta),
                    None => println!("IMB none"),
                }
            }
            Some("MIG") => {
                // Signed fields: running = -1 means "no task
                // running on the busiest cpu" (usize::MAX in Rust).
                let v: Vec<i64> = it.map(|s| s.parse().unwrap_or(0)).collect();
                if v.len() < 3 {
                    continue;
                }
                let idle = v[0] as u32;
                let running = if v[1] < 0 { usize::MAX } else { v[1] as usize };
                let cnt = v[2].max(0) as usize;
                let mut masks = Vec::new();
                let mut slots = Vec::new();
                for i in 0..cnt {
                    let m = v.get(3 + 2 * i).copied().unwrap_or(0) as u64;
                    let s = v.get(4 + 2 * i).copied().unwrap_or(0) as usize;
                    masks.push(m);
                    slots.push(s);
                }
                let n = load::migratable_count(&masks, &slots, idle, running);
                println!("MIG {n}");
            }
            _ => continue,
        }
    }
}
