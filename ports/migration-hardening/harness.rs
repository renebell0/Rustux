//! Host harness for the run-593 migration predicates: reads the
//! same case lines as the C reference (`ref_mig.c`) and prints the
//! same decision lines, but computed by the real kernel module
//! (`klib/src/mig.rs`, included by path). `diff.py` requires
//! byte-identical output over every generated case.

#[path = "../../klib/src/mig.rs"]
mod mig;

use std::io::{self, BufRead};

fn main() {
    let stdin = io::stdin();
    for line in stdin.lock().lines() {
        let line = match line {
            Ok(l) => l,
            Err(_) => continue,
        };
        let mut it = line.split_whitespace();
        let mask = match it.next().and_then(|s| u64::from_str_radix(s, 16).ok()) {
            Some(m) => m,
            None => continue,
        };
        let cpu: u32 = match it.next().and_then(|s| s.parse().ok()) {
            Some(c) => c,
            None => continue,
        };
        let runnable: bool = matches!(it.next(), Some("1"));
        let local_pick: bool = matches!(it.next(), Some("1"));
        let running: Option<u32> = match it.next().and_then(|s| s.parse::<i64>().ok()) {
            Some(v) if v >= 0 => Some(v as u32),
            _ => None,
        };
        let tick = match mig::tick_action(runnable, mask, cpu, local_pick) {
            mig::TickAction::ResumeCur => 0,
            mig::TickAction::ParkIdle => 1,
            mig::TickAction::SwitchLocal => 2,
        };
        let stranded = match mig::stranded_kick(mask, running) {
            Some(c) => c as i64,
            None => -1,
        };
        println!(
            "{} {} {} {}",
            mig::affine(mask, cpu) as u8,
            mig::must_park(mask, cpu) as u8,
            tick,
            stranded
        );
    }
}
