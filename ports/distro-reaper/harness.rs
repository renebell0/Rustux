// Rust side of the distro-reaper record/diff: includes the exact
// klib module the kernel calls and enumerates the same cases as
// ref.c. Built with plain rustc by verify-all.sh.
#[path = "../../klib/src/reaper.rs"]
mod reaper;

use reaper::{choose_reaper, ReaperInputs};

fn main() {
    let groups = [0u64, 42];
    let subs = [0u64, 7];
    let ns_inits = [0u64, 99];
    let globals = [0u64, 1];
    let mut n = 0;
    for &group in &groups {
        for &sub in &subs {
            for &ns_init in &ns_inits {
                for in_ns in [false, true] {
                    for &global in &globals {
                        for armed in [false, true] {
                            let r = choose_reaper(&ReaperInputs {
                                group_member: group,
                                subreaper_ancestor: sub,
                                ns_init,
                                in_pid_ns: in_ns,
                                global_init: global,
                                global_init_armed: armed,
                            });
                            println!(
                                "group={} sub={} ns_init={} in_ns={} \
                                 global={} armed={} -> {}",
                                group,
                                sub,
                                ns_init,
                                in_ns as u8,
                                global,
                                armed as u8,
                                r
                            );
                            n += 1;
                        }
                    }
                }
            }
        }
    }
    println!("cases={}", n);
}
