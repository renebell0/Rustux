pub mod port;
use port::*;

static mut D: u64 = 0;
static mut R: u32 = 0;
static mut DQL: Option<Dql> = None;
fn mix(v: u64) {
    // SAFETY: single-threaded harness; no concurrent access.
    unsafe {
        D ^= v
            .wrapping_add(0x9e3779b97f4a7c15)
            .wrapping_add(D << 6)
            .wrapping_add(D >> 2);
    }
}
fn xr() -> u32 {
    // SAFETY: single-threaded harness; no concurrent access.
    unsafe {
        R ^= R << 13;
        R ^= R >> 17;
        R ^= R << 5;
        R
    }
}

fn mix_dql(d: &Dql) {
    mix(d.num_queued as u64);
    mix(d.adj_limit as u64);
    mix(d.last_obj_cnt as u64);
    mix(d.limit as u64);
    mix(d.num_completed as u64);
    mix(d.prev_ovlimit as u64);
    mix(d.prev_num_queued as u64);
    mix(d.prev_last_obj_cnt as u64);
    mix(d.lowest_slack as u64);
    mix(d.slack_start_time);
    mix(d.stall_cnt);
    mix(d.stall_max as u64);
    mix(d.last_reap);
    mix(d.history_head);
    for h in d.history {
        mix(h);
    }
}

#[no_mangle]
pub extern "C" fn wrap_dql(sel: i64, n: i64, seed: i64, spare: i64) -> i64 {
    // SAFETY: single-threaded FFI harness.
    unsafe {
        D = 0xcbf29ce484222325;
        R = (seed as u32) | 1;
    }
    // SAFETY: single-threaded FFI harness; the raw pointer is the only access path.
    let dql = unsafe {
        let p: *mut Option<Dql> = &raw mut DQL;
        (*p).get_or_insert_with(Dql::default)
    };
    let ncase = if n < 0 { -(n % 32) } else { n % 32 } as i32;
    mix(sel as u64);
    mix(ncase as u32 as u64);
    for _ in 0..ncase {
        let mut j: u64 = 0;
        match sel {
            0 => {
                dql_init(dql, 10, j);
                dql.limit = 100;
                dql.min_limit = 100;
                dql.max_limit = 5000;
                let ops = (xr() % 12) + 1;
                for _ in 0..ops {
                    let q = 1 + xr() % 300;
                    dql_queued(dql, q, j);
                    mix(dql_avail(dql) as i64 as u64);
                    let mut c = xr() % (q + 50);
                    if c > dql.num_queued - dql.num_completed {
                        c = dql.num_queued - dql.num_completed;
                    }
                    dql_completed(dql, c, j);
                    mix_dql(dql);
                    j = j.wrapping_add(1 + (xr() % 30) as u64);
                }
            }
            1 => {
                dql_init(dql, 10, j);
                dql.stall_thrs = (spare % 256) as u16;
                let mut t = (xr() % 1024) as u64;
                let ops = (xr() % 6) + 1;
                for _ in 0..ops {
                    dql_queued(dql, 1 + xr() % 50, t);
                    t = t.wrapping_add((xr() % (dql.stall_thrs as u32 + 64)) as u64);
                    let mut c = xr() % 60;
                    if c > dql.num_queued - dql.num_completed {
                        c = dql.num_queued - dql.num_completed;
                    }
                    dql_completed(dql, c, t);
                }
                mix_dql(dql);
            }
            2 => {
                dql_init(dql, xr() % 40, j);
                dql.min_limit = xr() % 200;
                dql.max_limit = dql.min_limit.wrapping_add(xr() % 500);
                let ops = (xr() % 10) + 1;
                for _ in 0..ops {
                    dql_queued(dql, 1 + xr() % 400, j);
                    let mut c = xr() % 500;
                    if c > dql.num_queued - dql.num_completed {
                        c = dql.num_queued - dql.num_completed;
                    }
                    j = j.wrapping_add(1 + (xr() % 60) as u64);
                    dql_completed(dql, c, j);
                }
                mix_dql(dql);
            }
            _ => {
                dql_init(dql, xr() % 60, j);
                dql.stall_thrs = (spare % 256) as u16;
                dql.min_limit = xr() % 300;
                dql.max_limit = dql.min_limit.wrapping_add(xr() % 4000);
                j = (xr() % 4096) as u64;
                let ops = (xr() % 24) + 1;
                for _ in 0..ops {
                    match xr() % 4 {
                        0 | 1 => dql_queued(dql, 1 + xr() % 500, j),
                        2 => {
                            let mut c = xr() % 600;
                            if c > dql.num_queued - dql.num_completed {
                                c = dql.num_queued - dql.num_completed;
                            }
                            dql_completed(dql, c, j);
                        }
                        _ => {
                            if xr().is_multiple_of(8) {
                                dql_reset(dql, j);
                            } else {
                                dql_queued(dql, 0, j);
                            }
                        }
                    }
                    j = j.wrapping_add((xr() % 80) as u64);
                    mix(dql_avail(dql) as i64 as u64);
                }
                mix_dql(dql);
            }
        }
    }
    // SAFETY: read of harness-local static.
    unsafe { D as i64 }
}
