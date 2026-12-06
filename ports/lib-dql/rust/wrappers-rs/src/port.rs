//! lib/dynamic_queue_limits.c — DQL feedback controller, verbatim port.
//! jiffies modeled as u64; all int/wraparound semantics preserved.

pub const BITS_PER_LONG: u64 = 64;
pub const DQL_HIST_LEN: usize = 4;
pub const DQL_MAX_OBJECT: u32 = u32::MAX / 16;
pub const DQL_MAX_LIMIT: u32 = (u32::MAX / 2) - DQL_MAX_OBJECT;

#[derive(Default)]
pub struct Dql {
    pub num_queued: u32,
    pub adj_limit: u32,
    pub last_obj_cnt: u32,
    pub stall_thrs: u16,
    pub history_head: u64,
    pub history: [u64; DQL_HIST_LEN],
    pub limit: u32,
    pub num_completed: u32,
    pub prev_ovlimit: u32,
    pub prev_num_queued: u32,
    pub prev_last_obj_cnt: u32,
    pub lowest_slack: u32,
    pub slack_start_time: u64,
    pub max_limit: u32,
    pub min_limit: u32,
    pub slack_hold_time: u32,
    pub stall_max: u16,
    pub last_reap: u64,
    pub stall_cnt: u64,
}

fn posdiff(a: u32, b: u32) -> u32 {
    if (a.wrapping_sub(b) as i32) > 0 {
        a.wrapping_sub(b)
    } else {
        0
    }
}
fn after_eq(a: u32, b: u32) -> bool {
    (a.wrapping_sub(b) as i32) >= 0
}
fn time_after_eq(a: u64, b: u64) -> bool {
    (a.wrapping_sub(b) as i64) >= 0
}
fn time_before(a: u64, b: u64) -> bool {
    (a.wrapping_sub(b) as i64) < 0
}
fn time_before_eq(a: u64, b: u64) -> bool {
    (a.wrapping_sub(b) as i64) <= 0
}
fn time_after(a: u64, b: u64) -> bool {
    time_before(b, a)
}
/// upstream minmax.h: clamp = min(max(val, lo), hi) — max first, so lo>hi yields hi
fn clamp(v: u32, lo: u32, hi: u32) -> u32 {
    if v > lo {
        if v > hi {
            hi
        } else {
            v
        }
    } else if lo > hi {
        hi
    } else {
        lo
    }
}
fn bit_mask(nr: u64) -> u64 {
    1u64 << (nr % BITS_PER_LONG)
}
fn hist_ent(d: &Dql, idx: u64) -> u64 {
    d.history[(idx % DQL_HIST_LEN as u64) as usize]
}
fn test_bit(nr: u64, addr: &[u64; DQL_HIST_LEN]) -> bool {
    (addr[(nr / BITS_PER_LONG) as usize % DQL_HIST_LEN] >> (nr % BITS_PER_LONG)) & 1 != 0
}

fn dql_queue_stall(d: &mut Dql, now: u64) {
    let now_hi = now / BITS_PER_LONG;

    if now_hi != d.history_head {
        for i in 0..DQL_HIST_LEN as u64 {
            if now_hi.wrapping_mul(BITS_PER_LONG)
                == d.history_head.wrapping_add(i).wrapping_mul(BITS_PER_LONG)
            {
                break;
            }
            let idx = d.history_head.wrapping_add(i).wrapping_add(1);
            d.history[(idx % DQL_HIST_LEN as u64) as usize] = 0;
        }
        d.history_head = now_hi;
    }

    let map = hist_ent(d, now_hi);
    if map & bit_mask(now) == 0 {
        let idx = (now_hi % DQL_HIST_LEN as u64) as usize;
        d.history[idx] = map | bit_mask(now);
    }
}

/// count > DQL_MAX_OBJECT is a no-op (upstream WARN_ON_ONCE)
pub fn dql_queued(d: &mut Dql, count: u32, now: u64) {
    if count > DQL_MAX_OBJECT {
        return;
    }
    d.last_obj_cnt = count;
    d.num_queued = d.num_queued.wrapping_add(count);
    if d.stall_thrs != 0 {
        dql_queue_stall(d, now);
    }
}

pub fn dql_avail(d: &Dql) -> i32 {
    (d.adj_limit as i32).wrapping_sub(d.num_queued as i32)
}

fn dql_check_stall(d: &mut Dql, stall_thrs: u16, now: u64) {
    if stall_thrs == 0 {
        return;
    }
    if time_after_eq(now, d.last_reap.wrapping_add(stall_thrs as u64)) {
        let (mut t, mut start, mut end);
        loop {
            let hist_head = d.history_head;
            start = hist_head
                .wrapping_sub(DQL_HIST_LEN as u64)
                .wrapping_add(1)
                .wrapping_mul(BITS_PER_LONG);
            if time_before(start, d.last_reap.wrapping_add(1)) {
                start = d.last_reap.wrapping_add(1);
            }
            end = hist_head
                .wrapping_mul(BITS_PER_LONG)
                .wrapping_add(BITS_PER_LONG - 1);
            if time_before(now, end.wrapping_add((stall_thrs / 2) as u64)) {
                end = now.wrapping_sub((stall_thrs / 2) as u64);
            }
            t = start;
            while time_before_eq(t, end) {
                if test_bit(t % (DQL_HIST_LEN as u64 * BITS_PER_LONG), &d.history) {
                    break;
                }
                t = t.wrapping_add(1);
            }
            if !time_before_eq(t, end) {
                break;
            }
            if hist_head != d.history_head {
                continue;
            }
            d.stall_cnt = d.stall_cnt.wrapping_add(1);
            d.stall_max = d.stall_max.max(now.wrapping_sub(t) as u16);
            break;
        }
    }
    d.last_reap = now;
}

pub fn dql_completed(d: &mut Dql, count: u32, now: u64) {
    let num_queued = d.num_queued;
    let stall_thrs = d.stall_thrs;

    // upstream BUG_ON(count > num_queued - num_completed); harness guards
    let completed = d.num_completed.wrapping_add(count);
    let mut limit = d.limit;
    let mut ovlimit = posdiff(num_queued.wrapping_sub(d.num_completed), limit);
    let inprogress = num_queued.wrapping_sub(completed);
    let prev_inprogress = d.prev_num_queued.wrapping_sub(d.num_completed);
    let all_prev_completed = after_eq(completed, d.prev_num_queued);

    if (ovlimit != 0 && inprogress == 0) || (d.prev_ovlimit != 0 && all_prev_completed) {
        limit =
            limit.wrapping_add(posdiff(completed, d.prev_num_queued).wrapping_add(d.prev_ovlimit));
        d.slack_start_time = now;
        d.lowest_slack = u32::MAX;
    } else if inprogress != 0 && prev_inprogress != 0 && !all_prev_completed {
        let slack = posdiff(
            limit.wrapping_add(d.prev_ovlimit),
            2u32.wrapping_mul(completed.wrapping_sub(d.num_completed)),
        );
        let slack_last_objs = if d.prev_ovlimit != 0 {
            posdiff(d.prev_last_obj_cnt, d.prev_ovlimit)
        } else {
            0
        };
        let slack = slack.max(slack_last_objs);
        if slack < d.lowest_slack {
            d.lowest_slack = slack;
        }
        if time_after(
            now,
            d.slack_start_time.wrapping_add(d.slack_hold_time as u64),
        ) {
            limit = posdiff(limit, d.lowest_slack);
            d.slack_start_time = now;
            d.lowest_slack = u32::MAX;
        }
    }

    limit = clamp(limit, d.min_limit, d.max_limit);

    if limit != d.limit {
        d.limit = limit;
        ovlimit = 0;
    }

    d.adj_limit = limit.wrapping_add(completed);
    d.prev_ovlimit = ovlimit;
    d.prev_last_obj_cnt = d.last_obj_cnt;
    d.num_completed = completed;
    d.prev_num_queued = num_queued;

    dql_check_stall(d, stall_thrs, now);
}

pub fn dql_reset(d: &mut Dql, now: u64) {
    d.limit = d.min_limit;
    d.num_queued = 0;
    d.num_completed = 0;
    d.last_obj_cnt = 0;
    d.prev_num_queued = 0;
    d.prev_last_obj_cnt = 0;
    d.prev_ovlimit = 0;
    d.lowest_slack = u32::MAX;
    d.slack_start_time = now;
    d.last_reap = now;
    d.history_head = now / BITS_PER_LONG;
    d.history = [0; DQL_HIST_LEN];
}

pub fn dql_init(d: &mut Dql, hold_time: u32, now: u64) {
    d.max_limit = DQL_MAX_LIMIT;
    d.min_limit = 0;
    d.slack_hold_time = hold_time;
    d.stall_thrs = 0;
    dql_reset(d, now);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn init_and_avail() {
        let mut d = Dql::default();
        dql_init(&mut d, 100, 0);
        assert_eq!(d.max_limit, DQL_MAX_LIMIT);
        assert_eq!(d.limit, 0);
        assert_eq!(dql_avail(&d), 0);
        dql_queued(&mut d, 500, 0);
        assert_eq!(d.num_queued, 500);
        assert_eq!(dql_avail(&d), -500);
    }

    #[test]
    fn starvation_grows_limit() {
        let mut d = Dql::default();
        dql_init(&mut d, 100, 0);
        dql_queued(&mut d, 500, 0);
        dql_completed(&mut d, 500, 0);
        // limit += POSDIFF(completed=500, prev_nq=0) + prev_ovlimit FIELD(=0)
        assert_eq!(d.limit, 500);
        assert_eq!(dql_avail(&d), 500);
    }

    #[test]
    fn slack_tracked_and_applied_after_hold() {
        let mut d = Dql::default();
        dql_init(&mut d, 10, 1000);
        d.min_limit = 10;
        d.max_limit = 1000;
        d.limit = 500;
        dql_queued(&mut d, 400, 1000);
        dql_completed(&mut d, 100, 1000); // prev_inprogress=0 -> no slack branch
        assert_eq!(d.lowest_slack, u32::MAX);
        dql_queued(&mut d, 100, 1005);
        dql_completed(&mut d, 50, 1005); // slack = POSDIFF(500, 2*50) = 400
        assert_eq!(d.lowest_slack, 400);
        assert_eq!(d.limit, 500); // hold not expired
        dql_queued(&mut d, 100, 1012);
        dql_completed(&mut d, 50, 1012); // hold expired: limit=POSDIFF(500,400)=100
        assert_eq!(d.limit, 100);
        assert_eq!(d.lowest_slack, u32::MAX); // reset after apply
    }

    #[test]
    fn queued_over_max_object_is_noop() {
        let mut d = Dql::default();
        dql_init(&mut d, 5, 3000);
        dql_queued(&mut d, DQL_MAX_OBJECT + 1, 3000);
        assert_eq!(d.num_queued, 0);
        assert_eq!(d.last_obj_cnt, 0);
    }

    #[test]
    fn stall_detection() {
        let mut d = Dql::default();
        dql_init(&mut d, 10, 0);
        d.stall_thrs = 8;
        dql_queued(&mut d, 100, 5); // history bit 5
        dql_completed(&mut d, 0, 20); // reap at 20: stall at t=5
        assert_eq!(d.stall_cnt, 1);
        assert_eq!(d.stall_max, 15);
        assert_eq!(d.last_reap, 20);
    }

    #[test]
    fn posdiff_after_eq_signed_semantics() {
        assert_eq!(posdiff(0, 1), 0);
        assert_eq!(posdiff(0x8000_0000, 0), 0); // (int)0x80000000 < 0
        assert_eq!(posdiff(0x8000_0001, 0), 0);
        assert_eq!(posdiff(5, 3), 2);
        assert!(!after_eq(0x8000_0000, 0));
        assert!(after_eq(0x7FFF_FFFF, 0));
    }

    #[test]
    fn reset_keeps_config_clears_dynamic() {
        let mut d = Dql::default();
        dql_init(&mut d, 5, 500);
        d.limit = 999;
        d.num_queued = 77;
        dql_reset(&mut d, 500);
        assert_eq!(d.limit, d.min_limit);
        assert_eq!(d.num_queued, 0);
        assert_eq!(d.history_head, 500 / BITS_PER_LONG);
        // stall_cnt/stall_max persist across reset (upstream does not clear them)
        d.stall_cnt = 3;
        dql_reset(&mut d, 600);
        assert_eq!(d.stall_cnt, 3);
    }
}
