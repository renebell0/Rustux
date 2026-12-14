//! Rust port of the distilled SCHED_DEADLINE math (dl_math.c).
//! Mirrors the C semantics bit-exactly: unsigned arithmetic wraps
//! like C u64, signed comparisons stay signed, the density cross
//! product uses u128 so it cannot overflow where the C form uses
//! __uint128_t.

pub const DL_SCALE: u32 = 10;
pub const BW_SHIFT: u32 = 20;
pub const RUNTIME_INF: u64 = u64::MAX;

/// sched_rt_runtime_us / sched_rt_period_us defaults (95% of a CPU).
pub const DL_RT_RUNTIME_US: u64 = 950_000;
pub const DL_RT_PERIOD_US: u64 = 1_000_000;

/// dl_time_before(): (a - b) as s64 < 0 — wraparound-safe.
pub fn dl_time_before(a: u64, b: u64) -> bool {
    (a.wrapping_sub(b) as i64) < 0
}

/// __checkparam_dl(), verbatim.
pub fn dl_checkparam(runtime: u64, deadline: u64, period: u64) -> bool {
    if deadline == 0 {
        return false;
    }
    if runtime < (1u64 << DL_SCALE) {
        return false;
    }
    if (deadline & (1u64 << 63)) != 0 || (period & (1u64 << 63)) != 0 {
        return false;
    }
    if (period != 0 && period < deadline) || deadline < runtime {
        return false;
    }
    true
}

/// to_ratio(), verbatim.
pub fn dl_to_ratio(period: u64, runtime: u64) -> u64 {
    if runtime == RUNTIME_INF {
        return 1u64 << 20;
    }
    if period == 0 {
        return 0;
    }
    runtime.wrapping_shl(20) / period
}

/// __setparam_dl(): period 0 means implicit (period = deadline).
pub fn dl_stored_period(period: u64, deadline: u64) -> u64 {
    if period != 0 {
        period
    } else {
        deadline
    }
}

/// __setparam_dl(): dl_bw = runtime / period; dl_density = runtime / deadline.
pub fn dl_bw_of(period: u64, runtime: u64, deadline: u64) -> u64 {
    dl_to_ratio(dl_stored_period(period, deadline), runtime)
}

pub fn dl_density_of(deadline: u64, runtime: u64) -> u64 {
    dl_to_ratio(deadline, runtime)
}

pub fn dl_is_implicit(dl_deadline: u64, dl_period: u64) -> bool {
    dl_deadline == dl_period
}

/// __dl_overflow(), classic form. bw is the per-CPU cap in 2^20
/// units (-1 = unlimited); the root domain holds cpus * bw.
pub fn dl_overflow_check(bw: i64, cpus: u64, total_bw: u64, old_bw: u64, new_bw: u64) -> bool {
    bw != -1 && (bw as u64).wrapping_mul(cpus) < total_bw.wrapping_sub(old_bw).wrapping_add(new_bw)
}

/// Per-CPU DL cap from the sysctl defaults, in 2^20 units.
pub fn dl_default_bw() -> u64 {
    dl_to_ratio(DL_RT_PERIOD_US * 1000, DL_RT_RUNTIME_US * 1000)
}

/// dl_entity_overflow(): density invariant — runtime_left / laxity
/// > dl_runtime / dl_deadline, i.e. the cross product. A laxity of
/// 0 (deadline at or before now) is overflow by definition.
pub fn dl_entity_overflow(
    runtime_left: u64,
    dl_runtime: u64,
    dl_deadline: u64,
    laxity: u64,
) -> bool {
    if laxity == 0 {
        return true;
    }
    (runtime_left as u128) * (dl_deadline as u128) > (dl_runtime as u128) * (laxity as u128)
}

/// update_dl_revised_wakeup(): runtime = density * laxity >> BW_SHIFT.
pub fn dl_revised_wakeup(dl_density: u64, laxity: u64) -> u64 {
    dl_density.wrapping_mul(laxity) >> BW_SHIFT
}

/// dl_next_period(): the replenishment-timer instant
/// (start_dl_timer; the kernel-side twin lives in klib::dl_math).
pub fn dl_next_period(abs_deadline: u64, dl_deadline: u64, dl_period: u64) -> u64 {
    abs_deadline
        .wrapping_sub(dl_deadline)
        .wrapping_add(dl_period)
}

#[derive(Clone, Copy, Default)]
pub struct DlEnt {
    pub dl_runtime: u64,
    pub dl_deadline: u64,
    pub dl_period: u64,
    pub dl_bw: u64,
    pub dl_density: u64,
    pub deadline: u64,
    pub runtime: i64,
    pub throttled: i32,
}

/// replenish_dl_new_period(): deadline = now + dl_deadline,
/// runtime = dl_runtime.
pub fn dl_replenish_new_period(e: &mut DlEnt, now: u64) {
    e.deadline = now.wrapping_add(e.dl_deadline);
    e.runtime = e.dl_runtime as i64;
    e.throttled = 0;
}

/// dl_replenish_entity(): params read once; a zero in any of them
/// bails out with no refill. Returns 0 on refill, 1 on bail-out.
/// Kept for parity with the C reference; the harness timer op
/// uses the forward form, as the live kernel does.
#[allow(dead_code)]
pub fn dl_replenish_entity(e: &mut DlEnt, now: u64) -> i32 {
    let runtime = e.dl_runtime;
    let deadline = e.dl_deadline;
    let period = e.dl_period;
    if runtime == 0 || deadline == 0 || period == 0 {
        return 1;
    }
    let _ = period;
    dl_replenish_new_period(e, now);
    0
}

/// dl_check_constrained_dl(): constrained task activated after
/// its deadline but before the next period throttles until that
/// period, positive runtime discarded. True when it throttles.
pub fn dl_constrained_throttle(e: &mut DlEnt, now: u64) -> bool {
    if dl_time_before(e.deadline, now)
        && dl_time_before(now, dl_next_period(e.deadline, e.dl_deadline, e.dl_period))
    {
        e.throttled = 1;
        if e.runtime > 0 {
            e.runtime = 0;
        }
        return true;
    }
    false
}

/// replenish_dl_entity() forward form: deadline += period and
/// runtime += dl_runtime until runtime is positive (overrun
/// carried), fresh period if still lagging, cleared params bail.
/// Returns 0 on refill, 1 on bail-out.
pub fn dl_replenish_forward(e: &mut DlEnt, now: u64) -> i32 {
    if e.dl_runtime == 0 || e.dl_deadline == 0 || e.dl_period == 0 {
        return 1;
    }
    if e.deadline == 0 {
        dl_replenish_new_period(e, now);
        return 0;
    }
    if e.runtime <= 0 {
        let need = ((-e.runtime) as u64) / e.dl_runtime + 1;
        e.deadline = e.deadline.wrapping_add(need.wrapping_mul(e.dl_period));
        e.runtime = e
            .runtime
            .wrapping_add(need.wrapping_mul(e.dl_runtime) as i64);
    }
    if dl_time_before(e.deadline, now) {
        dl_replenish_new_period(e, now);
        return 0;
    }
    e.throttled = 0;
    0
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum DlWakeOut {
    Keep = 0,
    Revised,
    NewPeriod,
}

/// update_dl_entity(), non-boosted, non-server form, including the
/// Nov-Dec 2026 constrained-task runtime cap before the check.
pub fn dl_update_entity(e: &mut DlEnt, now: u64) -> DlWakeOut {
    if !dl_is_implicit(e.dl_deadline, e.dl_period) && e.runtime > e.dl_runtime as i64 {
        e.runtime = e.dl_runtime as i64;
    }
    if dl_time_before(e.deadline, now)
        || dl_entity_overflow(
            e.runtime as u64,
            e.dl_runtime,
            e.dl_deadline,
            e.deadline.wrapping_sub(now),
        )
    {
        if !dl_is_implicit(e.dl_deadline, e.dl_period) && !dl_time_before(e.deadline, now) {
            e.runtime = dl_revised_wakeup(e.dl_density, e.deadline.wrapping_sub(now)) as i64;
            return DlWakeOut::Revised;
        }
        dl_replenish_new_period(e, now);
        return DlWakeOut::NewPeriod;
    }
    DlWakeOut::Keep
}

/// update_curr_dl() accounting. Returns 1 when the entity
/// throttles, 0 otherwise; overrun is reported through `overrun`.
pub fn dl_account(e: &mut DlEnt, delta_exec: u64, overrun: &mut bool) -> i32 {
    e.runtime = e.runtime.wrapping_sub(delta_exec as i64);
    *overrun = e.runtime < 0;
    if e.runtime <= 0 {
        e.throttled = 1;
        return 1;
    }
    0
}

/// Admission book: one root domain. bw < 0 disables the check.
#[derive(Clone, Copy, Default)]
pub struct DlBook {
    pub bw: i64,
    pub cpus: u64,
    pub total_bw: u64,
}

/// dl_overflow(), three branches. Returns 0 on admit, -16 (EBUSY)
/// on overflow.
pub fn dl_admit(b: &mut DlBook, staying: bool, old_bw: u64, new_bw: u64) -> i32 {
    if staying && new_bw == old_bw {
        return 0;
    }
    if staying {
        if dl_overflow_check(b.bw, b.cpus, b.total_bw, old_bw, new_bw) {
            return -16;
        }
        b.total_bw = b.total_bw.wrapping_sub(old_bw).wrapping_add(new_bw);
        return 0;
    }
    if dl_overflow_check(b.bw, b.cpus, b.total_bw, 0, new_bw) {
        return -16;
    }
    b.total_bw = b.total_bw.wrapping_add(new_bw);
    0
}

pub fn dl_leave(b: &mut DlBook, old_bw: u64) {
    b.total_bw = b.total_bw.wrapping_sub(old_bw);
}

/* ------------------------------------------------------------------ */
/* Harness: deterministic op sequencer, mirroring wrappers.c exactly. */
/* ------------------------------------------------------------------ */

pub const MAX_ENTS: usize = 8;
pub const MS: u64 = 1_000_000;

/// (runtime, deadline, period) rows in ns — same order as the C table.
pub const PARAMS: [[u64; 3]; 16] = [
    [10 * MS, 20 * MS, 100 * MS],
    [40 * MS, 100 * MS, 100 * MS],
    [50 * MS, 50 * MS, 100 * MS],
    [5 * MS, 7 * MS, 1000 * MS],
    [1024, 1024, 1024],
    [1023, 1024, 1024],
    [0, 10 * MS, 100 * MS],
    [10 * MS, 0, 100 * MS],
    [10 * MS, 5 * MS, 100 * MS],
    [10 * MS, 20 * MS, 15 * MS],
    [10 * MS, 20 * MS, 0],
    [950 * MS, 1000 * MS, 1000 * MS],
    [960 * MS, 1000 * MS, 1000 * MS],
    [1 * MS, 1 * MS, 1 * MS],
    [10 * MS, 1u64 << 63, 100 * MS],
    [10 * MS, 20 * MS, 1u64 << 63],
];

pub const DELTAS: [u64; 5] = [1 * MS, 5 * MS, 10 * MS, 33 * MS, 100 * MS];

pub struct World {
    pub now: u64,
    pub book: DlBook,
    pub ents: [DlEnt; MAX_ENTS],
    pub present: [bool; MAX_ENTS],
    pub running: i32,
    pub rng_state: u64,
}

impl World {
    pub fn new(seed: u64, cpus: u64) -> Self {
        World {
            now: 1_000_000_000,
            book: DlBook {
                bw: dl_default_bw() as i64,
                cpus,
                total_bw: 0,
            },
            ents: [DlEnt::default(); MAX_ENTS],
            present: [false; MAX_ENTS],
            running: -1,
            rng_state: if seed != 0 { seed } else { 0x9E3779B97F4A7C15 },
        }
    }

    pub fn rng_next(&mut self) -> u64 {
        let mut x = self.rng_state;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.rng_state = x;
        x.wrapping_mul(0x2545F4914F6CDD1D)
    }

    pub fn snapshot(&self) -> u64 {
        let mut h = 0xcbf29ce484222325u64;
        h = fnv1a_u64(h, self.now);
        h = fnv1a_u64(h, self.book.bw as u64);
        h = fnv1a_u64(h, self.book.cpus);
        h = fnv1a_u64(h, self.book.total_bw);
        h = fnv1a_u64(h, (self.running + 1) as u64);
        for i in 0..MAX_ENTS {
            let e = &self.ents[i];
            h = fnv1a_u64(h, self.present[i] as u64);
            h = fnv1a_u64(h, e.dl_runtime);
            h = fnv1a_u64(h, e.dl_deadline);
            h = fnv1a_u64(h, e.dl_period);
            h = fnv1a_u64(h, e.dl_bw);
            h = fnv1a_u64(h, e.dl_density);
            h = fnv1a_u64(h, e.deadline);
            h = fnv1a_u64(h, e.runtime as u64);
            h = fnv1a_u64(h, e.throttled as u64);
        }
        h
    }

    pub fn op_admit(&mut self, slot: usize, row: usize) {
        let (rt, dl, per) = (PARAMS[row][0], PARAMS[row][1], PARAMS[row][2]);
        if self.present[slot] {
            return;
        }
        if !dl_checkparam(rt, dl, per) {
            return;
        }
        let bw = dl_bw_of(per, rt, dl);
        if dl_admit(&mut self.book, false, 0, bw) != 0 {
            return;
        }
        let e = &mut self.ents[slot];
        *e = DlEnt::default();
        e.dl_runtime = rt;
        e.dl_deadline = dl;
        e.dl_period = dl_stored_period(per, dl);
        e.dl_bw = bw;
        e.dl_density = dl_density_of(dl, rt);
        dl_replenish_new_period(e, self.now);
        self.present[slot] = true;
    }

    pub fn op_change(&mut self, slot: usize, row: usize) {
        let (rt, dl, per) = (PARAMS[row][0], PARAMS[row][1], PARAMS[row][2]);
        if !self.present[slot] {
            return;
        }
        if !dl_checkparam(rt, dl, per) {
            return;
        }
        let bw = dl_bw_of(per, rt, dl);
        let old_bw = self.ents[slot].dl_bw;
        if dl_admit(&mut self.book, true, old_bw, bw) != 0 {
            return;
        }
        let e = &mut self.ents[slot];
        e.dl_runtime = rt;
        e.dl_deadline = dl;
        e.dl_period = dl_stored_period(per, dl);
        e.dl_bw = bw;
        e.dl_density = dl_density_of(dl, rt);
    }

    pub fn op_leave(&mut self, slot: usize) {
        if !self.present[slot] {
            return;
        }
        let bw = self.ents[slot].dl_bw;
        dl_leave(&mut self.book, bw);
        self.ents[slot] = DlEnt::default();
        self.present[slot] = false;
        if self.running == slot as i32 {
            self.running = -1;
        }
    }

    pub fn op_tick(&mut self) {
        let d = DELTAS[(self.rng_next() % DELTAS.len() as u64) as usize];
        let mut ov = false;
        self.now = self.now.wrapping_add(d);
        if self.running >= 0
            && self.present[self.running as usize]
            && self.ents[self.running as usize].throttled == 0
        {
            let r = self.running as usize;
            dl_account(&mut self.ents[r], d, &mut ov);
        }
    }

    pub fn op_wake(&mut self, slot: usize) {
        if !self.present[slot] || self.ents[slot].throttled != 0 {
            return;
        }
        if dl_constrained_throttle(&mut self.ents[slot], self.now) {
            return;
        }
        dl_update_entity(&mut self.ents[slot], self.now);
    }

    pub fn op_timer(&mut self, slot: usize) {
        if !self.present[slot] || self.ents[slot].throttled == 0 {
            return;
        }
        dl_replenish_forward(&mut self.ents[slot], self.now);
    }

    pub fn op_pick(&mut self) {
        let slot = (self.rng_next() % MAX_ENTS as u64) as usize;
        if self.present[slot] && self.ents[slot].throttled == 0 {
            self.running = slot as i32;
        } else {
            self.running = -1;
        }
    }

    pub fn op_burst(&mut self) {
        if self.running < 0
            || !self.present[self.running as usize]
            || self.ents[self.running as usize].throttled != 0
        {
            return;
        }
        let d = DELTAS[(self.rng_next() % DELTAS.len() as u64) as usize];
        let mut ov = false;
        let r = self.running as usize;
        dl_account(&mut self.ents[r], d, &mut ov);
    }
}

fn fnv1a_u64(mut h: u64, v: u64) -> u64 {
    for i in 0..8 {
        h ^= (v >> (i * 8)) & 0xff;
        h = h.wrapping_mul(0x100000001b3);
    }
    h
}

pub fn run_scenario(seed: u64, nops: usize) -> u64 {
    let mut h = 0xcbf29ce484222325u64;
    let cpus = 1 + (seed % 4);
    let mut w = World::new(seed, cpus);
    for _ in 0..nops {
        let op = w.rng_next();
        let slot = (w.rng_next() % MAX_ENTS as u64) as usize;
        let row = (w.rng_next() % PARAMS.len() as u64) as usize;
        match op % 8 {
            0 => w.op_admit(slot, row),
            1 => w.op_change(slot, row),
            2 => w.op_leave(slot),
            3 => w.op_tick(),
            4 => w.op_wake(slot),
            5 => w.op_timer(slot),
            6 => w.op_pick(),
            _ => w.op_burst(),
        }
        h ^= w.snapshot();
        h = h.wrapping_mul(0x100000001b3);
    }
    h
}

pub fn dl_admit_storm() -> u64 {
    let mut h = 0xcbf29ce484222325u64;
    let mut w = World::new(11, 1);
    for i in 0..60 {
        w.op_admit(i % MAX_ENTS, (i / 3) % 4);
        if i % 4 == 3 {
            w.op_leave((i / 4) % MAX_ENTS);
        }
        h ^= w.snapshot();
        h = h.wrapping_mul(0x100000001b3);
    }
    h
}

pub fn dl_cbs_walk() -> u64 {
    let mut h = 0xcbf29ce484222325u64;
    let mut w = World::new(7, 1);
    w.op_admit(0, 3);
    w.running = 0;
    for i in 0..80 {
        w.op_tick();
        if i % 3 == 1 {
            w.op_wake(0);
        }
        if i % 5 == 4 {
            w.op_timer(0);
        }
        h ^= w.snapshot();
        h = h.wrapping_mul(0x100000001b3);
    }
    h
}

pub fn dl_throttle_cycle() -> u64 {
    let mut h = 0xcbf29ce484222325u64;
    let mut w = World::new(3, 1);
    w.op_admit(0, 2);
    w.running = 0;
    for _ in 0..120 {
        w.op_burst();
        if w.ents[0].throttled != 0 {
            w.now = w.now.wrapping_add(100 * MS);
            w.op_timer(0);
        }
        h ^= w.snapshot();
        h = h.wrapping_mul(0x100000001b3);
    }
    h
}

pub fn dl_cap_case() -> u64 {
    let mut h = 0xcbf29ce484222325u64;
    let mut w = World::new(5, 1);
    w.op_admit(0, 2);
    w.ents[0].runtime = (49 * MS) as i64;
    w.ents[0].deadline = w.now.wrapping_add(99 * MS);
    {
        let bw = dl_bw_of(100 * MS, 8 * MS, 20 * MS);
        let old_bw = w.ents[0].dl_bw;
        if dl_admit(&mut w.book, true, old_bw, bw) == 0 {
            let e = &mut w.ents[0];
            e.dl_runtime = 8 * MS;
            e.dl_deadline = 20 * MS;
            e.dl_period = 100 * MS;
            e.dl_bw = bw;
            e.dl_density = dl_density_of(20 * MS, 8 * MS);
        }
    }
    w.op_wake(0);
    h ^= w.snapshot();
    h = h.wrapping_mul(0x100000001b3);
    h
}

pub fn dl_unlimited() -> u64 {
    let mut h = 0xcbf29ce484222325u64;
    let mut w = World::new(9, 1);
    w.book.bw = -1;
    for i in 0..MAX_ENTS {
        w.op_admit(i, 13);
    }
    h ^= w.snapshot();
    h = h.wrapping_mul(0x100000001b3);
    h
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn checkparam_boundaries() {
        assert!(dl_checkparam(1024, 1024, 1024));
        assert!(dl_checkparam(10 * MS, 20 * MS, 100 * MS));
        assert!(dl_checkparam(10 * MS, 20 * MS, 0));
        assert!(!dl_checkparam(1023, 1024, 1024));
        assert!(!dl_checkparam(0, 10 * MS, 100 * MS));
        assert!(!dl_checkparam(10 * MS, 0, 100 * MS));
        assert!(!dl_checkparam(10 * MS, 5 * MS, 100 * MS));
        assert!(!dl_checkparam(10 * MS, 20 * MS, 15 * MS));
        assert!(!dl_checkparam(10 * MS, 1u64 << 63, 100 * MS));
    }

    #[test]
    fn ratio_values() {
        assert_eq!(dl_default_bw(), 996147);
        assert_eq!(dl_to_ratio(100 * MS, 10 * MS), 104857);
        assert_eq!(dl_to_ratio(7 * MS, 5 * MS), 748982);
        assert_eq!(dl_to_ratio(0, 10 * MS), 0);
        assert_eq!(dl_to_ratio(100 * MS, RUNTIME_INF), 1u64 << 20);
        assert_eq!(dl_stored_period(0, 20 * MS), 20 * MS);
    }

    #[test]
    fn admission_sequence() {
        let mut b = DlBook {
            bw: dl_default_bw() as i64,
            cpus: 1,
            total_bw: 0,
        };
        assert_eq!(dl_admit(&mut b, false, 0, 419430), 0);
        assert_eq!(dl_admit(&mut b, false, 0, 419430), 0);
        assert_eq!(dl_admit(&mut b, false, 0, 419430), -16);
        assert_eq!(b.total_bw, 838860);
        dl_leave(&mut b, 419430);
        assert_eq!(dl_admit(&mut b, false, 0, 419430), 0);
    }

    #[test]
    fn cbs_cases() {
        let now = 1_000_000_000u64;
        let mut e = DlEnt {
            dl_runtime: 50 * MS,
            dl_deadline: 100 * MS,
            dl_period: 100 * MS,
            dl_bw: dl_bw_of(100 * MS, 50 * MS, 100 * MS),
            dl_density: dl_density_of(100 * MS, 50 * MS),
            deadline: now + 99 * MS,
            runtime: (49 * MS) as i64,
            throttled: 0,
        };
        assert_eq!(dl_update_entity(&mut e, now), DlWakeOut::Keep);
        e.runtime = (50 * MS) as i64;
        assert_eq!(dl_update_entity(&mut e, now), DlWakeOut::NewPeriod);
        assert_eq!(e.deadline, now + 100 * MS);
        // Constrained 5/7/1000, 4ms left, 5ms laxity -> revised 3571424.
        let mut e2 = DlEnt {
            dl_runtime: 5 * MS,
            dl_deadline: 7 * MS,
            dl_period: 1000 * MS,
            dl_bw: dl_bw_of(1000 * MS, 5 * MS, 7 * MS),
            dl_density: dl_density_of(7 * MS, 5 * MS),
            deadline: now + 5 * MS,
            runtime: (4 * MS) as i64,
            throttled: 0,
        };
        assert_eq!(dl_update_entity(&mut e2, now), DlWakeOut::Revised);
        assert_eq!(e2.runtime, 3571424);
        // 2026 cap case: 49ms left, capped to 8ms, KEEP.
        let mut e3 = DlEnt {
            dl_runtime: 8 * MS,
            dl_deadline: 20 * MS,
            dl_period: 100 * MS,
            dl_bw: dl_bw_of(100 * MS, 8 * MS, 20 * MS),
            dl_density: dl_density_of(20 * MS, 8 * MS),
            deadline: now + 99 * MS,
            runtime: (49 * MS) as i64,
            throttled: 0,
        };
        assert_eq!(dl_update_entity(&mut e3, now), DlWakeOut::Keep);
        assert_eq!(e3.runtime, (8 * MS) as i64);
        // dl_next_period(): replenishment instant = deadline - dl_deadline + dl_period.
        // (Mirrors the klib test; also keeps the ported fn live for clippy -D warnings.)
        assert_eq!(
            dl_next_period(now + 100 * MS, 20 * MS, 100 * MS),
            now + 180 * MS
        );
    }

    #[test]
    fn account_and_replenish() {
        let now = 1_000_000_000u64;
        let mut e = DlEnt {
            dl_runtime: 50 * MS,
            dl_deadline: 100 * MS,
            dl_period: 100 * MS,
            dl_bw: 0,
            dl_density: 0,
            deadline: now + 90 * MS,
            runtime: (10 * MS) as i64,
            throttled: 0,
        };
        let mut ov = false;
        assert_eq!(dl_account(&mut e, 10 * MS, &mut ov), 1);
        assert_eq!(e.runtime, 0);
        assert!(!ov);
        assert_eq!(dl_replenish_entity(&mut e, now), 0);
        assert_eq!(e.runtime, (50 * MS) as i64);
        assert_eq!(e.deadline, now + 100 * MS);
    }
}
