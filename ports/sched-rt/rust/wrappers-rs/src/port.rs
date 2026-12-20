// Rust translation of ports/sched-rt/rt_sched.c + wrappers.c
// sequencer. Must stay bit-exact with the C harness; the kernel
// copy of the pure logic is klib/src/rt_sched.rs.

pub const SCHED_OTHER: u32 = 0;
pub const SCHED_FIFO: u32 = 1;
pub const SCHED_RR: u32 = 2;
pub const SCHED_DEADLINE: u32 = 6;
pub const MAX_RT_PRIORITY: i32 = 99;
pub const RR_TIMESLICE_TICKS: u32 = 10;
pub const RR_INTERVAL_NS: u64 = 100_000_000;

pub fn is_rt(policy: u32) -> bool {
    policy == SCHED_FIFO || policy == SCHED_RR
}

pub fn valid_priority(policy: u32, priority: i32) -> bool {
    if !(0..=MAX_RT_PRIORITY).contains(&priority) {
        return false;
    }
    is_rt(policy) == (priority != 0)
}

pub fn rr_interval_ns(policy: u32) -> u64 {
    if policy == SCHED_RR {
        RR_INTERVAL_NS
    } else {
        0
    }
}

pub fn needs_privilege(
    old_policy: u32,
    old_priority: i32,
    new_policy: u32,
    new_priority: i32,
    old_reset: bool,
    new_reset: bool,
    same_owner: bool,
) -> bool {
    if is_rt(new_policy) {
        if new_policy != old_policy {
            return true;
        }
        if new_priority > old_priority {
            return true;
        }
    }
    if !same_owner {
        return true;
    }
    if old_reset && !new_reset {
        return true;
    }
    false
}

pub fn class_rank(policy: u32) -> u32 {
    match policy {
        SCHED_DEADLINE => 3,
        SCHED_FIFO | SCHED_RR => 2,
        _ => 1,
    }
}

#[derive(Clone, Copy)]
pub struct Candidate {
    pub policy: u32,
    pub priority: i32,
    pub seq: u64,
}

pub fn beats(a: &Candidate, b: &Candidate) -> bool {
    let (ra, rb) = (class_rank(a.policy), class_rank(b.policy));
    if ra != rb {
        return ra > rb;
    }
    if a.priority != b.priority {
        return a.priority > b.priority;
    }
    a.seq < b.seq
}

pub fn rr_tick(policy: u32, slice: u32, has_equal_peer: bool) -> (u32, bool) {
    if policy != SCHED_RR {
        return (slice, false);
    }
    let left = slice.saturating_sub(1);
    if left != 0 {
        return (left, false);
    }
    (RR_TIMESLICE_TICKS, has_equal_peer)
}

// ---- RT bandwidth throttling (run-660, mirror of rt_sched.c) ----
pub const RT_PERIOD_DEFAULT_US: i32 = 1_000_000;
pub const RT_RUNTIME_DEFAULT_US: i32 = 950_000;
pub const RT_RUNTIME_INF: i32 = -1;

pub fn valid_rt_period(period_us: i32) -> bool {
    period_us >= 1
}

pub fn valid_rt_runtime(runtime_us: i32, period_us: i32) -> bool {
    runtime_us == RT_RUNTIME_INF || (0..=period_us).contains(&runtime_us)
}

pub fn valid_rt_pair(period_us: i32, runtime_us: i32) -> bool {
    valid_rt_period(period_us) && valid_rt_runtime(runtime_us, period_us)
}

#[derive(Clone, Copy)]
pub struct RtBw {
    pub period_us: i32,
    pub runtime_us: i32,
    pub time_us: u64,
    pub anchor_us: u64,
}

impl RtBw {
    pub fn new() -> Self {
        RtBw {
            period_us: RT_PERIOD_DEFAULT_US,
            runtime_us: RT_RUNTIME_DEFAULT_US,
            time_us: 0,
            anchor_us: 0,
        }
    }
    pub fn replenish(&mut self, now_us: u64) {
        if self.period_us < 1 || now_us <= self.anchor_us {
            return;
        }
        let period = self.period_us as u64;
        let periods = (now_us - self.anchor_us) / period;
        if periods == 0 {
            return;
        }
        self.anchor_us += periods * period;
        if self.runtime_us == RT_RUNTIME_INF {
            self.time_us = 0;
            return;
        }
        let credit = periods.saturating_mul(self.runtime_us.max(0) as u64);
        self.time_us = self.time_us.saturating_sub(credit);
    }
    fn exceeded(&self) -> bool {
        self.runtime_us >= 0
            && self.runtime_us < self.period_us
            && self.time_us > self.runtime_us as u64
    }
    pub fn throttled(&mut self, now_us: u64) -> bool {
        self.replenish(now_us);
        self.exceeded()
    }
    pub fn charge(&mut self, now_us: u64, delta_us: u64) -> bool {
        self.replenish(now_us);
        if self.runtime_us == RT_RUNTIME_INF {
            self.time_us = 0;
        } else {
            self.time_us = self.time_us.saturating_add(delta_us);
        }
        self.exceeded()
    }
    pub fn set_period(&mut self, period_us: i32, now_us: u64) -> bool {
        if !valid_rt_pair(period_us, self.runtime_us) {
            return false;
        }
        self.period_us = period_us;
        self.time_us = 0;
        self.anchor_us = now_us;
        true
    }
    pub fn set_runtime(&mut self, runtime_us: i32, now_us: u64) -> bool {
        if !valid_rt_pair(self.period_us, runtime_us) {
            return false;
        }
        self.runtime_us = runtime_us;
        self.time_us = 0;
        self.anchor_us = now_us;
        true
    }
}

// ---- sequencer (mirror of wrappers.c) ----

const MAX_ENTS: usize = 6;

#[derive(Clone, Copy, Default)]
struct Ent {
    policy: u32,
    priority: i32,
    seq: u64,
    slice: u32,
    runnable: bool,
    reset_on_fork: bool,
}

struct World {
    e: [Ent; MAX_ENTS],
    seq_counter: u64,
    running: i32,
    rng: u64,
    bw: RtBw,
    now_us: u64,
}

impl World {
    fn rng_next(&mut self) -> u64 {
        let mut x = self.rng;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.rng = x;
        x.wrapping_mul(0x2545F4914F6CDD1D)
    }

    fn pick(&mut self) -> i32 {
        for i in 0..MAX_ENTS {
            if !self.e[i].runnable {
                self.e[i].seq = 0;
            }
        }
        for i in 0..MAX_ENTS {
            if self.e[i].runnable && class_rank(self.e[i].policy) > 1 && self.e[i].seq == 0 {
                self.seq_counter += 1;
                self.e[i].seq = self.seq_counter;
            }
        }
        let mut best: i32 = -1;
        for i in 0..MAX_ENTS {
            if !self.e[i].runnable || class_rank(self.e[i].policy) <= 1 {
                continue;
            }
            if is_rt(self.e[i].policy) && self.bw.throttled(self.now_us) {
                continue;
            }
            if best < 0 {
                best = i as i32;
                continue;
            }
            let a = Candidate {
                policy: self.e[i].policy,
                priority: self.e[i].priority,
                seq: self.e[i].seq,
            };
            let b = Candidate {
                policy: self.e[best as usize].policy,
                priority: self.e[best as usize].priority,
                seq: self.e[best as usize].seq,
            };
            if beats(&a, &b) {
                best = i as i32;
            }
        }
        best
    }

    fn has_equal_peer(&self, me: usize) -> bool {
        (0..MAX_ENTS).any(|i| {
            i != me
                && self.e[i].runnable
                && is_rt(self.e[i].policy)
                && self.e[i].priority == self.e[me].priority
        })
    }
}

fn fnv(mut h: u64, v: u64) -> u64 {
    for i in 0..8 {
        h ^= (v >> (i * 8)) & 0xff;
        h = h.wrapping_mul(0x100000001b3);
    }
    h
}

const POLICIES: [u32; 8] = [0, 1, 2, 3, 5, 6, 4, 7];
const PRIOS: [i32; 8] = [0, 1, 10, 50, 99, 100, -1, 5];
const PERIODS: [i32; 8] = [1000000, 100000, 50000, 0, -1, 2000000, 950000, 1];
const RUNTIMES: [i32; 8] = [950000, 20000, -1, 0, -2, 1000001, 50000, 100000];

pub fn run_scenario(seed: u64, nops: usize) -> u64 {
    let mut w = World {
        e: [Ent::default(); MAX_ENTS],
        seq_counter: 0,
        running: -1,
        rng: if seed != 0 { seed } else { 0x9E3779B97F4A7C15 },
        bw: RtBw::new(),
        now_us: 0,
    };
    let mut h = 0xcbf29ce484222325u64;
    for _ in 0..nops {
        let r = w.rng_next();
        let i = (r % MAX_ENTS as u64) as usize;
        let mut last_pick: i32 = -1;
        let mut last_err: i32 = 0;
        match (r >> 8) % 8 {
            0 => {
                let pol = POLICIES[((r >> 16) % 8) as usize];
                let pri = PRIOS[((r >> 24) % 8) as usize];
                let priv_ = (r >> 32) & 1 != 0;
                let reset = (r >> 33) & 1 != 0;
                let same = (r >> 34) & 1 != 0;
                if pol == 4 || pol == 7 || !valid_priority(pol, pri) {
                    last_err = -22;
                } else if !priv_
                    && needs_privilege(
                        w.e[i].policy,
                        w.e[i].priority,
                        pol,
                        pri,
                        w.e[i].reset_on_fork,
                        reset,
                        same,
                    )
                {
                    last_err = -1;
                } else {
                    w.e[i].policy = pol;
                    w.e[i].priority = pri;
                    w.e[i].reset_on_fork = reset;
                    w.e[i].slice = RR_TIMESLICE_TICKS;
                    w.e[i].seq = 0;
                    w.e[i].runnable = true;
                }
            }
            1 => {
                w.now_us += 10000;
                if w.running >= 0
                    && w.e[w.running as usize].runnable
                    && is_rt(w.e[w.running as usize].policy)
                {
                    w.bw.charge(w.now_us, 10000);
                }
                if w.running >= 0 && w.e[w.running as usize].runnable {
                    let me = w.running as usize;
                    let peer = w.has_equal_peer(me);
                    let (slice, rq) = rr_tick(w.e[me].policy, w.e[me].slice, peer);
                    w.e[me].slice = slice;
                    if rq {
                        w.seq_counter += 1;
                        w.e[me].seq = w.seq_counter;
                    }
                }
            }
            2 => {
                if w.running >= 0 && is_rt(w.e[w.running as usize].policy) {
                    let me = w.running as usize;
                    w.seq_counter += 1;
                    w.e[me].seq = w.seq_counter;
                    w.e[me].slice = RR_TIMESLICE_TICKS;
                }
            }
            3 => {
                w.e[i].runnable = !w.e[i].runnable;
                if !w.e[i].runnable && w.running == i as i32 {
                    w.running = -1;
                }
            }
            4 => {
                let j = (i + 1) % MAX_ENTS;
                if w.e[i].reset_on_fork {
                    w.e[j].policy = SCHED_OTHER;
                    w.e[j].priority = 0;
                } else {
                    w.e[j].policy = w.e[i].policy;
                    w.e[j].priority = w.e[i].priority;
                }
                w.e[j].reset_on_fork = false;
                w.e[j].slice = RR_TIMESLICE_TICKS;
                w.e[j].seq = 0;
                w.e[j].runnable = true;
            }
            6 => {
                let ok = if (r >> 40) & 1 != 0 {
                    let v = PERIODS[((r >> 16) % 8) as usize];
                    w.bw.set_period(v, w.now_us)
                } else {
                    let v = RUNTIMES[((r >> 16) % 8) as usize];
                    w.bw.set_runtime(v, w.now_us)
                };
                if !ok {
                    last_err = -22;
                }
            }
            7 => {
                w.now_us += ((r >> 16) % 20) * 10000;
                w.bw.replenish(w.now_us);
            }
            _ => {
                last_pick = w.pick();
                w.running = last_pick;
            }
        }
        h = fnv(h, (last_pick + 2) as u64);
        h = fnv(h, (last_err + 2) as u64);
        h = fnv(h, w.seq_counter);
        h = fnv(h, (w.running + 2) as u64);
        for e in w.e.iter() {
            h = fnv(h, e.policy as u64);
            h = fnv(h, e.priority as i64 as u64);
            h = fnv(h, e.seq);
            h = fnv(h, e.slice as u64);
            h = fnv(h, e.runnable as u64);
            h = fnv(h, e.reset_on_fork as u64);
            h = fnv(h, rr_interval_ns(e.policy));
        }
        h = fnv(h, w.bw.period_us as i64 as u64);
        h = fnv(h, w.bw.runtime_us as i64 as u64);
        h = fnv(h, w.bw.time_us);
        h = fnv(h, w.bw.anchor_us);
        h = fnv(h, w.now_us);
        let thr = w.bw.throttled(w.now_us);
        h = fnv(h, thr as u64);
    }
    h
}
