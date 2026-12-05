//! Rust port of the distilled EEVDF core (kernel/sched/fair.c).
//! Mirrors sched_core.c semantics bit-exactly. Signed arithmetic is
//! wrapping throughout — the kernel relies on wraparound s64 comparison.

pub const SCHED_FIXEDPOINT_SHIFT: u64 = 10;
pub const NICE_0_LOAD_SHIFT: u64 = SCHED_FIXEDPOINT_SHIFT + SCHED_FIXEDPOINT_SHIFT;
pub const NICE_0_LOAD: u64 = 1 << NICE_0_LOAD_SHIFT;
pub const WMULT_SHIFT: i32 = 32;
pub const WMULT_CONST: u32 = !0u32;
pub const TICK_NSEC: u64 = 1_000_000;
pub const BASE_SLICE: u64 = 700_000;

pub const ENQUEUE_WAKEUP: i32 = 0x0001;
pub const ENQUEUE_INITIAL: i32 = 0x00080000;

pub const MAX_ENTITIES: usize = 16;

fn scale_load_down_upstream(w: u64) -> u64 {
    if w != 0 {
        let mut w = w >> SCHED_FIXEDPOINT_SHIFT;
        if w < 2 {
            w = 2;
        }
        w
    } else {
        0
    }
}

#[derive(Clone, Copy, Default)]
pub struct LoadWeight {
    pub weight: u64,
    pub inv_weight: u32,
}

fn update_inv_weight(lw: &mut LoadWeight) {
    if lw.inv_weight != 0 {
        return;
    }
    let w = scale_load_down_upstream(lw.weight);
    if w >= WMULT_CONST as u64 {
        lw.inv_weight = 1;
    } else if w == 0 {
        lw.inv_weight = WMULT_CONST;
    } else {
        lw.inv_weight = WMULT_CONST / w as u32;
    }
}

fn fls64(mut x: u64) -> i32 {
    let mut r = 0;
    while x != 0 {
        r += 1;
        x >>= 1;
    }
    r
}

fn mul_u32_u32(a: u32, b: u32) -> u64 {
    a as u64 * b as u64
}

fn mul_u64_u32_shr(a: u64, mul: u32, shift: u32) -> u64 {
    ((a as u128 * mul as u128) >> shift) as u64
}

fn div64_long(x: i64, y: i64) -> i64 {
    x.wrapping_div(y)
}

fn eevdf_calc_delta(delta_exec: u64, weight: u64, lw: &mut LoadWeight) -> u64 {
    let mut fact = scale_load_down_upstream(weight);
    let mut fact_hi = (fact >> 32) as u32;
    let mut shift = WMULT_SHIFT;
    update_inv_weight(lw);
    if fact_hi != 0 {
        let fs = fls64(fact_hi as u64);
        shift -= fs;
        fact >>= fs;
    }
    fact = mul_u32_u32(fact as u32, lw.inv_weight);
    fact_hi = (fact >> 32) as u32;
    if fact_hi != 0 {
        let fs = fls64(fact_hi as u64);
        shift -= fs;
        fact >>= fs;
    }
    mul_u64_u32_shr(delta_exec, fact as u32, shift as u32)
}

#[derive(Clone, Copy, Default)]
pub struct SchedEntity {
    pub vruntime: u64,
    pub deadline: u64,
    pub slice: u64,
    pub vlag: i64,
    pub h_load: LoadWeight,
    pub on_rq: bool,
    pub in_tree: bool,
    pub ins_seq: u64,
    pub present: bool,
}

pub struct World {
    pub zero_vruntime: u64,
    pub sum_w_vruntime: i64,
    pub sum_weight: i64,
    pub sum_shift: u32,
    pub nr_queued: u32,
    pub curr: i32, // entity index or -1
    pub entities: [SchedEntity; MAX_ENTITIES],
    pub tree: [i32; MAX_ENTITIES], // entity indices, deadline-ordered
    pub tree_n: usize,
    pub seq_counter: u64,
}

impl World {
    pub fn new() -> Self {
        World {
            zero_vruntime: 0,
            sum_w_vruntime: 0,
            sum_weight: 0,
            sum_shift: 0,
            nr_queued: 0,
            curr: -1,
            entities: [SchedEntity::default(); MAX_ENTITIES],
            tree: [-1; MAX_ENTITIES],
            tree_n: 0,
            seq_counter: 0,
        }
    }

    fn avg_vruntime_weight(&self, w: u64) -> u64 {
        if self.sum_shift != 0 {
            let mut w = w >> self.sum_shift;
            if w < 2 {
                w = 2;
            }
            w
        } else {
            w
        }
    }

    fn entity_key(&self, se: &SchedEntity) -> i64 {
        se.vruntime.wrapping_sub(self.zero_vruntime) as i64
    }

    fn sum_w_vruntime_add(&mut self, idx: usize) {
        let se = self.entities[idx];
        let weight = self.avg_vruntime_weight(se.h_load.weight) as i64;
        let key = self.entity_key(&se);
        self.sum_w_vruntime = self.sum_w_vruntime.wrapping_add(key.wrapping_mul(weight));
        self.sum_weight += weight;
    }

    fn sum_w_vruntime_sub(&mut self, idx: usize) {
        let se = self.entities[idx];
        let weight = self.avg_vruntime_weight(se.h_load.weight) as i64;
        let key = self.entity_key(&se);
        self.sum_w_vruntime = self.sum_w_vruntime.wrapping_sub(key.wrapping_mul(weight));
        self.sum_weight -= weight;
    }

    fn update_zero_vruntime(&mut self, delta: i64) {
        self.sum_w_vruntime = self
            .sum_w_vruntime
            .wrapping_sub(self.sum_weight.wrapping_mul(delta));
        self.zero_vruntime = self.zero_vruntime.wrapping_add(delta as u64);
    }

    fn avg_vruntime(&mut self) -> u64 {
        let curr_idx = if self.curr >= 0 && self.entities[self.curr as usize].on_rq {
            self.curr
        } else {
            -1
        };
        let mut weight = self.sum_weight;
        let mut delta: i64 = 0;
        if weight != 0 {
            let mut runtime = self.sum_w_vruntime;
            if curr_idx >= 0 {
                let curr = self.entities[curr_idx as usize];
                let w = self.avg_vruntime_weight(curr.h_load.weight) as i64;
                runtime = runtime.wrapping_add(self.entity_key(&curr).wrapping_mul(w));
                weight += w;
            }
            if runtime < 0 {
                runtime = runtime.wrapping_sub(weight - 1);
            }
            delta = div64_long(runtime, weight);
        } else if curr_idx >= 0 {
            let curr = self.entities[curr_idx as usize];
            delta = curr.vruntime.wrapping_sub(self.zero_vruntime) as i64;
        }
        self.update_zero_vruntime(delta);
        self.zero_vruntime
    }

    fn calc_delta_fair_entity(&mut self, idx: usize, delta: u64) -> u64 {
        if self.entities[idx].h_load.weight != NICE_0_LOAD {
            let weight = self.entities[idx].h_load.weight;
            let mut lw = self.entities[idx].h_load;
            let r = eevdf_calc_delta(delta, NICE_0_LOAD, &mut lw);
            self.entities[idx].h_load = lw;
            let _ = weight;
            r
        } else {
            delta
        }
    }

    fn cfs_rq_max_slice(&self) -> u64 {
        let mut max_slice = 0u64;
        if self.curr >= 0 && self.entities[self.curr as usize].on_rq {
            max_slice = self.entities[self.curr as usize].slice;
        }
        for i in 0..self.tree_n {
            let s = self.entities[self.tree[i] as usize].slice;
            if s > max_slice {
                max_slice = s;
            }
        }
        max_slice
    }

    fn entity_lag(&mut self, idx: usize, avruntime: u64) -> i64 {
        let max_slice = self.cfs_rq_max_slice() + TICK_NSEC;
        let se = self.entities[idx];
        let mut vlag = avruntime.wrapping_sub(se.vruntime) as i64;
        let limit = self.calc_delta_fair_entity(idx, max_slice) as i64;
        if vlag < -limit {
            vlag = -limit;
        }
        if vlag > limit {
            vlag = limit;
        }
        vlag
    }

    fn update_entity_lag(&mut self, idx: usize) -> bool {
        let avruntime = self.avg_vruntime();
        let vlag = self.entity_lag(idx, avruntime);
        self.entities[idx].vlag = vlag;
        (avruntime.wrapping_sub(vlag as u64)) as i64 != self.entities[idx].vruntime as i64
    }

    fn update_deadline(&mut self, idx: usize) -> bool {
        let se = self.entities[idx];
        if ((se.vruntime.wrapping_sub(se.deadline)) as i64) < 0 {
            return false;
        }
        self.entities[idx].slice = BASE_SLICE;
        let d = self.calc_delta_fair_entity(idx, self.entities[idx].slice);
        self.entities[idx].deadline = self.entities[idx].vruntime.wrapping_add(d);
        self.avg_vruntime();
        true
    }

    fn place_entity(&mut self, idx: usize, flags: i32) {
        let vruntime = self.avg_vruntime();
        let mut nr_queued = self.nr_queued;
        let mut update_zero = false;
        let mut lag: i64 = 0;
        self.entities[idx].slice = BASE_SLICE;
        let mut vslice = self.calc_delta_fair_entity(idx, self.entities[idx].slice);
        if flags & 0x00200000 != 0 {
            // ENQUEUE_QUEUED
            nr_queued -= 1;
        }
        if nr_queued != 0 && self.entities[idx].vlag != 0 {
            let curr_idx = self.curr;
            let mut load = self.sum_weight;
            if curr_idx >= 0 && self.entities[curr_idx as usize].on_rq {
                let cw = self.entities[curr_idx as usize].h_load.weight;
                load += self.avg_vruntime_weight(cw) as i64;
            }
            if load == 0 {
                load = 1;
            }
            lag = self.entities[idx].vlag;
            let weight = self.avg_vruntime_weight(self.entities[idx].h_load.weight) as i64;
            lag = lag.wrapping_add(div64_long(lag.wrapping_mul(weight), load));
            if weight > load {
                update_zero = true;
            }
        }
        self.entities[idx].vruntime = vruntime.wrapping_sub(lag as u64);
        if update_zero {
            self.update_zero_vruntime(lag.wrapping_neg());
        }
        if flags & ENQUEUE_INITIAL != 0 {
            vslice /= 2;
        }
        self.entities[idx].deadline = self.entities[idx].vruntime.wrapping_add(vslice);
    }

    fn vruntime_eligible(&self, vruntime: u64) -> bool {
        let mut avg = self.sum_w_vruntime;
        let mut load = self.sum_weight;
        if self.curr >= 0 && self.entities[self.curr as usize].on_rq {
            let curr = self.entities[self.curr as usize];
            let weight = self.avg_vruntime_weight(curr.h_load.weight) as i64;
            avg = avg.wrapping_add(self.entity_key(&curr).wrapping_mul(weight));
            load += weight;
        }
        let key = vruntime.wrapping_sub(self.zero_vruntime) as i64;
        (avg as i128) >= (key as i128) * (load as i128)
    }

    fn entity_before(&self, a: usize, b: usize) -> bool {
        let da = self.entities[a].deadline;
        let db = self.entities[b].deadline;
        ((da.wrapping_sub(db)) as i64) < 0
    }

    fn tree_insert(&mut self, idx: usize) {
        self.entities[idx].ins_seq = self.seq_counter;
        self.seq_counter += 1;
        let mut i = self.tree_n;
        while i > 0 && self.entity_before(idx, self.tree[i - 1] as usize) {
            i -= 1;
        }
        let mut j = self.tree_n;
        while j > i {
            self.tree[j] = self.tree[j - 1];
            j -= 1;
        }
        self.tree[i] = idx as i32;
        self.tree_n += 1;
        self.entities[idx].in_tree = true;
    }

    fn tree_remove(&mut self, idx: usize) {
        let mut pos = self.tree_n;
        for i in 0..self.tree_n {
            if self.tree[i] == idx as i32 {
                pos = i;
                break;
            }
        }
        if pos == self.tree_n {
            return;
        }
        for j in pos..self.tree_n - 1 {
            self.tree[j] = self.tree[j + 1];
        }
        self.tree_n -= 1;
        self.entities[idx].in_tree = false;
    }

    pub fn enqueue_entity_core(&mut self, idx: usize, flags: i32) {
        self.place_entity(idx, flags);
        self.sum_w_vruntime_add(idx);
        self.tree_insert(idx);
        self.entities[idx].on_rq = true;
        self.nr_queued += 1;
    }

    pub fn dequeue_entity_core(&mut self, idx: usize) {
        self.update_entity_lag(idx);
        if self.entities[idx].in_tree {
            self.tree_remove(idx);
            self.sum_w_vruntime_sub(idx);
        }
        self.entities[idx].on_rq = false;
        self.nr_queued -= 1;
    }

    /// Upstream invariant: curr is NOT in the timeline tree while running.
    /// Re-enqueue the outgoing curr without re-placement.
    fn reenqueue_no_place(&mut self, idx: usize) {
        self.sum_w_vruntime_add(idx);
        self.tree_insert(idx);
    }

    /// Switch curr to the pick winner, maintaining the invariant.
    pub fn pick_and_switch(&mut self) -> i32 {
        let next = self.pick_eevdf_core();
        let curr = self.curr;
        if next < 0 {
            return -1;
        }
        if next == curr {
            return curr;
        }
        if curr >= 0 {
            let c = curr as usize;
            if self.entities[c].on_rq && !self.entities[c].in_tree {
                self.reenqueue_no_place(c);
            }
        }
        let n = next as usize;
        if self.entities[n].in_tree {
            self.tree_remove(n);
            self.sum_w_vruntime_sub(n);
        }
        next
    }

    pub fn pick_eevdf_core(&self) -> i32 {
        let mut curr = self.curr;
        if self.nr_queued == 1 {
            if curr >= 0 && self.entities[curr as usize].on_rq {
                return curr;
            }
            return if self.tree_n > 0 { self.tree[0] } else { -1 };
        }
        if curr >= 0 {
            let c = self.entities[curr as usize];
            if !c.on_rq || !self.vruntime_eligible(c.vruntime) {
                curr = -1;
            }
        }
        let mut best: i32 = -1;
        for i in 0..self.tree_n {
            let e = self.tree[i] as usize;
            if self.vruntime_eligible(self.entities[e].vruntime) {
                best = e as i32;
                break;
            }
        }
        if best < 0 {
            return curr;
        }
        if curr >= 0 {
            // entity_before(curr, best): strictly less deadline
            if self.entity_before(curr as usize, best as usize) {
                return curr;
            }
        }
        best
    }
}

// ---- harness mirror ----

pub fn op_tick(w: &mut World, delta: u64) -> i32 {
    let curr_idx = w.curr;
    if curr_idx >= 0 {
        let ci = curr_idx as usize;
        if w.entities[ci].on_rq && delta != 0 {
            let d = w.calc_delta_fair_entity(ci, delta);
            w.entities[ci].vruntime = w.entities[ci].vruntime.wrapping_add(d);
            w.update_deadline(ci);
        }
    }
    let next = w.pick_and_switch();
    w.curr = next;
    next
}

const WEIGHT_TAB: [u64; 8] = [
    NICE_0_LOAD,
    NICE_0_LOAD * 2,
    NICE_0_LOAD / 2,
    3 * NICE_0_LOAD / 4,
    NICE_0_LOAD * 5,
    NICE_0_LOAD / 8,
    NICE_0_LOAD + 1,
    1024,
];

pub fn op_spawn(w: &mut World, id: usize, weight: u64) -> i32 {
    if w.entities[id].present {
        return -1;
    }
    w.entities[id] = SchedEntity::default();
    w.entities[id].h_load.weight = weight;
    w.entities[id].h_load.inv_weight = 0;
    w.entities[id].present = true;
    w.entities[id].vlag = 0;
    w.enqueue_entity_core(id, ENQUEUE_INITIAL);
    if w.curr < 0 {
        w.curr = w.pick_and_switch();
    }
    id as i32
}

pub fn op_wake(w: &mut World, id: usize) -> i32 {
    if !w.entities[id].present || w.entities[id].on_rq {
        return -1;
    }
    w.enqueue_entity_core(id, ENQUEUE_WAKEUP);
    if w.curr < 0 {
        w.curr = w.pick_and_switch();
    }
    id as i32
}

pub fn op_block(w: &mut World, id: usize) -> i32 {
    if !w.entities[id].present || !w.entities[id].on_rq {
        return -1;
    }
    w.dequeue_entity_core(id);
    if w.curr == id as i32 {
        w.curr = w.pick_and_switch();
    }
    id as i32
}

pub fn op_exit(w: &mut World, id: usize) -> i32 {
    if !w.entities[id].present {
        return -1;
    }
    if w.entities[id].on_rq {
        w.dequeue_entity_core(id);
    }
    if w.curr == id as i32 {
        w.curr = w.pick_and_switch();
    }
    w.entities[id].present = false;
    id as i32
}

fn fnv1a_u64(mut h: u64, v: u64) -> u64 {
    for i in 0..8 {
        h ^= (v >> (i * 8)) & 0xff;
        h = h.wrapping_mul(0x100000001b3);
    }
    h
}

pub fn snapshot(w: &World) -> u64 {
    let mut h = 0xcbf29ce484222325u64;
    h = fnv1a_u64(h, w.zero_vruntime);
    h = fnv1a_u64(h, w.sum_w_vruntime as u64);
    h = fnv1a_u64(h, w.sum_weight as u64);
    h = fnv1a_u64(h, w.nr_queued as u64);
    h = fnv1a_u64(h, if w.curr >= 0 { w.curr as u64 + 1 } else { 0 });
    h = fnv1a_u64(h, w.tree_n as u64);
    for se in w.entities.iter() {
        h = fnv1a_u64(h, se.vruntime);
        h = fnv1a_u64(h, se.deadline);
        h = fnv1a_u64(h, se.slice);
        h = fnv1a_u64(h, se.vlag as u64);
        h = fnv1a_u64(h, se.h_load.weight);
        h = fnv1a_u64(h, se.h_load.inv_weight as u64);
        let flags = (se.present as u64) << 3 | (se.on_rq as u64) << 2 | (se.in_tree as u64) << 1;
        h = fnv1a_u64(h, flags);
    }
    for i in 0..w.tree_n {
        h = fnv1a_u64(h, w.tree[i] as u64 + 0x1000);
    }
    h
}

struct Lcg(u64);
impl Lcg {
    fn next(&mut self) -> u64 {
        self.0 = self
            .0
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        self.0 >> 11
    }
}

pub fn run_scenario(seed: u64, ops: usize) -> u64 {
    let mut h = 0xcbf29ce484222325u64;
    let mut w = World::new();
    let mut lcg = Lcg(seed);
    for _ in 0..ops {
        let r = lcg.next();
        let op = (r % 10) as usize;
        let id = ((r / 10) % MAX_ENTITIES as u64) as usize;
        if op < 2 {
            op_spawn(&mut w, id, WEIGHT_TAB[((r / 200) & 7) as usize]);
        } else if op < 5 {
            op_tick(&mut w, 1 + (r / 173) % 2000000);
        } else if op == 5 || op == 6 {
            op_wake(&mut w, id);
        } else if op == 7 {
            op_block(&mut w, id);
        } else if op == 8 {
            op_exit(&mut w, id);
        } else {
            op_tick(&mut w, 1 + (r / 91) % 100000);
        }
        h ^= snapshot(&w);
        h = h.wrapping_mul(0x100000001b3);
    }
    h
}
