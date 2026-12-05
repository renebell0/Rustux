#![allow(clippy::all)]
#![allow(dead_code)]
//! Rust port of the timer-wheel harness: the distilled kernel/time/timer.c
//! wheel core over an index-based timer pool, reproducing the C harness's
//! canonical digest exactly.
//!
//! Linked-list fidelity: buckets are singly-linked with insertion at head
//! and in-order traversal, matching hlist exactly. Membership (pprev != NULL)
//! is tracked per timer; detach uses predecessor walk — same memory-shape
//! outcomes, no addresses anywhere.

const N: usize = 192;
const LOGBUF: usize = 4096;

const LVL_CLK_SHIFT: u64 = 3;
const LVL_CLK_DIV: u64 = 1 << LVL_CLK_SHIFT;
const LVL_CLK_MASK: u64 = LVL_CLK_DIV - 1;
const fn lvl_shift(n: u64) -> u64 {
    n * LVL_CLK_SHIFT
}
const fn lvl_gran(n: u64) -> u64 {
    1 << lvl_shift(n)
}
const LVL_BITS: u64 = 6;
const LVL_SIZE: u64 = 1 << LVL_BITS;
const LVL_MASK: u64 = LVL_SIZE - 1;
const fn lvl_offs(n: u64) -> u64 {
    n * LVL_SIZE
}
const LVL_DEPTH: u64 = 9;
const fn lvl_start(n: u64) -> u64 {
    (LVL_SIZE - 1) << ((n - 1) * LVL_CLK_SHIFT)
}
const WHEEL_TIMEOUT_CUTOFF: u64 = lvl_start(LVL_DEPTH);
const WHEEL_TIMEOUT_MAX: u64 = WHEEL_TIMEOUT_CUTOFF - lvl_gran(LVL_DEPTH - 1);
const WHEEL_SIZE: usize = (LVL_SIZE * LVL_DEPTH) as usize;
const PENDING_WORDS: usize = WHEEL_SIZE.div_ceil(64);

const TIMER_ARRAYSHIFT: u32 = 22;
const TIMER_ARRAYMASK: u32 = 0xFFC00000;
const TIMER_NEXT_MAX_DELTA: u64 = (1 << 30) - 1;

const MOD_TIMER_NOTPENDING: u32 = 0x04;
const MOD_TIMER_REDUCE: u32 = 0x02;
const MOD_TIMER_PENDING_ONLY: u32 = 0x01;

#[inline]
fn time_before(a: u64, b: u64) -> bool {
    (b.wrapping_sub(a)) as i64 > 0
}
#[inline]
fn time_after(a: u64, b: u64) -> bool {
    (a.wrapping_sub(b)) as i64 > 0
}
#[inline]
fn time_before_eq(a: u64, b: u64) -> bool {
    (b.wrapping_sub(a)) as i64 >= 0
}
#[inline]
fn time_after_eq(a: u64, b: u64) -> bool {
    (a.wrapping_sub(b)) as i64 >= 0
}

#[derive(Clone, Copy)]
struct Timer {
    next: i32,     /* next handle in bucket chain, -1 = end */
    in_list: bool, /* entry.pprev != NULL */
    expires: u64,
    function: u8, /* 0 = NULL (shutdown), 1 = fn_a, 2 = fn_b */
    flags: u32,
}

struct Base {
    heads: [i32; WHEEL_SIZE],
    pending_map: [u64; PENDING_WORDS],
    clk: u64,
    next_expiry: u64,
    next_expiry_recalc: bool,
    timers_pending: bool,
    running_timer: i32,
}

struct World {
    base: Base,
    pool: [Timer; N],
    jiffies: u64,
    xlog: Vec<u64>,
}

fn timer_get_idx(t: &Timer) -> u32 {
    (t.flags & TIMER_ARRAYMASK) >> TIMER_ARRAYSHIFT
}

fn timer_set_idx(t: &mut Timer, idx: u32) {
    t.flags = (t.flags & !TIMER_ARRAYMASK) | (idx << TIMER_ARRAYSHIFT);
}

fn timer_pending(t: &Timer) -> bool {
    t.in_list
}

fn calc_index(expires: u64, lvl: u64, bucket_expiry: &mut u64) -> u32 {
    let e = (expires >> lvl_shift(lvl)) + 1;
    *bucket_expiry = e << lvl_shift(lvl);
    (lvl_offs(lvl) + (e & LVL_MASK)) as u32
}

fn calc_wheel_index(expires: u64, clk: u64, bucket_expiry: &mut u64) -> u32 {
    let delta = expires.wrapping_sub(clk);
    let mut expires = expires;

    if delta < lvl_start(1) {
        calc_index(expires, 0, bucket_expiry)
    } else if delta < lvl_start(2) {
        calc_index(expires, 1, bucket_expiry)
    } else if delta < lvl_start(3) {
        calc_index(expires, 2, bucket_expiry)
    } else if delta < lvl_start(4) {
        calc_index(expires, 3, bucket_expiry)
    } else if delta < lvl_start(5) {
        calc_index(expires, 4, bucket_expiry)
    } else if delta < lvl_start(6) {
        calc_index(expires, 5, bucket_expiry)
    } else if delta < lvl_start(7) {
        calc_index(expires, 6, bucket_expiry)
    } else if LVL_DEPTH > 8 && delta < lvl_start(8) {
        calc_index(expires, 7, bucket_expiry)
    } else if (delta as i64) < 0 {
        *bucket_expiry = clk;
        (clk & LVL_MASK) as u32
    } else {
        if delta >= WHEEL_TIMEOUT_CUTOFF {
            expires = clk.wrapping_add(WHEEL_TIMEOUT_MAX);
        }
        calc_index(expires, LVL_DEPTH - 1, bucket_expiry)
    }
}

/* ---- bitmap ---- */
fn set_bit(map: &mut [u64], nr: usize) {
    map[nr / 64] |= 1u64 << (nr % 64);
}
fn clear_bit(map: &mut [u64], nr: usize) {
    map[nr / 64] &= !(1u64 << (nr % 64));
}
fn test_and_clear_bit(map: &mut [u64], nr: usize) -> bool {
    let old = map[nr / 64];
    map[nr / 64] = old & !(1u64 << (nr % 64));
    old & (1u64 << (nr % 64)) != 0
}
fn find_next_bit(map: &[u64], size: usize, offset: usize) -> usize {
    let mut i = offset;
    while i < size {
        if map[i / 64] & (1u64 << (i % 64)) != 0 {
            return i;
        }
        i += 1;
    }
    size
}

/* ---- hlist-shaped bucket ops on index chains ---- */

fn hlist_add_head(w: &mut World, h: usize, bucket: usize) {
    let old_head = w.base.heads[bucket];
    w.pool[h].next = old_head;
    w.base.heads[bucket] = h as i32;
    w.pool[h].in_list = true;
}

/* remove handle h from whichever bucket chain it is in (idx known) */
fn hlist_del(w: &mut World, h: usize, bucket: usize) {
    let mut cur = w.base.heads[bucket];
    if cur == h as i32 {
        w.base.heads[bucket] = w.pool[h].next;
    } else {
        while cur != -1 {
            let c = cur as usize;
            if w.pool[c].next == h as i32 {
                w.pool[c].next = w.pool[h].next;
                break;
            }
            cur = w.pool[c].next;
        }
    }
    w.pool[h].next = -1;
}

fn hlist_is_singular(w: &World, h: usize, bucket: usize) -> bool {
    w.base.heads[bucket] == h as i32 && w.pool[h].next == -1
}

fn enqueue_timer(w: &mut World, h: usize, idx: u32, bucket_expiry: u64) {
    hlist_add_head(w, h, idx as usize);
    set_bit(&mut w.base.pending_map, idx as usize);
    timer_set_idx(&mut w.pool[h], idx);

    if time_before(bucket_expiry, w.base.next_expiry) {
        w.base.next_expiry = bucket_expiry;
        w.base.timers_pending = true;
        w.base.next_expiry_recalc = false;
    }
}

fn internal_add_timer(w: &mut World, h: usize) {
    let mut bucket_expiry = 0u64;
    let idx = calc_wheel_index(w.pool[h].expires, w.base.clk, &mut bucket_expiry);
    enqueue_timer(w, h, idx, bucket_expiry);
}

fn detach_timer(w: &mut World, h: usize, clear_pending: bool) {
    let idx = timer_get_idx(&w.pool[h]) as usize;
    hlist_del(w, h, idx);
    if clear_pending {
        w.pool[h].in_list = false;
    }
}

fn detach_if_pending(w: &mut World, h: usize, clear_pending: bool) -> i32 {
    let idx = timer_get_idx(&w.pool[h]) as usize;

    if !timer_pending(&w.pool[h]) {
        return 0;
    }

    if hlist_is_singular(w, h, idx) {
        clear_bit(&mut w.base.pending_map, idx);
        w.base.next_expiry_recalc = true;
    }

    detach_timer(w, h, clear_pending);
    1
}

fn forward_timer_base_jiffies(w: &mut World) {
    /* __forward_timer_base(base, jiffies) */
    let basej = w.jiffies;
    if time_before_eq(basej, w.base.clk) {
        return;
    }
    if time_after(w.base.next_expiry, basej) {
        w.base.clk = basej;
    } else {
        if time_before(w.base.next_expiry, w.base.clk) {
            return; /* WARN_ON_ONCE — never in harness */
        }
        w.base.clk = w.base.next_expiry;
    }
}

fn mod_timer_impl(w: &mut World, h: usize, expires: u64, options: u32) -> i32 {
    let mut clk = 0u64;
    let mut bucket_expiry = 0u64;
    let mut idx: u32 = u32::MAX;
    let ret: i32;

    if (options & MOD_TIMER_NOTPENDING) == 0 && timer_pending(&w.pool[h]) {
        let diff = w.pool[h].expires.wrapping_sub(expires) as i64;

        if diff == 0 {
            return 1;
        }
        if (options & MOD_TIMER_REDUCE) != 0 && diff <= 0 {
            return 1;
        }

        if w.pool[h].function == 0 {
            return 0; /* goto out_unlock with ret = 0 */
        }

        forward_timer_base_jiffies(w);

        if timer_pending(&w.pool[h])
            && (options & MOD_TIMER_REDUCE) != 0
            && time_before_eq(w.pool[h].expires, expires)
        {
            return 1;
        }

        clk = w.base.clk;
        idx = calc_wheel_index(expires, clk, &mut bucket_expiry);

        if idx == timer_get_idx(&w.pool[h]) {
            if (options & MOD_TIMER_REDUCE) == 0 {
                w.pool[h].expires = expires;
            } else if time_after(w.pool[h].expires, expires) {
                w.pool[h].expires = expires;
            }
            return 1;
        }
    } else {
        if w.pool[h].function == 0 {
            return 0;
        }
        forward_timer_base_jiffies(w);
    }

    ret = detach_if_pending(w, h, false);
    if ret == 0 && (options & MOD_TIMER_PENDING_ONLY) != 0 {
        return 0;
    }

    w.pool[h].expires = expires;
    if idx != u32::MAX && clk == w.base.clk {
        enqueue_timer(w, h, idx, bucket_expiry);
    } else {
        internal_add_timer(w, h);
    }
    ret
}

fn add_timer(w: &mut World, h: usize) {
    if timer_pending(&w.pool[h]) {
        return; /* WARN_ON_ONCE */
    }
    let exp = w.pool[h].expires;
    mod_timer_impl(w, h, exp, MOD_TIMER_NOTPENDING);
}

fn timer_delete_impl(w: &mut World, h: usize, shutdown: bool) -> i32 {
    let mut ret = 0;
    if timer_pending(&w.pool[h]) || shutdown {
        ret = detach_if_pending(w, h, true);
        if shutdown {
            w.pool[h].function = 0;
        }
    }
    ret
}

fn expire_timers(w: &mut World, head_list: &mut Vec<i32>, li: usize) {
    /* heads[li] is a chain of handles; expire in list order */
    loop {
        let first = head_list[li];
        if first == -1 {
            break;
        }
        let h = first as usize;
        w.base.running_timer = h as i32;
        /* detach from the temporary list head */
        head_list[li] = w.pool[h].next;
        w.pool[h].next = -1;
        w.pool[h].in_list = false; /* detach_timer(timer, true) */

        let f = w.pool[h].function;
        if f == 0 {
            w.base.running_timer = -1;
            continue;
        }
        /* the callback: log the handle id */
        if w.xlog.len() < LOGBUF {
            w.xlog.push(h as u64);
        }
        w.base.running_timer = -1;
    }
}

fn collect_expired_timers(w: &mut World, heads: &mut Vec<i32>) -> i32 {
    let mut clk = w.base.next_expiry;
    w.base.clk = clk;
    let mut levels = 0i32;
    let mut hi = 0usize;

    for i in 0..LVL_DEPTH {
        let idx = ((clk & LVL_MASK) + i * LVL_SIZE) as usize;

        if test_and_clear_bit(&mut w.base.pending_map, idx) {
            /* hlist_move_list: move chain into heads[hi] */
            heads[hi] = w.base.heads[idx];
            w.base.heads[idx] = -1;
            hi += 1;
            levels += 1;
        }
        if clk & LVL_CLK_MASK != 0 {
            break;
        }
        clk >>= LVL_CLK_SHIFT;
    }
    levels
}

fn next_pending_bucket(w: &World, offset: usize, clk: u64) -> i64 {
    let start = offset + clk as usize;
    let end = offset + LVL_SIZE as usize;

    let pos = find_next_bit(&w.base.pending_map, end, start);
    if pos < end {
        return (pos - start) as i64;
    }

    let pos = find_next_bit(&w.base.pending_map, start, offset);
    if pos < start {
        (pos + LVL_SIZE as usize - start) as i64
    } else {
        -1
    }
}

fn timer_recalc_next_expiry(w: &mut World) {
    let mut next = w.base.clk.wrapping_add(TIMER_NEXT_MAX_DELTA);
    let mut clk = w.base.clk;
    let mut offset = 0usize;

    for _lvl in 0..LVL_DEPTH {
        let pos = next_pending_bucket(w, offset, clk & LVL_MASK);
        let lvl_clk = clk & LVL_CLK_MASK;

        if pos >= 0 {
            let mut tmp = clk.wrapping_add(pos as u64);
            tmp <<= lvl_shift_for(_lvl);
            if time_before(tmp, next) {
                next = tmp;
            }
            if pos as u64 <= (LVL_CLK_DIV.wrapping_sub(lvl_clk)) & LVL_CLK_MASK {
                break;
            }
        }
        let adj = if lvl_clk != 0 { 1u64 } else { 0 };
        clk >>= LVL_CLK_SHIFT;
        clk = clk.wrapping_add(adj);
        offset += LVL_SIZE as usize;
    }

    w.base.next_expiry = next;
    w.base.next_expiry_recalc = false;
    w.base.timers_pending = next != w.base.clk.wrapping_add(TIMER_NEXT_MAX_DELTA);
}

fn lvl_shift_for(n: u64) -> u64 {
    n * LVL_CLK_SHIFT
}

fn run_timers(w: &mut World) {
    if w.base.running_timer != -1 {
        return;
    }

    while time_after_eq(w.jiffies, w.base.clk) && time_after_eq(w.jiffies, w.base.next_expiry) {
        let mut heads = vec![-1i32; LVL_DEPTH as usize];
        let levels = collect_expired_timers(w, &mut heads);

        w.base.clk = w.base.clk.wrapping_add(1);
        timer_recalc_next_expiry(w);

        let mut lv = levels;
        while lv > 0 {
            lv -= 1;
            expire_timers(w, &mut heads, lv as usize);
        }
    }
}

fn tw_init_base(w: &mut World) {
    w.base.heads = [-1; WHEEL_SIZE];
    w.base.pending_map = [0; PENDING_WORDS];
    w.base.clk = w.jiffies;
    w.base.next_expiry = w.jiffies.wrapping_add(TIMER_NEXT_MAX_DELTA);
    w.base.next_expiry_recalc = false;
    w.base.timers_pending = false;
    w.base.running_timer = -1;
}

/* ================= harness replica ================= */

fn xnext(xs: &mut u64) -> u64 {
    *xs ^= *xs << 13;
    *xs ^= *xs >> 7;
    *xs ^= *xs << 17;
    *xs
}

fn pick_delta(r: u64) -> u64 {
    match r % 12 {
        0 => 0,
        1 => 1 + (r >> 8) % 8,
        2 => 1 + (r >> 8) % 63,
        3 => 64 + (r >> 8) % 448,
        4 => 512 + (r >> 8) % 3500,
        5 => 4096 + (r >> 8) % 28000,
        6 => 32768 + (r >> 8) % 200000,
        7 => 262144 + (r >> 8) % 1500000,
        8 => 2097152 + (r >> 8) % 12000000,
        9 => (-((1 + (r >> 8) % 500) as i64)) as u64,
        10 => WHEEL_TIMEOUT_CUTOFF + (r >> 8) % 100000,
        _ => 1 + (r >> 8) % 1000,
    }
}

struct Fold(u64);
impl Fold {
    fn byte(&mut self, b: u64) {
        self.0 ^= b & 0xff;
        self.0 = self.0.wrapping_mul(1099511628211);
    }
    fn v(&mut self, v: u64) {
        for i in 0..8 {
            self.byte((v >> (i * 8)) & 0xff);
        }
    }
}

fn dump_state(w: &World, f: &mut Fold) {
    f.v(w.base.clk);
    f.v(w.base.next_expiry);
    f.v(w.base.timers_pending as u64);
    f.v(w.base.next_expiry_recalc as u64);
    f.v(w.jiffies);
    for i in 0..PENDING_WORDS {
        f.v(w.base.pending_map[i]);
    }
    for i in 0..WHEEL_SIZE {
        let mut cnt = 0u64;
        let mut cur = w.base.heads[i];
        while cur != -1 {
            f.v(0xB0 + cur as u64);
            cnt += 1;
            cur = w.pool[cur as usize].next;
        }
        f.v(0xE0 + cnt);
    }
    for i in 0..N {
        f.v(w.pool[i].expires);
        f.v(((w.pool[i].flags & TIMER_ARRAYMASK) >> TIMER_ARRAYSHIFT) as u64);
        f.v(timer_pending(&w.pool[i]) as u64);
        f.v(w.pool[i].function as u64);
    }
    f.v(0xF00D);
    for i in 0..w.xlog.len() {
        f.v(w.xlog[i]);
    }
    f.v(0xDEAD0000 + w.xlog.len() as u64);
}

fn new_world() -> World {
    World {
        base: Base {
            heads: [-1; WHEEL_SIZE],
            pending_map: [0; PENDING_WORDS],
            clk: 0,
            next_expiry: 0,
            next_expiry_recalc: false,
            timers_pending: false,
            running_timer: -1,
        },
        pool: [Timer {
            next: -1,
            in_list: false,
            expires: 0,
            function: 0,
            flags: 0,
        }; N],
        jiffies: 0,
        xlog: Vec::new(),
    }
}

fn tw_timer_init(w: &mut World, h: usize, which: bool) {
    w.pool[h].in_list = false;
    w.pool[h].next = -1;
    w.pool[h].function = if which { 2 } else { 1 };
    w.pool[h].flags = 0;
    w.pool[h].expires = 0;
}

fn reset_world(w: &mut World, xs: u64) {
    w.jiffies = 0x1000 + (xs % 0x400);
    for h in 0..N {
        w.pool[h] = Timer {
            next: -1,
            in_list: false,
            expires: 0,
            function: 1,
            flags: 0,
        };
    }
    /* inited[] is local to the scenario loop in C — mirrored there */
    w.xlog.clear();
    tw_init_base(w);
}

fn run_scenario(seed: u64, nops: i32) -> u64 {
    let mut xs: u64 = if seed != 0 { seed } else { 0x9E3779B97F4A7C15 };
    let mut f = Fold(1469598103934665603);
    let mut w = new_world();
    reset_world(&mut w, xs);
    let mut inited = [false; N];

    for _k in 0..nops {
        let r = xnext(&mut xs);
        let op = r % 16;
        let h = ((r >> 6) as usize) % N;
        let delta = pick_delta(r >> 12);

        if !inited[h] && op > 1 {
            tw_timer_init(&mut w, h, ((r >> 20) & 1) != 0);
            inited[h] = true;
        }

        match op {
            0 | 1 => {
                if !inited[h] {
                    tw_timer_init(&mut w, h, ((r >> 20) & 1) != 0);
                    inited[h] = true;
                }
                if !timer_pending(&w.pool[h]) {
                    w.pool[h].expires = w.jiffies.wrapping_add(delta);
                    add_timer(&mut w, h);
                }
            }
            2 | 3 => {
                let jiffy = w.jiffies;
                let ret = mod_timer_impl(&mut w, h, jiffy.wrapping_add(delta), 0);
                f.v(0xA000 + ret as u64);
            }
            4 => {
                let jiffy = w.jiffies;
                let ret =
                    mod_timer_impl(&mut w, h, jiffy.wrapping_add(delta), MOD_TIMER_PENDING_ONLY);
                f.v(0xB000 + ret as u64);
            }
            5 => {
                let jiffy = w.jiffies;
                let ret = mod_timer_impl(&mut w, h, jiffy.wrapping_add(delta), MOD_TIMER_REDUCE);
                f.v(0xC000 + ret as u64);
            }
            6 | 7 => {
                let ret = timer_delete_impl(&mut w, h, false);
                f.v(0xD000 + ret as u64);
            }
            8 => {
                let ret = timer_delete_impl(&mut w, h, true);
                f.v(0xE000 + ret as u64);
                let jiffy = w.jiffies;
                let ret2 = mod_timer_impl(&mut w, h, jiffy.wrapping_add(delta), 0);
                f.v(0xE100 + ret2 as u64);
                tw_timer_init(&mut w, h, ((r >> 21) & 1) != 0);
            }
            9 | 10 | 11 => {
                w.jiffies = w.jiffies.wrapping_add(1 + (r >> 24) % 6);
                run_timers(&mut w);
            }
            12 => {
                w.jiffies = w.jiffies.wrapping_add(30 + (r >> 24) % 400);
                run_timers(&mut w);
            }
            13 => {
                w.jiffies = w.jiffies.wrapping_add(5000 + (r >> 24) % 300000);
                run_timers(&mut w);
            }
            14 => {
                if !timer_pending(&w.pool[h]) && inited[h] {
                    w.pool[h].expires = w.jiffies.wrapping_sub(1 + (r >> 24) % 200);
                    add_timer(&mut w, h);
                }
            }
            _ => {
                run_timers(&mut w);
            }
        }
        dump_state(&w, &mut f);
    }
    f.0
}

/* ================= exports ================= */

pub fn wrap_tw_seq(seed: i64, nops_i: i64, seed2: i64) -> u64 {
    let a = run_scenario(seed as u64, ((nops_i & 0xff) as i32) + 40);
    let b = run_scenario(seed2 as u64, (((nops_i >> 8) & 0xff) as i32) + 40);
    a ^ b.wrapping_mul(0x9E3779B97F4A7C15)
}

pub fn wrap_tw_levels(seed: i64, _nops_i: i64, seed2: i64) -> u64 {
    let mut xs: u64 = if seed != 0 { seed as u64 } else { 1 };
    let mut f = Fold(1469598103934665603);
    let mut w = new_world();
    reset_world(&mut w, xs);

    for lvl in 0..8u64 {
        for off in 0..3u64 {
            let h = (lvl * 3 + off) as usize;
            tw_timer_init(&mut w, h, false);
            let d: u64 = if lvl == 0 {
                1 + off
            } else {
                lvl_start(lvl)
                    .wrapping_add(off.wrapping_mul(lvl_gran(lvl)))
                    .wrapping_add((seed2 % 7) as u64)
            };
            w.pool[h].expires = w.jiffies.wrapping_add(d);
            add_timer(&mut w, h);
        }
    }
    dump_state(&w, &mut f);

    let mut guard = 0;
    while w.base.timers_pending && guard < 4000 {
        let inc = 1 + (xs % 37);
        xs = xs.wrapping_add(1);
        w.jiffies = w.jiffies.wrapping_add(inc);
        run_timers(&mut w);
        dump_state(&w, &mut f);
        guard += 1;
    }
    f.0
}

pub fn wrap_tw_modpath(seed: i64, _nops_i: i64, seed2: i64) -> u64 {
    let mut xs: u64 = if seed2 != 0 { seed2 as u64 } else { 7 };
    let mut f = Fold(1469598103934665603);
    let mut w = new_world();
    reset_world(&mut w, xs);
    let mut inited = [false; N];

    for k in 0..90u64 {
        let r = xnext(&mut xs);
        let h = ((r >> 6) as usize) % 24;
        let d = pick_delta(r >> 12);
        if !inited[h] {
            tw_timer_init(&mut w, h, false);
            inited[h] = true;
        }
        if !timer_pending(&w.pool[h]) {
            w.pool[h].expires = w.jiffies.wrapping_add(d);
            add_timer(&mut w, h);
        } else {
            match r % 3 {
                0 => {
                    let e = w.pool[h].expires;
                    let ret = mod_timer_impl(&mut w, h, e, 0);
                    f.v(ret as u64);
                }
                1 => {
                    let jiffy = w.jiffies;
                    let ret = mod_timer_impl(&mut w, h, jiffy.wrapping_add((d % 64) + 1), 0);
                    f.v(ret as u64);
                }
                _ => {
                    let jiffy = w.jiffies;
                    let ret = mod_timer_impl(&mut w, h, jiffy.wrapping_add(d), MOD_TIMER_REDUCE);
                    f.v(ret as u64);
                }
            }
        }
        if k % 9 == 8 {
            w.jiffies = w.jiffies.wrapping_add((3 + seed % 5) as u64);
            run_timers(&mut w);
        }
        dump_state(&w, &mut f);
    }
    f.0
}
