#![allow(clippy::all)]
#![allow(dead_code)]
//! Rust port of the waitqueue harness: kernel/sched/wait.c core over
//! index-linked entries, reproducing the C harness digest exactly.

const N: usize = 96;
const LOGBUF: usize = 2048;

const WQ_FLAG_EXCLUSIVE: u32 = 0x01;
const WQ_FLAG_WOKEN: u32 = 0x02;
const WQ_FLAG_PRIORITY: u32 = 0x10;
const WQ_FLAG_POLL_EXCLUSIVE: u32 = 0x20;

const TASK_RUNNING: u32 = 0;
const TASK_INTERRUPTIBLE: u32 = 0x1;
const TASK_UNINTERRUPTIBLE: u32 = 0x2;
const TASK_NORMAL: u32 = TASK_INTERRUPTIBLE | TASK_UNINTERRUPTIBLE;

const EBUSY: i64 = 16;

/* func tags: 1 autoremove, 2 noop, 3 claim, 4 woken (matches dump encoding) */
#[derive(Clone, Copy)]
struct Entry {
    flags: u32,
    state: u32,
    func: u8,
    /* circular doubly-linked list; nodes are entry indices 0..N,
     * sentinels are SENT0/SENT1 for the two heads */
    next: i32,
    prev: i32,
    linked: bool, /* entry list non-empty (next/prev != self) */
}

const SENT0: i32 = -1;
const SENT1: i32 = -2;

struct World {
    e: [Entry; N],
    hnext: [i32; 2],
    hprev: [i32; 2],
    wlog: Vec<u64>,
}

fn node_next(w: &World, n: i32) -> i32 {
    if n == SENT0 {
        w.hnext[0]
    } else if n == SENT1 {
        w.hnext[1]
    } else {
        w.e[n as usize].next
    }
}
fn node_prev(w: &World, n: i32) -> i32 {
    if n == SENT0 {
        w.hprev[0]
    } else if n == SENT1 {
        w.hprev[1]
    } else {
        w.e[n as usize].prev
    }
}
fn set_next(w: &mut World, n: i32, v: i32) {
    if n == SENT0 {
        w.hnext[0] = v
    } else if n == SENT1 {
        w.hnext[1] = v
    } else {
        w.e[n as usize].next = v
    }
}
fn set_prev(w: &mut World, n: i32, v: i32) {
    if n == SENT0 {
        w.hprev[0] = v
    } else if n == SENT1 {
        w.hprev[1] = v
    } else {
        w.e[n as usize].prev = v
    }
}

fn list_add_at(w: &mut World, e: usize, head: i32) {
    /* insert right after `head` node */
    let nxt = node_next(w, head);
    set_prev(w, nxt, e as i32);
    w.e[e].next = nxt;
    w.e[e].prev = head;
    set_next(w, head, e as i32);
    w.e[e].linked = true;
}

fn list_add_tail(w: &mut World, e: usize, hd: usize) {
    let sent = if hd == 0 { SENT0 } else { SENT1 };
    let p = node_prev(w, sent);
    set_next(w, p, e as i32);
    w.e[e].prev = p;
    w.e[e].next = sent;
    set_prev(w, sent, e as i32);
    w.e[e].linked = true;
}

fn list_del_init(w: &mut World, e: usize) {
    let p = w.e[e].prev;
    let n = w.e[e].next;
    set_next(w, p, n);
    set_prev(w, n, p);
    w.e[e].next = e as i32;
    w.e[e].prev = e as i32;
    w.e[e].linked = false;
}

fn list_empty_entry(w: &World, e: usize) -> bool {
    !w.e[e].linked
}

fn head_empty(w: &World, hd: usize) -> bool {
    let sent = if hd == 0 { SENT0 } else { SENT1 };
    node_next(w, sent) == sent
}

fn add_wait_queue_internal(w: &mut World, hd: usize, e: usize) {
    /* __add_wait_queue: insert after the last consecutive priority entry
     * at the front (or after sentinel if none) */
    let sent = if hd == 0 { SENT0 } else { SENT1 };
    let mut head = sent;
    let mut cur = node_next(w, sent);
    while cur != sent {
        if w.e[cur as usize].flags & WQ_FLAG_PRIORITY == 0 {
            break;
        }
        head = cur;
        cur = node_next(w, cur);
    }
    list_add_at(w, e, head);
}

fn add_wait_queue(w: &mut World, hd: usize, e: usize) {
    w.e[e].flags &= !WQ_FLAG_EXCLUSIVE;
    add_wait_queue_internal(w, hd, e);
}

fn add_wait_queue_exclusive(w: &mut World, hd: usize, e: usize) {
    w.e[e].flags |= WQ_FLAG_EXCLUSIVE;
    list_add_tail(w, e, hd);
}

fn add_wait_queue_priority(w: &mut World, hd: usize, e: usize) {
    w.e[e].flags |= WQ_FLAG_PRIORITY;
    add_wait_queue_internal(w, hd, e);
}

fn add_wait_queue_priority_exclusive(w: &mut World, hd: usize, e: usize) -> i64 {
    if !head_empty(w, hd) {
        let first = node_next(w, if hd == 0 { SENT0 } else { SENT1 });
        if w.e[first as usize].flags & WQ_FLAG_PRIORITY != 0 {
            return -EBUSY;
        }
    }
    w.e[e].flags |= WQ_FLAG_EXCLUSIVE | WQ_FLAG_PRIORITY;
    /* list_add(&e->entry, &head->head): right after sentinel = front */
    list_add_at(w, e, if hd == 0 { SENT0 } else { SENT1 });
    0
}

fn remove_wait_queue(w: &mut World, e: usize) {
    /* list_del in C leaves poison; harness reinits after — same outcome */
    list_del_init(w, e);
}

/* wake functions: mirror the C harness exactly */
fn default_wake(w: &mut World, e: usize, mode: u32, key: u64) -> i32 {
    if w.e[e].state & mode != 0 {
        w.e[e].state = TASK_RUNNING;
        if w.wlog.len() < LOGBUF {
            w.wlog.push((e as u64) | (key << 16));
        }
        1
    } else {
        0
    }
}

fn call_func(w: &mut World, e: usize, mode: u32, key: u64) -> i32 {
    match w.e[e].func {
        2 => 0, /* custom_noop */
        3 => {
            /* custom_claim */
            if w.e[e].state & mode != 0 {
                w.e[e].state = TASK_RUNNING;
                if w.wlog.len() < LOGBUF {
                    w.wlog.push(0xC0000 | e as u64);
                }
                1
            } else {
                0
            }
        }
        4 => {
            /* woken_wake_function */
            w.e[e].flags |= WQ_FLAG_WOKEN;
            default_wake(w, e, mode, key)
        }
        _ => {
            /* autoremove */
            let ret = default_wake(w, e, mode, key);
            if ret != 0 {
                list_del_init(w, e);
            }
            ret
        }
    }
}

fn wake_up_common(w: &mut World, hd: usize, mode: u32, nr_exclusive: i32, key: u64) -> i32 {
    let mut nr_exclusive = nr_exclusive;
    let mut poll_woken = false;
    let sent = if hd == 0 { SENT0 } else { SENT1 };
    let mut cur = node_next(w, sent);

    while cur != sent {
        let e = cur as usize;
        let nxt = node_next(w, cur);
        let flags = w.e[e].flags;

        if (flags & WQ_FLAG_POLL_EXCLUSIVE) != 0 && poll_woken {
            cur = nxt;
            continue;
        }
        let ret = call_func(w, e, mode, key);
        if ret < 0 {
            break;
        }
        if ret == 0 {
            cur = nxt;
            continue;
        }
        if flags & WQ_FLAG_POLL_EXCLUSIVE != 0 {
            poll_woken = nr_exclusive > 0;
        } else if (flags & WQ_FLAG_EXCLUSIVE) != 0 {
            nr_exclusive -= 1;
            if nr_exclusive == 0 {
                break;
            }
        }
        cur = nxt;
    }
    nr_exclusive
}

fn wake_up_lock(w: &mut World, hd: usize, mode: u32, nr_exclusive: i32, key: u64) -> i32 {
    let remaining = wake_up_common(w, hd, mode, nr_exclusive, key);
    nr_exclusive - remaining
}

fn prepare_to_wait(w: &mut World, hd: usize, e: usize) {
    w.e[e].flags &= !WQ_FLAG_EXCLUSIVE;
    if list_empty_entry(w, e) {
        add_wait_queue_internal(w, hd, e);
    }
}

fn prepare_to_wait_exclusive(w: &mut World, hd: usize, e: usize) -> i64 {
    let mut was_empty = false;
    w.e[e].flags |= WQ_FLAG_EXCLUSIVE;
    if list_empty_entry(w, e) {
        was_empty = head_empty(w, hd);
        list_add_tail(w, e, hd);
    }
    was_empty as i64
}

fn prepare_to_wait_event(w: &mut World, hd: usize, e: usize) -> i64 {
    if list_empty_entry(w, e) {
        if w.e[e].flags & WQ_FLAG_EXCLUSIVE != 0 {
            list_add_tail(w, e, hd);
        } else {
            add_wait_queue_internal(w, hd, e);
        }
    }
    0
}

fn finish_wait(w: &mut World, e: usize) {
    if !list_empty_entry(w, e) {
        list_del_init(w, e);
    }
}

/* ================= harness replica ================= */

fn xnext(xs: &mut u64) -> u64 {
    *xs ^= *xs << 13;
    *xs ^= *xs >> 7;
    *xs ^= *xs << 17;
    *xs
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

fn new_world() -> World {
    World {
        e: [Entry {
            flags: 0,
            state: 0,
            func: 1,
            next: 0,
            prev: 0,
            linked: false,
        }; N],
        hnext: [SENT0, SENT1],
        hprev: [SENT0, SENT1],
        wlog: Vec::new(),
    }
}

fn einit(w: &mut World, h: usize, fnkind: u8) {
    let selfi = h as i32;
    w.e[h] = Entry {
        flags: 0,
        state: if h % 3 == 0 {
            TASK_UNINTERRUPTIBLE
        } else {
            TASK_INTERRUPTIBLE
        },
        func: match fnkind {
            1 => 2,
            2 => 3,
            3 => 4,
            _ => 1,
        },
        next: selfi,
        prev: selfi,
        linked: false,
    };
}

fn reset_world(w: &mut World, seed: u64) -> u64 {
    for h in 0..N {
        einit(w, h, 0);
    }
    w.hnext = [SENT0, SENT1];
    w.hprev = [SENT0, SENT1];
    w.wlog.clear();
    if seed != 0 { seed } else { 0x9E3779B97F4A7C15 }
}

fn dump_state(w: &World, f: &mut Fold, _inited: &[bool; N]) {
    for hd in 0..2 {
        let sent = if hd == 0 { SENT0 } else { SENT1 };
        let mut cnt = 0u64;
        let mut cur = node_next(w, sent);
        while cur != sent {
            let e = cur as usize;
            f.v(0x100 + e as u64);
            f.v(0x200 + w.e[e].flags as u64);
            cnt += 1;
            cur = node_next(w, cur);
        }
        f.v(0x300 + cnt);
    }
    for i in 0..N {
        f.v(w.e[i].flags as u64);
        f.v(w.e[i].state as u64);
        f.v(w.e[i].func as u64);
        f.v(list_empty_entry(w, i) as u64);
    }
    f.v(0xF00D);
    for i in 0..w.wlog.len() {
        f.v(w.wlog[i]);
    }
    f.v(0xBEEF0000 + w.wlog.len() as u64);
}

fn run_scenario(seed: u64, nops: i32) -> u64 {
    let mut f = Fold(1469598103934665603);
    let mut w = new_world();
    let mut xs = reset_world(&mut w, seed);
    let mut inited = [false; N];
    /* inited tracking: C reset_world einit()s all then zeroes inited —
     * entries start linked:false either way, so only inited[] matters */

    for _k in 0..nops {
        let r = xnext(&mut xs);
        let op = r % 20;
        let h = ((r >> 6) as usize) % N;
        let hd = ((r >> 13) & 1) as usize;
        let nr = 1 + ((r >> 14) % 4) as i32;

        if !inited[h] && op != 15 {
            einit(&mut w, h, 0);
            inited[h] = true;
        }

        match op {
            0 | 1 => {
                if list_empty_entry(&w, h) || !inited[h] {
                    einit(&mut w, h, ((r >> 20) % 4) as u8);
                    inited[h] = true;
                }
                w.e[h].state = TASK_INTERRUPTIBLE;
                if list_empty_entry(&w, h) {
                    add_wait_queue(&mut w, hd, h);
                }
            }
            2 | 3 => {
                if list_empty_entry(&w, h) || !inited[h] {
                    einit(&mut w, h, ((r >> 20) % 4) as u8);
                    inited[h] = true;
                }
                w.e[h].state = TASK_UNINTERRUPTIBLE;
                if list_empty_entry(&w, h) {
                    add_wait_queue_exclusive(&mut w, hd, h);
                }
            }
            4 => {
                if list_empty_entry(&w, h) || !inited[h] {
                    einit(&mut w, h, 0);
                    inited[h] = true;
                }
                if list_empty_entry(&w, h) {
                    add_wait_queue_priority(&mut w, hd, h);
                }
            }
            5 => {
                if list_empty_entry(&w, h) || !inited[h] {
                    einit(&mut w, h, 0);
                    inited[h] = true;
                }
                if list_empty_entry(&w, h) {
                    let ret = add_wait_queue_priority_exclusive(&mut w, hd, h);
                    f.v((0x500 + ret + 64) as u64);
                }
            }
            6 | 7 => {
                remove_wait_queue(&mut w, h);
                inited[h] = true;
            }
            8 => {
                prepare_to_wait(&mut w, hd, h);
            }
            9 => {
                let ret = prepare_to_wait_exclusive(&mut w, hd, h);
                f.v(0x900 + ret as u64);
            }
            10 => {
                let ret = prepare_to_wait_event(&mut w, hd, h);
                f.v(0xA00 + ret as u64);
            }
            11 => {
                finish_wait(&mut w, h);
            }
            12 => {
                let ret = wake_up_lock(&mut w, hd, TASK_NORMAL, 1, 0);
                f.v((0xC00 + ret) as u64);
            }
            13 => {
                let ret = wake_up_lock(&mut w, hd, TASK_NORMAL, nr, 0);
                f.v((0xD00 + ret) as u64);
            }
            14 => {
                let ret = wake_up_lock(&mut w, hd, TASK_NORMAL, 0, 0);
                f.v((0xE00 + ret) as u64);
            }
            15 => {
                let key = 1 + (r >> 20) % 4;
                let ret = wake_up_lock(&mut w, hd, TASK_INTERRUPTIBLE, nr, key);
                f.v((0xF00 + ret) as u64);
            }
            16 => {
                wake_up_common(&mut w, hd, TASK_NORMAL, nr, 0);
            }
            17 => {
                wake_up_common(&mut w, hd, TASK_UNINTERRUPTIBLE, 1, (r >> 20) % 8);
            }
            18 => {
                if list_empty_entry(&w, h) || !inited[h] {
                    einit(&mut w, h, 0);
                    inited[h] = true;
                }
                w.e[h].flags |= WQ_FLAG_POLL_EXCLUSIVE;
                w.e[h].state = TASK_INTERRUPTIBLE;
                if list_empty_entry(&w, h) {
                    list_add_tail(&mut w, h, hd);
                }
            }
            _ => {
                if w.e[h].state == TASK_RUNNING {
                    w.e[h].state = if (r >> 22) & 1 != 0 {
                        TASK_INTERRUPTIBLE
                    } else {
                        TASK_UNINTERRUPTIBLE
                    };
                }
                if list_empty_entry(&w, h) {
                    add_wait_queue_internal(&mut w, hd, h);
                }
            }
        }
        dump_state(&w, &mut f, &inited);
    }
    f.0
}

pub fn wrap_wq_seq(seed: i64, nops_i: i64, seed2: i64) -> u64 {
    let a = run_scenario(seed as u64, ((nops_i & 0xff) as i32) + 30);
    let b = run_scenario(seed2 as u64, (((nops_i >> 8) & 0xff) as i32) + 30);
    a ^ b.wrapping_mul(0x9E3779B97F4A7C15)
}

pub fn wrap_wq_order(seed: i64, _nops_i: i64, seed2: i64) -> u64 {
    let mut f = Fold(1469598103934665603);
    let mut w = new_world();
    reset_world(&mut w, seed as u64);
    let inited = [true; N];

    for i in 0..24usize {
        einit(&mut w, i, 0);
        match i % 4 {
            0 => add_wait_queue_priority(&mut w, 0, i),
            1 => add_wait_queue(&mut w, 0, i),
            2 => add_wait_queue_exclusive(&mut w, 0, i),
            _ => {
                w.e[i].flags |= WQ_FLAG_POLL_EXCLUSIVE;
                list_add_tail(&mut w, i, 0);
            }
        }
        dump_state(&w, &mut f, &inited);
    }
    for i in 0..12usize {
        let ret = wake_up_lock(
            &mut w,
            0,
            TASK_NORMAL,
            1 + (i % 3) as i32,
            (seed2 & 3) as u64,
        );
        f.v((0x2000 + ret) as u64);
        dump_state(&w, &mut f, &inited);
        for j in 0..24usize {
            if w.e[j].state == TASK_RUNNING {
                w.e[j].state = TASK_INTERRUPTIBLE;
            }
        }
    }
    f.0
}
