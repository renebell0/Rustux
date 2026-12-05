pub mod port;

use port::Mlock;

struct H {
    h: u64,
}
impl H {
    fn new() -> Self {
        H {
            h: 1469598103934665603,
        }
    }
    fn mix(&mut self, x: u64) {
        for i in 0..8 {
            self.h ^= (x >> (i * 8)) & 0xff;
            self.h = self.h.wrapping_mul(1099511628211);
        }
    }
}

fn digest_state(h: &mut H, ml: &Mlock) {
    h.mix(ml.owner);
    h.mix(ml.first_waiter as u64);
    let mut nq = 0u64;
    if ml.first_waiter != 0 {
        let start = ml.first_waiter - 1;
        let mut p = start;
        loop {
            h.mix((p + 1) as u64); // task id = slot+1
            nq += 1;
            p = ml.slots[p].next;
            if p == start || nq >= 10 {
                break;
            }
        }
    }
    h.mix(nq);
    for b in ml.blocked.iter().skip(1) {
        h.mix(*b as u64);
    }
}

fn op_lock(h: &mut H, ml: &mut Mlock, t: usize) {
    let r = ml.lock_op(t);
    h.mix(0x10);
    h.mix(t as u64);
    h.mix(r as u64);
    digest_state(h, ml);
}
fn op_try(h: &mut H, ml: &mut Mlock, t: usize) {
    let r = ml.trylock(t);
    h.mix(0x20);
    h.mix(t as u64);
    h.mix(r as u64);
    digest_state(h, ml);
}
fn op_unlock(h: &mut H, ml: &mut Mlock, t: usize) {
    let r = ml.unlock_op(t);
    h.mix(0x30);
    h.mix(t as u64);
    h.mix(if r < 0 { 99 } else { r as u64 });
    digest_state(h, ml);
}
fn op_wake(h: &mut H, ml: &mut Mlock, t: usize) {
    let r = ml.wake_iter_op(t);
    h.mix(0x40);
    h.mix(t as u64);
    h.mix(if r < 0 { 99 } else { r as u64 });
    digest_state(h, ml);
}
fn op_abort(h: &mut H, ml: &mut Mlock, t: usize) {
    let r = ml.abort_op(t);
    h.mix(0x50);
    h.mix(t as u64);
    h.mix(if r < 0 { 99 } else { r as u64 });
    digest_state(h, ml);
}

macro_rules! scenario {
    ($name:ident, $body:expr) => {
        pub fn $name() -> u64 {
            let mut h = H::new();
            let mut ml = Mlock::new();
            h.mix(0xdead0000);
            let f: fn(&mut H, &mut Mlock) = $body;
            f(&mut h, &mut ml);
            h.h
        }
    };
}

scenario!(basic, |h, ml| {
    op_lock(h, ml, 1);
    op_unlock(h, ml, 1);
    op_lock(h, ml, 2);
    op_unlock(h, ml, 2);
});
scenario!(contend2, |h, ml| {
    op_lock(h, ml, 1);
    op_lock(h, ml, 2);
    op_unlock(h, ml, 1);
    op_wake(h, ml, 2);
    op_unlock(h, ml, 2);
});
scenario!(fifo3, |h, ml| {
    op_lock(h, ml, 1);
    op_lock(h, ml, 2);
    op_lock(h, ml, 3);
    op_lock(h, ml, 4);
    op_unlock(h, ml, 1);
    op_wake(h, ml, 2);
    op_unlock(h, ml, 2);
    op_wake(h, ml, 3);
    op_unlock(h, ml, 3);
    op_wake(h, ml, 4);
    op_unlock(h, ml, 4);
});
scenario!(handoff, |h, ml| {
    op_lock(h, ml, 1);
    op_lock(h, ml, 2);
    op_wake(h, ml, 2);
    op_unlock(h, ml, 1);
    op_wake(h, ml, 2);
    op_unlock(h, ml, 2);
});
scenario!(abort_tail, |h, ml| {
    op_lock(h, ml, 1);
    op_lock(h, ml, 2);
    op_lock(h, ml, 3);
    op_abort(h, ml, 3);
    op_unlock(h, ml, 1);
    op_wake(h, ml, 2);
    op_unlock(h, ml, 2);
});
scenario!(abort_sole, |h, ml| {
    op_lock(h, ml, 1);
    op_lock(h, ml, 2);
    op_abort(h, ml, 2);
    op_unlock(h, ml, 1);
    op_lock(h, ml, 3);
    op_unlock(h, ml, 3);
});
scenario!(trylock_race, |h, ml| {
    op_lock(h, ml, 1);
    op_try(h, ml, 2);
    op_try(h, ml, 1);
    op_unlock(h, ml, 1);
    op_try(h, ml, 2);
    op_unlock(h, ml, 2);
});
scenario!(wake_nonblocked, |h, ml| {
    op_wake(h, ml, 3);
    op_abort(h, ml, 1);
    op_lock(h, ml, 1);
    op_wake(h, ml, 1);
    op_unlock(h, ml, 1);
});
scenario!(barge_window, |h, ml| {
    op_lock(h, ml, 1);
    op_lock(h, ml, 2);
    op_unlock(h, ml, 1);
    op_lock(h, ml, 3);
    op_wake(h, ml, 2);
    op_unlock(h, ml, 3);
    op_wake(h, ml, 2);
    op_unlock(h, ml, 2);
});
scenario!(relock_same, |h, ml| {
    op_lock(h, ml, 1);
    op_unlock(h, ml, 1);
    op_lock(h, ml, 1);
    op_lock(h, ml, 2);
    op_unlock(h, ml, 1);
    op_wake(h, ml, 2);
    op_unlock(h, ml, 2);
});
scenario!(deep_queue, |h, ml| {
    op_lock(h, ml, 1);
    for t in 2..=6 {
        op_lock(h, ml, t);
    }
    for t in 2..=6 {
        op_unlock(h, ml, if t - 1 < 1 { 1 } else { t - 1 });
        op_wake(h, ml, t);
    }
    op_unlock(h, ml, 6);
});
scenario!(abort_head, |h, ml| {
    op_lock(h, ml, 1);
    op_lock(h, ml, 2);
    op_lock(h, ml, 3);
    op_unlock(h, ml, 1);
    op_wake(h, ml, 2);
    op_unlock(h, ml, 2);
    op_wake(h, ml, 3);
    op_unlock(h, ml, 3);
});
scenario!(fuzz, |h, ml| {
    let mut xs: u64 = 0x9e3779b97f4a7c15;
    for _ in 0..400 {
        xs ^= xs << 13;
        xs ^= xs >> 7;
        xs ^= xs << 17;
        let r = xs;
        let t = 1 + (r % 5) as usize;
        match (r >> 8) % 5 {
            0 => op_lock(h, ml, t),
            1 => op_try(h, ml, t),
            2 => op_unlock(h, ml, t),
            3 => op_wake(h, ml, t),
            _ => op_abort(h, ml, t),
        }
    }
});

fn fuzz_one(seed: u64, nops: usize) -> u64 {
    let mut h = H::new();
    let mut ml = Mlock::new();
    h.mix(0xdead0000);
    let mut xs: u64 = if seed != 0 { seed } else { 1 };
    for _ in 0..nops {
        xs ^= xs << 13;
        xs ^= xs >> 7;
        xs ^= xs << 17;
        let r = xs;
        let t = 1 + (r % 5) as usize;
        match (r >> 8) % 5 {
            0 => op_lock(&mut h, &mut ml, t),
            1 => op_try(&mut h, &mut ml, t),
            2 => op_unlock(&mut h, &mut ml, t),
            3 => op_wake(&mut h, &mut ml, t),
            _ => op_abort(&mut h, &mut ml, t),
        }
    }
    h.h
}

#[no_mangle]
pub extern "C" fn wrap_mutex_directed(_seed: i64, _nops_i: i64, sel: i64) -> u64 {
    let fns: [fn() -> u64; 13] = [
        basic,
        contend2,
        fifo3,
        handoff,
        abort_tail,
        abort_sole,
        trylock_race,
        wake_nonblocked,
        barge_window,
        relock_same,
        deep_queue,
        abort_head,
        fuzz,
    ];
    let n = fns.len() as i64;
    let mut i = sel % n;
    if i < 0 {
        i += n;
    }
    fns[i as usize]()
}

#[no_mangle]
pub extern "C" fn wrap_mutex_fuzz(seed: i64, nops_i: i64, seed2: i64) -> u64 {
    let n1 = ((nops_i & 0xff) + 40) as usize;
    let n2 = (((nops_i >> 8) & 0xff) + 40) as usize;
    let a = fuzz_one(seed as u64, n1);
    let b = fuzz_one(seed2 as u64, n2);
    a ^ (b.wrapping_mul(0x9E3779B97F4A7C15))
}
