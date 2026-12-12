//! The Rust port of `wrappers.c` + `rcu.c`: safe Rust; `lib.rs` exports
//! each function under its C name.
//!
//! Faithful port of the RCU core model in `rcu.c`/`rcu.h` (itself an
//! independent from-spec rendering of the documented RCU semantics in
//! include/linux/rcupdate.h and Documentation/RCU — there is no
//! ~/linux-ref tree on this machine; see ports/rcu/README.md).
//!
//! Model contract (single-CPU cooperative — per-CPU reader counters
//! collapse to one nesting counter, atomics to sequential ops, the
//! callback list to a fixed-capacity ring, exactly like the other klib
//! ports collapse their concurrency primitives):
//!  - Readers nest (`rcu_read_lock` bumps `readers`); an unbalanced
//!    unlock returns -EINVAL and bumps `warn` (the WARN_ON_ONCE analog).
//!  - `rcu_assign_pointer` publishes a value and bumps `pub_seq`, so a
//!    stale read is digest-visible. `rcu_dereference` outside a read
//!    section returns the value but bumps `warn` (the
//!    rcu_dereference_check() lockdep analog); `rcu_access_pointer` is
//!    the raw load with no check.
//!  - A grace period (GP) is numbered gp_seq+1 when it starts. It ends
//!    when every reader active at GP start has exited (`gp_blockers`
//!    drains on unlock — the rcu_report_qs_rdp() analog); readers that
//!    start after the GP started never extend it.
//!  - `rcu_call` stamps the callback with the next GP to complete: no
//!    active GP -> gp_seq+1, active GP -> gp_active+1 (the
//!    rcu_segcblist NEXT-segment rule: a callback queued during a GP
//!    waits for the FOLLOWING GP).
//!  - `rcu_synchronize` is the pollable single step of upstream's
//!    blocking call: it starts a GP if none is in flight and returns
//!    RCU_GP_DONE once a GP that began at or after the first call in
//!    the sequence has completed, RCU_GP_PENDING while readers block it.
//!  - `rcu_barrier` drains GPs until the callback queue is empty.
//!  - The callback queue is fixed at RCU_MAX_CB entries; enqueue past
//!    full returns -ENOMEM (the documented klib contract; upstream
//!    grows the list).

#![forbid(unsafe_code)]

pub const RCU_MAX_CB: usize = 32;
pub const RCU_MAX_FIRED: usize = 256;

pub const RCU_GP_DONE: u32 = 0;
pub const RCU_GP_PENDING: u32 = 1;

pub const RCU_CB_CALL: u8 = 0;
pub const RCU_CB_KFREE: u8 = 1;

// ---- state ------------------------------------------------------------

/// `struct rcu_cb`: one queued callback; `gp` is the GP number whose
/// completion fires it.
#[derive(Clone, Copy, Default)]
pub struct RcuCb {
    pub id: u32,
    pub arg: u64,
    pub gp: u64,
    pub kind: u8,
}

/// `struct rcu_state`: the whole RCU core — GP sequence, reader nesting,
/// published pointer, callback ring, fired-callback log.
#[derive(Clone)]
pub struct RcuState {
    pub gp_seq: u64,
    pub gp_active: u64,
    pub gp_blockers: u64,
    pub readers: u64,
    pub pub_seq: u64,
    pub ptr: u64,
    pub warn: u64,
    pub cb: [RcuCb; RCU_MAX_CB],
    pub cb_head: u32,
    pub cb_tail: u32,
    pub cb_len: u32,
    pub fired_id: [u32; RCU_MAX_FIRED],
    pub fired_arg: [u64; RCU_MAX_FIRED],
    pub fired_kind: [u8; RCU_MAX_FIRED],
    pub fired_n: u32,
}

impl Default for RcuState {
    fn default() -> Self {
        Self {
            gp_seq: 0,
            gp_active: 0,
            gp_blockers: 0,
            readers: 0,
            pub_seq: 0,
            ptr: 0,
            warn: 0,
            cb: [RcuCb::default(); RCU_MAX_CB],
            cb_head: 0,
            cb_tail: 0,
            cb_len: 0,
            fired_id: [0; RCU_MAX_FIRED],
            fired_arg: [0; RCU_MAX_FIRED],
            fired_kind: [0; RCU_MAX_FIRED],
            fired_n: 0,
        }
    }
}

/// `rcu_init`: zero the state.
pub fn rcu_init(s: &mut RcuState) {
    *s = RcuState::default();
}

/// `rcu_read_lock`: enter a read-side critical section (nesting).
pub fn rcu_read_lock(s: &mut RcuState) {
    s.readers += 1;
}

fn rcu_gp_complete(s: &mut RcuState) {
    s.gp_seq = s.gp_active;
    s.gp_active = 0;
    s.gp_blockers = 0;
    /* Callbacks fire FIFO; stamps are non-decreasing in enqueue order,
     * so everything at the head with gp <= gp_seq is due. */
    while s.cb_len > 0 {
        let c = s.cb[s.cb_head as usize];
        if c.gp > s.gp_seq {
            break;
        }
        let n = s.fired_n as usize;
        if n < RCU_MAX_FIRED {
            s.fired_id[n] = c.id;
            s.fired_arg[n] = c.arg;
            s.fired_kind[n] = c.kind;
            s.fired_n = n as u32 + 1;
        }
        s.cb_head = (s.cb_head + 1) % RCU_MAX_CB as u32;
        s.cb_len -= 1;
    }
}

/// `rcu_read_unlock`: leave a read-side critical section; the last
/// pre-GP reader out completes an in-flight GP inline.
pub fn rcu_read_unlock(s: &mut RcuState) -> i32 {
    if s.readers == 0 {
        s.warn += 1;
        return -22; /* -EINVAL: unbalanced unlock */
    }
    s.readers -= 1;
    if s.gp_active != 0 && s.gp_blockers > 0 {
        s.gp_blockers -= 1;
        if s.gp_blockers == 0 {
            rcu_gp_complete(s);
        }
    }
    0
}

/// `rcu_assign_pointer`: publish a value (release-store analog).
pub fn rcu_assign_pointer(s: &mut RcuState, v: u64) {
    s.ptr = v;
    s.pub_seq += 1;
}

/// `rcu_dereference`: acquire-load analog; warns outside a read section.
pub fn rcu_dereference(s: &mut RcuState) -> u64 {
    if s.readers == 0 {
        s.warn += 1;
    }
    s.ptr
}

/// `rcu_access_pointer`: raw load, no check.
pub fn rcu_access_pointer(s: &RcuState) -> u64 {
    s.ptr
}

/// `rcu_dereference_protected`: deref allowed only with update-side
/// protection held (`cond`); otherwise -EPERM and a warn.
pub fn rcu_dereference_protected(s: &mut RcuState, cond: i32, out: &mut u64) -> i32 {
    if cond == 0 {
        s.warn += 1;
        return -1; /* -EPERM: no update-side protection held */
    }
    *out = s.ptr;
    0
}

/// `rcu_call`: enqueue a callback for the next GP to complete.
pub fn rcu_call(s: &mut RcuState, id: u32, arg: u64, kind: u8) -> i32 {
    if s.cb_len as usize >= RCU_MAX_CB {
        return -12; /* -ENOMEM: fixed-capacity queue full */
    }
    /* NEXT-segment rule: a callback queued during a GP waits for the
     * following GP (gp_active+1); otherwise the next GP (gp_seq+1). */
    let stamp = if s.gp_active != 0 {
        s.gp_active + 1
    } else {
        s.gp_seq + 1
    };
    let c = &mut s.cb[s.cb_tail as usize];
    c.id = id;
    c.arg = arg;
    c.gp = stamp;
    c.kind = kind;
    s.cb_tail = (s.cb_tail + 1) % RCU_MAX_CB as u32;
    s.cb_len += 1;
    0
}

/// `kfree_rcu`: the deferred free — a call_rcu whose firing frees the
/// object (here: a KFREE-kind callback in the fired log).
pub fn rcu_kfree(s: &mut RcuState, obj: u32) -> i32 {
    rcu_call(s, obj, obj as u64, RCU_CB_KFREE)
}

/// `synchronize_rcu` (pollable single step): start a GP if none is in
/// flight; RCU_GP_DONE once a GP that began at or after the first call
/// in the sequence has completed, RCU_GP_PENDING while readers block it.
pub fn rcu_synchronize(s: &mut RcuState) -> u32 {
    if s.gp_active != 0 {
        /* A GP is in flight; it started before this call, so the
         * caller must wait for the NEXT GP. Poll again after it
         * completes (the last blocking unlock completes it). */
        if s.gp_blockers == 0 {
            rcu_gp_complete(s);
        } else {
            return RCU_GP_PENDING;
        }
    }
    s.gp_active = s.gp_seq + 1;
    s.gp_blockers = s.readers;
    if s.readers == 0 {
        rcu_gp_complete(s);
        return RCU_GP_DONE;
    }
    RCU_GP_PENDING
}

/// `rcu_barrier`: drain GPs until the callback queue is empty.
pub fn rcu_barrier(s: &mut RcuState) -> u32 {
    for _ in 0..RCU_MAX_CB + 2 {
        if s.cb_len == 0 {
            return RCU_GP_DONE;
        }
        if rcu_synchronize(s) == RCU_GP_PENDING {
            return RCU_GP_PENDING;
        }
    }
    if s.cb_len == 0 {
        RCU_GP_DONE
    } else {
        RCU_GP_PENDING
    }
}

/// `get_state_synchronize_rcu`: the current completed GP sequence.
pub fn rcu_get_state(s: &RcuState) -> u64 {
    s.gp_seq
}

/// `cond_synchronize_rcu`: 1 if a full GP has elapsed since `old`.
pub fn rcu_cond_synchronize(s: &RcuState, old: u64) -> i32 {
    if (s.gp_seq.wrapping_sub(old) as i64) > 0 {
        1
    } else {
        0
    }
}

/// Queued-callback count.
pub fn rcu_pending(s: &RcuState) -> u32 {
    s.cb_len
}

// ---- wrappers (mirror wrappers.c) ---------------------------------------

struct Fold {
    h: u64,
}

impl Fold {
    fn new() -> Self {
        Self {
            h: 0xcbf29ce484222325,
        }
    }
    fn fold(&mut self, v: u64) {
        self.h = (self.h ^ v).wrapping_mul(0x100000001b3);
    }
    fn fold_state(&mut self, s: &RcuState) {
        self.fold(s.gp_seq);
        self.fold(s.gp_active);
        self.fold(s.gp_blockers);
        self.fold(s.readers);
        self.fold(s.pub_seq);
        self.fold(s.ptr);
        self.fold(s.warn);
        self.fold(s.cb_len as u64);
        self.fold(s.fired_n as u64);
        let n = s.fired_n as usize;
        for ((&id, &arg), &kind) in s.fired_id[..n]
            .iter()
            .zip(s.fired_arg[..n].iter())
            .zip(s.fired_kind[..n].iter())
        {
            self.fold(id as u64);
            self.fold(arg);
            self.fold(kind as u64);
        }
    }
}

struct Rng {
    state: u64,
}

impl Rng {
    fn next(&mut self) -> u64 {
        let mut x = self.state;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.state = x;
        x.wrapping_mul(2685821657736338717)
    }
}

fn iabs64(x: i64) -> i64 {
    // Mirrors C `x < 0 ? -x : x` (wraps on i64::MIN, like gcc -O2).
    if x < 0 { x.wrapping_neg() } else { x }
}

/// `wrap_rcu_run` (`wrappers.c:64`).
pub fn wrap_rcu_run(seed: u64, nops_i: i64, seed2: i64) -> u64 {
    /* Op mixes: cumulative thresholds over r%100.
     * 0 = balanced, 1 = reader-heavy, 2 = writer-heavy. */
    const MIX0: [i32; 13] = [15, 30, 40, 50, 55, 65, 70, 80, 85, 90, 95, 98, 100];
    const MIX1: [i32; 13] = [30, 55, 60, 75, 85, 90, 90, 95, 95, 97, 99, 99, 100];
    const MIX2: [i32; 13] = [5, 10, 30, 35, 35, 55, 65, 80, 90, 95, 100, 100, 100];
    let m = match iabs64(seed2) % 3 {
        1 => &MIX1,
        2 => &MIX2,
        _ => &MIX0,
    };
    let nops = iabs64(nops_i) % 200;
    let mut s = RcuState::default();
    let mut rng = Rng { state: seed | 1 };
    let mut f = Fold::new();
    let mut seen = [0u64; 8];
    let mut nseen = 0usize;

    let mut i: i64 = 0;
    while i < nops {
        let r = rng.next();
        let t = (r % 100) as i32;
        f.fold(t as u64);
        if t < m[0] {
            rcu_read_lock(&mut s);
            f.fold(s.readers);
        } else if t < m[1] {
            f.fold(rcu_read_unlock(&mut s) as i64 as u64);
        } else if t < m[2] {
            let v = rng.next() % 1000003;
            rcu_assign_pointer(&mut s, v);
            f.fold(v);
        } else if t < m[3] {
            f.fold(rcu_dereference(&mut s));
            f.fold(s.readers);
        } else if t < m[4] {
            f.fold(rcu_access_pointer(&s));
        } else if t < m[5] {
            let id = (rng.next() % 8) as u32;
            let arg = rng.next() % 1000;
            f.fold(rcu_call(&mut s, id, arg, RCU_CB_CALL) as i64 as u64);
            f.fold(id as u64);
            f.fold(arg);
        } else if t < m[6] {
            let obj = (rng.next() % 8) as u32;
            f.fold(rcu_kfree(&mut s, obj) as i64 as u64);
            f.fold(obj as u64);
        } else if t < m[7] {
            let rc = rcu_synchronize(&mut s);
            f.fold(rc as u64);
            if nseen < 8 {
                seen[nseen] = s.gp_seq;
                nseen += 1;
            }
        } else if t < m[8] {
            f.fold(rcu_barrier(&mut s) as u64);
        } else if t < m[9] {
            let st = rcu_get_state(&s);
            f.fold(st);
            if nseen < 8 {
                seen[nseen] = st;
                nseen += 1;
            }
        } else if t < m[10] {
            let old = if nseen > 0 {
                seen[(rng.next() % nseen as u64) as usize]
            } else {
                0
            };
            f.fold(rcu_cond_synchronize(&s, old) as u64);
            f.fold(old);
        } else if t < m[11] {
            let mut out = 0u64;
            let cond = (rng.next() % 2) as i32;
            let rc = rcu_dereference_protected(&mut s, cond, &mut out);
            f.fold(rc as i64 as u64);
            f.fold(out);
            f.fold(cond as u64);
        } else {
            f.fold(rcu_pending(&s) as u64);
        }
        i += 1;
    }
    f.fold_state(&s);
    f.h
}

fn scen0() -> u64 {
    let mut s = RcuState::default();
    let mut f = Fold::new();
    f.fold(rcu_call(&mut s, 3, 100, RCU_CB_CALL) as i64 as u64);
    f.fold(rcu_synchronize(&mut s) as u64);
    f.fold(s.fired_n as u64);
    f.fold(s.fired_id[0] as u64);
    f.fold(s.fired_arg[0]);
    f.fold(s.fired_kind[0] as u64);
    f.fold_state(&s);
    f.h
}

fn scen1() -> u64 {
    let mut s = RcuState::default();
    let mut f = Fold::new();
    rcu_read_lock(&mut s);
    f.fold(rcu_call(&mut s, 1, 10, RCU_CB_CALL) as i64 as u64);
    f.fold(rcu_synchronize(&mut s) as u64);
    f.fold(s.fired_n as u64);
    f.fold(rcu_read_unlock(&mut s) as i64 as u64);
    f.fold(s.fired_n as u64);
    f.fold(s.fired_id[0] as u64);
    f.fold_state(&s);
    f.h
}

fn scen2() -> u64 {
    let mut s = RcuState::default();
    let mut f = Fold::new();
    rcu_read_lock(&mut s);
    rcu_read_lock(&mut s);
    f.fold(rcu_call(&mut s, 2, 20, RCU_CB_CALL) as i64 as u64);
    f.fold(rcu_synchronize(&mut s) as u64);
    f.fold(rcu_read_unlock(&mut s) as i64 as u64);
    f.fold(s.fired_n as u64);
    f.fold(s.gp_active);
    f.fold(rcu_read_unlock(&mut s) as i64 as u64);
    f.fold(s.fired_n as u64);
    f.fold(s.fired_id[0] as u64);
    f.fold_state(&s);
    f.h
}

fn scen3() -> u64 {
    let mut s = RcuState::default();
    let mut f = Fold::new();
    rcu_assign_pointer(&mut s, 7);
    rcu_read_lock(&mut s);
    f.fold(rcu_dereference(&mut s));
    rcu_assign_pointer(&mut s, 9);
    f.fold(rcu_dereference(&mut s));
    f.fold(rcu_read_unlock(&mut s) as i64 as u64);
    f.fold(rcu_dereference(&mut s));
    f.fold(s.warn);
    f.fold_state(&s);
    f.h
}

fn scen4() -> u64 {
    let mut s = RcuState::default();
    let mut f = Fold::new();
    let s0 = rcu_get_state(&s);
    f.fold(s0);
    f.fold(rcu_call(&mut s, 4, 40, RCU_CB_CALL) as i64 as u64);
    f.fold(rcu_synchronize(&mut s) as u64);
    f.fold(rcu_cond_synchronize(&s, s0) as u64);
    let s1 = rcu_get_state(&s);
    f.fold(s1);
    f.fold(rcu_cond_synchronize(&s, s1) as u64);
    f.fold_state(&s);
    f.h
}

fn scen5() -> u64 {
    let mut s = RcuState::default();
    let mut f = Fold::new();
    for i in 0..32 {
        f.fold(rcu_call(&mut s, i, (i * 10) as u64, RCU_CB_CALL) as i64 as u64);
    }
    f.fold(rcu_call(&mut s, 99, 990, RCU_CB_CALL) as i64 as u64);
    f.fold(rcu_pending(&s) as u64);
    f.fold(rcu_barrier(&mut s) as u64);
    f.fold(s.fired_n as u64);
    f.fold(rcu_pending(&s) as u64);
    f.fold_state(&s);
    f.h
}

fn scen6() -> u64 {
    let mut s = RcuState::default();
    let mut f = Fold::new();
    f.fold(rcu_read_unlock(&mut s) as i64 as u64);
    f.fold(s.warn);
    rcu_read_lock(&mut s);
    f.fold(rcu_read_unlock(&mut s) as i64 as u64);
    f.fold(s.warn);
    f.fold_state(&s);
    f.h
}

fn scen7() -> u64 {
    let mut s = RcuState::default();
    let mut f = Fold::new();
    let mut out = 0u64;
    f.fold(rcu_dereference_protected(&mut s, 0, &mut out) as i64 as u64);
    f.fold(s.warn);
    f.fold(rcu_dereference_protected(&mut s, 1, &mut out) as i64 as u64);
    f.fold(out);
    rcu_assign_pointer(&mut s, 5);
    f.fold(rcu_dereference_protected(&mut s, 1, &mut out) as i64 as u64);
    f.fold(out);
    f.fold_state(&s);
    f.h
}

fn scen8() -> u64 {
    let mut s = RcuState::default();
    let mut f = Fold::new();
    f.fold(rcu_call(&mut s, 5, 50, RCU_CB_CALL) as i64 as u64);
    f.fold(rcu_kfree(&mut s, 7) as i64 as u64);
    f.fold(rcu_call(&mut s, 5, 51, RCU_CB_CALL) as i64 as u64);
    f.fold(rcu_synchronize(&mut s) as u64);
    f.fold(s.fired_n as u64);
    f.fold(s.fired_id[0] as u64);
    f.fold(s.fired_arg[0]);
    f.fold(s.fired_kind[0] as u64);
    f.fold(s.fired_id[1] as u64);
    f.fold(s.fired_arg[1]);
    f.fold(s.fired_kind[1] as u64);
    f.fold(s.fired_id[2] as u64);
    f.fold(s.fired_arg[2]);
    f.fold(s.fired_kind[2] as u64);
    f.fold_state(&s);
    f.h
}

fn scen9() -> u64 {
    let mut s = RcuState::default();
    let mut f = Fold::new();
    rcu_read_lock(&mut s);
    f.fold(rcu_call(&mut s, 6, 60, RCU_CB_CALL) as i64 as u64);
    f.fold(rcu_synchronize(&mut s) as u64);
    f.fold(rcu_call(&mut s, 7, 70, RCU_CB_CALL) as i64 as u64);
    f.fold(rcu_read_unlock(&mut s) as i64 as u64);
    f.fold(s.fired_n as u64);
    f.fold(s.fired_id[0] as u64);
    f.fold(rcu_pending(&s) as u64);
    f.fold(rcu_synchronize(&mut s) as u64);
    f.fold(s.fired_n as u64);
    f.fold(s.fired_id[1] as u64);
    f.fold_state(&s);
    f.h
}

/// `wrap_rcu_scenario` (`wrappers.c:322`).
pub fn wrap_rcu_scenario(id: u64, _unused_a: i64, _unused_b: i64) -> u64 {
    match id % 10 {
        0 => scen0(),
        1 => scen1(),
        2 => scen2(),
        3 => scen3(),
        4 => scen4(),
        5 => scen5(),
        6 => scen6(),
        7 => scen7(),
        8 => scen8(),
        _ => scen9(),
    }
}
