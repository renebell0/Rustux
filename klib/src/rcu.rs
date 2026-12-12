//! RCU core — read-copy-update grace periods (`kernel/rcu/tree.c`,
//! `include/linux/rcupdate.h`, `Documentation/RCU/`).
//!
//! Ported from `ports/rcu/rcu.c` (record → diff → gate, run-580) and
//! adopted here. The reference C is an independent from-spec model of
//! the documented RCU semantics — there is no `~/linux-ref` tree on
//! this machine; see `ports/rcu/README.md` for provenance.
//!
//! Until this module, every RCU variant in klib was an alias of the
//! plain path: `rb_link_node_rcu` / `__rb_change_child_rcu` /
//! `rb_find_rcu` are plain assignments and derefs, `ma_free_rcu`
//! frees immediately, `assoc_array_rcu_cleanup` runs synchronously,
//! the rhashtable table free runs inline. This module supplies the
//! missing half — the grace period: `call_rcu` defers the free until
//! every reader that was active when the grace period started has
//! exited, instead of freeing under a live reader.
//!
//! Model contract (single-CPU cooperative — per-CPU reader counters
//! collapse to one nesting counter, atomics to sequential ops, the
//! callback list to a fixed-capacity ring, exactly like the other
//! klib ports collapse their concurrency primitives):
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
//!
//! Caller contract (CVE-2026-98788): record the grace-period cookie
//! AFTER publishing, never before — `rcu_get_state` must be called
//! after `rcu_assign_pointer`; a state taken first lets a grace
//! period complete before readers have observed the new pointer, and
//! `cond_synchronize` then wrongly reports the old object as safe to
//! free. The model preserves this upstream ordering rule; it cannot
//! enforce it.
//!
//! Integration points (follow-up rung): route the deferred frees
//! through a shared `RcuState` — `maple_tree::ma_free_rcu`,
//! `assoc_array::rcu_cleanup`, the rhashtable bucket-table free
//! (`rcu_head_after_call_rcu` site), `radix_tree_node_rcu_free`, and
//! the rbtree RCU variants (whose publication half is already a plain
//! store in the single-threaded index model — the grace-period half
//! is what this module adds).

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

#[cfg(test)]
mod tests {
    use super::*;
    include!("rcu_tests.inc");
}
