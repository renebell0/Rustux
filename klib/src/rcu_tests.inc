// Unit tests for klib::rcu — mirrors ports/rcu/selftest.c (S0..S9) plus a
// seeded invariant + determinism sweep over the whole API.
fn fresh() -> RcuState {
    RcuState::default()
}

#[test]
fn s0_call_then_sync_no_readers_fires() {
    let mut s = fresh();
    assert_eq!(rcu_call(&mut s, 3, 100, RCU_CB_CALL), 0);
    assert_eq!(rcu_synchronize(&mut s), RCU_GP_DONE);
    assert_eq!(s.fired_n, 1);
    assert_eq!(s.fired_id[0], 3);
    assert_eq!(s.fired_arg[0], 100);
    assert_eq!(s.gp_seq, 1);
    assert_eq!(s.cb_len, 0);
}

#[test]
fn s1_reader_blocks_gp_last_unlock_completes() {
    let mut s = fresh();
    rcu_read_lock(&mut s);
    assert_eq!(rcu_call(&mut s, 1, 10, RCU_CB_CALL), 0);
    assert_eq!(rcu_synchronize(&mut s), RCU_GP_PENDING);
    assert_eq!(s.fired_n, 0);
    assert_eq!(s.gp_active, 1);
    assert_eq!(rcu_read_unlock(&mut s), 0);
    assert_eq!(s.fired_n, 1);
    assert_eq!(s.fired_id[0], 1);
    assert_eq!(s.gp_seq, 1);
}

#[test]
fn s2_nested_locks_gp_waits_for_last_unlock() {
    let mut s = fresh();
    rcu_read_lock(&mut s);
    rcu_read_lock(&mut s);
    assert_eq!(rcu_call(&mut s, 2, 20, RCU_CB_CALL), 0);
    assert_eq!(rcu_synchronize(&mut s), RCU_GP_PENDING);
    assert_eq!(rcu_read_unlock(&mut s), 0);
    assert_eq!(s.fired_n, 0);
    assert_eq!(s.gp_active, 1);
    assert_eq!(rcu_read_unlock(&mut s), 0);
    assert_eq!(s.fired_n, 1);
    assert_eq!(s.fired_id[0], 2);
}

#[test]
fn s3_publication_visible_deref_outside_warns() {
    let mut s = fresh();
    rcu_assign_pointer(&mut s, 7);
    rcu_read_lock(&mut s);
    assert_eq!(rcu_dereference(&mut s), 7);
    rcu_assign_pointer(&mut s, 9);
    assert_eq!(rcu_dereference(&mut s), 9);
    assert_eq!(rcu_read_unlock(&mut s), 0);
    assert_eq!(rcu_dereference(&mut s), 9);
    assert_eq!(s.warn, 1);
    assert_eq!(rcu_access_pointer(&s), 9);
    assert_eq!(s.warn, 1);
}

#[test]
fn s4_get_state_cond_synchronize() {
    let mut s = fresh();
    let s0 = rcu_get_state(&s);
    assert_eq!(s0, 0);
    assert_eq!(rcu_call(&mut s, 4, 40, RCU_CB_CALL), 0);
    assert_eq!(rcu_synchronize(&mut s), RCU_GP_DONE);
    assert_eq!(rcu_cond_synchronize(&s, s0), 1);
    let s1 = rcu_get_state(&s);
    assert_eq!(s1, 1);
    assert_eq!(rcu_cond_synchronize(&s, s1), 0);
}

#[test]
fn s5_queue_full_enomem_barrier_drains_fifo() {
    let mut s = fresh();
    for i in 0..32u32 {
        assert_eq!(rcu_call(&mut s, i, (i * 10) as u64, RCU_CB_CALL), 0);
    }
    assert_eq!(rcu_call(&mut s, 99, 990, RCU_CB_CALL), -12);
    assert_eq!(rcu_pending(&s), 32);
    assert_eq!(rcu_barrier(&mut s), RCU_GP_DONE);
    assert_eq!(s.fired_n, 32);
    assert_eq!(rcu_pending(&s), 0);
    for i in 0..32usize {
        assert_eq!(s.fired_id[i], i as u32);
        assert_eq!(s.fired_arg[i], (i * 10) as u64);
    }
}

#[test]
fn s6_unbalanced_unlock_einval() {
    let mut s = fresh();
    assert_eq!(rcu_read_unlock(&mut s), -22);
    assert_eq!(s.warn, 1);
    rcu_read_lock(&mut s);
    assert_eq!(rcu_read_unlock(&mut s), 0);
    assert_eq!(s.warn, 1);
}

#[test]
fn s7_deref_protected_needs_condition() {
    let mut s = fresh();
    let mut out = 0u64;
    assert_eq!(rcu_dereference_protected(&mut s, 0, &mut out), -1);
    assert_eq!(s.warn, 1);
    assert_eq!(rcu_dereference_protected(&mut s, 1, &mut out), 0);
    assert_eq!(out, 0);
    rcu_assign_pointer(&mut s, 5);
    assert_eq!(rcu_dereference_protected(&mut s, 1, &mut out), 0);
    assert_eq!(out, 5);
}

#[test]
fn s8_callbacks_fire_fifo_kfree_interleaved() {
    let mut s = fresh();
    assert_eq!(rcu_call(&mut s, 5, 50, RCU_CB_CALL), 0);
    assert_eq!(rcu_kfree(&mut s, 7), 0);
    assert_eq!(rcu_call(&mut s, 5, 51, RCU_CB_CALL), 0);
    assert_eq!(rcu_synchronize(&mut s), RCU_GP_DONE);
    assert_eq!(s.fired_n, 3);
    assert_eq!(
        (s.fired_id[0], s.fired_arg[0], s.fired_kind[0]),
        (5, 50, RCU_CB_CALL)
    );
    assert_eq!(
        (s.fired_id[1], s.fired_arg[1], s.fired_kind[1]),
        (7, 7, RCU_CB_KFREE)
    );
    assert_eq!(
        (s.fired_id[2], s.fired_arg[2], s.fired_kind[2]),
        (5, 51, RCU_CB_CALL)
    );
}

#[test]
fn s9_call_during_gp_waits_for_next_gp() {
    let mut s = fresh();
    rcu_read_lock(&mut s);
    assert_eq!(rcu_call(&mut s, 6, 60, RCU_CB_CALL), 0);
    assert_eq!(rcu_synchronize(&mut s), RCU_GP_PENDING);
    assert_eq!(rcu_call(&mut s, 7, 70, RCU_CB_CALL), 0);
    assert_eq!(rcu_read_unlock(&mut s), 0);
    assert_eq!(s.fired_n, 1);
    assert_eq!(s.fired_id[0], 6);
    assert_eq!(rcu_pending(&s), 1);
    assert_eq!(rcu_synchronize(&mut s), RCU_GP_DONE);
    assert_eq!(s.fired_n, 2);
    assert_eq!(s.fired_id[1], 7);
}

#[test]
fn late_reader_never_extends_gp() {
    let mut s = fresh();
    rcu_read_lock(&mut s);
    assert_eq!(rcu_call(&mut s, 8, 80, RCU_CB_CALL), 0);
    assert_eq!(rcu_synchronize(&mut s), RCU_GP_PENDING);
    rcu_read_lock(&mut s); // second reader starts mid-GP
    assert_eq!(rcu_read_unlock(&mut s), 0); // first reader out: GP ends
    assert_eq!(s.fired_n, 1);
    assert_eq!(s.gp_seq, 1);
    assert_eq!(rcu_read_unlock(&mut s), 0);
}

// Seeded sweep: same op mixes as ports/rcu/wrappers.c, checking the
// model invariants after every op and full determinism across runs.
fn sweep_once(seed: u64, nops: i64) -> RcuState {
    let mut rng_state = seed | 1;
    let mut next = move || {
        let mut x = rng_state;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        rng_state = x;
        x.wrapping_mul(2685821657736338717)
    };
    let mut s = fresh();
    let mut prev_gp = 0u64;
    let mut prev_fired = 0u32;
    let mut seen = [0u64; 8];
    let mut nseen = 0usize;
    let mut i = 0i64;
    while i < nops {
        let r = next();
        let t = (r % 100) as i32;
        match t {
            0..15 => rcu_read_lock(&mut s),
            15..30 => {
                let _ = rcu_read_unlock(&mut s);
            }
            30..40 => rcu_assign_pointer(&mut s, next() % 1000003),
            40..50 => {
                let _ = rcu_dereference(&mut s);
            }
            50..55 => {
                let _ = rcu_access_pointer(&s);
            }
            55..65 => {
                let id = (next() % 8) as u32;
                let _ = rcu_call(&mut s, id, next() % 1000, RCU_CB_CALL);
            }
            65..70 => {
                let _ = rcu_kfree(&mut s, (next() % 8) as u32);
            }
            70..80 => {
                let rc = rcu_synchronize(&mut s);
                if rc == RCU_GP_DONE {
                    assert!(s.gp_seq > prev_gp, "DONE must advance gp_seq");
                } else {
                    assert_ne!(s.gp_active, 0, "PENDING needs an in-flight GP");
                }
                if nseen < 8 {
                    seen[nseen] = s.gp_seq;
                    nseen += 1;
                }
            }
            80..85 => {
                let rc = rcu_barrier(&mut s);
                if rc == RCU_GP_DONE {
                    assert_eq!(s.cb_len, 0, "barrier DONE must drain the queue");
                }
            }
            85..90 => {
                let st = rcu_get_state(&s);
                if nseen < 8 {
                    seen[nseen] = st;
                    nseen += 1;
                }
            }
            90..95 => {
                let old = if nseen > 0 {
                    seen[(next() % nseen as u64) as usize]
                } else {
                    0
                };
                let _ = rcu_cond_synchronize(&s, old);
            }
            95..98 => {
                let mut out = 0u64;
                let cond = (next() % 2) as i32;
                let _ = rcu_dereference_protected(&mut s, cond, &mut out);
            }
            _ => {
                let _ = rcu_pending(&s);
            }
        }
        // Invariants after every op.
        assert!(s.cb_len as usize <= RCU_MAX_CB, "queue over capacity");
        assert!(s.gp_blockers <= s.readers, "blockers exceed live readers");
        assert!(s.gp_seq >= prev_gp, "gp_seq went backwards");
        assert!(s.fired_n >= prev_fired, "fired log shrank");
        if s.gp_active == 0 {
            assert_eq!(s.gp_blockers, 0, "blockers without a GP");
        }
        prev_gp = s.gp_seq;
        prev_fired = s.fired_n;
        i += 1;
    }
    s
}

fn states_equal(a: &RcuState, b: &RcuState) -> bool {
    a.gp_seq == b.gp_seq
        && a.gp_active == b.gp_active
        && a.gp_blockers == b.gp_blockers
        && a.readers == b.readers
        && a.pub_seq == b.pub_seq
        && a.ptr == b.ptr
        && a.warn == b.warn
        && a.cb_len == b.cb_len
        && a.fired_n == b.fired_n
        && a.fired_id[..a.fired_n as usize] == b.fired_id[..b.fired_n as usize]
        && a.fired_arg[..a.fired_n as usize] == b.fired_arg[..b.fired_n as usize]
        && a.fired_kind[..a.fired_n as usize] == b.fired_kind[..b.fired_n as usize]
}

#[test]
fn seeded_sweep_invariants_and_determinism() {
    for seed in [1u64, 42, 0xdeadbeef, 0x9e3779b97f4a7c15] {
        let a = sweep_once(seed, 200);
        let b = sweep_once(seed, 200);
        assert!(states_equal(&a, &b), "same seed must give the same state");
        // A fresh state must be reachable again: exit any readers the
        // random mix left inside their critical sections — a live
        // reader blocks the GP forever (RCU semantics, not a bug:
        // synchronize_rcu waits for all pre-existing read-side
        // critical sections) — then drain everything.
        let mut s = a;
        while s.readers > 0 {
            assert_eq!(rcu_read_unlock(&mut s), 0);
        }
        assert_eq!(rcu_barrier(&mut s), RCU_GP_DONE);
        assert_eq!(s.cb_len, 0);
    }
}
