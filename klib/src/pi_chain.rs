//! PI-futex chain logic (run-653): the pure decision core behind
//! FUTEX_LOCK_PI/UNLOCK_PI/TRYLOCK_PI and SCHED_DEADLINE PI
//! boosting, distilled from Linux v7.4-rc3 `kernel/futex/pi.c`
//! (`futex_lock_pi_atomic`: self-owned word is -EDEADLK, TID 0
//! takes over preserving FUTEX_OWNER_DIED, contended word gains
//! FUTEX_WAITERS), `kernel/locking/rtmutex.c`
//! (`rt_mutex_adjust_prio_chain`: the boost propagates owner ->
//! owner while the owner itself blocks, a cycle back to the
//! waiter is -EDEADLK, deboost is immediate on unlock) and
//! `kernel/sched/core.c` (`rt_mutex_setprio`: a DL donor lends
//! its dl entity to the owner — the owner runs with the donor's
//! scheduling deadline while the donor blocks).
//!
//! The kernel side (`kernel/src/user.rs`) keeps no pi_state
//! table: a blocked PI waiter records its owner pid, so the
//! wait-for graph is exactly the edge list this module walks.
//! The walk is bounded (PI_MAX_DEPTH) — Linux bounds its chain
//! walk the same way (max_lock_depth); past the bound the
//! verdict is TooDeep and the syscall answers -EDEADLK rather
//! than blocking on an unverifiable chain.

/// Futex word bits (include/uapi/linux/futex.h).
pub const FUTEX_WAITERS: u32 = 0x8000_0000;
pub const FUTEX_OWNER_DIED: u32 = 0x4000_0000;
pub const FUTEX_TID_MASK: u32 = 0x3fff_ffff;

/// Bounded chain walk: at most this many owner hops are
/// followed before the chain is refused as unverifiable.
pub const PI_MAX_DEPTH: u32 = 32;

/// Verdict codes, shared with the C reference in ports/pi-futex.
pub const PI_OK: u64 = 0;
pub const PI_DEADLOCK: u64 = 1;
pub const PI_CYCLE: u64 = 2;
pub const PI_TOO_DEEP: u64 = 3;

/// Robust-death codes for `robust_death_decide` (run-658).
pub const ROBUST_NONE: u64 = 0;
pub const ROBUST_MARK: u64 = 1;
pub const ROBUST_WAKE_ONLY: u64 = 2;

/// ROBUST_LIST_LIMIT (uapi futex.h): circular-list bound.
pub const ROBUST_LIST_LIMIT: u32 = 2048;

/// Decide one robust-list entry at owner death
/// (`handle_futex_death`, kernel/futex/core.c): the dying
/// thread truly holding the word gets it marked
/// `(word & FUTEX_WAITERS) | FUTEX_OWNER_DIED` (ROBUST_MARK;
/// the caller wakes one plain waiter when WAITERS was set
/// and the entry is non-PI, or hands off to the top PI
/// waiter preserving OWNER_DIED when PI). A word owned by
/// someone else is untouched, except the pending-op
/// lost-wakeup guard: pending + non-PI + (owner 0 or no
/// WAITERS) wakes one waiter without marking
/// (ROBUST_WAKE_ONLY). Returns (code, new_word).
pub fn robust_death_decide(word: u32, dying_tid: u32, pi: bool, pending: bool) -> (u64, u32) {
    let owner = word & FUTEX_TID_MASK;
    if owner != dying_tid {
        if pending && !pi && (owner == 0 || word & FUTEX_WAITERS == 0) {
            (ROBUST_WAKE_ONLY, word)
        } else {
            (ROBUST_NONE, word)
        }
    } else {
        (ROBUST_MARK, (word & FUTEX_WAITERS) | FUTEX_OWNER_DIED)
    }
}

/// Word-decision codes for `pi_word_decide`.
pub const PI_WORD_ACQUIRE: u64 = 0;
pub const PI_WORD_SELF: u64 = 1;
pub const PI_WORD_CONTENDED: u64 = 2;

/// Decide a PI futex word for a locker with tid `self_tid`
/// (futex_lock_pi_atomic's head): self-owned is deadlock,
/// TID 0 acquires (preserving OWNER_DIED, per the takeover
/// path), anything else is contended and the word gains the
/// WAITERS bit. Returns (code, new_word) where new_word is
/// the value to store for ACQUIRE and CONTENDED, and the
/// unchanged word for SELF.
pub fn pi_word_decide(word: u32, self_tid: u32) -> (u64, u32) {
    let tid = word & FUTEX_TID_MASK;
    if tid == self_tid && tid != 0 {
        (PI_WORD_SELF, word)
    } else if tid == 0 {
        (PI_WORD_ACQUIRE, (word & FUTEX_OWNER_DIED) | self_tid)
    } else {
        (PI_WORD_CONTENDED, word | FUTEX_WAITERS)
    }
}

/// Walk the wait-for chain from `start_owner` following
/// waiter -> owner edges. `self_pid` is the would-be waiter:
/// reaching it is a deadlock (the chain already waits,
/// transitively, on the task about to block). A cycle that
/// does not include self is reported separately — joining it
/// would hang, so the caller refuses it the same way, but
/// the distinction is kept for diagnostics. Returns
/// (verdict, terminal_owner, depth): on PI_OK the terminal
/// is the first owner that is not itself blocked on a PI
/// futex (the task the boost must reach), depth the hops
/// followed. Owner 0 (no owner) is PI_OK with terminal 0.
pub fn pi_chain_walk(edges: &[(u64, u64)], start_owner: u64, self_pid: u64) -> (u64, u64, u32) {
    let mut visited = [0u64; (PI_MAX_DEPTH + 1) as usize];
    let mut nvisited = 0usize;
    let mut cur = start_owner;
    let mut depth = 0u32;
    loop {
        if cur == 0 {
            return (PI_OK, 0, depth);
        }
        if cur == self_pid {
            return (PI_DEADLOCK, cur, depth);
        }
        if visited[..nvisited].contains(&cur) {
            return (PI_CYCLE, cur, depth);
        }
        if depth >= PI_MAX_DEPTH {
            return (PI_TOO_DEEP, cur, depth);
        }
        visited[nvisited] = cur;
        nvisited += 1;
        match edges.iter().find(|&&(w, _)| w == cur) {
            Some(&(_, owner)) => {
                cur = owner;
                depth += 1;
            }
            None => return (PI_OK, cur, depth),
        }
    }
}

/// Effective EDF deadline of a possibly-boosted owner: the
/// earlier of its own absolute deadline (only when it is an
/// admitted DL task) and the donor's. 0 means "no deadline"
/// (not in the EDF class). Comparison is wraparound-safe on
/// the tick-ns clock, like dl_time_before. A donor deadline
/// of 0 never boosts.
pub fn pi_boost_deadline(own_abs: u64, own_admitted: bool, donor_abs: u64) -> u64 {
    let own = if own_admitted { own_abs } else { 0 };
    if donor_abs == 0 {
        return own;
    }
    if own == 0 {
        return donor_abs;
    }
    if (donor_abs.wrapping_sub(own) as i64) < 0 {
        donor_abs
    } else {
        own
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn word_decide() {
        assert_eq!(pi_word_decide(0, 7), (PI_WORD_ACQUIRE, 7));
        assert_eq!(
            pi_word_decide(FUTEX_OWNER_DIED, 7),
            (PI_WORD_ACQUIRE, FUTEX_OWNER_DIED | 7)
        );
        assert_eq!(
            pi_word_decide(FUTEX_WAITERS, 7),
            (PI_WORD_ACQUIRE, 7),
            "waiters bit dropped on takeover with no kernel waiters"
        );
        assert_eq!(pi_word_decide(7, 7), (PI_WORD_SELF, 7));
        assert_eq!(
            pi_word_decide(FUTEX_WAITERS | 7, 7),
            (PI_WORD_SELF, FUTEX_WAITERS | 7)
        );
        assert_eq!(pi_word_decide(9, 7), (PI_WORD_CONTENDED, FUTEX_WAITERS | 9));
        assert_eq!(
            pi_word_decide(FUTEX_OWNER_DIED | 9, 7),
            (PI_WORD_CONTENDED, FUTEX_WAITERS | FUTEX_OWNER_DIED | 9)
        );
    }

    #[test]
    fn chain_walk() {
        // No owner / owner not blocked.
        assert_eq!(pi_chain_walk(&[], 0, 1), (PI_OK, 0, 0));
        assert_eq!(pi_chain_walk(&[], 5, 1), (PI_OK, 5, 0));
        // Direct self-deadlock and transitive deadlock.
        assert_eq!(pi_chain_walk(&[], 1, 1), (PI_DEADLOCK, 1, 0));
        let e = [(5, 6), (6, 1)];
        assert_eq!(pi_chain_walk(&e, 5, 1), (PI_DEADLOCK, 1, 2));
        // Transitive boost reaches the terminal owner.
        let e = [(5, 6), (6, 7)];
        assert_eq!(pi_chain_walk(&e, 5, 1), (PI_OK, 7, 2));
        // Foreign cycle.
        let e = [(5, 6), (6, 5)];
        assert_eq!(pi_chain_walk(&e, 5, 1), (PI_CYCLE, 5, 2));
        // Self-loop on the owner is a cycle, not our deadlock.
        let e = [(5, 5)];
        assert_eq!(pi_chain_walk(&e, 5, 1), (PI_CYCLE, 5, 1));
        // Depth bound: 40-long chain refused, 32-long accepted.
        let mut long = [(0u64, 0u64); 40];
        for i in 0..40 {
            long[i] = (100 + i as u64, 101 + i as u64);
        }
        assert_eq!(pi_chain_walk(&long, 100, 1).0, PI_TOO_DEEP);
        assert_eq!(pi_chain_walk(&long[..31], 100, 1), (PI_OK, 131, 31));
    }

    #[test]
    fn robust_death() {
        // Owner death marks OWNER_DIED, keeps WAITERS.
        assert_eq!(
            robust_death_decide(FUTEX_WAITERS | 7, 7, false, false),
            (ROBUST_MARK, FUTEX_WAITERS | FUTEX_OWNER_DIED)
        );
        assert_eq!(
            robust_death_decide(7, 7, true, false),
            (ROBUST_MARK, FUTEX_OWNER_DIED)
        );
        // Someone else's lock: untouched.
        assert_eq!(robust_death_decide(9, 7, false, false), (ROBUST_NONE, 9));
        assert_eq!(
            robust_death_decide(FUTEX_WAITERS | 9, 7, false, true),
            (ROBUST_NONE, FUTEX_WAITERS | 9),
            "pending guard needs owner 0 or no WAITERS"
        );
        // Pending-op lost-wakeup guard (non-PI only).
        assert_eq!(robust_death_decide(0, 7, false, true), (ROBUST_WAKE_ONLY, 0));
        assert_eq!(robust_death_decide(9, 7, false, true), (ROBUST_WAKE_ONLY, 9));
        assert_eq!(robust_death_decide(0, 7, true, true), (ROBUST_NONE, 0));
        assert_eq!(
            robust_death_decide(FUTEX_OWNER_DIED, 7, false, true),
            (ROBUST_WAKE_ONLY, FUTEX_OWNER_DIED)
        );
    }

    #[test]
    fn boost_deadline() {
        assert_eq!(pi_boost_deadline(0, false, 0), 0);
        assert_eq!(pi_boost_deadline(100, true, 0), 100);
        assert_eq!(pi_boost_deadline(100, false, 50), 50);
        assert_eq!(pi_boost_deadline(100, true, 50), 50);
        assert_eq!(pi_boost_deadline(100, true, 150), 100);
        assert_eq!(pi_boost_deadline(0, true, 50), 50);
        // Wraparound: donor just past the wrap is later.
        assert_eq!(pi_boost_deadline(u64::MAX - 10, true, 5), u64::MAX - 10);
        assert_eq!(pi_boost_deadline(5, true, u64::MAX - 10), u64::MAX - 10);
    }
}
