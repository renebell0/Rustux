//! Rust port of `verdict.c` — the Surgeon verdict decision table.
//! Kept line-for-line with the C oracle; the kernel's
//! `surgeon::decide` and `ofd_revents` implement the same table.

pub fn surgeon_decide(
    mode: u64,
    policy_plus1: u64,
    has_rep: u64,
    class_general: u64,
    has_lock: u64,
    store_safe: u64,
) -> u64 {
    if has_rep == 0 {
        return 0;
    }
    if policy_plus1 == 1 {
        return 0;
    }
    let verdict = if mode != 0 {
        mode
    } else if policy_plus1 != 0 {
        policy_plus1 - 1
    } else {
        return 0;
    };
    if class_general == 0 || has_lock != 0 {
        return 0;
    }
    if store_safe == 0 {
        return 0;
    }
    if verdict == 1 || verdict == 2 {
        return verdict;
    }
    0
}

pub fn surgeon_poll_revents(head: u64, tail: u64) -> u64 {
    let mut r = 4u64;
    if head != tail {
        r |= 1;
    }
    r
}

pub fn surgeond_verdict(action: u64, insn_len: u64, flags: u64) -> u64 {
    if insn_len == 0 || insn_len > 15 {
        return 3;
    }
    if flags & 1 != 0 {
        return 3;
    }
    if action > 2 {
        return 3;
    }
    action
}
