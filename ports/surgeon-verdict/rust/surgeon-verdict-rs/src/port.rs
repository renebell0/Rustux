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
        return 4;
    }
    if flags & 1 != 0 {
        return 4;
    }
    if action > 3 {
        return 4;
    }
    action
}

#[allow(clippy::too_many_arguments)]
pub fn surgeon_patch_validate(
    insn_len: u64,
    patch_len: u64,
    class_general: u64,
    has_lock: u64,
    store_safe: u64,
    verify_ok: u64,
    rip_in_text: u64,
    shape_ok: u64,
) -> u64 {
    if insn_len == 0 || insn_len > 15 {
        return 0;
    }
    if patch_len != insn_len {
        return 0;
    }
    if class_general == 0 || has_lock != 0 || store_safe == 0 {
        return 0;
    }
    if verify_ok == 0 || rip_in_text == 0 || shape_ok == 0 {
        return 0;
    }
    1
}

pub fn surgeon_host_verdict(host_kind: u64, install_ok: u64, local_action: u64) -> u64 {
    if (1..=4).contains(&host_kind) && install_ok != 0 {
        return host_kind - 1;
    }
    if local_action > 3 {
        return 1;
    }
    if local_action == 3 && install_ok == 0 {
        return 1;
    }
    local_action
}
