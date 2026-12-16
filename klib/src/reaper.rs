//! Orphan-reaper choice — the decision half of Linux
//! `find_new_reaper` (kernel/exit.c, v7.4-rc3), ported as a pure
//! function so the record/diff harness in `ports/distro-reaper/`
//! can prove it case by case:
//!
//!   1. a live member of the dying task's own thread group,
//!   2. the nearest armed child-subreaper ancestor,
//!   3. the namespace init (child_reaper),
//!
//! in that order. Rustux divergence, declared: arm 3 fires only
//! when pid 1 has armed PR_SET_CHILD_SUBREAPER. In the suite image
//! pid 1 is just the first test ELF, not an init, and orphans keep
//! the ppid-0 marker the tty/job-control tests rely on; a real
//! distro init arms the flag and then adopts every root-namespace
//! orphan exactly like Linux's child_reaper. A non-root pid
//! namespace's orphans never fall through to the root init — they
//! belong to their namespace init (arm 3 with `ns_init`), and when
//! that is gone the namespace is being zapped, so no reaper.

/// Inputs to the reaper choice, already resolved by the caller
/// from the task table (0 = absent).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReaperInputs {
    /// Live thread-group sibling of the dying task.
    pub group_member: u64,
    /// Nearest armed child-subreaper ancestor.
    pub subreaper_ancestor: u64,
    /// Init of the orphan's own pid namespace (vpid 1), for
    /// non-root namespaces; 0 in the root namespace.
    pub ns_init: u64,
    /// Whether the orphan lives in a non-root pid namespace.
    pub in_pid_ns: bool,
    /// Global pid 1, if alive and not the dying task.
    pub global_init: u64,
    /// Whether pid 1 armed PR_SET_CHILD_SUBREAPER.
    pub global_init_armed: bool,
}

/// Choose the reaper pid for a dying task's children.
/// 0 = no reaper (the ppid-0 orphan marker).
pub fn choose_reaper(i: &ReaperInputs) -> u64 {
    if i.group_member != 0 {
        return i.group_member;
    }
    if i.in_pid_ns {
        // Namespace orphans stay in the namespace: ns-init first,
        // then an armed ancestor inside it (the caller only
        // resolves ancestors in the same namespace).
        if i.ns_init != 0 {
            return i.ns_init;
        }
        return i.subreaper_ancestor;
    }
    if i.subreaper_ancestor != 0 {
        return i.subreaper_ancestor;
    }
    if i.global_init_armed {
        return i.global_init;
    }
    0
}

#[cfg(test)]
mod tests {
    use super::*;

    fn base() -> ReaperInputs {
        ReaperInputs {
            group_member: 0,
            subreaper_ancestor: 0,
            ns_init: 0,
            in_pid_ns: false,
            global_init: 1,
            global_init_armed: false,
        }
    }

    #[test]
    fn group_member_wins_over_everything() {
        let mut i = base();
        i.group_member = 42;
        i.subreaper_ancestor = 7;
        i.global_init_armed = true;
        assert_eq!(choose_reaper(&i), 42);
    }

    #[test]
    fn subreaper_ancestor_beats_global_init() {
        let mut i = base();
        i.subreaper_ancestor = 7;
        i.global_init_armed = true;
        assert_eq!(choose_reaper(&i), 7);
    }

    #[test]
    fn armed_global_init_adopts() {
        let mut i = base();
        i.global_init_armed = true;
        assert_eq!(choose_reaper(&i), 1);
    }

    #[test]
    fn unarmed_global_init_keeps_ppid0_marker() {
        assert_eq!(choose_reaper(&base()), 0);
    }

    #[test]
    fn dead_global_init_adopts_nobody() {
        let mut i = base();
        i.global_init = 0;
        i.global_init_armed = true;
        assert_eq!(choose_reaper(&i), 0);
    }

    #[test]
    fn ns_orphan_goes_to_ns_init_not_root() {
        let mut i = base();
        i.in_pid_ns = true;
        i.ns_init = 99;
        i.global_init_armed = true;
        assert_eq!(choose_reaper(&i), 99);
    }

    #[test]
    fn ns_orphan_without_ns_init_never_falls_to_root() {
        let mut i = base();
        i.in_pid_ns = true;
        i.global_init_armed = true;
        assert_eq!(choose_reaper(&i), 0);
        i.subreaper_ancestor = 55;
        assert_eq!(choose_reaper(&i), 55);
    }
}
