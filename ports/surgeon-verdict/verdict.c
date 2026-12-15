/* Reference model of the Ring 0 Surgeon verdict logic (run-647, run-655).
 *
 * This is the C oracle for the decision table the kernel implements
 * in kernel/src/surgeon.rs::decide, the /dev/surgeon poll readiness
 * in kernel/src/user.rs::ofd_revents, and the dumb-policy daemon
 * verdict in kernel/user/surgeond.c. The semantics come from
 * docs/ring0-surgeon.md (decision contract) and Linux's devkmsg_poll
 * shape (kernel/printk/printk.c: poll_wait + EPOLLIN iff a record
 * is unread; writes never block, so POLLOUT is always reported).
 *
 * Encodings (all unsigned long so the rust-anything bridge is exact):
 *   action: 0 = KILL_TASK, 1 = SKIP, 2 = PATCH
 *   policy_plus1: 0 = no rule, 1 = KILL rule, 2 = SKIP, 3 = PATCH
 */

/* decide(): one-shot armed mode vs daemon policy rule.
 * An explicit KILL rule is a deny verdict: it wins over an armed
 * one-shot mode (the daemon's standing decision outranks a test
 * hook). SKIP/PATCH from either source still pass the whitelist:
 * decodable, General class, no LOCK prefix, skip-safe store. */
unsigned long surgeon_decide(unsigned long mode, unsigned long policy_plus1,
                             unsigned long has_rep, unsigned long class_general,
                             unsigned long has_lock, unsigned long store_safe)
{
    unsigned long verdict;
    if (!has_rep)
        return 0; /* undecodable: KILL_TASK */
    if (policy_plus1 == 1)
        return 0; /* explicit KILL verdict overrides everything */
    if (mode != 0)
        verdict = mode;
    else if (policy_plus1 != 0)
        verdict = policy_plus1 - 1;
    else
        return 0; /* no verdict source: fail-safe KILL_TASK */
    if (!class_general || has_lock)
        return 0;
    if (!store_safe)
        return 0;
    if (verdict == 1 || verdict == 2)
        return verdict;
    return 0;
}

/* ofd_revents() for /dev/surgeon: POLLIN (1) iff the CrashRecord
 * ring holds an unread record (head != tail, monotonic counters),
 * POLLOUT (4) always (policy writes never block). */
unsigned long surgeon_poll_revents(unsigned long head, unsigned long tail)
{
    unsigned long r = 4; /* POLLOUT */
    if (head != tail)
        r |= 1; /* POLLIN */
    return r;
}

/* surgeond verdict for one CrashRecord: install a rule with the
 * configured action only when the record carries a decodable
 * instruction (1..15 bytes) without a LOCK prefix; otherwise
 * install nothing (4). Actions: 0 kill, 1 skip, 2 patch (kernel
 * sled), 3 patch-bytes (run-655 proposer bytes). The kernel
 * whitelist remains the real enforcement boundary — this is the
 * daemon being dumb on purpose, but not so dumb it asks for
 * locked-store surgery. */
unsigned long surgeond_verdict(unsigned long action, unsigned long insn_len,
                               unsigned long flags)
{
    if (insn_len == 0 || insn_len > 15)
        return 4;
    if (flags & 1)
        return 4; /* LOCK prefix: never ask */
    if (action > 3)
        return 4;
    return action;
}

/* run-655 install-time patch-bytes validation (kernel
 * validate_patch_rule + klib validate_patch_proposal, modeled):
 * accept (1) only when every gate holds — exact length equality
 * 1..15, General class, no LOCK, skip-safe store, patch bytes tile
 * with NOP/xor-idiom only (verify_ok), single site inside .text
 * (rip_in_text), and the strict command shape (reserved/padding
 * zero). Any single failure refuses (0): the barrier is a
 * conjunction, never a score. */
unsigned long surgeon_patch_validate(unsigned long insn_len,
                                     unsigned long patch_len,
                                     unsigned long class_general,
                                     unsigned long has_lock,
                                     unsigned long store_safe,
                                     unsigned long verify_ok,
                                     unsigned long rip_in_text,
                                     unsigned long shape_ok)
{
    if (insn_len == 0 || insn_len > 15)
        return 0;
    if (patch_len != insn_len)
        return 0;
    if (!class_general || has_lock || !store_safe)
        return 0;
    if (!verify_ok || !rip_in_text || !shape_ok)
        return 0;
    return 1;
}

/* run-655 host-channel verdict resolution (surgeond): the host
 * reply kind (0 timeout/EOF/malformed, 1 kill, 2 skip, 3 patch,
 * 4 patch-bytes) wins when it is a real verdict AND the kernel
 * accepted installing it (install_ok); every other path falls back
 * to the local policy action (0..3). A refused local patch-bytes
 * (local 3, install failed) degrades to skip (1), never to
 * nothing: silence or hostility must not block recovery. Returns
 * the action actually installed (0..3). */
unsigned long surgeon_host_verdict(unsigned long host_kind,
                                  unsigned long install_ok,
                                  unsigned long local_action)
{
    if (host_kind >= 1 && host_kind <= 4 && install_ok)
        return host_kind - 1;
    if (local_action > 3)
        return 1; /* bogus local policy: fail-safe skip */
    if (local_action == 3 && !install_ok)
        return 1; /* local proposal refused: degrade to skip */
    return local_action;
}
