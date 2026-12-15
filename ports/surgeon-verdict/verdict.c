/* Reference model of the Ring 0 Surgeon verdict logic (run-647).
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
 * install nothing (3). The kernel whitelist remains the real
 * enforcement boundary — this is the daemon being dumb on purpose,
 * but not so dumb it asks for locked-store surgery. */
unsigned long surgeond_verdict(unsigned long action, unsigned long insn_len,
                               unsigned long flags)
{
    if (insn_len == 0 || insn_len > 15)
        return 3;
    if (flags & 1)
        return 3; /* LOCK prefix: never ask */
    if (action > 2)
        return 3;
    return action;
}
