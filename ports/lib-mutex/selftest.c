/* Mandatory behavioral selftest — digest equality is NOT correctness.
 * Each group asserts upstream-exact mutex semantics. */
#include <stdio.h>
#include <stdint.h>
#include "mutex_core.c"

static int fails = 0;
#define CHECK(cond, msg) do { if (!(cond)) { printf("FAIL: %s\n", msg); fails++; } } while (0)

#define OWNER_TASK(ml) ((ml).owner >> 3)
#define FLAGS(ml) ((ml).owner & MUTEX_FLAGS)

int main(void) {
    /* 1. uncontended lock/unlock */
    mreset();
    CHECK(m_lock_op(&ML, 1) == 1, "uncontended lock acquires");
    CHECK(OWNER_TASK(ML) == 1, "owner is task 1");
    CHECK(FLAGS(ML) == 0, "no flags when uncontended");
    CHECK(m_unlock_op(&ML, 1) == 0, "uncontended unlock no wake");
    CHECK(ML.owner == 0, "owner fully cleared");

    /* 2. wrong-task unlock rejected */
    mreset();
    m_lock_op(&ML, 1);
    CHECK(m_unlock_op(&ML, 2) == -1, "non-owner unlock rejected");
    CHECK(OWNER_TASK(ML) == 1, "owner unchanged after bad unlock");

    /* 3. contention blocks, FIFO wakeup */
    mreset();
    m_lock_op(&ML, 1);
    CHECK(m_lock_op(&ML, 2) == 0, "second task blocks");
    CHECK(ML.blocked[2] == 1, "task 2 marked blocked");
    CHECK(FLAGS(ML) & MUTEX_FLAG_WAITERS, "WAITERS flag set");
    CHECK(m_lock_op(&ML, 3) == 0, "third task blocks");
    int w = m_unlock_op(&ML, 1);
    CHECK(w == 2, "unlock wakes FIFO first waiter");
    /* non-handoff release: owner becomes flags-only (free) */
    CHECK(OWNER_TASK(ML) == 0, "non-handoff release clears owner task");
    CHECK(m_wake_iter_op(&ML, 2) == 1, "woken first waiter acquires");
    CHECK(OWNER_TASK(ML) == 2, "task 2 now owner");
    CHECK(ML.blocked[2] == 0, "task 2 unblocked");

    /* 4. FIFO ordering preserved across multiple wakes */
    w = m_unlock_op(&ML, 2);
    CHECK(w == 3, "next wake is task 3 (FIFO)");
    m_wake_iter_op(&ML, 3);
    CHECK(OWNER_TASK(ML) == 3, "task 3 owns after wake");

    /* 5. HANDOFF protocol: first waiter sets flag, owner transfers direct */
    mreset();
    m_lock_op(&ML, 1);
    m_lock_op(&ML, 2); /* blocks, first waiter */
    m_wake_iter_op(&ML, 2); /* spurious wake while 1 holds: trylock fails,
                               first=true → sets HANDOFF */
    CHECK(FLAGS(ML) & MUTEX_FLAG_HANDOFF, "HANDOFF set by first waiter");
    w = m_unlock_op(&ML, 1);
    CHECK(w == 2, "handoff wake targets first waiter");
    CHECK(OWNER_TASK(ML) == 2, "handoff transfers ownership directly");
    CHECK(FLAGS(ML) & MUTEX_FLAG_PICKUP, "PICKUP pending after handoff");
    CHECK(m_wake_iter_op(&ML, 2) == 1, "pickup completes on wake");
    CHECK(!(FLAGS(ML) & MUTEX_FLAG_PICKUP), "PICKUP cleared after pickup");
    CHECK(OWNER_TASK(ML) == 2, "ownership confirmed");

    /* 6. barging: non-first waiter never sets HANDOFF */
    mreset();
    m_lock_op(&ML, 1);
    m_lock_op(&ML, 2);
    m_lock_op(&ML, 3);
    m_wake_iter_op(&ML, 3); /* non-first: no handoff flag even though blocked */
    CHECK(!(FLAGS(ML) & MUTEX_FLAG_HANDOFF), "non-first waiter no HANDOFF");

    /* 7. abort sole waiter: ALL flags cleared — unlock then fully frees */
    mreset();
    m_lock_op(&ML, 1);
    m_lock_op(&ML, 2);
    m_abort_op(&ML, 2);
    CHECK(FLAGS(ML) == 0, "sole-waiter abort clears ALL flags");
    CHECK(m_unlock_op(&ML, 1) == 0, "unlock after abort wakes nobody");
    CHECK(ML.owner == 0, "fully unlocked");

    /* 8. abort middle waiter: FIFO order of rest preserved */
    mreset();
    m_lock_op(&ML, 1);
    m_lock_op(&ML, 2);
    m_lock_op(&ML, 3);
    m_lock_op(&ML, 4);
    m_abort_op(&ML, 3);
    w = m_unlock_op(&ML, 1);
    CHECK(w == 2, "after mid-abort first wake is 2");
    m_wake_iter_op(&ML, 2);
    w = m_unlock_op(&ML, 2);
    CHECK(w == 4, "second wake is 4 (3 aborted)");
    CHECK(m_wake_iter_op(&ML, 3) == -1, "aborted task wake rejected");

    /* 9. circular linkage shape after mixed add/remove */
    mreset();
    m_lock_op(&ML, 1);
    m_lock_op(&ML, 2);
    m_lock_op(&ML, 3);
    m_lock_op(&ML, 4);
    /* verify ring order 2,3,4 starting at first_waiter */
    mwaiter_t *f = ML.first_waiter;
    CHECK(f->task == 2, "first waiter is 2");
    CHECK(f->next->task == 3, "ring order 2->3");
    CHECK(f->next->next->task == 4, "ring order 3->4");
    CHECK(f->next->next->next == f, "ring closes");
    CHECK(f->prev->task == 4, "backward link 2<-4");
    m_abort_op(&ML, 2); /* head aborts: first_waiter relinks */
    CHECK(ML.first_waiter->task == 3, "first_waiter relinked to 3");

    /* 10. barge window: non-handoff release lets a fresh task win the race */
    mreset();
    m_lock_op(&ML, 1);
    m_lock_op(&ML, 2);
    m_unlock_op(&ML, 1); /* owner now flags-only: lock is free-but-waited */
    CHECK(m_lock_op(&ML, 3) == 1, "barger can win before waiter runs");
    CHECK(OWNER_TASK(ML) == 3, "barger owns");
    /* woken waiter then fails trylock and — being first — sets HANDOFF */
    CHECK(m_wake_iter_op(&ML, 2) == 0, "outbargained waiter stays blocked");
    CHECK(FLAGS(ML) & MUTEX_FLAG_HANDOFF, "waiter demands handoff");
    /* barger's unlock now MUST handoff, cannot release freely */
    w = m_unlock_op(&ML, 3);
    CHECK(w == 2, "handoff to waiter");
    CHECK(OWNER_TASK(ML) == 2, "direct transfer");
    CHECK(FLAGS(ML) & MUTEX_FLAG_PICKUP, "pickup pending");
    m_wake_iter_op(&ML, 2);
    CHECK(OWNER_TASK(ML) == 2 && !(FLAGS(ML) & MUTEX_FLAG_PICKUP),
          "pickup completed");

    /* 11. trylock never enqueues */
    mreset();
    m_lock_op(&ML, 1);
    CHECK(m_trylock_op(&ML, 2) == 0, "trylock fails when held");
    CHECK(!ML.w[1].linked, "trylock failure does not enqueue");
    CHECK(m_trylock_op(&ML, 1) == 0, "owner trylock fails (no recursion)");

    /* 12. wake/abort on non-blocked tasks are no-ops */
    mreset();
    m_lock_op(&ML, 1);
    CHECK(m_wake_iter_op(&ML, 5) == -1, "wake of non-blocked rejected");
    CHECK(m_abort_op(&ML, 5) == -1, "abort of non-blocked rejected");

    /* 13. deep FIFO chain: 5 waiters exact order */
    mreset();
    m_lock_op(&ML, 1);
    for (int t = 2; t <= 6; t++) m_lock_op(&ML, t);
    for (int t = 2; t <= 6; t++) {
        w = m_unlock_op(&ML, t - 1);
        CHECK(w == t, "deep FIFO order");
        m_wake_iter_op(&ML, t);
    }
    m_unlock_op(&ML, 6);
    CHECK(ML.owner == 0, "chain fully drained");

    if (fails == 0) printf("selftest: PASS (13 groups)\n");
    else printf("selftest: %d FAILURES\n", fails);
    return fails;
}
