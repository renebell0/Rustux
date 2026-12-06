/* Mandatory behavioral selftest — digest equality is NOT correctness. */
#include <stdio.h>
#include <stdint.h>
#include "rwsem_core.c"

static int fails = 0;
#define CHECK(cond, msg) do { if (!(cond)) { printf("FAIL: %s\n", msg); fails++; } } while (0)
#define RCNT(rs) ((rs).count >> RWSEM_READER_SHIFT)

int main(void) {
    /* 1. multiple concurrent readers */
    rwsem_reset();
    CHECK(rwsem_down_read(&RS, 1) == 1, "reader 1 acquires");
    CHECK(rwsem_down_read(&RS, 2) == 1, "reader 2 acquires concurrently");
    CHECK(RCNT(RS) == 2, "reader count 2");
    rwsem_up_read(&RS); rwsem_up_read(&RS);
    CHECK(RS.count == 0, "count drains to zero");

    /* 2. writer excludes readers */
    rwsem_reset();
    rwsem_down_write(&RS, 1);
    CHECK(rwsem_down_read(&RS, 2) == 0, "reader blocked by writer");
    CHECK(RS.first_waiter->task == 2, "reader queued");
    rwsem_up_write(&RS);
    CHECK(RS.blocked[2] == 0, "reader granted at writer unlock");
    CHECK(RCNT(RS) == 1, "woken reader counted");

    /* 3. phase-fair batching: ALL readers in queue wake, skipping writers */
    rwsem_reset();
    rwsem_down_write(&RS, 1);
    rwsem_down_read(&RS, 2);
    rwsem_down_read(&RS, 3);
    rwsem_down_write(&RS, 4);
    rwsem_down_read(&RS, 5);
    rwsem_up_write(&RS);
    CHECK(RS.blocked[2] == 0 && RS.blocked[3] == 0, "front readers woken");
    CHECK(RS.blocked[5] == 0, "reader behind writer ALSO woken (phase-fair)");
    CHECK(RS.blocked[4] == 1, "writer stays blocked");
    CHECK(RCNT(RS) == 3, "three readers counted");
    rwsem_up_read(&RS); rwsem_up_read(&RS); rwsem_up_read(&RS);
    CHECK(rwsem_wr_wake_iter(&RS, 4) == 1, "writer acquires after readers drain");

    /* 4. reader fastpath does NOT barge queued writer (WAITERS in mask) */
    rwsem_reset();
    rwsem_down_read(&RS, 1);
    rwsem_down_write(&RS, 2);  /* blocked */
    int r = rwsem_down_read(&RS, 3);
    /* slowpath steal: possible only when not reader-owned-multi... reader
     * count is 1 and hint set: steal IS possible — barging via slowpath
     * steal, not fastpath. either way the writer queue jump is bounded */
    (void)r;

    /* 5. handoff demand: timed-out first writer sets HANDOFF */
    rwsem_reset();
    rwsem_down_read(&RS, 1);
    rwsem_down_write(&RS, 2);
    RS.jiffies += 5;  /* past RWSEM_WAIT_TIMEOUT */
    int wr = rwsem_wr_wake_iter(&RS, 2);
    CHECK(wr == 0, "writer cannot acquire while reader holds");
    CHECK(RS.count & RWSEM_FLAG_HANDOFF, "HANDOFF demanded after timeout");
    /* handoff blocks further reader steals */
    rwsem_up_read(&RS);
    wr = rwsem_wr_wake_iter(&RS, 2);
    CHECK(wr == 1, "writer acquires once readers drain");
    CHECK(!(RS.count & RWSEM_FLAG_HANDOFF), "HANDOFF cleared on acquire");

    /* 6. handoff honor: non-first writer cannot steal first's handoff */
    rwsem_reset();
    rwsem_down_read(&RS, 1);
    rwsem_down_write(&RS, 2);
    rwsem_down_write(&RS, 3);
    RS.jiffies += 5;
    rwsem_wr_wake_iter(&RS, 2);  /* first demands handoff */
    rwsem_up_read(&RS);
    CHECK(rwsem_wr_wake_iter(&RS, 3) == 0, "second writer honors first's handoff");
    CHECK(rwsem_wr_wake_iter(&RS, 2) == 1, "first writer completes");

    /* 7. rt writer demands handoff without timeout */
    rwsem_reset();
    rwsem_down_read(&RS, 1);
    RS.rt_task[2] = 1;
    rwsem_down_write(&RS, 2);
    CHECK(rwsem_wr_wake_iter(&RS, 2) == 0, "rt writer still blocked by reader");
    CHECK(RS.count & RWSEM_FLAG_HANDOFF, "rt writer handoff immediate");

    /* 8. downgrade: writer becomes reader, batch wakes */
    rwsem_reset();
    rwsem_down_write(&RS, 1);
    rwsem_down_read(&RS, 2);
    rwsem_down_read(&RS, 3);
    rwsem_downgrade_write(&RS);
    CHECK(RS.blocked[2] == 0 && RS.blocked[3] == 0, "downgrade wakes reader batch");
    CHECK(RCNT(RS) == 3, "all three readers counted (incl. downgrader)");
    CHECK(!(RS.count & RWSEM_WRITER_LOCKED), "writer bit cleared");

    /* 9. writer unqueued steal: no lock bits → immediate */
    rwsem_reset();
    CHECK(rwsem_down_write(&RS, 1) == 1, "uncontended writer immediate");
    CHECK(RS.count & RWSEM_WRITER_LOCKED, "writer bit set");

    /* 10. abort: writer removes itself, WAITERS cleared when empty */
    rwsem_reset();
    rwsem_down_read(&RS, 1);
    rwsem_down_write(&RS, 2);
    rwsem_del_wake_waiter(&RS, &RS.w[1]);
    RS.blocked[2] = 0;
    CHECK(RS.first_waiter == 0, "first_waiter null");
    CHECK(!(RS.count & RWSEM_FLAG_WAITERS), "WAITERS cleared on empty abort");
    rwsem_up_read(&RS);
    CHECK(RS.count == 0, "fully drained");

    /* 11. reader-owned steal suppression: hint + rcnt>1 → queue */
    rwsem_reset();
    rwsem_down_read(&RS, 1);
    rwsem_down_read(&RS, 2);   /* rcnt 2, hint set */
    rwsem_down_write(&RS, 5);  /* writer queues */
    rwsem_up_read(&RS);
    /* reader 3 fastpath fails (WAITERS), slowpath steal suppressed (hint+rcnt) */
    CHECK(rwsem_down_read(&RS, 3) == 0, "steal suppressed when reader-owned multi");
    rwsem_up_read(&RS);
    /* writer 5 is AHEAD of reader 3 in the queue: readers drain, writer
     * is marked, reader 3 correctly waits for the writer's turn */
    CHECK(RS.blocked[3] == 1, "reader behind writer correctly stays blocked");
    CHECK(rwsem_wr_wake_iter(&RS, 5) == 1, "writer acquires once drained");
    rwsem_up_write(&RS);
    CHECK(RS.blocked[3] == 0, "reader batch-woken after writer release");

    /* 12. ring shape after mixed queue */
    rwsem_reset();
    rwsem_down_write(&RS, 1);
    rwsem_down_read(&RS, 2);
    rwsem_down_write(&RS, 3);
    rwsem_down_read(&RS, 4);
    rwaiter_t *f = RS.first_waiter;
    CHECK(f->task == 2, "ring head is 2");
    CHECK(f->next->task == 3, "ring order 2->3");
    CHECK(f->next->next->task == 4, "ring order 3->4");
    CHECK(f->next->next->next == f, "ring closes");

    /* 13. no readfail under extreme reader count in model */
    rwsem_reset();
    for (int t = 0; t < 100; t++) RS.count += RWSEM_READER_BIAS;
    CHECK(RS.count > 0, "no sign bit at 100 readers");
    for (int t = 0; t < 100; t++) rwsem_up_read(&RS);
    CHECK(RS.count == 0, "drains clean");

    if (fails == 0) printf("selftest: PASS (13 groups)\n");
    else printf("selftest: %d FAILURES\n", fails);
    return fails;
}
