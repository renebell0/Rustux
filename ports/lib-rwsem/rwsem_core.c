/* Distilled verbatim extraction: kernel/locking/rwsem.c count state machine.
 *
 * Scope: count bit layout (writer/waiters/handoff/reader-count<<8/readfail63),
 * reader fastpath streaming (WAITERS does NOT block reader fastpath — the
 * starvation dynamic handoff exists for), optimistic read stealing with the
 * reader-owned rcnt>1 suppression, write trylock handoff demand/honor logic,
 * mark_wake phase-fair reader batching (ALL readers in queue, not just the
 * front run, capped at MAX_READERS_WAKEUP, two-pass), up/downgrade wake
 * conditions. Stripped: optimistic spinning, owner tracking beyond the
 * reader-owned hint bit, rt_or_dl (modeled as a task flag), lockdep.
 * Single-threaded interleaving: blocking is instantaneous, harness
 * delivers wake iterations and controls jiffies.
 */
#ifndef RWSEM_CORE_C
#define RWSEM_CORE_C
#include <stdint.h>

typedef int64_t slong;

#define RWSEM_WRITER_LOCKED (1L << 0)
#define RWSEM_FLAG_WAITERS  (1L << 1)
#define RWSEM_FLAG_HANDOFF  (1L << 2)
#define RWSEM_FLAG_READFAIL (1L << 63)
#define RWSEM_READER_SHIFT  8
#define RWSEM_READER_BIAS   (1L << RWSEM_READER_SHIFT)
#define RWSEM_READER_MASK   (~(RWSEM_READER_BIAS - 1))
#define RWSEM_WRITER_MASK   RWSEM_WRITER_LOCKED
#define RWSEM_LOCK_MASK     (RWSEM_WRITER_MASK | RWSEM_READER_MASK)
#define RWSEM_READ_FAILED_MASK (RWSEM_WRITER_MASK | RWSEM_FLAG_WAITERS | RWSEM_FLAG_HANDOFF | RWSEM_FLAG_READFAIL)
#define RWSEM_WAIT_TIMEOUT  4
#define MAX_READERS_WAKEUP  0x1000   /* upstream: BITS_PER_LONG==64 ? 0x1000 : 255 */

#define RWSEM_WAITING_FOR_READ  0
#define RWSEM_WAITING_FOR_WRITE 1

#define RWSEM_WAKE_ANY        0
#define RWSEM_WAKE_READ_OWNED 1
#define RWSEM_WAKE_READERS    2

#define RTASKS 6

typedef struct rwaiter {
    struct rwaiter *next, *prev;
    int task;
    int type;
    int handoff_set;
    slong timeout;
    int linked;
} rwaiter_t;

typedef struct {
    slong count;
    int reader_owned_hint;   /* owner bit 0 distilled */
    rwaiter_t *first_waiter;
    rwaiter_t w[RTASKS];
    int blocked[RTASKS+1];
    int rt_task[RTASKS+1];
    slong jiffies;
} rwsem_t;

static rwsem_t RS;
static int wq[RTASKS+1];
static int nwq;

static void rwsem_reset(void) {
    RS.count = 0;
    RS.reader_owned_hint = 0;
    RS.first_waiter = 0;
    RS.jiffies = 0;
    for (int i = 0; i < RTASKS; i++) {
        RS.w[i].next = RS.w[i].prev = &RS.w[i];
        RS.w[i].task = i + 1;
        RS.w[i].type = 0;
        RS.w[i].handoff_set = 0;
        RS.w[i].timeout = 0;
        RS.w[i].linked = 0;
    }
    for (int i = 0; i <= RTASKS; i++) {
        RS.blocked[i] = 0;
        RS.rt_task[i] = 0;
    }
    nwq = 0;
}

/* wake list capture is declared above (reset ordering) */

static rwaiter_t *next_waiter(rwsem_t *sem, rwaiter_t *waiter) {
    rwaiter_t *n = waiter->next;
    if (n == sem->first_waiter || n == waiter)
        return 0;
    /* circular list anchored at first_waiter's own linkage */
    if (n == sem->first_waiter)
        return 0;
    return n;
}

/* verbatim shape: list_del of a waiter, first_waiter relink.
 * returns 1 if queue became empty. */
static int __rwsem_del_waiter(rwsem_t *sem, rwaiter_t *waiter) {
    if (waiter->next == waiter) {
        sem->first_waiter = 0;
        waiter->linked = 0;
        return 1;
    }
    if (sem->first_waiter == waiter)
        sem->first_waiter = waiter->next;
    waiter->prev->next = waiter->next;
    waiter->next->prev = waiter->prev;
    waiter->next = waiter->prev = waiter;
    waiter->linked = 0;
    return 0;
}

/* verbatim shape: rwsem_mark_wake — the phase-fair machine. */
static void rwsem_mark_wake(rwsem_t *sem, int wake_type) {
    rwaiter_t *waiter, *next;
    slong oldcount, woken = 0, adjustment = 0;
    rwaiter_t *wlist[RTASKS];
    int nw = 0;

    waiter = sem->first_waiter;
    nwq = 0;

    if (waiter->type == RWSEM_WAITING_FOR_WRITE) {
        if (wake_type == RWSEM_WAKE_ANY) {
            /* mark writer for wakeup; count untouched */
            wq[nwq++] = waiter->task;
        }
        return;
    }

    /* no reader wakeup if too many already (readfail/sign bit) */
    if (sem->count < 0)
        return;

    if (wake_type != RWSEM_WAKE_READ_OWNED) {
        adjustment = RWSEM_READER_BIAS;
        oldcount = sem->count;
        sem->count += adjustment;
        if (oldcount & RWSEM_WRITER_MASK) {
            /* writer still holds: rollback, but on timeout reduce the
             * rollback by the HANDOFF bit — net effect count |= HANDOFF */
            if (sem->jiffies > waiter->timeout) {
                if (!(oldcount & RWSEM_FLAG_HANDOFF))
                    adjustment -= RWSEM_FLAG_HANDOFF;
                waiter->handoff_set = 1;
            }
            sem->count -= adjustment;
            return;
        }
        /* grant first reader: owner hint = reader-owned */
        sem->reader_owned_hint = 1;
    }

    /* pass 1: collect ALL readers in the queue (writers skipped),
     * capped; count them before waking any */
    {
        rwaiter_t *w = waiter;
        do {
            next = next_waiter(sem, w);
            if (w->type != RWSEM_WAITING_FOR_WRITE) {
                woken++;
                /* move to wlist */
                wlist[nw++] = w;
                if (sem->first_waiter == w)
                    sem->first_waiter = next;
                /* unlink from queue circular list */
                if (w->next == w) {
                    /* sole */
                } else {
                    w->prev->next = w->next;
                    w->next->prev = w->prev;
                }
                w->next = w->prev = w;
                w->linked = 0;
            }
            if (woken >= MAX_READERS_WAKEUP)
                break;
        } while ((w = next) != 0 && nw <= RTASKS + 2);
    }

    adjustment = woken * RWSEM_READER_BIAS - adjustment;
    oldcount = sem->count;
    if (!sem->first_waiter) {
        adjustment -= RWSEM_FLAG_WAITERS;
        if (oldcount & RWSEM_FLAG_HANDOFF)
            adjustment -= RWSEM_FLAG_HANDOFF;
    } else if (woken) {
        if (oldcount & RWSEM_FLAG_HANDOFF)
            adjustment -= RWSEM_FLAG_HANDOFF;
    }
    if (adjustment)
        sem->count += adjustment;

    /* pass 2: clear task, wake — distilled: record wake targets and
     * complete the grant (count was pre-incremented, nothing left to do) */
    for (int i = 0; i < nw; i++) {
        wq[nwq++] = wlist[i]->task;
        sem->blocked[wlist[i]->task] = 0;
    }
}

/* verbatim shape: rwsem_cond_wake_waiter. */
static void rwsem_cond_wake_waiter(rwsem_t *sem, slong count) {
    int wake_type;
    if (count & RWSEM_WRITER_MASK)
        return;
    if (!sem->first_waiter)
        return;
    if (count & RWSEM_READER_MASK)
        wake_type = RWSEM_WAKE_READERS;
    else
        wake_type = RWSEM_WAKE_ANY;
    rwsem_mark_wake(sem, wake_type);
}

/* verbatim shape: abort-time waiter removal with count maintenance
 * (rwsem_del_wake_waiter semantics: WAITERS cleared when queue empties) */
static void rwsem_del_wake_waiter(rwsem_t *sem, rwaiter_t *waiter) {
    int empty = __rwsem_del_waiter(sem, waiter);
    if (empty)
        sem->count &= ~RWSEM_FLAG_WAITERS;
}

/* verbatim shape: rwsem_try_write_lock — handoff honor/demand. */
static int rwsem_try_write_lock(rwsem_t *sem, rwaiter_t *waiter) {
    rwaiter_t *first = sem->first_waiter;
    slong count = sem->count;
    slong new;
    int has_handoff = !!(count & RWSEM_FLAG_HANDOFF);

    if (has_handoff) {
        if (first->handoff_set && (waiter != first))
            return 0;
    }

    new = count;
    if (count & RWSEM_LOCK_MASK) {
        if (has_handoff || (!sem->rt_task[waiter->task] &&
                            !(sem->jiffies > waiter->timeout)))
            return 0;
        new |= RWSEM_FLAG_HANDOFF;
    } else {
        new |= RWSEM_WRITER_LOCKED;
        new &= ~RWSEM_FLAG_HANDOFF;
        if (first->next == first)
            new &= ~RWSEM_FLAG_WAITERS;
    }
    sem->count = new;

    if (new & RWSEM_FLAG_HANDOFF) {
        first->handoff_set = 1;
        return 0;
    }

    /* success: imply rwsem_del_waiter */
    __rwsem_del_waiter(sem, waiter);
    return 1;
}

#endif

/* ---- harness-facing operations (distilled slowpath entries/exits) ---- */

/* fastpath+slowpath read acquire. returns 1 owned, 0 blocked. */
static int rwsem_down_read(rwsem_t *sem, int curr) {
    /* fastpath: post-increment count tested against READ_FAILED_MASK —
     * WAITERS included: readers do NOT fastpath-barge a queued writer */
    sem->count = sem->count + RWSEM_READER_BIAS;
    if (!(sem->count & RWSEM_READ_FAILED_MASK)) {
        sem->reader_owned_hint = 1;
        return 1;
    }
    /* slowpath: bias already added; decide steal vs queue */
    slong count = sem->count;
    slong rcnt = count >> RWSEM_READER_SHIFT;

    /* suppress stealing when reader-owned and multiple readers */
    if ((sem->reader_owned_hint) && (rcnt > 1) && !(count & RWSEM_WRITER_LOCKED))
        goto queue;

    /* optimistic lock stealing */
    if (!(count & (RWSEM_WRITER_LOCKED | RWSEM_FLAG_HANDOFF))) {
        sem->reader_owned_hint = 1;
        if ((rcnt == 1) && (count & RWSEM_FLAG_WAITERS)) {
            if (sem->first_waiter)
                rwsem_mark_wake(sem, RWSEM_WAKE_READ_OWNED);
        }
        return 1;
    }

queue:
    {
        rwaiter_t *w = &sem->w[curr - 1];
        rwaiter_t *first;
        slong adjustment = -RWSEM_READER_BIAS;
        w->task = curr;
        w->type = RWSEM_WAITING_FOR_READ;
        w->timeout = sem->jiffies + RWSEM_WAIT_TIMEOUT;
        w->handoff_set = 0;

        first = sem->first_waiter;
        if (!first) {
            if (!(sem->count & RWSEM_WRITER_MASK)) {
                /* empty queue, no writer: bias already counted, own it */
                sem->reader_owned_hint = 1;
                return 1;
            }
            adjustment += RWSEM_FLAG_WAITERS;
            w->next = w->prev = w;
            sem->first_waiter = w;
        } else {
            /* add_tail before first */
            w->next = first;
            w->prev = first->prev;
            first->prev->next = w;
            first->prev = w;
        }
        w->linked = 1;
        sem->count += adjustment;
        sem->blocked[curr] = 1;
        rwsem_cond_wake_waiter(sem, sem->count);
        return sem->blocked[curr] ? 0 : 1;
    }
}

/* write acquire: unqueued trylock then queue. returns 1 owned, 0 blocked. */
static int rwsem_down_write(rwsem_t *sem, int curr) {
    /* try_write_lock_unqueued: steal if no lock bits and no handoff */
    slong count = sem->count;
    if (!(count & (RWSEM_LOCK_MASK | RWSEM_FLAG_HANDOFF))) {
        sem->count = count | RWSEM_WRITER_LOCKED;
        return 1;
    }
    /* slowpath: queue */
    rwaiter_t *w = &sem->w[curr - 1];
    rwaiter_t *first;
    w->task = curr;
    w->type = RWSEM_WAITING_FOR_WRITE;
    w->timeout = sem->jiffies + RWSEM_WAIT_TIMEOUT;
    w->handoff_set = 0;

    first = sem->first_waiter;
    if (first) {
        w->next = first;
        w->prev = first->prev;
        first->prev->next = w;
        first->prev = w;
        w->linked = 1;
        sem->blocked[curr] = 1;
        rwsem_cond_wake_waiter(sem, sem->count);
    } else {
        w->next = w->prev = w;
        sem->first_waiter = w;
        w->linked = 1;
        sem->count |= RWSEM_FLAG_WAITERS;
        sem->blocked[curr] = 1;
    }
    /* loop top: first try_write_lock before sleeping */
    if (rwsem_try_write_lock(sem, w)) {
        sem->blocked[curr] = 0;
        return 1;
    }
    return 0;
}

/* writer wake iteration: one try_write_lock pass. returns 1 acquired,
 * 0 still blocked, -1 not blocked. */
static int rwsem_wr_wake_iter(rwsem_t *sem, int curr) {
    rwaiter_t *w = &sem->w[curr - 1];
    if (!sem->blocked[curr]) return -1;
    if (rwsem_try_write_lock(sem, w)) {
        sem->blocked[curr] = 0;
        return 1;
    }
    return 0;
}

/* reader wake: distilled — readers are fully acquired at mark_wake time
 * (count pre-incremented); harness just clears blocked. */
static int rwsem_rd_wake_iter(rwsem_t *sem, int curr) {
    if (!sem->blocked[curr]) return -1;
    /* in the real machine the woken reader finds waiter.task NULL;
     * distilled: wake delivery only valid if mark_wake cleared it.
     * we model blocked[] clearing at mark_wake directly, so a reader
     * still blocked was not woken. */
    return sem->blocked[curr] ? 0 : 1;
}

/* up_read: decrement, wake when last active out and waiters. */
static int rwsem_up_read(rwsem_t *sem) {
    /* upstream: add_return — tmp is the POST-decrement value */
    slong tmp = sem->count - RWSEM_READER_BIAS;
    sem->count = tmp;
    if (!(tmp & RWSEM_READER_MASK))
        sem->reader_owned_hint = 0;  /* clear_reader_owned at last reader */
    if ((tmp & (RWSEM_LOCK_MASK | RWSEM_FLAG_WAITERS)) == RWSEM_FLAG_WAITERS) {
        if (sem->first_waiter)
            rwsem_mark_wake(sem, RWSEM_WAKE_ANY);
        return 1;
    }
    return 0;
}

/* up_write: clear writer bit, wake if waiters. */
static int rwsem_up_write(rwsem_t *sem) {
    slong tmp = sem->count;
    sem->count = tmp - RWSEM_WRITER_LOCKED;
    if (tmp & RWSEM_FLAG_WAITERS) {
        if (sem->first_waiter)
            rwsem_mark_wake(sem, RWSEM_WAKE_ANY);
        return 1;
    }
    return 0;
}

/* downgrade write->read: bias added, writer bit removed, wake readers. */
static int rwsem_downgrade_write(rwsem_t *sem) {
    sem->count += RWSEM_READER_BIAS - RWSEM_WRITER_LOCKED;
    sem->reader_owned_hint = 1;
    if (sem->first_waiter)
        rwsem_mark_wake(sem, RWSEM_WAKE_READ_OWNED);
    return 0;
}
