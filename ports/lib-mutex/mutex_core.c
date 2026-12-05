/* Distilled verbatim extraction: kernel/locking/mutex.c owner-word protocol.
 *
 * Scope: plain mutexes (no ww wound/wait, no optimistic spinning, no
 * proxy execution). owner = task<<3 | {WAITERS,HANDOFF,PICKUP}; the
 * first_waiter-anchored circular list (same shape as semaphore); the
 * handoff/pickup anti-barging protocol; the unlock fast/slow split;
 * abort-time remove_waiter clearing ALL flags when the list empties.
 * Single-threaded interleaving: blocking is instantaneous enqueue,
 * the harness delivers wake iterations.
 */
#ifndef MUTEX_CORE_C
#define MUTEX_CORE_C
#include <stdint.h>

#define MUTEX_FLAG_WAITERS 0x01
#define MUTEX_FLAG_HANDOFF 0x02
#define MUTEX_FLAG_PICKUP  0x04
#define MUTEX_FLAGS        0x07

#define MTASKS 6

typedef struct mwaiter {
    struct mwaiter *next, *prev;
    int task;
    int linked;
} mwaiter_t;

typedef struct {
    unsigned long owner;   /* task<<3 | flags, task 0 = free */
    mwaiter_t *first_waiter;
    mwaiter_t w[MTASKS];   /* one waiter slot per task */
    int blocked[MTASKS+1];
} mlock_t;

static mlock_t ML;

static void mreset(void) {
    ML.owner = 0;
    ML.first_waiter = 0;
    for (int i = 0; i < MTASKS; i++) {
        ML.w[i].next = ML.w[i].prev = &ML.w[i];
        ML.w[i].task = i + 1;
        ML.w[i].linked = 0;
    }
    for (int i = 0; i <= MTASKS; i++) ML.blocked[i] = 0;
}

/* verbatim shape: __mutex_trylock_common — single-pass (no cmpxchg retry
 * needed single-threaded). returns 1 acquired, 0 not; may set HANDOFF. */
static int __mutex_trylock_common(mlock_t *lock, int curr, int handoff, int *flagchg) {
    unsigned long owner = lock->owner;
    unsigned long flags = owner & MUTEX_FLAGS;
    unsigned long task = owner & ~MUTEX_FLAGS;

    if (task) {
        if (flags & MUTEX_FLAG_PICKUP) {
            if (task != ((unsigned long)curr << 3))
                return 0;
            flags &= ~MUTEX_FLAG_PICKUP;
        } else if (handoff) {
            if (flags & MUTEX_FLAG_HANDOFF)
                return 0;
            flags |= MUTEX_FLAG_HANDOFF;
            lock->owner = task | flags;
            if (flagchg) *flagchg = 1;
            return 0;
        } else {
            return 0;
        }
    } else {
        task = (unsigned long)curr << 3;
    }

    lock->owner = task | flags;
    return 1;
}

static int __mutex_trylock(mlock_t *lock, int curr) {
    return __mutex_trylock_common(lock, curr, 0, 0);
}

static int __mutex_trylock_or_handoff(mlock_t *lock, int curr, int handoff) {
    return __mutex_trylock_common(lock, curr, handoff, 0);
}

/* verbatim shape: __mutex_add_waiter FIFO (no ww pos insertion). */
static void __mutex_add_waiter(mlock_t *lock, mwaiter_t *waiter) {
    mwaiter_t *first = lock->first_waiter;
    if (first) {
        /* list_add_tail(&waiter->list, &first->list): splice before first */
        waiter->next = first;
        waiter->prev = first->prev;
        first->prev->next = waiter;
        first->prev = waiter;
    } else {
        waiter->next = waiter->prev = waiter;
        lock->first_waiter = waiter;
        lock->owner |= MUTEX_FLAG_WAITERS;
    }
    waiter->linked = 1;
}

/* verbatim shape: __mutex_remove_waiter — note the ALL-flags clear. */
static void __mutex_remove_waiter(mlock_t *lock, mwaiter_t *waiter) {
    if (waiter->next == waiter) { /* list_empty: sole entry */
        lock->owner &= ~MUTEX_FLAGS; /* __mutex_clear_flag(lock, MUTEX_FLAGS) */
        lock->first_waiter = 0;
    } else {
        if (lock->first_waiter == waiter)
            lock->first_waiter = waiter->next;
        waiter->prev->next = waiter->next;
        waiter->next->prev = waiter->prev;
        waiter->next = waiter->prev = waiter;
    }
    waiter->linked = 0;
}

/* verbatim shape: __mutex_handoff — direct ownership transfer + PICKUP. */
static void __mutex_handoff(mlock_t *lock, int task) {
    unsigned long owner = lock->owner;
    unsigned long n = owner & MUTEX_FLAG_WAITERS;
    n |= (unsigned long)task << 3;
    if (task)
        n |= MUTEX_FLAG_PICKUP;
    lock->owner = n;
}

/* fast path: cmpxchg 0 -> curr. returns 1 if lock now held by curr. */
static int m_lock_op(mlock_t *lock, int curr) {
    if (lock->owner == 0) {
        lock->owner = (unsigned long)curr << 3;
        return 1;
    }
    /* slowpath: trylock again then enqueue + block */
    if (__mutex_trylock(lock, curr))
        return 1;
    mwaiter_t *w = &lock->w[curr - 1];
    if (!w->linked) {
        __mutex_add_waiter(lock, w);
        lock->blocked[curr] = 1;
    }
    return 0;
}

/* wake iteration: one post-schedule pass of the sleep loop. */
static int m_wake_iter_op(mlock_t *lock, int curr) {
    mwaiter_t *w = &lock->w[curr - 1];
    if (!lock->blocked[curr]) return -1;
    /* loop-top plain trylock picks up a PICKUP transfer verbatim */
    if (__mutex_trylock(lock, curr)) {
        __mutex_remove_waiter(lock, w);
        lock->blocked[curr] = 0;
        return 1;
    }
    int first = (lock->first_waiter == w);
    if (__mutex_trylock_or_handoff(lock, curr, first)) {
        __mutex_remove_waiter(lock, w);
        lock->blocked[curr] = 0;
        return 1;
    }
    return 0; /* still blocked */
}

/* unlock: fast owner release, slowpath wake/handoff. returns wake target
 * or 0. */
static int m_unlock_op(mlock_t *lock, int curr) {
    unsigned long owner = lock->owner;
    if ((owner & ~MUTEX_FLAGS) != ((unsigned long)curr << 3))
        return -1; /* not the owner */
    int wake = 0;
    if (!(owner & MUTEX_FLAG_HANDOFF)) {
        lock->owner = owner & MUTEX_FLAGS; /* clear task, keep flags */
        if (!(owner & MUTEX_FLAG_WAITERS))
            return 0; /* fully unlocked, no waiters */
    }
    /* slowpath: pick first waiter */
    if (lock->first_waiter)
        wake = lock->first_waiter->task;
    if (lock->owner & MUTEX_FLAG_HANDOFF)
        __mutex_handoff(lock, wake);
    return wake;
}

/* abort: interruptible/timeout cancellation. */
static int m_abort_op(mlock_t *lock, int curr) {
    mwaiter_t *w = &lock->w[curr - 1];
    if (!lock->blocked[curr]) return -1;
    __mutex_remove_waiter(lock, w);
    lock->blocked[curr] = 0;
    return 0;
}

/* pure trylock op (mutex_trylock user-facing: no enqueue). */
static int m_trylock_op(mlock_t *lock, int curr) {
    return __mutex_trylock(lock, curr);
}

#endif
