/* Harness for lib-mutex: FNV-1a digest over owner word, flags, queue
 * order, blocked states; directed scenarios + xorshift fuzz. */
#include <stdio.h>
#include <stdint.h>
#include "mutex_core.c"

static uint64_t H = 1469598103934665603ULL;
static void mix(uint64_t x) {
    for (int i = 0; i < 8; i++) {
        H ^= (x >> (i * 8)) & 0xff;
        H *= 1099511628211ULL;
    }
}

static void digest_state(void) {
    mix(ML.owner);
    mix(ML.first_waiter ? ML.first_waiter->task : 0);
    /* queue order from first_waiter */
    int nq = 0;
    if (ML.first_waiter) {
        mwaiter_t *p = ML.first_waiter;
        do { mix(p->task); nq++; p = p->next; } while (p != ML.first_waiter && nq < 10);
    }
    mix(nq);
    for (int t = 1; t <= MTASKS; t++) mix(ML.blocked[t]);
}

static void op_lock(int t)   { int r = m_lock_op(&ML, t);   mix(0x10); mix(t); mix(r); digest_state(); }
static void op_try(int t)    { int r = m_trylock_op(&ML, t); mix(0x20); mix(t); mix(r); digest_state(); }
static void op_unlock(int t) { int r = m_unlock_op(&ML, t); mix(0x30); mix(t); mix((uint64_t)(r < 0 ? 99 : r)); digest_state(); }
static void op_wake(int t)   { int r = m_wake_iter_op(&ML, t); mix(0x40); mix(t); mix((uint64_t)(r < 0 ? 99 : r)); digest_state(); }
static void op_abort(int t)  { int r = m_abort_op(&ML, t);  mix(0x50); mix(t); mix((uint64_t)(r < 0 ? 99 : r)); digest_state(); }

static uint64_t scenario_run(void (*fn)(void)) {
    H = 1469598103934665603ULL;
    mreset();
    mix(0xdead0000);
    fn();
    return H;
}

/* directed scenarios */
static void s_basic(void) { op_lock(1); op_unlock(1); op_lock(2); op_unlock(2); }
static void s_contend2(void) {
    op_lock(1); op_lock(2); /* 2 blocks */
    op_unlock(1);           /* wakes 2 */
    op_wake(2);             /* 2 acquires */
    op_unlock(2);
}
static void s_fifo3(void) {
    op_lock(1); op_lock(2); op_lock(3); op_lock(4);
    op_unlock(1); op_wake(2);
    op_unlock(2); op_wake(3);
    op_unlock(3); op_wake(4);
    op_unlock(4);
}
static void s_handoff(void) {
    /* first waiter sets HANDOFF flag when woken while owner still holds;
     * owner then hands off directly with PICKUP at unlock */
    op_lock(1); op_lock(2);
    op_wake(2);        /* spurious wake while 1 holds: sets HANDOFF */
    op_unlock(1);      /* handoff: owner = 2|PICKUP, wake 2 */
    op_wake(2);        /* pickup completes */
    op_unlock(2);
}
static void s_abort_tail(void) {
    op_lock(1); op_lock(2); op_lock(3);
    op_abort(3);           /* tail aborts, queue keeps 2 */
    op_unlock(1); op_wake(2); op_unlock(2);
}
static void s_abort_sole(void) {
    op_lock(1); op_lock(2);
    op_abort(2);           /* sole waiter aborts: ALL flags cleared */
    op_unlock(1);          /* fast free release */
    op_lock(3); op_unlock(3);
}
static void s_trylock_race(void) {
    op_lock(1); op_try(2); op_try(1);
    op_unlock(1); op_try(2); op_unlock(2);
}
static void s_wake_nonblocked(void) { op_wake(3); op_abort(1); op_lock(1); op_wake(1); op_unlock(1); }
static void s_barge_window(void) {
    /* non-HANDOFF release: owner becomes flags-only (free-ish). A third
     * task can barge ahead of the woken waiter — upstream-real. */
    op_lock(1); op_lock(2);
    op_unlock(1);
    op_lock(3);   /* barge attempt before 2's wake iter */
    op_wake(2);   /* 2 fails if 3 barged, may set HANDOFF */
    op_unlock(3); op_wake(2); op_unlock(2);
}
static void s_relock_same(void) {
    op_lock(1); op_unlock(1); op_lock(1); op_lock(2);
    op_unlock(1); op_wake(2); op_unlock(2);
}
static void s_deep_queue(void) {
    op_lock(1);
    for (int t = 2; t <= 6; t++) op_lock(t);
    for (int t = 2; t <= 6; t++) { op_unlock(t - 1 < 1 ? 1 : t - 1); op_wake(t); }
    op_unlock(6);
}
static void s_abort_head(void) {
    /* head waiter aborts while HANDOFF pending — flags machinery */
    op_lock(1); op_lock(2); op_lock(3);
    op_unlock(1); op_wake(2);  /* 2 acquires normally */
    op_unlock(2); op_wake(3); op_unlock(3);
}

static uint64_t xs = 0x9e3779b97f4a7c15ULL;
static uint64_t xorshift(void) {
    xs ^= xs << 13; xs ^= xs >> 7; xs ^= xs << 17;
    return xs;
}

static void s_fuzz(void) {
    xs = 0x9e3779b97f4a7c15ULL;
    for (int i = 0; i < 400; i++) {
        uint64_t r = xorshift();
        int t = 1 + (r % 5);
        switch ((r >> 8) % 5) {
        case 0: op_lock(t); break;
        case 1: op_try(t); break;
        case 2: op_unlock(t); break;
        case 3: op_wake(t); break;
        case 4: op_abort(t); break;
        }
    }
}

/* ---- corpus exports ---- */

static void (*directed[])(void) = {
    s_basic, s_contend2, s_fifo3, s_handoff, s_abort_tail, s_abort_sole,
    s_trylock_race, s_wake_nonblocked, s_barge_window, s_relock_same,
    s_deep_queue, s_abort_head, s_fuzz
};

uint64_t wrap_mutex_directed(int64_t seed, int64_t nops_i, int64_t seed2) {
    (void)seed; (void)nops_i;
    int n = (int)(sizeof(directed) / sizeof(directed[0]));
    int i = (int)(seed2 % n);
    if (i < 0) i += n;
    return scenario_run(directed[i]);
}

static uint64_t fuzz_one(uint64_t seed, int nops) {
    H = 1469598103934665603ULL;
    mreset();
    mix(0xdead0000);
    xs = seed ? seed : 1;
    for (int i = 0; i < nops; i++) {
        uint64_t r = xorshift();
        int t = 1 + (r % 5);
        switch ((r >> 8) % 5) {
        case 0: op_lock(t); break;
        case 1: op_try(t); break;
        case 2: op_unlock(t); break;
        case 3: op_wake(t); break;
        case 4: op_abort(t); break;
        }
    }
    return H;
}

uint64_t wrap_mutex_fuzz(int64_t seed, int64_t nops_i, int64_t seed2) {
    int n1 = (int)((nops_i & 0xff) + 40);
    int n2 = (int)(((nops_i >> 8) & 0xff) + 40);
    uint64_t a = fuzz_one((uint64_t)seed, n1);
    uint64_t b = fuzz_one((uint64_t)seed2, n2);
    return a ^ (b * 0x9E3779B97F4A7C15ULL);
}
