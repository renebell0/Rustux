#include "pi_chain.h"

uint64_t pi_word_decide(uint32_t word, uint32_t self_tid,
                        uint32_t *new_word)
{
    uint32_t tid = word & FUTEX_TID_MASK;
    if (tid == self_tid && tid != 0) {
        *new_word = word;
        return PI_WORD_SELF;
    }
    if (tid == 0) {
        *new_word = (word & FUTEX_OWNER_DIED) | self_tid;
        return PI_WORD_ACQUIRE;
    }
    *new_word = word | FUTEX_WAITERS;
    return PI_WORD_CONTENDED;
}

uint64_t pi_chain_walk(const uint64_t *edges, uint64_t n,
                       uint64_t start_owner, uint64_t self_pid,
                       uint64_t *terminal, uint32_t *depth)
{
    uint64_t visited[PI_MAX_DEPTH + 1];
    uint64_t nvisited = 0;
    uint64_t cur = start_owner;
    uint32_t d = 0;
    for (;;) {
        uint64_t i;
        if (cur == 0) {
            *terminal = 0; *depth = d; return PI_OK;
        }
        if (cur == self_pid) {
            *terminal = cur; *depth = d; return PI_DEADLOCK;
        }
        for (i = 0; i < nvisited; i++) {
            if (visited[i] == cur) {
                *terminal = cur; *depth = d; return PI_CYCLE;
            }
        }
        if (d >= PI_MAX_DEPTH) {
            *terminal = cur; *depth = d; return PI_TOO_DEEP;
        }
        visited[nvisited++] = cur;
        for (i = 0; i < n; i++) {
            if (edges[2 * i] == cur)
                break;
        }
        if (i == n) {
            *terminal = cur; *depth = d; return PI_OK;
        }
        cur = edges[2 * i + 1];
        d++;
    }
}

uint64_t pi_boost_deadline(uint64_t own_abs, int own_admitted,
                           uint64_t donor_abs)
{
    uint64_t own = own_admitted ? own_abs : 0;
    if (donor_abs == 0)
        return own;
    if (own == 0)
        return donor_abs;
    if ((int64_t)(donor_abs - own) < 0)
        return donor_abs;
    return own;
}

uint64_t robust_death_decide(uint32_t word, uint32_t dying_tid,
                             int pi, int pending,
                             uint32_t *new_word)
{
    uint32_t owner = word & FUTEX_TID_MASK;
    if (owner != dying_tid) {
        *new_word = word;
        if (pending && !pi && (owner == 0 || !(word & FUTEX_WAITERS)))
            return ROBUST_WAKE_ONLY;
        return ROBUST_NONE;
    }
    *new_word = (word & FUTEX_WAITERS) | FUTEX_OWNER_DIED;
    return ROBUST_MARK;
}
