/* Digest harness for the pi-futex port: PRNG-driven graphs
 * (wait-for edges over a small pid space, so deadlocks and
 * cycles actually occur), word decisions and boost deadlines,
 * folded into an FNV digest. The Rust port replays the
 * identical sequence; rust-anything diff compares digests. */
#include <stdint.h>
#include "pi_chain.h"

static uint64_t xs;
static uint64_t fnv;

static uint64_t xnext(void) {
    xs ^= xs << 13;
    xs ^= xs >> 7;
    xs ^= xs << 17;
    return xs;
}

static void fold_u64(uint64_t v) {
    int i;
    for (i = 0; i < 8; i++) {
        fnv ^= (uint8_t)(v >> (i * 8));
        fnv *= 1099511628211ULL;
    }
}

uint64_t wrap_pi_seq(int64_t seed, int64_t nops_i, int64_t seed2) {
    uint64_t nops = (uint64_t)(nops_i < 0 ? -nops_i : nops_i) % 400 + 1;
    uint64_t i;
    xs = (uint64_t)seed * 0x9e3779b97f4a7c15ULL
       ^ (uint64_t)seed2 * 0xbf58476d1ce4e5b9ULL ^ 0x2545f4914f6cdd1dULL;
    if (xs == 0) xs = 1;
    fnv = 1469598103934665603ULL;
    for (i = 0; i < nops; i++) {
        uint64_t op = xnext() % 4;
        if (op == 0) {
            /* Random graph: up to 40 edges over pids 1..12,
             * sometimes a long chain over pids 100..145. */
            uint64_t edges[96];
            uint64_t n, j, start, self, term;
            uint32_t depth;
            if (xnext() % 4 == 0) {
                n = xnext() % 45;
                for (j = 0; j < n; j++) {
                    edges[2 * j] = 100 + j;
                    edges[2 * j + 1] = 101 + j;
                }
                start = 100;
                self = 1 + xnext() % 12;
            } else {
                n = xnext() % 20;
                for (j = 0; j < n; j++) {
                    edges[2 * j] = 1 + xnext() % 12;
                    edges[2 * j + 1] = 1 + xnext() % 12;
                }
                start = xnext() % 14;
                self = 1 + xnext() % 12;
            }
            fold_u64(pi_chain_walk(edges, n, start, self,
                                   &term, &depth));
            fold_u64(term);
            fold_u64(depth);
        } else if (op == 1) {
            uint32_t word = (uint32_t)xnext();
            uint32_t self = (uint32_t)(xnext() % 16);
            uint32_t nw;
            if (xnext() % 2)
                word = (word & ~FUTEX_TID_MASK)
                     | (uint32_t)(xnext() % 16);
            fold_u64(pi_word_decide(word, self, &nw));
            fold_u64(nw);
        } else if (op == 2) {
            uint64_t own = xnext();
            uint64_t donor = xnext();
            if (xnext() % 3) own %= 1000000;
            if (xnext() % 3) donor %= 1000000;
            if (xnext() % 5 == 0) donor = 0;
            fold_u64(pi_boost_deadline(own, (int)(xnext() % 2),
                                       donor));
        } else {
            uint32_t word = (uint32_t)xnext();
            uint32_t dying = (uint32_t)(xnext() % 16);
            uint32_t nw;
            if (xnext() % 2)
                word = (word & ~FUTEX_TID_MASK)
                     | (uint32_t)(xnext() % 16);
            {
                int pi = (int)(xnext() % 2);
                int pending = (int)(xnext() % 2);
                fold_u64(robust_death_decide(word, dying, pi,
                                             pending, &nw));
            }
            fold_u64(nw);
        }
    }
    return fnv;
}

uint64_t wrap_pi_directed(int64_t seed, int64_t nops_i,
                          int64_t seed2) {
    /* Directed corners, seed-folded so record cases differ. */
    static const uint32_t words[] = {
        0, FUTEX_OWNER_DIED, FUTEX_WAITERS, 7,
        FUTEX_WAITERS | 7, 9, FUTEX_OWNER_DIED | 9,
        FUTEX_TID_MASK, FUTEX_WAITERS | FUTEX_OWNER_DIED,
    };
    uint64_t edges[96];
    uint64_t j, term;
    uint32_t depth, nw;
    (void)nops_i;
    xs = (uint64_t)seed ^ (uint64_t)seed2 ^ 0x1234567ULL;
    if (xs == 0) xs = 1;
    fnv = 1469598103934665603ULL;
    for (j = 0; j < sizeof(words) / sizeof(words[0]); j++) {
        fold_u64(pi_word_decide(words[j], 7, &nw));
        fold_u64(nw);
        fold_u64(pi_word_decide(words[j], 0, &nw));
        fold_u64(nw);
    }
    for (j = 0; j < 40; j++) {
        edges[2 * j] = 100 + j;
        edges[2 * j + 1] = 101 + j;
    }
    fold_u64(pi_chain_walk(edges, 40, 100, 1, &term, &depth));
    fold_u64(term); fold_u64(depth);
    fold_u64(pi_chain_walk(edges, 31, 100, 1, &term, &depth));
    fold_u64(term); fold_u64(depth);
    fold_u64(pi_chain_walk(edges, 0, 0, 1, &term, &depth));
    fold_u64(term); fold_u64(depth);
    edges[0] = 5; edges[1] = 5;
    fold_u64(pi_chain_walk(edges, 1, 5, 1, &term, &depth));
    fold_u64(term); fold_u64(depth);
    fold_u64(pi_boost_deadline(100, 1, 50));
    fold_u64(pi_boost_deadline(100, 1, 150));
    fold_u64(pi_boost_deadline(100, 0, 0));
    fold_u64(pi_boost_deadline(~0ULL - 10, 1, 5));
    for (j = 0; j < sizeof(words) / sizeof(words[0]); j++) {
        fold_u64(robust_death_decide(words[j], 7, 0, 0, &nw));
        fold_u64(nw);
        fold_u64(robust_death_decide(words[j], 7, 1, 1, &nw));
        fold_u64(nw);
        fold_u64(robust_death_decide(words[j], 0, 0, 1, &nw));
        fold_u64(nw);
    }
    fold_u64(xnext());
    return fnv;
}
