#include <stdio.h>
#include "pi_chain.h"

static int fails;
#define check(c, msg) do { \
    if (!(c)) { printf("selftest FAIL: %s\n", msg); fails++; } \
} while (0)

int main(void) {
    uint32_t nw;
    uint64_t term;
    uint32_t depth;
    uint64_t e1[] = {5, 6, 6, 1};
    uint64_t e2[] = {5, 6, 6, 7};
    uint64_t e3[] = {5, 6, 6, 5};
    check(pi_word_decide(0, 7, &nw) == PI_WORD_ACQUIRE && nw == 7,
          "acquire free");
    check(pi_word_decide(FUTEX_OWNER_DIED, 7, &nw) == PI_WORD_ACQUIRE
          && nw == (FUTEX_OWNER_DIED | 7), "acquire owner-died");
    check(pi_word_decide(7, 7, &nw) == PI_WORD_SELF, "self deadlock");
    check(pi_word_decide(9, 7, &nw) == PI_WORD_CONTENDED
          && nw == (FUTEX_WAITERS | 9), "contended sets waiters");
    check(pi_chain_walk(e1, 2, 5, 1, &term, &depth) == PI_DEADLOCK,
          "transitive deadlock");
    check(pi_chain_walk(e2, 2, 5, 1, &term, &depth) == PI_OK
          && term == 7 && depth == 2, "terminal owner");
    check(pi_chain_walk(e3, 2, 5, 1, &term, &depth) == PI_CYCLE,
          "foreign cycle");
    check(pi_boost_deadline(100, 1, 50) == 50, "donor earlier");
    check(pi_boost_deadline(100, 1, 150) == 100, "own earlier");
    check(pi_boost_deadline(100, 0, 50) == 50, "non-DL owner boosted");
    check(pi_boost_deadline(100, 1, 0) == 100, "no donor");
    printf("pi_chain selftest: %d failure(s)\n", fails);
    return fails;
}
