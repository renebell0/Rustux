/* PI-futex chain logic — C reference distilled from Linux
 * v7.4-rc3 kernel/futex/pi.c (futex_lock_pi_atomic),
 * kernel/locking/rtmutex.c (rt_mutex_adjust_prio_chain) and
 * kernel/sched/core.c (rt_mutex_setprio DL donor). The Rust
 * translation is klib/src/pi_chain.rs; this header + pi_chain.c
 * are the record/diff oracle. */
#ifndef PI_CHAIN_H
#define PI_CHAIN_H
#include <stdint.h>

#define FUTEX_WAITERS    0x80000000u
#define FUTEX_OWNER_DIED 0x40000000u
#define FUTEX_TID_MASK   0x3fffffffu
#define PI_MAX_DEPTH     32u

#define PI_OK       0u
#define PI_DEADLOCK 1u
#define PI_CYCLE    2u
#define PI_TOO_DEEP 3u

#define PI_WORD_ACQUIRE   0u
#define PI_WORD_SELF      1u
#define PI_WORD_CONTENDED 2u

/* Returns code; *new_word is the value to store. */
uint64_t pi_word_decide(uint32_t word, uint32_t self_tid,
                        uint32_t *new_word);
/* edges: n (waiter, owner) pairs. Returns verdict;
 * *terminal / *depth as in the Rust doc. */
uint64_t pi_chain_walk(const uint64_t *edges, uint64_t n,
                       uint64_t start_owner, uint64_t self_pid,
                       uint64_t *terminal, uint32_t *depth);
uint64_t pi_boost_deadline(uint64_t own_abs, int own_admitted,
                           uint64_t donor_abs);
#endif
