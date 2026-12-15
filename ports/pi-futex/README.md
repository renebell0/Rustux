# ports/pi-futex — PI futex chain logic port (run-653)

Distilled, verifiable port of the pure decision core behind
FUTEX_LOCK_PI/UNLOCK_PI/TRYLOCK_PI and SCHED_DEADLINE PI
boosting. Kernel side: `klib/src/pi_chain.rs` (same logic) +
`kernel/src/user.rs` (`futex_pi_lock`/`futex_pi_unlock`,
boost-aware `dl_pick_edf`); tests: PI section of
`kernel/user/ft2test.c`, boost section of `kernel/user/dltest.c`.

## What is ported

From Linux v7.4-rc3 (see UPSTREAM.md):

- `pi_word_decide` — `futex_lock_pi_atomic`'s head: self-owned
  word is deadlock, TID 0 acquires preserving
  `FUTEX_OWNER_DIED`, contended word gains `FUTEX_WAITERS`.
- `pi_chain_walk` — `rt_mutex_adjust_prio_chain` distilled to
  the wait-for graph: follow waiter -> owner edges to the
  terminal owner (the task the boost must reach); reaching
  the would-be waiter is deadlock; foreign cycles and chains
  past the bound (32, Linux's max_lock_depth idea) are
  refused rather than joined.
- `pi_boost_deadline` — `rt_mutex_setprio`'s DL donor rule:
  the owner runs with the earlier of its own absolute
  deadline and the donor's (wraparound-safe).

## Verify

`./verify-all.sh` — host selftest, `original.so` build,
rust-anything record/diff/gate (447/447 exact at landing).
