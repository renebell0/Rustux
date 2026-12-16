# Upstream sources (linux-ref v7.4-rc3, EXTRAVERSION=-rc3)

Read before implementing run-653:

- `include/uapi/linux/futex.h` — FUTEX_LOCK_PI 6,
  FUTEX_UNLOCK_PI 7, FUTEX_TRYLOCK_PI 8, FUTEX_LOCK_PI2 13,
  FUTEX_PRIVATE_FLAG 128, FUTEX_CLOCK_REALTIME 256,
  FUTEX_ROBUST_UNLOCK 512; word bits FUTEX_WAITERS
  0x80000000, FUTEX_OWNER_DIED 0x40000000, FUTEX_TID_MASK
  0x3fffffff.
- `kernel/futex/pi.c` — `futex_lock_pi_atomic` (self-owned
  -EDEADLK; TID 0 takeover preserving OWNER_DIED; first
  waiter sets WAITERS then attaches to owner),
  `attach_to_pi_owner` (bogus/dead TID via handle_exit_race
  -ESRCH; private futex owner in another mm -EPERM),
  `wake_futex_pi` (handoff word = WAITERS | new owner TID,
  OWNER_DIED cleared), `__futex_unlock_pi` (non-owner
  -EPERM; no waiters clears the word), `futex_lock_pi`
  (trylock contended -EWOULDBLOCK; signal/timeout cleanup).
- `kernel/futex/syscalls.c` — LOCK_PI forces CLOCK_REALTIME
  absolute timeout; LOCK_PI2 absolute MONOTONIC unless
  FUTEX_CLOCK_REALTIME; ROBUST_UNLOCK only with
  WAKE/WAKE_BITSET/UNLOCK_PI.
- `kernel/locking/rtmutex.c` — `rt_mutex_adjust_prio_chain`:
  boost propagates while the owner itself blocks, cycle
  back to the waiter is -EDEADLK, bounded chain walk,
  deboost immediate on unlock.
- `kernel/sched/core.c` — `rt_mutex_setprio`: DL donor
  lends its dl entity (`p->dl.pi_se = pi_task->dl.pi_se`)
  when it would preempt; deboost restores `&p->dl`.
- `Documentation/locking/rt-mutex.rst` +
  `Documentation/locking/pi-futex.rst` — owner inherits
  waiter priority until release, propagation through
  blocking owners, waiter-tree priority order (FIFO on
  ties), fastpath word protocol (0 = free, TID = held).
