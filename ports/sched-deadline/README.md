# ports/sched-deadline — SCHED_DEADLINE math port (run-599)

A distilled, verifiable port of the Linux SCHED_DEADLINE admission
and CBS (Constant Bandwidth Server) math, for the Rustux
`sched-policy-math` rung. The kernel side lives in
`klib/src/dl_math.rs` (pure math subset) and the syscall layer in
`kernel/src/user.rs`; this port holds the reference C, the Rust
translation, and the harness that proves they agree.

## What is ported

From `kernel/sched/core.c` / `kernel/sched/deadline.c` (base tag
v7.4-rc3; quotes and URLs in `UPSTREAM.md`):

- `__checkparam_dl` — deadline != 0; runtime >= 2^10 ns (1 µs floor);
  MSB of deadline/period clear; runtime <= deadline <= period
  (period may be 0 = implicit).
- `to_ratio(period, runtime)` — `(runtime << 20) / period`;
  `RUNTIME_INF` maps to 1<<20, period 0 maps to 0.
- `__setparam_dl` — `dl_period = period ?: deadline` (period 0
  stored as the deadline); `dl_bw = runtime / period`,
  `dl_density = runtime / deadline`.
- `__dl_overflow` (classic form) — `bw != -1 && bw * cpus <
  total_bw - old_bw + new_bw`; admission cap is the
  `sched_rt_runtime_us / sched_rt_period_us` default, 950000 /
  1000000 = 95% per CPU; writing -1 disables admission.
- `dl_entity_overflow` — the density invariant from deadline.c's
  own comment (`runtime / (deadline - t) > dl_runtime /
  dl_deadline`), evaluated as a u128 cross product. The exact
  upstream spelling was not retrievable without the tree; see
  `UPSTREAM.md`.
- CBS: `replenish_dl_new_period` (deadline = now + dl_deadline,
  runtime = dl_runtime), `update_dl_revised_wakeup` (runtime =
  `(dl_density * laxity) >> BW_SHIFT`), `update_dl_entity`
  (replenish if the deadline is past or overflowed; revised
  wakeup if constrained + deadline ahead + not boosted),
  `dl_next_period` = deadline − dl_deadline + dl_period,
  `dl_is_implicit` = deadline == period.
- The Desnoyers Nov–Dec 2026 bandwidth-accounting fix series
  (lore.kernel.org, targeting v7.4-rc2, unmerged at the time) is
  folded in deliberately as forward-fixes, pinned by record cases:
  cap constrained runtime at `dl_runtime` before the overflow
  check; `replenish_dl_entity` bails out instead of refilling when
  any param is 0; a returning task passes its old bandwidth to
  `__dl_overflow`. The series' `cap_scale` rework of
  `__dl_overflow` and per-rq `this_bw` accounting were NOT adopted
  (unmerged; the base tag carries the classic form).

Live since the sched-deadline-live rung: EDF pick order, tick
accounting, throttle + forward replenishment (overrun carried),
`dl_check_constrained_dl` wakeup throttle, `SCHED_FLAG_DL_OVERRUN`
SIGXCPU, and `sched_yield`-to-next-period — wired in
`kernel/src/user.rs` over `klib::dl_math`, proven by the live
section of `kernel/user/dltest.c`. The harness ops now exercise
the same rules: wake applies the constrained throttle before
`update_dl_entity`, timer applies forward replenishment.
Still out of scope (documented follow-ups): PI boosting (no PI
futex/rtmutex in this kernel), dl_server deferral, GRUB reclaim
accounting (RECLAIM accepted at the ABI, plain CBS accounting),
wakeup-preempt IPI (a woken DL task preempts at the next tick).

## Layout

- `dl_math.c` — the distilled upstream C reference (single file,
  no Linux headers).
- `wrappers.c` — deterministic op sequencer: xorshift64star PRNG,
  a 16-row param table (including invalid rows and the 95% / 96% /
  100% admission edges), 5 deltas; ops admit/change/leave/tick/
  wake/timer/pick/burst; FNV-1a snapshot after every op.
  Exports `wrap_dl_fuzz` and `wrap_dl_directed`.
- `selftest.c` — 82 invariant-group checks over the C reference.
- `rust/wrappers-rs/` — bit-exact Rust translation (`src/port.rs`)
  plus `src/lib.rs` exposing `wrap_dl_fuzz` / `wrap_dl_directed`
  as `#[no_mangle] pub extern "C"`; `rust-anything.json` for the
  record/diff/gate pipeline.
- `check-sources.sh` — sentinel drift check against the vendored
  `dl_math.c` + `UPSTREAM.md` (adapted: `~/linux-ref` does not
  exist on this machine, so there is no tree to diff against;
  see "Verification without linux-ref" below).
- `verify-all.sh` — check-sources → gcc selftest → original.so →
  `rust-anything build/diff/gate`.
- `UPSTREAM.md` — verbatim upstream quotes with source URLs.

## How to run

```sh
# Full gate (needs the build lock: build-lock.sh acquire sched-policy-math 3600)
./verify-all.sh
# C selftest only (no lock needed — host gcc)
gcc -O2 -o /tmp/dl_selftest selftest.c dl_math.c && /tmp/dl_selftest
# C fuzz/directed harness digests only
gcc -O2 -shared -fPIC -o /tmp/dl_orig.so dl_math.c wrappers.c
```

## Case counts

- C selftest: **96/96 checks pass** on host gcc (sched-deadline-
  live; was 82/82 at run-599, +14 constrained-throttle / forward-
  replenish checks).
- Directed scenarios (harness digests from that run):
  - `admit_storm` e5b1dcc2dfe550fd
  - `cbs_walk` 51b04368a9ffeed7
  - `throttle_cycle` 23249a642aa43add
  - `cap_case` 6725fd81d8f3ad60
  - `unlimited` 7d8519dfb095d500
  - `fuzz7` 42b6dc891d9fa1e7
- `cases.jsonl` is produced by `rust-anything record` inside
  `verify-all.sh` (needs the build lock; not yet run).

## Verification without linux-ref

`~/linux-ref` does not exist on this machine and the brief forbids
cloning Linux without coordinator approval, so the formal
rust-anything record/diff against the upstream tree is N/A. The
port follows the rung 82/95/97 pattern instead: an independent
vendored C reference (`dl_math.c`, distilled from the web-verified
upstream quotes in `UPSTREAM.md`) plus the diff between that
reference and the Rust translation. `check-sources.sh` verifies
the vendored sentinels are intact. The two hand-computed
expectations the C run corrected (revised runtime 3571424 ns, not
3571428; 3999996 ns, not 4000000 — density truncation) are
recorded here as evidence the reference was actually executed,
not transcribed.

## Kernel mapping

| Port function | Kernel use |
| --- | --- |
| `dl_checkparam` | `sys_sched_setattr` DL validation (EINVAL) |
| `dl_stored_period`, `dl_bw_of` | admitted params + `dl_bw` stored in `Task` |
| `dl_overflow_check` + `dl_default_bw` | admission vs the `DL_TOTAL_BW` ledger (EBUSY) |
| `dl_fork_check` (kernel-side) | fork/clone EAGAIN / reset-on-fork |
| CBS replenish/wakeup/entity + constrained throttle + forward replenish | live EDF pick / tick charge / throttle in `kernel/src/user.rs` (`dl_service`, `dl_pick_edf`, `dl_charge_cur`) |
