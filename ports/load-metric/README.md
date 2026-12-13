# Load metric + imbalance detection (run-584, rung 16)

Standalone load layer feeding the SMP balancer (rung 03, landed
as run-561 — single global run queue with a 100 ms balance pass).

## What it is

- `kernel/src/load.rs` — pure math (no alloc, no unsafe):
  Linux `calc_load` fixed-point averages (`FSHIFT=11`,
  `EXP_1/5/15 = 1884/2014/2037`, one sample per 5 s), per-CPU
  load as affinity demand (`runnable-affine * 1024`), and the
  imbalance verdict (`find_busiest_group`'s 117% margin + at
  least one task of gap) with a migratable-task count.
- Kernel glue in `kernel/src/user.rs`: lazy 5 s advancement on
  read (observationally identical to the timer-driven upstream
  update), real `/proc/loadavg`, real `sysinfo`/`sysinfo32`
  `loads[0..3]`, and the new balancer feed `/proc/sched_load`
  (`cpuN load=… runnable=… running=…` + `imbalance=… busiest=…
  idlest=… delta=… migratable=…`).
- C test `kernel/user/loadtest.c`: pins 3 spinners to cpu0, floats
  2 more, checks the skew lands on cpu0, imbalance fires, and at
  least one floater is migratable; after a 6 s spin the 1-min
  average and `sysinfo loads[0]` are nonzero.

## Verification against upstream v7.4-rc3

The constants and formulas were checked against the tree at
`~/linux-ref` (v7.4-rc3, `EXTRAVERSION = -rc3`) on the rebase
to base 0c4163a — the original run had no tree, so the record/diff
leg was N/A then. What the check found and fixed:

- `calc_load` in `include/linux/sched/loadavg.h` is a single
  division over the summed product with a round-up
  (`+ FIXED_1-1`) when `active >= load`; the port had split the
  division per term and no round-up (off by 0–2 fixed-point
  units per step). Both the Rust `load.rs` and the C
  `loadavg_ref.c` now carry the verbatim form.
- `sd->imbalance_pct` defaults to **117** in v7.4-rc3
  (`kernel/sched/topology.c` `sd_init`; 110 on
  `SD_SHARE_CPUCAPACITY`, 117 on `SD_SHARE_LLC`) — the port had
  the pre-rework 125. `IMBALANCE_PCT` is now 117 in both sides,
  with 17%-boundary cases (9584/9585 vs 8192) in the gate.
- `FSHIFT=11`, `EXP_1/5/15=1884/2014/2037`,
  `SCHED_CAPACITY_SCALE=1024` confirmed as transcribed.
  Upstream `LOAD_FREQ` is `5*HZ+1` ticks; the `+1` is a
  jiffy-aliasing fudge with no observable effect on the
  averages, so the lazy scheme samples every 500 ticks at
  100 Hz (documented in `load.rs`).
- `find_busiest_group` (`kernel/sched/fair.c`): imbalance iff
  `100 * local.avg_load > sd->imbalance_pct * idlest.avg_load`
  — the same comparison shape as `find_imbalance`.

What the gate itself checks:

- `loadavg_ref.c` — an independent C transcription of the spec
  constants and formulas above.
- `hosttest.rs` — drives the kernel's own `load.rs` (included
  verbatim via `#[path]`) over the same case lines.
- `gen_cases.py` — 398 deterministic cases (seed 584): decay
  edges, convergence cap, margin boundaries, migratable counting.
- `verify-all.sh` — `diff` must be exact on every case, the 6
  `#[cfg(test)]` unit tests in `load.rs` must pass, `rustfmt
  --check` must be clean on `load.rs`, and the port must contain
  no `unsafe`.

## Honest gaps (documented in the code, not hidden)

- No D-state: Rustux has no uninterruptible-sleep tracking, so
  the load average counts Runnable tasks only; it undercounts
  I/O-wait load vs upstream.
- No per-cpu runqueues in this base (rung 15, not landed): per-cpu
  load is affinity demand, not queued tasks. An unpinned task
  counts toward every cpu equally and creates no skew — correct
  for a global queue, and the formula is unchanged when per-cpu
  runqueues land (the snapshot just counts queued tasks instead).
- Lazy update: averages advance on read, not on the timer tick.
  Same samples, same values; nothing runs in the IRQ path.

## Run

```sh
./verify-all.sh   # record/diff + unit tests + fmt + unsafe check
```
