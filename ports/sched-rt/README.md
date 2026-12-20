# ports/sched-rt

Distilled SCHED_FIFO/SCHED_RR decision core (run-654): priority
validation, privilege rule at RLIMIT_RTPRIO==0, class order
DL > RT > normal, FIFO enqueue order, RR timeslice/rotation.
Run-660 extends it with root-group RT bandwidth throttling:
sched_rt_period_us/sched_rt_runtime_us validation (period
1..INT_MAX, runtime -1..period, defaults 1000000/950000),
per-CPU rt_time accrual, period replenishment, and the
throttled pick exclusion (DL still picks).
`./verify-all.sh`: sentinels, C selftest, rust-anything
record/diff/gate over the op sequencer in wrappers.c.
Kernel copy: klib/src/rt_sched.rs.
