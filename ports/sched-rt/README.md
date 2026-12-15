# ports/sched-rt

Distilled SCHED_FIFO/SCHED_RR decision core (run-654): priority
validation, privilege rule at RLIMIT_RTPRIO==0, class order
DL > RT > normal, FIFO enqueue order, RR timeslice/rotation.
`./verify-all.sh`: sentinels, C selftest, rust-anything
record/diff/gate over the op sequencer in wrappers.c.
Kernel copy: klib/src/rt_sched.rs.
