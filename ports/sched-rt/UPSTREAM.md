# Upstream sources (linux-ref v7.4-rc3, EXTRAVERSION=-rc3)

- kernel/sched/syscalls.c __sched_setscheduler: "Valid priorities
  for SCHED_FIFO and SCHED_RR are 1..MAX_RT_PRIO-1, valid priority
  for SCHED_NORMAL, SCHED_BATCH and SCHED_IDLE is 0";
  `if (attr->sched_priority > MAX_RT_PRIO-1) return -EINVAL;`
  `(rt_policy(policy) != (attr->sched_priority != 0))` EINVAL.
- user_check_sched_setscheduler: RT policy change with
  RLIMIT_RTPRIO==0 or priority increase past the rlimit needs
  CAP_SYS_NICE; same-owner and reset_on_fork-clear rules.
- _sched_setscheduler: legacy SCHED_RESET_ON_FORK (0x40000000)
  policy bit maps to SCHED_FLAG_RESET_ON_FORK.
- sys_sched_getscheduler: policy | SCHED_RESET_ON_FORK.
- sched_get_priority_max/min: FIFO/RR 99/1, others 0, else EINVAL.
- kernel/sched/rt.c task_tick_rt: "FIFO tasks have no
  timeslices"; RR slice decrements, refills to sched_rr_timeslice
  and requeues only if the queue holds another element.
- get_rr_interval_rt: RR -> sched_rr_timeslice, FIFO -> 0.
- include/linux/sched/rt.h: RR_TIMESLICE (100 * HZ / 1000);
  HZ=100 in Rustux, so 10 ticks = 100 ms.
- yield_task_rt: requeue to tail of the priority queue.
- Class order (kernel/sched/core.c sched classes): deadline >
  rt > fair.
- RT bandwidth (run-660): Documentation/scheduler/
  sched-rt-group.rst sections 2.1-2.2 (period 1..INT_MAX,
  runtime -1..period, -1 = no limit, defaults period
  1000000 / runtime 950000 leaving 5% to SCHED_OTHER; note
  the v7.4-rc3 code initialises sysctl_sched_rt_runtime to
  1000000 in the fair-server era — the documented 950000
  default is what run-660 implements). kernel/sched/rt.c:
  sched_rt_sysctls (0644, extra1/extra2 ranges),
  sched_rt_handler + sched_rt_global_validate (runtime >
  period EINVAL with undo), update_curr_rt (accrue delta),
  sched_rt_runtime_exceeded (throttle when rt_time > runtime
  and runtime < period; runtime >= period never throttles),
  do_sched_rt_period_timer (subtract overrun*runtime per
  period, unthrottle when rt_time < runtime). Not distilled:
  RT cgroup hierarchy, runtime sharing between CPUs
  (balance_runtime), boosted-task exemption, DL bandwidth
  revalidation on sysctl write (sched_dl_global_validate
  EBUSY).
