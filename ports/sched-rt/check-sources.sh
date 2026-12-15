#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")"
fails=0
check(){ if ! grep -qF "$1" rt_sched.c; then echo "DRIFT: $2"; fails=$((fails+1)); fi; }
check 'return is_rt(policy) == (priority != 0);' 'priority rule'
check 'if (priority < 0 || priority > MAX_RT_PRIORITY)' 'priority cap'
check 'return policy == SCHED_RR ? RR_INTERVAL_NS : 0;' 'rr interval'
check '#define RR_TIMESLICE_TICKS 10' 'rr timeslice'
check '#define RT_RUNTIME_DEFAULT_US 950000' 'rt runtime default'
check 'bw->time_us > (u64)bw->runtime_us' 'exceeded strict >'
check 'runtime_us == RT_RUNTIME_INF' 'runtime -1 unlimited'
if [ $fails -eq 0 ]; then echo "check-sources: vendored sentinels intact"; else exit 1; fi
