#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")"
fails=0
check(){ if ! grep -qF "$1" rt_sched.c; then echo "DRIFT: $2"; fails=$((fails+1)); fi; }
check 'return is_rt(policy) == (priority != 0);' 'priority rule'
check 'if (priority < 0 || priority > MAX_RT_PRIORITY)' 'priority cap'
check 'return policy == SCHED_RR ? RR_INTERVAL_NS : 0;' 'rr interval'
check '#define RR_TIMESLICE_TICKS 10' 'rr timeslice'
if [ $fails -eq 0 ]; then echo "check-sources: vendored sentinels intact"; else exit 1; fi
