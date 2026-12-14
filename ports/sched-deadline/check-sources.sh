#!/bin/bash
# Sentinel drift detection for the sched-deadline port.
#
# This script checks that the exact lines distilled from upstream
# (quoted verbatim in UPSTREAM.md, with sources) are still present
# verbatim in the vendored dl_math.c. If upstream refactors those
# formulas, the vendored extract — and the port — must be
# re-distilled by hand (see UPSTREAM.md). Run ./check-sources.sh
# after any edit to dl_math.c; a failure means the extract no longer
# matches its own documented source. The live-tree cross-check
# (vendored formulas vs ~/linux-ref v7.4-rc3) is documented in
# HANDOVER.md, run-599 rebase addendum — this script pins the
# vendored file itself, it does not consult the tree.
set -euo pipefail
cd "$(dirname "$0")"
fails=0
check() {
	if ! grep -qF "$1" dl_math.c; then
		echo "DRIFT: sentinel not found: $2"
		fails=$((fails+1))
	fi
}
check 'if (deadline == 0)' '__checkparam_dl deadline != 0'
check 'if (runtime < (1ULL << DL_SCALE))' '__checkparam_dl 1us floor'
check 'if ((deadline & (1ULL << 63)) || (period & (1ULL << 63)))' '__checkparam_dl MSB guard'
check 'if ((period != 0 && period < deadline) || deadline < runtime)' '__checkparam_dl ordering'
check 'if (runtime == RUNTIME_INF)' 'to_ratio RUNTIME_INF'
check 'return (runtime << 20) / period;' 'to_ratio shift-divide'
check 'return bw != -1 &&' '__dl_overflow unlimited guard'
check '(u64)bw * cpus < total_bw - old_bw + new_bw;' '__dl_overflow capacity test'
check 'return (__uint128_t)runtime_left * dl_deadline >' 'density cross product'
check 'return (dl_density * laxity) >> BW_SHIFT;' 'revised wakeup'
check 'return abs_deadline - dl_deadline + dl_period;' 'dl_next_period'
check 'e->deadline = now + e->dl_deadline;' 'replenish new deadline'
check 'e->runtime = (s64)e->dl_runtime;' 'replenish full runtime'
if [ ! -f UPSTREAM.md ]; then
	echo "DRIFT: UPSTREAM.md missing (source quotes)"
	fails=$((fails+1))
fi
if [ $fails -eq 0 ]; then
	echo "check-sources: vendored sentinels intact (live-tree cross-check: see HANDOVER.md run-599)"
else
	echo "check-sources: $fails sentinel(s) drifted" >&2
	exit 1
fi
