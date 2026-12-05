#!/bin/bash
# Sentinel drift detection: exact lines from the extracted upstream bodies
# must still exist verbatim in master's kernel/sched/fair.c. If upstream
# refactors them away, the extraction is stale.
set -euo pipefail
REF=${LINUX_REF:-$HOME/linux-ref}
FAIR=$REF/kernel/sched/fair.c
if [ ! -f "$FAIR" ]; then
	echo "check-sources: reference tree missing at $REF" >&2
	exit 1
fi
fails=0
check() {
	if ! grep -qF "$1" "$FAIR"; then
		echo "DRIFT: sentinel not found: $2"
		fails=$((fails+1))
	fi
}
check '	if (!__builtin_strcmp(CMP_STR, "<")) {' 'vruntime_cmp strict-less'
check '		__res = ((s64)((A)-(B)) < 0);' 'vruntime_cmp wraparound subtraction'
check '	return vruntime_op(se->vruntime, "-", cfs_rq->zero_vruntime);' 'entity_key'
check '	cfs_rq->sum_w_vruntime -= cfs_rq->sum_weight * delta;' 'update_zero_vruntime sum adjust'
check '	cfs_rq->zero_vruntime += delta;' 'update_zero_vruntime advance'
check '		if (runtime < 0)' 'avg_vruntime floor bias'
check '			runtime -= (weight - 1);' 'avg_vruntime negative bias'
check '		delta = div64_long(runtime, weight);' 'avg_vruntime division'
check '	if (vruntime_cmp(se->vruntime, "<", se->deadline))' 'update_deadline expiry test'
check '	se->deadline = se->vruntime + calc_delta_fair(se->slice, se);' 'deadline assignment'
check '	u64 vslice, vruntime = avg_vruntime(cfs_rq);' 'place_entity entry'
check '		lag += div64_long(lag * weight, load);' 'lag inflation'
check '	se->vruntime = vruntime - lag;' 'placement vruntime'
check '		vslice /= 2;' 'initial placement halving'
check '	se->deadline = se->vruntime + vslice;' 'placement deadline'
check '	return avg >= (__int128)key * load;' 'eligibility 128-bit compare'
check '	return vruntime_cmp(a->deadline, "<", b->deadline);' 'entity_before deadline ordering'
check '	curr->vruntime += calc_delta_fair(delta_exec, curr);' 'update_curr accrual'
check '	vlag = avruntime - se->vruntime;' 'entity_lag'
check '	return clamp(vlag, -limit, limit);' 'entity_lag clamp'
check '	limit = calc_delta_fair(max_slice, se);' 'entity_lag limit'
check '	if (check_mul_overflow(key, load, &rhs))' 'eligibility overflow guard'
check '		return key <= 0;' 'eligibility overflow fallback'
if [ $fails -eq 0 ]; then
	echo "check-sources: upstream sentinels intact"
else
	echo "check-sources: $fails sentinel(s) drifted" >&2
	exit 1
fi
