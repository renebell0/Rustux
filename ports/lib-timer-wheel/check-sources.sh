#!/bin/bash
# Drift detection for the distilled extraction: timer_wheel.c is not a
# byte-copy of kernel/time/timer.c (environmental machinery stripped),
# so byte-identity does not apply. Instead: sentinel lines from the
# verbatim-extracted function bodies must all still exist in upstream
# master. If upstream refactors the wheel core, sentinels disappear.
set -euo pipefail
cd "$(dirname "$0")"
REF=~/linux-ref/kernel/time/timer.c
fail=0
while IFS= read -r line; do
  [ -z "$line" ] && continue
  if ! grep -qF "$line" "$REF" 2>/dev/null; then
    echo "DRIFT: sentinel missing upstream: $line"
    fail=1
  fi
done <<'SENTINELS'
	expires = (expires >> LVL_SHIFT(lvl)) + 1;
		idx = calc_index(expires, LVL_DEPTH - 1, bucket_expiry);
		idx = (clk & LVL_MASK) + i * LVL_SIZE;
			hlist_move_list(vec, heads++);
	pos = find_next_bit(base->pending_map, end, start);
		adj = lvl_clk ? 1 : 0;
	base->timers_pending = !(next == base->clk + TIMER_NEXT_MAX_DELTA);
	ret = detach_if_pending(timer, base, false);
		if (idx == timer_get_idx(timer)) {
		base->clk++;
SENTINELS
if [ "$fail" = 0 ]; then
  echo "timer.c sentinels all present upstream (pin: master 28a23309c)"
else
  echo "check-sources FAILED: upstream timer.c drifted — re-extract"
  exit 1
fi
