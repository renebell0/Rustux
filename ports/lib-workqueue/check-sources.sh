#!/bin/bash
# Sentinel drift detection for the distilled workqueue extraction.
set -euo pipefail
cd "$(dirname "$0")"
REF=~/linux-ref/kernel/workqueue.c
fail=0
while IFS= read -r line; do
  [ -z "$line" ] && continue
  if ! grep -qF "$line" "$REF" 2>/dev/null; then
    echo "DRIFT: sentinel missing upstream: $line"
    fail=1
  fi
done <<'SENTINELS'
	if (list_empty(&pwq->inactive_works) && pwq_tryinc_nr_active(pwq, false)) {
		work_flags |= WORK_STRUCT_INACTIVE;
		insert_work(pwq, work, &pwq->inactive_works, work_flags);
		insert_work(pwq, work, &pool->worklist, work_flags);
	set_work_pwq(work, pwq, extra_flags);
	list_add_tail(&work->entry, head);
	obtained = pwq->nr_active < READ_ONCE(wq->percpu_max_active);
	set_work_pool_and_clear_pending(work, pool->id, pool_offq_flags(pool));
SENTINELS
if [ "$fail" = 0 ]; then
  echo "workqueue sentinels all present upstream (pin: master 28a23309c)"
else
  echo "check-sources FAILED: upstream workqueue drifted — re-extract"
  exit 1
fi
