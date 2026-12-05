#!/bin/bash
# Sentinel drift detection for the distilled wait.c extraction.
set -euo pipefail
cd "$(dirname "$0")"
REF=~/linux-ref/kernel/sched/wait.c
REFH=~/linux-ref/include/linux/wait.h
fail=0
while IFS= read -r line; do
  [ -z "$line" ] && continue
  if ! grep -qF "$line" "$REF" 2>/dev/null && ! grep -qF "$line" "$REFH" 2>/dev/null; then
    echo "DRIFT: sentinel missing upstream: $line"
    fail=1
  fi
done <<'SENTINELS'
		if (!(wq->flags & WQ_FLAG_PRIORITY))
		if ((flags & WQ_FLAG_POLL_EXCLUSIVE) && poll_woken)
		else if ((flags & WQ_FLAG_EXCLUSIVE) && !--nr_exclusive)
	wq_entry->flags |= WQ_FLAG_EXCLUSIVE | WQ_FLAG_PRIORITY;
		if (wq_entry->flags & WQ_FLAG_EXCLUSIVE)
	int ret = default_wake_function(wq_entry, mode, sync, key);
		list_del_init(&wq_entry->entry);
SENTINELS
if [ "$fail" = 0 ]; then
  echo "wait.c sentinels all present upstream (pin: master 28a23309c)"
else
  echo "check-sources FAILED: upstream wait.c drifted — re-extract"
  exit 1
fi
