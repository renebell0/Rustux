#!/bin/bash
# Sentinel drift detection for the distilled futex extraction.
set -euo pipefail
cd "$(dirname "$0")"
REFC=~/linux-ref/kernel/futex/core.c
REFW=~/linux-ref/kernel/futex/waitwake.c
REFJ=~/linux-ref/include/linux/jhash.h
fail=0
while IFS= read -r line; do
  [ -z "$line" ] && continue
  if ! grep -qF "$line" "$REFC" 2>/dev/null && ! grep -qF "$line" "$REFW" 2>/dev/null && ! grep -qF "$line" "$REFJ" 2>/dev/null; then
    echo "DRIFT: sentinel missing upstream: $line"
    fail=1
  fi
done <<'SENTINELS'
	prio = min(current->normal_prio, MAX_RT_PRIO);
	plist_node_init(&q->list, prio);
	plist_add(&q->list, &hb->chain);
	smp_store_release(&q->lock_ptr, NULL);
	plist_del(&q->list, &hb->chain);
	hash = jhash2((u32 *)key, offsetof(typeof(*key), both.offset) / sizeof(u32),
	a = b = c = JHASH_INITVAL + (length<<2) + initval;
SENTINELS
if [ "$fail" = 0 ]; then
  echo "futex sentinels all present upstream (pin: master 28a23309c)"
else
  echo "check-sources FAILED: upstream futex drifted — re-extract"
  exit 1
fi
