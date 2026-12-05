#!/bin/bash
# Sentinel drift detection for the distilled slub extraction.
set -euo pipefail
cd "$(dirname "$0")"
REF=~/linux-ref/mm/slub.c
fail=0
while IFS= read -r line; do
  [ -z "$line" ] && continue
  if ! grep -qF "$line" "$REF" 2>/dev/null; then
    echo "DRIFT: sentinel missing upstream: $line"
    fail=1
  fi
done <<'SENTINELS'
		was_full = (old.freelist == NULL);
		if (!was_full && new.inuse)
	if (unlikely(!new.inuse && n->nr_partial >= s->min_partial)) {
		add_partial(n, slab, ADD_TO_TAIL);
	set_freepointer(s, cur, NULL);
		next = next_slab_obj(s, iter);
	slab->freelist = cur;
SENTINELS
if [ "$fail" = 0 ]; then
  echo "slub sentinels all present upstream (pin: master 28a23309c)"
else
  echo "check-sources FAILED: upstream slub drifted — re-extract"
  exit 1
fi
