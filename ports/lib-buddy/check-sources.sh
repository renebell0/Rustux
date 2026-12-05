#!/bin/bash
# Sentinel drift detection for the distilled page_alloc.c buddy extraction.
set -euo pipefail
cd "$(dirname "$0")"
REF=~/linux-ref/mm/page_alloc.c
REFH=~/linux-ref/mm/page_alloc.h
fail=0
while IFS= read -r line; do
  [ -z "$line" ] && continue
  if ! grep -qF "$line" "$REF" 2>/dev/null && ! grep -qF "$line" "$REFH" 2>/dev/null; then
    echo "DRIFT: sentinel missing upstream: $line"
    fail=1
  fi
done <<'SENTINELS'
	return page_pfn ^ (1 << order);
		buddy = find_buddy_page_pfn(page, pfn, order, &buddy_pfn);
			if (migratetype != buddy_mt &&
		to_tail = buddy_merge_likely(pfn, buddy_pfn, page, order);
		__add_to_free_list(&page[size], zone, high, migratetype, false);
		page_del_and_expand(zone, page, order, current_order,
		combined_pfn = buddy_pfn & pfn;
	higher_page_pfn = buddy_pfn & pfn;
		if (unlikely(order >= pageblock_order)) {
	set_buddy_order(page, order);
SENTINELS
if [ "$fail" = 0 ]; then
  echo "page_alloc.c buddy sentinels all present upstream (pin: master 28a23309c)"
else
  echo "check-sources FAILED: upstream buddy allocator drifted — re-extract"
  exit 1
fi
