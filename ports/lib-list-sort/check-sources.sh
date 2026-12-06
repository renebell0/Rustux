#!/bin/sh
# Sentinel drift detection for lib/list_sort.c extraction.
set -e
LINUX_REF=${LINUX_REF:-$HOME/linux-ref}
fails=0
check() {
    file=$1; needle=$2; label=$3
    if ! grep -qF -- "$needle" "$LINUX_REF/$file" 2>/dev/null; then
        echo "DRIFT: $label ($file): needle not found"
        fails=$((fails + 1))
    fi
}
check lib/list_sort.c "/* if equal, take 'a' -- important for sort stability */" 'stability rule comment'
check lib/list_sort.c 'if (cmp(priv, a, b) <= 0) {' 'merge takes-a-on-equal'
check lib/list_sort.c '*tail = a;' 'merge tail-write a'
check lib/list_sort.c 'tail->next = a;' 'merge_final tail write'
check lib/list_sort.c 'for (bits = count; bits & 1; bits >>= 1)' 'pending bit walk'
check lib/list_sort.c 'a = merge(priv, cmp, b, a);' 'pending merge order'
check lib/list_sort.c 'a->prev = b->prev;' 'merged prev install'
check lib/list_sort.c 'list->prev = pending;' 'element move to pending'
check lib/list_sort.c 'list = merge(priv, cmp, pending, list);' 'end-of-input merge order'
check lib/list_sort.c 'merge_final(priv, cmp, head, pending, list);' 'final merge call'
check lib/list_sort.c 'head->prev->next = NULL;' 'null-terminate conversion'
check lib/list_sort.c 'if (list == head->prev)	/* Zero or one elements */' 'degenerate early return'
if [ "$fails" -gt 0 ]; then
    echo "check-sources: $fails DRIFT(S)"
    exit 1
fi
echo "check-sources: upstream anchors intact"
