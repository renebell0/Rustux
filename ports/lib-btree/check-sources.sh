#!/bin/sh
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
check lib/btree.c 'if (keycmp(geo, node, i, key) <= 0)' 'descending-key descent'
check lib/btree.c 'err = btree_insert_level(head, geo,' 'recursive split insert'
check lib/btree.c 'bkey(geo, node, fill / 2 - 1),' 'separator key choice'
check lib/btree.c 'setval(geo, parent, lpos, right);' 'merge child swap'
check lib/btree.c 'btree_remove_level(head, geo, bkey(geo, parent, lpos), level + 1);' 'merge parent key removal'
check lib/btree.c 'if (fill - 1 < geo->no_pairs / 2) {' 'rebalance threshold'
check lib/btree.c 'else if (fill - 1 == 1)' 'shrink at single entry'
check lib/btree.c 'dec_key(geo, key);' 'get_prev predecessor'
check lib/btree.c 'retry_key = bkey(geo, oldnode, i);' 'get_prev retry key'
check include/linux/btree.h 'struct btree_head' 'header'
if [ "$fails" -gt 0 ]; then
    echo "check-sources: $fails DRIFT(S)"
    exit 1
fi
echo "check-sources: upstream anchors intact"
