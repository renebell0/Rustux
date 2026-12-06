#!/bin/sh
# Sentinel drift detection for lib/sort.c extraction.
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
check lib/sort.c 'size_t n = num * size, a = (num/2) * size;' 'counter pre-scaling'
check lib/sort.c 'const unsigned int lsbit = size & -size;' 'lsbit computation'
check lib/sort.c 'i -= size & -(i & lsbit);' 'parent bit trick'
check lib/sort.c 'a -= size << shift;' 'heap-build sift step'
check lib/sort.c 'else if (n > 3 * size) { /* Sorting: Extract two largest elements' 'two-element extraction'
check lib/sort.c 'shift = do_cmp(base + size, base + 2 * size, cmp_func, priv) <= 0;' 'shift extraction compare'
check lib/sort.c 'for (b = a; c = 2*b + size, (d = c + size) < n;)' 'bottom-up sift-down loop'
check lib/sort.c 'if (d == n)	/* Special case last leaf with no sibling */' 'last-leaf special case'
check lib/sort.c 'while (b != a && do_cmp(base + a, base + b, cmp_func, priv) >= 0)' 'backtrack loop'
check lib/sort.c 'if (n == size * 2 && do_cmp(base, base + size, cmp_func, priv) > 0)' 'final two-element fixup'
if [ "$fails" -gt 0 ]; then
    echo "check-sources: $fails DRIFT(S)"
    exit 1
fi
echo "check-sources: upstream anchors intact"
