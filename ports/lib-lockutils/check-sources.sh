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
check lib/dec_and_lock.c 'if (atomic_add_unless(atomic, -1, 1))' 'fast path'
check lib/dec_and_lock.c 'if (atomic_dec_and_test(atomic))' 'slow path test'
check lib/dec_and_lock.c 'spin_lock_irqsave(lock, *flags);' 'irqsave variant'
check lib/dec_and_lock.c 'raw_spin_lock(lock);' 'raw variant'
check lib/bucket_locks.c 'nr_pcpus = min_t(unsigned int, nr_pcpus, 64UL);' 'cpu clamp'
check lib/bucket_locks.c 'size = min_t(unsigned int, nr_pcpus * cpu_mult, max_size);' 'size min'
check lib/bucket_locks.c '*locks_mask = size - 1;' 'mask'
check lib/bucket_locks.c 'return -ENOMEM;' 'enomem'
if [ "$fails" -gt 0 ]; then
    echo "check-sources: $fails DRIFT(S)"
    exit 1
fi
echo "check-sources: upstream anchors intact"
