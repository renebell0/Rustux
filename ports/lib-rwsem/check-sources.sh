#!/bin/sh
# Sentinel drift detection for kernel/locking/rwsem.c extraction.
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
check kernel/locking/rwsem.c '#define RWSEM_FLAG_WAITERS	(1UL << 1)' 'WAITERS bit'
check kernel/locking/rwsem.c '#define RWSEM_FLAG_HANDOFF	(1UL << 2)' 'HANDOFF bit'
check kernel/locking/rwsem.c '#define RWSEM_READER_SHIFT	8' 'reader shift'
check kernel/locking/rwsem.c '(RWSEM_WRITER_MASK|RWSEM_FLAG_WAITERS|\' 'read-failed mask part1'
check kernel/locking/rwsem.c '	if (!(*cntp & RWSEM_READ_FAILED_MASK)) {' 'read fastpath post-inc test'
check kernel/locking/rwsem.c '		if (time_after(jiffies, waiter->timeout)) {' 'read handoff timeout demand'
check kernel/locking/rwsem.c '		if (wake_type == RWSEM_WAKE_ANY) {' 'writer wake any test'
check kernel/locking/rwsem.c '		if (unlikely(woken >= MAX_READERS_WAKEUP))' 'batch cap'
check kernel/locking/rwsem.c '		if (first->handoff_set && (waiter != first))' 'handoff honor'
check kernel/locking/rwsem.c '			if (has_handoff || (!rt_or_dl_task(waiter->task) &&' 'write handoff rt/timeout'
check kernel/locking/rwsem.c '	if (unlikely((tmp & (RWSEM_LOCK_MASK|RWSEM_FLAG_WAITERS)) ==' 'up_read wake condition'
check kernel/locking/rwsem.c '	if ((atomic_long_read(&sem->owner) & RWSEM_READER_OWNED) &&' 'steal suppression'
check kernel/locking/rwsem.c '	if (!(count & (RWSEM_WRITER_LOCKED | RWSEM_FLAG_HANDOFF))) {' 'optimistic steal test'
if [ "$fails" -gt 0 ]; then
    echo "check-sources: $fails DRIFT(S)"
    exit 1
fi
echo "check-sources: upstream anchors intact"
