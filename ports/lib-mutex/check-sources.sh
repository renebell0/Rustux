#!/bin/sh
# Sentinel drift detection for kernel/locking/mutex.c extraction.
# Fails if upstream lines the extraction depends on have moved/changed.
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
check kernel/locking/mutex.h '#define MUTEX_FLAG_WAITERS	0x01' 'WAITERS flag value'
check kernel/locking/mutex.h '#define MUTEX_FLAG_HANDOFF	0x02' 'HANDOFF flag value'
check kernel/locking/mutex.h '#define MUTEX_FLAG_PICKUP	0x04' 'PICKUP flag value'
check kernel/locking/mutex.c '	if (flags & MUTEX_FLAG_PICKUP) {' 'trylock pickup test'
check kernel/locking/mutex.c '			flags &= ~MUTEX_FLAG_PICKUP;' 'pickup completion'
check kernel/locking/mutex.c '			flags |= MUTEX_FLAG_HANDOFF;' 'handoff flag set'
check kernel/locking/mutex.c '		__mutex_clear_flag(lock, MUTEX_FLAGS);' 'remove_waiter all-flags clear'
check kernel/locking/mutex.c '		lock->first_waiter = list_next_entry(waiter, list);' 'first_waiter relink'
check kernel/locking/mutex.c '	INIT_LIST_HEAD(&waiter->list);' 'first waiter self-link'
check kernel/locking/mutex.c '	__mutex_set_flag(lock, MUTEX_FLAG_WAITERS);' 'waiters flag on first'
check kernel/locking/mutex.c '		new |= MUTEX_FLAG_PICKUP;' 'handoff pickup arming'
check kernel/locking/mutex.c '		if (owner & MUTEX_FLAG_HANDOFF)' 'unlock handoff test'
check kernel/locking/mutex.c '		if (atomic_long_try_cmpxchg_release(&lock->owner, &owner, __owner_flags(owner))) {' 'unlock clear-task cmpxchg'
check kernel/locking/mutex.c '		if (__mutex_trylock_or_handoff(lock, first))' 'sleep loop handoff trylock'
check kernel/locking/mutex.c '		first = lock->first_waiter == &waiter;' 'first-waiter identity test'
check kernel/locking/mutex.c '		list_add_tail(&waiter->list, &first->list);' 'FIFO tail insertion'
if [ "$fails" -gt 0 ]; then
    echo "check-sources: $fails DRIFT(S)"
    exit 1
fi
echo "check-sources: upstream anchors intact"
