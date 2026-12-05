#!/bin/bash
# Sentinel drift detection for kernel/locking/semaphore.c +
# kernel/sched/completion.c + kernel/sched/swait.c extraction.
set -euo pipefail
REF=${LINUX_REF:-$HOME/linux-ref}
fails=0
check() {
	local file=$1 line=$2 tag=$3
	if [ ! -f "$REF/$file" ]; then
		echo "check-sources: reference tree missing at $REF" >&2
		exit 1
	fi
	if ! grep -qF "$line" "$REF/$file"; then
		echo "DRIFT: sentinel not found: $tag"
		fails=$((fails+1))
	fi
}
check kernel/locking/semaphore.c '	if (list_empty(&waiter->list)) {' 'sem_del_waiter empty test'
check kernel/locking/semaphore.c '		sem->first_waiter = NULL;' 'first_waiter null assignment'
check kernel/locking/semaphore.c '	if (sem->first_waiter == waiter) {' 'first_waiter relink test'
check kernel/locking/semaphore.c '		list_add_tail(&waiter.list, &first->list);' 'waiter tail insertion'
check kernel/locking/semaphore.c '	if (likely(sem->count > 0))' 'down fastpath'
check kernel/locking/semaphore.c '	count = sem->count - 1;' 'trylock count arithmetic'
check kernel/locking/semaphore.c '	if (likely(!sem->first_waiter))' 'up no-waiter test'
check kernel/locking/semaphore.c '		sem->count++;' 'up count increment'
check kernel/locking/semaphore.c '	waiter->up = true;' 'waiter handoff mark'
check kernel/sched/completion.c '	if (x->done != UINT_MAX)' 'complete done saturation guard'
check kernel/sched/completion.c '	x->done = UINT_MAX;' 'complete_all pinning'
check kernel/sched/completion.c '		} while (!x->done && timeout);' 'wait loop condition'
check kernel/sched/completion.c '		x->done--;' 'wait credit consumption'
check kernel/sched/swait.c '	curr = list_first_entry(&q->task_list, typeof(*curr), task_list);' 'swait FIFO first pick'
if [ $fails -eq 0 ]; then
	echo "check-sources: upstream sentinels intact"
else
	echo "check-sources: $fails sentinel(s) drifted" >&2
	exit 1
fi
