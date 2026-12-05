/*
 * Behavior selftest for lib-locking-core: verifies FIFO/handoff/counter
 * semantics directly — digest parity can't catch shared-extraction bugs.
 */
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include "lock_core.c"

static int fails;
#define CHECK(cond) do { \
	if (!(cond)) { printf("FAIL %d: %s\n", __LINE__, #cond); fails++; } \
} while (0)

int main(void)
{
	/* 1. binary semaphore: first down succeeds, second blocks */
	{
		struct semaphore sem;
		sem_init(&sem, 1);
		CHECK(sem_down(&sem, 0) == 0);
		CHECK(sem.count == 0);
		CHECK(sem_down(&sem, 1) == 1);
		CHECK(sem.first_waiter == 1);
	}
	/* 2. FIFO wake order across three waiters */
	{
		struct semaphore sem;
		sem_init(&sem, 1);
		sem_down(&sem, 0);
		sem_down(&sem, 1);
		sem_down(&sem, 2);
		sem_down(&sem, 3);
		CHECK(sem_up(&sem) == 1);
		CHECK(sem_up(&sem) == 2);
		CHECK(sem_up(&sem) == 3);
		CHECK(sem_up(&sem) == -1);	/* nobody left */
		CHECK(sem.count == 1);		/* count++ resumes */
	}
	/* 3. handoff: count stays 0 while waiters exist (no count inflation) */
	{
		struct semaphore sem;
		sem_init(&sem, 1);
		sem_down(&sem, 0);
		sem_down(&sem, 1);
		CHECK(sem.count == 0);
		sem_up(&sem);
		CHECK(sem.count == 0);		/* handed off, NOT incremented */
		CHECK(sem.first_waiter < 0);
	}
	/* 4. counting semaphore admits exactly count acquisitions */
	{
		struct semaphore sem;
		sem_init(&sem, 3);
		CHECK(sem_down(&sem, 0) == 0);
		CHECK(sem_down(&sem, 1) == 0);
		CHECK(sem_down(&sem, 2) == 0);
		CHECK(sem_down(&sem, 3) == 1);	/* 4th blocks */
	}
	/* 5. trylock: exact count-1>=0 semantics, never queues */
	{
		struct semaphore sem;
		sem_init(&sem, 1);
		CHECK(sem_down_trylock(&sem) == 0);
		CHECK(sem_down_trylock(&sem) == 1);	/* would-be-negative fails */
		CHECK(sem.first_waiter < 0);		/* no waiter enqueued */
		sem_up(&sem);
		CHECK(sem_down_trylock(&sem) == 0);
	}
	/* 6. abort middle waiter: FIFO order of survivors preserved */
	{
		struct semaphore sem;
		sem_init(&sem, 1);
		sem_down(&sem, 0);
		sem_down(&sem, 1);
		sem_down(&sem, 2);
		sem_down(&sem, 3);
		sem_abort_wait(&sem, 2);
		CHECK(sem_up(&sem) == 1);
		CHECK(sem_up(&sem) == 3);
	}
	/* 7. abort head waiter: first_waiter relinks to next */
	{
		struct semaphore sem;
		sem_init(&sem, 1);
		sem_down(&sem, 0);
		sem_down(&sem, 1);
		sem_down(&sem, 2);
		sem_abort_wait(&sem, 1);
		CHECK(sem.first_waiter == 2);
		CHECK(sem_up(&sem) == 2);
	}
	/* 8. abort all: first_waiter becomes NULL, list fully unlinked */
	{
		struct semaphore sem;
		sem_init(&sem, 1);
		sem_down(&sem, 0);
		sem_down(&sem, 1);
		sem_down(&sem, 2);
		sem_abort_wait(&sem, 1);
		sem_abort_wait(&sem, 2);
		CHECK(sem.first_waiter == -1);
		CHECK(sem_up(&sem) == -1);
		CHECK(sem.count == 1);
	}
	/* 9. waiter linkage sanity: circular list consistent after adds */
	{
		struct semaphore sem;
		sem_init(&sem, 0);
		sem_down(&sem, 1);
		sem_down(&sem, 2);
		sem_down(&sem, 3);
		/* walk forward from first: 1 -> 2 -> 3 -> 1 */
		CHECK(sem.first_waiter == 1);
		CHECK(sem.waiters[1].next == 2);
		CHECK(sem.waiters[2].next == 3);
		CHECK(sem.waiters[3].next == 1);
		CHECK(sem.waiters[1].prev == 3);
		CHECK(sem.waiters[3].prev == 2);
	}
	/* 10. completion credits: N completes admit exactly N waits */
	{
		struct completion x;
		completion_init(&x);
		complete_one(&x);
		complete_one(&x);
		CHECK(x.done == 2);
		CHECK(completion_wait(&x, 0) == 1);
		CHECK(completion_wait(&x, 1) == 1);
		CHECK(completion_wait(&x, 2) == 0);	/* blocks */
		CHECK(x.done == 0);
	}
	/* 11. complete wakes exactly one waiter, FIFO */
	{
		struct completion x;
		completion_init(&x);
		completion_wait(&x, 5);
		completion_wait(&x, 6);
		CHECK(complete_one(&x) == 5);
		completion_consume(&x);
		CHECK(complete_one(&x) == 6);
		completion_consume(&x);
		CHECK(complete_one(&x) == -1);
	}
	/* 12. complete_all: wakes all, done pins at UINT_MAX forever */
	{
		struct completion x;
		completion_init(&x);
		completion_wait(&x, 1);
		completion_wait(&x, 2);
		{
			int order[8] = {0};
			CHECK(complete_all_c(&x, order) == 2);
			CHECK(order[0] == 1 && order[1] == 2);
		}
		CHECK(x.done == 0xffffffffU);
		CHECK(completion_wait(&x, 3) == 1);	/* immediate forever */
		CHECK(completion_wait(&x, 4) == 1);
		CHECK(x.done == 0xffffffffU);		/* never decrements */
	}
	/* 13. complete after complete_all still doesn't overflow done */
	{
		struct completion x;
		completion_init(&x);
		complete_all_c(&x, (int[8]){0});
		complete_one(&x);
		CHECK(x.done == 0xffffffffU);
	}
	if (!fails)
		printf("selftest: PASS\n");
	else
		printf("selftest: %d FAILURES\n", fails);
	return fails ? 1 : 0;
}
