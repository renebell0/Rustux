/* Behavior-verifying selftest for the futex extraction. */
#include <stdio.h>
#include <stdint.h>
#include "wrappers.c"

static int fails = 0;
#define check(cond, msg) do { if (!(cond)) { printf("FAIL: %s\n", msg); fails++; } } while (0)

int main(void)
{
	reset_world();

	/* 1. jhash2 determinism + distinct keys land somewhere consistent */
	union futex_key k1 = keys[0], k2 = keys[0];
	check(futex_key_hash(&k1) == futex_key_hash(&k2), "hash: deterministic");
	check(futex_key_hash(&k1) < FUTEX_NUMBUCKETS, "hash: in range");

	/* 2. FIFO within equal priority */
	struct futex_q *q0 = &qs[0], *q1 = &qs[1], *q2 = &qs[2];
	struct futex_hash_bucket *hb = futex_hash_bucket(&keys[0]);
	q0->normal_prio = 120; q1->normal_prio = 120; q2->normal_prio = 120;
	q0->key = keys[0]; q1->key = keys[0]; q2->key = keys[0];
	futex_q_lock(q0, hb); __futex_queue_impl(q0, hb, 0);
	futex_q_lock(q1, hb); __futex_queue_impl(q1, hb, 1);
	futex_q_lock(q2, hb); __futex_queue_impl(q2, hb, 2);
	check(hb->chain.head != NULL, "queue: chain nonempty");
	{
		struct plist_node *p = hb->chain.head;
		struct futex_q *e = (struct futex_q *)((char *)p - offsetof(struct futex_q, list));
		check(e->task_id == 0, "fifo: first-in is first-out head");
	}

	/* 3. RT priority preempts FIFO order */
	struct futex_q *qr = &qs[3];
	qr->normal_prio = 5;	/* RT */
	qr->key = keys[0];
	futex_q_lock(qr, hb); __futex_queue_impl(qr, hb, 3);
	{
		struct plist_node *p = hb->chain.head;
		struct futex_q *e = (struct futex_q *)((char *)p - offsetof(struct futex_q, list));
		check(e->task_id == 3, "rt: RT waiter jumps to head");
	}
	/* second RT with worse prio goes after first RT but before normals */
	struct futex_q *qr2 = &qs[4];
	qr2->normal_prio = 50;
	qr2->key = keys[0];
	futex_q_lock(qr2, hb); __futex_queue_impl(qr2, hb, 4);
	{
		struct plist_node *p = hb->chain.head;
		struct futex_q *e0 = (struct futex_q *)((char *)p - offsetof(struct futex_q, list));
		struct futex_q *e1 = (struct futex_q *)((char *)p->next - offsetof(struct futex_q, list));
		struct futex_q *e2 = (struct futex_q *)((char *)p->next->next - offsetof(struct futex_q, list));
		check(e0->task_id == 3 && e1->task_id == 4 && e2->task_id == 0,
		      "rt: strict priority ordering 3,4,0");
	}

	/* 4. wake order follows the chain: 3 then 4 then 0 */
	check(futex_wake_scan(hb, &keys[0], 1) == 1 && qs[3].woken, "wake: first wake hits RT head");
	check(futex_wake_scan(hb, &keys[0], 1) == 1 && qs[4].woken, "wake: second hits next RT");
	check(!qs[0].woken, "wake: FIFO untouched yet");
	check(futex_wake_scan(hb, &keys[0], 2) == 2 && qs[0].woken && qs[1].woken, "wake: batch order");

	/* 5. wake on wrong key leaves waiters */
	reset_world();
	q0->normal_prio = 120; q0->key = keys[1];
	struct futex_hash_bucket *hb1 = futex_hash_bucket(&keys[1]);
	futex_q_lock(q0, hb1); __futex_queue_impl(q0, hb1, 0);
	{
		int w = futex_wake_scan(hb1, &keys[2], 5);	/* wrong key, same-or-diff bucket */
		if (hb1 == futex_hash_bucket(&keys[2]))
			check(w == 0 && !q0->woken, "wake: wrong key no wake same bucket");
	}

	/* 6. unqueue return contract: 1 if queued, 0 if already gone */
	check(futex_unqueue(q0) == 1, "unqueue: 1 when queued");
	q0->lock_ptr = NULL;
	check(futex_unqueue(q0) == 0, "unqueue: 0 when already gone");

	/* 7. waiter accounting balances */
	reset_world();
	int total = 0;
	for (int i = 0; i < FUTEX_NUMBUCKETS; i++) total += hb_table[i].waiters;
	check(total == 0, "waiters: zero at reset");
	q0->key = keys[0]; q0->normal_prio = 120;
	hb = futex_hash_bucket(&keys[0]);
	futex_q_lock(q0, hb); __futex_queue_impl(q0, hb, 0);
	total = 0;
	for (int i = 0; i < FUTEX_NUMBUCKETS; i++) total += hb_table[i].waiters;
	check(total == 1, "waiters: one after queue");
	futex_wake_scan(hb, &keys[0], 1);
	total = 0;
	for (int i = 0; i < FUTEX_NUMBUCKETS; i++) total += hb_table[i].waiters;
	check(total == 0, "waiters: zero after wake");

	/* 8. hash spread: keys hit multiple buckets */
	{
		int hit[FUTEX_NUMBUCKETS] = {0}, nb = 0;
		for (int i = 0; i < NKEYS; i++) {
			unsigned long h = futex_key_hash(&keys[i]);
			if (!hit[h]) { hit[h] = 1; nb++; }
		}
		check(nb >= 2, "hash: keys spread over multiple buckets");
	}

	if (!fails) printf("selftest: PASS\n");
	return fails;
}
