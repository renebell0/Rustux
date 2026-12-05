/* Scalar harness: NKEYS distinct futex keys, NPROC tasks. Ops: queue a
 * task on a key with a prio, wake nr on a key, unqueue (timeout-style).
 * Digest folds per-bucket chain order (task ids in plist order), waiter
 * counts, q states. */
#include <stdint.h>
#include <stddef.h>
#include "futex_core.c"

#define NKEYS	8
#define NPROC	32

struct futex_hash_bucket hb_table[FUTEX_NUMBUCKETS];
static struct futex_q qs[NPROC];
static union futex_key keys[NKEYS];

static uint64_t xs;
static uint64_t xnext(void)
{
	xs ^= xs << 13; xs ^= xs >> 7; xs ^= xs << 17;
	return xs;
}

static uint64_t fnv;
static void fold(uint64_t v)
{
	int i;
	for (i = 0; i < 8; i++) {
		fnv ^= (v >> (i * 8)) & 0xff;
		fnv *= 1099511628211ULL;
	}
}

static void reset_world(void)
{
	int i, j;
	for (i = 0; i < FUTEX_NUMBUCKETS; i++) {
		hb_table[i].chain.head = NULL;
		hb_table[i].waiters = 0;
	}
	for (i = 0; i < NPROC; i++) {
		qs[i].list.linked = 0;
		qs[i].list.next = qs[i].list.prev = NULL;
		qs[i].lock_ptr = NULL;
		qs[i].woken = 0;
		qs[i].task_id = i;
		qs[i].normal_prio = 100 + i;
	}
	for (i = 0; i < NKEYS; i++) {
		/* distinct (word, offset) pairs chosen to hit varied buckets;
		   include deliberate same-bucket-different-key collisions via
		   the low bits */
		keys[i].both.word = 0x1000 + (unsigned long)i * 0x39;
		keys[i].both.offset = i * 7;
	}
}

static void dump_state(void)
{
	int i;
	for (i = 0; i < FUTEX_NUMBUCKETS; i++) {
		fold(hb_table[i].waiters);
		if (hb_table[i].chain.head) {
			struct plist_node *pos = hb_table[i].chain.head;
			int cnt = 0;
			do {
				struct futex_q *q = (struct futex_q *)((char *)pos - offsetof(struct futex_q, list));
				fold(0x5000 + q->task_id);
				fold(pos->prio);
				cnt++;
				pos = pos->next;
			} while (pos != hb_table[i].chain.head);
			fold(0x6000 + cnt);
		} else {
			fold(0x6000);
		}
	}
	for (i = 0; i < NPROC; i++) {
		fold(qs[i].woken);
		fold(qs[i].lock_ptr != NULL);
	}
	fold(0xF00DF00D);
}

static uint64_t run_scenario(uint64_t seed, int nops)
{
	int k;
	xs = seed ? seed : 0x9E3779B97F4A7C15ULL;
	fnv = 1469598103934665603ULL;
	reset_world();

	for (k = 0; k < nops; k++) {
		uint64_t r = xnext();
		int op = r % 6;
		int kidx = (r >> 4) % NKEYS;
		int tidx = (r >> 8) % NPROC;

		switch (op) {
		case 0: case 1: case 2: {
			/* queue task tidx on key kidx (if not already queued) */
			struct futex_q *q = &qs[tidx];
			struct futex_hash_bucket *hb;
			if (q->lock_ptr)
				break;
			q->normal_prio = (r >> 16) % 140;	/* mix RT (<100) and normal */
			q->key = keys[kidx];
			hb = futex_hash_bucket(&q->key);
			futex_q_lock(q, hb);
			__futex_queue_impl(q, hb, tidx);
			fold(0xA000 + tidx);
			break;
		}
		case 3: case 4: {
			/* wake up to nr on key */
			int nr = 1 + (r >> 12) % 4;
			struct futex_hash_bucket *hb = futex_hash_bucket(&keys[kidx]);
			int w = futex_wake_scan(hb, &keys[kidx], nr);
			fold(0xB000 + w);
			break;
		}
		default: {
			/* timeout-style unqueue of a queued task */
			struct futex_q *q = &qs[tidx];
			if (!q->lock_ptr)
				break;
			int wasq = futex_unqueue(q);
			q->lock_ptr = NULL;	/* timeout path also clears */
			fold(0xC000 + wasq);
			break;
		}
		}
		dump_state();
	}
	return fnv;
}

uint64_t wrap_futex_seq(int64_t seed, int64_t nops_i, int64_t seed2)
{
	uint64_t a = run_scenario((uint64_t)seed, (int)(nops_i & 0xff) + 30);
	uint64_t b = run_scenario((uint64_t)seed2, (int)((nops_i >> 8) & 0xff) + 30);
	return a ^ (b * 0x9E3779B97F4A7C15ULL);
}

/* focused probe: priority ordering — queue many waiters with mixed RT/normal
 * prios on ONE key, then wake one at a time verifying RT-first-FIFO order */
uint64_t wrap_futex_prio(int64_t seed, int64_t nops_i, int64_t seed2)
{
	int i;
	fnv = 1469598103934665603ULL;
	xs = seed ? seed : 1;
	reset_world();
	for (i = 0; i < NPROC; i++) {
		struct futex_q *q = &qs[i];
		struct futex_hash_bucket *hb;
		uint64_t r = xnext();
		q->normal_prio = (r >> 3) % 140;
		q->key = keys[0];
		hb = futex_hash_bucket(&q->key);
		futex_q_lock(q, hb);
		__futex_queue_impl(q, hb, i);
	}
	dump_state();
	for (i = 0; i < NPROC + 2; i++) {
		struct futex_hash_bucket *hb = futex_hash_bucket(&keys[0]);
		futex_wake_scan(hb, &keys[0], 1);
		dump_state();
	}
	(void)nops_i; (void)seed2;
	return fnv;
}
