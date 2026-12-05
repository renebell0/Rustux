/* Scalar harness for the waitqueue extraction. Handles in a static pool;
 * per-entry simplified task state drives default_wake_function exactly
 * like try_to_wake_up: mode intersection decides, success moves the task
 * to TASK_RUNNING (0) and returns 1, already-running returns 0 — the
 * scan must skip those, which is why both cases must be exercised. */
#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>
#include "wait_core.h"
#include "wait_core.c"

#define N	96
#define LOGBUF	2048

#define TASK_RUNNING	0
#define TASK_INTERRUPTIBLE	0x1
#define TASK_UNINTERRUPTIBLE	0x2
#define TASK_NORMAL	(TASK_INTERRUPTIBLE | TASK_UNINTERRUPTIBLE)

static wait_queue_entry_t entries[N];
static struct wait_queue_head heads[2];
static uint8_t inited[N];
static unsigned long wlog[LOGBUF];
static int wlog_len;

int default_wake_function(struct wait_queue_entry *e, unsigned mode, int sync, void *key)
{
	(void)sync;
	if ((unsigned)e->state & mode) {
		e->state = TASK_RUNNING;
		if (wlog_len < LOGBUF)
			wlog[wlog_len++] = (unsigned long)e->tag |
				((uintptr_t)key << 16);
		return 1;
	}
	return 0;
}

static int custom_noop_func(struct wait_queue_entry *e, unsigned mode, int sync, void *key)
{
	(void)e; (void)mode; (void)sync; (void)key;
	return 0;	/* never consumes, never stops scan */
}

static int custom_claim_func(struct wait_queue_entry *e, unsigned mode, int sync, void *key)
{
	if ((unsigned)e->state & mode) {
		e->state = TASK_RUNNING;
		if (wlog_len < LOGBUF)
			wlog[wlog_len++] = 0xC0000 | (unsigned long)e->tag;
		return 1;
	}
	return 0;
}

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

static void dump_state(void)
{
	int hd, i;
	for (hd = 0; hd < 2; hd++) {
		struct list_head *pos;
		int cnt = 0;
		for (pos = heads[hd].head.next; pos != &heads[hd].head; pos = pos->next) {
			struct wait_queue_entry *e =
				(void*)((char*)pos - offsetof(struct wait_queue_entry, entry));
			fold(0x100 + e->tag);
			fold(0x200 + e->flags);
			cnt++;
		}
		fold(0x300 + cnt);
	}
	for (i = 0; i < N; i++) {
		fold(entries[i].flags);
		fold((unsigned)entries[i].state);
		fold(entries[i].func == autoremove_wake_function ? 1 :
		     entries[i].func == custom_noop_func ? 2 :
		     entries[i].func == custom_claim_func ? 3 :
		     entries[i].func == woken_wake_function ? 4 : 0);
		fold(list_empty(&entries[i].entry));
	}
	fold(0xF00D);
	for (i = 0; i < wlog_len; i++)
		fold(wlog[i]);
	fold(0xBEEF0000 + wlog_len);
}

static void einit(int h, int fnkind)
{
	entries[h].flags = 0;
	entries[h].tag = h;
	entries[h].state = (h % 3 == 0) ? TASK_UNINTERRUPTIBLE : TASK_INTERRUPTIBLE;
	entries[h].func = fnkind == 1 ? custom_noop_func :
			  fnkind == 2 ? custom_claim_func :
			  fnkind == 3 ? woken_wake_function :
			  autoremove_wake_function;
	INIT_LIST_HEAD(&entries[h].entry);
	inited[h] = 1;
}

static void reset_world(uint64_t seed)
{
	int i;
	xs = seed ? seed : 0x9E3779B97F4A7C15ULL;
	for (i = 0; i < N; i++) { einit(i, 0); inited[i] = 0; }
	for (i = 0; i < 2; i++) __init_waitqueue_head(&heads[i]);
	wlog_len = 0;
}

static uint64_t run_scenario(uint64_t seed, int nops)
{
	int k;
	fnv = 1469598103934665603ULL;
	reset_world(seed);

	for (k = 0; k < nops; k++) {
		uint64_t r = xnext();
		int op = r % 20;
		int h = (r >> 6) % N;
		int hd = (r >> 13) & 1;
		int nr = 1 + (int)((r >> 14) % 4);

		if (!inited[h] && op != 15) { einit(h, 0); }

		switch (op) {
		case 0: case 1:
			if (list_empty(&entries[h].entry) || !inited[h]) einit(h, (r >> 20) % 4);
			entries[h].state = TASK_INTERRUPTIBLE;
			if (list_empty(&entries[h].entry)) add_wait_queue(&heads[hd], &entries[h]);
			break;
		case 2: case 3:
			if (list_empty(&entries[h].entry) || !inited[h]) einit(h, (r >> 20) % 4);
			entries[h].state = TASK_UNINTERRUPTIBLE;
			if (list_empty(&entries[h].entry)) add_wait_queue_exclusive(&heads[hd], &entries[h]);
			break;
		case 4:
			if (list_empty(&entries[h].entry) || !inited[h]) einit(h, 0);
			if (list_empty(&entries[h].entry)) add_wait_queue_priority(&heads[hd], &entries[h]);
			break;
		case 5:
			if (list_empty(&entries[h].entry) || !inited[h]) einit(h, 0);
			if (list_empty(&entries[h].entry)) fold(0x500 + add_wait_queue_priority_exclusive(&heads[hd], &entries[h]) + 64);
			break;
		case 6: case 7:
			remove_wait_queue(&heads[hd], &entries[h]);
			INIT_LIST_HEAD(&entries[h].entry);
			break;
		case 8:
			prepare_to_wait(&heads[hd], &entries[h], TASK_INTERRUPTIBLE);
			break;
		case 9:
			fold(0x900 + prepare_to_wait_exclusive(&heads[hd], &entries[h], TASK_UNINTERRUPTIBLE));
			break;
		case 10:
			fold(0xA00 + prepare_to_wait_event(&heads[hd], &entries[h], TASK_INTERRUPTIBLE));
			break;
		case 11:
			finish_wait(&heads[hd], &entries[h]);
			break;
		case 12:
			/* wake-one normal */
			fold(0xC00 + __wake_up(&heads[hd], TASK_NORMAL, 1, NULL));
			break;
		case 13:
			/* wake-many */
			fold(0xD00 + __wake_up(&heads[hd], TASK_NORMAL, nr, NULL));
			break;
		case 14:
			/* wake-all */
			fold(0xE00 + __wake_up(&heads[hd], TASK_NORMAL, 0, NULL));
			break;
		case 15:
			/* wake with key, interruptible-only mode */
			fold(0xF00 + __wake_up(&heads[hd], TASK_INTERRUPTIBLE, nr, (void*)(uintptr_t)(1 + (r >> 20) % 4)));
			break;
		case 16:
			__wake_up_locked(&heads[hd], TASK_NORMAL, nr);
			break;
		case 17:
			__wake_up_locked_key(&heads[hd], TASK_UNINTERRUPTIBLE, (void*)(uintptr_t)((r >> 20) % 8));
			break;
		case 18:
			/* poll-exclusive entry: EPOLLEXCLUSIVE semantics probe */
			if (list_empty(&entries[h].entry) || !inited[h]) einit(h, 0);
			entries[h].flags |= WQ_FLAG_POLL_EXCLUSIVE;
			entries[h].state = TASK_INTERRUPTIBLE;
			if (list_empty(&entries[h].entry)) __add_wait_queue_entry_tail(&heads[hd], &entries[h]);
			break;
		default:
			/* re-sleep a woken task (state back) and requeue */
			if (entries[h].state == TASK_RUNNING)
				entries[h].state = (r >> 22) & 1 ? TASK_INTERRUPTIBLE : TASK_UNINTERRUPTIBLE;
			if (list_empty(&entries[h].entry))
				__add_wait_queue(&heads[hd], &entries[h]);
			break;
		}
		dump_state();
	}
	return fnv;
}

uint64_t wrap_wq_seq(int64_t seed, int64_t nops_i, int64_t seed2)
{
	uint64_t a = run_scenario((uint64_t)seed, (int)(nops_i & 0xff) + 30);
	uint64_t b = run_scenario((uint64_t)seed2, (int)((nops_i >> 8) & 0xff) + 30);
	return a ^ (b * 0x9E3779B97F4A7C15ULL);
}

/* ordering probe: priority front-block, exclusive tail, scan termination */
uint64_t wrap_wq_order(int64_t seed, int64_t nops_i, int64_t seed2)
{
	int i;
	fnv = 1469598103934665603ULL;
	reset_world((uint64_t)seed);
	/* deterministic construction: prio, normal, exclusive layers */
	for (i = 0; i < 24; i++) {
		einit(i, 0);
		if (i % 4 == 0) add_wait_queue_priority(&heads[0], &entries[i]);
		else if (i % 4 == 1) add_wait_queue(&heads[0], &entries[i]);
		else if (i % 4 == 2) add_wait_queue_exclusive(&heads[0], &entries[i]);
		else { entries[i].flags |= WQ_FLAG_POLL_EXCLUSIVE; __add_wait_queue_entry_tail(&heads[0], &entries[i]); }
		dump_state();
	}
	for (i = 0; i < 12; i++) {
		fold(0x2000 + __wake_up(&heads[0], TASK_NORMAL, 1 + (i % 3), (void*)(uintptr_t)(seed2 & 3)));
		dump_state();
		/* re-sleep anything still queued */
		{ int j; for (j = 0; j < 24; j++) if (entries[j].state == TASK_RUNNING)
			entries[j].state = TASK_INTERRUPTIBLE; }
	}
	(void)nops_i;
	return fnv;
}
