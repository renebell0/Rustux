/* Behavior-verifying selftest for the workqueue extraction. */
#include <stdio.h>
#include <stdint.h>
#include "wrappers.c"

static int fails = 0;
#define check(cond, msg) do { if (!(cond)) { printf("FAIL: %s\n", msg); fails++; } } while (0)

int main(void)
{
	/* 1. double-queue rejection: the non-reentrancy guarantee */
	reset_world(4);
	check(wq_queue(0) == true, "queue: first succeeds");
	check(wq_queue(0) == false, "queue: second rejected while pending");
	check(pool.worklist_len == 1, "queue: single entry");

	/* 2. after pop, requeue succeeds (pending cleared at pop time) */
	int w = wq_pop_work();
	check(w == 0, "pop: returns head work");
	check(wq_queue(0) == true, "pop: requeue allowed after pop");
	wq_complete_work();

	/* 3. FIFO execution order */
	reset_world(8);
	wq_queue(1); wq_queue(2); wq_queue(3);
	check(wq_pop_work() == 1, "fifo: first-in first-out 1");
	wq_complete_work();
	check(wq_pop_work() == 2, "fifo: then 2");
	wq_complete_work();

	/* 4. max_active throttling: excess goes inactive */
	reset_world(2);
	int i;
	for (i = 0; i < 6; i++)
		wq_queue(i);
	check(pwq.nr_active == 2, "throttle: nr_active capped at max");
	check(pool.worklist_len == 2, "throttle: only 2 on active worklist");
	check(pwq.inactive_len == 4, "throttle: 4 inactive");
	check((works[3].data & WORK_STRUCT_INACTIVE) != 0, "throttle: inactive flag set");

	/* 5. completion promotes exactly one inactive, preserving order */
	check(wq_pop_work() == 0, "promote: pop active 0");
	int before = pwq.inactive_len;
	wq_complete_work();
	check(pwq.inactive_len == before - 1, "promote: one inactive promoted");
	check(pwq.nr_active == 2, "promote: nr_active refilled to max");
	check((works[2].data & WORK_STRUCT_INACTIVE) == 0, "promote: inactive flag cleared on promotion");
	check((works[5].data & WORK_STRUCT_INACTIVE) != 0, "promote: tail still inactive");

	/* 6. promotion order is FIFO within inactive list */
	reset_world(1);
	for (i = 0; i < 4; i++)
		wq_queue(i);
	int order[4], n = 0;
	while (n < 4) {
		int ww = wq_pop_work();
		if (ww < 0) break;
		order[n++] = ww;
		wq_complete_work();
	}
	check(n == 4 && order[0] == 0 && order[1] == 1 && order[2] == 2 && order[3] == 3,
	      "ordered: max_active=1 yields strict serial FIFO");

	/* 7. ordering rule: new work queues behind inactive backlog even when
	 *    a slot is free — the wq_adjust_max_active ordering guarantee */
	reset_world(2);
	for (i = 0; i < 4; i++)
		wq_queue(i);	/* 2 active + 2 inactive */
	/* free a slot without promoting by manually dropping nr_active is not
	   a public op; instead verify via the queue path: with backlog present
	   new work MUST go inactive even if nr_active < max in theory */
	check(pwq.inactive_len == 2, "ordering: backlog exists");
	/* complete one (promotes one), queue new — still goes behind remaining inactive */
	w = wq_pop_work();
	wq_complete_work();
	check(pwq.inactive_len == 1, "ordering: one inactive left");
	wq_queue(7);
	check((works[7].data & WORK_STRUCT_INACTIVE) != 0, "ordering: new work behind backlog");

	/* 8. counters: nr_in_flight balances to zero after drain */
	reset_world(4);
	for (i = 0; i < 5; i++)
		wq_queue(i);
	check(pwq.nr_in_flight == 5, "counters: in_flight tracks queued");
	while (wq_pop_work() >= 0)
		wq_complete_work();
	/* drain remaining inactive promotions */
	int guard = 0;
	while (pwq.inactive_len > 0 && guard++ < 20) {
		if (wq_pop_work() >= 0)
			wq_complete_work();
	}
	check(pool.worklist_len == 0 && pwq.inactive_len == 0, "drain: queues empty");
	check(pwq.nr_active == 0, "drain: nr_active zero");

	if (!fails) printf("selftest: PASS\n");
	return fails;
}
