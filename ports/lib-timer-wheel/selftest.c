/* selftest for the timer-wheel extraction: smoke behavior independent
 * of the digest harness. Prints "timer-wheel selftest PASS" or FAIL. */
#include <stdio.h>
#include <stdint.h>
#include <stdbool.h>
#include "timer_wheel.h"
#include "timer_wheel.c"

unsigned long jiffies;
struct timer_base tw_base;

static int fired[8];
static int nfired;
static struct timer_list timers[8];
static void cb_tag(struct timer_list *t)
{
	int i;
	for (i = 0; i < 8; i++)
		if (&timers[i] == t) { fired[nfired++] = i; return; }
}

static int fails;

#define CHECK(cond) do { if (!(cond)) { \
	printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); fails++; \
	} } while (0)

static void tinit(int i)
{
	timers[i].entry.pprev = NULL;
	timers[i].entry.next = NULL;
	timers[i].function = cb_tag;
	timers[i].flags = 0;
	timers[i].expires = 0;
}

int main(void)
{
	jiffies = 1000;
	tw_init_base(&tw_base);
	for (int i = 0; i < 8; i++) tinit(i);

	/* level-0 ordering: three timers same tick fire in insertion order
	 * reversed within bucket only if same bucket — actually head-insert
	 * means later additions expire first within a bucket. */
	timers[0].expires = 1001; add_timer(&timers[0]);
	timers[1].expires = 1001; add_timer(&timers[1]);
	timers[2].expires = 1002; add_timer(&timers[2]);
	CHECK(timer_pending(&timers[0]));
	jiffies = 1003;
	__run_timers(&tw_base);
	CHECK(nfired == 3);
	CHECK(!timer_pending(&timers[0]));

	/* far-future timer must not fire early on small ticks */
	nfired = 0;
	tinit(3);
	timers[3].expires = jiffies + 70000;	/* level 4 territory */
	add_timer(&timers[3]);
	for (int k = 0; k < 500; k++) { jiffies += 100; __run_timers(&tw_base); }
	CHECK(nfired == 0);
	CHECK(timer_pending(&timers[3]));
	jiffies += 30000;
	__run_timers(&tw_base);
	CHECK(nfired == 1);

	/* delete mid-wheel */
	nfired = 0;
	tinit(4);
	timers[4].expires = jiffies + 1000000;
	add_timer(&timers[4]);
	CHECK(timer_delete(&timers[4]) == 1);
	CHECK(timer_delete(&timers[4]) == 0);
	jiffies += 2000000;
	__run_timers(&tw_base);
	CHECK(nfired == 0);

	/* past-due expires fire on next run */
	nfired = 0;
	tinit(5);
	timers[5].expires = jiffies - 100;
	add_timer(&timers[5]);
	__run_timers(&tw_base);
	CHECK(nfired == 1);

	/* shutdown blocks rearm */
	tinit(6);
	timers[6].expires = jiffies + 5;
	add_timer(&timers[6]);
	timer_shutdown(&timers[6]);
	mod_timer(&timers[6], jiffies + 5);
	CHECK(!timer_pending(&timers[6]));

	if (fails) { printf("timer-wheel selftest FAIL (%d)\n", fails); return 1; }
	printf("timer-wheel selftest PASS\n");
	return 0;
}
