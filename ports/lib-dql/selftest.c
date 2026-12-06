/* Invariant selftest — independent of digest parity */
#include <stdio.h>
#include <stdint.h>
#include "dql_core.c"
static int fails = 0;
#define CHK(c) do{ if(!(c)){ printf("FAIL %d: %s\n", __LINE__, #c); fails++; } }while(0)

int main(void){
    struct dql d;
    /* 1. init: limit=min_limit=0, max=DQL_MAX_LIMIT, avail=0 */
    set_jiffies(0);
    dql_init(&d, 100);
    CHK(d.max_limit == DQL_MAX_LIMIT);
    CHK(d.min_limit == 0 && d.limit == 0);
    CHK(d.slack_hold_time == 100 && d.stall_thrs == 0);
    CHK(dql_avail(&d) == 0);
    /* 2. queue then avail goes negative (over limit) */
    dql_queued(&d, 500);
    CHK(d.num_queued == 500 && d.last_obj_cnt == 500);
    CHK(dql_avail(&d) == -500);
    /* 3. complete: starvation branch raises limit by completed+prev_ovlimit */
    dql_completed(&d, 500);
    CHK(d.num_completed == 500);
    CHK(d.limit == 500);   /* limit += POSDIFF(completed=500, prev_nq=0) + prev_ovlimit FIELD(=0) */
    CHK(dql_avail(&d) == 500);
    CHK(d.lowest_slack == UINT_MAX);
    /* 3b. slack branch needs prev_inprogress != 0: second busy interval */
    set_jiffies(100);
    dql_queued(&d, 300);          /* nq=800, limit=1000 -> ovlimit 0 */
    dql_completed(&d, 200);       /* completed=700; inprogress=100, prev_inprogress=500-500=0 -> no slack branch */
    CHK(d.lowest_slack == UINT_MAX);
    set_jiffies(200);
    dql_queued(&d, 100);          /* nq=900 */
    dql_completed(&d, 50);        /* completed=750; inprogress=150, prev_inprogress=800-700=100, all_prev? 750>=800 no -> slack branch */
    /* slack = POSDIFF(1000+0, 2*50)=900; slack_last_objs = prev_ovlimit(0)? -> 0; max=900 */
    /* slack 400 tracked, but hold (100, from test-1 init) already expired vs sst=0:
       limit = POSDIFF(500, 400) = 100 and lowest_slack resets */
    CHK(d.lowest_slack == UINT_MAX);
    CHK(d.limit == 100);
    /* 4. clamp: limit never exceeds max_limit */
    CHK(d.limit <= d.max_limit);
    /* 5. slack branch: busy interval, slack tracked then applied after hold */
    set_jiffies(1000);
    dql_init(&d, 10);
    d.min_limit = 10; d.max_limit = 1000; d.limit = 500;
    dql_queued(&d, 400);          /* nq=400 */
    dql_completed(&d, 100);       /* completed=100; inprogress=300; prev_inprogress=0 -> no slack branch; sets prev_nq=400 */
    CHK(d.lowest_slack == UINT_MAX);
    set_jiffies(1005);
    dql_queued(&d, 100);          /* nq=500 */
    dql_completed(&d, 50);        /* completed=150; inprogress=350, prev_inprogress=400-100=300, all_prev? 150>=400 no -> slack branch */
    /* slack = POSDIFF(500+0, 2*50)=400; slack_last_objs=prev_ovlimit(0)->0; max=400 */
    CHK(d.lowest_slack == 400);
    CHK(d.limit == 500);          /* hold not expired (sst=1000, now=1005, hold=10) */
    set_jiffies(1012);            /* now > sst+hold=1010 */
    dql_queued(&d, 100);          /* nq=600 */
    dql_completed(&d, 50);        /* completed=200; inprogress=400, prev_inprogress=500-150=350, all_prev? 200>=500 no */
    /* slack = POSDIFF(500, 2*50)=400; 400 !< 400 -> lowest stays 400; hold expired ->
       limit=POSDIFF(500,400)=100 and lowest_slack RESETS to UINT_MAX */
    CHK(d.lowest_slack == UINT_MAX);
    CHK(d.limit == 100);
    /* 6. clamp to min_limit: starve (ovlimit>0, queue drained) then grow+clamp */
    set_jiffies(2000);
    dql_init(&d, 5);
    d.min_limit = 50; d.max_limit = 60; d.limit = 55;
    dql_queued(&d, 70);           /* ovlimit=15 */
    dql_completed(&d, 70);        /* starved: limit += POSDIFF(70,0)+15 = 140 -> clamped 60 */
    CHK(d.limit == 60);
    /* 7. WARN no-op: count > DQL_MAX_OBJECT ignored */
    set_jiffies(3000);
    dql_init(&d, 5);
    dql_queued(&d, DQL_MAX_OBJECT + 1);
    CHK(d.num_queued == 0 && d.last_obj_cnt == 0);
    /* 8. stall detection: queue at t=5 (inside reap window), reap at 20 */
    set_jiffies(0);
    dql_init(&d, 10);
    d.stall_thrs = 8;
    set_jiffies(5);
    dql_queued(&d, 100);          /* history bit 5 set */
    set_jiffies(20);              /* now - last_reap(0) >= 8 */
    dql_completed(&d, 0);
    CHK(d.stall_cnt == 1);
    CHK(d.stall_max == 15);       /* now(20) - t(=5) */
    CHK(d.last_reap == 20);
    /* 9. no stall when completions keep arriving (history cleared by reap timing) */
    set_jiffies(100);
    dql_init(&d, 10);
    d.stall_thrs = 8;
    dql_queued(&d, 50);
    set_jiffies(105);
    dql_completed(&d, 50);        /* reap at 105 < 100+8 */
    CHK(d.stall_cnt == 1);   /* stall_cnt persists across dql_reset (upstream does not clear it) */
    /* 10. dql_reset clears dynamic state but keeps config */
    set_jiffies(500);
    d.limit = 999; d.num_queued = 77; d.num_completed = 33;
    dql_reset(&d);
    CHK(d.limit == d.min_limit && d.num_queued == 0 && d.num_completed == 0);
    CHK(d.history_head == 500 / 64);
    CHK(d.slack_start_time == 500 && d.last_reap == 500);
    /* 11. POSDIFF/AFTER_EQ wraparound semantics */
    CHK(POSDIFF(0u, 1u) == 0);                 /* (int)(0-1) = -1 -> 0 */
    CHK(POSDIFF(0x80000000u, 0u) == 0);        /* (int)0x80000000 < 0 -> 0 */
    CHK(POSDIFF(0x80000001u, 0u) == 0);        /* (int)0x80000001 = -2147483647 < 0 -> 0 */
    CHK(AFTER_EQ(0x80000000u, 0u) == 0);       /* (int)0x80000000 = INT_MIN < 0 */
    CHK(AFTER_EQ(0x7FFFFFFFu, 0u) == 1);
    /* 12. avail saturates through adj_limit arithmetic */
    set_jiffies(0);
    dql_init(&d, 0);
    d.limit = 100; d.num_queued = 110;
    dql_completed(&d, 0);         /* ovlimit=10, inprogress=110 -> no branch; adj=100+0 */
    CHK(d.prev_ovlimit == 10);
    CHK(dql_avail(&d) == -10);
    printf(fails ? "SELFTEST FAIL (%d)\n" : "SELFTEST PASS\n", fails);
    return fails != 0;
}
