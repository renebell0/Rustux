#include <stdio.h>
#include "rt_sched.c"
static int fails;
#define CHECK(c) do{ if(!(c)){ printf("FAIL %s:%d %s\n",__FILE__,__LINE__,#c); fails++; } }while(0)
int main(void){
  int rq;
  CHECK(valid_priority(SCHED_FIFO,1) && valid_priority(SCHED_RR,99));
  CHECK(!valid_priority(SCHED_FIFO,0) && !valid_priority(SCHED_RR,100));
  CHECK(!valid_priority(SCHED_OTHER,1) && valid_priority(SCHED_OTHER,0));
  CHECK(rr_interval_ns(SCHED_RR)==100000000ULL && rr_interval_ns(SCHED_FIFO)==0);
  CHECK(needs_privilege(0,0,1,10,0,0,1));
  CHECK(!needs_privilege(1,10,1,5,0,0,1));
  CHECK(needs_privilege(1,10,1,11,0,0,1));
  CHECK(!needs_privilege(1,10,0,0,0,0,1));
  struct candidate dl={6,0,9}, hi={1,50,9}, lo={2,10,1}, ot={0,0,1};
  CHECK(beats(&dl,&hi) && beats(&hi,&lo) && beats(&lo,&ot));
  CHECK(rr_tick(SCHED_FIFO,0,1,&rq)==0 && !rq);
  CHECK(rr_tick(SCHED_RR,1,1,&rq)==RR_TIMESLICE_TICKS && rq);
  CHECK(rr_tick(SCHED_RR,1,0,&rq)==RR_TIMESLICE_TICKS && !rq);
  struct rt_bw bw; rt_bw_init(&bw);
  CHECK(bw.period_us==1000000 && bw.runtime_us==950000);
  CHECK(valid_rt_period(1) && !valid_rt_period(0) && !valid_rt_period(-1));
  CHECK(valid_rt_runtime(-1,1000000) && valid_rt_runtime(0,1000000));
  CHECK(!valid_rt_runtime(-2,1000000) && !valid_rt_runtime(1000001,1000000));
  CHECK(!rt_bw_set_period(&bw,100000,0) && bw.period_us==1000000);
  CHECK(rt_bw_set_runtime(&bw,20000,0) && rt_bw_set_period(&bw,100000,0));
  CHECK(!rt_bw_charge(&bw,10000,10000));
  CHECK(!rt_bw_charge(&bw,20000,10000));
  CHECK(rt_bw_charge(&bw,30000,10000) && rt_bw_throttled(&bw,30000));
  CHECK(!rt_bw_throttled(&bw,100000) && bw.time_us==10000);
  CHECK(rt_bw_set_runtime(&bw,-1,100000));
  CHECK(!rt_bw_charge(&bw,110000,5000000) && bw.time_us==0);
  printf("sched-rt selftest: %s\n", fails?"FAIL":"PASS");
  return fails!=0;
}
