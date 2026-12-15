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
  printf("sched-rt selftest: %s\n", fails?"FAIL":"PASS");
  return fails!=0;
}
