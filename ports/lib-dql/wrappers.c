#include <stdint.h>
#include "dql_core.c"
static uint64_t D;
static void mix(uint64_t v){ D ^= v + 0x9e3779b97f4a7c15ULL + (D<<6) + (D>>2); }
static uint32_t R;
static uint32_t xr(void){ R ^= R<<13; R ^= R>>17; R ^= R<<5; return R; }

static void mix_dql(struct dql *d) {
    mix(d->num_queued); mix(d->adj_limit); mix(d->last_obj_cnt);
    mix(d->limit); mix(d->num_completed); mix(d->prev_ovlimit);
    mix(d->prev_num_queued); mix(d->prev_last_obj_cnt);
    mix(d->lowest_slack); mix(d->slack_start_time);
    mix(d->stall_cnt); mix(d->stall_max); mix(d->last_reap);
    mix(d->history_head);
    for (int i = 0; i < DQL_HIST_LEN; i++) mix(d->history[i]);
}

/* sel: 0=directed queue/complete/advance-time, 1=stall detection,
   2=min/max clamp bounds, 3=fuzz ops; n=ops; seed=prng; spare=stall_thrs */
int64_t wrap_dql(int64_t sel, int64_t n, int64_t seed, int64_t spare) {
    D = 0xcbf29ce484222325ULL; R = (uint32_t)seed | 1;
    static struct dql dql;
    int ncase = (int)(n < 0 ? -(n % 32) : n % 32);
    mix(sel); mix(ncase);
    for (int i = 0; i < ncase; i++) {
        set_jiffies(0);
        switch (sel) {
        case 0: { /* directed: queue to limit, complete partially, check avail/limit drift */
            dql_init(&dql, 10);
            dql.limit = dql.min_limit = 100; dql.max_limit = 5000;
            int ops = (int)(xr() % 12) + 1;
            for (int k = 0; k < ops; k++) {
                unsigned q = 1 + xr() % 300;
                dql_queued(&dql, q);
                mix(dql_avail(&dql));
                unsigned c = xr() % (q + 50);
                if (c > dql.num_queued - dql.num_completed)
                    c = dql.num_queued - dql.num_completed;
                dql_completed(&dql, c);
                mix_dql(&dql);
                set_jiffies(jiffies + 1 + xr() % 30);
            }
            break; }
        case 1: { /* stall detection: stall_thrs set, queue, advance time, reap */
            dql_init(&dql, 10);
            dql.stall_thrs = (unsigned short)(spare % 256);
            unsigned long t = (unsigned long)(xr() % 1024);
            set_jiffies(t);
            int ops = (int)(xr() % 6) + 1;
            for (int k = 0; k < ops; k++) {
                dql_queued(&dql, 1 + xr() % 50);
                t += xr() % (unsigned)(dql.stall_thrs + 64);
                set_jiffies(t);
                unsigned c = xr() % 60;
                if (c > dql.num_queued - dql.num_completed)
                    c = dql.num_queued - dql.num_completed;
                dql_completed(&dql, c);
            }
            mix_dql(&dql);
            break; }
        case 2: { /* clamp bounds: min_limit > 0, tiny max */
            dql_init(&dql, (unsigned)(xr() % 40));
            dql.min_limit = (unsigned)(xr() % 200);
            dql.max_limit = dql.min_limit + (unsigned)(xr() % 500);
            int ops = (int)(xr() % 10) + 1;
            for (int k = 0; k < ops; k++) {
                dql_queued(&dql, 1 + xr() % 400);
                unsigned c = xr() % 500;
                if (c > dql.num_queued - dql.num_completed)
                    c = dql.num_queued - dql.num_completed;
                set_jiffies(jiffies + 1 + xr() % 60);
                dql_completed(&dql, c);
            }
            mix_dql(&dql);
            break; }
        default: { /* fuzz: random queue/complete/time, sometimes reset */
            dql_init(&dql, (unsigned)(xr() % 60));
            dql.stall_thrs = (unsigned short)(spare % 256);
            dql.min_limit = (unsigned)(xr() % 300);
            dql.max_limit = dql.min_limit + (unsigned)(xr() % 4000);
            set_jiffies(xr() % 4096);
            int ops = (int)(xr() % 24) + 1;
            for (int k = 0; k < ops; k++) {
                switch (xr() % 4) {
                case 0: case 1:
                    dql_queued(&dql, 1 + xr() % 500);
                    break;
                case 2: {
                    unsigned c = xr() % 600;
                    if (c > dql.num_queued - dql.num_completed)
                        c = dql.num_queued - dql.num_completed;
                    dql_completed(&dql, c);
                    break; }
                default:
                    if (xr() % 8 == 0) dql_reset(&dql);
                    else dql_queued(&dql, 0);
                    break;
                }
                set_jiffies(jiffies + (xr() % 80));
                mix(dql_avail(&dql));
            }
            mix_dql(&dql);
            break; }
        }
    }
    return (int64_t)D;
}
