/* Independent C reference for the run-584 load metric, written
 * from the Linux spec and verified against the v7.4-rc3 tree at
 * ~/linux-ref (include/linux/sched/loadavg.h `calc_load`,
 * kernel/sched/loadavg.c, kernel/sched/fair.c
 * `find_busiest_group`, kernel/sched/topology.c `sd_init`):
 * FSHIFT=11, FIXED_1=2048, EXP_1=1884, EXP_5=2014, EXP_15=2037,
 * LOAD_FREQ 5 s, SCHED_CAPACITY_SCALE 1024, imbalance_pct 117
 * (the v7.4-rc3 `sd->imbalance_pct` default; 110 on
 * SD_SHARE_CPUCAPACITY, 117 on SD_SHARE_LLC). The diff against
 * the Rust port is the verification. Reads case lines on stdin,
 * prints one result line per case:
 *   AVG <steps> <active> <a0> <a1> <a2>  -> AVG <o0> <o1> <o2>
 *   IMB <ncpu> <l0..l8>                 -> IMB <busiest> <idlest> <delta> | IMB none
 *   MIG <idle> <running> <m0> <s0> ...  -> MIG <count>
 *   PART <fixed>                         -> PART <int> <hundredths>
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define FSHIFT 11
#define FIXED_1 (1ULL << FSHIFT)
#define EXP_1 1884ULL
#define EXP_5 2014ULL
#define EXP_15 2037ULL
#define CAP 1024ULL
#define IMB_PCT 117ULL
#define MAX_CPUS 9

/* Verbatim Linux calc_load (include/linux/sched/loadavg.h):
 * one division over the summed product, rounding up by
 * FIXED_1-1 when active >= load. */
static unsigned long long calc_load(unsigned long long load,
                                    unsigned long long exp,
                                    unsigned long long active_fixed) {
    unsigned long long newload =
        load * exp + active_fixed * (FIXED_1 - exp);
    if (active_fixed >= load) newload += FIXED_1 - 1;
    return newload / FIXED_1;
}

static void advance_load(unsigned long long avg[3],
                         unsigned long long steps,
                         unsigned long long active) {
    if (steps == 0) return;
    if (steps > 1800) {
        avg[0] = avg[1] = avg[2] = active << FSHIFT;
        return;
    }
    unsigned long long af = active << FSHIFT;
    for (unsigned long long i = 0; i < steps; i++) {
        avg[0] = calc_load(avg[0], EXP_1, af);
        avg[1] = calc_load(avg[1], EXP_5, af);
        avg[2] = calc_load(avg[2], EXP_15, af);
    }
}

int main(void) {
    char line[1024];
    while (fgets(line, sizeof line, stdin)) {
        char op[8];
        if (sscanf(line, "%7s", op) != 1) continue;
        if (!strcmp(op, "AVG")) {
            unsigned long long steps, active, avg[3];
            if (sscanf(line, "%*s %llu %llu %llu %llu %llu",
                       &steps, &active, &avg[0], &avg[1], &avg[2]) != 5)
                continue;
            advance_load(avg, steps, active);
            printf("AVG %llu %llu %llu\n", avg[0], avg[1], avg[2]);
        } else if (!strcmp(op, "PART")) {
            unsigned long long v;
            if (sscanf(line, "%*s %llu", &v) != 1) continue;
            printf("PART %llu %llu\n", v >> FSHIFT,
                   (v & (FIXED_1 - 1)) * 100 / FIXED_1);
        } else if (!strcmp(op, "IMB")) {
            int ncpu;
            unsigned long long l[MAX_CPUS] = {0};
            if (sscanf(line, "%*s %d %llu %llu %llu %llu %llu %llu %llu %llu %llu",
                       &ncpu, &l[0], &l[1], &l[2], &l[3], &l[4],
                       &l[5], &l[6], &l[7], &l[8]) < 2)
                continue;
            if (ncpu < 2) { printf("IMB none\n"); continue; }
            int n = ncpu < MAX_CPUS ? ncpu : MAX_CPUS;
            int busiest = 0, idlest = 0;
            for (int c = 1; c < n; c++) {
                if (l[c] > l[busiest]) busiest = c;
                if (l[c] < l[idlest]) idlest = c;
            }
            unsigned long long delta = l[busiest] >= l[idlest]
                ? l[busiest] - l[idlest] : 0;
            if (delta < CAP || l[busiest] * 100 <= l[idlest] * IMB_PCT)
                printf("IMB none\n");
            else
                printf("IMB %d %d %llu\n", busiest, idlest, delta);
        } else if (!strcmp(op, "MIG")) {
            /* MIG <idle> <running> <count> <m0> <s0> <m1> <s1> ... */
            char *p = line;
            char *save = NULL;
            strtok_r(p, " \t\n", &save); /* op */
            char *t = strtok_r(NULL, " \t\n", &save);
            if (!t) continue;
            int idle = atoi(t);
            t = strtok_r(NULL, " \t\n", &save);
            if (!t) continue;
            long running = atol(t);
            t = strtok_r(NULL, " \t\n", &save);
            if (!t) continue;
            int cnt = atoi(t);
            int n = 0;
            unsigned long long bit = 1ULL << idle;
            for (int i = 0; i < cnt; i++) {
                char *ms = strtok_r(NULL, " \t\n", &save);
                char *ss = strtok_r(NULL, " \t\n", &save);
                if (!ms || !ss) break;
                unsigned long long m = strtoull(ms, NULL, 0);
                long s = atol(ss);
                if ((m & bit) && s != running) n++;
            }
            printf("MIG %d\n", n);
        }
    }
    return 0;
}
