/* Rustux userspace: run-15 per-cpu run queues + initial balancing proof.
 * The scheduler splits the global run queue into one FIFO queue per
 * cpu; a task is homed on its least-loaded allowed cpu at spawn
 * (initial balancing), and an idle cpu steals one task from the
 * longest other queue. This test proves both from userspace:
 *  (A) spread: 12 children with the full online mask report the
 *      first cpu they ever ran on; least-loaded placement must
 *      cover >= 3 of the online cpus (a single global queue would
 *      pile them all on the BSP's pick order instead).
 *  (B) pin isolation: children pinned to cpu 0 and to the last cpu
 *      must observe ONLY their pinned cpu across 200 yields — a
 *      per-cpu queue must never leak a task onto a disallowed cpu.
 * Exit = failures. */
#include <stdio.h>
#include <errno.h>
#include <sched.h>
#include <unistd.h>
#include <sys/wait.h>
#include <sys/syscall.h>

#define SYS_setaffinity 203
#define SYS_getaffinity 204
#undef SYS_getcpu
#define SYS_getcpu 309

static int failures;

static void check(int ok, const char *what) {
    if (!ok) {
        printf("FAIL: %s\n", what);
        failures++;
    }
}

static int ncpu_of(unsigned long m) {
    int n = 0;
    for (; m; m &= m - 1) n++;
    return n;
}

/* Child for (A): report the first cpu it ever ran on via exit code
 * (cpu+1; 0 is never a valid cpu report). It must sample getcpu
 * BEFORE any yield — the first instruction already ran on the
 * picking cpu, which is the home cpu unless an idle cpu stole it
 * first (a steal only widens the spread). */
static void spread_child(void) {
    unsigned cpu = ~0u;
    if (syscall(SYS_getcpu, &cpu, 0, 0) != 0 || cpu > 63)
        _exit(0);
    _exit((int)cpu + 1);
}

/* Child for (B): pin to `target`, then prove 200 yields never move
 * it off that cpu. */
static void pin_child(unsigned target) {
    unsigned long mask = 1UL << target;
    if (syscall(SYS_setaffinity, 0, 8, &mask) != 0)
        _exit(2);
    for (int i = 0; i < 200; i++) {
        unsigned cpu = ~0u;
        sched_yield();
        if (syscall(SYS_getcpu, &cpu, 0, 0) != 0 || cpu != target)
            _exit(1);
    }
    _exit(0);
}

int main(void) {
    unsigned long orig = 0;
    check(syscall(SYS_getaffinity, 0, 8, &orig) > 0, "getaffinity(204)");
    int ncpu = ncpu_of(orig);
    printf("runqtest: default mask %#lx (%d online cpus)\n", orig, ncpu);
    check(ncpu >= 1, "default mask nonzero");

    if (ncpu > 1) {
        /* (A) Initial spread: 12 floating children. Least-loaded
         * placement self-balances — after a few spawns on one cpu
         * it stops being least-loaded — so the first-run cpus must
         * cover >= 3 cpus. The bound is deliberately loose (not
         * "all 4"): other suite tasks share the queues, and a
         * steal can only widen the set, never narrow it. */
        unsigned long seen = 0;
        int distinct = 0, spawned = 0;
        for (int k = 0; k < 12; k++) {
            pid_t c = fork();
            if (c == 0)
                spread_child();
            if (c < 0) {
                printf("FAIL: fork spread child %d\n", k);
                failures++;
                break;
            }
            spawned++;
        }
        for (int k = 0; k < spawned; k++) {
            int st = 0;
            pid_t w = wait(&st);
            check(w > 0, "wait spread child");
            if (w <= 0)
                break;
            check(WIFEXITED(st) && WEXITSTATUS(st) != 0,
                  "spread child reported a cpu");
            if (WIFEXITED(st) && WEXITSTATUS(st) != 0) {
                unsigned cpu = (unsigned)WEXITSTATUS(st) - 1;
                if (!(seen & (1UL << cpu))) {
                    seen |= 1UL << cpu;
                    distinct++;
                }
            }
        }
        printf("runqtest: spread over %d distinct first-run cpus (mask %#lx)\n",
               distinct, seen);
        int want = ncpu < 3 ? ncpu : 3;
        check(distinct >= want, "initial balancing spreads first runs");

        /* (B) Pin isolation: 2 children on cpu 0, 2 on the last
         * cpu; 200 yields each must never leave the pin. */
        int pinfails = 0;
        for (int k = 0; k < 4; k++) {
            unsigned target = (k < 2) ? 0 : (unsigned)(ncpu - 1);
            pid_t c = fork();
            if (c == 0)
                pin_child(target);
            if (c < 0) {
                printf("FAIL: fork pin child %d\n", k);
                failures++;
                break;
            }
            int st = 0;
            check(waitpid(c, &st, 0) == c, "waitpid pin child");
            if (!(WIFEXITED(st) && WEXITSTATUS(st) == 0))
                pinfails++;
        }
        check(pinfails == 0, "pinned children stay on their cpu");
    } else {
        printf("runqtest: UP build — spread/pin checks skipped\n");
    }

    printf("runqtest: %d failures, done\n", failures);
    return failures;
}
