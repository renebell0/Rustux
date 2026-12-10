/* Rustux userspace: run-561 SMP load-balancer spread proof.
 * Four CPU-bound children spin for ~2s sampling sched_getcpu;
 * the balancer (spawn placement to the least-loaded CPU + the
 * periodic 100 ms balance pass + pick_next home preference with
 * work stealing) must spread them across the online CPUs instead
 * of leaving them piled on the spawner. A child pinned by affinity
 * may never appear outside its mask (migtest already proves the
 * pin; here the union check proves the spread). Exit = failures. */
#include <stdio.h>
#include <errno.h>
#include <time.h>
#include <unistd.h>
#include <sys/wait.h>
#include <sys/syscall.h>

#define SYS_getaffinity 204
#undef SYS_getcpu
#define SYS_getcpu 309

#define NCHILD 4
#define SPIN_SECS 2

static int failures;

static void check(int ok, const char *what) {
    if (!ok) {
        printf("FAIL: %s\n", what);
        failures++;
    }
}

static int popcnt(unsigned m) {
    int n = 0;
    for (; m; m &= m - 1) n++;
    return n;
}

static void child_body(int wfd) {
    struct timespec t0, now;
    unsigned seen = 0;
    volatile unsigned long spin = 0;
    unsigned long it = 0;
    unsigned cpu = 0;

    clock_gettime(CLOCK_MONOTONIC, &t0);
    /* Failsafe: if the clock never advances (or the call failed),
     * a fixed iteration bound still ends the spin — a child that
     * never exits would wedge the whole suite's run_over. */
    int have_clock = (t0.tv_sec != 0 || t0.tv_nsec != 0);
    for (;;) {
        spin += 1;
        if ((++it & 0xfff) == 0) {
            syscall(SYS_getcpu, &cpu, 0, 0);
            if (cpu < 32)
                seen |= 1u << cpu;
        }
        if ((it & 0xffff) == 0) {
            if (!have_clock) {
                if (it >= 20000000UL)
                    break;
            } else {
                clock_gettime(CLOCK_MONOTONIC, &now);
                if (now.tv_sec - t0.tv_sec >= SPIN_SECS)
                    break;
            }
        }
    }
    (void)spin;
    unsigned m = seen;
    /* Best-effort write of the observed mask; a short write still
     * leaves the parent with a prefix to judge. */
    ssize_t w = write(wfd, &m, sizeof m);
    (void)w;
    _exit(0);
}

int main(void) {
    unsigned long aff = 0;
    check(syscall(SYS_getaffinity, 0, 8, &aff) > 0, "getaffinity(204)");
    int ncpu = popcnt((unsigned)aff);
    printf("baltest: affinity mask %#lx (%d online cpus)\n", aff, ncpu);
    check(ncpu >= 1, "default mask nonzero");

    if (ncpu < 2) {
        printf("baltest: UP guest — spread checks skipped\n");
        return failures;
    }

    int pfd[2];
    check(pipe(pfd) == 0, "pipe()");
    if (failures)
        return failures;

    for (int i = 0; i < NCHILD; i++) {
        pid_t pid = fork();
        check(pid >= 0, "fork()");
        if (pid == 0) {
            close(pfd[0]);
            child_body(pfd[1]);
        }
    }
    close(pfd[1]);

    unsigned masks[NCHILD];
    int got = 0;
    while (got < NCHILD) {
        ssize_t r = read(pfd[0], (char *)masks + got * sizeof(unsigned),
                         (NCHILD - got) * sizeof(unsigned));
        if (r <= 0)
            break;
        got += (int)(r / sizeof(unsigned));
    }
    close(pfd[0]);
    for (int i = 0; i < NCHILD; i++) {
        int st = 0;
        wait(&st);
        check(WIFEXITED(st) && WEXITSTATUS(st) == 0, "child exits 0");
    }
    check(got == NCHILD, "all children reported a cpu mask");

    unsigned uni = 0;
    int moved = 0;
    for (int i = 0; i < got; i++) {
        printf("baltest: child %d ran on cpus %#x\n", i, masks[i]);
        /* Affinity is a hard bound: no sample outside the mask. */
        check((masks[i] & ~((unsigned)aff)) == 0,
              "child never ran outside its affinity mask");
        uni |= masks[i];
        if (popcnt(masks[i]) >= 2)
            moved++;
    }
    printf("baltest: union %#x (%d cpus), %d/%d children moved cpus\n",
           uni, popcnt(uni), moved, got);
    /* The spread: at least 3 distinct CPUs used (or every online
     * CPU when fewer than 3 exist), and at least half the children
     * provably ran on more than one CPU — the balancer + stealing
     * moved them, they did not sit on the spawner. */
    int want_union = ncpu < 3 ? ncpu : 3;
    check(popcnt(uni) >= want_union, "busy tasks spread across >=3 cpus");
    check(moved >= 2, "at least 2 children ran on >=2 cpus");

    if (failures == 0)
        printf("baltest: all checks passed\n");
    return failures;
}
