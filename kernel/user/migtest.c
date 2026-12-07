/* Rustux userspace: run-558 cpu-mask affinity + lazy migration proof.
 * cpu_mask is the task's cpus_allowed set (one bit per cpu): spawn
 * mints the online mask, fork inherits, setaffinity rewrites. pick
 * honors the mask on every cpu — so setaffinity({cpu1}) + yield must
 * migrate this very task to cpu1 within an AP-tick. Exit = failures. */
#include <stdio.h>
#include <errno.h>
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

int main(void) {
    unsigned long orig = 0, mask = 0;
    check(syscall(SYS_getaffinity, 0, 8, &orig) > 0, "getaffinity(204)");
    int ncpu = ncpu_of(orig);
    printf("migtest: default mask %#lx (%d online cpus)\n", orig, ncpu);
    check(ncpu >= 1, "default mask nonzero");

    /* EINVAL: empty mask, and a mask naming only offline cpus. */
    mask = 0;
    check(syscall(SYS_setaffinity, 0, 8, &mask) == -1 && errno == EINVAL,
          "empty mask -> EINVAL");
    mask = 1UL << 40;
    check(syscall(SYS_setaffinity, 0, 8, &mask) == -1 && errno == EINVAL,
          "all-offline mask -> EINVAL");
    /* ESRCH: nonexistent pid. */
    mask = 1;
    check(syscall(SYS_setaffinity, 0x7fffffff, 8, &mask) == -1 && errno == ESRCH,
          "setaffinity dead pid -> ESRCH");
    check(syscall(SYS_getaffinity, 0x7fffffff, 8, &mask) == -1 && errno == ESRCH,
          "getaffinity dead pid -> ESRCH");

    /* Pin to cpu0, read back. */
    mask = 1;
    check(syscall(SYS_setaffinity, 0, 8, &mask) == 0, "setaffinity {0}");
    mask = 0;
    check(syscall(SYS_getaffinity, 0, 8, &mask) > 0 && mask == 1,
          "getaffinity roundtrip {0}");
    check(syscall(SYS_getaffinity, getpid(), 8, &mask) > 0 && mask == 1,
          "getaffinity by pid");

    if (ncpu > 1) {
        /* Lazy migration: pin to cpu1 while running on cpu0 — the
         * task finishes this run on cpu0 (Linux's non-forced path),
         * then the next Runnable->pick transition moves it. */
        mask = 2;
        check(syscall(SYS_setaffinity, 0, 8, &mask) == 0,
              "setaffinity {1}");
        unsigned cpu = ~0u;
        int moved = 0;
        for (int i = 0; i < 2000; i++) {
            syscall(SYS_sched_yield);
            syscall(SYS_getcpu, &cpu, 0, 0);
            if (cpu == 1) { moved = 1; break; }
            usleep(1000);
        }
        check(moved, "migrated to cpu1 after setaffinity+yield");
        syscall(SYS_getcpu, &cpu, 0, 0);
        check(cpu == 1, "getcpu still cpu1 after migration");

        /* Multi-bit mask {0,1}: stored verbatim (within online). */
        mask = 3;
        check(syscall(SYS_setaffinity, 0, 8, &mask) == 0,
              "setaffinity {0,1}");
        mask = 0;
        check(syscall(SYS_getaffinity, 0, 8, &mask) > 0 && mask == 3,
              "getaffinity roundtrip {0,1}");

        /* fork inherits the mask. */
        mask = 2;
        check(syscall(SYS_setaffinity, 0, 8, &mask) == 0,
              "setaffinity {1} pre-fork");
        pid_t c = fork();
        if (c == 0) {
            unsigned long cm = 0;
            syscall(SYS_getaffinity, 0, 8, &cm);
            _exit(cm == 2 ? 0 : 2);
        }
        int st = 0;
        check(waitpid(c, &st, 0) == c, "waitpid child");
        check(WIFEXITED(st) && WEXITSTATUS(st) == 0,
              "fork inherits cpu_mask");
    } else {
        printf("migtest: UP build — migration checks skipped\n");
    }

    /* Restore the default mask so the rest of the suite sees a
     * floating task (and so exit bookkeeping runs anywhere). */
    syscall(SYS_setaffinity, 0, 8, &orig);
    printf("migtest: %d failures, done\n", failures);
    return failures;
}
