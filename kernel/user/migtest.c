#define _GNU_SOURCE 1 /* sched_getcpu declaration in <sched.h> — glibc gates it behind __USE_GNU; newer gcc errors on the implicit decl */
/* Rustux userspace: run-558 cpu-mask affinity + lazy migration proof.
 * cpu_mask is the task's cpus_allowed set (one bit per cpu): spawn
 * mints the online mask, fork inherits, setaffinity rewrites. pick
 * honors the mask on every cpu — so setaffinity({cpu1}) + yield must
 * migrate this very task to cpu1 within an AP-tick. Exit = failures. */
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

        /* run-593 M1: spin-migration of a CPU-bound task. Pin to
         * {1} and spin WITHOUT yielding or blocking — the next
         * timer tick must park cpu0 instead of resuming this task
         * on a disallowed cpu, so an allowed cpu steals it. (In
         * the live suite other runnable tasks may also cause the
         * switch; the no-other-task case is proven by the port
         * decision table in ports/migration-hardening/.) */
        mask = 2;
        check(syscall(SYS_setaffinity, 0, 8, &mask) == 0,
              "setaffinity {1} pre-spin");
        {
            unsigned cpu = ~0u;
            int moved = 0;
            for (long i = 0; i < 2000000L; i++) {
                syscall(SYS_getcpu, &cpu, 0, 0);
                if (cpu == 1) { moved = 1; break; }
            }
            check(moved, "spin-migrated to cpu1 without yield/block");
            check(cpu == 1, "getcpu still cpu1 after spin migration");
        }

        /* run-593 M4: rseq cpu_id follows the migration. glibc
         * registered its own rseq area at startup (a second
         * registration EBUSYs — see dyntest), and its
         * sched_getcpu() reads the area's cpu_id fast path; the
         * raw getcpu syscall (309) reads the live cpu. Before the
         * fix the kernel never updated the area after
         * registration, so the two disagreed (0 vs 1) once the
         * task migrated. They must agree on the migrated cpu. */
        {
            unsigned raw = ~0u;
            syscall(SYS_getcpu, &raw, 0, 0);
            int libc_cpu = sched_getcpu();
            printf("migtest: raw getcpu=%u glibc sched_getcpu=%d\n",
                   raw, libc_cpu);
            check(raw == 1 && libc_cpu == 1,
                  "rseq cpu_id follows migration (glibc == raw == 1)");
        }

        /* run-593 M3: cross-task setaffinity migrates a spinning
         * child. The child spins CPU-bound on whatever cpu it
         * started on; the parent pins it to {1} from another
         * task — the kick to its running cpu plus the tick park
         * must move it within the spin bound. */
        {
            /* Start the child on cpu0 so the cross-task pin has
             * real work to do: the parent floats back to {0}
             * first (the child inherits the mask at fork). */
            unsigned long m0 = 1;
            check(syscall(SYS_setaffinity, 0, 8, &m0) == 0,
                  "setaffinity {0} pre cross-task fork");
            pid_t sc = fork();
            if (sc == 0) {
                unsigned cpu = ~0u;
                for (long i = 0; i < 2000000L; i++) {
                    syscall(SYS_getcpu, &cpu, 0, 0);
                    if (cpu == 1) _exit(0);
                }
                _exit(2);
            }
            unsigned long m1 = 2;
            check(syscall(SYS_setaffinity, sc, 8, &m1) == 0,
                  "setaffinity {1} on spinning child");
            int sst = 0;
            check(waitpid(sc, &sst, 0) == sc, "waitpid spinning child");
            check(WIFEXITED(sst) && WEXITSTATUS(sst) == 0,
                  "spinning child migrated to cpu1 by cross-task setaffinity");
        }

        /* rseq agreement again after floating: wherever the task
         * lands next, glibc and raw getcpu must agree. */
        mask = 3;
        check(syscall(SYS_setaffinity, 0, 8, &mask) == 0,
              "setaffinity {0,1} pre-agreement");
        for (int i = 0; i < 100; i++) syscall(SYS_sched_yield);
        {
            unsigned raw = ~0u;
            syscall(SYS_getcpu, &raw, 0, 0);
            check(sched_getcpu() == (int)raw,
                  "rseq cpu_id agrees with raw getcpu while floating");
        }
    } else {
        printf("migtest: UP build — migration checks skipped\n");
    }

    /* Restore the default mask so the rest of the suite sees a
     * floating task (and so exit bookkeeping runs anywhere). */
    syscall(SYS_setaffinity, 0, 8, &orig);
    printf("migtest: %d failures, done\n", failures);
    return failures;
}
