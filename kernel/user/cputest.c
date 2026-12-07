/* Rustux userspace: AP-dispatch proof (run-557).
 * The kernel pins this task to cpu 1 at spawn — the BSP's affinity
 * filter never picks it, so reaching main() at all proves an AP's
 * park-loop dispatch ran a user task end-to-end: per-cpu LSTAR
 * stub, per-cpu CUR_I, BKL-held syscalls, sysret back to the AP.
 * getcpu(309) must report cpu 1; a few ordinary syscalls exercise
 * the AP entry path further. Exit code = failures. */
#include <stdio.h>
#include <unistd.h>
#include <sys/syscall.h>

#undef SYS_getcpu
#define SYS_getcpu 309

static int failures;

static void check(int ok, const char *what) {
    if (!ok) {
        printf("FAIL: %s\n", what);
        failures++;
    }
}

int main(void) {
    unsigned cpu = ~0u, node = ~0u;
    check(syscall(SYS_getcpu, &cpu, &node, 0) == 0, "getcpu(309)");
    printf("cputest: getcpu -> cpu=%u node=%u\n", cpu, node);
    check(cpu == 1, "task ran on cpu1 (pinned)");
    check(node == 0, "getcpu node == 0");
    /* Ordinary syscalls through the AP's own entry stub: the task
     * is alone on cpu1 so every one of these ran the per-cpu LSTAR
     * path under the BKL. */
    check(getpid() > 1, "getpid on AP");
    check((long)syscall(SYS_getppid) >= 0, "getppid on AP");
    check(syscall(SYS_getcpu, &cpu, 0, 0) == 0 && cpu == 1,
          "getcpu still cpu1 late");
    printf("cputest: %d failures, done\n", failures);
    return failures;
}
