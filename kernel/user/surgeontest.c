// surgeontest — Ring 0 Surgeon proof binary. Exercises syscall 445
// (uid-0 + double-magic fault-injection hook) in its three modes:
//   mode 0: KILL_TASK — the kernel kills this task mid-syscall
//           (tested in a sacrificial child: parent must see SIGKILL)
//   mode 1: SKIP — the surgeon advances rip past the faulting store;
//           the syscall returns, the task SURVIVES
//   mode 2: PATCH — the surgeon NOPs the faulting instruction in
//           .text; the task survives AND a second invocation slides
//           through the sled, returning the never-reached 0x5396
// plus policy validation: loads, locked stores and
// instruction-fetch faults must REFUSE self-surgery even when armed.
// Then a 50-iteration SKIP fuzz loop proving repeated recovery.
// check() convention, exit = failures.
#define _GNU_SOURCE
#include <stdio.h>
#include <errno.h>
#include <unistd.h>
#include <sys/syscall.h>
#include <sys/wait.h>

static int fails;
static void check(int ok, const char *what) {
    if (!ok) { printf("FAIL: %s\n", what); fails++; }
}

static long inject_t(long mode, long type) {
    return syscall(445, 0x5075e0e0, 0xdeadbeef, mode | (type << 8));
}
static long inject(long mode) {
    return inject_t(mode, 0);
}
// sacrificial child runs inject_t; parent asserts the policy verdict.
static int child_dies_sigkill(long mode, long type) {
    pid_t c = fork();
    if (c == 0) {
        inject_t(mode, type);
        _exit(42); // survival past the fault — visible as wrong verdict
    }
    int st = 0;
    waitpid(c, &st, 0);
    return WIFSIGNALED(st) && WTERMSIG(st) == 9;
}

int main(void) {
    // Gate probes: wrong magic / bad mode must be refused.
    errno = 0;
    long r = syscall(445, 0, 0, 0);
    check(r == -1 && errno == EINVAL, "hook refuses wrong magic EINVAL");

    errno = 0;
    r = syscall(445, 0x5075e0e0, 0xdeadbeef, 99);
    check(r == -1 && errno == EINVAL, "hook refuses undefined mode EINVAL");

    // mode 0 KILL_TASK — sacrificial child dies SIGKILL, parent lives.
    pid_t c = fork();
    if (c == 0) {
        inject(0);
        _exit(42); // never reached on a correct surgeon
    }
    int st = 0;
    waitpid(c, &st, 0);
    check(WIFSIGNALED(st) && WTERMSIG(st) == 9,
          "kill mode: child died SIGKILL, parent survived");

    // mode 1 SKIP — the store is skipped, the syscall returns 0x5396
    // (the past-the-write continuation) and we survive to tell it.
    errno = 0;
    r = inject(1);
    check(r == 0x5396, "skip mode: syscall resumed past the faulting store");

    // skip fuzz: 50 rounds, every one must resume.
    int survived = 0;
    for (int i = 0; i < 50; i++) {
        if (inject(1) == 0x5396) survived++;
    }
    check(survived == 50, "skip fuzz x50 all resumed");

    // Policy validation: dangerous fault classes must REFUSE
    // skip/patch even when armed — every one of these children must
    // die SIGKILL. A survivor means the surgeon propagated corruption.
    check(child_dies_sigkill(1, 1), "policy: load fault refuses SKIP");
    check(child_dies_sigkill(2, 1), "policy: load fault refuses PATCH");
    check(child_dies_sigkill(1, 2), "policy: locked store refuses SKIP");
    check(child_dies_sigkill(1, 3), "policy: ifetch fault refuses SKIP");
    check(child_dies_sigkill(2, 3), "policy: ifetch fault refuses PATCH");

    // mode 2 PATCH — first call faults+patched+resumes (0x5396);
    // second call slides through the NOP sled — no fault at all,
    // same 0x5396. NOTE: patch is permanent for this boot, so the
    // patch test runs LAST (it shares the faulting site!).
    r = inject(2);
    check(r == 0x5396, "patch mode: syscall resumed into the sled");
    r = inject(2);
    check(r == 0x5396, "patch mode: second pass slides through sled, no fault");

    printf("surgeontest: %s\n", fails ? "FAILURES" : "0 failures, done");
    return fails;
}
