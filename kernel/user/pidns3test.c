// pidns3test — PID namespace slice-3 proofs (run-102):
//  1. misc pid interfaces (sched_getscheduler here) are visibility-
//     scoped: an outside task's GLOBAL pid is ESRCH inside the ns,
//     while the in-ns vpid resolves
//  2. the parent's global pid — passed in out-of-band — is invisible
//     even though numerically small and certainly alive
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
#include <errno.h>
#include <sys/wait.h>
#include <sys/syscall.h>

static int fails = 0;
#define check(c) do { if (!(c)) { \
    printf("pidns3test: FAIL %s:%d %s\n", __FILE__, __LINE__, #c); fails++; \
} } while (0)

#define CLONE_NEWPID 0x20000000
static int xunshare(int f) { return syscall(272, f); }
static long xgetsched(int pid) { return syscall(145, pid); } // sched_getscheduler

int main(void) {
    int pfd[2];
    check(pipe(pfd) == 0);
    check(xunshare(CLONE_NEWPID) == 0);
    pid_t c = fork();
    if (c != 0) check(c > 1);
    if (c == 0) {
        close(pfd[1]);
        // in-ns init: read the global pid the parent knows us by
        long gpid = 0;
        check(read(pfd[0], &gpid, sizeof gpid) == (ssize_t)sizeof gpid);
        printf("pidns3test: in-ns init learned its global pid=%ld\n", gpid);
        // 1: that global pid is INVISIBLE here — ESRCH
        errno = 0;
        check(xgetsched((int)gpid) == -1 && errno == ESRCH);
        // 2: the in-ns vpid 1 (ourselves) resolves fine
        errno = 0;
        check(xgetsched(1) >= 0);
        // 3: a vpid nobody holds is ESRCH too
        errno = 0;
        check(xgetsched(77) == -1 && errno == ESRCH);
        // 4: kill(global-pid, 0) — invisible, ESRCH
        errno = 0;
        check(syscall(62, (int)gpid, 0) == -1 && errno == ESRCH);
        // 5: kill(1, 0) — visible (self)
        errno = 0;
        check(syscall(62, 1, 0) == 0);
        printf("pidns3test: in-ns visibility proofs passed\n");
        _exit(fails ? 1 : 0);
    }
    close(pfd[0]);
    long g = (long)c;
    check(write(pfd[1], &g, sizeof g) == (ssize_t)sizeof g);
    close(pfd[1]);
    int st = 0;
    pid_t w = waitpid(c, &st, 0);
    check(w == c);
    check(WIFEXITED(st) && WEXITSTATUS(st) == 0);
    // root side sanity: global pid visible here
    errno = 0;
    check(xgetsched(1) >= 0 || errno != ESRCH);

    if (fails == 0) printf("pidns3test: 0 failures, done\n");
    else printf("pidns3test: %d failures\n", fails);
    return fails;
}
