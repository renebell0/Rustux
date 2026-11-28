// pidnstest — PID namespace proofs (run-99):
//  1. unshare(CLONE_NEWPID) doesn't migrate the caller; the NEXT
//     child is vpid 1 in the fresh ns (getpid()==1, getppid()==0)
//  2. the parent still sees the child by its global pid; wait4 in
//     the parent reaps it
//  3. fork-share: inside the ns a grandchild is vpid 2, and the
//     ns-init sees it via getpid-translated wait/kill
//  4. clone(CLONE_NEWPID) proof — isolated at birth
//  5. nesting refusal: unshare(CLONE_NEWPID) inside a non-root ns EINVALs
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>
#include <sys/wait.h>
#include <sys/syscall.h>

static int fails = 0;
#define check(c) do { if (!(c)) { \
    printf("pidnstest: FAIL %s:%d %s\n", __FILE__, __LINE__, #c); fails++; \
} } while (0)

#define CLONE_NEWPID 0x20000000

static int xunshare(int f) { return syscall(272, f); }
static long xclone(unsigned long flags, unsigned long stack) {
    return syscall(56, flags, stack, 0, 0, 0);
}

int main(void) {
    errno = 0;
    // 1+2: unshare then fork — child is pid 1 in the new ns
    check(xunshare(CLONE_NEWPID) == 0);
    long self_before = getpid();
    printf("pidnstest: self=%ld\n", self_before);
    pid_t c = fork();
    if (c != 0) {
        printf("pidnstest: fork-child-as-seen-by-parent=%d\n", (int)c);
        check(c > 1); // parent sees the GLOBAL pid
    }
    if (c == 0) {
        // in the child: we are the namespace init
        printf("pidnstest: ns-init getpid=%d getppid=%d\n", (int)getpid(), (int)getppid());
        check(getpid() == 1);
        check(getppid() == 0);
        // 3: a grandchild shares our ns and mints the next vpid
        pid_t g = fork();
        if (g != 0) {
            printf("pidnstest: grandchild-as-seen-by-nsinit=%d\n", (int)g);
            check(g == 2); // parent (ns-init) sees vpid 2
        }
        if (g == 0) {
            check(getpid() == 2);
            check(getppid() == 1);
            // nesting refusal: unshare inside non-root ns EINVALs
            errno = 0;
            check(xunshare(CLONE_NEWPID) == -1 && errno == EINVAL);
            // kill by vpid: signal self-group member 1 (the init) with sig 0
            errno = 0;
            check(syscall(62, 1, 0) == 0); // kill(1,0) — visible, permitted
            // invisible: the outer boot init (global pid 1) — vpid 1 here
            // maps to OUR init; probe a vpid nobody holds
            errno = 0;
            check(syscall(62, 99, 0) == -1 && errno == ESRCH);
            _exit(0);
        }
        // ns-init waits using the vpid
        int st = 0;
        pid_t w = wait(&st);
        printf("pidnstest: nsinit wait got=%d\n", (int)w);
        check(w == 2);
        check(WIFEXITED(st) && WEXITSTATUS(st) == 0);
        _exit(fails ? 1 : 0);
    }
    int st = 0;
    pid_t w = waitpid(c, &st, 0);
    check(w == c); // root parent reaps by global pid
    check(WIFEXITED(st) && WEXITSTATUS(st) == 0);

    // 4: clone(CLONE_NEWPID) — child isolated at birth
    long cc = xclone(CLONE_NEWPID | 17, 0); // SIGCHLD exit signal
    if (cc != 0) {
        printf("pidnstest: clone-child-as-seen-by-parent=%ld\n", cc);
        check(cc > 1); // parent sees global pid
    }
    if (cc == 0) {
        check(getpid() == 1);
        check(getppid() == 0);
        _exit(fails ? 1 : 0);
    }
    st = 0;
    w = waitpid(cc, &st, 0);
    check(w == cc);
    check(WIFEXITED(st) && WEXITSTATUS(st) == 0);

    // sanity: parent getpid unchanged by everything above
    check(getpid() == self_before);

    if (fails == 0) {
        printf("pidnstest: 0 failures, done\n");
    } else {
        printf("pidnstest: %d failures\n", fails);
    }
    return fails;
}
