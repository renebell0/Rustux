// pidns2test — PID namespace slice-2 proofs (run-101):
//  1. /proc visibility: inside the ns only ns members appear, by vpid
//  2. reparenting: an orphaned grandchild is adopted by the ns-init
//     (getppid() becomes 1), not the boot init
//  3. ns-init death: when the init exits, remaining members are
//     SIGKILLed — observed from the root parent as a signal death
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>
#include <dirent.h>
#include <sys/wait.h>
#include <sys/syscall.h>
#include <fcntl.h>

static int fails = 0;
#define check(c) do { if (!(c)) { \
    printf("pidns2test: FAIL %s:%d %s\n", __FILE__, __LINE__, #c); fails++; \
} } while (0)

#define CLONE_NEWPID 0x20000000
static int xunshare(int f) { return syscall(272, f); }

static pid_t xfork(void) {
    for (int t = 0; t < 100; t++) {
        errno = 0;
        pid_t p = fork();
        if (p >= 0 || errno != EAGAIN) return p;
        usleep(20000);
    }
    return -1;
}

// Count numeric entries in /proc and record whether `want` appears.
static int proc_scan(long want, int *found) {
    DIR *d = opendir("/proc");
    if (!d) return -1;
    int n = 0;
    *found = 0;
    struct dirent *e;
    while ((e = readdir(d))) {
        char *end = 0;
        long v = strtol(e->d_name, &end, 10);
        if (end && *end == 0 && end != e->d_name) {
            n++;
            if (v == want) *found = 1;
        }
    }
    closedir(d);
    return n;
}

int main(void) {
    // ---- proof 2+3: reparenting and init-death ----
    check(xunshare(CLONE_NEWPID) == 0);
    pid_t c = xfork();
    if (c != 0) check(c > 1);
    if (c == 0) {
        // ns-init (vpid 1)
        // proof 1: /proc inside the ns — self visible as 1, few entries
        int found = 0;
        int n = proc_scan(1, &found);
        check(n >= 1);
        check(found == 1); // /proc/1 is ME inside the namespace
        // the boot init's global pid must not be visible: scan for
        // impossibly large pid presence is implicit — count must be
        // small (just ns members), not the whole system's table
        check(n < 10);
        printf("pidns2test: in-ns /proc numeric entries=%d self-at-1=%d\n", n, found);

        // proof 2: orphan adoption. child -> grandchild; child exits.
        int orph[2];
        check(pipe(orph) == 0);
        pid_t ch = xfork();
        if (ch != 0) check(ch == 2);
        if (ch == 0) {
            close(orph[0]);
            pid_t g = xfork();
            if (g == 0) {
                close(orph[1]);
                // Wait for middle child's fd close at exit, plus reaping
                char oc = 0;
                if (read(orph[0], &oc, 1) < 0) { /* ignore */ }
                close(orph[0]);
                long pp = 0;
                for (int tries = 0; tries < 50; tries++) {
                    pp = getppid();
                    if (pp == 1) break;
                    usleep(10000);
                }
                printf("pidns2test: orphan grandchild getppid=%ld\n", pp);
                check(pp == 1); // adopted by ns-init, visible as vpid 1
                _exit(fails ? 1 : 0);
            }
            check(g > 0);
            close(orph[1]);
            _exit(fails ? 1 : 0); // middle child exits immediately — orphaning g
        }
        close(orph[0]);
        close(orph[1]);
        int st = 0;
        waitpid(ch, &st, 0); // reap middle child
        // reap the grandchild when it finishes
        int st2 = 0;
        pid_t w = wait(&st2);
        check(w == 3); // grandchild vpid 3 as seen by ns-init
        check(WIFEXITED(st2) && WEXITSTATUS(st2) == 0);
        _exit(fails ? 1 : 0);
    }
    int st = 0;
    pid_t w = waitpid(c, &st, 0);
    check(w == c);
    check(WIFEXITED(st) && WEXITSTATUS(st) == 0);
    printf("pidns2test: reparent+proc proofs done\n");

    // ---- proof 3: ns-init death SIGKILLs the members ----
    // Synchronize on the member's first heartbeat byte over a gate pipe
    // so heavy suite round-robin load cannot let init exit before the
    // member gets its first timeslice; after init dies, heartbeats stop.
    int pipefd[2], gate[2];
    check(pipe(pipefd) == 0);
    check(pipe(gate) == 0);
    check(xunshare(CLONE_NEWPID) == 0);
    pid_t c2 = xfork();
    if (c2 != 0) check(c2 > 1);
    if (c2 == 0) {
        close(pipefd[0]);
        close(gate[1]);
        // ns-init of the second namespace
        pid_t member = xfork();
        if (member == 0) {
            close(gate[0]);
            for (;;) {
                if (write(pipefd[1], "x", 1) != 1) _exit(2);
                usleep(50000);
            }
        }
        char gch = 0;
        if (read(gate[0], &gch, 1) < 0) { /* parent closed gate */ }
        close(gate[0]);
        _exit(0);       // init dies -> member must be SIGKILLed
    }
    close(pipefd[1]);
    close(gate[0]);
    char first = 0;
    ssize_t fr = read(pipefd[0], &first, 1);
    int pre = (fr == 1) ? 1 : 0;
    close(gate[1]); // release ns-init to exit now that member proved live
    st = 0;
    w = waitpid(c2, &st, 0);
    check(w == c2);
    check(WIFEXITED(st));
    // count heartbeats during a post-death window — the member must
    // be gone, so no new bytes arrive.
    usleep(300000); // grace: pending SIGKILL delivery
    char buf[64];
    // drain whatever buffered before death
    int flags = fcntl(pipefd[0], 3, 0); // F_GETFL
    fcntl(pipefd[0], 4, flags | 04000); // F_SETFL O_NONBLOCK
    ssize_t r;
    while ((r = read(pipefd[0], buf, sizeof buf)) > 0) pre += (int)r;
    printf("pidns2test: pre-death heartbeats=%d\n", pre);
    check(pre > 0); // member really was alive and writing
    usleep(400000); // silent window
    ssize_t extra = read(pipefd[0], buf, sizeof buf);
    printf("pidns2test: post-init-death heartbeats=%d\n", extra > 0 ? (int)extra : 0);
    check(extra <= 0); // EOF or nothing — member is dead
    close(pipefd[0]);

    // /proc from root: global pid of self visible (init pid 1 in the
    // full suite is short-lived hello.elf and has already exited).
    int found = 0;
    int nroot = proc_scan((long)getpid(), &found);
    check(nroot >= 1);
    check(found == 1); // root sees own global pid
    printf("pidns2test: root /proc numeric entries=%d\n", nroot);

    if (fails == 0) printf("pidns2test: 0 failures, done\n");
    else printf("pidns2test: %d failures\n", fails);
    return fails;
}
