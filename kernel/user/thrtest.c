// thrtest — CLONE_VM|SIGHAND|THREAD: a real thread-group member.
// Proves shared dispositions (sigaction lands in the shared table),
// tgid semantics (getpid matches the leader, gettid is distinct),
// wait4 invisibility (threads are never waitable zombies — join is
// the ctid futex, same as run-76), and the EINVAL pairing rules.
#define _GNU_SOURCE
#include <sched.h>
#include <stdio.h>
#include <unistd.h>
#include <signal.h>
#include <sys/wait.h>
#include <sys/syscall.h>
#include <poll.h>
#include <string.h>
#include <errno.h>

#define CLONE_VM 0x00000100
#define CLONE_FILES 0x00000400
#define CLONE_SIGHAND 0x00000800
#define CLONE_THREAD 0x00010000
#define CHILD_SETTID 0x01000000
#define CHILD_CLEARTID 0x00200000
#define FUTEX_WAIT 0

static int fails;
static void check(int ok, const char *what) {
    printf("  %-46s %s\n", what, ok ? "ok" : "FAIL");
    if (!ok) fails++;
}

static void usr1(int s) { (void)s; }

// Shared-mm report block the thread fills in.
static volatile long r_pid, r_tid, r_handler;
static volatile int join_word;
static char st1[8192] __attribute__((aligned(16)));

static int thread_fn(void *a) {
    (void)a;
    r_pid = getpid();
    r_tid = (long)syscall(SYS_gettid);
    struct sigaction sa;
    sigaction(SIGUSR1, 0, &sa); // read back — sees SHARED table
    r_handler = (long)sa.sa_handler;
    return 9;
}

/* --- run-373: wait parentage is thread-GROUP scoped (Linux
   wait(2): any member waits the group's children; orphans prefer
   a live group member over init/subreaper). --- */
struct wgt { volatile int armed, done; volatile long res; };
static int wgt_wait_thr(void *p) {
    struct wgt *w = p;
    w->armed = 1;
    errno = 0;
    long r = waitpid(-1, 0, 0);
    w->res = r < 0 ? -errno : r;
    w->done = 1;
    return 0;
}
static char wg_stk[7][8192] __attribute__((aligned(16)));
static int wg_wfd;

/* fork/clone can transiently EAGAIN/ENOMEM under suite-wide task
   churn (MAX_TASKS=160 vs ~145 live) — retry those only; any other
   errno is a real kernel bug and must FAIL, not skip. */
static int wstarved;
static void wnote(const char *tag, int e) {
    char eb[64];
    int n = snprintf(eb, sizeof eb, "  %s errno=%d\n", tag, e);
    syscall(SYS_write, 2, (long)eb, n); // unbuffered: survives zap exits
}
static pid_t wfork(void) {
    int e = 0;
    for (int i = 0; i < 1000; i++) {
        pid_t p = fork();
        if (p >= 0) return p;
        e = errno;
        if (e != EAGAIN && e != ENOMEM) { wnote("wfork hard-fail", e); return -1; }
        usleep(10000);
    }
    wstarved = 1;
    wnote("wfork exhausted", e);
    return -1;
}
static pid_t wclone(int (*fn)(void *), char *stk, long flags, void *arg) {
    int e = 0;
    for (int i = 0; i < 1000; i++) {
        pid_t p = clone(fn, stk, flags, arg, 0, 0, 0);
        if (p >= 0) return p;
        e = errno;
        if (e != EAGAIN && e != ENOMEM) { wnote("wclone hard-fail", e); return -1; }
        usleep(10000);
    }
    wstarved = 1;
    wnote("wclone exhausted", e);
    return -1;
}
/* Reap any group-visible zombies a skipped subtest left behind —
   otherwise a later waiter steals them and scores a false FAIL. */
static void wdrain(void) {
    int st;
    while (waitpid(-1, &st, WNOHANG) > 0) {}
}

/* Reparent probe: runs inside a forked sub-leader L2 — clones a
   thread sibling, forks a child, then L2 exits while the child
   still sleeps. The surviving member must inherit the child
   (Linux find_new_reaper's find_alive_thread) and reap it. */
static int wg_t2_fn(void *p) {
    (void)p;
    /* Bounded WNOHANG poll instead of a blocking waitpid(-1): if the
       reparent/wake path loses c4 the thread still reports 'N' and
       exits — a parked-forever thread wedged the whole suite. r<=0
       (ECHILD before reparent, or children-not-ready) just retries
       until the deadline; the zombie persists so nothing is missed. */
    char b = 'N';
    for (int i = 0; i < 400; i++) {
        int st;
        errno = 0;
        if (waitpid(-1, &st, WNOHANG) > 0) { b = 'Y'; break; }
        usleep(10000);
    }
    (void)!write(wg_wfd, &b, 1);
    return 0;
}

/* --- run-379: proof completion for the run-375 group scoping —
   waitid group path, WUNTRACED stop reporting, setpgid group child
   permission, and the leave-group ECHILD rescan. --- */
struct wgx { volatile int armed, done, st, cpid;
             volatile long res, aux; };
static int wgx_waitid_thr(void *p) {
    struct wgx *w = p;
    w->armed = 1;
    siginfo_t si;
    memset(&si, 0, sizeof si);
    errno = 0;
    long r = waitid(P_ALL, 0, &si, WEXITED);
    w->res = r < 0 ? -errno : r;
    w->aux = (long)si.si_pid;
    w->done = 1;
    return 0;
}
static int wgx_wuntraced_thr(void *p) {
    struct wgx *w = p;
    w->armed = 1;
    int st = 0;
    errno = 0;
    long r = waitpid(w->cpid, &st, WUNTRACED);
    w->res = r < 0 ? -errno : r;
    w->st = st;
    w->done = 1;
    return 0;
}
static int wgx_pgid_thr(void *p) {
    struct wgx *w = p;
    w->armed = 1;
    int st = 0;
    errno = 0;
    long r = waitpid(0, &st, 0);   // wait4(0): own process group
    w->res = r < 0 ? -errno : r;
    w->st = st;
    w->done = 1;
    return 0;
}
static int wgx_setpgid_thr(void *p) {
    struct wgx *w = p;
    w->armed = 1;
    errno = 0;
    w->res = syscall(109, (long)w->cpid, 0); // setpgid(pid,0)
    if (w->res < 0) w->res = -errno;
    w->done = 1;
    return 0;
}

int main(void) {
    printf("thrtest: CLONE_THREAD group checks\n");

    struct sigaction sa = {0};
    sa.sa_handler = usr1;
    sigaction(SIGUSR1, &sa, 0); // installs into OUR sighand table
    long mypid = getpid();

    join_word = 0;
    long flags = CLONE_VM | CLONE_SIGHAND | CLONE_THREAD |
                 CHILD_SETTID | CHILD_CLEARTID;
    pid_t t = -1;
    for (int i = 0; i < 1000 && t < 0; i++) { // EAGAIN under churn
        t = clone(thread_fn, st1 + sizeof(st1), flags, 0,
                  0, 0, (void *)&join_word);
        if (t < 0 && errno != EAGAIN && errno != ENOMEM) {
            wnote("clone hard-fail", errno);
            break;
        }
        if (t < 0) usleep(10000);
    }
    check(t > 0, "clone(VM|SIGHAND|THREAD) returns tid");

    // Join the pthread way: futex-wait on the ctid word. NB the tid
    // comes from the clone return — join_word may already be zeroed:
    // a fast-exiting thread's CLEARTID races our read, exactly like
    // Linux (that's the race the futex-wait protocol exists to win).
    int tid = (int)t;
    while (join_word == tid && tid != 0)
        syscall(SYS_futex, (void *)&join_word, FUTEX_WAIT, tid, 0, 0, 0);
    check(join_word == 0, "ctid cleared + futex-woke the join");

    check(r_pid == mypid, "thread getpid() == leader tgid");
    check(r_tid == (long)t, "thread gettid() == clone tid");
    check(r_handler == (long)usr1,
          "thread sees leader's sigaction (shared table)");

    // Threads are wait4-invisible: ECHILD, not a reaped zombie.
    errno = 0;
    check(waitpid(t, 0, 0) == -1 && errno == ECHILD,
          "waitpid(thread) -> ECHILD (never a zombie)");

    // Leader-visible change: thread's disposition IS ours — swap the
    // handler, both see the same table either direction.
    struct sigaction back;
    sa.sa_handler = SIG_IGN;
    sigaction(SIGUSR1, &sa, &back);
    check(back.sa_handler == usr1, "sigaction swap sees shared table");

    // EINVAL pairing: SIGHAND needs VM, THREAD needs SIGHAND.
    errno = 0;
    check(syscall(SYS_clone, CLONE_SIGHAND | SIGCHLD, 0, 0, 0, 0) == -1 &&
              errno == EINVAL,
          "SIGHAND without VM -> EINVAL");
    errno = 0;
    check(syscall(SYS_clone,
                  CLONE_VM | CLONE_THREAD | SIGCHLD, 0, 0, 0, 0) == -1 &&
              errno == EINVAL,
          "THREAD without SIGHAND -> EINVAL");

    /* run-373a: any group member waits the GROUP's children.
       W1 (a thread) must reap C1 whose ppid is the LEADER's pid —
       per-pid matching would hand W1 an instant ECHILD. Task-pool
       starvation skips rather than fails (EAGAIN is environmental). */
    wstarved = 0;
    struct wgt w1 = {0, 0, -1};
    pid_t c1 = wfork();
    if (c1 == 0) { usleep(300000); syscall(60, 0); }
    pid_t wt1 = wclone(wgt_wait_thr, wg_stk[0] + sizeof(wg_stk[0]),
                       CLONE_VM | CLONE_SIGHAND | CLONE_THREAD | SIGCHLD,
                       &w1);
    int ska = wstarved;
    check(c1 > 0 || ska, "wgrp fork child");
    check(wt1 > 0 || ska, "wgrp wait-thread clone");
    for (int i = 0; i < 600 && !w1.done; i++) usleep(5000);
    check(ska || (w1.done == 1 && w1.res == c1),
          "thread waitpid reaps leader's child");
    if (w1.done != 1 && wt1 > 0)
        syscall(234, (long)getpid(), (long)wt1, 9); // tgkill SIGKILL
    wdrain();

    /* run-373b: two same-group waiters split two children — the
       single-consume gate must hand each zombie to exactly one. */
    wstarved = 0;
    struct wgt w2 = {0, 0, -1}, w3 = {0, 0, -1};
    pid_t c2 = wfork();
    if (c2 == 0) { usleep(120000); syscall(60, 0); }
    pid_t c3 = wfork();
    if (c3 == 0) { usleep(240000); syscall(60, 0); }
    pid_t wt2 = wclone(wgt_wait_thr, wg_stk[1] + sizeof(wg_stk[1]),
                       CLONE_VM | CLONE_SIGHAND | CLONE_THREAD | SIGCHLD, &w2);
    pid_t wt3 = wclone(wgt_wait_thr, wg_stk[2] + sizeof(wg_stk[2]),
                       CLONE_VM | CLONE_SIGHAND | CLONE_THREAD | SIGCHLD, &w3);
    int skb = wstarved;
    for (int i = 0; i < 800 && !(w2.done && w3.done); i++) usleep(5000);
    long lo = w2.res < w3.res ? w2.res : w3.res;
    long hi = w2.res < w3.res ? w3.res : w2.res;
    check(skb || (w2.done == 1 && w3.done == 1 && w2.res != w3.res &&
              lo == (c2 < c3 ? c2 : c3) && hi == (c2 < c3 ? c3 : c2)),
          "two group waiters split two children once each");
    if (!(w2.done && w3.done)) {
        if (wt2 > 0) syscall(234, (long)getpid(), (long)wt2, 9);
        if (wt3 > 0) syscall(234, (long)getpid(), (long)wt3, 9);
    }
    wdrain();

    /* run-373c: leader death reparents orphans to a live group
       member (Linux find_new_reaper), which then reaps them. */
    wstarved = 0;
    int pfd[2];
    check(pipe(pfd) == 0, "wgrp pipe");
    pid_t sub = wfork();
    int skc = wstarved;
    if (sub == 0) {
        static char t2stk[8192] __attribute__((aligned(16)));
        pid_t c4 = wfork();
        if (c4 == 0) { usleep(300000); syscall(60, 0); }
        wg_wfd = pfd[1];
        if (c4 > 0) {
            pid_t t2 = wclone(wg_t2_fn, t2stk + sizeof(t2stk),
                              CLONE_VM | CLONE_SIGHAND | CLONE_THREAD | SIGCHLD,
                              0);
            if (t2 <= 0) {
                char b = wstarved ? 'S' : 'N';
                (void)!write(wg_wfd, &b, 1);
            }
        } else {
            char b = wstarved ? 'S' : 'N'; // hard fork fail != starve
            (void)!write(wg_wfd, &b, 1);
        }
        usleep(50000);          // let T2 park in waitpid
        syscall(60, 0);         // L2 exits alone — exit(60), not group
    }
    check(sub > 0 || skc, "wgrp sub-leader fork"); // parent only —
    // the sub==0 child exited above; a check here would run twice
    char rb = 'N';
    close(pfd[1]);                    // EOF if the sub-leader never ran
    if (sub > 0) {
        struct pollfd pfd2 = { pfd[0], POLLIN, 0 };
        if (poll(&pfd2, 1, 55000) > 0)
            (void)!read(pfd[0], &rb, 1); // bounded: T2 always reports
    }
    check(rb == 'Y' || rb == 'S' || skc,
          "orphan reparented to live group member, reaped");
    if (rb == 'S')
        printf("  (reparent probe skipped — L2 task pool starved)\n");
    close(pfd[0]);
    if (sub > 0) {
        int st;
        waitpid(sub, &st, 0);
    }

    /* --- run-379: proof completion for the run-375 group scoping. --- */

    /* waitid(P_ALL) from a thread reaps the leader's child — the
       waitid_collect group path + WaitOn::WaitId wake. */
    wstarved = 0;
    struct wgx wi = {0};
    pid_t wc = wfork();
    if (wc == 0) { usleep(300000); syscall(60, 0); }
    pid_t wit = -1;
    if (wc > 0)
        wit = wclone(wgx_waitid_thr, wg_stk[3] + sizeof(wg_stk[3]),
                     CLONE_VM | CLONE_SIGHAND | CLONE_THREAD | SIGCHLD, &wi);
    int ski = wstarved;
    for (int i = 0; i < 600 && !wi.done; i++) usleep(5000);
    check(ski || (wi.done == 1 && wi.res == 0 && wi.aux == wc),
          "thread waitid(P_ALL) reaps leader's child");
    if (wi.done != 1 && wit > 0) syscall(234, getpid(), wit, 9);
    wdrain();

    /* WUNTRACED: a thread's waitpid(cpid) sees the leader's child's
       SIGSTOP (child_change stop path, group-scoped). */
    wstarved = 0;
    struct wgx wu = {0};
    pid_t sp = wfork();
    if (sp == 0) { for (;;) usleep(100000); }
    pid_t wut = -1;
    if (sp > 0) {
        wu.cpid = sp;
        wut = wclone(wgx_wuntraced_thr, wg_stk[4] + sizeof(wg_stk[4]),
                     CLONE_VM | CLONE_SIGHAND | CLONE_THREAD | SIGCHLD, &wu);
    }
    int sku = wstarved;
    if (sp > 0 && wut > 0) {
        usleep(50000);              // let the waiter arm+park
        syscall(62, sp, 19);        // SIGSTOP
        for (int i = 0; i < 400 && !wu.done; i++) usleep(5000);
    }
    check(sku || (wu.done == 1 && wu.res == sp && WIFSTOPPED(wu.st)),
          "thread waitpid WUNTRACED sees group child's stop");
    if (sp > 0) {
        syscall(62, sp, 18);        // SIGCONT
        syscall(62, sp, 9);         // SIGKILL
        waitpid(sp, 0, 0);
    }
    if (wu.done != 1 && wut > 0) syscall(234, getpid(), wut, 9);
    wdrain();

    /* setpgid group permission: a THREAD may setpgid the leader's
       child (own-child check is group-scoped). */
    wstarved = 0;
    struct wgx wg2 = {0};
    pid_t gp = wfork();
    if (gp == 0) { usleep(2000000); syscall(60, 0); }
    pid_t wgtid = -1;
    if (gp > 0) {
        wg2.cpid = gp;
        wgtid = wclone(wgx_setpgid_thr, wg_stk[5] + sizeof(wg_stk[5]),
                       CLONE_VM | CLONE_SIGHAND | CLONE_THREAD | SIGCHLD, &wg2);
    }
    int skg = wstarved;
    for (int i = 0; i < 400 && !wg2.done; i++) usleep(5000);
    check(skg || (wg2.done == 1 && wg2.res == 0),
          "thread setpgid moves leader's child (group child)");
    if (gp > 0) waitpid(gp, 0, 0);
    if (wg2.done != 1 && wgtid > 0) syscall(234, getpid(), wgtid, 9);
    wdrain();

    /* setpgid leave-group rescan: a group waiter parked on
       waitpid(0) must NOT be falsely woken while a sibling's child
       remains in the old process group — then it must reap the
       remaining child for real. */
    wstarved = 0;
    struct wgx wp = {0};
    pid_t c5 = wfork();
    if (c5 == 0) { usleep(4000000); syscall(60, 0); }
    int sk5 = wstarved;
    wstarved = 0;
    pid_t c6 = wfork();
    if (c6 == 0) { usleep(4000000); syscall(60, 0); }
    int skf = sk5 | wstarved;   // fork-phase starve only (pre-clone)
    pid_t wpt = -1;
    if (c5 > 0 && c6 > 0)
        wpt = wclone(wgx_pgid_thr, wg_stk[6] + sizeof(wg_stk[6]),
                     CLONE_VM | CLONE_SIGHAND | CLONE_THREAD | SIGCHLD, &wp);
    int skp = skf | wstarved;   // any starve incl. clone
    int fok = (c5 > 0 && c6 > 0);
    long spr = -1;
    if (fok) {
        for (int i = 0; i < 400 && wpt > 0 && !wp.armed; i++)
            usleep(5000);
        usleep(50000);          // let the waiter park
        errno = 0;
        spr = syscall(109, (long)c6, (long)c6); // setpgid(c6,c6): leave P
        usleep(300000);         // rescan window: must stay blocked
    }
    check(spr == 0 || skf, "setpgid child out of process group");
    check(skp || wp.done == 0, "group waiter survives sibling's setpgid");
    if (fok) {
        syscall(62, c5, 9);     // SIGKILL c5 -> waiter reaps it
        for (int i = 0; i < 400 && wpt > 0 && !wp.done; i++)
            usleep(5000);
        syscall(62, c6, 9);
        waitpid(c6, 0, 0);
    }
    check(skp || (wp.done == 1 && wp.res == c5),
          "group waiter reaps remaining group child");
    if (wp.done != 1 && wpt > 0) syscall(234, getpid(), wpt, 9);
    wdrain();

    printf("thrtest: %d failure%s, done\n", fails, fails == 1 ? "" : "s");
    return fails;
}
