// ft2test — compiled futex2 ops (454/455/456) + membarrier(324)
// ABI proof. futex_wait shares FUTEX_WAIT's compare-then-block but
// takes an absolute clockid deadline; futex_wake rides the keyed
// scan; futex_requeue wakes nr_wake then moves nr_requeue sleepers
// src->dst atomically. membarrier QUERY reports the supported set,
// everything else is accepted-noop on a uniprocessor.
#define _GNU_SOURCE
#include <stdio.h>
#include <string.h>
#include <stdint.h>
#include <unistd.h>
#include <errno.h>
#include <time.h>
#include <sched.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <signal.h>

static int fails;
#define check(c, msg) do { \
    if (c) printf("ft2test: %-34s ok\n", msg); \
    else { printf("ft2test: %-34s FAIL\n", msg); fails++; } \
} while (0)

#ifndef SYS_futex_waitv
#define SYS_futex_waitv  449
#endif
#define SYS_futex_wake    454
#define SYS_futex_wait    455
#define SYS_futex_requeue 456
#define SYS_membarrier    324
#ifndef SYS_futex
#define SYS_futex         202
#endif
#define FUTEX_32   2
#define MBR_QUERY  0
#define MBR_GLOBAL 1
#define MBR_PRVEXP 8

struct fwv { uint64_t val, uaddr; uint32_t flags, res; };

static volatile unsigned int wa, wb;
static char st1[8192] __attribute__((aligned(16)));
static char st2[8192] __attribute__((aligned(16)));
static volatile int armed_a, armed_b, done_a, done_b;
static volatile long waitret_a;

static void on_usr1(int s) { (void)s; }

static int sleeper_a(void *x) {
    (void)x;
    armed_a = 1;
    syscall(SYS_futex_wait, (void *)&wa, 0u, ~0u, FUTEX_32, 0, 1);
    done_a = 1;
    return 0;
}
static int sleeper_b(void *x) {
    (void)x;
    armed_b = 1;
    waitret_a = syscall(SYS_futex_wait, (void *)&wa, 0u, ~0u,
                        FUTEX_32, 0, 1);
    done_b = 1;
    return 0;
}

static void wait_armed(volatile int *a) {
    for (int i = 0; i < 500 && !*a; i++) usleep(20000);
    usleep(200000); // let it get inside the futex_wait syscall
}

/* Deterministically wait until forked child `pid` reaches kernel `Blocked`
   state (`'S'` in `/proc/<pid>/stat`) inside `futex_wait`/`futex_waitv`
   before delivering `SIGUSR1` — eliminates fixed-sleep load races. */
static void wait_child_blocked(pid_t pid) {
    char path[48], buf[128];
    snprintf(path, sizeof(path), "/proc/%d/stat", (int)pid);
    for (int i = 0; i < 400; i++) {
        FILE *f = fopen(path, "r");
        if (f) {
            size_t n = fread(buf, 1, sizeof(buf) - 1, f);
            fclose(f);
            buf[n] = '\0';
            char *rp = strrchr(buf, ')');
            if (rp && rp[1] == ' ' && rp[2] == 'S') return;
        }
        usleep(10000);
    }
}


/* PI futex section (run-653) thread: pi_mode selects the
   scenario; piw/piw2 are the shared PI words. */
static volatile unsigned int piw, piw2;
static volatile int pi_armed, pi_done, pi_ret_ok, pi_mode;
static volatile long pi_tid_seen;
int pi_thread(void *arg) {
    volatile unsigned int *w = arg;
    long tid = syscall(186 /* gettid */);
    pi_armed = 1;
    if (pi_mode == 1) {          /* block, wake as owner */
        long r = syscall(SYS_futex, (void *)w, 6, 0, 0, 0, 0);
        pi_tid_seen = (long)(*w & 0x3fffffffu);
        pi_ret_ok = (r == 0 && pi_tid_seen == tid);
        syscall(SYS_futex, (void *)w, 7, 0, 0, 0, 0);
    } else if (pi_mode == 2) {   /* trylock contended */
        errno = 0;
        long r = syscall(SYS_futex, (void *)w, 8, 0, 0, 0, 0);
        pi_ret_ok = (r < 0 && errno == EWOULDBLOCK);
    } else if (pi_mode == 3) {   /* LOCK_PI2 mono abstime */
        struct timespec ts;
        clock_gettime(CLOCK_MONOTONIC, &ts);
        ts.tv_nsec += 200000000L;
        if (ts.tv_nsec >= 1000000000L) { ts.tv_sec++; ts.tv_nsec -= 1000000000L; }
        errno = 0;
        long r = syscall(SYS_futex, (void *)w, 13, 0, &ts, 0, 0);
        pi_ret_ok = (r < 0 && errno == ETIMEDOUT);
    } else if (pi_mode == 4) {   /* LOCK_PI past realtime */
        struct timespec ts = { 1, 0 };
        errno = 0;
        long r = syscall(SYS_futex, (void *)w, 6, 0, &ts, 0, 0);
        pi_ret_ok = (r < 0 && errno == ETIMEDOUT);
    } else if (pi_mode == 5) {   /* own piw2, block on piw */
        long r = syscall(SYS_futex, (void *)&piw2, 6, 0, 0, 0, 0);
        pi_ret_ok = (r == 0);
        r = syscall(SYS_futex, (void *)w, 6, 0, 0, 0, 0);
        pi_ret_ok = pi_ret_ok && (r == 0);
        syscall(SYS_futex, (void *)w, 7, 0, 0, 0, 0);
        syscall(SYS_futex, (void *)&piw2, 7, 0, 0, 0, 0);
    }
    pi_done = 1;
    syscall(60 /* exit: thread only, _exit is exit_group */, 0);
    __builtin_unreachable();
}

/* Robust-list section (run-658): rb_entry embeds the futex
   word at +16, so head.futex_offset = 16. Owner thread
   registers its own head, arms, waits rb_go, then exits
   holding the lock; the waiter must wake on OWNER_DIED. */
struct rb_head { void *next; long off; void *pending; };
struct rb_entry { void *next; void *pad; volatile unsigned int word; };
static struct rb_head rb_h;
static struct rb_entry rb_e;
static volatile int rb_armed, rb_go, rb_done, rb_ret_ok, rb_mode;
static volatile unsigned int rb_word_seen;
int rb_owner(void *arg) {
    (void)arg;
    long tid = syscall(186 /* gettid */);
    rb_e.next = &rb_h;
    rb_h.off = 16;
    rb_h.pending = 0;
    if (rb_mode == 1) {          /* plain robust futex */
        rb_e.word = 0x80000000u | (unsigned)tid;
        rb_h.next = &rb_e;
    } else {                     /* PI robust futex on piw */
        syscall(SYS_futex, (void *)&piw, 6, 0, 0, 0, 0);
        rb_e.word = 0;
        /* entry for piw: reuse rb_e storage, word field is
           not piw — point offset at piw via a second entry
           shape: futex at entry+off, off chosen so
           &rb_e+off == &piw. */
        rb_h.off = (long)((char *)&piw - (char *)&rb_e);
        rb_h.next = (void *)((uintptr_t)&rb_e | 1u); /* PI bit */
    }
    syscall(273 /* set_robust_list */, &rb_h, sizeof(rb_h));
    rb_armed = 1;
    while (!rb_go) usleep(5000);
    syscall(60 /* exit: thread only, _exit is exit_group */, 0);
    __builtin_unreachable();     /* die holding the lock */
}
int rb_waiter(void *arg) {
    (void)arg;
    long tid = syscall(186 /* gettid */);
    rb_armed = 2;
    if (rb_mode == 1) {
        unsigned int expect = rb_e.word;
        long r = syscall(SYS_futex, (void *)&rb_e.word, 0 /* WAIT */,
                         expect, 0, 0, 0);
        rb_word_seen = rb_e.word;
        rb_ret_ok = (r == 0
                     && rb_word_seen == (0x80000000u | 0x40000000u));
    } else {
        long r = syscall(SYS_futex, (void *)&piw, 6 /* LOCK_PI */,
                         0, 0, 0, 0);
        rb_word_seen = piw;
        rb_ret_ok = (r == 0
                     && (piw & 0x3fffffffu) == (unsigned)tid
                     && (piw & 0x40000000u) != 0);
        syscall(SYS_futex, (void *)&piw, 7 /* UNLOCK_PI */, 0, 0, 0, 0);
    }
    rb_done = 1;
    syscall(60 /* exit: thread only, _exit is exit_group */, 0);
    __builtin_unreachable();
}

int main(void) {
    printf("ft2test: futex2 ops + membarrier checks\n");
    wa = 0; wb = 0;

    // ---- futex_wake(454) gates ----
    errno = 0;
    check(syscall(SYS_futex_wake, (void *)&wa, ~0u, 1, 0) < 0
          && errno == EINVAL, "wake bad flags EINVAL");
    errno = 0;
    check(syscall(SYS_futex_wake, (void *)&wa, ~0u, 1, 3) < 0
          && errno == EINVAL, "wake size!=U32 EINVAL");
    check(syscall(SYS_futex_wake, (void *)&wa, ~0u, 0, FUTEX_32) == 0,
          "wake nr=0 -> 0 woken");

    // ---- futex_wait(455) gates ----
    errno = 0;
    check(syscall(SYS_futex_wait, (void *)&wa, 0u, ~0u, 0, 0, 1) < 0
          && errno == EINVAL, "wait bad flags EINVAL");
    errno = 0;
    check(syscall(SYS_futex_wait, (void *)&wa, 0u, ~0u, FUTEX_32, 0, 9)
          < 0 && errno == EINVAL, "wait bad clockid EINVAL");
    errno = 0;
    check(syscall(SYS_futex_wait, (void *)1, 0u, ~0u, FUTEX_32, 0, 1)
          < 0 && errno == EFAULT, "wait uaddr EFAULT");
    wa = 5;
    errno = 0;
    check(syscall(SYS_futex_wait, (void *)&wa, 0u, ~0u, FUTEX_32, 0, 1)
          < 0 && errno == EAGAIN, "wait val mismatch EAGAIN");
    wa = 0;
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts); // deadline in the past
    errno = 0;
    check(syscall(SYS_futex_wait, (void *)&wa, 0u, ~0u, FUTEX_32,
                  &ts, 1) < 0 && errno == ETIMEDOUT,
          "wait past deadline ETIMEDOUT");
    /* epoch-past REALTIME abstime: deterministic ETIMEDOUT under any
       suite-written wall — a forward arm legitimately slides on a
       concurrent writer's backward jump (Linux's realtime rebase). */
    ts.tv_sec = 1;
    ts.tv_nsec = 0;
    errno = 0;
    check(syscall(SYS_futex_wait, (void *)&wa, 0u, ~0u, FUTEX_32,
                  &ts, 0) < 0 && errno == ETIMEDOUT,
          "wait REALTIME deadline ETIMEDOUT");

    // ---- futex_wait wake path (454 wakes it) ----
    armed_a = 0; done_a = 0; waitret_a = -1;
    long t1 = clone(sleeper_a, st1 + sizeof(st1),
                    CLONE_VM | CLONE_SIGHAND | CLONE_THREAD, 0,0,0,0);
    check(t1 > 0, "clone sleeper A");
    wait_armed(&armed_a);
    long wk = -1;
    for (int i = 0; i < 20 && wk != 1; i++) {
        errno = 0;
        wk = syscall(SYS_futex_wake, (void *)&wa, ~0u, 1, FUTEX_32);
        if (wk != 1) usleep(100000);
    }
    if (wk != 1) printf("ft2test: wake ret=%ld errno=%d\n", wk, errno);
    check(wk == 1, "futex2 wake -> 1 woken");
    for (int i = 0; i < 50 && !done_a; i++) usleep(20000);
    if (!done_a) printf("ft2test: sleeper waitret=%ld\n", waitret_a);
    check(done_a == 1, "sleeper woke via futex_wake");

    // ---- futex_requeue(456) gates ----
    struct fwv rq[2] = {
        { .val = 0, .uaddr = (uint64_t)&wa, .flags = FUTEX_32 },
        { .val = 0, .uaddr = (uint64_t)&wb, .flags = FUTEX_32 },
    };
    errno = 0;
    check(syscall(SYS_futex_requeue, 0, 0, 1, 1) < 0 && errno == EINVAL,
          "requeue NULL waiters EINVAL");
    errno = 0;
    check(syscall(SYS_futex_requeue, rq, 1, 1, 1) < 0 && errno == EINVAL,
          "requeue flags EINVAL");
    rq[1].res = 1;
    errno = 0;
    check(syscall(SYS_futex_requeue, rq, 0, 1, 1) < 0 && errno == EINVAL,
          "requeue reserved EINVAL");
    rq[1].res = 0;
    rq[0].uaddr = 1;
    errno = 0;
    check(syscall(SYS_futex_requeue, rq, 0, 1, 1) < 0 && errno == EFAULT,
          "requeue bad src EFAULT");
    rq[0].uaddr = (uint64_t)&wa;
    rq[0].val = 9; // *wa is 0 -> cmpval mismatch
    errno = 0;
    check(syscall(SYS_futex_requeue, rq, 0, 1, 1) < 0 && errno == EAGAIN,
          "requeue cmpval EAGAIN");
    rq[0].val = 0;
    rq[1].flags = FUTEX_32 | 128; // mixed privacy -> EINVAL (31554)
    errno = 0;
    check(syscall(SYS_futex_requeue, rq, 0, 1, 1) < 0 && errno == EINVAL,
          "requeue mixed flags EINVAL");
    rq[1].flags = FUTEX_32;
    rq[1].uaddr = (uint64_t)&wa; // src == dst -> EINVAL (3153)
    errno = 0;
    check(syscall(SYS_futex_requeue, rq, 0, 1, 1) < 0 && errno == EINVAL,
          "requeue src==dst EINVAL");
    rq[1].uaddr = (uint64_t)&wb;

    // ---- requeue wake+move: sleeper on A gets moved to B ----
    armed_b = 0; done_b = 0; waitret_a = -1;
    t1 = clone(sleeper_b, st2 + sizeof(st2),
               CLONE_VM | CLONE_SIGHAND | CLONE_THREAD, 0,0,0,0);
    check(t1 > 0, "clone requeue sleeper");
    wait_armed(&armed_b);
    check(syscall(SYS_futex_requeue, rq, 0, 0, 1) == 1,
          "requeue moves 1 sleeper A->B");
    // The sleeper now waits on wb: waking wa must NOT free it.
    check(syscall(SYS_futex_wake, (void *)&wa, ~0u, 1, FUTEX_32) == 0,
          "moved sleeper not on A");
    check(syscall(SYS_futex_wake, (void *)&wb, ~0u, 1, FUTEX_32) == 1,
          "moved sleeper wakes on B");
    for (int i = 0; i < 50 && !done_b; i++) usleep(20000);
    check(done_b == 1, "requeued sleeper woke via B");

    // ---- classic futex WAIT_BITSET absolute timeout (202) ----
    // BITSET's timespec is ABSOLUTE (MONOTONIC by default —
    // CLOCK_REALTIME only with flag 0x100), unlike plain WAIT's
    // relative one. A past instant must return ETIMEDOUT at once.
    #define FB_WAIT_BITSET 9
    #define FB_CLK_RT 256
    clock_gettime(CLOCK_MONOTONIC, &ts);
    ts.tv_sec -= 5; // absolute deadline in the past -> no sleep
    errno = 0;
    check(syscall(SYS_futex, (void *)&wb, 9u, 0, &ts, 0, ~0u) < 0
          && errno == ETIMEDOUT, "BITSET abs mono past ETIMEDOUT");
    // a REALTIME epoch deadline needs FUTEX_CLOCK_REALTIME —
    // without it the epoch reads as boot-time (still valid abs:
    // epoch >> uptime, so it just blocks; use past-instant here)
    clock_gettime(CLOCK_REALTIME, &ts);
    ts.tv_sec -= 5; // epoch in the past -> immediate ETIMEDOUT
    errno = 0;
    check(syscall(SYS_futex, (void *)&wb, 9u | FB_CLK_RT, 0, &ts,
                  0, ~0u) < 0 && errno == ETIMEDOUT,
          "BITSET RT past ETIMEDOUT");
    // Sanity fork: same {5s,0} timespec is ~5s RELATIVE under plain
    // WAIT but 5-seconds-after-boot ABSOLUTE under BITSET (past ->
    // ETIMEDOUT). Boot is >5s old by the time ft2test runs.
    struct timespec tiny = { 5, 0 };
    errno = 0;
    check(syscall(SYS_futex, (void *)&wb, 9u, 0, &tiny, 0, ~0u) < 0
          && errno == ETIMEDOUT, "BITSET {5s} abs past ETIMEDOUT");

    // ---- TIMED futex_wait is never-restart (run-352 correction) --
    // A TIMED FUTEX_WAIT arms -ERESTART_RESTARTBLOCK: an SA_RESTART
    // handler still surfaces EINTR at the interrupt — the restart
    // block only serves the no-handler stop/cont resume
    // (host-verified: EINTR ~400ms). Untimed waits and futex_waitv
    // are -ERESTARTSYS instead — restarted; checked below.
    {
        struct sigaction rsa = {0};
        rsa.sa_handler = on_usr1;
        rsa.sa_flags = SA_RESTART;
        sigaction(SIGUSR1, &rsa, NULL);

        pid_t fk = fork();
        if (fk == 0) {
            struct timespec tmo = { 8, 0 };
            errno = 0;
            long r = syscall(SYS_futex, (void *)&wa, 0u, 0u, &tmo,
                             0, 0);
            int e = errno;
            /* A restarted timed wait expires with ETIMEDOUT; never-restart
               returns -EINTR immediately upon handler sigreturn. */
            _exit(r < 0 && e == EINTR ? 0 : 1);
        }
        wait_child_blocked(fk);
        kill(fk, SIGUSR1);
        int fst = 0;
        check(waitpid(fk, &fst, 0) == fk && WIFEXITED(fst) &&
              WEXITSTATUS(fst) == 0,
              "SA_RESTART futex_wait EINTRs (never restarted)");

        // run-352 audit correction (host-verified): the restart
        // classes split INSIDE futex — an UNTIMED futex_wait is
        // -ERESTARTSYS (SA_RESTART replays it; the wait survives
        // the signal), while futex_waitv is -ERESTARTSYS too and
        // also replays. Only a TIMED futex_wait is never-restart.
        // A child can't be futex-woken across fork (private queues
        // are mm-keyed), so the restart proof is negative: EINTR'd
        // -> exit(3) ~400ms; restarted -> still blocked at ~900ms.
        fk = fork();
        if (fk == 0) {
            errno = 0;
            long r = syscall(SYS_futex, (void *)&wa, 0u, 0u,
                             NULL, 0, 0);
            _exit(r < 0 && errno == EINTR ? 3 : 4);
        }
        wait_child_blocked(fk);
        kill(fk, SIGUSR1);
        { struct timespec d2 = { 0, 300000000 }; nanosleep(&d2, NULL); }
        fst = 0;
        int still = (waitpid(fk, &fst, WNOHANG) == 0);
        if (still) { kill(fk, SIGKILL); waitpid(fk, &fst, 0); }
        check(still,
              "SA_RESTART untimed futex_wait restarts (blocks past signal)");

        fk = fork();
        if (fk == 0) {
            struct fwv wv =
                { .val = 0, .uaddr = (uint64_t)&wa,
                  .flags = FUTEX_32, .res = 0 };
            struct timespec pre2, at;
            clock_gettime(CLOCK_MONOTONIC, &pre2);
            at = pre2;
            at.tv_sec += 8;
            errno = 0;
            long r = syscall(SYS_futex_waitv, &wv, 1, 0, &at, 1);
            _exit(r < 0 && errno == EINTR ? 3 : 4);
        }
        wait_child_blocked(fk);
        kill(fk, SIGUSR1);
        { struct timespec d2 = { 0, 300000000 }; nanosleep(&d2, NULL); }
        fst = 0;
        still = (waitpid(fk, &fst, WNOHANG) == 0);
        if (still) { kill(fk, SIGKILL); waitpid(fk, &fst, 0); }
        check(still,
              "SA_RESTART futex_waitv restarts (blocks past signal)");

        // Without SA_RESTART the same interrupt is also EINTR —
        // the disposition doesn't change the outcome here.
        {
            struct sigaction dfl2 = {0};
            dfl2.sa_handler = on_usr1;
            dfl2.sa_flags = 0;
            sigaction(SIGUSR1, &dfl2, NULL);
        }
        fk = fork();
        if (fk == 0) {
            errno = 0;
            long r = syscall(SYS_futex, (void *)&wa, 0u, 0u, NULL,
                             0, 0);
            _exit(r < 0 && errno == EINTR ? 0 : 1);
        }
        wait_child_blocked(fk);
        kill(fk, SIGUSR1);
        fst = 0;
        check(waitpid(fk, &fst, 0) == fk && WIFEXITED(fst) &&
              WEXITSTATUS(fst) == 0,
              "futex_wait EINTR without SA_RESTART");
    }

    // ---- robust list (run-658): set/get + death wake ----
    {
        struct rb_head mh = { &mh, 0, 0 };
        void *got = (void *)1;
        size_t glen = 0;
        errno = 0;
        check(syscall(273, &mh, 8) < 0 && errno == EINVAL,
              "set_robust_list bad len EINVAL");
        check(syscall(273, &mh, sizeof(mh)) == 0,
              "set_robust_list registers");
        check(syscall(274, 0, &got, &glen) == 0
              && got == &mh && glen == sizeof(mh),
              "get_robust_list self head+len");
        errno = 0;
        check(syscall(274, 999999, &got, &glen) < 0 && errno == ESRCH,
              "get_robust_list bogus pid ESRCH");
        check(syscall(273, 0, sizeof(mh)) == 0,
              "set_robust_list NULL unregisters");

        /* Plain: owner dies holding, waiter wakes OWNER_DIED. */
        rb_mode = 1; rb_armed = 0; rb_go = 0; rb_done = 0;
        rb_ret_ok = 0; rb_word_seen = 0;
        long ot = clone(rb_owner, st1 + sizeof(st1),
                        CLONE_VM | CLONE_SIGHAND | CLONE_THREAD,
                        0, 0, 0, 0);
        check(ot > 0, "clone robust owner");
        for (int i = 0; i < 200 && rb_armed != 1; i++) usleep(10000);
        long wt = clone(rb_waiter, st2 + sizeof(st2),
                        CLONE_VM | CLONE_SIGHAND | CLONE_THREAD,
                        0, 0, 0, 0);
        check(wt > 0, "clone robust waiter");
        for (int i = 0; i < 200 && rb_armed != 2; i++) usleep(10000);
        usleep(100000); /* waiter parked in FUTEX_WAIT */
        rb_go = 1;      /* owner exits holding the lock */
        for (int i = 0; i < 3000 && !rb_done; i++) usleep(10000);
        check(rb_done && rb_ret_ok,
              "robust death wakes waiter OWNER_DIED");

        /* PI: owner dies holding LOCK_PI, waiter handed off
           as owner with OWNER_DIED preserved, unlocks to 0. */
        piw = 0;
        rb_mode = 2; rb_armed = 0; rb_go = 0; rb_done = 0;
        rb_ret_ok = 0; rb_word_seen = 0;
        ot = clone(rb_owner, st1 + sizeof(st1),
                   CLONE_VM | CLONE_SIGHAND | CLONE_THREAD,
                   0, 0, 0, 0);
        check(ot > 0, "clone robust PI owner");
        for (int i = 0; i < 200 && rb_armed != 1; i++) usleep(10000);
        wt = clone(rb_waiter, st2 + sizeof(st2),
                   CLONE_VM | CLONE_SIGHAND | CLONE_THREAD,
                   0, 0, 0, 0);
        check(wt > 0, "clone robust PI waiter");
        for (int i = 0; i < 200 && rb_armed != 2; i++) usleep(10000);
        usleep(100000); /* waiter parked in LOCK_PI */
        check((piw & 0x80000000u) != 0, "PI word gains WAITERS");
        rb_go = 1;
        for (int i = 0; i < 3000 && !rb_done; i++) usleep(10000);
        check(rb_done && rb_ret_ok && piw == 0,
              "robust PI death handoff OWNER_DIED");
        (void)ot; (void)wt;
    }

    // ---- PI futex (run-653): LOCK_PI/UNLOCK_PI/TRYLOCK_PI ----
    {
        #define F_LOCK_PI    6
        #define F_UNLOCK_PI  7
        #define F_TRYLOCK_PI 8
        #define F_LOCK_PI2   13
        #define F_PRIVATE    128
        #define F_WAITERS    0x80000000u
        #define F_OWNER_DIED 0x40000000u
        #define F_TID_MASK   0x3fffffffu
        long mytid = syscall(186 /* gettid */);
        piw = 0; piw2 = 0;
        check(syscall(SYS_futex, (void *)&piw, F_LOCK_PI | F_PRIVATE,
                      0, 0, 0, 0) == 0
              && (piw & F_TID_MASK) == (unsigned)mytid,
              "LOCK_PI acquire free, word=tid");
        errno = 0;
        check(syscall(SYS_futex, (void *)&piw, F_LOCK_PI, 0, 0, 0, 0)
              < 0 && errno == EDEADLK, "LOCK_PI self EDEADLK");
        errno = 0;
        check(syscall(SYS_futex, (void *)&piw, F_TRYLOCK_PI, 0, 0, 0, 0)
              < 0 && errno == EDEADLK, "TRYLOCK_PI self EDEADLK");
        check(syscall(SYS_futex, (void *)&piw, F_UNLOCK_PI | F_PRIVATE,
                      0, 0, 0, 0) == 0 && piw == 0,
              "UNLOCK_PI clears word");
        errno = 0;
        check(syscall(SYS_futex, (void *)&piw, F_UNLOCK_PI, 0, 0, 0, 0)
              < 0 && errno == EPERM, "UNLOCK_PI non-owner EPERM");
        piw = F_OWNER_DIED;
        check(syscall(SYS_futex, (void *)&piw, F_LOCK_PI2, 0, 0, 0, 0)
              == 0 && piw == (F_OWNER_DIED | (unsigned)mytid),
              "LOCK_PI2 owner-died takeover");
        check(syscall(SYS_futex, (void *)&piw, F_UNLOCK_PI, 0, 0, 0, 0)
              == 0 && piw == 0, "UNLOCK_PI after takeover");
        piw = 999999u; // bogus owner TID
        errno = 0;
        check(syscall(SYS_futex, (void *)&piw, F_LOCK_PI, 0, 0, 0, 0)
              < 0 && errno == ESRCH, "LOCK_PI bogus owner ESRCH");
        piw = 0;
        errno = 0;
        check(syscall(SYS_futex, (void *)1, F_LOCK_PI, 0, 0, 0, 0)
              < 0 && errno == EFAULT, "LOCK_PI bad uaddr EFAULT");

        // Contended handoff: main owns, thread blocks in
        // LOCK_PI, main unlocks, thread wakes as owner.
        // (Nested functions via file-scope helpers below are
        // not available; use the pi_* globals + clone args
        // encoded in pi_mode.)
        pi_mode = 1; pi_armed = 0; pi_done = 0; pi_ret_ok = 0;
        pi_tid_seen = 0;
        check(syscall(SYS_futex, (void *)&piw, F_LOCK_PI, 0, 0, 0, 0)
              == 0, "LOCK_PI main owns for handoff");
        long pt = clone(pi_thread, st1 + sizeof(st1),
                        CLONE_VM | CLONE_SIGHAND | CLONE_THREAD,
                        (void *)&piw, 0, 0, 0);
        check(pt > 0, "clone PI waiter");
        wait_armed(&pi_armed);
        check((piw & F_WAITERS) != 0, "contended word gains WAITERS");
        check(syscall(SYS_futex, (void *)&piw, F_UNLOCK_PI, 0, 0, 0, 0)
              == 0, "UNLOCK_PI handoff");
        for (int i = 0; i < 1500 && !pi_done; i++) usleep(20000);
        check(pi_done && pi_ret_ok && pi_tid_seen == pt && piw == 0,
              "waiter woke as owner, unlocked to 0");

        // Trylock contended -> EWOULDBLOCK; timed LOCK_PI2
        // -> ETIMEDOUT; LOCK_PI past realtime -> ETIMEDOUT.
        pi_mode = 2; pi_armed = 0; pi_done = 0; pi_ret_ok = 0;
        check(syscall(SYS_futex, (void *)&piw, F_LOCK_PI, 0, 0, 0, 0)
              == 0, "LOCK_PI main owns for trylock");
        pt = clone(pi_thread, st1 + sizeof(st1),
                   CLONE_VM | CLONE_SIGHAND | CLONE_THREAD,
                   (void *)&piw, 0, 0, 0);
        for (int i = 0; i < 1500 && !pi_done; i++) usleep(20000);
        check(pi_done && pi_ret_ok, "TRYLOCK_PI contended EWOULDBLOCK");
        pi_mode = 3; pi_armed = 0; pi_done = 0; pi_ret_ok = 0;
        pt = clone(pi_thread, st1 + sizeof(st1),
                   CLONE_VM | CLONE_SIGHAND | CLONE_THREAD,
                   (void *)&piw, 0, 0, 0);
        for (int i = 0; i < 1500 && !pi_done; i++) usleep(20000);
        check(pi_done && pi_ret_ok, "LOCK_PI2 abstime ETIMEDOUT");
        pi_mode = 4; pi_armed = 0; pi_done = 0; pi_ret_ok = 0;
        pt = clone(pi_thread, st1 + sizeof(st1),
                   CLONE_VM | CLONE_SIGHAND | CLONE_THREAD,
                   (void *)&piw, 0, 0, 0);
        for (int i = 0; i < 1500 && !pi_done; i++) usleep(20000);
        check(pi_done && pi_ret_ok, "LOCK_PI past realtime ETIMEDOUT");
        check(syscall(SYS_futex, (void *)&piw, F_UNLOCK_PI, 0, 0, 0, 0)
              == 0 && piw == 0, "UNLOCK_PI after timeouts");

        // Deadlock chain: main owns piw; thread owns piw2 and
        // blocks on piw; main locking piw2 must EDEADLK, not
        // hang. Then main unlocks piw and the thread finishes.
        pi_mode = 5; pi_armed = 0; pi_done = 0; pi_ret_ok = 0;
        check(syscall(SYS_futex, (void *)&piw, F_LOCK_PI, 0, 0, 0, 0)
              == 0, "LOCK_PI main owns chain head");
        pt = clone(pi_thread, st1 + sizeof(st1),
                   CLONE_VM | CLONE_SIGHAND | CLONE_THREAD,
                   (void *)&piw, 0, 0, 0);
        wait_armed(&pi_armed);
        errno = 0;
        check(syscall(SYS_futex, (void *)&piw2, F_LOCK_PI, 0, 0, 0, 0)
              < 0 && errno == EDEADLK, "chain LOCK_PI EDEADLK");
        check(syscall(SYS_futex, (void *)&piw, F_UNLOCK_PI, 0, 0, 0, 0)
              == 0, "UNLOCK_PI releases chain");
        for (int i = 0; i < 1500 && !pi_done; i++) usleep(20000);
        check(pi_done && pi_ret_ok && piw == 0 && piw2 == 0,
              "chain waiter completed, words clear");
        (void)pt;
    }

    // ---- membarrier(324) ----
    long sup = syscall(SYS_membarrier, MBR_QUERY, 0, 0);
    check(sup > 0 && (sup & MBR_GLOBAL) && (sup & MBR_PRVEXP),
          "membarrier QUERY bitmask");
    check(syscall(SYS_membarrier, MBR_GLOBAL, 0, 0) == 0,
          "membarrier GLOBAL noop");
    errno = 0;
    check(syscall(SYS_membarrier, MBR_GLOBAL, 1, 0) < 0
          && errno == EINVAL, "membarrier flags EINVAL");
    errno = 0;
    check(syscall(SYS_membarrier, 0x8000, 0, 0) < 0
          && errno == ENOSYS, "membarrier unknown cmd ENOSYS");

    printf("ft2test: %d failure(s)\n", fails);
    return fails;
}
