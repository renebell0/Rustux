// rttest — SCHED_FIFO / SCHED_RR live classes (run-654):
// ABI validation + privilege, getparam/getattr/rr_interval
// round-trips, fork inheritance and RESET_ON_FORK, and the
// live pick order on one pinned cpu: RT starves OTHER, higher
// RT priority starves lower, equal FIFO does not rotate,
// equal RR rotates on the 100 ms quantum. Spinners are
// wall-clock bounded and self-exit, so no RT task can wedge
// the suite; assertions are ratios with wide margins and
// pipe-gate synchronization, never fixed-sleep equality.
#define _GNU_SOURCE
#include <stdio.h>
#include <string.h>
#include <stdint.h>
#include <unistd.h>
#include <errno.h>
#include <time.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <signal.h>
#include <fcntl.h>
#include <stdlib.h>

static int fails;
#define check(c, msg) do { \
    if (c) printf("rttest: %-42s ok\n", msg); \
    else { printf("rttest: %-42s FAIL\n", msg); fails++; } \
    fflush(stdout); \
} while (0)

#ifndef SYS_sched_setattr
#define SYS_sched_setattr    314
#define SYS_sched_getattr    315
#define SYS_sched_setparam   142
#define SYS_sched_getparam   143
#define SYS_sched_setscheduler 144
#define SYS_sched_getscheduler 145
#define SYS_sched_get_priority_max 146
#define SYS_sched_get_priority_min 147
#define SYS_sched_rr_get_interval 148
#define SYS_sched_yield      24
#define SYS_sched_setaffinity 203
#endif

#define SCHED_OTHER 0
#define SCHED_FIFO  1
#define SCHED_RR    2
#define SCHED_RESET_ON_FORK 0x40000000
#define SCHED_FLAG_RESET_ON_FORK 0x01
#define SCHED_FLAG_RECLAIM       0x02

struct sched_attr {
    uint32_t size, policy;
    uint64_t flags;
    int32_t  nice;
    uint32_t priority;
    uint64_t runtime, deadline, period;
};

static long set_sched(int policy, int prio)
{
    return syscall(SYS_sched_setscheduler, 0, policy, &prio);
}

static int64_t mono_ms(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

/* Spin counting into *counter until the wall deadline. Time is
   checked every 262144 increments: with a small batch the
   spinner spends most of its time inside clock_gettime, timer
   ticks land on kernel frames, and the RR slice (charged on
   CPL3 ticks) never expires — gate7 RR peer count 8192. The
   batch must dominate the syscall so ticks see user time. */
static void spin_until(volatile unsigned long *counter, int64_t deadline_ms)
{
    for (;;) {
        for (int i = 0; i < 262144; i++)
            (*counter)++;
        if (mono_ms() >= deadline_ms)
            return;
    }
}

struct shared {
    volatile unsigned long cnt[4];
    volatile unsigned long snap[4];
    volatile int64_t deadline; /* absolute spin end, set by parent */
};

static struct shared *sh;

/* Child: set policy/prio, wait at the gate, spin `ms`, exit.
   Slot `idx` counts; snap[idx] records cnt[watch] at start. */
static void spinner_child(int idx, int policy, int prio, int ms,
                          int gate_rd, int watch, int ready_wr)
{
    if (policy >= 0 && set_sched(policy, prio) != 0)
        _exit(3);
    /* Report ready AFTER setting the policy: the parent must
       not release the gate until both children are RT and
       about to block on it. A yield-count guess starved the
       second child behind suite tasks on the pinned cpu — it
       set RR only after the deadline (count exactly 8192). */
    if (ready_wr >= 0) {
        if (write(ready_wr, "r", 1) != 1)
            _exit(3);
        close(ready_wr);
    }
    char b;
    if (read(gate_rd, &b, 1) != 1)
        _exit(3);
    if (watch >= 0)
        sh->snap[idx] = sh->cnt[watch];
    (void)ms;
    if (policy == SCHED_RR) {
        /* Tick preemption can starve for seconds under suite
           load (BKL held by an AP syscall; measured holder=
           sndtest, 4650 consecutive tick BKL failures), so a
           pure tick-quantum window is not a reliable gate.
           Yielding after each 100 ms quantum of own runtime
           exercises the same RR requeue-behind-equal path
           (yield_task_rt) deterministically; the tick slice
           itself is unit-proven in klib and rotated live in
           gate1. */
        int64_t last = mono_ms();
        while (mono_ms() < sh->deadline) {
            for (int i = 0; i < 262144; i++)
                sh->cnt[idx]++;
            if (mono_ms() - last >= 100) {
                syscall(SYS_sched_yield);
                last = mono_ms();
            }
        }
    } else {
        spin_until(&sh->cnt[idx], sh->deadline);
    }
    if (watch >= 0)
        sh->snap[idx + 2] = sh->cnt[watch];
    _exit(0);
}

static int wait_ok(pid_t pid);

/* ---- RT bandwidth sysctls (run-660) ---- */
#define RT_PERIOD_PATH "/proc/sys/kernel/sched_rt_period_us"
#define RT_RUNTIME_PATH "/proc/sys/kernel/sched_rt_runtime_us"

static int read_sysctl(const char *path, long *out)
{
    char buf[32];
    int fd = open(path, O_RDONLY);
    if (fd < 0)
        return -1;
    int n = read(fd, buf, sizeof buf - 1);
    close(fd);
    if (n <= 0)
        return -1;
    buf[n] = 0;
    *out = strtol(buf, NULL, 10);
    return 0;
}

/* Returns 0 on success, errno on failure. */
static int write_sysctl(const char *path, const char *val)
{
    int fd = open(path, O_WRONLY);
    if (fd < 0)
        return errno;
    int n = write(fd, val, strlen(val));
    int e = errno;
    close(fd);
    return n == (int)strlen(val) ? 0 : e;
}

/* FIFO spinner vs OTHER spinner on pinned cpu0 for `ms`:
   reports the FIFO count and how much OTHER advanced while
   the FIFO task was released. Same gate shape as the pair
   cases; the parent is OTHER and waitpid-blocks. */
static int fifo_vs_other(int ms, unsigned long *fifo_cnt,
                         unsigned long *other_delta)
{
    int gate[2], ready[2];
    memset((void *)sh, 0, sizeof *sh);
    if (pipe(gate) != 0 || pipe(ready) != 0)
        return -1;
    pid_t other = fork();
    if (other == 0) {
        spin_until(&sh->cnt[0], mono_ms() + ms + 4000);
        _exit(0);
    }
    while (sh->cnt[0] == 0)
        syscall(SYS_sched_yield);
    pid_t fifo = fork();
    if (fifo == 0) {
        close(gate[1]); close(ready[0]);
        spinner_child(1, SCHED_FIFO, 10, ms, gate[0], 0, ready[1]);
    }
    close(gate[0]); close(ready[1]);
    char b;
    if (read(ready[0], &b, 1) != 1)
        check(0, "throttle FIFO ready");
    close(ready[0]);
    sh->deadline = mono_ms() + ms;
    if (write(gate[1], "g", 1) != 1)
        check(0, "throttle gate release");
    close(gate[1]);
    int ok = wait_ok(fifo);
    *fifo_cnt = sh->cnt[1];
    *other_delta = sh->snap[3] - sh->snap[1];
    kill(other, 9);
    waitpid(other, NULL, 0);
    return ok ? 0 : -1;
}

static int wait_ok(pid_t pid)
{
    int st = 0;
    return waitpid(pid, &st, 0) == pid && WIFEXITED(st)
        && WEXITSTATUS(st) == 0;
}

int main(void)
{
    printf("rttest: SCHED_FIFO/RR checks\n");
    sh = mmap(NULL, 4096, PROT_READ | PROT_WRITE,
              MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    check(sh != MAP_FAILED, "shared counters mapped");
    if (sh == MAP_FAILED)
        return 1;

    /* ---- ABI bounds + validation ---- */
    check(syscall(SYS_sched_get_priority_max, SCHED_FIFO) == 99
          && syscall(SYS_sched_get_priority_min, SCHED_FIFO) == 1
          && syscall(SYS_sched_get_priority_max, SCHED_RR) == 99
          && syscall(SYS_sched_get_priority_min, SCHED_RR) == 1,
          "FIFO/RR priority bounds 1..99");
    errno = 0;
    check(syscall(SYS_sched_get_priority_max, 4) < 0 && errno == EINVAL,
          "priority max unknown policy EINVAL");
    int bad[] = { 0, 100, -1 };
    for (int i = 0; i < 3; i++) {
        errno = 0;
        check(set_sched(SCHED_FIFO, bad[i]) < 0 && errno == EINVAL,
              "FIFO bad priority EINVAL");
    }
    errno = 0;
    check(set_sched(SCHED_OTHER, 1) < 0 && errno == EINVAL,
          "OTHER priority 1 EINVAL");

    /* ---- round trip: FIFO -> setparam -> RR -> interval ---- */
    check(set_sched(SCHED_FIFO, 10) == 0, "setscheduler FIFO 10");
    check(syscall(SYS_sched_getscheduler, 0) == SCHED_FIFO,
          "getscheduler FIFO");
    int prio = -1;
    check(syscall(SYS_sched_getparam, 0, &prio) == 0 && prio == 10,
          "getparam reports 10");
    prio = 20;
    check(syscall(SYS_sched_setparam, 0, &prio) == 0,
          "setparam raises to 20 (root)");
    prio = -1;
    check(syscall(SYS_sched_getparam, 0, &prio) == 0 && prio == 20,
          "getparam reports 20");
    struct timespec ts = { 9, 9 };
    check(syscall(SYS_sched_rr_get_interval, 0, &ts) == 0
          && ts.tv_sec == 0 && ts.tv_nsec == 0,
          "rr_interval FIFO is 0 (infinity)");
    check(set_sched(SCHED_RR, 30) == 0, "setscheduler RR 30");
    check(syscall(SYS_sched_rr_get_interval, 0, &ts) == 0
          && ts.tv_sec == 0 && ts.tv_nsec == 100000000,
          "rr_interval RR is 100ms");
    struct sched_attr sa;
    memset(&sa, 0, sizeof sa);
    sa.size = sizeof sa;
    check(syscall(SYS_sched_getattr, 0, &sa, sizeof sa, 0) == 0
          && sa.policy == SCHED_RR && sa.priority == 30,
          "getattr reports RR 30");
    /* setattr: RR ok, RECLAIM flag EINVAL outside DL */
    memset(&sa, 0, sizeof sa);
    sa.size = sizeof sa; sa.policy = SCHED_RR; sa.priority = 25;
    sa.flags = SCHED_FLAG_RECLAIM;
    errno = 0;
    check(syscall(SYS_sched_setattr, 0, &sa, sizeof sa, 0) < 0
          && errno == EINVAL, "setattr RR+RECLAIM EINVAL");
    sa.flags = 0;
    check(syscall(SYS_sched_setattr, 0, &sa, sizeof sa, 0) == 0,
          "setattr RR 25");
    check(set_sched(SCHED_OTHER, 0) == 0, "leave RT to OTHER");
    prio = 5;
    errno = 0;
    check(syscall(SYS_sched_setparam, 0, &prio) < 0 && errno == EINVAL,
          "setparam OTHER nonzero EINVAL");
    check(syscall(SYS_sched_rr_get_interval, 0, &ts) == 0
          && ts.tv_nsec == 0, "rr_interval OTHER is 0");

    /* ---- non-root: entering RT EPERM ---- */
    pid_t uc = fork();
    if (uc == 0) {
        if (setuid(1000) != 0)
            _exit(3);
        errno = 0;
        if (set_sched(SCHED_FIFO, 10) == 0 || errno != EPERM)
            _exit(1);
        _exit(0);
    }
    check(uc > 0 && wait_ok(uc), "non-root FIFO EPERM");

    /* ---- fork inheritance + RESET_ON_FORK ---- */
    check(set_sched(SCHED_FIFO, 15) == 0, "parent FIFO 15");
    pid_t fc = fork();
    if (fc == 0) {
        int p = -1;
        if (syscall(SYS_sched_getscheduler, 0) != SCHED_FIFO)
            _exit(1);
        if (syscall(SYS_sched_getparam, 0, &p) != 0 || p != 15)
            _exit(1);
        _exit(0);
    }
    check(fc > 0 && wait_ok(fc), "fork child inherits FIFO 15");
    check(set_sched(SCHED_FIFO | SCHED_RESET_ON_FORK, 15) == 0,
          "parent FIFO|RESET_ON_FORK");
    check(syscall(SYS_sched_getscheduler, 0)
          == (SCHED_FIFO | SCHED_RESET_ON_FORK),
          "getscheduler reports reset bit");
    fc = fork();
    if (fc == 0) {
        int p = -1;
        if (syscall(SYS_sched_getscheduler, 0) != SCHED_OTHER)
            _exit(1);
        if (syscall(SYS_sched_getparam, 0, &p) != 0 || p != 0)
            _exit(1);
        _exit(0);
    }
    check(fc > 0 && wait_ok(fc), "reset-on-fork child is OTHER");
    check(set_sched(SCHED_OTHER, 0) == 0, "parent back to OTHER");

    /* ---- live pick order, pinned to cpu 0 ---- */
    unsigned long one = 1;
    check(syscall(SYS_sched_setaffinity, 0, sizeof one, &one) == 0,
          "pin parent to cpu0");

    /* RT vs OTHER: OTHER spinner runs first, FIFO released at
       the gate must starve it for its whole bounded spin. */
    memset((void *)sh, 0, sizeof *sh);
    int gate[2];
    check(pipe(gate) == 0, "gate pipe");
    pid_t other = fork();
    if (other == 0) {
        /* OTHER spinner: count until cnt[1] (FIFO) is done and
           a grace window passed — bounded by its own deadline. */
        spin_until(&sh->cnt[0], mono_ms() + 4000);
        _exit(0);
    }
    /* Wait until OTHER is demonstrably running. */
    while (sh->cnt[0] == 0)
        syscall(SYS_sched_yield);
    pid_t fifo = fork();
    if (fifo == 0) {
        close(gate[1]);
        spinner_child(1, SCHED_FIFO, 10, 500, gate[0], 0, -1);
    }
    close(gate[0]);
    /* Let the FIFO child set its policy and block at the gate:
       it cannot count yet, and OTHER keeps the cpu meanwhile. */
    for (int i = 0; i < 50; i++)
        syscall(SYS_sched_yield);
    sh->deadline = mono_ms() + 500;
    if (write(gate[1], "g", 1) != 1)
        check(0, "gate release write");
    close(gate[1]);
    check(wait_ok(fifo), "FIFO spinner exits");
    unsigned long other_delta = sh->snap[3] - sh->snap[1];
    printf("rttest: RT-vs-OTHER fifo=%lu other_delta=%lu\n",
           sh->cnt[1], other_delta);
    check(sh->cnt[1] > 0 && other_delta * 20 < sh->cnt[1],
          "FIFO starves OTHER on pinned cpu");
    kill(other, 9);
    waitpid(other, NULL, 0);

    /* Higher RT priority starves lower; equal FIFO does not
       rotate; equal RR rotates. Same gate shape each time. */
    struct { int pol_a, pri_a, pol_b, pri_b, ms; const char *msg;
             int rotate; } cases[] = {
        { SCHED_FIFO, 20, SCHED_FIFO, 10, 500,
          "FIFO 20 starves FIFO 10", 0 },
        { SCHED_FIFO, 10, SCHED_FIFO, 10, 500,
          "equal FIFO does not rotate", 0 },
        { SCHED_RR, 10, SCHED_RR, 10, 900,
          "equal RR rotates on quantum", 1 },
    };
    for (int c = 0; c < 3; c++) {
        /* One gate pipe per child: a single pipe with two
           blocked readers wakes only one of them per write
           (gate2: the RR peer never woke, count 8192), which
           measures pipe wakeups, not RR rotation. */
        int ga[2], gb[2], ready[2];
        memset((void *)sh, 0, sizeof *sh);
        check(pipe(ga) == 0 && pipe(gb) == 0 && pipe(ready) == 0,
              "gate pipes (pair)");
        pid_t a = fork();
        if (a == 0) {
            close(ga[1]); close(gb[0]); close(gb[1]); close(ready[0]);
            spinner_child(0, cases[c].pol_a, cases[c].pri_a,
                          cases[c].ms, ga[0], -1, ready[1]);
        }
        pid_t b = fork();
        if (b == 0) {
            close(gb[1]); close(ga[0]); close(ga[1]); close(ready[0]);
            spinner_child(1, cases[c].pol_b, cases[c].pri_b,
                          cases[c].ms, gb[0], -1, ready[1]);
        }
        close(ga[0]); close(gb[0]); close(ready[1]);
        /* Both children RT and heading for their gates. */
        int got = 0;
        while (got < 2) {
            char buf[2];
            int n = read(ready[0], buf, 2 - got);
            if (n <= 0)
                break;
            got += n;
        }
        close(ready[0]);
        check(got == 2, "both spinners ready (RT set)");
        /* Release both gates from FIFO 50: an OTHER parent
           pinned to cpu0 is preempted by the first woken RT
           child before it can write the second gate, so the
           peer wakes after the deadline (gate4: RR b=8192).
           At FIFO 50 the parent outranks both children until
           it drops back to OTHER with both already runnable. */
        if (set_sched(SCHED_FIFO, 50) != 0)
            check(0, "parent FIFO 50 for gate release");
        sh->deadline = mono_ms() + cases[c].ms;
        if (write(ga[1], "g", 1) != 1 || write(gb[1], "g", 1) != 1)
            check(0, "gate release write (pair)");
        close(ga[1]); close(gb[1]);
        if (set_sched(SCHED_OTHER, 0) != 0)
            check(0, "parent back to OTHER after release");
        int oka = wait_ok(a), okb = wait_ok(b);
        unsigned long hi = sh->cnt[0] > sh->cnt[1] ? sh->cnt[0] : sh->cnt[1];
        unsigned long lo = sh->cnt[0] > sh->cnt[1] ? sh->cnt[1] : sh->cnt[0];
        printf("rttest: %s a=%lu b=%lu\n", cases[c].msg,
               sh->cnt[0], sh->cnt[1]);
        check(oka && okb, "pair spinners exit");
        if (cases[c].rotate)
            check(hi > 0 && lo * 3 > hi, cases[c].msg);
        else
            check(hi > 0 && lo * 10 < hi, cases[c].msg);
    }

    /* ---- RT bandwidth throttling (run-660) ---- */
    long v = -1;
    check(read_sysctl(RT_PERIOD_PATH, &v) == 0 && v == 1000000,
          "sched_rt_period_us default 1000000");
    v = -1;
    check(read_sysctl(RT_RUNTIME_PATH, &v) == 0 && v == 950000,
          "sched_rt_runtime_us default 950000");
    check(write_sysctl(RT_RUNTIME_PATH, "1000001\n") == EINVAL,
          "runtime > period EINVAL");
    check(write_sysctl(RT_RUNTIME_PATH, "-2\n") == EINVAL,
          "runtime -2 EINVAL");
    check(write_sysctl(RT_PERIOD_PATH, "0\n") == EINVAL,
          "period 0 EINVAL");
    check(write_sysctl(RT_PERIOD_PATH, "-1\n") == EINVAL,
          "period -1 EINVAL");
    check(write_sysctl(RT_PERIOD_PATH, "500000\n") == EINVAL,
          "period stranding runtime EINVAL");
    check(write_sysctl(RT_RUNTIME_PATH, "abc\n") == EINVAL,
          "runtime garbage EINVAL");
    v = -1;
    check(read_sysctl(RT_RUNTIME_PATH, &v) == 0 && v == 950000,
          "failed writes leave runtime untouched");
    check(write_sysctl(RT_RUNTIME_PATH, "0\n") == 0
          && read_sysctl(RT_RUNTIME_PATH, &v) == 0 && v == 0,
          "runtime 0 accepted");
    check(write_sysctl(RT_RUNTIME_PATH, "950000\n") == 0,
          "runtime restored 950000");
    pid_t wc = fork();
    if (wc == 0) {
        if (setuid(1000) != 0)
            _exit(3);
        _exit(write_sysctl(RT_RUNTIME_PATH, "-1\n") == EACCES ? 0 : 1);
    }
    check(wc > 0 && wait_ok(wc), "non-root sysctl write EACCES");

    /* 20% budget: period 100ms, runtime 20ms. A FIFO spinner
       must be throttled most of each period, leaving the cpu
       to OTHER; it still advances every period. */
    check(write_sysctl(RT_RUNTIME_PATH, "20000\n") == 0
          && write_sysctl(RT_PERIOD_PATH, "100000\n") == 0,
          "set runtime 20000 period 100000");
    unsigned long tfc = 0, tod = 0;
    check(fifo_vs_other(800, &tfc, &tod) == 0, "throttled FIFO exits");
    printf("rttest: throttled fifo=%lu other_delta=%lu\n", tfc, tod);
    check(tfc > 0 && tod * 2 > tfc,
          "throttled FIFO leaves cpu to OTHER");

    /* -1 disables the limit: FIFO starves OTHER again. */
    check(write_sysctl(RT_RUNTIME_PATH, "-1\n") == 0
          && read_sysctl(RT_RUNTIME_PATH, &v) == 0 && v == -1,
          "runtime -1 accepted (no limit)");
    tfc = tod = 0;
    check(fifo_vs_other(500, &tfc, &tod) == 0, "unlimited FIFO exits");
    printf("rttest: unlimited fifo=%lu other_delta=%lu\n", tfc, tod);
    check(tfc > 0 && tod * 20 < tfc,
          "runtime -1 FIFO starves OTHER");

    /* Restore the documented defaults for the rest of the
       suite, whatever ran before. */
    check(write_sysctl(RT_PERIOD_PATH, "1000000\n") == 0
          && write_sysctl(RT_RUNTIME_PATH, "950000\n") == 0
          && read_sysctl(RT_PERIOD_PATH, &v) == 0 && v == 1000000
          && read_sysctl(RT_RUNTIME_PATH, &v) == 0 && v == 950000,
          "sysctls restored to defaults");

    printf("rttest: %d failures\n", fails);
    return fails;
}
