// dltest — SCHED_DEADLINE math at the syscall boundary (run-599):
// sched_setattr/getattr round-trip, __checkparam_dl validation,
// admission control (EBUSY), fork EAGAIN / reset-on-fork,
// CAP_SYS_NICE EPERM, affinity-span EPERM, legacy setscheduler
// rules. The task ends in SCHED_OTHER with no reservation held.
#define _GNU_SOURCE
#include <stdio.h>
#include <string.h>
#include <stdint.h>
#include <unistd.h>
#include <errno.h>
#include <sys/syscall.h>
#include <sys/wait.h>

static int fails;
#define check(c, msg) do { \
    if (c) printf("dltest: %-42s ok\n", msg); \
    else { printf("dltest: %-42s FAIL\n", msg); fails++; } \
} while (0)

#ifndef SYS_sched_setattr
#define SYS_sched_setattr    314
#define SYS_sched_getattr    315
#define SYS_sched_setscheduler 144
#define SYS_sched_getscheduler 145
#define SYS_sched_get_priority_max 146
#define SYS_sched_get_priority_min 147
#define SYS_sched_getaffinity 204
#define SYS_sched_setaffinity 203
#endif

#define SCHED_OTHER 0
#define SCHED_FIFO  1
#define SCHED_RR    2
#define SCHED_BATCH 3
#define SCHED_IDLE  5
#define SCHED_DEADLINE 6

#define SCHED_FLAG_RESET_ON_FORK 0x01
#define SCHED_FLAG_RECLAIM       0x02
#define SCHED_FLAG_DL_OVERRUN    0x04
#define SCHED_FLAG_KEEP_PARAMS   0x10

#define MS(x) ((uint64_t)(x) * 1000000ULL)

struct sched_attr {
    uint32_t size, policy;
    uint64_t flags;
    int32_t  nice;
    uint32_t priority;
    uint64_t runtime, deadline, period;
};

static void mk_attr(struct sched_attr *sa, uint32_t policy,
                    uint64_t flags, uint64_t rt, uint64_t dl,
                    uint64_t per)
{
    memset(sa, 0, sizeof *sa);
    sa->size = sizeof *sa;
    sa->policy = policy;
    sa->flags = flags;
    sa->runtime = rt;
    sa->deadline = dl;
    sa->period = per;
}

static long set_attr(struct sched_attr *sa)
{
    return syscall(SYS_sched_setattr, 0, sa, sizeof *sa, 0);
}

static long get_attr(struct sched_attr *sa)
{
    memset(sa, 0, sizeof *sa);
    return syscall(SYS_sched_getattr, 0, sa, sizeof *sa, 0);
}

static int set_other(void)
{
    struct sched_attr sa;
    mk_attr(&sa, SCHED_OTHER, 0, 0, 0, 0);
    return set_attr(&sa) == 0;
}

static int set_dl(uint64_t rt, uint64_t dl, uint64_t per, uint64_t flags)
{
    struct sched_attr sa;
    mk_attr(&sa, SCHED_DEADLINE, flags, rt, dl, per);
    return set_attr(&sa);
}

static int ncpus(void)
{
    unsigned long mask = 0;
    /* Kernel contract (like migtest/baltest): sched_getaffinity
       returns the written byte count on success, not 0. */
    if (syscall(SYS_sched_getaffinity, 0, sizeof mask, &mask) <= 0)
        return 1;
    return __builtin_popcountl(mask);
}

int main(void)
{
    printf("dltest: SCHED_DEADLINE syscall checks\n");
    struct sched_attr sa;
    int ncpu = ncpus();
    printf("dltest: online cpus=%d\n", ncpu);

    // ---- baseline: OTHER, getattr reports the stored params ----
    check(get_attr(&sa) == 0 && sa.policy == SCHED_OTHER
          && sa.size >= 48 && sa.priority == 0,
          "getattr baseline OTHER");
    check(syscall(SYS_sched_getscheduler, 0) == SCHED_OTHER,
          "getscheduler baseline OTHER");

    // ---- normal-class round trip through both APIs ----
    mk_attr(&sa, SCHED_BATCH, 0, 0, 0, 0);
    check(set_attr(&sa) == 0, "setattr BATCH accepted");
    check(get_attr(&sa) == 0 && sa.policy == SCHED_BATCH,
          "getattr reports BATCH");
    check(syscall(SYS_sched_getscheduler, 0) == SCHED_BATCH,
          "getscheduler reports BATCH");
    int prio = 0;
    check(syscall(SYS_sched_setscheduler, 0, SCHED_IDLE, &prio) == 0,
          "setscheduler IDLE accepted");
    check(syscall(SYS_sched_getscheduler, 0) == SCHED_IDLE,
          "getscheduler reports IDLE");
    check(syscall(SYS_sched_setscheduler, 0, SCHED_OTHER, &prio) == 0,
          "setscheduler OTHER accepted");
    check(syscall(SYS_sched_getscheduler, 0) == SCHED_OTHER,
          "getscheduler back to OTHER");

    // ---- setscheduler cannot set DEADLINE or FIFO ----
    check(syscall(SYS_sched_setscheduler, 0, SCHED_DEADLINE, &prio) < 0
          && errno == EINVAL, "setscheduler DEADLINE EINVAL");
    check(syscall(SYS_sched_setscheduler, 0, SCHED_FIFO, &prio) < 0
          && errno == EINVAL, "setscheduler FIFO prio 0 EINVAL");
    check(syscall(SYS_sched_setscheduler, 0, SCHED_RR, &prio) < 0
          && errno == EINVAL, "setscheduler RR prio 0 EINVAL");

    // ---- invalid DL triples: __checkparam_dl EINVALs ----
    struct { uint64_t rt, dl, per; const char *msg; } bad[] = {
        { 0, MS(10), MS(100), "DL runtime 0 EINVAL" },
        { 1023, 1024, 1024, "DL runtime 1023 EINVAL" },
        { 1, 1, 1, "DL runtime 1ns EINVAL" },
        { MS(10), 0, MS(100), "DL deadline 0 EINVAL" },
        { MS(10), MS(5), MS(100), "DL deadline<runtime EINVAL" },
        { MS(10), MS(20), MS(15), "DL period<deadline EINVAL" },
        { MS(10), 1ULL << 63, MS(100), "DL deadline MSB EINVAL" },
        { MS(10), MS(20), 1ULL << 63, "DL period MSB EINVAL" },
    };
    for (unsigned i = 0; i < sizeof bad / sizeof bad[0]; i++) {
        errno = 0;
        check(set_dl(bad[i].rt, bad[i].dl, bad[i].per, 0) < 0
              && errno == EINVAL, bad[i].msg);
    }
    check(get_attr(&sa) == 0 && sa.policy == SCHED_OTHER,
          "policy still OTHER after rejects");
    // DL flags outside the mask EINVAL; priority must be 0.
    mk_attr(&sa, SCHED_DEADLINE, SCHED_FLAG_KEEP_PARAMS,
            MS(10), MS(20), MS(100));
    errno = 0;
    check(set_attr(&sa) < 0 && errno == EINVAL,
          "DL KEEP_PARAMS flag EINVAL");
    mk_attr(&sa, SCHED_DEADLINE, 0, MS(10), MS(20), MS(100));
    sa.priority = 1;
    errno = 0;
    check(set_attr(&sa) < 0 && errno == EINVAL,
          "DL priority 1 EINVAL");
    // E2BIG: nonzero bytes past offset 48.
    {
        unsigned char buf[56];
        memset(buf, 0, sizeof buf);
        struct sched_attr *b = (struct sched_attr *)buf;
        b->size = 48;
        b->policy = SCHED_OTHER;
        buf[50] = 1;
        errno = 0;
        check(syscall(SYS_sched_setattr, 0, b, 56, 0) < 0
              && errno == E2BIG, "setattr tail nonzero E2BIG");
    }

    // ---- valid DL: round trip, boundary, normalization ----
    check(set_dl(MS(10), MS(20), MS(100), 0) == 0, "DL 10/20/100 admitted");
    check(get_attr(&sa) == 0 && sa.policy == SCHED_DEADLINE
          && sa.runtime == MS(10) && sa.deadline == MS(20)
          && sa.period == MS(100) && sa.flags == 0,
          "getattr reports DL triple");
    check(syscall(SYS_sched_getscheduler, 0) == SCHED_DEADLINE,
          "getscheduler reports DEADLINE");
    check(syscall(SYS_sched_get_priority_max, SCHED_DEADLINE) == 0
          && syscall(SYS_sched_get_priority_min, SCHED_DEADLINE) == 0,
          "DL prio bounds are 0");
    check(set_other(), "leave DL to OTHER");
    // Minimum runtime (2^10 ns) is accepted.
    check(set_dl(1024, 2048, 4096, 0) == 0, "DL min runtime 1024ns");
    check(set_other(), "leave DL after min runtime");
    // Period 0 means implicit: getattr reports period == deadline.
    check(set_dl(MS(5), MS(10), 0, 0) == 0, "DL period 0 admitted");
    check(get_attr(&sa) == 0 && sa.period == MS(10)
          && sa.deadline == MS(10), "period 0 stored as deadline");
    check(set_other(), "leave DL after implicit period");
    // 100% bandwidth: EBUSY on 1 cpu (cap 95%), admitted otherwise.
    errno = 0;
    long r100 = set_dl(MS(1), MS(1), MS(1), 0);
    if (ncpu == 1)
        check(r100 < 0 && errno == EBUSY, "DL 100% EBUSY on 1 cpu");
    else
        check(r100 == 0, "DL 100% admitted on multi cpu");
    check(set_other(), "leave DL after 100% probe");
    // Flags round trip.
    check(set_dl(MS(10), MS(20), MS(100),
                 SCHED_FLAG_RESET_ON_FORK | SCHED_FLAG_RECLAIM
                 | SCHED_FLAG_DL_OVERRUN) == 0,
          "DL flags accepted");
    check(get_attr(&sa) == 0
          && sa.flags == (SCHED_FLAG_RESET_ON_FORK | SCHED_FLAG_RECLAIM
                          | SCHED_FLAG_DL_OVERRUN),
          "getattr reports DL flags");
    check(set_other(), "leave DL after flags");

    // ---- admission: 40% children until EBUSY ----
    // Cap is ncpu * 95%; each child takes 40% (40ms/100ms).
    // Children hold their reservation on a release gate (a second
    // pipe), NOT on a fixed sleep: under TCG load the fork/read
    // loop itself takes ~7s, so a sleep(2) lets the first children
    // exit and release bandwidth before the parent checks the
    // ledger (gate3: admitted 8 of 9, parent EBUSY failed). The
    // parent closes the gate only after the ledger-full checks.
    int expected = (ncpu * 95) / 40;
    int pfd[2], rfd[2];
    check(pipe(pfd) == 0, "admission pipe minted");
    check(pipe(rfd) == 0, "release pipe minted");
    int admitted = 0, done = 0;
    for (int i = 0; i <= expected; i++) {
        pid_t c = fork();
        if (c == 0) {
            // Child: try to admit 40%, report, then block on the
            // release gate until the parent closes it.
            close(pfd[0]);
            close(rfd[1]);
            long r = set_dl(MS(40), MS(100), MS(100), 0);
            if (r == 0) {
                char b = 'A';
                if (write(pfd[1], &b, 1) != 1) _exit(3);
                char g;
                if (read(rfd[0], &g, 1) < 0) _exit(3);
                _exit(0);
            }
            char b = (errno == EBUSY) ? 'B' : 'E';
            if (write(pfd[1], &b, 1) != 1) _exit(3);
            _exit(b == 'B' ? 0 : 1);
        }
        char b = 0;
        if (read(pfd[0], &b, 1) != 1) {
            printf("dltest: admission pipe short read\n");
            fails++;
            break;
        }
        if (b == 'A') { admitted++; continue; }
        if (b == 'B') { done = 1; break; }
        printf("dltest: child admission error byte %c\n", b);
        fails++;
        break;
    }
    check(done && admitted == expected,
          "admission fills cap then EBUSY");
    // The ledger is full: the parent cannot admit either.
    errno = 0;
    check(set_dl(MS(40), MS(100), MS(100), 0) < 0 && errno == EBUSY,
          "parent EBUSY while ledger full");
    // Release the gate: admitted children exit, freeing bandwidth.
    close(rfd[0]);
    close(rfd[1]);
    // Wait out the children: their exit releases the bandwidth.
    while (waitpid(-1, NULL, 0) > 0) { }
    check(set_dl(MS(40), MS(100), MS(100), 0) == 0,
          "admit succeeds after children exit");
    check(set_other(), "leave DL after admission");

    // ---- fork from a DL task: EAGAIN, reset-on-fork child OTHER ----
    check(set_dl(MS(10), MS(20), MS(100), 0) == 0,
          "DL set for fork test");
    errno = 0;
    check(fork() < 0 && errno == EAGAIN, "fork from DL EAGAIN");
    check(set_dl(MS(10), MS(20), MS(100), SCHED_FLAG_RESET_ON_FORK) == 0,
          "DL+RESET_ON_FORK set");
    pid_t fc = fork();
    if (fc == 0) {
        // Child: must be OTHER with no flags.
        struct sched_attr csa;
        if (get_attr(&csa) != 0 || csa.policy != SCHED_OTHER
            || csa.flags != 0)
            _exit(1);
        _exit(0);
    }
    int st = 0;
    check(fc > 0 && waitpid(fc, &st, 0) == fc
          && WIFEXITED(st) && WEXITSTATUS(st) == 0,
          "reset-on-fork child is OTHER");
    check(set_other(), "leave DL after fork test");

    // ---- non-root cannot set DL: CAP_SYS_NICE EPERM ----
    pid_t uc = fork();
    if (uc == 0) {
        if (setuid(1000) != 0 || getuid() != 1000) _exit(3);
        errno = 0;
        if (set_dl(MS(10), MS(20), MS(100), 0) == 0
            || errno != EPERM)
            _exit(1);
        _exit(0);
    }
    check(uc > 0 && waitpid(uc, &st, 0) == uc
          && WIFEXITED(st) && WEXITSTATUS(st) == 0,
          "non-root DL setattr EPERM");

    // ---- affinity-span: a narrowed task cannot become DL ----
    if (ncpu > 1) {
        unsigned long full = 0, one = 1;
        check(syscall(SYS_sched_getaffinity, 0, sizeof full, &full) > 0,
              "save full affinity mask");
        check(syscall(SYS_sched_setaffinity, 0, sizeof one, &one) == 0,
              "narrow affinity to cpu 0");
        errno = 0;
        check(set_dl(MS(10), MS(20), MS(100), 0) < 0 && errno == EPERM,
              "narrowed DL setattr EPERM");
        check(syscall(SYS_sched_setaffinity, 0, sizeof full, &full) == 0,
              "restore full affinity mask");
        check(set_dl(MS(10), MS(20), MS(100), 0) == 0,
              "DL admitted after affinity restore");
        check(set_other(), "leave DL after affinity test");
    } else {
        printf("dltest: affinity-span test skipped (1 cpu)\n");
    }

    check(get_attr(&sa) == 0 && sa.policy == SCHED_OTHER,
          "final policy OTHER, ledger clean");
    printf("dltest: %d failures\n", fails);
    return fails;
}
