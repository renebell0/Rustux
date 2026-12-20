// dltest — SCHED_DEADLINE at the syscall boundary (run-599) and
// live in the scheduler (sched-deadline-live): sched_setattr/
// getattr round-trip, __checkparam_dl validation, admission
// control (EBUSY), fork EAGAIN / reset-on-fork, CAP_SYS_NICE
// EPERM, affinity-span EPERM, legacy setscheduler rules, then
// the live class: EDF completion order, throttle vs an OTHER
// spinner, constrained-wakeup throttle, DL_OVERRUN SIGXCPU and
// sched_yield-to-next-period. Synchronization is by pipes and
// shared counters, never fixed sleeps alone: every timed window
// is a ratio/set assertion with wide margins (TCG load varies).
// The task ends in SCHED_OTHER with no reservation held.
#define _GNU_SOURCE
#include <stdio.h>
#include <string.h>
#include <stdint.h>
#include <unistd.h>
#include <errno.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <signal.h>
#include <time.h>
#include <sys/mman.h>
#include <sys/resource.h>
#include <sched.h>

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

/* Local ABI copy, deliberately not named struct sched_attr:
   newer glibc <sched.h> already defines that via
   <linux/sched/types.h>, and redefining it is a hard error
   there (fork CI boot failure). Layout is the fixed 48-byte
   sched_setattr/getattr ABI this test exercises. */
struct dl_sched_attr {
    uint32_t size, policy;
    uint64_t flags;
    int32_t  nice;
    uint32_t priority;
    uint64_t runtime, deadline, period;
};

static void mk_attr(struct dl_sched_attr *sa, uint32_t policy,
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

static long set_attr(struct dl_sched_attr *sa)
{
    return syscall(SYS_sched_setattr, 0, sa, sizeof *sa, 0);
}

static long get_attr(struct dl_sched_attr *sa)
{
    memset(sa, 0, sizeof *sa);
    return syscall(SYS_sched_getattr, 0, sa, sizeof *sa, 0);
}

static int set_other(void)
{
    struct dl_sched_attr sa;
    mk_attr(&sa, SCHED_OTHER, 0, 0, 0, 0);
    return set_attr(&sa) == 0;
}

static int set_dl(uint64_t rt, uint64_t dl, uint64_t per, uint64_t flags)
{
    struct dl_sched_attr sa;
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

static uint64_t mono_ms(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000 + (uint64_t)ts.tv_nsec / 1000000;
}

static uint64_t cpu_ms(void)
{
    struct rusage ru;
    getrusage(RUSAGE_SELF, &ru);
    return (uint64_t)(ru.ru_utime.tv_sec + ru.ru_stime.tv_sec) * 1000
        + (uint64_t)(ru.ru_utime.tv_usec + ru.ru_stime.tv_usec) / 1000;
}

static void sleep_ms(int ms)
{
    struct timespec ts = { ms / 1000, (long)(ms % 1000) * 1000000L };
    while (nanosleep(&ts, &ts) != 0 && errno == EINTR) { }
}

static volatile sig_atomic_t xcpu_seen;
static void on_xcpu(int sig) { (void)sig; xcpu_seen = 1; }

/* PI boosting section (run-653) threads. Thread exits use
   syscall(60): glibc _exit is exit_group(231) and zaps the
   whole thread group (dltest died silently at pi_stop).
   Owner + spinners pin
   to cpu0; the donor keeps the full mask (DL admission rule),
   admits 50/100/100, then blocks in LOCK_PI on pi_word. */
volatile unsigned int pi_word;
volatile uint64_t pi_owner_ctr, pi_spin_ctr;
volatile int pi_locked, pi_release, pi_stop;
volatile int pi_donor_done, pi_donor_ok;
volatile int pi_owner_done, pi_spin_done;
static void pi_pin_cpu0(void) {
    unsigned long m = 1;
    syscall(SYS_sched_setaffinity, 0, sizeof m, &m);
}
int pi_owner_fn(void *x) {
    (void)x;
    pi_pin_cpu0();
    if (syscall(202, (void *)&pi_word, 6, 0, 0, 0, 0) != 0)
        syscall(60, 1);
    pi_locked = 1;
    while (!pi_release) {
        pi_owner_ctr++;
        if ((pi_owner_ctr & 0xffff) == 0)
            syscall(24); /* sched_yield: never monopolize cpu0 */
    }
    syscall(202, (void *)&pi_word, 7, 0, 0, 0, 0);
    pi_owner_done = 1;
    syscall(60, 0);
}
int pi_spinner_fn(void *x) {
    (void)x;
    pi_pin_cpu0();
    /* Bounded even if the parent dies before setting pi_stop (the
       clone-failure cascade under suite pressure) — an orphaned
       spinner otherwise wedges the whole suite: its parent blocks
       in wait forever and the end-of-run SIGKILL never resolves
       the wait chain. */
    uint64_t bound = 0;
    while (!pi_stop && bound < 200000000u) {
        pi_spin_ctr++;
        bound++;
        if ((pi_spin_ctr & 0xffff) == 0)
            syscall(24); /* sched_yield */
    }
    __sync_fetch_and_add(&pi_spin_done, 1);
    syscall(60, 0);
}
int pi_donor_fn(void *x) {
    (void)x;
    struct dl_sched_attr sa;
    mk_attr(&sa, SCHED_DEADLINE, 0, MS(100), MS(500), MS(500));
    if (set_attr(&sa) != 0) {
        pi_donor_done = 1;
        syscall(60, 1);
    }
    long r = syscall(202, (void *)&pi_word, 6, 0, 0, 0, 0);
    pi_donor_ok = (r == 0
        && (pi_word & 0x3fffffffu) == (unsigned)syscall(186));
    if (r == 0)
        syscall(202, (void *)&pi_word, 7, 0, 0, 0, 0);
    set_other();
    pi_donor_done = 1;
    syscall(60, 0);
}

int main(void)
{
    /* A DL task crossing a tick with a small runtime throttles;
       with DL_OVERRUN that also pends SIGXCPU. The parent must
       never die from a probe's overrun — the overrun child below
       installs its own handler. */
    signal(SIGXCPU, SIG_IGN);
    printf("dltest: SCHED_DEADLINE syscall checks\n");
    struct dl_sched_attr sa;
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

    // ---- PI boosting (run-653): a DL donor blocked on a PI
    // futex lends its deadline to the OTHER owner, which then
    // outranks OTHER spinners pinned to the same cpu. Share
    // assertion with wide margins: owner+2 spinners on cpu0,
    // owner share ~1/3 unboosted, dominant once boosted.
    // Threads (shared mm) because the PI key is (mm, va).
    {
        extern int pi_owner_fn(void *), pi_spinner_fn(void *);
        extern int pi_donor_fn(void *);
        extern volatile unsigned int pi_word;
        extern volatile uint64_t pi_owner_ctr, pi_spin_ctr;
        extern volatile int pi_locked, pi_release, pi_stop;
        extern volatile int pi_donor_done, pi_donor_ok;
        extern volatile int pi_owner_done, pi_spin_done;
        static char ostk[16384] __attribute__((aligned(16)));
        static char sstk1[16384] __attribute__((aligned(16)));
        static char sstk2[16384] __attribute__((aligned(16)));
        static char dstk[16384] __attribute__((aligned(16)));
        setvbuf(stdout, NULL, _IOLBF, 0);
        pi_word = 0; pi_owner_ctr = 0; pi_spin_ctr = 0;
        pi_locked = 0; pi_release = 0; pi_stop = 0;
        pi_donor_done = 0; pi_donor_ok = 0;
        pi_owner_done = 0; pi_spin_done = 0;
        long ot = clone(pi_owner_fn, ostk + sizeof(ostk),
                        0x100 | 0x800 | 0x10000, 0, 0, 0, 0);
        long s1 = clone(pi_spinner_fn, sstk1 + sizeof(sstk1),
                        0x100 | 0x800 | 0x10000, 0, 0, 0, 0);
        long s2 = clone(pi_spinner_fn, sstk2 + sizeof(sstk2),
                        0x100 | 0x800 | 0x10000, 0, 0, 0, 0);
        check(ot > 0 && s1 > 0 && s2 > 0, "PI boost threads cloned");
        for (int i = 0; i < 200 && !pi_locked; i++) sleep_ms(10);
        check(pi_locked, "PI owner holds the futex");
        sleep_ms(200);
        uint64_t o0 = pi_owner_ctr, p0 = pi_spin_ctr;
        /* 1200ms windows (diag3): 600ms quantized the share
           to 0/.33/.5/1 under TCG tick dilation and flaked
           both ways; doubling averages several quanta in
           TCG and is still short under KVM. */
        sleep_ms(1200);
        uint64_t o1 = pi_owner_ctr, p1 = pi_spin_ctr;
        double share1 = (o1 > o0 && (o1 - o0) + (p1 - p0) > 0)
            ? (double)(o1 - o0) / (double)((o1 - o0) + (p1 - p0))
            : 0;
        long dt = clone(pi_donor_fn, dstk + sizeof(dstk),
                        0x100 | 0x800 | 0x10000, 0, 0, 0, 0);
        check(dt > 0, "PI donor thread cloned");
        sleep_ms(800); /* donor admits + blocks on the futex */
        uint64_t o2 = pi_owner_ctr, p2 = pi_spin_ctr;
        sleep_ms(1200);
        uint64_t o3 = pi_owner_ctr, p3 = pi_spin_ctr;
        double share2 = (o3 > o2 && (o3 - o2) + (p3 - p2) > 0)
            ? (double)(o3 - o2) / (double)((o3 - o2) + (p3 - p2))
            : 0;
        printf("dltest: PI boost owner share %.2f -> %.2f\n",
               share1, share2);
        check(share2 > 0.55 && share2 > share1 + 0.2,
              "DL donor boosts PI owner over OTHER");
        pi_stop = 1;    /* spinners out before handoff */
        pi_release = 1;
        for (int i = 0; i < 300 && !pi_donor_done; i++) sleep_ms(10);
        check(pi_donor_done && pi_donor_ok && pi_word == 0,
              "donor acquired at handoff, word clear");
        for (int i = 0; i < 500
             && !(pi_owner_done && pi_spin_done >= 2); i++)
            sleep_ms(10);
        check(pi_owner_done && pi_spin_done >= 2,
              "PI threads exited before return");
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
        struct dl_sched_attr *b = (struct dl_sched_attr *)buf;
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
        struct dl_sched_attr csa;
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


    // ---- live class: EDF completion order ----
    // ncpu+2 children, equal CPU need, implicit deadlines
    // 3000,6000,...ms (runtime 80ms each). Periods are scaled
    // x10 vs the work so the staggered fork/admit/gate wait
    // (seconds of guest time under TCG) cannot trip the CBS
    // constrained-wakeup throttle on the short-deadline
    // children — with 300ms periods the earliest children
    // woke throttled and a latest-deadline child finished
    // first (order 3 0 2 4 1 5, diag3). Released together
    // from a gate pipe, the ncpu earliest-deadline children
    // must be the first ncpu to finish: on every cpu the EDF
    // pick runs an earliest-deadline task, so a
    // latest-deadline child cannot complete before an
    // earliest one has had its CPU.
    {
        int n = ncpu + 2;
        if (n > 8) n = 8;
        int ready[2], gate[2], done[2];
        check(pipe(ready) == 0 && pipe(gate) == 0 && pipe(done) == 0,
              "EDF pipes minted");
        for (int i = 0; i < n; i++) {
            pid_t c = fork();
            if (c == 0) {
                close(ready[0]); close(gate[1]); close(done[0]);
                uint64_t per = MS(3000) * (uint64_t)(i + 1);
                if (set_dl(MS(80), per, per, 0) != 0) _exit(3);
                char b = 'R';
                if (write(ready[1], &b, 1) != 1) _exit(3);
                char g;
                if (read(gate[0], &g, 1) < 0) _exit(3);
                uint64_t start = cpu_ms();
                volatile uint64_t sink = 0;
                while (cpu_ms() - start < 40)
                    for (int k = 0; k < 20000; k++) sink += k;
                (void)sink;
                b = (char)('0' + i);
                if (write(done[1], &b, 1) != 1) _exit(3);
                _exit(0);
            }
        }
        close(ready[1]); close(gate[0]); close(done[1]);
        int got = 0;
        char b;
        while (got < n && read(ready[0], &b, 1) == 1) got++;
        check(got == n, "EDF children admitted and ready");
        close(gate[1]); /* release all at once */
        int order[8], nord = 0;
        while (nord < n && read(done[0], &b, 1) == 1)
            order[nord++] = b - '0';
        while (waitpid(-1, NULL, 0) > 0) { }
        int first_ok = nord == n, last_ok = nord == n;
        for (int i = 0; i < ncpu && i < nord; i++)
            if (order[i] >= ncpu) first_ok = 0;
        for (int i = ncpu; i < nord; i++)
            if (order[i] < ncpu) last_ok = 0;
        printf("dltest: EDF order:");
        for (int i = 0; i < nord; i++) printf(" %d", order[i]);
        printf(" (ncpu=%d)\n", ncpu);
        check(first_ok, "EDF earliest deadlines finish first");
        check(last_ok, "EDF latest deadlines finish last");
        close(ready[0]); close(done[0]);
    }

    // ---- live class: throttle bounds CPU share ----
    // A 10ms/200ms DL spinner (5% bandwidth) increments a
    // shared counter over a wall window; its rate must be
    // under a quarter of a calibrated OTHER rate measured
    // immediately before under the same suite load (the
    // parent spins 300ms of monotonic time counting), and
    // nonzero (replenishment works). A counter race against
    // a concurrent OTHER spinner measured suite contention,
    // not CBS (gate ratios 2.48/0.68/0.70/0, same kernel);
    // wait4 rusage of a SIGKILLed spinner reads 0 here.
    {
        volatile uint64_t *ctr = mmap(NULL, 4096,
            PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
        check(ctr != MAP_FAILED, "throttle counters mapped");
        if (ctr != MAP_FAILED) {
            uint64_t ref = 0;
            uint64_t r0 = mono_ms();
            // mono_ms() is a syscall: check it every 100k
            // increments or the calibration measures syscall
            // rate, not increment rate (gate-caught).
            while (mono_ms() - r0 < 300) {
                for (int i = 0; i < 100000; i++) ref++;
            }
            uint64_t ref_ms = mono_ms() - r0;
            ctr[0] = 0;
            pid_t dl = fork();
            if (dl == 0) {
                if (set_dl(MS(10), MS(200), MS(200), 0) != 0) _exit(3);
                for (;;) ctr[0]++;
            }
            sleep_ms(500);
            uint64_t d0 = ctr[0];
            uint64_t w0 = mono_ms();
            sleep_ms(2000);
            // Suite load can starve the child (or its admission
            // syscall) for a whole window: extend while the
            // counter has not moved, up to ~9s total.
            while (ctr[0] == d0 && mono_ms() - w0 < 9000)
                sleep_ms(1000);
            uint64_t wall = mono_ms() - w0;
            uint64_t dd = ctr[0] - d0;
            kill(dl, SIGKILL);
            while (waitpid(-1, NULL, 0) > 0) { }
            printf("dltest: throttle window dl=%llu wall=%llums ref=%llu/%llums\n",
                   (unsigned long long)dd,
                   (unsigned long long)wall,
                   (unsigned long long)ref,
                   (unsigned long long)ref_ms);
            check(dd > 0, "throttled DL still replenishes");
            // dd/wall < (ref/ref_ms)/4, cross-multiplied.
            check(ref > 0 && wall > 0 &&
                  dd * ref_ms * 4 < ref * wall,
                  "DL rate throttled under quarter OTHER rate");
            munmap((void *)ctr, 4096);
        }
    }

    // ---- live class: constrained wakeup throttle ----
    // 20/50/500: the child sleeps 200ms, waking after its
    // deadline but before the next period, so activation
    // throttles it until ~500ms from admission. The done byte
    // must arrive well after the 200ms sleep ends.
    {
        int pfd[2];
        check(pipe(pfd) == 0, "constrained pipe minted");
        pid_t c = fork();
        if (c == 0) {
            close(pfd[0]);
            if (set_dl(MS(20), MS(50), MS(500), 0) != 0) _exit(3);
            // Child-side timestamps: the parent can be starved
            // by the suite and read both bytes late, which
            // would fake a short delay (gate-caught: 10ms).
            uint64_t t = mono_ms();
            if (write(pfd[1], &t, sizeof t) != (ssize_t)sizeof t)
                _exit(3);
            sleep_ms(200);
            t = mono_ms();
            if (write(pfd[1], &t, sizeof t) != (ssize_t)sizeof t)
                _exit(3);
            _exit(0);
        }
        close(pfd[1]);
        uint64_t t0 = 0, t1 = 0;
        if (read(pfd[0], &t0, sizeof t0) != (ssize_t)sizeof t0) t0 = 0;
        if (read(pfd[0], &t1, sizeof t1) != (ssize_t)sizeof t1) t1 = 0;
        close(pfd[0]);
        while (waitpid(-1, NULL, 0) > 0) { }
        printf("dltest: constrained wakeup delay %llums\n",
               (unsigned long long)(t1 - t0));
        check(t0 != 0 && t1 - t0 >= 350,
              "constrained wakeup throttled to period");
    }

    // ---- live class: DL_OVERRUN delivers SIGXCPU ----
    {
        int pfd[2];
        check(pipe(pfd) == 0, "overrun pipe minted");
        pid_t c = fork();
        if (c == 0) {
            close(pfd[0]);
            signal(SIGXCPU, on_xcpu);
            if (set_dl(MS(20), MS(100), MS(100),
                       SCHED_FLAG_DL_OVERRUN) != 0)
                _exit(3);
            uint64_t end = mono_ms() + 3000;
            volatile uint64_t sink = 0;
            while (!xcpu_seen && mono_ms() < end)
                for (int k = 0; k < 20000; k++) sink += k;
            (void)sink;
            char b = xcpu_seen ? 'X' : 'N';
            if (write(pfd[1], &b, 1) != 1) _exit(3);
            _exit(0);
        }
        close(pfd[1]);
        char b = 0;
        int ok = read(pfd[0], &b, 1) == 1 && b == 'X';
        close(pfd[0]);
        while (waitpid(-1, NULL, 0) > 0) { }
        check(ok, "DL_OVERRUN SIGXCPU delivered");
    }

    // ---- live class: sched_yield goes to the next period ----
    // 50/100/500: yield right after admission must not return
    // until the next period (~400ms later), not immediately.
    check(set_dl(MS(50), MS(100), MS(500), 0) == 0,
          "DL set for yield test");
    {
        uint64_t t0 = mono_ms();
        syscall(24); /* sched_yield */
        uint64_t el = mono_ms() - t0;
        printf("dltest: yield delay %llums\n", (unsigned long long)el);
        check(el >= 200 && el < 5000, "sched_yield to next period");
    }
    check(set_other(), "leave DL after yield test");

    check(get_attr(&sa) == 0 && sa.policy == SCHED_OTHER,
          "final policy OTHER, ledger clean");
    printf("dltest: %d failures\n", fails);
    return fails;
}
