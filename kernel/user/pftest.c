// pftest — perf_event_open(298) oracle: counting-mode counters.
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <errno.h>
#include <fcntl.h>
#include <unistd.h>
#include <sys/mman.h>
#include <sys/ioctl.h>
#include <sys/wait.h>
#include <sys/poll.h>
#include <signal.h>
#include <setjmp.h>
#include <linux/perf_event.h>

static sigjmp_buf jb;
static void segv(int s) { (void)s; siglongjmp(jb, 1); }

static int fails = 0;
static void check(int ok, const char *name) {
    if (!ok) { printf("pftest: FAIL %s\n", name); fails++; }
}

static long pe_open(struct perf_event_attr *a, pid_t pid, int cpu,
                    int group, unsigned long flags) {
    return syscall(298, a, pid, cpu, group, flags);
}

static uint64_t rd(int fd) {
    uint64_t v = (uint64_t)-1;
    if (read(fd, &v, 8) != 8) return (uint64_t)-2;
    return v;
}

static struct perf_event_attr mk(uint32_t type, uint64_t cfg) {
    struct perf_event_attr a;
    memset(&a, 0, sizeof(a));
    a.type = type;
    a.size = sizeof(a);
    a.config = cfg;
    return a;
}

/* --- sampling helpers ------------------------------------------------- */

/* One deliberate page fault (same oracle as the counting test). */
static void do_fault(void) {
    if (sigsetjmp(jb, 1) == 0) {
        volatile char *p = (volatile char *)0x500000000000ull;
        (void)*p; /* #PF -> SIGSEGV -> segv() -> longjmp */
    }
}

static uint64_t mp_u64(void *base, int off) {
    uint64_t v;
    memcpy(&v, (char *)base + off, 8);
    return v;
}
static void mp_put64(void *base, int off, uint64_t v) {
    memcpy((char *)base + off, &v, 8);
}

struct ring_stats {
    int samples, lost_recs, bad;
    uint64_t lost_total, last_time, first_period, last_period, id_seen;
    uint64_t end; /* parse end position (for data_tail) */
};

/* Parse records in [tail, head) of the data ring at base+4096,
 * walking fields in uapi order for sample_type. A zero header is
 * a wrapped gap: skip to the next ring boundary. */
static void parse_range(void *base, uint64_t dsize, uint64_t tail,
                        uint64_t head, uint32_t sample_type,
                        struct ring_stats *st) {
    uint8_t *data = (uint8_t *)base + 4096;
    uint64_t pos = tail;
    memset(st, 0, sizeof(*st));
    while (pos != head) {
        uint64_t off = pos & (dsize - 1);
        uint32_t type;
        uint16_t size;
        if (off + 8 > dsize) { st->bad++; break; }
        memcpy(&type, data + off, 4);
        memcpy(&size, data + off + 6, 2);
        if (type == 0) { /* zero gap: skip to boundary */
            pos = (pos & ~(dsize - 1)) + dsize;
            continue;
        }
        if (size < 8 || size > dsize || off + size > dsize) {
            st->bad++;
            break;
        }
        if (type == PERF_RECORD_LOST) {
            uint64_t id, lost;
            memcpy(&id, data + off + 8, 8);
            memcpy(&lost, data + off + 16, 8);
            st->lost_recs++;
            st->lost_total += lost;
            st->id_seen = id;
        } else if (type == PERF_RECORD_SAMPLE) {
            uint64_t p = off + 8;
            uint64_t ip = 0, tm = 0, id = 0, per = 0;
            uint32_t pid = 0, tid = 0, cpu = 0;
            if (sample_type & PERF_SAMPLE_IP) {
                memcpy(&ip, data + p, 8); p += 8;
            }
            if (sample_type & PERF_SAMPLE_TID) {
                memcpy(&pid, data + p, 4);
                memcpy(&tid, data + p + 4, 4);
                p += 8;
            }
            if (sample_type & PERF_SAMPLE_TIME) {
                memcpy(&tm, data + p, 8); p += 8;
            }
            if (sample_type & PERF_SAMPLE_ADDR) { p += 8; }
            if (sample_type & PERF_SAMPLE_ID) {
                memcpy(&id, data + p, 8); p += 8;
            }
            if (sample_type & PERF_SAMPLE_STREAM_ID) { p += 8; }
            if (sample_type & PERF_SAMPLE_CPU) {
                memcpy(&cpu, data + p, 4); p += 8;
            }
            if (sample_type & PERF_SAMPLE_PERIOD) {
                memcpy(&per, data + p, 8); p += 8;
            }
            (void)tid; (void)cpu;
            st->samples++;
            if (st->samples == 1) st->first_period = per;
            st->last_period = per;
            if (tm < st->last_time) st->bad++;
            st->last_time = tm;
            if (ip == 0) st->bad++;
            if (pid != 0 && pid != (uint32_t)getpid()) st->bad++;
            if (id != 0) st->id_seen = id;
        } else {
            st->bad++;
            break;
        }
        pos += size;
    }
    st->end = pos;
}

static volatile int sigio_seen;
static void on_sigio(int s) { (void)s; sigio_seen = 1; }

int main(void) {
    printf("pftest: begin\n");

    // --- EINVAL / ENODEV / ESRCH ladder --------------------------------
    {
        struct perf_event_attr a = mk(PERF_TYPE_SOFTWARE,
                                      PERF_COUNT_SW_PAGE_FAULTS);
        a.size = 8;
        check(pe_open(&a, 0, -1, -1, 0) == -1 && errno == EINVAL,
              "attr: size<64 EINVAL");
        a = mk(PERF_TYPE_SOFTWARE, PERF_COUNT_SW_PAGE_FAULTS);
        a.sample_type = PERF_SAMPLE_IP;
        check(pe_open(&a, 0, -1, -1, 0) == -1 && errno == EINVAL,
              "attr: sample_type EINVAL");
        a = mk(PERF_TYPE_SOFTWARE, PERF_COUNT_SW_PAGE_FAULTS);
        a.read_format = PERF_FORMAT_TOTAL_TIME_ENABLED;
        check(pe_open(&a, 0, -1, -1, 0) == -1 && errno == EINVAL,
              "attr: read_format EINVAL");
        a = mk(PERF_TYPE_SOFTWARE, PERF_COUNT_SW_PAGE_FAULTS);
        a.mmap = 1;
        check(pe_open(&a, 0, -1, -1, 0) == -1 && errno == EINVAL,
              "attr: mmap bit EINVAL");
        a = mk(PERF_TYPE_TRACEPOINT, 42);
        errno = 0;
        long r = pe_open(&a, 0, -1, -1, 0);
        printf("pftest: tracepoint ret=%ld errno=%d\n", r, errno);
        check(r == -1 && errno == ENODEV,
              "attr: tracepoint type ENODEV");
        a = mk(PERF_TYPE_SOFTWARE, 99);
        check(pe_open(&a, 0, -1, -1, 0) == -1 && errno == ENODEV,
              "attr: bad sw config ENODEV");
        a = mk(PERF_TYPE_HARDWARE, PERF_COUNT_HW_INSTRUCTIONS);
        check(pe_open(&a, 0, -1, -1, 0) == -1 && errno == ENODEV,
              "attr: hw instructions ENODEV");
        a = mk(PERF_TYPE_SOFTWARE, PERF_COUNT_SW_PAGE_FAULTS);
        check(pe_open(&a, -1, -1, -1, 0) == -1 && errno == EINVAL,
              "args: pid=-1 cpu=-1 EINVAL");
        check(pe_open(&a, -1, 3, -1, 0) == -1 && errno == ENODEV,
              "args: cpu>0 ENODEV");
        check(pe_open(&a, 0, 0, -1, 0) == -1 && errno == ENODEV,
              "args: pid=0 cpu>=0 ENODEV");
        check(pe_open(&a, 999999, -1, -1, 0) == -1 && errno == ESRCH,
              "args: bad pid ESRCH");
        check(pe_open(&a, 0, -1, 3, 0) == -1 && errno == EINVAL,
              "args: group_fd EINVAL");
        check(pe_open(&a, 0, -1, -1, 0x100) == -1 && errno == EINVAL,
              "args: bad flags EINVAL");
        check(pe_open(&a, -2, -1, -1, 0) == -1 && errno == EINVAL,
              "args: pid<-1 EINVAL");
        {
            unsigned char ext[144] = {0};
            memcpy(ext, &a, sizeof(a));
            ((struct perf_event_attr *)ext)->size = 144;
            ext[136] = 1; // nonzero byte past the 136-byte struct -> E2BIG
            errno = 0;
            check(pe_open((struct perf_event_attr *)ext, 0, -1, -1, 0) == -1
                  && errno == E2BIG,
                  "attr: nonzero trailing bytes E2BIG");
        }
        {
            /* sig_data@120 is a known field (parsed, unused without
             * sigtrap): nonzero must NOT E2BIG. */
            struct perf_event_attr b = mk(PERF_TYPE_SOFTWARE,
                                          PERF_COUNT_SW_PAGE_FAULTS);
            b.sig_data = 12345;
            int f = (int)pe_open(&b, 0, -1, -1, 0);
            check(f >= 0, "attr: sig_data nonzero accepted");
            if (f >= 0) close(f);
            /* bp_type is a known-but-unimplemented field: EINVAL. */
            b = mk(PERF_TYPE_SOFTWARE, PERF_COUNT_SW_PAGE_FAULTS);
            b.bp_type = 1;
            check(pe_open(&b, 0, -1, -1, 0) == -1 && errno == EINVAL,
                  "attr: bp_type nonzero EINVAL");
        }
        {
            pid_t uc = fork();
            if (uc == 0) {
                if (setuid(1000) != 0) _exit(9);
                int bad = 0;
                errno = 0;
                if (pe_open(&a, -1, 0, -1, 0) != -1 || errno != EACCES) bad++;
                errno = 0;
                if (pe_open(&a, getppid(), -1, -1, 0) != -1 || errno != EACCES) bad++;
                _exit(bad);
            }
            int ust = 0;
            waitpid(uc, &ust, 0);
            check(WIFEXITED(ust) && WEXITSTATUS(ust) == 0,
                  "unpriv system-wide & cross-uid target -> EACCES");
        }
    }

    // --- read surface --------------------------------------------------
    struct perf_event_attr pa = mk(PERF_TYPE_SOFTWARE,
                                   PERF_COUNT_SW_PAGE_FAULTS);
    int fd = (int)pe_open(&pa, 0, -1, -1, PERF_FLAG_FD_CLOEXEC);
    if (fd < 0) printf("pftest: pf open errno=%d\n", errno);
    check(fd >= 0, "open: page-faults counter");
    {
        char b4[4];
        check(read(fd, b4, 4) == -1 && errno == EINVAL,
              "read: len<8 EINVAL");
        check(read(fd, (char *)1, 8) == -1 && errno == EFAULT,
              "read: bad buf EFAULT");
    }
    struct pollfd pf = { .fd = fd, .events = POLLIN };
    check(poll(&pf, 1, 0) == 1 && (pf.revents & POLLIN),
          "poll: counting fd POLLIN");
    check(ioctl(fd, 0x2499, 0) == -1 && errno == EINVAL,
              "ioctl: bad req EINVAL");
    check(ioctl(0, 0x2400, 0) == -1 && errno == ENOTTY,
              "ioctl: non-perf fd ENOTTY");
    check(ioctl(fd, PERF_EVENT_IOC_REFRESH, 0) == 0, "ioctl: REFRESH 0");

    // --- PAGE_FAULTS actually counts: a real #PF -> SIGSEGV -> ----
    // handler->longjmp must tick the counter (in-parent, fork-free —
    // the ldttest NP oracle pattern).
    {
        struct sigaction sa = { .sa_handler = segv };
        sigaction(SIGSEGV, &sa, 0);
        uint64_t before = rd(fd);
        check(before != (uint64_t)-2, "read: initial count sane");
        if (sigsetjmp(jb, 1) == 0) {
            volatile char *p = (volatile char *)0x500000000000ull;
            (void)*p; // #PF -> SIGSEGV -> segv() -> longjmp
            check(0, "fault oracle fell through");
        }
        uint64_t after = rd(fd);
        check(after > before, "page-fault count advanced on real #PF");
    }

    // --- DISABLE freezes, ENABLE resumes, RESET re-bases ---------------
    {
        check(ioctl(fd, PERF_EVENT_IOC_DISABLE, 0) == 0, "IOC_DISABLE");
        uint64_t a = rd(fd), b = rd(fd);
        check(a == b && a != (uint64_t)-2, "disabled count frozen");
        check(ioctl(fd, PERF_EVENT_IOC_RESET, 0) == 0, "IOC_RESET");
        check(rd(fd) == 0, "reset count zero while disabled");
        check(ioctl(fd, PERF_EVENT_IOC_ENABLE, 0) == 0, "IOC_ENABLE");
    }
    close(fd);

    // --- CYCLES monotonic ----------------------------------------------
    {
        struct perf_event_attr a = mk(PERF_TYPE_HARDWARE,
                                      PERF_COUNT_HW_CPU_CYCLES);
        int f2 = (int)pe_open(&a, 0, -1, -1, 0);
        check(f2 >= 0, "open: cycles counter");
        uint64_t c1 = rd(f2), c2 = rd(f2);
        check(c2 > c1 && c1 > 0, "cycles monotonic + nonzero");
        close(f2);
    }

    // --- TASK_CLOCK / CPU_CLOCK / CTX_SWITCHES / MIGRATIONS ------------
    {
        struct perf_event_attr a = mk(PERF_TYPE_SOFTWARE,
                                      PERF_COUNT_SW_TASK_CLOCK);
        int f2 = (int)pe_open(&a, 0, -1, -1, 0);
        check(f2 >= 0 && rd(f2) != (uint64_t)-2, "task_clock reads");
        close(f2);
        a = mk(PERF_TYPE_SOFTWARE, PERF_COUNT_SW_CPU_CLOCK);
        f2 = (int)pe_open(&a, 0, -1, -1, 0);
        // Counters measure delta-since-enable — a yield makes the
        // elapsed window nonzero (3 ticks of wall + >=1 switch).
        check(f2 >= 0 && rd(f2) != (uint64_t)-2, "cpu_clock reads");
        uint64_t cc1 = rd(f2);
        usleep(30 * 1000);
        check(rd(f2) > cc1, "cpu_clock advances over a yield");
        close(f2);
        a = mk(PERF_TYPE_SOFTWARE, PERF_COUNT_SW_CONTEXT_SWITCHES);
        f2 = (int)pe_open(&a, 0, -1, -1, 0);
        check(f2 >= 0, "ctx_switches opens");
        usleep(30 * 1000);
        check(rd(f2) > 0, "ctx_switches count after a yield");
        close(f2);
        a = mk(PERF_TYPE_SOFTWARE, PERF_COUNT_SW_CPU_MIGRATIONS);
        f2 = (int)pe_open(&a, 0, -1, -1, 0);
        check(f2 >= 0 && rd(f2) == 0, "cpu_migrations 0 (one cpu)");
        close(f2);
    }

    // --- pid>0 target + freeze-on-death + system-wide ------------------
    {
        struct perf_event_attr a = mk(PERF_TYPE_SOFTWARE,
                                      PERF_COUNT_SW_CONTEXT_SWITCHES);
        pid_t p = -1;
        for (int i = 0; i < 300 && (p = fork()) < 0; i++)
            usleep(10 * 1000);
        if (p == 0) { for (;;) pause(); }
        if (p < 0) {
            printf("pftest: SKIP target phase (task table full)\n");
        } else {
            int f2 = (int)pe_open(&a, p, -1, -1, 0);
            check(f2 >= 0, "open: counter on child pid");
            usleep(30 * 1000);
            uint64_t v1 = rd(f2);
            kill(p, 9);
            waitpid(p, 0, 0);
            uint64_t v2 = rd(f2), v3 = rd(f2);
            check(v2 == v3 && v2 != (uint64_t)-2,
                  "dead target frozen");
            (void)v1;
            close(f2);
        }
        // system-wide: pid=-1 cpu=0 — the sum includes every task's
        // counts so it must be >= any single-task counter's value.
        int fw = (int)pe_open(&a, -1, 0, -1, 0);
        check(fw >= 0 && rd(fw) != (uint64_t)-2,
              "open: cpu0 system-wide counter");
        close(fw);
        a = mk(PERF_TYPE_SOFTWARE, PERF_COUNT_SW_PAGE_FAULTS);
        fw = (int)pe_open(&a, -1, 0, -1, 0);
        check(fw >= 0, "open: system-wide page-faults");
        close(fw);
    }

    // --- sampling: open validation -----------------------------------
    {
        struct perf_event_attr a;
        a = mk(PERF_TYPE_SOFTWARE, PERF_COUNT_SW_PAGE_FAULTS);
        a.sample_period = 1;
        a.sample_type = PERF_SAMPLE_IP | PERF_SAMPLE_CALLCHAIN;
        check(pe_open(&a, 0, -1, -1, 0) == -1 && errno == EINVAL,
              "sampling: callchain EINVAL");
        a = mk(PERF_TYPE_SOFTWARE, PERF_COUNT_SW_PAGE_FAULTS);
        a.sample_period = 1;
        a.sample_type = PERF_SAMPLE_RAW;
        check(pe_open(&a, 0, -1, -1, 0) == -1 && errno == EINVAL,
              "sampling: raw EINVAL");
        a = mk(PERF_TYPE_SOFTWARE, PERF_COUNT_SW_PAGE_FAULTS);
        a.sample_period = 100; /* freq, Hz */
        a.freq = 1;
        check(pe_open(&a, 0, -1, -1, 0) == -1 && errno == EINVAL,
              "sampling: freq on count event EINVAL");
        a = mk(PERF_TYPE_SOFTWARE, PERF_COUNT_SW_CPU_CLOCK);
        a.sample_period = 0;
        a.freq = 1;
        check(pe_open(&a, 0, -1, -1, 0) == -1 && errno == EINVAL,
              "sampling: freq 0 Hz EINVAL");
        /* mmap validation needs a live fd: open a counting fd and a
         * sampling fd for the mmap ladder. */
        a = mk(PERF_TYPE_SOFTWARE, PERF_COUNT_SW_PAGE_FAULTS);
        int fc = (int)pe_open(&a, 0, -1, -1, 0);
        check(fc >= 0, "sampling: counting fd for mmap ladder");
        if (fc >= 0) {
            check(mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_SHARED,
                       fc, 0) == MAP_FAILED && errno == EINVAL,
                  "mmap: 1 page (no data) EINVAL");
            check(mmap(NULL, 4 * 4096, PROT_READ | PROT_WRITE, MAP_SHARED,
                       fc, 0) == MAP_FAILED && errno == EINVAL,
                  "mmap: 3 data pages EINVAL");
            check(mmap(NULL, 3 * 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE,
                       fc, 0) == MAP_FAILED && errno == EINVAL,
                  "mmap: MAP_PRIVATE EINVAL");
            check(mmap(NULL, 3 * 4096, PROT_READ, MAP_SHARED,
                       fc, 0) == MAP_FAILED && errno == EINVAL,
                  "mmap: PROT_READ-only EINVAL");
            check(mmap(NULL, 3 * 4096, PROT_READ | PROT_WRITE, MAP_SHARED,
                       fc, 4096) == MAP_FAILED && errno == EINVAL,
                  "mmap: off!=0 EINVAL");
            check(mmap(NULL, 3 * 4096, PROT_READ | PROT_WRITE, MAP_SHARED,
                       0, 0) == MAP_FAILED && errno == ENODEV,
                  "mmap: non-perf fd ENODEV");
            close(fc);
        }
    }

    // --- sampling: PAGE_FAULTS, deterministic ------------------------
    {
        struct perf_event_attr a = mk(PERF_TYPE_SOFTWARE,
                                      PERF_COUNT_SW_PAGE_FAULTS);
        uint32_t stype = PERF_SAMPLE_IP | PERF_SAMPLE_TID |
                         PERF_SAMPLE_TIME | PERF_SAMPLE_ID |
                         PERF_SAMPLE_CPU | PERF_SAMPLE_PERIOD;
        a.sample_period = 1;
        a.sample_type = stype;
        a.wakeup_events = 1;
        int fd = (int)pe_open(&a, 0, -1, -1, 0);
        check(fd >= 0, "sampling: page-faults open");
        if (fd >= 0) {
            struct pollfd pf = { .fd = fd, .events = POLLIN };
            check(poll(&pf, 1, 0) == 0,
                  "sampling: poll 0 with no data");
            void *base = mmap(NULL, 3 * 4096, PROT_READ | PROT_WRITE,
                              MAP_SHARED, fd, 0);
            check(base != MAP_FAILED, "sampling: ring mmap");
            if (base != MAP_FAILED) {
                uint64_t id = 0;
                check(mp_u64(base, 1040) == 4096, "ring: data_offset 4096");
                check(mp_u64(base, 1048) == 8192, "ring: data_size 8192");
                check(mp_u64(base, 1024) == 0 && mp_u64(base, 1032) == 0,
                      "ring: head/tail zero at mmap");
                check(ioctl(fd, PERF_EVENT_IOC_ID, &id) == 0 && id != 0,
                      "ioctl: ID returns nonzero");
                /* Second mmap of the same fd: EINVAL (one ring). */
                check(mmap(NULL, 3 * 4096, PROT_READ | PROT_WRITE,
                           MAP_SHARED, fd, 0) == MAP_FAILED &&
                      errno == EINVAL,
                      "mmap: second mmap EINVAL");
                for (int k = 0; k < 5; k++) do_fault();
                usleep(30 * 1000); /* let the tick drain the wake */
                check(poll(&pf, 1, 0) == 1 && (pf.revents & POLLIN),
                      "sampling: poll POLLIN after faults");
                struct ring_stats st;
                parse_range(base, 8192, mp_u64(base, 1032),
                            mp_u64(base, 1024), stype, &st);
                check(st.samples == 5, "sampling: 5 fault samples");
                check(st.bad == 0, "sampling: records well-formed");
                check(st.id_seen == id, "sampling: sample id == IOC_ID");
                check(st.first_period == 1 && st.last_period == 1,
                      "sampling: PERIOD field == 1");
                check(rd(fd) >= 5, "sampling: read() count >= faults");
                /* Consume: tail follows head, poll goes quiet. */
                mp_put64(base, 1032, mp_u64(base, 1024));
                check(poll(&pf, 1, 0) == 0,
                      "sampling: poll 0 after consume");

                /* IOC_PERIOD: new period shows up in PERIOD field.
                 * Period 2 means every 2nd fault emits: 6 faults
                 * give 3 samples. */
                {
                    uint64_t np = 2;
                    check(ioctl(fd, PERF_EVENT_IOC_PERIOD, &np) == 0,
                          "ioctl: PERIOD 2");
                    for (int k = 0; k < 6; k++) do_fault();
                    parse_range(base, 8192, mp_u64(base, 1032),
                                mp_u64(base, 1024), stype, &st);
                    check(st.samples == 3 && st.bad == 0 &&
                          st.first_period == 2 && st.last_period == 2,
                          "sampling: PERIOD 2 in new samples");
                    mp_put64(base, 1032, mp_u64(base, 1024));
                    np = 0;
                    check(ioctl(fd, PERF_EVENT_IOC_PERIOD, &np) == -1 &&
                          errno == EINVAL,
                          "ioctl: PERIOD 0 EINVAL");
                }
                /* PAUSE_OUTPUT: faults while paused emit nothing. */
                check(ioctl(fd, PERF_EVENT_IOC_PAUSE_OUTPUT, 1) == 0,
                      "ioctl: PAUSE_OUTPUT 1");
                for (int k = 0; k < 3; k++) do_fault();
                usleep(20 * 1000);
                check(mp_u64(base, 1024) == mp_u64(base, 1032),
                      "sampling: paused emits nothing");
                check(ioctl(fd, PERF_EVENT_IOC_PAUSE_OUTPUT, 0) == 0,
                      "ioctl: PAUSE_OUTPUT 0");
                for (int k = 0; k < 2; k++) do_fault();
                parse_range(base, 8192, mp_u64(base, 1032),
                            mp_u64(base, 1024), stype, &st);
                check(st.samples == 2 && st.bad == 0,
                      "sampling: resume emits again");
                mp_put64(base, 1032, mp_u64(base, 1024));

                /* IOC_REFRESH: 2 overflows, then the event freezes. */
                check(ioctl(fd, PERF_EVENT_IOC_REFRESH, 2) == 0,
                      "ioctl: REFRESH 2");
                for (int k = 0; k < 5; k++) do_fault();
                usleep(20 * 1000);
                parse_range(base, 8192, mp_u64(base, 1032),
                            mp_u64(base, 1024), stype, &st);
                check(st.samples == 2 && st.bad == 0,
                      "sampling: REFRESH stops after 2");
                {
                    uint64_t c1 = rd(fd);
                    do_fault();
                    uint64_t c2 = rd(fd);
                    check(c1 == c2, "sampling: count frozen after REFRESH");
                }
                mp_put64(base, 1032, mp_u64(base, 1024));
                check(ioctl(fd, PERF_EVENT_IOC_ENABLE, 0) == 0,
                      "ioctl: ENABLE after REFRESH");

                /* munmap detaches; a fresh mmap re-attaches. */
                check(munmap(base, 3 * 4096) == 0, "sampling: munmap ring");
                do_fault();
                usleep(20 * 1000);
                void *base2 = mmap(NULL, 3 * 4096, PROT_READ | PROT_WRITE,
                                   MAP_SHARED, fd, 0);
                check(base2 != MAP_FAILED, "sampling: remap after munmap");
                if (base2 != MAP_FAILED) {
                    check(mp_u64(base2, 1024) == 0,
                          "sampling: fresh ring head zero");
                    do_fault();
                    parse_range(base2, 8192, mp_u64(base2, 1032),
                                mp_u64(base2, 1024), stype, &st);
                    check(st.samples == 1 && st.bad == 0,
                          "sampling: sample lands in remapped ring");
                    munmap(base2, 3 * 4096);
                }
            }
            close(fd);
        }
    }

    // --- sampling: overflow + LOST ------------------------------------
    {
        struct perf_event_attr a = mk(PERF_TYPE_SOFTWARE,
                                      PERF_COUNT_SW_PAGE_FAULTS);
        uint32_t stype = PERF_SAMPLE_IP; /* 16-byte records */
        a.sample_period = 1;
        a.sample_type = stype;
        int fd = (int)pe_open(&a, 0, -1, -1, 0);
        check(fd >= 0, "overflow: open");
        if (fd >= 0) {
            void *base = mmap(NULL, 2 * 4096, PROT_READ | PROT_WRITE,
                              MAP_SHARED, fd, 0);
            check(base != MAP_FAILED, "overflow: ring mmap (1 page)");
            if (base != MAP_FAILED) {
                struct ring_stats st;
                for (int k = 0; k < 300; k++) do_fault();
                parse_range(base, 4096, 0, mp_u64(base, 1024), stype, &st);
                check(st.samples == 256 && st.bad == 0,
                      "overflow: ring holds 256 samples");
                check(st.lost_recs == 0,
                      "overflow: no LOST while ring stays full");
                /* Free 10 records, then 5 more faults: the first
                 * new sample flushes a LOST for the 44+ dropped. */
                mp_put64(base, 1032, 10 * 16);
                for (int k = 0; k < 5; k++) do_fault();
                parse_range(base, 4096, 10 * 16, mp_u64(base, 1024),
                            stype, &st);
                check(st.lost_recs >= 1 && st.lost_total >= 40,
                      "overflow: LOST covers dropped samples");
                check(st.bad == 0, "overflow: post-LOST records clean");
                munmap(base, 2 * 4096);
            }
            close(fd);
        }
    }

    // --- sampling: CPU_CLOCK via tick + freq mode ---------------------
    {
        struct perf_event_attr a = mk(PERF_TYPE_SOFTWARE,
                                      PERF_COUNT_SW_CPU_CLOCK);
        uint32_t stype = PERF_SAMPLE_IP | PERF_SAMPLE_TIME |
                         PERF_SAMPLE_PERIOD; /* 32-byte records */
        a.sample_period = 5000000; /* 5 ms */
        a.sample_type = stype;
        int fd = (int)pe_open(&a, 0, -1, -1, 0);
        check(fd >= 0, "tick: cpu-clock open");
        if (fd >= 0) {
            void *base = mmap(NULL, 3 * 4096, PROT_READ | PROT_WRITE,
                              MAP_SHARED, fd, 0);
            check(base != MAP_FAILED, "tick: ring mmap");
            if (base != MAP_FAILED) {
                volatile uint64_t sink = 0;
                for (int k = 0; k < 2000000; k++) sink += k * 2654435761u;
                (void)sink;
                usleep(50 * 1000);
                struct ring_stats st;
                parse_range(base, 8192, mp_u64(base, 1032),
                            mp_u64(base, 1024), stype, &st);
                check(st.samples >= 5, "tick: >=5 cpu-clock samples");
                check(st.bad == 0, "tick: records well-formed");
                check(st.first_period == 5000000 &&
                      st.last_period == 5000000,
                      "tick: PERIOD field == 5ms");
                munmap(base, 3 * 4096);
            }
            close(fd);
        }
        /* freq mode: 200 Hz on CPU_CLOCK -> 5 ms period. */
        a = mk(PERF_TYPE_SOFTWARE, PERF_COUNT_SW_CPU_CLOCK);
        a.sample_period = 200; /* Hz */
        a.sample_type = stype;
        a.freq = 1;
        fd = (int)pe_open(&a, 0, -1, -1, 0);
        check(fd >= 0, "freq: cpu-clock open");
        if (fd >= 0) {
            void *base = mmap(NULL, 3 * 4096, PROT_READ | PROT_WRITE,
                              MAP_SHARED, fd, 0);
            check(base != MAP_FAILED, "freq: ring mmap");
            if (base != MAP_FAILED) {
                volatile uint64_t sink = 0;
                for (int k = 0; k < 2000000; k++) sink += k * 2654435761u;
                (void)sink;
                usleep(50 * 1000);
                struct ring_stats st;
                parse_range(base, 8192, mp_u64(base, 1032),
                            mp_u64(base, 1024), stype, &st);
                check(st.samples >= 5, "freq: >=5 samples at 200 Hz");
                check(st.bad == 0, "freq: records well-formed");
                check(st.first_period == 5000000,
                      "freq: PERIOD field == 1e9/200");
                munmap(base, 3 * 4096);
            }
            close(fd);
        }
    }

    // --- sampling: wakeup_events (blocking poll) + SIGIO -----------
    {
        struct perf_event_attr a = mk(PERF_TYPE_SOFTWARE,
                                      PERF_COUNT_SW_PAGE_FAULTS);
        uint32_t stype = PERF_SAMPLE_IP | PERF_SAMPLE_TID |
                         PERF_SAMPLE_TIME | PERF_SAMPLE_ID |
                         PERF_SAMPLE_CPU | PERF_SAMPLE_PERIOD;
        a.sample_period = 1;
        a.sample_type = stype;
        a.wakeup_events = 2;
        int fd = (int)pe_open(&a, 0, -1, -1, 0);
        check(fd >= 0, "wake: open");
        if (fd >= 0) {
            void *base = mmap(NULL, 3 * 4096, PROT_READ | PROT_WRITE,
                              MAP_SHARED, fd, 0);
            check(base != MAP_FAILED, "wake: ring mmap");
            if (base != MAP_FAILED) {
                /* wakeup_events governs the WAKE, not timeout-0
                 * visibility: a child blocked in poll before any
                 * sample must stay blocked after 1 sample (below
                 * the threshold) and wake after the 2nd. */
                pid_t cp = fork();
                if (cp == 0) {
                    struct pollfd pf = { .fd = fd, .events = POLLIN };
                    int r = poll(&pf, 1, 2000);
                    _exit(r == 1 && (pf.revents & POLLIN) ? 0 : 1);
                }
                if (cp > 0) {
                    int st = 0;
                    usleep(50 * 1000);
                    do_fault(); /* 1st sample: below wakeup_events */
                    usleep(100 * 1000);
                    check(waitpid(cp, &st, WNOHANG) == 0,
                          "wake: child still blocked after 1 sample");
                    do_fault(); /* 2nd sample: reaches wakeup_events */
                    int waited = 0, done = 0;
                    while (waited < 1000) {
                        if (waitpid(cp, &st, WNOHANG) == cp) {
                            done = 1;
                            break;
                        }
                        usleep(10 * 1000);
                        waited += 10;
                    }
                    check(done && WIFEXITED(st) && WEXITSTATUS(st) == 0,
                          "wake: child woken at wakeup_events");
                } else {
                    printf("pftest: SKIP wake child (fork failed)\n");
                }
                /* SIGIO: arm O_ASYNC after installing the handler. */
                {
                    struct sigaction sa = { .sa_handler = on_sigio };
                    sigaction(SIGIO, &sa, 0);
                    sigio_seen = 0;
                    check(fcntl(fd, F_SETOWN, getpid()) == 0,
                          "sigio: F_SETOWN");
                    int fl = fcntl(fd, F_GETFL);
                    check(fcntl(fd, F_SETFL, fl | O_ASYNC) == 0,
                          "sigio: F_SETFL O_ASYNC");
                    check((fcntl(fd, F_GETFL) & O_ASYNC) != 0,
                          "sigio: O_ASYNC sticks");
                    do_fault();
                    do_fault();
                    usleep(100 * 1000);
                    check(sigio_seen == 1, "sigio: delivered on overflow");
                    check(fcntl(fd, F_SETFL, fl & ~O_ASYNC) == 0,
                          "sigio: disarm O_ASYNC");
                }
                munmap(base, 3 * 4096);
            }
            close(fd);
        }
        /* IOC_PERIOD on a counting fd: EINVAL. */
        a = mk(PERF_TYPE_SOFTWARE, PERF_COUNT_SW_PAGE_FAULTS);
        int fc = (int)pe_open(&a, 0, -1, -1, 0);
        if (fc >= 0) {
            uint64_t np = 2;
            check(ioctl(fc, PERF_EVENT_IOC_PERIOD, &np) == -1 &&
                  errno == EINVAL,
                  "ioctl: PERIOD on counting fd EINVAL");
            close(fc);
        }
    }

    printf("pftest: %d failures\n", fails);
    _exit(fails);
}
