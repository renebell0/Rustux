/* Rustux userspace: per-CPU load metric + imbalance detection (run-584).
 * /proc/loadavg carries real calc_load averages, sysinfo loads[0..3]
 * match them, and /proc/sched_load is the balancer feed: one line
 * per cpu (load = runnable-affine * 1024) plus the imbalance verdict.
 * Proof: pin spinners to cpu0 (skew only cpu0 can see) and float
 * 2 more; cpu0 must be busiest, imbalance must fire, and at least
 * one floater must be migratable toward the idle cpu. After a 6 s
 * spin the 1-min average must be nonzero (one 5 s sample taken).
 * The pinned set grows adaptively: the 117% imbalance margin is
 * measured against the live background (~60 suite tasks Runnable
 * on every cpu, counting toward every cpu equally), so a fixed
 * 3-spinner skew (~5%) can never trip it — keep adding 4 pinned
 * spinners a round until the kernel reports imbalance.
 * Exit = failures. */
#include <stdio.h>
#include <errno.h>
#include <signal.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/sysinfo.h>
#include <sys/wait.h>
#include <sys/syscall.h>

#define SYS_setaffinity 203
#define SYS_getaffinity 204

#define MAX_PIN 40

static int failures;

static void check(int ok, const char *what) {
    if (!ok) {
        printf("FAIL: %s\n", what);
        failures++;
    }
}

static int read_file(const char *path, char *buf, size_t cap) {
    FILE *f = fopen(path, "r");
    if (!f) return -1;
    size_t n = fread(buf, 1, cap - 1, f);
    buf[n] = 0;
    fclose(f);
    return (int)n;
}

static int popcnt(unsigned long m) {
    int n = 0;
    for (; m; m &= m - 1) n++;
    return n;
}

static pid_t spawn_spinner(unsigned long mask) {
    pid_t p = fork();
    if (p == 0) {
        unsigned long m = mask;
        syscall(SYS_setaffinity, 0, 8, &m);
        volatile unsigned long x = 0;
        for (;;) x++;
        _exit(0);
    }
    return p;
}

int main(void) {
    unsigned long orig = 0;
    check(syscall(SYS_getaffinity, 0, 8, &orig) > 0, "getaffinity(204)");
    int ncpu = popcnt(orig);
    printf("loadtest: %d online cpus (mask %#lx)\n", ncpu, orig);
    check(ncpu >= 1, "at least one online cpu");

    /* /proc/loadavg parses in the Linux shape, running <= total. */
    char buf[1024];
    check(read_file("/proc/loadavg", buf, sizeof buf) > 0, "read /proc/loadavg");
    int l1i, l1f, l5i, l5f, l15i, l15f, running, total;
    unsigned lastpid;
    int n = sscanf(buf, "%d.%d %d.%d %d.%d %d/%d %u",
                   &l1i, &l1f, &l5i, &l5f, &l15i, &l15f,
                   &running, &total, &lastpid);
    check(n == 9, "loadavg parses (9 fields)");
    check(running >= 1 && running <= total, "loadavg running<=total");
    check(lastpid >= 1, "loadavg last pid sane");
    printf("loadtest: loadavg %d.%02d %d.%02d %d.%02d %d/%d %u\n",
           l1i, l1f, l5i, l5f, l15i, l15f, running, total, lastpid);

    /* Spin up skew: 3 pinned to cpu0, 2 floating over all cpus,
     * growing the pinned set until the 117% imbalance margin fires
     * against the live background (see header). */
    pid_t pin[MAX_PIN];
    int npin = 0;
    for (int i = 0; i < 3; i++) pin[npin++] = spawn_spinner(1UL);
    pid_t flt[2];
    for (int i = 0; i < 2; i++) flt[i] = spawn_spinner(orig);

    /* /proc/sched_load: one cpu line per online cpu, load ==
     * runnable * 1024, cpu0 busiest, imbalance fires, and at
     * least one floater is migratable toward the idle cpu.
     * Re-read once a second, adding 4 pinned spinners per round,
     * until the kernel reports imbalance (or the cap is hit);
     * the checks below run on the final read only. */
    int nlines = 0, cpu0r = -1, busiest = -1, idlest = -1, imb = -1, mig = -1;
    unsigned long load0 = 0, load1 = 0;
    int load_ok = 1, range_ok = 1, read_ok = 0;
    for (int round = 0; round < 10; round++) {
        sleep(1);
        nlines = 0; cpu0r = -1; busiest = -1; idlest = -1; imb = -1; mig = -1;
        load0 = 0; load1 = 0; load_ok = 1; range_ok = 1;
        if (read_file("/proc/sched_load", buf, sizeof buf) <= 0) {
            read_ok = 0;
            break;
        }
        read_ok = 1;
        printf("loadtest: sched_load (round %d, %d pinned):\n%s", round, npin, buf);
        char *save = NULL, *line = strtok_r(buf, "\n", &save);
        while (line) {
            unsigned cpu, run;
            unsigned long load, runn;
            if (sscanf(line, "cpu%u load=%lu runnable=%lu running=%u",
                       &cpu, &load, &runn, &run) == 4) {
                if (load != runn * 1024) load_ok = 0;
                if (cpu >= (unsigned)ncpu) range_ok = 0;
                if (cpu == 0) { cpu0r = (int)runn; load0 = load; }
                if (cpu == 1) load1 = load;
                nlines++;
            } else if (sscanf(line, "imbalance=%d busiest=%d idlest=%d",
                              &imb, &busiest, &idlest) >= 1) {
                char *m = strstr(line, "migratable=");
                if (m) mig = atoi(m + 11);
            } else if (strcmp(line, "imbalance=0") == 0) {
                imb = 0;
            }
            line = strtok_r(NULL, "\n", &save);
        }
        if (imb == 1) break;
        if (npin + 4 > MAX_PIN) break;
        for (int i = 0; i < 4; i++) pin[npin++] = spawn_spinner(1UL);
    }
    check(read_ok, "read /proc/sched_load");
    check(load_ok, "cpu load == runnable*1024");
    check(range_ok, "cpu line in range");
    check(nlines == ncpu, "one cpu line per online cpu");
    check(cpu0r >= 3, "cpu0 runnable counts the 3 pinned spinners");
    check(load0 > load1, "cpu0 load exceeds cpu1 (pinned skew)");
    check(imb == 1, "imbalance detected");
    check(busiest == 0, "busiest is cpu0");
    check(idlest >= 1 && idlest < ncpu, "idlest is another online cpu");
    check(mig >= 1, "at least one floater migratable to the idle cpu");

    /* Let one 5 s sample elapse with load present: the 1-min
     * average and sysinfo loads[0] must both be nonzero. */
    sleep(6);
    struct sysinfo si;
    check(sysinfo(&si) == 0, "sysinfo(99)");
    check(si.loads[0] > 0, "sysinfo loads[0] nonzero under load");
    check(si.totalram > 0, "sysinfo totalram sane");
    check(read_file("/proc/loadavg", buf, sizeof buf) > 0,
          "re-read /proc/loadavg");
    n = sscanf(buf, "%d.%d", &l1i, &l1f);
    check(n == 2 && (l1i > 0 || l1f > 0), "loadavg 1-min nonzero after 6 s spin");
    printf("loadtest: after spin loadavg %d.%02d sysinfo loads0=%lu\n",
           l1i, l1f, si.loads[0]);

    for (int i = 0; i < npin; i++) { kill(pin[i], SIGKILL); waitpid(pin[i], NULL, 0); }
    for (int i = 0; i < 2; i++) { kill(flt[i], SIGKILL); waitpid(flt[i], NULL, 0); }
    printf("loadtest: %d failures, done\n", failures);
    return failures;
}
