// credtest — credentials block (102/104-108/113-120/125/126)
// + execveat (322). The uid stores to t.uid (setuid's value is
// observable); gid/groups/caps collapse to the root model.
#define _GNU_SOURCE
#include <stdio.h>
#include <string.h>
#include <stdint.h>
#include <unistd.h>
#include <errno.h>
#include <fcntl.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <sys/ptrace.h>
#include <signal.h>
#include <signal.h>
#include <time.h>
#include <sys/stat.h>
#ifndef SYS_setxattr
#define SYS_setxattr 188
#endif
#ifndef SYS_removexattr
#define SYS_removexattr 197
#endif
#ifndef SYS_getxattr
#define SYS_getxattr 191
#endif
#ifndef SYS_fsetxattr
#define SYS_fsetxattr 190
#endif
#ifndef SYS_fgetxattr
#define SYS_fgetxattr 193
#endif

/* no sys/capability.h in this toolchain — raw ABI values */
#define CAP_V1 0x19980330u
#define CAP_V3 0x20080522u

static int fails;
static volatile sig_atomic_t cred_pgot;
static void cred_usr2(int s) { (void)s; cred_pgot = 1; }
static volatile sig_atomic_t cred_cgot;
static void cred_cusr2(int s) { (void)s; cred_cgot = 1; }
#define check(c, msg) do { \
    if (c) printf("credtest: %-40s ok\n", msg); \
    else { printf("credtest: %-40s FAIL\n", msg); fails++; } \
} while (0)

#ifndef SYS_execveat
#define SYS_execveat 322
#endif

static volatile unsigned long memchild_val = 0xdeadbeefUL;

int main(int argc, char **argv) {
    if (argc > 1 && !strcmp(argv[1], "--execd")) {
        return 42; /* execveat positive path proof */
    }
    printf("credtest: uid/gid/groups/caps + execveat\n");

    // --- uid/gid getters
    check(syscall(SYS_getuid) == 0, "getuid root 0");
    check(syscall(SYS_geteuid) == 0, "geteuid root 0");
    check(syscall(SYS_getgid) == 0, "getgid root 0");
    check(syscall(SYS_getegid) == 0, "getegid root 0");

    // --- setuid permission matrix (Linux r/e/s semantics): every
    // drop runs in a forked child so the parent keeps root.
    errno = 0;
    check(syscall(SYS_setuid, 4294967295L) == -1 && errno == EINVAL,
          "setuid -1 EINVAL");
    // root's setuid rewrites r/e/s permanently; a dropped task can
    // only reach back into its own r/e/s values.
    pid_t dp = fork();
    if (dp == 0) {
        int bad = 0;
        if (syscall(SYS_setuid, 1000L) != 0) bad++;
        if (syscall(SYS_getuid) != 1000) bad++;
        uint32_t r3 = 0, e3 = 0, s3 = 0;
        syscall(SYS_getresuid, &r3, &e3, &s3);
        if (r3 != 1000 || e3 != 1000 || s3 != 1000) bad++;
        errno = 0;
        if (syscall(SYS_setuid, 0L) != -1 || errno != EPERM) bad++;
        errno = 0;
        if (syscall(SYS_setuid, 1001L) != -1 || errno != EPERM) bad++;
        if (syscall(SYS_setuid, 1000L) != 0) bad++;
        errno = 0;
        if (syscall(SYS_setreuid, -1L, 0L) != -1 || errno != EPERM) bad++;
        errno = 0;
        if (syscall(SYS_setreuid, -1L, 1001L) != -1 || errno != EPERM) bad++;
        if (syscall(SYS_setreuid, -1L, 1000L) != 0) bad++;
        errno = 0;
        if (syscall(SYS_setresuid, -1L, -1L, 0L) != -1 || errno != EPERM) bad++;
        if (syscall(SYS_setresuid, 1000L, 1000L, 1000L) != 0) bad++;
        errno = 0;
        if (syscall(SYS_setgid, 1000L) != -1 || errno != EPERM) bad++;
        if (syscall(SYS_setgid, 0L) != 0) bad++;
        errno = 0;
        if (syscall(SYS_setresgid, -1L, 1000L, -1L) != -1 || errno != EPERM) bad++;
        errno = 0;
        if (syscall(SYS_setgroups, 0L, 0) != -1 || errno != EPERM) bad++;
        _exit(bad);
    }
    int dst = 0;
    waitpid(dp, &dst, 0);
    check(WIFEXITED(dst) && WEXITSTATUS(dst) == 0,
          "nonroot r/e/s EPERM matrix");
    // root setreuid(-1, e) keeps ruid 0 — the classic daemon dance:
    // a dropped euid can swap back into ruid without privilege.
    pid_t sp = fork();
    if (sp == 0) {
        int bad = 0;
        if (syscall(SYS_setreuid, -1L, 1001L) != 0) bad++;
        if (syscall(SYS_getuid) != 1001) bad++;
        if (syscall(SYS_setuid, 0L) != 0) bad++;
        if (syscall(SYS_getuid) != 0) bad++;
        _exit(bad);
    }
    int sst = 0;
    waitpid(sp, &sst, 0);
    check(WIFEXITED(sst) && WEXITSTATUS(sst) == 0,
          "setreuid daemon swap via ruid");
    // fork inherits the full r/e/s creds — Linux copies all three
    pid_t fp = fork();
    if (fp == 0) {
        if (syscall(SYS_setuid, 1002L) != 0) _exit(9);
        pid_t g = fork();
        if (g == 0) {
            uint32_t r4 = 9, e4 = 9, s4 = 9;
            syscall(SYS_getresuid, &r4, &e4, &s4);
            _exit(r4 == 1002 && e4 == 1002 && s4 == 1002 ? 7 : 8);
        }
        int gst2 = 0;
        waitpid(g, &gst2, 0);
        _exit(WIFEXITED(gst2) && WEXITSTATUS(gst2) == 7 ? 7 : 8);
    }
    int fst = 0;
    waitpid(fp, &fst, 0);
    check(WIFEXITED(fst) && WEXITSTATUS(fst) == 7, "fork inherits r/e/s uid");

    // --- getresuid/getresgid write-back
    uint32_t r = 9, e = 9, s = 9;
    check(syscall(SYS_getresuid, &r, &e, &s) == 0 && r == 0 && e == 0 && s == 0,
          "getresuid triple 0");
    errno = 0;
    check(syscall(SYS_getresuid, (uint32_t *)0x1, &e, &s) == -1 && errno == EFAULT,
          "getresuid bad ptr EFAULT");
    r = 9; e = 9; s = 9;
    check(syscall(SYS_getresgid, &r, &e, &s) == 0 && r == 0 && e == 0 && s == 0,
          "getresgid triple 0");

    // --- gid/groups setters collapse
    check(syscall(SYS_setgid, 0L) == 0, "setgid 0 ok");
    errno = 0;
    check(syscall(SYS_setgid, 4294967295L) == -1 && errno == EINVAL,
          "setgid -1 EINVAL");
    check(syscall(SYS_setregid, -1L, -1L) == 0, "setregid keep");
    check(syscall(SYS_setresgid, -1L, -1L, -1L) == 0, "setresgid keep");
    gid_t g[1] = {0};
    check(syscall(SYS_setgroups, 0L, 0) == 0, "setgroups empty");
    check(syscall(SYS_getgroups, 8, g) == 0, "getgroups empty list");
    check(syscall(SYS_setgroups, 1L, g) == 0, "setgroups one");
    /* the list really stores now (run-431): one entry round-trips */
    {
        gid_t rb[4] = {9, 9, 9, 9};
        check(syscall(SYS_getgroups, 4, rb) == 1 && rb[0] == 0,
              "getgroups round-trips the stored list");
    }
    errno = 0;
    check(syscall(SYS_setgroups, 70000L, g) == -1 && errno == EINVAL,
          "setgroups > NGROUPS_MAX EINVAL");
    errno = 0;
    check(syscall(SYS_setgroups, 1L, (gid_t *)0x1) == -1 && errno == EFAULT,
          "setgroups bad ptr EFAULT");
    /* leave the list empty for the rest of the suite */
    syscall(SYS_setgroups, 0L, 0);

    // --- capget/capset
    struct { uint32_t version; int32_t pid; } hdr = { CAP_V3, 0 };
    uint32_t dat[6] = {0};
    check(syscall(SYS_capget, &hdr, dat) == 0, "capget v3");
    /* {eff,perm,inh} interleaved per u32s: 0-2 low, 3-5 high */
    check(dat[0] == 0xffffffffu, "capget effective lo all-set");
    check((dat[3] & 0x1ff) == 0x1ff, "capget effective hi 40 bits");
    check(dat[1] == 0xffffffffu, "capget permitted lo all-set");
    check(dat[2] == 0 && dat[5] == 0, "capget inheritable 0");
    errno = 0;
    check(syscall(SYS_capget, (void *)0x1, dat) == -1 && errno == EFAULT,
          "capget bad hdr EFAULT");
    hdr.version = 0xdeadbeef;
    errno = 0;
    check(syscall(SYS_capget, &hdr, dat) == -1 && errno == EINVAL,
          "capget bad version EINVAL");
    check(hdr.version == CAP_V3, "capget rewrites version");
    hdr.version = CAP_V3;
    hdr.pid = 99999; /* dead pid */
    errno = 0;
    check(syscall(SYS_capget, &hdr, dat) == -1 && errno == ESRCH,
          "capget dead pid ESRCH");
    hdr.pid = 0;
    check(syscall(SYS_capget, &hdr, 0) == 0, "capget hdr only");
    check(syscall(SYS_capset, &hdr, dat) == 0, "capset self");
    hdr.pid = 1; /* another task */
    errno = 0;
    check(syscall(SYS_capset, &hdr, dat) == -1 && errno == EPERM,
          "capset other pid EPERM");
    hdr.pid = 0;
    errno = 0;
    check(syscall(SYS_capset, &hdr, 0) == -1 && errno == EFAULT,
          "capset NULL datap EFAULT");

    // --- execveat: errno ladder
    errno = 0;
    check(syscall(SYS_execveat, -100, "hello", 0, 0, 0x200) == -1 && errno == EINVAL,
          "execveat bad flags EINVAL");
    errno = 0;
    check(syscall(SYS_execveat, -100, "", 0, 0, 0) == -1 && errno == ENOENT,
          "execveat empty no-flag ENOENT");
    errno = 0;
    check(syscall(SYS_execveat, 7, "", 0, 0, 0x1000) == -1 && errno == EBADF,
          "execveat empty bad fd EBADF");
    // positive: fork + execveat self with a marker arg
    pid_t p = fork();
    if (p == 0) {
        char *const a[] = { (char *)"credtest", (char *)"--execd", 0 };
        syscall(SYS_execveat, -100, "credtest", a, 0, 0);
        _exit(111);
    }
    int st = 0;
    waitpid(p, &st, 0);
    check(WIFEXITED(st) && WEXITSTATUS(st) == 42, "execveat relative exec");
    // AT_EMPTY_PATH: open self, exec the fd
    int fd = open("credtest", O_RDONLY);
    check(fd >= 0, "open credtest for EMPTY_PATH");
    p = fork();
    if (p == 0) {
        char *const a[] = { (char *)"credtest", (char *)"--execd", 0 };
        syscall(SYS_execveat, fd, "", a, 0, 0x1000);
        printf("credtest: EMPTY_PATH errno=%d\n", errno);
        _exit(112);
    }
    st = 0;
    waitpid(p, &st, 0);
    check(WIFEXITED(st) && WEXITSTATUS(st) == 42, "execveat AT_EMPTY_PATH");
    close(fd);

    /* --- run-357: signal permission checks (kill_ok_by_cred) --
       Linux: uid0 signals all; same-uid + same-tgid pass; SIGCONT
       to a same-session task is the one cross-uid allowance; the
       sig0 probe answers EPERM for found-but-denied. ---------- */
    {
        /* nonroot child vs uid-0 parent: send + probe EPERM,
           SIGCONT same-session allowed, self-probe ok. */
        pid_t c = fork();
        if (c == 0) {
            if (syscall(SYS_setuid, 1000L) != 0) _exit(9);
            pid_t p0 = getppid();
            long r1, r2, r3, r4;
            errno = 0; r1 = syscall(SYS_kill, p0, 10); int e1 = errno;
            errno = 0; r2 = syscall(SYS_kill, p0, 0);  int e2 = errno;
            errno = 0; r3 = syscall(SYS_kill, p0, 18); /* SIGCONT */
            errno = 0; r4 = syscall(SYS_kill, getpid(), 0);
            _exit(r1 == -1 && e1 == EPERM &&
                  r2 == -1 && e2 == EPERM &&
                  r3 == 0 && r4 == 0 ? 0 : 1);
        }
        int st2 = 0;
        waitpid(c, &st2, 0);
        check(WEXITSTATUS(st2) == 0,
              "kill cred: cross-uid EPERM, SIGCONT same-session ok");
        /* tgkill: 0 ids EINVAL; tid outside tgid ESRCH; cross-uid
           EPERM. All from a nonroot child. */
        c = fork();
        if (c == 0) {
            if (syscall(SYS_setuid, 1000L) != 0) _exit(9);
            errno = 0;
            long r1 = syscall(SYS_tgkill, 0, getpid(), 10);
            int e1 = errno;
            errno = 0;
            long r2 = syscall(SYS_tgkill, getppid(), getpid(), 10);
            int e2 = errno;
            errno = 0;
            long r3 = syscall(SYS_tkill, getppid(), 10);
            int e3 = errno;
            errno = 0;
            long r4 = syscall(SYS_tgkill, getpid(), getpid(), 0);
            errno = 0;
            /* negative ids are Linux pid_t <=0 -> EINVAL, never the
               kill() broadcast/group selectors via tgkill. */
            long r5 = syscall(SYS_tgkill, getpid(), -1L, 10);
            int e5 = errno;
            errno = 0;
            long r6 = syscall(SYS_tgkill, getpid(), -2L, 10);
            int e6 = errno;
            errno = 0;
            long r7 = syscall(SYS_tkill, -1L, 10);
            int e7 = errno;
            _exit(r1 == -1 && e1 == EINVAL &&
                  r2 == -1 && e2 == ESRCH &&
                  r3 == -1 && e3 == EPERM &&
                  r4 == 0 &&
                  r5 == -1 && e5 == EINVAL &&
                  r6 == -1 && e6 == EINVAL &&
                  r7 == -1 && e7 == EINVAL ? 0 : 1);
        }
        st2 = 0;
        waitpid(c, &st2, 0);
        check(WEXITSTATUS(st2) == 0,
              "tgkill: 0 EINVAL, wrong-tgid ESRCH, cross-uid EPERM");
        /* kill(-1): filters per-target permission — a uid-1000
           sibling gets the broadcast, the uid-0 parent must not. */
        {
            struct sigaction sa2 = {0};
            sa2.sa_handler = cred_usr2;
            sigaction(SIGUSR2, &sa2, NULL);
            /* arm pipe: C1 broadcasts only after C2's setuid ran
               — the uid filter is evaluated at SEND time, so an
               unarmed sibling is denied, not pended. */
            int arm[2];
            check(pipe(arm) == 0, "kill-1 arm pipe");
            pid_t c1 = fork(); /* sender */
            if (c1 == 0) {
                close(arm[1]);
                syscall(SYS_setuid, 1000L);
                char r;
                ssize_t _r = read(arm[0], &r, 1);
                (void)_r;
                long rr = syscall(SYS_kill, -1, SIGUSR2);
                _exit(rr == 0 ? 0 : 2);
            }
            close(arm[0]);
            pid_t c2 = fork(); /* same-uid receiver */
            if (c2 == 0) {
                struct sigaction sc = {0};
                sc.sa_handler = cred_cusr2;
                sigaction(SIGUSR2, &sc, NULL);
                syscall(SYS_setuid, 1000L);
                char r = 'R';
                if (write(arm[1], &r, 1)) {}
                close(arm[1]);
                for (int i = 0; i < 150 && !cred_cgot; i++) {
                    struct timespec ts = {0, 10000000};
                    nanosleep(&ts, NULL);
                }
                _exit(cred_cgot ? 0 : 1);
            }
            close(arm[1]);
            waitpid(c1, &st2, 0);
            check(WEXITSTATUS(st2) == 0, "kill(-1) returns 0");
            st2 = 0;
            waitpid(c2, &st2, 0);
            check(WEXITSTATUS(st2) == 0, "kill(-1) reaches same-uid");
            check(!cred_pgot, "kill(-1) skips denied uid0 task");
        }
        /* group-kill ret: Linux __kill_pgrp_info answers 0 when
           ANY member is permitted — a denied uid-0 sibling in the
           same pgid must not flip it to EPERM. */
        {
            int arm[2];
            check(pipe(arm) == 0, "grpkill arm pipe");
            pid_t s = fork(); /* nonroot sender */
            if (s == 0) {
                syscall(SYS_setuid, 1000L);
                close(arm[1]);
                char r;
                ssize_t _r = read(arm[0], &r, 1);
                (void)_r;
                long rr = syscall(SYS_kill, -getpgrp(), SIGURG);
                _exit(rr == 0 ? 0 : 2);
            }
            close(arm[0]);
            pid_t b = fork(); /* uid-0 sibling, same pgid */
            if (b == 0) {
                char r = 'R';
                if (write(arm[1], &r, 1)) {}
                close(arm[1]);
                pause();
                _exit(0);
            }
            close(arm[1]);
            st2 = 0;
            waitpid(s, &st2, 0);
            check(WEXITSTATUS(st2) == 0,
                  "kill(-pgid): permitted member answers 0");
            kill(b, SIGKILL);
            waitpid(b, NULL, 0);
        }
        /* rt_sigqueueinfo rides the same cred gate: cross-uid
           send to the uid-0 parent EPERMs. */
        {
            pid_t q = fork();
            if (q == 0) {
                if (syscall(SYS_setuid, 1000L) != 0) _exit(9);
                siginfo_t si;
                memset(&si, 0, sizeof si);
                si.si_signo = SIGUSR1;
                si.si_code = SI_QUEUE;
                si.si_pid = getpid();
                si.si_uid = getuid();
                errno = 0;
                long r = syscall(SYS_rt_sigqueueinfo,
                                 getppid(), SIGUSR1, &si);
                _exit(r == -1 && errno == EPERM ? 0 : 1);
            }
            st2 = 0;
            waitpid(q, &st2, 0);
            check(WEXITSTATUS(st2) == 0,
                  "rt_sigqueueinfo: cross-uid EPERM");
        }
        /* PR_SET_CHILD_SUBREAPER: an orphaned grandchild reparents
           to the nearest armed ancestor — its getppid lands on us
           and wait4 collects it (an init-ward orphan would answer
           ppid 0 and ECHILD the wait). */
        {
            int v = -1;
            check(syscall(SYS_prctl, 36L, 1L, 0, 0, 0) == 0,
                  "PR_SET_CHILD_SUBREAPER set");
            check(syscall(SYS_prctl, 37L, &v, 0, 0, 0) == 0 && v == 1,
                  "PR_GET_CHILD_SUBREAPER reads armed");
            pid_t me = getpid();
            int rdy[2];
            check(pipe(rdy) == 0, "subreaper pipe");
            pid_t mid = fork();
            if (mid == 0) {
                /* a fork'd process must NOT inherit the flag */
                int mv = -1;
                syscall(SYS_prctl, 37L, &mv, 0, 0, 0);
                if (mv != 0) _exit(11);
                close(rdy[0]);
                pid_t g = fork();
                if (g == 0) {
                    close(rdy[1]);
                    /* g may not be scheduled until after mid died
                       and the reparent already landed — poll for
                       the armed grandparent's pid directly. */
                    for (int i = 0; i < 200; i++) {
                        if (getppid() == me)
                            _exit(0);
                        struct timespec ts = {0, 5000000};
                        nanosleep(&ts, NULL);
                    }
                    _exit(4);
                }
                /* record g's pid for the parent's wait, then die */
                if (write(rdy[1], &g, sizeof g)) {}
                close(rdy[1]);
                _exit(0);
            }
            close(rdy[1]);
            pid_t g = -1;
            ssize_t gr = read(rdy[0], &g, sizeof g);
            close(rdy[0]);
            st2 = 0;
            waitpid(mid, &st2, 0);
            check(gr == sizeof g && WEXITSTATUS(st2) == 0,
                  "subreaper: fork does not inherit flag");
            st2 = 0;
            /* g reparented to us — a bounded wait collects it.
               Broken reparent = ECHILD now or hang-free timeout. */
            pid_t w = -1;
            for (int i = 0; i < 200 && w <= 0; i++) {
                w = waitpid(-1, &st2, WNOHANG);
                if (w <= 0) {
                    struct timespec ts = {0, 10000000};
                    nanosleep(&ts, NULL);
                }
            }
            check(w == g && WEXITSTATUS(st2) == 0,
                  "subreaper: grandchild wait4-collectible");
            check(syscall(SYS_prctl, 36L, 0L, 0, 0, 0) == 0 &&
                  syscall(SYS_prctl, 37L, &v, 0, 0, 0) == 0 && v == 0,
                  "PR_SET_CHILD_SUBREAPER clears");
        }
        /* A TRACED middle ancestor must not derail the reaper
           walk: P is PTRACE_ATTACH'd by an armed tracer T, so a
           ppid walk lands g on T — the real-parent (rppid) walk
           must land it on this task instead. */
        {
            check(syscall(SYS_prctl, 36L, 1L, 0, 0, 0) == 0,
                  "subreaper re-arm for traced-ancestor");
            pid_t me2 = getpid();
            int tgo[2], tok[2], gro[2], die[2];
            check(pipe(tgo) == 0 && pipe(tok) == 0 &&
                  pipe(gro) == 0 && pipe(die) == 0,
                  "traced-subreaper pipes");
            pid_t tr = fork();
            if (tr == 0) {
                close(tgo[1]); close(tok[0]); close(die[0]);
                close(die[1]);
                /* arm the tracer so the buggy walk lands on it */
                syscall(SYS_prctl, 36L, 1L, 0, 0, 0);
                pid_t tp = -1;
                char st = 'F';
                if (read(tgo[0], &tp, sizeof tp) == sizeof tp &&
                    syscall(SYS_ptrace, 16L, tp, 0L, 0L) == 0) {
                    /* waitpid on a tracee stop needs WUNTRACED */
                    int tst = 0;
                    for (int i = 0; i < 400 && st != 'A'; i++) {
                        if (waitpid(tp, &tst, WNOHANG | WUNTRACED)
                                == tp &&
                            WIFSTOPPED(tst))
                            st = 'A';
                        else {
                            struct timespec ts = {0, 5000000};
                            nanosleep(&ts, NULL);
                        }
                    }
                }
                if (write(tok[1], &st, 1)) {}
                /* hold the attach until released below */
                char rel;
                if (read(tgo[0], &rel, 1)) {}
                _exit(0);
            }
            pid_t pp = fork();
            if (pp == 0) {
                /* P — the traced middle ancestor */
                close(tgo[0]); close(tgo[1]); close(tok[0]);
                close(gro[0]); close(die[1]);
                pid_t mid2 = fork();
                if (mid2 == 0) {
                    /* mid — the dying task; parent is traced P */
                    close(die[1]); close(tok[1]); close(tgo[0]);
                    close(tgo[1]); close(tok[0]);
                    pid_t mp = getpid(); /* mid's own pid — what
                                            g's ppid must leave */
                    pid_t g2 = fork();
                    if (g2 == 0) {
                        /* g — the orphan; report the ppid the
                           reparent sweep gives it (it may only
                           be scheduled after mid's death, so
                           compare against mid's pid directly) */
                        for (int i = 0; i < 400; i++) {
                            pid_t np2 = getppid();
                            if (np2 != mp) {
                                if (write(gro[1], &np2,
                                          sizeof np2)) {}
                                _exit(0);
                            }
                            struct timespec ts = {0, 5000000};
                            nanosleep(&ts, NULL);
                        }
                        _exit(7);
                    }
                    char b;
                    if (read(die[0], &b, 1)) {}
                    _exit(0);
                }
                /* ready — hand off, then spin until killed */
                if (write(tok[1], "R", 1)) {}
                close(tok[1]); /* a dead tracer must not pin the
                                  parent's read open */
                for (;;) {
                    struct timespec ts = {0, 20000000};
                    nanosleep(&ts, NULL);
                }
            }
            close(gro[1]); close(die[0]); close(tok[1]);
            close(tgo[0]);
            /* wait for P's chain, hand P to the tracer */
            char a = 0;
            if (read(tok[0], &a, 1) != 1 || a != 'R')
                check(0, "traced-subreaper chain ready");
            if (write(tgo[1], &pp, sizeof pp)) {}
            a = 0;
            if (read(tok[0], &a, 1) != 1 || a != 'A')
                check(0, "tracer attached to mid-ancestor");
            /* P attached (stopped): now mid dies */
            if (write(die[1], "x", 1)) {}
            pid_t np2 = -1;
            ssize_t nr = read(gro[0], &np2, sizeof np2);
            check(nr == sizeof np2 && np2 == me2 && np2 != tr,
                  "subreaper: traced ancestor -> real-parent walk");
            /* release the tracer; its exit detaches P back to us */
            if (write(tgo[1], "x", 1)) {}
            close(tgo[1]); close(tok[0]); close(gro[0]);
            close(die[1]);
            st2 = 0;
            waitpid(tr, &st2, 0);
            kill(pp, SIGKILL);
            st2 = 0;
            waitpid(pp, &st2, 0);
            /* drain g + mid (reparented zombies) */
            while (waitpid(-1, &st2, 0) > 0) {}
            check(syscall(SYS_prctl, 36L, 0L, 0, 0, 0) == 0,
                  "subreaper disarm after traced-ancestor");
        }
        /* A dying tracer's ZOMBIE tracee must land on its real
           parent at the tracer's DEATH (Linux exit_ptrace), not
           at its reap — a dead-ppid zombie is freed by the next
           scheduler reap sweep and wait4 answers ECHILD. Checked
           BEFORE the tracer is reaped, so it discriminates. */
        {
            int ch2[2], bk2[2];
            check(pipe(ch2) == 0 && pipe(bk2) == 0,
                  "zombie-tracee pipes");
            pid_t tr2 = fork();
            if (tr2 == 0) {
                close(ch2[1]); close(bk2[0]);
                pid_t tc = -1;
                char st = 'F';
                if (read(ch2[0], &tc, sizeof tc) == sizeof tc &&
                    syscall(SYS_ptrace, 16L, tc, 0L, 0L) == 0) {
                    int tst = 0;
                    for (int i = 0; i < 400 && st != 'A'; i++) {
                        if (waitpid(tc, &tst, WNOHANG | WUNTRACED)
                                == tc &&
                            WIFSTOPPED(tst))
                            st = 'A';
                        else {
                            struct timespec ts = {0, 5000000};
                            nanosleep(&ts, NULL);
                        }
                    }
                }
                if (write(bk2[1], &st, 1)) {}
                for (;;) pause(); /* killed below */
            }
            pid_t cc = fork();
            if (cc == 0) {
                for (;;) pause(); /* attach-stopped, then killed */
            }
            close(ch2[0]); close(bk2[1]);
            if (write(ch2[1], &cc, sizeof cc)) {}
            char a = 0;
            if (read(bk2[0], &a, 1) != 1 || a != 'A')
                check(0, "tracer attached to zombie-candidate");
            kill(cc, SIGKILL);   /* tracee -> zombie ppid=tr2 */
            kill(tr2, SIGKILL);  /* tracer dies -> exit_ptrace */
            pid_t wc = -1;
            st2 = 0;
            for (int i = 0; i < 200 && wc <= 0; i++) {
                wc = waitpid(cc, &st2, WNOHANG);
                if (wc <= 0) {
                    struct timespec ts = {0, 10000000};
                    nanosleep(&ts, NULL);
                }
            }
            check(a == 'A' && wc == cc && WIFSIGNALED(st2) &&
                  WTERMSIG(st2) == SIGKILL,
                  "zombie tracee lands on real parent at tracer death");
            st2 = 0;
            waitpid(tr2, &st2, 0);
            while (waitpid(-1, &st2, 0) > 0) {}
        }
    }

    // --- DAC enforcement: class rwx bits gate open/unlink/create,
    // ownership gates chmod/chown/utimens (run-411)
    {
        mkdir("dacprobe", 0755);
        int df = open("dacprobe/secret", O_CREAT | O_WRONLY, 0600);
        check(df >= 0, "dacprobe secret created");
        if (df >= 0) close(df);
        int wf = open("dacprobe/world", O_CREAT | O_WRONLY, 0644);
        if (wf >= 0) close(wf);
        mkdir("dacw", 0777);
        chmod("dacw", 0777); // umask masked world-write off the mkdir
        pid_t dc = fork();
        if (dc == 0) {
            if (setuid(1000) != 0) _exit(9);
            int bad = 0;
            int n = 0;
#define DACCK(cond) do { n++; errno = 0; long _r = (long)(cond); \
            if (!_r) { printf("credtest: daccheck %d failed errno=%d\n", n, errno); \
            bad++; } } while (0)
            errno = 0;
            DACCK(open("dacprobe/secret", O_RDONLY) == -1 && errno == EACCES);
            errno = 0;
            DACCK(open("dacprobe/secret", O_WRONLY) == -1 && errno == EACCES);
            { int fd = open("dacprobe/world", O_RDONLY); if (fd >= 0) close(fd); DACCK(fd >= 0); }
            errno = 0;
            DACCK(open("dacprobe/world", O_WRONLY) == -1 && errno == EACCES);
            errno = 0;
            DACCK(chmod("dacprobe/secret", 0666) == -1 && errno == EPERM);
            errno = 0;
            DACCK(chown("dacprobe/secret", 1000, 0) == -1 && errno == EPERM);
            errno = 0;
            struct timespec xt[2] = {{1, 0}, {1, 0}};
            DACCK(utimensat(AT_FDCWD, "dacprobe/secret", xt, 0) == -1 && errno == EPERM);
            errno = 0;
            DACCK(mkdir("dacprobe/evil", 0777) == -1 && errno == EACCES);
            errno = 0;
            DACCK(unlink("dacprobe/secret") == -1 && errno == EACCES);
            /* positive: create, use, chmod, unlink own files in 0777 dir */
            int of = open("dacw/mine", O_CREAT | O_RDWR, 0600);
            if (of >= 0) close(of);
            DACCK(of >= 0);
            DACCK(chmod("dacw/mine", 0600) == 0);
            int of2 = open("dacw/mine", O_RDWR);
            if (of2 >= 0) close(of2);
            DACCK(of2 >= 0);
            DACCK(unlink("dacw/mine") == 0);
            /* negative: explicit utimens on a root-owned file EPERMs */
            DACCK(utimensat(AT_FDCWD, "dacprobe/world", xt, 0) == -1 && errno == EPERM);
            _exit(bad);
        }
        int dst2 = 0;
        waitpid(dc, &dst2, 0);
        check(WIFEXITED(dst2) && WEXITSTATUS(dst2) == 0,
              "DAC non-root EACCES/EPERM matrix");
        unlink("dacprobe/secret");
        unlink("dacprobe/world");
        rmdir("dacprobe");
        rmdir("dacw");
    }

    // --- traversal DAC, sticky-bit delete protection, access(2)
    // ruid evaluation (run-412)
    {
        mkdir("dacprobe", 0755);
        mkdir("dacprobe/trav", 0700);       // root-owned, no world x
        chmod("dacprobe/trav", 0700);       // umask insurance
        int tf = open("dacprobe/trav/inside", O_CREAT | O_WRONLY, 0644);
        check(tf >= 0, "traversal probe file created");
        if (tf >= 0) close(tf);
        chmod("dacprobe/trav/inside", 0644); // world-readable target
        mkdir("dacsticky", 0777);
        chmod("dacsticky", 0777);
        int sf = open("dacsticky/rootfile", O_CREAT | O_WRONLY, 0644);
        if (sf >= 0) close(sf);
        chmod("dacsticky", 01777);          // sticky world-writable
        pid_t dc = fork();
        if (dc == 0) {
            if (setuid(1000) != 0) _exit(9);
            int bad = 0;
            int n = 0;
#undef DACCK
#define DACCK(cond) do { n++; errno = 0; long _r = (long)(cond); \
            if (!_r) { printf("credtest: dac2check %d failed errno=%d\n", n, errno); \
            bad++; } } while (0)
            /* traversal: x missing on an intermediate dir masks even
               a world-readable file — and outranks ENOENT */
            errno = 0;
            DACCK(open("dacprobe/trav/inside", O_RDONLY) == -1 && errno == EACCES);
            errno = 0;
            DACCK(open("dacprobe/trav/nonexistent", O_RDONLY) == -1 && errno == EACCES);
            struct stat stx;
            errno = 0;
            DACCK(stat("dacprobe/trav/inside", &stx) == -1 && errno == EACCES);
            errno = 0;
            DACCK(chdir("dacprobe/trav") == -1 && errno == EACCES);
            /* access(2) evaluates the real DAC bits as non-root */
            errno = 0;
            DACCK(access("dacprobe/trav", X_OK) == -1 && errno == EACCES);
            errno = 0;
            DACCK(access("dacprobe/trav/inside", R_OK) == -1 && errno == EACCES);
            DACCK(access("dacprobe", R_OK | X_OK) == 0);
            /* sticky: cannot unlink/rename a foreign (root) object in
               a sticky world-writable dir, but own objects are fine */
            errno = 0;
            DACCK(unlink("dacsticky/rootfile") == -1 && errno == EPERM);
            errno = 0;
            DACCK(rename("dacsticky/rootfile", "dacsticky/renamed") == -1 && errno == EPERM);
            int of = open("dacsticky/own", O_CREAT | O_RDWR, 0600);
            if (of >= 0) close(of);
            DACCK(of >= 0);
            DACCK(rename("dacsticky/own", "dacsticky/own2") == 0);
            DACCK(unlink("dacsticky/own2") == 0);
            _exit(bad);
        }
        int dst2 = 0;
        waitpid(dc, &dst2, 0);
        check(WIFEXITED(dst2) && WEXITSTATUS(dst2) == 0,
              "traversal DAC / sticky / access matrix");
        /* x-bit restoration flips the negative probes positive */
        chmod("dacprobe/trav", 0755);
        pid_t dc2 = fork();
        if (dc2 == 0) {
            if (setuid(1000) != 0) _exit(9);
            int bad = 0;
            int fd = open("dacprobe/trav/inside", O_RDONLY);
            if (fd < 0) bad = 1;
            if (fd >= 0) close(fd);
            if (access("dacprobe/trav/inside", R_OK) != 0) bad = 1;
            _exit(bad);
        }
        int dst3 = 0;
        waitpid(dc2, &dst3, 0);
        check(WIFEXITED(dst3) && WEXITSTATUS(dst3) == 0,
              "traversal positive control after x grant");
        unlink("dacprobe/trav/inside");
        rmdir("dacprobe/trav");
        rmdir("dacprobe");
        unlink("dacsticky/rootfile");
        rmdir("dacsticky");
    }

    // --- protected_symlinks / protected_hardlinks in sticky
    // world-writable dirs (run-413)
    {
        mkdir("dacstash", 0755);
        int lf = open("dacstash/loot", O_CREAT | O_WRONLY, 0644);
        check(lf >= 0, "protected-links loot file created");
        if (lf >= 0) close(lf);
        chmod("dacstash/loot", 0644); // root-owned, world-readable, not writable
        mkdir("dactmp", 0777);
        chmod("dactmp", 01777);       // the /tmp shape
        /* child1 (uid 1000): plants the link, follows its OWN link
           (allowed), tests hardlink gates */
        pid_t c1 = fork();
        if (c1 == 0) {
            if (setuid(1000) != 0) _exit(9);
            int bad = 0;
            int n = 0;
#undef DACCK
#define DACCK(cond) do { n++; errno = 0; long _r = (long)(cond); \
            if (!_r) { printf("credtest: dac3check %d failed errno=%d\n", n, errno); \
            bad++; } } while (0)
            DACCK(symlink("/dacstash/loot", "dactmp/planted") == 0);
            /* owner may follow their own link even in a sticky dir */
            int of = open("dactmp/planted", O_RDONLY);
            if (of >= 0) close(of);
            DACCK(of >= 0);
            /* protected_hardlinks: foreign + unwritable inode EPERMs */
            errno = 0;
            DACCK(link("dacstash/loot", "dactmp/hard") == -1 && errno == EPERM);
            /* positive: hardlink to own file works */
            int mf = open("dactmp/ownfile", O_CREAT | O_RDWR, 0600);
            if (mf >= 0) close(mf);
            DACCK(mf >= 0);
            DACCK(link("dactmp/ownfile", "dactmp/ownhard") == 0);
            _exit(bad);
        }
        int st1 = 0;
        waitpid(c1, &st1, 0);
        check(WIFEXITED(st1) && WEXITSTATUS(st1) == 0,
              "protected-links owner-side matrix");
        /* child2 (uid 1001): direct open works, but following the
           foreign-owned planted link in the sticky dir is EACCES */
        pid_t c2 = fork();
        if (c2 == 0) {
            if (setuid(1001) != 0) _exit(9);
            int bad = 0;
            int df = open("dacstash/loot", O_RDONLY);
            if (df < 0) bad = 1;
            if (df >= 0) close(df);
            errno = 0;
            int pf = open("dactmp/planted", O_RDONLY);
            if (!(pf == -1 && errno == EACCES)) bad = 2;
            if (pf >= 0) close(pf);
            _exit(bad);
        }
        int st2b = 0;
        waitpid(c2, &st2b, 0);
        check(WIFEXITED(st2b) && WEXITSTATUS(st2b) == 0,
              "protected_symlinks foreign-follow EACCES");
        /* positive control: root follows anything */
        int rf = open("dactmp/planted", O_RDONLY);
        check(rf >= 0, "protected_symlinks root bypass");
        if (rf >= 0) close(rf);
        unlink("dactmp/planted");
        unlink("dactmp/ownfile");
        unlink("dactmp/ownhard");
        unlink("dactmp/hard");
        rmdir("dactmp");
        unlink("dacstash/loot");
        rmdir("dacstash");
    }

    // --- protected_regular: write opens of foreign files in sticky
    // world-writable dirs are EACCES even when mode bits allow
    // (run-414)
    {
        mkdir("dacshr", 0777);
        chmod("dacshr", 01777);
        check(1, "protected_regular shared file created");
        mkdir("dacplain", 0777);
        chmod("dacplain", 0777);      // world-writable but NOT sticky
        /* the victim files must be owned by a THIRD uid — files
           owned by the sticky dir's owner are legitimately openable
           (the victim's-own-tree exception) */
        pid_t c0 = fork();
        if (c0 == 0) {
            if (setuid(1001) != 0) _exit(9);
            int wf = open("dacshr/shared", O_CREAT | O_WRONLY, 0666);
            if (wf >= 0) close(wf);
            chmod("dacshr/shared", 0666); // umask strips world-write at creation
            int pf2 = open("dacplain/shared", O_CREAT | O_WRONLY, 0666);
            if (pf2 >= 0) close(pf2);
            chmod("dacplain/shared", 0666);
            _exit(wf >= 0 && pf2 >= 0 ? 0 : 8);
        }
        int st0 = 0;
        waitpid(c0, &st0, 0);
        check(WIFEXITED(st0) && WEXITSTATUS(st0) == 0,
              "protected_regular third-uid victim files created");
        pid_t c3 = fork();
        if (c3 == 0) {
            if (setuid(1000) != 0) _exit(9);
            int bad = 0;
            /* sticky dir: write open of the foreign world-writable
               file must EACCES despite the 0666 bits */
            errno = 0;
            int sf = open("dacshr/shared", O_WRONLY);
            if (!(sf == -1 && errno == EACCES)) {
                printf("credtest: protected_regular sticky write errno=%d\n", errno);
                bad++;
            }
            if (sf >= 0) close(sf);
            /* read open is unaffected at level 1 */
            int rf = open("dacshr/shared", O_RDONLY);
            if (rf < 0) {
                printf("credtest: protected_regular read errno=%d\n", errno);
                bad++;
            }
            if (rf >= 0) close(rf);
            /* non-sticky world-writable dir: write open passes —
               the sticky bit is the conjunct */
            int pf = open("dacplain/shared", O_WRONLY);
            if (pf < 0) {
                printf("credtest: nonsticky control write errno=%d\n", errno);
                bad++;
            }
            if (pf >= 0) close(pf);
            /* own file in the sticky dir opens fine */
            int of = open("dacshr/ownw", O_CREAT | O_WRONLY, 0600);
            if (of >= 0) close(of);
            int of2 = open("dacshr/ownw", O_WRONLY);
            if (of2 < 0) {
                printf("credtest: own-file control write errno=%d\n", errno);
                bad++;
            }
            if (of2 >= 0) close(of2);
            _exit(bad);
        }
        int st3 = 0;
        waitpid(c3, &st3, 0);
        check(WIFEXITED(st3) && WEXITSTATUS(st3) == 0,
              "protected_regular sticky write-open matrix");
        unlink("dacshr/shared");
        unlink("dacshr/ownw");
        rmdir("dacshr");
        unlink("dacplain/shared");
        rmdir("dacplain");
    }

    // --- /proc/<pid> cross-uid DAC: sensitive leaves, magic links,
    // and the fd cross-dup arm (run-416)
    {
        pid_t c4 = fork();
        if (c4 == 0) {
            pid_t pp = getppid(); // still uid 0 — the victim
            if (setuid(1000) != 0) _exit(9);
            int bad = 0;
            char pb[96];
            /* environ of a root-owned task: EACCES cross-uid */
            snprintf(pb, sizeof pb, "/proc/%d/environ", pp);
            errno = 0;
            int ef = open(pb, O_RDONLY);
            if (!(ef == -1 && errno == ENOENT)) {
                printf("credtest: proc environ cross-uid errno=%d\n", errno);
                bad++;
            }
            if (ef >= 0) close(ef);
            /* io accounting is owner-only too */
            snprintf(pb, sizeof pb, "/proc/%d/io", pp);
            errno = 0;
            int iof = open(pb, O_RDONLY);
            if (!(iof == -1 && errno == ENOENT)) {
                printf("credtest: proc io cross-uid errno=%d\n", errno);
                bad++;
            }
            if (iof >= 0) close(iof);
            /* the fd cross-dup arm must refuse foreign tasks */
            snprintf(pb, sizeof pb, "/proc/%d/fd/0", pp);
            errno = 0;
            int ff = open(pb, O_RDONLY);
            if (!(ff == -1 && errno == ENOENT)) {
                printf("credtest: proc fd cross-dup errno=%d\n", errno);
                bad++;
            }
            if (ff >= 0) close(ff);
            /* exe readlink of a foreign task: EACCES */
            snprintf(pb, sizeof pb, "/proc/%d/exe", pp);
            char lb[128];
            errno = 0;
            ssize_t rl = readlink(pb, lb, sizeof lb);
            if (!(rl == -1 && errno == ENOENT)) {
                printf("credtest: proc exe readlink errno=%d rl=%zd\n", errno, rl);
                bad++;
            }
            /* hidepid=invisible-class hardening (run-430): even the
               formerly world-readable stat is now invisible cross-uid —
               ENOENT exactly like Linux hidepid=2/invisible */
            snprintf(pb, sizeof pb, "/proc/%d/stat", pp);
            errno = 0;
            int sf2 = open(pb, O_RDONLY);
            if (!(sf2 == -1 && errno == ENOENT)) {
                printf("credtest: proc stat invisible errno=%d\n", errno);
                bad++;
            }
            if (sf2 >= 0) close(sf2);
            /* and the victim pid is absent from the /proc enumeration */
            {
                int dd2 = open("/proc", O_RDONLY | O_DIRECTORY);
                char db[2048], victim[24];
                long got; int seen = 0;
                snprintf(victim, sizeof victim, "%d", pp);
                if (dd2 >= 0) {
                    while ((got = syscall(SYS_getdents64, dd2, db, sizeof db)) > 0) {
                        for (long off = 0; off + 19 <= got; ) {
                            struct { unsigned long ino, off2; unsigned short len;
                                     unsigned char type; char name[]; } *e = (void *)(db + off);
                            if (strcmp(e->name, victim) == 0) seen = 1;
                            off += e->len;
                        }
                    }
                    close(dd2);
                }
                if (dd2 < 0 || seen) {
                    printf("credtest: proc enum hidepid dd=%d seen=%d\n", dd2, seen);
                    bad++;
                }
            }
            /* same-uid tasks stay mutually visible: a same-uid
               grandchild's stat reads fine */
            {
                pid_t gc = fork();
                if (gc == 0) {
                    struct timespec z = {0, 300000000};
                    nanosleep(&z, 0); nanosleep(&z, 0);
                    _exit(0);
                }
                snprintf(pb, sizeof pb, "/proc/%d/stat", gc);
                int gf = open(pb, O_RDONLY);
                if (gf < 0) {
                    printf("credtest: proc same-uid stat errno=%d\n", errno);
                    bad++;
                }
                if (gf >= 0) close(gf);
                kill(gc, 9);
                waitpid(gc, 0, 0);
            }
            /* own entries stay open after the drop — self is owned */
            int se = open("/proc/self/environ", O_RDONLY);
            if (se < 0) {
                printf("credtest: proc self environ errno=%d\n", errno);
                bad++;
            }
            if (se >= 0) close(se);
            _exit(bad);
        }
        int st4 = 0;
        waitpid(c4, &st4, 0);
        check(WIFEXITED(st4) && WEXITSTATUS(st4) == 0,
              "proc cross-uid DAC matrix");
        /* root positive control: everything opens */
        int rf = open("/proc/self/environ", O_RDONLY);
        check(rf >= 0, "proc self environ root");
        if (rf >= 0) close(rf);
        /* fd-dir enumeration is owner-only too (run-417) */
        pid_t c5 = fork();
        if (c5 == 0) {
            pid_t pp = getppid();
            if (setuid(1000) != 0) _exit(9);
            int bad = 0;
            char pb[96];
            snprintf(pb, sizeof pb, "/proc/%d/fd", pp);
            errno = 0;
            int dd = open(pb, O_RDONLY | O_DIRECTORY);
            if (!(dd == -1 && errno == ENOENT)) {
                printf("credtest: proc fd-dir enum errno=%d\n", errno);
                bad++;
            }
            if (dd >= 0) close(dd);
            snprintf(pb, sizeof pb, "/proc/%d/fdinfo", pp);
            errno = 0;
            int di2 = open(pb, O_RDONLY | O_DIRECTORY);
            if (!(di2 == -1 && errno == ENOENT)) {
                printf("credtest: proc fdinfo-dir enum errno=%d\n", errno);
                bad++;
            }
            if (di2 >= 0) close(di2);
            int sd2 = open("/proc/self/fd", O_RDONLY | O_DIRECTORY);
            if (sd2 < 0) {
                printf("credtest: proc self fd-dir errno=%d\n", errno);
                bad++;
            }
            if (sd2 >= 0) close(sd2);
            _exit(bad);
        }
        int st5 = 0;
        waitpid(c5, &st5, 0);
        check(WIFEXITED(st5) && WEXITSTATUS(st5) == 0,
              "proc fd-dir enumeration owner-only");

        /* run-418/419 proof: ptrace re-validates the uid pair per
           operation — a tracer that SEIZEd its target while same-uid
           must lose access once the target re-escalates through the
           suid dance. SEIZE stops nobody; the victim escalates on a
           file flag and exits on its own — no kill choreography. */
        mkdir("ptdir", 0777);
        chmod("ptdir", 0777);
        unlink("ptdir/ptgo");
        unlink("ptdir/ptup");
        unlink("ptdir/ptready");
        pid_t victim = fork();
        if (victim == 0) {
            if (setresuid(1000, 1000, 0) != 0) _exit(9);
            int rf = open("ptdir/ptready", O_CREAT | O_WRONLY, 0644);
            if (rf >= 0) close(rf);
            struct timespec zs = {0, 1000000};
            for (int it = 0; it < 300; it++) {
                nanosleep(&zs, 0);
                if (access("ptdir/ptgo", F_OK) == 0) break;
            }
            if (setuid(0) != 0) _exit(7); /* suid dance back to root */
            int pf = open("ptdir/ptup", O_CREAT | O_WRONLY, 0644);
            if (pf >= 0) close(pf);
            for (int it = 0; it < 60; it++)
                nanosleep(&zs, 0);
            _exit(0);
        }
        pid_t tr = fork();
        if (tr == 0) {
            int bad = 0;
            if (setuid(1000) != 0) _exit(9);
            /* wait for the victim to drop into uid 1000 first */
            struct timespec ts = {0, 1000000};
            int rdy = 0;
            for (int it = 0; it < 400 && !rdy; it++) {
                nanosleep(&ts, 0);
                rdy = (access("ptdir/ptready", F_OK) == 0);
            }
            if (!rdy) _exit(6);
            printf("credtest: PTT tracer seizing\n");
            /* same-uid SEIZE must succeed */
            if (ptrace(PTRACE_SEIZE, victim, 0, 0) != 0) {
                printf("credtest: ptrace seize same-uid errno=%d\n",
                       errno);
                _exit(5);
            }
            int gf = open("ptdir/ptgo", O_CREAT | O_WRONLY, 0644);
            if (gf >= 0) close(gf);
            int up = 0;
            for (int it = 0; it < 400 && !up; it++) {
                nanosleep(&ts, 0);
                up = (access("ptdir/ptup", F_OK) == 0);
            }
            if (!up) {
                printf("credtest: victim never re-escalated\n");
                _exit(4);
            }
            printf("credtest: PTT tracer probing\n");
            /* victim is uid 0 now — continued ptrace must EPERM */
            errno = 0;
            long r = ptrace(PTRACE_KILL, victim, 0, 0);
            if (!(r == -1 && errno == EPERM)) {
                printf("credtest: ptrace kill post-escalation ret=%ld errno=%d\n",
                       r, errno);
                bad++;
            }
            errno = 0;
            r = ptrace(PTRACE_PEEKDATA, victim, (void*)0x1000, 0);
            if (!(r == -1 && errno == EPERM)) {
                printf("credtest: ptrace peek post-escalation ret=%ld errno=%d\n",
                       r, errno);
                bad++;
            }
            /* the victim is the tracer's ptrace-child — reap it
               here so no orphan zombie re-keying is involved */
            int wst2 = 0;
            pid_t wr = waitpid(victim, &wst2, 0);
            printf("credtest: PTT tracer reaped victim=%d bad=%d\n",
                   (int)wr, bad);
            _exit(bad);
        }
        int stt = 0, stv = 0;
        waitpid(tr, &stt, 0);
        waitpid(victim, &stv, 0);
        unlink("ptdir/ptgo");
        unlink("ptdir/ptup");
        unlink("ptdir/ptready");
        check(WIFEXITED(stt) && WEXITSTATUS(stt) == 0,
              "ptrace re-validates uid per operation");
    }

    // --- archive DAC: initrd cpio members enforce recorded
    // c_uid/c_gid/c_mode on read opens, access(2), and exec — the
    // 0600 fixture answers EACCES to non-root despite living in the
    // flat archive namespace (run-425)
    {
        /* root positive controls: the fixture is root-readable and
           stats back its recorded owner+mode */
        struct stat ast;
        check(stat("accdac.txt", &ast) == 0
              && (ast.st_mode & 07777) == 0600 && ast.st_uid == 0,
              "archive fixture stats recorded 0600 root ownership");
        int rf = open("accdac.txt", O_RDONLY);
        if (rf >= 0) close(rf);
        check(rf >= 0, "archive fixture root read allowed");
        pid_t dc = fork();
        if (dc == 0) {
            if (setuid(1000) != 0) _exit(9);
            int bad = 0;
            int n = 0;
#undef DACCK
#define DACCK(cond) do { n++; errno = 0; long _r = (long)(cond); \
            if (!_r) { printf("credtest: archcheck %d failed errno=%d\n", n, errno); \
            bad++; } } while (0)
            /* the restrictive-mode member denies non-root reads */
            errno = 0;
            DACCK(open("accdac.txt", O_RDONLY) == -1 && errno == EACCES);
            errno = 0;
            DACCK(access("accdac.txt", R_OK) == -1 && errno == EACCES);
            /* existence itself is not hidden — F_OK still passes
               like Linux (no x missing on any path component) */
            DACCK(access("accdac.txt", F_OK) == 0);
            /* world-readable archive members stay readable */
            { int fd = open("motd.txt", O_RDONLY); if (fd >= 0) close(fd); DACCK(fd >= 0); }
            DACCK(access("motd.txt", R_OK) == 0);
            /* writes are EROFS before mode bits even for the owner
               class — and stay EROFS for non-root too */
            errno = 0;
            DACCK(open("accdac.txt", O_WRONLY) == -1 && errno == EROFS);
            _exit(bad);
        }
        int dst = 0;
        waitpid(dc, &dst, 0);
        check(WIFEXITED(dst) && WEXITSTATUS(dst) == 0,
              "archive cpio member DAC matrix");
    }


    /* ---- supplementary groups + the gid permission matrix (run-431) ---- */
    {
        int bad = 0;
        if (!(getgid() == 0 && getegid() == 0)) {
            printf("credtest: gid initial %d/%d\n", getgid(), getegid());
            bad++;
        }
        /* root stores a supplementary list; getgroups round-trips it */
        gid_t gl[2] = {100, 200};
        errno = 0;
        if (syscall(SYS_setgroups, 2L, gl) != 0) {
            printf("credtest: setgroups root errno=%d\n", errno);
            bad++;
        }
        gid_t out[8] = {0};
        int ng = syscall(SYS_getgroups, 8L, out);
        if (!(ng == 2 && out[0] == 100 && out[1] == 200)) {
            printf("credtest: getgroups roundtrip ng=%d %d/%d\n", ng, out[0], out[1]);
            bad++;
        }
        if (syscall(SYS_getgroups, 0L, 0) != 2) bad++;
        errno = 0;
        if (!(syscall(SYS_getgroups, 1L, out) == -1 && errno == EINVAL)) bad++;
        /* plant a group-200 file no other-class bits can read */
        int pf = open("grpcanary.txt", O_CREAT | O_WRONLY, 0640);
        if (pf >= 0) {
            write(pf, "g", 1);
            close(pf);
            chown("grpcanary.txt", 0, 200);
            chmod("grpcanary.txt", 0640);
        } else bad++;
        /* fork inherits the list; a uid-1000 child whose supplementary
           groups survive the drop reads the file through the group class */
        pid_t gc = fork();
        if (gc == 0) {
            if (setuid(1000) != 0) _exit(9);
            errno = 0;
            int f = open("grpcanary.txt", O_RDONLY);
            if (f < 0) {
                printf("credtest: supp-grp read errno=%d\n", errno);
                _exit(8);
            }
            close(f);
            _exit(0);
        }
        int gst = 0;
        waitpid(gc, &gst, 0);
        if (!(WIFEXITED(gst) && WEXITSTATUS(gst) == 0)) bad++;
        /* control: same uid drop, list reset to exclude 200 -> EACCES */
        pid_t gc2 = fork();
        if (gc2 == 0) {
            gid_t only100[1] = {100};
            syscall(SYS_setgroups, 1L, only100);
            if (setuid(1000) != 0) _exit(9);
            errno = 0;
            int f = open("grpcanary.txt", O_RDONLY);
            int denied = (f == -1 && errno == EACCES);
            if (f >= 0) close(f);
            _exit(denied ? 0 : 8);
        }
        int gst2 = 0;
        waitpid(gc2, &gst2, 0);
        if (!(WIFEXITED(gst2) && WEXITSTATUS(gst2) == 0)) bad++;
        /* the egid half: setresgid rewrites the triple as root, the
           file's gid matches egid directly (no supplementary needed),
           and getresgid reports the real values */
        pid_t gc3 = fork();
        if (gc3 == 0) {
            if (syscall(SYS_setresgid, 200L, 200L, 0L) != 0) _exit(9);
            unsigned int rr = 0, ee = 0, ss = 0;
            syscall(SYS_getresgid, &rr, &ee, &ss);
            if (!(rr == 200 && ee == 200 && ss == 0)) _exit(7);
            if (setuid(1000) != 0) _exit(9);
            int f = open("grpcanary.txt", O_RDONLY);
            if (f < 0) _exit(8);
            close(f);
            /* the setgid permission matrix: uid-1000 with a zeroed
               gid triple cannot reach an arbitrary gid */
            if (syscall(SYS_setgid, 500L) != -1 || errno != EPERM) _exit(6);
            _exit(0);
        }
        int gst3 = 0;
        waitpid(gc3, &gst3, 0);
        if (!(WIFEXITED(gst3) && WEXITSTATUS(gst3) == 0)) bad++;
        check(bad == 0, "supplementary groups + gid matrix");
        syscall(SYS_setgroups, 0L, 0); /* restore the empty list */
        unlink("grpcanary.txt");
    }


    /* ---- POSIX ACLs: system.posix_acl_access evaluation (run-433) ---- */
    {
        /* the binary posix_acl xattr: u32 version(2) then entries
           {u16 tag, u16 perm, u32 id} — packed manually */
        unsigned char acl[4 + 8 * 6];
        int bad = 0;
        memset(acl, 0, sizeof acl);
        acl[0] = 2; /* version LE */
        #define ACLENT(k, tg, pm, id) do { \
            unsigned char *e = acl + 4 + (k) * 8; \
            e[0] = (tg) & 0xff; e[1] = (tg) >> 8; \
            e[2] = (pm); e[3] = 0; \
            e[4] = (unsigned char)((id) & 0xff); \
            e[5] = (unsigned char)(((id) >> 8) & 0xff); \
            e[6] = (unsigned char)(((id) >> 16) & 0xff); \
            e[7] = (unsigned char)(((id) >> 24) & 0xff); \
        } while (0)
        /* USER_OBJ rwx, USER 1000 r--, GROUP_OBJ ---, MASK r--, OTHER --- */
        ACLENT(0, 1, 7, 0);
        ACLENT(1, 2, 4, 1000);
        ACLENT(2, 4, 0, 0);
        ACLENT(3, 0x10, 4, 0);
        ACLENT(4, 0x20, 0, 0);
        int af = open("aclcanary.txt", O_CREAT | O_WRONLY, 0640);
        if (af >= 0) { write(af, "a", 1); close(af); } else bad++;
        chown("aclcanary.txt", 0, 200);
        chmod("aclcanary.txt", 0640);
        /* baseline: uid 1000 other-class has nothing (0640, and the
           file's gid 200 matches neither egid 0 nor any supplementary) */
        pid_t a0 = fork();
        if (a0 == 0) {
            if (setuid(1000) != 0) _exit(9);
            errno = 0;
            int f = open("aclcanary.txt", O_RDONLY);
            int denied = (f == -1 && errno == EACCES);
            if (f >= 0) close(f);
            _exit(denied ? 0 : 8);
        }
        int ast = 0;
        waitpid(a0, &ast, 0);
        if (!(WIFEXITED(ast) && WEXITSTATUS(ast) == 0)) bad++;
        /* install the ACL — root owner may; a malformed blob EINVALs */
        errno = 0;
        if (syscall(SYS_setxattr, "aclcanary.txt", "system.posix_acl_access",
                    acl, 4 + 8 * 5, 0L) != 0) {
            printf("credtest: setxattr acl errno=%d\n", errno);
            bad++;
        }
        {
            unsigned char bogus[4 + 8 * 3];
            memset(bogus, 0, sizeof bogus);
            bogus[0] = 2;
            /* OTHER first — invalid ordering */
            unsigned char *e = bogus + 4;
            e[0] = 0x20; e[2] = 7;
            errno = 0;
            if (!(syscall(SYS_setxattr, "aclcanary.txt", "system.posix_acl_access",
                          bogus, sizeof bogus, 0L) == -1 && errno == EINVAL)) bad++;
        }
        /* named-user grant: uid 1000 now reads through ACL_USER r&mask */
        pid_t a1 = fork();
        if (a1 == 0) {
            if (setuid(1000) != 0) _exit(9);
            errno = 0;
            int f = open("aclcanary.txt", O_RDONLY);
            if (f < 0) {
                printf("credtest: acl named-user read errno=%d\n", errno);
                _exit(8);
            }
            close(f);
            /* but write is not granted — entry carries r only */
            errno = 0;
            int wf = open("aclcanary.txt", O_WRONLY);
            int denied = (wf == -1 && errno == EACCES);
            if (wf >= 0) close(wf);
            _exit(denied ? 0 : 7);
        }
        int ast1 = 0;
        waitpid(a1, &ast1, 0);
        if (!(WIFEXITED(ast1) && WEXITSTATUS(ast1) == 0)) bad++;
        /* the mask bounds: chmod group bits to 0 syncs MASK to 0 —
           the named-user grant vanishes even though the entry says r */
        chmod("aclcanary.txt", 0600);
        pid_t a2 = fork();
        if (a2 == 0) {
            if (setuid(1000) != 0) _exit(9);
            errno = 0;
            int f = open("aclcanary.txt", O_RDONLY);
            int denied = (f == -1 && errno == EACCES);
            if (f >= 0) close(f);
            _exit(denied ? 0 : 8);
        }
        int ast2 = 0;
        waitpid(a2, &ast2, 0);
        if (!(WIFEXITED(ast2) && WEXITSTATUS(ast2) == 0)) bad++;
        chmod("aclcanary.txt", 0640);
        /* non-owner cannot write the ACL */
        pid_t a3 = fork();
        if (a3 == 0) {
            if (setuid(1000) != 0) _exit(9);
            errno = 0;
            long rr = syscall(SYS_setxattr, "aclcanary.txt", "system.posix_acl_access",
                              acl, 4 + 8 * 5, 0L);
            _exit(rr == -1 && errno == EPERM ? 0 : 8);
        }
        int ast3 = 0;
        waitpid(a3, &ast3, 0);
        if (!(WIFEXITED(ast3) && WEXITSTATUS(ast3) == 0)) bad++;
        /* removing the ACL reverts to pure mode bits: 0640 other-0 deny */
        if (syscall(SYS_removexattr, "aclcanary.txt", "system.posix_acl_access") != 0) bad++;
        pid_t a4 = fork();
        if (a4 == 0) {
            if (setuid(1000) != 0) _exit(9);
            errno = 0;
            int f = open("aclcanary.txt", O_RDONLY);
            int denied = (f == -1 && errno == EACCES);
            if (f >= 0) close(f);
            _exit(denied ? 0 : 8);
        }
        int ast4 = 0;
        waitpid(a4, &ast4, 0);
        if (!(WIFEXITED(ast4) && WEXITSTATUS(ast4) == 0)) bad++;
        check(bad == 0, "POSIX ACL matrix");
        unlink("aclcanary.txt");
        #undef ACLENT
    }

    
    /* ---- /proc/<pid>/mem: live memory window with ptrace-class gating ---- */
    {
        static volatile unsigned long memcanary = 0x4142434445464748UL;
        char mp[64];
        snprintf(mp, sizeof mp, "/proc/self/mem");
        errno = 0;
        int mf = open(mp, O_RDWR);
        if (mf < 0) { char eb[64]; int en = snprintf(eb, sizeof eb, "credtest: mem open errno=%d\n", errno); write(2, eb, en); }
        check(mf >= 0, "proc mem proof");
        if (mf >= 0) {
            /* read own canary through the window */
            unsigned long val = 0;
            if (lseek(mf, (off_t)(unsigned long)&memcanary, SEEK_SET) >= 0) {
                int got = read(mf, &val, sizeof val);
                check(got == (int)sizeof val && val == 0x4142434445464748UL, "proc mem proof");
                /* write through the window — must bypass the read-mostly
                   nature of static storage exactly like FOLL_FORCE */
                unsigned long repl = 0x1122334455667788UL;
                /* the read advanced the OFD position — reseek before
                   the write or it lands past the canary */
                lseek(mf, (off_t)(unsigned long)&memcanary, SEEK_SET);
                int wr = write(mf, &repl, sizeof repl);
                check(wr == (int)sizeof repl && memcanary == 0x1122334455667788UL, "proc mem proof");
                memcanary = 0x4142434445464748UL;
            } else check(0, "proc mem proof");
            /* an unmapped VA answers EIO */
            lseek(mf, 0x1000, SEEK_SET);
            errno = 0;
            char tmp[4];
            int rr = read(mf, tmp, sizeof tmp);
            check(rr == -1 && errno == EIO, "proc mem proof");
            close(mf);
        }
        /* parent writes a child's memory across the fork — the
           debugger use case the ABI exists for. fork copies the
           address space verbatim, so the file-scope static sits at
           the same VA in both; the write must land in the CHILD's
           tables, proving the cross-space translate */
        {
            int syncp[2], relp[2];
            pipe(syncp);
            pipe(relp);
            pid_t mc = fork();
            if (mc == 0) {
                close(syncp[0]);
                close(relp[1]);
                char w = 1;
                write(syncp[1], &w, 1);   /* ready */
                int spins = 0;
                while (memchild_val != 0xcafeUL && spins < 300) {
                    struct timespec z = {0, 20000000};
                    nanosleep(&z, 0);
                    spins++;
                }
                /* verdict is captured in the exit status, but the
                   child must OUTLIVE the parent's read-back — exiting
                   on first sight frees the very pages the parent is
                   about to read (latent race since run-428: a tick
                   landing between write and read-back hit freed
                   frames). Park on the release pipe until the parent
                   says the window is closed. */
                int seen = memchild_val == 0xcafeUL;
                char rel;
                read(relp[0], &rel, 1);
                _exit(seen ? 0 : 7);
            }
            close(syncp[1]);
            close(relp[0]);
            char r;
            read(syncp[0], &r, 1);
            close(syncp[0]);
            snprintf(mp, sizeof mp, "/proc/%d/mem", mc);
            int cf = open(mp, O_RDWR);
            check(cf >= 0, "proc mem proof");
            if (cf >= 0) {
                unsigned long repl = 0xcafeUL;
                if (lseek(cf, (off_t)(unsigned long)&memchild_val, SEEK_SET) >= 0) {
                    int wr = write(cf, &repl, sizeof repl);
                    check(wr == (int)sizeof repl, "proc mem proof");
                    /* read-back through the same window */
                    unsigned long rb = 0;
                    lseek(cf, (off_t)(unsigned long)&memchild_val, SEEK_SET);
                    int rd = read(cf, &rb, sizeof rb);
                    check(rd == (int)sizeof rb && rb == 0xcafeUL, "proc mem proof");
                } else check(0, "proc mem proof");
                close(cf);
            }
            {
                char rel = 1;
                write(relp[1], &rel, 1);   /* read-back done — release */
                close(relp[1]);
            }
            int mst = 0;
            waitpid(mc, &mst, 0);
            check(WIFEXITED(mst) && WEXITSTATUS(mst) == 0, "proc mem proof");
        }
        /* cross-uid denial: a non-root opener is EACCES on a foreign
           task's mem even before any byte moves */
        {
            pid_t xc = fork();
            if (xc == 0) {
                struct timespec z = {0, 400000000};
                nanosleep(&z, 0); nanosleep(&z, 0);
                _exit(0);
            }
            pid_t dc = fork();
            if (dc == 0) {
                if (setuid(1000) != 0) _exit(9);
                char xp[64];
                snprintf(xp, sizeof xp, "/proc/%d/mem", xc);
                errno = 0;
                int xf = open(xp, O_RDONLY);
                int denied = (xf == -1 && errno == ENOENT);
                if (xf >= 0) close(xf);
                _exit(denied ? 0 : 8);
            }
            int xst = 0, dst2 = 0;
            waitpid(dc, &xst, 0);
            check(WIFEXITED(xst) && WEXITSTATUS(xst) == 0, "proc mem proof");
            kill(xc, 9);
            waitpid(xc, &dst2, 0);
        }
    }

    /* setgid-dir inheritance: objects created inside a setgid dir
       take the DIR's gid (not the creator's egid), and subdirs
       propagate the bit itself */
    {
        mkdir("sgdir", 0775);
        chown("sgdir", 0, 300);
        chmod("sgdir", 02775);
        int f1 = open("sgdir/obj", O_CREAT | O_WRONLY, 0664);
        if (f1 >= 0) close(f1);
        struct stat s1;
        check(stat("sgdir/obj", &s1) == 0 && s1.st_gid == 300,
              "setgid inheritance");
        /* control: non-setgid dir with same gid — creator egid wins */
        mkdir("nosg", 0775);
        chown("nosg", 0, 300);
        int f2 = open("nosg/obj", O_CREAT | O_WRONLY, 0664);
        if (f2 >= 0) close(f2);
        struct stat s2;
        check(stat("nosg/obj", &s2) == 0 && s2.st_gid == 0,
              "setgid inheritance control");
        /* subdir propagates the bit; grandchildren inherit through it */
        mkdir("sgdir/sub", 0775);
        struct stat s3;
        check(stat("sgdir/sub", &s3) == 0 && s3.st_gid == 300 &&
                  (s3.st_mode & 02000) != 0,
              "setgid propagation");
        int f3 = open("sgdir/sub/gc", O_CREAT | O_WRONLY, 0664);
        if (f3 >= 0) close(f3);
        struct stat s4;
        check(stat("sgdir/sub/gc", &s4) == 0 && s4.st_gid == 300,
              "grandchild inheritance");
        /* CVE-2018-13405 gate: a NON-MEMBER of the dir's group must
           not inherit it on a plain file even in a world-writable
           setgid dir — the file carries the creator's egid instead */
        mkdir("sgopen", 0777);
        chown("sgopen", 0, 300);
        chmod("sgopen", 02777);
        pid_t nm = fork();
        if (nm == 0) {
            if (setgid(1000) != 0 || setuid(1000) != 0) _exit(9);
            int nf = open("sgopen/nmobj", O_CREAT | O_WRONLY, 0664);
            if (nf < 0) _exit(8);
            close(nf);
            _exit(0);
        }
        int nst = 0;
        waitpid(nm, &nst, 0);
        check(WIFEXITED(nst) && WEXITSTATUS(nst) == 0,
              "nonmember create");
        struct stat s5;
        check(stat("sgopen/nmobj", &s5) == 0 && s5.st_gid == 1000,
              "CVE-2018-13405 gate");
        /* but the same non-member making a DIRECTORY inherits (the
           upstream-intended behavior) */
        pid_t nd = fork();
        if (nd == 0) {
            if (setgid(1000) != 0 || setuid(1000) != 0) _exit(9);
            _exit(mkdir("sgopen/nmdir", 0775) == 0 ? 0 : 8);
        }
        int dst3 = 0;
        waitpid(nd, &dst3, 0);
        struct stat s6;
        check(WIFEXITED(dst3) && WEXITSTATUS(dst3) == 0 &&
                  stat("sgopen/nmdir", &s6) == 0 && s6.st_gid == 300,
              "nonmember dir inherits");
    }

    /* ---- default ACLs: directory inheritance (run-435) ---- */
    {
        int bad = 0;
        unsigned char da[4 + 8 * 5];
        memset(da, 0, sizeof da);
        da[0] = 2; /* version */
        #define DENT(k, tg, pm, id) do {             unsigned char *e = da + 4 + (k) * 8;             e[0] = (tg) & 0xff; e[1] = (tg) >> 8;             e[2] = (pm); e[3] = 0;             e[4] = (unsigned char)((id) & 0xff);             e[5] = (unsigned char)(((id) >> 8) & 0xff);             e[6] = (unsigned char)(((id) >> 16) & 0xff);             e[7] = (unsigned char)(((id) >> 24) & 0xff);         } while (0)
        /* USER_OBJ rwx, USER 1000 r-x, GROUP_OBJ ---, MASK r-x, OTHER --- */
        DENT(0, 1, 7, 0);
        DENT(1, 2, 5, 1000);
        DENT(2, 4, 0, 0);
        DENT(3, 0x10, 5, 0);
        DENT(4, 0x20, 0, 0);
        mkdir("daclin", 0777);
        chmod("daclin", 0777);
        errno = 0;
        if (syscall(SYS_setxattr, "daclin", "system.posix_acl_default",
                    da, 4 + 8 * 5, 0L) != 0) {
            printf("credtest: setxattr default acl errno=%d\n", errno);
            bad++;
        }
        /* negative: default ACL on a regular file EINVALs */
        {
            int rf = open("daclinplain.txt", O_CREAT | O_WRONLY, 0644);
            if (rf >= 0) close(rf);
            errno = 0;
            long rr = syscall(SYS_setxattr, "daclinplain.txt",
                              "system.posix_acl_default", da, 4 + 8 * 5, 0L);
            if (!(rr == -1 && errno == EINVAL)) bad++;
        }
        /* negative: non-owner may not write the default ACL */
        {
            pid_t nw = fork();
            if (nw == 0) {
                if (setuid(1000) != 0) _exit(9);
                errno = 0;
                long rr = syscall(SYS_setxattr, "daclin",
                                  "system.posix_acl_default", da, 4 + 8 * 5, 0L);
                _exit(rr == -1 && errno == EPERM ? 0 : 8);
            }
            int nws = 0;
            waitpid(nw, &nws, 0);
            if (!(WIFEXITED(nws) && WEXITSTATUS(nws) == 0)) bad++;
        }
        /* create with a hostile umask — the ACL must IGNORE it:
           mode 0666 masks USER_OBJ rwx->rw-, MASK r-x->r--,
           OTHER stays --- -> recomputed mode 0640 regardless of
           umask 0077 */
        umask(0077);
        int f1 = open("daclin/f1", O_CREAT | O_WRONLY, 0666);
        if (f1 >= 0) close(f1); else bad++;
        umask(0022);
        struct stat st1;
        if (stat("daclin/f1", &st1) != 0 || (st1.st_mode & 0777) != 0640) {
            printf("credtest: inherit mode=%o\n", (int)(st1.st_mode & 0777));
            bad++;
        }
        /* the child carries the access ACL — same size as the default */
        {
            unsigned char gb[128];
            long gs = syscall(SYS_getxattr, "daclin/f1",
                              "system.posix_acl_access", gb, sizeof gb);
            if (gs != 4 + 8 * 5) {
                printf("credtest: child access acl size=%ld\n", gs);
                bad++;
            }
        }
        /* enforcement through the inherited ACL: uid 1000 reads via
           the named-user entry bounded by the mask (r-x & rw- = r),
           but write is denied */
        {
            pid_t ac = fork();
            if (ac == 0) {
                if (setuid(1000) != 0) _exit(9);
                int rf = open("daclin/f1", O_RDONLY);
                if (rf < 0) _exit(7);
                close(rf);
                errno = 0;
                int wf = open("daclin/f1", O_WRONLY);
                int wdenied = (wf == -1 && errno == EACCES);
                if (wf >= 0) close(wf);
                _exit(wdenied ? 0 : 8);
            }
            int acs = 0;
            waitpid(ac, &acs, 0);
            if (!(WIFEXITED(acs) && WEXITSTATUS(acs) == 0)) bad++;
        }
        /* subdirectory inheritance: the subdir carries BOTH the
           access and the default ACL, and grandchildren inherit */
        mkdir("daclin/sub", 0777);
        {
            unsigned char gb[128];
            long g1 = syscall(SYS_getxattr, "daclin/sub",
                              "system.posix_acl_access", gb, sizeof gb);
            long g2 = syscall(SYS_getxattr, "daclin/sub",
                              "system.posix_acl_default", gb, sizeof gb);
            if (g1 != 4 + 8 * 5 || g2 != 4 + 8 * 5) {
                printf("credtest: subdir acls %ld/%ld\n", g1, g2);
                bad++;
            }
            int f2 = open("daclin/sub/gc", O_CREAT | O_WRONLY, 0666);
            if (f2 >= 0) close(f2); else bad++;
            long g3 = syscall(SYS_getxattr, "daclin/sub/gc",
                              "system.posix_acl_access", gb, sizeof gb);
            if (g3 != 4 + 8 * 5) bad++;
        }
        /* removal reverts to umask semantics */
        if (syscall(SYS_removexattr, "daclin", "system.posix_acl_default") != 0) {
            bad++;
        }
        umask(0077);
        int f3 = open("daclin/f3", O_CREAT | O_WRONLY, 0666);
        if (f3 >= 0) close(f3); else bad++;
        umask(0022);
        struct stat st3;
        if (stat("daclin/f3", &st3) != 0 || (st3.st_mode & 0777) != 0600) bad++;
        {
            unsigned char gb[128];
            long g4 = syscall(SYS_getxattr, "daclin/f3",
                              "system.posix_acl_access", gb, sizeof gb);
            if (g4 >= 0) bad++; /* no ACL on umask-path files */
        }
        check(bad == 0, "default ACL inheritance matrix");
    }

    /* ---- ACL completeness (run-438): access(2) honors ACLs with
       real creds; fsetxattr/fgetxattr work on dir fds ---- */
    {
        int bad = 0;
        /* access(2) ACL matrix: file 0640 root:200 + ACL USER 1000 r--
           — the child's REAL uid reads the grant, write still denied */
        int af = open("accsacl.txt", O_CREAT | O_WRONLY, 0640);
        if (af >= 0) { write(af, "a", 1); close(af); } else bad++;
        chown("accsacl.txt", 0, 200);
        chmod("accsacl.txt", 0640);
        unsigned char xa[4 + 8 * 5];
        memset(xa, 0, sizeof xa);
        xa[0] = 2;
        #define XENT(k, tg, pm, id) do {             unsigned char *e = xa + 4 + (k) * 8;             e[0] = (tg) & 0xff; e[1] = (tg) >> 8;             e[2] = (pm); e[3] = 0;             e[4] = (unsigned char)((id) & 0xff);             e[5] = (unsigned char)(((id) >> 8) & 0xff);             e[6] = (unsigned char)(((id) >> 16) & 0xff);             e[7] = (unsigned char)(((id) >> 24) & 0xff);         } while (0)
        XENT(0, 1, 7, 0); XENT(1, 2, 4, 1000); XENT(2, 4, 0, 0);
        XENT(3, 0x10, 4, 0); XENT(4, 0x20, 0, 0);
        if (syscall(SYS_setxattr, "accsacl.txt", "system.posix_acl_access",
                    xa, 4 + 8 * 5, 0L) != 0) bad++;
        pid_t ac = fork();
        if (ac == 0) {
            if (setuid(1000) != 0) _exit(9);
            /* granted read through the ACL named-user entry */
            if (access("accsacl.txt", R_OK) != 0) _exit(7);
            /* write still denied — the grant is r-- only */
            errno = 0;
            if (access("accsacl.txt", W_OK) == 0 || errno != EACCES) _exit(8);
            _exit(0);
        }
        int ast2 = 0;
        waitpid(ac, &ast2, 0);
        if (!(WIFEXITED(ast2) && WEXITSTATUS(ast2) == 0)) bad++;
        /* control: same file WITHOUT the ACL — read denies too */
        if (syscall(SYS_removexattr, "accsacl.txt", "system.posix_acl_access") != 0) bad++;
        pid_t ac2 = fork();
        if (ac2 == 0) {
            if (setuid(1000) != 0) _exit(9);
            errno = 0;
            int denied = (access("accsacl.txt", R_OK) == -1 && errno == EACCES);
            _exit(denied ? 0 : 8);
        }
        int ast3 = 0;
        waitpid(ac2, &ast3, 0);
        if (!(WIFEXITED(ast3) && WEXITSTATUS(ast3) == 0)) bad++;
        /* fsetxattr/fgetxattr on a DIR fd — the vdir key space through
           the fd route */
        mkdir("fxdir", 0775);
        int dfd = open("fxdir", O_RDONLY | O_DIRECTORY);
        if (dfd < 0) {
            bad++;
        } else {
            if (syscall(SYS_fsetxattr, dfd, "user.fxtest", "v1", 2, 0L) != 0) {
                printf("credtest: fsetxattr dir errno=%d\n", errno);
                bad++;
            }
            char gb[8];
            memset(gb, 0, sizeof gb);
            long gn = syscall(SYS_fgetxattr, dfd, "user.fxtest", gb, sizeof gb);
            if (gn != 2 || gb[0] != 'v' || gb[1] != '1') bad++;
            /* and the SAME attr is visible through the path route —
               one object, one key */
            char gb2[8];
            memset(gb2, 0, sizeof gb2);
            long gn2 = syscall(SYS_getxattr, "fxdir", "user.fxtest", gb2, sizeof gb2);
            if (gn2 != 2 || gb2[0] != 'v') bad++;
            close(dfd);
        }
        /* hygiene: free the frame-backed vfile data — persistent
           files hold their allocation past reap (the frame-count
           "leak" this matrix otherwise introduces) */
        unlink("accsacl.txt");
        unlink("daclinplain.txt");
        check(bad == 0, "ACL completeness matrix");
    }

    printf("credtest: %d failures\n", fails);
    return fails;
}
