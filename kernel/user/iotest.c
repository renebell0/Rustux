// iotest — compiled file-I/O ABI proof: the syscalls a real glibc
// program actually uses for file work: openat(257) behind fopen,
// pread64(17), lseek(8), fcntl(72) FD flags, dup3(292), and the
// archive's honest EROFS/EINVAL answers. Same check() convention
// as parent.c — exit status is the failure count.
// motd.txt = "MOTD: greetings from the Rustux initrd filesystem\r\n"
// so "greetings" sits at byte 6 and "from" at byte 16.
#define _GNU_SOURCE
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>
#include <sys/select.h>
#include <sys/ioctl.h>
#include <termios.h>
#include <poll.h>
#include <signal.h>
#include <sys/epoll.h>
#include <sys/inotify.h>
#include <sys/wait.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <sys/vfs.h>
#include <sys/eventfd.h>
#include <sys/timerfd.h>
#include <sys/syscall.h>
#include <sys/auxv.h>
#include <time.h>
#include <utime.h>

#ifndef TIOCSTI
#define TIOCSTI 0x5412
#endif

static int fails;
static volatile sig_atomic_t ttyio_hits, ttyio2_hits;

static void ttyio_onio(int sig) {
    if (sig == SIGUSR1) ttyio_hits++;
    else ttyio2_hits++;
}

static void say(const char *s) {
    if (write(1, s, strlen(s)) < 0) { /* ignore */ }
}

#ifndef SYS_statx
#define SYS_statx 332
#endif
static int xstatx(int dfd, const char *p, int f, unsigned m,
                  struct statx *s) {
    return syscall(SYS_statx, dfd, p, f, m, s);
}

static void check(int ok, const char *what) {
    char buf[80];
    int n = snprintf(buf, sizeof(buf), "iotest: %-28s %s\n",
                     what, ok ? "ok" : "FAIL");
    say(buf);
    if (!ok) fails++;
}

/* run-565: count space-separated tokens on one line (no leading or
 * trailing space); -1 if the line is missing. Used to prove a
 * /proc/net header line and its values line carry the same field
 * count, so a misaligned live column cannot hide. */
static int line_tokens(const char *s) {
    const char *e;
    int n = 0, in = 0;
    if (!s || !(e = strchr(s, '\n'))) return -1;
    for (const char *p = s; p < e; p++) {
        if (*p == ' ') in = 0;
        else if (!in) { in = 1; n++; }
    }
    return n;
}

/* run-565: numeric value of column `name` in a header/values line
 * pair (`hdr` points at the header line, `val` at the values line).
 * -1 when the column is missing or unreadable. */
static long long col_value(const char *hdr, const char *val,
                           const char *name) {
    int idx = -1, i = 0;
    const char *p = hdr;
    size_t nlen = strlen(name);
    if (!hdr || !val) return -1;
    while (*p && *p != '\n') {
        const char *e = p;
        while (*e && *e != ' ' && *e != '\n') e++;
        if ((size_t)(e - p) == nlen && strncmp(p, name, nlen) == 0)
            idx = i;
        i++;
        p = (*e == ' ') ? e + 1 : e;
    }
    if (idx < 0) return -1;
    p = val;
    i = 0;
    while (i < idx && *p && *p != '\n') {
        while (*p && *p != ' ' && *p != '\n') p++;
        if (*p == ' ') p++;
        i++;
    }
    long long v = -1;
    if (*p && *p != '\n') (void)sscanf(p, "%lld", &v);
    return v;
}

int main(void) {
    char buf[128];

    say("iotest: file-io abi checks\n");

    /* fopen -> openat(AT_FDCWD, "motd.txt", O_RDONLY|O_CLOEXEC) */
    FILE *f = fopen("motd.txt", "r");
    check(f != NULL, "fopen motd.txt");
    if (f) {
        char line[64] = {0};
        check(fgets(line, sizeof(line), f) != NULL &&
              strstr(line, "greetings") != NULL, "fgets motd line");
        check(fclose(f) == 0, "fclose");
    }

    /* openat + O_CLOEXEC + pread (no offset movement) */
    int fd = openat(AT_FDCWD, "motd.txt", O_RDONLY | O_CLOEXEC);
    check(fd >= 0, "openat O_CLOEXEC");
    if (fd >= 0) {
        memset(buf, 0, sizeof(buf));
        long n = pread(fd, buf, 9, 6);
        check(n == 9 && memcmp(buf, "greetings", 9) == 0, "pread offset 6");
        /* pread must NOT have moved the shared position */
        check(lseek(fd, 0, SEEK_CUR) == 0, "pread keeps pos");
        /* lseek SET/CUR/END + read */
        check(lseek(fd, 16, SEEK_SET) == 16, "lseek SEEK_SET");
        memset(buf, 0, sizeof(buf));
        n = read(fd, buf, 4);
        check(n == 4 && memcmp(buf, "from", 4) == 0, "read after lseek");
        check(lseek(fd, -1, SEEK_END) > 0, "lseek SEEK_END");

        /* fcntl: F_GETFD sees the CLOEXEC bit set at open */
        check(fcntl(fd, F_GETFD) == FD_CLOEXEC, "fcntl GETFD cloexec");
        check(fcntl(fd, F_SETFD, 0) == 0, "fcntl SETFD clear");
        check(fcntl(fd, F_GETFD) == 0, "fcntl GETFD clear");
        check(fcntl(fd, F_GETFL) == O_RDONLY, "fcntl GETFL rdonly");

        /* dup3 O_CLOEXEC: new fd carries the bit */
        int fd2 = dup3(fd, fd + 1, O_CLOEXEC);
        check(fd2 == fd + 1, "dup3 slot");
        check(fd2 >= 0 && fcntl(fd2, F_GETFD) == FD_CLOEXEC,
              "dup3 keeps cloexec");
        /* plain dup must NOT inherit the bit */
        int fd3 = dup(fd);
        check(fd3 >= 0 && fcntl(fd3, F_GETFD) == 0, "dup clears cloexec");
        close(fd2); close(fd3); close(fd);
    }

    /* /dev/tty — the controlling terminal device: this session owns
       the console so it must open and answer tty ioctls. */
    int tfd = open("/dev/tty", O_RDWR);
    check(tfd >= 0, "open /dev/tty");
    if (tfd >= 0) {
        struct termios tio;
        check(ioctl(tfd, TCGETS, &tio) == 0, "tcgets on /dev/tty");
        close(tfd);
    }

    /* tty SIGIO + TIOCSTI — fd 0 (Stdin), the Console OFD, and
       major-5 Dev nodes (/dev/tty, /dev/console) are all bound to
       the shared ldisc input queue; Linux fasync's them and signals
       on input arrival. TIOCSTI injects a byte through the real
       line discipline, so arming O_ASYNC on fd 0 and injecting on a
       /dev/console fd proves end-to-end: SIGIO fires and the byte
       reads back cooked. */
    {
        struct sigaction sa;
        memset(&sa, 0, sizeof(sa));
        sa.sa_handler = ttyio_onio;
        sigaction(SIGUSR1, &sa, NULL);
        sigaction(SIGUSR2, &sa, NULL);
        int fl0 = fcntl(0, F_GETFL);
        check(fl0 >= 0 && fcntl(0, F_SETOWN, getpid()) == 0 &&
              fcntl(0, F_SETSIG, SIGUSR1) == 0 &&
              fcntl(0, F_SETFL, (fl0 | O_NONBLOCK) & ~O_ASYNC) == 0,
              "tty sigio fd0 setup");
        /* drain any stale input so the injected line is alone */
        while (read(0, buf, sizeof(buf)) > 0) {}
        /* O_NONBLOCK is already set on fd 0 — an empty ldisc queue
           must answer EAGAIN, never park (the nb arm of
           tty_input_read) */
        errno = 0;
        check(read(0, buf, 1) < 0 && errno == EAGAIN,
              "tty nonblock read EAGAIN");
        check(fcntl(0, F_SETFL, (fl0 | O_NONBLOCK) | O_ASYNC) == 0 &&
              (fcntl(0, F_GETFL) & O_ASYNC) != 0,
              "tty sigio fd0 O_ASYNC sticks");
        int cfd = open("/dev/console", O_RDWR | O_NONBLOCK);
        check(cfd >= 0, "tty sigio open /dev/console");
        if (cfd >= 0) {
            check(fcntl(cfd, F_SETOWN, getpid()) == 0 &&
                  fcntl(cfd, F_SETSIG, SIGUSR2) == 0 &&
                  fcntl(cfd, F_SETFL,
                        fcntl(cfd, F_GETFL) | O_ASYNC) == 0 &&
                  (fcntl(cfd, F_GETFL) & O_ASYNC) != 0,
                  "tty sigio console O_ASYNC sticks");
        }
        /* /dev/null stays non-fasync — the Dev arm must not overreach */
        int nfd = open("/dev/null", O_RDWR);
        if (nfd >= 0) {
            check(fcntl(nfd, F_SETFL,
                        fcntl(nfd, F_GETFL) | O_ASYNC) == 0 &&
                  (fcntl(nfd, F_GETFL) & O_ASYNC) == 0,
                  "tty sigio /dev/null drops O_ASYNC");
            close(nfd);
        }
        ttyio_hits = 0;
        /* The queue is shared with every blocked stdin reader in
           the suite — a thief can eat a whole line, so retry the
           exchange a few times like termtest's DSR loop; a
           one-shot thief exits after its bite and later attempts
           land clean. */
        /* FIONREAD depth delta is the thief-proof proof: canonical
           bytes sit in LINEBUF (invisible to FIONREAD) until the
           '\n' flush lands them in READY atomically, and the woken
           thieves can't run until the next schedule — our ioctl
           pair sees the full delta. A read() race lost this check
           a whole gate: the pre-read sleep handed thieves the line. */
        int line_ok = 0;
        for (int attempt = 0; attempt < 8 && !line_ok; attempt++) {
            int depth_pre = 0;
            ioctl(0, FIONREAD, &depth_pre);
            char inj;
            for (int l = 0; l < 4; l++) {
                for (int i = 0; i < 30; i++) {
                    inj = 'x';
                    if (ioctl(cfd, TIOCSTI, &inj) != 0) break;
                }
                inj = '\n';
                if (ioctl(cfd, TIOCSTI, &inj) != 0) break;
            }
            inj = '\n';
            if (ioctl(cfd, TIOCSTI, &inj) != 0) continue;
            int depth_post = 0;
            ioctl(0, FIONREAD, &depth_post);
            if (depth_pre >= 0 && depth_post - depth_pre >= 100)
                line_ok = 1;
            /* drain what we can — thieves may take the rest; the
               depth delta already proved arrival */
            while (read(0, buf, sizeof(buf)) > 0) {}
            usleep(50000);
        }
        check(ttyio_hits >= 1, "tty sigio fd0 on input");
        if (cfd >= 0)
            check(ttyio2_hits >= 1, "tty sigio console on input");
        check(line_ok, "tty tiocsti input queued");
        /* TIOCSTI must also wake poll/select/epoll waiters — the
           inject path bypasses stdin_pump, so it owes its own
           wake_pollers rescan. A child injects a long line while
           the parent sits in poll(2) on fd 0. */
        {
            /* Block the SIGIO signals so a delivered SIGUSR1/2 can't
               -EINTR the poll — this check isolates the
               wake_pollers path, not signal interruption. */
            sigset_t b, om;
            sigemptyset(&b);
            sigaddset(&b, SIGUSR1);
            sigaddset(&b, SIGUSR2);
            sigprocmask(SIG_BLOCK, &b, &om);
            pid_t kp = fork();
            if (kp == 0) {
                usleep(200000);
                char zj = 'z', nl = '\n';
                int bad = 0;
                /* Keep lines landing for most of the poll window —
                   a concurrent suite stdin reader can legally win
                   a completed line before the parent's scan (the
                   "thief" the drain comment below names), which a
                   one-shot burst could never recover from. 60 x
                   50ms < the 5s deadline; the parent kills the
                   injector once it wakes. Exit code = first failing
                   ioctl errno so a stillborn inject is diagnosable
                   in the suite log (ENOTTY/EPERM surface there). */
                for (int i = 0; i < 60; i++) {
                    /* Four complete lines per burst — a thief's
                       read(2) retires one canonical line per call,
                       so one stolen line can't empty the queue
                       before the parent's scan. */
                    for (int l = 0; l < 4; l++) {
                        for (int j = 0; j < 4; j++)
                            if (ioctl(0, TIOCSTI, &zj) < 0 && !bad)
                                bad = errno;
                        if (ioctl(0, TIOCSTI, &nl) < 0 && !bad)
                            bad = errno;
                    }
                    usleep(50000);
                }
                _exit(bad);
            }
            if (kp > 0) {
                struct pollfd pfd;
                memset(&pfd, 0, sizeof(pfd));
                pfd.fd = 0;
                pfd.events = POLLIN;
                errno = 0;
                int pr = -1;
                int perr = 0;
                for (int tr = 0; tr < 4; tr++) {
                    pr = poll(&pfd, 1, 5000);
                    perr = errno;
                    if (pr >= 0 || perr != EINTR) break;
                }
                kill(kp, SIGKILL);
                int st;
                waitpid(kp, &st, 0);
                /* run-598: diagnose the flake — pr/perr say whether
                   the poll timed out or EINTR'd, the injector's
                   exit says whether any TIOCSTI failed (its exit
                   code is the first failing ioctl errno; 9 here is
                   our SIGKILL, 0 is a clean 3s run). */
                if (!(pr > 0 && (pfd.revents & POLLIN) != 0)) {
                    char db[96];
                    snprintf(db, sizeof(db),
                             "  tiocsti-poll: pr=%d errno=%d injector=%d\n",
                             pr, perr, st);
                    say(db);
                }
                check(pr > 0 && (pfd.revents & POLLIN) != 0,
                      "tty tiocsti wakes poll");
                /* swallow the whole injected line only after the
                   child is done — leftover z's would feed later
                   suite stdin readers (a thief may have eaten the
                   head already) */
                while (read(0, buf, sizeof(buf)) > 0) {}
            }
            sigprocmask(SIG_SETMASK, &om, NULL);
        }
        /* TIOCSTI on a non-tty refuses ENOTIOCTL-class: a pipe is
           ENOTTY like any mistyped ioctl */
        int pp[2];
        if (pipe(pp) == 0) {
            errno = 0;
            char pj = 'x';
            check(ioctl(pp[0], TIOCSTI, &pj) < 0 &&
                  errno == ENOTTY, "tty tiocsti pipe -> ENOTTY");
            close(pp[0]); close(pp[1]);
        }
        /* disarm before later sections can see stray SIGIOs */
        fcntl(0, F_SETFL, fl0);
        fcntl(0, F_SETOWN, 0);
        if (cfd >= 0) {
            fcntl(cfd, F_SETFL, fcntl(cfd, F_GETFL) & ~O_ASYNC);
            fcntl(cfd, F_SETOWN, 0);
            close(cfd);
        }
    }

    /* openat relative through a real Dir dirfd (".") */
    int dfd = open(".", O_RDONLY | O_DIRECTORY);
    check(dfd >= 0, "open dir O_DIRECTORY");
    if (dfd >= 0) {
        int r = openat(dfd, "motd.txt", O_RDONLY);
        check(r >= 0, "openat via dirfd");
        if (r >= 0) close(r);
        close(dfd);
    }

    /* honest refusals */
    errno = 0;
    check(open("definitely-missing", O_RDONLY) < 0 && errno == ENOENT,
          "missing -> ENOENT");
    errno = 0;
    check(open("motd.txt", O_WRONLY) < 0 && errno == EROFS,
          "write open -> EROFS");
    errno = 0;
    /* 1<<30 is not a valid open flag even on Linux — a durable
       unknown-bit probe (0x2000 was retired when run-429 made it
       legitimately mean O_ASYNC) */
    check(openat(AT_FDCWD, "motd.txt", O_RDONLY | 0x40000000) < 0 &&
          errno == EINVAL, "unknown flag -> EINVAL");
    check(pread(9999, buf, 1, 0) < 0, "pread bad fd");

    /* pselect6(270) — readline's input wait. A ready pipe's bit
       comes back set, an empty one with a zero timeout clears it;
       writefds report writable the same way. */
    int p[2] = {-1, -1};
    check(pipe(p) == 0, "pipe for pselect");
    if (p[0] >= 0 && p[1] >= 0) {
        fd_set rs, ws;
        struct timespec zt = {0, 0};
        FD_ZERO(&rs); FD_ZERO(&ws);
        FD_SET(p[0], &rs); FD_SET(p[1], &ws);
        int n2 = pselect(p[1] + 1, &rs, &ws, NULL, &zt, NULL);
        check(n2 == 1 && !FD_ISSET(p[0], &rs) && FD_ISSET(p[1], &ws),
              "pselect idle pipe");
        if (write(p[1], "x", 1) == 1) {
            FD_ZERO(&rs); FD_SET(p[0], &rs);
            check(pselect(p[0] + 1, &rs, NULL, NULL, &zt, NULL) == 1 &&
                  FD_ISSET(p[0], &rs), "pselect ready pipe");
        }
        errno = 0;
        check(pselect(9999, &rs, NULL, NULL, &zt, NULL) < 0 &&
              errno == EINVAL, "pselect huge nfds");

        /* ppoll(271) — poll + timespec + atomic mask swap. A ready
           pipe reports POLLIN, an idle one times out with revents
           zeroed, and a sigmask swap restores on return. The pselect
           block left one byte queued — drain it for the idle cases. */
        char c;
        check(read(p[0], &c, 1) == 1 && c == 'x', "drain pselect byte");
        struct pollfd pf = { .fd = p[0], .events = POLLIN };
        pf.revents = 0xffff;
        if (write(p[1], "y", 1) == 1) {
            errno = 0;
            check(ppoll(&pf, 1, &zt, NULL) == 1 && (pf.revents & POLLIN),
                  "ppoll ready pipe");
            char c2;
            read(p[0], &c2, 1);
        }
        pf.revents = 0xffff;
        check(ppoll(&pf, 1, &zt, NULL) == 0 && pf.revents == 0,
              "ppoll idle pipe timeout");
        sigset_t blk, prev;
        sigemptyset(&blk); sigaddset(&blk, SIGUSR1);
        check(sigprocmask(SIG_SETMASK, NULL, &prev) == 0 &&
              ppoll(&pf, 1, &zt, &blk) == 0 &&
              sigprocmask(SIG_SETMASK, NULL, &blk) == 0 &&
              !sigismember(&blk, SIGUSR1),
              "ppoll sigmask restored after wait");
        sigprocmask(SIG_SETMASK, &prev, NULL);
        struct timespec bad = {0, -1};
        errno = 0;
        check(ppoll(&pf, 1, &bad, NULL) < 0 && errno == EINVAL,
              "ppoll bad nsec -> EINVAL");
        close(p[0]); close(p[1]);
    }

    /* epoll(7) — create1/ctl/wait/pwait, the readiness-multiplexing
       family real daemons prefer. Interest sets pin the file
       description, report the caller's data cookie, and level-
       trigger like the defaults say. */
    int ep = epoll_create1(0);
    check(ep >= 0, "epoll_create1");
    int epfd[2] = {-1, -1};
    check(pipe(epfd) == 0, "pipe for epoll");
    if (ep >= 0 && epfd[0] >= 0 && epfd[1] >= 0) {
        struct epoll_event ee, out[4];
        memset(&ee, 0, sizeof(ee));
        ee.events = EPOLLIN;
        ee.data.u64 = 0x5ca1ab1eULL;
        check(epoll_ctl(ep, EPOLL_CTL_ADD, epfd[0], &ee) == 0,
              "epoll_ctl ADD");
        check(write(epfd[1], "e", 1) == 1, "epoll pipe write");
        memset(out, 0, sizeof(out));
        int nw = epoll_wait(ep, out, 4, 0);
        check(nw == 1 && (out[0].events & EPOLLIN) &&
              out[0].data.u64 == 0x5ca1ab1eULL,
              "epoll_wait ready+cookie");
        char ec;
        check(read(epfd[0], &ec, 1) == 1, "drain epoll byte");
        check(epoll_wait(ep, out, 4, 0) == 0, "epoll idle -> 0");
        check(epoll_wait(ep, out, 4, 30) == 0, "epoll timeout -> 0");

        /* ctl errors: dup ADD -> EEXIST, MOD missing -> ENOENT,
           DEL twice -> ENOENT, ctl on a non-epoll fd -> EINVAL,
           self-watch -> EINVAL, bad op -> EINVAL. */
        errno = 0;
        check(epoll_ctl(ep, EPOLL_CTL_ADD, epfd[0], &ee) < 0 &&
              errno == EEXIST, "epoll dup ADD -> EEXIST");
        errno = 0;
        check(epoll_ctl(ep, EPOLL_CTL_MOD, epfd[1], &ee) < 0 &&
              errno == ENOENT, "epoll MOD missing -> ENOENT");
        check(epoll_ctl(ep, EPOLL_CTL_DEL, epfd[0], NULL) == 0,
              "epoll_ctl DEL");
        errno = 0;
        check(epoll_ctl(ep, EPOLL_CTL_DEL, epfd[0], NULL) < 0 &&
              errno == ENOENT, "epoll DEL twice -> ENOENT");
        errno = 0;
        check(epoll_ctl(epfd[0], EPOLL_CTL_ADD, epfd[0], &ee) < 0 &&
              errno == EINVAL, "ctl non-epoll -> EINVAL");
        errno = 0;
        check(epoll_ctl(ep, EPOLL_CTL_ADD, ep, &ee) < 0,
              "epoll self-watch refused");
        errno = 0;
        check(epoll_ctl(ep, 99, epfd[0], &ee) < 0 && errno == EINVAL,
              "epoll bad op -> EINVAL");

        /* MOD actually changes the mask: EPOLLOUT on a pipe read
           end never fires — a queued byte stays invisible until
           MOD back to EPOLLIN reports it. */
        check(epoll_ctl(ep, EPOLL_CTL_ADD, epfd[0], &ee) == 0,
              "epoll_ctl re-ADD");
        ee.events = EPOLLOUT;
        check(epoll_ctl(ep, EPOLL_CTL_MOD, epfd[0], &ee) == 0,
              "epoll_ctl MOD");
        check(write(epfd[1], "f", 1) == 1 &&
              epoll_wait(ep, out, 4, 0) == 0,
              "MOD'd mask hides the byte");
        ee.events = EPOLLIN;
        check(epoll_ctl(ep, EPOLL_CTL_MOD, epfd[0], &ee) == 0 &&
              epoll_wait(ep, out, 4, 0) == 1,
              "MOD back reports it");
        char ec2;
        read(epfd[0], &ec2, 1);

        /* epoll_pwait(281): the mask swap restores on return, same
           discipline as ppoll. */
        sigset_t eblk, eprev;
        sigemptyset(&eblk); sigaddset(&eblk, SIGUSR1);
        check(sigprocmask(SIG_SETMASK, NULL, &eprev) == 0 &&
              epoll_pwait(ep, out, 4, 0, &eblk) == 0 &&
              sigprocmask(SIG_SETMASK, NULL, &eblk) == 0 &&
              !sigismember(&eblk, SIGUSR1),
              "epoll_pwait mask restored");

        /* The blocked-wait wake path: a forking writer delivers a
           byte while the parent sleeps in epoll_wait — the rescan
           must report it, not time out. */
        pid_t kid = fork();
        check(kid >= 0, "epoll wake fork");
        if (kid == 0) {
            struct timespec d = {0, 40000000};
            nanosleep(&d, NULL);
            write(epfd[1], "w", 1);
            _exit(0);
        }
        if (kid > 0) {
            int nw2 = epoll_wait(ep, out, 4, 2000);
            check(nw2 == 1 && (out[0].events & EPOLLIN),
                  "epoll_wait blocked wake");
            char ec3;
            read(epfd[0], &ec3, 1);
            waitpid(kid, NULL, 0);
        }

        /* EPOLLET: an edge delivers once — staying level-ready
           re-fires nothing until the fd drains (a not-ready
           sample) and a producer write lands a new edge. */
        int etfd[2] = {-1, -1};
        check(pipe(etfd) == 0, "pipe for EPOLLET");
        if (etfd[0] >= 0) {
            struct epoll_event te;
            memset(&te, 0, sizeof(te));
            te.events = EPOLLIN | EPOLLET;
            te.data.u64 = 0xe7;
            check(epoll_ctl(ep, EPOLL_CTL_ADD, etfd[0], &te) == 0,
                  "epoll_ctl ADD EPOLLET");
            check(write(etfd[1], "x", 1) == 1 &&
                  epoll_wait(ep, out, 4, 0) == 1,
                  "ET first edge fires");
            check(epoll_wait(ep, out, 4, 0) == 0,
                  "ET level-ready, no new edge -> 0");
            check(write(etfd[1], "y", 1) == 1 &&
                  epoll_wait(ep, out, 4, 0) == 1,
                  "ET producer write re-arms");
            char eb[2];
            check(read(etfd[0], eb, 2) == 2, "drain ET pipe");
            check(epoll_wait(ep, out, 4, 0) == 0,
                  "ET drained sample re-arms (still 0)");
            check(write(etfd[1], "z", 1) == 1 &&
                  epoll_wait(ep, out, 4, 0) == 1,
                  "ET post-drain edge fires");
            read(etfd[0], eb, 1);
            check(epoll_ctl(ep, EPOLL_CTL_DEL, etfd[0], NULL) == 0,
                  "epoll_ctl DEL ET ent");
            close(etfd[0]); close(etfd[1]);
        }

        /* EPOLLONESHOT: one delivery disarms the ent entirely —
           new data reports nothing until EPOLL_CTL_MOD re-arms. */
        int otfd[2] = {-1, -1};
        check(pipe(otfd) == 0, "pipe for EPOLLONESHOT");
        if (otfd[0] >= 0) {
            struct epoll_event oe;
            memset(&oe, 0, sizeof(oe));
            oe.events = EPOLLIN | EPOLLONESHOT;
            check(epoll_ctl(ep, EPOLL_CTL_ADD, otfd[0], &oe) == 0,
                  "epoll_ctl ADD ONESHOT");
            check(write(otfd[1], "o", 1) == 1 &&
                  epoll_wait(ep, out, 4, 0) == 1,
                  "ONESHOT first delivery");
            check(write(otfd[1], "s", 1) == 1 &&
                  epoll_wait(ep, out, 4, 0) == 0,
                  "ONESHOT disarmed despite data");
            check(epoll_ctl(ep, EPOLL_CTL_MOD, otfd[0], &oe) == 0 &&
                  epoll_wait(ep, out, 4, 0) == 1,
                  "ONESHOT MOD re-arms");
            char ob[2];
            read(otfd[0], ob, 2);
            check(epoll_ctl(ep, EPOLL_CTL_DEL, otfd[0], NULL) == 0,
                  "epoll_ctl DEL oneshot ent");
            close(otfd[0]); close(otfd[1]);
        }

        /* fstat type + the read-side EINVAL Linux gives epoll fds. */
        struct stat est;
        check(fstat(ep, &est) == 0 && S_ISCHR(est.st_mode),
              "epoll fstat chrdev");

        /* eventfd + timerfd — the anon-inode fd family glibc's
           event loop wants. eventfd is a u64 semaphore: write
           adds, read drains (or decrements under EFD_SEMAPHORE),
           zero-counter reads block or EAGAIN. */
        int efd = eventfd(0, EFD_NONBLOCK);
        check(efd >= 0, "eventfd create");
        uint64_t ev = 0;
        errno = 0;
        check(efd >= 0 && read(efd, &ev, 8) < 0 && errno == EAGAIN,
              "eventfd empty -> EAGAIN");
        ev = 5;
        check(write(efd, &ev, 8) == 8, "eventfd write 5");
        struct pollfd epf = { .fd = efd, .events = POLLIN };
        check(poll(&epf, 1, 0) == 1 && (epf.revents & POLLIN),
              "eventfd poll ready");
        ev = 0;
        check(read(efd, &ev, 8) == 8 && ev == 5, "eventfd drain 5");
        errno = 0;
        check(read(efd, &ev, 8) < 0 && errno == EAGAIN,
              "eventfd drained -> EAGAIN");
        ev = ~0ULL;
        errno = 0;
        check(write(efd, &ev, 8) < 0 && errno == EINVAL,
              "eventfd write MAX -> EINVAL");
        errno = 0;
        check(write(efd, &ev, 4) < 0 && errno == EINVAL,
              "eventfd short write EINVAL");
        check(fstat(efd, &est) == 0 && S_ISCHR(est.st_mode),
              "eventfd fstat chrdev");

        /* EFD_SEMAPHORE: each read returns 1 and decrements. */
        int sefd = eventfd(2, EFD_SEMAPHORE | EFD_NONBLOCK);
        ev = 0;
        check(sefd >= 0 &&
              read(sefd, &ev, 8) == 8 && ev == 1 &&
              read(sefd, &ev, 8) == 8 && ev == 1 &&
              (errno = 0, read(sefd, &ev, 8) < 0 && errno == EAGAIN),
              "eventfd semaphore count");
        if (sefd >= 0) close(sefd);

        /* epoll watching an eventfd — the composition real event
           loops build on. */
        check(epoll_ctl(ep, EPOLL_CTL_ADD, efd, &ee) == 0,
              "epoll ADD eventfd");
        ev = 7;
        check(write(efd, &ev, 8) == 8 &&
              epoll_wait(ep, out, 4, 0) == 1 &&
              (out[0].events & EPOLLIN),
              "epoll sees eventfd");
        ev = 0;
        read(efd, &ev, 8);
        close(efd);

        /* Blocked eventfd read: a forking writer delivers while
           the parent sleeps — the wake deposits the value, not a
           spurious EAGAIN or zero. */
        int befd = eventfd(0, 0);
        check(befd >= 0, "blocking eventfd create");
        pid_t ekid = befd >= 0 ? fork() : -1;
        if (ekid == 0) {
            struct timespec d = {0, 40000000};
            nanosleep(&d, NULL);
            uint64_t one = 9;
            write(befd, &one, 8);
            _exit(0);
        }
        if (ekid > 0) {
            ev = 0;
            check(read(befd, &ev, 8) == 8 && ev == 9,
                  "eventfd blocked read wake");
            waitpid(ekid, NULL, 0);
        }
        if (befd >= 0) close(befd);

        /* timerfd: arm a one-shot, block for it, then a periodic
           and the overrun count. */
        int tfd = timerfd_create(CLOCK_MONOTONIC, 0);
        check(tfd >= 0, "timerfd_create");
        struct itimerspec its;
        memset(&its, 0, sizeof(its));
        its.it_value.tv_nsec = 30000000; /* 30 ms */
        check(tfd >= 0 &&
              timerfd_settime(tfd, 0, &its, NULL) == 0,
              "timerfd arm 30ms");
        ev = 0;
        check(read(tfd, &ev, 8) == 8 && ev == 1,
              "timerfd read expires");
        check(fstat(tfd, &est) == 0 && S_ISCHR(est.st_mode),
              "timerfd fstat chrdev");

        /* Periodic: 20ms value + 20ms interval; ~75ms of suite
           time later the count must be >=2 (overruns fold in). */
        its.it_interval.tv_nsec = 20000000;
        its.it_value.tv_nsec = 20000000;
        check(timerfd_settime(tfd, 0, &its, NULL) == 0,
              "timerfd arm periodic");
        struct timespec nap = {0, 75000000};
        nanosleep(&nap, NULL);
        ev = 0;
        check(read(tfd, &ev, 8) == 8 && ev >= 2,
              "timerfd periodic >=2");

        /* Disarm via zero it_value; gettime then reports zeros;
           settime on a non-timerfd is EINVAL. */
        memset(&its, 0, sizeof(its));
        check(timerfd_settime(tfd, 0, &its, NULL) == 0,
              "timerfd disarm");
        struct itimerspec cur;
        check(timerfd_gettime(tfd, &cur) == 0 &&
              cur.it_value.tv_sec == 0 && cur.it_value.tv_nsec == 0,
              "timerfd gettime disarmed");
        errno = 0;
        check(timerfd_settime(epfd[1], 0, &its, NULL) < 0 &&
              errno == EINVAL, "settime non-timerfd EINVAL");

        /* TFD_TIMER_ABSTIME: on this MONOTONIC fd it_value is a
           boot-time absolute deadline; on a REALTIME fd it is
           epoch time — the kernel folds wall->ticks internally. */
        struct timespec aw;
        clock_gettime(CLOCK_MONOTONIC, &aw);
        memset(&its, 0, sizeof(its));
        its.it_value.tv_sec = aw.tv_sec + 2;
        its.it_value.tv_nsec = aw.tv_nsec;
        check(timerfd_settime(tfd, TFD_TIMER_ABSTIME, &its, NULL) == 0,
              "timerfd mono ABSTIME arm +2s");
        /* gettime must show remaining > 0 -- a REALTIME collapse
           reads mono-now as epoch-past, fires at once, disarms.
           +2s margin: a host-side VM pause must not expire
           the probe deadline. */
        check(timerfd_gettime(tfd, &cur) == 0 &&
              (cur.it_value.tv_sec > 0 || cur.it_value.tv_nsec > 0),
              "mono abstime still pending");
        its.it_value.tv_sec = aw.tv_sec;
        its.it_value.tv_nsec = aw.tv_nsec + 40000000;
        if (its.it_value.tv_nsec >= 1000000000L) {
            its.it_value.tv_sec++;
            its.it_value.tv_nsec -= 1000000000L;
        }
        check(timerfd_settime(tfd, TFD_TIMER_ABSTIME, &its, NULL) == 0,
              "timerfd mono ABSTIME +40ms");
        ev = 0;
        /* a pending SIGCHLD (the suite forks constantly) can EINTR
           the blocking read -- the timer already fired, so a retry
           returns the count at once. */
        long rd = -1;
        for (int tr = 0; tr < 10; tr++) {
            errno = 0;
            rd = read(tfd, &ev, 8);
            if (rd >= 0 || errno != EINTR)
                break;
        }
        check(rd == 8 && ev >= 1,
              "timerfd mono abstime fires");
        /* CANCEL_ON_SET is only valid on CLOCK_REALTIME fds --
           a MONOTONIC clock cannot jump, Linux EINVALs. */
        errno = 0;
        check(timerfd_settime(tfd, TFD_TIMER_ABSTIME |
              TFD_TIMER_CANCEL_ON_SET, &its, NULL) < 0 &&
              errno == EINVAL, "CANCEL_ON_SET on mono EINVAL");
        close(tfd);

        int rtfd = timerfd_create(CLOCK_REALTIME, TFD_NONBLOCK);
        check(rtfd >= 0, "timerfd_create REALTIME");
        clock_gettime(CLOCK_REALTIME, &aw);
        memset(&its, 0, sizeof(its));
        its.it_value.tv_sec = aw.tv_sec;
        its.it_value.tv_nsec = aw.tv_nsec + 40000000;
        if (its.it_value.tv_nsec >= 1000000000L) {
            its.it_value.tv_sec++;
            its.it_value.tv_nsec -= 1000000000L;
        }
        check(timerfd_settime(rtfd, TFD_TIMER_ABSTIME, &its, NULL) == 0,
              "timerfd RT ABSTIME +40ms");
        /* A concurrent writer jumping the wall backward legitimately
           stretches an epoch abstime (Linux's realtime rebase) --
           re-anchor fresh each try so the probe converges instead of
           hanging on a sliding deadline. */
        int fired = 0;
        for (int tr = 0; tr < 4 && !fired; tr++) {
            struct pollfd rpfd = { rtfd, POLLIN, 0 };
            fired = (poll(&rpfd, 1, 300) == 1);
            if (!fired) {
                clock_gettime(CLOCK_REALTIME, &aw);
                memset(&its, 0, sizeof(its));
                its.it_value.tv_sec = aw.tv_sec;
                its.it_value.tv_nsec = aw.tv_nsec + 40000000;
                if (its.it_value.tv_nsec >= 1000000000L) {
                    its.it_value.tv_sec++;
                    its.it_value.tv_nsec -= 1000000000L;
                }
                timerfd_settime(rtfd, TFD_TIMER_ABSTIME, &its, NULL);
            }
        }
        check(fired, "timerfd RT abstime fires");
        ev = 0;
        check(read(rtfd, &ev, 8) == 8 && ev >= 1,
              "timerfd RT abstime count");
        /* An epoch instant already past expires immediately —
           pre-fix this slept for ~54 years of boot ticks. */
        its.it_value.tv_sec = aw.tv_sec - 5;
        its.it_value.tv_nsec = 0;
        check(timerfd_settime(rtfd, TFD_TIMER_ABSTIME, &its, NULL) == 0,
              "timerfd RT ABSTIME past");
        ev = 0;
        check(read(rtfd, &ev, 8) == 8 && ev == 1,
              "timerfd RT past fires at once");
        close(rtfd);

        /* Discontinuous clock_settime rebases armed REALTIME
           abstime deadlines (Linux's realtime-hrtimer rebase) and
           cancels TFD_TIMER_CANCEL_ON_SET arms. pmvtest/stest also
           write the shared wall -- the checks are built so an
           interleaved writer can only perturb remaining, not the
           verdict. */
        int wfd = timerfd_create(CLOCK_REALTIME, TFD_NONBLOCK);
        check(wfd >= 0, "timerfd_create for clock jump");
        struct timespec w0;
        clock_gettime(CLOCK_REALTIME, &w0);
        memset(&its, 0, sizeof(its));
        its.it_value.tv_sec = w0.tv_sec + 3600;
        errno = 0;
        check(timerfd_settime(wfd, TFD_TIMER_CANCEL_ON_SET, &its,
                              NULL) < 0 && errno == EINVAL,
              "CANCEL_ON_SET w/o ABSTIME -> EINVAL");
        check(timerfd_settime(wfd, TFD_TIMER_ABSTIME|
                              TFD_TIMER_CANCEL_ON_SET, &its,
                              NULL) == 0, "arm CANCEL_ON_SET");
        struct timespec jump = { w0.tv_sec + 5, 0 };
        check(syscall(SYS_clock_settime, CLOCK_REALTIME, &jump) == 0,
              "clock_settime jump");
        errno = 0;
        ev = 0;
        int rr = read(wfd, &ev, 8);
        int rerr = errno;
        check(rr < 0 && rerr == ECANCELED,
              "canceled timerfd read -> ECANCELED");
        /* A re-arm clears the cancellation, then a +120s jump makes
           the +60s abstime already past: read fires at once. A
           FOREIGN writer jumping the wall mid-sequence can re-future
           the deadline -- each retry re-anchors on the settled wall. */
        int rebased = 0;
        for (int tr = 0; tr < 4 && !rebased; tr++) {
            clock_gettime(CLOCK_REALTIME, &w0);
            memset(&its, 0, sizeof(its));
            its.it_value.tv_sec = w0.tv_sec + 60;
            int armrc =
                timerfd_settime(wfd, TFD_TIMER_ABSTIME, &its, NULL);
            if (tr == 0)
                check(armrc == 0, "re-arm clears cancel");
            jump.tv_sec = w0.tv_sec + 120;
            int jrc =
                syscall(SYS_clock_settime, CLOCK_REALTIME, &jump);
            if (tr == 0)
                check(jrc == 0, "forward jump +120s");
            ev = 0;
            rebased = read(wfd, &ev, 8) == 8 && ev >= 1;
        }
        check(rebased, "RT abstime rebased -> fired early");
        /* Backward jump stretches: a +30ms abstime must still show
           ~3s remaining on gettime, then fire after the restore.
           Retry-anchored -- a foreign write mid-sequence out-slides
           the window; each retry re-reads the wall. */
        int stretched = 0, backfired = 0, jumpok = 0;
        struct timespec w1;
        for (int tr = 0; tr < 4 && !(stretched && backfired); tr++) {
            clock_gettime(CLOCK_REALTIME, &w1);
            memset(&its, 0, sizeof(its));
            its.it_value = w1;
            its.it_value.tv_nsec += 30000000;
            if (its.it_value.tv_nsec >= 1000000000L) {
                its.it_value.tv_sec++;
                its.it_value.tv_nsec -= 1000000000L;
            }
            int armrc =
                timerfd_settime(wfd, TFD_TIMER_ABSTIME, &its, NULL);
            if (tr == 0)
                check(armrc == 0, "arm +30ms for backward jump");
            struct timespec j2 = { w1.tv_sec - 3, 0 };
            jumpok |= syscall(SYS_clock_settime, CLOCK_REALTIME,
                              &j2) == 0;
            timerfd_gettime(wfd, &cur);
            stretched |= cur.it_value.tv_sec >= 1;
            j2.tv_sec = w1.tv_sec;
            syscall(SYS_clock_settime, CLOCK_REALTIME, &j2);
            struct pollfd wpfd = { .fd = wfd, .events = POLLIN };
            ev = 0;
            backfired = poll(&wpfd, 1, 500) == 1 &&
                        read(wfd, &ev, 8) == 8 && ev >= 1;
        }
        check(jumpok, "backward jump -3s");
        check(stretched, "backward jump stretches deadline");
        check(backfired, "stretched deadline fires after restore");
        close(wfd);
        errno = 0;
        check(read(ep, &ec, 1) < 0 && errno == EINVAL,
              "epoll read -> EINVAL");
        close(epfd[0]); close(epfd[1]);
        close(ep);
    }

    /* ---- /proc: generated files, pid dirs, stat content ---- */
    {
        char pbuf[256];
        struct stat pst;

        /* /proc/self is a live pid dir; its files are generated. */
        int fd = open("/proc/self/stat", O_RDONLY);
        check(fd >= 0, "open /proc/self/stat");
        int n2 = fd >= 0 ? read(fd, pbuf, sizeof(pbuf) - 1) : -1;
        check(n2 > 0, "read /proc/self/stat");
        if (n2 > 0) {
            long rpid, rppid;
            char rcomm[64], rstate;
            pbuf[n2] = 0;
            check(sscanf(pbuf, "%ld (%63[^)]) %c %ld",
                         &rpid, rcomm, &rstate, &rppid) == 4,
                  "stat parse pid/comm/state/ppid");
            check(rpid == getpid() && rstate == 'R',
                  "stat self pid+state");
            /* ppid is 0 — suite tasks are spawned, not forked. */
            check(rppid == 0, "stat self ppid");
        }
        if (fd >= 0) close(fd);

        /* comm and cmdline carry the image identity. */
        fd = open("/proc/self/comm", O_RDONLY);
        n2 = fd >= 0 ? read(fd, pbuf, sizeof(pbuf)) : -1;
        check(fd >= 0 && n2 == 7 &&
              memcmp(pbuf, "iotest\n", 7) == 0, "comm iotest");
        if (fd >= 0) close(fd);

        fd = open("/proc/self/cmdline", O_RDONLY);
        n2 = fd >= 0 ? read(fd, pbuf, sizeof(pbuf)) : -1;
        check(fd >= 0 && n2 > 0 &&
              memcmp(pbuf, "iotest", 6) == 0 && pbuf[n2 - 1] == 0,
              "cmdline exe+NUL");
        if (fd >= 0) close(fd);

        /* The exe link: readlink resolves it, stat follows it. */
        n2 = readlink("/proc/self/exe", pbuf, sizeof(pbuf));
        check(n2 == 7 && memcmp(pbuf, "/iotest", 7) == 0,
              "readlink self/exe");
        check(stat("/proc/self/exe", &pst) == 0 &&
              S_ISREG(pst.st_mode) && pst.st_size > 0,
              "stat self/exe -> image");

        /* Global files. */
        fd = open("/proc/uptime", O_RDONLY);
        n2 = fd >= 0 ? read(fd, pbuf, sizeof(pbuf) - 1) : -1;
        if (n2 > 0) pbuf[n2] = 0;
        unsigned long us, is;
        check(fd >= 0 && n2 > 0 &&
              sscanf(pbuf, "%lu.%*u %lu.%*u", &us, &is) == 2,
              "uptime parses");
        if (fd >= 0) close(fd);

        fd = open("/proc/meminfo", O_RDONLY);
        n2 = fd >= 0 ? read(fd, pbuf, sizeof(pbuf) - 1) : -1;
        if (n2 > 0) pbuf[n2] = 0;
        check(fd >= 0 && n2 > 0 &&
              strstr(pbuf, "MemTotal:") != NULL &&
              strstr(pbuf, "MemFree:") != NULL,
              "meminfo fields");
        if (fd >= 0) close(fd);

        fd = open("/proc/version", O_RDONLY);
        n2 = fd >= 0 ? read(fd, pbuf, sizeof(pbuf) - 1) : -1;
        if (n2 > 0) pbuf[n2] = 0;
        check(fd >= 0 && n2 > 0 &&
              strstr(pbuf, "Rustux") != NULL,
              "version names rustux");
        if (fd >= 0) close(fd);

        /* fstat shape: a 0444 regular with the snapshot size;
           lseek/pread walk it like a file. */
        fd = open("/proc/self/stat", O_RDONLY);
        check(fd >= 0 && fstat(fd, &pst) == 0 &&
              S_ISREG(pst.st_mode) && (pst.st_mode & 0777) == 0444,
              "proc fstat 0444 reg");
        if (fd >= 0) {
            check(lseek(fd, 5, SEEK_SET) == 5 &&
                  read(fd, pbuf, 3) == 3, "proc lseek+read");
            check(pread(fd, pbuf, 4, 0) == 4, "proc pread");
        }
        if (fd >= 0) close(fd);

        /* /proc/kmsg — the CAP_SYSLOG-gated printk stream. Root
           reads pending ring records off the shared cursor; the
           file stats 0400 and a foreign uid never opens it. */
        fd = open("/proc/kmsg", O_RDONLY);
        check(fd >= 0, "open /proc/kmsg");
        if (fd >= 0) {
            check(fstat(fd, &pst) == 0 && S_ISREG(pst.st_mode) &&
                  (pst.st_mode & 07777) == 0400,
                  "kmsg fstat 0400 reg");
            static char kb[2048];
            long kn = read(fd, kb, sizeof(kb) - 1);
            check(kn > 0, "kmsg read records");
            if (kn > 0) {
                kb[kn] = 0;
                check(strstr(kb, "rustux") != NULL,
                      "kmsg record text");
            }
            close(fd);
        }
        pid_t kk = fork();
        if (kk == 0) {
            setuid(1000);
            int kfd = open("/proc/kmsg", O_RDONLY);
            _exit(kfd < 0 && errno == EPERM ? 0 : 1);
        } else if (kk > 0) {
            int kst;
            waitpid(kk, &kst, 0);
            check(WIFEXITED(kst) && WEXITSTATUS(kst) == 0,
                  "kmsg nonroot EPERM");
        }

        /* Directory shapes. */
        check(stat("/proc", &pst) == 0 && S_ISDIR(pst.st_mode),
              "stat /proc dir");
        check(stat("/proc/self", &pst) == 0 && S_ISDIR(pst.st_mode),
              "stat /proc/self dir");

        /* /proc lists numeric pid dirs + the synthetic names. */
        int dfd = open("/proc", O_RDONLY | O_DIRECTORY);
        check(dfd >= 0, "open /proc dir");
        if (dfd >= 0) {
            /* 4K: the /proc listing now exceeds 1K of dirents — a
               small buffer truncated the tail (own-pid dir included)
               and flaked saw_pid on late-spawned instances. */
            char dbuf[4096];
            int dl = syscall(SYS_getdents64, dfd, dbuf, sizeof(dbuf));
            check(dl > 0, "getdents /proc");
            int saw_self = 0, saw_pid = 0, saw_uptime = 0;
            int saw_tself = 0, saw_kmsg = 0, saw_slab = 0;
            char pp[16];
            snprintf(pp, sizeof(pp), "%d", getpid());
            for (int off = 0; dl > 0 && off < dl; ) {
                struct {
                    unsigned long ino, off2;
                    unsigned short rlen;
                    unsigned char type;
                    char name[];
                } *de = (void *)(dbuf + off);
                if (strcmp(de->name, "self") == 0) saw_self = 1;
                if (strcmp(de->name, "uptime") == 0) saw_uptime = 1;
                if (strcmp(de->name, "thread-self") == 0) saw_tself = 1;
                if (strcmp(de->name, "kmsg") == 0) saw_kmsg = 1;
                if (strcmp(de->name, "slabinfo") == 0) saw_slab = 1;
                if (strcmp(de->name, pp) == 0) saw_pid = 1;
                off += de->rlen;
            }
            check(saw_self && saw_uptime, "proc lists self+uptime");
            check(saw_pid, "proc lists own pid");
            check(saw_tself, "proc lists thread-self");
            check(saw_kmsg, "proc lists kmsg");
            check(saw_slab, "proc lists slabinfo");
            close(dfd);
        }

        /* The pid dir lists the per-task files. */
        dfd = open("/proc/self", O_RDONLY | O_DIRECTORY);
        check(dfd >= 0, "open /proc/self dir");
        if (dfd >= 0) {
            char dbuf[512];
            int dl = syscall(SYS_getdents64, dfd, dbuf, sizeof(dbuf));
            int saw_stat = 0, saw_exe = 0;
            for (int off = 0; dl > 0 && off < dl; ) {
                struct {
                    unsigned long ino, off2;
                    unsigned short rlen;
                    unsigned char type;
                    char name[];
                } *de = (void *)(dbuf + off);
                if (strcmp(de->name, "stat") == 0) saw_stat = 1;
                if (strcmp(de->name, "exe") == 0) saw_exe = 1;
                off += de->rlen;
            }
            check(saw_stat && saw_exe, "pid dir lists stat+exe");
            close(dfd);
        }

        /* A child's stat is visible under its own pid while it
           lives — fork, read /proc/<kid>/stat in the parent. */
        pid_t kid = fork();
        if (kid == 0) {
            struct timespec nap = {0, 200000000};
            nanosleep(&nap, NULL);
            _exit(0);
        }
        if (kid > 0) {
            char kp[64];
            snprintf(kp, sizeof(kp), "/proc/%d/stat", kid);
            fd = open(kp, O_RDONLY);
            n2 = fd >= 0 ? read(fd, pbuf, sizeof(pbuf) - 1) : -1;
            check(fd >= 0 && n2 > 0, "read child stat");
            if (n2 > 0) {
                long rpid, rppid;
                char rc[64], rs;
                pbuf[n2] = 0;
                check(sscanf(pbuf, "%ld (%63[^)]) %c %ld",
                             &rpid, rc, &rs, &rppid) == 4 &&
                      rpid == kid && rppid == getpid(),
                      "child stat pid+ppid");
            }
            if (fd >= 0) close(fd);
            /* Reaped: the dir and its files go ENOENT. */
            waitpid(kid, NULL, 0);
            check(open(kp, O_RDONLY) < 0 && errno == ENOENT,
                  "reaped pid stat ENOENT");
            snprintf(kp, sizeof(kp), "/proc/%d", kid);
            check(open(kp, O_RDONLY | O_DIRECTORY) < 0 &&
                  errno == ENOENT, "reaped pid dir ENOENT");
        }

        /* Error paths. */
        errno = 0;
        check(open("/proc/definitely-not-a-file", O_RDONLY) < 0 &&
              errno == ENOENT, "proc miss ENOENT");
        errno = 0;
        check(open("/proc/999999", O_RDONLY | O_DIRECTORY) < 0 &&
              errno == ENOENT, "dead pid dir ENOENT");
        errno = 0;
        check(open("/proc/uptime", O_WRONLY) < 0 &&
              errno == EROFS, "proc file EROFS write");
        errno = 0;
        check(open("/proc/x", O_RDWR | O_CREAT, 0600) < 0 &&
              errno == EROFS, "proc O_CREAT EROFS");

        /* run-97 breadth: system files, links, fd view. */
        fd = open("/proc/stat", O_RDONLY);
        n2 = fd >= 0 ? read(fd, pbuf, sizeof(pbuf) - 1) : -1;
        check(fd >= 0 && n2 > 0, "open+read /proc/stat");
        if (n2 > 0) {
            unsigned long mask = 0;
            pbuf[n2] = 0;
            check(strncmp(pbuf, "cpu ", 4) == 0 &&
                  strstr(pbuf, "\nprocesses ") != NULL &&
                  strstr(pbuf, "ctxt") != NULL,
                  "proc/stat cpu+counts");
            /* run-701: one cpuN line per online cpu — the count
               must equal the affinity mask's bit count, and every
               row must carry the full 10-field Linux shape. */
            if (syscall(204, 0, sizeof(mask), &mask) > 0) {
                int online = __builtin_popcountl(mask);
                int rows = 0;
                char *p, *save;
                for (p = strtok_r(pbuf, "\n", &save); p;
                     p = strtok_r(NULL, "\n", &save)) {
                    if (p[0] == 'c' && p[1] == 'p' && p[2] == 'u' &&
                        p[3] >= '0' && p[3] <= '9') {
                        int f = 0;
                        char *q = p;
                        rows++;
                        while (*q) {
                            if (*q == ' ') f++;
                            q++;
                        }
                        /* cpuN + 10 numeric fields (user nice system
                           idle iowait irq softirq steal guest
                           guest_nice) -> 10 single-space separators */
                        check(f == 10, "proc/stat cpuN full field set");
                    }
                }
                check(rows == online, "proc/stat cpuN rows == online cpus");
            }
        }
        if (fd >= 0) close(fd);

        fd = open("/proc/cpuinfo", O_RDONLY);
        n2 = fd >= 0 ? read(fd, pbuf, sizeof(pbuf) - 1) : -1;
        check(fd >= 0 && n2 > 0, "open+read cpuinfo");
        if (n2 > 0) {
            pbuf[n2] = 0;
            check(strstr(pbuf, "processor") != NULL &&
                  strstr(pbuf, "vendor_id") != NULL &&
                  strstr(pbuf, "model name") != NULL,
                  "cpuinfo fields");
        }
        if (fd >= 0) close(fd);

        fd = open("/proc/filesystems", O_RDONLY);
        n2 = fd >= 0 ? read(fd, pbuf, sizeof(pbuf) - 1) : -1;
        check(fd >= 0 && n2 > 0 && (pbuf[n2] = 0,
              strstr(pbuf, "proc") != NULL), "filesystems has proc");
        if (fd >= 0) close(fd);

        fd = open("/proc/mounts", O_RDONLY);
        n2 = fd >= 0 ? read(fd, pbuf, sizeof(pbuf) - 1) : -1;
        check(fd >= 0 && n2 > 0 && (pbuf[n2] = 0,
              strstr(pbuf, "/proc") != NULL), "mounts has proc");
        if (fd >= 0) close(fd);

        /* run-523: global coverage files backed by real counters. */
        char gbuf[2048];
        fd = open("/proc/partitions", O_RDONLY);
        n2 = fd >= 0 ? read(fd, gbuf, sizeof(gbuf) - 1) : -1;
        check(fd >= 0 && n2 > 0 && (gbuf[n2] = 0,
              strstr(gbuf, "nvme0n1") != NULL &&
              strstr(gbuf, "vda") != NULL), "partitions disks");
        if (fd >= 0) close(fd);

        /* run-535: every blk_window transport plus scanned
         * partitions — sda is the IDE ESP, vda1 the virtio-blk
         * MBR partition, nvme0n3p* the GPT test image's entries. */
        fd = open("/proc/partitions", O_RDONLY);
        n2 = fd >= 0 ? read(fd, gbuf, sizeof(gbuf) - 1) : -1;
        check(fd >= 0 && n2 > 0 && (gbuf[n2] = 0,
              strstr(gbuf, "sda") != NULL &&
              strstr(gbuf, "vda1") != NULL &&
              strstr(gbuf, "nvme0n3p") != NULL), "partitions full");
        if (fd >= 0) close(fd);

        /* run-536: /proc/devices — both sections with the driver
         * families the /dev mint registers. */
        fd = open("/proc/devices", O_RDONLY);
        n2 = fd >= 0 ? read(fd, gbuf, sizeof(gbuf) - 1) : -1;
        check(fd >= 0 && n2 > 0 && (gbuf[n2] = 0,
              strstr(gbuf, "Character devices:") != NULL &&
              strstr(gbuf, "  1 mem") != NULL &&
              strstr(gbuf, "Block devices:") != NULL &&
              strstr(gbuf, "loop") != NULL &&
              strstr(gbuf, "nvme") != NULL), "devices table");
        if (fd >= 0) close(fd);

        /* run-538: /proc/iomem — firmware map rows in upstream's
         * start-end : name shape with real region labels. */
        fd = open("/proc/iomem", O_RDONLY);
        n2 = fd >= 0 ? read(fd, gbuf, sizeof(gbuf) - 1) : -1;
        check(fd >= 0 && n2 > 0 && (gbuf[n2] = 0,
              strstr(gbuf, "System RAM") != NULL &&
              strstr(gbuf, "Reserved") != NULL &&
              strstr(gbuf, " : ") != NULL), "iomem map");
        if (fd >= 0) close(fd);

        /* run-537: /proc/net/protocols — upstream proto_seq_printf
         * header + the six registered families with live counts. */
        fd = open("/proc/net/protocols", O_RDONLY);
        n2 = fd >= 0 ? read(fd, gbuf, sizeof(gbuf) - 1) : -1;
        check(fd >= 0 && n2 > 0 && (gbuf[n2] = 0,
              strstr(gbuf, "protocol  size sockets") != NULL &&
              strstr(gbuf, "TCP") != NULL &&
              strstr(gbuf, "UNIX-STREAM") != NULL &&
              strstr(gbuf, "NETLINK") != NULL &&
              strstr(gbuf, "PACKET") != NULL &&
              strstr(gbuf, "kernel") != NULL), "net protocols");
        if (fd >= 0) close(fd);

        /* run-539: /proc/net/snmp — all six upstream sections;
         * Tcp/Udp carry live MIB counters. */
        fd = open("/proc/net/snmp", O_RDONLY);
        n2 = fd >= 0 ? read(fd, gbuf, sizeof(gbuf) - 1) : -1;
        check(fd >= 0 && n2 > 0 && (gbuf[n2] = 0,
              strstr(gbuf, "Ip: Forwarding DefaultTTL") != NULL &&
              strstr(gbuf, "IcmpMsg: InType3") != NULL &&
              strstr(gbuf, "Tcp: RtoAlgorithm") != NULL &&
              strstr(gbuf, "Udp: InDatagrams") != NULL &&
              strstr(gbuf, "UdpLite: InDatagrams") != NULL),
              "net snmp");
        if (fd >= 0) close(fd);

        fd = open("/proc/diskstats", O_RDONLY);
        n2 = fd >= 0 ? read(fd, gbuf, sizeof(gbuf) - 1) : -1;
        check(fd >= 0 && n2 > 0 && (gbuf[n2] = 0,
              strstr(gbuf, "nvme0n1") != NULL &&
              strstr(gbuf, "vda") != NULL), "diskstats disks");
        if (fd >= 0) close(fd);

        fd = open("/proc/buddyinfo", O_RDONLY);
        n2 = fd >= 0 ? read(fd, gbuf, sizeof(gbuf) - 1) : -1;
        check(fd >= 0 && n2 > 0 && (gbuf[n2] = 0,
              strstr(gbuf, "Node 0") != NULL), "buddyinfo node");
        if (fd >= 0) close(fd);

        fd = open("/proc/interrupts", O_RDONLY);
        n2 = fd >= 0 ? read(fd, gbuf, sizeof(gbuf) - 1) : -1;
        check(fd >= 0 && n2 > 0 && (gbuf[n2] = 0,
              strstr(gbuf, "CPU0") != NULL &&
              strstr(gbuf, "timer") != NULL), "interrupts cpu+timer");
        if (fd >= 0) close(fd);

        fd = open("/proc/softirqs", O_RDONLY);
        n2 = fd >= 0 ? read(fd, gbuf, sizeof(gbuf) - 1) : -1;
        check(fd >= 0 && n2 > 0 && (gbuf[n2] = 0,
              strstr(gbuf, "CPU0") != NULL &&
              strstr(gbuf, "RCU") != NULL), "softirqs cpu+cols");
        if (fd >= 0) close(fd);

        /* /proc/slabinfo — the kalloc size-class table. Root reads
           the version header plus kmalloc-N rows; the file stats
           0400 and a foreign uid gets EACCES like inode_permission. */
        fd = open("/proc/slabinfo", O_RDONLY);
        check(fd >= 0, "open /proc/slabinfo");
        if (fd >= 0) {
            check(fstat(fd, &pst) == 0 && S_ISREG(pst.st_mode) &&
                  (pst.st_mode & 07777) == 0400,
                  "slabinfo fstat 0400 reg");
            n2 = read(fd, gbuf, sizeof(gbuf) - 1);
            check(n2 > 0 && (gbuf[n2] = 0,
                  strstr(gbuf, "slabinfo - version: 2.1") != NULL &&
                  strstr(gbuf, "kmalloc-4096") != NULL &&
                  strstr(gbuf, "kmalloc-32") != NULL &&
                  strstr(gbuf, " : tunables ") != NULL &&
                  strstr(gbuf, " : slabdata ") != NULL),
                  "slabinfo rows");
            close(fd);
        }
        pid_t sk = fork();
        if (sk == 0) {
            setuid(1000);
            int sfd = open("/proc/slabinfo", O_RDONLY);
            _exit(sfd < 0 && errno == EACCES ? 0 : 1);
        } else if (sk > 0) {
            int kst;
            waitpid(sk, &kst, 0);
            check(WIFEXITED(kst) && WEXITSTATUS(kst) == 0,
                  "slabinfo nonroot EACCES");
        }

        /* /proc/vmstat — upstream's 197-field order. The first
           line is nr_free_pages with a live nonzero count; every
           canonical name must appear exactly once. */
        fd = open("/proc/vmstat", O_RDONLY);
        check(fd >= 0, "open /proc/vmstat");
        if (fd >= 0) {
            char vbuf[6144];
            n2 = read(fd, vbuf, sizeof(vbuf) - 1);
            check(n2 > 0 && (vbuf[n2] = 0,
                  strncmp(vbuf, "nr_free_pages ", 14) == 0 &&
                  strstr(vbuf, "pgalloc_normal ") != NULL &&
                  strstr(vbuf, "pgfree ") != NULL &&
                  strstr(vbuf, "pgfault ") != NULL &&
                  strstr(vbuf, "nr_slab_unreclaimable ") != NULL &&
                  strstr(vbuf, "nr_kernel_stack ") != NULL &&
                  strstr(vbuf, "nr_shmem ") != NULL &&
                  strstr(vbuf, "nr_balloon_pages ") != NULL &&
                  strstr(vbuf, "balloon_inflate ") != NULL &&
                  strstr(vbuf, "nr_unstable ") != NULL),
                  "vmstat fields");
            int lines = 0;
            for (int i = 0; i < n2; i++)
                if (vbuf[i] == '\n') lines++;
            check(lines == 197, "vmstat 197 fields");
            close(fd);
        }

        /* run-524: /proc/net pseudo-dir and its generated files. */
        fd = open("/proc/net", O_RDONLY | O_DIRECTORY);
        check(fd >= 0, "open /proc/net dir");
        if (fd >= 0) {
            char db[1024];
            int dl = syscall(SYS_getdents64, fd, db, sizeof(db));
            int sawdev = 0, sawroute = 0, sawarp = 0;
            int sawsock = 0, sawunix = 0;
            int sawnl = 0, sawpkt = 0;
            int sawicmp = 0, sawnetstat = 0, sawptype = 0, sawrtc = 0;
            for (int o = 0; dl > 0 && o < dl;) {
                struct {
                    unsigned long ino, off2;
                    unsigned short rlen;
                    unsigned char type;
                    char name[];
                } *de = (void *)(db + o);
                if (!strcmp(de->name, "dev")) sawdev = 1;
                if (!strcmp(de->name, "route")) sawroute = 1;
                if (!strcmp(de->name, "arp")) sawarp = 1;
                if (!strcmp(de->name, "sockstat")) sawsock = 1;
                if (!strcmp(de->name, "unix")) sawunix = 1;
                if (!strcmp(de->name, "netlink")) sawnl = 1;
                if (!strcmp(de->name, "packet")) sawpkt = 1;
                if (!strcmp(de->name, "icmp")) sawicmp = 1;
                if (!strcmp(de->name, "netstat")) sawnetstat = 1;
                if (!strcmp(de->name, "ptype")) sawptype = 1;
                if (!strcmp(de->name, "rt_cache")) sawrtc = 1;
                o += de->rlen;
            }
            check(sawdev && sawroute && sawarp && sawsock && sawunix &&
                  sawnl && sawpkt && sawicmp && sawnetstat && sawptype &&
                  sawrtc, "net dir lists files");
            close(fd);
        }
        struct stat nst;
        check(stat("/proc/net", &nst) == 0 && S_ISDIR(nst.st_mode),
              "stat /proc/net dir");
        check(stat("/proc/net/dev", &nst) == 0 && S_ISREG(nst.st_mode),
              "stat /proc/net/dev reg");

        fd = open("/proc/net/dev", O_RDONLY);
        n2 = fd >= 0 ? read(fd, gbuf, sizeof(gbuf) - 1) : -1;
        check(fd >= 0 && n2 > 0 && (gbuf[n2] = 0,
              strstr(gbuf, "Inter-|") != NULL &&
              strstr(gbuf, "lo:") != NULL &&
              strstr(gbuf, "eth0:") != NULL), "net/dev ifaces");
        if (fd >= 0) close(fd);

        fd = open("/proc/net/route", O_RDONLY);
        n2 = fd >= 0 ? read(fd, gbuf, sizeof(gbuf) - 1) : -1;
        check(fd >= 0 && n2 > 0 && (gbuf[n2] = 0,
              strstr(gbuf, "Iface") != NULL &&
              strstr(gbuf, "0202000A") != NULL), "net/route gw");
        if (fd >= 0) close(fd);

        /* run-565: the learnt gateway neighbour row — the boot ARP
         * selftest (e1000 + slirp in the gate config) caches the
         * gateway MAC, so the row is present with the slirp gateway
         * address, the complete flag and eth0. */
        int saw_gw = 0;
        fd = open("/proc/net/arp", O_RDONLY);
        n2 = fd >= 0 ? read(fd, gbuf, sizeof(gbuf) - 1) : -1;
        check(fd >= 0 && n2 > 0 && (gbuf[n2] = 0,
              strstr(gbuf, "IP address") != NULL), "net/arp header");
        if (fd >= 0 && n2 > 0) {
            saw_gw = strstr(gbuf, "10.0.2.2") != NULL &&
                     strstr(gbuf, "0x2") != NULL &&
                     strstr(gbuf, "eth0") != NULL;
            check(saw_gw, "net/arp gw row");
        }
        if (fd >= 0) close(fd);

        fd = open("/proc/net/sockstat", O_RDONLY);
        n2 = fd >= 0 ? read(fd, gbuf, sizeof(gbuf) - 1) : -1;
        check(fd >= 0 && n2 > 0 && (gbuf[n2] = 0,
              strstr(gbuf, "sockets: used") != NULL &&
              strstr(gbuf, "TCP: inuse") != NULL), "net/sockstat");
        if (fd >= 0) close(fd);

        fd = open("/proc/net/unix", O_RDONLY);
        n2 = fd >= 0 ? read(fd, gbuf, sizeof(gbuf) - 1) : -1;
        check(fd >= 0 && n2 > 0 && (gbuf[n2] = 0,
              strstr(gbuf, "Num") != NULL &&
              strstr(gbuf, "RefCount") != NULL), "net/unix header");
        if (fd >= 0) close(fd);

        fd = open("/proc/net/netlink", O_RDONLY);
        n2 = fd >= 0 ? read(fd, gbuf, sizeof(gbuf) - 1) : -1;
        check(fd >= 0 && n2 > 0 && (gbuf[n2] = 0,
              strstr(gbuf, "sk Eth Pid") != NULL), "net/netlink hdr");
        if (fd >= 0) close(fd);

        fd = open("/proc/net/packet", O_RDONLY);
        n2 = fd >= 0 ? read(fd, gbuf, sizeof(gbuf) - 1) : -1;
        check(fd >= 0 && n2 > 0 && (gbuf[n2] = 0,
              strstr(gbuf, "sk RefCnt Type Proto") != NULL),
              "net/packet hdr");
        if (fd >= 0) close(fd);

        /* run-565: /proc/net growth — netstat, icmp, ptype, rt_cache
         * plus live Icmp MIB values in snmp. */
        fd = open("/proc/net/icmp", O_RDONLY);
        n2 = fd >= 0 ? read(fd, gbuf, sizeof(gbuf) - 1) : -1;
        check(fd >= 0 && n2 > 0 && (gbuf[n2] = 0,
              strstr(gbuf, "local_address") != NULL &&
              strchr(gbuf, '\n') == gbuf + n2 - 1),
              "net/icmp hdr only");
        if (fd >= 0) close(fd);

        fd = open("/proc/net/ptype", O_RDONLY);
        n2 = fd >= 0 ? read(fd, gbuf, sizeof(gbuf) - 1) : -1;
        check(fd >= 0 && n2 > 0 && (gbuf[n2] = 0,
              strstr(gbuf, "0800") != NULL &&
              strstr(gbuf, "ip_rcv") != NULL &&
              strstr(gbuf, "0806") != NULL &&
              strstr(gbuf, "arp_rcv") != NULL &&
              strstr(gbuf, "86dd") == NULL), "net/ptype rows");
        if (fd >= 0) close(fd);

        fd = open("/proc/net/rt_cache", O_RDONLY);
        n2 = fd >= 0 ? read(fd, gbuf, sizeof(gbuf) - 1) : -1;
        check(fd >= 0 && n2 > 0 && (gbuf[n2] = 0,
              strstr(gbuf, "Destination") != NULL &&
              strstr(gbuf, "SpecDst") != NULL &&
              strchr(gbuf, '\n') == gbuf + n2 - 1),
              "net/rt_cache hdr only");
        if (fd >= 0) close(fd);

        /* /proc/net/netstat needs a bigger buffer than gbuf: the
         * TcpExt header alone is ~2 KiB. Header/value token counts
         * must match per section; IpExt octets are nonzero — the
         * loopback socket tests (udptest/tcptest, before iotest)
         * already moved real IP traffic. */
        {
            char nbuf[8192];
            fd = open("/proc/net/netstat", O_RDONLY);
            n2 = fd >= 0 ? read(fd, nbuf, sizeof(nbuf) - 1) : -1;
            check(fd >= 0 && n2 > 0 && (nbuf[n2] = 0,
                  strstr(nbuf, "TcpExt: SyncookiesSent") != NULL &&
                  strstr(nbuf, "TCPTimeouts") != NULL &&
                  strstr(nbuf, "IpExt: InNoRoutes") != NULL &&
                  strstr(nbuf, "InOctets") != NULL), "net/netstat hdrs");
            if (fd >= 0 && n2 > 0) {
                char *th = strstr(nbuf, "TcpExt:");
                char *te = th ? strchr(th, '\n') : NULL;
                char *tv = te ? strstr(te + 1, "TcpExt:") : NULL;
                char *ih = strstr(nbuf, "IpExt:");
                char *ie = ih ? strchr(ih, '\n') : NULL;
                char *iv = ie ? strstr(ie + 1, "IpExt:") : NULL;
                check(th && tv && line_tokens(th) == line_tokens(tv) &&
                      line_tokens(th) > 100, "net/netstat tcpext align");
                check(ih && iv && line_tokens(ih) == line_tokens(iv) &&
                      line_tokens(ih) > 10, "net/netstat ipext align");
                check(ih && iv && col_value(ih, iv, "InOctets") > 0,
                      "net/netstat inoctets live");
                check(ih && iv && col_value(ih, iv, "OutOctets") > 0,
                      "net/netstat outoctets live");
            }
            if (fd >= 0) close(fd);
        }

        /* /proc/net/snmp Icmp section: the boot ping selftest sends
         * one echo request and receives its reply, so once the
         * gateway ARP resolved both directions are >= 1. */
        fd = open("/proc/net/snmp", O_RDONLY);
        n2 = fd >= 0 ? read(fd, gbuf, sizeof(gbuf) - 1) : -1;
        if (fd >= 0 && n2 > 0) {
            gbuf[n2] = 0;
            char *ih = strstr(gbuf, "\nIcmp:");
            char *ie = ih ? strchr(ih + 1, '\n') : NULL;
            char *iv = ie ? strstr(ie + 1, "Icmp:") : NULL;
            check(ih && iv &&
                  line_tokens(ih + 1) == line_tokens(iv),
                  "net/snmp icmp align");
            if (saw_gw)
                check(ih && iv &&
                      col_value(ih + 1, iv, "InMsgs") >= 1 &&
                      col_value(ih + 1, iv, "OutMsgs") >= 1,
                      "net/snmp icmp live");
        }
        if (fd >= 0) close(fd);

        fd = open("/proc/self/statm", O_RDONLY);
        n2 = fd >= 0 ? read(fd, pbuf, sizeof(pbuf) - 1) : -1;
        check(fd >= 0 && n2 > 0, "open+read statm");
        if (n2 > 0) {
            unsigned long vsz, rss;
            pbuf[n2] = 0;
            check(sscanf(pbuf, "%lu %lu", &vsz, &rss) == 2 && rss > 0,
                  "statm size+rss");
        }
        if (fd >= 0) close(fd);

        fd = open("/proc/self/environ", O_RDONLY);
        n2 = fd >= 0 ? read(fd, pbuf, sizeof(pbuf)) : -1;
        check(fd >= 0 && n2 == 0, "environ empty");
        if (fd >= 0) close(fd);

        fd = open("/proc/self/io", O_RDONLY);
        n2 = fd >= 0 ? read(fd, pbuf, sizeof(pbuf) - 1) : -1;
        check(fd >= 0 && n2 > 0 && (pbuf[n2] = 0,
              strstr(pbuf, "rchar:") != NULL), "io counters");
        if (fd >= 0) close(fd);

        /* cmdline holds NUL-joined argv — spawn gave us argv0. */
        fd = open("/proc/self/cmdline", O_RDONLY);
        n2 = fd >= 0 ? read(fd, pbuf, sizeof(pbuf)) : -1;
        check(fd >= 0 && n2 > 1 && pbuf[n2 - 1] == 0 &&
              strstr(pbuf, "iotest") != NULL, "cmdline argv");
        if (fd >= 0) close(fd);

        /* Link targets. */
        n2 = readlink("/proc/self", pbuf, sizeof(pbuf) - 1);
        check(n2 > 0 && (pbuf[n2] = 0, atoi(pbuf) == getpid()),
              "readlink self -> pid");
        n2 = readlink("/proc/self/cwd", pbuf, sizeof(pbuf) - 1);
        check(n2 == 1 && pbuf[0] == '/', "readlink cwd -> /");
        n2 = readlink("/proc/self/root", pbuf, sizeof(pbuf) - 1);
        check(n2 == 1 && pbuf[0] == '/', "readlink root -> /");

        /* run-526: /proc/thread-self — the per-thread magic link.
           Single-threaded here, so tgid == tid == getpid(). */
        {
            char want[64];
            snprintf(want, sizeof(want), "/proc/%d/task/%d",
                     getpid(), getpid());
            n2 = readlink("/proc/thread-self", pbuf,
                          sizeof(pbuf) - 1);
            check(n2 > 0 && (pbuf[n2] = 0,
                  strcmp(pbuf, want) == 0),
                  "readlink thread-self -> tid dir");
            struct stat tst, lst;
            check(lstat("/proc/thread-self", &lst) == 0 &&
                  S_ISLNK(lst.st_mode), "lstat thread-self link");
            check(stat("/proc/thread-self", &tst) == 0 &&
                  S_ISDIR(tst.st_mode), "stat thread-self dir");
            fd = open("/proc/thread-self/stat", O_RDONLY);
            n2 = fd >= 0 ? read(fd, pbuf, sizeof(pbuf) - 1) : -1;
            check(fd >= 0 && n2 > 0 && (pbuf[n2] = 0,
                  strstr(pbuf, "iotest") != NULL),
                  "thread-self/stat comm");
            if (fd >= 0) close(fd);
            fd = open("/proc/thread-self", O_RDONLY | O_DIRECTORY);
            check(fd >= 0, "open thread-self dir");
            if (fd >= 0) {
                char tdb[1024];
                int tdl = syscall(SYS_getdents64, fd, tdb,
                                  sizeof(tdb));
                int sawcomm = 0, sawtask = 0;
                for (int o = 0; tdl > 0 && o < tdl;) {
                    struct {
                        unsigned long ino, off2;
                        unsigned short rlen;
                        unsigned char type;
                        char name[];
                    } *de = (void *)(tdb + o);
                    if (!strcmp(de->name, "comm")) sawcomm = 1;
                    if (!strcmp(de->name, "task")) sawtask = 1;
                    o += de->rlen;
                }
                check(sawcomm && !sawtask, "thread-self leaves");
                close(fd);
            }
        }

        /* fd dir: our std streams appear by number. */
        fd = open("/proc/self/fd", O_RDONLY | O_DIRECTORY);
        check(fd >= 0, "open self/fd dir");
        if (fd >= 0) {
            char db[2048];
            int dl = syscall(SYS_getdents64, fd, db, sizeof(db));
            int saw0 = 0, saw2 = 0;
            for (int o = 0; dl > 0 && o < dl;) {
                struct {
                    unsigned long ino, off2;
                    unsigned short rlen;
                    unsigned char type;
                    char name[];
                } *de = (void *)(db + o);
                if (!strcmp(de->name, "0")) saw0 = 1;
                if (!strcmp(de->name, "2")) saw2 = 1;
                o += de->rlen;
            }
            check(saw0 && saw2, "self/fd lists streams");
            close(fd);
        }
        n2 = readlink("/proc/self/fd/1", pbuf, sizeof(pbuf) - 1);
        check(n2 > 0 && (pbuf[n2] = 0,
              strcmp(pbuf, "/dev/console") == 0),
              "fd/1 -> console");

        /* fdinfo is a generated 0400 file with pos+flags. */
        fd = open("/proc/self/fdinfo/2", O_RDONLY);
        n2 = fd >= 0 ? read(fd, pbuf, sizeof(pbuf) - 1) : -1;
        check(fd >= 0 && n2 > 0 && (pbuf[n2] = 0,
              strstr(pbuf, "pos:") != NULL &&
              strstr(pbuf, "flags:") != NULL), "fdinfo fields");
        if (fd >= 0) close(fd);

        /* open() of an fd link shares the description — a pipe's
           read end opened through /proc/self/fd reads the bytes. */
        {
            int pf[2];
            check(pipe(pf) == 0, "pipe for fd-open");
            if (pf[0] >= 0) {
                write(pf[1], "z", 1);
                char fp[64];
                snprintf(fp, sizeof(fp), "/proc/self/fd/%d", pf[0]);
                int d = open(fp, O_RDONLY);
                check(d >= 0, "open self/fd link");
                if (d >= 0) {
                    char c = 0;
                    check(read(d, &c, 1) == 1 && c == 'z',
                          "fd-open shares OFD");
                    close(d);
                }
                close(pf[0]);
                close(pf[1]);
            }
        }

        /* utime/stime are real counters — at least utime must have
           ticked for this long-running task. */
        fd = open("/proc/self/stat", O_RDONLY);
        n2 = fd >= 0 ? read(fd, pbuf, sizeof(pbuf) - 1) : -1;
        check(fd >= 0 && n2 > 0, "stat for utime");
        if (n2 > 0) {
            /* field 14 after the ')' — count space-separated words. */
            char *q = strrchr(pbuf, ')');
            unsigned long fv[20]; int fc = 0;
            if (q) {
                char *w = strtok(q + 2, " ");
                while (w && fc < 20) {
                    fv[fc++] = strtoul(w, NULL, 10);
                    w = strtok(NULL, " ");
                }
            }
            check(fc >= 12 && fv[11] > 0, "utime ticked");
        }
        if (fd >= 0) close(fd);
    }


    /* run-100: inotify — watch/add/report/rm around a ram file. */
    {
        const char *ip = "inotest.txt";
        unlink(ip);
        int ifd = inotify_init1(IN_NONBLOCK);
        check(ifd >= 0, "inotify_init1 create");
        char evbuf[512];
        errno = 0;
        check(read(ifd, evbuf, sizeof(evbuf)) == -1 && errno == EAGAIN,
              "inotify empty read -> EAGAIN");
        check(inotify_add_watch(ifd, "/nonexistent-xyz", IN_ALL_EVENTS)
              == -1 && errno == ENOENT,
              "add_watch missing path -> ENOENT");
        check(inotify_add_watch(0, ip, IN_ALL_EVENTS) == -1 &&
              errno == EINVAL,
              "add_watch non-inotify fd -> EINVAL");

        /* file watch: open/modify/close events on the object. */
        int wd = inotify_add_watch(ifd, ip, 0);
        check(wd == -1 && errno == ENOENT,
              "add_watch before create -> ENOENT");
        int f = open(ip, O_CREAT | O_RDWR, 0644);
        check(f >= 0, "inotest file create");
        close(f);
        wd = inotify_add_watch(ifd, ip, IN_ALL_EVENTS);
        check(wd >= 1, "add_watch returns wd");

        f = open(ip, O_WRONLY);
        write(f, "x", 1);
        close(f);
        struct pollfd ipf = {ifd, POLLIN, 0};
        check(poll(&ipf, 1, 0) == 1 && (ipf.revents & POLLIN),
              "inotify poll POLLIN after modify");
        struct inotify_event *ev;
        int n1 = read(ifd, evbuf, sizeof(evbuf));
        check(n1 == 16, "first event is a 16B record");
        ev = (struct inotify_event *)evbuf;
        check(ev->wd == wd && (ev->mask & IN_OPEN),
              "event 1: IN_OPEN on our wd");
        n1 = read(ifd, evbuf, sizeof(evbuf));
        ev = (struct inotify_event *)evbuf;
        check(n1 == 16 && (ev->mask & IN_MODIFY),
              "event 2: IN_MODIFY");
        n1 = read(ifd, evbuf, sizeof(evbuf));
        ev = (struct inotify_event *)evbuf;
        check(n1 == 16 && (ev->mask & IN_CLOSE_WRITE),
              "event 3: IN_CLOSE_WRITE");

        /* rm_watch -> IN_IGNORED is the wd's last word. */
        check(inotify_rm_watch(ifd, wd) == 0, "rm_watch ok");
        n1 = read(ifd, evbuf, sizeof(evbuf));
        ev = (struct inotify_event *)evbuf;
        check(n1 == 16 && (ev->mask & IN_IGNORED) && ev->wd == wd,
              "rm_watch yields IN_IGNORED");

        /* dir watch on /: child create+delete arrive named. */
        wd = inotify_add_watch(ifd, "/", IN_CREATE | IN_DELETE |
                                 IN_MOVED_FROM | IN_MOVED_TO |
                                 IN_MODIFY | IN_OPEN |
                                 IN_CLOSE_WRITE | IN_CLOSE_NOWRITE |
                                 IN_ACCESS | IN_ATTRIB |
                                 IN_DELETE_SELF | IN_MOVE_SELF);
        check(wd >= 1, "dir watch on /");
        f = open("inochild.tmp", O_CREAT | O_WRONLY, 0644);
        close(f);
        /* scan past foreign events — the watched cwd is shared with
           ~146 concurrently-booting test tasks whose own file work
           interleaves legitimately (the intermittent-FLAKe root
           cause); the IN_DELETE check below already used this shape */
        int seen_cre = 0;
        for (int i = 0; i < 8 && !seen_cre; i++) {
            n1 = read(ifd, evbuf, sizeof(evbuf));
            if (n1 <= 0) { usleep(20000); continue; }
            /* iterate WITHIN the buffer — inotify batches several
               events per read; checking only the first hides events
               behind foreign ones (preemption changed batching) */
            for (char *p = evbuf; p < evbuf + n1;
                 p += sizeof(struct inotify_event) + ((struct inotify_event *)p)->len) {
                ev = (struct inotify_event *)p;
                if ((ev->mask & IN_CREATE) && ev->len > 0 &&
                    strcmp(ev->name, "inochild.tmp") == 0) {
                    seen_cre = 1;
                    break;
                }
            }
        }
        check(seen_cre, "dir watch: IN_CREATE named inochild.tmp");
        /* drain any extra events from the open+close (OPEN,
           CLOSE_NOWRITE) before the delete check. */
        while (read(ifd, evbuf, sizeof(evbuf)) > 0) {}
        check(rename("inochild.tmp", "inochild2.tmp") == 0,
              "rename for cookie pair");
        unsigned ck = 0;
        int seen_from = 0;
        for (int i = 0; i < 8 && !seen_from; i++) {
            n1 = read(ifd, evbuf, sizeof(evbuf));
            if (n1 <= 0) { usleep(20000); continue; }
            for (char *p = evbuf; p < evbuf + n1;
                 p += sizeof(struct inotify_event) + ((struct inotify_event *)p)->len) {
                ev = (struct inotify_event *)p;
                if ((ev->mask & IN_MOVED_FROM) && ev->len > 0 &&
                    strcmp(ev->name, "inochild.tmp") == 0) {
                    ck = ev->cookie;
                    seen_from = 1;
                    break;
                }
            }
        }
        check(seen_from, "rename: IN_MOVED_FROM named old");
        int seen_to = 0;
        for (int i = 0; i < 8 && !seen_to; i++) {
            n1 = read(ifd, evbuf, sizeof(evbuf));
            if (n1 <= 0) { usleep(20000); continue; }
            for (char *p = evbuf; p < evbuf + n1;
                 p += sizeof(struct inotify_event) + ((struct inotify_event *)p)->len) {
                ev = (struct inotify_event *)p;
                if ((ev->mask & IN_MOVED_TO) && ev->len > 0 &&
                    strcmp(ev->name, "inochild2.tmp") == 0) {
                    seen_to = (ev->cookie == ck && ck != 0);
                    break;
                }
            }
        }
        check(seen_to, "rename: IN_MOVED_TO same cookie");
        unlink("inochild2.tmp");
        /* drain to the DELETE record */
        int seen_del = 0;
        for (int i = 0; i < 8 && !seen_del; i++) {
            n1 = read(ifd, evbuf, sizeof(evbuf));
            if (n1 <= 0) { usleep(20000); continue; }
            for (char *p = evbuf; p < evbuf + n1;
                 p += sizeof(struct inotify_event) + ((struct inotify_event *)p)->len) {
                ev = (struct inotify_event *)p;
                if (ev->mask & IN_DELETE) {
                    seen_del = 1;
                    break;
                }
            }
        }
        check(seen_del, "dir watch: IN_DELETE arrives");
        close(ifd);

        /* blocked-read wake: a child's write wakes the sleeper. */
        int bifd = inotify_init1(0);
        check(bifd >= 0, "blocking inotify create");
        inotify_add_watch(bifd, ip, IN_ALL_EVENTS);
        pid_t ic = fork();
        if (ic == 0) {
            struct timespec ts = {0, 20000000};
            nanosleep(&ts, NULL);
            int cf = open(ip, O_WRONLY);
            write(cf, "y", 1);
            close(cf);
            _exit(0);
        }
        int bn = read(bifd, evbuf, sizeof(evbuf));
        ev = (struct inotify_event *)evbuf;
        check(bn >= 16 && (ev->mask & (IN_MODIFY | IN_CLOSE_WRITE |
                                     IN_OPEN)),
              "inotify blocked read wakes on child write");
        waitpid(ic, NULL, 0);
        close(bifd);
        unlink(ip);
    }

    /* run-102: real statfs/fstatfs — capacity is the frame
       allocator, inodes are the vfile table; /proc is its own
       read-only superblock. */
    {
        struct statfs sf;
        memset(&sf, 0xa5, sizeof(sf));
        check(statfs("/", &sf) == 0 &&
              (unsigned long)sf.f_type == 0x858458f6UL &&
              sf.f_bsize == 4096 &&
              sf.f_blocks > 0 && sf.f_bfree > 0 &&
              sf.f_bfree <= sf.f_blocks &&
              sf.f_bavail <= sf.f_bfree &&
              sf.f_files > 0 && sf.f_ffree <= sf.f_files &&
              sf.f_namelen == 255 && sf.f_frsize == 4096,
              "statfs / reports real capacity+inodes");
        memset(&sf, 0xa5, sizeof(sf));
        check(statfs("/proc", &sf) == 0 &&
              (unsigned long)sf.f_type == 0x9fa0UL &&
              (sf.f_flags & 0x1) /* ST_RDONLY */ &&
              sf.f_blocks == 0 && sf.f_files == 0,
              "statfs /proc -> PROC_SUPER_MAGIC+RDONLY");
        int pfd = open("/proc/uptime", O_RDONLY);
        check(pfd >= 0, "open proc file for fstatfs");
        memset(&sf, 0xa5, sizeof(sf));
        check(fstatfs(pfd, &sf) == 0 &&
              (unsigned long)sf.f_type == 0x9fa0UL,
              "fstatfs proc fd -> procfs magic");
        close(pfd);
        int rfd = open("/", O_RDONLY | O_DIRECTORY);
        check(rfd >= 0, "open / for fstatfs");
        memset(&sf, 0xa5, sizeof(sf));
        check(fstatfs(rfd, &sf) == 0 &&
              (unsigned long)sf.f_type == 0x858458f6UL,
              "fstatfs / -> ramfs magic");
        close(rfd);
        errno = 0;
        check(statfs("/definitely-not-here", &sf) == -1 &&
              errno == ENOENT,
              "statfs nonexistent -> ENOENT");
    }


    /* run-103: real VFS symlinks — a link is a VFile whose bytes are
       the raw target; intermediates + finals resolve per Linux. */
    {
        struct stat ls, fs;
        char lb[128];
        int f = open("sl_target", O_CREAT | O_WRONLY | O_TRUNC, 0644);
        check(f >= 0, "symlink: create target");
        if (f >= 0) { write(f, "LX", 2); close(f); }
        check(symlink("sl_target", "sl_link") == 0, "symlink creates");
        memset(lb, 0, sizeof(lb));
        int lr = readlink("sl_link", lb, sizeof(lb));
        check(lr == 9 && memcmp(lb, "sl_target", 9) == 0,
              "readlink target bytes");
        check(lstat("sl_link", &ls) == 0 && S_ISLNK(ls.st_mode) &&
              ls.st_size == 9, "lstat -> S_IFLNK + size");
        check(stat("sl_link", &fs) == 0 && S_ISREG(fs.st_mode),
              "stat follows -> regular");
        f = open("sl_link", O_RDONLY);
        char rb[8] = {0};
        check(f >= 0 && read(f, rb, 8) == 2 && memcmp(rb, "LX", 2) == 0,
              "open through link reads target");
        if (f >= 0) close(f);
        errno = 0;
        check(open("sl_link", O_RDONLY | O_NOFOLLOW) < 0 &&
              errno == ELOOP, "O_NOFOLLOW -> ELOOP");
        errno = 0;
        check(open("sl_link", O_CREAT | O_EXCL | O_WRONLY, 0644) < 0 &&
              errno == EEXIST, "CREAT|EXCL on link -> EEXIST");
        errno = 0;
        check(readlink("sl_target", lb, sizeof(lb)) < 0 &&
              errno == EINVAL, "readlink non-link -> EINVAL");

        /* dangling links: lstat/readlink see them, followers ENOENT. */
        check(symlink("sl_missing", "sl_dangle") == 0,
              "symlink dangling");
        check(lstat("sl_dangle", &ls) == 0 && S_ISLNK(ls.st_mode),
              "lstat dangling link");
        errno = 0;
        check(stat("sl_dangle", &fs) < 0 && errno == ENOENT,
              "stat dangling -> ENOENT");
        errno = 0;
        check(open("sl_dangle", O_RDONLY) < 0 && errno == ENOENT,
              "open dangling -> ENOENT");
        f = open("sl_dangle", O_WRONLY | O_CREAT, 0644);
        check(f >= 0, "CREAT through dangling mints target");
        if (f >= 0) { write(f, "DT", 2); close(f); }
        check(stat("sl_missing", &fs) == 0 && S_ISREG(fs.st_mode),
              "dangling target now real");

        /* relative targets join the link's own dir; links to dirs
           resolve as intermediates — a two-hop open. */
        check(mkdir("sl_dir", 0755) == 0, "mkdir for links");
        check(symlink("../sl_target", "sl_dir/rel") == 0,
              "relative target link");
        check(symlink("sl_dir", "sl_dirlink") == 0, "link to dir");
        memset(rb, 0, sizeof(rb));
        f = open("sl_dirlink/rel", O_RDONLY);
        check(f >= 0 && read(f, rb, 8) == 2 && memcmp(rb, "LX", 2) == 0,
              "open link-dir + relative link");
        if (f >= 0) close(f);
        check(stat("sl_dirlink", &fs) == 0 && S_ISDIR(fs.st_mode),
              "stat link-to-dir -> dir");
        check(lstat("sl_dirlink", &ls) == 0 && S_ISLNK(ls.st_mode),
              "lstat link-to-dir -> link");
        check(chdir("sl_dirlink") == 0 && chdir("/") == 0,
              "chdir follows link");
        check(symlinkat("sl_target", AT_FDCWD, "sl_at") == 0 &&
              readlinkat(AT_FDCWD, "sl_at", lb, sizeof(lb)) == 9,
              "symlinkat + readlinkat FDCWD");

        /* loops and self-links: ELOOP, never a hang. */
        check(symlink("sl_loop", "sl_loop") == 0, "self-link creates");
        errno = 0;
        check(stat("sl_loop", &ls) < 0 && errno == ELOOP,
              "stat self-loop -> ELOOP");
        errno = 0;
        check(open("sl_loop", O_RDONLY) < 0 && errno == ELOOP,
              "open self-loop -> ELOOP");
        check(symlink("sl_loop2", "sl_loop1") == 0 &&
              symlink("sl_loop1", "sl_loop2") == 0, "2-link loop");
        errno = 0;
        check(stat("sl_loop1", &ls) < 0 && errno == ELOOP,
              "stat 2-loop -> ELOOP");

        /* rename/unlink act on the link; truncate follows it. */
        check(rename("sl_link", "sl_link2") == 0, "rename moves link");
        check(lstat("sl_link2", &ls) == 0 && S_ISLNK(ls.st_mode) &&
              stat("sl_link2", &fs) == 0 && S_ISREG(fs.st_mode),
              "renamed link still links");
        check(truncate("sl_link2", 1) == 0 &&
              stat("sl_target", &fs) == 0 && fs.st_size == 1,
              "truncate through link hits target");
        check(unlink("sl_link2") == 0, "unlink removes link");
        errno = 0;
        check(lstat("sl_link2", &ls) < 0 && errno == ENOENT,
              "unlinked link gone");
        check(stat("sl_target", &fs) == 0, "target survives unlink");
        errno = 0;
        check(symlink("x", "sl_target") < 0 && errno == EEXIST,
              "symlink over file -> EEXIST");
        errno = 0;
        check(symlink("x", "no_such_dir/y") < 0 && errno == ENOENT,
              "symlink bad parent -> ENOENT");
        errno = 0;
        check(symlink("", "sl_empty") < 0 && errno == ENOENT,
              "empty target -> ENOENT");

        /* getdents d_type reports DT_LNK(10) for the link itself. */
        int dfd = open("/", O_RDONLY | O_DIRECTORY);
        check(dfd >= 0, "open / for dents");
        if (dfd >= 0) {
            char db[2048];
            int saw_lnk = 0, dl;
            while ((dl = syscall(SYS_getdents64, dfd, db, sizeof(db))) > 0) {
                for (int o = 0; o < dl;) {
                    struct {
                        unsigned long ino, off2;
                        unsigned short rlen;
                        unsigned char type;
                        char name[];
                    } *de = (void *)(db + o);
                    if (!strcmp(de->name, "sl_at") && de->type == 10)
                        saw_lnk = 1;
                    o += de->rlen;
                }
            }
            check(saw_lnk, "getdents d_type DT_LNK");
            close(dfd);
        }

        unlink("sl_target"); unlink("sl_missing"); unlink("sl_dangle");
        unlink("sl_dir/rel"); unlink("sl_dirlink"); unlink("sl_at");
        unlink("sl_loop"); unlink("sl_loop1"); unlink("sl_loop2");
        unlink("sl_empty"); rmdir("sl_dir");
    }

    /* run-128: statx(332) — the modern extended stat ABI sharing
       newfstatat/fstat's metadata pipeline. */
    {
        struct statx sx;
        struct stat st;
        int dfd, lf;

        memset(&sx, 0, sizeof sx);
        check(xstatx(AT_FDCWD, "motd.txt", 0, STATX_ALL, &sx) == 0 &&
              (sx.stx_mask & STATX_BASIC_STATS) == STATX_BASIC_STATS,
              "statx motd basic mask");
        check(S_ISREG(sx.stx_mode) && (sx.stx_mode & 0777) == 0644,
              "statx mode reg 0644");
        check(stat("motd.txt", &st) == 0 &&
              sx.stx_ino == st.st_ino && sx.stx_size == st.st_size &&
              sx.stx_blksize == st.st_blksize,
              "statx agrees with stat");

        /* nofollow/follow split on a real link. */
        lf = open("sx_target", O_CREAT | O_WRONLY, 0644);
        check(lf >= 0, "statx: create target");
        if (lf >= 0) close(lf);
        check(symlink("sx_target", "sx_link") == 0,
              "statx: symlink creates");
        memset(&sx, 0, sizeof sx);
        check(xstatx(AT_FDCWD, "sx_link", AT_SYMLINK_NOFOLLOW,
                     STATX_ALL, &sx) == 0 &&
              S_ISLNK(sx.stx_mode) && sx.stx_size == 9,
              "statx NOFOLLOW -> LNK");
        check(xstatx(AT_FDCWD, "sx_link", 0, STATX_ALL, &sx) == 0 &&
              S_ISREG(sx.stx_mode), "statx follows -> reg");
        check(xstatx(AT_FDCWD, "sx_link", AT_SYMLINK_FOLLOW,
                     STATX_ALL, &sx) == 0 && S_ISREG(sx.stx_mode),
              "statx FOLLOW -> reg");

        /* AT_EMPTY_PATH on a dirfd, FDCWD, and a file fd. */
        dfd = open("/", O_RDONLY | O_DIRECTORY);
        check(dfd >= 0, "statx: open / dirfd");
        check(dfd >= 0 &&
              xstatx(dfd, "", AT_EMPTY_PATH, STATX_ALL, &sx) == 0 &&
              S_ISDIR(sx.stx_mode), "statx EMPTY_PATH dirfd");
        if (dfd >= 0) close(dfd);
        check(xstatx(AT_FDCWD, "", AT_EMPTY_PATH, STATX_ALL, &sx) == 0 &&
              S_ISDIR(sx.stx_mode), "statx EMPTY_PATH FDCWD");
        lf = open("motd.txt", O_RDONLY);
        check(lf >= 0 &&
              xstatx(lf, "", AT_EMPTY_PATH, STATX_ALL, &sx) == 0 &&
              S_ISREG(sx.stx_mode) && sx.stx_size > 0,
              "statx EMPTY_PATH file fd");
        if (lf >= 0) close(lf);

        /* error edges: empty-without-flag, unknown flag, missing
           path, bad buffer. */
        errno = 0;
        check(xstatx(AT_FDCWD, "", 0, STATX_ALL, &sx) == -1 &&
              errno == ENOENT, "statx empty -> ENOENT");
        errno = 0;
        check(xstatx(AT_FDCWD, "motd.txt", 0x40, STATX_ALL, &sx) == -1 &&
              errno == EINVAL, "statx bad flag -> EINVAL");
        errno = 0;
        check(xstatx(AT_FDCWD, "no_such_sx", 0, STATX_ALL, &sx) == -1 &&
              errno == ENOENT, "statx missing -> ENOENT");
        errno = 0;
        check(xstatx(AT_FDCWD, "motd.txt", 0, STATX_ALL,
                     (struct statx *)1) == -1 && errno == EFAULT,
              "statx bad buf -> EFAULT");

        unlink("sx_link"); unlink("sx_target");
    }


    /* run-104: stored inode metadata — mode/uid/gid/times on VFiles
       and VDirs mutate via chmod/chown/utimensat and stat reports
       them; umask applies at creation; links split follow/nofollow. */
    {
        struct stat ms;
        int f = open("meta_f", O_CREAT | O_WRONLY, 0600);
        check(f >= 0, "meta: create 0600");
        if (f >= 0) close(f);
        check(stat("meta_f", &ms) == 0 && (ms.st_mode & 0777) == 0600,
              "create mode stored");
        check(chmod("meta_f", 0750) == 0 &&
              stat("meta_f", &ms) == 0 && (ms.st_mode & 0777) == 0750,
              "chmod stored");
        f = open("meta_f", O_RDONLY);
        check(f >= 0 && fchmod(f, 0644) == 0, "fchmod");
        if (f >= 0) close(f);
        check(stat("meta_f", &ms) == 0 && (ms.st_mode & 0777) == 0644,
              "fchmod stored");
        check(chown("meta_f", 1000, 100) == 0 &&
              stat("meta_f", &ms) == 0 && ms.st_uid == 1000 &&
              ms.st_gid == 100, "chown stored");
        f = open("meta_f", O_RDONLY);
        check(f >= 0 && fchown(f, (uid_t)-1, 200) == 0, "fchown");
        if (f >= 0) close(f);
        check(stat("meta_f", &ms) == 0 && ms.st_uid == 1000 &&
              ms.st_gid == 200, "fchown stored");
        check(chown("meta_f", (uid_t)-1, (gid_t)-1) == 0 &&
              stat("meta_f", &ms) == 0 && ms.st_uid == 1000 &&
              ms.st_gid == 200, "chown -1 keeps");
        struct timespec ts2[2] = {
            { .tv_sec = 1500000000, .tv_nsec = 123456789 },
            { .tv_sec = 1500000001, .tv_nsec = 0 },
        };
        check(utimensat(AT_FDCWD, "meta_f", ts2, 0) == 0 &&
              stat("meta_f", &ms) == 0 && ms.st_atime == 1500000000 &&
              ms.st_mtime == 1500000001 &&
              ms.st_atim.tv_nsec == 123456789,
              "utimensat explicit times");
        check(utimensat(AT_FDCWD, "meta_f", NULL, 0) == 0 &&
              stat("meta_f", &ms) == 0 && ms.st_mtime > 0 &&
              ms.st_mtime < 1500000000, "utimensat NULL -> now");
        check(stat("meta_f", &ms) == 0, "stat for omit base");
        long om_at = ms.st_atime;
        struct timespec ts3[2] = {
            { .tv_sec = 0, .tv_nsec = UTIME_OMIT },
            { .tv_sec = 1600000000, .tv_nsec = UTIME_NOW },
        };
        check(utimensat(AT_FDCWD, "meta_f", ts3, 0) == 0 &&
              stat("meta_f", &ms) == 0 && ms.st_atime == om_at,
              "UTIME_OMIT keeps atime");
        struct utimbuf ub = {
            .actime = 1400000000, .modtime = 1400000001
        };
        check(utime("meta_f", &ub) == 0 &&
              stat("meta_f", &ms) == 0 && ms.st_atime == 1400000000 &&
              ms.st_mtime == 1400000001, "utime stored");
        check(mkdir("meta_d", 0750) == 0 &&
              stat("meta_d", &ms) == 0 && (ms.st_mode & 0777) == 0750,
              "mkdir mode stored");
        check(chmod("meta_d", 0755) == 0 &&
              stat("meta_d", &ms) == 0 && (ms.st_mode & 0777) == 0755,
              "chmod on dir");
        check(symlink("meta_f", "meta_l") == 0, "meta link");
        check(chown("meta_l", 100, 0) == 0 &&
              stat("meta_f", &ms) == 0 && ms.st_uid == 100,
              "chown through link -> target");
        check(lchown("meta_l", 500, 50) == 0 &&
              lstat("meta_l", &ms) == 0 && ms.st_uid == 500 &&
              ms.st_gid == 50, "lchown acts on link");
        check(stat("meta_f", &ms) == 0 && ms.st_uid == 100,
              "lchown leaves target");
        check(fchownat(AT_FDCWD, "meta_l", 600, (gid_t)-1,
              AT_SYMLINK_NOFOLLOW) == 0 &&
              lstat("meta_l", &ms) == 0 && ms.st_uid == 600,
              "fchownat NOFOLLOW");
        struct timespec ts4[2] = {
            { .tv_sec = 1300000000, .tv_nsec = 0 },
            { .tv_sec = 1300000001, .tv_nsec = 0 },
        };
        check(utimensat(AT_FDCWD, "meta_l", ts4,
              AT_SYMLINK_NOFOLLOW) == 0 &&
              lstat("meta_l", &ms) == 0 && ms.st_mtime == 1300000001,
              "utimensat NOFOLLOW -> link");
        check(stat("meta_f", &ms) == 0 && ms.st_mtime != 1300000001,
              "utimensat NOFOLLOW leaves target");
        check(chmod("meta_l", 0666) == 0 &&
              stat("meta_f", &ms) == 0 && (ms.st_mode & 0777) == 0666,
              "chmod through link");
        struct timespec tsbad[2] = {
            { .tv_sec = 0, .tv_nsec = 2000000000 },
            { .tv_sec = 0, .tv_nsec = 0 },
        };
        errno = 0;
        check(utimensat(AT_FDCWD, "meta_f", tsbad, 0) < 0 &&
              errno == EINVAL, "bad nsec -> EINVAL");
        errno = 0;
        check(chmod("motd.txt", 0) < 0 && errno == EROFS,
              "chmod archive -> EROFS");
        errno = 0;
        check(chmod("/proc/self/status", 0) < 0 && errno == EROFS,
              "chmod proc -> EROFS");
        int oldm = umask(027);
        f = open("meta_u", O_CREAT | O_WRONLY, 0666);
        if (f >= 0) close(f);
        check(stat("meta_u", &ms) == 0 && (ms.st_mode & 0777) == 0640,
              "umask applied at create");
        umask(oldm);
        check(fchmodat(AT_FDCWD, "meta_f", 0644, 0) == 0, "fchmodat");
        f = open("meta_f", O_RDONLY);
        check(f >= 0 && utimensat(f, "", NULL, AT_EMPTY_PATH) == 0,
              "futimens AT_EMPTY_PATH");
        if (f >= 0) close(f);
        unlink("meta_f"); unlink("meta_l"); unlink("meta_u");
        rmdir("meta_d");
    }

    /* ---- run-105: char devices + real /dev ------------------------- */
    {
        struct stat ds;
        check(stat("/dev/null", &ds) == 0 && S_ISCHR(ds.st_mode) &&
              ds.st_rdev == makedev(1, 3), "/dev/null S_IFCHR+rdev");
        check(stat("/dev/tty", &ds) == 0 && S_ISCHR(ds.st_mode) &&
              ds.st_rdev == makedev(5, 0), "/dev/tty S_IFCHR+rdev");

        int nf = open("/dev/null", O_RDWR);
        check(nf >= 0, "open /dev/null");
        if (nf >= 0) {
            check(write(nf, "xyz", 3) == 3, "/dev/null write sinks");
            check(read(nf, buf, 16) == 0, "/dev/null read EOF");
            check(lseek(nf, 7, SEEK_SET) == 0, "/dev/null lseek 0");
            struct stat fs2;
            check(fstat(nf, &fs2) == 0 && S_ISCHR(fs2.st_mode),
                  "fstat dev S_IFCHR");
            struct pollfd np = { .fd = nf, .events = POLLIN | POLLOUT };
            check(poll(&np, 1, 0) == 1 &&
                  (np.revents & POLLIN) && (np.revents & POLLOUT),
                  "poll /dev/null ready");
            close(nf);
        }

        int zf = open("/dev/zero", O_RDONLY);
        check(zf >= 0, "open /dev/zero");
        if (zf >= 0) {
            memset(buf, 0xAA, 32);
            check(read(zf, buf, 32) == 32, "/dev/zero read len");
            int allz = 1;
            for (int i = 0; i < 32; i++) if (buf[i]) allz = 0;
            check(allz, "/dev/zero contents");
            close(zf);
        }

        int uf = open("/dev/urandom", O_RDONLY);
        check(uf >= 0, "open /dev/urandom");
        if (uf >= 0) {
            memset(buf, 0, 32);
            check(read(uf, buf, 32) == 32, "/dev/urandom read len");
            int any = 0;
            for (int i = 0; i < 32; i++) if (buf[i]) any = 1;
            check(any, "/dev/urandom nonzero");
            close(uf);
        }

        int ff = open("/dev/full", O_WRONLY);
        check(ff >= 0, "open /dev/full");
        if (ff >= 0) {
            errno = 0;
            check(write(ff, "x", 1) < 0 && errno == ENOSPC,
                  "/dev/full ENOSPC");
            close(ff);
        }

        /* mknod(133)/mknodat(259) create real nodes. */
        check(mknod("dnull", S_IFCHR | 0666, makedev(1, 3)) == 0,
              "mknod char");
        int mf = open("dnull", O_RDWR);
        check(mf >= 0 && write(mf, "qq", 2) == 2 &&
              read(mf, buf, 4) == 0, "mknod node works");
        if (mf >= 0) close(mf);
        check(mknodat(AT_FDCWD, "dreg", S_IFREG | 0644, 0) == 0,
              "mknodat S_IFREG");
        check(stat("dreg", &ds) == 0 && S_ISREG(ds.st_mode),
              "mknod reg stat");
        errno = 0;
        check(mknod("dbad", S_IFDIR | 0755, 0) < 0 && errno == EINVAL,
              "mknod bad fmt EINVAL");
        errno = 0;
        check(mknod("dnull", S_IFCHR | 0666, makedev(1, 3)) < 0 &&
              errno == EEXIST, "mknod existing EEXIST");
        unlink("dnull"); unlink("dreg");

        /* getdents d_type reports DT_CHR(2) under /dev. */
        int dd = open("/dev", O_RDONLY | O_DIRECTORY);
        check(dd >= 0, "open /dev");
        if (dd >= 0) {
            char db[2048];
            int saw_chr = 0, dl;
            while ((dl = syscall(SYS_getdents64, dd, db, sizeof(db))) > 0) {
                for (int o = 0; o < dl;) {
                struct {
                    unsigned long ino, off2;
                    unsigned short rlen;
                    unsigned char type;
                    char name[];
                } *de = (void *)(db + o);
                if (!strcmp(de->name, "null") && de->type == 2)
                        saw_chr = 1;
                    o += de->rlen;
                }
            }
            check(saw_chr, "getdents d_type DT_CHR");
            close(dd);
        }
    }

    /* vDSO: AT_SYSINFO_EHDR must point at a parseable ELF whose
     * __vdso_clock_gettime actually runs — the kernel maps the image
     * and publishes {tick, epoch_base} through the vvar page. */
    {
        unsigned long ehdr = getauxval(33 /* AT_SYSINFO_EHDR */);
        check(ehdr != 0, "auxv AT_SYSINFO_EHDR");
        if (ehdr != 0) {
            const unsigned char *e = (const unsigned char *)ehdr;
            check(e[0] == 0x7f && e[1] == 'E' && e[2] == 'L' &&
                  e[3] == 'F', "vdso ELF magic");
            /* ELF64 header: e_phoff@32, e_phentsize@54, e_phnum@56. */
            const unsigned char *ph = e +
                *(const unsigned long *)(e + 32);
            unsigned short phentsize = *(const unsigned short *)(e + 54);
            unsigned short phnum = *(const unsigned short *)(e + 56);
            const unsigned char *dyn = 0;
            for (int i = 0; i < phnum; i++) {
                const unsigned char *p = ph + (unsigned long)i * phentsize;
                unsigned int type = *(const unsigned int *)p;
                if (type == 2 /* PT_DYNAMIC */) {
                    /* p_vaddr is the absolute prelinked VA. */
                    dyn = (const unsigned char *)
                        *(const unsigned long *)(p + 16);
                }
            }
            check(dyn != 0, "vdso PT_DYNAMIC");
            if (dyn != 0) {
                unsigned long hash = 0, strtab = 0, symtab = 0;
                for (const unsigned long *d = (const unsigned long *)dyn;
                     d[0] != 0; d += 2) {
                    if (d[0] == 4) hash = d[1];
                    else if (d[0] == 5) strtab = d[1];
                    else if (d[0] == 6) symtab = d[1];
                }
                check(hash && strtab && symtab, "vdso dyn tags");
                /* SysV .hash: nbucket@0, nchain@4, buckets@8,
                 * chains after nbucket*4. elf_hash below. */
                const unsigned int *hb = (const unsigned int *)hash;
                const unsigned int *buckets = hb + 2;
                const unsigned int *chains =
                    buckets + hb[0];
                const char *strs = (const char *)strtab;
                const unsigned char *syms = (const unsigned char *)symtab;
                unsigned long fnaddr = 0;
                const char *want = "__vdso_clock_gettime";
                /* elf_hash */
                unsigned long h = 0, g;
                for (const char *c = want; *c; c++) {
                    h = (h << 4) + (unsigned char)*c;
                    if ((g = h & 0xf0000000UL)) h ^= g >> 24;
                    h &= ~g;
                }
                for (unsigned int si = buckets[h % hb[0]];
                     si != 0; si = chains[si]) {
                    /* Elf64_Sym: st_name@0 u32, st_info@4, st_other@5,
                     * st_shndx@6, st_value@8 u64, st_size@16. */
                    const unsigned char *s = syms + (unsigned long)si * 24;
                    unsigned int noff = *(const unsigned int *)s;
                    if (!strcmp(strs + noff, want)) {
                        fnaddr = *(const unsigned long *)(s + 8);
                        break;
                    }
                }
                check(fnaddr != 0, "vdso symbol lookup");
                if (fnaddr != 0) {
                    struct timespec vts, sts;
                    long (*vfn)(unsigned long, unsigned long) =
                        (void *)fnaddr;
                    long vr = vfn(1 /* MONOTONIC */, (unsigned long)&vts);
                    long sr = syscall(SYS_clock_gettime, 1, &sts);
                    /* The tick can advance between the two calls —
                     * allow two 10 ms quanta of skew. */
                    long long vd = (long long)vts.tv_sec * 1000000000LL +
                                   vts.tv_nsec;
                    long long sd = (long long)sts.tv_sec * 1000000000LL +
                                   sts.tv_nsec;
                    check(vr == 0 && sr == 0 && vd >= sd - 20000000LL &&
                          vd <= sd + 20000000LL,
                          "vdso clock_gettime matches");
                    /* gettimeofday via auxv-free path: resolve
                     * __vdso_gettimeofday the same way is overkill —
                     * clock_gettime matching proves vvar+code. */
                }
            }
        }
    }

    int n = snprintf(buf, sizeof(buf), "iotest: %d failures, done\n", fails);
    say(buf);
    return fails;
}
