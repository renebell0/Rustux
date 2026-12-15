// ltptest — LTP harness (rung 78 v0: 20 cases; run-649: 54 cases).
//
// The same static-PIE binary runs natively on host Linux (golden) and
// under QEMU Rustux; ports/ltp-harness/run-diff.sh diffs the two runs.
// Only syscall surface already implemented in Rustux is exercised; no
// network, disk, timing, or root. check() convention, exit = failures:
// exactly one check() per case id (see ports/ltp-harness/ltp_cases.tsv).
// Output is deterministic by design: FAIL lines carry only the case id,
// and the summary line carries only the pass count — no pids, addresses,
// or timestamps, so host and Rustux output diff clean.
#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <sched.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/eventfd.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/sysinfo.h>
#include <sys/uio.h>
#include <sys/utsname.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static int fails;
static int total;

static void check(int ok, const char *id) {
    total++;
    if (!ok) {
        printf("FAIL: %s\n", id);
        fflush(stdout);
        fails++;
    }
}

int main(void) {
    // ---- group 1: identity/process (4) --------------------------
    check(getpid() > 0, "getpid-positive");
    check(getuid() == geteuid() && getgid() == getegid(),
          "uid-gid-match");
    // Root tasks spawned by the kernel have ppid 0 by design
    // (kernel/src/user.rs getppid: "0 for spawned roots"), so the
    // ppid check must run in a fork child, where ppid == parent pid.
    {
        int ok = 0;
        pid_t me = getpid();
        pid_t c = fork();
        if (c == 0) {
            _exit(getppid() == me ? 0 : 1);
        } else if (c > 0) {
            int st = 0;
            pid_t w = waitpid(c, &st, 0);
            ok = (w == c && WIFEXITED(st) && WEXITSTATUS(st) == 0);
        }
        check(ok, "getppid-child");
    }
    {
        int ok = 0;
        pid_t c = fork();
        if (c == 0) {
            _exit(0);
        } else if (c > 0) {
            int st = 0;
            pid_t w = waitpid(c, &st, 0);
            ok = (w == c && WIFEXITED(st) && WEXITSTATUS(st) == 0);
        }
        check(ok, "fork-waitpid-exit-0");
    }

    // ---- group 2: basic files (6) -------------------------------
    // vfile at the archive root (same convention as fatest.c:
    // /tmp_fa); archive members are read-only (EROFS) but a new
    // root-level name mints a writable vfile.
    const char *path = "/tmp_ltp";
    int fd = open(path, O_RDWR | O_CREAT | O_TRUNC, 0600);
    {
        int ok = (fd >= 0);
        if (ok) {
            char buf[6] = {0};
            ok = (write(fd, "hello", 5) == 5)
                && (lseek(fd, 0, SEEK_SET) == 0)
                && (read(fd, buf, 5) == 5)
                && (memcmp(buf, "hello", 5) == 0);
            close(fd);
        }
        check(ok, "file-roundtrip");
    }
    fd = open(path, O_RDWR);
    {
        int ok = (fd >= 0);
        if (ok) {
            ok = (lseek(fd, 0, SEEK_END) == 5)
                && (lseek(fd, 0, SEEK_SET) == 0);
        }
        check(ok, "lseek-set-end");
    }
    {
        int ok = 0;
        if (fd >= 0) {
            struct stat st;
            ok = (fstat(fd, &st) == 0 && st.st_size == 5
                  && S_ISREG(st.st_mode));
        }
        check(ok, "fstat-size-mode");
    }
    check(access(path, F_OK) == 0 && access(path, R_OK) == 0,
          "access-fok-rok");
    {
        int ok = 0;
        if (fd >= 0) {
            int d = dup(fd);
            if (d >= 0 && d != fd) {
                char b2[6] = {0};
                ok = (lseek(d, 0, SEEK_SET) == 0)
                    && (read(d, b2, 5) == 5)
                    && (memcmp(b2, "hello", 5) == 0)
                    && (dup2(fd, 10) == 10);
                if (ok)
                    close(10);
                close(d);
            }
        }
        check(ok, "dup-dup2");
        if (fd >= 0)
            close(fd);
    }
    {
        int ok = (unlink(path) == 0);
        errno = 0;
        ok = ok && (open(path, O_RDONLY) < 0 && errno == ENOENT);
        check(ok, "unlink-enoent");
    }

    // ---- group 3: dirs (3) --------------------------------------
    const char *dir = "/tmp_ltp_d";
    {
        int ok = (mkdir(dir, 0755) == 0);
        errno = 0;
        ok = ok && (mkdir(dir, 0755) < 0 && errno == EEXIST);
        check(ok, "mkdir-eexist");
    }
    {
        char cwd[256];
        check(getcwd(cwd, sizeof(cwd)) != NULL && cwd[0] == '/',
              "getcwd-absolute");
    }
    {
        int ok = (rmdir(dir) == 0) && (mkdir(dir, 0755) == 0)
            && (rmdir(dir) == 0);
        check(ok, "rmdir-remkdir");
    }

    // ---- group 4: errno edges (4) -------------------------------
    errno = 0;
    check(open("/definitely-missing-ltp", O_RDONLY) < 0
              && errno == ENOENT,
          "open-missing-enoent");
    errno = 0;
    check(open("/", O_WRONLY) < 0 && errno == EISDIR,
          "open-dir-wronly-eisdir");
    {
        char b[4];
        errno = 0;
        check(read(99, b, sizeof(b)) < 0 && errno == EBADF,
              "read-badfd-ebadf");
        errno = 0;
        check(write(99, "x", 1) < 0 && errno == EBADF,
              "write-badfd-ebadf");
    }

    // ---- group 5: memory/time (3) -------------------------------
    {
        void *old = sbrk(0);
        void *n = sbrk(4096);
        check(n != (void *)-1 && sbrk(0) > old, "brk-grows");
    }
    {
        int ok = 0;
        void *p = mmap(NULL, 4096, PROT_READ | PROT_WRITE,
                       MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (p != MAP_FAILED) {
            ((char *)p)[0] = 'A';
            ok = (((char *)p)[0] == 'A') && (munmap(p, 4096) == 0);
        }
        check(ok, "mmap-anon");
    }
    {
        struct timespec ts = {0, 0};
        check(nanosleep(&ts, NULL) == 0, "nanosleep-0");
    }


    // ---- group 6: process identity, second wave (5) -------------
    // LTP waitpid01/gettid01/getpgrp01/kill01/sched_yield01 shapes:
    // exit status is reported exactly, a reaped child is gone
    // (ECHILD), the main thread's tid is its pid, getpgrp agrees
    // with getpgid(0), signal 0 is an existence/permission probe,
    // and sched_yield always succeeds.
    {
        int ok = 0;
        pid_t c = fork();
        if (c == 0) {
            _exit(7);
        } else if (c > 0) {
            int st = 0;
            pid_t w = waitpid(c, &st, 0);
            errno = 0;
            ok = (w == c && WIFEXITED(st) && WEXITSTATUS(st) == 7)
                && (waitpid(c, &st, WNOHANG) < 0 && errno == ECHILD);
        }
        check(ok, "waitpid-exit-code");
    }
    check(syscall(SYS_gettid) == getpid(), "gettid-eq-pid");
    check(getpgrp() > 0 && getpgrp() == getpgid(0),
          "getpgrp-getpgid");
    check(kill(getpid(), 0) == 0, "kill-signal0");
    check(sched_yield() == 0, "sched-yield");

    // ---- group 7: files, second wave (10) -----------------------
    // LTP open06/09, pread01/pwrite01, readv01/writev01,
    // ftruncate01, rename01, link01, symlink01, chmod01,
    // fsync01 shapes, on scratch names cleaned up in every case.
    const char *path2 = "/tmp_ltp2";
    unlink(path2);
    {
        int fd2 = open(path2, O_RDWR | O_CREAT | O_TRUNC, 0600);
        int ok = (fd2 >= 0) && (write(fd2, "abc", 3) == 3);
        if (fd2 >= 0)
            close(fd2);
        errno = 0;
        ok = ok && (open(path2, O_RDWR | O_CREAT | O_EXCL, 0600) < 0
                    && errno == EEXIST);
        check(ok, "open-excl-eexist");
    }
    {
        int fd2 = open(path2, O_RDWR | O_APPEND);
        char buf[8] = {0};
        int ok = (fd2 >= 0) && (lseek(fd2, 0, SEEK_SET) == 0)
            && (write(fd2, "def", 3) == 3)
            && (lseek(fd2, 0, SEEK_SET) == 0)
            && (read(fd2, buf, 6) == 6)
            && (memcmp(buf, "abcdef", 6) == 0);
        if (fd2 >= 0)
            close(fd2);
        check(ok, "open-append-eof");
    }
    {
        int fd2 = open(path2, O_RDWR);
        char buf[8] = {0};
        char one = 0;
        int ok = (fd2 >= 0) && (lseek(fd2, 2, SEEK_SET) == 2)
            && (pwrite(fd2, "X", 1, 1) == 1)
            && (pread(fd2, buf, 6, 0) == 6)
            && (memcmp(buf, "aXcdef", 6) == 0)
            && (read(fd2, &one, 1) == 1) && (one == 'c');
        if (fd2 >= 0)
            close(fd2);
        check(ok, "pread-pwrite-offset");
    }
    {
        int fd2 = open(path2, O_RDWR | O_TRUNC);
        struct iovec wv[2] = {{(void *)"ab", 2}, {(void *)"cd", 2}};
        char b1[3] = {0};
        char b2[3] = {0};
        struct iovec rv[2] = {{b1, 2}, {b2, 2}};
        int ok = (fd2 >= 0) && (writev(fd2, wv, 2) == 4)
            && (lseek(fd2, 0, SEEK_SET) == 0)
            && (readv(fd2, rv, 2) == 4)
            && (memcmp(b1, "ab", 2) == 0)
            && (memcmp(b2, "cd", 2) == 0);
        if (fd2 >= 0)
            close(fd2);
        check(ok, "readv-writev");
    }
    {
        int fd2 = open(path2, O_RDWR);
        char buf[8];
        struct stat st;
        memset(buf, 0xAA, sizeof(buf));
        int ok = (fd2 >= 0) && (ftruncate(fd2, 2) == 0)
            && (ftruncate(fd2, 6) == 0)
            && (pread(fd2, buf, 6, 0) == 6)
            && (memcmp(buf, "ab\0\0\0\0", 6) == 0);
        if (fd2 >= 0)
            close(fd2);
        ok = ok && (truncate(path2, 3) == 0)
            && (stat(path2, &st) == 0) && (st.st_size == 3);
        check(ok, "ftruncate-grow-zerofill");
    }
    {
        const char *moved = "/tmp_ltp2_moved";
        struct stat st;
        char buf[4] = {0};
        int fd2;
        unlink(moved);
        int ok = (rename(path2, moved) == 0);
        errno = 0;
        ok = ok && (stat(path2, &st) < 0 && errno == ENOENT)
            && (stat(moved, &st) == 0 && st.st_size == 3);
        fd2 = open(moved, O_RDONLY);
        ok = ok && (fd2 >= 0) && (read(fd2, buf, 3) == 3)
            && (memcmp(buf, "ab\0", 3) == 0);
        if (fd2 >= 0)
            close(fd2);
        ok = ok && (rename(moved, path2) == 0);
        check(ok, "rename-moves-file");
    }
    {
        const char *alias = "/tmp_ltp2_alias";
        struct stat sa;
        struct stat sb;
        char buf[8] = {0};
        int fd2;
        unlink(alias);
        int ok = (link(path2, alias) == 0)
            && (stat(path2, &sa) == 0) && (stat(alias, &sb) == 0)
            && (sa.st_ino == sb.st_ino) && (sa.st_nlink == 2)
            && (sb.st_nlink == 2);
        fd2 = open(alias, O_WRONLY | O_APPEND);
        ok = ok && (fd2 >= 0) && (write(fd2, "z", 1) == 1);
        if (fd2 >= 0)
            close(fd2);
        fd2 = open(path2, O_RDONLY);
        ok = ok && (fd2 >= 0) && (read(fd2, buf, 4) == 4)
            && (memcmp(buf, "ab\0z", 4) == 0);
        if (fd2 >= 0)
            close(fd2);
        ok = ok && (unlink(alias) == 0)
            && (stat(path2, &sa) == 0) && (sa.st_nlink == 1);
        check(ok, "link-hardlink-nlink");
    }
    {
        const char *lnk = "/tmp_ltp2_link";
        struct stat st;
        char buf[64] = {0};
        ssize_t n;
        unlink(lnk);
        int ok = (symlink(path2, lnk) == 0);
        n = readlink(lnk, buf, sizeof(buf) - 1);
        ok = ok && (n == (ssize_t)strlen(path2))
            && (memcmp(buf, path2, strlen(path2)) == 0)
            && (lstat(lnk, &st) == 0) && S_ISLNK(st.st_mode)
            && (stat(lnk, &st) == 0) && S_ISREG(st.st_mode)
            && (st.st_size == 4);
        errno = 0;
        ok = ok && (symlink(path2, lnk) < 0 && errno == EEXIST)
            && (unlink(lnk) == 0);
        check(ok, "symlink-readlink-lstat");
    }
    {
        struct stat st;
        int fd2 = open(path2, O_RDWR);
        int ok = (chmod(path2, 0640) == 0)
            && (stat(path2, &st) == 0)
            && ((st.st_mode & 0777) == 0640)
            && (fd2 >= 0) && (fchmod(fd2, 0600) == 0)
            && (fstat(fd2, &st) == 0)
            && ((st.st_mode & 0777) == 0600);
        if (fd2 >= 0)
            close(fd2);
        errno = 0;
        ok = ok && (access(path2, X_OK) < 0 && errno == EACCES);
        check(ok, "chmod-fchmod-mode");
    }
    {
        int fd2 = open(path2, O_RDWR);
        int ok = (fd2 >= 0) && (write(fd2, "q", 1) == 1)
            && (fsync(fd2) == 0) && (fdatasync(fd2) == 0);
        if (fd2 >= 0)
            close(fd2);
        check(ok, "fsync-fdatasync");
    }
    unlink(path2);

    // ---- group 8: fds, pipes and readiness (7) ------------------
    // LTP fcntl01/02, pipe01, poll01, epoll_ctl01, eventfd01 and
    // socketpair01 shapes. No fd number is assumed: every fd is
    // used exactly as returned (MAX_FDS is 16 in Rustux).
    {
        int fd2 = open("/tmp_ltp2", O_RDWR | O_CREAT | O_TRUNC
                       | O_CLOEXEC, 0600);
        int ok = (fd2 >= 0)
            && ((fcntl(fd2, F_GETFD) & FD_CLOEXEC) != 0)
            && (fcntl(fd2, F_SETFD, 0) == 0)
            && ((fcntl(fd2, F_GETFD) & FD_CLOEXEC) == 0);
        int d = (fd2 >= 0) ? dup(fd2) : -1;
        ok = ok && (d >= 0) && (d != fd2)
            && ((fcntl(d, F_GETFD) & FD_CLOEXEC) == 0)
            && ((fcntl(fd2, F_GETFL) & O_ACCMODE) == O_RDWR);
        if (d >= 0)
            close(d);
        if (fd2 >= 0)
            close(fd2);
        unlink("/tmp_ltp2");
        check(ok, "fcntl-cloexec");
    }
    {
        int pfd[2] = {-1, -1};
        char buf[4] = {0};
        int ok = (pipe2(pfd, O_CLOEXEC) == 0)
            && ((fcntl(pfd[0], F_GETFD) & FD_CLOEXEC) != 0)
            && (fcntl(pfd[0], F_SETFL,
                      fcntl(pfd[0], F_GETFL) | O_NONBLOCK) == 0)
            && ((fcntl(pfd[0], F_GETFL) & O_NONBLOCK) != 0);
        errno = 0;
        ok = ok && (read(pfd[0], buf, sizeof(buf)) < 0
                    && errno == EAGAIN)
            && (write(pfd[1], "hi", 2) == 2)
            && (read(pfd[0], buf, 2) == 2)
            && (memcmp(buf, "hi", 2) == 0);
        if (pfd[0] >= 0)
            close(pfd[0]);
        if (pfd[1] >= 0)
            close(pfd[1]);
        check(ok, "fcntl-nonblock-pipe");
    }
    {
        int pfd[2] = {-1, -1};
        char buf[4] = {0};
        int ok = (pipe(pfd) == 0) && (write(pfd[1], "xy", 2) == 2);
        errno = 0;
        ok = ok && (lseek(pfd[0], 0, SEEK_SET) < 0
                    && errno == ESPIPE)
            && (read(pfd[0], buf, 2) == 2)
            && (memcmp(buf, "xy", 2) == 0)
            && (close(pfd[1]) == 0);
        pfd[1] = -1;
        ok = ok && (read(pfd[0], buf, sizeof(buf)) == 0);
        if (pfd[0] >= 0)
            close(pfd[0]);
        if (pfd[1] >= 0)
            close(pfd[1]);
        check(ok, "pipe-roundtrip-eof-espipe");
    }
    {
        int pfd[2] = {-1, -1};
        struct pollfd p;
        char buf[2] = {0};
        int ok = (pipe(pfd) == 0);
        p.fd = pfd[0];
        p.events = POLLIN;
        p.revents = 0;
        ok = ok && (poll(&p, 1, 0) == 0)
            && (write(pfd[1], "p", 1) == 1)
            && (poll(&p, 1, 0) == 1) && ((p.revents & POLLIN) != 0)
            && (read(pfd[0], buf, 1) == 1) && (buf[0] == 'p');
        if (pfd[0] >= 0)
            close(pfd[0]);
        if (pfd[1] >= 0)
            close(pfd[1]);
        check(ok, "poll-pipe-ready");
    }
    {
        int pfd[2] = {-1, -1};
        struct epoll_event ev;
        struct epoll_event out[2];
        char buf[2] = {0};
        int ep = epoll_create1(EPOLL_CLOEXEC);
        int ok = (ep >= 0) && (pipe(pfd) == 0);
        memset(&ev, 0, sizeof(ev));
        ev.events = EPOLLIN;
        ev.data.u64 = 42;
        ok = ok && (epoll_ctl(ep, EPOLL_CTL_ADD, pfd[0], &ev) == 0)
            && (epoll_wait(ep, out, 2, 0) == 0)
            && (write(pfd[1], "e", 1) == 1)
            && (epoll_wait(ep, out, 2, 0) == 1)
            && ((out[0].events & EPOLLIN) != 0)
            && (out[0].data.u64 == 42)
            && (read(pfd[0], buf, 1) == 1) && (buf[0] == 'e')
            && (epoll_ctl(ep, EPOLL_CTL_DEL, pfd[0], NULL) == 0);
        if (pfd[0] >= 0)
            close(pfd[0]);
        if (pfd[1] >= 0)
            close(pfd[1]);
        if (ep >= 0)
            close(ep);
        check(ok, "epoll-pipe-ready");
    }
    {
        int efd = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
        uint64_t v = 0;
        int ok = (efd >= 0)
            && ((fcntl(efd, F_GETFD) & FD_CLOEXEC) != 0);
        errno = 0;
        ok = ok && (read(efd, &v, sizeof(v)) < 0 && errno == EAGAIN);
        v = 5;
        ok = ok && (write(efd, &v, sizeof(v)) == 8);
        v = 0;
        ok = ok && (read(efd, &v, sizeof(v)) == 8) && (v == 5);
        errno = 0;
        ok = ok && (write(efd, &v, 4) < 0 && errno == EINVAL);
        if (efd >= 0)
            close(efd);
        check(ok, "eventfd-counter");
    }
    {
        int sv[2] = {-1, -1};
        char buf[4] = {0};
        int ok = (socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC,
                             0, sv) == 0)
            && (write(sv[0], "ab", 2) == 2)
            && (read(sv[1], buf, 2) == 2)
            && (memcmp(buf, "ab", 2) == 0)
            && (write(sv[1], "cd", 2) == 2)
            && (read(sv[0], buf, 2) == 2)
            && (memcmp(buf, "cd", 2) == 0)
            && (close(sv[1]) == 0);
        sv[1] = -1;
        ok = ok && (read(sv[0], buf, sizeof(buf)) == 0);
        if (sv[0] >= 0)
            close(sv[0]);
        if (sv[1] >= 0)
            close(sv[1]);
        check(ok, "socketpair-unix-roundtrip");
    }

    // ---- group 9: dirs, second wave (2) -------------------------
    {
        const char *dir2 = "/tmp_ltp_d2";
        char cwd[256] = {0};
        unlink("/tmp_ltp_d2/inner");
        rmdir(dir2);
        int ok = (mkdir(dir2, 0755) == 0) && (chdir(dir2) == 0)
            && (getcwd(cwd, sizeof(cwd)) != NULL)
            && (strcmp(cwd, dir2) == 0) && (chdir("/") == 0)
            && (rmdir(dir2) == 0);
        check(ok, "chdir-getcwd");
    }
    {
        const char *dir2 = "/tmp_ltp_d2";
        int dfd;
        int fd2;
        int found = 0;
        DIR *d;
        struct dirent *de;
        unlink("/tmp_ltp_d2/inner");
        rmdir(dir2);
        int ok = (mkdir(dir2, 0755) == 0);
        dfd = open(dir2, O_RDONLY | O_DIRECTORY);
        fd2 = (dfd >= 0)
            ? openat(dfd, "inner", O_RDWR | O_CREAT | O_TRUNC, 0600)
            : -1;
        ok = ok && (dfd >= 0) && (fd2 >= 0)
            && (write(fd2, "in", 2) == 2);
        if (fd2 >= 0)
            close(fd2);
        d = opendir(dir2);
        if (d != NULL) {
            while ((de = readdir(d)) != NULL) {
                if (strcmp(de->d_name, "inner") == 0)
                    found = 1;
            }
            closedir(d);
        }
        ok = ok && found && (dfd >= 0)
            && (unlinkat(dfd, "inner", 0) == 0);
        if (dfd >= 0)
            close(dfd);
        ok = ok && (rmdir(dir2) == 0);
        check(ok, "openat-getdents");
    }

    // ---- group 10: system identity and limits (6) ---------------
    {
        struct utsname u;
        memset(&u, 0, sizeof(u));
        // sysname is the OS identity: "Linux" on the host golden,
        // "Rustux" under Rustux — assert it is present, not equal.
        check(uname(&u) == 0 && u.sysname[0] != '\0'
                  && u.machine[0] != '\0' && u.release[0] != '\0',
              "uname-fields");
    }
    {
        struct timespec a;
        struct timespec b;
        int ok = (clock_gettime(CLOCK_MONOTONIC, &a) == 0)
            && (clock_gettime(CLOCK_MONOTONIC, &b) == 0)
            && (a.tv_nsec >= 0) && (a.tv_nsec < 1000000000L)
            && (b.tv_sec > a.tv_sec
                || (b.tv_sec == a.tv_sec && b.tv_nsec >= a.tv_nsec));
        errno = 0;
        ok = ok && (clock_gettime((clockid_t)9999, &a) < 0
                    && errno == EINVAL);
        check(ok, "clock-monotonic");
    }
    {
        struct rlimit rl;
        memset(&rl, 0, sizeof(rl));
        check(getrlimit(RLIMIT_NOFILE, &rl) == 0 && rl.rlim_cur > 0
                  && (rl.rlim_max == RLIM_INFINITY
                      || rl.rlim_cur <= rl.rlim_max),
              "getrlimit-nofile");
    }
    {
        struct sysinfo si;
        memset(&si, 0, sizeof(si));
        check(sysinfo(&si) == 0 && si.uptime >= 0
                  && si.totalram > 0 && si.mem_unit > 0,
              "sysinfo-totalram");
    }
    {
        char name[32] = {0};
        int ok = (prctl(PR_SET_NAME, "ltptest2", 0, 0, 0) == 0)
            && (prctl(PR_GET_NAME, name, 0, 0, 0) == 0)
            && (strcmp(name, "ltptest2") == 0);
        prctl(PR_SET_NAME, "ltptest", 0, 0, 0);
        check(ok, "prctl-name-roundtrip");
    }
    {
        mode_t old = umask(0077);
        check(umask(old) == 0077, "umask-roundtrip");
    }

    // ---- group 11: memory, second wave (2) ----------------------
    {
        char *p = mmap(NULL, 4096, PROT_READ | PROT_WRITE,
                       MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        int ok = (p != MAP_FAILED);
        if (ok) {
            p[0] = 'A';
            ok = (madvise(p, 4096, MADV_NORMAL) == 0)
                && (madvise(p, 4096, MADV_DONTNEED) == 0)
                && (p[0] == 0);
            errno = 0;
            ok = ok && (madvise(p, 4096, 99) < 0
                        && errno == EINVAL)
                && (munmap(p, 4096) == 0);
        }
        check(ok, "madvise-dontneed");
    }
    {
        char *p = mmap(NULL, 4096, PROT_READ | PROT_WRITE,
                       MAP_SHARED | MAP_ANONYMOUS, -1, 0);
        int ok = (p != MAP_FAILED);
        if (ok) {
            pid_t c;
            p[0] = 'A';
            c = fork();
            if (c == 0) {
                p[0] = 'Z';
                _exit(0);
            } else if (c > 0) {
                int st = 0;
                ok = (waitpid(c, &st, 0) == c)
                    && WIFEXITED(st) && (WEXITSTATUS(st) == 0)
                    && (p[0] == 'Z');
            } else {
                ok = 0;
            }
            ok = ok && (munmap(p, 4096) == 0);
        }
        check(ok, "mmap-shared-fork");
    }

    // ---- group 12: errno edges, second wave (2) -----------------
    {
        int d = dup(0);
        int ok = (d >= 0) && (close(d) == 0);
        errno = 0;
        ok = ok && (close(d) < 0 && errno == EBADF);
        errno = 0;
        ok = ok && (dup(d) < 0 && errno == EBADF);
        errno = 0;
        ok = ok && (fcntl(d, F_GETFD) < 0 && errno == EBADF);
        check(ok, "close-dup-badfd");
    }
    {
        const char *dir3 = "/tmp_ltp_d3";
        char buf[32];
        int fd2;
        unlink("/tmp_ltp_d3/inner");
        rmdir(dir3);
        errno = 0;
        int ok = (chdir("/definitely-missing-ltp") < 0
                  && errno == ENOENT);
        errno = 0;
        ok = ok && (rename("/definitely-missing-ltp",
                           "/tmp_ltp2") < 0 && errno == ENOENT);
        fd2 = open("/tmp_ltp2", O_RDWR | O_CREAT | O_TRUNC, 0600);
        ok = ok && (fd2 >= 0);
        if (fd2 >= 0)
            close(fd2);
        errno = 0;
        ok = ok && (readlink("/tmp_ltp2", buf, sizeof(buf)) < 0
                    && errno == EINVAL)
            && (unlink("/tmp_ltp2") == 0)
            && (mkdir(dir3, 0755) == 0);
        fd2 = open("/tmp_ltp_d3/inner", O_RDWR | O_CREAT, 0600);
        ok = ok && (fd2 >= 0);
        if (fd2 >= 0)
            close(fd2);
        errno = 0;
        ok = ok && (rmdir(dir3) < 0 && errno == ENOTEMPTY)
            && (unlink("/tmp_ltp_d3/inner") == 0)
            && (rmdir(dir3) == 0);
        check(ok, "path-errno-edges");
    }

    printf("ltptest: %d/%d passed\n", total - fails, total);
    fflush(stdout);
    return fails;
}
