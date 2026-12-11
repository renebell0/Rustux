// ltptest — LTP harness v0 (rung 78): 20 deterministic diff-test cases.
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
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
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

    printf("ltptest: %d/%d passed\n", total - fails, total);
    return fails;
}
