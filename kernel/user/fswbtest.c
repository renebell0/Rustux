// fswbtest — fsync(74)/fdatasync(75)/sync(162)/syncfs(306)/
// sync_file_range(277) ABI proof over the writeback rung:
// the sync family is real now (run-605), not inert.
// Same check() convention as iotest — exit status = failure count.
#define _GNU_SOURCE
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>
#include <sys/stat.h>
#include <sys/syscall.h>

#ifndef SYS_syncfs
#define SYS_syncfs 306
#endif
#ifndef SYS_sync_file_range
#define SYS_sync_file_range 277
#endif

static int fails;

static void say(const char *s) {
    if (write(1, s, strlen(s)) < 0) { /* ignore */ }
}

static void check(int ok, const char *what) {
    char buf[96];
    int n = snprintf(buf, sizeof(buf), "fswbtest: %-30s %s\n",
                     what, ok ? "ok" : "FAIL");
    say(buf);
    if (!ok) fails++;
}

static long sfr(int fd, long off, long nbytes, unsigned flags) {
    return syscall(SYS_sync_file_range, fd, off, nbytes, flags);
}

int main(void) {
    say("fswbtest: fsync/fdatasync/sync/syncfs/sync_file_range checks\n");

    /* ---- regular RAM file: fsync/fdatasync/syncfs all 0 ---- */
    int fd = open("/fswb.tmp", O_CREAT | O_RDWR | O_TRUNC, 0644);
    check(fd >= 0, "creat /fswb.tmp");
    if (fd >= 0) {
        check(write(fd, "durable?", 8) == 8, "write 8B");
        check(fsync(fd) == 0, "fsync file -> 0");
        check(fdatasync(fd) == 0, "fdatasync file -> 0");
        check(syscall(SYS_syncfs, fd) == 0, "syncfs file -> 0");
        check(sfr(fd, 0, 0, 0) == 0, "sfr 0,0,0 -> 0");
        check(sfr(fd, 0, 8, 1) == 0, "sfr WRITE -> 0");
        check(sfr(fd, 0, 8, 7) == 0, "sfr flags 7 -> 0");
        check(sfr(fd, 4096, 4096, 2) == 0, "sfr offset 4096 -> 0");
        close(fd);
    }

    /* ---- directories: fsync/fdatasync/syncfs all 0 (Linux allows) ---- */
    int dfd = open("/", O_RDONLY | O_DIRECTORY);
    check(dfd >= 0, "open dir /");
    if (dfd >= 0) {
        check(fsync(dfd) == 0, "fsync dir -> 0");
        check(fdatasync(dfd) == 0, "fdatasync dir -> 0");
        check(syscall(SYS_syncfs, dfd) == 0, "syncfs dir -> 0");
        close(dfd);
    }

    /* ---- sync() never fails ---- */
    check(syscall(SYS_sync) == 0, "sync -> 0");

    /* ---- bad fds: EBADF everywhere ---- */
    errno = 0;
    check(fsync(9999) < 0 && errno == EBADF, "fsync bad fd EBADF");
    errno = 0;
    check(fdatasync(9999) < 0 && errno == EBADF, "fdatasync bad fd EBADF");
    errno = 0;
    check(syscall(SYS_syncfs, 9999) < 0 && errno == EBADF,
          "syncfs bad fd EBADF");
    errno = 0;
    check(sfr(9999, 0, 0, 0) < 0 && errno == EBADF, "sfr bad fd EBADF");

    /* ---- O_PATH: no stream to sync -> EBADF ---- */
    int pfd = open("/fswb.tmp", O_PATH);
    check(pfd >= 0, "open O_PATH");
    if (pfd >= 0) {
        errno = 0;
        check(fsync(pfd) < 0 && errno == EBADF, "fsync O_PATH EBADF");
        errno = 0;
        check(sfr(pfd, 0, 0, 0) < 0 && errno == EBADF, "sfr O_PATH EBADF");
        close(pfd);
    }

    /* ---- pipes and sockets: no fsync op -> EINVAL ---- */
    int p[2];
    check(pipe(p) == 0, "pipe");
    errno = 0;
    check(fsync(p[0]) < 0 && errno == EINVAL, "fsync pipe-r EINVAL");
    errno = 0;
    check(fsync(p[1]) < 0 && errno == EINVAL, "fsync pipe-w EINVAL");
    errno = 0;
    check(fdatasync(p[0]) < 0 && errno == EINVAL, "fdatasync pipe EINVAL");
    errno = 0;
    check(syscall(SYS_syncfs, p[0]) < 0 && errno == EINVAL,
          "syncfs pipe EINVAL");
    errno = 0;
    check(sfr(p[0], 0, 0, 0) < 0 && errno == ESPIPE, "sfr pipe ESPIPE");
    close(p[0]);
    close(p[1]);

    /* ---- sync_file_range validation matrix (valid fd) ---- */
    fd = open("/fswb.tmp", O_RDWR);
    check(fd >= 0, "reopen /fswb.tmp");
    if (fd >= 0) {
        errno = 0;
        check(sfr(fd, 0, 0, 8) < 0 && errno == EINVAL, "sfr flag 8 EINVAL");
        errno = 0;
        check(sfr(fd, 0, 0, 0x10) < 0 && errno == EINVAL,
              "sfr flag 0x10 EINVAL");
        errno = 0;
        check(sfr(fd, -1, 0, 0) < 0 && errno == EINVAL, "sfr off -1 EINVAL");
        errno = 0;
        check(sfr(fd, 0, -1, 0) < 0 && errno == EINVAL, "sfr nbytes -1 EINVAL");
        errno = 0;
        check(sfr(fd, -4096, -4096, 0) < 0 && errno == EINVAL,
              "sfr neg/neg EINVAL");
        errno = 0;
        check(sfr(fd, (long)1 << 62, (long)1 << 62, 0) < 0 &&
                  errno == EINVAL,
              "sfr offset+nbytes overflow EINVAL");
        close(fd);
    }

    unlink("/fswb.tmp");
    say(fails == 0 ? "fswbtest: PASS\n" : "fswbtest: FAIL\n");
    return fails;
}
