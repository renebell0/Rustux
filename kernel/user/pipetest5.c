// pipetest5: shared-ofd-offset semantics across fork — the prime
// dpkg-input-path suspect. A forked child reading an inherited fd
// shares the parent's offset (Linux): concurrent readers must each
// get disjoint bytes advancing one shared cursor, and a pread must
// NOT move it. If rustux diverges, dpkg-deb's decompressor input
// can skip compressed bytes — exactly the tar-stream loss signature.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

static int fails;

static void say(const char *s) {
    if (write(1, s, strlen(s)) < 0) { /* ignore */ }
}

static void check(int ok, const char *what) {
    char buf[96];
    snprintf(buf, sizeof(buf), "pipetest5: %-40s %s\n",
             what, ok ? "ok" : "FAIL");
    say(buf);
    if (!ok) fails++;
}

int main(void) {
    /* build a 64KB patterned file */
    unlink("/pt5.bin");
    int fd = open("/pt5.bin", O_CREAT | O_RDWR, 0644);
    if (fd < 0) {
        say("pipetest5: cannot create test file\n");
        return 1;
    }
    unsigned char buf[4096];
    for (int b = 0; b < 16; b++) {
        for (int i = 0; i < 4096; i++)
            buf[i] = (unsigned char)((b * 4096 + i) / 256);
        if (write(fd, buf, 4096) != 4096) {
            say("pipetest5: write failed\n");
            return 1;
        }
    }
    close(fd);

    /* reopen, skip 8 bytes, fork — child reads 4, parent reads 4:
       the shared cursor means parent+child see disjoint ranges in
       SOME order but never the same bytes twice. */
    fd = open("/pt5.bin", O_RDONLY);
    if (fd < 0) return 1;
    char scratch[8];
    if (read(fd, scratch, 8) != 8) return 1;
    int pipefd[2];
    if (pipe(pipefd) != 0) return 1;
    pid_t pid = fork();
    if (pid == 0) {
        close(pipefd[0]);
        char cb[4];
        ssize_t n = read(fd, cb, 4);
        if (n != 4) _exit(2);
        if (write(pipefd[1], cb, 4) != 4) _exit(3);
        _exit(0);
    }
    close(pipefd[1]);
    char pb[4];
    ssize_t pn = read(fd, pb, 4);
    waitpid(pid, NULL, 0);
    char cb[4] = {0};
    ssize_t cn = read(pipefd[0], cb, 4);
    close(pipefd[0]);
    close(fd);
    /* bytes 8..16 are 0x20 (8192/256=32). both readers must see
       0x20-valued bytes, and their positions within 8..16 must be
       disjoint halves: one got bytes 8-11, the other 12-15. Since
       all are 0x20 the values can't discriminate — instead check
       via a second probe: read the next 4 bytes — they must be
       bytes 16-19 (0x20 too) — hmm — value-poor region. Use the
       pread check below as the real discriminator. */
    check(pn == 4 && cn == 4, "shared-fd reads complete");

    /* pread must not move the shared cursor */
    fd = open("/pt5.bin", O_RDONLY);
    if (fd < 0) return 1;
    char a[4], b[4];
    if (read(fd, a, 4) != 4) return 1;      /* bytes 0-3, cursor 4 */
    if (pread(fd, b, 4, 256) != 4) return 1; /* bytes 256-259, cursor stays 4 */
    check(b[0] == 1 && b[1] == 1 && b[2] == 1 && b[3] == 1,
          "pread reads absolute offset");
    char c[4];
    if (read(fd, c, 4) != 4) return 1;      /* must be bytes 4-7 if pread is pure */
    check(c[0] == 0 && c[1] == 0 && c[2] == 0 && c[3] == 0,
          "pread leaves shared cursor unmoved");
    close(fd);

    /* concurrent shared-cursor: parent and child alternate reads;
       every byte value in the union must be unique-covered — the
       discrimination: track byte VALUES at region 0x40 boundary.
       stronger: child reads 4096 at once — cursor jumps — parent's
       next read must start AFTER the child's span, never inside. */
    fd = open("/pt5.bin", O_RDONLY);
    if (fd < 0) return 1;
    if (pipe(pipefd) != 0) return 1;
    pid = fork();
    if (pid == 0) {
        close(pipefd[0]);
        char big[4096];
        ssize_t n = read(fd, big, 4096);  /* bytes 0-4095 in one shot */
        char r = (n == 4096 && big[0] == 0 && big[255] == 0 && big[256] == 1) ? 'K' : 'B';
        if (write(pipefd[1], &r, 1) != 1) _exit(3);
        _exit(0);
    }
    close(pipefd[1]);
    /* parent deliberately does NOT read until the child is done */
    waitpid(pid, NULL, 0);
    char k = 0;
    if (read(pipefd[0], &k, 1) != 1) k = '?';
    close(pipefd[0]);
    check(k == 'K', "child big-read sanity");
    char after[4];
    ssize_t an = read(fd, after, 4);
    /* after the child's 4096-byte read the shared cursor is 4096;
       bytes 4096-4099 are all value 16 (4096/256) */
    check(an == 4 && after[0] == 16 && after[3] == 16,
          "shared cursor advanced by child read");
    close(fd);
    unlink("/pt5.bin");

    /* F_GETPIPE_SZ/F_SETPIPE_SZ — Linux pipe capacity ABI:
       default 64KiB, page-rounded pow2 sizes, EPERM above 1MiB,
       EBUSY shrinking under live data, EBADF on non-pipe fds. */
#ifndef F_GETPIPE_SZ
#define F_GETPIPE_SZ 1032
#define F_SETPIPE_SZ 1031
#endif
    {
        int pp[2];
        check(pipe(pp) == 0, "psz pipe");
        check(fcntl(pp[0], F_GETPIPE_SZ) == 65536, "psz default 64k rd");
        check(fcntl(pp[1], F_GETPIPE_SZ) == 65536, "psz default 64k wr");
        errno = 0;
        check(fcntl(pp[1], F_SETPIPE_SZ, 8192) == 8192, "psz set 8192");
        check(fcntl(pp[0], F_GETPIPE_SZ) == 8192, "psz get 8192");
        check(fcntl(pp[1], F_SETPIPE_SZ, 12288) == 16384,
              "psz pow2 round 12288->16384");
        check(fcntl(pp[1], F_SETPIPE_SZ, 0) == 4096, "psz min 4096");
        check(fcntl(pp[1], F_SETPIPE_SZ, 1048576) == 1048576,
              "psz max 1M");
        errno = 0;
        check(fcntl(pp[1], F_SETPIPE_SZ, 1048577) == -1 && errno == EPERM,
              "psz over-max EPERM");
        /* data survives a grow+shrink; shrink under occupancy EBUSYs */
        check(fcntl(pp[1], F_SETPIPE_SZ, 65536) == 65536, "psz back to 64k");
        char pat[5000];
        memset(pat, 0x5a, sizeof pat);
        ssize_t wn = write(pp[1], pat, sizeof pat);
        check(wn == 5000, "psz fill 5000");
        errno = 0;
        check(fcntl(pp[1], F_SETPIPE_SZ, 4096) == -1 && errno == EBUSY,
              "psz shrink-under-data EBUSY");
        check(fcntl(pp[1], F_SETPIPE_SZ, 32768) == 32768, "psz grow 32k");
        char back[5000];
        ssize_t rn = read(pp[0], back, sizeof back);
        check(rn == 5000 && memcmp(back, pat, 5000) == 0,
              "psz data preserved across resize");
        close(pp[0]);
        close(pp[1]);
        /* non-pipe fds: EBADF on both commands */
        fd = open("/pt5.bin", O_CREAT | O_RDWR, 0644);
        if (fd >= 0) {
            errno = 0;
            check(fcntl(fd, F_GETPIPE_SZ) == -1 && errno == EBADF,
                  "psz getpipe regfile EBADF");
            errno = 0;
            check(fcntl(fd, F_SETPIPE_SZ, 8192) == -1 && errno == EBADF,
                  "psz setpipe regfile EBADF");
            close(fd);
            unlink("/pt5.bin");
        }
    }

    /* grow must wake a parked writer — Linux wr_wait rule
       (CVE-2023-52672 class): fill the ring, fork a child whose
       8KiB blocking write parks, resize up, child must complete. */
    {
        int wp[2];
        check(pipe(wp) == 0, "psz wake pipe");
        if (wp[0] >= 0) {
            static char chunk[8192];
            memset(chunk, 0x33, sizeof chunk);
            size_t fl = 0;
            while (fl < 65536) {
                ssize_t w = write(wp[1], chunk, sizeof chunk);
                if (w <= 0) break;
                fl += (size_t)w;
            }
            check(fl == 65536, "psz wake fill");
            pid_t k = fork();
            if (k == 0) {
                char big[8192];
                memset(big, 0x44, sizeof big);
                ssize_t r = write(wp[1], big, sizeof big);
                _exit(r == (ssize_t)sizeof big ? 0 : 1);
            }
            usleep(100000);
            check(fcntl(wp[1], F_SETPIPE_SZ, 131072) == 131072,
                  "psz wake grow");
            int st;
            waitpid(k, &st, 0);
            check(WIFEXITED(st) && WEXITSTATUS(st) == 0,
                  "psz parked writer woke on grow");
            close(wp[0]);
            close(wp[1]);
        }
    }

    char buf2[64];
    snprintf(buf2, sizeof buf2, "pipetest5: %d failures, done\n", fails);
    say(buf2);
    return fails;
}
