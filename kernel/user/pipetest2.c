// pipetest2: a pipe read that BLOCKS on an empty pipe (writers
// still open) must return the data once a writer delivers — not a
// false EOF. The waker copies bytes straight into the reader's
// buffer and deposits the count in ctx.rax; the reader post-wake
// path used to consult a stale pre-sleep `avail` and return 0 —
// readers saw EOF mid-stream, closed the pipe, and writers died
// with EPIPE (the dpkg-deb "lzma write error: Broken pipe" race).
#define _GNU_SOURCE
#include <errno.h>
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
    snprintf(buf, sizeof(buf), "pipetest2: %-40s %s\n",
             what, ok ? "ok" : "FAIL");
    say(buf);
    if (!ok) fails++;
}

int main(void) {
    /* Round 1: the writer delays so the reader MUST block on an
     * empty pipe. The read must return the bytes, not 0. */
    for (int round = 0; round < 20; round++) {
        int pipefd[2];
        if (pipe(pipefd) != 0) {
            say("pipetest2: pipe failed\n");
            return 1;
        }
        pid_t pid = fork();
        if (pid == 0) {
            close(pipefd[0]);
            usleep(30000); /* force the reader to block first */
            const char *msg = "delivered-after-block";
            if (write(pipefd[1], msg, strlen(msg)) < 0)
                _exit(2);
            close(pipefd[1]);
            _exit(0);
        }
        close(pipefd[1]);
        char buf[64] = {0};
        ssize_t n = read(pipefd[0], buf, sizeof buf);
        check(n > 0, "blocked read returns data not EOF");
        if (n > 0)
            check(strcmp(buf, "delivered-after-block") == 0,
                  "blocked read payload intact");
        /* true EOF only after the writer closes */
        ssize_t n2 = read(pipefd[0], buf, sizeof buf);
        check(n2 == 0, "true EOF after writer close");
        close(pipefd[0]);
        int st = 0;
        waitpid(pid, &st, 0);
        if (fails) break;
    }

    /* Round 2: multi-write stream — the reader drains faster than
     * the writer produces, so many reads block mid-stream. Every
     * byte must arrive exactly once, in order, no early EOF. */
    {
        int pipefd[2];
        if (pipe(pipefd) != 0) {
            say("pipetest2: pipe failed\n");
            return 1;
        }
        pid_t pid = fork();
        if (pid == 0) {
            close(pipefd[0]);
            for (int i = 0; i < 200; i++) {
                char wbuf[32];
                int wlen = snprintf(wbuf, sizeof wbuf, "chunk%03d\n", i);
                if (write(pipefd[1], wbuf, wlen) != wlen)
                    _exit(2);
                usleep(2000); /* bursty writer — reader often blocks */
            }
            close(pipefd[1]);
            _exit(0);
        }
        close(pipefd[1]);
        int chunks = 0, partial = 0;
        char line[32];
        int llen = 0;
        for (;;) {
            char rbuf[64];
            ssize_t n = read(pipefd[0], rbuf, sizeof rbuf);
            if (n == 0) break;
            if (n < 0) {
                check(0, "stream read error");
                break;
            }
            for (ssize_t i = 0; i < n; i++) {
                char c = rbuf[i];
                if (c == '\n') {
                    line[llen] = 0;
                    char want[32];
                    snprintf(want, sizeof want, "chunk%03d", chunks);
                    if (strcmp(line, want) != 0)
                        partial++;
                    chunks++;
                    llen = 0;
                } else if (llen < (int)sizeof(line) - 1) {
                    line[llen++] = c;
                }
            }
        }
        check(chunks == 200 && partial == 0,
              "bursty stream complete and ordered");
        close(pipefd[0]);
        int st = 0;
        waitpid(pid, &st, 0);
    }

    char buf[64];
    snprintf(buf, sizeof buf, "pipetest2: %d failures, done\n", fails);
    say(buf);
    return fails;
}
