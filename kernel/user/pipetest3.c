// pipetest3: heavy pipe-integrity stress — 256KB streams through a
// pipe in varying chunk shapes with checksum verification, hunting
// the data loss that truncates dpkg's tar stream mid-extraction.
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
    snprintf(buf, sizeof(buf), "pipetest3: %-40s %s\n",
             what, ok ? "ok" : "FAIL");
    say(buf);
    if (!ok) fails++;
}

/* simple deterministic byte stream: byte i = (i*31 + i/7) & 0xff */
static unsigned char genbyte(int i) {
    return (unsigned char)((i * 31 + i / 7) & 0xff);
}

#define TOTAL (256 * 1024)

/* one round: writer streams TOTAL bytes in chunks of wchunk with
   occasional bursty delays; reader reads in rchunk pieces and
   verifies every byte. */
static int roundtrip(int wchunk, int rchunk, int burst) {
    int pipefd[2];
    if (pipe(pipefd) != 0) return -1;
    pid_t pid = fork();
    if (pid == 0) {
        close(pipefd[0]);
        unsigned char wbuf[8192];
        int pos = 0;
        while (pos < TOTAL) {
            int n = wchunk;
            if (n > TOTAL - pos) n = TOTAL - pos;
            if (n > (int)sizeof(wbuf)) n = sizeof(wbuf);
            for (int i = 0; i < n; i++) wbuf[i] = genbyte(pos + i);
            int off = 0;
            while (off < n) {
                ssize_t w = write(pipefd[1], wbuf + off, n - off);
                if (w <= 0) _exit(2);
                off += w;
            }
            pos += n;
            if (burst && (pos % 16384) == 0) usleep(1000);
        }
        close(pipefd[1]);
        _exit(0);
    }
    close(pipefd[1]);
    unsigned char rbuf[4096];
    int pos = 0, bad = 0;
    for (;;) {
        ssize_t n = read(pipefd[0], rbuf, rchunk < (int)sizeof(rbuf) ? rchunk : (int)sizeof(rbuf));
        if (n == 0) break;
        if (n < 0) { bad = -1; break; }
        for (ssize_t i = 0; i < n; i++) {
            if (rbuf[i] != genbyte(pos + i)) { bad = pos + i + 1; break; }
        }
        if (bad) break;
        pos += n;
    }
    close(pipefd[0]);
    int st = 0;
    waitpid(pid, &st, 0);
    if (bad != 0) return -2 - (bad > 0 ? 1 : 0);
    return pos == TOTAL ? 0 : 1;
}

int main(void) {
    /* shapes: small/large writer chunks vs small/large reader chunks */
    int shapes[][3] = {
        {4096, 4096, 0}, {8192, 4096, 0}, {4096, 1024, 0},
        {1024, 4096, 1}, {8192, 65536, 1}, {512, 2048, 1},
    };
    int badrounds = 0, trunc = 0, corrupt = 0;
    for (int s = 0; s < 6; s++) {
        for (int r = 0; r < 10; r++) {
            int rc = roundtrip(shapes[s][0], shapes[s][1], shapes[s][2]);
            if (rc == 1) trunc++;
            else if (rc < -1) corrupt++;
            else if (rc != 0) badrounds++;
        }
    }
    check(trunc == 0, "no truncated streams");
    check(corrupt == 0, "no corrupted streams");
    check(badrounds == 0, "no io errors");
    char buf[128];
    snprintf(buf, sizeof buf, "pipetest3: trunc=%d corrupt=%d bad=%d\n",
             trunc, corrupt, badrounds);
    say(buf);
    snprintf(buf, sizeof buf, "pipetest3: %d failures, done\n", fails);
    say(buf);
    return fails;
}
