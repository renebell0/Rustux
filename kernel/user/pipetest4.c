// pipetest4: pthreaded-writer pipe integrity — mimics xz/liblzma's
// threaded output pattern: N worker threads produce ordered chunks,
// one writer serializes them into the pipe. Byte-exact verification
// under suite concurrency. libc-free raw syscalls + clone.
#define _GNU_SOURCE
#include <errno.h>
#include <pthread.h>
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
    snprintf(buf, sizeof(buf), "pipetest4: %-40s %s\n",
             what, ok ? "ok" : "FAIL");
    say(buf);
    if (!ok) fails++;
}

static unsigned char genbyte(int i) {
    return (unsigned char)((i * 31 + i / 7) & 0xff);
}

#define TOTAL (128 * 1024)
#define NTHREADS 4
#define CHUNK 2048

/* xz-style: worker threads produce chunk data into per-slot buffers,
   a serializer thread writes them to the pipe in order. Simplified:
   workers write directly but strictly serialized by a mutex+cond
   ordered ticket — the futex/cond machinery is what we're stressing. */
static int wfd;
static pthread_mutex_t mtx = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t cv = PTHREAD_COND_INITIALIZER;
static volatile int turn;

typedef struct { int idx; int err; } warg;

static void *worker(void *p) {
    warg *a = p;
    /* each worker handles chunks idx, idx+NTHREADS, ... in order */
    int nchunks = TOTAL / CHUNK;
    for (int c = a->idx; c < nchunks; c += NTHREADS) {
        unsigned char buf[CHUNK];
        int base = c * CHUNK;
        for (int i = 0; i < CHUNK; i++) buf[i] = genbyte(base + i);
        /* wait for my chunk's turn in the global order */
        pthread_mutex_lock(&mtx);
        while (turn != c)
            pthread_cond_wait(&cv, &mtx);
        pthread_mutex_unlock(&mtx);
        int off = 0;
        while (off < CHUNK) {
            ssize_t w = write(wfd, buf + off, CHUNK - off);
            if (w <= 0) {
                a->err = 1;
                char eb[96];
                snprintf(eb, sizeof eb,
                    "pipetest4: worker %d chunk %d write rc=%zd errno=%d\n",
                    a->idx, c, w, errno);
                say(eb);
                break;
            }
            off += w;
        }
        pthread_mutex_lock(&mtx);
        turn++;
        pthread_cond_broadcast(&cv);
        pthread_mutex_unlock(&mtx);
        if (a->err) break;
    }
    return NULL;
}

static int roundtrip(void) {
    int pipefd[2];
    if (pipe(pipefd) != 0) return -1;
    pid_t pid = fork();
    if (pid == 0) {
        close(pipefd[1]);
        unsigned char rbuf[4096];
        int pos = 0, bad = 0;
        for (;;) {
            ssize_t n = read(pipefd[0], rbuf, sizeof rbuf);
            if (n == 0) break;
            if (n < 0) { bad = -1 - errno; break; }
            for (ssize_t i = 0; i < n; i++) {
                if (rbuf[i] != genbyte(pos + i)) { bad = pos + i + 1; break; }
            }
            if (bad) break;
            pos += n;
        }
        close(pipefd[0]);
        int xrc = bad ? 3 : (pos == TOTAL ? 0 : 4);
        if (xrc != 0) {
            /* the wedge autopsy: silent in passing rounds, loud in
               the failure path — distinguishes corruption (bad>0,
               the byte position) from a read error (bad==-1, errno)
               from truncation (clean EOF short of TOTAL) */
            char eb[128];
            if (bad > 0)
                snprintf(eb, sizeof eb,
                    "pipetest4: reader CORRUPT at byte %d (errno=%d)\n", bad - 1, errno);
            else if (bad < 0)
                snprintf(eb, sizeof eb,
                    "pipetest4: reader READ ERROR errno=%d at pos %d\n", -1 - bad, pos);
            else
                snprintf(eb, sizeof eb,
                    "pipetest4: reader EOF at %d of %d\n", pos, TOTAL);
            say(eb);
        }
        _exit(xrc);
    }
    close(pipefd[0]);
    wfd = pipefd[1];
    turn = 0;
    pthread_t th[NTHREADS];
    warg args[NTHREADS];
    for (int i = 0; i < NTHREADS; i++) {
        args[i].idx = i;
        args[i].err = 0;
        if (pthread_create(&th[i], NULL, worker, &args[i]) != 0)
            return -1;
    }
    int werr = 0;
    for (int i = 0; i < NTHREADS; i++) {
        pthread_join(th[i], NULL);
        if (args[i].err) werr = 1;
    }
    close(pipefd[1]);
    int st = 0;
    waitpid(pid, &st, 0);
    if (!WIFEXITED(st)) return -1;
    if (werr) return -3;
    return WEXITSTATUS(st);
}

int main(void) {
    int trunc = 0, corrupt = 0, ioerr = 0;
    for (int r = 0; r < 20; r++) {
        int rc = roundtrip();
        if (rc == 4) trunc++;
        else if (rc == 3) corrupt++;
        else if (rc != 0) ioerr++;
    }
    check(trunc == 0, "no truncated threaded streams");
    check(corrupt == 0, "no corrupted threaded streams");
    check(ioerr == 0, "no threaded io errors");
    char buf[128];
    snprintf(buf, sizeof buf, "pipetest4: trunc=%d corrupt=%d ioerr=%d\n",
             trunc, corrupt, ioerr);
    say(buf);
    snprintf(buf, sizeof buf, "pipetest4: %d failures, done\n", fails);
    say(buf);
    return fails;
}
