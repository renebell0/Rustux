// pipetest4: pthreaded-writer pipe integrity — mimics xz/liblzma's
// threaded output pattern: N worker threads produce ordered chunks,
// one writer serializes them into the pipe. Byte-exact verification
// under suite concurrency. libc-free raw syscalls + clone.
//
// run-695 hardening — the original design wedged the whole suite under
// ordinary table/alloc pressure through a chain of small defects:
//   * pthread_create partial failure returned early WITHOUT joining —
//     the already-spawned workers stayed alive sharing the static
//     mtx/cv/turn/wfd with every later round, writing into the wrong
//     pipe and bumping the ticket out of order;
//   * `while (turn != c)` is an exact-match wait: once the ticket
//     skips past a chunk number (contaminated increment, or the owner
//     of the next chunks having exited after a write error — ENOMEM
//     honest stage exhaustion and EINTR are real kernel outcomes
//     here), the wait can never finish — reader, workers and joiner
//     all park permanently, exactly the suite stall-dump shape;
//   * fork() was unchecked and SIGPIPE untreated, so the readerless
//     pipe path was a process-wide death instead of a bounded error.
// The stress is unchanged — same workers, same ordered ticket when
// healthy — but every failure now poisons the round through an abort
// flag the workers poll inside their cond wait, so a round always
// tears down joined, closed and reaped: bounded ioerr, never a wedge.
#define _GNU_SOURCE
#include <errno.h>
#include <pthread.h>
#include <signal.h>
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
static volatile int abort_round;

typedef struct { int idx; int err; } warg;

static void *worker(void *p) {
    warg *a = p;
    /* each worker handles chunks idx, idx+NTHREADS, ... in order */
    int nchunks = TOTAL / CHUNK;
    for (int c = a->idx; c < nchunks; c += NTHREADS) {
        unsigned char buf[CHUNK];
        int base = c * CHUNK;
        for (int i = 0; i < CHUNK; i++) buf[i] = genbyte(base + i);
        /* wait for my chunk's turn in the global order — or for the
           round to be poisoned; exact-match on turn is safe here
           because teardown guarantees no worker outlives its round,
           so the ticket can never be advanced by a foreign round. */
        pthread_mutex_lock(&mtx);
        while (turn != c && !abort_round)
            pthread_cond_wait(&cv, &mtx);
        int dead = abort_round;
        pthread_mutex_unlock(&mtx);
        if (dead) return NULL;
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
        if (a->err)
            abort_round = 1;  /* my later chunks will never be written —
                                 the exact-match ticket would park the
                                 others forever; poison the round */
        pthread_cond_broadcast(&cv);
        pthread_mutex_unlock(&mtx);
        if (a->err) break;
    }
    return NULL;
}

/* join every spawned worker after broadcasting the poison — workers
   always exit on abort_round, so this is bounded. */
static void poison_join(pthread_t *th, int nspawned) {
    pthread_mutex_lock(&mtx);
    abort_round = 1;
    pthread_cond_broadcast(&cv);
    pthread_mutex_unlock(&mtx);
    for (int i = 0; i < nspawned; i++)
        pthread_join(th[i], NULL);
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
        /* exit codes: 3 = corruption, 4 = truncation, 5 = read error —
           corruption and read errors must not share a code, or a read-side
           io failure gets tallied as corruption (audit critic) */
        int xrc = bad > 0 ? 3 : bad < 0 ? 5 : (pos == TOTAL ? 0 : 4);
        if (xrc != 0) {
            /* the wedge autopsy: silent in passing rounds, loud in
               the failure path — distinguishes corruption (bad>0,
               the byte position) from a read error (bad==-1, errno)
               from truncation (clean EOF short of TOTAL) */
            char eb[128];
            if (bad > 0)
                snprintf(eb, sizeof eb,
                    "pipetest4: reader CORRUPT at byte %d\n", bad - 1);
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
    if (pid < 0) {
        /* fork failure under table pressure is environmental — a
           bounded ioerr, never a fall-through into a readerless
           write cascade. */
        close(pipefd[1]);
        say("pipetest4: fork failed, round skipped\n");
        return -1;
    }
    wfd = pipefd[1];
    turn = 0;
    abort_round = 0;
    pthread_t th[NTHREADS];
    warg args[NTHREADS];
    int nspawned = 0;
    int spawnfail = 0;
    for (int i = 0; i < NTHREADS; i++) {
        args[i].idx = i;
        args[i].err = 0;
        if (pthread_create(&th[i], NULL, worker, &args[i]) != 0) {
            spawnfail = 1;
            break;
        }
        nspawned++;
    }
    int werr = 0;
    if (spawnfail) {
        say("pipetest4: pthread_create failed, round aborted\n");
        werr = 1;
    }
    /* whether or not spawning finished, every spawned worker is
       joined: no orphan ever outlives its round, so the statics are
       safe to reset next round. Workers exit cleanly on the poison
       even mid-ticket, so the joins are bounded. */
    if (!spawnfail) {
        for (int i = 0; i < nspawned; i++) {
            pthread_join(th[i], NULL);
            if (args[i].err) werr = 1;
        }
    } else {
        poison_join(th, nspawned);
    }
    close(pipefd[1]);
    /* the write end is closed now, so the reader always finishes —
       EOF (possibly truncated) or its own early error exit — the
       waitpid cannot park. */
    int st = 0;
    while (waitpid(pid, &st, 0) < 0 && errno == EINTR) { /* retry */ }
    if (!WIFEXITED(st)) return -1;
    /* verdict precedence (audit F1 + critic): corruption (3) is absolute —
       a dead worker can only truncate the stream, never write wrong bytes,
       so corruption is always independent kernel evidence. Truncation (4)
       in a writer-failed round is the expected downstream symptom of the
       failure itself, not pipe evidence — ioerr is the truthful bucket.
       A reader read error (5) is io class, not corruption. */
    int rc = WEXITSTATUS(st);
    if (rc == 3) return 3;
    if (werr) return -3;
    if (rc == 5) return -3;
    if (rc) return rc;
    return 0;
}

int main(void) {
    /* EPIPE must arrive as an errno, not a process-wide death: an
       early-exiting reader (corruption detection) would otherwise
       kill the whole test mid-write. */
    struct sigaction sa;
    memset(&sa, 0, sizeof sa);
    sa.sa_handler = SIG_IGN;
    sigaction(SIGPIPE, &sa, NULL);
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
