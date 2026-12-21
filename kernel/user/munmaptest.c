// munmaptest — read-side sleeper-memory lifetime proof (run-675).
// A reader blocks on an empty pipe with a user buffer; a CLONE_VM
// sibling munmaps that buffer mid-sleep; a writer then writes.
// Correct behavior: the reader wakes with EFAULT or a short count
// and NO corruption lands anywhere (the frames may be reallocated).
// Pre-fix-shape kernels either write into reallocated frames
// (silent corruption) or crash the waker.
#include <stdio.h>
#include <unistd.h>
#include <string.h>
#include <errno.h>
#include <signal.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <sys/syscall.h>

static int fails = 0;
/* serial output fragments under suite load and eats exactly the
   diagnostic prints — the kernel's pid-exit printk is the only
   reliable channel, so the root-cause bits ride in the exit code:
   code = diag*16 + min(fails,15)
   diag 1=fork retry exhausted  2=read timeout (EINTR)
        4=writer still alive at timeout (starvation, not lost wake)
        8=zap never happened  (fails stays in the low nibble) */
static int diag = 0;
#define check(c, msg) do { \
    if (!(c)) { printf("FAIL: %s\n", msg); fails++; } \
    else printf("ok: %s\n", msg); \
} while (0)

static int pipefd[2];
static char *buf;
static volatile int reader_armed = 0;
static volatile int zap_done = 0;

/* SIGALRM must interrupt the read, not kill the process — the
   default disposition is terminate, which would lose every
   diagnostic the timeout path exists to print. */
static void on_alarm(int s) { (void)s; }

// sibling: wait for the reader to arm, then munmap the buffer
int zapper(void *x) {
    (void)x;
    /* the reader only arms right before parking in read() — under
       fork-retry pressure that can take the full 10s retry bound, so
       wait well past it; otherwise the zap silently never happens and
       the mid-sleep proof is vacuous in exactly the load scenario
       this test must cover */
    for (int i = 0; i < 4000 && !reader_armed; i++) usleep(5000);
    usleep(30000); // let the read actually park
    zap_done = (munmap(buf, 8192) == 0); // only a real zap proves anything
    syscall(60, 0); // exit thread, not group
    return 0;
}

int main(void) {
    buf = mmap(NULL, 8192, PROT_READ | PROT_WRITE,
               MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    check(buf != MAP_FAILED, "mmap read buffer");
    if (pipe(pipefd) != 0) { printf("FAIL: pipe\n"); return 1; }

    static char zstk[16384] __attribute__((aligned(16)));
    extern int clone(int (*fn)(void *), void *stack, int flags, void *arg, ...);
    long zt = clone(zapper, zstk + sizeof(zstk),
                    0x100 | 0x800 | 0x10000, 0); // CLONE_VM|SIGHAND|THREAD
    check(zt > 0, "zapper thread cloned");

    /* fork a writer child after the zap window: the write must land
       AFTER the munmap so the waker faces the dead buffer. fork can
       fail EAGAIN under full-suite task-table pressure (MAX_TASKS is
       sized close to the suite's concurrency) — a missing writer
       turned the blocking read below into a permanent suite hang.
       The pressure is transient as sibling tasks exit, so retry on a
       bound; report rather than wedge. */
    pid_t w = -1;
    for (int ft = 0; ft < 200 && w < 0; ft++) {
        w = fork();
        if (w < 0) usleep(50000);
    }
    if (w == 0) {
        usleep(150000);
        const char *m = "hello";
        /* exit code carries the write result — the parent's reaper
           can tell "writer ran and wrote" from "writer ran but the
           write itself failed", the key root-cause discriminator */
        ssize_t ww = write(pipefd[1], m, 5);
        _exit(ww == 5 ? 0 : 3);
    }
    /* parent-only from here (the child _exit'ed above) */
    check(w > 0, "writer forked within retry bound");
    if (w <= 0) diag |= 1;
    /* block in read — the zapper frees buf under us mid-sleep. The
       alarm is the loud-failure backstop: a correct round-robin
       scheduler runs the writer within seconds, so a 30s timeout
       means genuine kernel pathology (lost wake, scheduler task
       loss) — report it with diagnostics instead of hanging the
       whole suite silently. */
    /* sigaction with flags=0: glibc signal() implies SA_RESTART,
       which would re-park the read after the handler and defeat
       the backstop entirely — the read must EINTR out */
    /* with no writer the read can never complete — the proof is
       vacuous and a 30s wait pure waste; the failure is already
       reported. Only run the proof when a writer exists. */
    errno = 0;
    long r = 0;
    int rerrno = 0;
    if (w > 0) {
        reader_armed = 1; // zap window measures from park-time now
        struct sigaction sa_alrm = {0};
        sa_alrm.sa_handler = on_alarm;
        sa_alrm.sa_flags = 0;
        sigaction(SIGALRM, &sa_alrm, NULL);
        alarm(30);
        errno = 0;
        r = read(pipefd[0], buf, 4096);
        rerrno = errno;
        alarm(0);
    }
    if (r < 0 && rerrno == EINTR) {
        int wst = 0;
        pid_t wr = w > 0 ? waitpid(w, &wst, WNOHANG) : -2;
        printf("munmaptest: TIMEOUT — writer %s, read never completed\n",
               wr == w ? "exited" : wr == 0 ? "still alive (scheduler starvation?)"
               : "never forked");
        diag |= 2;
        if (wr == 0) diag |= 4; // the starvation-vs-lost-wake discriminator
        check(0, "read completed within 30s pathology bound");
        if (w > 0) kill(w, SIGKILL); // the final reap must stay bounded
    }
    // any of these are acceptable semantics: EFAULT(-1), 0, or a
    // short count — what matters is the kernel survived and no
    // corrupt write happened (the proof is that we complete at all,
    // plus frame accounting in the suite stays zero-leak)
    if (w > 0) {
        printf("munmaptest: read returned %ld\n", r);
        check(r <= 5, "read result is bounded (EFAULT/0/short — no garbage length)");
    }
    int st = 0;
    if (w > 0) {
        waitpid(w, &st, 0);
        check(!(WIFEXITED(st) && WEXITSTATUS(st) == 3),
              "writer's pipe write itself succeeded");
        /* the mid-sleep zap is the entire proof — assert it actually
           happened rather than green-lighting a run where the zapper
           never fired (starvation, early expiry) */
        check(zap_done, "zap actually occurred (proof not vacuous)");
        if (!zap_done) diag |= 8;
    }
    printf("munmaptest done fails=%d diag=%d\n", fails, diag);
    return diag * 16 + (fails < 15 ? fails : 15);
}
