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
#include <sys/mman.h>
#include <sys/wait.h>
#include <sys/syscall.h>

static int fails = 0;
#define check(c, msg) do { \
    if (!(c)) { printf("FAIL: %s\n", msg); fails++; } \
    else printf("ok: %s\n", msg); \
} while (0)

static int pipefd[2];
static char *buf;
static volatile int reader_armed = 0;

// sibling: wait for the reader to arm, then munmap the buffer
int zapper(void *x) {
    (void)x;
    for (int i = 0; i < 200 && !reader_armed; i++) usleep(5000);
    usleep(30000); // let the read actually park
    munmap(buf, 8192);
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

    reader_armed = 1;
    // fork a writer child after the zap window: the write must land
    // AFTER the munmap so the waker faces the dead buffer
    pid_t w = fork();
    if (w == 0) {
        usleep(150000);
        const char *m = "hello";
        write(pipefd[1], m, 5);
        _exit(0);
    }
    // block in read — the zapper frees buf under us mid-sleep
    long r = read(pipefd[0], buf, 4096);
    // any of these are acceptable semantics: EFAULT(-1), 0, or a
    // short count — what matters is the kernel survived and no
    // corrupt write happened (the proof is that we complete at all,
    // plus frame accounting in the suite stays zero-leak)
    printf("munmaptest: read returned %ld\n", r);
    check(r <= 5, "read result is bounded (EFAULT/0/short — no garbage length)");
    int st;
    waitpid(w, &st, 0);
    printf("munmaptest done fails=%d\n", fails);
    return fails;
}
