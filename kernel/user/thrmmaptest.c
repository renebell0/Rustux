// thrmmaptest — CLONE_VM shared-mm ledger coherence: after the thread
// split, one sibling's mmap must be visible to the other's placement
// and validation. Linux keeps ONE mm-wide VMA table; rustux replicates
// ledger mutations across sharers (mm_each_sharer). Before replication,
// the sibling's first-fit scan was blind to the leader's post-split
// mappings and re-issued the same lowest hole — a bit-identical overlap
// whose later munmap destroyed the victim mm-wide (the deterministic
// dpkg-deb free() crash: an arena front-trim unmapping a live glibc
// allocation in liblzma's threaded decoder).
#define _GNU_SOURCE
#include <sched.h>
#include <stdio.h>
#include <unistd.h>
#include <fcntl.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <string.h>

#define CLONE_VM 0x00000100
#define CLONE_FILES 0x00000400
#define CLONE_SIGHAND 0x00000800
#define CLONE_THREAD 0x00010000
#define CHILD_SETTID 0x01000000
#define CHILD_CLEARTID 0x00200000

static int fails;
static void check(int ok, const char *what) {
    printf("  %-46s %s\n", what, ok ? "ok" : "FAIL");
    if (!ok) fails++;
}

#define LEN (2 * 1024 * 1024)
static volatile int go, done;
static volatile unsigned long child_va;
static volatile int child_bad;
static char st1[65536] __attribute__((aligned(16)));

static int thread_fn(void *a) {
    (void)a;
    while (!go) syscall(SYS_sched_yield);
    // The sibling's own fresh mapping — must not overlap the leader's.
    void *p = mmap(0, LEN, PROT_READ | PROT_WRITE,
                   MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    child_va = (unsigned long)p;
    if (p == MAP_FAILED) {
        child_bad = 1;
    } else {
        memset(p, 0x5a, LEN); // populate — writes through the shared mm
    }
    done = 1;
    return 0;
}

int main(void) {
    printf("thrmmaptest: shared-mm ledger coherence\n");
    long r = clone(thread_fn, st1 + sizeof(st1),
                   CLONE_VM | CLONE_FILES | CLONE_SIGHAND | CLONE_THREAD
                   | CHILD_SETTID | CHILD_CLEARTID, 0, 0, 0, 0);
    if (r < 0) {
        printf("  clone failed %ld\n", r);
        return 1;
    }
    // Leader: fresh mapping AFTER the split — a per-task ledger copy
    // taken at clone time cannot know it.
    unsigned char *x = mmap(0, LEN, PROT_READ | PROT_WRITE,
                            MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (x == MAP_FAILED) {
        printf("  leader mmap failed\n");
        return 1;
    }
    memset(x, 0xa5, LEN);
    unsigned long xl = (unsigned long)x, xh = xl + LEN;

    go = 1;
    while (!done) syscall(SYS_sched_yield);

    check(!child_bad, "sibling mmap succeeded");
    unsigned long cl = child_va, ch = cl + LEN;
    int overlap = cl < xh && ch > xl;
    check(!overlap, "sibling mapping disjoint from leader's");
    printf("  leader [%lx,%lx) sibling [%lx,%lx)\n", xl, xh, cl, ch);

    int intact = 1;
    for (unsigned long i = 0; i < LEN; i += 4096)
        if (x[i] != 0xa5) { intact = 0; break; }
    check(intact, "leader content intact after sibling population");

    // Cross-thread validation: the leader passes the SIBLING's range
    // to a syscall — the mm-wide ledger must vouch for it (per-task
    // copies answered EFAULT for a sibling's post-split mappings).
    if (!overlap && !child_bad) {
        int fd = open("/dev/null", O_WRONLY);
        if (fd >= 0) {
            long w = write(fd, (void *)child_va, 4096);
            check(w == 4096, "leader syscall on sibling mapping");
            close(fd);
        }
    }

    printf("thrmmaptest: %s\n", fails ? "FAIL" : "PASS");
    return fails;
}
