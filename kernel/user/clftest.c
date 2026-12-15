// clftest — clone(CLONE_FS) shared fs_struct checks: a CLONE_FS|VM
// child's umask change is visible to the parent (shared table), a
// plain fork child's is not (private copy); CLONE_SYSVSEM is an
// honest no-op; and the FULL glibc pthread_create flag set —
// VM|FS|FILES|SIGHAND|THREAD|SYSVSEM|SETTLS|PARENT_SETTID|
// CHILD_CLEARTID — parses and runs as one clone call.
#define _GNU_SOURCE
#include <stdio.h>
#include <string.h>
#include <errno.h>
#include <sched.h>
#include <unistd.h>
#include <sys/wait.h>
#include <sys/stat.h>
#include <sys/syscall.h>

static int fails;
static void check(int ok, const char *what) {
    printf("  %-46s %s\n", what, ok ? "ok" : "FAIL");
    if (!ok) fails++;
}

static volatile int fsdone;
static volatile int done4;
static volatile int ptid_w;
static volatile int join_w;
static char s1[8192] __attribute__((aligned(16)));
static char s2[8192] __attribute__((aligned(16)));
static char s3[8192] __attribute__((aligned(16)));
static char faketls[256] __attribute__((aligned(64)));

static int fs_child(void *arg) {
    umask(0077);           // shared table — parent must see it
    *(volatile int *)arg = 1;
    return 4;
}

static int sv_child(void *arg) {
    (void)arg;
    return 3;
}

// CLONE_NEWCGROUP probe child: reads its own cgroup-ns link into
// shared memory (CLONE_VM shares the mm) so the parent can prove
// the child landed in a FRESH namespace, not the parent's.
static char cg_parent_link[64];
static char cg_child_link[64];
static volatile int cg_child_len;

static int cg_child(void *arg) {
    (void)arg;
    ssize_t n = readlink("/proc/self/ns/cgroup", cg_child_link,
                         sizeof(cg_child_link) - 1);
    if (n < 0) {
        cg_child_len = -1;
        return 1;
    }
    cg_child_link[n] = 0;
    cg_child_len = (int)n;
    return 0;
}

static int thr_fn(void *arg) {
    unsigned long fsb = 0;
    syscall(158, 0x1003, &fsb); // arch_prctl(ARCH_GET_FS, &fsb)
    *(volatile unsigned long *)arg = fsb;
    done4 = 1;
    return 0; // THREAD exits are join-only — never waitable
}

int main(void) {
    printf("clftest: clone(CLONE_FS)/SYSVSEM checks\n");

    /* CLONE_FS|CLONE_VM: shared fs_struct — child's umask write is
       visible here after waitpid orders the exit. */
    fsdone = 0;
    umask(0022);
    pid_t p1 = clone(fs_child, s1 + sizeof(s1),
                     CLONE_FS | CLONE_VM, (void *)&fsdone);
    check(p1 > 0, "clone(FS|VM) returns child pid");
    int st = 0;
    check(waitpid(p1, &st, 0) == p1 && WEXITSTATUS(st) == 4,
          "fs child exited 4");
    check(fsdone == 1, "child ran on shared mm");
    mode_t seen = umask(0); // read-back: the shared mask
    check(seen == 0077, "child umask visible in parent");
    umask(0022);

    /* Plain fork: private fs_struct — child umask stays local. */
    pid_t p2 = fork();
    check(p2 >= 0, "fork for privacy check");
    if (p2 == 0) { umask(0111); _exit(9); }
    st = 0;
    check(p2 > 0 && waitpid(p2, &st, 0) == p2 && WEXITSTATUS(st) == 9,
          "fork child exited 9");
    seen = umask(0);
    check(seen == 0022, "fork child's umask NOT shared");
    umask(0022);

    /* CLONE_SYSVSEM: accepted as a no-op — no SysV sems exist to
       share, but the flag must not ENOSYS. */
    pid_t p3 = clone(sv_child, s2 + sizeof(s2),
                     CLONE_VM | CLONE_SYSVSEM, (void *)0);
    check(p3 > 0, "clone(VM|SYSVSEM) returns child pid");
    st = 0;
    check(p3 > 0 && waitpid(p3, &st, 0) == p3 && WEXITSTATUS(st) == 3,
          "sysvsem child exited 3");

    /* The real test: glibc pthread_create's full flag set in one
       clone — VM|FS|FILES|SIGHAND|THREAD|SYSVSEM|SETTLS|
       PARENT_SETTID|CHILD_CLEARTID. A rejected flag here is what
       breaks real pthread_create. */
    done4 = 0;
    ptid_w = 0;
    join_w = 0x5a5a; // sentinel — kernel CLEARTIDs to 0
    volatile unsigned long fsb_out = 0;
    int flags = CLONE_VM | CLONE_FS | CLONE_FILES | CLONE_SIGHAND |
                CLONE_THREAD | CLONE_SYSVSEM | CLONE_SETTLS |
                CLONE_PARENT_SETTID | CLONE_CHILD_CLEARTID;
    pid_t t = clone(thr_fn, s3 + sizeof(s3), flags, (void *)&fsb_out,
                    (void *)&ptid_w, faketls, (void *)&join_w);
    check(t > 0, "full pthread flag set accepted");
    /* pthread_join idiom: futex-wait on the ctid word. */
    while (join_w != 0)
        syscall(SYS_futex, (void *)&join_w, 0 /*FUTEX_WAIT*/,
                0x5a5a, 0, 0, 0);
    check(join_w == 0, "CLEARTID cleared the join word");
    check(done4 == 1, "pthread-shape child ran");
    check(ptid_w == (unsigned long)t, "PARENT_SETTID wrote tid");
    check(fsb_out == (unsigned long)faketls,
          "SETTLS fs_base live in thread");

    /* CLONE_NEWCGROUP is a real namespace now (run-614, rung C1):
       the clone succeeds and the child lands in a fresh cgroup ns
       rooted at the caller's cgroup; an unimplemented flag class
       still ENOSYSs, invalid combos still EINVAL, and unpriv
       CLONE_NEW* still EPERMs. glibc clone() sets up the child
       stack -- a raw syscall clone would return into a bare stack
       (no return address) and the child would fault at rip=0;
       the SYS_clone flag handling under test is the same. */
    long e; /* reused by the flag-combination probes below */
    ssize_t pn = readlink("/proc/self/ns/cgroup", cg_parent_link,
                          sizeof(cg_parent_link) - 1);
    check(pn > 0, "parent cgroup ns link readable");
    if (pn > 0) cg_parent_link[pn] = 0;
    cg_child_len = 0;
    pid_t cg = clone(cg_child, s3 + sizeof(s3),
                     CLONE_VM | 0x02000000 /*CLONE_NEWCGROUP*/, NULL);
    check(cg > 0, "CLONE_NEWCGROUP clone succeeds");
    if (cg > 0) {
        st = 0;
        check(waitpid(cg, &st, 0) == cg && WIFEXITED(st) &&
              WEXITSTATUS(st) == 0, "CLONE_NEWCGROUP child exits clean");
        check(cg_child_len > 0 &&
              strncmp(cg_child_link, "cgroup:[", 8) == 0,
              "child cgroup ns link is cgroup:[ino]");
        check(pn > 0 && cg_child_len > 0 &&
              strcmp(cg_child_link, cg_parent_link) != 0,
              "child cgroup ns differs from parent's");
    }

    errno = 0;
    e = syscall(SYS_clone, CLONE_VM | CLONE_FS | 0x20000 /*CLONE_NEWNS*/,
                s3 + sizeof(s3), 0, 0, 0);
    check(e == -1 && errno == EINVAL, "CLONE_NEWNS|CLONE_FS -> EINVAL");

    errno = 0;
    e = syscall(SYS_clone, CLONE_VM | CLONE_SIGHAND | 0x20000000 /*CLONE_NEWPID*/,
                s3 + sizeof(s3), 0, 0, 0);
    check(e == -1 && errno == EINVAL, "CLONE_NEWPID|CLONE_SIGHAND -> EINVAL");

    pid_t uc = fork();
    if (uc == 0) {
        if (setuid(1000) != 0) _exit(2);
        errno = 0;
        long r = syscall(SYS_clone, 0x20000 /*CLONE_NEWNS*/ | SIGCHLD, 0, 0, 0, 0);
        _exit((r == -1 && errno == EPERM) ? 0 : 3);
    }
    st = 0;
    check(uc > 0 && waitpid(uc, &st, 0) == uc && WIFEXITED(st)
          && WEXITSTATUS(st) == 0, "unpriv clone(CLONE_NEWNS) -> EPERM");

    printf("clftest: %d failure%s, done\n", fails, fails == 1 ? "" : "s");
    return fails;
}
