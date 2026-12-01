// permtest — non-root permission enforcement proof. The suite runs
// uid 0, so denial paths (EACCES/EPERM) were audit-recorded as
// untested (run-442-era errata). Fixtures minted as root, then a
// setuid(1000) child probes the denial matrix: DAC read/write,
// chmod/chown ownership, dir-write, cross-uid kill, ptrace attach,
// process_vm ptrace_may_access, hidepid /proc visibility.
// check() convention; exit = fails.
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <unistd.h>
#include <fcntl.h>
#include <signal.h>
#include <sys/stat.h>
#include <sys/ptrace.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <sys/syscall.h>

static int fails;
#define check(c, msg) do { \
    if (c) printf("permtest: %-44s ok\n", msg); \
    else { printf("permtest: %-44s FAIL\n", msg); fails++; } \
} while (0)

int main(void) {
    // Fixtures as root: 0600 private, 0644 world-read, 0755 dir.
    int f = open("permroot.txt", O_CREAT | O_WRONLY | O_TRUNC, 0600);
    if (f >= 0) { if (write(f, "x", 1) != 1) fails++; close(f); }
    chmod("permroot.txt", 0600);
    f = open("permpub.txt", O_CREAT | O_WRONLY | O_TRUNC, 0644);
    if (f >= 0) { if (write(f, "x", 1) != 1) fails++; close(f); }
    chmod("permpub.txt", 0644);
    mkdir("permdir", 0755);
    chmod("permdir", 0755);

    pid_t c = fork();
    if (c == 0) {
        if (setuid(1000) != 0) _exit(9);
        if (getuid() != 1000) _exit(8);

        errno = 0;
        check(open("permroot.txt", O_RDONLY) < 0 && errno == EACCES,
              "foreign 0600 read EACCES");
        errno = 0;
        check(open("permpub.txt", O_WRONLY) < 0 && errno == EACCES,
              "foreign 0644 write EACCES");
        int pf = open("permpub.txt", O_RDONLY);
        check(pf >= 0, "world-read 0644 read ok");
        if (pf >= 0) close(pf);
        errno = 0;
        check(chmod("permroot.txt", 0666) < 0 && errno == EPERM,
              "foreign chmod EPERM");
        errno = 0;
        check(chown("permpub.txt", 1000, 1000) < 0 && errno == EPERM,
              "foreign chown EPERM");
        errno = 0;
        check(open("permdir/sub", O_CREAT | O_WRONLY, 0644) < 0 &&
              errno == EACCES, "create in root 0755 dir EACCES");
        errno = 0;
        check(kill(getppid(), 0) < 0 && errno == EPERM,
              "cross-uid kill sig0 EPERM");
        errno = 0;
        check(ptrace(PTRACE_ATTACH, getppid(), 0, 0) < 0 &&
              errno == EPERM, "cross-uid ptrace attach EPERM");
        // process_vm_readv rides ptrace_may_access (run-408).
        char lb[8], rb[8];
        struct iovec lio = { lb, 1 }, rio = { rb, 1 };
        errno = 0;
        long pv = syscall(SYS_process_vm_readv, getppid(),
                          &lio, 1, &rio, 1, 0);
        check(pv < 0 && errno == EPERM,
              "cross-uid process_vm EPERM");
        // hidepid: a foreign-euid pid entry is unresolvable.
        char procp[64];
        snprintf(procp, sizeof procp, "/proc/%d/cmdline",
                 (int)getppid());
        errno = 0;
        check(open(procp, O_RDONLY) < 0 &&
              (errno == ENOENT || errno == EACCES),
              "hidepid foreign /proc cmdline hidden");
        _exit(fails);
    }
    int st = 0;
    check(waitpid(c, &st, 0) == c, "child reaped");
    if (WIFEXITED(st) && WEXITSTATUS(st) < 8)
        fails += WEXITSTATUS(st); // child's denial-matrix fails
    else {
        printf("permtest: %-44s FAIL\n", "child harness error");
        fails++;
    }

    // Root-side positive controls: the same actions succeed as owner.
    check(open("permroot.txt", O_RDONLY) >= 0, "owner 0600 read ok");
    errno = 0;
    check(chmod("permroot.txt", 0600) == 0, "owner chmod ok");
    errno = 0;
    check(kill(c, 0) < 0 && errno == ESRCH, "reaped child kill ESRCH");

    unlink("permroot.txt");
    unlink("permpub.txt");
    rmdir("permdir");
    printf("permtest: %d failure(s)\n", fails);
    return fails;
}
