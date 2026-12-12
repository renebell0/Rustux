// Probe: does PTRACE_INTERRUPT require SEIZE? (host only)
#define _GNU_SOURCE
#include <stdio.h>
#include <errno.h>
#include <string.h>
#include <unistd.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <sys/types.h>
#include <signal.h>
#include <stdlib.h>

#define PT_CONT      7
#define PT_ATTACH    16
#define PT_SEIZE     0x4206
#define PT_INTERRUPT 0x4207

static long ptrace(long req, long pid, void *addr, void *data) {
    return syscall(101, req, pid, addr, data, 0, 0);
}

int main(void) {
    setbuf(stdout, NULL);
    int st;
    // ATTACH then INTERRUPT
    pid_t a = fork();
    if (a == 0) { for (;;) pause(); }
    printf("attach -> %ld\n", ptrace(PT_ATTACH, a, 0, 0));
    waitpid(a, &st, WUNTRACED);
    printf("attach stop sig=%d\n", WSTOPSIG(st));
    ptrace(PT_CONT, a, 0, 0);
    errno = 0;
    long r = ptrace(PT_INTERRUPT, a, 0, 0);
    printf("interrupt-after-attach -> %ld errno=%d (%s)\n", r, errno, strerror(errno));
    ptrace(7, a, 0, 0); // CONT to let it run (may already be stopped)
    // reap a
    kill(a, SIGKILL);
    waitpid(a, &st, 0);
    printf("a reaped sig=%d\n", WIFSIGNALED(st) ? WTERMSIG(st) : -1);

    // SEIZE then INTERRUPT
    pid_t s = fork();
    if (s == 0) { for (;;) pause(); }
    printf("seize -> %ld\n", ptrace(PT_SEIZE, s, 0, 0));
    int q = waitpid(s, &st, WUNTRACED | WNOHANG);
    printf("seize WNOHANG waitpid -> %d\n", q);
    errno = 0;
    r = ptrace(PT_INTERRUPT, s, 0, 0);
    printf("interrupt-after-seize -> %ld errno=%d (%s)\n", r, errno, strerror(errno));
    int r2 = waitpid(s, &st, WUNTRACED);
    printf("seize interrupt waitpid -> %d st=0x%x sig=%d event=%d\n", r2, st,
           WIFSTOPPED(st) ? WSTOPSIG(st) : -1, (st >> 16) & 0xff);
    kill(s, SIGKILL);
    // the kill may need a CONT first if stopped
    ptrace(7, s, 0, (void *)SIGKILL);
    waitpid(s, &st, 0);
    printf("s reaped\n");
    return 0;
}
