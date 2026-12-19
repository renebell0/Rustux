// spinwait — the dltest wedge shape precisely: a forked child spins
// in pure userspace; the parent kills it then blocks in wait.
// If the kill never lands, the parent waits forever and the boot hangs.
#include <stdio.h>
#include <unistd.h>
#include <signal.h>
#include <sys/wait.h>

int main(void) {
    pid_t p = fork();
    if (p == 0) {
        volatile unsigned long long x = 0;
        for (;;) x++;
    }
    usleep(100000);
    kill(p, SIGKILL);
    int st = 0;
    pid_t r = waitpid(p, &st, 0);   // BLOCKING wait — hangs if undelivered
    printf("spinwait: reaped %ld st=%x %s\n", (long)r, st,
           (r == p && WIFSIGNALED(st) && WTERMSIG(st) == 9) ? "ok" : "FAIL");
    return (r == p && WIFSIGNALED(st)) ? 0 : 1;
}
