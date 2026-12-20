// cttytest — console controlling-tty handover and ISIG foreground proof.
//
// The destructive part owns the machine: a child session steals the
// console ctty, moves a worker process group into the foreground, and
// injects ^C through TIOCSTI. In the full suite that would revoke the
// boot session's ctty underneath unrelated job-control tests, so only
// the solo image — where cttytest is pid 1 — runs it (make run-ctty).
// The in-suite copy exits clean after reporting the skip.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <sys/ioctl.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

static int fails;
static void check(int ok, const char *what) {
    printf("  %-52s %s\n", what, ok ? "ok" : "FAIL");
    if (!ok)
        fails++;
}

static volatile sig_atomic_t int_seen;
static void on_int(int sig) {
    (void)sig;
    int_seen = 1;
}

/* The worker is deliberately syscall-free after arming: if ISIG pends
   SIGINT correctly, the tick/interrupt delivery path interrupts the
   CPU loop even though the loop itself never enters the kernel. */
static void sigint_worker(int readyfd) {
    if (setpgid(0, 0) != 0)
        _exit(31);
    struct sigaction sa = {0};
    sa.sa_handler = on_int;
    sigemptyset(&sa.sa_mask);
    if (sigaction(SIGINT, &sa, 0) != 0)
        _exit(32);
    if (write(readyfd, "r", 1) != 1)
        _exit(33);
    close(readyfd);
    unsigned long rounds = 0;
    while (!int_seen && rounds < 20000000) {
        __asm__ volatile("pause" ::: "memory");
        rounds++;
    }
    _exit(int_seen ? 42 : 43);
}

static int wait_child_bound(pid_t pid, int *st) {
    for (int i = 0; i < 8000; i++) {
        pid_t r = waitpid(pid, st, WNOHANG);
        if (r == pid)
            return 1;
        if (r < 0)
            return 0;
        usleep(1000);
    }
    kill(pid, SIGKILL);
    waitpid(pid, st, 0);
    return 0;
}

/* Exit codes are the failure step, so the parent can print which part
   of the handover broke. */
static void adopt_child(void) {
    /* A plain child is not a session leader: even the uid-0 steal
       must be refused before setsid. */
    errno = 0;
    if (ioctl(0, TIOCSCTTY, 1) != -1 || errno != EPERM)
        _exit(10);
    if (setsid() < 0)
        _exit(11);

    /* The boot session still owns the console: plain adoption must be
       refused, while uid-0 arg=1 is Linux's CAP_SYS_ADMIN steal. */
    errno = 0;
    if (ioctl(0, TIOCSCTTY, 0) != -1 || errno != EPERM)
        _exit(12);
    if (ioctl(0, TIOCSCTTY, 1) != 0)
        _exit(13);
    if (tcgetpgrp(0) != getpgrp())
        _exit(14);
    int tty = open("/dev/tty", O_RDWR | O_NONBLOCK);
    if (tty < 0)
        _exit(15);
    close(tty);
    /* Already-owner re-entry is a successful no-op upstream. */
    if (ioctl(0, TIOCSCTTY, 0) != 0)
        _exit(16);

    int ready[2];
    if (pipe(ready) != 0)
        _exit(17);
    pid_t w = fork();
    if (w == 0) {
        close(ready[0]);
        sigint_worker(ready[1]);
        _exit(34);
    }
    if (w < 0)
        _exit(18);
    close(ready[1]);
    char r = 0;
    if (read(ready[0], &r, 1) != 1)
        _exit(19);
    close(ready[0]);
    (void)setpgid(w, w); /* usually already done by the worker itself */

    if (tcsetpgrp(0, w) != 0)
        _exit(20);
    /* Re-entering TIOCSCTTY as the owner is a no-op upstream; it must
       not yank the foreground back to the session leader's pgrp. */
    if (ioctl(0, TIOCSCTTY, 0) != 0)
        _exit(24);
    if (tcgetpgrp(0) != w)
        _exit(25);
    unsigned char ctrl_c = 0x03;
    if (ioctl(0, TIOCSTI, &ctrl_c) != 0)
        _exit(21);

    int st = 0;
    if (!wait_child_bound(w, &st))
        _exit(22);
    if (!WIFEXITED(st) || WEXITSTATUS(st) != 42)
        _exit(23);
    (void)tcsetpgrp(0, getpgrp());
    _exit(0);
}

/* After the first owner exits, the console must be unowned; a ctty-less
   session leader then adopts it automatically on open, like Linux. */
static void reacquire_child(void) {
    if (setsid() < 0)
        _exit(41);
    /* While the console is still unowned, a non-root write-only open
       must neither auto-acquire nor satisfy explicit TIOCSCTTY. */
    pid_t g = fork();
    if (g == 0) {
        if (setsid() < 0)
            _exit(50);
        int w = open("/dev/console", O_WRONLY | O_NONBLOCK);
        if (w < 0)
            _exit(51);
        if (setuid(1000) != 0)
            _exit(52);
        errno = 0;
        if (ioctl(w, TIOCSCTTY, 0) != -1 || errno != EPERM)
            _exit(53);
        _exit(0);
    }
    if (g < 0)
        _exit(54);
    int gst = 0;
    if (!wait_child_bound(g, &gst) || !WIFEXITED(gst) || WEXITSTATUS(gst) != 0)
        _exit(55);
    int n = open("/dev/console", O_RDWR | O_NONBLOCK | O_NOCTTY);
    if (n < 0)
        _exit(45);
    int notty = open("/dev/tty", O_RDWR | O_NONBLOCK);
    if (notty >= 0)
        _exit(46);
    close(n);
    int c = open("/dev/console", O_RDWR | O_NONBLOCK);
    if (c < 0)
        _exit(42);
    int t = open("/dev/tty", O_RDWR | O_NONBLOCK);
    if (t < 0)
        _exit(43);
    if (tcgetpgrp(t) != getpgrp())
        _exit(44);
    _exit(0);
}

static int run_child(void (*fn)(void)) {
    pid_t p = fork();
    if (p == 0) {
        fn();
        _exit(99);
    }
    if (p < 0)
        return 98;
    int st = 0;
    if (!wait_child_bound(p, &st))
        return 97;
    return WIFEXITED(st) ? WEXITSTATUS(st) : 96;
}

int main(void) {
    setbuf(stdout, NULL);
    printf("cttytest: console ctty handover + foreground SIGINT\n");

    if (getpid() != 1) {
        printf("cttytest: destructive path skipped in-suite (use make run-ctty)\n");
        printf("cttytest: 0 failures\n");
        return 0;
    }

    int a = run_child(adopt_child);
    check(a == 0, "TIOCSCTTY steal, tcsetpgrp, ^C -> foreground SIGINT");
    if (a != 0)
        printf("    debug: adopt child exit step %d\n", a);

    int r = run_child(reacquire_child);
    check(r == 0, "owner exit drops ctty; next leader re-acquires on open");
    if (r != 0)
        printf("    debug: reacquire child exit step %d\n", r);

    printf("cttytest: %d failures\n", fails);
    return fails;
}
