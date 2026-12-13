// pidns5test — slice-5: pgid/sid in caller-ns terms, group kill/wait
// by vpid, and namespace-init signal protection (SIGNAL_UNKILLABLE).
// Host-oracle record: ~/workspace/rustux-team/pid-namespaces-record.log
// (unshare --user --map-root-user --pid --fork on this VM's Linux).
//
// Structure: main forks a launcher (root ns); the launcher enters a
// fresh pid ns with clone(CLONE_NEWPID) so its child IS the ns init
// (vpid 1). The init forks tester A (vpid 2), which runs the phase-1
// checks, reports its fail count to the launcher over a pipe, then
// signals the init to arm a SIGTERM handler; the handler writes its
// own proof byte and _exits(7). The launcher requires init status 7
// plus zero phase-1 failures. A is zap-killed when the init dies,
// so A never reports after the handler phase — the launcher is the
// only observer of it. Timeouts keep a broken handler phase from
// wedging the boot (init exits 9, A exits 1 as a fallback).
// Phase-2 synchronization is a HANDSHAKE, not a fixed sleep: the
// init writes one "A" (armed) byte to pipe_ack right after
// signal(), and A polls for it (bounded 30 s) before kill(1,
// SIGTERM). A fixed msleep(300) raced the init under TCG — the
// SIGTERM arrived while the disposition was still SIG_DFL and was
// correctly discarded (pid_namespaces(7): only signals with an
// installed handler reach a namespace init), so A fell through to
// _exit(1) and the init to _exit(8). Same poll pattern as phase1.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <sched.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

static int fails = 0;
#define check(c) do { if (!(c)) { \
    printf("pidns5test: FAIL %s:%d %s\n", __FILE__, __LINE__, #c); fails++; \
} } while (0)

#define CLONE_NEWPID 0x20000000

static int pipe_res[2];   // A/handler -> launcher (fixed 8-byte msgs)
static int pipe_sig[2];   // A -> init ("P" = arm the handler)
static int pipe_ack[2];   // init -> A ("A" = handler armed)
static char init_stack[65536];

static void msleep(int ms) { usleep(ms * 1000); }

static void term_handler(int sig) {
    (void)sig;
    const char msg[8] = "H000000\n";
    if (write(pipe_res[1], msg, 8) < 0) { /* ignore */ }
    _exit(7);
}

static void phase1(void) {
    // vpid 2: first fork of the init.
    check(getpid() == 2);
    check(getppid() == 1);
    // Group/session leaders live outside the ns: they render 0
    // (host record: init/A getpgrp/getpgid/getsid all 0).
    check(getpgrp() == 0);
    check(getpgid(0) == 0);
    check(getsid(0) == 0);
    check(getpgid(999999) == -1 && errno == ESRCH);

    // setsid returns the vpid; the new group/session render as it.
    pid_t b = fork();
    if (b == 0) {
        pid_t r = setsid();
        check(r == getpid());
        check(getpgrp() == getpid());
        check(getsid(0) == getpid());
        msleep(500);
        _exit(0);
    }
    // setsid runs in the child; under TCG the child may not have run
    // within a fixed 100 ms sleep — poll until its pgid renders as b
    // (bounded 5 s) instead of assuming the sleep sufficed.
    { int i = 0; while (i++ < 50 && getpgid(b) != b) msleep(100); }
    check(getpgid(b) == b);
    check(getsid(b) == b);
    { int st = 0; check(waitpid(b, &st, 0) == b); }

    // setpgid takes vpid args; getpgid(vpid) addresses by vpid.
    pid_t c = fork();
    if (c == 0) { msleep(1000); _exit(0); }
    msleep(100);
    check(setpgid(c, 0) == 0);
    check(getpgid(c) == c);
    kill(c, SIGKILL);
    { int st = 0; check(waitpid(c, &st, 0) == c); }

    // Group kill by vpid: D leads its own group, E joins it.
    pid_t d = fork();
    if (d == 0) {
        setpgid(0, 0);
        pid_t e = fork();
        if (e == 0) { msleep(2000); _exit(0); }
        msleep(2000);
        _exit(0);
    }
    // D leads its group only after it runs setpgid — same poll,
    // bounded 5 s, instead of assuming the 200 ms sleep sufficed.
    { int i = 0; while (i++ < 50 && kill(-d, 0) != 0) msleep(100); }
    check(kill(-d, 0) == 0);
    check(kill(-d, SIGTERM) == 0);
    msleep(300);
    check(waitpid(d, NULL, WNOHANG) == d); // D died by group SIGTERM
    { int st = 0; waitpid(d, &st, 0); }

    // Group wait by vpid: waitpid(-F) reaps G with G's vpid.
    pid_t f = fork();
    if (f == 0) {
        setpgid(0, 0);
        pid_t g = fork();
        if (g == 0) _exit(42);
        int st = 0;
        pid_t w = waitpid(-getpid(), &st, 0);
        check(w == g);
        check(WIFEXITED(st) && WEXITSTATUS(st) == 42);
        _exit(0);
    }
    { int st = 0; check(waitpid(f, &st, 0) == f && WEXITSTATUS(st) == 0); }

    // Orphan reparenting: C2's parent dies, its ppid becomes 1.
    pid_t b2 = fork();
    if (b2 == 0) {
        pid_t c2 = fork();
        if (c2 == 0) {
            // Reparenting runs in the parent's exit path — poll for
            // ppid 1 (bounded 5 s) instead of a fixed sleep.
            int i = 0;
            while (i++ < 50 && getppid() != 1) msleep(100);
            check(getppid() == 1);
            _exit(0);
        }
        _exit(0); // B2 dies at once; C2 reparents to the ns init
    }
    { int st = 0; check(waitpid(b2, &st, 0) == b2); }
    msleep(500); // let C2 run its check and exit (init drains it)

    // Ns-init protection, no handler installed: kill(1) returns 0
    // (target found and permitted) but the init survives both.
    check(kill(1, SIGKILL) == 0);
    msleep(200);
    check(kill(1, 0) == 0);
    check(kill(1, SIGTERM) == 0);
    msleep(200);
    check(kill(1, 0) == 0);

    // kill(-1): probe ok; SIGTERM reaches nobody left alive but
    // the caller (excluded) and the init (protected).
    check(kill(-1, 0) == 0);
    check(kill(-1, SIGTERM) == 0);
    msleep(300);
    check(kill(1, 0) == 0); // init still alive

    printf("pidns5test: phase1 done, %d failures\n", fails);
    // Fixed 8-byte message "F%06d\n" — built by hand, no NUL:
    // snprintf would need a 9th byte for the terminator.
    char msg[8];
    msg[0] = 'F';
    int fn = fails;
    for (int i = 6; i >= 1; i--) { msg[i] = (char)('0' + (fn % 10)); fn /= 10; }
    msg[7] = '\n';
    if (write(pipe_res[1], msg, 8) < 0) { /* ignore */ }
    if (write(pipe_sig[1], "P", 1) < 0) { /* ignore */ }
    // Handshake, not a fixed sleep: the init writes "A" to pipe_ack
    // right after signal(), and A waits for it (bounded 30 s)
    // before kill(1, SIGTERM) — the SIGTERM must only be sent once
    // the handler is known installed (pid_namespaces(7): only
    // signals with an installed handler reach a namespace init).
    // A dedicated pipe: pipe_res carries the launcher's fixed
    // 8-byte messages and must not gain a byte. On handshake
    // failure A exits 1; the launcher then sees init_st 8/9 and a
    // short result pipe, so the failure stays visible.
    { struct pollfd pfd = { .fd = pipe_ack[0], .events = POLLIN };
      int pr = poll(&pfd, 1, 30000);
      char ab = 0;
      if (pr <= 0 || read(pipe_ack[0], &ab, 1) != 1 || ab != 'A') {
          printf("pidns5test: phase2 handshake failed (poll=%d)\n", pr);
          _exit(1);
      } }
    kill(1, SIGTERM); // handler fires -> init _exits(7) -> zap kills A
    msleep(6000);
    _exit(1); // fallback: the zap should have killed us first
}

static int init_fn(void *arg) {
    (void)arg;
    check(getpid() == 1);
    check(getpgrp() == 0);
    check(getpgid(0) == 0);
    check(getsid(0) == 0);
    pid_t a = fork();
    if (a == 0) phase1();
    // Byte 1 on pipe_sig: the launcher's inherited-pidfd number
    // (one digit, written pre-clone). It names the launcher, a
    // task OUTSIDE this namespace.
    struct pollfd pfd = { .fd = pipe_sig[0], .events = POLLIN };
    if (poll(&pfd, 1, 30000) <= 0) _exit(8);
    char hdr = 0;
    if (read(pipe_sig[0], &hdr, 1) != 1 || hdr < '0' || hdr > '9') _exit(8);
    int xfd = hdr - '0';
    // pidfd_getfd across the boundary: upstream ALLOWS it when the
    // ptrace check passes (caller/target share the userns and creds
    // here) — CVE-2026-143175's -EREMOTE rule covers the pidfd
    // namespace *ioctls* only, not getfd (host oracle probe-getfd2:
    // returns a valid fd, 2 binaries, 4 runs). The stolen fd is the
    // launcher's fd 0; close it again at once.
    errno = 0;
    int xg = syscall(438, xfd, 0, 0);
    check(xg >= 0);
    if (xg >= 0) close(xg);
    // Positive control: pidfd for A (vpid 2, same ns) CAN lend fd 0.
    int afd = syscall(434, 2, 0);
    check(afd >= 0);
    if (afd >= 0) {
        int g = syscall(438, afd, 0, 0);
        check(g >= 0);
        if (g >= 0) close(g);
        close(afd);
    }
    if (fails != 0) _exit(6); // init-side probe failures: distinct status
    // Byte 2: A's "arm the handler" signal, bounded so a dead A
    // cannot wedge the boot: 30s then fail.
    if (poll(&pfd, 1, 30000) <= 0) _exit(8);
    char ch = 0;
    if (read(pipe_sig[0], &ch, 1) != 1 || ch != 'P') _exit(8);
    // Drain orphans that already exited (C2 from the reparent test).
    { int st = 0; while (waitpid(-1, &st, WNOHANG) > 0) { } }
    // Arm the handler: a SIGTERM now must be DELIVERED (a handler
    // is installed), proving the protection is disposition-gated.
    signal(SIGTERM, term_handler);
    // Handshake: tell A the handler is armed (see phase1). Written
    // immediately after signal() so A can only kill once armed.
    if (write(pipe_ack[1], "A", 1) < 0) { /* ignore */ }
    // Bounded wait for A to kill us; 5s then fail instead of
    // wedging the boot if the handler phase never runs.
    for (int i = 0; i < 50; i++) {
        int st = 0;
        pid_t w = waitpid(-1, &st, WNOHANG);
        if (w == a) _exit(8); // A died before killing us
        if (w == -1 && errno == ECHILD) break;
        msleep(100);
    }
    _exit(9);
}

static int run_launcher(void) {
    // NOTE: close nothing here — init1/A inherit every pipe end
    // from the launcher (pipe_res[1] for their writes, both ends
    // of pipe_sig); the reads below are poll-bounded, not EOF-based.
    // Open a pidfd naming the launcher itself (root ns) BEFORE
    // cloning: init1 inherits it and CAN use it — upstream gates
    // pidfd_getfd by ptrace only, and caller/target share the
    // userns and creds here (host oracle probe-getfd2: succeeds).
    // Its number rides pipe_sig as byte 1.
    int xfd = syscall(434, getpid(), 0);
    check(xfd >= 0 && xfd < 10);
    if (xfd >= 0 && xfd < 10) {
        char d = (char)('0' + xfd);
        if (write(pipe_sig[1], &d, 1) < 0) { /* ignore */ }
    }
    pid_t init1 = clone(init_fn, init_stack + sizeof init_stack,
                        CLONE_NEWPID | SIGCHLD, NULL);
    check(init1 > 0);
    int st = 0;
    pid_t w = -1;
    if (init1 > 0) w = waitpid(init1, &st, 0);
    check(w == init1);
    check(WIFEXITED(st) && WEXITSTATUS(st) == 7);
    // Drain the result pipe with a bound: on the failure path
    // (init status 8/9) the handler byte never arrives, and a
    // blocking read would wedge the boot.
    int fl = fcntl(pipe_res[0], F_GETFL);
    fcntl(pipe_res[0], F_SETFL, fl | O_NONBLOCK);
    char buf[16];
    int got = 0;
    for (int i = 0; i < 50 && got < 16; i++) {
        struct pollfd pfd = { .fd = pipe_res[0], .events = POLLIN };
        if (poll(&pfd, 1, 100) <= 0) continue;
        ssize_t r = read(pipe_res[0], buf + got, 16 - got);
        if (r > 0) got += r;
    }
    check(got == 16);
    if (got == 16) {
        check(buf[0] == 'F');
        int pf = 0; // hand-parse the 6 digits (buf is not NUL-ended)
        for (int i = 1; i <= 6; i++) pf = pf * 10 + (buf[i] - '0');
        check(pf == 0);
        check(buf[8] == 'H');
        printf("pidns5test: launcher saw phase1 fails=%d handler=%c init_st=%d\n",
               pf, buf[8], WIFEXITED(st) ? WEXITSTATUS(st) : -1);
    } else {
        check(0); // result pipe short: A or the handler never wrote
    }
    if (fails == 0) printf("pidns5test: 0 failures, done\n");
    else printf("pidns5test: %d failures\n", fails);
    return fails;
}

int main(void) {
    if (pipe(pipe_res) != 0 || pipe(pipe_sig) != 0 || pipe(pipe_ack) != 0) return 1;
    pid_t launcher = fork();
    if (launcher == 0) {
        // The launcher keeps all pipe ends: init1/A inherit
        // them at clone/fork time (main closes its write ends below).
        _exit(run_launcher());
    }
    close(pipe_res[1]);
    close(pipe_sig[1]);
    close(pipe_ack[1]);
    int st = 0;
    if (launcher > 0) check(waitpid(launcher, &st, 0) == launcher);
    check(WIFEXITED(st) && WEXITSTATUS(st) == 0);
    if (fails == 0) printf("pidns5test: 0 failures, done\n");
    else printf("pidns5test: %d failures\n", fails);
    return fails;
}
