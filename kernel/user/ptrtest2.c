// ptrtest2 — ptrace(101) PTRACE_O_* options + edge cases (run-568):
// TRACESYSGOOD, TRACEFORK, TRACEVFORK, TRACEVFORKDONE, TRACECLONE
// (plain + thread), TRACEEXEC, TRACEEXIT (clean + signal death),
// EXITKILL, SEIZE(options), DETACH-clears-options, fork-without-
// options, seccomp RET_TRACE + TRACESECCOMP, INTERRUPT (event 128).
// Host-runnable AND Rustux-runnable: raw syscall(101) for ptrace,
// static-PIE, same check() convention as ptrtest (exit = failures).
// Every section reaps its own children; bounded polls only — a
// missing stop fails, never hangs. si_addr is NOT asserted anywhere
// (host leaves an undetermined small value on event stops).
#define _GNU_SOURCE
#include <stdio.h>
#include <errno.h>
#include <string.h>
#include <unistd.h>
#include <sched.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <sys/types.h>
#include <sys/user.h>
#include <sys/prctl.h>
#include <linux/seccomp.h>
#include <linux/filter.h>
#include <signal.h>
#include <stdlib.h>
#include <time.h>

static int fails;
static void check(int ok, const char *what) {
    if (!ok) {
        printf("FAIL: %s\n", what);
        fails++;
    }
}

#define PT_TRACEME      0
#define PT_PEEKUSER     3
#define PT_CONT         7
#define PT_KILL         8
#define PT_ATTACH       16
#define PT_DETACH       17
#define PT_SYSCALL      24
#define PT_SETOPTIONS   0x4200
#define PT_GETEVENTMSG  0x4201
#define PT_GETSIGINFO   0x4202
#define PT_SEIZE        0x4206
#define PT_INTERRUPT    0x4207

#define O_TRACESYSGOOD  0x1
#define O_TRACEFORK     0x2
#define O_TRACEVFORK    0x4
#define O_TRACECLONE    0x8
#define O_TRACEEXEC     0x10
#define O_TRACEVFORKDONE 0x20
#define O_TRACEEXIT     0x40
#define O_TRACESECCOMP  0x80
#define O_EXITKILL      0x100000
#define O_MASK          0x3000ff

#define EV_FORK         1
#define EV_VFORK        2
#define EV_CLONE        3
#define EV_EXEC         4
#define EV_VFORK_DONE   5
#define EV_EXIT         6
#define EV_SECCOMP      7
#define EV_STOP         128

static long ptrace(long req, long pid, void *addr, void *data) {
    return syscall(101, req, pid, addr, data, 0, 0);
}

static int stopped_at(pid_t c, int *st) {
    return waitpid(c, st, WUNTRACED) == c && WIFSTOPPED(*st);
}
static int stop_sig(int st) { return WSTOPSIG(st); }
static int stop_event(int st) { return (st >> 16) & 0xff; }

// GETEVENTMSG for pid (0 on failure — the caller checks the stop first)
static unsigned long event_msg(pid_t c) {
    unsigned long msg = 0;
    ptrace(PT_GETEVENTMSG, c, 0, &msg);
    return msg;
}
// GETSIGINFO si_code for pid (-1 on failure)
static int stop_code(pid_t c) {
    unsigned char si[128];
    memset(si, 0, sizeof(si));
    if (ptrace(PT_GETSIGINFO, c, 0, si) != 0)
        return -1;
    return *(int *)(si + 8);
}
// GETSIGINFO si_signo for pid
static int stop_signo(pid_t c) {
    unsigned char si[128];
    memset(si, 0, sizeof(si));
    if (ptrace(PT_GETSIGINFO, c, 0, si) != 0)
        return -1;
    return *(int *)si;
}

// Kill a stopped tracee and reap it (the ptrtest pattern: the first
// wait may be the SIGKILL delivery-stop).
static void kill_reap(pid_t c) {
    int st;
    ptrace(PT_KILL, c, 0, 0);
    waitpid(c, &st, WUNTRACED);
    if (WIFSTOPPED(st)) {
        ptrace(PT_CONT, c, 0, (void *)SIGKILL);
        waitpid(c, &st, 0);
    }
}

// Wait for pid to exit (or die by signal), sailing past transient
// ptrace delivery-stops. A traced parent whose (grand)child died
// stops with a SIGCHLD delivery-stop when resumed (host-verified:
// the death notification goes to the real parent even though the
// tracer reaps the status) — the plain waitpid would report the
// stop, not the exit. Returns 1 if pid exited/signaled (st holds
// the status), 0 on timeout/error.
static int wait_exit(pid_t c, int *st) {
    for (int i = 0; i < 50; i++) {
        pid_t r = waitpid(c, st, WUNTRACED);
        if (r == c) {
            if (WIFEXITED(*st) || WIFSIGNALED(*st)) return 1;
            ptrace(PT_CONT, c, 0, 0); // sail past the stop
            continue;
        }
        if (r < 0) return 0;
    }
    return 0;
}

// Bounded poll for a pid's death (kill(pid,0) -> ESRCH). The victim
// reparents away on tracer death, so waitpid can't prove it.
static int poll_dead(pid_t c) {
    struct timespec tp = {0, 100000000};
    for (int i = 0; i < 50; i++) {
        if (kill(c, 0) != 0 && errno == ESRCH)
            return 1;
        nanosleep(&tp, NULL);
    }
    return 0;
}

static char cl_stack[65536];
static char th_stack[65536];
static int clone_child(void *arg) {
    (void)arg;
    return 7;
}
static int thread_child(void *arg) {
    (void)arg;
    return 7;
}

int main(int argc, char **argv) {
    if (argc > 1) return 43; // exec'd dummy image
    setbuf(stdout, NULL); // unbuffered: a hang must leave a trail
    printf("ptrtest2: begin\n");
    int pf[2];

    // ---------- (1) SETOPTIONS validation + GETEVENTMSG no-event ---
    {
        pid_t c = fork();
        if (c == 0) { for (;;) pause(); }
        check(ptrace(PT_ATTACH, c, 0, 0) == 0, "opts: attach");
        int st;
        check(stopped_at(c, &st) && stop_sig(st) == SIGSTOP,
              "opts: attach stop");
        errno = 0;
        check(ptrace(PT_SETOPTIONS, c, 0, (void *)0x400000) == -1
              && errno == EINVAL, "opts: bad bits -> EINVAL");
        errno = 0;
        check(ptrace(PT_SETOPTIONS, c, 0, (void *)(O_MASK | 0x400000)) == -1
              && errno == EINVAL, "opts: mask|bad -> EINVAL");
        check(event_msg(c) == 0, "opts: GETEVENTMSG no-event -> 0");
        kill_reap(c);
    }

    // ---------- (2) TRACESYSGOOD off/on ---------------------------
    {
        pid_t c = fork();
        if (c == 0) {
            ptrace(PT_TRACEME, 0, 0, 0);
            raise(SIGSTOP);
            syscall(39); // getpid, raw — glibc caches getpid()
            syscall(39);
            _exit(0);
        }
        int st;
        check(stopped_at(c, &st) && stop_sig(st) == SIGSTOP,
              "sysgood: signal-stop");
        // off: plain SIGTRAP entry stop, si_code 5
        ptrace(PT_SYSCALL, c, 0, 0);
        int plain = 0;
        if (waitpid(c, &st, WUNTRACED) == c && WIFSTOPPED(st)
            && stop_sig(st) == SIGTRAP)
            plain = stop_signo(c) == SIGTRAP && stop_code(c) == SIGTRAP;
        check(plain, "sysgood: off -> SIGTRAP stop, si_code=5");
        // on: 0x85 stop, si_code 133
        check(ptrace(PT_SETOPTIONS, c, 0, (void *)O_TRACESYSGOOD) == 0,
              "sysgood: setoptions ok");
        ptrace(PT_SYSCALL, c, 0, 0);
        int marked = 0;
        if (waitpid(c, &st, WUNTRACED) == c && WIFSTOPPED(st)
            && stop_sig(st) == (SIGTRAP | 0x80))
            marked = stop_signo(c) == SIGTRAP
                && stop_code(c) == (SIGTRAP | 0x80);
        check(marked, "sysgood: on -> 0x85 stop, si_code=133");
        ptrace(PT_CONT, c, 0, 0);
        check(waitpid(c, &st, 0) == c && WIFEXITED(st)
              && WEXITSTATUS(st) == 0, "sysgood: child exits cleanly");
    }

    // ---------- (3) TRACEFORK ------------------------------------
    {
        pid_t c = fork();
        if (c == 0) {
            ptrace(PT_TRACEME, 0, 0, 0);
            raise(SIGSTOP);
            pid_t g = fork();
            if (g == 0) _exit(7);
            int st2;
            waitpid(g, &st2, 0); // ECHILD: g reparented to the tracer
            _exit(0);
        }
        int st;
        check(stopped_at(c, &st) && stop_sig(st) == SIGSTOP,
              "fork: signal-stop");
        check(ptrace(PT_SETOPTIONS, c, 0, (void *)O_TRACEFORK) == 0,
              "fork: setoptions ok");
        ptrace(PT_CONT, c, 0, 0);
        pid_t gpid = -1;
        int evok = 0;
        if (waitpid(c, &st, WUNTRACED) == c && WIFSTOPPED(st)) {
            gpid = (pid_t)event_msg(c);
            evok = stop_event(st) == EV_FORK && gpid > 0
                && stop_signo(c) == SIGTRAP
                && stop_code(c) == ((EV_FORK << 8) | SIGTRAP);
        }
        check(evok, "fork: event 1, msg=child pid, si_code=261");
        check(gpid > 0 && stopped_at(gpid, &st)
              && stop_sig(st) == SIGSTOP,
              "fork: child auto-traced, SIGSTOP stop");
        ptrace(PT_CONT, gpid, 0, 0);
        check(waitpid(gpid, &st, 0) == gpid && WIFEXITED(st)
              && WEXITSTATUS(st) == 7, "fork: grandchild exits 7");
        ptrace(PT_CONT, c, 0, 0);
        check(wait_exit(c, &st) && WIFEXITED(st)
              && WEXITSTATUS(st) == 0, "fork: parent exits 0");
    }

    // ---------- (4) TRACEVFORK (no DONE) --------------------------
    {
        pid_t c = fork();
        if (c == 0) {
            ptrace(PT_TRACEME, 0, 0, 0);
            raise(SIGSTOP);
            pid_t g = vfork();
            if (g == 0) {
                execl("/ptrtest2", "ptrtest2", "dummy", (void *)0);
                _exit(9);
            }
            _exit(0);
        }
        int st;
        check(stopped_at(c, &st) && stop_sig(st) == SIGSTOP,
              "vfork: signal-stop");
        check(ptrace(PT_SETOPTIONS, c, 0, (void *)O_TRACEVFORK) == 0,
              "vfork: setoptions ok");
        ptrace(PT_CONT, c, 0, 0);
        pid_t gpid = -1;
        int evok = 0;
        if (waitpid(c, &st, WUNTRACED) == c && WIFSTOPPED(st)) {
            gpid = (pid_t)event_msg(c);
            evok = stop_event(st) == EV_VFORK && gpid > 0
                && stop_code(c) == ((EV_VFORK << 8) | SIGTRAP);
        }
        check(evok, "vfork: event 2, msg=child pid");
        check(gpid > 0 && stopped_at(gpid, &st)
              && stop_sig(st) == SIGSTOP,
              "vfork: child auto-traced, SIGSTOP stop");
        ptrace(PT_CONT, gpid, 0, 0);
        // the exec-stop (plain SIGTRAP, no TRACEEXEC) lands first
        check(stopped_at(gpid, &st) && stop_sig(st) == SIGTRAP
              && stop_event(st) == 0, "vfork: exec-stop plain SIGTRAP");
        ptrace(PT_CONT, gpid, 0, 0);
        check(waitpid(gpid, &st, 0) == gpid && WIFEXITED(st)
              && WEXITSTATUS(st) == 43, "vfork: exec'd dummy exits 43");
        ptrace(PT_CONT, c, 0, 0);
        check(wait_exit(c, &st) && WIFEXITED(st)
              && WEXITSTATUS(st) == 0, "vfork: parent returns, exits 0");
    }

    // ---------- (5) TRACEVFORK|TRACEVFORKDONE ---------------------
    {
        pid_t c = fork();
        if (c == 0) {
            ptrace(PT_TRACEME, 0, 0, 0);
            raise(SIGSTOP);
            pid_t g = vfork();
            if (g == 0) {
                execl("/ptrtest2", "ptrtest2", "dummy", (void *)0);
                _exit(9);
            }
            _exit(0);
        }
        int st;
        check(stopped_at(c, &st) && stop_sig(st) == SIGSTOP,
              "vforkdone: signal-stop");
        check(ptrace(PT_SETOPTIONS, c, 0,
                     (void *)(O_TRACEVFORK | O_TRACEVFORKDONE)) == 0,
              "vforkdone: setoptions ok");
        ptrace(PT_CONT, c, 0, 0);
        pid_t gpid = -1;
        int evok = 0;
        if (waitpid(c, &st, WUNTRACED) == c && WIFSTOPPED(st)) {
            gpid = (pid_t)event_msg(c);
            evok = stop_event(st) == EV_VFORK && gpid > 0;
        }
        check(evok, "vforkdone: VFORK event 2");
        check(gpid > 0 && stopped_at(gpid, &st)
              && stop_sig(st) == SIGSTOP,
              "vforkdone: child auto-traced, SIGSTOP stop");
        ptrace(PT_CONT, gpid, 0, 0);
        // exec-stop on the child; the exec also queues the DONE event
        // in the parent (still parked in its VFORK stop).
        check(stopped_at(gpid, &st) && stop_sig(st) == SIGTRAP,
              "vforkdone: exec-stop");
        ptrace(PT_CONT, gpid, 0, 0);
        check(waitpid(gpid, &st, 0) == gpid && WIFEXITED(st)
              && WEXITSTATUS(st) == 43, "vforkdone: dummy exits 43");
        // CONT the parent past the VFORK stop -> the DONE stop lands
        ptrace(PT_CONT, c, 0, 0);
        int doneok = 0;
        if (waitpid(c, &st, WUNTRACED) == c && WIFSTOPPED(st)) {
            doneok = stop_event(st) == EV_VFORK_DONE
                && (pid_t)event_msg(c) == gpid
                && stop_code(c) == ((EV_VFORK_DONE << 8) | SIGTRAP);
        }
        check(doneok, "vforkdone: VFORK_DONE event 5, msg=child pid");
        ptrace(PT_CONT, c, 0, 0);
        check(wait_exit(c, &st) && WIFEXITED(st)
              && WEXITSTATUS(st) == 0, "vforkdone: parent exits 0");
    }

    // ---------- (6) TRACECLONE, exit-signal-0 clone ---------------
    {
        pid_t c = fork();
        if (c == 0) {
            ptrace(PT_TRACEME, 0, 0, 0);
            raise(SIGSTOP);
            // glibc clone(fn, stack, flags, arg) — NOT raw syscall
            // clone (a raw clone segfaults the child: its return
            // address lives on the parent's stack).
            pid_t g = clone(clone_child,
                            cl_stack + sizeof(cl_stack), 0, NULL);
            if (g < 0) _exit(90);
            _exit(0);
        }
        int st;
        check(stopped_at(c, &st) && stop_sig(st) == SIGSTOP,
              "clone: signal-stop");
        check(ptrace(PT_SETOPTIONS, c, 0, (void *)O_TRACECLONE) == 0,
              "clone: setoptions ok");
        ptrace(PT_CONT, c, 0, 0);
        pid_t gpid = -1;
        int evok = 0;
        if (waitpid(c, &st, WUNTRACED) == c && WIFSTOPPED(st)) {
            gpid = (pid_t)event_msg(c);
            evok = stop_event(st) == EV_CLONE && gpid > 0
                && stop_code(c) == ((EV_CLONE << 8) | SIGTRAP);
        }
        check(evok, "clone: event 3, msg=child pid");
        check(gpid > 0 && stopped_at(gpid, &st)
              && stop_sig(st) == SIGSTOP,
              "clone: child auto-traced, SIGSTOP stop");
        ptrace(PT_CONT, gpid, 0, 0);
        // Host auto-reaps signal-0 children (waitpid -> ECHILD);
        // Rustux keeps a zombie (waitpid -> exits 7). Both prove death.
        int st2;
        pid_t r = waitpid(gpid, &st2, 0);
        check((r == -1 && errno == ECHILD)
              || (r == gpid && WIFEXITED(st2) && WEXITSTATUS(st2) == 7),
              "clone: signal-0 child dead (ECHILD on host / exits 7)");
        ptrace(PT_CONT, c, 0, 0);
        check(wait_exit(c, &st) && WIFEXITED(st)
              && WEXITSTATUS(st) == 0, "clone: parent exits 0");
    }

    // ---------- (7) TRACECLONE, thread case -----------------------
    {
        pid_t c = fork();
        if (c == 0) {
            ptrace(PT_TRACEME, 0, 0, 0);
            raise(SIGSTOP);
            pid_t g = clone(thread_child,
                            th_stack + sizeof(th_stack),
                            CLONE_VM | CLONE_FS | CLONE_FILES
                                | CLONE_SIGHAND | CLONE_THREAD,
                            NULL);
            if (g < 0) _exit(90);
            _exit(0);
        }
        int st;
        check(stopped_at(c, &st) && stop_sig(st) == SIGSTOP,
              "thread: signal-stop");
        check(ptrace(PT_SETOPTIONS, c, 0, (void *)O_TRACECLONE) == 0,
              "thread: setoptions ok");
        ptrace(PT_CONT, c, 0, 0);
        pid_t tid = -1;
        int evok = 0;
        if (waitpid(c, &st, WUNTRACED) == c && WIFSTOPPED(st)) {
            tid = (pid_t)event_msg(c);
            evok = stop_event(st) == EV_CLONE && tid > 0;
        }
        check(evok, "thread: CLONE event 3, msg=new tid");
        check(tid > 0 && stopped_at(tid, &st)
              && stop_sig(st) == SIGSTOP,
              "thread: thread auto-traced, SIGSTOP waitable via waitpid(tid)");
        ptrace(PT_CONT, tid, 0, 0);
        check(waitpid(tid, &st, 0) == tid && WIFEXITED(st)
              && WEXITSTATUS(st) == 7, "thread: thread exits 7, tracer reaps it");
        ptrace(PT_CONT, c, 0, 0);
        check(waitpid(c, &st, 0) == c && WIFEXITED(st)
              && WEXITSTATUS(st) == 0, "thread: leader exits 0");
    }

    // ---------- (8) TRACEEXEC -------------------------------------
    {
        pid_t c = fork();
        if (c == 0) {
            ptrace(PT_TRACEME, 0, 0, 0);
            raise(SIGSTOP);
            execl("/ptrtest2", "ptrtest2", "dummy", (void *)0);
            _exit(9);
        }
        int st;
        check(stopped_at(c, &st) && stop_sig(st) == SIGSTOP,
              "exec: signal-stop");
        check(ptrace(PT_SETOPTIONS, c, 0, (void *)O_TRACEEXEC) == 0,
              "exec: setoptions ok");
        ptrace(PT_CONT, c, 0, 0);
        int evok = 0;
        if (waitpid(c, &st, WUNTRACED) == c && WIFSTOPPED(st))
            evok = stop_event(st) == EV_EXEC
                && (pid_t)event_msg(c) == c;
        check(evok, "exec: TRACEEXEC event 4, msg=own pid");
        ptrace(PT_CONT, c, 0, 0);
        check(waitpid(c, &st, 0) == c && WIFEXITED(st)
              && WEXITSTATUS(st) == 43, "exec: dummy exits 43");
        // plain exec-stop (no TRACEEXEC): event 0, si_code 0
        c = fork();
        if (c == 0) {
            ptrace(PT_TRACEME, 0, 0, 0);
            raise(SIGSTOP);
            execl("/ptrtest2", "ptrtest2", "dummy", (void *)0);
            _exit(9);
        }
        check(stopped_at(c, &st) && stop_sig(st) == SIGSTOP,
              "exec-plain: signal-stop");
        ptrace(PT_CONT, c, 0, 0);
        int plain = 0;
        if (waitpid(c, &st, WUNTRACED) == c && WIFSTOPPED(st)
            && stop_sig(st) == SIGTRAP)
            plain = stop_event(st) == 0 && stop_code(c) == 0;
        check(plain, "exec-plain: event 0, si_code 0");
        ptrace(PT_CONT, c, 0, 0);
        check(waitpid(c, &st, 0) == c && WIFEXITED(st)
              && WEXITSTATUS(st) == 43, "exec-plain: dummy exits 43");
    }

    // ---------- (9) TRACEEXIT, exit(7) ----------------------------
    {
        pid_t c = fork();
        if (c == 0) {
            ptrace(PT_TRACEME, 0, 0, 0);
            raise(SIGSTOP);
            _exit(7);
        }
        int st;
        check(stopped_at(c, &st) && stop_sig(st) == SIGSTOP,
              "exit: signal-stop");
        check(ptrace(PT_SETOPTIONS, c, 0, (void *)O_TRACEEXIT) == 0,
              "exit: setoptions ok");
        ptrace(PT_CONT, c, 0, 0);
        int evok = 0;
        if (waitpid(c, &st, WUNTRACED) == c && WIFSTOPPED(st))
            evok = stop_event(st) == EV_EXIT && event_msg(c) == (7 << 8);
        check(evok, "exit: EXIT event 6, msg=7<<8");
        ptrace(PT_CONT, c, 0, 0);
        check(waitpid(c, &st, 0) == c && WIFEXITED(st)
              && WEXITSTATUS(st) == 7, "exit: dies with status 7");
    }

    // ---------- (10) TRACEEXIT, signal death ----------------------
    {
        pid_t c = fork();
        if (c == 0) {
            ptrace(PT_TRACEME, 0, 0, 0);
            raise(SIGSTOP);
            raise(SIGTERM); // delivery-stop first, then EXIT event
            _exit(0);       // unreachable if the TERM lands
        }
        int st;
        check(stopped_at(c, &st) && stop_sig(st) == SIGSTOP,
              "exit-sig: signal-stop");
        check(ptrace(PT_SETOPTIONS, c, 0, (void *)O_TRACEEXIT) == 0,
              "exit-sig: setoptions ok");
        ptrace(PT_CONT, c, 0, 0);
        check(stopped_at(c, &st) && stop_sig(st) == SIGTERM,
              "exit-sig: SIGTERM delivery-stop");
        ptrace(PT_CONT, c, 0, (void *)SIGTERM);
        int evok = 0;
        if (waitpid(c, &st, WUNTRACED) == c && WIFSTOPPED(st))
            evok = stop_event(st) == EV_EXIT && event_msg(c) == SIGTERM;
        check(evok, "exit-sig: EXIT event 6, msg=SIGTERM");
        ptrace(PT_CONT, c, 0, 0);
        check(waitpid(c, &st, 0) == c && WIFSIGNALED(st)
              && WTERMSIG(st) == SIGTERM, "exit-sig: dies by SIGTERM");
    }

    // ---------- (11) EXITKILL -------------------------------------
    // The tracer child forks its own victim: Yama ptrace_scope=1
    // lets a tracer attach only to its descendants, so a sibling
    // victim EPERMs. The victim pid travels back on a pipe.
    {
        pipe(pf);
        pid_t tr = fork();
        if (tr == 0) {
            pid_t victim = fork();
            if (victim == 0) { for (;;) pause(); }
            write(pf[1], &victim, sizeof(victim));
            if (ptrace(PT_ATTACH, victim, 0, 0) != 0) _exit(90);
            int st2;
            waitpid(victim, &st2, WUNTRACED);
            if (ptrace(PT_SETOPTIONS, victim, 0, (void *)O_EXITKILL) != 0)
                _exit(91);
            _exit(0); // tracer dies -> victim must die (EXITKILL)
        }
        pid_t victim = -1;
        read(pf[0], &victim, sizeof(victim));
        int st;
        check(victim > 0, "exitkill: got victim pid");
        check(waitpid(tr, &st, 0) == tr && WIFEXITED(st)
              && WEXITSTATUS(st) == 0, "exitkill: tracer child exits");
        check(poll_dead(victim), "exitkill: victim dead after tracer exit");
        // The victim reparented (to init — its real parent tr is
        // dead) — either reap it here or confirm it is already gone;
        // both prove no leak.
        int r = waitpid(victim, &st, WNOHANG);
        check((r == victim && WIFSIGNALED(st) && WTERMSIG(st) == SIGKILL)
              || (r == -1 && errno == ECHILD),
              "exitkill: victim reaped (SIGKILL) or already gone");
        kill(victim, SIGKILL); // belt-and-braces, no-op if dead
    }

    // ---------- (12) SEIZE(options), no initial stop --------------
    {
        pipe(pf);
        pid_t c = fork();
        if (c == 0) {
            char b;
            read(pf[0], &b, 1); // wait for the go-ahead
            pid_t g = fork();
            if (g == 0) _exit(7);
            int st2;
            waitpid(g, &st2, 0); // ECHILD: g reparented to the tracer
            _exit(0);
        }
        int st;
        check(ptrace(PT_SEIZE, c, 0, (void *)O_TRACEFORK) == 0,
              "seize: ok");
        check(waitpid(c, &st, WUNTRACED | WNOHANG) == 0,
              "seize: no initial stop");
        char b = 'x';
        write(pf[1], &b, 1); // tell c to fork
        pid_t gpid = -1;
        int evok = 0;
        if (waitpid(c, &st, WUNTRACED) == c && WIFSTOPPED(st)) {
            gpid = (pid_t)event_msg(c);
            evok = stop_event(st) == EV_FORK && gpid > 0;
        }
        check(evok, "seize: fork event after SEIZE(TRACEFORK)");
        // The auto-traced child stops with SIGSTOP (TRACEME/ATTACH
        // lineage) or with a group-stop — SIGTRAP + event 128
        // (host-verified: a SEIZE'd parent's children stop with
        // PTRACE_EVENT_STOP). Rustux always uses SIGSTOP here.
        check(gpid > 0 && stopped_at(gpid, &st)
              && (stop_sig(st) == SIGSTOP
                  || (stop_sig(st) == SIGTRAP
                      && stop_event(st) == EV_STOP)),
              "seize: child auto-traced, SIGSTOP (or group-stop) stop");
        ptrace(PT_CONT, gpid, 0, 0);
        check(waitpid(gpid, &st, 0) == gpid && WIFEXITED(st)
              && WEXITSTATUS(st) == 7, "seize: grandchild exits 7");
        ptrace(PT_CONT, c, 0, 0);
        check(wait_exit(c, &st) && WIFEXITED(st)
              && WEXITSTATUS(st) == 0, "seize: parent exits 0");
    }

    // ---------- (13) DETACH clears options ------------------------
    {
        pid_t c = fork();
        if (c == 0) {
            ptrace(PT_TRACEME, 0, 0, 0);
            raise(SIGSTOP);
            pid_t g = fork();
            if (g == 0) _exit(7);
            int st2;
            waitpid(g, &st2, 0);
            _exit(0);
        }
        int st;
        check(stopped_at(c, &st) && stop_sig(st) == SIGSTOP,
              "detach-opts: signal-stop");
        check(ptrace(PT_SETOPTIONS, c, 0, (void *)O_TRACEFORK) == 0,
              "detach-opts: setoptions ok");
        check(ptrace(PT_DETACH, c, 0, 0) == 0, "detach-opts: detach ok");
        errno = 0;
        unsigned long msg = 0;
        check(ptrace(PT_GETEVENTMSG, c, 0, &msg) == -1 && errno == ESRCH,
              "detach-opts: GETEVENTMSG after detach -> ESRCH");
        // The next waitpid(c) must be the exit, not a fork-event stop.
        int r = waitpid(c, &st, WUNTRACED);
        check(r == c && WIFEXITED(st) && WEXITSTATUS(st) == 0,
              "detach-opts: no fork event after detach, child exits");
    }

    // ---------- (14) fork WITHOUT options: child NOT traced --------
    // The verdict travels in c's exit code, not on a pipe: g's death
    // sends SIGCHLD to the traced c, which stops with a delivery-stop
    // BEFORE it could write the verdict — a blocking pipe read would
    // deadlock against the stopped child. Exit 11 = c reaped g
    // itself (untraced), 12 = it did not.
    {
        pid_t c = fork();
        if (c == 0) {
            ptrace(PT_TRACEME, 0, 0, 0);
            raise(SIGSTOP);
            pid_t g = fork();
            if (g == 0) _exit(7);
            int st2;
            pid_t rr = waitpid(g, &st2, 0);
            _exit((rr == g && WIFEXITED(st2)
                   && WEXITSTATUS(st2) == 7) ? 11 : 12);
        }
        int st;
        check(stopped_at(c, &st) && stop_sig(st) == SIGSTOP,
              "noopt-fork: signal-stop");
        // NO SETOPTIONS — the fork must not produce an event, and
        // the grandchild must stay c's (c reaps it, exit 11).
        ptrace(PT_CONT, c, 0, 0);
        // wait_exit sails past the SIGCHLD delivery-stop that lands
        // when c reaps g (a plain waitpid would report the stop,
        // not the exit) — c must CONT past it to _exit(11).
        check(wait_exit(c, &st) && WIFEXITED(st)
              && WEXITSTATUS(st) == 11,
              "noopt-fork: grandchild reaped by parent (exit 11), not traced");
    }

    // ---------- (15) seccomp RET_TRACE + TRACESECCOMP --------------
    {
        pid_t c = fork();
        if (c == 0) {
            ptrace(PT_TRACEME, 0, 0, 0);
            raise(SIGSTOP);
            struct sock_filter ins[] = {
                BPF_STMT(BPF_LD | BPF_W | BPF_ABS, 0),
                BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 39, 0, 1),
                BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_TRACE | 0x1234),
                BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
            };
            struct sock_fprog fp = { 4, ins };
            if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0) _exit(90);
            if (prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &fp, 0, 0) != 0)
                _exit(91);
            if (syscall(39) <= 0) _exit(92); // getpid proceeds after CONT
            _exit(0);
        }
        int st;
        check(stopped_at(c, &st) && stop_sig(st) == SIGSTOP,
              "seccomp: signal-stop");
        check(ptrace(PT_SETOPTIONS, c, 0, (void *)O_TRACESECCOMP) == 0,
              "seccomp: setoptions ok");
        ptrace(PT_CONT, c, 0, 0);
        int evok = 0;
        if (waitpid(c, &st, WUNTRACED) == c && WIFSTOPPED(st))
            evok = stop_event(st) == EV_SECCOMP && event_msg(c) == 0x1234;
        check(evok, "seccomp: TRACE event 7, msg=0x1234");
        ptrace(PT_CONT, c, 0, 0);
        check(waitpid(c, &st, 0) == c && WIFEXITED(st)
              && WEXITSTATUS(st) == 0,
              "seccomp: getpid proceeds after CONT, child exits");
    }

    // ---------- (16) INTERRUPT -> event 128 ------------------------
    // INTERRUPT only works on SEIZE'd tracees (host-verified:
    // ATTACH'd -> EIO) — so this section seizes, and checks the
    // EIO on an ATTACH'd tracee as well.
    {
        pid_t c = fork();
        if (c == 0) { for (;;) pause(); }
        check(ptrace(PT_SEIZE, c, 0, 0) == 0, "interrupt: seize");
        int st;
        check(waitpid(c, &st, WUNTRACED | WNOHANG) == 0,
              "interrupt: no initial stop (seize)");
        long iok = ptrace(PT_INTERRUPT, c, 0, 0);
        check(iok == 0, "interrupt: ok");
        int evok = 0;
        if (iok == 0 && waitpid(c, &st, WUNTRACED) == c && WIFSTOPPED(st))
            evok = stop_sig(st) == SIGTRAP && stop_event(st) == EV_STOP
                && stop_code(c) == ((EV_STOP << 8) | SIGTRAP);
        check(evok, "interrupt: stop SIGTRAP event 128, si_code=(128<<8)|5");
        kill_reap(c);
        // INTERRUPT on an ATTACH'd (not SEIZE'd) tracee EIOs.
        pid_t d = fork();
        if (d == 0) { for (;;) pause(); }
        check(ptrace(PT_ATTACH, d, 0, 0) == 0, "interrupt: attach for EIO");
        check(stopped_at(d, &st) && stop_sig(st) == SIGSTOP,
              "interrupt: attach stop");
        ptrace(PT_CONT, d, 0, 0);
        errno = 0;
        check(ptrace(PT_INTERRUPT, d, 0, 0) == -1 && errno == EIO,
              "interrupt: ATTACH'd -> EIO");
        kill_reap(d);
    }

    printf("ptrtest2: %d failures\n", fails);
    return fails;
}
