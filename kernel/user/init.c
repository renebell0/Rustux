// init — Rustux distro pid 1 (run-657, Wave 5 distro boot).
//
// The live/installed payload's pid 1 (livemenu) execs the login
// shell, so pid 1 *becomes* the shell: logout ends the system,
// orphans have no reaper (ppid 0), and nothing mounts or respawns.
// This is the real init that profile was missing, shipped as an
// opt-in distro initrd (`make run-distro`, scripted proof
// `make run-distro-test`) so the suite image is untouched:
//
//   early setup   mkdir the FHS skeleton, mount what the kernel
//                 serves (proc/devtmpfs are seeded mounts — EBUSY
//                 is success there; tmpfs /run is a real mount;
//                 sysfs is ENODEV on this kernel and is reported,
//                 not faked), sethostname, arm PR_SET_CHILD_SUBREAPER
//                 so the kernel reparents root-ns orphans to pid 1
//   rc            run /etc/rcS under /bin/sh and wait for it
//   session       fork a login child (own session + controlling
//                 tty, /etc/passwd + /etc/shadow + crypt, exec the
//                 account shell as a login shell); pid 1 itself
//                 never execs
//   supervision   waitpid(-1) forever: adopted orphans are reaped
//                 and logged, a dead session (logout) respawns the
//                 login with a rate limit instead of halting
//   shutdown      SIGTERM/SIGINT to pid 1: TERM the session group,
//                 grace, KILL, reap everything, sync, power off
//                 through reboot(2) (CAP_SYS_BOOT gated in-kernel)
//
// Self-test mode: when /etc/rustux-selftest exists in the initrd
// (only the run-distro-test image ships it) the session child runs
// a scripted bash session instead of the interactive login —
// coreutils/busybox applets, /proc, an orphan that must be adopted
// and reaped by pid 1, then logout -> respawn -> second session —
// and init exits with the verdict so QEMU reports it. Interactive
// boots never see the marker and get the real login prompt.
#define _GNU_SOURCE
#include <crypt.h>
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mount.h>
#include <sys/prctl.h>
#include <sys/reboot.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <termios.h>
#include <time.h>
#include <unistd.h>

static volatile sig_atomic_t shutdown_req;
static int fails;
static int orphans_reaped;

static void on_shutdown(int sig)
{
    (void)sig;
    shutdown_req = 1;
}

static void log_line(const char *what)
{
    printf("init: %s\n", what);
    fflush(stdout);
}

// One early mount. `seeded` mounts (proc, devtmpfs) already exist
// in the kernel mount table, so EBUSY there is the success shape;
// anything else failing is reported with its errno, and only a
// real-mount failure (tmpfs /run) counts against the verdict.
static void early_mount(const char *src, const char *tgt,
                        const char *fstype, unsigned long flags,
                        int seeded)
{
    mkdir(tgt, 0755);
    if (mount(src, tgt, fstype, flags, NULL) == 0) {
        printf("init: mounted %s on %s (%s)\n", src, tgt, fstype);
    } else if (seeded && errno == EBUSY) {
        printf("init: %s already mounted on %s (kernel-seeded)\n",
               fstype, tgt);
    } else {
        printf("init: mount %s on %s (%s) failed: %s\n", src, tgt,
               fstype, strerror(errno));
        if (!seeded && strcmp(fstype, "sysfs") != 0)
            fails++;
        // sysfs ENODEV is a declared kernel gap (no /sys tree on
        // this base), reported above but not a boot failure.
    }
    fflush(stdout);
}

static void early_setup(void)
{
    static const char *dirs[] = {
        "/proc", "/sys", "/dev", "/dev/pts", "/run", "/tmp",
        "/root", "/home", "/etc", "/var", "/var/log", "/var/tmp",
    };
    for (size_t i = 0; i < sizeof dirs / sizeof dirs[0]; i++)
        mkdir(dirs[i], 0755);
    chmod("/tmp", 01777);
    chmod("/root", 0700);

    early_mount("proc", "/proc", "proc",
                MS_NOSUID | MS_NODEV | MS_NOEXEC, 1);
    early_mount("devtmpfs", "/dev", "devtmpfs", MS_NOSUID, 1);
    early_mount("sysfs", "/sys", "sysfs",
                MS_NOSUID | MS_NODEV | MS_NOEXEC, 0);
    early_mount("tmpfs", "/run", "tmpfs",
                MS_NOSUID | MS_NODEV, 0);

    if (sethostname("rustux", 6) == 0)
        log_line("hostname rustux");
    else
        printf("init: sethostname failed: %s\n", strerror(errno));

    // Adopt root-namespace orphans: with pid 1 armed, the kernel's
    // reparent sweep lands them here (Linux find_new_reaper's
    // child_reaper arm) instead of the ppid-0 orphan marker.
    if (prctl(PR_SET_CHILD_SUBREAPER, 1) == 0)
        log_line("child subreaper armed (orphans reparent to pid 1)");
    else {
        printf("init: PR_SET_CHILD_SUBREAPER failed: %s\n",
               strerror(errno));
        fails++;
    }
    fflush(stdout);
}

// ---- login child (same account model as livemenu, forked) ------

struct acct {
    char name[32];
    char hash[128];
    char home[64];
    char shell[64];
    long uid, gid;
};

static int field_of(const char *path, const char *user, int idx,
                    char *out, size_t n)
{
    FILE *f = fopen(path, "r");
    if (!f)
        return -1;
    char line[256];
    int ok = -1;
    while (fgets(line, sizeof line, f)) {
        char *save = NULL;
        char *name = strtok_r(line, ":\n", &save);
        if (!name || strcmp(name, user))
            continue;
        char *fld = NULL;
        for (int i = 1; i < idx; i++)
            fld = strtok_r(NULL, ":\n", &save);
        if (fld) {
            snprintf(out, n, "%s", fld);
            ok = 0;
        }
        break;
    }
    fclose(f);
    return ok;
}

static int account(const char *user, struct acct *a)
{
    char buf[32];
    if (strlen(user) >= sizeof a->name)
        return -1;
    snprintf(a->name, sizeof a->name, "%s", user);
    if (field_of("/etc/shadow", user, 2, a->hash, sizeof a->hash) ||
        field_of("/etc/passwd", user, 3, buf, sizeof buf) ||
        field_of("/etc/passwd", user, 6, a->home, sizeof a->home) ||
        field_of("/etc/passwd", user, 7, a->shell, sizeof a->shell))
        return -1;
    a->uid = strtol(buf, NULL, 10);
    if (field_of("/etc/passwd", user, 4, buf, sizeof buf))
        return -1;
    a->gid = strtol(buf, NULL, 10);
    return 0;
}

static void read_secret(char *buf, size_t n)
{
    struct termios t, save;
    int ok = tcgetattr(0, &t) == 0;
    if (ok) {
        save = t;
        t.c_lflag &= ~(tcflag_t)ECHO;
        ok = tcsetattr(0, TCSANOW, &t) == 0;
    }
    if (!fgets(buf, (int)n, stdin))
        buf[0] = 0;
    if (ok)
        tcsetattr(0, TCSANOW, &save);
    printf("\n");
    fflush(stdout);
    buf[strcspn(buf, "\n")] = 0;
}

// Runs in the session child: authenticate, then exec the account
// shell as a login shell. Never returns on success.
static void run_login(void)
{
    for (;;) {
        char user[64], pw[128];
        struct acct a;
        printf("rustux login: ");
        fflush(stdout);
        if (!fgets(user, sizeof user, stdin)) {
            sleep(1);
            continue;
        }
        user[strcspn(user, "\n")] = 0;
        printf("Password: ");
        fflush(stdout);
        read_secret(pw, sizeof pw);
        int good = account(user, &a) == 0 && a.hash[0] &&
            a.hash[0] != '!' && a.hash[0] != '*' &&
            strcmp(crypt(pw, a.hash), a.hash) == 0;
        memset(pw, 0, sizeof pw);
        if (!good) {
            printf("Login incorrect\n\n");
            fflush(stdout);
            continue;
        }
        setenv("HOME", a.home, 1);
        setenv("USER", a.name, 1);
        setenv("LOGNAME", a.name, 1);
        setenv("SHELL", a.shell, 1);
        if ((a.gid > 0 && setgid((gid_t)a.gid) != 0) ||
            (a.uid > 0 && setuid((uid_t)a.uid) != 0)) {
            printf("login: cannot drop to %s: %s\n", a.name,
                   strerror(errno));
            fflush(stdout);
            _exit(1);
        }
        if (chdir(a.home) != 0 && chdir("/") != 0)
            _exit(1);
        // Login shell: argv0 is "-<basename>".
        const char *base = strrchr(a.shell, '/');
        base = base ? base + 1 : a.shell;
        char argv0[80];
        snprintf(argv0, sizeof argv0, "-%s", base);
        execl(a.shell, argv0, (char *)NULL);
        printf("login: exec %s: %s\n", a.shell, strerror(errno));
        fflush(stdout);
        _exit(127);
    }
}

// Scripted session for run-distro-test: real bash + busybox
// applets, then an orphan whose adoption/reap by pid 1 the
// supervisor log must show. Session 2 proves respawn-after-logout.
static void run_selftest_session(int session)
{
    if (session == 2) {
        execl("/bin/bash", "bash", "-c",
              "echo DISTRO-RESPAWN-OK; id; exit 0", (char *)NULL);
    } else {
        // Script file, not -c: kernel exec strings cap at 256 B.
        execl("/bin/bash", "bash", "/etc/rustux-session.sh",
              (char *)NULL);
    }
    printf("init: exec /bin/bash failed: %s\n", strerror(errno));
    fflush(stdout);
    _exit(127);
}

static pid_t spawn_session(int selftest, int session)
{
    pid_t c = fork();
    if (c != 0)
        return c;
    // New session with the console as controlling tty, like a
    // getty/login pair would set up.
    setsid();
    ioctl(0, TIOCSCTTY, 1);
    signal(SIGTERM, SIG_DFL);
    signal(SIGINT, SIG_DFL);
    setenv("TERM", "xterm", 1);
    setenv("TERMINFO", "/usr/share/terminfo", 1);
    setenv("PATH", "/bin:/sbin:/usr/bin:/usr/sbin", 1);
    setenv("HOME", "/root", 1);
    if (selftest)
        run_selftest_session(session);
    run_login();
    _exit(127);
}

// Reap one child (blocking). Returns its pid, or -1 on EINTR.
static pid_t reap_one(int *status)
{
    pid_t w;
    do {
        w = waitpid(-1, status, 0);
    } while (w < 0 && errno == EINTR && !shutdown_req);
    return w;
}

static void describe_exit(pid_t pid, int status, const char *what)
{
    if (WIFEXITED(status))
        printf("init: %s pid %d exit(%d)\n", what, (int)pid,
               WEXITSTATUS(status));
    else if (WIFSIGNALED(status))
        printf("init: %s pid %d killed by signal %d\n", what,
               (int)pid, WTERMSIG(status));
    else
        printf("init: %s pid %d status %#x\n", what, (int)pid,
               status);
    fflush(stdout);
}

// Clean shutdown: TERM the session group, grace period, KILL,
// reap everything left, sync, power off.
static void do_shutdown(pid_t session)
{
    log_line("shutdown requested: terminating session");
    if (session > 0) {
        kill(-session, SIGTERM);
        kill(session, SIGTERM);
    }
    for (int i = 0; i < 50; i++) {
        int st;
        pid_t w = waitpid(-1, &st, WNOHANG);
        if (w > 0) {
            describe_exit(w, st, "shutdown reap");
            if (w == session)
                session = 0;
            continue;
        }
        if (w < 0 && errno == ECHILD)
            break;
        struct timespec ts = {0, 100000000};
        nanosleep(&ts, NULL);
    }
    if (session > 0) {
        kill(-session, SIGKILL);
        kill(session, SIGKILL);
    }
    for (;;) {
        int st;
        pid_t w = waitpid(-1, &st, WNOHANG);
        if (w > 0) {
            describe_exit(w, st, "shutdown reap");
            continue;
        }
        break;
    }
    sync();
    log_line("sync done, powering off");
    reboot(RB_POWER_OFF);
    // reboot returned (no CAP_SYS_BOOT?): exit is the fallback.
    log_line("reboot(RB_POWER_OFF) returned, exiting");
    _exit(0);
}

int main(void)
{
    printf("\ninit: Rustux distro init (pid %d)\n", (int)getpid());
    fflush(stdout);
    if (getpid() != 1)
        printf("init: WARNING: not pid 1 (pid %d) — supervision "
               "still runs\n", (int)getpid());

    signal(SIGTERM, on_shutdown);
    signal(SIGINT, on_shutdown);
    signal(SIGPIPE, SIG_IGN);

    early_setup();

    int selftest = access("/etc/rustux-selftest", F_OK) == 0;
    if (selftest)
        log_line("self-test profile (scripted session)");

    // rc phase: /etc/rcS under /bin/sh, waited like sysinit.
    if (access("/etc/rcS", R_OK) == 0) {
        pid_t rc = fork();
        if (rc == 0) {
            setenv("PATH", "/bin:/sbin:/usr/bin:/usr/sbin", 1);
            execl("/bin/sh", "sh", "/etc/rcS", (char *)NULL);
            _exit(127);
        }
        int st = 0;
        pid_t w;
        while ((w = reap_one(&st)) > 0 && w != rc)
            describe_exit(w, st, "reaped orphan");
        if (w == rc) {
            describe_exit(rc, st, "rcS");
            if (!WIFEXITED(st) || WEXITSTATUS(st) != 0)
                fails++;
        }
    }

    int session_no = 0;
    int fast_exits = 0;
    time_t last_spawn = 0;
    for (;;) {
        if (shutdown_req)
            do_shutdown(0);
        session_no++;
        time_t now = time(NULL);
        if (now - last_spawn < 2 && session_no > 1) {
            if (++fast_exits >= 5) {
                log_line("session respawning too fast, backing off");
                sleep(5);
                fast_exits = 0;
            }
        } else {
            fast_exits = 0;
        }
        last_spawn = now;
        pid_t session = spawn_session(selftest, session_no);
        if (session < 0) {
            printf("init: fork session failed: %s\n",
                   strerror(errno));
            fails++;
            sleep(1);
            continue;
        }
        printf("init: session %d started (pid %d)\n", session_no,
               (int)session);
        fflush(stdout);

        // Supervise until the session dies; everything else that
        // dies meanwhile is an adopted orphan to reap and log.
        int session_status = 0;
        for (;;) {
            int st = 0;
            pid_t w = reap_one(&st);
            if (w < 0) {
                if (shutdown_req)
                    do_shutdown(session);
                continue;
            }
            if (w == session) {
                session_status = st;
                describe_exit(w, st, "session");
                break;
            }
            orphans_reaped++;
            describe_exit(w, st, "reaped orphan");
        }
        if (!WIFEXITED(session_status) ||
            WEXITSTATUS(session_status) != 0)
            fails++;

        if (selftest) {
            if (session_no < 2) {
                log_line("logout: respawning session");
                continue;
            }
            if (orphans_reaped < 1) {
                printf("init: FAIL: no orphan was adopted/reaped\n");
                fails++;
            } else {
                printf("init: orphans adopted and reaped: %d\n",
                       orphans_reaped);
            }
            sync();
            if (fails == 0)
                printf("DISTRO-INIT PASS\n");
            else
                printf("DISTRO-INIT FAIL (%d failures)\n", fails);
            fflush(stdout);
            return fails ? 1 : 0;
        }
        log_line("logout: respawning login");
    }
}
