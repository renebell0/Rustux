// nstest — nsfs (proc/<pid>/ns/*) + setns(308) checks.
// Covers: dir enumeration, ns:<type>:[ino] link text, nsfd shape
// (stat/ioctl/read/write/fd-link), flag validation, the pidfd
// multi-kind path, a real UTS join, pid-ns children-only
// semantics, and mntns_install's single-threaded rule.
// Forked sections report via exit status; exit = failures.
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <unistd.h>
#include <fcntl.h>
#include <sched.h>
#include <signal.h>
#include <sys/syscall.h>
#include <sys/ioctl.h>
#include <sys/wait.h>
#include <sys/stat.h>
#include <sys/utsname.h>
#include <stdint.h>

static int fails;
static void check(int ok, const char *what) {
    if (!ok) {
        printf("FAIL: %s\n", what);
        fails++;
    }
}
#define CCHK(c, w) do { if (!(c)) { printf("FAIL(child): %s\n", w); cf++; } } while (0)

static long sys_setns(long fd, long fl) { return syscall(308, fd, fl); }
static long sys_unshare(long fl) { return syscall(272, fl); }
static long pfd_open(pid_t p) { return syscall(434, p, 0); }

#define CLONE_NEWNS   0x00020000
#define CLONE_NEWCGROUP 0x02000000
#define CLONE_NEWUTS  0x04000000
#define CLONE_NEWIPC  0x08000000
#define CLONE_NEWUSER 0x10000000
#define CLONE_NEWPID  0x20000000
#define CLONE_NEWNET  0x40000000
#define CLONE_VM      0x00000100
#define CLONE_FS      0x00000200
#define CLONE_FILES   0x00000400
#define CLONE_SIGHAND 0x00000800
#define CLONE_THREAD  0x00010000
#define CHILD_SETTID  0x01000000
#define CHILD_CLEARTID 0x00200000

struct dent64 { uint64_t ino; int64_t off; uint16_t reclen; uint8_t type; char name[]; };

// Does getdents64 on `path` yield every name in `want`?
static int dir_has_all(const char *path, const char **want, int nw) {
    int fd = open(path, O_RDONLY | O_DIRECTORY);
    if (fd < 0) return 0;
    char buf[2048];
    int seen[8] = {0};
    for (;;) {
        long n = syscall(SYS_getdents64, fd, buf, sizeof buf);
        if (n <= 0) break;
        for (long o = 0; o < n;) {
            struct dent64 *d = (void *)(buf + o);
            for (int i = 0; i < nw && i < 8; i++)
                if (!seen[i] && !strcmp(d->name, want[i])) seen[i] = 1;
            o += d->reclen;
        }
    }
    close(fd);
    for (int i = 0; i < nw && i < 8; i++) if (!seen[i]) return 0;
    return 1;
}

static void readlink0(const char *p, char *out, size_t n) {
    memset(out, 0, n);
    readlink(p, out, n - 1);
}

// Thread body for the mntns busy probe — parks until told to go.
static volatile int spin_go;
static volatile int spin_ctid;
static int spin_thr(void *a) {
    (void)a;
    while (!spin_go) usleep(5000);
    return 0;
}

int main(void) {
    const char *kinds[] = { "uts", "ipc", "net", "mnt", "pid", "user", "cgroup" };
    char lk[160], p[96];

    // Private uts copy: sibling suite tasks sethostname on the shared
    // boot slot — our nodename probes must not observe theirs.
    sys_unshare(CLONE_NEWUTS);

    // ---- A: /proc/self/ns enumeration + link text ---------------
    check(dir_has_all("/proc/self/ns", kinds, 7),
          "getdents /proc/self/ns lists all seven kinds");
    readlink0("/proc/self/ns/uts", lk, sizeof lk);
    check(strncmp(lk, "uts:[", 5) == 0, "uts link is uts:[ino]");
    readlink0("/proc/self/ns/pid", lk, sizeof lk);
    check(strncmp(lk, "pid:[", 5) == 0, "pid link is pid:[ino]");
    readlink0("/proc/self/ns/net", lk, sizeof lk);
    check(strncmp(lk, "net:[", 5) == 0, "net link is net:[ino]");
    // The user kind exists now (run-608, U1).
    check(open("/proc/self/ns/user", O_RDONLY) >= 0,
          "ns/user exists");
    readlink0("/proc/self/ns/user", lk, sizeof lk);
    check(strncmp(lk, "user:[", 6) == 0, "user link is user:[ino]");
    // A bogus kind name is not an ns entry.
    check(open("/proc/self/ns/bogus", O_RDONLY) < 0,
          "ns/bogus does not exist");
    check(open("/proc/self/ns/uts/extra", O_RDONLY) < 0,
          "ns/uts/extra does not exist");

    // ---- B: nsfd shape + self joins ------------------------------
    int ufd = open("/proc/self/ns/uts", O_RDONLY);
    check(ufd >= 0, "open uts nsfd");
    if (ufd >= 0) {
        struct stat st;
        check(fstat(ufd, &st) == 0 && S_ISREG(st.st_mode)
              && (st.st_mode & 07777) == 0444,
              "nsfd stats S_IFREG|0444");
        unsigned int nt = 0;
        check(ioctl(ufd, 0xb703, &nt) == 0 && nt == CLONE_NEWUTS,
              "NS_GET_NSTYPE reports CLONE_NEWUTS");
        errno = 0;
        check(read(ufd, lk, 8) == -1 && errno == EINVAL,
              "nsfd read EINVAL");
        errno = 0;
        check(write(ufd, "x", 1) == -1 && errno == EINVAL,
              "nsfd write EINVAL");
        sprintf(p, "/proc/self/fd/%d", ufd);
        readlink0(p, lk, sizeof lk);
        check(strstr(lk, "anon_inode:[nsfs]") != NULL,
              "fd link is anon_inode:[nsfs]");
        // Flag validation against this uts fd.
        errno = 0;
        check(sys_setns(ufd, CLONE_NEWIPC) == -1 && errno == EINVAL,
              "setns nstype mismatch EINVAL");
        errno = 0;
        check(sys_setns(ufd, 0x80000000) == -1 && errno == EINVAL,
              "setns unknown flag EINVAL");
        check(sys_setns(ufd, CLONE_NEWUTS) == 0,
              "setns explicit matching type ok");
        check(sys_setns(ufd, 0) == 0, "setns nstype=0 ok");
    }
    // Self-join every kind except USER — exercises install for the
    // five tables. USER self-join is EINVAL upstream (joining your
    // own userns is refused), checked separately below.
    for (int i = 0; i < 5; i++) {
        sprintf(p, "/proc/self/ns/%s", kinds[i]);
        int f = open(p, O_RDONLY);
        check(f >= 0, "open self ns kind");
        if (f >= 0) {
            errno = 0;
            check(sys_setns(f, 0) == 0, "setns self kind ok");
            close(f);
        }
    }
    {
        int uf = open("/proc/self/ns/user", O_RDONLY);
        check(uf >= 0, "open self user nsfd");
        if (uf >= 0) {
            errno = 0;
            check(sys_setns(uf, 0) == -1 && errno == EINVAL,
                  "setns own userns EINVAL");
            close(uf);
        }
    }

    // ---- C: fd/flag edge cases ------------------------------------
    errno = 0;
    check(sys_setns(9999, 0) == -1 && errno == EBADF,
          "setns dead fd EBADF");
    int reg = open("/t_ns_reg", O_CREAT | O_RDWR, 0644);
    if (reg >= 0) {
        errno = 0;
        check(sys_setns(reg, 0) == -1 && errno == EINVAL,
              "setns regular file EINVAL");
        close(reg);
        unlink("/t_ns_reg");
    }
    // pidfd path: flags must be a nonzero implemented-kind subset.
    long pfd = pfd_open(getpid());
    check(pfd >= 0, "pidfd_open self");
    if (pfd >= 0) {
        errno = 0;
        check(sys_setns(pfd, 0) == -1 && errno == EINVAL,
              "pidfd setns flags=0 EINVAL");
        errno = 0;
        check(sys_setns(pfd, CLONE_NEWUTS | CLONE_NEWCGROUP) == 0,
              "pidfd setns UTS|CGROUP ok (run-614)");
        errno = 0;
        check(sys_setns(pfd, CLONE_NEWUTS | 0x80) == -1
              && errno == EINVAL,
              "pidfd unimplemented kind bit EINVAL");
        errno = 0;
        check(sys_setns(pfd, 0x80000000) == -1 && errno == EINVAL,
              "pidfd unknown flag EINVAL");
        check(sys_setns(pfd, CLONE_NEWUTS) == 0,
              "pidfd setns UTS ok");
        close(pfd);
    }

    // ---- D: real UTS join — forked so main keeps root ns ----------
    pid_t j = fork();
    if (j == 0) {
        int cf = 0;
        int pp[2];
        pipe(pp);
        pid_t c = fork();
        if (c == 0) {
            sys_unshare(CLONE_NEWUTS);
            sethostname("nschild", 7);
            char b = 'x';
            write(pp[1], &b, 1);
            for (;;) pause();
        }
        close(pp[1]);
        char b = 0;
        if (read(pp[0], &b, 1) != 1) cf++;
        sprintf(p, "/proc/%d/ns/uts", (int)c);
        int fd = open(p, O_RDONLY);
        CCHK(fd >= 0, "uts joiner opens child nsfd");
        if (fd >= 0) {
            struct utsname u;
            uname(&u);
            CCHK(strcmp(u.nodename, "rustux") == 0,
                 "pre-join nodename is rustux");
            errno = 0;
            CCHK(sys_setns(fd, 0) == 0, "setns child utsfd ok");
            uname(&u);
            CCHK(strcmp(u.nodename, "nschild") == 0,
                 "post-join nodename is child's");
            close(fd);
        }
        if (c > 0) kill(c, SIGKILL);
        int st;
        if (c > 0) waitpid(c, &st, 0);
        _exit(cf);
    }
    {
        int st;
        waitpid(j, &st, 0);
        check(WIFEXITED(st) && WEXITSTATUS(st) == 0, "uts join child ok");
    }

    // ---- E: pid-ns join is children-only (pidfd route) ------------
    // J2 forks A; A unshares NEWPID and forks GC — GC lands in the
    // fresh ns N as vpid 1. J2 setns(pidfd-of-GC, CLONE_NEWPID) moves
    // only its pidcni; the next fork G joins N as vpid 2. Proof:
    // G's /proc/self/ns/pid link equals GC's, GC sees /proc/2, and
    // J2's own ns/pid link now names N too — upstream's link shows
    // pid_ns_for_children, which is exactly what moved.
    j = fork();
    if (j == 0) {
        int cf = 0;
        int gp[2], lgc[2], lg[2], yp[2];
        pipe(gp); pipe(lgc); pipe(lg); pipe(yp);
        pid_t a = fork();
        if (a == 0) {
            sys_unshare(CLONE_NEWPID); // arms A's children-ns
            pid_t gc = fork();         // GC -> fresh ns N, vpid 1
            if (gc == 0) {
                // GC: publish own ns/pid link on lgc, then watch
                // for the joined child appearing as vpid 2. Keeps
                // only its two write ends — every other descriptor
                // is closed so a missed write still EOFs the
                // parent's reads instead of hanging the gate.
                close(gp[0]); close(gp[1]);
                close(lgc[0]); close(lg[0]); close(lg[1]);
                close(yp[0]);
                char gl[160];
                memset(gl, 0, sizeof gl);
                int n = readlink("/proc/self/ns/pid", gl,
                                 sizeof gl - 1);
                if (n > 0) write(lgc[1], gl, n);
                close(lgc[1]);
                char flag = 'N';
                for (int i = 0; i < 300; i++) {
                    int f = open("/proc/2/comm", O_RDONLY);
                    if (f >= 0) {
                        close(f);
                        flag = 'Y';
                        break;
                    }
                    usleep(10000);
                }
                write(yp[1], &flag, 1);
                close(yp[1]);
                for (;;) pause();
            }
            // A: hand GC's pid to J2 on gp, then hold the group
            // open — closing every pipe end but gp[1] first so no
            // stray writer can keep a read end from ever EOFing.
            close(gp[0]); close(lgc[0]); close(lgc[1]);
            close(lg[0]); close(lg[1]); close(yp[0]); close(yp[1]);
            char pb[16];
            int pl = snprintf(pb, sizeof pb, "%d", (int)gc);
            write(gp[1], pb, pl);
            for (;;) pause();
        }
        // J2 keeps all four read ends plus lg[1] — G needs it to
        // publish its link after the setns. The other write ends
        // close now; lg[1] closes once G exists.
        close(gp[1]); close(lgc[1]); close(yp[1]);
        char pb[16];
        memset(pb, 0, sizeof pb);
        int pl = read(gp[0], pb, sizeof pb - 1);
        CCHK(pl > 0, "gc pid reported");
        pid_t gc = pl > 0 ? atoi(pb) : -1;
        long pfd2 = gc > 0 ? pfd_open(gc) : -1;
        CCHK(pfd2 >= 0, "pidfd_open gc");
        // J2's own membership (pidni) is untouched by the
        // children-ns move — but /proc/self/ns/pid displays
        // pid_ns_for_children upstream, so the link now names N,
        // the same slot GC published. Open the ROOT pid nsfd
        // first (pidcni still 0) for H's ancestor-denial probe.
        int rpidfd = open("/proc/self/ns/pid", O_RDONLY);
        CCHK(rpidfd >= 0, "root pid nsfd opens");
        if (pfd2 >= 0) {
            errno = 0;
            CCHK(sys_setns(pfd2, CLONE_NEWPID) == 0,
                 "setns pidfd NEWPID ok");
            close(pfd2);
        }
        readlink0("/proc/self/ns/pid", lk, sizeof lk);
        char post_ino[160];
        strcpy(post_ino, lk);
        // The next child joins N — it inherits lg[1] from J2's
        // still-open copy, publishes its link, and exits.
        pid_t g = fork();
        if (g == 0) {
            char gl[160];
            memset(gl, 0, sizeof gl);
            int n = readlink("/proc/self/ns/pid", gl,
                             sizeof gl - 1);
            if (n > 0) write(lg[1], gl, n);
            // Hold the slot live — GC polls /proc/2 on a 10ms
            // cadence; exiting immediately lets J2's waitpid reap
            // G before the next poll and the entry vanishes.
            usleep(400000);
            _exit(0);
        }
        close(lg[1]); // J2's copy — G holds its own until exit
        int st;
        waitpid(g, &st, 0);
        // One writer per pipe — no interleave: GC's link on lgc,
        // G's on lg.
        char l1[160], l2[160];
        memset(l1, 0, sizeof l1); memset(l2, 0, sizeof l2);
        int n1 = read(lgc[0], l1, sizeof l1 - 1);
        int n2 = read(lg[0], l2, sizeof l2 - 1);
        (void)n1; (void)n2;
        CCHK(n1 > 0 && n2 > 0 && strcmp(l1, l2) == 0,
             "child-of-setns pid link equals gc's (joined N)");
        CCHK(strcmp(post_ino, l1) == 0,
             "own pid ns link now names children-target N");
        CCHK(strncmp(l2, "pid:[", 5) == 0,
             "child link still pid:[ino] form");
        char flag = '?';
        if (read(yp[0], &flag, 1) != 1) flag = '?';
        CCHK(flag == 'Y', "gc sees joined child as /proc/2");
        // pidns_is_ancestor: H inherits J2's children-target N —
        // setns into the ROOT pid ns (the rpidfd pinned pre-setns)
        // must EINVAL: N's ancestor is off-limits upstream too.
        pid_t h = fork();
        if (h == 0) {
            int hc = 0;
            if (rpidfd >= 0) {
                errno = 0;
                if (sys_setns(rpidfd, CLONE_NEWPID) == 0
                    || errno != EINVAL) {
                    hc++;
                }
            }
            _exit(hc);
        }
        if (h > 0) {
            int hst;
            waitpid(h, &hst, 0);
            CCHK(WIFEXITED(hst) && WEXITSTATUS(hst) == 0,
                 "ns member setns ancestor pid EINVAL");
        }
        if (rpidfd >= 0) close(rpidfd);
        if (a > 0) kill(a, SIGKILL);
        if (gc > 0) kill(gc, SIGKILL);
        int st2;
        if (a > 0) waitpid(a, &st2, 0);
        _exit(cf);
    }
    {
        int st;
        waitpid(j, &st, 0);
        check(WIFEXITED(st) && WEXITSTATUS(st) == 0,
              "pid-ns children-only child ok");
    }

    // ---- F: mntns_install refuses a threaded caller ---------------
    j = fork();
    if (j == 0) {
        int cf = 0;
        int mfd = open("/proc/self/ns/mnt", O_RDONLY);
        CCHK(mfd >= 0, "mnt child opens mnt nsfd");
        static char stk[65536];
        spin_go = 0;
        pid_t th = -1;
        for (int i = 0; i < 100 && th < 0; i++) {
            th = clone(spin_thr, stk + sizeof stk,
                       CLONE_VM | CLONE_SIGHAND | CLONE_THREAD |
                       CHILD_SETTID | CHILD_CLEARTID, 0,
                       0, 0, &spin_ctid);
            if (th < 0 && errno != EAGAIN && errno != ENOMEM) break;
            if (th < 0) usleep(10000);
        }
        CCHK(th > 0, "mnt child thread clone");
        if (mfd >= 0) {
            errno = 0;
            CCHK(sys_setns(mfd, 0) == -1 && errno == EINVAL,
                 "setns mnt while threaded EINVAL");
            close(mfd);
        }
        spin_go = 1;
        usleep(20000); // let the thread observe the flag and exit
        _exit(cf);
    }
    {
        int st;
        waitpid(j, &st, 0);
        check(WIFEXITED(st) && WEXITSTATUS(st) == 0,
              "mnt threaded-refusal child ok");
    }

    // ---- listns(470) -------------------------------------------
    {
        struct __attribute__((packed)) {
            uint32_t size, spare;
            uint64_t ns_id;
            uint32_t ns_type, spare2;
            uint64_t user_ns_id;
        } req;
        // Sized for the worst-case listns enumeration (7 kinds x
        // MAX_TASKS slots) — see the covers-all-kinds probe below.
        static uint64_t ids[1600];
        memset(&req, 0, sizeof req);
        req.size = 32;
        errno = 0;
        check(syscall(470, &req, ids, 8, 1) < 0 && errno == EINVAL,
              "listns flags EINVAL");
        req.spare = 1;
        errno = 0;
        check(syscall(470, &req, ids, 8, 0) < 0 && errno == EINVAL,
              "listns spare EINVAL");
        req.spare = 0;
        req.size = 24;
        errno = 0;
        check(syscall(470, &req, ids, 8, 0) < 0 && errno == EINVAL,
              "listns short size EINVAL");
        req.size = 32;
        req.spare2 = 1;
        errno = 0;
        check(syscall(470, &req, ids, 8, 0) < 0 && errno == EINVAL,
              "listns spare2 EINVAL");
        req.spare2 = 0;
        // all types, init userns visible: every boot slot lists.
        // The buffer must cover the worst case — 7 kinds x MAX_TASKS
        // slots — or kind-major ordering starves the last kinds
        // under concurrent suite load.
        long n = syscall(470, &req, ids, 1600, 0);
        check(n >= 6, "listns all returns boot slots");
        int kinds[7] = {0};
        uint64_t prev = 0;
        int sorted = 1;
        for (long i = 0; i < n; i++) {
            int k = (int)(ids[i] >> 32);
            if (k < 0 || k > 6 || ids[i] <= prev) sorted = 0;
            prev = ids[i];
            if (k >= 0 && k <= 6) kinds[k]++;
        }
        check(sorted, "listns ids sorted unique kinds");
        check(kinds[0] && kinds[1] && kinds[2] && kinds[3] && kinds[4]
              && kinds[5] && kinds[6],
              "listns covers all seven kinds");
        // ns_type filter: MNT only (1<<17), PID only (1<<29)
        req.ns_type = 1u << 17;
        n = syscall(470, &req, ids, 64, 0);
        check(n > 0, "listns MNT filter nonempty");
        for (long i = 0; i < n; i++)
            check((ids[i] >> 32) == 3, "listns MNT kind only");
        req.ns_type = 1u << 29;
        n = syscall(470, &req, ids, 64, 0);
        check(n > 0, "listns PID filter nonempty");
        for (long i = 0; i < n; i++)
            check((ids[i] >> 32) == 4, "listns PID kind only");
        req.ns_type = 0;
        // user_ns_id: 0 and LISTNS_CURRENT_USER(-1) list all;
        // any other value names a userns that cannot exist.
        req.user_ns_id = 1;
        check(syscall(470, &req, ids, 64, 0) == 0,
              "listns foreign userns empty");
        req.user_ns_id = ~0ULL;
        n = syscall(470, &req, ids, 64, 0);
        check(n >= 6, "listns current user lists");
        req.user_ns_id = 0;
        // nr=0 answers 0 after validation
        check(syscall(470, &req, ids, 0, 0) == 0,
              "listns nr=0");
        // pagination: nr=1 walks the whole set strictly upward
        req.ns_id = 0;
        uint64_t last = 0;
        int pages = 0;
        for (;;) {
            long c = syscall(470, &req, ids, 1, 0);
            if (c <= 0) break;
            check(c == 1, "listns page count sane");
            check(ids[0] > last, "listns pagination increases");
            last = ids[0];
            req.ns_id = ids[0];
            if (++pages > 300) {
                check(0, "listns pagination terminates");
                break;
            }
        }
        check(pages >= 5, "listns paginated all slots");
    }

    unlink("/t_ns_reg");
    printf("nstest: %d failures\n", fails);
    return fails;
}
