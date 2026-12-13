// cgtest — cgroups v2 (unified hierarchy) checks, run-614.
// Covers: cgroup2 mount (EBUSY/ENODEV), statfs magic, /proc/self/cgroup
// + /proc/cgroups, root interface files, the cgroup namespace
// (unshare/clone/setns/listns/NS_GET_NSTYPE), mkdir/rmdir rules,
// subtree_control enable/disable (+pids, unknown EINVAL,
// unavailable ENOENT, populated EBUSY, child-enabled EBUSY),
// cgroup.procs/threads migration, pids.max enforcement (fork EAGAIN
// + pids.events), cgroup.type/max.depth/max.descendants/freeze,
// stat shapes, open-mode errors, and ns-relative visibility.
// Runs as uid 0; unshares NEWNS first so the mount is contained.
// Exit = failures.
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
#include <sys/mount.h>
#include <sys/vfs.h>
#include <stdint.h>

static int fails;
static void check(int ok, const char *what) {
    if (!ok) {
        printf("FAIL: %s\n", what);
        fails++;
    }
}
#define CCHK(c, w) do { if (!(c)) { printf("FAIL(child): %s\n", w); cf++; } } while (0)

static long sys_unshare(long fl) { return syscall(272, fl); }
static long sys_setns(long fd, long fl) { return syscall(308, fd, fl); }

#define CLONE_NEWNS      0x00020000
#define CLONE_NEWCGROUP  0x02000000
#define NS_GET_NSTYPE    0xb701

#define CG "/sys/fs/cgroup"

struct dent64 { uint64_t ino; int64_t off; uint16_t reclen; uint8_t type; char name[]; };

// Does getdents64 on `path` yield every name in `want`?
static int dir_has_all(const char *path, const char **want, int nw) {
    int fd = open(path, O_RDONLY | O_DIRECTORY);
    if (fd < 0) return 0;
    char buf[4096];
    int seen[16] = {0};
    for (;;) {
        long n = syscall(SYS_getdents64, fd, buf, sizeof buf);
        if (n <= 0) break;
        for (long o = 0; o < n;) {
            struct dent64 *d = (void *)(buf + o);
            for (int i = 0; i < nw && i < 16; i++)
                if (!seen[i] && !strcmp(d->name, want[i])) seen[i] = 1;
            o += d->reclen;
        }
    }
    close(fd);
    for (int i = 0; i < nw && i < 16; i++) if (!seen[i]) return 0;
    return 1;
}

static int dir_has(const char *path, const char *name) {
    const char *w[1] = { name };
    return dir_has_all(path, w, 1);
}

// Read a whole (small) file into buf, NUL-terminated. Returns bytes
// read, or -1 with errno set.
static long read_str(const char *path, char *buf, size_t n) {
    int fd = open(path, O_RDONLY);
    if (fd < 0) return -1;
    long r = read(fd, buf, n - 1);
    close(fd);
    if (r < 0) return -1;
    buf[r] = 0;
    return r;
}

static int eq_file(const char *path, const char *want) {
    char buf[1024];
    if (read_str(path, buf, sizeof buf) < 0) return 0;
    return strcmp(buf, want) == 0;
}

static int has_file(const char *path, const char *needle) {
    char buf[2048];
    if (read_str(path, buf, sizeof buf) < 0) return 0;
    return strstr(buf, needle) != NULL;
}

// Write `data` to `path` (O_WRONLY, no create). Returns 0, or the
// errno the write/open answered.
static int write_file_errno(const char *path, const char *data) {
    int fd = open(path, O_WRONLY);
    if (fd < 0) return errno;
    ssize_t w = write(fd, data, strlen(data));
    int e = (w < 0) ? errno : 0;
    close(fd);
    return e;
}

static int write_file_ok(const char *path, const char *data) {
    return write_file_errno(path, data) == 0;
}

// Child body for the clone(CLONE_NEWCGROUP) probe: report the new
// namespace's readlink through the pipe.
static int clone_cg_child(void *arg) {
    int wfd = *(int *)arg;
    char lk[64];
    memset(lk, 0, sizeof lk);
    ssize_t n = readlink("/proc/self/ns/cgroup", lk, sizeof lk - 1);
    if (n > 0) {
        (void)write(wfd, lk, (size_t)n);
    }
    return 0;
}

int main(void) {
    char buf[2048], pidstr[32], p[256];
    pid_t me = getpid();
    snprintf(pidstr, sizeof pidstr, "%d", (int)me);

    // ---- A: private mount ns + cgroup2 mount ----------------------
    check(sys_unshare(CLONE_NEWNS) == 0, "unshare NEWNS");
    mkdir("/sys", 0755);
    mkdir("/sys/fs", 0755);
    mkdir("/sys/fs/cgroup", 0755);
    check(mount("cgroup2", CG, "cgroup2", 0, NULL) == 0, "mount cgroup2");
    errno = 0;
    check(mount("cgroup2", CG, "cgroup2", 0, NULL) < 0 && errno == EBUSY,
          "second mount EBUSY");
    errno = 0;
    check(mount("x", CG, "cgroup3", 0, NULL) < 0 && errno == ENODEV,
          "bad fstype ENODEV");
    {
        struct statfs st;
        check(statfs(CG, &st) == 0 && st.f_type == 0x63677270,
              "statfs cgroup2 magic 0x63677270");
    }

    // ---- B: /proc views -------------------------------------------
    check(eq_file("/proc/self/cgroup", "0::/\n"), "proc self cgroup root");
    check(has_file("/proc/cgroups", "pids\t0\t")
          && has_file("/proc/cgroups", "\t1\n")
          && has_file("/proc/cgroups", "cpu\t0\t"),
          "proc cgroups pids enabled 1, cpu 0");
    check(eq_file(CG "/cgroup.controllers", "pids\n"), "root controllers pids");
    check(read_str(CG "/cgroup.subtree_control", buf, sizeof buf) == 0,
          "root subtree_control empty");
    check(has_file(CG "/cgroup.procs", pidstr), "root procs lists self");
    check(eq_file(CG "/cgroup.events", "populated 1\nfrozen 0\n"),
          "root events populated 1");
    check(has_file(CG "/cgroup.stat", "nr_descendants 0\n"),
          "root stat nr_descendants 0");
    errno = 0;
    check(open(CG "/pids.max", O_RDONLY) < 0 && errno == ENOENT,
          "root pids.max ENOENT");
    errno = 0;
    check(open(CG "/pids.current", O_RDONLY) < 0 && errno == ENOENT,
          "root pids.current ENOENT");
    {
        const char *core[] = { "cgroup.controllers", "cgroup.subtree_control",
            "cgroup.procs", "cgroup.threads", "cgroup.events", "cgroup.stat",
            "cgroup.type", "cgroup.max.depth", "cgroup.max.descendants",
            "cgroup.freeze" };
        check(dir_has_all(CG, core, 10), "root getdents core files");
        check(!dir_has(CG, "pids.max"), "root getdents hides pids.max");
    }
    // stat shapes: dirs 0555, files per-mode, size 0 (kernfs).
    {
        struct stat sb;
        check(stat(CG, &sb) == 0 && S_ISDIR(sb.st_mode)
              && (sb.st_mode & 0777) == 0555, "stat cg root dir 0555");
        check(stat(CG "/cgroup.procs", &sb) == 0 && S_ISREG(sb.st_mode)
              && (sb.st_mode & 0777) == 0644 && sb.st_size == 0,
              "stat cgroup.procs 0644 size 0");
        check(stat(CG "/cgroup.controllers", &sb) == 0 && S_ISREG(sb.st_mode)
              && (sb.st_mode & 0777) == 0444, "stat controllers 0444");
    }
    // open-mode errors.
    errno = 0;
    check(open(CG "/cgroup.controllers", O_WRONLY) < 0 && errno == EACCES,
          "open 0444 file O_WRONLY EACCES");
    errno = 0;
    check(open(CG, O_WRONLY) < 0 && errno == EISDIR,
          "open cg dir O_WRONLY EISDIR");
    errno = 0;
    check(open(CG "/cgroup.procs", O_RDONLY | O_CREAT | O_EXCL, 0) < 0
          && errno == EEXIST, "open existing O_CREAT|O_EXCL EEXIST");
    {
        int fd = open(CG "/cgroup.procs", O_RDONLY);
        check(fd >= 0, "open procs ro");
        if (fd >= 0) {
            errno = 0;
            check(write(fd, "1", 1) < 0 && errno == EBADF,
                  "write O_RDONLY fd EBADF");
            close(fd);
        }
    }

    // ---- C: cgroup namespace ops (still in root) -------------------
    check(sys_unshare(CLONE_NEWCGROUP) == 0, "unshare NEWCGROUP");
    {
        char lk[64];
        memset(lk, 0, sizeof lk);
        check(readlink("/proc/self/ns/cgroup", lk, sizeof lk - 1) > 0
              && strncmp(lk, "cgroup:[", 8) == 0,
              "ns/cgroup readlink cgroup:[...]");
        snprintf(p, sizeof p, "/proc/self/ns/cgroup");
        int fd = open(p, O_RDONLY);
        check(fd >= 0, "open ns/cgroup fd");
        if (fd >= 0) {
            unsigned int nt = 0;
            check(ioctl(fd, NS_GET_NSTYPE, &nt) == 0
                  && nt == CLONE_NEWCGROUP,
                  "NS_GET_NSTYPE reports CLONE_NEWCGROUP");
            check(sys_setns(fd, 0) == 0, "setns own cgroup ns");
            check(sys_setns(fd, CLONE_NEWCGROUP) == 0,
                  "setns own cgroup ns explicit type");
            errno = 0;
            check(sys_setns(-1, 0) < 0 && errno == EBADF, "setns bad fd EBADF");
            int nfd = open("/proc/self/cgroup", O_RDONLY);
            check(nfd >= 0, "open proc cgroup for setns EINVAL probe");
            if (nfd >= 0) {
                errno = 0;
                check(sys_setns(nfd, 0) < 0 && errno == EINVAL,
                      "setns non-ns fd EINVAL");
                close(nfd);
            }
            close(fd);
        }
    }
    // listns(470) filtered to CGROUP (1<<25): only kind 6, nonempty.
    {
        struct __attribute__((packed)) {
            uint32_t size, spare;
            uint64_t ns_id;
            uint32_t ns_type, spare2;
            uint64_t user_ns_id;
        } req;
        static uint64_t ids[64];
        memset(&req, 0, sizeof req);
        req.size = 32;
        req.ns_type = 1u << 25;
        long n = syscall(470, &req, ids, 64, 0);
        check(n > 0, "listns CGROUP filter nonempty");
        int all5 = 1;
        for (long i = 0; i < n; i++)
            if ((ids[i] >> 32) != 6) all5 = 0;
        check(all5, "listns CGROUP kind only");
    }
    // clone(CLONE_NEWCGROUP): the child lands in a different ns.
    {
        int pfd[2];
        check(pipe(pfd) == 0, "clone probe pipe");
        static char cstack[64 * 1024];
        char mine[64], child[64];
        memset(mine, 0, sizeof mine);
        memset(child, 0, sizeof child);
        ssize_t mn = readlink("/proc/self/ns/cgroup", mine, sizeof mine - 1);
        if (mn > 0) mine[mn] = 0;
        pid_t c = clone(clone_cg_child, cstack + sizeof cstack,
                        CLONE_NEWCGROUP | SIGCHLD, &pfd[1]);
        check(c > 0, "clone NEWCGROUP");
        if (c > 0) {
            close(pfd[1]);
            ssize_t n = read(pfd[0], child, sizeof child - 1);
            if (n > 0) child[n] = 0;
            close(pfd[0]);
            int st;
            waitpid(c, &st, 0);
            check(n > 0 && strcmp(mine, child) != 0,
                  "clone NEWCGROUP child ns differs");
        } else {
            close(pfd[0]);
            close(pfd[1]);
        }
    }

    // ---- D: g1 lifecycle -------------------------------------------
    check(mkdir(CG "/g1", 0555) == 0, "mkdir g1");
    errno = 0;
    check(mkdir(CG "/g1", 0555) < 0 && errno == EEXIST, "mkdir g1 again EEXIST");
    errno = 0;
    check(mkdir(CG "/cgroup.procs", 0555) < 0 && errno == EEXIST,
          "mkdir interface-file name EEXIST");
    {
        char longname[40];
        memset(longname, 'x', sizeof longname - 1);
        longname[sizeof longname - 1] = 0;
        snprintf(p, sizeof p, CG "/%s", longname);
        errno = 0;
        check(mkdir(p, 0555) < 0 && errno == ENAMETOOLONG,
              "mkdir 39-char name ENAMETOOLONG");
    }
    check(read_str(CG "/g1/cgroup.controllers", buf, sizeof buf) == 0,
          "g1 controllers empty before enable");
    errno = 0;
    check(open(CG "/g1/pids.max", O_RDONLY) < 0 && errno == ENOENT,
          "g1 pids.max ENOENT before enable");
    check(write_file_ok(CG "/cgroup.subtree_control", "+pids"),
          "enable +pids on root subtree");
    check(eq_file(CG "/g1/cgroup.controllers", "pids\n"),
          "g1 controllers pids after enable");
    check(eq_file(CG "/g1/pids.max", "max\n"), "g1 pids.max max");
    check(eq_file(CG "/g1/pids.current", "0\n"), "g1 pids.current 0");
    check(write_file_errno(CG "/cgroup.subtree_control", "+nosuch") == EINVAL,
          "+nosuch EINVAL");
    check(write_file_errno(CG "/cgroup.subtree_control", "+cpu") == ENOENT,
          "+cpu ENOENT");
    check(write_file_ok(CG "/cgroup.subtree_control", "+pids"),
          "+pids again idempotent");
    {
        const char *pf[] = { "pids.max", "pids.current", "pids.events" };
        check(dir_has_all(CG "/g1", pf, 3), "g1 getdents pids files");
    }
    check(write_file_errno(CG "/g1/cgroup.procs", "999999") == ESRCH,
          "procs write unknown pid ESRCH");
    check(write_file_errno(CG "/g1/cgroup.procs", "abc") == EINVAL,
          "procs write garbage EINVAL");

    // ---- E: move self to g1 ----------------------------------------
    check(write_file_ok(CG "/g1/cgroup.procs", pidstr), "move self to g1");
    check(eq_file("/proc/self/cgroup", "0::/g1\n"), "proc self cgroup /g1");
    check(eq_file(CG "/g1/pids.current", "1\n"), "g1 pids.current 1");
    check(has_file(CG "/g1/cgroup.threads", pidstr), "g1 threads lists self");
    check(write_file_ok(CG "/g1/cgroup.threads", pidstr),
          "move self via threads");
    check(eq_file(CG "/g1/cgroup.type", "domain\n"), "g1 type domain");
    check(eq_file(CG "/g1/cgroup.max.depth", "max\n"), "g1 max.depth max");
    check(eq_file(CG "/g1/cgroup.max.descendants", "max\n"),
          "g1 max.descendants max");
    check(eq_file(CG "/g1/cgroup.freeze", "0\n"), "g1 freeze 0");
    check(write_file_errno(CG "/g1/cgroup.freeze", "1") == EOPNOTSUPP,
          "freeze 1 EOPNOTSUPP");
    check(write_file_ok(CG "/g1/cgroup.freeze", "0"), "freeze 0 ok");

    // ---- F: pids.max enforcement ------------------------------------
    check(write_file_errno(CG "/g1/pids.max", "abc") == EINVAL,
          "pids.max abc EINVAL");
    check(write_file_errno(CG "/g1/pids.max", "-1") == EINVAL,
          "pids.max -1 EINVAL");
    check(write_file_ok(CG "/g1/pids.max", "1"), "pids.max 1");
    errno = 0;
    {
        pid_t f = fork();
        if (f == 0) _exit(0); // child must not run check()
        check(f < 0 && errno == EAGAIN, "fork at pids.max EAGAIN");
        if (f > 0) { int st; waitpid(f, &st, 0); }
    }
    check(eq_file(CG "/g1/pids.events", "max 1\n"), "pids.events max 1");
    check(write_file_ok(CG "/g1/pids.max", "max"), "pids.max max restores");
    {
        pid_t f = fork();
        if (f == 0) _exit(0);
        check(f >= 0, "fork after max restore");
        if (f > 0) { int st; waitpid(f, &st, 0); }
    }

    // ---- G: ns-relative visibility (parent in g1) -------------------
    {
        int pfd[2];
        check(pipe(pfd) == 0, "visibility pipe");
        pid_t c = fork();
        check(c >= 0, "visibility fork");
        if (c == 0) {
            int cf = 0;
            CCHK(sys_unshare(CLONE_NEWCGROUP) == 0, "child unshare NEWCGROUP");
            CCHK(read_str("/proc/self/cgroup", buf, sizeof buf) >= 0
                 && strcmp(buf, "0::/\n") == 0,
                 "child self cgroup relative root");
            (void)write(pfd[1], buf, strlen(buf));
            close(pfd[1]);
            close(pfd[0]);
            sleep(1);
            _exit(cf);
        }
        close(pfd[1]);
        long n = read(pfd[0], buf, sizeof buf - 1);
        close(pfd[0]);
        if (n > 0) buf[n] = 0; else buf[0] = 0;
        check(n > 0 && strcmp(buf, "0::/\n") == 0,
              "child sees self cgroup as root");
        snprintf(p, sizeof p, "/proc/%d/cgroup", (int)c);
        check(eq_file(p, "0::/g1\n"), "parent sees child cgroup /g1");
        int st;
        waitpid(c, &st, 0);
        check(WIFEXITED(st) && WEXITSTATUS(st) == 0, "visibility child ok");
    }

    // ---- H: EBUSY rules ---------------------------------------------
    check(write_file_errno(CG "/g1/cgroup.subtree_control", "+pids") == EBUSY,
          "+pids on populated g1 EBUSY");
    check(write_file_ok(CG "/cgroup.procs", pidstr), "move self to root");
    check(eq_file("/proc/self/cgroup", "0::/\n"), "proc self cgroup root again");
    check(write_file_ok(CG "/g1/cgroup.subtree_control", "+pids"),
          "+pids on empty g1 ok");
    check(write_file_errno(CG "/g1/cgroup.procs", pidstr) == EBUSY,
          "move into distributing g1 EBUSY");
    check(write_file_errno(CG "/cgroup.subtree_control", "-pids") == EBUSY,
          "-pids on root while g1 distributes EBUSY");
    check(write_file_ok(CG "/g1/cgroup.subtree_control", "-pids"),
          "-pids on g1 ok");
    check(write_file_ok(CG "/g1/cgroup.subtree_control", "+pids"),
          "+pids on g1 re-enable");

    // ---- I: nested g2 + rmdir rules ---------------------------------
    check(mkdir(CG "/g1/g2", 0555) == 0, "mkdir g1/g2");
    check(write_file_ok(CG "/g1/g2/cgroup.procs", pidstr), "move self to g2");
    check(eq_file("/proc/self/cgroup", "0::/g1/g2\n"), "proc self cgroup /g1/g2");
    errno = 0;
    check(rmdir(CG "/g1") < 0 && errno == EBUSY, "rmdir g1 with child EBUSY");
    errno = 0;
    check(rmdir(CG "/g1/g2") < 0 && errno == EBUSY,
          "rmdir g2 with procs EBUSY");
    check(write_file_ok(CG "/cgroup.procs", pidstr), "move self to root (2)");
    check(write_file_ok(CG "/g1/g2/cgroup.subtree_control", "+pids"),
          "+pids on empty g2 ok");
    check(write_file_errno(CG "/g1/cgroup.subtree_control", "-pids") == EBUSY,
          "-pids on g1 while g2 distributes EBUSY");
    check(write_file_ok(CG "/g1/g2/cgroup.subtree_control", "-pids"),
          "-pids on g2 ok");
    check(write_file_ok(CG "/g1/cgroup.subtree_control", "-pids"),
          "-pids on g1 ok after g2 disabled");
    check(rmdir(CG "/g1/g2") == 0, "rmdir g2");
    check(rmdir(CG "/g1") == 0, "rmdir g1");
    errno = 0;
    check(rmdir(CG) < 0 && errno == EBUSY, "rmdir mount root EBUSY");

    // ---- J: cleanup --------------------------------------------------
    check(umount(CG) == 0, "umount cgroup2");

    if (fails) printf("cgtest: %d FAILURES\n", fails);
    else printf("cgtest: all ok\n");
    return fails;
}
