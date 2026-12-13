// mntnstest — mount namespace (CLONE_NEWNS) proof.
//  1. root-ns sibling never sees parent's post-unshare mounts
//  2. fork child shares the parent's ns (sees its mounts)
//  3. unshare copies the tree: child umount doesn't affect parent,
//     child mounts are invisible to the parent
#define _GNU_SOURCE
#include <stdio.h>
#include <string.h>
#include <errno.h>
#include <unistd.h>
#include <fcntl.h>
#include <sys/wait.h>
#include <sys/stat.h>
#include <sys/statfs.h>
#include <sys/syscall.h>

static int fails = 0;
#define check(c) do { if (!(c)) { \
    printf("FAIL: %s:%d: %s\n", __FILE__, __LINE__, #c); fails++; } \
} while (0)

#define CLONE_NEWNS 0x00020000
#define RAMFS_MAGIC  0x858458f6L
#define PROC_MAGIC   0x9fa0L
#define TMPFS_MAGIC  0x1021994L
static int xunshare(int f) { return syscall(272, f); }
static long xmount(const char *s, const char *t, const char *fs, long fl) {
    return syscall(165, s, t, fs, fl, 0);
}
static long xumount(const char *t) { return syscall(166, t, 0); }
static int xmkdir(const char *p) { return syscall(83, p, 0777); }
static long xpivot(const char *nr, const char *po) { return syscall(155, nr, po); }
static long xchroot(const char *p) { return syscall(161, p); }
static long xsetns(int fd, int t) { return syscall(308, fd, t); }
static long xreadlink(const char *p, char *b, unsigned long n) {
    return syscall(89, p, b, n);  // x86_64 readlink is 89 (85 is creat;
                                  // 85 is readlink only on i386)
}

// probe: does /proc/mounts mention the path?
static int mvisible(const char *path) {
    FILE *f = fopen("/proc/mounts", "r");
    if (!f) return -1;
    char buf[2048];
    int hit = 0;
    while (fgets(buf, sizeof(buf), f)) {
        if (strstr(buf, path)) { hit = 1; break; }
    }
    fclose(f);
    return hit;
}

static int waitkid(pid_t p) {
    int st;
    if (waitpid(p, &st, 0) < 0) return -1;
    return st;
}

// substring search over /proc/self/mountinfo
static int mi_self_contains(const char *needle) {
    FILE *f = fopen("/proc/self/mountinfo", "r");
    if (!f) return 0;
    static char buf[8192];
    size_t n = fread(buf, 1, sizeof(buf) - 1, f);
    fclose(f);
    buf[n] = 0;
    return strstr(buf, needle) != NULL;
}

// substring search over /proc/<pid>/mountinfo (the TARGET's ns)
static int mi_pid_contains(pid_t pid, const char *needle) {
    char path[64];
    snprintf(path, sizeof(path), "/proc/%d/mountinfo", pid);
    FILE *f = fopen(path, "r");
    if (!f) return 0;
    static char buf[8192];
    size_t n = fread(buf, 1, sizeof(buf) - 1, f);
    fclose(f);
    buf[n] = 0;
    return strstr(buf, needle) != NULL;
}

int main(void) {
    // sanity: proc mounts readable in boot ns
    check(mvisible("proc") == 1);

    // child A forked BEFORE the unshare — stays in the root ns
    pid_t pa = fork();
    if (pa == 0) {
        // wait for parent to mount, then check visibility in root ns
        for (int i = 0; i < 200; i++) usleep(5000);
        _exit(mvisible("mntns_p") == 1 ? 10 : 0);
    }
    usleep(20000);

    // parent enters a fresh mount namespace
    check(xunshare(CLONE_NEWNS) == 0);
    xmkdir("/mntns_p");
    check(xmount("tmpfs", "/mntns_p", "tmpfs", 0) == 0);
    check(mvisible("mntns_p") == 1);

    // proof 1: root-ns child A must NOT see the parent's mount
    check(waitkid(pa) == 0);
    printf("mntnstest: root-ns isolation proof — sibling blind to parent mounts\n");

    // proof 2: fork shares — child B sees the mount
    pid_t pb = fork();
    if (pb == 0) {
        _exit(mvisible("mntns_p") == 1 ? 0 : 11);
    }
    check(waitkid(pb) == 0);
    printf("mntnstest: fork-share proof — child sees parent mount\n");

    // proof 3: unshare copies the tree — child C unshares, sees the
    // copy, umounts it; parent unaffected. Child's own new mount
    // invisible to parent.
    pid_t pc = fork();
    if (pc == 0) {
        if (xunshare(CLONE_NEWNS) != 0) _exit(12);
        if (mvisible("mntns_p") != 1) _exit(13);   // copy visible
        if (xumount("/mntns_p") != 0) _exit(14);   // umount the copy
        if (mvisible("mntns_p") == 1) _exit(15);   // gone in child
        xmkdir("/mntns_c");
        if (xmount("tmpfs", "/mntns_c", "tmpfs", 0) != 0) _exit(16);
        _exit(0);
    }
    check(waitkid(pc) == 0);
    check(mvisible("mntns_p") == 1);   // parent's copy survives
    check(mvisible("mntns_c") == 0);   // child's mount invisible here
    printf("mntnstest: copy-independence proof — umount/mount confined\n");

    xumount("/mntns_p");

    // proof 4: mnttab_release reclaims MOUNTS slots + prevents stale-slot
    // mount inheritance across 24 namespace churn cycles (24 * 4 = 96 > 64).
    int churn_bad = 0;
    for (int iter = 0; iter < 24; iter++) {
        pid_t pk = fork();
        if (pk == 0) {
            if (xunshare(CLONE_NEWNS) != 0) _exit(20);
            if (mvisible("mntns_leak") == 1) _exit(21); // stale mount leaked!
            xmkdir("/mntns_leak");
            if (xmount("tmpfs", "/mntns_leak", "tmpfs", 0) != 0) _exit(22);
            _exit(0);
        }
        int kst = waitkid(pk);
        if (kst < 0 || !WIFEXITED(kst) || WEXITSTATUS(kst) != 0) {
            churn_bad++;
            break;
        }
    }
    rmdir("/mntns_leak");
    rmdir("/mntns_c");
    rmdir("/mntns_p");
    check(churn_bad == 0);

    // proof 5: pivot_root inside a fresh mount ns (run-606) — the
    // whole old tree moves under put_old-rel, new_root's subtree
    // loses its prefix, cwd migrates with the tree; the parent ns
    // is untouched. Oracle: host Linux unshare -rm (cwd /tmp/pv ->
    // /old/tmp/pv, / is tmpfs, /old/proc is proc).
    {
        pid_t pd = fork();
        if (pd == 0) {
            char cwd[128];
            struct statfs sf;
            if (xunshare(CLONE_NEWNS) != 0) _exit(30);
            xmkdir("/mntpv");
            if (xmount("tmpfs", "/mntpv", "tmpfs", 0) != 0) _exit(31);
            xmkdir("/mntpv/old");
            xmkdir("/mntcwd");
            if (chdir("/mntcwd") != 0) _exit(32);
            if (xpivot("/mntpv", "/mntpv/old") != 0) _exit(33);
            // return put_old mkdir'd at its POST-pivot name, BEFORE
            // any path-based check on it: dirs live in the global
            // ramfs, not re-rooted — run-606 — so statfs("/old")
            // needs the post-pivot dir to exist first (on host Linux
            // /mntpv/old IS /old after the pivot).
            xmkdir("/old");
            xmkdir("/old/tp");
            // cwd was on the old root, outside new_root -> /old/...
            if (!getcwd(cwd, sizeof(cwd))
                || strcmp(cwd, "/old/mntcwd") != 0) _exit(34);
            if (chdir("/") != 0) _exit(35);
            if (!getcwd(cwd, sizeof(cwd))
                || strcmp(cwd, "/") != 0) _exit(36);
            if (!mi_self_contains(" 0:0 / / rw,relatime - tmpfs tmpfs rw"))
                _exit(37);  // tmpfs is root
            if (!mi_self_contains(" 0:0 / /old rw,relatime - rustux rustux rw"))
                _exit(38);  // old root under /old
            if (!mi_self_contains(" /old/proc ro,nosuid,nodev,noexec,relatime - proc proc ro"))
                _exit(39);  // proc moved under /old
            if (statfs("/", &sf) != 0 || sf.f_type != TMPFS_MAGIC)
                _exit(40);
            if (statfs("/old", &sf) != 0 || sf.f_type != RAMFS_MAGIC)
                _exit(41);
            if (statfs("/old/proc", &sf) != 0 || sf.f_type != PROC_MAGIC)
                _exit(42);
            // pivot back: /old and /old/tp were mkdir'd right after
            // the forward pivot (see above).
            if (xpivot("/old", "/old/tp") != 0) _exit(43);
            if (!mi_self_contains(" 0:0 / / rw,relatime - rustux rustux rw"))
                _exit(44);  // rustux back as root
            if (!mi_self_contains(" 0:0 / /tp rw,relatime - tmpfs tmpfs rw"))
                _exit(45);  // tmpfs under /tp
            if (!mi_self_contains(" /proc ro,nosuid,nodev,noexec,relatime - proc proc ro"))
                _exit(46);  // proc restored
            if (xumount("/tp") != 0) _exit(47);
            _exit(0);
        }
        check(waitkid(pd) == 0);
        check(mvisible("mntpv") == 0);
        check(mi_self_contains(" 0:0 / / rw,relatime - rustux rustux rw"));
        rmdir("/old/tp");
        rmdir("/old");
        rmdir("/mntpv/old");
        rmdir("/mntpv");
        rmdir("/mntcwd");
        printf("mntnstest: pivot-in-ns proof — tree re-prefix + cwd migrate, parent untouched\n");
    }

    // proof 6: /proc/<pid>/mountinfo shows the TARGET's namespace
    // (oracle: host Linux child row "… / /mntns_x … - tmpfs tmpfs",
    // absent from the parent's own mountinfo).
    {
        int pi[2];
        check(pipe(pi) == 0);
        pid_t pe = fork();
        if (pe == 0) {
            close(pi[0]);
            if (xunshare(CLONE_NEWNS) != 0) _exit(50);
            xmkdir("/mntmi");
            if (xmount("tmpfs", "/mntmi", "tmpfs", 0) != 0) _exit(51);
            (void)!write(pi[1], "R", 1);
            sleep(3);  // parent reads our /proc/<pid>/mountinfo meanwhile
            _exit(0);
        }
        close(pi[1]);
        char rb;
        check(read(pi[0], &rb, 1) == 1);
        check(mi_pid_contains(pe, "/mntmi"));
        check(mi_pid_contains(pe, " - tmpfs tmpfs rw"));
        check(!mi_self_contains("/mntmi"));
        check(waitkid(pe) == 0);
        close(pi[0]);
        rmdir("/mntmi");
        printf("mntnstest: mountinfo-per-ns proof — target ns visible, own ns clean\n");
    }

    // proof 7: chroot inside a fresh mount ns — the jail binds the
    // child's root, the parent's root is untouched, and
    // /proc/<pid>/root reports the jail (run-606: link used to
    // hardcode "/").
    {
        int pi[2];
        check(pipe(pi) == 0);
        pid_t pf = fork();
        if (pf == 0) {
            close(pi[0]);
            if (xunshare(CLONE_NEWNS) != 0) _exit(60);
            xmkdir("/mntch");
            if (xmount("tmpfs", "/mntch", "tmpfs", 0) != 0) _exit(61);
            if (xchroot("/mntch") != 0) _exit(62);
            int fd = open("/probe", O_CREAT | O_WRONLY, 0644);
            if (fd < 0) _exit(63);
            (void)!write(fd, "x", 1);
            close(fd);
            (void)!write(pi[1], "R", 1);
            sleep(3);
            _exit(0);
        }
        close(pi[1]);
        char rb;
        check(read(pi[0], &rb, 1) == 1);
        {
            char path[64], lb[64];
            snprintf(path, sizeof(path), "/proc/%d/root", pf);
            long n = xreadlink(path, lb, sizeof(lb) - 1);
            check(n == 6 && memcmp(lb, "/mntch", 6) == 0);
        }
        {
            char lb[64];
            long n = xreadlink("/proc/self/root", lb, sizeof(lb) - 1);
            check(n == 1 && lb[0] == '/');
        }
        check(open("/mntch/probe", O_RDONLY) >= 0);
        check(open("/probe", O_RDONLY) < 0 && errno == ENOENT);
        check(waitkid(pf) == 0);
        close(pi[0]);
        unlink("/mntch/probe");
        rmdir("/mntch");
        printf("mntnstest: chroot-in-ns proof — jail binds child, parent root untouched\n");
    }

    // proof 8: setns into a live child's mount ns — mountinfo
    // follows the join and follows the way back (mntns_install
    // resets fs root/cwd; the self-ns fd pins the way home).
    {
        int pg[2];
        check(pipe(pg) == 0);
        pid_t pk = fork();
        if (pk == 0) {
            close(pg[0]);
            if (xunshare(CLONE_NEWNS) != 0) _exit(70);
            xmkdir("/mntss");
            if (xmount("tmpfs", "/mntss", "tmpfs", 0) != 0) _exit(71);
            (void)!write(pg[1], "R", 1);
            sleep(3);
            _exit(0);
        }
        close(pg[1]);
        char rb;
        check(read(pg[0], &rb, 1) == 1);
        int selfns = open("/proc/self/ns/mnt", O_RDONLY);
        check(selfns >= 0);
        char path[64];
        snprintf(path, sizeof(path), "/proc/%d/ns/mnt", pk);
        int childns = open(path, O_RDONLY);
        check(childns >= 0);
        check(xsetns(childns, CLONE_NEWNS) == 0);
        check(mi_self_contains("/mntss"));
        check(xsetns(selfns, CLONE_NEWNS) == 0);
        check(!mi_self_contains("/mntss"));
        close(childns);
        close(selfns);
        check(waitkid(pk) == 0);
        close(pg[0]);
        rmdir("/mntss");
        printf("mntnstest: setns-mnt proof — mountinfo follows join and return\n");
    }

    printf("mntnstest: %d failures, done\n", fails);
    return fails;
}
