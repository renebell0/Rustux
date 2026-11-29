// mntnstest — mount namespace (CLONE_NEWNS) proof.
//  1. root-ns sibling never sees parent's post-unshare mounts
//  2. fork child shares the parent's ns (sees its mounts)
//  3. unshare copies the tree: child umount doesn't affect parent,
//     child mounts are invisible to the parent
#define _GNU_SOURCE
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <sys/wait.h>
#include <sys/syscall.h>

static int fails = 0;
#define check(c) do { if (!(c)) { \
    printf("FAIL: %s:%d: %s\n", __FILE__, __LINE__, #c); fails++; } \
} while (0)

#define CLONE_NEWNS 0x00020000
static int xunshare(int f) { return syscall(272, f); }
static long xmount(const char *s, const char *t, const char *fs, long fl) {
    return syscall(165, s, t, fs, fl, 0);
}
static long xumount(const char *t) { return syscall(166, t, 0); }
static int xmkdir(const char *p) { return syscall(83, p, 0777); }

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
    printf("mntnstest: %d failures, done\n", fails);
    return fails;
}
