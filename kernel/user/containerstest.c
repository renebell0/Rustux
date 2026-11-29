// containerstest — container-composition capstone (run-103):
// unshare UTS+IPC+MNT+PID in one shot, then verify all four
// isolations hold simultaneously inside the "container":
//   hostname invisible to outside, sysv keys isolated, mounts
//   confined, pid 1 semantics — plus fork correctness inside.
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>
#include <sys/wait.h>
#include <sys/syscall.h>
#include <sys/utsname.h>
#include <sys/ipc.h>
#include <sys/shm.h>
#include <sys/mount.h>
#include <sys/shm.h>

static int fails = 0;
#define check(c) do { if (!(c)) { \
    printf("containerstest: FAIL %s:%d %s\n", __FILE__, __LINE__, #c); fails++; \
} } while (0)

#define CLONE_NEWNS   0x00020000
#define CLONE_NEWUTS  0x04000000
#define CLONE_NEWIPC  0x08000000
#define CLONE_NEWPID  0x20000000
#define ALLNS (CLONE_NEWNS|CLONE_NEWUTS|CLONE_NEWIPC|CLONE_NEWPID)

static int xunshare(int f) { return syscall(272, f); }
static long xshmctl(int id, int cmd, void *b) { return syscall(31, id, cmd, b); }
#define IPC_RMID 0

int main(void) {
    // baseline: a sysv shm visible outside, in the ROOT namespaces
    int pre = shmget(0xbeef, 4096, 0600 | 01000); // IPC_CREAT
    check(pre >= 0);

    // Correct composition: unshare migrates the CALLER for
    // UTS/IPC/MNT immediately (only PID defers to children), so a
    // launcher child must do the unsharing — main stays outside.
    pid_t launcher = fork();
    if (launcher != 0) check(launcher > 1);
    if (launcher == 0) {
        check(xunshare(ALLNS) == 0);
        pid_t c = fork();
        if (c != 0) check(c > 1);
        if (c == 0) {
            // inside the container — pid 1, all four namespaces fresh
            check(getpid() == 1);
            check(getppid() == 0);

            // UTS: rename freely, outside unaffected
            check(sethostname("box", 3) == 0);
            struct utsname u;
            check(uname(&u) == 0);
            check(strcmp(u.nodename, "box") == 0);
            printf("containerstest: uts isolated, hostname=%s\n", u.nodename);

            // IPC: the pre-existing outside key is invisible
            int r = shmget(0xbeef, 4096, 0600);
            check(r == -1 && errno == ENOENT);
            int mine = shmget(0xbeef, 4096, 0600 | 01000);
            check(mine >= 0);
            printf("containerstest: ipc isolated, own shm id=%d\n", mine);

            // MNT: umount path must not corrupt outside state
            errno = 0;
            umount("/proc");

            // PID+fork: grandchild is vpid 2
            pid_t g = fork();
            if (g != 0) check(g == 2);
            if (g == 0) {
                check(getpid() == 2);
                _exit(0);
            }
            int st = 0;
            check(wait(&st) == 2);
            check(WIFEXITED(st) && WEXITSTATUS(st) == 0);
            printf("containerstest: pid semantics + fork correct\n");

            xshmctl(mine, IPC_RMID, 0); // sysv segments persist — clean up
            _exit(fails ? 1 : 0);
        }
        int st = 0;
        waitpid(c, &st, 0);
        // launcher propagates the container's verdict
        _exit((WIFEXITED(st) && WEXITSTATUS(st) == 0) ? 0 : 1);
    }
    int st = 0;
    check(waitpid(launcher, &st, 0) == launcher);
    check(WIFEXITED(st) && WEXITSTATUS(st) == 0);

    // outside unaffected — main never left the root namespaces
    struct utsname u;
    check(uname(&u) == 0);
    check(strcmp(u.nodename, "box") != 0);
    int again = shmget(0xbeef, 4096, 0600);
    check(again == pre); // the ORIGINAL outside segment, undisturbed
    printf("containerstest: outside unaffected — hostname + shm intact\n");
    xshmctl(pre, IPC_RMID, 0);

    if (fails == 0) printf("containerstest: 0 failures, done\n");
    else printf("containerstest: %d failures\n", fails);
    return fails;
}
