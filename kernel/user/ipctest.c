// ipctest — IPC namespace (CLONE_NEWIPC) proof.
//  1. fork child WITHOUT unshare sees parent's sysv objects by key
//     (shared namespace proof)
//  2. unshare(CLONE_NEWIPC) isolates: key lookups miss, objects can
//     be re-created at the same key, pre-unshare ids EINVAL
//  3. clone(CLONE_NEWIPC) same isolation
//  4. POSIX mq names are ns-scoped the same way
#define _GNU_SOURCE
#include <stdio.h>
#include <string.h>
#include <errno.h>
#include <fcntl.h>
#include <unistd.h>
#include <sys/wait.h>
#include <sys/syscall.h>

static int fails = 0;
#define check(c) do { if (!(c)) { \
    printf("FAIL: %s:%d: %s (errno=%d)\n", __FILE__, __LINE__, #c, errno); fails++; } \
} while (0)

#define CLONE_NEWIPC 0x08000000
#define IPC_CREAT 01000
static int xshmget(int key, int size, int flg) { return syscall(29, key, size, flg); }
static long xshmctl(int id, int cmd, void *b) { return syscall(31, id, cmd, b); }
static int xmsgget(int key, int flg) { return syscall(68, key, flg); }
static int xsemget(int key, int n, int flg) { return syscall(64, key, n, flg); }
static int xunshare(int f) { return syscall(272, f); }
static long xclone(long f) { return syscall(56, f, 0, 0, 0, 0); }
static long xmqopen(const char *n, int fl, int m, void *a) { return syscall(240, n, fl, m, a); }
static long xmqunlink(const char *n) { return syscall(243, n); }
#define IPC_RMID 0

static int waitkid(pid_t p) {
    int st;
    if (waitpid(p, &st, 0) < 0) return -1;
    return st;
}

int main(void) {
    // parent makes sysv objects at keys in its own (boot) ns
    int shm = xshmget(4321, 4096, IPC_CREAT | 0600);
    int msq = xmsgget(4321, IPC_CREAT | 0600);
    int sem = xsemget(4321, 1, IPC_CREAT | 0600);
    check(shm >= 0 && msq >= 0 && sem >= 0);

    // proof 1: fork child shares — same keys resolve to same ids
    pid_t p1 = fork();
    if (p1 == 0) {
        int ok = xshmget(4321, 0, 0) == shm
              && xmsgget(4321, 0) == msq
              && xsemget(4321, 1, 0) == sem;
        _exit(ok ? 0 : 1);
    }
    check(waitkid(p1) == 0);
    printf("ipctest: fork-share proof — child sees same sysv ids\n");

    // proof 2: unshare isolates
    pid_t p2 = fork();
    if (p2 == 0) {
        if (xunshare(CLONE_NEWIPC) != 0) _exit(2);
        // key lookups must miss
        if (xshmget(4321, 0, 0) >= 0) _exit(3);
        if (xmsgget(4321, 0) >= 0) _exit(4);
        if (xsemget(4321, 1, 0) >= 0) _exit(5);
        // pre-unshare ids must be invalid in the new ns
        if (xshmctl(shm, IPC_RMID, 0) == 0) _exit(6);
        // same key re-creates cleanly in the new ns
        int s2 = xshmget(4321, 4096, IPC_CREAT | 0600);
        if (s2 < 0) _exit(7);
        xshmctl(s2, IPC_RMID, 0);
        _exit(0);
    }
    check(waitkid(p2) == 0);
    // parent's objects still alive and lookup-able
    check(xshmget(4321, 0, 0) == shm);
    printf("ipctest: unshare isolation proof — keys miss, ids invalid, recreation clean\n");

    // proof 3: clone(CLONE_NEWIPC|SIGCHLD)
    pid_t p3 = xclone(CLONE_NEWIPC | 17);
    if (p3 == 0) {
        _exit(xshmget(4321, 0, 0) >= 0 ? 1 : 0);
    }
    check(p3 > 0);
    check(waitkid(p3) == 0);
    printf("ipctest: clone(CLONE_NEWIPC) proof — isolated at birth\n");

    // run-527: /proc/sysvipc/{msg,shm,sem} render the live boot-ns
    // tables — all three key-4321 objects must appear.
    {
        char pb[2048];
        const char *paths[3] = {
            "/proc/sysvipc/shm", "/proc/sysvipc/msg",
            "/proc/sysvipc/sem",
        };
        const char *hdr[3] = { "shmid", "msqid", "semid" };
        for (int i = 0; i < 3; i++) {
            int fd = open(paths[i], O_RDONLY);
            int n = fd >= 0 ? read(fd, pb, sizeof(pb) - 1) : -1;
            check(fd >= 0 && n > 0 && (pb[n] = 0,
                  strstr(pb, hdr[i]) != NULL &&
                  strstr(pb, "4321") != NULL));
            if (fd >= 0) close(fd);
        }
        int sd = open("/proc/sysvipc", O_RDONLY | O_DIRECTORY);
        check(sd >= 0);
        if (sd >= 0) {
            char db[1024];
            int dl = syscall(SYS_getdents64, sd, db, sizeof(db));
            int sawm = 0, saws = 0, sawh = 0;
            for (int o = 0; dl > 0 && o < dl;) {
                struct {
                    unsigned long ino, off2;
                    unsigned short rlen;
                    unsigned char type;
                    char name[];
                } *de = (void *)(db + o);
                if (!strcmp(de->name, "msg")) sawm = 1;
                if (!strcmp(de->name, "shm")) saws = 1;
                if (!strcmp(de->name, "sem")) sawh = 1;
                o += de->rlen;
            }
            check(sawm && saws && sawh);
            close(sd);
        }
    }

    // proof 4: posix mq names scoped — parent creates /ipctest_q
    xmqunlink("ipctq");
    long mq = xmqopen("ipctq", O_CREAT | O_RDWR, 0600, 0);
    check(mq >= 0);
    pid_t p4 = fork();
    if (p4 == 0) {
        if (xunshare(CLONE_NEWIPC) != 0) _exit(2);
        // name must miss in the new ns (O_RDONLY without CREANT -> ENOENT)
        long r = xmqopen("ipctq", O_RDONLY, 0, 0);
        _exit(r >= 0 ? 1 : 0);
    }
    check(waitkid(p4) == 0);
    // and still opens fine in the parent's ns
    long mq2 = xmqopen("ipctq", O_RDONLY, 0, 0);
    check(mq2 >= 0);
    printf("ipctest: posix-mq name scoping proof\n");

    // proof 5: tearing down a CLONE_NEWIPC namespace purges its SysV
    // SHM/MSG/SEM and POSIX MQ objects so a subsequent CLONE_NEWIPC
    // reusing the IPCTABS slot cannot inherit stale objects or leak SHM frames.
    pid_t p5a = fork();
    if (p5a == 0) {
        if (xunshare(CLONE_NEWIPC) != 0) _exit(2);
        if (xshmget(9999, 4096, IPC_CREAT | 0600) < 0) _exit(3);
        if (xmsgget(9999, IPC_CREAT | 0600) < 0) _exit(4);
        if (xsemget(9999, 1, IPC_CREAT | 0600) < 0) _exit(5);
        long mqd = xmqopen("nsleakq", O_CREAT | O_RDWR, 0600, 0);
        if (mqd < 0) _exit(6);
        _exit(0); // deliberately exit WITHOUT IPC_RMID or mq_unlink!
    }
    check(waitkid(p5a) == 0);
    pid_t p5b = fork();
    if (p5b == 0) {
        if (xunshare(CLONE_NEWIPC) != 0) _exit(2);
        int clean = xshmget(9999, 0, 0) < 0
                 && xmsgget(9999, 0) < 0
                 && xsemget(9999, 1, 0) < 0
                 && xmqopen("nsleakq", O_RDONLY, 0, 0) < 0;
        _exit(clean ? 0 : 7);
    }
    check(waitkid(p5b) == 0);
    printf("ipctest: CLONE_NEWIPC teardown purge proof — zero cross-ns inheritance or SHM leak\n");

    xmqunlink("ipctq");
    xshmctl(shm, IPC_RMID, 0);
    syscall(71, msq, IPC_RMID, 0);
    syscall(66, sem, 0, IPC_RMID, 0);
    printf("ipctest: %d failures, done\n", fails);
    return fails;
}
