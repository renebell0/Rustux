// pidns4test — slice-4 residuals: /proc/<pid>/task tid translation
// (both directions) + stat pgid/sid viewer-relative rendering.
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>
#include <fcntl.h>
#include <sys/wait.h>
#include <sys/syscall.h>

static int fails = 0;
#define check(c) do { if (!(c)) { \
    printf("pidns4test: FAIL %s:%d %s\n", __FILE__, __LINE__, #c); fails++; \
} } while (0)

#define CLONE_NEWPID 0x20000000
static int xunshare(int f) { return syscall(272, f); }

static int read_file(const char *p, char *buf, int cap) {
    int fd = open(p, O_RDONLY);
    if (fd < 0) return -1;
    int n = read(fd, buf, cap - 1);
    close(fd);
    if (n <= 0) return -1;
    buf[n] = 0;
    return n;
}

// parse field `field` (1-based) of /proc stat, skipping comm parens
static long stat_field(const char *buf, int field) {
    const char *p = strrchr(buf, ')');
    if (!p) return -999999;
    p++; // past ')'
    while (*p == ' ') p++;
    if (*p) p++; // skip the state character itself (field 3)
    long vals[8];
    int nv = 0;
    while (*p && nv < 8) {
        while (*p == ' ') p++;
        if (!*p || *p == '\n') break;
        vals[nv++] = strtol(p, (char **)&p, 10);
    }
    // vals[0]=ppid(4), [1]=pgrp(5), [2]=sid(6)
    if (field < 4 || field > 11) return -999999;
    if (nv < field - 3) return -999999;
    return vals[field - 4];
}

int main(void) {
    pid_t launcher = fork();
    if (launcher == 0) {
        check(xunshare(CLONE_NEWPID) == 0);
        pid_t c = fork();
        if (c == 0) {
            // container init — vpid 1
            check(getpid() == 1);
            char buf[4096];

            // 1. /proc/self/task lists the vpid, not the global tid
            int fd = open("/proc/self/task", O_RDONLY | O_DIRECTORY);
            if (fd < 0) fd = open("/proc/self/task", O_RDONLY);
            check(fd >= 0);
            int found1 = 0, foundbig = 0;
            if (fd >= 0) {
                char dbuf[2048];
                int n;
                while ((n = syscall(217, fd, dbuf, sizeof(dbuf))) > 0) {
                    for (int i = 0; i < n;) {
                        unsigned short rl = *(unsigned short *)(dbuf + i + 16);
                        char *nm = dbuf + i + 19;
                        if (!strcmp(nm, "1")) found1 = 1;
                        // global tids are much larger than 1 — any
                        // numeric entry != 1 means untranslated leak
                        if (nm[0] >= '2' && nm[0] <= '9') foundbig = 1;
                        i += rl;
                    }
                }
                close(fd);
            }
            check(found1);
            check(!foundbig);
            printf("pidns4test: task enum renders vpid (1 present, no globals)\n");

            // 2. vpid-based task path resolves — the parse direction
            int n = read_file("/proc/1/task/1/stat", buf, sizeof(buf));
            check(n > 0);
            printf("pidns4test: /proc/1/task/1/stat resolves\n");

            // 3. pgid/sid render 0 while the leaders live outside
            n = read_file("/proc/1/stat", buf, sizeof(buf));
            check(n > 0);
            if (n > 0) {
                long pg = stat_field(buf, 5);
                long sd = stat_field(buf, 6);
                printf("pidns4test: pre-setsid pgid=%ld sid=%ld\n", pg, sd);
                check(pg == 0); // leader outside the ns — invisible
            }

            // 4. after setsid the leader is self — renders vpid 1
            check(setsid() >= 0);
            n = read_file("/proc/1/stat", buf, sizeof(buf));
            check(n > 0);
            if (n > 0) {
                long pg = stat_field(buf, 5);
                long sd = stat_field(buf, 6);
                printf("pidns4test: post-setsid pgid=%ld sid=%ld\n", pg, sd);
                check(pg == 1);
                check(sd == 1);
            }

            _exit(fails ? 1 : 0);
        }
        int st = 0;
        waitpid(c, &st, 0);
        _exit((WIFEXITED(st) && WEXITSTATUS(st) == 0) ? 0 : 1);
    }
    int st = 0;
    if (launcher > 0) check(waitpid(launcher, &st, 0) == launcher);
    check(WIFEXITED(st) && WEXITSTATUS(st) == 0);

    if (fails == 0) printf("pidns4test: 0 failures, done\n");
    else printf("pidns4test: %d failures\n", fails);
    return fails;
}
