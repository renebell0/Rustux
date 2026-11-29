// mkdtest: the dpkg extraction sequence, minimized — mkdir parent,
// mkdir child, create file inside child, in vdir-copyup territory
// under suite load. If open(O_CREAT) ever ENOENTs on a just-mkdir'd
// parent, the filesystem-layer theory is confirmed with a tiny repro.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

static int fails;

static void say(const char *s) {
    if (write(1, s, strlen(s)) < 0) { /* ignore */ }
}

int main(void) {
    int mkfail = 0, enoent = 0, othererr = 0, rounds = 0;
    for (int i = 0; i < 300; i++) {
        char base[64], sub[96], file[128];
        snprintf(base, sizeof base, "/mkdt1/share/locale/mkdt%d", i);
        snprintf(sub, sizeof sub, "%s/LC_MESSAGES", base);
        snprintf(file, sizeof file, "%s/hello.mo.dpkg-new", sub);
        mkdir("/mkdt1", 0755);      /* chain may EEXIST — fine */
        mkdir("/mkdt1/share", 0755);
        mkdir("/mkdt1/share/locale", 0755);
        if (mkdir(base, 0755) != 0 && errno != EEXIST) mkfail++;
        if (mkdir(sub, 0755) != 0 && errno != EEXIST) mkfail++;
        int fd = open(file, O_CREAT | O_WRONLY | O_TRUNC, 0644);
        if (fd < 0) {
            if (errno == ENOENT) enoent++;
            else othererr++;
        } else {
            if (write(fd, "x", 1) != 1) othererr++;
            close(fd);
        }
        unlink(file);
        rmdir(sub);
        rmdir(base);
        rounds++;
    }
    rmdir("/mkdt1/share/locale");
    rmdir("/mkdt1/share");
    rmdir("/mkdt1");
    char buf[160];
    snprintf(buf, sizeof buf,
             "mkdtest: rounds=%d mkfail=%d create-enoent=%d create-other=%d\n",
             rounds, mkfail, enoent, othererr);
    say(buf);
    fails = (enoent || othererr) ? 1 : 0;
    snprintf(buf, sizeof buf, "mkdtest: %d failures, done\n", fails);
    say(buf);
    return fails;
}
