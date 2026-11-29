// mkdtest2: dpkg extraction with the three remaining discriminators:
// (a) SAME paths reused across install/remove cycles (dirtied tree),
// (b) rename .dpkg-new -> final after write, (c) concurrent child
// process walking/writing the same tree. Any ENOENT reproduction
// localizes the flake without further hunting.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

static void say(const char *s) {
    if (write(1, s, strlen(s)) < 0) { /* ignore */ }
}

static int install_cycle(int iter, int *enoent, int *othererr) {
    /* mimic dpkg: reuse one locale dir across all iterations */
    const char *base = "/mkdt2/share/locale/mkd2";
    char sub[96], tmp[128], fin[128];
    snprintf(sub, sizeof sub, "%s/LC_MESSAGES", base);
    snprintf(tmp, sizeof tmp, "%s/hello.mo.dpkg-new", sub);
    snprintf(fin, sizeof fin, "%s/hello.mo", sub);
    mkdir("/mkdt2", 0755);
    mkdir("/mkdt2/share", 0755);
    mkdir("/mkdt2/share/locale", 0755);
    mkdir(base, 0755);
    mkdir(sub, 0755);
    int fd = open(tmp, O_CREAT | O_WRONLY | O_TRUNC, 0644);
    if (fd < 0) {
        if (errno == ENOENT) (*enoent)++; else (*othererr)++;
        return -1;
    }
    char data[8192];
    memset(data, 'A' + (iter % 26), sizeof data);
    if (write(fd, data, sizeof data) != sizeof data) (*othererr)++;
    close(fd);
    if (rename(tmp, fin) != 0) {
        if (errno == ENOENT) (*enoent)++; else (*othererr)++;
    }
    /* remove phase — dpkg remove shape */
    unlink(fin);
    return 0;
}

int main(void) {
    int enoent = 0, othererr = 0, child_enoent = 0;
    int pipefd[2];
    if (pipe(pipefd) != 0) return 1;
    pid_t pid = fork();
    if (pid == 0) {
        close(pipefd[0]);
        int ce = 0, co = 0;
        for (int i = 0; i < 150; i++) {
            /* child concurrently walks+creates in the same tree */
            const char *base = "/mkdt2/share/locale/mkd2";
            char sub[96], f[128];
            snprintf(sub, sizeof sub, "%s/LC_MESSAGES", base);
            snprintf(f, sizeof f, "%s/child.mo.dpkg-new", sub);
            mkdir("/mkdt2", 0755);
            mkdir("/mkdt2/share", 0755);
            mkdir("/mkdt2/share/locale", 0755);
            mkdir(base, 0755);
            mkdir(sub, 0755);
            int fd = open(f, O_CREAT | O_WRONLY | O_TRUNC, 0644);
            if (fd < 0) { if (errno == ENOENT) ce++; else co++; }
            else { close(fd); unlink(f); }
        }
        char r[8];
        snprintf(r, sizeof r, "%d", ce);
        if (write(pipefd[1], r, strlen(r) + 1) < 0) _exit(2);
        _exit(0);
    }
    close(pipefd[1]);
    for (int i = 0; i < 300; i++)
        install_cycle(i, &enoent, &othererr);
    char rbuf[8] = {0};
    if (read(pipefd[0], rbuf, sizeof rbuf - 1) > 0)
        child_enoent = atoi(rbuf);
    close(pipefd[0]);
    waitpid(pid, NULL, 0);
    rmdir("/mkdt2/share/locale/mkd2/LC_MESSAGES");
    rmdir("/mkdt2/share/locale/mkd2");
    rmdir("/mkdt2/share/locale");
    rmdir("/mkdt2/share");
    rmdir("/mkdt2");
    char buf[180];
    snprintf(buf, sizeof buf,
             "mkdtest2: parent-enoent=%d other=%d child-enoent=%d\n",
             enoent, othererr, child_enoent);
    say(buf);
    int fails = (enoent || othererr || child_enoent) ? 1 : 0;
    snprintf(buf, sizeof buf, "mkdtest2: %d failures, done\n", fails);
    say(buf);
    return fails;
}
