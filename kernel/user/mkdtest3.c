// mkdtest3: dpkg's exact per-member syscall sequence (strace ground
// truth): backup-rename probe, rmdir cleanups, mkdir mode-000,
// chown/chmod/utimens, rename into place, then the file create —
// nested dirs included, same paths reused across cycles, under
// concurrent suite load. If the ENOENT reproduces here the kernel
// bug is isolated to this exact sequence.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

static void say(const char *s) {
    if (write(1, s, strlen(s)) < 0) { /* ignore */ }
}

int main(void) {
    int enoent = 0, othererr = 0, renfail = 0;
    mkdir("/mkdt3", 0755);
    mkdir("/mkdt3/share", 0755);
    mkdir("/mkdt3/share/locale", 0755);
    for (int i = 0; i < 200; i++) {
        const char *base = "/mkdt3/share/locale/mk3";
        char tmp[96], fin[96], subtmp[128], subfin[128];
        char ftmp[160], ffin[160], bt[128], bf[128];
        snprintf(tmp, sizeof tmp, "%s.dpkg-new", base);
        snprintf(fin, sizeof fin, "%s", base);
        snprintf(subtmp, sizeof subtmp, "%s/LC_MESSAGES.dpkg-new", base);
        snprintf(subfin, sizeof subfin, "%s/LC_MESSAGES", base);
        snprintf(ftmp, sizeof ftmp, "%s/hello.mo.dpkg-new", subfin);
        snprintf(ffin, sizeof ffin, "%s/hello.mo", subfin);
        snprintf(bt, sizeof bt, "%s.dpkg-tmp", base);
        snprintf(bf, sizeof bf, "%s", base);
        /* dir member: exact strace order */
        rename(bt, bf);            /* backup recovery — ENOENT */
        struct stat sb;
        stat(fin, &sb);
        rmdir(tmp);
        rmdir(bt);
        if (mkdir(tmp, 0000) != 0 && errno != EEXIST) othererr++;
        chown(tmp, 0, 0);
        chmod(tmp, 0755);
        if (rename(tmp, fin) != 0) renfail++;
        /* child dir member */
        char sbt[128];
        snprintf(sbt, sizeof sbt, "%s/LC_MESSAGES.dpkg-tmp", base);
        rename(sbt, subfin);
        stat(subfin, &sb);
        rmdir(subtmp);
        rmdir(sbt);
        if (mkdir(subtmp, 0000) != 0 && errno != EEXIST) othererr++;
        chown(subtmp, 0, 0);
        chmod(subtmp, 0755);
        if (rename(subtmp, subfin) != 0) renfail++;
        /* file member */
        char fbt[160];
        snprintf(fbt, sizeof fbt, "%s/hello.mo.dpkg-tmp", subfin);
        rename(fbt, ffin);
        rmdir(ftmp);
        rmdir(fbt);
        int fd = open(ftmp, O_WRONLY | O_CREAT | O_EXCL, 0000);
        if (fd < 0) {
            if (errno == ENOENT) enoent++;
            else othererr++;
        } else {
            close(fd);
            rename(ftmp, ffin);
            unlink(ffin);
        }
        /* teardown like dpkg remove */
        rmdir(subfin);
        rmdir(fin);
    }
    rmdir("/mkdt3/share/locale");
    rmdir("/mkdt3/share");
    rmdir("/mkdt3");
    char buf[160];
    snprintf(buf, sizeof buf,
             "mkdtest3: enoent=%d renfail=%d other=%d\n",
             enoent, renfail, othererr);
    say(buf);
    int fails = (enoent || othererr) ? 1 : 0;
    snprintf(buf, sizeof buf, "mkdtest3: %d failures, done\n", fails);
    say(buf);
    return fails;
}
