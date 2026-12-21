// tmpfstest — tmpfs/ramfs mount options, ceilings, partial
// writes, statfs numbers, umount teardown, remount, fs-context
// options, sysfs registry. Exit status = number of failed checks.
// Rules verified against live host Linux (see ports/tmpfs/
// host-record.txt): defaults are half of RAM, size= is memparse,
// nr_inodes counts names, writes are partial up to the remaining
// pages, ramfs ignores size keys and reports statfs zeros.
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <unistd.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <sys/statfs.h>
#include <sys/mount.h>
#include <sys/syscall.h>

static int fails;
static void check(int ok, const char *what) {
    if (!ok) {
        printf("FAIL: %s\n", what);
        fails++;
    }
}

#ifndef MS_REMOUNT
#define MS_REMOUNT 32
#endif
#define RAMFS_MAGIC  0x858458f6L
#define TMPFS_MAGIC  0x1021994L

static int has_mount_prefix(const char *want) {
    FILE *f = fopen("/proc/mounts", "r");
    if (!f) return 0;
    char line[256];
    int hit = 0;
    while (fgets(line, sizeof(line), f)) {
        if (strncmp(line, want, strlen(want)) == 0) { hit = 1; break; }
    }
    fclose(f);
    return hit;
}

static int has_fstype(const char *fs) {
    FILE *f = fopen("/proc/filesystems", "r");
    if (!f) return 0;
    char line[64];
    int hit = 0;
    while (fgets(line, sizeof(line), f)) {
        if (strstr(line, fs)) { hit = 1; break; }
    }
    fclose(f);
    return hit;
}

static long sysfs3(long op, long a2, long a3) {
    return syscall(139, op, a2, a3);
}

int main(void) {
    struct statfs sf, root_sf;
    struct stat st;
    char buf[6000];
    memset(buf, 'A', sizeof(buf));

    check(statfs("/", &root_sf) == 0, "statfs / for total frames");
    unsigned long long total = (unsigned long long)root_sf.f_blocks;

    // ---- defaults: half of RAM, root mode 01777 ---------------
    check(mkdir("/tmpfs_t1", 0755) == 0, "mkdir /tmpfs_t1");
    check(mount("tmpfs", "/tmpfs_t1", "tmpfs", 0, 0) == 0,
          "mount tmpfs defaults");
    check(statfs("/tmpfs_t1", &sf) == 0
          && sf.f_type == TMPFS_MAGIC
          && (unsigned long long)sf.f_blocks == total / 2
          && (unsigned long long)sf.f_files == total / 2
          && (unsigned long long)sf.f_bfree == total / 2
          && (unsigned long long)sf.f_ffree == total / 2 - 1,
          "tmpfs defaults = half of RAM, ffree = files-1");
    check(stat("/tmpfs_t1", &st) == 0
          && (st.st_mode & 07777) == 01777
          && st.st_uid == 0 && st.st_gid == 0,
          "tmpfs root mode 01777 uid/gid 0");
    {
        char want[256];
        snprintf(want, sizeof(want),
                 "tmpfs /tmpfs_t1 tmpfs rw,relatime,size=%llu,nr_inodes=%llu",
                 (total / 2) * 4096ULL, total / 2);
        check(has_mount_prefix(want),
              "/proc/mounts tmpfs defaults row carries size/nr_inodes");
    }

    // ---- bad option strings -> EINVAL, mount refused -----------
    // NOTE: "size=1M," is NOT bad — a trailing comma is legal (the
    // port skips empty segments; host-verified). It has its own
    // "trailing comma ok" check below; listing it here too made
    // the two checks contradict each other (gate3: 3 failures).
    check(mkdir("/tmpfs_bad", 0755) == 0, "mkdir /tmpfs_bad");
    const char *bad[] = {
        "size=xx", "bogus=1", "size=", "mode=888",
        "nr_inodes=18446744073709551616", "size=1M,mode=755,mode=88",
        "uid=4294967296", "mpol=bind",
        "size=1M,,mode=755x",
    };
    for (unsigned i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
        errno = 0;
        check(mount("tmpfs", "/tmpfs_bad", "tmpfs", 0, bad[i]) < 0
              && errno == EINVAL, "bad tmpfs option EINVAL");
    }
    check(mount("tmpfs", "/tmpfs_bad", "tmpfs", 0, "size=1M,") == 0,
          "trailing comma ok");
    check(umount2("/tmpfs_bad", 0) == 0, "umount bad-opts probe");
    check(rmdir("/tmpfs_bad") == 0, "rmdir /tmpfs_bad");

    // ---- size ceiling: partial write, then ENOSPC --------------
    check(mkdir("/tmpfs_t2", 0755) == 0, "mkdir /tmpfs_t2");
    check(mount("tmpfs", "/tmpfs_t2", "tmpfs", 0, "size=8192") == 0,
          "mount tmpfs size=8192");
    check(statfs("/tmpfs_t2", &sf) == 0
          && (unsigned long long)sf.f_blocks == 2
          && (unsigned long long)sf.f_files == total / 2,
          "size=8192 -> 2 blocks, default inodes");
    int fd = open("/tmpfs_t2/f", O_CREAT | O_RDWR, 0644);
    check(fd >= 0, "create /tmpfs_t2/f");
    if (fd >= 0) {
        check(write(fd, buf, 6000) == 6000, "first 6000B write full");
        // 6000B = 2 pages; the mount holds exactly 8192B, so the
        // second 6000B write fits only 2192B (host-verified).
        check(write(fd, buf, 6000) == 2192,
              "second write partial 2192 up to the ceiling");
        errno = 0;
        check(write(fd, buf, 1) < 0 && errno == ENOSPC,
              "third write ENOSPC on a full tmpfs");
        check(fstat(fd, &st) == 0 && st.st_size == 8192,
              "file size is the 8192B ceiling after partials");
        check(fstatfs(fd, &sf) == 0
              && sf.f_type == TMPFS_MAGIC
              && (unsigned long long)sf.f_blocks == 2
              && (unsigned long long)sf.f_bfree == 0,
              "fstatfs on a tmpfs fd shows the mount's numbers");
        errno = 0;
        check(ftruncate(fd, 100000) < 0 && errno == ENOSPC,
              "truncate past the ceiling ENOSPC (eager model)");
        // pwrite is capped the same way (fd_pxvec delegates here).
        // NOTE: the write must START at or past the ceiling (pos
        // 8192 = EOF on a full 8192B tmpfs) to see ENOSPC — a
        // pwrite wholly inside the file only overwrites allocated
        // pages, which is free (write_cap: "overwriting inside
        // the file is free"). pos 8000 len 100 ends at 8100 < 8192
        // and succeeds; gate3 caught the wrong expectation.
        errno = 0;
        check(pwrite(fd, buf, 100, 8192) < 0 && errno == ENOSPC,
              "pwrite past the ceiling ENOSPC");
        close(fd);
    }
    check(umount2("/tmpfs_t2", 0) == 0, "umount /tmpfs_t2");
    // NOTE: umount does NOT drop the contents — Rustux's flat
    // vfile model keeps the file (the old model mnttest relies
    // on; deleting it would also delete pre-mount underlying
    // files, which even Linux preserves). The file survives and
    // is unlinked explicitly; see the t5 section below.
    {
        int sfd = open("/tmpfs_t2/f", O_RDONLY);
        check(sfd >= 0, "file survives umount (flat vfile model)");
        if (sfd >= 0) close(sfd);
    }
    check(unlink("/tmpfs_t2/f") == 0, "unlink file after umount");
    check(rmdir("/tmpfs_t2") == 0, "rmdir /tmpfs_t2");

    // ---- nr_inodes ceiling: names incl. dirs -------------------
    check(mkdir("/tmpfs_t3", 0755) == 0, "mkdir /tmpfs_t3");
    check(mount("tmpfs", "/tmpfs_t3", "tmpfs", 0, "nr_inodes=4") == 0,
          "mount tmpfs nr_inodes=4");
    check(statfs("/tmpfs_t3", &sf) == 0
          && (unsigned long long)sf.f_files == 4,
          "nr_inodes=4 -> files 4");
    int f1 = open("/tmpfs_t3/a", O_CREAT | O_WRONLY, 0644);
    int f2 = open("/tmpfs_t3/b", O_CREAT | O_WRONLY, 0644);
    check(f1 >= 0 && f2 >= 0, "two creates under nr_inodes=4");
    if (f1 >= 0) close(f1);
    if (f2 >= 0) close(f2);
    check(mkdir("/tmpfs_t3/d", 0755) == 0, "mkdir counts as a name");
    errno = 0;
    check(open("/tmpfs_t3/c", O_CREAT | O_WRONLY, 0644) < 0
          && errno == ENOSPC, "4th name past nr_inodes ENOSPC");
    errno = 0;
    check(mkdir("/tmpfs_t3/e", 0755) < 0 && errno == ENOSPC,
          "mkdir past nr_inodes ENOSPC");
    check(statfs("/tmpfs_t3", &sf) == 0
          && (unsigned long long)sf.f_ffree == 0,
          "ffree 0 at the inode ceiling");
    check(unlink("/tmpfs_t3/a") == 0, "unlink frees one inode");
    int f3 = open("/tmpfs_t3/c", O_CREAT | O_WRONLY, 0644);
    check(f3 >= 0, "create works again after unlink");
    if (f3 >= 0) close(f3);
    check(unlink("/tmpfs_t3/b") == 0 && unlink("/tmpfs_t3/c") == 0
          && rmdir("/tmpfs_t3/d") == 0, "cleanup /tmpfs_t3 names");
    check(umount2("/tmpfs_t3", 0) == 0, "umount /tmpfs_t3");
    check(rmdir("/tmpfs_t3") == 0, "rmdir /tmpfs_t3");

    // ---- ramfs: no limits, statfs zeros, mode 0755 ------------
    check(mkdir("/tmpfs_t4", 0755) == 0, "mkdir /tmpfs_t4");
    check(mount("tmpfs", "/tmpfs_t4", "ramfs", 0, "size=1M") == 0,
          "mount ramfs (size key ignored)");
    check(statfs("/tmpfs_t4", &sf) == 0
          && sf.f_type == RAMFS_MAGIC
          && (unsigned long long)sf.f_blocks == 0
          && (unsigned long long)sf.f_files == 0
          && (unsigned long long)sf.f_ffree == 0,
          "ramfs statfs all zeros");
    check(stat("/tmpfs_t4", &st) == 0
          && (st.st_mode & 07777) == 0755,
          "ramfs root mode 0755");
    check(has_fstype("ramfs"), "/proc/filesystems lists ramfs");
    int rfd = open("/tmpfs_t4/big", O_CREAT | O_RDWR, 0644);
    check(rfd >= 0, "create /tmpfs_t4/big");
    if (rfd >= 0) {
        // 2 MiB past the ignored size=1M must succeed.
        // NOTE: cap the last chunk to the remainder — 2 MiB is not
        // a multiple of the 6000B buffer, so uncapped writes
        // overshoot to 2100000 and `done == want` fails (gate3).
        long want = 2 * 1024 * 1024, done = 0;
        while (done < want) {
            long chunk = want - done;
            if (chunk > (long)sizeof(buf)) chunk = sizeof(buf);
            long n = write(rfd, buf, chunk);
            if (n <= 0) break;
            done += n;
        }
        check(done == want, "ramfs write past size=1M succeeds");
        close(rfd);
    }
    check(umount2("/tmpfs_t4", 0) == 0, "umount ramfs");
    check(mount("tmpfs", "/tmpfs_t4", "ramfs", 0, "bogus=1") == 0,
          "ramfs mount ignores unknown keys");
    errno = 0;
    check(mount("tmpfs", "/tmpfs_t4", "ramfs", 0, "mode=777") < 0
          && errno == EBUSY,
          "mount over ramfs mount point EBUSY");
    check(umount2("/tmpfs_t4", 0) == 0, "umount ramfs again");
    check(mount("tmpfs", "/tmpfs_t4", "ramfs", 0, "mode=777") == 0,
          "mount ramfs mode=777");
    check(stat("/tmpfs_t4", &st) == 0
          && (st.st_mode & 07777) == 0777,
          "ramfs root mode 0777 applied");
    check(umount2("/tmpfs_t4", 0) == 0, "umount ramfs mode probe");
    // The 2 MiB file survives umount (flat vfile model, like t2).
    {
        int sfd = open("/tmpfs_t4/big", O_RDONLY);
        check(sfd >= 0, "ramfs file survives umount");
        if (sfd >= 0) close(sfd);
    }
    check(unlink("/tmpfs_t4/big") == 0, "unlink ramfs file after umount");
    check(rmdir("/tmpfs_t4") == 0, "rmdir /tmpfs_t4");

    // ---- umount keeps contents + restores the point's mode -----
    // NOTE (gate3): the rung first shipped "umount drops the
    // tree" (Linux-like), but that broke 4 mnttest checks and —
    // worse — deleted pre-mount underlying files, which even
    // Linux preserves (the flat vfile table cannot tell them
    // apart from in-mount files). Umount now only removes the
    // mount entry: contents survive, like the rest of Rustux's
    // flat model (documented divergence from Linux). The
    // mountpoint's pre-mount mode/uid/gid are still restored.
    check(mkdir("/tmpfs_t5", 0755) == 0, "mkdir /tmpfs_t5");
    check(mount("tmpfs", "/tmpfs_t5", "tmpfs", 0, "size=1M") == 0,
          "mount tmpfs size=1M");
    {
        char want[256];
        snprintf(want, sizeof(want),
                 "tmpfs /tmpfs_t5 tmpfs rw,relatime,size=1048576,nr_inodes=%llu",
                 total / 2);
        check(has_mount_prefix(want),
              "/proc/mounts size=1M row carries size/nr_inodes");
    }
    int ufd = open("/tmpfs_t5/kept", O_CREAT | O_WRONLY, 0644);
    check(ufd >= 0, "create file kept across umount");
    if (ufd >= 0) { check(write(ufd, "x", 1) == 1, "write kept file"); close(ufd); }
    check(mkdir("/tmpfs_t5/sub", 0755) == 0, "mkdir kept subdir");
    check(stat("/tmpfs_t5", &st) == 0
          && (st.st_mode & 07777) == 01777, "mode stamped while mounted");
    check(umount2("/tmpfs_t5", 0) == 0, "umount keeps contents");
    check(stat("/tmpfs_t5", &st) == 0
          && (st.st_mode & 07777) == 0755,
          "mountpoint mode restored to 0755 after umount");
    check(mount("tmpfs", "/tmpfs_t5", "tmpfs", 0, 0) == 0,
          "remount after umount");
    {
        int kfd = open("/tmpfs_t5/kept", O_RDONLY);
        check(kfd >= 0, "file survives umount+remount");
        if (kfd >= 0) close(kfd);
        int sdfd = open("/tmpfs_t5/sub", O_RDONLY);
        check(sdfd >= 0, "subdir survives umount+remount");
        if (sdfd >= 0) close(sdfd);
    }
    check(umount2("/tmpfs_t5", 0) == 0, "umount /tmpfs_t5");
    check(unlink("/tmpfs_t5/kept") == 0, "unlink kept file");
    check(rmdir("/tmpfs_t5/sub") == 0, "rmdir kept subdir");
    check(rmdir("/tmpfs_t5") == 0, "rmdir /tmpfs_t5");

    // ---- remount resizes; bad remount opts fail atomically -----
    check(mkdir("/tmpfs_t6", 0755) == 0, "mkdir /tmpfs_t6");
    check(mount("tmpfs", "/tmpfs_t6", "tmpfs", 0, "size=8192") == 0,
          "mount tmpfs size=8192 for remount");
    check(statfs("/tmpfs_t6", &sf) == 0
          && (unsigned long long)sf.f_blocks == 2,
          "remount probe starts at 2 blocks");
    check(mount("tmpfs", "/tmpfs_t6", "tmpfs", MS_REMOUNT,
               "size=1M") == 0, "remount size=1M");
    check(statfs("/tmpfs_t6", &sf) == 0
          && (unsigned long long)sf.f_blocks == 256,
          "remount resize to 256 blocks");
    errno = 0;
    check(mount("tmpfs", "/tmpfs_t6", "tmpfs", MS_REMOUNT,
               "bogus=1") < 0 && errno == EINVAL,
          "remount bad option EINVAL");
    check(statfs("/tmpfs_t6", &sf) == 0
          && (unsigned long long)sf.f_blocks == 256,
          "failed remount leaves 256 blocks");
    // Remount is an overlay: a flag-only remount keeps the 256
    // blocks (it must NOT reset the mount to half-of-RAM
    // defaults), and a mode-only remount keeps the size.
    check(mount("tmpfs", "/tmpfs_t6", "tmpfs", MS_REMOUNT, 0) == 0,
          "flag-only remount");
    check(statfs("/tmpfs_t6", &sf) == 0
          && (unsigned long long)sf.f_blocks == 256,
          "flag-only remount keeps 256 blocks");
    check(mount("tmpfs", "/tmpfs_t6", "tmpfs", MS_REMOUNT,
               "mode=700") == 0, "remount mode=700 only");
    check(statfs("/tmpfs_t6", &sf) == 0
          && (unsigned long long)sf.f_blocks == 256,
          "mode-only remount keeps 256 blocks");
    check(stat("/tmpfs_t6", &st) == 0
          && (st.st_mode & 07777) == 0700,
          "mode-only remount applies 0700");
    check(umount2("/tmpfs_t6", 0) == 0, "umount /tmpfs_t6");
    check(rmdir("/tmpfs_t6") == 0, "rmdir /tmpfs_t6");

    // ---- sysfs registry: ramfs at 5, cgroup2 at 6 (run-614),
    // ext3/ext4 at 7/8 (run-644) -------------------------------
    check(sysfs3(3, 0, 0) == 9, "sysfs count is 9 with cgroup2+ext3/4");
    check(sysfs3(1, (long)"cgroup2", 0) == 6,
          "sysfs name->index cgroup2 is 6");
    check(sysfs3(1, (long)"ext3", 0) == 7,
          "sysfs name->index ext3 is 7");
    check(sysfs3(1, (long)"ext4", 0) == 8,
          "sysfs name->index ext4 is 8");
    check(sysfs3(1, (long)"ramfs", 0) == 5,
          "sysfs name->index ramfs is 5");
    {
        char name[32];
        check(sysfs3(2, 5, (long)name) == 0
              && strcmp(name, "ramfs") == 0,
              "sysfs index 5 is ramfs");
    }

    // ---- fs-context options: fsopen/fsconfig/fsmount ----------
    {
        int ff = syscall(430, "ramfs", 0);
        check(ff >= 0, "fsopen ramfs");
        if (ff >= 0) {
            check(syscall(431, ff, 1, "size", "1M", 0) == 0,
                  "fsconfig ramfs size=1M");
            // NOTE: ramfs IGNORES size values (the port asserts
            // size=bad is ok for ramfs), so a bad size must NOT
            // fail here — the EINVAL check belongs on tmpfs (below).
            check(syscall(431, ff, 1, "size", "xx", 0) == 0,
                  "fsconfig ramfs size=xx ignored");
            check(syscall(431, ff, 1, "nr_inodes", "7", 0) == 0,
                  "fsconfig nr_inodes=7");
            check(syscall(431, ff, 6, 0, 0, 0) == 0,
                  "fsconfig CREATE ramfs");
            int mfd = syscall(432, ff, 0, 0);
            check(mfd >= 0, "fsmount ramfs");
            if (mfd >= 0) {
                check(mkdir("/tmpfs_t7", 0755) == 0, "mkdir /tmpfs_t7");
                check(syscall(429, mfd, "", AT_FDCWD,
                              "/tmpfs_t7", 4) == 0,
                      "move_mount attaches fsmount ramfs");
                check(statfs("/tmpfs_t7", &sf) == 0
                      && sf.f_type == RAMFS_MAGIC
                      && (unsigned long long)sf.f_blocks == 0,
                      "fsmount ramfs statfs zeros (limits ignored)");
                check(umount2("/tmpfs_t7", 0) == 0,
                      "umount fsmount ramfs");
                check(rmdir("/tmpfs_t7") == 0, "rmdir /tmpfs_t7");
                close(mfd);
            }
            close(ff);
        }
        int tf = syscall(430, "tmpfs", 0);
        check(tf >= 0, "fsopen tmpfs for opts");
        if (tf >= 0) {
            check(syscall(431, tf, 1, "size", "1M", 0) == 0,
                  "fsconfig tmpfs size=1M");
            // Bad size fails on tmpfs (ramfs ignores size values,
            // so its EINVAL check lives here, not on the ramfs
            // context above — gate3 had it on ramfs and it failed).
            errno = 0;
            check(syscall(431, tf, 1, "size", "xx", 0) < 0
                  && errno == EINVAL, "fsconfig bad size EINVAL");
            check(syscall(431, tf, 1, "mode", "700", 0) == 0,
                  "fsconfig tmpfs mode=700");
            check(syscall(431, tf, 6, 0, 0, 0) == 0,
                  "fsconfig CREATE tmpfs");
            int mfd = syscall(432, tf, 0, 0);
            check(mfd >= 0, "fsmount tmpfs");
            if (mfd >= 0) {
                check(mkdir("/tmpfs_t8", 0755) == 0, "mkdir /tmpfs_t8");
                check(syscall(429, mfd, "", AT_FDCWD,
                              "/tmpfs_t8", 4) == 0,
                      "move_mount attaches fsmount tmpfs");
                check(statfs("/tmpfs_t8", &sf) == 0
                      && (unsigned long long)sf.f_blocks == 256,
                      "fsmount tmpfs size=1M -> 256 blocks");
                check(stat("/tmpfs_t8", &st) == 0
                      && (st.st_mode & 07777) == 0700,
                      "fsmount tmpfs mode=700 stamped on attach");
                check(umount2("/tmpfs_t8", 0) == 0,
                      "umount fsmount tmpfs");
                check(rmdir("/tmpfs_t8") == 0, "rmdir /tmpfs_t8");
                close(mfd);
            }
            close(tf);
        }
    }

    // ---- mountpoint mode= option -------------------------------
    check(mkdir("/tmpfs_t9", 0755) == 0, "mkdir /tmpfs_t9");
    check(mount("tmpfs", "/tmpfs_t9", "tmpfs", 0, "mode=700") == 0,
          "mount tmpfs mode=700");
    check(stat("/tmpfs_t9", &st) == 0
          && (st.st_mode & 07777) == 0700,
          "tmpfs root mode 0700 applied");
    check(umount2("/tmpfs_t9", 0) == 0, "umount /tmpfs_t9");
    check(rmdir("/tmpfs_t9") == 0, "rmdir /tmpfs_t9");

    printf("tmpfstest: %d failures\n", fails);
    return fails;
}
