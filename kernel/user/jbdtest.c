// jbdtest — run-644 JBD2 wiring + run-652 follow-ups (partition
// source, orphan-head cleanup): mount ext4 with journal recovery,
// deferred journaled superblock transaction, crash simulation via
// forced umount (no checkpoint), remount replays, sync checkpoints.
// Raw superblock reads through /dev/vda prove on-disk state.
// Exit status = number of failed checks.
#define _GNU_SOURCE
#include <stdio.h>
#include <string.h>
#include <errno.h>
#include <unistd.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <sys/mount.h>

static int fails;
static void check(int ok, const char *what) {
    printf("jbdtest: %-34s %s\n", what, ok ? "ok" : "FAIL");
    if (!ok) fails++;
}

static long part_base; // byte offset of partition 1 on /dev/vda
static int blkfd;

static unsigned last_orphan;
static int sb_read(unsigned short *count, unsigned *incompat) {
    unsigned char sb[1024];
    if (pread(blkfd, sb, sizeof sb, part_base + 1024) != (ssize_t)sizeof sb)
        return 0;
    if (sb[56] != 0x53 || sb[57] != 0xef) return 0; // magic 0xef53
    *count = sb[52] | (sb[53] << 8);               // s_mnt_count
    memcpy(incompat, sb + 96, 4);                  // s_feature_incompat
    memcpy(&last_orphan, sb + 232, 4);             // s_last_orphan
    return 1;
}

int main(void) {
    unsigned char mbr[512];
    blkfd = open("/dev/vda", O_RDWR);
    check(blkfd >= 0, "open /dev/vda");
    if (blkfd < 0) return fails;
    check(pread(blkfd, mbr, 512, 0) == 512 && mbr[510] == 0x55,
          "read MBR");
    unsigned lba;
    memcpy(&lba, mbr + 446 + 8, 4);
    part_base = (long)lba * 512;
    check(lba > 0, "partition 1 present");

    mkdir("/jbdmnt", 0755);
    mkdir("/jbdmnt2", 0755);

    errno = 0;
    check(mount("/dev/nope", "/jbdmnt", "ext4", 0, NULL) < 0
          && errno == ENODEV, "mount unknown source ENODEV");
    errno = 0;
    check(mount("/dev/vda", "/jbdmnt", "ext4", 0, "data=foo") < 0
          && errno == EINVAL, "mount bad data= EINVAL");
    errno = 0;
    check(mount("/dev/vda", "/jbdmnt", "ext2", 0, NULL) < 0
          && errno == EINVAL, "mount ext2 on journal fs EINVAL");

    // Normalize: one clean mount/umount cycle checkpoints any
    // pending transaction and clears RECOVER.
    check(mount("/dev/vda", "/jbdmnt", "ext4", 0, "data=ordered") == 0,
          "mount ext4 ordered");
    check(umount("/jbdmnt") == 0, "clean umount");
    unsigned short n1; unsigned inc;
    check(sb_read(&n1, &inc), "read superblock");
    check((inc & 0x4) == 0, "RECOVER clear after clean umount");
    check(last_orphan == 0, "orphan list empty after mount");

    // Partition source (run-652): exactly partition 1, GPT/MBR
    // resolved; absent partition and p0 are ENODEV.
    errno = 0;
    check(mount("/dev/vda9", "/jbdmnt", "ext4", 0, NULL) < 0
          && errno == ENODEV, "mount absent partition ENODEV");
    errno = 0;
    check(mount("/dev/vda0", "/jbdmnt", "ext4", 0, NULL) < 0
          && errno == ENODEV, "mount partition 0 ENODEV");
    check(mount("/dev/vda1", "/jbdmnt", "ext4", 0, "data=ordered") == 0,
          "mount /dev/vda1 partition source");
    check(umount("/jbdmnt") == 0, "umount partition source");

    // Orphan recovery (run-652): a corrupt s_last_orphan head is
    // cleared by mount-time cleanup, like Linux iget failure.
    // (Raw write breaks the sb checksum; cleanup rewrites the
    // superblock block with the checksum fixed.)
    unsigned bad = 99999;
    check(pwrite(blkfd, &bad, 4, part_base + 1024 + 232) == 4,
          "craft corrupt orphan head");
    check(mount("/dev/vda", "/jbdmnt", "ext4", 0, NULL) == 0,
          "mount with corrupt orphan head");
    check(sb_read(&n1, &inc) && last_orphan == 0,
          "orphan head cleared by recovery");
    check(umount("/jbdmnt") == 0, "umount after orphan cleanup");
    check(sb_read(&n1, &inc), "refresh mount count baseline");

    // RW mount commits the mount-count transaction to the journal
    // but defers home+checkpoint: RECOVER set, home count stale.
    check(mount("/dev/vda", "/jbdmnt", "ext4", 0, NULL) == 0,
          "mount ext4 rw");
    unsigned short n; 
    check(sb_read(&n, &inc) && (inc & 0x4) != 0, "RECOVER set while mounted");
    check(n == n1, "home count deferred (journal only)");
    errno = 0;
    check(mount("/dev/vda", "/jbdmnt2", "ext4", 0, NULL) < 0
          && errno == EBUSY, "second RW ext mount EBUSY");

    // Crash: forced umount drops the checkpoint.
    check(umount2("/jbdmnt", MNT_FORCE) == 0, "forced umount (crash)");
    check(sb_read(&n, &inc) && (inc & 0x4) != 0 && n == n1,
          "after crash: RECOVER set, home stale");

    // Remount: recovery replays the committed transaction before
    // the new mount's own transaction is committed.
    check(mount("/dev/vda", "/jbdmnt", "ext4", 0, NULL) == 0,
          "remount after crash");
    check(sb_read(&n, &inc) && n == n1 + 1,
          "recovery replayed mount count +1");
    check((inc & 0x4) != 0, "RECOVER set again (new txn pending)");

    // sync checkpoints: home catches up, journal clean.
    sync();
    check(sb_read(&n, &inc) && n == n1 + 2 && (inc & 0x4) == 0,
          "sync checkpoints, RECOVER clear");
    check(umount("/jbdmnt") == 0, "final clean umount");
    close(blkfd);
    printf("jbdtest: %d failures\n", fails);
    return fails;
}
