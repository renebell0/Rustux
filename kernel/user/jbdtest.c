// jbdtest — run-644 JBD2 wiring + run-652 follow-ups (partition
// source, orphan-head cleanup) + run-680 data= modes (file data
// under the mount, per-mode crash shapes): mount ext4 with journal
// recovery, deferred journaled superblock transaction, crash
// simulation via forced umount (no checkpoint), remount replays,
// sync checkpoints. Raw superblock/disk reads through /dev/vda
// prove on-disk state.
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
    printf("jbdtest: %-34s %s (errno=%d)\n", what, ok ? "ok" : "FAIL", errno);
    fflush(stdout);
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


// ---- run-680 data= modes ----
static long part_len; // partition byte length from the MBR entry

// Count occurrences of pat[0..11) in the raw partition.
static int disk_count_pat(const char *pat) {
    static unsigned char buf[65536 + 16];
    int count = 0;
    long off = 0;
    int carry = 0;
    while (off < part_len) {
        long want = part_len - off;
        if (want > 65536) want = 65536;
        ssize_t r = pread(blkfd, buf + carry, want, part_base + off);
        if (r <= 0) break;
        long total = carry + r;
        for (long i = 0; i + 11 <= total; i++)
            if (!memcmp(buf + i, pat, 11)) count++;
        carry = total > 10 ? 10 : (int)total;
        memmove(buf, buf + total - carry, carry);
        off += r;
    }
    return count;
}

static int mounts_show(const char *needle) {
    static char buf[8192];
    int fd = open("/proc/mounts", O_RDONLY);
    if (fd < 0) return 0;
    ssize_t r = read(fd, buf, sizeof buf - 1);
    close(fd);
    if (r <= 0) return 0;
    buf[r] = 0;
    return strstr(buf, needle) != NULL;
}

static int read_hi(char *out) {
    int fd = open("/jbdmnt/hi.txt", O_RDONLY);
    if (fd < 0) return 0;
    ssize_t r = pread(fd, out, 11, 0);
    close(fd);
    return r == 11;
}

static int write_hi(const char *pat) {
    int fd = open("/jbdmnt/hi.txt", O_RDWR);
    if (fd < 0) return 0;
    ssize_t w = pwrite(fd, pat, 11, 0);
    char back[11];
    ssize_t r = pread(fd, back, 11, 0);
    close(fd);
    return w == 11 && r == 11 && !memcmp(back, pat, 11);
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
    unsigned secs;
    memcpy(&secs, mbr + 446 + 12, 4);
    part_len = (long)secs * 512;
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
    // ---- run-680: data= modes + file data under the mount ----
    // hi.txt (11 bytes) is overwritten in each mode; a forced
    // umount is the crash, remount replays the journaled half.
    // Patterns embed the mount count so a stale pattern from an
    // earlier crashed gate can never alias this run's.
    char orig[11];
    check(mount("/dev/vda", "/jbdmnt", "ext4", 0, "data=ordered") == 0,
          "mount for data= orig read");
    check(read_hi(orig), "read hi.txt under mount");
    struct stat st;
    check(stat("/jbdmnt/hi.txt", &st) == 0 && st.st_size == 11,
          "stat hi.txt size 11");
    errno = 0;
    check(open("/jbdmnt/newfile", O_CREAT | O_RDWR, 0644) < 0
          && errno == EOPNOTSUPP, "create under ext mount EOPNOTSUPP");
    check(umount("/jbdmnt") == 0, "umount after orig read");
    sb_read(&n1, &inc);

    static const struct { const char *opt; char tag; } modes[3] = {
        { "data=journal", 'J' },
        { "data=ordered", 'O' },
        { "data=writeback", 'W' },
    };
    char prev[11];
    memcpy(prev, orig, 11); // bytes home before each mode's write
    for (int i = 0; i < 3; i++) {
        char pat[12], label[64];
        snprintf(pat, sizeof pat, "680%c%04u!!!", modes[i].tag,
                 (unsigned)(n1 + i) % 10000);
        snprintf(label, sizeof label, "mount %s", modes[i].opt);
        check(mount("/dev/vda", "/jbdmnt", "ext4", 0, modes[i].opt) == 0, label);
        snprintf(label, sizeof label, "proc/mounts shows %s", modes[i].opt);
        check(mounts_show(modes[i].opt), label);
        snprintf(label, sizeof label, "write hi.txt %s", modes[i].opt);
        check(write_hi(pat), label);
        if (modes[i].tag == 'W') {
            // Writeback: data held in RAM, nowhere on disk yet.
            check(disk_count_pat(pat) == 0,
                  "writeback data not on disk before sync");
        }
        check(umount2("/jbdmnt", MNT_FORCE) == 0, "forced umount (crash)");
        check(mount("/dev/vda", "/jbdmnt", "ext4", 0, "data=ordered") == 0,
              "remount after crash");
        char after[11];
        check(read_hi(after), "read hi.txt after replay");
        if (modes[i].tag == 'W') {
            // Held data lost on crash; home keeps the previous
            // mode's bytes — unless a concurrent task's sync()
            // checkpointed the held block first (global sync is
            // mode-correct too; the exact crash shape is proven
            // by the host oracle without concurrency).
            check(!memcmp(after, prev, 11) || !memcmp(after, pat, 11),
                  "writeback crash: old bytes or synced data");
        } else {
            snprintf(label, sizeof label, "%s crash replays data", modes[i].opt);
            check(!memcmp(after, pat, 11), label);
        }
        check(umount("/jbdmnt") == 0, "clean umount after replay");
        if (modes[i].tag != 'W') memcpy(prev, pat, 11);
    }

    // Remount data= change + fsync durability (writeback held
    // data reaches disk at fsync, not before).
    char pat[12];
    snprintf(pat, sizeof pat, "680R%04u!!!", (unsigned)(n1 + 7) % 10000);
    check(mount("/dev/vda", "/jbdmnt", "ext4", 0, "data=ordered") == 0,
          "mount ordered for remount");
    check(mount("/dev/vda", "/jbdmnt", "ext4", MS_REMOUNT, "data=writeback") == 0,
          "remount data=writeback");
    check(mounts_show("data=writeback"), "proc/mounts shows remounted mode");
    int fd = open("/jbdmnt/hi.txt", O_RDWR);
    check(fd >= 0 && pwrite(fd, pat, 11, 0) == 11, "write after remount");
    check(disk_count_pat(pat) == 0, "remounted writeback holds data");
    check(fsync(fd) == 0, "fsync ext file");
    check(disk_count_pat(pat) >= 1, "fsync lands held data on disk");
    close(fd);
    // Restore the fixture bytes and leave a clean journal.
    check(write_hi(orig), "restore hi.txt");
    sync();
    check(umount("/jbdmnt") == 0, "final umount data= section");
    check(sb_read(&n, &inc) && (inc & 0x4) == 0,
          "RECOVER clear at end of data= section");

    close(blkfd);
    printf("jbdtest: %d failures\n", fails);
    return fails;
}
