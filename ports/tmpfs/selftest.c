/* selftest for the tmpfs_opts C reference.
 * 1) Table checks: parse outcomes recorded from host Linux
 *    (ports/tmpfs/host-record.txt, MemTotal 8189844 KiB).
 * 2) Live checks: mount tmpfs/ramfs in a fresh user+mount namespace
 *    and compare statfs/mode against the parser's predictions.
 * Exit 0 = all pass. Run: gcc -O2 -o /tmp/tmpfs_selftest selftest.c
 * && /tmp/tmpfs_selftest  (needs root or userns permission). */
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sched.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <unistd.h>
#include <errno.h>
#include "tmpfs_opts.c"

static int fails;

#define CHECK(c, ...) do { \
    if (!(c)) { printf("FAIL: "); printf(__VA_ARGS__); printf("\n"); fails++; } \
} while (0)

static uint64_t totalram_pages(void)
{
    FILE *f = fopen("/proc/meminfo", "r");
    char line[128];
    uint64_t kb = 0;
    if (!f)
        return 2047461;
    while (fgets(line, sizeof(line), f)) {
        if (sscanf(line, "MemTotal: %lu kB", &kb) == 1)
            break;
    }
    fclose(f);
    return kb / 4;
}

struct Case {
    const char *data;
    int ramfs;
    int err;            /* 0 or -EINVAL */
    uint64_t blocks;    /* (u64)-1 = don't check */
    uint64_t files;
    uint32_t mode;
};

/* Recorded on the host (totalram_pages = 2047461): defaults
 * 1023730/1023730; size=1M -> 256; 1% -> 20475; 50% -> 1023731;
 * size=4097 -> 2; u64max size -> 0 blocks (wrapping DIV_ROUND_UP);
 * nr_inodes bound 2^54-1; nr_blocks bound LONG_MAX. */
static const struct Case kCases[] = {
    { "", 0, 0, 1023730, 1023730, 01777 },
    { "size=1M", 0, 0, 256, 1023730, 01777 },
    { "size=1024k", 0, 0, 256, 1023730, 01777 },
    { "size=1048576", 0, 0, 256, 1023730, 01777 },
    { "size=1g", 0, 0, 262144, 1023730, 01777 },
    { "size=1%", 0, 0, 20475, 1023730, 01777 },
    { "size=50%", 0, 0, 1023731, 1023730, 01777 },
    { "size=0", 0, 0, 0, 1023730, 01777 },
    { "size=1x", 0, -22, 0, 0, 0 },
    { "size=", 0, -22, 0, 0, 0 },
    { "size=-1M", 0, -22, 0, 0, 0 },
    { "size=1M ", 0, -22, 0, 0, 0 },
    { "size= 1M", 0, -22, 0, 0, 0 },
    { "size=1MM", 0, -22, 0, 0, 0 },
    { "size=1.5M", 0, -22, 0, 0, 0 },
    { "size=+1M", 0, -22, 0, 0, 0 },
    { "size=010M", 0, 0, 2048, 1023730, 01777 },
    { "size=0K", 0, 0, 0, 1023730, 01777 },
    { "size=08", 0, -22, 0, 0, 0 },
    { "size=09", 0, -22, 0, 0, 0 },
    { "size=00M", 0, 0, 0, 1023730, 01777 },
    { "size=0x", 0, -22, 0, 0, 0 },
    { "size=0x10", 0, 0, 1, 1023730, 01777 },
    { "size=0x10M", 0, 0, 4096, 1023730, 01777 },
    { "size=010", 0, 0, 1, 1023730, 01777 },
    { "size=08M", 0, -22, 0, 0, 0 },
    { "size=0b10M", 0, -22, 0, 0, 0 },
    { "nr_inodes=08", 0, -22, 0, 0, 0 },
    { "nr_inodes=0x", 0, -22, 0, 0, 0 },
    { "size=4097", 0, 0, 2, 1023730, 01777 },
    { "size=4096", 0, 0, 1, 1023730, 01777 },
    { "size=1K", 0, 0, 1, 1023730, 01777 },
    { "size=18446744073709551615", 0, 0, 0, 1023730, 01777 },
    { "size=18446744073709551616", 0, 0, 0, 1023730, 01777 },
    { "size=1T", 0, 0, 268435456, 1023730, 01777 },
    { "size=1P", 0, 0, 274877906944ULL, 1023730, 01777 },
    { "size=1E", 0, 0, 281474976710656ULL, 1023730, 01777 },
    { "nr_inodes=7", 0, 0, 1023730, 7, 01777 },
    { "nr_inodes=0", 0, 0, 1023730, 0, 01777 },
    { "nr_inodes=010", 0, 0, 1023730, 8, 01777 },
    { "nr_inodes=0x10", 0, 0, 1023730, 16, 01777 },
    { "nr_inodes=100", 0, 0, 1023730, 100, 01777 },
    { "nr_inodes=18014398509481983", 0, 0, 1023730, 18014398509481983ULL, 01777 },
    { "nr_inodes=18014398509481984", 0, -22, 0, 0, 0 },
    { "nr_inodes=18446744073709551615", 0, -22, 0, 0, 0 },
    { "nr_inodes=9223372036854775807", 0, -22, 0, 0, 0 },
    { "nr_blocks=256", 0, 0, 256, 1023730, 01777 },
    { "nr_blocks=256,size=2M", 0, 0, 512, 1023730, 01777 },
    { "size=2M,nr_blocks=256", 0, 0, 256, 1023730, 01777 },
    { "nr_blocks=0x100", 0, 0, 256, 1023730, 01777 },
    { "nr_blocks=9223372036854775807", 0, 0, 9223372036854775807ULL, 1023730, 01777 },
    { "nr_blocks=9223372036854775808", 0, -22, 0, 0, 0 },
    { "nr_blocks=18446744073709551614", 0, -22, 0, 0, 0 },
    { "mode=0700", 0, 0, 1023730, 1023730, 0700 },
    { "mode=777", 0, 0, 1023730, 1023730, 0777 },
    { "mode=07777", 0, 0, 1023730, 1023730, 07777 },
    { "mode=010000", 0, 0, 1023730, 1023730, 0 },
    { "mode=077777", 0, 0, 1023730, 1023730, 07777 },
    { "mode=888", 0, -22, 0, 0, 0 },
    { "mode=abc", 0, -22, 0, 0, 0 },
    { "mode=0x1ff", 0, -22, 0, 0, 0 },
    { "mode=08", 0, -22, 0, 0, 0 },
    { "uid=0,gid=0", 0, 0, 1023730, 1023730, 01777 },
    { "uid=0,uid=0", 0, 0, 1023730, 1023730, 01777 },
    { "uid=0x0", 0, 0, 1023730, 1023730, 01777 },
    { "uid=4294967296", 0, -22, 0, 0, 0 },
    { "uid=-1", 0, -22, 0, 0, 0 },
    { "uid=abc", 0, -22, 0, 0, 0 },
    { "unknown=1", 0, -22, 0, 0, 0 },
    { "huge=1", 0, -22, 0, 0, 0 },
    { "nosuid", 0, -22, 0, 0, 0 },
    { "size=1M,mode=0700,nr_inodes=10", 0, 0, 256, 10, 0700 },
    { "size=1M,size=2M", 0, 0, 512, 1023730, 01777 },
    { "size=1M,", 0, 0, 256, 1023730, 01777 },
    { "mpol=bind:0", 0, 0, 1023730, 1023730, 01777 },
    { "mpol=interleave:0", 0, 0, 1023730, 1023730, 01777 },
    { "mpol=prefer:0", 0, 0, 1023730, 1023730, 01777 },
    { "mpol=default", 0, 0, 1023730, 1023730, 01777 },
    { "mpol=local", 0, 0, 1023730, 1023730, 01777 },
    { "mpol=preferred:0", 0, -22, 0, 0, 0 },
    { "mpol=preferred", 0, -22, 0, 0, 0 },
    { "mpol=bind:", 0, -22, 0, 0, 0 },
    { "mpol=", 0, -22, 0, 0, 0 },
    { "mpol=bind:0,mpol=bind:1", 0, -22, 0, 0, 0 },
    { "mpol=bind:0-1", 0, -22, 0, 0, 0 },
    { "size=1M,mpol=bind:0", 0, 0, 256, 1023730, 01777 },
    /* ramfs: size/nr_inodes/mpol/unknown ignored, mode/uid/gid strict. */
    { "", 1, 0, (uint64_t)-1, (uint64_t)-1, 0755 },
    { "size=1M", 1, 0, (uint64_t)-1, (uint64_t)-1, 0755 },
    { "unknown=1", 1, 0, (uint64_t)-1, (uint64_t)-1, 0755 },
    { "nr_inodes=5", 1, 0, (uint64_t)-1, (uint64_t)-1, 0755 },
    { "size=bad", 1, 0, (uint64_t)-1, (uint64_t)-1, 0755 },
    { "size=1x", 1, 0, (uint64_t)-1, (uint64_t)-1, 0755 },
    { "mpol=zzz", 1, 0, (uint64_t)-1, (uint64_t)-1, 0755 },
    { "unknown", 1, 0, (uint64_t)-1, (uint64_t)-1, 0755 },
    { "mode=0700", 1, 0, (uint64_t)-1, (uint64_t)-1, 0700 },
    { "mode=0777", 1, 0, (uint64_t)-1, (uint64_t)-1, 0777 },
    { "mode=888", 1, -22, 0, 0, 0 },
    { "mode=abc", 1, -22, 0, 0, 0 },
    { "uid=abc", 1, -22, 0, 0, 0 },
    { "uid=0,gid=0", 1, 0, (uint64_t)-1, (uint64_t)-1, 0755 },
};

static void table_checks(uint64_t pages)
{
    size_t i;
    for (i = 0; i < sizeof(kCases) / sizeof(kCases[0]); i++) {
        const struct Case *c = &kCases[i];
        TmpfsOpts o;
        int rc = tmpfs_parse_opts(c->data, pages, c->ramfs, &o);
        CHECK(rc == c->err, "case '%s' ramfs=%d: rc=%d want %d",
              c->data, c->ramfs, rc, c->err);
        if (rc != 0 || c->err != 0)
            continue;
        if (c->ramfs) {
            CHECK(o.max_blocks == UINT64_MAX && o.max_inodes == UINT64_MAX,
                  "ramfs '%s': limits not unlimited", c->data);
            continue;
        }
        CHECK(o.max_blocks == c->blocks, "case '%s': blocks=%lu want %lu",
              c->data, (unsigned long)o.max_blocks, (unsigned long)c->blocks);
        CHECK(o.max_inodes == c->files, "case '%s': inodes=%lu want %lu",
              c->data, (unsigned long)o.max_inodes, (unsigned long)c->files);
        CHECK(o.mode == c->mode, "case '%s': mode=%o want %o",
              c->data, o.mode, c->mode);
    }
}

static void acct_checks(void)
{
    uint64_t lens[] = { 0, 1, 4096, 4097, 8192 };
    CHECK(tmpfs_used_blocks(lens, 5) == 6, "used_blocks 0/1/4096/4097/8192 = 6");
    CHECK(tmpfs_used_blocks(lens, 0) == 0, "used_blocks empty = 0");
    /* size=8192 (2 blocks), file 6000 bytes: write at 6000 of 6000
     * admits 2192 (host-observed partial write). */
    CHECK(tmpfs_write_cap(2, 2, 6000, 6000, 6000) == 2192,
          "write_cap partial 2192");
    CHECK(tmpfs_write_cap(2, 2, 8192, 8192, 100) == 0,
          "write_cap full -> 0 (ENOSPC next)");
    CHECK(tmpfs_write_cap(0, 2, 0, 0, 8192) == 8192, "write_cap fits");
    CHECK(tmpfs_write_cap(0, UINT64_MAX, 0, 0, 100000) == 100000,
          "write_cap unlimited");
    /* Overwrite inside the file needs no new pages. */
    CHECK(tmpfs_write_cap(2, 2, 8192, 0, 8192) == 8192,
          "write_cap overwrite free");
    CHECK(tmpfs_write_cap(1, 2, 4096, 4096, 4096) == 4096,
          "write_cap one free page");
    CHECK(tmpfs_can_create(3, 4) == 0, "can_create 3/4");
    CHECK(tmpfs_can_create(4, 4) == -28, "can_create 4/4 ENOSPC");
    CHECK(tmpfs_can_create(999, UINT64_MAX) == 0, "can_create unlimited");
    {
        TmpfsOpts o;
        uint64_t b, bf, f, ff;
        tmpfs_parse_opts("size=64K,nr_inodes=4", 2047461, 0, &o);
        tmpfs_statfs(&o, 16, 4, &b, &bf, &f, &ff);
        CHECK(b == 16 && bf == 0 && f == 4 && ff == 0,
              "statfs size=64K/nr_inodes=4 full");
        tmpfs_statfs(&o, 0, 1, &b, &bf, &f, &ff);
        CHECK(b == 16 && bf == 16 && f == 4 && ff == 3,
              "statfs size=64K/nr_inodes=4 fresh");
        tmpfs_parse_opts("", 2047461, 1, &o);
        tmpfs_statfs(&o, 123, 45, &b, &bf, &f, &ff);
        CHECK(b == 0 && bf == 0 && f == 0 && ff == 0, "statfs ramfs zeros");
    }
}

static void live_checks(void)
{
    /* Live mounts need a userns; if unshare fails, skip loudly. */
    if (unshare(CLONE_NEWUSER | CLONE_NEWNS) != 0) {
        printf("SKIP live checks: unshare: %s\n", strerror(errno));
        return;
    }
    {
        static const struct {
            const char *fstype, *opts;
            int ok;
            uint64_t blocks, files;
            uint32_t mode;
        } live[] = {
            { "tmpfs", "", 1, 0, 0, 01777 }, /* blocks/files host-derived below */
            { "tmpfs", "size=1M", 1, 256, 0, 01777 },
            { "tmpfs", "size=1%", 1, 0, 0, 01777 }, /* computed below */
            { "tmpfs", "nr_inodes=7", 1, 0, 7, 01777 },
            { "tmpfs", "mode=0700", 1, 0, 0, 0700 },
            { "tmpfs", "size=1x", 0, 0, 0, 0 },
            { "tmpfs", "unknown=1", 0, 0, 0, 0 },
            { "ramfs", "size=1M", 1, 0, 0, 0755 },
            { "ramfs", "unknown=1", 1, 0, 0, 0755 },
            { "ramfs", "mode=0700", 1, 0, 0, 0700 },
        };
        size_t i;
        uint64_t pages = totalram_pages();
        mkdir("/tmp/tmpself", 0755);
        for (i = 0; i < sizeof(live) / sizeof(live[0]); i++) {
            int rc = mount("none", "/tmp/tmpself", live[i].fstype, 0, live[i].opts);
            if (!live[i].ok) {
                CHECK(rc != 0 && errno == EINVAL, "live '%s' '%s': want EINVAL, rc=%d errno=%d",
                      live[i].fstype, live[i].opts, rc, errno);
                continue;
            }
            CHECK(rc == 0, "live '%s' '%s': mount rc=%d errno=%d",
                  live[i].fstype, live[i].opts, rc, errno);
            if (rc != 0)
                continue;
            {
                struct statvfs sv;
                struct stat st;
                TmpfsOpts o;
                uint64_t b, bf, f, ff;
                statvfs("/tmp/tmpself", &sv);
                stat("/tmp/tmpself", &st);
                tmpfs_parse_opts(live[i].opts, pages,
                                 !strcmp(live[i].fstype, "ramfs"), &o);
                tmpfs_statfs(&o, 0, 1, &b, &bf, &f, &ff);
                if (!o.is_ramfs) {
                    /* Fresh mount: bfree == blocks, ffree == files-1. */
                    CHECK(sv.f_blocks == b && sv.f_bfree == b,
                          "live '%s': blocks=%lu want %lu",
                          live[i].opts, (unsigned long)sv.f_blocks, (unsigned long)b);
                    CHECK(sv.f_files == f && sv.f_ffree == f - 1,
                          "live '%s': files=%lu/%lu want %lu/%lu",
                          live[i].opts, (unsigned long)sv.f_files,
                          (unsigned long)sv.f_ffree, (unsigned long)f, (unsigned long)(f - 1));
                } else {
                    CHECK(sv.f_blocks == 0 && sv.f_files == 0,
                          "live ramfs '%s': statfs not zero", live[i].opts);
                }
                CHECK((st.st_mode & 07777) == live[i].mode,
                      "live '%s': mode=%o want %o", live[i].opts,
                      st.st_mode & 07777, live[i].mode);
            }
            umount2("/tmp/tmpself", 0);
        }
    }
}

int main(void)
{
    uint64_t pages = totalram_pages();
    printf("tmpfs selftest: totalram_pages=%lu (host record: 2047461)\n",
           (unsigned long)pages);
    if (pages != 2047461)
        printf("NOTE: table checks use the recorded host page count, not this machine's\n");
    table_checks(2047461);
    acct_checks();
    live_checks();
    printf("tmpfs selftest: %s (%d failures)\n", fails ? "FAIL" : "PASS", fails);
    return fails != 0;
}
