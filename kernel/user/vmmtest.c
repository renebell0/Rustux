// vmmtest — compiled virtio-mmio conformance proof: the loopback
// model blk disk the kernel binds as a /dev/vd* node (major 254).
// The model disk's sectors carry the "VMMIO" tag (sector s starts
// with "VMMIO" + u16 s + fill byte s&0xff), so the test finds it by
// content, not by slot: the PCI virtio-blk disk may take vda first.
// Covers node gates, capacity ioctls, pattern reads at the edges,
// a write/readback round trip with restore, an unaligned
// cross-sector read, and past-the-end refusal. Same check()
// convention as blktest — exit status is the failure count.
#define _GNU_SOURCE
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <linux/fs.h>

static int fails;

static void say(const char *s)
{
    if (write(1, s, strlen(s)) < 0) { /* ignore */ }
}

static void check(int ok, const char *what)
{
    char buf[80];
    int n = snprintf(buf, sizeof(buf), "vmmtest: %-28s %s\n",
                     what, ok ? "ok" : "FAIL");
    say(buf);
    if (!ok) fails++;
}

static int is_model_sector(const char *sec, unsigned secno)
{
    return memcmp(sec, "VMMIO", 5) == 0
        && (unsigned char)sec[5] == (secno & 0xff)
        && (unsigned char)sec[6] == ((secno >> 8) & 0xff)
        && (unsigned char)sec[100] == (secno & 0xff);
}

int main(void)
{
    static const char *nodes[2] = { "/dev/vda", "/dev/vdb" };
    struct stat st;
    char sec[512], edge[8], pat[512], back[512], orig[512];
    unsigned long long cap = 0;
    unsigned int sz = 0, secs = 0;
    int fd = -1, other = -1, i;

    /* Find the model disk by content: sector 0 carries the tag. */
    for (i = 0; i < 2; i++) {
        int f = open(nodes[i], O_RDWR);
        if (f < 0)
            continue;
        if (pread(f, sec, 512, 0) == 512 && is_model_sector(sec, 0)) {
            fd = f;
        } else {
            if (other < 0)
                other = f;
            else
                close(f);
        }
    }
    check(fd >= 0, "model disk found");
    if (fd < 0)
        return 1;

    check(fstat(fd, &st) == 0 && S_ISBLK(st.st_mode)
          && major(st.st_rdev) == 254
          && (minor(st.st_rdev) == 0 || minor(st.st_rdev) == 16),
          "fstat S_IFBLK 254:0/16");
    check(lseek(fd, 0, SEEK_END) == 256 * 512, "SEEK_END 128KiB");
    check(ioctl(fd, BLKGETSIZE64, &cap) == 0 && cap == 256 * 512,
          "BLKGETSIZE64 256 sec");
    check(ioctl(fd, BLKSSZGET, &sz) == 0 && sz == 512, "BLKSSZGET 512");
    check(ioctl(fd, BLKGETSIZE, &secs) == 0 && secs == 256,
          "BLKGETSIZE 256");

    /* Pattern reads: first, middle, last sector. */
    check(pread(fd, sec, 512, 0) == 512 && is_model_sector(sec, 0),
          "pread sector0 VMMIO");
    check(pread(fd, sec, 512, 100 * 512) == 512
          && is_model_sector(sec, 100), "pread sector100");
    check(pread(fd, sec, 512, 255 * 512) == 512
          && is_model_sector(sec, 255), "pread sector255");

    /* Past the end: no full sector may come back. */
    check(pread(fd, sec, 512, 256 * 512) != 512, "past-end refused");

    /* Unaligned read crossing the sector 0/1 boundary: the tail of
       sector 0 is fill 0x00, sector 1 starts with "VMMIO". */
    check(pread(fd, edge, 4, 510) == 4
          && (unsigned char)edge[0] == 0x00
          && (unsigned char)edge[1] == 0x00
          && edge[2] == 'V' && edge[3] == 'M',
          "unaligned cross-sector");

    /* Write/readback round trip at sector 200, restoring the pattern. */
    memset(pat, 0, sizeof(pat));
    memcpy(pat, "VMMIO-TEST", 10);
    for (i = 10; i < 512; i++)
        pat[i] = (char)(i & 0xff);
    check(pread(fd, orig, 512, 200 * 512) == 512
          && is_model_sector(orig, 200), "orig sector200");
    check(pwrite(fd, pat, 512, 200 * 512) == 512, "pwrite sector200");
    check(pread(fd, back, 512, 200 * 512) == 512
          && memcmp(back, pat, 512) == 0, "pread back sector200");
    check(pwrite(fd, orig, 512, 200 * 512) == 512, "restore sector200");
    check(pread(fd, back, 512, 200 * 512) == 512
          && is_model_sector(back, 200), "sector200 restored");

    /* The other disk (PCI virtio-blk) is untouched: MBR 55AA. */
    if (other >= 0) {
        check(pread(other, sec, 512, 0) == 512
              && (unsigned char)sec[510] == 0x55
              && (unsigned char)sec[511] == 0xaa,
              "pci disk MBR 55AA");
        close(other);
    } else {
        check(0, "pci disk present");
    }

    close(fd);
    return fails;
}
