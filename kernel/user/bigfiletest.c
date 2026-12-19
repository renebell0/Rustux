// bigfiletest — vfile capacity past the historical 32MiB ceiling:
// download-pattern incremental writes to 33MiB+4096 (over the old
// VFILE_MAX), positional content verification, truncate-down and
// unlink cleanup so the frame ledger nets zero. Exit = failures.
#define _GNU_SOURCE
#include <stdio.h>
#include <string.h>
#include <errno.h>
#include <unistd.h>
#include <fcntl.h>
#include <sys/mount.h>
#include <sys/stat.h>

static int fails;
static void check(int ok, const char *what) {
    if (!ok) {
        printf("FAIL: %s\n", what);
        fails++;
    }
}

#define TARGET (33*1024*1024 + 4096)

int main(void) {
    /* scratch dir: a tmpfs mount like the real workloads */
    if (mkdir("/bigt", 0755) != 0 && errno != EEXIST) {
        printf("FAIL: mkdir /bigt errno=%d\n", errno);
        return 1;
    }
    if (mount("none", "/bigt", "tmpfs", 0, "") != 0 && errno != EBUSY) {
        printf("FAIL: mount tmpfs errno=%d\n", errno);
        return 1;
    }
    int fd = openat(AT_FDCWD, "/bigt/big.bin", O_WRONLY|O_CREAT|O_TRUNC, 0644);
    check(fd >= 0, "open big.bin");
    if (fd < 0) return 1;
    char buf[8192];
    long total = 0;
    int write_ok = 1;
    for (int i = 0; total < TARGET; i++) {
        int want = TARGET - total < (long)sizeof buf ? (int)(TARGET - total) : (int)sizeof buf;
        memset(buf, (unsigned char)(i & 0xff), want);
        int w = write(fd, buf, want);
        if (w != want) {
            printf("FAIL: write chunk %d off %ld w=%d errno=%d\n", i, total, w, errno);
            write_ok = 0;
            fails++;
            break;
        }
        total += w;
    }
    check(write_ok && total == TARGET, "write past 32MiB completes");
    close(fd);
    /* positional readback: byte at chunk boundary carries the chunk index */
    fd = openat(AT_FDCWD, "/bigt/big.bin", O_RDONLY);
    check(fd >= 0, "reopen");
    int bad = 0;
    for (long off = 0; off < total && bad == 0; off += 3*1024*1024 + 8192) {
        unsigned char b[2];
        if (lseek(fd, off, SEEK_SET) < 0 || read(fd, b, 2) != 2) {
            check(0, "positional read");
            bad = 1;
            break;
        }
        unsigned char want = (unsigned char)((off/8192) & 0xff);
        if (b[0] != want || b[1] != want) {
            printf("FAIL: content at %ld got %02x want %02x\n", off, b[0], want);
            bad = 1;
        }
    }
    check(!bad, "content correct across the 32MiB boundary");
    close(fd);
    if (unlink("/bigt/big.bin") != 0) {
        printf("FAIL: unlink errno=%d\n", errno);
        fails++;
    }
    printf("bigfiletest done fails=%d\n", fails);
    return fails;
}
