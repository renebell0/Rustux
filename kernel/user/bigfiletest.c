// bigfiletest — a single tmpfs file must be bounded by the mount's
// size ceiling and the frame pool, not by a per-file cap (issue #90
// bug 6 discriminator): download-pattern incremental writes to
// 100MiB+4096 — past the historical 96MiB VFILE_MAX (run-666) — on a
// size=192M tmpfs whose statvfs free space provably covers the file,
// positional content verification, truncate-up past the old ceiling,
// an absurd truncate that must fail cleanly, and unlink cleanup so
// the frame ledger nets zero. Exit = failures.
#define _GNU_SOURCE
#include <stdio.h>
#include <string.h>
#include <errno.h>
#include <unistd.h>
#include <fcntl.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/statvfs.h>

static int fails;
static void check(int ok, const char *what) {
    if (!ok) {
        printf("FAIL: %s\n", what);
        fails++;
    }
}

#define TARGET (100*1024*1024 + 4096)

int main(void) {
    /* scratch dir: a tmpfs mount like the real workloads. The mount
       ceiling (192MiB) is deliberately far above TARGET so an
       ENOSPC can only come from a per-file cap, never the mount. */
    if (mkdir("/bigt", 0755) != 0 && errno != EEXIST) {
        printf("FAIL: mkdir /bigt errno=%d\n", errno);
        return 1;
    }
    if (mount("none", "/bigt", "tmpfs", 0, "size=192M") != 0 && errno != EBUSY) {
        printf("FAIL: mount tmpfs errno=%d\n", errno);
        return 1;
    }
    struct statvfs sv;
    check(statvfs("/bigt", &sv) == 0, "statvfs /bigt");
    unsigned long long free_bytes =
        (unsigned long long)sv.f_bfree * (unsigned long long)sv.f_bsize;
    printf("bigfiletest: tmpfs free=%llu target=%d\n", free_bytes, TARGET);
    check(free_bytes >= (unsigned long long)TARGET,
          "mount free space covers the file (ENOSPC would be per-file)");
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
    check(write_ok && total == TARGET, "write past 96MiB completes");
    /* truncate-up past the old ceiling zero-fills the gap */
    if (write_ok) {
        check(ftruncate(fd, TARGET + 8192) == 0, "ftruncate past 96MiB");
        struct stat st;
        check(fstat(fd, &st) == 0 && st.st_size == TARGET + 8192,
              "st_size after truncate-up");
        /* an absurd length fails cleanly (EFBIG/ENOSPC), file intact */
        errno = 0;
        int r = ftruncate(fd, (off_t)1 << 62);
        printf("bigfiletest: ftruncate(1<<62) r=%d errno=%d\n", r, errno);
        check(r != 0, "ftruncate(1<<62) refused");
        check(fstat(fd, &st) == 0 && st.st_size == TARGET + 8192,
              "st_size intact after refused truncate");
    }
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
    check(!bad, "content correct across the 96MiB boundary");
    if (write_ok) {
        unsigned char b[2] = {0xff, 0xff};
        check(lseek(fd, TARGET, SEEK_SET) >= 0 && read(fd, b, 2) == 2 &&
              b[0] == 0 && b[1] == 0, "truncate-up gap reads zero");
    }
    close(fd);
    if (unlink("/bigt/big.bin") != 0) {
        printf("FAIL: unlink errno=%d\n", errno);
        fails++;
    }
    printf("bigfiletest done fails=%d\n", fails);
    return fails;
}
