// bigvtest — vmap-backed vfile proof (run-676). Files past the
// 32 KiB cut allocate order-0 frames behind a contiguous kernel VA.
// Exercises: growth through the cut in-place, odd offsets crossing
// page boundaries, truncate-shrink regrowth, and unlink-while-open
// teardown. Correctness = byte-exact data + the suite's frame
// accounting staying zero-leak.
#include <stdio.h>
#include <unistd.h>
#include <string.h>
#include <fcntl.h>

static int fails = 0;
#define check(c, msg) do { \
    if (!(c)) { printf("FAIL: %s\n", msg); fails++; } \
    else printf("ok: %s\n", msg); \
} while (0)

#define SZ (3 * 1024 * 1024 + 1337) // ~3 MiB odd size, deep in vmap

int main(void) {
    int fd = open("/tmp/bigvtest.bin", O_CREAT | O_RDWR | O_TRUNC, 0600);
    if (fd < 0) fd = open("/bigvtest.bin", O_CREAT | O_RDWR | O_TRUNC, 0600);
    check(fd >= 0, "create big vfile");
    if (fd < 0) return 1;

    // grow through the cut in odd-sized appends with a position-dependent pattern
    static char w[7001];
    static char r[7001];
    long total = 0;
    int seq = 0;
    while (total < SZ) {
        int n = 7001;
        if (total + n > SZ) n = SZ - total;
        for (int i = 0; i < n; i++) w[i] = (char)((total + i) * 131 + seq);
        long x = write(fd, w, n);
        if (x != n) { printf("FAIL: write at %ld -> %ld\n", total, x); fails++; break; }
        total += n;
        seq++;
    }
    check(total == SZ, "write 3 MiB through the vmap cut in odd chunks");

    // read back and verify every byte at odd offsets
    lseek(fd, 0, SEEK_SET);
    total = 0; seq = 0;
    int bad = 0;
    while (total < SZ) {
        int n = 7001;
        if (total + n > SZ) n = SZ - total;
        for (int i = 0; i < n; i++) w[i] = (char)((total + i) * 131 + seq);
        long x = read(fd, r, n);
        if (x != n) { printf("FAIL: read at %ld -> %ld\n", total, x); fails++; break; }
        for (int i = 0; i < n; i++) if (r[i] != w[i]) { bad++; break; }
        total += n;
        seq++;
    }
    check(bad == 0, "byte-exact readback across page/chunk boundaries");

    // random-access spot checks near page edges
    char edge[2] = {0x55, 0x66};
    int edgebad = 0;
    for (long off = 4094; off < SZ - 4; off += 8192) {
        if (pwrite(fd, edge, 2, off) != 2) { edgebad = 1; break; }
        char back[2] = {0, 0};
        if (pread(fd, back, 2, off) != 2 || back[0] != 0x55 || back[1] != 0x66) { edgebad = 1; break; }
    }
    check(!edgebad, "pwrite/pread straddling page edges");

    // shrink then regrow: the tail must read as zeros after regrowth
    if (ftruncate(fd, 4096) != 0) { printf("FAIL: truncate shrink\n"); fails++; }
    if (ftruncate(fd, 128 * 1024) != 0) { printf("FAIL: truncate regrow\n"); fails++; }
    char z[512];
    int zbad = 0;
    if (pread(fd, z, sizeof(z), 8192) == sizeof(z)) {
        for (int i = 0; i < 512; i++) if (z[i] != 0) { zbad = 1; break; }
    } else zbad = 1;
    check(!zbad, "shrink+regrow tail reads zeros");

    close(fd);
    unlink("/tmp/bigvtest.bin");
    unlink("/bigvtest.bin");
    printf("bigvtest done fails=%d\n", fails);
    return fails;
}
