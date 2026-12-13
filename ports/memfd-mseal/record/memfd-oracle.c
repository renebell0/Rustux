// Host oracle for memfd_secret / mseal / memfd seals upstream semantics.
// Runs on the host Linux kernel (ground truth for the Rustux rung).
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/types.h>

#ifndef MFD_ALLOW_SEALING
#define MFD_ALLOW_SEALING 2
#define MFD_CLOEXEC 1
#define MFD_HUGETLB 4
#define MFD_NOEXEC_SEAL 8
#define MFD_EXEC 16
#endif
#ifndef F_ADD_SEALS
#define F_ADD_SEALS 1033
#define F_GET_SEALS 1034
#define F_SEAL_SEAL 0x01
#define F_SEAL_SHRINK 0x02
#define F_SEAL_GROW 0x04
#define F_SEAL_WRITE 0x08
#define F_SEAL_FUTURE_WRITE 0x10
#define F_SEAL_EXEC 0x20
#endif
#define SYS_memfd_secret 447
#define SYS_mseal 462

static int fails, total;
#define CHECK(c, msg) do { total++; \
    if (c) printf("  ok   %s\n", msg); \
    else { printf("  FAIL %s (errno=%d %s)\n", msg, errno, strerror(errno)); fails++; } \
} while (0)
#define SHOW_ERR(msg) do { printf("  info %s -> errno=%d %s\n", msg, errno, strerror(errno)); } while (0)

int main(void) {
    printf("== memfd_create mode/flags ==\n");
    int fd = syscall(SYS_memfd_create, "o", 0);
    struct stat st;
    fstat(fd, &st);
    printf("  info memfd mode=%04o\n", st.st_mode & 07777);
    errno = 0;
    int f = syscall(SYS_memfd_create, "o", MFD_EXEC);
    printf("  info MFD_EXEC -> fd=%d errno=%d %s\n", f, errno, strerror(errno));
    if (f >= 0) close(f);
    errno = 0;
    f = syscall(SYS_memfd_create, "o", MFD_NOEXEC_SEAL);
    printf("  info MFD_NOEXEC_SEAL -> fd=%d errno=%d %s\n", f, errno, strerror(errno));
    if (f >= 0) {
        printf("  info NOEXEC_SEAL seals=0x%x\n", fcntl(f, F_GET_SEALS));
        close(f);
    }
    errno = 0;
    f = syscall(SYS_memfd_create, "o", MFD_EXEC | MFD_NOEXEC_SEAL);
    printf("  info EXEC|NOEXEC_SEAL -> fd=%d errno=%d %s\n", f, errno, strerror(errno));
    if (f >= 0) close(f);
    close(fd);

    printf("== memfd_secret ==\n");
    errno = 0;
    int s = syscall(SYS_memfd_secret, 1);
    CHECK(s < 0 && errno == EINVAL, "secret flags!=0 EINVAL");
    s = syscall(SYS_memfd_secret, 0);
    CHECK(s >= 0, "secret flags==0 ok");
    fstat(s, &st);
    printf("  info secret mode=%04o size=%lld\n", st.st_mode & 07777, (long long)st.st_size);
    char link[256]; int n = readlinkat(AT_FDCWD, ({
        static char b[64]; snprintf(b, sizeof b, "/proc/self/fd/%d", s); b; }), link, sizeof link - 1);
    // simpler: use /proc/self/fd path via snprintf
    {
        char p[64]; snprintf(p, sizeof p, "/proc/self/fd/%d", s);
        n = readlink(p, link, sizeof link - 1);
        if (n > 0) link[n] = 0;
        printf("  info secret fd link: %s\n", n > 0 ? link : "?");
    }
    errno = 0; int r = fcntl(s, F_GET_SEALS);
    printf("  info secret F_GET_SEALS -> %d errno=%d %s\n", r, errno, strerror(errno));
    errno = 0; r = fcntl(s, F_ADD_SEALS, F_SEAL_WRITE);
    printf("  info secret F_ADD_SEALS WRITE -> %d errno=%d %s\n", r, errno, strerror(errno));
    CHECK(write(s, "abc", 3) == 3, "secret write ok");
    CHECK(ftruncate(s, 8192) == 0, "secret ftruncate grow ok");
    CHECK(ftruncate(s, 3) == 0, "secret ftruncate shrink ok");
    void *m = mmap(0, 4096, PROT_READ | PROT_WRITE, MAP_SHARED, s, 0);
    printf("  info secret MAP_SHARED RW -> %p errno=%d %s\n", m, errno, strerror(errno));
    if (m != MAP_FAILED) { ((char*)m)[0] = 'Z'; munmap(m, 4096); }
    m = mmap(0, 4096, PROT_READ, MAP_PRIVATE, s, 0);
    printf("  info secret MAP_PRIVATE R -> %p errno=%d %s\n", m, errno, strerror(errno));
    if (m != MAP_FAILED) munmap(m, 4096);
    m = mmap(0, 4096, PROT_READ | PROT_EXEC, MAP_PRIVATE, s, 0);
    printf("  info secret MAP_PRIVATE RX -> %p errno=%d %s\n", m, errno, strerror(errno));
    if (m != MAP_FAILED) munmap(m, 4096);
    // read back through the fd after shared-map write
    { char b[4] = {0}; pread(s, b, 3, 0); printf("  info secret content after shared write: %.3s\n", b); }
    close(s);

    printf("== memfd seals vs shared mappings ==\n");
    int mf = syscall(SYS_memfd_create, "sm", MFD_ALLOW_SEALING);
    write(mf, "data", 4);
    void *sh = mmap(0, 4096, PROT_READ | PROT_WRITE, MAP_SHARED, mf, 0);
    CHECK(sh != MAP_FAILED, "shared RW map before seals");
    errno = 0; r = fcntl(mf, F_ADD_SEALS, F_SEAL_WRITE);
    printf("  info ADD SEAL_WRITE with live shared RW map -> %d errno=%d %s\n", r, errno, strerror(errno));
    errno = 0; r = fcntl(mf, F_ADD_SEALS, F_SEAL_FUTURE_WRITE);
    printf("  info ADD SEAL_FUTURE_WRITE with live shared RW map -> %d errno=%d %s\n", r, errno, strerror(errno));
    if (sh != MAP_FAILED) {
        ((char*)sh)[0] = 'X'; // write through existing map after seals attempted
        char b[4] = {0}; pread(mf, b, 4, 0);
        printf("  info content after map-write post-seal: %.4s\n", b);
        munmap(sh, 4096);
    }
    // fresh shared map on a WRITE-sealed file
    int mf2 = syscall(SYS_memfd_create, "sm2", MFD_ALLOW_SEALING);
    write(mf2, "data", 4);
    fcntl(mf2, F_ADD_SEALS, F_SEAL_WRITE);
    errno = 0;
    void *sh2 = mmap(0, 4096, PROT_READ | PROT_WRITE, MAP_SHARED, mf2, 0);
    printf("  info shared RW map on WRITE-sealed -> %p errno=%d %s\n", sh2, errno, strerror(errno));
    if (sh2 != MAP_FAILED) munmap(sh2, 4096);
    errno = 0;
    sh2 = mmap(0, 4096, PROT_READ, MAP_SHARED, mf2, 0);
    printf("  info shared R map on WRITE-sealed -> %p errno=%d %s\n", sh2, errno, strerror(errno));
    if (sh2 != MAP_FAILED) munmap(sh2, 4096);
    int mf3 = syscall(SYS_memfd_create, "sm3", MFD_ALLOW_SEALING);
    write(mf3, "data", 4);
    fcntl(mf3, F_ADD_SEALS, F_SEAL_FUTURE_WRITE);
    errno = 0;
    void *sh3 = mmap(0, 4096, PROT_READ | PROT_WRITE, MAP_SHARED, mf3, 0);
    printf("  info shared RW map on FUTURE_WRITE-sealed -> %p errno=%d %s\n", sh3, errno, strerror(errno));
    if (sh3 != MAP_FAILED) munmap(sh3, 4096);
    close(mf); close(mf2); close(mf3);

    printf("== mseal edges ==\n");
    char *a = mmap(0, 0x30000, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    CHECK(a != MAP_FAILED, "mmap 192K");
    errno = 0;
    CHECK(syscall(SYS_mseal, a, 0x1001, 0) < 0 && errno == EINVAL, "mseal unaligned len EINVAL");
    errno = 0;
    CHECK(syscall(SYS_mseal, a, 0x1000, 0) == 0, "mseal 1 page ok");
    // hole: seal spanning unmapped gap between two mappings
    char *b = mmap(0, 0x1000, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    char *c = mmap(0, 0x1000, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    // b and c are adjacent in arena? not guaranteed; instead unmap middle of a-range test:
    // seal range covering a hole: use a+0x10000..a+0x30000 after unmapping middle page
    CHECK(munmap(a + 0x10000, 0x1000) == 0, "unmap middle page (hole)");
    errno = 0;
    int rc = syscall(SYS_mseal, a, 0x30000, 0);
    printf("  info mseal spanning hole -> %d errno=%d %s\n", rc, errno, strerror(errno));
    errno = 0;
    rc = syscall(SYS_mseal, a + 0x10000, 0x1000, 0);
    printf("  info mseal exactly the hole -> %d errno=%d %s\n", rc, errno, strerror(errno));
    // madvise variants on sealed page a[0..0x1000]
    errno = 0; rc = madvise(a, 0x1000, MADV_REMOVE);
    printf("  info madvise REMOVE sealed -> %d errno=%d %s\n", rc, errno, strerror(errno));
    errno = 0; rc = madvise(a, 0x1000, MADV_DONTFORK);
    printf("  info madvise DONTFORK sealed -> %d errno=%d %s\n", rc, errno, strerror(errno));
    errno = 0; rc = madvise(a, 0x1000, MADV_WIPEONFORK);
    printf("  info madvise WIPEONFORK sealed -> %d errno=%d %s\n", rc, errno, strerror(errno));
    errno = 0; rc = madvise(a, 0x1000, MADV_FREE);
    printf("  info madvise FREE sealed -> %d errno=%d %s\n", rc, errno, strerror(errno));
    errno = 0; rc = madvise(a, 0x1000, MADV_DONTNEED);
    printf("  info madvise DONTNEED sealed -> %d errno=%d %s\n", rc, errno, strerror(errno));
    errno = 0; rc = madvise(a, 0x1000, MADV_MERGEABLE);
    printf("  info madvise MERGEABLE sealed -> %d errno=%d %s\n", rc, errno, strerror(errno));
    errno = 0; rc = madvise(a, 0x1000, MADV_DONTFORK | 0); // placeholder
    // mprotect partial overlap: seal is a[0..0x1000]; protect a..a+0x2000
    errno = 0; rc = mprotect(a, 0x2000, PROT_READ);
    printf("  info mprotect partial-overlap sealed -> %d errno=%d %s\n", rc, errno, strerror(errno));
    // did the unsealed page change prot? write to a+0x1000 should still work if untouched
    a[0x1000] = 9;
    printf("  info write to unsealed page after failed mprotect: %d (9=untouched)\n", (int)a[0x1000]);
    // munmap partial overlap: munmap a..a+0x2000 (first page sealed)
    errno = 0; rc = munmap(a, 0x2000);
    printf("  info munmap partial-overlap sealed -> %d errno=%d %s\n", rc, errno, strerror(errno));
    // is the unsealed second page still mapped?
    { volatile char x; errno = 0; x = a[0x1000]; printf("  info unsealed page still mapped after failed munmap: read=%d errno=%d\n", (int)x, errno); }
    // MAP_FIXED_NOREPLACE over sealed
    errno = 0;
    void *nr = mmap(a, 0x1000, PROT_READ, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE, -1, 0);
    printf("  info MAP_FIXED_NOREPLACE over sealed -> %p errno=%d %s\n", nr, errno, strerror(errno));
    // mseal across two VMAs with different prot
    char *d = mmap(0, 0x2000, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    mprotect(d + 0x1000, 0x1000, PROT_READ);
    errno = 0; rc = syscall(SYS_mseal, d, 0x2000, 0);
    printf("  info mseal across 2 VMAs diff prot -> %d errno=%d %s\n", rc, errno, strerror(errno));
    // mremap shrink of sealed range
    char *e = mmap(0, 0x4000, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    syscall(SYS_mseal, e, 0x4000, 0);
    errno = 0;
    void *rr = (void*)syscall(SYS_mremap, e, 0x4000, 0x2000, 0, 0);
    printf("  info mremap shrink sealed (no MAYMOVE) -> %p errno=%d %s\n", rr, errno, strerror(errno));
    // mseal addr+len overflow
    errno = 0; rc = syscall(SYS_mseal, (void*)0x7ffffffff000UL, 0x2000, 0);
    printf("  info mseal overflow addr -> %d errno=%d %s\n", rc, errno, strerror(errno));
    // mseal len 0 unaligned addr
    errno = 0; rc = syscall(SYS_mseal, a + 1, 0, 0);
    printf("  info mseal len0 unaligned addr -> %d errno=%d %s\n", rc, errno, strerror(errno));

    printf("oracle: %d failure(s) / %d checks\n", fails, total);
    return fails;
}
