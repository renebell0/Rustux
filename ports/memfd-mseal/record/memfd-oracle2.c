// Oracle round 2: secretmem mmap matrix + read, mseal unmapped errno,
// madvise DONTNEED content effect on sealed pages, smaps sealed flag.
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
#define SYS_memfd_secret 447
#define SYS_mseal 462
int main(void) {
    printf("== secretmem mmap matrix ==\n");
    int s = syscall(SYS_memfd_secret, 0);
    printf("secret fd=%d\n", s);
    char b[8];
    errno = 0; int r = read(s, b, 4);
    printf("  read empty secret -> %d errno=%d %s\n", r, errno, strerror(errno));
    errno = 0; r = ftruncate(s, 4096);
    printf("  ftruncate 4096 -> %d errno=%d %s\n", r, errno, strerror(errno));
    struct { int prot; int flags; const char *n; } cases[] = {
        { PROT_READ|PROT_WRITE, MAP_PRIVATE, "PRIVATE RW" },
        { PROT_READ, MAP_PRIVATE, "PRIVATE R" },
        { PROT_WRITE, MAP_PRIVATE, "PRIVATE W" },
        { PROT_READ|PROT_WRITE, MAP_SHARED, "SHARED RW" },
        { PROT_READ, MAP_SHARED, "SHARED R" },
        { PROT_EXEC, MAP_PRIVATE, "PRIVATE X" },
        { PROT_READ|PROT_EXEC, MAP_PRIVATE, "PRIVATE RX" },
        { PROT_READ|PROT_WRITE|PROT_EXEC, MAP_PRIVATE, "PRIVATE RWX" },
    };
    for (int i = 0; i < 8; i++) {
        errno = 0;
        void *m = mmap(0, 4096, cases[i].prot, cases[i].flags, s, 0);
        printf("  mmap %-14s -> %p errno=%d %s\n", cases[i].n, m, errno, strerror(errno));
        if (m != MAP_FAILED) {
            if (cases[i].prot & PROT_WRITE) { ((char*)m)[0] = 'Q'; printf("    wrote via map, readback=%c\n", ((char*)m)[0]); }
            munmap(m, 4096);
        }
    }
    // pwrite/pread?
    errno = 0; r = pwrite(s, "hi", 2, 0);
    printf("  pwrite -> %d errno=%d %s\n", r, errno, strerror(errno));
    errno = 0; r = pread(s, b, 2, 0);
    printf("  pread -> %d errno=%d %s\n", r, errno, strerror(errno));
    // lseek + read after mmap write?
    close(s);

    printf("== mseal unmapped errno ==\n");
    errno = 0; r = syscall(SYS_mseal, (void*)0x7f0000000000UL, 0x1000, 0);
    printf("  mseal wild unmapped -> %d errno=%d %s\n", r, errno, strerror(errno));
    char *u = mmap(0, 0x2000, PROT_READ|PROT_WRITE, MAP_PRIVATE|MAP_ANONYMOUS, -1, 0);
    munmap(u, 0x2000);
    errno = 0; r = syscall(SYS_mseal, u, 0x1000, 0);
    printf("  mseal just-unmapped -> %d errno=%d %s\n", r, errno, strerror(errno));

    printf("== madvise DONTNEED on sealed: content effect ==\n");
    char *a = mmap(0, 0x2000, PROT_READ|PROT_WRITE, MAP_PRIVATE|MAP_ANONYMOUS, -1, 0);
    a[0] = 7; a[0x1000] = 8;
    syscall(SYS_mseal, a, 0x1000, 0);
    // confirm seal via smaps
    FILE *f = fopen("/proc/self/smaps", "r");
    char line[512]; int saw = 0;
    while (f && fgets(line, sizeof line, f)) {
        if (strstr(line, "VmFlags") && !saw) { /* print all VmFlags lines near a? too noisy; just count sl */ }
        if (strstr(line, " sl ") || strstr(line, "sl ")) {}
    }
    if (f) fclose(f);
    errno = 0; r = madvise(a, 0x1000, MADV_DONTNEED);
    printf("  madvise DONTNEED sealed -> %d errno=%d %s; a[0]=%d (7=kept,0=discarded)\n", r, errno, strerror(errno), (int)a[0]);
    errno = 0; r = madvise(a, 0x1000, MADV_FREE);
    printf("  madvise FREE sealed -> %d errno=%d %s; a[0]=%d\n", r, errno, strerror(errno), (int)a[0]);
    errno = 0; r = madvise(a, 0x1000, MADV_DONTFORK);
    printf("  madvise DONTFORK sealed -> %d errno=%d %s\n", r, errno, strerror(errno));
    errno = 0; r = madvise(a + 0x1000, 0x1000, MADV_DONTNEED);
    printf("  madvise DONTNEED unsealed -> %d errno=%d; a[0x1000]=%d (0=discarded)\n", r, errno, strerror(errno), (int)a[0x1000]);
    // smaps: check for 'sl' flag on the sealed vma
    f = fopen("/proc/self/smaps", "r");
    int found_sl = 0;
    unsigned long lo, hi;
    while (f && fgets(line, sizeof line, f)) {
        if (sscanf(line, "%lx-%lx", &lo, &hi) == 2) {
            // read following lines until VmFlags
            char l2[512];
            while (fgets(l2, sizeof l2, f)) {
                if (strncmp(l2, "VmFlags:", 8) == 0) {
                    if (lo == (unsigned long)a && strstr(l2, " sl")) found_sl = 1;
                    break;
                }
                if (strchr(l2, '-') && sscanf(l2, "%lx-%lx", &lo, &hi) == 2) break;
            }
        }
    }
    if (f) fclose(f);
    printf("  smaps sealed flag 'sl' present on sealed vma: %d\n", found_sl);
    return 0;
}
