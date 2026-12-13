// swaptest — swap ABI proof: swapon(167)/swapoff(168) validation,
// MADV_PAGEOUT(21) eviction, mincore residency, swap-in on fault
// (data round-trips through the slot), /proc/meminfo SwapTotal/Free,
// /proc/vmstat pswpin/pswpout, /proc/swaps, MADV_DONTNEED discard of
// swapped pages, fork-shared slots, munmap freeing slots (swapoff
// stops EBUSYing). Exit code = number of failed checks.
#define _GNU_SOURCE
#include <stdio.h>
#include <string.h>
#include <stdint.h>
#include <stdlib.h>
#include <unistd.h>
#include <errno.h>
#include <fcntl.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <sys/wait.h>

static int fails;
#define check(c, msg) do { \
    if (c) printf("swaptest: %-42s ok\n", msg); \
    else { printf("swaptest: %-42s FAIL\n", msg); fails++; } \
} while (0)

#ifndef SYS_swapon
#define SYS_swapon 167
#define SYS_swapoff 168
#endif
#ifndef SYS_madvise
#define SYS_madvise 28
#endif
#ifndef SYS_mincore
#define SYS_mincore 27
#endif
#ifndef MADV_PAGEOUT
#define MADV_PAGEOUT 21
#define MADV_DONTNEED 4
#endif

#define PAGE 4096
#define NPAGES 16

static long do_swapon(const char *path, unsigned long flags) {
    return syscall(SYS_swapon, path, flags);
}
static long do_swapoff(const char *path) {
    return syscall(SYS_swapoff, path);
}
static long do_madvise(void *addr, size_t len, int advice) {
    return syscall(SYS_madvise, addr, len, advice);
}
static long do_mincore(void *addr, size_t len, unsigned char *vec) {
    return syscall(SYS_mincore, addr, len, vec);
}

// Read a whole small proc file; returns bytes read or -1.
static int read_proc(const char *path, char *buf, size_t cap) {
    int fd = open(path, O_RDONLY);
    if (fd < 0) return -1;
    int n = read(fd, buf, cap - 1);
    close(fd);
    if (n < 0) return -1;
    buf[n] = 0;
    return n;
}

// Value after "Key:" in a proc file, or -1 when absent.
static long proc_value(const char *path, const char *key) {
    static char buf[8192];
    if (read_proc(path, buf, sizeof buf) < 0) return -1;
    char *p = strstr(buf, key);
    if (!p) return -1;
    p += strlen(key);
    while (*p == ' ' || *p == '\t') p++;
    return strtol(p, NULL, 10);
}

static int proc_has(const char *path, const char *needle) {
    static char buf[8192];
    if (read_proc(path, buf, sizeof buf) < 0) return 0;
    return strstr(buf, needle) != NULL;
}

// DIAG (temporal, revertir tras el gate): testigo independiente de la
// contabilidad — SwapTotal/SwapFree (meminfo) + nr_swapcached/pswpin/
// pswpout (vmstat). Si nr_swapcached == 0 pero SwapFree != 256 -> bug de
// render de meminfo. Si nr_swapcached == 1 constante -> slot ajeno
// (contaminación entre tests). Si crece sin bajar -> fuga de `used`.
static void diag_print(const char *tag) {
    long st = proc_value("/proc/meminfo", "SwapTotal:");
    long sf = proc_value("/proc/meminfo", "SwapFree:");
    long nsc = proc_value("/proc/vmstat", "nr_swapcached");
    long pi = proc_value("/proc/vmstat", "pswpin");
    long po = proc_value("/proc/vmstat", "pswpout");
    printf("swaptest: DIAG %s SwapTotal=%ld SwapFree=%ld nr_swapcached=%ld pswpin=%ld pswpout=%ld\n",
           tag, st, sf, nsc, pi, po);
}

static void fill_pattern(unsigned char *base, int npages) {
    for (int i = 0; i < npages; i++)
        memset(base + i * PAGE, (unsigned char)(i + 1), PAGE);
}

static int check_pattern(unsigned char *base, int npages) {
    for (int i = 0; i < npages; i++) {
        unsigned char want = (unsigned char)(i + 1);
        if (base[i * PAGE] != want) return 0;
        if (base[i * PAGE + PAGE - 1] != want) return 0;
        if (base[i * PAGE + 123] != want) return 0;
    }
    return 1;
}

// Create a swap area file: 65 pages, SWAPSPACE2 magic in the last
// 10 bytes of page 0 -> 64 slots -> SwapTotal 256 kB.
static int make_swapfile(const char *path) {
    static unsigned char pg[PAGE];
    int fd = open(path, O_CREAT | O_WRONLY | O_TRUNC, 0600);
    if (fd < 0) return -1;
    memset(pg, 0, PAGE);
    memcpy(pg + PAGE - 10, "SWAPSPACE2", 10);
    if (write(fd, pg, PAGE) != PAGE) { close(fd); return -1; }
    memset(pg, 0, PAGE);
    for (int i = 0; i < 64; i++)
        if (write(fd, pg, PAGE) != PAGE) { close(fd); return -1; }
    close(fd);
    return 0;
}

int main(void) {
    printf("swaptest: swapon/swapoff/pageout/swap-in checks\n");

    // -- validation errors ----------------------------------------
    errno = 0;
    check(do_swapon("/no-such-swap", 0) == -1 && errno == ENOENT,
          "swapon missing path -> ENOENT");
    // One-page file: too small even before the magic check.
    int fd = open("/swapbad", O_CREAT | O_WRONLY | O_TRUNC, 0600);
    check(fd >= 0, "create bad swapfile");
    if (fd >= 0) {
        static unsigned char pg[PAGE];
        memset(pg, 0, PAGE);
        check(write(fd, pg, PAGE) == PAGE, "write bad swapfile page");
        close(fd);
    }
    errno = 0;
    check(do_swapon("/swapbad", 0) == -1 && errno == EINVAL,
          "swapon 1-page file -> EINVAL");
    // Two pages, wrong magic.
    fd = open("/swapbad2", O_CREAT | O_WRONLY | O_TRUNC, 0600);
    check(fd >= 0, "create bad-magic swapfile");
    if (fd >= 0) {
        static unsigned char pg[PAGE];
        memset(pg, 0, PAGE);
        check(write(fd, pg, PAGE) == PAGE, "write bad-magic page 0");
        check(write(fd, pg, PAGE) == PAGE, "write bad-magic page 1");
        close(fd);
    }
    errno = 0;
    check(do_swapon("/swapbad2", 0) == -1 && errno == EINVAL,
          "swapon bad magic -> EINVAL");

    // -- activate ---------------------------------------------------
    check(make_swapfile("/swapfile") == 0, "create 65-page swapfile");
    check(do_swapon("/swapfile", 0) == 0, "swapon /swapfile");
    diag_print("(a) after swapon");
    check(proc_value("/proc/meminfo", "SwapTotal:") == 256,
          "meminfo SwapTotal 256 kB");
    check(proc_value("/proc/meminfo", "SwapFree:") == 256,
          "meminfo SwapFree 256 kB");
    check(proc_has("/proc/swaps", "/swapfile"), "/proc/swaps lists device");
    errno = 0;
    check(do_swapon("/swapfile", 0) == -1 && errno == EBUSY,
          "second swapon -> EBUSY");

    // -- evict + swap back in ---------------------------------------
    unsigned char *base = mmap(NULL, NPAGES * PAGE,
                               PROT_READ | PROT_WRITE,
                               MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    check(base != MAP_FAILED, "mmap 16 anon pages");
    if (base == MAP_FAILED) { printf("swaptest: %d FAILs\n", fails); return fails ? fails : 1; }
    fill_pattern(base, NPAGES);
    check(check_pattern(base, NPAGES), "pattern before eviction");
    check(do_madvise(base, NPAGES * PAGE, MADV_PAGEOUT) == 0,
          "madvise PAGEOUT");
    unsigned char vec[NPAGES / 8];
    memset(vec, 0xFF, sizeof vec);
    check(do_mincore(base, NPAGES * PAGE, vec) == 0, "mincore after PAGEOUT");
    check(vec[0] == 0 && vec[1] == 0, "mincore: all 16 pages out");
    diag_print("(b) after PAGEOUT 16");
    check(proc_value("/proc/meminfo", "SwapFree:") == 256 - 64,
          "meminfo SwapFree 192 kB while out");
    // Fault each page back in — the read itself is the swap-in.
    check(check_pattern(base, NPAGES), "pattern survives swap round-trip");
    memset(vec, 0, sizeof vec);
    check(do_mincore(base, NPAGES * PAGE, vec) == 0, "mincore after swap-in");
    check(vec[0] == 0xFF && vec[1] == 0xFF, "mincore: all 16 pages back");
    check(proc_value("/proc/vmstat", "pswpout") >= 16, "vmstat pswpout >= 16");
    check(proc_value("/proc/vmstat", "pswpin") >= 16, "vmstat pswpin >= 16");

    // -- swapoff refuses while pages are out ------------------------
    check(do_madvise(base, NPAGES * PAGE, MADV_PAGEOUT) == 0,
          "madvise PAGEOUT again");
    errno = 0;
    check(do_swapoff("/swapfile") == -1 && errno == EBUSY,
          "swapoff with pages out -> EBUSY");
    check(check_pattern(base, NPAGES), "touch pages back in");
    diag_print("(c) before swapoff-after-swapin");
    errno = 0;
    long r_off1 = do_swapoff("/swapfile");
    printf("swaptest: DIAG (c) swapoff r=%ld errno=%d\n", r_off1, errno);
    check(r_off1 == 0, "swapoff after swap-in");
    check(proc_value("/proc/meminfo", "SwapTotal:") == 0,
          "meminfo SwapTotal 0 after swapoff");
    errno = 0;
    check(do_swapoff("/swapfile") == -1 && errno == EINVAL,
          "swapoff inactive device -> EINVAL");
    check(do_swapon("/swapfile", 0) == 0, "swapon again");

    // -- DONTNEED discards swapped pages to zeros -------------------
    check(do_madvise(base, 4 * PAGE, MADV_PAGEOUT) == 0,
          "PAGEOUT first 4 pages");
    check(do_madvise(base, 4 * PAGE, MADV_DONTNEED) == 0,
          "DONTNEED swapped pages");
    int zeros = 1;
    for (int i = 0; i < 4; i++)
        if (base[i * PAGE] != 0 || base[i * PAGE + 2000] != 0) zeros = 0;
    check(zeros, "DONTNEED pages read back zero");
    check(base[4 * PAGE] == 5 && base[5 * PAGE] == 6,
          "untouched pages keep pattern");

    // -- fork shares the slot ---------------------------------------
    check(do_madvise(base + 8 * PAGE, 4 * PAGE, MADV_PAGEOUT) == 0,
          "PAGEOUT pages 8-11 for fork");
    pid_t pid = fork();
    check(pid >= 0, "fork with swapped pages");
    if (pid == 0) {
        // Child: swap the shared pages in from its own copy of the
        // entries, verify, exit 0 (any failure exits 7).
        int ok = 1;
        for (int i = 8; i < 12; i++)
            if (base[i * PAGE] != (unsigned char)(i + 1)) ok = 0;
        _exit(ok ? 0 : 7);
    }
    int st = 0;
    check(waitpid(pid, &st, 0) == pid, "waitpid child");
    check(WIFEXITED(st) && WEXITSTATUS(st) == 0,
          "child read swapped pages, exit 0");
    int ok = 1;
    for (int i = 8; i < 12; i++)
        if (base[i * PAGE] != (unsigned char)(i + 1)) ok = 0;
    check(ok, "parent reads shared-slot pages after fork");

    // -- munmap frees the slots --------------------------------------
    unsigned char *b2 = mmap(NULL, 4 * PAGE,
                             PROT_READ | PROT_WRITE,
                             MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    check(b2 != MAP_FAILED, "mmap 4 pages for munmap check");
    if (b2 != MAP_FAILED) {
        fill_pattern(b2, 4);
        check(do_madvise(b2, 4 * PAGE, MADV_PAGEOUT) == 0,
              "PAGEOUT munmap region");
        check(munmap(b2, 4 * PAGE) == 0, "munmap swapped pages");
    }
    check(munmap(base, NPAGES * PAGE) == 0, "munmap main region");
    diag_print("(d) before final swapoff");
    errno = 0;
    long r_off2 = do_swapoff("/swapfile");
    printf("swaptest: DIAG (d) swapoff r=%ld errno=%d\n", r_off2, errno);
    check(r_off2 == 0,
          "swapoff after munmap (slots freed)");
    check(proc_value("/proc/meminfo", "SwapTotal:") == 0,
          "meminfo SwapTotal 0 at end");

    unlink("/swapfile");
    unlink("/swapbad");
    unlink("/swapbad2");
    printf("swaptest: %d FAILs\n", fails);
    return fails;
}
