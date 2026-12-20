// primetest — PRIME/dma-buf handle<->fd sharing proof (run-677):
// export dedupe and per-file import handles, dma-buf file status/stat/
// llseek/poll/ioctl surface, MAP_SHARED aliasing of GEM frames,
// read-only export access, object lifetime across handle close, and
// cache removal on handle delete. Real UAPI headers; check() convention.
#define _GNU_SOURCE
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <errno.h>
#include <fcntl.h>
#include <unistd.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/poll.h>
#include <sys/ptrace.h>
#include <sys/uio.h>
#include <sys/syscall.h>
#include <signal.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <linux/dma-buf.h>
#include <linux/userfaultfd.h>
#include <drm/drm.h>
#include <drm/drm_mode.h>
#include <drm/drm_fourcc.h>

#ifndef MADV_COLD
#define MADV_COLD 20
#endif
#ifndef MADV_PAGEOUT
#define MADV_PAGEOUT 21
#endif
#ifndef MADV_REMOVE
#define MADV_REMOVE 9
#endif
#ifndef SYS_pidfd_open
#define SYS_pidfd_open 434
#endif
#ifndef SYS_process_madvise
#define SYS_process_madvise 440
#endif
#ifndef SYS_userfaultfd
#define SYS_userfaultfd 323
#endif
#ifndef UFFDIO_MOVE
#define UFFDIO_MOVE 0xC028AA05
#endif
#ifndef UFFD_FEATURE_MOVE
#define UFFD_FEATURE_MOVE (1 << 16)
#endif

static int fails;
#define check(c, msg) do { \
    if (c) printf("primetest: %-46s ok\n", msg); \
    else { printf("primetest: %-46s FAIL\n", msg); fails++; } \
} while (0)

// The boot suite spawns the card0 tests concurrently, and the
// cache-invalidation proof below needs GETFB2 handle disclosure.
// Serialize on mastership exactly like vgputest: SET_MASTER is
// -EBUSY while another file holds it.
static int drm_acquire_master(int fd) {
    for (int i = 0; i < 30000; i++) {
        if (ioctl(fd, DRM_IOCTL_SET_MASTER, 0) == 0)
            return 0;
        if (errno != EBUSY)
            return -1;
        usleep(10000);
    }
    return -1;
}

static void destroy_dumb(int fd, unsigned handle) {
    struct drm_mode_destroy_dumb d;
    memset(&d, 0, sizeof d);
    d.handle = handle;
    ioctl(fd, DRM_IOCTL_MODE_DESTROY_DUMB, &d);
}

static unsigned make_dumb(int fd, unsigned long long *size) {
    struct drm_mode_create_dumb c;
    memset(&c, 0, sizeof c);
    c.width = 64; c.height = 64; c.bpp = 32;
    if (ioctl(fd, DRM_IOCTL_MODE_CREATE_DUMB, &c) != 0)
        return 0;
    if (size) *size = c.size;
    return c.handle;
}

static int export_prime(int fd, unsigned handle, unsigned flags) {
    struct drm_prime_handle p;
    memset(&p, 0, sizeof p);
    p.handle = handle; p.flags = flags; p.fd = -1;
    if (ioctl(fd, DRM_IOCTL_PRIME_HANDLE_TO_FD, &p) != 0)
        return -1;
    return p.fd;
}

static int import_prime(int fd, int dmafd, unsigned *handle) {
    struct drm_prime_handle p;
    memset(&p, 0, sizeof p);
    p.fd = dmafd; p.handle = 0;
    if (ioctl(fd, DRM_IOCTL_PRIME_FD_TO_HANDLE, &p) != 0)
        return -1;
    *handle = p.handle;
    return 0;
}

int main(void) {
    int a = open("/dev/dri/card0", O_RDWR);
    check(a >= 0, "open card0 exporter");
    if (a < 0) return 1;
    check(drm_acquire_master(a) == 0, "acquire DRM master");
    int b = open("/dev/dri/card0", O_RDWR);
    check(b >= 0, "open card0 importer");
    if (b < 0) return 1;

    unsigned long long size = 0;
    unsigned handle = make_dumb(a, &size);
    check(handle != 0 && size == 16384, "CREATE_DUMB 64x64x32");
    if (!handle) return 1;

    // ---- H2F/F2H errno ladder ------------------------------------
    struct drm_prime_handle bad;
    memset(&bad, 0, sizeof bad);
    bad.handle = 9999; bad.flags = 0; bad.fd = -1;
    errno = 0;
    check(ioctl(a, DRM_IOCTL_PRIME_HANDLE_TO_FD, &bad) == -1 &&
          errno == ENOENT, "H2F bad handle ENOENT");
    memset(&bad, 0, sizeof bad);
    bad.handle = handle; bad.flags = 0xdeadbeefu; bad.fd = -1;
    errno = 0;
    check(ioctl(a, DRM_IOCTL_PRIME_HANDLE_TO_FD, &bad) == -1 &&
          errno == EINVAL, "H2F bad flags EINVAL");

    int dma1 = export_prime(a, handle, DRM_RDWR | DRM_CLOEXEC);
    check(dma1 >= 0, "H2F RDWR|CLOEXEC ok");
    if (dma1 < 0) return 1;
    check((fcntl(dma1, F_GETFL) & O_ACCMODE) == O_RDWR &&
          (fcntl(dma1, F_GETFD) & FD_CLOEXEC) != 0,
          "dma fd accmode/cloexec");
    int dma2 = export_prime(a, handle, 0);
    check(dma2 >= 0 && dma2 != dma1, "H2F repeat ok distinct fd");
    check(dma2 >= 0 && (fcntl(dma2, F_GETFL) & O_ACCMODE) == O_RDWR &&
          (fcntl(dma2, F_GETFD) & FD_CLOEXEC) == 0,
          "repeat reuses first export file flags");

    struct stat st1, st2;
    check(fstat(dma1, &st1) == 0 && fstat(dma2, &st2) == 0,
          "fstat both dma fds");
    check((st1.st_mode & 0170000) == 0 && (st1.st_mode & 0777) == 0600 &&
          st1.st_size == (off_t)size && st1.st_ino != 0 &&
          st1.st_ino == st2.st_ino,
          "dma stat typeless 0600 size shared ino");
    char link[128], path[64];
    snprintf(path, sizeof path, "/proc/self/fd/%d", dma1);
    ssize_t llen = readlink(path, link, sizeof link - 1);
    if (llen >= 0) link[llen] = 0;
    check(llen > 0 && strcmp(link, "/dmabuf:") == 0,
          "proc fd link /dmabuf:");

    unsigned ih = 0;
    check(import_prime(a, dma1, &ih) == 0 && ih == handle,
          "F2H same file dedupes handle");
    unsigned bh1 = 0, bh2 = 0;
    check(import_prime(b, dma1, &bh1) == 0 && bh1 != 0,
          "F2H importer file ok");
    check(import_prime(b, dma2, &bh2) == 0 && bh2 == bh1,
          "F2H importer dedupes too");
    errno = 0;
    unsigned dummy = 0;
    check(import_prime(a, 9999, &dummy) == -1 && errno == EBADF,
          "F2H bad fd EBADF");
    errno = 0;
    check(import_prime(a, a, &dummy) == -1 && errno == EINVAL,
          "F2H non-dmabuf EINVAL");

    // ---- dma-buf fd operations ------------------------------------
    check(lseek(dma1, 0, SEEK_END) == (off_t)size,
          "dma llseek END size");
    check(lseek(dma1, 0, SEEK_SET) == 0, "dma llseek SET 0");
    errno = 0;
    check(lseek(dma1, 1, SEEK_SET) == (off_t)-1 && errno == EINVAL,
          "dma llseek SET 1 EINVAL");
    errno = 0;
    check(lseek(dma1, 0, SEEK_CUR) == (off_t)-1 && errno == EINVAL,
          "dma llseek CUR EINVAL");
    char z[8] = {0};
    errno = 0;
    check(read(dma1, z, 1) == -1 && errno == EINVAL,
          "dma read no read_iter EINVAL");
    errno = 0;
    check(write(dma1, z, 1) == -1 && errno == EINVAL,
          "dma write RDWR no write_iter EINVAL");
    errno = 0;
    check(pread(dma1, z, 1, 0) == -1 && errno == ESPIPE,
          "dma pread ESPIPE");
    errno = 0;
    check(pwrite(dma1, z, 1, 0) == -1 && errno == ESPIPE,
          "dma pwrite ESPIPE");
    struct pollfd pf;
    memset(&pf, 0, sizeof pf);
    pf.fd = dma1; pf.events = POLLIN | POLLOUT;
    check(poll(&pf, 1, 0) == 1 &&
          (pf.revents & (POLLIN | POLLOUT)) == (POLLIN | POLLOUT),
          "dma poll always IN|OUT");

    struct dma_buf_sync sync;
    memset(&sync, 0, sizeof sync);
    sync.flags = DMA_BUF_SYNC_START | DMA_BUF_SYNC_READ;
    check(ioctl(dma1, DMA_BUF_IOCTL_SYNC, &sync) == 0,
          "DMA_BUF SYNC start read");
    sync.flags = DMA_BUF_SYNC_END | DMA_BUF_SYNC_WRITE;
    check(ioctl(dma1, DMA_BUF_IOCTL_SYNC, &sync) == 0,
          "DMA_BUF SYNC end write");
    sync.flags = 0;
    errno = 0;
    check(ioctl(dma1, DMA_BUF_IOCTL_SYNC, &sync) == -1 && errno == EINVAL,
          "DMA_BUF SYNC flags0 EINVAL");
    sync.flags = DMA_BUF_SYNC_START;
    errno = 0;
    check(ioctl(dma1, DMA_BUF_IOCTL_SYNC, &sync) == -1 && errno == EINVAL,
          "DMA_BUF SYNC no RW EINVAL");
    sync.flags = ~0ULL;
    errno = 0;
    check(ioctl(dma1, DMA_BUF_IOCTL_SYNC, &sync) == -1 && errno == EINVAL,
          "DMA_BUF SYNC bad flags EINVAL");

    char name[32] = "prime-proof";
    check(ioctl(dma1, DMA_BUF_SET_NAME_B, (uint64_t)(uintptr_t)name) == 0,
          "DMA_BUF SET_NAME_B ok");
    check(ioctl(dma1, DMA_BUF_SET_NAME_A, (uint64_t)(uintptr_t)name) == 0,
          "DMA_BUF SET_NAME_A number ok");
    llen = readlink(path, link, sizeof link - 1);
    if (llen >= 0) link[llen] = 0;
    check(llen > 0 && strcmp(link, "/dmabuf:prime-proof") == 0,
          "proc fd link carries dma name");
    char nonul[40];
    memset(nonul, 'x', sizeof nonul - 1);
    nonul[sizeof nonul - 1] = 0;
    errno = 0;
    check(ioctl(dma1, DMA_BUF_SET_NAME_B, (uint64_t)(uintptr_t)nonul) == -1 &&
          errno == EINVAL, "DMA_BUF name no NUL in 32 EINVAL");
    errno = 0;
    check(ioctl(dma1, 0x1234, 0) == -1 && errno == ENOTTY,
          "dma unknown ioctl ENOTTY");
    errno = 0;
    check(ioctl(dma1, DRM_IOCTL_PRIME_FD_TO_HANDLE, &bad) == -1 &&
          errno == ENOTTY, "PRIME ioctl on dma fd ENOTTY");

    // Repeated exports share one struct file: status flags set through
    // one fd are visible through the other, while close-on-exec is not.
    check(fcntl(dma1, F_SETFL, O_NONBLOCK) == 0,
          "dma F_SETFL O_NONBLOCK");
    check((fcntl(dma2, F_GETFL) & O_NONBLOCK) != 0,
          "shared file status across exports");
    check(fcntl(dma1, F_SETFL, 0) == 0, "dma F_SETFL clear");

    // ---- mmap aliases the GEM object ------------------------------
    volatile unsigned *dm = mmap(NULL, size, PROT_READ | PROT_WRITE,
                                 MAP_SHARED, dma1, 0);
    check(dm != MAP_FAILED, "dma mmap RDWR shared ok");
    struct drm_mode_map_dumb md;
    memset(&md, 0, sizeof md);
    md.handle = handle;
    check(ioctl(a, DRM_IOCTL_MODE_MAP_DUMB, &md) == 0,
          "MAP_DUMB owner offset");
    volatile unsigned *gm = MAP_FAILED;
    if (md.offset) {
        gm = mmap(NULL, size, PROT_READ | PROT_WRITE,
                  MAP_SHARED, a, (off_t)md.offset);
    }
    check(gm != MAP_FAILED, "GEM mmap same object");
    if (dm != MAP_FAILED && gm != MAP_FAILED) {
        dm[0] = 0x00c0ffeeu;
        dm[1024] = 0x00abcddcu;
        check(gm[0] == 0x00c0ffeeu && gm[1024] == 0x00abcddcu,
              "dma writes visible in GEM map");
        gm[1] = 0x00123456u;
        check(dm[1] == 0x00123456u, "GEM write visible in dma map");
    }
    errno = 0;
    void *x = mmap(NULL, size - 4096, PROT_READ | PROT_WRITE,
                   MAP_SHARED, dma1, 4096);
    check(x != MAP_FAILED, "dma mmap offset partial ok");
    if (x != MAP_FAILED) munmap(x, size - 4096);
    errno = 0;
    x = mmap(NULL, 4096, PROT_READ, MAP_SHARED, dma1, (off_t)size);
    check(x == MAP_FAILED && errno == EINVAL, "dma mmap at end EINVAL");
    errno = 0;
    x = mmap(NULL, 4096, PROT_READ, MAP_SHARED, dma1, 2048);
    check(x == MAP_FAILED && errno == EINVAL,
          "dma mmap unaligned offset EINVAL");
    errno = 0;
    x = mmap(NULL, size, PROT_READ | PROT_WRITE, MAP_PRIVATE, dma1, 0);
    check(x == MAP_FAILED && errno == EINVAL, "dma MAP_PRIVATE EINVAL");
    errno = 0;
    x = mmap(NULL, 4096, PROT_READ | PROT_EXEC, MAP_SHARED, dma1, 0);
    check(x == MAP_FAILED && errno == EACCES, "dma PROT_EXEC EACCES");

    // A forked child shares the dma-buf file description and writes
    // the same backing store through its inherited fd.
    if (dm != MAP_FAILED) {
        dm[8] = 0;
        pid_t pid = fork();
        if (pid == 0) {
            volatile unsigned *cm = mmap(NULL, 4096, PROT_READ | PROT_WRITE,
                                         MAP_SHARED, dma1, 0);
            if (cm != MAP_FAILED) cm[8] = 0x00feedu;
            _exit(cm == MAP_FAILED ? 1 : 0);
        }
        int status = 0;
        check(pid > 0 && waitpid(pid, &status, 0) == pid &&
              WIFEXITED(status) && WEXITSTATUS(status) == 0 &&
              dm[8] == 0x00feedu,
              "fork inherited dma fd aliases object");
    }
    if (dm != MAP_FAILED) {
        errno = 0;
        check(madvise((void *)dm, size, MADV_DONTNEED) == -1 && errno == EINVAL,
              "rw dma DONTNEED EINVAL");
        errno = 0;
        check(madvise((void *)dm, size, MADV_COLD) == -1 && errno == EINVAL,
              "rw dma COLD EINVAL");
        errno = 0;
        check(madvise((void *)dm, size, MADV_PAGEOUT) == -1 && errno == EINVAL,
              "rw dma PAGEOUT EINVAL");
        int pmw = open("/proc/self/mem", O_RDWR);
        if (pmw >= 0) {
            off_t at = lseek(pmw, (off_t)(uintptr_t)dm, SEEK_SET);
            unsigned char byte = 0xa5;
            errno = 0;
            ssize_t wr = at == (off_t)(uintptr_t)dm ? write(pmw, &byte, 1) : -1;
            check(wr == -1 && errno == EIO && dm[0] == 0x00c0ffeeu,
                  "proc-mem cannot write dma object");
            unsigned char pvbyte = 0xa5;
            struct iovec pl = { .iov_base = &pvbyte, .iov_len = 1 };
            struct iovec pr = { .iov_base = (void *)dm, .iov_len = 1 };
            errno = 0;
            long pvn = syscall(SYS_process_vm_writev, getpid(), &pl, 1, &pr, 1, 0);
            check(pvn == -1 && errno == EFAULT && dm[0] == 0x00c0ffeeu,
                  "process_vm cannot write rw dma object");
            close(pmw);
        } else {
            check(0, "open proc mem for dma write probe");
        }
    }
    // The same FMODE_WRITE/VM_MAYWRITE rule applies to the direct
    // GEM mmap on a read-only DRM file: even after importing an RDWR
    // dma-buf into that file, neither mmap nor mprotect may upgrade
    // its shared object mapping to writable (host oracle EACCES).
    int rodrm = open("/dev/dri/card0", O_RDONLY);
    check(rodrm >= 0, "open read-only DRM file");
    if (rodrm >= 0) {
        unsigned roimph = 0;
        check(import_prime(rodrm, dma1, &roimph) == 0 && roimph != 0,
              "import dma into read-only DRM file");
        struct drm_mode_map_dumb romd;
        memset(&romd, 0, sizeof romd);
        romd.handle = roimph;
        if (roimph && ioctl(rodrm, DRM_IOCTL_MODE_MAP_DUMB, &romd) == 0) {
            errno = 0;
            void *romap = mmap(NULL, size, PROT_READ | PROT_WRITE,
                               MAP_SHARED, rodrm, (off_t)romd.offset);
            check(romap == MAP_FAILED && errno == EACCES,
                  "rofd GEM writable mmap EACCES");
            romap = mmap(NULL, size, PROT_READ, MAP_SHARED,
                         rodrm, (off_t)romd.offset);
            check(romap != MAP_FAILED, "rofd GEM readonly mmap ok");
            if (romap != MAP_FAILED) {
                errno = 0;
                check(mprotect(romap, size, PROT_READ | PROT_WRITE) == -1 &&
                      errno == EACCES,
                      "rofd GEM mprotect writable EACCES");
                munmap(romap, size);
            }
        } else {
            check(0, "MAP_DUMB on read-only DRM import");
        }
        if (roimph) destroy_dumb(rodrm, roimph);
        close(rodrm);
    }
    if (gm != MAP_FAILED) munmap((void *)gm, size);

    // ---- first-export-readonly access mode ------------------------
    unsigned long long rosize = 0;
    unsigned roh = make_dumb(a, &rosize);
    int rofd = roh ? export_prime(a, roh, 0) : -1;
    check(roh != 0 && rofd >= 0, "first export flags0 ok");
    if (rofd >= 0) {
        check((fcntl(rofd, F_GETFL) & O_ACCMODE) == O_RDONLY,
              "first flags0 export is read-only");
        void *m = mmap(NULL, rosize, PROT_READ, MAP_SHARED, rofd, 0);
        check(m != MAP_FAILED, "ro dma mmap PROT_READ ok");
        struct drm_mode_map_dumb rmd;
        memset(&rmd, 0, sizeof rmd);
        rmd.handle = roh;
        volatile unsigned *rgm = MAP_FAILED;
        if (ioctl(a, DRM_IOCTL_MODE_MAP_DUMB, &rmd) == 0 && rmd.offset) {
            rgm = mmap(NULL, rosize, PROT_READ | PROT_WRITE,
                       MAP_SHARED, a, (off_t)rmd.offset);
        }
        if (m != MAP_FAILED) {
            if (rgm != MAP_FAILED) {
                rgm[0] = 0x0051a7c0u;
                check(*(volatile unsigned *)m == 0x0051a7c0u,
                      "ro dma control value visible");
            }
            // dma-buf object mappings are upstream VM_PFNMAP-like:
            // neither ptrace/proc-mem force writes nor destructive
            // anonymous-memory advice may rewrite or evict the object's
            // storage through a read-only capability.
            int pm = open("/proc/self/mem", O_RDWR);
            if (pm >= 0) {
                off_t at = lseek(pm, (off_t)(uintptr_t)m, SEEK_SET);
                unsigned char byte = 0xa5;
                errno = 0;
                ssize_t wr = at == (off_t)(uintptr_t)m ? write(pm, &byte, 1) : -1;
                check(wr == -1 && errno == EIO &&
                      *(volatile unsigned *)m == 0x0051a7c0u,
                      "proc-mem ro dma write EIO");
                close(pm);
            } else {
                check(0, "open proc mem for ro dma probe");
            }
            // ptrace POKETEXT is the other FOLL_FORCE door. A traced
            // child inherits this same shared-object mapping; upstream
            // refuses the poke with EIO rather than writing through
            // the read-only dma-buf capability.
            int syncp[2];
            long poke_ret = 0;
            int poke_errno = 0;
            int poke_done = 0;
            if (pipe(syncp) == 0) {
                pid_t cp = fork();
                if (cp == 0) {
                    close(syncp[0]);
                    ptrace(PTRACE_TRACEME, 0, 0, 0);
                    unsigned char one = 1;
                    if (write(syncp[1], &one, 1) == 1) {
                        close(syncp[1]);
                        raise(SIGSTOP);
                    }
                    _exit(0);
                }
                close(syncp[1]);
                unsigned char one = 0;
                if (cp > 0 && read(syncp[0], &one, 1) == 1) {
                    int st = 0;
                    if (waitpid(cp, &st, WUNTRACED) == cp && WIFSTOPPED(st)) {
                        errno = 0;
                        poke_ret = ptrace(PTRACE_POKETEXT, cp, m,
                                          (void *)(uintptr_t)0xa5a5a5a5a5a5a5a5ULL);
                        poke_errno = errno;
                        ptrace(PTRACE_KILL, cp, 0, 0);
                        waitpid(cp, &st, 0);
                        poke_done = 1;
                    }
                }
                close(syncp[0]);
            }
            check(poke_done && poke_ret == -1 && poke_errno == EIO &&
                  *(volatile unsigned *)m == 0x0051a7c0u,
                  "ptrace ro dma write EIO");
            // process_vm_writev is not a force-write interface at
            // all upstream: even ordinary read-only private memory
            // EFAULTs. It must therefore never be a dma-buf write
            // side door either.
            unsigned char pvbyte = 0xa5;
            struct iovec pl = { .iov_base = &pvbyte, .iov_len = 1 };
            struct iovec pr = { .iov_base = m, .iov_len = 1 };
            errno = 0;
            long pvn = syscall(SYS_process_vm_writev, getpid(), &pl, 1, &pr, 1, 0);
            check(pvn == -1 && errno == EFAULT &&
                  *(volatile unsigned *)m == 0x0051a7c0u,
                  "process_vm ro dma write EFAULT");
            // process_madvise reaches the target through a pidfd, but
            // pinned object memory is still not LRU memory: upstream's
            // host oracle answers EINVAL and nothing is evicted.
            int pfd = (int)syscall(SYS_pidfd_open, getpid(), 0);
            if (pfd >= 0) {
                struct iovec mi = { .iov_base = m, .iov_len = rosize };
                errno = 0;
                long pmn = syscall(SYS_process_madvise, pfd, &mi, 1,
                                   MADV_PAGEOUT, 0);
                check(pmn == -1 && errno == EINVAL &&
                      *(volatile unsigned *)m == 0x0051a7c0u,
                      "process_madvise ro dma PAGEOUT EINVAL");
                close(pfd);
            } else {
                check(0, "pidfd_open for process_madvise dma probe");
            }
            // userfaultfd's COPY/POISON/WP lifecycle is anonymous-
            // memory machinery. Registering an object-backed dma-buf
            // mapping is invalid upstream and must not become a way
            // to replace or manipulate pinned object frames here.
            int uf = (int)syscall(SYS_userfaultfd, 0);
            if (uf >= 0) {
                struct uffdio_api api;
                memset(&api, 0, sizeof api);
                api.api = UFFD_API;
                if (ioctl(uf, UFFDIO_API, &api) == 0) {
                    struct uffdio_register reg;
                    memset(&reg, 0, sizeof reg);
                    reg.range.start = (uintptr_t)m;
                    reg.range.len = rosize;
                    reg.mode = UFFDIO_REGISTER_MODE_MISSING;
                    errno = 0;
                    check(ioctl(uf, UFFDIO_REGISTER, &reg) == -1 &&
                          errno == EINVAL,
                          "uffd register dma object EINVAL");
                } else {
                    check(0, "uffd api for dma register probe");
                }
                close(uf);
            } else {
                check(0, "userfaultfd create for dma probe");
            }
            // Even without registering the object, upstream's MOVE
            // validation is anonymous-only: a writable dma-buf must
            // never be laundered into an anonymous destination or
            // detached into holes inside the pinned source VMA.
            int ufm = (int)syscall(SYS_userfaultfd, 0);
            check(ufm >= 0, "userfaultfd create for dma move probe");
            if (ufm >= 0) {
                struct uffdio_api ufa;
                memset(&ufa, 0, sizeof ufa);
                ufa.api = UFFD_API;
                ufa.features = UFFD_FEATURE_MOVE;
                ioctl(ufm, UFFDIO_API, &ufa);
                void *mvdst = mmap(NULL, 4096, PROT_READ | PROT_WRITE,
                                   MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
                check(mvdst != MAP_FAILED, "uffd move dst mmap");
                if (mvdst != MAP_FAILED) {
                    check(madvise(mvdst, 4096, MADV_REMOVE) == 0,
                          "uffd move dst hole");
                    struct uffdio_register ufr2;
                    memset(&ufr2, 0, sizeof ufr2);
                    ufr2.range.start = (uintptr_t)mvdst;
                    ufr2.range.len = 4096;
                    ufr2.mode = UFFDIO_REGISTER_MODE_MISSING;
                    if (ioctl(ufm, UFFDIO_REGISTER, &ufr2) == 0) {
                        struct uffdio_move mv;
                        memset(&mv, 0, sizeof mv);
                        mv.dst = (uintptr_t)mvdst;
                        mv.src = (uintptr_t)dm;
                        mv.len = 4096;
                        errno = 0;
                        check(ioctl(ufm, UFFDIO_MOVE, &mv) == -1 &&
                              errno == EINVAL,
                              "uffd move dma source EINVAL");
                    } else {
                        check(0, "uffd move dst register");
                    }
                    munmap(mvdst, 4096);
                }
                close(ufm);
            }
            // mremap growth cannot extend a fixed-size dma-buf object
            // (host oracle EFAULT). A same-size move must preserve the
            // object frames themselves — not a writable anonymous copy —
            // so a later write through the owner's GEM alias is visible
            // at the moved read-only mapping.
            errno = 0;
            void *mgrow = mremap(m, rosize, rosize * 2, MREMAP_MAYMOVE);
            check(mgrow == MAP_FAILED && errno == EFAULT,
                  "ro dma mremap grow EFAULT");
            errno = 0;
            void *moved = mremap(m, rosize, rosize, MREMAP_MAYMOVE);
            check(moved != MAP_FAILED,
                  "ro dma mremap move succeeds");
            if (moved != MAP_FAILED) {
                m = moved;
                if (rgm != MAP_FAILED) {
                    rgm[2] = 0x00676767u;
                    check(((volatile unsigned *)m)[2] == 0x00676767u,
                          "mremap moved dma mapping still aliases object");
                }
                errno = 0;
                check(mprotect(m, rosize, PROT_READ | PROT_WRITE) == -1 &&
                      errno == EACCES,
                      "mremap preserves ro dma no-write");
            }
            // Shrinking is the one upstream-valid object mremap shape:
            // it drops only the tail reference while the surviving head
            // remains the same object mapping.
            void *sm = mmap(NULL, rosize, PROT_READ, MAP_SHARED, rofd, 0);
            if (sm != MAP_FAILED) {
                errno = 0;
                void *shrunk = mremap(sm, rosize, rosize / 2, 0);
                check(shrunk == sm &&
                      *(volatile unsigned *)shrunk == 0x0051a7c0u,
                      "ro dma mremap shrink keeps object head");
                if (shrunk != MAP_FAILED) munmap(shrunk, rosize / 2);
            } else {
                check(0, "ro dma mmap for shrink probe");
            }
            errno = 0;
            check(madvise(m, rosize, MADV_DONTNEED) == -1 && errno == EINVAL &&
                  *(volatile unsigned *)m == 0x0051a7c0u,
                  "ro dma DONTNEED EINVAL keeps data");
            errno = 0;
            check(madvise(m, rosize, MADV_COLD) == -1 && errno == EINVAL,
                  "ro dma COLD EINVAL");
            errno = 0;
            check(madvise(m, rosize, MADV_PAGEOUT) == -1 && errno == EINVAL,
                  "ro dma PAGEOUT EINVAL");
            errno = 0;
            check(madvise(m, rosize, MADV_REMOVE) == -1 && errno == EACCES,
                  "ro dma REMOVE EACCES");
            // Upstream remembers that a shared read-only file mapping
            // lacks VM_MAYWRITE: a later mprotect cannot add write.
            errno = 0;
            int mp = mprotect(m, rosize, PROT_READ | PROT_WRITE);
            check(mp == -1 && errno == EACCES,
                  "ro dma mprotect writable EACCES");
            if (mp == 0 && rgm != MAP_FAILED) {
                rgm[0] = 0;
                ((volatile unsigned char *)m)[0] = 0xa7;
                check(rgm[0] != 0xa7,
                      "ro dma mprotect write aliases object");
            }
            munmap(m, rosize);
        }
        if (rgm != MAP_FAILED) munmap((void *)rgm, rosize);
        errno = 0;
        m = mmap(NULL, rosize, PROT_READ | PROT_WRITE, MAP_SHARED, rofd, 0);
        check(m == MAP_FAILED && errno == EACCES,
              "ro dma mmap writable EACCES");
        int later = export_prime(a, roh, DRM_RDWR);
        check(later >= 0 &&
              (fcntl(later, F_GETFL) & O_ACCMODE) == O_RDONLY,
              "later RDWR export keeps first accmode");
        if (later >= 0) close(later);
    }

    // ---- export-cache death at the last handle -------------------
    // Close every dma fd while the handle lives: re-export keeps the
    // cached inode. Then let a framebuffer hold the storage while the
    // last handle disappears: upstream drops obj->dma_buf with the
    // handle count, so a handle re-disclosed through GETFB2 exports a
    // fresh dma-buf inode even though the GEM storage never died.
    unsigned long long esize = 0;
    unsigned eh = make_dumb(a, &esize);
    int efd = eh ? export_prime(a, eh, DRM_RDWR) : -1;
    struct stat es1, es2, es3;
    check(eh != 0 && efd >= 0 && fstat(efd, &es1) == 0,
          "cache-invalidation export setup");
    if (efd >= 0) close(efd);
    int eagain = eh ? export_prime(a, eh, 0) : -1;
    check(eagain >= 0 && fstat(eagain, &es2) == 0 &&
          es2.st_ino == es1.st_ino,
          "close+reexport keeps live cache ino");
    if (eagain >= 0) close(eagain);

    struct drm_mode_fb_cmd2 efb;
    memset(&efb, 0, sizeof efb);
    efb.width = 64; efb.height = 64;
    efb.pixel_format = DRM_FORMAT_XRGB8888;
    efb.handles[0] = eh;
    efb.pitches[0] = 256;
    unsigned efb_id = 0;
    int livefd = eh ? export_prime(a, eh, DRM_RDWR) : -1;
    check(livefd >= 0, "cache proof live dma fd setup");
    check(eh != 0 && ioctl(a, DRM_IOCTL_MODE_ADDFB2, &efb) == 0 &&
          (efb_id = efb.fb_id) != 0,
          "cache proof ADDFB2 pins object");
    if (eh) destroy_dumb(a, eh);
    struct drm_mode_fb_cmd2 eg;
    memset(&eg, 0, sizeof eg);
    eg.fb_id = efb_id;
    check(efb_id != 0 && ioctl(a, DRM_IOCTL_MODE_GETFB2, &eg) == 0 &&
          eg.handles[0] != 0,
          "GETFB2 rediscloses pinned object");
    int nfd = eg.handles[0] ? export_prime(a, eg.handles[0], 0) : -1;
    check(nfd >= 0 && fstat(nfd, &es3) == 0 &&
          (fcntl(nfd, F_GETFL) & O_ACCMODE) == O_RDONLY &&
          es3.st_ino != es1.st_ino,
          "live fd does not stale-cache access");
    // The old and new dma-buf generations are distinct identities even
    // though they name the same GEM storage. Importing both into one
    // DRM file must therefore mint distinct handles (upstream keys the
    // per-file PRIME cache by struct dma_buf, not by GEM object), and
    // re-exporting each handle must recover that handle's own identity:
    // the object cache points at the fresh read-only generation here,
    // so re-exporting the old handle is the decisive handle-keyed test.
    unsigned oldimp = 0, newimp = 0;
    check(livefd >= 0 && nfd >= 0 &&
          import_prime(b, livefd, &oldimp) == 0 &&
          import_prime(b, nfd, &newimp) == 0 &&
          oldimp != 0 && newimp != 0 && oldimp != newimp,
          "dma generations import distinct handles");
    int reold = oldimp ? export_prime(b, oldimp, 0) : -1;
    int renew = newimp ? export_prime(b, newimp, 0) : -1;
    struct stat stold, stnew;
    check(reold >= 0 && fstat(reold, &stold) == 0 &&
          (fcntl(reold, F_GETFL) & O_ACCMODE) == O_RDWR &&
          stold.st_ino == es1.st_ino,
          "old handle reexport keeps old identity");
    check(renew >= 0 && fstat(renew, &stnew) == 0 &&
          (fcntl(renew, F_GETFL) & O_ACCMODE) == O_RDONLY &&
          stnew.st_ino == es3.st_ino,
          "new handle reexport keeps new identity");
    if (reold >= 0) close(reold);
    if (renew >= 0) close(renew);
    if (oldimp) destroy_dumb(b, oldimp);
    if (newimp) destroy_dumb(b, newimp);
    if (nfd >= 0) close(nfd);
    if (livefd >= 0) close(livefd);
    if (eg.handles[0]) destroy_dumb(a, eg.handles[0]);
    if (efb_id) ioctl(a, DRM_IOCTL_MODE_RMFB, &efb_id);

    // ---- object survives handle close; cache entry is removed -----
    unsigned long long vsize = 0;
    unsigned victim = make_dumb(a, &vsize);
    unsigned filler1 = make_dumb(a, NULL);
    int vfd = victim ? export_prime(a, victim, DRM_RDWR) : -1;
    check(victim != 0 && filler1 != 0 && vfd >= 0,
          "victim/filler export setup");
    volatile unsigned *vm = MAP_FAILED;
    if (vfd >= 0) {
        vm = mmap(NULL, vsize, PROT_READ | PROT_WRITE, MAP_SHARED, vfd, 0);
        if (vm != MAP_FAILED) vm[0] = 0x00555666u;
    }
    destroy_dumb(a, victim);
    unsigned filler2 = make_dumb(a, NULL);
    check(filler2 == victim, "filler reuses victim handle number");
    unsigned reimp = 0;
    check(import_prime(a, vfd, &reimp) == 0 && reimp != 0 &&
          reimp != victim,
          "reimport after delete mints fresh handle");
    check(vm != MAP_FAILED && vm[0] == 0x00555666u,
          "object memory survives original handle close");
    struct stat vst, rst;
    int rfd = reimp ? export_prime(a, reimp, 0) : -1;
    check(rfd >= 0 && fstat(vfd, &vst) == 0 && fstat(rfd, &rst) == 0 &&
          vst.st_ino == rst.st_ino,
          "reexport imported object same dma ino");
    if (rfd >= 0) close(rfd);
    if (vm != MAP_FAILED) munmap((void *)vm, vsize);
    if (reimp) destroy_dumb(a, reimp);
    if (filler1) destroy_dumb(a, filler1);
    if (filler2) destroy_dumb(a, filler2);
    if (vfd >= 0) close(vfd);

    // Identity/table lifecycle stress: far more dma-buf generations
    // than the fixed kernel tables hold must recycle cleanly when both
    // the fd and the last GEM handle close.
    int recycle_ok = 1;
    for (int i = 0; i < 300; i++) {
        unsigned long long ssz = 0;
        unsigned sh = make_dumb(a, &ssz);
        int sf = sh ? export_prime(a, sh, 0) : -1;
        if (!sh || sf < 0) {
            recycle_ok = 0;
            if (sh) destroy_dumb(a, sh);
            break;
        }
        close(sf);
        destroy_dumb(a, sh);
    }
    check(recycle_ok, "dma identities recycle after close");

    // ---- cleanup ---------------------------------------------------
    if (rofd >= 0) close(rofd);
    if (roh) destroy_dumb(a, roh);
    if (bh1) destroy_dumb(b, bh1);
    close(dma2);
    close(dma1);
    destroy_dumb(a, handle);
    close(b);
    close(a);
    printf("primetest: %d failures\n", fails);
    return fails;
}
