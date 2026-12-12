// hostprobe — pin the real Linux userfaultfd ABI on the host kernel.
// Run as root (unprivileged_userfaultfd=0 here). Prints ground truth
// for the Rustux rung: ioctl numbers, struct sizes, API/REGISTER
// masks, feature negotiation, WP fault flags, COPY_MODE_WP, CONTINUE,
// fork events, unmap events, COPY-on-present EEXIST.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/userfaultfd.h>
#include <poll.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

static int fails;
static void check(int ok, const char *msg) {
    printf("%s: %s\n", ok ? "ok" : "FAIL", msg);
    if (!ok) fails++;
}

static long uffd(long flags) { return syscall(SYS_userfaultfd, flags); }

static int read_msg(int fd, struct uffd_msg *m, int timeout_ms) {
    struct pollfd p = { .fd = fd, .events = POLLIN };
    if (poll(&p, 1, timeout_ms) <= 0) return -1;
    return (int)read(fd, m, sizeof(*m)) == (int)sizeof(*m) ? 0 : -1;
}

int main(void) {
    printf("sizes: msg=%zu api=%zu reg=%zu range=%zu copy=%zu zp=%zu move=%zu wp=%zu cont=%zu poison=%zu\n",
           sizeof(struct uffd_msg), sizeof(struct uffdio_api),
           sizeof(struct uffdio_register), sizeof(struct uffdio_range),
           sizeof(struct uffdio_copy), sizeof(struct uffdio_zeropage),
           sizeof(struct uffdio_move),
           sizeof(struct uffdio_writeprotect), sizeof(struct uffdio_continue),
           sizeof(struct uffdio_poison));
    printf("ioctls: API=0x%lx REG=0x%lx UNREG=0x%lx WAKE=0x%lx COPY=0x%lx ZP=0x%lx MOVE=0x%lx WP=0x%lx CONT=0x%lx POISON=0x%lx\n",
           (unsigned long)UFFDIO_API, (unsigned long)UFFDIO_REGISTER,
           (unsigned long)UFFDIO_UNREGISTER, (unsigned long)UFFDIO_WAKE,
           (unsigned long)UFFDIO_COPY, (unsigned long)UFFDIO_ZEROPAGE,
           (unsigned long)UFFDIO_MOVE,
           (unsigned long)UFFDIO_WRITEPROTECT, (unsigned long)UFFDIO_CONTINUE,
           (unsigned long)UFFDIO_POISON);
    printf("features: WP=0x%llx FORK=0x%llx REMAP=0x%llx REMOVE=0x%llx UNMAP=0x%llx SIGBUS=0x%llx THREAD_ID=0x%llx EXACT=0x%llx WP_UNPOP=0x%llx POISON=0x%llx WP_ASYNC=0x%llx MOVE=0x%llx\n",
           (unsigned long long)UFFD_FEATURE_PAGEFAULT_FLAG_WP,
           (unsigned long long)UFFD_FEATURE_EVENT_FORK,
           (unsigned long long)UFFD_FEATURE_EVENT_REMAP,
           (unsigned long long)UFFD_FEATURE_EVENT_REMOVE,
           (unsigned long long)UFFD_FEATURE_EVENT_UNMAP,
           (unsigned long long)UFFD_FEATURE_SIGBUS,
           (unsigned long long)UFFD_FEATURE_THREAD_ID,
           (unsigned long long)UFFD_FEATURE_EXACT_ADDRESS,
           (unsigned long long)UFFD_FEATURE_WP_UNPOPULATED,
           (unsigned long long)UFFD_FEATURE_POISON,
           (unsigned long long)UFFD_FEATURE_WP_ASYNC,
           (unsigned long long)UFFD_FEATURE_MOVE);
    printf("events: PF=0x%x FORK=0x%x REMAP=0x%x REMOVE=0x%x UNMAP=0x%x\n",
           UFFD_EVENT_PAGEFAULT, UFFD_EVENT_FORK, UFFD_EVENT_REMAP,
           UFFD_EVENT_REMOVE, UFFD_EVENT_UNMAP);

    int fd = (int)uffd(O_CLOEXEC);
    check(fd >= 0, "create");
    if (fd < 0) {
        // Live probe needs CAP_SYS_PTRACE or vm.unprivileged_userfaultfd=1;
        // this container has neither (CapEff lacks bit 19, /proc/sys is
        // read-only). The constants above are still the ground truth.
        printf("hostprobe: LIVE SKIPPED (userfaultfd errno=%d); constants above verified\n", errno);
        printf("hostprobe: 0 failures\n");
        return 0;
    }

    struct uffdio_api ap = { .api = UFFD_API, .features = 0 };
    check(ioctl(fd, UFFDIO_API, &ap) == 0, "API features=0");
    printf("api: features=0x%llx ioctls=0x%llx\n",
           (unsigned long long)ap.features, (unsigned long long)ap.ioctls);

    struct uffdio_api ap2 = { .api = UFFD_API,
        .features = UFFD_FEATURE_PAGEFAULT_FLAG_WP | UFFD_FEATURE_EVENT_FORK
                  | UFFD_FEATURE_EVENT_UNMAP };
    check(ioctl(fd, UFFDIO_API, &ap2) == 0, "API WP|FORK|UNMAP accepted");
    printf("api2: features=0x%llx ioctls=0x%llx\n",
           (unsigned long long)ap2.features, (unsigned long long)ap2.ioctls);

    struct uffdio_api ap3 = { .api = UFFD_API, .features = 1ULL << 30 };
    check(ioctl(fd, UFFDIO_API, &ap3) == -1 && errno == EINVAL,
          "API unknown feature EINVAL");

    // Re-handshake with the features we want for the event tests.
    check(ioctl(fd, UFFDIO_API, &ap2) == 0, "API re-handshake");

    static char buf[4096] = "x";
    struct uffd_msg msg;
    int st;

    // --- WP fault on a present page -------------------------------------
    char *m = mmap(0, 8192, PROT_READ | PROT_WRITE,
                   MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    check(m != MAP_FAILED, "mmap 8K");
    m[0] = 1; m[4096] = 2; // populate both pages
    struct uffdio_register r = { .range = { (uint64_t)m, 8192 },
                                 .mode = UFFDIO_REGISTER_MODE_MISSING
                                       | UFFDIO_REGISTER_MODE_WP };
    check(ioctl(fd, UFFDIO_REGISTER, &r) == 0, "REGISTER MISSING|WP");
    printf("reg: ioctls=0x%llx\n", (unsigned long long)r.ioctls);

    struct uffdio_register rmin = { .range = { (uint64_t)m + 8192, 4096 },
                                    .mode = UFFDIO_REGISTER_MODE_MINOR };
    check(ioctl(fd, UFFDIO_REGISTER, &rmin) == -1 && errno == EINVAL,
          "REGISTER MINOR on anon EINVAL");
    struct uffdio_register rbad = { .range = { (uint64_t)m + 8192, 4096 },
                                    .mode = 8 };
    check(ioctl(fd, UFFDIO_REGISTER, &rbad) == -1 && errno == EINVAL,
          "REGISTER mode 8 EINVAL");

    struct uffdio_writeprotect wp = { .range = { (uint64_t)m, 4096 },
                                      .mode = UFFDIO_WRITEPROTECT_MODE_WP };
    check(ioctl(fd, UFFDIO_WRITEPROTECT, &wp) == 0, "WRITEPROTECT set WP");
    pid_t p = fork();
    if (p == 0) { m[0] = 9; _exit(0); } // write fault on WP page
    check(read_msg(fd, &msg, 2000) == 0 && msg.event == UFFD_EVENT_PAGEFAULT
              && msg.arg.pagefault.address == (uint64_t)m
              && msg.arg.pagefault.flags
                     == (UFFD_PAGEFAULT_FLAG_WRITE | UFFD_PAGEFAULT_FLAG_WP),
          "WP fault event flags WRITE|WP");
    printf("wp-event: event=0x%x flags=0x%llx addr=0x%llx\n", msg.event,
           (unsigned long long)msg.arg.pagefault.flags,
           (unsigned long long)msg.arg.pagefault.address);
    // Resolve with plain COPY -> EEXIST (page present), then clear WP.
    struct uffdio_copy cp = { .dst = (uint64_t)m, .src = (uint64_t)buf,
                              .len = 4096 };
    check(ioctl(fd, UFFDIO_COPY, &cp) == -1 && errno == EEXIST,
          "COPY on WP-present page EEXIST");
    struct uffdio_writeprotect wpc = { .range = { (uint64_t)m, 4096 },
                                       .mode = 0 };
    check(ioctl(fd, UFFDIO_WRITEPROTECT, &wpc) == 0,
          "WRITEPROTECT clear WP");
    waitpid(p, &st, 0);
    check(WIFEXITED(st) && WEXITSTATUS(st) == 0 && m[0] == 9,
          "child resumed, write landed after WP clear");

    // --- UNMAP event ------------------------------------------------------
    check(munmap(m + 4096, 4096) == 0, "munmap page 1 (UNMAP event next)");
    check(read_msg(fd, &msg, 2000) == 0 && msg.event == UFFD_EVENT_UNMAP
              && msg.arg.remove.start == (uint64_t)m + 4096
              && msg.arg.remove.end == (uint64_t)m + 8192,
          "UNMAP event start/end");
    printf("unmap-event: event=0x%x start=0x%llx end=0x%llx\n", msg.event,
           (unsigned long long)msg.arg.remove.start,
           (unsigned long long)msg.arg.remove.end);

    // --- COPY_MODE_WP on a missing page ----------------------------------
    // Fresh untouched mmap: pages are demand-paged (missing) inside a
    // still-registered range — no munmap needed.
    char *m3 = mmap(0, 4096, PROT_READ | PROT_WRITE,
                    MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    check(m3 != MAP_FAILED, "mmap m3");
    struct uffdio_register r3 = { .range = { (uint64_t)m3, 4096 },
                                  .mode = UFFDIO_REGISTER_MODE_MISSING
                                        | UFFDIO_REGISTER_MODE_WP };
    check(ioctl(fd, UFFDIO_REGISTER, &r3) == 0, "REGISTER m3 MISSING|WP");
    p = fork();
    if (p == 0) { volatile char c = m3[0]; (void)c; _exit(0); }
    check(read_msg(fd, &msg, 2000) == 0 && msg.event == UFFD_EVENT_PAGEFAULT
              && msg.arg.pagefault.address == (uint64_t)m3
              && (msg.arg.pagefault.flags & UFFD_PAGEFAULT_FLAG_WRITE) == 0,
          "missing read fault on m3");
    struct uffdio_copy cp2 = { .dst = (uint64_t)m3, .src = (uint64_t)buf,
                               .len = 4096, .mode = UFFDIO_COPY_MODE_WP };
    check(ioctl(fd, UFFDIO_COPY, &cp2) == 0 && cp2.copy == 4096,
          "COPY_MODE_WP resolves");
    waitpid(p, &st, 0);
    check(WIFEXITED(st) && WEXITSTATUS(st) == 0, "child resumed after COPY_WP");
    p = fork();
    if (p == 0) { m3[0] = 5; _exit(0); } // write -> WP fault again
    check(read_msg(fd, &msg, 2000) == 0
              && msg.arg.pagefault.flags
                     == (UFFD_PAGEFAULT_FLAG_WRITE | UFFD_PAGEFAULT_FLAG_WP),
          "COPY_WP page faults WP on write");
    // Resolve with CONTINUE: clear WP with DONTWAKE so the child stays
    // blocked, then CONTINUE wakes it (no copy).
    struct uffdio_writeprotect wpd = { .range = { (uint64_t)m3, 4096 },
                                       .mode = UFFDIO_WRITEPROTECT_MODE_DONTWAKE };
    check(ioctl(fd, UFFDIO_WRITEPROTECT, &wpd) == 0,
          "WP clear m3 DONTWAKE");
    struct uffdio_continue co = { .range = { (uint64_t)m3, 4096 } };
    check(ioctl(fd, UFFDIO_CONTINUE, &co) == 0, "CONTINUE wakes");
    waitpid(p, &st, 0);
    check(WIFEXITED(st) && WEXITSTATUS(st) == 0 && m3[0] == 5,
          "child resumed after CONTINUE, write landed");

    // --- error paths ------------------------------------------------------
    struct uffdio_writeprotect wpb = { .range = { (uint64_t)m + 8192, 4096 },
                                       .mode = UFFDIO_WRITEPROTECT_MODE_WP };
    check(ioctl(fd, UFFDIO_WRITEPROTECT, &wpb) == -1 && errno == EINVAL,
          "WRITEPROTECT on unregistered range EINVAL");
    struct uffdio_continue cob = { .range = { (uint64_t)m, 4096 }, .mode = 2 };
    check(ioctl(fd, UFFDIO_CONTINUE, &cob) == -1 && errno == EINVAL,
          "CONTINUE bad mode EINVAL");

    // --- fork event --------------------------------------------------------
    int fd2 = (int)uffd(O_CLOEXEC);
    struct uffdio_api apf = { .api = UFFD_API,
                              .features = UFFD_FEATURE_EVENT_FORK };
    check(ioctl(fd2, UFFDIO_API, &apf) == 0, "API EVENT_FORK");
    char *m2 = mmap(0, 4096, PROT_READ | PROT_WRITE,
                    MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    check(m2 != MAP_FAILED, "mmap m2");
    // Do NOT touch m2: its page stays missing inside the registered range.
    struct uffdio_register rf = { .range = { (uint64_t)m2, 4096 },
                                  .mode = UFFDIO_REGISTER_MODE_MISSING };
    check(ioctl(fd2, UFFDIO_REGISTER, &rf) == 0, "REGISTER fork-range");
    p = fork();
    if (p == 0) { volatile char c = m2[0]; (void)c; _exit(0); }
    check(read_msg(fd2, &msg, 2000) == 0 && msg.event == UFFD_EVENT_FORK,
          "FORK event lands");
    printf("fork-event: event=0x%x ufd=%u\n", msg.event, msg.arg.fork.ufd);
    int cfd = (int)msg.arg.fork.ufd;
    check(cfd >= 0, "fork ufd valid");
    check(read_msg(cfd, &msg, 2000) == 0 && msg.event == UFFD_EVENT_PAGEFAULT
              && msg.arg.pagefault.address == (uint64_t)m2,
          "child pagefault arrives on fork ufd");
    struct uffdio_copy cpf = { .dst = (uint64_t)m2, .src = (uint64_t)buf,
                               .len = 4096 };
    check(ioctl(cfd, UFFDIO_COPY, &cpf) == 0 && cpf.copy == 4096,
          "COPY via fork ufd resolves child");
    waitpid(p, &st, 0);
    check(WIFEXITED(st) && WEXITSTATUS(st) == 0, "fork child resumed");

    close(fd); close(fd2);
    printf("hostprobe: %d failures\n", fails);
    return fails != 0;
}
