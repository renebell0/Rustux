// uffd2test — userfaultfd modes (run-570): WP, fork events, unmap
// events, CONTINUE, COPY_MODE_WP. Parent = monitor, children fault.
// Event reads use poll() with a 5 s bound so a child setup failure
// fails the test instead of hanging the suite (the plain blocking
// read() of uffdtest.c would wedge forever on a missed event).
// Run-623 adds phases 5-10: MOVE, POISON + SIGBUS feature, REMAP
// event, THREAD_ID + EXACT_ADDRESS, WP_UNPOPULATED + WP_ASYNC,
// REMOVE event (MADV_REMOVE).
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

static int fails;
static void check(int ok, const char *msg) {
    if (!ok) { fails++; printf("FAIL: %s\n", msg); }
}

#define UFFDIO_API         0xC018AA3F
#define UFFDIO_REGISTER    0xC020AA00
#define UFFDIO_UNREGISTER  0x8010AA01
#define UFFDIO_WAKE        0x8010AA02
#define UFFDIO_COPY        0xC028AA03
#define UFFDIO_ZEROPAGE    0xC020AA04
#define UFFDIO_MOVE        0xC028AA05
#define UFFDIO_WRITEPROTECT 0xC018AA06
#define UFFDIO_CONTINUE    0xC020AA07
#define UFFDIO_POISON      0xC020AA08

#define UFFD_EVENT_PAGEFAULT 0x12
#define UFFD_EVENT_FORK      0x13
#define UFFD_EVENT_REMAP     0x14
#define UFFD_EVENT_REMOVE    0x15
#define UFFD_EVENT_UNMAP     0x16
#define UFFD_PF_WRITE 1
#define UFFD_PF_WP    2

#define FEAT_WP        (1 << 0)
#define FEAT_FORK      (1 << 1)
#define FEAT_REMAP     (1 << 2)
#define FEAT_REMOVE    (1 << 3)
#define FEAT_UNMAP     (1 << 6)
#define FEAT_SIGBUS    (1 << 7)
#define FEAT_THREAD_ID (1 << 8)
#define FEAT_EXACT     (1 << 11)
#define FEAT_WP_UNPOP  (1 << 13)
#define FEAT_POISON    (1 << 14)
#define FEAT_WP_ASYNC  (1 << 15)
#define FEAT_MOVE      (1 << 16)
#define MODE_MISSING 1
#define MODE_WP      2
#define MODE_MINOR   4
#define WP_SET       1
#define WP_DONTWAKE  2
#define COPY_DONTWAKE 1
#define COPY_WP       2
#define MOVE_DONTWAKE 1
#define MOVE_ALLOW_SRC_HOLES 2
#define POISON_DONTWAKE 1
#define CONT_WP      2
#define MADV_REMOVE  9

struct uffd_msg {                 // 32 bytes
    uint8_t event, r1; uint16_t r2; uint32_t r3;
    uint64_t a, b, c;
};
struct uffdio_api { uint64_t api, features, ioctls; };
struct uffdio_range { uint64_t start, len; };
struct uffdio_register { struct uffdio_range range; uint64_t mode, ioctls; };
struct uffdio_copy { uint64_t dst, src, len, mode; int64_t copy; };
struct uffdio_zeropage { struct uffdio_range range; uint64_t mode; int64_t zeropage; };
struct uffdio_writeprotect { struct uffdio_range range; uint64_t mode; };
struct uffdio_continue { struct uffdio_range range; uint64_t mode; int64_t mapped; };
struct uffdio_move { uint64_t dst, src, len, mode; int64_t move; };
struct uffdio_poison { struct uffdio_range range; uint64_t mode; int64_t updated; };

static long uffd(long flags) { return syscall(323, flags); }

// Read one 32-byte event, bounded: poll() wakes on POLLIN as soon
// as the kernel posts (wake_pollers in uffd_post); the 60 s timeout
// is only a hang guard for a child that never faults. 60 s, not 5:
// under the suite's ~150-task load a forked child has taken 28
// guest-seconds to reach its first fault (run-626 attempts 3-4),
// so a 5 s guard fires on a healthy-but-slow child and the parent
// then resolves a fault it never saw, on a garbage msg.
static int read_msg_to(int fd, struct uffd_msg *m, int timeout_ms) {
    struct pollfd p = { .fd = fd, .events = POLLIN };
    if (poll(&p, 1, timeout_ms) <= 0) return -1;
    if (!(p.revents & POLLIN)) return -1;
    return read(fd, m, 32) == 32 ? 0 : -1;
}

// Reap a phase child without wedging the suite: a healthy child
// exits within moments of a successful resolve, but a child parked
// on a fault nobody will resolve (timed-out read, failed ioctl)
// never exits, and a plain waitpid would hang the whole run —
// launch() never returns, no boot summary, no exit 33. Wait
// boundedly (10 s grace for a slow-but-healthy child), then SIGKILL
// and reap; the failure is already counted by check(), and the
// WIFEXITED check below fails on the kill, as it should.
static void reap_child(pid_t p, int *st) {
    for (int i = 0; i < 1000; i++) {
        if (waitpid(p, st, WNOHANG) == p) return;
        usleep(10 * 1000);
    }
    kill(p, SIGKILL);
    waitpid(p, st, 0);
}

static pid_t fork_retry(void) {
    pid_t p = -1;
    for (int i = 0; i < 300 && (p = fork()) < 0; i++) usleep(10 * 1000);
    return p;
}

int main(void) {
    printf("uffd2test: begin\n");
    static char hello[4096] = "hello uffd wp";

    int fd = (int)uffd(O_CLOEXEC);
    check(fd >= 0, "userfaultfd create");
    if (fd < 0) { printf("uffd2test: %d failures\n", fails); _exit(fails); }

    // --- surface: features, modes, error paths -------------------------
    struct uffdio_api bad = { .api = 0xAA, .features = 1ULL << 30 };
    check(ioctl(fd, UFFDIO_API, &bad) == -1 && errno == EINVAL,
          "API: unknown feature EINVAL");
    struct uffdio_api ap = { .api = 0xAA,
        .features = FEAT_WP | FEAT_FORK | FEAT_UNMAP };
    check(ioctl(fd, UFFDIO_API, &ap) == 0
              && (ap.features & (FEAT_WP | FEAT_FORK | FEAT_UNMAP))
                     == (FEAT_WP | FEAT_FORK | FEAT_UNMAP),
          "API: WP|FORK|UNMAP negotiated");
    check(ioctl(fd, UFFDIO_REGISTER,
                &(struct uffdio_register){ .range = {0x900000, 4096},
                                           .mode = MODE_MINOR }) == -1
              && errno == EINVAL,
          "REGISTER: MINOR EINVAL");
    check(ioctl(fd, UFFDIO_REGISTER,
                &(struct uffdio_register){ .range = {0x900000, 4096},
                                           .mode = 8 }) == -1
              && errno == EINVAL,
          "REGISTER: mode 8 EINVAL");
    check(ioctl(fd, UFFDIO_REGISTER,
                &(struct uffdio_register){ .range = {0x900000, 4096},
                                           .mode = 0 }) == -1
              && errno == EINVAL,
          "REGISTER: mode 0 EINVAL");
    check(ioctl(fd, UFFDIO_WRITEPROTECT,
                &(struct uffdio_writeprotect){ .range = {0x900000, 4096},
                                               .mode = WP_SET }) == -1
              && errno == EINVAL,
          "WRITEPROTECT: unregistered range EINVAL");
    check(ioctl(fd, UFFDIO_CONTINUE,
                &(struct uffdio_continue){ .range = {0x900000, 4096},
                                           .mode = 4 }) == -1
              && errno == EINVAL,
          "CONTINUE: bad mode EINVAL");
    check(ioctl(fd, UFFDIO_CONTINUE,
                &(struct uffdio_continue){ .range = {0x900000, 4096} }) == -1
              && errno == EAGAIN,
          "CONTINUE: unregistered range EAGAIN");

    // --- phase 1: WP fault, COPY EEXIST, WRITEPROTECT-clear ------------
    pid_t p = fork_retry();
    if (p == 0) {
        char *m = mmap(0, 8192, PROT_READ | PROT_WRITE,
                       MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (m == MAP_FAILED) _exit(7);
        m[0] = 1; m[4096] = 2;
        struct uffdio_register r = { .range = {(uint64_t)m, 8192},
                                     .mode = MODE_MISSING | MODE_WP };
        if (ioctl(fd, UFFDIO_REGISTER, &r) != 0) _exit(9);
        if ((r.ioctls & 0x1FC) != 0x1FC) _exit(10);
        struct uffdio_writeprotect wps = { .range = {(uint64_t)m, 4096},
                                           .mode = WP_SET };
        if (ioctl(fd, UFFDIO_WRITEPROTECT, &wps) != 0) _exit(11);
        m[0] = 9; // write fault on the WP'd page -> blocks
        if (m[0] != 9) _exit(12);
        _exit(0);
    }
    if (p <= 0) {
        printf("uffd2test: SKIP phase 1 (task table full)\n");
        printf("uffd2test: %d failures\n", fails);
        _exit(fails);
    }
    struct uffd_msg msg;
    check(read_msg_to(fd, &msg, 60000) == 0 && msg.event == UFFD_EVENT_PAGEFAULT
              && msg.a == (UFFD_PF_WRITE | UFFD_PF_WP) && msg.c == 0,
          "WP fault: event flags WRITE|WP, ptid 0 without THREAD_ID");
    struct uffdio_copy cp = { .dst = msg.b, .src = (uint64_t)hello,
                              .len = 4096 };
    check(ioctl(fd, UFFDIO_COPY, &cp) == -1 && errno == EEXIST,
          "COPY on WP-present page EEXIST");
    struct uffdio_writeprotect wpc = { .range = {msg.b, 4096}, .mode = 0 };
    check(ioctl(fd, UFFDIO_WRITEPROTECT, &wpc) == 0,
          "WRITEPROTECT clear resolves WP fault");
    int st;
    reap_child(p, &st);
    check(WIFEXITED(st) && WEXITSTATUS(st) == 0,
          "child: WP fault resolved, write landed");

    // --- phase 2: COPY_MODE_WP + CONTINUE -------------------------------
    p = fork_retry();
    if (p == 0) {
        char *m = mmap(0, 4096, PROT_READ | PROT_WRITE,
                       MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (m == MAP_FAILED) _exit(7);
        if (munmap(m, 4096) != 0) _exit(8);
        struct uffdio_register r = { .range = {(uint64_t)m, 4096},
                                     .mode = MODE_MISSING | MODE_WP };
        if (ioctl(fd, UFFDIO_REGISTER, &r) != 0) _exit(9);
        volatile char c = m[0]; // missing read fault -> COPY_MODE_WP
        if (c != 'h') _exit(11);
        m[0] = 5; // write fault on the WP'd page -> CONTINUE
        if (m[0] != 5) _exit(12);
        _exit(0);
    }
    if (p <= 0) {
        printf("uffd2test: SKIP phase 2 (task table full)\n");
        printf("uffd2test: %d failures\n", fails);
        _exit(fails);
    }
    check(read_msg_to(fd, &msg, 60000) == 0 && msg.event == UFFD_EVENT_PAGEFAULT
              && msg.a == 0,
          "COPY_WP: missing read fault, no flags");
    struct uffdio_copy cp2 = { .dst = msg.b, .src = (uint64_t)hello,
                               .len = 4096, .mode = COPY_WP };
    check(ioctl(fd, UFFDIO_COPY, &cp2) == 0 && cp2.copy == 4096,
          "COPY_MODE_WP resolves missing fault");
    check(read_msg_to(fd, &msg, 60000) == 0 && msg.event == UFFD_EVENT_PAGEFAULT
              && msg.a == (UFFD_PF_WRITE | UFFD_PF_WP),
          "COPY_WP page faults WP on write");
    struct uffdio_writeprotect wpd = { .range = {msg.b, 4096},
                                       .mode = WP_DONTWAKE };
    check(ioctl(fd, UFFDIO_WRITEPROTECT, &wpd) == 0,
          "WRITEPROTECT clear DONTWAKE keeps faulter parked");
    struct uffdio_continue co = { .range = {msg.b, 4096} };
    check(ioctl(fd, UFFDIO_CONTINUE, &co) == 0 && co.mapped == 0,
          "CONTINUE wakes faulter");
    reap_child(p, &st);
    check(WIFEXITED(st) && WEXITSTATUS(st) == 0,
          "child: COPY_WP + CONTINUE, write landed");

    // --- phase 3: fork events + dup'd uffd fd --------------------------
    // The parent dup()s fd2 before fork, so the child inherits TWO
    // slots on one OFD (fdtab_dup bumps refs per slot). The fork
    // rebind must give the new child OFD one ref per slot: closing
    // one dup in the child must not destroy the child object under
    // the other slot (pre-fix: the rebind processed the same OFD
    // twice, minting a leaked OFD and leaving two slots sharing a
    // single ref).
    int fd2 = (int)uffd(O_CLOEXEC);
    check(fd2 >= 0, "fork uffd create");
    struct uffdio_api apf = { .api = 0xAA, .features = FEAT_FORK };
    check(ioctl(fd2, UFFDIO_API, &apf) == 0, "API EVENT_FORK");
    char *m2 = mmap(0, 8192, PROT_READ | PROT_WRITE,
                    MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    check(m2 != MAP_FAILED, "mmap fork range");
    check(munmap(m2, 8192) == 0, "munmap fork range (missing)");
    struct uffdio_register rf = { .range = {(uint64_t)m2, 8192},
                                  .mode = MODE_MISSING };
    check(ioctl(fd2, UFFDIO_REGISTER, &rf) == 0, "REGISTER fork range");
    int fd2b = dup(fd2);
    check(fd2b >= 0, "dup fork uffd");
    p = fork_retry();
    if (p == 0) {
        volatile char c = m2[0]; // faults in the child's mm
        (void)c;
        close(fd2b); // one dup goes; the child object must survive
        volatile char d = m2[4096]; // second fault, same object
        (void)d;
        _exit(0);
    }
    if (p <= 0) {
        printf("uffd2test: SKIP phase 3 (task table full)\n");
        printf("uffd2test: %d failures\n", fails);
        _exit(fails);
    }
    check(read_msg_to(fd2, &msg, 60000) == 0 && msg.event == UFFD_EVENT_FORK,
          "FORK event lands");
    int cfd = (int)msg.a; // fork ufd at offset 8
    check(cfd >= 0, "fork ufd valid");
    check(read_msg_to(cfd, &msg, 60000) == 0
              && msg.event == UFFD_EVENT_PAGEFAULT
              && msg.b == (uint64_t)m2,
          "child pagefault 1 arrives on fork ufd");
    struct uffdio_copy cpf = { .dst = (uint64_t)m2, .src = (uint64_t)hello,
                               .len = 4096 };
    check(ioctl(cfd, UFFDIO_COPY, &cpf) == 0 && cpf.copy == 4096,
          "COPY via fork ufd resolves child fault 1");
    check(read_msg_to(cfd, &msg, 60000) == 0
              && msg.event == UFFD_EVENT_PAGEFAULT
              && msg.b == (uint64_t)m2 + 4096,
          "child pagefault 2 arrives after dup close");
    cpf.dst = (uint64_t)m2 + 4096;
    check(ioctl(cfd, UFFDIO_COPY, &cpf) == 0 && cpf.copy == 4096,
          "COPY via fork ufd resolves child fault 2");
    reap_child(p, &st);
    check(WIFEXITED(st) && WEXITSTATUS(st) == 0, "fork child resumed");
    // The parent's own fd/object must still answer after the fork
    // (a non-blocking probe: the parent can never fault on its own
    // range, it is its own resolver).
    struct uffdio_api apf2 = { .api = 0xAA, .features = FEAT_FORK };
    check(ioctl(fd2, UFFDIO_API, &apf2) == 0, "parent uffd alive after fork");
    close(fd2b);
    close(fd2);

    // --- phase 4: unmap event + range trim ------------------------------
    int fd3 = (int)uffd(O_CLOEXEC);
    check(fd3 >= 0, "unmap uffd create");
    struct uffdio_api apu = { .api = 0xAA, .features = FEAT_UNMAP };
    check(ioctl(fd3, UFFDIO_API, &apu) == 0, "API EVENT_UNMAP");
    char *m3 = mmap(0, 8192, PROT_READ | PROT_WRITE,
                    MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    check(m3 != MAP_FAILED, "mmap unmap range");
    struct uffdio_register ru = { .range = {(uint64_t)m3, 8192},
                                  .mode = MODE_MISSING };
    check(ioctl(fd3, UFFDIO_REGISTER, &ru) == 0, "REGISTER unmap range");
    check(munmap(m3 + 4096, 4096) == 0, "munmap half the range");
    check(read_msg_to(fd3, &msg, 60000) == 0 && msg.event == UFFD_EVENT_UNMAP
              && msg.a == (uint64_t)m3 + 4096
              && msg.b == (uint64_t)m3 + 8192,
          "UNMAP event start/end");
    // The trim left [m3, m3+4096) registered: re-registering the
    // freed half must succeed (it would EINVAL on a stale entry).
    struct uffdio_register ru2 = { .range = {(uint64_t)m3 + 4096, 4096},
                                   .mode = MODE_MISSING };
    check(ioctl(fd3, UFFDIO_REGISTER, &ru2) == 0,
          "trim: freed half re-registers");
    check(ioctl(fd3, UFFDIO_UNREGISTER,
                &(struct uffdio_range){ (uint64_t)m3, 8192 }) == 0,
          "UNREGISTER trimmed range");
    int v = 1;
    ioctl(fd3, FIONBIO, &v);
    check(read(fd3, (char[64]){0}, 64) == -1 && errno == EAGAIN,
          "ring empty after UNREGISTER");
    check(munmap(m3, 4096) == 0, "munmap unregistered remainder");
    check(read(fd3, (char[64]){0}, 64) == -1 && errno == EAGAIN,
          "munmap of unregistered range posts nothing");
    close(fd3);

    // --- phase 5: UFFDIO_MOVE ---------------------------------------------
    // Error paths first, on the parent's own mm (separate object
    // fd5 so the child flow below can't collide addresses).
    int fd5 = (int)uffd(O_CLOEXEC);
    check(fd5 >= 0, "move uffd create");
    struct uffdio_api apm = { .api = 0xAA, .features = FEAT_MOVE };
    check(ioctl(fd5, UFFDIO_API, &apm) == 0, "API MOVE feature");
    char *ps = mmap(0, 4096, PROT_READ | PROT_WRITE,
                    MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    check(ps != MAP_FAILED, "mmap move src");
    ps[0] = 0x5A;
    char *pd = mmap(0, 4096, PROT_READ | PROT_WRITE,
                    MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    check(pd != MAP_FAILED, "mmap move dst");
    pd[0] = 1; // populate: mapped dst
    struct uffdio_register rm = { .range = {(uint64_t)pd, 4096},
                                  .mode = MODE_MISSING };
    check(ioctl(fd5, UFFDIO_REGISTER, &rm) == 0, "REGISTER move dst");
    struct uffdio_move mv = { .dst = (uint64_t)pd, .src = (uint64_t)ps,
                              .len = 4096 };
    check(ioctl(fd5, UFFDIO_MOVE, &mv) == -1 && errno == EEXIST,
          "MOVE onto mapped dst EEXIST");
    check(ioctl(fd5, UFFDIO_MOVE,
                &(struct uffdio_move){ .dst = (uint64_t)pd, .src = (uint64_t)ps,
                                      .len = 4096, .mode = 8 }) == -1
              && errno == EINVAL,
          "MOVE bad mode EINVAL");
    check(ioctl(fd5, UFFDIO_MOVE,
                &(struct uffdio_move){ .dst = 0x700000, .src = (uint64_t)ps,
                                      .len = 4096 }) == -1
              && errno == EINVAL,
          "MOVE unregistered dst EINVAL");
    // Holes: punch both pages of a fresh range (VMA stays, leaves
    // go — the only hole shape Rustux can make inside a VMA).
    char *ph = mmap(0, 8192, PROT_READ | PROT_WRITE,
                    MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    check(ph != MAP_FAILED, "mmap move holes");
    check(madvise(ph, 8192, MADV_REMOVE) == 0, "madvise REMOVE punches holes");
    char *pd2 = mmap(0, 8192, PROT_READ | PROT_WRITE,
                     MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    check(pd2 != MAP_FAILED, "mmap move dst2");
    check(madvise(pd2, 8192, MADV_REMOVE) == 0, "madvise REMOVE dst2 holes");
    struct uffdio_register rm2 = { .range = {(uint64_t)pd2, 8192},
                                   .mode = MODE_MISSING };
    check(ioctl(fd5, UFFDIO_REGISTER, &rm2) == 0, "REGISTER move dst2");
    struct uffdio_move mvh = { .dst = (uint64_t)pd2, .src = (uint64_t)ph,
                               .len = 8192 };
    check(ioctl(fd5, UFFDIO_MOVE, &mvh) == -1 && errno == ENOENT,
          "MOVE src hole without flag ENOENT");
    mvh.mode = MOVE_ALLOW_SRC_HOLES;
    check(ioctl(fd5, UFFDIO_MOVE, &mvh) == -1 && errno == EAGAIN
              && mvh.move == 0,
          "MOVE src holes allowed: EAGAIN, move 0");
    close(fd5);
    // Happy path: the child faults on dst, the parent MOVEs src->dst.
    // The child sends its src address through a pipe (the monitor
    // cannot know it from the fault event alone).
    int fd4 = (int)uffd(O_CLOEXEC);
    check(fd4 >= 0, "move child uffd create");
    struct uffdio_api apm4 = { .api = 0xAA, .features = FEAT_MOVE };
    check(ioctl(fd4, UFFDIO_API, &apm4) == 0, "API MOVE feature (child flow)");
    int mvpipe[2];
    check(pipe(mvpipe) == 0, "move pipe");
    p = fork_retry();
    if (p == 0) {
        char *s = mmap(0, 8192, PROT_READ | PROT_WRITE,
                       MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (s == MAP_FAILED) _exit(7);
        s[0] = (char)0xA1; s[4096] = (char)0xB2;
        char *d = mmap(0, 8192, PROT_READ | PROT_WRITE,
                       MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (d == MAP_FAILED) _exit(7);
        if (madvise(d, 8192, MADV_REMOVE) != 0) _exit(8);
        struct uffdio_register rs = { .range = {(uint64_t)s, 8192},
                                      .mode = MODE_MISSING };
        struct uffdio_register rd = { .range = {(uint64_t)d, 8192},
                                      .mode = MODE_MISSING };
        if (ioctl(fd4, UFFDIO_REGISTER, &rs) != 0) _exit(9);
        if (ioctl(fd4, UFFDIO_REGISTER, &rd) != 0) _exit(9);
        uint64_t saddr = (uint64_t)s;
        if (write(mvpipe[1], &saddr, 8) != 8) _exit(10);
        volatile char c = d[0]; // missing fault -> parent MOVEs
        if (c != (char)0xA1) _exit(11);
        if (d[4096] != (char)0xB2) _exit(12);
        _exit(0);
    }
    if (p <= 0) {
        printf("uffd2test: SKIP phase 5 child (task table full)\n");
        printf("uffd2test: %d failures\n", fails);
        _exit(fails);
    }
    check(read_msg_to(fd4, &msg, 60000) == 0 && msg.event == UFFD_EVENT_PAGEFAULT,
          "MOVE: dst missing fault lands");
    uint64_t mvsrc = 0;
    check(read(mvpipe[0], &mvsrc, 8) == 8 && mvsrc != 0,
          "MOVE: src address arrives via pipe");
    struct uffdio_move mvc = { .dst = msg.b, .src = mvsrc, .len = 8192 };
    check(ioctl(fd4, UFFDIO_MOVE, &mvc) == 0 && mvc.move == 8192,
          "MOVE resolves dst fault, move 8192");
    reap_child(p, &st);
    check(WIFEXITED(st) && WEXITSTATUS(st) == 0,
          "child: moved pages carry the pattern");
    close(fd4);

    // --- phase 6: UFFDIO_POISON + SIGBUS feature --------------------------
    // POISON: the child registers, the parent poisons, the child
    // reads -> SIGBUS. Two pipes: reg (child sends its address)
    // and go (parent sends the all-clear after poisoning).
    int fd10 = (int)uffd(O_CLOEXEC);
    check(fd10 >= 0, "poison uffd create");
    struct uffdio_api app = { .api = 0xAA, .features = FEAT_POISON };
    check(ioctl(fd10, UFFDIO_API, &app) == 0, "API POISON feature");
    struct uffdio_poison pbad = { .range = {0x700000, 4096} };
    check(ioctl(fd10, UFFDIO_POISON, &pbad) == -1 && errno == EINVAL,
          "POISON unregistered range EINVAL");
    pbad.range.start = 0x900000;
    pbad.mode = 2;
    check(ioctl(fd10, UFFDIO_POISON, &pbad) == -1 && errno == EINVAL,
          "POISON bad mode EINVAL");
    int preg[2], pgo[2];
    check(pipe(preg) == 0 && pipe(pgo) == 0, "poison pipes");
    p = fork_retry();
    if (p == 0) {
        char *m = mmap(0, 4096, PROT_READ | PROT_WRITE,
                       MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (m == MAP_FAILED) _exit(7);
        m[0] = 0x77;
        struct uffdio_register rp = { .range = {(uint64_t)m, 4096},
                                      .mode = MODE_MISSING };
        if (ioctl(fd10, UFFDIO_REGISTER, &rp) != 0) _exit(9);
        uint64_t maddr = (uint64_t)m;
        if (write(preg[1], &maddr, 8) != 8) _exit(10);
        char go = 0;
        if (read(pgo[0], &go, 1) != 1) _exit(10);
        volatile char c = m[0]; // poisoned -> SIGBUS
        (void)c;
        _exit(11); // must never reach here
    }
    if (p <= 0) {
        printf("uffd2test: SKIP phase 6 child (task table full)\n");
        printf("uffd2test: %d failures\n", fails);
        _exit(fails);
    }
    uint64_t pmaddr = 0;
    check(read(preg[0], &pmaddr, 8) == 8 && pmaddr != 0,
          "POISON: child address arrives via pipe");
    struct uffdio_poison pz = { .range = {pmaddr, 4096} };
    check(ioctl(fd10, UFFDIO_POISON, &pz) == 0 && pz.updated == 4096,
          "POISON marks range, updated 4096");
    check(write(pgo[1], "x", 1) == 1, "POISON: go-ahead sent");
    reap_child(p, &st);
    check(WIFSIGNALED(st) && WTERMSIG(st) == SIGBUS,
          "child: poisoned access dies SIGBUS");
    close(fd10);
    // SIGBUS feature: no event, SIGBUS straight away.
    int fd11 = (int)uffd(O_CLOEXEC);
    check(fd11 >= 0, "sigbus uffd create");
    struct uffdio_api apsb = { .api = 0xAA, .features = FEAT_SIGBUS };
    check(ioctl(fd11, UFFDIO_API, &apsb) == 0, "API SIGBUS feature");
    p = fork_retry();
    if (p == 0) {
        char *m = mmap(0, 4096, PROT_READ | PROT_WRITE,
                       MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (m == MAP_FAILED) _exit(7);
        if (munmap(m, 4096) != 0) _exit(8);
        struct uffdio_register rsb = { .range = {(uint64_t)m, 4096},
                                       .mode = MODE_MISSING };
        if (ioctl(fd11, UFFDIO_REGISTER, &rsb) != 0) _exit(9);
        volatile char c = m[0]; // missing fault -> SIGBUS, no event
        (void)c;
        _exit(11);
    }
    if (p <= 0) {
        printf("uffd2test: SKIP phase 6b child (task table full)\n");
        printf("uffd2test: %d failures\n", fails);
        _exit(fails);
    }
    reap_child(p, &st);
    check(WIFSIGNALED(st) && WTERMSIG(st) == SIGBUS,
          "SIGBUS feature: missing fault dies SIGBUS");
    int v2 = 1;
    ioctl(fd11, FIONBIO, &v2);
    check(read(fd11, (char[64]){0}, 64) == -1 && errno == EAGAIN,
          "SIGBUS feature: no event posted");
    close(fd11);

    // --- phase 7: UFFD_EVENT_REMAP ----------------------------------------
    int fd13 = (int)uffd(O_CLOEXEC);
    check(fd13 >= 0, "remap uffd create");
    struct uffdio_api apr = { .api = 0xAA, .features = FEAT_REMAP };
    check(ioctl(fd13, UFFDIO_API, &apr) == 0, "API REMAP feature");
    p = fork_retry();
    if (p == 0) {
        char *m = mmap(0, 8192, PROT_READ | PROT_WRITE,
                       MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (m == MAP_FAILED) _exit(7);
        m[0] = 0xC1; m[4096] = 0xC2;
        char *tgt = mmap(0, 8192, PROT_READ | PROT_WRITE,
                         MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (tgt == MAP_FAILED) _exit(7);
        if (munmap(tgt, 8192) != 0) _exit(8);
        struct uffdio_register rr = { .range = {(uint64_t)m, 8192},
                                      .mode = MODE_MISSING };
        if (ioctl(fd13, UFFDIO_REGISTER, &rr) != 0) _exit(9);
        // Force the move: MAYMOVE|FIXED onto the freed target.
        char *nm = mremap(m, 8192, 8192, MREMAP_MAYMOVE | MREMAP_FIXED, tgt);
        if (nm == MAP_FAILED || nm != tgt) _exit(10);
        // Remove only page 0: page 1 must keep its moved pattern.
        if (madvise(tgt, 4096, MADV_REMOVE) != 0) _exit(8);
        volatile char c = tgt[0]; // missing fault at the NEW address
        if (c != 'h') _exit(11); // COPY'd 'hello' lands here
        if (tgt[4096] != (char)0xC2) _exit(12);
        _exit(0);
    }
    if (p <= 0) {
        printf("uffd2test: SKIP phase 7 child (task table full)\n");
        printf("uffd2test: %d failures\n", fails);
        _exit(fails);
    }
    check(read_msg_to(fd13, &msg, 60000) == 0 && msg.event == UFFD_EVENT_REMAP
              && msg.c == 8192,
          "REMAP event lands with len 8192");
    uint64_t remap_from = msg.a, remap_to = msg.b;
    check(remap_from != 0 && remap_to != 0 && remap_from != remap_to,
          "REMAP event from/to differ");
    check(read_msg_to(fd13, &msg, 60000) == 0
              && msg.event == UFFD_EVENT_PAGEFAULT
              && msg.b == remap_to,
          "fault at the NEW address arrives (registration moved)");
    struct uffdio_copy cpr = { .dst = remap_to, .src = (uint64_t)hello,
                               .len = 4096 };
    // Page 0 was removed after the move, so COPY fills it with
    // 'hello'; page 1 still carries the moved pattern (the child
    // checks it without faulting).
    check(ioctl(fd13, UFFDIO_COPY, &cpr) == 0 && cpr.copy == 4096,
          "COPY resolves fault at remapped address");
    reap_child(p, &st);
    check(WIFEXITED(st) && WEXITSTATUS(st) == 0,
          "child: remapped range faults + resolves");
    // The old address is no longer registered: re-registering it
    // must succeed (a stale entry would EINVAL).
    struct uffdio_register rr2 = { .range = {remap_from, 8192},
                                   .mode = MODE_MISSING };
    check(ioctl(fd13, UFFDIO_REGISTER, &rr2) == 0,
          "remap: old address re-registers");
    check(ioctl(fd13, UFFDIO_UNREGISTER,
                &(struct uffdio_range){ remap_from, 8192 }) == 0,
          "remap: old address unregisters again");
    close(fd13);

    // --- phase 8: THREAD_ID + EXACT_ADDRESS -------------------------------
    int fd14 = (int)uffd(O_CLOEXEC);
    check(fd14 >= 0, "thread-id uffd create");
    struct uffdio_api apt = { .api = 0xAA,
                              .features = FEAT_THREAD_ID | FEAT_EXACT };
    check(ioctl(fd14, UFFDIO_API, &apt) == 0, "API THREAD_ID|EXACT_ADDRESS");
    p = fork_retry();
    if (p == 0) {
        char *m = mmap(0, 4096, PROT_READ | PROT_WRITE,
                       MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (m == MAP_FAILED) _exit(7);
        if (munmap(m, 4096) != 0) _exit(8);
        struct uffdio_register rt = { .range = {(uint64_t)m, 4096},
                                      .mode = MODE_MISSING };
        if (ioctl(fd14, UFFDIO_REGISTER, &rt) != 0) _exit(9);
        volatile char c = m[7]; // fault at an unaligned address
        if (c != 'f') _exit(11); // hello[7] == 'f'
        _exit(0);
    }
    if (p <= 0) {
        printf("uffd2test: SKIP phase 8 child (task table full)\n");
        printf("uffd2test: %d failures\n", fails);
        _exit(fails);
    }
    pid_t fault_pid = p;
    check(read_msg_to(fd14, &msg, 60000) == 0
              && msg.event == UFFD_EVENT_PAGEFAULT
              && msg.a == 0 && msg.c == (uint64_t)(uint32_t)fault_pid,
          "THREAD_ID: event carries the faulting pid");
    check((msg.b & 0xfff) == 7,
          "EXACT_ADDRESS: event address is unmasked (offset 7)");
    struct uffdio_copy cpt = { .dst = msg.b & ~0xfffULL,
                               .src = (uint64_t)hello, .len = 4096 };
    check(ioctl(fd14, UFFDIO_COPY, &cpt) == 0 && cpt.copy == 4096,
          "COPY resolves exact-address fault (page-aligned dst)");
    reap_child(p, &st);
    check(WIFEXITED(st) && WEXITSTATUS(st) == 0,
          "child: exact-address fault resolved, byte correct");
    close(fd14);

    // --- phase 9: WP_UNPOPULATED + WP_ASYNC -------------------------------
    // 9a: WP fault on a hole, resolved in two steps — CONTINUE+WP
    // populates the page write-protected, then a second WP event
    // arrives and WRITEPROTECT-clear lets the write land.
    int fd15 = (int)uffd(O_CLOEXEC);
    check(fd15 >= 0, "wp-unpop uffd create");
    struct uffdio_api apu2 = { .api = 0xAA,
                               .features = FEAT_WP | FEAT_WP_UNPOP };
    check(ioctl(fd15, UFFDIO_API, &apu2) == 0, "API WP|WP_UNPOPULATED");
    p = fork_retry();
    if (p == 0) {
        char *m = mmap(0, 4096, PROT_READ | PROT_WRITE,
                       MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (m == MAP_FAILED) _exit(7);
        if (munmap(m, 4096) != 0) _exit(8);
        struct uffdio_register ru = { .range = {(uint64_t)m, 4096},
                                      .mode = MODE_WP };
        if (ioctl(fd15, UFFDIO_REGISTER, &ru) != 0) _exit(9);
        m[0] = 5; // write fault on the hole -> WP event
        if (m[0] != 5) _exit(12);
        _exit(0);
    }
    if (p <= 0) {
        printf("uffd2test: SKIP phase 9a child (task table full)\n");
        printf("uffd2test: %d failures\n", fails);
        _exit(fails);
    }
    check(read_msg_to(fd15, &msg, 60000) == 0
              && msg.event == UFFD_EVENT_PAGEFAULT
              && msg.a == (UFFD_PF_WRITE | UFFD_PF_WP),
          "WP_UNPOPULATED: write fault on hole posts WP event");
    struct uffdio_continue cou = { .range = {msg.b, 4096}, .mode = CONT_WP };
    check(ioctl(fd15, UFFDIO_CONTINUE, &cou) == 0 && cou.mapped == 4096,
          "CONTINUE+WP populates the hole write-protected");
    check(read_msg_to(fd15, &msg, 60000) == 0
              && msg.event == UFFD_EVENT_PAGEFAULT
              && msg.a == (UFFD_PF_WRITE | UFFD_PF_WP),
          "second WP event: write faults on the protected page");
    struct uffdio_writeprotect wpu = { .range = {msg.b, 4096}, .mode = 0 };
    check(ioctl(fd15, UFFDIO_WRITEPROTECT, &wpu) == 0,
          "WRITEPROTECT clear resolves the WP fault");
    reap_child(p, &st);
    check(WIFEXITED(st) && WEXITSTATUS(st) == 0,
          "child: WP_UNPOPULATED write landed");
    close(fd15);
    // 9b: WP_ASYNC on a present page — the write lands with no
    // monitor intervention; the parent only reads the event.
    int fd16 = (int)uffd(O_CLOEXEC);
    check(fd16 >= 0, "wp-async uffd create");
    struct uffdio_api apa = { .api = 0xAA,
                              .features = FEAT_WP | FEAT_WP_ASYNC };
    check(ioctl(fd16, UFFDIO_API, &apa) == 0, "API WP|WP_ASYNC");
    p = fork_retry();
    if (p == 0) {
        char *m = mmap(0, 4096, PROT_READ | PROT_WRITE,
                       MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (m == MAP_FAILED) _exit(7);
        m[0] = 1;
        struct uffdio_register ra = { .range = {(uint64_t)m, 4096},
                                      .mode = MODE_MISSING | MODE_WP };
        if (ioctl(fd16, UFFDIO_REGISTER, &ra) != 0) _exit(9);
        struct uffdio_writeprotect wps = { .range = {(uint64_t)m, 4096},
                                           .mode = WP_SET };
        if (ioctl(fd16, UFFDIO_WRITEPROTECT, &wps) != 0) _exit(11);
        m[0] = 9; // async WP fault: event + write lands, no park
        if (m[0] != 9) _exit(12);
        _exit(0);
    }
    if (p <= 0) {
        printf("uffd2test: SKIP phase 9b child (task table full)\n");
        printf("uffd2test: %d failures\n", fails);
        _exit(fails);
    }
    check(read_msg_to(fd16, &msg, 60000) == 0
              && msg.event == UFFD_EVENT_PAGEFAULT
              && msg.a == (UFFD_PF_WRITE | UFFD_PF_WP),
          "WP_ASYNC: WP event lands for the present page");
    reap_child(p, &st);
    check(WIFEXITED(st) && WEXITSTATUS(st) == 0,
          "child: WP_ASYNC write landed without a resolve ioctl");
    close(fd16);
    // 9c: WP_ASYNC on a hole — the fault auto-maps the page.
    int fd17 = (int)uffd(O_CLOEXEC);
    check(fd17 >= 0, "wp-async-hole uffd create");
    struct uffdio_api apah = { .api = 0xAA, .features = FEAT_WP_ASYNC };
    check(ioctl(fd17, UFFDIO_API, &apah) == 0, "API WP_ASYNC alone");
    p = fork_retry();
    if (p == 0) {
        char *m = mmap(0, 4096, PROT_READ | PROT_WRITE,
                       MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (m == MAP_FAILED) _exit(7);
        if (munmap(m, 4096) != 0) _exit(8);
        struct uffdio_register rah = { .range = {(uint64_t)m, 4096},
                                       .mode = MODE_WP };
        if (ioctl(fd17, UFFDIO_REGISTER, &rah) != 0) _exit(9);
        m[0] = 7; // async WP fault on the hole: auto-map + land
        if (m[0] != 7) _exit(12);
        _exit(0);
    }
    if (p <= 0) {
        printf("uffd2test: SKIP phase 9c child (task table full)\n");
        printf("uffd2test: %d failures\n", fails);
        _exit(fails);
    }
    check(read_msg_to(fd17, &msg, 60000) == 0
              && msg.event == UFFD_EVENT_PAGEFAULT
              && msg.a == (UFFD_PF_WRITE | UFFD_PF_WP),
          "WP_ASYNC: WP event lands for the hole");
    reap_child(p, &st);
    check(WIFEXITED(st) && WEXITSTATUS(st) == 0,
          "child: WP_ASYNC hole auto-mapped, write landed");
    close(fd17);

    // --- phase 10: UFFD_EVENT_REMOVE (MADV_REMOVE) ------------------------
    int fd18 = (int)uffd(O_CLOEXEC);
    check(fd18 >= 0, "remove uffd create");
    struct uffdio_api aprem = { .api = 0xAA, .features = FEAT_REMOVE };
    check(ioctl(fd18, UFFDIO_API, &aprem) == 0, "API REMOVE feature");
    p = fork_retry();
    if (p == 0) {
        char *m = mmap(0, 8192, PROT_READ | PROT_WRITE,
                       MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (m == MAP_FAILED) _exit(7);
        m[0] = 0xD1; m[4096] = 0xD2;
        struct uffdio_register rrem = { .range = {(uint64_t)m, 8192},
                                        .mode = MODE_MISSING };
        if (ioctl(fd18, UFFDIO_REGISTER, &rrem) != 0) _exit(9);
        if (madvise(m, 4096, MADV_REMOVE) != 0) _exit(8);
        volatile char c = m[0]; // removed page -> missing fault
        if (c != 'h') _exit(11);
        if (m[4096] != (char)0xD2) _exit(12); // page 1 untouched
        _exit(0);
    }
    if (p <= 0) {
        printf("uffd2test: SKIP phase 10 child (task table full)\n");
        printf("uffd2test: %d failures\n", fails);
        _exit(fails);
    }
    check(read_msg_to(fd18, &msg, 60000) == 0 && msg.event == UFFD_EVENT_REMOVE
              && msg.b == msg.a + 4096,
          "REMOVE event lands with start/end");
    uint64_t rem_addr = msg.a;
    check(read_msg_to(fd18, &msg, 60000) == 0
              && msg.event == UFFD_EVENT_PAGEFAULT
              && msg.b == rem_addr,
          "removed page faults again (registration kept)");
    struct uffdio_copy cprem = { .dst = rem_addr, .src = (uint64_t)hello,
                                 .len = 4096 };
    check(ioctl(fd18, UFFDIO_COPY, &cprem) == 0 && cprem.copy == 4096,
          "COPY resolves the removed page");
    reap_child(p, &st);
    check(WIFEXITED(st) && WEXITSTATUS(st) == 0,
          "child: REMOVE + re-fault + COPY, sibling page intact");
    close(fd18);

    close(fd);
    printf("uffd2test: %d failures\n", fails);
    _exit(fails);
}
