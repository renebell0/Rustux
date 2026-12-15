// surgeontest — Ring 0 Surgeon proof binary. Exercises syscall 400
// (uid-0 + double-magic fault-injection hook) in its three modes:
//   mode 0: KILL_TASK — the kernel kills this task mid-syscall
//           (tested in a sacrificial child: parent must see SIGKILL)
//   mode 1: SKIP — the surgeon advances rip past the faulting store;
//           the syscall returns, the task SURVIVES
//   mode 2: PATCH — the surgeon NOPs the faulting instruction in
//           .text; the task survives AND a second invocation slides
//           through the sled, returning the never-reached 0x5396
// plus policy validation: loads, locked stores and
// instruction-fetch faults must REFUSE self-surgery even when armed.
// Then a 50-iteration SKIP fuzz loop proving repeated recovery.
// Phase A capture proofs: every CrashRecord is protocol v2 (256
// bytes) carrying the full fault register context (the victim
// record's rax must hold the poison address 0xdeadbeef0000 — the
// faulting site is `mov [rax],0xdeadbeef`), and
// /proc/sys/kernel/surgeon counters move by exact deltas.
// check() convention, exit = failures.
#define _GNU_SOURCE
#include <stdio.h>
#include <sys/shm.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <sched.h>
#include <time.h>
#include <fcntl.h>
#include <errno.h>
#include <unistd.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <fcntl.h>
#include <string.h>
#include <stdint.h>
#include <dirent.h>
#include <stdlib.h>
#include <signal.h>
#include <sys/mman.h>
#include <poll.h>

static int fails;
static void checkw(long w, const char *what) {
    if (w != 32) { printf("FAIL: %s (w=%ld errno=%d)\n", what, w, errno); fails++; }
}
static void check(int ok, const char *what) {
    if (!ok) { printf("FAIL: %s\n", what); fails++; }
}

// Count live tasks other than self by enumerating /proc (numeric
// entries) — same pattern as pidns2test's proc_scan. Returns -1 if
// /proc is unreadable. Zombies still count (pre-reap /proc entries),
// which is fine: the count is only a progress signal for the drain,
// and the scan attempt itself runs every iteration regardless.
static int proc_others(void) {
    DIR *d = opendir("/proc");
    if (!d) return -1;
    pid_t me = getpid();
    int n = 0;
    struct dirent *e;
    while ((e = readdir(d))) {
        char *end = 0;
        long v = strtol(e->d_name, &end, 10);
        if (end && *end == 0 && end != e->d_name && v != me) n++;
    }
    closedir(d);
    return n;
}

static long inject_ta(long mode, long type, long arg) {
    return syscall(400, 0x5075e0e0, 0xdeadbeef, mode | (type << 8), arg);
}
static long inject_t(long mode, long type) {
    return inject_ta(mode, type, 0);
}
static long inject(long mode) {
    return inject_t(mode, 0);
}
static pid_t xfork(void) {
    for (int t = 0; t < 100; t++) {
        errno = 0;
        pid_t p = fork();
        if (p >= 0 || errno != EAGAIN) return p;
        usleep(20000);
    }
    return -1;
}
// sacrificial child runs inject_ta; parent asserts the policy verdict.
static int child_dies_sigkill_a(long mode, long type, long arg) {
    pid_t c = xfork();
    if (c == 0) {
        inject_ta(mode, type, arg);
        _exit(42); // survival past the fault — visible as wrong verdict
    }
    int st = 0;
    waitpid(c, &st, 0);
    return WIFSIGNALED(st) && WTERMSIG(st) == 9;
}
static int child_dies_sigkill(long mode, long type) {
    return child_dies_sigkill_a(mode, type, 0);
}
// Phase A counters: parse /proc/sys/kernel/surgeon into
// [faults, kills, skips, patches, unsurvivable, dropped,
//  patch_rejected, patch_external] (last two run-655).
static int read_counters(unsigned long long c[8]) {
    int fd = open("/proc/sys/kernel/surgeon", O_RDONLY);
    if (fd < 0) return -1;
    char buf[512];
    long n = read(fd, buf, sizeof buf - 1);
    close(fd);
    if (n <= 0) return -1;
    buf[n] = '\0';
    if (sscanf(buf, "faults %llu\nkills %llu\nskips %llu\npatches %llu\nunsurvivable %llu\ndropped %llu\npatch_rejected %llu\npatch_external %llu\n",
               &c[0], &c[1], &c[2], &c[3], &c[4], &c[5], &c[6], &c[7]) != 8)
        return -1;
    return 0;
}

// run-655 helpers: drain the CrashRecord ring, then recover the
// freshest record after a victim dies (drain-first makes the next
// record the victim's). Returns 0 and fills rec on success.
static void drain_records(int fd) {
    uint8_t rec[256];
    while (read(fd, rec, sizeof rec) == 256) {}
}
static int next_record(int fd, uint8_t rec[256]) {
    for (int i = 0; i < 100; i++) {
        long n = read(fd, rec, 256);
        if (n == 256) return 0;
        usleep(10000);
    }
    return -1;
}
// Build an op-7 patch-bytes command (64 B) into cmd.
static void patch_cmd(uint8_t cmd[64], long rip, const uint8_t *insn,
                      int insn_len, const uint8_t *patch, int patch_len) {
    memset(cmd, 0, 64);
    cmd[0] = 7;
    cmd[1] = 2;
    cmd[2] = (uint8_t)insn_len;
    cmd[3] = (uint8_t)patch_len;
    memcpy(cmd + 8, &rip, 8);
    memcpy(cmd + 16, insn, insn_len <= 15 ? insn_len : 15);
    memcpy(cmd + 32, patch, patch_len <= 15 ? patch_len : 15);
}
// The deterministic proposal: xor eax,eax + 0x90 sled.
static void xor_patch(uint8_t *patch, int len) {
    patch[0] = 0x31;
    patch[1] = 0xC0;
    for (int i = 2; i < len; i++) patch[i] = 0x90;
}
// run-655 host-channel helpers: surgeond with an inherited
// socketpair fd as its host transport; this process plays the
// host agent. wait_daemon is bounded so a hung daemon fails the
// check instead of hanging the suite.
static pid_t start_host_daemon(int sv[2], const char *action,
                               const char *timeout_ms) {
    pid_t d = xfork();
    if (d == 0) {
        if (dup2(sv[1], 3) < 0) _exit(46);
        if (sv[0] > 3) close(sv[0]);
        if (sv[1] > 3) close(sv[1]);
        char *args[10];
        int i = 0;
        args[i++] = "surgeond";
        args[i++] = "--once";
        args[i++] = "1";
        args[i++] = "--action";
        args[i++] = (char *)action;
        args[i++] = "--host-fd";
        args[i++] = "3";
        if (timeout_ms) {
            args[i++] = "--host-timeout-ms";
            args[i++] = (char *)timeout_ms;
        }
        args[i] = 0;
        execv("/sbin/surgeond", args);
        _exit(47);
    }
    close(sv[1]);
    return d;
}
static int read_exact_timeout(int fd, uint8_t *buf, int len) {
    int got = 0;
    while (got < len) {
        struct pollfd q = {.fd = fd, .events = POLLIN};
        if (poll(&q, 1, 10000) <= 0) return -1;
        long n = read(fd, buf + got, len - got);
        if (n <= 0) return -1;
        got += (int)n;
    }
    return 0;
}
static int wait_daemon(pid_t d) {
    for (int i = 0; i < 1000; i++) {
        int st = 0;
        pid_t w = waitpid(d, &st, WNOHANG);
        if (w == d) return WIFEXITED(st) && WEXITSTATUS(st) == 0;
        usleep(10000);
    }
    kill(d, 9);
    int st;
    waitpid(d, &st, 0);
    return 0;
}
static void clear_rules(int fd) {
    uint8_t clr[32] = {0};
    clr[0] = 2;
    if (write(fd, clr, sizeof clr) != 32) check(0, "clear rules");
}

static void cpuid7(uint32_t *ebx, uint32_t *ecx) {
    uint32_t maxl = 0, b = 0, c = 0, d = 0;
    __asm__ volatile("cpuid" : "=a"(maxl), "=b"(b), "=c"(c), "=d"(d) : "a"(0));
    if (maxl < 7) { *ebx = 0; *ecx = 0; return; }
    uint32_t a = 7;
    __asm__ volatile("cpuid" : "+a"(a), "=b"(b), "=c"(c), "=d"(d) : "c"(0));
    *ebx = b; *ecx = c;
}

int main(void) {
    // Unbuffered stdout: a failing fuzz run must leave its summary/FAIL
    // lines in the log — with stdio buffering, a 0-site run's small
    // output died in the buffer (run 4c left zero surgeontest lines).
    setvbuf(stdout, NULL, _IONBF, 0);
    // Gate probes: wrong magic / bad mode must be refused.
    errno = 0;
    long r = syscall(400, 0, 0, 0);
    check(r == -1 && errno == EINVAL, "hook refuses wrong magic EINVAL");

    errno = 0;
    r = syscall(400, 0x5075e0e0, 0xdeadbeef, 99);
    check(r == -1 && errno == EINVAL, "hook refuses undefined mode EINVAL");

    // mode 0 KILL_TASK — sacrificial child dies SIGKILL, parent lives.
    pid_t c = fork();
    if (c == 0) {
        inject(0);
        _exit(42); // never reached on a correct surgeon
    }
    int st = 0;
    waitpid(c, &st, 0);
    check(WIFSIGNALED(st) && WTERMSIG(st) == 9,
          "kill mode: child died SIGKILL, parent survived");

    // mode 1 SKIP — the store is skipped, the syscall returns 0x5396
    // (the past-the-write continuation) and we survive to tell it.
    errno = 0;
    r = inject(1);
    check(r == 0x5396, "skip mode: syscall resumed past the faulting store");

    // skip fuzz: 50 rounds, every one must resume.
    int survived = 0;
    for (int i = 0; i < 50; i++) {
        if (inject(1) == 0x5396) survived++;
    }
    check(survived == 50, "skip fuzz x50 all resumed");

    // Phase A counters: /proc/sys/kernel/surgeon. Snapshot, fault
    // once in kill mode (child) and once in skip mode (self), and
    // require exact deltas — faults +2, kills +1, skips +1 — plus
    // the one-fault-one-bucket invariant on absolute values.
    unsigned long long c0[8] = {0}, c1[8] = {0};
    check(read_counters(c0) == 0, "counters: /proc/sys/kernel/surgeon reads");
    check(child_dies_sigkill(0, 0), "counters: kill-mode victim dies");
    check(inject(1) == 0x5396, "counters: skip-mode fault survives");
    check(read_counters(c1) == 0, "counters: re-read after faults");
    check(c1[0] - c0[0] == 2 && c1[1] - c0[1] == 1 && c1[2] - c0[2] == 1,
          "counters: faults +2, kills +1, skips +1");
    check(c1[0] == c1[1] + c1[2] + c1[3] + c1[4],
          "counters: faults == kills+skips+patches+unsurvivable");

    // Policy validation: dangerous fault classes must REFUSE
    // skip/patch even when armed — every one of these children must
    // die SIGKILL. A survivor means the surgeon propagated corruption.
    check(child_dies_sigkill(1, 1), "policy: load fault refuses SKIP");
    check(child_dies_sigkill(2, 1), "policy: load fault refuses PATCH");
    check(child_dies_sigkill(1, 2), "policy: locked store refuses SKIP");
    check(child_dies_sigkill(1, 3), "policy: ifetch fault refuses SKIP");
    check(child_dies_sigkill(2, 3), "policy: ifetch fault refuses PATCH");

    // Kernel W^X + CR0.WP proofs:
    // - type 4: Ring-0 direct store to read-only kernel .text faults #PF(P|W)
    //           (kills in mode 0; skips in mode 1 with .text byte untouched).
    // - type 5: Ring-0 call into writable .data (`0xc3` ret gadget) faults
    //           ifetch #PF(NX) and refuses both SKIP and PATCH.
    check(child_dies_sigkill(0, 4), "wx: ring-0 write to .text faults -> SIGKILL");
    check(inject_t(1, 4) == 0x5396, "wx: skipped .text store leaves .text intact");
    check(child_dies_sigkill(1, 5), "wx: ring-0 call into .data NX faults -> SIGKILL (SKIP refused)");
    check(child_dies_sigkill(2, 5), "wx: ring-0 call into .data NX faults -> SIGKILL (PATCH refused)");

    // Hardware SMEP (ret2usr) + UMIP (Ring-3 sgdt/sidt base-leak) proofs:
    uint32_t cp7_ebx = 0, cp7_ecx = 0;
    cpuid7(&cp7_ebx, &cp7_ecx);
    if (cp7_ebx & (1u << 7)) {
        void *upage = mmap(0, 4096, PROT_READ | PROT_WRITE | PROT_EXEC,
                           MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        check(upage != MAP_FAILED, "smep: user RX page mapped");
        if (upage != MAP_FAILED) {
            *(uint8_t *)upage = 0xc3; // ret — valid in Ring 3, forbidden in Ring 0
            ((void (*)(void))upage)();
            check(child_dies_sigkill_a(0, 6, (long)upage),
                  "smep: ring-0 ret2usr call faults -> SIGKILL");
            check(child_dies_sigkill_a(1, 6, (long)upage),
                  "smep: ring-0 ret2usr refuses SKIP -> SIGKILL");
            check(child_dies_sigkill_a(2, 6, (long)upage),
                  "smep: ring-0 ret2usr refuses PATCH -> SIGKILL");
            munmap(upage, 4096);
        }
    }
    if (cp7_ecx & (1u << 2)) {
        pid_t ug = xfork();
        if (ug == 0) {
            uint8_t dtr[10] = {0};
            __asm__ volatile("sgdt %0" : "=m"(dtr));
            _exit(42);
        }
        int ust = 0;
        waitpid(ug, &ust, 0);
        check(WIFSIGNALED(ust) && WTERMSIG(ust) == SIGSEGV,
              "umip: ring-3 sgdt traps #GP -> SIGSEGV");

        pid_t ui = xfork();
        if (ui == 0) {
            uint8_t dtr[10] = {0};
            __asm__ volatile("sidt %0" : "=m"(dtr));
            _exit(42);
        }
        ust = 0;
        waitpid(ui, &ust, 0);
        check(WIFSIGNALED(ust) && WTERMSIG(ust) == SIGSEGV,
              "umip: ring-3 sidt traps #GP -> SIGSEGV");
    }

    // Phase C verdict channel: /dev/surgeon. A sacrificial child
    // dies in kill mode and publishes a CrashRecord; the parent
    // reads it, extracts the faulting rip (the type-0 store site,
    // insn[0] == 0xc7), installs a policy rule rip->SKIP, then
    // injects the SAME fault with NO mode armed — the userspace
    // policy verdict must skip it and the parent survives. This is
    // the channel's reason to exist: decisions in userspace,
    // mechanism in kernel, fail-safe default without blocking.
    int fd = open("/dev/surgeon", O_RDWR);
    check(fd >= 0, "channel: /dev/surgeon opens");
    if (fd >= 0) {
        check(child_dies_sigkill(0, 0), "channel: kill-mode victim publishes record");
        uint8_t rec[256];
        long rip = 0;
        uint16_t rec_ver = 0, rec_len = 0;
        uint64_t rec_rax = 0;
        for (;;) {
            long n = read(fd, rec, sizeof rec);
            if (n < 0) break; // EAGAIN — ring drained
            check(n == 256, "channel: record is exactly 256 bytes");
            uint32_t magic;
            memcpy(&magic, rec, 4);
            check(magic == 0x53555247, "channel: SURG magic present");
            // insn bytes at offset 60; store site insn[0] == 0xc7
            if (rec[60] == 0xc7) {
                memcpy(&rip, rec + 32, 8);
                // v2 fault-context capture: version/len header plus
                // the GPR block at 128 (GPRs[0] == rax — the site
                // is `mov [rax],0xdeadbeef`, so rax must hold the
                // poison address at fault time).
                memcpy(&rec_ver, rec + 4, 2);
                memcpy(&rec_len, rec + 6, 2);
                memcpy(&rec_rax, rec + 128, 8);
            }
        }
        check(rip != 0, "channel: faulting rip recovered from CrashRecord");
        check(rec_ver == 2, "channel: record is protocol v2");
        check(rec_len == 256, "channel: record len field is 256");
        printf("surgeontest: victim record rax=%#llx\n",
               (unsigned long long)rec_rax);
        check(rec_rax == 0x0000deadbeef0000ULL,
              "channel: record rax holds the poison address");
        if (rip) {
            // v2 protocol: 32-byte commands carrying the expected
            // instruction bytes (copied straight from the record:
            // insn_len at [57], bytes at [60..75]) — a rule fires
            // only when the faulting instruction decodes exactly.
            uint8_t cmd[32] = {0};
            cmd[0] = 1; // add rule
            cmd[1] = 1; // action SKIP
            cmd[2] = rec[57]; // insn_len from the CrashRecord
            memcpy(cmd + 8, &rip, 8);
            memcpy(cmd + 16, rec + 60, rec[57] <= 15 ? rec[57] : 15);

            // Negative first: a rule naming the right rip but WRONG
            // bytes must not fire — the sacrificial child dies. This
            // is the stale-kernel-build protection.
            uint8_t bad[32];
            memcpy(bad, cmd, 32);
            bad[16] ^= 0xff;
            long w = write(fd, bad, sizeof bad);
            checkw(w, "mismatch write");
            check(child_dies_sigkill(0, 0),
                  "channel: bytes-mismatched rule does not fire (KILL)");
            memset(cmd, 0, sizeof cmd);
            cmd[0] = 2; // clear before the positive proof
            if (write(fd, cmd, sizeof cmd) != 32) check(0, "channel: interim clear");

            memset(cmd, 0, sizeof cmd);
            cmd[0] = 1;
            cmd[1] = 1;
            cmd[2] = rec[57];
            memcpy(cmd + 8, &rip, 8);
            memcpy(cmd + 16, rec + 60, rec[57] <= 15 ? rec[57] : 15);
            w = write(fd, cmd, sizeof cmd);
            checkw(w, "rule write");
            errno = 0;
            r = inject(0); // NO armed mode — userspace verdict alone
            check(r == 0x5396, "channel: userspace SKIP verdict survived the fault");
            // clear all rules; the default must revert to KILL_TASK
            memset(cmd, 0, sizeof cmd);
            cmd[0] = 2;
            w = write(fd, cmd, sizeof cmd);
            checkw(w, "clear-all");
            check(child_dies_sigkill(0, 0), "channel: cleared policy reverts to KILL_TASK");
        }
        // Ring wraparound proof (RING = 8): drain any residual records,
        // publish 9 consecutive SKIP faults (`> RING`), and verify
        // `read(/dev/surgeon)` returns all 8 retained records with strictly
        // increasing sequence numbers (previously `% RING` on `REC_HEAD`
        // aliased `head == tail` at 8 unread records and returned EAGAIN!).
        while (read(fd, rec, sizeof rec) == 256) {}
        for (int k = 0; k < 9; k++) {
            inject(1);
        }
        int got_wrap = 0;
        uint64_t prev_seq = 0;
        int seq_mono = 1;
        while (read(fd, rec, sizeof rec) == 256) {
            uint64_t sq = 0;
            memcpy(&sq, rec + 8, 8);
            if (prev_seq != 0 && sq != prev_seq + 1) seq_mono = 0;
            prev_seq = sq;
            got_wrap++;
        }
        check(got_wrap == 8 && seq_mono,
              "channel: 9-fault burst retains all 8 ring records across wrap");
        close(fd);
    }

    // Phase D dumb-daemon proof: a SEPARATE userspace process makes
    // the recovery decisions. The daemon child drains /dev/surgeon
    // and installs byte-exact SKIP rules for every decodable record
    // — deliberately dumb: it installs rules even for non-store
    // instructions, because the KERNEL whitelist is the enforcement
    // boundary and will refuse anything dangerous. Then the parent
    // faults with no mode armed and no manual rule: the daemon's
    // autonomous verdict must save it.
    // ordering is load-bearing: the victim must die BEFORE the
    // daemon starts, or the daemon could install the rule before the
    // victim faults and the death-proof proves nothing.
    check(child_dies_sigkill(0, 0), "daemon: first victim dies before daemon starts");
    pid_t d = fork();
    if (d == 0) {
        int dfd = open("/dev/surgeon", O_RDWR);
        if (dfd < 0) _exit(43);
        // drain everything incl. the victim's fresh record, install
        // byte-exact SKIP rules for every decodable record, then keep
        // watching ~3s in case new faults arrive.
        for (int round = 0; round < 30; round++) {
            uint8_t rec[256];
            for (;;) {
                long n = read(dfd, rec, sizeof rec);
                if (n < 0) break;
                if (n == 256 && rec[57] > 0 && rec[57] <= 15) {
                    uint8_t cmd[32] = {0};
                    long rip;
                    memcpy(&rip, rec + 32, 8);
                    cmd[0] = 1; cmd[1] = 1; cmd[2] = rec[57];
                    memcpy(cmd + 8, &rip, 8);
                    memcpy(cmd + 16, rec + 60, rec[57]);
                    if (write(dfd, cmd, sizeof cmd) != 32) _exit(44);
                }
            }
            usleep(100000);
        }
        _exit(0);
    }
    check(d > 0, "daemon: forked");
    usleep(400000); // daemon polls at 100ms — rule lands meanwhile
    errno = 0;
    r = inject(0); // no armed mode, no manual rule — daemon's verdict
    check(r == 0x5396, "daemon: autonomous userspace verdict saved the parent");
    kill(d, 9);
    waitpid(d, &st, 0);
    // scrub the daemon's rules so the patch test's site is clean
    {
        int cfd = open("/dev/surgeon", O_RDWR);
        if (cfd >= 0) {
            uint8_t clr[32] = {0};
            clr[0] = 2;
            if (write(cfd, clr, sizeof clr) != 32) check(0, "daemon: post-scrub clear");
            close(cfd);
        }
    }

    // Phase D deterministic cut (run-647): poll readiness, the
    // explicit KILL deny verdict, and the real surgeond binary.
    {
        int pfd = open("/dev/surgeon", O_RDWR);
        check(pfd >= 0, "poll: channel opens");
        if (pfd >= 0) {
            uint8_t rec[256];
            while (read(pfd, rec, sizeof rec) == 256) {}
            struct pollfd q = {.fd = pfd, .events = POLLIN | POLLOUT};
            check(poll(&q, 1, 0) >= 0 && !(q.revents & POLLIN) &&
                  (q.revents & POLLOUT),
                  "poll: empty ring is POLLOUT only, no POLLIN lie");
            check(child_dies_sigkill(0, 0), "poll: victim publishes");
            q.revents = 0;
            check(poll(&q, 1, 5000) > 0 && (q.revents & POLLIN),
                  "poll: unread record reports POLLIN");
            // Recover rip+bytes of the store site for the KILL rule.
            long krip = 0;
            uint8_t krec[256] = {0};
            while (read(pfd, rec, sizeof rec) == 256) {
                if (rec[60] == 0xc7) {
                    memcpy(&krip, rec + 32, 8);
                    memcpy(krec, rec, 256);
                }
            }
            check(krip != 0, "kill-rule: site recovered");
            if (krip) {
                uint8_t cmd[32] = {0};
                cmd[0] = 1; cmd[1] = 0; cmd[2] = krec[57]; // KILL rule
                memcpy(cmd + 8, &krip, 8);
                memcpy(cmd + 16, krec + 60, krec[57] <= 15 ? krec[57] : 15);
                checkw(write(pfd, cmd, sizeof cmd), "kill-rule write");
                check(child_dies_sigkill(1, 0),
                      "kill-rule: deny verdict overrides armed SKIP");
                memset(cmd, 0, sizeof cmd);
                cmd[0] = 2;
                checkw(write(pfd, cmd, sizeof cmd), "kill-rule clear");
                check(inject(1) == 0x5396,
                      "kill-rule: cleared deny lets armed SKIP resume");
            }
            // Real daemon binary: /sbin/surgeond --once 1. Drain,
            // start it, kill a victim, it must install the SKIP
            // rule and exit 0; then the parent faults unarmed and
            // the daemon's verdict saves it.
            while (read(pfd, rec, sizeof rec) == 256) {}
            pid_t sd = xfork();
            if (sd == 0) {
                char *args[] = {"surgeond", "--once", "1",
                                "--action", "skip", 0};
                execv("/sbin/surgeond", args);
                _exit(45);
            }
            check(sd > 0, "surgeond: forked");
            usleep(200000); // let it reach poll()
            check(child_dies_sigkill(0, 0), "surgeond: victim dies first");
            int sst = 0;
            waitpid(sd, &sst, 0);
            check(WIFEXITED(sst) && WEXITSTATUS(sst) == 0,
                  "surgeond: handled one record, exit 0");
            errno = 0;
            r = inject(0);
            check(r == 0x5396, "surgeond: daemon verdict saved the parent");
            uint8_t clr[32] = {0};
            clr[0] = 2;
            checkw(write(pfd, clr, sizeof clr), "surgeond: scrub rules");
            close(pfd);
        }
    }


    // Phase D completion (run-655): external patch-bytes validation
    // + host channel + deterministic daemon proposals. Three extra
    // injection sites (types 7/8/9) are each permanently patched by
    // exactly one proof; type 0 stays intact for the kernel-sled
    // PATCH proof at the end.
    {
        int fd = open("/dev/surgeon", O_RDWR);
        check(fd >= 0, "patch-bytes: channel opens");
        if (fd >= 0) {
            // Manual op-7 proposal against the type-7 site.
            drain_records(fd);
            check(child_dies_sigkill(0, 7),
                  "patch-bytes: type-7 victim dies first");
            uint8_t rec[256] = {0};
            check(next_record(fd, rec) == 0,
                  "patch-bytes: victim record recovered");
            long rip = 0;
            memcpy(&rip, rec + 32, 8);
            int ilen = rec[57];
            check(rip != 0 && ilen >= 6 && ilen <= 15,
                  "patch-bytes: site rip/insn_len sane");
            unsigned long long pc0[8] = {0}, pc1[8] = {0};
            check(read_counters(pc0) == 0, "patch-bytes: counters read");
            // Hostile/invalid proposals: every one must be refused
            // EINVAL at install, counted, and install nothing.
            uint8_t patch[15], cmd[64];
            int refused = 0, proposals = 0;
            // ret sled, cli, xor esp,esp, jmp-to-self
            const uint8_t heads[4][3] = {
                {0xc3, 0x90, 0x90}, {0xfa, 0x90, 0x90},
                {0x31, 0xe4, 0x90}, {0xeb, 0xfe, 0x90}};
            for (int k = 0; k < 4; k++) {
                memset(patch, 0x90, sizeof patch);
                memcpy(patch, heads[k], 3);
                patch_cmd(cmd, rip, rec + 60, ilen, patch, ilen);
                errno = 0;
                proposals++;
                if (write(fd, cmd, 64) == -1 && errno == EINVAL) refused++;
            }
            // patch shorter than the decoded instruction
            xor_patch(patch, ilen);
            patch_cmd(cmd, rip, rec + 60, ilen, patch, ilen - 1);
            errno = 0;
            proposals++;
            if (write(fd, cmd, 64) == -1 && errno == EINVAL) refused++;
            // unsafe targets: call rel32, load, LOCK store
            const uint8_t targets[3][5] = {
                {0xe8, 0, 0, 0, 0}, {0x8b, 0x00, 0, 0, 0},
                {0xf0, 0x01, 0x00, 0, 0}};
            const int tlens[3] = {5, 2, 3};
            for (int k = 0; k < 3; k++) {
                memset(patch, 0x90, sizeof patch);
                patch_cmd(cmd, rip, targets[k], tlens[k], patch, tlens[k]);
                errno = 0;
                proposals++;
                if (write(fd, cmd, 64) == -1 && errno == EINVAL) refused++;
            }
            // reserved byte set, site outside .text, wrong action,
            // trailing byte past the decoded instruction
            xor_patch(patch, ilen);
            patch_cmd(cmd, rip, rec + 60, ilen, patch, ilen);
            cmd[47] = 1;
            errno = 0;
            proposals++;
            if (write(fd, cmd, 64) == -1 && errno == EINVAL) refused++;
            patch_cmd(cmd, 0x1000, rec + 60, ilen, patch, ilen);
            errno = 0;
            proposals++;
            if (write(fd, cmd, 64) == -1 && errno == EINVAL) refused++;
            patch_cmd(cmd, rip, rec + 60, ilen, patch, ilen);
            cmd[1] = 1; // action must be patch
            errno = 0;
            proposals++;
            if (write(fd, cmd, 64) == -1 && errno == EINVAL) refused++;
            if (ilen < 15) {
                uint8_t big_insn[15], big_patch[15];
                memcpy(big_insn, rec + 60, ilen);
                big_insn[ilen] = 0x90;
                memset(big_patch, 0x90, sizeof big_patch);
                patch_cmd(cmd, rip, big_insn, ilen + 1, big_patch,
                          ilen + 1);
                errno = 0;
                proposals++;
                if (write(fd, cmd, 64) == -1 && errno == EINVAL) refused++;
            }
            check(refused == proposals,
                  "patch-bytes: every invalid proposal refused EINVAL");
            check(read_counters(pc1) == 0, "patch-bytes: counters re-read");
            check(pc1[6] - pc0[6] == (unsigned long long)proposals,
                  "patch-bytes: patch_rejected counts each refusal");
            check(pc1[7] == pc0[7],
                  "patch-bytes: nothing external applied yet");

            // Byte-mismatched valid proposal installs but must not
            // fire; the exact proposal then patches the site.
            check(read_counters(pc0) == 0, "patch-bytes: snapshot");
            uint8_t flipped[15];
            memcpy(flipped, rec + 60, ilen);
            flipped[ilen - 1] ^= 1;
            xor_patch(patch, ilen);
            patch_cmd(cmd, rip, flipped, ilen, patch, ilen);
            check(write(fd, cmd, 64) == 64,
                  "patch-bytes: mismatched proposal installs");
            check(child_dies_sigkill(0, 7),
                  "patch-bytes: mismatched rule does not fire");
            patch_cmd(cmd, rip, rec + 60, ilen, patch, ilen);
            check(write(fd, cmd, 64) == 64,
                  "patch-bytes: exact proposal installs");
            errno = 0;
            check(inject_t(0, 7) == 0x5396,
                  "patch-bytes: external bytes resumed the fault");
            check(inject_t(0, 7) == 0x5396,
                  "patch-bytes: second pass slides through, no fault");
            check(read_counters(pc1) == 0, "patch-bytes: counters post");
            check(pc1[3] - pc0[3] == 1 && pc1[7] - pc0[7] == 1 &&
                      pc1[6] == pc0[6],
                  "patch-bytes: patches+1 patch_external+1 rejected+0");
            clear_rules(fd);

            // Deterministic daemon proposal: surgeond
            // --action patch-bytes patches the type-8 site itself.
            drain_records(fd);
            pid_t sd = xfork();
            if (sd == 0) {
                char *args[] = {"surgeond", "--once", "1", "--action",
                                "patch-bytes", 0};
                execv("/sbin/surgeond", args);
                _exit(45);
            }
            check(sd > 0, "patch-bytes daemon: forked");
            usleep(200000);
            check(child_dies_sigkill(0, 8),
                  "patch-bytes daemon: victim dies first");
            check(wait_daemon(sd),
                  "patch-bytes daemon: handled one record, exit 0");
            errno = 0;
            check(inject_t(0, 8) == 0x5396,
                  "patch-bytes daemon: daemon bytes resumed the fault");
            check(inject_t(0, 8) == 0x5396,
                  "patch-bytes daemon: second pass slides through");
            clear_rules(fd);

            // Host channel, invalid proposal: the host agent (this
            // process, over a socketpair) answers a ret sled; the
            // kernel refuses it and surgeond falls back to its
            // local skip policy, which saves the parent.
            drain_records(fd);
            int sv[2];
            check(socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0,
                  "host: socketpair");
            pid_t hd = start_host_daemon(sv, "skip", 0);
            check(hd > 0, "host invalid: daemon forked");
            usleep(200000);
            check(child_dies_sigkill(0, 0), "host invalid: victim dies");
            uint8_t hrec[256] = {0};
            check(read_exact_timeout(sv[0], hrec, 256) == 0,
                  "host invalid: record forwarded to host");
            uint32_t hmagic = 0;
            memcpy(&hmagic, hrec, 4);
            check(hmagic == 0x53555247 && hrec[57] > 0,
                  "host invalid: forwarded record is CrashRecord v2");
            char reply[128];
            int rp = snprintf(reply, sizeof reply, "patch-bytes ");
            for (int i = 0; i < hrec[57]; i++)
                rp += snprintf(reply + rp, sizeof reply - rp, "c3");
            rp += snprintf(reply + rp, sizeof reply - rp, "\n");
            check(write(sv[0], reply, rp) == rp, "host invalid: replied");
            check(wait_daemon(hd), "host invalid: daemon exit 0");
            errno = 0;
            check(inject(0) == 0x5396,
                  "host invalid: local fallback skip saved parent");
            clear_rules(fd);
            close(sv[0]);

            // Host channel, timeout: silence within the budget
            // falls back to local policy the same way.
            drain_records(fd);
            check(socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0,
                  "host timeout: socketpair");
            hd = start_host_daemon(sv, "skip", "300");
            check(hd > 0, "host timeout: daemon forked");
            usleep(200000);
            check(child_dies_sigkill(0, 0), "host timeout: victim dies");
            check(read_exact_timeout(sv[0], hrec, 256) == 0,
                  "host timeout: record forwarded to host");
            check(wait_daemon(hd),
                  "host timeout: daemon fell back, exit 0");
            errno = 0;
            check(inject(0) == 0x5396,
                  "host timeout: local fallback skip saved parent");
            clear_rules(fd);
            close(sv[0]);

            // Host channel, valid proposal: host answers xor+nops
            // for the type-9 site; kernel validates and patches.
            drain_records(fd);
            check(socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0,
                  "host valid: socketpair");
            hd = start_host_daemon(sv, "skip", 0);
            check(hd > 0, "host valid: daemon forked");
            usleep(200000);
            check(child_dies_sigkill(0, 9), "host valid: victim dies");
            check(read_exact_timeout(sv[0], hrec, 256) == 0,
                  "host valid: record forwarded to host");
            xor_patch(patch, hrec[57]);
            rp = snprintf(reply, sizeof reply, "patch-bytes ");
            for (int i = 0; i < hrec[57]; i++)
                rp += snprintf(reply + rp, sizeof reply - rp, "%02x",
                               patch[i]);
            rp += snprintf(reply + rp, sizeof reply - rp, "\n");
            check(write(sv[0], reply, rp) == rp, "host valid: replied");
            check(wait_daemon(hd), "host valid: daemon exit 0");
            errno = 0;
            check(inject_t(0, 9) == 0x5396,
                  "host valid: host bytes resumed the fault");
            check(inject_t(0, 9) == 0x5396,
                  "host valid: second pass slides through");
            clear_rules(fd);
            close(sv[0]);
            close(fd);
        }
    }

    // Cross-site fuzz: the production-arming question — does eliding
    // a store at a REAL .text site leave the KERNEL coherent? One
    // site at a time: NOP it, run a core-path mini-storm, restore,
    // then verify post-restore coherence. The storm's own errors are
    // tallied per site, not fatal — a store load-bearing for the
    // operation it belongs to SUPPOSEDLY degrades that operation;
    // the coherence oracle is that the kernel recovers completely
    // once bytes are restored, plus boot-end frame equality.
    // (All-at-once elision was tried and rejected: it NOPs the very
    // stores the storm machinery depends on — self-defeating.)
    int fd2 = open("/dev/surgeon", O_RDWR);
    check(fd2 >= 0, "fuzz: channel opens");
    if (fd2 >= 0) {
        // Inherited-fd privilege drop must refuse channel read/write (EPERM).
        pid_t udrop = fork();
        if (udrop == 0) {
            if (setuid(1000) != 0) _exit(10);
            uint8_t ubuf[128] = {0};
            errno = 0;
            if (read(fd2, ubuf, sizeof ubuf) != -1 || errno != EPERM) _exit(11);
            uint8_t ucmd[32] = {0};
            ucmd[0] = 2;
            errno = 0;
            if (write(fd2, ucmd, sizeof ucmd) != -1 || errno != EPERM) _exit(12);
            _exit(0);
        }
        st = 0;
        waitpid(udrop, &st, 0);
        check(WIFEXITED(st) && WEXITSTATUS(st) == 0,
              "channel: setuid drop refuses inherited-fd read/write EPERM");

        // Sole-tenant gate: while an unrelated sibling process is live,
        // fuzz_scan (op 4) must refuse with EAGAIN so live .text NOP
        // sleds never corrupt concurrent tasks.
        pid_t bg = fork();
        if (bg == 0) {
            usleep(500000);
            _exit(0);
        }
        uint8_t cmd[32] = {0};
        cmd[0] = 4; // scan .text
        errno = 0;
        long w = write(fd2, cmd, 32);
        check(w == -1 && errno == EAGAIN,
              "fuzz: concurrent live task refuses scan EAGAIN");
        kill(bg, 9);
        waitpid(bg, &st, 0);

        // Drain wait (run-636): wait for sibling test tasks to finish
        // before mutating shared kernel .text. The old fixed budget
        // (3600x50ms = 180 s guest) expired under host load: guest-time
        // task durations stretch when the host is shared, the suite tail
        // outlasted the budget, the site table stayed empty and patch(0)
        // failed EINVAL (0 sites) — while the scanner correctly kept
        // refusing EAGAIN. The drain is now progress-based, not
        // time-based: while siblings keep exiting (the /proc count
        // drops), the suite is converging and the scan will succeed at
        // the lull, however long the stretched tail takes; give up only
        // after 120 s guest with no task exiting — a genuinely stuck
        // transition. That matches the livepatch consistency model
        // (Documentation/livepatch/livepatch.rst §3): a transition may
        // stay pending indefinitely while tasks converge; wait or
        // cancel, never force. The scan attempt runs every iteration,
        // so a lull is caught immediately.
        int last_n = proc_others();
        int stasis = 0;
        for (;;) {
            memset(cmd, 0, 32);
            cmd[0] = 4;
            errno = 0;
            w = write(fd2, cmd, 32);
            if (w == 32 || errno != EAGAIN) break;
            int n = proc_others();
            if (n >= 0 && n < last_n) {
                last_n = n;
                stasis = 0; // progress: a sibling exited — keep waiting
            } else {
                if (n >= 0) last_n = n;
                if (++stasis >= 2400) break; // 2400x50ms = 120 s, no exits
            }
            usleep(50000);
        }
        check(w == 32, "fuzz: scan accepted");

        int total = 0, clean = 0, degraded = 0, bad_post = 0;
        for (long v = 0; v < 256; v++) {
            long pw = -1;
            for (int pt = 0; pt < 100; pt++) {
                memset(cmd, 0, 32);
                cmd[0] = 5;
                memcpy(cmd + 8, &v, 8);
                errno = 0;
                pw = write(fd2, cmd, 32);
                if (pw == 32 || errno != EAGAIN) break;
                usleep(10000);
            }
            if (pw != 32) {
                // Diagnostic (run-636): distinguish scan-count-0 (EINVAL)
                // from sole-tenant flap (EAGAIN after 100x10ms).
                printf("surgeontest: fuzz patch site %ld failed w=%ld errno=%d\n",
                       v, pw, errno);
                break;
            }
            if (v == 0) {
                // Single-active-site EBUSY + owner-tgid EPERM proofs.
                uint8_t dup[32] = {0};
                long one = 1;
                dup[0] = 5;
                memcpy(dup + 8, &one, 8);
                errno = 0;
                check(write(fd2, dup, 32) == -1 && errno == EBUSY,
                      "fuzz: second concurrent patch refused EBUSY");
                pid_t other = fork();
                if (other == 0) {
                    uint8_t rcmd[32] = {0};
                    rcmd[0] = 6;
                    errno = 0;
                    if (write(fd2, rcmd, 32) != -1 || errno != EPERM) _exit(21);
                    _exit(0);
                }
                int ost = 0;
                if (other > 0) {
                    waitpid(other, &ost, 0);
                    check(WIFEXITED(ost) && WEXITSTATUS(ost) == 0,
                          "fuzz: non-owner child restore refused EPERM");
                }
            }
            total++;

            // mini-storm on core paths — errors tallied
            long errs = 0;
            for (int j = 0; j < 2; j++) {
                pid_t c2 = fork();
                if (c2 == 0) _exit(0);
                int st;
                if (c2 < 0 || waitpid(c2, &st, 0) < 0) errs++;
                int p[2];
                if (pipe(p) == 0) {
                    if (write(p[1], "x", 1) != 1) errs++;
                    char b;
                    if (read(p[0], &b, 1) != 1) errs++;
                    close(p[0]);
                    close(p[1]);
                } else errs++;
                void *m = mmap(0, 4096, 3, 0x22, -1, 0);
                if (m != (void *)-1) {
                    *(char *)m = 1;
                    if (munmap(m, 4096) != 0) errs++;
                } else errs++;
                int f = open("/fztmp", O_CREAT | O_RDWR | O_TRUNC, 0600);
                if (f >= 0) {
                    if (write(f, "z", 1) != 1) errs++;
                    close(f);
                    unlink("/fztmp");
                } else errs++;
            }

            memset(cmd, 0, 32);
            cmd[0] = 6;
            memcpy(cmd + 8, &v, 8);
            if (write(fd2, cmd, 32) != 32) check(0, "fuzz: restore accepted");

            // post-restore coherence oracle: core ops must be perfect
            long pe = 0;
            pid_t c3 = fork();
            if (c3 == 0) _exit(0);
            int st3;
            if (c3 < 0 || waitpid(c3, &st3, 0) < 0) pe++;
            int p2[2];
            if (pipe(p2) != 0) pe++;
            else { close(p2[0]); close(p2[1]); }
            if (pe != 0) bad_post++;
            else if (errs == 0) clean++;
            else degraded++;

            printf("surgeontest: fuzz site %ld\n", v);
        }
        unlink("/fztmp");
        printf("surgeontest: cross-site fuzz %d sites: %d clean, %d degraded-storm, %d post-restore-incoherent\n",
               total, clean, degraded, bad_post);
        check(total >= 64, "fuzz: meaningful site count");
        check(bad_post == 0, "fuzz: every site fully coherent after restore");
        close(fd2);
    }

    // mode 2 PATCH — first call faults+patched+resumes (0x5396);
    // second call slides through the NOP sled — no fault at all,
    // same 0x5396. NOTE: patch is permanent for this boot, so the
    // patch test runs LAST (it shares the faulting site!).
    r = inject(2);
    check(r == 0x5396, "patch mode: syscall resumed into the sled");
    r = inject(2);
    check(r == 0x5396, "patch mode: second pass slides through sled, no fault");

    printf("surgeontest: %s\n", fails ? "FAILURES" : "0 failures, done");
    return fails;
}
