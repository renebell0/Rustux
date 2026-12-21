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

static void cred_diag(const char *where) {
    char ln[128];
    int n = readlink("/proc/self/ns/user", ln, sizeof(ln) - 1);
    if (n > 0) ln[n] = 0;
    printf("surgeontest: cred diag %s uid=%d euid=%d userns=%s\n",
           where, getuid(), geteuid(), n > 0 ? ln : "?");
    int uf = open("/proc/self/uid_map", O_RDONLY);
    if (uf >= 0) {
        char um[256];
        int un = read(uf, um, sizeof(um) - 1);
        if (un > 0) {
            um[un] = 0;
            printf("surgeontest: uid_map %s: %s\n", where, um);
        }
        close(uf);
    }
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
        uint8_t rec[128];
        long rip = 0;
        for (;;) {
            long n = read(fd, rec, sizeof rec);
            if (n < 0) break; // EAGAIN — ring drained
            check(n == 128, "channel: record is exactly 128 bytes");
            uint32_t magic;
            memcpy(&magic, rec, 4);
            check(magic == 0x53555247, "channel: SURG magic present");
            // insn bytes at offset 60; store site insn[0] == 0xc7
            if (rec[60] == 0xc7) {
                memcpy(&rip, rec + 32, 8);
            }
        }
        check(rip != 0, "channel: faulting rip recovered from CrashRecord");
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
        while (read(fd, rec, sizeof rec) == 128) {}
        for (int k = 0; k < 9; k++) {
            inject(1);
        }
        int got_wrap = 0;
        uint64_t prev_seq = 0;
        int seq_mono = 1;
        while (read(fd, rec, sizeof rec) == 128) {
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
            uint8_t rec[128];
            for (;;) {
                long n = read(dfd, rec, sizeof rec);
                if (n < 0) break;
                if (n == 128 && rec[57] > 0 && rec[57] <= 15) {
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

    // Cross-site restore fuzz: one scanned store site at a time is
    // NOPed and restored. Apart from the deliberate site-zero backstop
    // case, patch+restore is a single kernel-side roundtrip, so the
    // sled is not live across userspace execution or a separate restore
    // syscall. The coherence oracle is byte-exact restoration plus
    // perfect core operations immediately afterward and boot-end frame
    // equality. Deliberately running fork/exit or mm teardown with
    // arbitrary stores NOPed is not a valid proof shape: sites inside
    // teardown can destroy the kernel even when restoration machinery
    // itself is correct.
    cred_diag("before-fuzz");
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

        // User-namespace root is still not init-namespace root: mapping the
        // dropped uid to inner uid 0 must not reopen the inherited channel.
        pid_t uns = fork();
        if (uns == 0) {
            if (setuid(1000) != 0) _exit(10);
            if (syscall(272, CLONE_NEWUSER) != 0) _exit(13);
            int mf = open("/proc/self/uid_map", O_WRONLY);
            if (mf < 0) _exit(14);
            char map[] = "0 1000 1";
            if (write(mf, map, strlen(map)) != (ssize_t)strlen(map)) _exit(15);
            close(mf);
            if (geteuid() != 0) _exit(16);
            uint8_t ucmd[32] = {0};
            ucmd[0] = 2;
            errno = 0;
            if (write(fd2, ucmd, sizeof ucmd) != -1 || errno != EPERM) _exit(17);
            /* The fault-injection syscall is an init-namespace-root
               control too. Invalid magic normally answers EINVAL, so
               EPERM here proves the namespace-translated inner uid 0
               did not pass the raw credential gate. */
            errno = 0;
            if (syscall(400, 0, 0, 0, 0) != -1 || errno != EPERM) _exit(18);
            _exit(0);
        }
        st = 0;
        waitpid(uns, &st, 0);
        check(WIFEXITED(st) && WEXITSTATUS(st) == 0,
              "channel: userns root refuses inherited-fd write EPERM");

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
        cred_diag("after-scan");

        int total = 0, clean = 0, bad_post = 0, backstopped = 0;
        int uidbad = 0;
        for (long v = 0; v < 256; v++) {
            /* Site zero is the kernel-reserved controlled injection
               store. It keeps the deliberately long-lived active window
               that proves single-active ownership and the timer
               backstop without eliding real kernel state. Every other
               site uses the kernel-side roundtrip command so practically
               no unrelated kernel work executes while its store is
               elided. Running even the restore syscall with an arbitrary
               sled live was itself enough to produce rare persistent
               state corruption in unrelated tests. */
            int roundtrip = v != 0;
            long pw = -1;
            for (int pt = 0; pt < 100; pt++) {
                memset(cmd, 0, 32);
                cmd[0] = roundtrip ? 7 : 5;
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

            if (v == 0) {
                usleep(2300000);
                long sw = -1;
                int serrno = 0;
                for (int stry = 0; stry < 100; stry++) {
                    uint8_t scan_cmd[32] = {0};
                    scan_cmd[0] = 4;
                    errno = 0;
                    sw = write(fd2, scan_cmd, 32);
                    if (sw == 32) break;
                    serrno = errno;
                    if (serrno != EBUSY && serrno != EAGAIN) break;
                    usleep(50000);
                }
                if (sw != 32) {
                    printf("surgeontest: backstop scan failed w=%ld errno=%d\n", sw, serrno);
                }
                check(sw == 32, "fuzz: timer backstop releases active site");
                if (sw == 32) {
                    backstopped++;
                    printf("surgeontest: fuzz site 0 timer backstop verified\n");
                }
            }

            if (!roundtrip) {
                memset(cmd, 0, 32);
                cmd[0] = 6;
                memcpy(cmd + 8, &v, 8);
                errno = 0;
                long rw = write(fd2, cmd, 32);
                int restored = rw == 32;
                if (!restored) {
                    for (int rt = 0; rt < 70 && !restored; rt++) {
                        usleep(50000);
                        memset(cmd, 0, 32);
                        cmd[0] = 6;
                        memcpy(cmd + 8, &v, 8);
                        errno = 0;
                        rw = write(fd2, cmd, 32);
                        restored = rw == 32;
                    }
                    if (restored) {
                        backstopped++;
                        printf("surgeontest: fuzz site %ld restore completed through backstop\n", v);
                    }
                }
                check(restored, "fuzz: restore accepted directly or after backstop");
            }

            /* Post-restore coherence oracle: run the core-operation
               storm only after the original bytes are back. The older
               ordering ran fork/exit and mm teardown while arbitrary
               scanned stores were NOPed. That was not a meaningful
               restore proof: sites inside task/mm teardown can destroy
               the kernel even when patch+restore itself is byte-exact.
               Restore validation must minimize execution with a sled
               live, then prove core operations are coherent afterward. */
            long pe = 0;
            pid_t c3 = fork();
            if (c3 == 0) _exit(0);
            int st3;
            if (c3 < 0 || waitpid(c3, &st3, 0) < 0) pe++;
            int p2[2];
            if (pipe(p2) == 0) {
                if (write(p2[1], "x", 1) != 1) pe++;
                char b;
                if (read(p2[0], &b, 1) != 1) pe++;
                close(p2[0]);
                close(p2[1]);
            } else pe++;
            void *m2 = mmap(0, 4096, 3, 0x22, -1, 0);
            if (m2 != (void *)-1) {
                *(char *)m2 = 1;
                if (munmap(m2, 4096) != 0) pe++;
            } else pe++;
            int f2 = open("/fztmp", O_CREAT | O_RDWR | O_TRUNC, 0600);
            if (f2 >= 0) {
                if (write(f2, "z", 1) != 1) pe++;
                close(f2);
                unlink("/fztmp");
            } else pe++;
            if (getuid() != 0) {
                if (!uidbad) {
                    printf("surgeontest: fuzz site %ld root credential coherence lost uid=%d\n",
                           v, getuid());
                    int uf = open("/proc/self/uid_map", O_RDONLY);
                    if (uf >= 0) {
                        char um[256];
                        int un = read(uf, um, sizeof(um) - 1);
                        if (un > 0) {
                            um[un] = 0;
                            printf("surgeontest: uid_map after site %ld: %s\n", v, um);
                        }
                        close(uf);
                    }
                    uidbad = 1;
                }
                pe++;
            }
            if (pe != 0) bad_post++;
            else clean++;

            printf("surgeontest: fuzz site %ld\n", v);
        }
        unlink("/fztmp");
        printf("surgeontest: cross-site fuzz %d sites: %d clean, %d post-restore-incoherent, %d backstop-restored\n",
               total, clean, bad_post, backstopped);
        check(total >= 64, "fuzz: meaningful site count");
        check(bad_post == 0, "fuzz: every site fully coherent after restore");
        close(fd2);
    }

    // mode 2 PATCH — first call faults+patched+resumes (0x5396);
    // second call slides through the NOP sled — no fault at all,
    // same 0x5396. NOTE: patch is permanent for this boot, so the
    // patch test runs LAST (it shares the faulting site!).
    cred_diag("before-patch-mode");
    errno = 0;
    r = inject(2);
    if (r != 0x5396)
        printf("FAIL: patch mode first r=%ld errno=%d uid=%d euid=%d\n", r, errno, getuid(), geteuid());
    check(r == 0x5396, "patch mode: syscall resumed into the sled");
    errno = 0;
    r = inject(2);
    if (r != 0x5396)
        printf("FAIL: patch mode second r=%ld errno=%d uid=%d euid=%d\n", r, errno, getuid(), geteuid());
    check(r == 0x5396, "patch mode: second pass slides through sled, no fault");

    printf("surgeontest: %s\n", fails ? "FAILURES" : "0 failures, done");
    return fails;
}
