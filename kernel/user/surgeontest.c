// surgeontest — Ring 0 Surgeon proof binary. Exercises syscall 445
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
#include <errno.h>
#include <unistd.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <fcntl.h>
#include <string.h>
#include <stdint.h>
#include <signal.h>
#include <sys/mman.h>

static int fails;
static void checkw(long w, const char *what) {
    if (w != 32) { printf("FAIL: %s (w=%ld errno=%d)\n", what, w, errno); fails++; }
}
static void check(int ok, const char *what) {
    if (!ok) { printf("FAIL: %s\n", what); fails++; }
}

static long inject_t(long mode, long type) {
    return syscall(445, 0x5075e0e0, 0xdeadbeef, mode | (type << 8));
}
static long inject(long mode) {
    return inject_t(mode, 0);
}
// sacrificial child runs inject_t; parent asserts the policy verdict.
static int child_dies_sigkill(long mode, long type) {
    pid_t c = fork();
    if (c == 0) {
        inject_t(mode, type);
        _exit(42); // survival past the fault — visible as wrong verdict
    }
    int st = 0;
    waitpid(c, &st, 0);
    return WIFSIGNALED(st) && WTERMSIG(st) == 9;
}

int main(void) {
    // Gate probes: wrong magic / bad mode must be refused.
    errno = 0;
    long r = syscall(445, 0, 0, 0);
    check(r == -1 && errno == EINVAL, "hook refuses wrong magic EINVAL");

    errno = 0;
    r = syscall(445, 0x5075e0e0, 0xdeadbeef, 99);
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

    // Cross-site fuzz: the production-arming question — does eliding
    // a store at a REAL .text site leave the kernel coherent? Scan
    // the kernel image for whitelisted stores, then stride across
    // the table: NOP a site, run a syscall storm, restore. Survival
    // of the storm plus the boot-end frame equality is the evidence.
    // Sites are kernel-discovered by index — no arbitrary write
    // primitive exists.
    int fd2 = open("/dev/surgeon", O_RDWR);
    check(fd2 >= 0, "fuzz: channel opens");
    if (fd2 >= 0) {
        uint8_t cmd[32] = {0};
        cmd[0] = 4; // scan .text
        long w = write(fd2, cmd, 32);
        check(w == 32, "fuzz: scan accepted");
        int sites = 0;
        for (int i = 0; i < 16; i++) {
            long v = (long)i * 13; // stride for spread across .text
            memset(cmd, 0, 32);
            cmd[0] = 5; // patch site idx
            memcpy(cmd + 8, &v, 8);
            w = write(fd2, cmd, 32);
            if (w != 32) break; // past the scanned count
            // syscall storm: fork/wait, pipe, mmap while the store
            // is a NOP — the elision-coherence probe.
            for (int j = 0; j < 8; j++) {
                pid_t c2 = fork();
                if (c2 == 0) _exit(0);
                waitpid(c2, 0, 0);
                int p[2];
                if (pipe(p) == 0) {
                    if (write(p[1], "x", 1) == 1) {
                        char b;
                        if (read(p[0], &b, 1) != 1) check(0, "fuzz: storm pipe read");
                    }
                    close(p[0]);
                    close(p[1]);
                }
                void *m = mmap(0, 4096, 3, 0x22, -1, 0);
                if (m != (void *)-1) {
                    *(char *)m = 1;
                    munmap(m, 4096);
                }
            }
            memset(cmd, 0, 32);
            cmd[0] = 6; // restore site idx
            memcpy(cmd + 8, &v, 8);
            w = write(fd2, cmd, 32);
            if (w != 32) check(0, "fuzz: restore accepted");
            sites++;
        }
        printf("surgeontest: cross-site fuzz %d sites stormed+restored\n", sites);
        check(sites >= 8, "fuzz: at least 8 sites exercised");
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
