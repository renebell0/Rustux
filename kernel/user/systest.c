// systest — system-management syscalls: sysinfo(99), sysfs(139),
// reboot(169) error/CAD paths (real restart not exercised).
#define _GNU_SOURCE
#include <stdio.h>
#include <string.h>
#include <errno.h>
#include <unistd.h>
#include <stdlib.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <sys/types.h>
#include <sys/sysinfo.h>
#include <stdint.h>

static int fails;
static void check(int ok, const char *what) {
    if (!ok) {
        printf("FAIL: %s\n", what);
        fails++;
    }
}

static long sysfs3(long op, long a2, long a3) {
    return syscall(139, op, a2, a3);
}
static long reboot4(long m1, long m2, long cmd) {
    return syscall(169, m1, m2, cmd, 0);
}

int main(void) {
    // ---- sysinfo(99) ------------------------------------------
    struct sysinfo si;
    memset(&si, 0xa5, sizeof(si));
    check(syscall(99, &si) == 0, "sysinfo returns 0");
    check(si.uptime >= 0, "sysinfo uptime sane");
    check(si.mem_unit == 1, "sysinfo mem_unit=1");
    check(si.totalram >= 512UL << 20, "sysinfo totalram >= 512M");
    check(si.freeram > 0 && si.freeram <= si.totalram,
          "sysinfo freeram within total");
    check(si.procs >= 1, "sysinfo procs >= 1");
    check(si.totalswap == 0
    /* loads[] are sourced since run-584 (real loadavg,
       fixed-point 1.0 = 65536): assert sane, not zero.
       Swap/high/shared remain unsourced zeros. */
    check(si.loads[0] < 64UL << 16
          && si.totalswap == 0
          && si.totalhigh == 0 && si.sharedram == 0,
          "sysinfo unsourced fields zeroed");
    // padding tail must be deterministic zero too
    check(si._f[0] == 0, "sysinfo pad zeroed");
    errno = 0;
    check(syscall(99, 0xdead) == -1 && errno == EFAULT,
          "sysinfo bad buf EFAULT");
    struct sysinfo si2;
    sysinfo(&si2); // glibc path same ABI
    check(si2.uptime >= si.uptime, "uptime nondecreasing");

    // ---- sysfs(139) --------------------------------------------
    long n = sysfs3(3, 0, 0);
    check(n >= 3, "sysfs option 3 count");
    char name[64];
    memset(name, 0, sizeof(name));
    check(sysfs3(2, 0, (long)name) == 0, "sysfs index 0 ok");
    check(strcmp(name, "rustux") == 0, "sysfs index 0 is rustux");
    memset(name, 0, sizeof(name));
    check(sysfs3(2, 1, (long)name) == 0
          && strcmp(name, "tmpfs") == 0, "sysfs index 1 is tmpfs");
    errno = 0;
    check(sysfs3(2, n + 5, (long)name) == -1 && errno == EINVAL,
          "sysfs bad index EINVAL");
    errno = 0;
    check(sysfs3(2, 0, 0xdead) == -1 && errno == EFAULT,
          "sysfs bad buf EFAULT");
    check(sysfs3(1, (long)"tmpfs", 0) == 1,
          "sysfs name->index round-trip");
    errno = 0;
    check(sysfs3(1, (long)"nosuchfs", 0) == -1 && errno == EINVAL,
          "sysfs unknown name EINVAL");
    errno = 0;
    check(sysfs3(9, 0, 0) == -1 && errno == EINVAL,
          "sysfs bad option EINVAL");

    // ---- reboot(169) --------------------------------------------
    errno = 0;
    check(reboot4(0, 0, 0) == -1 && errno == EINVAL,
          "reboot no magic EINVAL");
    errno = 0;
    check(reboot4(0xfee1dead, 0, 0) == -1 && errno == EINVAL,
          "reboot magic1 only EINVAL");
    errno = 0;
    check(reboot4(0xfee1dead, 672274793, 0xfeed) == -1
          && errno == EINVAL, "reboot unknown cmd EINVAL");
    check(reboot4(0xfee1dead, 672274793, 0x89abcdef) == 0,
          "reboot CAD_ON ok");
    check(reboot4(0xfee1dead, 85072278, 0) == 0,
          "reboot CAD_OFF alt magic ok");
    // nonroot can't even CAD
    pid_t c = fork();
    if (c == 0) {
        if (setuid(1000) != 0) _exit(9);
        int bad = 0;
        errno = 0;
        if (reboot4(0xfee1dead, 672274793, 0x89abcdef) != -1
            || errno != EPERM)
            bad++;
        errno = 0;
        if (reboot4(0xfee1dead, 672274793, 0x01234567) != -1
            || errno != EPERM)
            bad++;
        // bad magic still EINVAL before the perm check
        errno = 0;
        if (reboot4(0, 0, 0) != -1 || errno != EINVAL)
            bad++;
        _exit(bad);
    }
    int st;
    waitpid(c, &st, 0);
    check(WIFEXITED(st) && WEXITSTATUS(st) == 0,
          "reboot nonroot EPERM, EINVAL precedence");

    // ---- lsm_* (459/460/461): the LSM userspace API. This kernel
    // registers no LSM hooks, so every call validates its arguments
    // like upstream and then answers the framework default
    // (EOPNOTSUPP / 0 modules) — never ENOSYS.
    {
        uint64_t ids[8];
        uint32_t sz;
        errno = 0;
        memset(ids, 0xa5, sizeof(ids));
        sz = sizeof(ids);
        check(syscall(461, ids, &sz, 0) == 0 && sz == 0,
              "lsm_list_modules zero LSMs");
        check(ids[0] == 0xa5a5a5a5a5a5a5a5ULL, "lsm_list_modules no ids written");
        errno = 0;
        check(syscall(461, ids, &sz, 1) == -1 && errno == EINVAL,
              "lsm_list_modules flags EINVAL");
        errno = 0;
        check(syscall(461, ids, 0, 0) == -1 && errno == EFAULT,
              "lsm_list_modules NULL size EFAULT");

        // lsm_ctx: {u64 id, flags, len, ctx_len, ctx[]}
        unsigned char lc[128];
        uint32_t gsz;
        errno = 0;
        check(syscall(459, 0, 0, &gsz, 0) == -1 && errno == EINVAL,
              "lsm_get_self_attr UNDEF EINVAL");
        errno = 0;
        check(syscall(459, 100, 0, 0, 0) == -1 && errno == EINVAL,
              "lsm_get_self_attr NULL size EINVAL");
        errno = 0;
        gsz = 64;
        check(syscall(459, 100, lc, &gsz, 0) == -1 && errno == EOPNOTSUPP
              && gsz == 0, "lsm_get_self_attr CURRENT EOPNOTSUPP + size 0");
        errno = 0;
        check(syscall(459, 100, lc, &gsz, 2) == -1 && errno == EINVAL,
              "lsm_get_self_attr bad flags EINVAL");
        errno = 0;
        check(syscall(459, 100, 0, &gsz, 1) == -1 && errno == EINVAL,
              "lsm_get_self_attr SINGLE NULL ctx EINVAL");
        memset(lc, 0, sizeof(lc)); // id=0 -> EINVAL under SINGLE
        errno = 0;
        check(syscall(459, 100, lc, &gsz, 1) == -1 && errno == EINVAL,
              "lsm_get_self_attr SINGLE UNDEF id EINVAL");
        *(uint64_t *)lc = 104; // LSM_ID_APPARMOR — valid id, no hook
        errno = 0;
        gsz = 64;
        check(syscall(459, 100, lc, &gsz, 1) == -1 && errno == EOPNOTSUPP
              && gsz == 0, "lsm_get_self_attr SINGLE EOPNOTSUPP");

        errno = 0;
        check(syscall(460, 100, lc, 16, 0) == -1 && errno == EINVAL,
              "lsm_set_self_attr short size EINVAL");
        errno = 0;
        check(syscall(460, 100, lc, 8192, 0) == -1 && errno == E2BIG,
              "lsm_set_self_attr oversize E2BIG");
        errno = 0;
        check(syscall(460, 100, lc, 32, 1) == -1 && errno == EINVAL,
              "lsm_set_self_attr flags EINVAL");
        errno = 0;
        check(syscall(460, 100, (unsigned long)0xdead, 32, 0) == -1
              && errno == EFAULT, "lsm_set_self_attr bad ctx EFAULT");
        // well-formed lsm_ctx: id=104, len=40, ctx_len=8 -> passes
        // validation, no hook claims it -> EOPNOTSUPP
        memset(lc, 0, sizeof(lc));
        *(uint64_t *)(lc + 0) = 104;
        *(uint64_t *)(lc + 16) = 40;
        *(uint64_t *)(lc + 24) = 8;
        errno = 0;
        check(syscall(460, 100, lc, 40, 0) == -1 && errno == EOPNOTSUPP,
              "lsm_set_self_attr well-formed EOPNOTSUPP");
        // len > size -> EINVAL
        *(uint64_t *)(lc + 16) = 64;
        errno = 0;
        check(syscall(460, 100, lc, 40, 0) == -1 && errno == EINVAL,
              "lsm_set_self_attr len>size EINVAL");
        // ctx_len overflows 32+ctx_len -> EINVAL
        *(uint64_t *)(lc + 16) = 40;
        *(uint64_t *)(lc + 24) = ~0ULL;
        errno = 0;
        check(syscall(460, 100, lc, 40, 0) == -1 && errno == EINVAL,
              "lsm_set_self_attr ctx_len overflow EINVAL");
    }

    printf("systest: %d failures\n", fails);
    return fails;
}
