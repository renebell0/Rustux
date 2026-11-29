// aptest — the Debian stub batch: umask roundtrip, sysinfo/times/
// getrusage shape, statfs magic, getgroups, sched_getaffinity,
// prctl(PR_SET_NAME), vfork-as-fork. Each syscall answers with a
// real or honestly-scoped value, never ENOSYS.
#define _GNU_SOURCE
#include <stdio.h>
#include <unistd.h>
#include <sys/wait.h>
#include <sys/syscall.h>
#include <sys/stat.h>
#include <sys/statfs.h>
#include <sys/sysinfo.h>
#include <sys/times.h>
#include <sys/resource.h>
#include <sys/prctl.h>
#include <sched.h>
#include <errno.h>
#include <string.h>
#include <sys/sendfile.h>
#include <fcntl.h>
#include <stdint.h>
#include <time.h>

static int fails;
static void check(int ok, const char *what) {
    printf("  %-46s %s\n", what, ok ? "ok" : "FAIL");
    if (!ok) fails++;
}

int main(void) {
    printf("aptest: debian stub batch\n");

    check(umask(0077) == 0022, "umask returns default 022");
    check(umask(0022) == 0077, "umask roundtrip restores 022");

    struct sysinfo si;
    memset(&si, 0, sizeof(si));
    errno = 0;
    int sir = sysinfo(&si);
    /* uptime can legitimately be 0 in the first boot second */
    check(sir == 0 && si.uptime >= 0 && si.uptime < 86400 &&
          si.freeram > 0,
          "sysinfo: real uptime + freeram");

    struct tms tm;
    memset(&tm, 0, sizeof(tm));
    check(times(&tm) >= 0, "times answers with ticks");

    /* glibc's __times turns kernel EFAULT into a real SIGSEGV via
       a buf probe — raw syscall keeps the EFAULT observable. */
    errno = 0;
    check(syscall(SYS_times, 1) == -1 && errno == EFAULT,
          "times bad buf -> EFAULT");

    struct rusage ru;
    memset(&ru, 0, sizeof(ru));
    check(getrusage(RUSAGE_SELF, &ru) == 0, "getrusage RUSAGE_SELF");

    errno = 0;
    check(syscall(SYS_getrusage, 99, &ru) == -1 && errno == EINVAL,
          "getrusage bad who -> EINVAL");

    struct statfs sf;
    memset(&sf, 0, sizeof(sf));
    check(statfs("/", &sf) == 0 && sf.f_type == 0x858458f6,
          "statfs: RAMFS_MAGIC, 4KiB blocks");
    memset(&sf, 0, sizeof(sf));
    check(fstatfs(0, &sf) == 0 && sf.f_bsize == 4096,
          "fstatfs answers on a fd");

    check(getgroups(0, 0) == 0, "getgroups: no supplementary groups");

    cpu_set_t cs;
    memset(&cs, 0, sizeof(cs));
    errno = 0;
    long ar = sched_getaffinity(0, sizeof(cs), &cs);
    check(ar == 0 && CPU_ISSET(0, &cs),
          "affinity mask: single CPU bit 0");

    check(prctl(PR_SET_NAME, "aptnm", 0, 0, 0) == 0, "PR_SET_NAME ok");

    pid_t v = (pid_t)syscall(SYS_vfork);
    if (v == 0) {
        /* The child shares the parent's live stack — any call
           (even _exit) pushes over the parent's saved return
           slot. Exit by bare syscall so nothing is pushed. */
        __asm__ volatile("syscall" ::
                         "a"(231L) /* exit_group */, "D"(11L)
                         : "rcx", "r11", "memory");
        __builtin_unreachable();
    }
    int st = 0;
    pid_t w = waitpid(v, &st, 0);
    check(v > 0 && w == v && WEXITSTATUS(st) == 11,
          "vfork acts like fork, waitpid works");

    errno = 0;
    check(syscall(SYS_prctl, 9999, 0, 0, 0, 0) == -1 && errno == EINVAL,
          "unknown prctl -> EINVAL");

    /* reboot with wrong magic must EINVAL — a real reset would end
       the boot, so the magic gate is the only testable surface. */
    errno = 0;
    check(syscall(SYS_reboot, 0, 0, 0x1234567, 0) == -1 &&
          errno == EINVAL, "reboot bad magic -> EINVAL");
    check(syscall(SYS_reboot, 0xfee1dead, 672274793,
                  0x89abcdef /* CAD_ON */, 0) == 0,
          "reboot CAD_ON acknowledged");
    errno = 0;
    check(syscall(SYS_reboot, 0xfee1dead, 672274793, 9999, 0) == -1 &&
          errno == EINVAL, "reboot unknown cmd -> EINVAL");

    /* sendfile(40): file -> pipe, no user bounce. pos-NULL mode
       consumes the input fd's offset; the pointer form doesn't. */
    int sfd = open("/motd.txt", O_RDONLY);
    check(sfd >= 0, "sendfile: open motd");
    int sp[2];
    check(pipe(sp) == 0, "sendfile: pipe");
    ssize_t sn = sendfile(sp[1], sfd, NULL, 1 << 20);
    struct stat mst;
    fstat(sfd, &mst);
    char sbuf[8192], wbuf[8192];
    ssize_t sr = sn > 0 ? read(sp[0], sbuf, sizeof(sbuf)) : 0;
    check(sn > 0 && sn == (ssize_t)mst.st_size && sr == sn,
          "sendfile moved the whole file");
    int vfd = open("/motd.txt", O_RDONLY);
    ssize_t vr = read(vfd, wbuf, sizeof(wbuf));
    close(vfd);
    check(vr == sr && memcmp(sbuf, wbuf, sr) == 0,
          "sendfile bytes == file bytes");
    /* *offset form: start at 4, fd pos must NOT move. */
    off_t so = 4;
    long spos0 = lseek(sfd, 0, SEEK_CUR);
    ssize_t sn2 = sendfile(sp[1], sfd, &so, 8);
    check(sn2 == 8 && so == 12 && lseek(sfd, 0, SEEK_CUR) == spos0,
          "sendfile *offset: starts at off, pos untouched");
    sr = read(sp[0], sbuf, sizeof(sbuf)); // drain
    errno = 0;
    check(sendfile(sp[1], sp[0], NULL, 8) == -1 && errno == EINVAL,
          "sendfile pipe input -> EINVAL");
    errno = 0;
    check(sendfile(sfd, sfd, NULL, 8) == -1 && errno == EINVAL,
          "sendfile non-pipe out -> EINVAL");
    close(sp[0]); close(sp[1]); close(sfd);

    /* arch_prctl ARCH_SET_GS (0x1001) / ARCH_GET_GS (0x1004): must
       reject kernel/non-canonical VAs with EPERM, read back via
       ARCH_GET_GS, and survive context switches (`load_data_sels`'s
       `mov gs, 0` must not wipe IA32_GS_BASE!). */
    {
        uint64_t gs_slot[2] = { 0x1122334455667788ULL, 0xdeadbeefcafebabeULL };
        uint64_t got_gs = 0;
        errno = 0;
        check(syscall(SYS_arch_prctl, 0x1001, 0xffff800000000000ULL) == -1 &&
              errno == EPERM, "ARCH_SET_GS kernel VA -> EPERM");
        errno = 0;
        check(syscall(SYS_arch_prctl, 0x1004, 1ULL) == -1 &&
              errno == EFAULT, "ARCH_GET_GS bad ptr -> EFAULT");
        check(syscall(SYS_arch_prctl, 0x1001, (unsigned long)gs_slot) == 0,
              "ARCH_SET_GS user ptr -> 0");
        struct timespec ts = { 0, 30000000L }; /* force context switches */
        nanosleep(&ts, NULL);
        check(syscall(SYS_arch_prctl, 0x1004, (unsigned long)&got_gs) == 0 &&
              got_gs == (uint64_t)(uintptr_t)gs_slot,
              "ARCH_GET_GS roundtrip after switch");
        uint64_t rd0 = 0, rd8 = 0;
        __asm__ volatile("movq %%gs:0, %0\n\tmovq %%gs:8, %1"
                         : "=r"(rd0), "=r"(rd8));
        check(rd0 == 0x1122334455667788ULL && rd8 == 0xdeadbeefcafebabeULL,
              "%gs:[0..16] dereference survives context switch");
        syscall(SYS_arch_prctl, 0x1001, 0UL);
    }

    printf("aptest: %d failure%s, done\n", fails, fails == 1 ? "" : "s");
    return fails;
}
