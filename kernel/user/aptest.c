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

    /* Ring-3 -> Ring-0 RFLAGS.DF=1 (`std`, CVE-2008-1367 class): SYSCALL
       masks DF via SFMASK and restores it on sysretq; int 0x80 and timer
       IRQ preemption execute `cld` before Rust so Ring-0 `rep movsb`
       never walks backwards, while iretq preserves user DF=1. */
    {
        uint64_t rfl_sc = 0, rfl_i80 = 0;
        long sc_pid = 0, i80_pid = 0;
        __asm__ volatile(
            "std\n\t"
            "mov $39, %%eax\n\t"
            "syscall\n\t"
            "pushfq\n\t"
            "popq %0\n\t"
            "cld"
            : "=r"(rfl_sc), "=a"(sc_pid)
            :
            : "rcx", "r11", "cc", "memory");
        check(sc_pid == getpid() && (rfl_sc & 0x400ULL) != 0,
              "SYSCALL with DF=1: Ring-0 safe, user DF restored");

        __asm__ volatile(
            "std\n\t"
            "mov $20, %%eax\n\t"
            "int $0x80\n\t"
            "pushfq\n\t"
            "popq %0\n\t"
            "cld"
            : "=r"(rfl_i80), "=a"(i80_pid)
            :
            : "cc", "memory");
        check(i80_pid == getpid() && (rfl_i80 & 0x400ULL) != 0,
              "int 0x80 with DF=1: cld safe, user DF restored");

        pid_t dfc = -1;
        for (int t = 0; t < 100; t++) {
            errno = 0;
            dfc = fork();
            if (dfc >= 0 || errno != EAGAIN) break;
            usleep(20000);
        }
        if (dfc == 0) {
            uint64_t rfl_irq = 0;
            __asm__ volatile(
                "std\n\t"
                "mov $15000000, %%ecx\n\t"
                "1: dec %%ecx\n\t"
                "jnz 1b\n\t"
                "pushfq\n\t"
                "popq %0\n\t"
                "cld"
                : "=r"(rfl_irq)
                :
                : "rcx", "cc", "memory");
            _exit((rfl_irq & 0x400ULL) ? 0 : 1);
        }
        int dfst = 0;
        pid_t dfw = dfc > 0 ? waitpid(dfc, &dfst, 0) : -1;
        check(dfw == dfc && WIFEXITED(dfst) && WEXITSTATUS(dfst) == 0,
              "timer preemption with DF=1: cld safe + DF kept");
    }

    /* Forged 64-bit SROP `rt_sigreturn` frame (CVE-2014-9322 / FIX_EFLAGS):
       attempting to restore CS=0x08 (Ring 0), SS=0x10, RFLAGS with IF=0,
       IOPL=3, NT, VM, and high bit 42 must resume cleanly in Ring 3 with
       CS=0x33, IF=1 forced on (0x202), IOPL=0, and NT/VM/high bits zeroed. */
    {
        pid_t srp = -1;
        for (int t = 0; t < 100; t++) {
            errno = 0;
            srp = fork();
            if (srp >= 0 || errno != EAGAIN) break;
            usleep(20000);
        }
        if (srp == 0) {
            extern char srop_trampoline[];
            static uint64_t alt_stk[512] __attribute__((aligned(16)));
            static uint64_t sf[44] __attribute__((aligned(16)));
            memset(sf, 0, sizeof(sf));
            sf[0] = 10; /* SIGUSR1 */
            sf[1 + 15] = (uint64_t)(uintptr_t)srop_trampoline;
            sf[1 + 16] = 0x08ULL; /* forged Ring-0 CS */
            sf[1 + 17] = (1ULL << 42) | 0x24000ULL | 0x3000ULL; /* IF=0, IOPL=3, NT, VM */
            sf[1 + 18] = (uint64_t)(uintptr_t)&alt_stk[480];
            sf[1 + 19] = 0x10ULL; /* forged Ring-0 SS */
            __asm__ volatile(
                "mov %0, %%rsp\n\t"
                "mov $15, %%eax\n\t" /* SYS_rt_sigreturn */
                "syscall\n\t"
                "jmp 3f\n\t"
                ".global srop_trampoline\n"
                "srop_trampoline:\n\t"
                "pushfq\n\t"
                "popq %%rax\n\t"
                "mov %%cs, %%rcx\n\t"
                "xor %%edi, %%edi\n\t"
                "cmp $0x33, %%rcx\n\t"
                "jne 1f\n\t"
                "mov %%rax, %%rdx\n\t"
                "and $0x202, %%rdx\n\t"
                "cmp $0x202, %%rdx\n\t"
                "jne 1f\n\t"
                "test $0x3000, %%rax\n\t"
                "jnz 1f\n\t"
                "mov $0xffffffffffdbf000, %%rdx\n\t"
                "test %%rdx, %%rax\n\t"
                "jz 2f\n"
                "1: mov $2, %%edi\n"
                "2: mov $60, %%eax\n\t"
                "syscall\n"
                "3:"
                :
                : "r"(sf)
                : "memory");
            _exit(99);
        }
        int srst = 0;
        pid_t srw = srp > 0 ? waitpid(srp, &srst, 0) : -1;
        check(srw == srp && WIFEXITED(srst) && WEXITSTATUS(srst) == 0,
              "SROP rt_sigreturn pins CS=0x33, forces IF=1, strips IOPL/NT/VM");
    }

    printf("aptest: %d failure%s, done\n", fails, fails == 1 ? "" : "s");
    return fails;
}
