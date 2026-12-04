// dyntest — first DYNAMIC userspace: a normal `gcc` binary with
// PT_INTERP /lib64/ld-linux-x86-64.so.2. The kernel maps ld.so into
// the mmap arena, starts at its entry, and glibc's loader maps
// libc.so.6 itself. getauxval(AT_BASE) nonzero proves the interp was
// mapped; gnu_get_libc_version proves libc init actually ran.
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <sys/auxv.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <sys/syscall.h>
#include <gnu/libc-version.h>

static int fails = 0;
static void check(int ok, const char *what) {
    printf("  %-46s %s\n", what, ok ? "ok" : "FAIL");
    if (!ok) fails++;
}

int main(int argc, char **argv) {
    /* exec'd child path: prove re-exec of a dynamic binary works
       from inside a dynamic process. */
    if (argc > 1 && !strcmp(argv[1], "--child"))
        return 7;

    printf("dyntest: dynamic ld.so + glibc checks\n");

    check(getauxval(AT_BASE) != 0, "AT_BASE names the interp base");
    /* glibc registered its rseq area at startup: a second call
       must EBUSY — proof sys_rseq(334) accepted the real one. */
    errno = 0;
    check(syscall(SYS_rseq, NULL, 32, 0, 0x53053053) == -1 &&
          errno == EBUSY, "glibc rseq registered at startup");
    /* rseq_slice_yield(471): no slice extension exists, so no
       grant can ever be pending — upstream's never-granted 0. */
    check(syscall(471) == 0, "rseq_slice_yield -> 0");
    check(getauxval(AT_ENTRY) != 0, "AT_ENTRY names the image entry");
    check(getauxval(AT_PHDR) != 0 && getauxval(AT_PHNUM) > 0,
          "AT_PHDR/AT_PHNUM set");
    const char *v = gnu_get_libc_version();
    check(v && v[0] >= '2', "gnu_get_libc_version()");

    char *p = malloc(1 << 20);
    check(p != NULL, "malloc 1MiB");
    if (p) {
        memset(p, 0xA5, 1 << 20);
        check(p[0] == (char)0xA5 && p[(1 << 20) - 1] == (char)0xA5,
              "heap bytes read back");
        free(p);
    }

    FILE *f = fopen("/motd.txt", "r");
    check(f != NULL, "fopen /motd.txt through libc");
    if (f) {
        char buf[64];
        check(fgets(buf, sizeof buf, f) != NULL, "fgets a line");
        fclose(f);
    }

    /* fork + execve re-exercises the whole interp path in a child:
       fresh mm, ld.so mapped again, exit code plumbed back. */
    pid_t pid = fork();
    if (pid == 0) {
        execl("/dyntest", "dyntest", "--child", NULL);
        _exit(127);
    }
    int st = 0;
    check(pid > 0 && waitpid(pid, &st, 0) == pid,
          "fork+waitpid a dynamic child");
    check(WIFEXITED(st) && WEXITSTATUS(st) == 7,
          "child exec'd /dyntest (exit 7)");

    /* Adversarial ELF + PE loader gates: malformed PT_INTERP, PT_LOAD
       filesz > memsz, and truncated PE opt_size must fail ENOEXEC. */
    {
        uint8_t bad_elf[128] = {0};
        memcpy(bad_elf, "\x7f""ELF\x02\x01\x01", 7);
        *(uint16_t *)(bad_elf + 16) = 3;      /* ET_DYN */
        *(uint16_t *)(bad_elf + 18) = 0x3e;   /* EM_X86_64 */
        *(uint32_t *)(bad_elf + 20) = 1;
        *(uint64_t *)(bad_elf + 24) = 0x1000; /* entry */
        *(uint64_t *)(bad_elf + 32) = 64;     /* phoff */
        *(uint16_t *)(bad_elf + 54) = 56;     /* phentsize */
        *(uint16_t *)(bad_elf + 56) = 1;      /* phnum */
        /* PT_INTERP with embedded NUL "/a\0b\0" -> must NOT exec as static! */
        *(uint32_t *)(bad_elf + 64) = 3;      /* PT_INTERP */
        *(uint64_t *)(bad_elf + 72) = 120;    /* off */
        *(uint64_t *)(bad_elf + 96) = 5;      /* filesz */
        *(uint64_t *)(bad_elf + 104) = 5;     /* memsz */
        memcpy(bad_elf + 120, "/a\0b\0", 5);
        int fd = open("/bad_interp.elf", O_CREAT | O_WRONLY | O_TRUNC, 0755);
        if (fd >= 0) {
            if (write(fd, bad_elf, sizeof bad_elf) < 0) {}
            close(fd);
        }
        char *av[] = {"/bad_interp.elf", NULL};
        errno = 0;
        check(execve("/bad_interp.elf", av, NULL) == -1 && errno == ENOEXEC,
              "malformed PT_INTERP embedded-NUL -> ENOEXEC");
        unlink("/bad_interp.elf");

        /* PT_LOAD with filesz > memsz -> ENOEXEC */
        *(uint32_t *)(bad_elf + 64) = 1;      /* PT_LOAD */
        *(uint64_t *)(bad_elf + 72) = 0;
        *(uint64_t *)(bad_elf + 80) = 0x1000;
        *(uint64_t *)(bad_elf + 96) = 0x2000; /* filesz > memsz */
        *(uint64_t *)(bad_elf + 104) = 0x1000;
        fd = open("/bad_load.elf", O_CREAT | O_WRONLY | O_TRUNC, 0755);
        if (fd >= 0) {
            if (write(fd, bad_elf, sizeof bad_elf) < 0) {}
            close(fd);
        }
        char *av2[] = {"/bad_load.elf", NULL};
        errno = 0;
        check(execve("/bad_load.elf", av2, NULL) == -1 && errno == ENOEXEC,
              "PT_LOAD filesz > memsz -> ENOEXEC");
        unlink("/bad_load.elf");
    }

    printf("dyntest: %d failure%s, done\n", fails, fails == 1 ? "" : "s");
    return fails;
}
