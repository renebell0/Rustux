// Oracle round 3: F_SEAL_EXEC, exec of memfd, secret lseek + shared-exec mmap.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/wait.h>
#define SYS_memfd_secret 447
#ifndef F_SEAL_EXEC
#define F_SEAL_EXEC 0x20
#endif
#ifndef MFD_NOEXEC_SEAL
#define MFD_NOEXEC_SEAL 8
#define MFD_EXEC 16
#endif
int main(void) {
    int mf = syscall(SYS_memfd_create, "x", MFD_ALLOW_SEALING);
    errno = 0; int r = fcntl(mf, F_ADD_SEALS, F_SEAL_EXEC);
    printf("ADD_SEALS F_SEAL_EXEC on sealable memfd -> %d errno=%d %s\n", r, errno, strerror(errno));
    printf("  seals now=0x%x\n", fcntl(mf, F_GET_SEALS));
    // exec of a plain memfd via /proc/self/fd: write a tiny static binary? use /bin/true copy
    int e = syscall(SYS_memfd_create, "ex", MFD_ALLOW_SEALING);
    // copy /bin/true into it
    int src = open("/bin/true", O_RDONLY);
    char buf[65536]; ssize_t n; while ((n = read(src, buf, sizeof buf)) > 0) write(e, buf, n);
    close(src);
    char p[64]; snprintf(p, sizeof p, "/proc/self/fd/%d", e);
    pid_t pid = fork();
    if (pid == 0) { execl(p, "true", (char*)0); _exit(127); }
    int wst; waitpid(pid, &wst, 0);
    printf("exec plain memfd -> exit=%d (0=ok)\n", WIFEXITED(wst) ? WEXITSTATUS(wst) : -1);
    int e2 = syscall(SYS_memfd_create, "ex2", MFD_ALLOW_SEALING | MFD_NOEXEC_SEAL);
    src = open("/bin/true", O_RDONLY);
    while ((n = read(src, buf, sizeof buf)) > 0) write(e2, buf, n);
    close(src);
    snprintf(p, sizeof p, "/proc/self/fd/%d", e2);
    pid = fork();
    if (pid == 0) { execl(p, "true", (char*)0); _exit(127); }
    waitpid(pid, &wst, 0);
    printf("exec NOEXEC_SEAL memfd -> exit=%d errno-ish (126/127=fail expected)\n", WIFEXITED(wst) ? WEXITSTATUS(wst) : -1);
    // also execveat AT_EMPTY_PATH on the noexec fd directly
    pid = fork();
    if (pid == 0) {
        char *av[] = { "true", 0 };
        syscall(SYS_execveat, e2, "", av, 0, 0x1000 /*AT_EMPTY_PATH*/);
        _exit(126);
    }
    waitpid(pid, &wst, 0);
    printf("execveat EMPTY_PATH NOEXEC_SEAL -> exit=%d (126=fail expected)\n", WIFEXITED(wst) ? WEXITSTATUS(wst) : -1);
    close(mf); close(e); close(e2);

    int s = syscall(SYS_memfd_secret, 0);
    errno = 0; off_t o = lseek(s, 0, SEEK_SET);
    printf("secret lseek -> %lld errno=%d %s\n", (long long)o, errno, strerror(errno));
    errno = 0; o = lseek(s, 0, SEEK_END);
    printf("secret lseek END -> %lld errno=%d %s\n", (long long)o, errno, strerror(errno));
    ftruncate(s, 4096);
    errno = 0;
    void *m = mmap(0, 4096, PROT_READ|PROT_WRITE|PROT_EXEC, MAP_SHARED, s, 0);
    printf("secret SHARED RWX -> %p errno=%d %s\n", m, errno, strerror(errno));
    if (m != MAP_FAILED) munmap(m, 4096);
    errno = 0;
    m = mmap(0, 4096, PROT_READ|PROT_EXEC, MAP_SHARED, s, 0);
    printf("secret SHARED RX -> %p errno=%d %s\n", m, errno, strerror(errno));
    if (m != MAP_FAILED) munmap(m, 4096);
    // ftruncate shrink to 0?
    errno = 0; r = ftruncate(s, 0);
    printf("secret ftruncate to 0 (from 4096) -> %d errno=%d %s\n", r, errno, strerror(errno));
    // ftruncate same size?
    errno = 0; r = ftruncate(s, 4096);
    printf("secret ftruncate same size -> %d errno=%d %s\n", r, errno, strerror(errno));
    close(s);
    return 0;
}
