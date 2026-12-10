// Oracle round 4: mmap PROT_EXEC on EXEC-sealed memfd; fallocate/sendfile on secret.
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
#define SYS_memfd_secret 447
#ifndef F_SEAL_EXEC
#define F_SEAL_EXEC 0x20
#endif
#ifndef MFD_NOEXEC_SEAL
#define MFD_NOEXEC_SEAL 8
#define MFD_EXEC 16
#endif
int main(void) {
    int mf = syscall(SYS_memfd_create, "x", MFD_ALLOW_SEALING | MFD_NOEXEC_SEAL);
    write(mf, "data", 4);
    printf("NOEXEC_SEAL seals=0x%x\n", fcntl(mf, F_GET_SEALS));
    errno = 0;
    void *m = mmap(0, 4096, PROT_READ | PROT_EXEC, MAP_PRIVATE, mf, 0);
    printf("mmap RX on NOEXEC_SEAL memfd -> %p errno=%d %s\n", m, errno, strerror(errno));
    if (m != MAP_FAILED) munmap(m, 4096);
    errno = 0;
    m = mmap(0, 4096, PROT_EXEC, MAP_SHARED, mf, 0);
    printf("mmap X SHARED on NOEXEC_SEAL memfd -> %p errno=%d %s\n", m, errno, strerror(errno));
    if (m != MAP_FAILED) munmap(m, 4096);
    errno = 0;
    m = mmap(0, 4096, PROT_READ, MAP_PRIVATE, mf, 0);
    printf("mmap R on NOEXEC_SEAL memfd -> %p errno=%d %s\n", m, errno, strerror(errno));
    if (m != MAP_FAILED) munmap(m, 4096);
    // mprotect to PROT_EXEC on a mapping of the sealed file?
    m = mmap(0, 4096, PROT_READ, MAP_PRIVATE, mf, 0);
    errno = 0; int r = mprotect(m, 4096, PROT_READ | PROT_EXEC);
    printf("mprotect -> RX on NOEXEC_SEAL mapping -> %d errno=%d %s\n", r, errno, strerror(errno));
    if (m != MAP_FAILED) munmap(m, 4096);
    // ADD_SEALS EXEC on a file that already has a PROT_EXEC mapping?
    int mf2 = syscall(SYS_memfd_create, "y", MFD_ALLOW_SEALING);
    write(mf2, "data", 4);
    void *mx = mmap(0, 4096, PROT_READ | PROT_EXEC, MAP_PRIVATE, mf2, 0);
    printf("mmap RX before ADD EXEC -> %p\n", mx);
    errno = 0; r = fcntl(mf2, F_ADD_SEALS, F_SEAL_EXEC);
    printf("ADD_SEALS EXEC with live RX map -> %d errno=%d %s seals=0x%x\n", r, errno, strerror(errno), fcntl(mf2, F_GET_SEALS));
    if (mx != MAP_FAILED) munmap(mx, 4096);
    close(mf); close(mf2);

    int s = syscall(SYS_memfd_secret, 0);
    ftruncate(s, 4096);
    errno = 0; r = fallocate(s, 0, 0, 4096);
    printf("secret fallocate -> %d errno=%d %s\n", r, errno, strerror(errno));
    int pfd[2]; pipe(pfd);
    errno = 0; ssize_t n = sendfile(pfd[1], s, 0, 100);
    printf("secret sendfile -> %zd errno=%d %s\n", n, errno, strerror(errno));
    close(pfd[0]); close(pfd[1]);
    // readahead on secret
    errno = 0; r = readahead(s, 0, 4096);
    printf("secret readahead -> %d errno=%d %s\n", r, errno, strerror(errno));
    // fstat size after ftruncate grow
    struct stat st; fstat(s, &st);
    printf("secret size=%lld mode=%04o\n", (long long)st.st_size, st.st_mode & 07777);
    close(s);
    return 0;
}
