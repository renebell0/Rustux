#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/xattr.h>
#ifndef MFD_NOEXEC_SEAL
#define MFD_NOEXEC_SEAL 8
#endif
#ifndef F_SEAL_EXEC
#define F_SEAL_EXEC 0x20
#endif
int main(void) {
    int mf = syscall(SYS_memfd_create, "x", 2 | 8); // ALLOW + NOEXEC_SEAL
    struct stat st; fstat(mf, &st);
    printf("birth mode=%04o seals=0x%x\n", st.st_mode & 0777, fcntl(mf, 1034));
    errno = 0; int r = fchmod(mf, 0755);
    printf("fchmod 0755 on EXEC-sealed -> %d errno=%d %s\n", r, errno, strerror(errno));
    fstat(mf, &st); printf("  mode now=%04o\n", st.st_mode & 0777);
    errno = 0; r = fchmod(mf, 0644);
    printf("fchmod 0644 on EXEC-sealed -> %d errno=%d %s\n", r, errno, strerror(errno));
    fstat(mf, &st); printf("  mode now=%04o\n", st.st_mode & 0777);
    errno = 0; r = fchmod(mf, 0700);
    printf("fchmod 0700 on EXEC-sealed -> %d errno=%d %s\n", r, errno, strerror(errno));
    fstat(mf, &st); printf("  mode now=%04o\n", st.st_mode & 0777);
    // plain memfd (no EXEC seal): fchmod +x should work
    int mf2 = syscall(SYS_memfd_create, "y", 2);
    errno = 0; r = fchmod(mf2, 0755);
    printf("fchmod 0755 on plain memfd -> %d errno=%d %s\n", r, errno, strerror(errno));
    // ADD EXEC seal then fchmod
    int mf3 = syscall(SYS_memfd_create, "z", 2);
    fcntl(mf3, 1033, F_SEAL_EXEC);
    printf("mf3 seals=0x%x\n", fcntl(mf3, 1034));
    errno = 0; r = fchmod(mf3, 0755);
    printf("fchmod 0755 after ADD EXEC -> %d errno=%d %s\n", r, errno, strerror(errno));
    fstat(mf3, &st); printf("  mode now=%04o\n", st.st_mode & 0777);
    close(mf); close(mf2); close(mf3);
    return 0;
}
