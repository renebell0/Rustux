#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/types.h>
int main(void) {
    struct stat st;
    // A: birth NOEXEC_SEAL
    int a = syscall(SYS_memfd_create, "a", 2 | 8);
    fstat(a, &st); printf("A birth seals=0x%x mode=%04o\n", fcntl(a,1034), st.st_mode&0777);
    errno=0; int r = fchmod(a, 0700);
    printf("A fchmod 0700 -> %d errno=%d\n", r, errno);
    fstat(a, &st); printf("A mode now=%04o\n", st.st_mode&0777);
    // B: ADD EXEC via fcntl
    int b = syscall(SYS_memfd_create, "b", 2);
    r = fcntl(b, 1033, 0x20);
    fstat(b, &st); printf("B after ADD EXEC r=%d seals=0x%x mode=%04o\n", r, fcntl(b,1034), st.st_mode&0777);
    errno=0; r = fchmod(b, 0700);
    printf("B fchmod 0700 -> %d errno=%d\n", r, errno);
    fstat(b, &st); printf("B mode now=%04o\n", st.st_mode&0777);
    // C: ADD EXEC then fchmod 0600 (no exec bits) then 0700
    int c = syscall(SYS_memfd_create, "c", 2);
    fcntl(c, 1033, 0x20);
    errno=0; r = fchmod(c, 0600);
    printf("C fchmod 0600 -> %d errno=%d\n", r, errno);
    errno=0; r = fchmod(c, 0700);
    printf("C fchmod 0700 -> %d errno=%d\n", r, errno);
    fstat(c, &st); printf("C mode now=%04o seals=0x%x\n", st.st_mode&0777, fcntl(c,1034));
    close(a); close(b); close(c);
    return 0;
}
