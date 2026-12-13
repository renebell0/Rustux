#define _GNU_SOURCE
#include <fcntl.h>
#include <stdio.h>
#include <sys/syscall.h>
#include <unistd.h>
#define F_GET_SEALS 1034
int main(void){
 int a = syscall(SYS_memfd_create,"a",8);           /* NOEXEC_SEAL only */
 printf("NOEXEC_SEAL only seals=0x%x\n", fcntl(a,F_GET_SEALS));
 int b = syscall(SYS_memfd_create,"b",8|2);          /* NOEXEC_SEAL|ALLOW */
 printf("NOEXEC_SEAL|ALLOW seals=0x%x\n", fcntl(b,F_GET_SEALS));
 int c = syscall(SYS_memfd_create,"c",16);           /* EXEC only */
 printf("EXEC only seals=0x%x\n", fcntl(c,F_GET_SEALS));
 int d = syscall(SYS_memfd_create,"d",16|2);
 printf("EXEC|ALLOW seals=0x%x\n", fcntl(d,F_GET_SEALS));
 int e = syscall(SYS_memfd_create,"e",2);
 int r = fcntl(e, F_ADD_SEALS, 0x20|0x08); /* EXEC|WRITE together */
 printf("ADD EXEC|WRITE seals=0x%x r=%d\n", fcntl(e,F_GET_SEALS), r);
 return 0;
}
