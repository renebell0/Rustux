/* Invariant selftest — independent of digest parity */
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <errno.h>
#include "errname_core.c"
static int fails = 0;
#define CHK(c) do{ if(!(c)){ printf("FAIL %d: %s\n", __LINE__, #c); fails++; } }while(0)

int main(void){
    /* 1. canonical examples from the upstream comment */
    CHK(strcmp(errname(EIO), "EIO") == 0);
    CHK(strcmp(errname(-EIO), "-EIO") == 0);
    /* 2. zero and unknown values -> NULL */
    CHK(errname(0) == NULL);
    CHK(errname(301) == NULL);
    CHK(errname(511) == NULL);
    CHK(errname(551) == NULL);
    CHK(errname(1000) == NULL);
    CHK(errname(-1000) == NULL);
    CHK(errname(2147483647) == NULL);
    CHK(errname(-2147483647 - 1) == NULL);
    /* 3. every defined table entry resolves both signs */
    for (unsigned v = 1; v < sizeof(names_0)/sizeof(names_0[0]); v++) {
        const char *n = names_0[v];
        if (!n) continue;
        if (errname((int)v) == NULL || strcmp(errname((int)v), n + 1) != 0) {
            printf("FAIL pos %u: %s vs %s\n", v, errname((int)v)?errname((int)v):"(null)", n + 1);
            fails++;
        }
        if (errname(-(int)v) == NULL || strcmp(errname(-(int)v), n) != 0) {
            printf("FAIL neg %u\n", v);
            fails++;
        }
    }
    for (unsigned v = 512; v < 512 + sizeof(names_512)/sizeof(names_512[0]); v++) {
        const char *n = names_512[v - 512];
        if (!n) continue;
        CHK(errname((int)v) != NULL && strcmp(errname((int)v), n + 1) == 0);
        CHK(errname(-(int)v) != NULL && strcmp(errname(-(int)v), n) == 0);
    }
    /* 4. spot-check x86-64 values */
    CHK(strcmp(errname(5), "EIO") == 0);
    CHK(strcmp(errname(-12), "-ENOMEM") == 0);
    CHK(strcmp(errname(11), "EAGAIN") == 0);   /* EWOULDBLOCK alias not duplicated */
    CHK(strcmp(errname(122), "EDQUOT") == 0);  /* x86 EDQUOT=122, not the MIPS 1133 */
    CHK(strcmp(errname(133), "EHWPOISON") == 0);
    CHK(strcmp(errname(-35), "-EDEADLK") == 0); /* EDEADLOCK deduped */
    /* 5. kernel-internal 512 range */
    CHK(strcmp(errname(512), "ERESTARTSYS") == 0);
    CHK(strcmp(errname(-517), "-EPROBE_DEFER") == 0);
    CHK(strcmp(errname(530), "ERECALLCONFLICT") == 0);
    printf(fails ? "SELFTEST FAIL (%d)\n" : "SELFTEST PASS\n", fails);
    return fails != 0;
}
