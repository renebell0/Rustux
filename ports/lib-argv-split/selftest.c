#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include "argv_core.c"
static int fails = 0;
#define CHK(c) do{ if(!(c)){ printf("FAIL %d: %s\n", __LINE__, #c); fails++; } }while(0)
static char b[512]; static int of[64];

static int run(const char *s, const char **args) {
    strcpy(b, s);
    int n = argv_split_core(b, of, 64);
    for (int i = 0; i < n; i++) args[i] = b + of[i];
    args[n] = 0;
    return n;
}
int main(void){
    const char *a[64];
    /* 1. basics incl. all six kernel-space chars */
    CHK(run("", a) == 0);
    CHK(run("   ", a) == 0);
    CHK(run("x", a) == 1 && !strcmp(a[0], "x"));
    CHK(run("a b c", a) == 3 && !strcmp(a[0],"a") && !strcmp(a[2],"c"));
    CHK(run("  lead  trail\tmid\nend ", a) == 4
        && !strcmp(a[0],"lead") && !strcmp(a[1],"trail")
        && !strcmp(a[2],"mid") && !strcmp(a[3],"end"));
    CHK(run("one\ttwo\nthree\vfour\ffive\rsix", a) == 6);
    /* 2. count_argc == split count on generated strings */
    const char *gs[] = {"", "a", " a ", "a  b", "  a b c  ", "x\ty z", "\r\n a \v "};
    for (unsigned i = 0; i < sizeof(gs)/sizeof(*gs); i++) {
        strcpy(b, gs[i]);
        CHK(count_argc(b) == run(gs[i], a));
    }
    /* 3. non-kernel-space chars do NOT split (e.g. 0x0b is kernel-space; 0xa0 is not) */
    strcpy(b, "a\x0b" "b"); CHK(run(b, a) == 2); /* kernel VT splits */
    strcpy(b, "a\xc2\xa0" "b"); CHK(run(b, a) == 1); /* utf8 nbsp not split */
    /* 4. args point at real content post-NUL-overwrite */
    int n = run("foo  bar", a);
    CHK(n == 2 && a[1][0] == 'b' && b[of[1] - 1] == 0);
    printf(fails ? "selftest: %d FAIL\n" : "selftest: PASS\n", fails);
    return fails;
}
