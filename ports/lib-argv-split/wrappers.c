#include <stdint.h>
#include <string.h>
#include "argv_core.c"
static uint64_t D;
static void mix(uint64_t v){ D ^= v + 0x9e3779b97f4a7c15ULL + (D<<6) + (D>>2); }
static uint32_t R;
static uint32_t xr(void){ R ^= R<<13; R ^= R>>17; R ^= R<<5; return R; }

static char buf[1024];
static int offs[128];
/* sel: 0=directed set, else fuzz-grammar strings (spaces/tabs/words/empties) */
int64_t wrap_argv(int64_t sel, int64_t n, int64_t seed, int64_t unused) {
    (void)unused;
    D = 0xcbf29ce484222325ULL; R = (uint32_t)seed | 1;
    static const char *cases[] = {
        "", "a", "  a", "a  ", "  ", "a b c",
        "one  two\tthree\nfour\vfive\fsix\rseven",
        "\t\n\v\f\r mixed \t seps \r\n",
        "x", "word", "a b", "lead trail  mid   ",
        "a  b   c    d", "nospaceatall", "\r\n", " ",
    };
    int ncase = (int)(n < 0 ? -(n % 32) : n % 32);
    mix(sel); mix(ncase);
    for (int i = 0; i < ncase; i++) {
        int len;
        if (sel == 0) {
            strcpy(buf, cases[i % 16]);
        } else {
            len = (int)(xr() % 200);
            for (int j = 0; j < len; j++) {
                uint32_t r = xr() % 10;
                buf[j] = r < 5 ? (char)('a' + xr() % 26)
                       : r < 9 ? " \t\n\v\f\r"[xr() % 6]
                       : (char)('A' + xr() % 26);
            }
            buf[len] = 0;
        }
        int blen = (int)strlen(buf);
        int pre_argc = count_argc(buf);
        int na = argv_split_core(buf, offs, 128);
        mix((uint32_t)pre_argc); mix((uint32_t)na);
        for (int a = 0; a < (na < 128 ? na : 128); a++) {
            mix((uint32_t)offs[a]);
            for (const char *p = buf + offs[a]; *p; p++)
                mix((uint8_t)*p);
        }
        /* mix the NUL/written pattern over the used region */
        for (int j = 0; j <= blen; j++)
            mix((uint8_t)buf[j] + ((uint32_t)j << 8));
    }
    return (int64_t)D;
}
