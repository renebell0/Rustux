#include <stdint.h>
#include <string.h>
#include <stdio.h>
#include "cmdline_core.c"
static uint64_t D;
static void mix(uint64_t v){ D ^= v + 0x9e3779b97f4a7c15ULL + (D<<6) + (D>>2); }
static uint32_t R;
static uint32_t xr(void){ R ^= R<<13; R ^= R>>17; R ^= R<<5; return R; }

static char buf[1024];
static int ints[64];

/* sel: 0=get_option chain,1=get_options,2=get_options validate,3=memparse,
   4=parse_option_str,5=next_arg, 6=fuzz mix; n=case count; seed=prng */
int64_t wrap_cmdline(int64_t sel, int64_t n, int64_t seed, int64_t spare) {
    (void)spare;
    D = 0xcbf29ce484222325ULL; R = (uint32_t)seed | 1;
    static const char *ocases[] = {
        "", "5", "5,6,7", "1-4", "-3", "-3,2", "0", "255",
        "0x10,0xff", "010,08", "4294967295", "-2147483648",
        "3-", "5-x", "9-9", "1-0", "a", ",5", "5,,6", "1,2,",
    };
    static const char *mcases[] = {
        "0", "1K", "2M", "3G", "1T", "1P", "1E", "4k", "16m",
        "18446744073709551615", "18446744073709551616", "99999999999999999999E",
        "K", "1KB", "5x", "-1K", "0x1000G", "010M", "1Z", "1024",
    };
    static const char *ncases[] = {
        "foo", "foo=bar", "foo=bar baz=qux", "foo=\"a b\" rest",
        "foo= \"x\" y", "a-b_c=1", "no_val,other=1", "=v", "f=",
        "foo=bar=baz", "x=\"y\"", "\"arg with space\"", "  lead",
    };
    static const char *pcases[] = {
        "opt", "opt=x,o2", "a,b,opt,c", "optio", "xopt,opt2", ",opt,",
    };
    int ncase = (int)(n < 0 ? -(n % 32) : n % 32);
    mix(sel); mix(ncase);
    for (int i = 0; i < ncase; i++) {
        const char *s;
        switch (sel) {
        case 0: { /* get_option chain until it stops */
            s = ocases[i % 20];
            strcpy(buf, s);
            char *p = buf;
            for (int k = 0; k < 8; k++) {
                int v = -777;
                int r = get_option(&p, &v);
                mix((uint32_t)r); mix((uint32_t)v);
                mix((uint32_t)(p - buf));
                if (r <= 1) break;
            }
            break; }
        case 1: { /* get_options with bound */
            s = ocases[i % 20];
            strcpy(buf, s);
            memset(ints, 0xAA, sizeof(ints));
            int nb = 1 + (int)(xr() % 32);
            char *end = get_options(buf, nb, ints);
            mix((uint32_t)(end - buf));
            mix(*end ? (uint8_t)*end : 0xdead);
            for (int j = 0; j < nb && j < 64; j++)
                mix((uint32_t)ints[j]);
            break; }
        case 2: { /* get_options validate mode */
            s = ocases[i % 20];
            strcpy(buf, s);
            memset(ints, 0xAA, sizeof(ints));
            char *end = get_options(buf, 0, ints);
            mix((uint32_t)(end - buf));
            mix((uint32_t)ints[0]);
            break; }
        case 3: { /* memparse */
            s = mcases[i % 20];
            strcpy(buf, s);
            char *rp = NULL;
            unsigned long long v = memparse(buf, &rp);
            mix(v); mix((uint32_t)(rp - buf));
            break; }
        case 4: { /* parse_option_str */
            s = pcases[i % 6];
            strcpy(buf, s);
            static const char *opts[] = {"opt","o2","a","b","xopt","c"};
            for (int o = 0; o < 6; o++)
                mix(parse_option_str(buf, opts[o]) ? 1 : 0);
            break; }
        case 5: { /* next_arg chain */
            s = ncases[i % 13];
            strcpy(buf, s);
            char *rest = buf;
            for (int k = 0; k < 4; k++) {
                char *param = NULL, *val = NULL;
                rest = next_arg(rest, &param, &val);
                mix((uint32_t)(rest - buf));
                if (param) { for (const char *q = param; *q; q++) mix((uint8_t)*q); mix(0x5eed); }
                else mix(0);
                if (val) { for (const char *q = val; *q; q++) mix((uint8_t)*q); mix(0xbeef); }
                else mix(0);
                if (!*rest) break;
            }
            /* residue of buffer */
            for (int j = 0; buf[j] || j < (int)strlen(s); j++) mix((uint8_t)buf[j] + ((uint32_t)j << 8));
            break; }
        default: { /* fuzz grammar across all six ops */
            int len = (int)(xr() % 80);
            for (int j = 0; j < len; j++) {
                uint32_t r = xr() % 12;
                buf[j] = r < 3 ? (char)('0' + xr() % 10)
                       : r < 5 ? (char)('a' + xr() % 26)
                       : r < 6 ? ',' : r < 7 ? '-' : r < 8 ? '='
                       : r < 9 ? '"' : r < 10 ? " \t"[xr() % 2]
                       : r < 11 ? "KMGTPE"[xr() % 6] : 'x';
            }
            buf[len] = 0;
            char *p = buf;
            for (int k = 0; k < 6; k++) {
                int v = -777;
                int r = get_option(&p, &v);
                mix((uint32_t)r); mix((uint32_t)v);
                if (r <= 1) break;
            }
            memset(ints, 0xAA, sizeof(ints));
            char buf2[128]; strcpy(buf2, buf);
            char *end = get_options(buf2, 16, ints);
            mix((uint32_t)(end - buf2)); mix((uint32_t)ints[0]);
            for (int j = 1; j <= ints[0] && j < 16; j++) mix((uint32_t)ints[j]);
            char *rp = NULL;
            unsigned long long mv = memparse(buf, &rp);
            mix(mv); mix((uint32_t)(rp - buf));
            char buf3[128]; strcpy(buf3, buf);
            char *param = NULL, *val = NULL;
            char *rest = next_arg(buf3, &param, &val);
            mix((uint32_t)(rest - buf3));
            if (param) for (const char *q = param; *q; q++) mix((uint8_t)*q);
            if (val) for (const char *q = val; *q; q++) mix((uint8_t)*q);
            break; }
        }
    }
    return (int64_t)D;
}
