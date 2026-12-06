#include <stdint.h>
#include "glob_core.c"
static uint64_t D;
static void mix(uint64_t v){ D ^= v + 0x9e3779b97f4a7c15ULL + (D<<6) + (D>>2); }
static uint32_t R;
static uint32_t xr(void){ R ^= R<<13; R ^= R>>17; R ^= R<<5; return R; }

static char pat[128], str[256];

static void fill(char *b, int max, int nz){  /* writes prefix+NUL only; rest stays zeroed */
    int n = 1 + xr() % (max - 1);
    for (int i = 0; i < n; i++) {
        unsigned v = xr() % 256;
        while (nz && v == 0) v = xr() % 256;
        b[i] = (char)v;
    }
    b[n] = 0;
}

/* sel: 0=directed pattern zoo, 1=class-heavy fuzz, 2=worst-case quadratic,
   3=match_len bounds; n=iterations; seed=prng; spare=unused */
int64_t wrap_glob(int64_t sel, int64_t n, int64_t seed, int64_t spare) {
    D = 0xcbf29ce484222325ULL; R = (uint32_t)seed | 1; mix((uint64_t)seed);
    int ncase = (int)(n < 0 ? -(n % 16) : n % 16);
    mix(sel); mix(ncase);
    for (int i = 0; i < ncase; i++) {
        switch (sel) {
        case 0: {
            static const char *pats[] = {
                "", "*", "?", "a", "abc", "*a*", "a*b", "*abc", "abc*",
                "a?c", "??", "[abc]", "[!abc]", "[a-z]", "[!a-z]", "[]]",
                "[!]", "[-a]", "[a-]", "*[ab]*", "a*b*c*", "*.*", "\\*",
                "\\\\", "?\\?", "[a-c-e]", "*[!x]*", "**", "*?*", "\\[",
                "[[]", "*\\", "[]a]", "[z-a]"
            };
            static const char *strs[] = {
                "", "a", "abc", "x", "aaaaa", "aaaab", "abcabc", "a.c",
                "]", "-", "ab", "xyz", "*.c", "a*b*c", "[", "\\", "z",
                "aaaaaaaaaa", "aaaaaaaaaab", "abcX", "ABC"
            };
            for (unsigned p = 0; p < sizeof(pats)/sizeof(pats[0]); p++)
                for (unsigned s = 0; s < sizeof(strs)/sizeof(strs[0]); s++)
                    mix(glob_match(pats[p], strs[s]));
            break; }
        case 1: {
            for (int k = 0; k < 40; k++) {
                fill(pat, 64, 1); fill(str, 128, 1);
                /* bias toward metacharacters */
                for (int j = 0; pat[j]; j++)
                    if (xr() % 3 == 0)
                        pat[j] = "*?[]\\!"[xr() % 6];
                mix(glob_match(pat, str));
            }
            break; }
        case 2: { /* quadratic worst case: "*aaaaa" vs a^k */
            for (int k = 0; k <= 40; k++) {
                str[0] = '*'; str[1] = 0;
                pat[0] = '*';
                for (int j = 0; j < k; j++) pat[1 + j] = 'a';
                pat[k + 1] = 0;
                for (int j = 0; j < k; j++) str[2 + j] = 'a';
                str[2 + k] = 0;
                mix(glob_match(str, pat + 1));
                mix(glob_match(pat, str));
            }
            break; }
        default: { /* match_len: embedded NULs and bounds */
            for (int k = 0; k < 30; k++) {
                fill(str, 128, 0);
                fill(pat, 64, 1);
                unsigned len = xr() % 40;
                mix(glob_match_len(pat, str, len));
                mix(glob_match(pat, str));
            }
            break; }
        }
    }
    return (int64_t)D;
}
