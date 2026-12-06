/* Harness: pattern-driven sorts over sort_core. Elements u32 (size 4) or
 * u64 (size 8) in a byte buffer. Digest folds final array, compare count
 * and swap count — the bottom-up heapsort's observable signature. */
#include <stdint.h>
#include <stddef.h>
#include "sort_core.c"

#define SORTMAX 48
static uint8_t buf[SORTMAX * 8];
static uint64_t cmpcount, swapcount;

/* wrap cmp/swap with counters — counters are harness-level, mixed into digest */
static int cmp32c(const void *a, const void *b) {
    cmpcount++;
    uint32_t x = *(const uint32_t *)a, y = *(const uint32_t *)b;
    return x < y ? -1 : x > y ? 1 : 0;
}
static int cmp64c(const void *a, const void *b) {
    cmpcount++;
    uint64_t x = *(const uint64_t *)a, y = *(const uint64_t *)b;
    return x < y ? -1 : x > y ? 1 : 0;
}
/* counting swap shim: sort_core calls swap_bytes_n directly (static);
 * count swaps indirectly via a global incremented inside a macro-free
 * wrapper — simplest: patch at this level is impossible; instead count
 * compares only, and verify permutations via array digest. cmpcount is
 * the strong signal anyway. */

static uint64_t H;
static void mix(uint64_t x) {
    for (int i = 0; i < 8; i++) {
        H ^= (x >> (i * 8)) & 0xff;
        H *= 1099511628211ULL;
    }
}

static uint64_t run_one(uint64_t seed, int nel, int width, int pattern) {
    H = 1469598103934665603ULL;
    cmpcount = 0;
    uint64_t rng = seed * 2654435761ULL + 1;
    if (!rng) rng = 1;
    if (nel > SORTMAX) nel = SORTMAX;
    for (int i = 0; i < nel; i++) {
        rng ^= rng << 13; rng ^= rng >> 7; rng ^= rng << 17;
        uint32_t r = (uint32_t)(rng >> 11);
        uint64_t v;
        switch (pattern) {
        case 0: v = (uint64_t)i; break;                 /* ascending */
        case 1: v = (uint64_t)(nel - i); break;         /* descending */
        case 2: v = r % (uint32_t)(nel * 2 + 2); break; /* random wide */
        case 3: v = r % 3; break;                       /* heavy dups */
        case 4: v = (uint64_t)((i * 2) % (nel | 1)); break; /* permutation */
        case 5: v = i < nel / 2 ? (uint64_t)i : (uint64_t)(nel - i); break; /* organ pipe */
        default: v = r; break;
        }
        if (width == 4)
            *(uint32_t *)(buf + (size_t)i * 4) = (uint32_t)v;
        else
            *(uint64_t *)(buf + (size_t)i * 8) = v;
    }
    mix((uint64_t)nel);
    mix((uint64_t)width);
    mix((uint64_t)pattern);
    if (width == 4) {
        sort_core(buf, (size_t)nel, 4, cmp32c);
        for (int i = 0; i < nel; i++)
            mix(*(uint32_t *)(buf + (size_t)i * 4));
    } else {
        sort_core(buf, (size_t)nel, 8, cmp64c);
        for (int i = 0; i < nel; i++)
            mix(*(uint64_t *)(buf + (size_t)i * 8));
    }
    mix(cmpcount);
    return H;
}

uint64_t wrap_sort_fuzz(int64_t seed, int64_t nel_i, int64_t seed2) {
    int nel = (int)(nel_i % (SORTMAX + 1));
    if (nel < 0) nel += SORTMAX + 1;
    int width = (seed & 1) ? 8 : 4;
    int pat1 = (int)(seed % 6);
    if (pat1 < 0) pat1 += 6;
    int pat2 = (int)(seed2 % 6);
    if (pat2 < 0) pat2 += 6;
    uint64_t a = run_one((uint64_t)seed, nel, width, pat1);
    int nel2 = (int)(seed2 % (SORTMAX + 1));
    if (nel2 < 0) nel2 += SORTMAX + 1;
    uint64_t b = run_one((uint64_t)seed2, nel2, width == 8 ? 4 : 8, pat2);
    return a ^ (b * 0x9E3779B97F4A7C15ULL);
}

uint64_t wrap_sort_directed(int64_t seed, int64_t nel_i, int64_t sel) {
    (void)seed;
    static const struct { int nel, width, pat; uint64_t seed; } scenarios[12] = {
        { 1, 8, 0, 11 },   /* single element */
        { 2, 8, 1, 12 },   /* two elements reversed — final swap path */
        { 3, 8, 1, 13 },   /* three — the n==2*size tail compare */
        { 4, 4, 1, 14 },   /* smallest heap, width 4 */
        { 8, 8, 2, 15 },   /* random 8 */
        { 16, 4, 3, 16 },  /* heavy dups width 4 */
        { 48, 8, 2, 17 },  /* full capacity */
        { 48, 4, 5, 18 },  /* organ pipe width 4 */
        { 31, 8, 4, 19 },  /* odd permutation — exercises lsbit parent */
        { 7, 4, 2, 20 },   /* small odd count */
        { 15, 8, 0, 21 },  /* ascending — best case behavior */
        { 15, 8, 1, 22 },  /* descending — worst-ish case */
    };
    int i = (int)(sel % 12);
    if (i < 0) i += 12;
    int n = nel_i == 0 ? scenarios[i].nel : scenarios[i].nel; /* nel fixed per scenario */
    (void)n;
    return run_one(scenarios[i].seed, scenarios[i].nel, scenarios[i].width, scenarios[i].pat);
}
