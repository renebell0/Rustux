/* Harness: build lists from patterns, sort, digest final order+keys+links.
 * Stability is observable: equal keys keep input order — node indices in
 * the digest capture it. */
#include <stdint.h>
#include <stddef.h>
#include "listsort_core.c"

static uint64_t cmpcount;
static int cmp_keys(uint32_t a, uint32_t b) {
    cmpcount++;
    return a < b ? -1 : a > b ? 1 : 0;
}

static uint64_t H;
static void mix(uint64_t x) {
    for (int i = 0; i < 8; i++) {
        H ^= (x >> (i * 8)) & 0xff;
        H *= 1099511628211ULL;
    }
}

/* build a circular doubly-linked list in the sentinel from slots 0..nel-1
 * with keys per pattern */
static void build_list(uint64_t seed, int nel, int pattern) {
    ls_reset();
    cmpcount = 0;
    uint64_t rng = seed * 2654435761ULL + 1;
    if (!rng) rng = 1;
    int prev = LSENT;
    for (int i = 0; i < nel; i++) {
        rng ^= rng << 13; rng ^= rng >> 7; rng ^= rng << 17;
        uint32_t r = (uint32_t)(rng >> 11);
        uint32_t v;
        switch (pattern) {
        case 0: v = (uint32_t)i; break;
        case 1: v = (uint32_t)(nel - i); break;
        case 2: v = r % (uint32_t)(nel * 2 + 2); break;
        case 3: v = r % 3; break;
        case 4: v = (uint32_t)((i * 2) % (uint32_t)(nel | 1)); break;
        case 5: v = i < nel / 2 ? (uint32_t)i : (uint32_t)(nel - i); break;
        default: v = r; break;
        }
        LN[i].key = v;
        LN[i].inuse = 1;
        LN[prev].next = i;
        LN[i].prev = prev;
        prev = i;
    }
    LN[prev].next = LSENT;
    LN[LSENT].prev = prev;
}

static uint64_t run_one(uint64_t seed, int nel, int pattern) {
    H = 1469598103934665603ULL;
    if (nel > LMAXN - 1) nel = LMAXN - 1;
    build_list(seed, nel, pattern);
    mix((uint64_t)nel);
    mix((uint64_t)pattern);
    list_sort_core(cmp_keys);
    /* walk forward from sentinel: mix (slot,key) pairs in order */
    int c = LN[LSENT].next;
    int steps = 0;
    while (c != LSENT && steps < LMAXN) {
        mix((uint64_t)c);
        mix(LN[c].key);
        /* verify prev-link consistency — folded in as observable */
        mix((uint64_t)(LN[LN[c].next].prev == c ? 1 : 0));
        c = LN[c].next;
        steps++;
    }
    mix(0xFE);
    mix(cmpcount);
    return H;
}

uint64_t wrap_listsort_fuzz(int64_t seed, int64_t nel_i, int64_t seed2) {
    int nel = (int)(nel_i % LMAXN);
    if (nel < 0) nel += LMAXN;
    int pat1 = (int)(seed % 6);
    if (pat1 < 0) pat1 += 6;
    int pat2 = (int)(seed2 % 6);
    if (pat2 < 0) pat2 += 6;
    uint64_t a = run_one((uint64_t)seed, nel, pat1);
    int nel2 = (int)(seed2 % LMAXN);
    if (nel2 < 0) nel2 += LMAXN;
    uint64_t b = run_one((uint64_t)seed2, nel2, pat2);
    return a ^ (b * 0x9E3779B97F4A7C15ULL);
}

uint64_t wrap_listsort_directed(int64_t seed, int64_t nel_i, int64_t sel) {
    (void)seed; (void)nel_i;
    static const struct { int nel, pat; uint64_t seed; } scenarios[12] = {
        { 0, 0, 31 },   /* empty */
        { 1, 0, 32 },   /* single */
        { 2, 1, 33 },   /* two reversed — final merge_min */
        { 4, 2, 34 },   /* power-of-two size — deep pending merges */
        { 8, 2, 35 },   /* larger power of two */
        { 16, 2, 36 },
        { 3, 2, 37 },   /* odd sizes — uneven final merge */
        { 7, 3, 38 },   /* heavy dups — stability exercise */
        { 15, 3, 39 },
        { 32, 2, 40 },  /* full-ish */
        { 63, 2, 41 },  /* max capacity (LMAXN-1) */
        { 13, 5, 42 },  /* organ pipe */
    };
    int i = (int)(sel % 12);
    if (i < 0) i += 12;
    return run_one(scenarios[i].seed, scenarios[i].nel, scenarios[i].pat);
}
