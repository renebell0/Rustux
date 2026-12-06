/* Behavior selftest: sortedness, count preservation, prev-link integrity,
 * and STABILITY — equal keys must retain input order (the merge-takes-'a'
 * rule is list_sort's documented contract). */
#include <stdio.h>
#include "listsort_core.c"

static int fails = 0;
#define CHECK(cond, msg) do { if (!(cond)) { printf("FAIL: %s\n", msg); fails++; } } while (0)

static int cmp_keys(uint32_t a, uint32_t b) {
    return a < b ? -1 : a > b ? 1 : 0;
}

static void build(int nel, uint32_t *keys) {
    ls_reset();
    int prev = LSENT;
    for (int i = 0; i < nel; i++) {
        LN[i].key = keys[i];
        LN[i].inuse = 1;
        LN[prev].next = i;
        LN[i].prev = prev;
        prev = i;
    }
    LN[prev].next = LSENT;
    LN[LSENT].prev = prev;
}

static uint64_t rs = 99991;
static uint32_t xr(void) { rs ^= rs<<13; rs^=rs>>7; rs^=rs<<17; return (uint32_t)(rs>>11); }

int main(void) {
    /* group 1: sortedness + count + prev integrity, all sizes, all patterns */
    for (int n = 0; n <= 63; n++) {
        for (int pat = 0; pat < 4; pat++) {
            uint32_t keys[64];
            for (int i = 0; i < n; i++) {
                switch (pat) {
                case 0: keys[i] = i; break;
                case 1: keys[i] = n - i; break;
                case 2: keys[i] = xr() % (n + 2); break;
                default: keys[i] = xr() % 4; break;
                }
            }
            build(n, keys);
            list_sort_core(cmp_keys);
            uint32_t last = 0;
            int c = LN[LSENT].next, cnt = 0, ok = 1;
            while (c != LSENT) {
                if (cnt && LN[c].key < last) ok = 0;
                if (LN[LN[c].next].prev != c) { printf("FAIL: prevlink n%d\n", n); fails++; }
                last = LN[c].key;
                c = LN[c].next;
                cnt++;
            }
            if (!ok) { printf("FAIL: sortedness n%d pat%d\n", n, pat); fails++; }
            if (cnt != n) { printf("FAIL: count n%d pat%d got%d\n", n, pat, cnt); fails++; }
        }
    }

    /* group 2: STABILITY — equal keys must appear in original input order.
     * keys with many duplicates; track original indices via slot order. */
    {
        uint32_t keys[32];
        for (int i = 0; i < 32; i++) keys[i] = xr() % 5; /* heavy dups */
        build(32, keys);
        list_sort_core(cmp_keys);
        /* collect slots per key in output order; for each key the slots must
         * be ascending (input order == ascending slot indices by construction) */
        int per_key_count[5] = {0};
        int seen[5][32];
        int c = LN[LSENT].next;
        while (c != LSENT) {
            int k = LN[c].key;
            seen[k][per_key_count[k]++] = c;
            c = LN[c].next;
        }
        for (int k = 0; k < 5; k++)
            for (int j = 1; j < per_key_count[k]; j++)
                if (seen[k][j] < seen[k][j-1]) {
                    printf("FAIL: unstable key%d positions %d@%d\n", k, seen[k][j], j);
                    fails++;
                }
    }

    /* group 3: stability across power-of-two sizes specifically (deep merge trees) */
    for (int n = 2; n <= 32; n *= 2) {
        uint32_t keys[32];
        for (int i = 0; i < n; i++) keys[i] = 7; /* ALL equal — strictest stability test */
        build(n, keys);
        list_sort_core(cmp_keys);
        int c = LN[LSENT].next, expect = 0, ok = 1;
        while (c != LSENT) {
            if (c != expect) ok = 0;
            expect++;
            c = LN[c].next;
        }
        CHECK(ok, "all-equal input order fully preserved");
        if (!ok) printf("  (n=%d)\n", n);
    }

    /* group 4: degenerate inputs */
    {
        build(0, NULL);
        list_sort_core(cmp_keys);
        CHECK(LN[LSENT].next == LSENT, "empty stays empty");
        uint32_t k1 = 42;
        build(1, &k1);
        list_sort_core(cmp_keys);
        CHECK(LN[LSENT].next == 0 && LN[0].next == LSENT && LN[0].prev == LSENT, "single intact");
    }

    /* group 5: backward iteration consistency — prev chain walks reverse of forward */
    {
        uint32_t keys[20];
        for (int i = 0; i < 20; i++) keys[i] = xr() % 30;
        build(20, keys);
        list_sort_core(cmp_keys);
        /* collect forward order */
        int fwd[20], nf = 0;
        int c = LN[LSENT].next;
        while (c != LSENT && nf < 20) { fwd[nf++] = c; c = LN[c].next; }
        /* walk backward from tail */
        int t = LN[LSENT].prev, idx = nf - 1, ok = 1;
        while (t != LSENT && idx >= 0) {
            if (t != fwd[idx]) ok = 0;
            idx--;
            t = LN[t].prev;
        }
        CHECK(ok && idx == -1, "backward walk reverses forward walk");
    }

    if (fails == 0) {
        printf("selftest: PASS\n");
        return 0;
    }
    printf("selftest: %d FAILURES\n", fails);
    return 1;
}
