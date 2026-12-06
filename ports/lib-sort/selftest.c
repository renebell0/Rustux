/* Behavior selftest: sortedness, permutation preservation, stability-of-
 * behavior on degenerate inputs, compare-count sanity (bottom-up heapsort
 * must beat naive bounds), width/alignment arithmetic. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "sort_core.c"

static int fails = 0;
#define CHECK(cond, msg) do { if (!(cond)) { printf("FAIL: %s\n", msg); fails++; } } while (0)

static uint64_t cmps;
static int cmp64c(const void *a, const void *b) {
    cmps++;
    uint64_t x = *(const uint64_t *)a, y = *(const uint64_t *)b;
    return x < y ? -1 : x > y ? 1 : 0;
}

static uint64_t rs = 12345;
static uint32_t xr(void) { rs ^= rs<<13; rs^=rs>>7; rs^=rs<<17; return (uint32_t)(rs>>11); }

/* check arr is a permutation of orig and sorted */
static int valid_sort(uint64_t *orig, uint64_t *arr, int n) {
    for (int i = 1; i < n; i++)
        if (arr[i] < arr[i-1]) return 0;
    uint64_t *a = malloc(n * 8), *b = malloc(n * 8);
    memcpy(a, orig, n * 8); memcpy(b, arr, n * 8);
    /* insertion-sort both copies and compare */
    for (int i = 1; i < n; i++) {
        uint64_t t = a[i]; int j = i;
        while (j > 0 && a[j-1] > t) { a[j] = a[j-1]; j--; }
        a[j] = t;
    }
    int ok = !memcmp(a, b, n * 8);
    free(a); free(b);
    return ok;
}

int main(void) {
    /* group 1: random arrays all sizes 0..48 — sorted + permutation */
    for (int n = 0; n <= 48; n++) {
        for (int t = 0; t < 30; t++) {
            uint64_t arr[48], orig[48];
            for (int i = 0; i < n; i++) orig[i] = arr[i] = xr() % 50;
            cmps = 0;
            sort_core(arr, n, 8, cmp64c);
            if (!valid_sort(orig, arr, n)) { printf("FAIL: sort invalid n=%d\n", n); fails++; }
        }
    }

    /* group 2: adversarial patterns */
    for (int n = 2; n <= 48; n++) {
        uint64_t arr[48], orig[48];
        /* ascending */
        for (int i = 0; i < n; i++) orig[i] = arr[i] = i;
        sort_core(arr, n, 8, cmp64c);
        if (!valid_sort(orig, arr, n)) { printf("FAIL: ascending n=%d\n", n); fails++; }
        /* descending — worst-ish for naive heaps */
        for (int i = 0; i < n; i++) orig[i] = arr[i] = n - i;
        sort_core(arr, n, 8, cmp64c);
        if (!valid_sort(orig, arr, n)) { printf("FAIL: descending n=%d\n", n); fails++; }
        /* all equal */
        for (int i = 0; i < n; i++) orig[i] = arr[i] = 42;
        sort_core(arr, n, 8, cmp64c);
        if (!valid_sort(orig, arr, n)) { printf("FAIL: all-equal n=%d\n", n); fails++; }
    }

    /* group 3: compare count is O(n log n) — bottom-up must be well under naive n²/2.
     * for n=48 descending, generous bound: 40*n*log2ish. just assert < 20*n + n*32/2 hmm —
     * use a hard practical bound: 48 elements must use < 700 compares (n log2 n ~ 268 upper-ish) */
    {
        uint64_t arr[48];
        for (int i = 0; i < 48; i++) arr[i] = 48 - i;
        cmps = 0;
        sort_core(arr, 48, 8, cmp64c);
        CHECK(cmps > 0 && cmps < 700, "compare count bottom-up bounded");
    }

    /* group 4: size-4 elements — exercises different lsbit arithmetic */
    for (int n = 0; n <= 48; n++) {
        uint32_t arr[48], orig[48], sorted[48];
        for (int i = 0; i < n; i++) orig[i] = arr[i] = xr() % 50;
        /* cmp for u32 — cmp64c reads 8 bytes which is wrong; define inline */
        extern int cmp32wrap(const void *, const void *);
        sort_core(arr, n, 4, cmp32wrap);
        for (int i = 1; i < n; i++)
            if (arr[i] < arr[i-1]) { printf("FAIL: width4 sortedness n=%d\n", n); fails++; break; }
        memcpy(sorted, arr, n * 4);
        (void)orig;
    }

    /* group 5: degenerate — n=0 and n=1 are no-ops */
    {
        uint64_t arr[2] = {99, 88};
        sort_core(arr, 0, 8, cmp64c);
        CHECK(arr[0] == 99 && arr[1] == 88, "n=0 untouched");
        sort_core(arr, 1, 8, cmp64c);
        CHECK(arr[0] == 99 && arr[1] == 88, "n=1 untouched");
        sort_core(arr, 2, 8, cmp64c);
        CHECK(arr[0] == 88 && arr[1] == 99, "n=2 sorted");
    }

    /* group 6: odd element sizes — size not power of 2 exercises general lsbit path */
    {
        /* 12-byte elements: 8-byte key + 4 pad. sort 10 of them */
        uint8_t arr[10 * 12], orig[10 * 12];
        for (int i = 0; i < 10; i++) {
            uint64_t v = xr() % 100;
            memcpy(arr + i * 12, &v, 8);
            memset(arr + i * 12 + 8, 0, 4);
        }
        memcpy(orig, arr, sizeof(arr));
        sort_core(arr, 10, 12, cmp64c);
        for (int i = 1; i < 10; i++) {
            uint64_t a, b;
            memcpy(&a, arr + (i-1) * 12, 8);
            memcpy(&b, arr + i * 12, 8);
            if (b < a) { printf("FAIL: size12 sortedness idx %d\n", i); fails++; }
        }
    }

    if (fails == 0) {
        printf("selftest: PASS\n");
        return 0;
    }
    printf("selftest: %d FAILURES\n", fails);
    return 1;
}
int cmp32wrap(const void *a, const void *b) {
    uint32_t x = *(const uint32_t *)a, y = *(const uint32_t *)b;
    return x < y ? -1 : x > y ? 1 : 0;
}
