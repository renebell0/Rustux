/* Distilled extraction: lib/sort.c bottom-up heapsort with two-element
 * extraction. Byte-scaled offset arithmetic preserved exactly (the lsbit
 * parent bit-trick is semantic); swap/cmp on u32/u64 slots in a byte buffer.
 * cond_resched/may_schedule stripped (environmental). */
#ifndef SORT_CORE_C
#define SORT_CORE_C
#include <stdint.h>
#include <stddef.h>

/* upstream parent() — byte offset arithmetic, verbatim */
static size_t rb_parent_off(size_t i, unsigned int lsbit, size_t size) {
    i -= size;
    i -= size & -(ptrdiff_t)(i & lsbit);
    return i / 2;
}

/* byte-buffer swap: the distilled model uses element-wise swaps of `size`
 * bytes — upstream's swap_words/bytes variants are memory-move machinery,
 * behaviorally identical for distinct slots. */
static void swap_bytes_n(uint8_t *a, uint8_t *b, size_t n) {
    for (size_t i = 0; i < n; i++) {
        uint8_t t = a[i];
        a[i] = b[i];
        b[i] = t;
    }
}

typedef int (*sort_cmp_t)(const void *a, const void *b);

static int do_cmp(const void *a, const void *b, sort_cmp_t cmp) {
    return cmp(a, b);
}

/* verbatim shape: __sort_r (cmp direct, no swap-func selection —
 * the harness always uses byte swaps; swap-variant selection is
 * alignment-dependent memory machinery, environmental). */
static void sort_core(void *base, size_t num, size_t size, sort_cmp_t cmp) {
    uint8_t *b8 = (uint8_t *)base;
    size_t n = num * size, a = (num / 2) * size;
    const unsigned int lsbit = size & (0U - size);
    size_t shift = 0;

    if (!a) /* num < 2 || size == 0 */
        return;

    for (;;) {
        size_t b, c, d;

        if (a)                      /* Building heap: sift down a */
            a -= size << shift;
        else if (n > 3 * size) {    /* Sorting: extract two largest */
            n -= size;
            swap_bytes_n(b8, b8 + n, size);
            shift = do_cmp(b8 + size, b8 + 2 * size, cmp) <= 0;
            a = size << shift;
            n -= size;
            swap_bytes_n(b8 + a, b8 + n, size);
        } else {                    /* Sort complete */
            break;
        }

        /* sift element at "a" down — bottom-up variant */
        for (b = a; (c = 2 * b + size), (d = c + size) < n;)
            b = do_cmp(b8 + c, b8 + d, cmp) > 0 ? c : d;
        if (d == n)                 /* special case last leaf, no sibling */
            b = c;

        /* backtrack from "b" to the correct location for "a" */
        while (b != a && do_cmp(b8 + a, b8 + b, cmp) >= 0)
            b = rb_parent_off(b, lsbit, size);
        c = b;                      /* where "a" belongs */
        while (b != a) {            /* shift it into place */
            b = rb_parent_off(b, lsbit, size);
            swap_bytes_n(b8 + b, b8 + c, size);
        }
    }

    n -= size;
    swap_bytes_n(b8, b8 + n, size);
    if (n == size * 2 && do_cmp(b8, b8 + size, cmp) > 0)
        swap_bytes_n(b8, b8 + size, size);
}
#endif
