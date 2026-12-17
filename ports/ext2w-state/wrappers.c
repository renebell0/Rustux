/* Digest harness: PRNG op sequences over the state machine
 * plus bounce writes, folded into an FNV digest. */
#include <stdint.h>
#include <string.h>
#include "ext2w_state.h"

static uint64_t xs, fnv;
static uint64_t xnext(void) {
    xs ^= xs << 13; xs ^= xs >> 7; xs ^= xs << 17;
    return xs;
}
static void fold(uint64_t v) {
    int i;
    for (i = 0; i < 8; i++) {
        fnv ^= (uint8_t)(v >> (i * 8));
        fnv *= 1099511628211ULL;
    }
}
uint64_t wrap_ext2w_seq(int64_t seed, int64_t nops_i, int64_t seed2) {
    uint64_t nops = (uint64_t)(nops_i < 0 ? -nops_i : nops_i) % 400 + 1;
    uint64_t i;
    ext2w_state st;
    uint8_t disk[2048];
    xs = (uint64_t)seed * 0x9e3779b97f4a7c15ULL
       ^ (uint64_t)seed2 * 0xbf58476d1ce4e5b9ULL ^ 0x2545f4914f6cdd1dULL;
    if (xs == 0) xs = 1;
    fnv = 1469598103934665603ULL;
    memset(&st, 0, sizeof st);
    st.s_state = 1;
    memset(disk, 0xA5, sizeof disk);
    for (i = 0; i < nops; i++) {
        uint64_t op = xnext() % 6;
        int r = -1;
        if (op == 0) r = ext2w_open(&st);
        else if (op == 1) { ext2w_mutate(&st); r = st.fs_dirty; }
        else if (op == 2) { int w = (int)(xnext() & 1); int f = (int)(xnext() & 1); r = ext2w_sync(&st, w, f); }
        else if (op == 3) r = ext2w_close(&st, (int)(xnext() & 1));
        else if (op == 4) {
            /* e2fsck by hand: only when unmounted */
            if (!st.mounted) st.s_state = 1;
            r = st.s_state;
        } else {
            uint8_t buf[700];
            uint64_t off = xnext() % 2200;
            uint64_t len = xnext() % 700;
            uint64_t j;
            for (j = 0; j < len; j++) buf[j] = (uint8_t)xnext();
            r = ext2w_bounce(disk, off, buf, len, (int)(xnext() % 8 == 0));
            for (j = 0; j < 2048; j += 97) fold(disk[j]);
        }
        fold((uint64_t)(r + 2));
        fold(st.s_state);
        fold((uint64_t)st.mounted);
        fold((uint64_t)st.fs_dirty);
        fold(st.flushes);
    }
    return fnv;
}
