/* Standalone C selftest for the writeback policy reference:
 * hand-written boundary assertions (no PRNG). Exit 0 = all pass. */
#include <stdio.h>
#include <stdint.h>
#include "writeback.c"

static int fails = 0;
#define CHECK(c) do { \
    if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); fails++; } \
} while (0)

int main(void)
{
    wb_cfg cfg = { 4, 7, 500 };
    wb_state st = { 0, 0, -1, 0, 0, 0 };
    wb_file f = { 0, 0, 0 };
    uint64_t s, l;

    /* Clean state needs nothing. */
    CHECK(!wb_background_needed(&cfg, &st, 0));
    CHECK(!wb_throttle_needed(&cfg, &st));
    CHECK(!wb_sync_needed(&st));
    CHECK(!wb_due(&cfg, &st, 0));

    /* 1 block at tick 100: sync needed, oldest stamped, no bg. */
    wb_mark(&st, 4096, 1, 100);
    CHECK(st.oldest_tick == 100);
    CHECK(wb_sync_needed(&st));
    CHECK(!wb_background_needed(&cfg, &st, 100));
    CHECK(!wb_throttle_needed(&cfg, &st));

    /* Expiry boundary: 499 no, 500 yes (expire 500). */
    CHECK(!wb_background_needed(&cfg, &st, 599));
    CHECK(wb_background_needed(&cfg, &st, 600));

    /* Threshold edges: 4 blocks backgrounds, 7 throttles. */
    wb_mark(&st, 3 * 4096, 3, 200);
    CHECK(wb_background_needed(&cfg, &st, 200));
    CHECK(!wb_throttle_needed(&cfg, &st));
    wb_mark(&st, 3 * 4096, 3, 200);
    CHECK(wb_throttle_needed(&cfg, &st));
    CHECK(wb_due(&cfg, &st, 200));

    /* Partial flush keeps oldest; full flush clears it. */
    wb_flushed(&st, 4096, 1, 300);
    CHECK(st.oldest_tick == 100);
    CHECK(st.flushes == 1);
    wb_flushed(&st, 6 * 4096, 6, 300);
    CHECK(st.dirty_blocks == 0 && st.dirty_bytes == 0);
    CHECK(st.oldest_tick == -1);
    CHECK(!wb_sync_needed(&st));
    CHECK(st.flushed_total == 7 * 4096);

    /* Over-flush saturates, never wraps to dirty. */
    wb_flushed(&st, 999999, 999, 400);
    CHECK(st.dirty_blocks == 0 && st.dirty_bytes == 0);

    /* Saturating mark: UINT64_MAX stays UINT64_MAX. */
    wb_mark(&st, UINT64_MAX, UINT64_MAX, 500);
    CHECK(st.dirty_bytes == UINT64_MAX);
    wb_mark(&st, 1, 1, 500);
    CHECK(st.dirty_bytes == UINT64_MAX);
    wb_flushed(&st, UINT64_MAX, UINT64_MAX, 600);
    CHECK(st.dirty_bytes == 0 && st.oldest_tick == -1);

    /* Per-file: fresh needs nothing. */
    CHECK(!wb_fsync_needs_flush(&f));
    CHECK(!wb_fdatasync_needs_flush(&f));
    /* Data write without size change: both need flush. */
    wb_file_mark_data(&f, 0);
    CHECK(wb_fsync_needs_flush(&f));
    CHECK(wb_fdatasync_needs_flush(&f));
    /* fdatasync clears data+size but keeps metadata. */
    wb_after_fdatasync(&f);
    CHECK(wb_fsync_needs_flush(&f));
    CHECK(!wb_fdatasync_needs_flush(&f));
    /* fsync clears everything. */
    wb_after_fsync(&f);
    CHECK(!wb_fsync_needs_flush(&f));
    /* Metadata-only: fsync yes, fdatasync no. */
    wb_file_mark_meta(&f);
    CHECK(wb_fsync_needs_flush(&f));
    CHECK(!wb_fdatasync_needs_flush(&f));
    wb_after_fdatasync(&f);
    CHECK(wb_fsync_needs_flush(&f)); /* meta survives fdatasync */
    wb_after_fsync(&f);
    CHECK(!wb_fsync_needs_flush(&f));
    /* Size change: fdatasync must flush (size is needed to read). */
    wb_file_mark_data(&f, 1);
    CHECK(wb_fdatasync_needs_flush(&f));
    wb_after_fdatasync(&f);
    CHECK(wb_fsync_needs_flush(&f)); /* mtime still pending */

    /* sync_file_range validation matrix. */
    CHECK(wb_sfr_validate(0, 0, 0, &s, &l) == 0 && s == 0 && l == UINT64_MAX);
    CHECK(wb_sfr_validate(0, 100, 7, &s, &l) == 0 && s == 0 && l == 100);
    CHECK(wb_sfr_validate(4096, 4096, 1, &s, &l) == 0 && s == 4096 && l == 4096);
    CHECK(wb_sfr_validate(0, 100, 8, &s, &l) == WB_EINVAL);
    CHECK(wb_sfr_validate(0, 100, 0x10, &s, &l) == WB_EINVAL);
    CHECK(wb_sfr_validate(-1, 0, 0, &s, &l) == WB_EINVAL);
    CHECK(wb_sfr_validate(0, -1, 0, &s, &l) == WB_EINVAL);
    CHECK(wb_sfr_validate(-4096, -4096, 0, &s, &l) == WB_EINVAL);
    CHECK(wb_sfr_validate(9223372036854775807LL, 9223372036854775807LL, 0, &s, &l) == 0 &&
          s == 9223372036854775807ULL && l == 9223372036854775807ULL);

    if (fails == 0)
        printf("writeback selftest: PASS\n");
    else
        printf("writeback selftest: %d FAILURES\n", fails);
    return fails != 0;
}
