/* Digest harness for the writeback port: a deterministic
 * PRNG-driven op sequence over the C reference in writeback.c.
 * The Rust port (rust/wrappers-rs/src/lib.rs + port.rs) replays
 * the identical sequence; `rust-anything diff` compares digests.
 * Op tables deliberately include every boundary: threshold edges
 * (bg 4 / max 7 blocks), expiry edges (499/500/501 ticks),
 * saturating extremes (UINT64_MAX), negative sfr args, and all
 * flag subsets incl. invalid ones. */
#include <stdint.h>
#include <stddef.h>
#include "writeback.c"

static uint64_t xs;
static uint64_t fnv;

static uint64_t xnext(void)
{
    xs ^= xs << 13;
    xs ^= xs >> 7;
    xs ^= xs << 17;
    return xs;
}

static void fold(uint64_t v)
{
    int i;
    for (i = 0; i < 8; i++) {
        fnv ^= (v >> (i * 8)) & 0xff;
        fnv *= 1099511628211ULL;
    }
}

static const wb_cfg kCfgs[3] = {
    { 4, 7, 500 }, /* default: bg 4 blocks, throttle 7, expire 5 s */
    { 2, 4, 100 }, /* tight: small cache, fast expiry */
    { 0, 1, 0 },   /* degenerate: any dirt backgrounds at once */
};

static const uint64_t kBytes[] = {
    0, 1, 512, 1024, 4096, 8192, 65536,
    0x4000000000000000ULL, UINT64_MAX
};
static const uint64_t kBlocks[] = { 0, 1, 2, 3, 4, 6, 7, 8, 100 };
static const uint64_t kDeltas[] = { 0, 1, 10, 100, 499, 500, 501, 1000, 5000 };
static const int64_t kOffs[] = {
    0, 1, 4096, -1, -4096,
    9223372036854775807LL, 9223372036854775806LL
};
static const int64_t kLens[] = {
    0, 1, 4096, -1, -4096,
    9223372036854775807LL, 9223372036854775806LL
};
static const uint32_t kFlags[] = { 0, 1, 2, 3, 4, 5, 6, 7, 8, 0x10, 0xffffffffU };

#define NFILES 4

static void dump_state(const wb_state *st, const wb_file *fs)
{
    int i;
    fold(st->dirty_bytes);
    fold(st->dirty_blocks);
    fold((uint64_t)st->oldest_tick);
    fold(st->last_flush_tick);
    fold(st->flushed_total);
    fold(st->flushes);
    for (i = 0; i < NFILES; i++)
        fold(((uint64_t)fs[i].data_dirty) |
             ((uint64_t)fs[i].meta_dirty << 8) |
             ((uint64_t)fs[i].size_dirty << 16));
}

static uint64_t run_scenario(uint64_t seed, int nops)
{
    wb_state st = { 0, 0, -1, 0, 0, 0 };
    wb_file fs[NFILES] = { { 0, 0, 0 } };
    wb_cfg cfg = kCfgs[0];
    uint64_t tick = 0;
    int i;
    xs = seed ? seed : 0x9E3779B97F4A7C15ULL;
    fnv = 14695981039346656037ULL;
    for (i = 0; i < nops; i++) {
        uint64_t op = xnext() % 7;
        switch (op) {
        case 0: { /* mark dirty */
            uint64_t b = kBytes[xnext() % 9];
            uint64_t k = kBlocks[xnext() % 9];
            tick += kDeltas[xnext() % 9];
            wb_mark(&st, b, k, tick);
            fold(0xA0);
            break;
        }
        case 1: { /* flushed */
            uint64_t b = kBytes[xnext() % 9];
            uint64_t k = kBlocks[xnext() % 9];
            tick += kDeltas[xnext() % 9];
            wb_flushed(&st, b, k, tick);
            fold(0xA1);
            break;
        }
        case 2: { /* policy queries at this tick */
            fold((uint64_t)wb_background_needed(&cfg, &st, tick));
            fold((uint64_t)wb_throttle_needed(&cfg, &st));
            fold((uint64_t)wb_sync_needed(&st));
            fold((uint64_t)wb_due(&cfg, &st, tick));
            fold((uint64_t)wb_background_needed(&cfg, &st, tick + cfg.expire_ticks));
            break;
        }
        case 3: { /* per-file sync state */
            int slot = (int)(xnext() % NFILES);
            uint64_t sub = xnext() % 6;
            wb_file *f = &fs[slot];
            switch (sub) {
            case 0: wb_file_mark_data(f, 0); break;
            case 1: wb_file_mark_data(f, 1); break;
            case 2: wb_file_mark_meta(f); break;
            case 3: wb_after_fsync(f); break;
            case 4: wb_after_fdatasync(f); break;
            default:
                fold((uint64_t)wb_fsync_needs_flush(f));
                fold((uint64_t)wb_fdatasync_needs_flush(f));
                break;
            }
            fold(0xB000 + (uint64_t)slot);
            break;
        }
        case 4: { /* sync_file_range validation */
            int64_t off = kOffs[xnext() % 7];
            int64_t nb = kLens[xnext() % 7];
            uint32_t fl = kFlags[xnext() % 11];
            uint64_t s = 0, l = 0;
            int rc = wb_sfr_validate(off, nb, fl, &s, &l);
            fold((uint64_t)(rc + 100));
            fold(s);
            fold(l);
            break;
        }
        case 5: { /* policy switch */
            cfg = kCfgs[xnext() % 3];
            fold(0xC0 + cfg.bg_blocks);
            break;
        }
        default: { /* tick jump */
            tick += kDeltas[xnext() % 9] * 10;
            fold(tick);
            break;
        }
        }
        dump_state(&st, fs);
    }
    return fnv;
}

uint64_t wrap_wb_seq(int64_t seed, int64_t nops_i, int64_t seed2)
{
    uint64_t a = run_scenario((uint64_t)seed, (int)(nops_i & 0xff) + 30);
    uint64_t b = run_scenario((uint64_t)seed2, (int)((nops_i >> 8) & 0xff) + 30);
    return a ^ (b * 0x9E3779B97F4A7C15ULL);
}
