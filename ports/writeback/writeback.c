/* Writeback policy — independent C reference. See writeback.h. */
#include "writeback.h"

static uint64_t wb_sat_add(uint64_t a, uint64_t b)
{
    uint64_t r = a + b;
    return (r < a) ? UINT64_MAX : r;
}

static uint64_t wb_sat_sub(uint64_t a, uint64_t b)
{
    return (a < b) ? 0 : a - b;
}

static void wb_mark(wb_state *st, uint64_t bytes, uint64_t blocks, uint64_t tick)
{
    if (st->dirty_blocks == 0 && st->dirty_bytes == 0)
        st->oldest_tick = (int64_t)tick;
    st->dirty_bytes = wb_sat_add(st->dirty_bytes, bytes);
    st->dirty_blocks = wb_sat_add(st->dirty_blocks, blocks);
}

static void wb_flushed(wb_state *st, uint64_t bytes, uint64_t blocks, uint64_t tick)
{
    st->dirty_bytes = wb_sat_sub(st->dirty_bytes, bytes);
    st->dirty_blocks = wb_sat_sub(st->dirty_blocks, blocks);
    if (st->dirty_blocks == 0 && st->dirty_bytes == 0)
        st->oldest_tick = -1;
    st->last_flush_tick = tick;
    st->flushed_total = wb_sat_add(st->flushed_total, bytes);
    st->flushes = wb_sat_add(st->flushes, 1);
}

static int wb_background_needed(const wb_cfg *cfg, const wb_state *st, uint64_t tick)
{
    if (st->dirty_blocks == 0 && st->dirty_bytes == 0)
        return 0;
    if (st->dirty_blocks >= cfg->bg_blocks)
        return 1;
    if (st->oldest_tick >= 0 &&
        (uint64_t)((int64_t)tick - st->oldest_tick) >= cfg->expire_ticks)
        return 1;
    return 0;
}

static int wb_throttle_needed(const wb_cfg *cfg, const wb_state *st)
{
    return st->dirty_blocks >= cfg->max_blocks;
}

static int wb_sync_needed(const wb_state *st)
{
    return st->dirty_blocks > 0 || st->dirty_bytes > 0;
}

static int wb_due(const wb_cfg *cfg, const wb_state *st, uint64_t tick)
{
    return wb_background_needed(cfg, st, tick) ||
           wb_throttle_needed(cfg, st);
}

static void wb_file_mark_data(wb_file *f, int size_changed)
{
    f->data_dirty = 1;
    f->meta_dirty = 1; /* a write updates mtime/ctime */
    if (size_changed)
        f->size_dirty = 1;
}

static void wb_file_mark_meta(wb_file *f)
{
    f->meta_dirty = 1;
}

static int wb_fsync_needs_flush(const wb_file *f)
{
    return f->data_dirty || f->meta_dirty;
}

static int wb_fdatasync_needs_flush(const wb_file *f)
{
    return f->data_dirty || f->size_dirty;
}

static void wb_after_fsync(wb_file *f)
{
    f->data_dirty = 0;
    f->meta_dirty = 0;
    f->size_dirty = 0;
}

static void wb_after_fdatasync(wb_file *f)
{
    f->data_dirty = 0;
    f->size_dirty = 0; /* meta_dirty (mtime/ctime) survives */
}

static int wb_sfr_validate(int64_t offset, int64_t nbytes, uint32_t flags,
                    uint64_t *start, uint64_t *len)
{
    if ((flags & ~7u) != 0)
        return WB_EINVAL;
    if (offset < 0 || nbytes < 0)
        return WB_EINVAL;
    *start = (uint64_t)offset;
    *len = (nbytes == 0) ? UINT64_MAX : (uint64_t)nbytes;
    return 0;
}
