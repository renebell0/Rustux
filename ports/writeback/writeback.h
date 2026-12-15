/* Writeback policy — independent C reference (ports/writeback).
 *
 * Linux model, scaled to Rustux: fsync(2)/fdatasync(2) durability
 * over the ext2 write engine (kernel/src/ext2w.rs) plus the
 * writeback policy that decides WHEN dirty data moves to disk:
 * dirty-background threshold (start background writeback),
 * dirty-max threshold (throttle: force writeback before the cache
 * fills), and dirty-expire age (periodic writeback of old dirt).
 *
 * This file is the oracle. The Rust port (rust/wrappers-rs/src/
 * port.rs, copied verbatim into the kernel as kernel/src/
 * writeback.rs) must agree with it bit-for-bit on every recorded
 * case; `rust-anything diff` enforces that through wrappers.c.
 *
 * Units: bytes for sizes, 100 Hz ticks for time (apic::TICKS),
 * blocks for cache slots (the engine cache holds 8 blocks).
 * All arithmetic saturates — a corrupt/large input can never wrap
 * a counter into "clean". oldest_tick is -1 when nothing is dirty.
 */
#ifndef WB_H
#define WB_H

#include <stdint.h>

#define WB_EINVAL (-22)

/* Policy thresholds. */
typedef struct {
    uint64_t bg_blocks;   /* >= this many dirty blocks: background writeback */
    uint64_t max_blocks;  /* >= this many: throttle, force writeback now */
    uint64_t expire_ticks; /* dirty older than this: periodic writeback */
} wb_cfg;

/* Dirty accounting for one filesystem (the engine's cache). */
typedef struct {
    uint64_t dirty_bytes;
    uint64_t dirty_blocks;
    int64_t oldest_tick; /* -1 = clean */
    uint64_t last_flush_tick;
    uint64_t flushed_total;
    uint64_t flushes;
} wb_state;

/* Per-file sync state: what a later fsync/fdatasync must flush.
 * Linux: fsync flushes data + all metadata; fdatasync flushes
 * data + only the metadata needed to read it back (size). A write
 * dirties data + size + mtime; a metadata-only op (utimens, chmod)
 * dirties metadata alone. */
typedef struct {
    uint8_t data_dirty;
    uint8_t meta_dirty;
    uint8_t size_dirty;
} wb_file;

/* Single-TU pattern (like ports/tmpfs): writeback.c is always
 * #included by exactly one translation unit (wrappers.c,
 * selftest.c) and is never compiled standalone, so its functions
 * are static — no duplicate-symbol risk when the record driver
 * compiles the unit's .c files together.
 *
 * Function signatures (mirrored by the Rust port):
 *   wb_sat_add/wb_sat_sub(a, b) -> u64 (saturating)
 *   wb_mark(st, bytes, blocks, tick)
 *   wb_flushed(st, bytes, blocks, tick)
 *   wb_background_needed(cfg, st, tick) -> int
 *   wb_throttle_needed(cfg, st) -> int
 *   wb_sync_needed(st) -> int
 *   wb_due(cfg, st, tick) -> int
 *   wb_file_mark_data(f, size_changed) / wb_file_mark_meta(f)
 *   wb_fsync_needs_flush(f) / wb_fdatasync_needs_flush(f) -> int
 *   wb_after_fsync(f) / wb_after_fdatasync(f)
 *   wb_sfr_validate(offset, nbytes, flags, *start, *len) -> 0/-EINVAL
 * (sync_file_range rules: offset/nbytes >= 0, flags subset of 7;
 * nbytes == 0 means "to EOF", len = UINT64_MAX. With signed
 * loff_t inputs offset+nbytes cannot overflow u64 — max sum is
 * UINT64_MAX-1 — so no overflow check is needed.) */

#endif
