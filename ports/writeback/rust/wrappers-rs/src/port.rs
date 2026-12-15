//! Rust port of `writeback.c` (ports/writeback): fsync/fdatasync
//! durability policy + writeback thresholds over the ext2 write
//! engine.
//!
//! Behaviour recorded against the independent C reference — see
//! `writeback.h` for the rules. Core-only on purpose: this file is
//! copied verbatim into the kernel as `kernel/src/writeback.rs`
//! (same logic, same tests).
//!
//! C has no error channel: return what the C code returns, and
//! never panic (a panic aborts at the C boundary). Every counter
//! saturates; every subtraction that could underflow is checked.

#![forbid(unsafe_code)]

pub const EINVAL: i64 = -22;

/// Policy thresholds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WbCfg {
    /// >= this many dirty blocks: background writeback.
    pub bg_blocks: u64,
    /// >= this many: throttle, force writeback now.
    pub max_blocks: u64,
    /// Dirty older than this (100 Hz ticks): periodic writeback.
    pub expire_ticks: u64,
}

/// Dirty accounting for one filesystem (the engine's cache).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WbState {
    pub dirty_bytes: u64,
    pub dirty_blocks: u64,
    /// -1 = clean.
    pub oldest_tick: i64,
    pub last_flush_tick: u64,
    pub flushed_total: u64,
    pub flushes: u64,
}

impl WbState {
    pub const fn clean() -> Self {
        WbState {
            dirty_bytes: 0,
            dirty_blocks: 0,
            oldest_tick: -1,
            last_flush_tick: 0,
            flushed_total: 0,
            flushes: 0,
        }
    }
}

/// Per-file sync state: what a later fsync/fdatasync must flush.
/// Linux: fsync flushes data + all metadata; fdatasync flushes
/// data + only the metadata needed to read it back (size).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct WbFile {
    pub data_dirty: bool,
    pub meta_dirty: bool,
    pub size_dirty: bool,
}

pub fn wb_sat_add(a: u64, b: u64) -> u64 {
    a.saturating_add(b)
}

pub fn wb_sat_sub(a: u64, b: u64) -> u64 {
    a.saturating_sub(b)
}

pub fn wb_mark(st: &mut WbState, bytes: u64, blocks: u64, tick: u64) {
    if st.dirty_blocks == 0 && st.dirty_bytes == 0 {
        st.oldest_tick = tick as i64;
    }
    st.dirty_bytes = st.dirty_bytes.saturating_add(bytes);
    st.dirty_blocks = st.dirty_blocks.saturating_add(blocks);
}

pub fn wb_flushed(st: &mut WbState, bytes: u64, blocks: u64, tick: u64) {
    st.dirty_bytes = st.dirty_bytes.saturating_sub(bytes);
    st.dirty_blocks = st.dirty_blocks.saturating_sub(blocks);
    if st.dirty_blocks == 0 && st.dirty_bytes == 0 {
        st.oldest_tick = -1;
    }
    st.last_flush_tick = tick;
    st.flushed_total = st.flushed_total.saturating_add(bytes);
    st.flushes = st.flushes.saturating_add(1);
}

pub fn wb_background_needed(cfg: &WbCfg, st: &WbState, tick: u64) -> bool {
    if st.dirty_blocks == 0 && st.dirty_bytes == 0 {
        return false;
    }
    if st.dirty_blocks >= cfg.bg_blocks {
        return true;
    }
    if st.oldest_tick >= 0 && (tick as i64).wrapping_sub(st.oldest_tick) as u64 >= cfg.expire_ticks
    {
        return true;
    }
    false
}

pub fn wb_throttle_needed(cfg: &WbCfg, st: &WbState) -> bool {
    st.dirty_blocks >= cfg.max_blocks
}

pub fn wb_sync_needed(st: &WbState) -> bool {
    st.dirty_blocks > 0 || st.dirty_bytes > 0
}

pub fn wb_due(cfg: &WbCfg, st: &WbState, tick: u64) -> bool {
    wb_background_needed(cfg, st, tick) || wb_throttle_needed(cfg, st)
}

pub fn wb_file_mark_data(f: &mut WbFile, size_changed: bool) {
    f.data_dirty = true;
    f.meta_dirty = true; // a write updates mtime/ctime
    if size_changed {
        f.size_dirty = true;
    }
}

pub fn wb_file_mark_meta(f: &mut WbFile) {
    f.meta_dirty = true;
}

pub fn wb_fsync_needs_flush(f: &WbFile) -> bool {
    f.data_dirty || f.meta_dirty
}

pub fn wb_fdatasync_needs_flush(f: &WbFile) -> bool {
    f.data_dirty || f.size_dirty
}

pub fn wb_after_fsync(f: &mut WbFile) {
    f.data_dirty = false;
    f.meta_dirty = false;
    f.size_dirty = false;
}

pub fn wb_after_fdatasync(f: &mut WbFile) {
    f.data_dirty = false;
    f.size_dirty = false; // meta_dirty (mtime/ctime) survives
}

/// sync_file_range(2) validation, Linux fs/sync.c rules. nbytes
/// == 0 means "to EOF" and is reported as len = u64::MAX.
/// Returns Ok((start, len)) or Err(EINVAL).
pub fn wb_sfr_validate(offset: i64, nbytes: i64, flags: u32) -> Result<(u64, u64), i64> {
    if flags & !7 != 0 {
        return Err(EINVAL);
    }
    if offset < 0 || nbytes < 0 {
        return Err(EINVAL);
    }
    Ok((
        offset as u64,
        if nbytes == 0 { u64::MAX } else { nbytes as u64 },
    ))
}

// ---- digest harness (mirrors wrappers.c exactly) ----

const K_CFGS: [WbCfg; 3] = [
    WbCfg {
        bg_blocks: 4,
        max_blocks: 7,
        expire_ticks: 500,
    },
    WbCfg {
        bg_blocks: 2,
        max_blocks: 4,
        expire_ticks: 100,
    },
    WbCfg {
        bg_blocks: 0,
        max_blocks: 1,
        expire_ticks: 0,
    },
];

const K_BYTES: [u64; 9] = [
    0,
    1,
    512,
    1024,
    4096,
    8192,
    65536,
    0x4000_0000_0000_0000,
    u64::MAX,
];
const K_BLOCKS: [u64; 9] = [0, 1, 2, 3, 4, 6, 7, 8, 100];
const K_DELTAS: [u64; 9] = [0, 1, 10, 100, 499, 500, 501, 1000, 5000];
const K_OFFS: [i64; 7] = [0, 1, 4096, -1, -4096, i64::MAX, i64::MAX - 1];
const K_LENS: [i64; 7] = [0, 1, 4096, -1, -4096, i64::MAX, i64::MAX - 1];
const K_FLAGS: [u32; 11] = [0, 1, 2, 3, 4, 5, 6, 7, 8, 0x10, 0xffff_ffff];

const NFILES: usize = 4;

struct Harness {
    xs: u64,
    fnv: u64,
}

impl Harness {
    fn xnext(&mut self) -> u64 {
        self.xs ^= self.xs << 13;
        self.xs ^= self.xs >> 7;
        self.xs ^= self.xs << 17;
        self.xs
    }

    fn fold(&mut self, v: u64) {
        for i in 0..8 {
            self.fnv ^= (v >> (i * 8)) & 0xff;
            self.fnv = self.fnv.wrapping_mul(1099511628211);
        }
    }

    fn dump_state(&mut self, st: &WbState, fs: &[WbFile; NFILES]) {
        self.fold(st.dirty_bytes);
        self.fold(st.dirty_blocks);
        self.fold(st.oldest_tick as u64);
        self.fold(st.last_flush_tick);
        self.fold(st.flushed_total);
        self.fold(st.flushes);
        for f in fs.iter() {
            self.fold(
                (f.data_dirty as u64)
                    | ((f.meta_dirty as u64) << 8)
                    | ((f.size_dirty as u64) << 16),
            );
        }
    }

    fn run_scenario(&mut self, seed: u64, nops: i32) -> u64 {
        let mut st = WbState::clean();
        let mut fs = [WbFile::default(); NFILES];
        let mut cfg = K_CFGS[0];
        let mut tick: u64 = 0;
        self.xs = if seed == 0 { 0x9E3779B97F4A7C15 } else { seed };
        self.fnv = 14695981039346656037;
        for _ in 0..nops {
            let op = self.xnext() % 7;
            match op {
                0 => {
                    let b = K_BYTES[(self.xnext() % 9) as usize];
                    let k = K_BLOCKS[(self.xnext() % 9) as usize];
                    tick = tick.wrapping_add(K_DELTAS[(self.xnext() % 9) as usize]);
                    wb_mark(&mut st, b, k, tick);
                    self.fold(0xA0);
                }
                1 => {
                    let b = K_BYTES[(self.xnext() % 9) as usize];
                    let k = K_BLOCKS[(self.xnext() % 9) as usize];
                    tick = tick.wrapping_add(K_DELTAS[(self.xnext() % 9) as usize]);
                    wb_flushed(&mut st, b, k, tick);
                    self.fold(0xA1);
                }
                2 => {
                    self.fold(wb_background_needed(&cfg, &st, tick) as u64);
                    self.fold(wb_throttle_needed(&cfg, &st) as u64);
                    self.fold(wb_sync_needed(&st) as u64);
                    self.fold(wb_due(&cfg, &st, tick) as u64);
                    self.fold(
                        wb_background_needed(&cfg, &st, tick.wrapping_add(cfg.expire_ticks)) as u64,
                    );
                }
                3 => {
                    let slot = (self.xnext() % NFILES as u64) as usize;
                    let sub = self.xnext() % 6;
                    let f = &mut fs[slot];
                    match sub {
                        0 => wb_file_mark_data(f, false),
                        1 => wb_file_mark_data(f, true),
                        2 => wb_file_mark_meta(f),
                        3 => wb_after_fsync(f),
                        4 => wb_after_fdatasync(f),
                        _ => {
                            self.fold(wb_fsync_needs_flush(f) as u64);
                            self.fold(wb_fdatasync_needs_flush(f) as u64);
                        }
                    }
                    self.fold(0xB000 + slot as u64);
                }
                4 => {
                    let off = K_OFFS[(self.xnext() % 7) as usize];
                    let nb = K_LENS[(self.xnext() % 7) as usize];
                    let fl = K_FLAGS[(self.xnext() % 11) as usize];
                    match wb_sfr_validate(off, nb, fl) {
                        Ok((s, l)) => {
                            self.fold(100);
                            self.fold(s);
                            self.fold(l);
                        }
                        Err(rc) => {
                            self.fold((rc + 100) as u64);
                            self.fold(0);
                            self.fold(0);
                        }
                    }
                }
                5 => {
                    cfg = K_CFGS[(self.xnext() % 3) as usize];
                    self.fold(0xC0 + cfg.bg_blocks);
                }
                _ => {
                    tick =
                        tick.wrapping_add(K_DELTAS[(self.xnext() % 9) as usize].wrapping_mul(10));
                    self.fold(tick);
                }
            }
            self.dump_state(&st, &fs);
        }
        self.fnv
    }
}

/// Port of `uint64_t wrap_wb_seq(int64_t seed, int64_t nops_i, int64_t seed2)` (`wrappers.c:153`).
pub fn wrap_wb_seq(seed: i64, nops_i: i64, seed2: i64) -> u64 {
    let mut h = Harness { xs: 0, fnv: 0 };
    let a = h.run_scenario(seed as u64, (nops_i & 0xff) as i32 + 30);
    let b = h.run_scenario(seed2 as u64, ((nops_i >> 8) & 0xff) as i32 + 30);
    a ^ b.wrapping_mul(0x9E3779B97F4A7C15)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clean_needs_nothing() {
        let cfg = K_CFGS[0];
        let st = WbState::clean();
        assert!(!wb_background_needed(&cfg, &st, 0));
        assert!(!wb_throttle_needed(&cfg, &st));
        assert!(!wb_sync_needed(&st));
        assert!(!wb_due(&cfg, &st, 0));
    }

    #[test]
    fn thresholds_and_expiry() {
        let cfg = K_CFGS[0];
        let mut st = WbState::clean();
        wb_mark(&mut st, 4096, 1, 100);
        assert_eq!(st.oldest_tick, 100);
        assert!(wb_sync_needed(&st));
        assert!(!wb_background_needed(&cfg, &st, 100));
        assert!(!wb_background_needed(&cfg, &st, 599));
        assert!(wb_background_needed(&cfg, &st, 600));
        wb_mark(&mut st, 3 * 4096, 3, 200);
        assert!(wb_background_needed(&cfg, &st, 200));
        assert!(!wb_throttle_needed(&cfg, &st));
        wb_mark(&mut st, 3 * 4096, 3, 200);
        assert!(wb_throttle_needed(&cfg, &st));
        wb_flushed(&mut st, 4096, 1, 300);
        assert_eq!(st.oldest_tick, 100);
        wb_flushed(&mut st, 6 * 4096, 6, 300);
        assert_eq!(st.oldest_tick, -1);
        assert!(!wb_sync_needed(&st));
        assert_eq!(st.flushed_total, 7 * 4096);
    }

    #[test]
    fn file_fsync_vs_fdatasync() {
        let mut f = WbFile::default();
        assert!(!wb_fsync_needs_flush(&f));
        wb_file_mark_data(&mut f, false);
        assert!(wb_fsync_needs_flush(&f) && wb_fdatasync_needs_flush(&f));
        wb_after_fdatasync(&mut f);
        assert!(wb_fsync_needs_flush(&f) && !wb_fdatasync_needs_flush(&f));
        wb_after_fsync(&mut f);
        assert!(!wb_fsync_needs_flush(&f));
        wb_file_mark_meta(&mut f);
        assert!(wb_fsync_needs_flush(&f) && !wb_fdatasync_needs_flush(&f));
        wb_after_fdatasync(&mut f);
        assert!(wb_fsync_needs_flush(&f));
        wb_file_mark_data(&mut f, true);
        assert!(wb_fdatasync_needs_flush(&f));
    }

    #[test]
    fn sfr_matrix() {
        assert_eq!(wb_sfr_validate(0, 0, 0), Ok((0, u64::MAX)));
        assert_eq!(wb_sfr_validate(0, 100, 7), Ok((0, 100)));
        assert_eq!(wb_sfr_validate(0, 100, 8), Err(EINVAL));
        assert_eq!(wb_sfr_validate(-1, 0, 0), Err(EINVAL));
        assert_eq!(wb_sfr_validate(0, -1, 0), Err(EINVAL));
        assert_eq!(
            wb_sfr_validate(i64::MAX, i64::MAX, 0),
            Ok((i64::MAX as u64, i64::MAX as u64))
        );
    }
}
