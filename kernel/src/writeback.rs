//! Writeback policy + the kernel's ext2 writeback engine.
//!
//! Policy section (structs, thresholds, per-file sync state,
//! `sync_file_range` validation): a verbatim copy of the port at
//! `ports/writeback/rust/wrappers-rs/src/port.rs` — same logic,
//! same unit tests. The digest harness (`wrap_wb_seq`) lives only
//! in the port; `rust-anything diff` enforces the match there
//! (219/219, gate PASSED).
//!
//! Kernel glue below it: the mounted engine (`Ext2Fs` over the
//! boot disk's first clean plain-ext2 partition, best effort),
//! the atomic dirty snapshot the timer tick reads without locks,
//! and the deferred flush posted to cpu 0's work ring (the
//! `tick_svc_defer` pattern) when the policy says a flush is due.
//!
//! NOTE: unlike the port, this file is not `#![forbid(unsafe_code)]`:
//! the policy section above uses no `unsafe`, but the glue below
//! needs it for the BKL-guarded statics (each use carries a
//! `// SAFETY:` comment).
//!
//! Locking: the engine (`WB_FS`) and `WB_STATE` are only touched
//! with the BKL held (syscalls, boot, deferred work). The timer
//! tick only reads the atomics and posts work — never I/O, never
//! a lock.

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

// ---- kernel glue: the mounted engine + periodic writeback ----

use crate::ext2::{self, BlockIo};
use crate::ext2w::{BlockIoMut, DiskIoMut, Ext2Fs};
use core::sync::atomic::{AtomicBool, AtomicI64, AtomicU64, Ordering};

/// Default policy thresholds (the port's first cfg): background at
/// 4 dirty blocks, throttle at 7, expire after 500 ticks (5 s at
/// 100 Hz — the engine cache holds 8 blocks, so 4 is half full).
pub const WB_CFG_DEFAULT: WbCfg = WbCfg {
    bg_blocks: 4,
    max_blocks: 7,
    expire_ticks: 500,
};

/// A disk partition as a `BlockIoMut`: `DiskIoMut` translated by
/// (`base`, `size`), bounds-checked. The engine only ever writes
/// whole blocks, but the bounds check keeps a corrupt superblock
/// from escaping the partition.
pub struct PartIoMut {
    pub disk: usize,
    pub base: u64,
    pub size: u64,
}

impl BlockIo for PartIoMut {
    fn len(&self) -> u64 {
        self.size
    }
    fn read(&self, off: u64, buf: &mut [u8]) -> bool {
        let Some(end) = off.checked_add(buf.len() as u64) else {
            return false;
        };
        if end > self.size {
            return false;
        }
        let Some(abs) = self.base.checked_add(off) else {
            return false;
        };
        ext2::DiskIo { disk: self.disk }.read(abs, buf)
    }
}

impl BlockIoMut for PartIoMut {
    fn write(&mut self, off: u64, buf: &[u8]) -> bool {
        let Some(end) = off.checked_add(buf.len() as u64) else {
            return false;
        };
        if end > self.size {
            return false;
        }
        let Some(abs) = self.base.checked_add(off) else {
            return false;
        };
        DiskIoMut { disk: self.disk }.write(abs, buf)
    }
    fn flush(&mut self) -> bool {
        DiskIoMut { disk: self.disk }.flush()
    }
}

/// The mounted writeback engine. Only touched with the BKL held
/// (boot, syscalls, deferred work) — never from IRQ context.
static mut WB_FS: Option<Ext2Fs<PartIoMut>> = None;
/// Policy mirror of the engine's dirt, for BKL-held decisions.
static mut WB_STATE: WbState = WbState::clean();

/// Atomic snapshot the timer tick reads without any lock.
static WB_MOUNTED: AtomicBool = AtomicBool::new(false);
static WB_DIRTY_BYTES: AtomicU64 = AtomicU64::new(0);
static WB_DIRTY_BLOCKS: AtomicU64 = AtomicU64::new(0);
/// -1 = clean (mirrors `WbState::oldest_tick`).
static WB_OLDEST_TICK: AtomicI64 = AtomicI64::new(-1);
/// One outstanding deferred-flush post — bounds work-ring traffic.
static WB_FLUSH_POSTED: AtomicBool = AtomicBool::new(false);

/// True once an engine is mounted on a real disk partition.
pub fn wb_is_mounted() -> bool {
    WB_MOUNTED.load(Ordering::Relaxed)
}

/// (dirty blocks, dirty bytes) from the atomic snapshot.
pub fn wb_dirty_stats() -> (u64, u64) {
    (
        WB_DIRTY_BLOCKS.load(Ordering::Relaxed),
        WB_DIRTY_BYTES.load(Ordering::Relaxed),
    )
}

/// Re-account `WB_STATE` (and its atomic mirror) from the
/// engine's current dirty footprint. Called with the BKL held
/// after anything that dirties the engine or flushes it.
fn wb_account_from_engine() {
    // SAFETY: BKL-held; only the mount/sync paths touch WB_FS.
    let Some(fs) = (unsafe { &*core::ptr::addr_of!(WB_FS) }).as_ref() else {
        return;
    };
    let (blocks, bytes) = fs.dirty_stats();
    let tick = crate::apic::TICKS.load(Ordering::Relaxed);
    // SAFETY: same BKL discipline as WB_FS.
    let st = unsafe { &mut *core::ptr::addr_of_mut!(WB_STATE) };
    let was_dirty = st.dirty_blocks != 0 || st.dirty_bytes != 0;
    if blocks == 0 && bytes == 0 {
        if was_dirty {
            let (pb, py) = (st.dirty_blocks, st.dirty_bytes);
            wb_flushed(st, py, pb, tick);
        }
    } else if !was_dirty {
        wb_mark(st, bytes, blocks, tick);
    } else {
        st.dirty_blocks = blocks;
        st.dirty_bytes = bytes;
    }
    WB_DIRTY_BYTES.store(st.dirty_bytes, Ordering::Relaxed);
    WB_DIRTY_BLOCKS.store(st.dirty_blocks, Ordering::Relaxed);
    WB_OLDEST_TICK.store(st.oldest_tick, Ordering::Relaxed);
}

/// Mount the writeback engine on partition (`disk`, `base`,
/// `size`). Best effort: false when the partition is not a clean
/// plain ext2 (ext3/ext4, dirty state, big inodes) or an engine
/// is already mounted. `open()` writes the dirty mark
/// (`s_state = 2`) eagerly — mounting is a real rw mount, so it
/// touches the disk; the clean mark returns only on close().
// inline(never): Ext2Fs is ~32 KiB (8 x 4 KiB cache); keep its
// construction out of the boot partition-scan frame.
#[inline(never)]
pub fn wb_mount(disk: usize, base: u64, size: u64) -> bool {
    if WB_MOUNTED.load(Ordering::Relaxed) {
        return true;
    }
    let io = PartIoMut { disk, base, size };
    let Some(mut fs) = Ext2Fs::open(io) else {
        return false;
    };
    fs.set_time(crate::rtc::wall_now().0 as u32);
    // SAFETY: BKL-held (boot path, before sti); single-threaded here.
    unsafe {
        *core::ptr::addr_of_mut!(WB_FS) = Some(fs);
    }
    WB_MOUNTED.store(true, Ordering::Relaxed);
    wb_account_from_engine();
    true
}

/// Flush the mounted engine (its cache + the device's volatile
/// cache). No-op true when nothing is mounted. BKL-held callers
/// only — the engine is not IRQ-safe.
pub fn wb_flush_engine() -> bool {
    // SAFETY: BKL-held; only the mount/sync paths touch WB_FS.
    let Some(fs) = (unsafe { &mut *core::ptr::addr_of_mut!(WB_FS) }).as_mut() else {
        return true;
    };
    let ok = fs.sync();
    wb_account_from_engine();
    ok
}

/// Timer-tick check (IRQ context): evaluate the policy on the
/// atomic snapshot and, when a flush is due, post the deferred
/// flush to cpu 0's work ring. No locks, no I/O here — the
/// `tick_svc_defer` pattern.
pub fn wb_tick() {
    if !WB_MOUNTED.load(Ordering::Relaxed) {
        return;
    }
    if WB_FLUSH_POSTED.load(Ordering::Acquire) {
        return;
    }
    let st = WbState {
        dirty_bytes: WB_DIRTY_BYTES.load(Ordering::Relaxed),
        dirty_blocks: WB_DIRTY_BLOCKS.load(Ordering::Relaxed),
        oldest_tick: WB_OLDEST_TICK.load(Ordering::Relaxed),
        last_flush_tick: 0,
        flushed_total: 0,
        flushes: 0,
    };
    let tick = crate::apic::TICKS.load(Ordering::Relaxed);
    if !wb_due(&WB_CFG_DEFAULT, &st, tick) {
        return;
    }
    if !WB_FLUSH_POSTED.swap(true, Ordering::AcqRel)
        && !crate::smp::queue_work_to(0, wb_flush_deferred, 0)
    {
        // Ring full — unlatch so a later tick retries.
        WB_FLUSH_POSTED.store(false, Ordering::Release);
    }
}

/// Work item for `wb_tick`: re-arm the flag, then flush the engine
/// under the BKL. Called from `work_drain` — never in IRQ context
/// — so a spin acquire is safe (the current holder's release is
/// what scheduled us).
extern "C" fn wb_flush_deferred(_a: u64) -> u64 {
    WB_FLUSH_POSTED.store(false, Ordering::Release);
    crate::smp::bkl_lock();
    wb_flush_engine();
    crate::smp::bkl_unlock();
    0
}

/// Unmount the engine: final sync + clean mark (`s_state = 1`).
/// Called on the clean-shutdown path (reboot syscall); a power
/// loss simply leaves the fs dirty, which is the honest outcome.
/// A failed close keeps the engine mounted.
pub fn wb_unmount() -> bool {
    // SAFETY: BKL-held (reboot path); only the mount/sync paths touch WB_FS.
    let Some(fs) = (unsafe { &mut *core::ptr::addr_of_mut!(WB_FS) }).as_mut() else {
        return true;
    };
    let ok = fs.close();
    if ok {
        // SAFETY: same BKL discipline.
        unsafe {
            *core::ptr::addr_of_mut!(WB_FS) = None;
        }
        WB_MOUNTED.store(false, Ordering::Relaxed);
        // SAFETY: same BKL discipline.
        let st = unsafe { &mut *core::ptr::addr_of_mut!(WB_STATE) };
        *st = WbState::clean();
        WB_DIRTY_BYTES.store(0, Ordering::Relaxed);
        WB_DIRTY_BLOCKS.store(0, Ordering::Relaxed);
        WB_OLDEST_TICK.store(-1, Ordering::Relaxed);
    }
    ok
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clean_needs_nothing() {
        let cfg = WB_CFG_DEFAULT;
        let st = WbState::clean();
        assert!(!wb_background_needed(&cfg, &st, 0));
        assert!(!wb_throttle_needed(&cfg, &st));
        assert!(!wb_sync_needed(&st));
        assert!(!wb_due(&cfg, &st, 0));
    }

    #[test]
    fn thresholds_and_expiry() {
        let cfg = WB_CFG_DEFAULT;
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

/// Flush the engine only when the policy says a flush is due
/// (background threshold or expiry). The opportunistic drain the
/// sync-family syscalls run: the timer already decided the data
/// is due, this just picks a safe (BKL-held) moment to move it.
pub fn wb_flush_if_due() {
    if !WB_MOUNTED.load(Ordering::Relaxed) {
        return;
    }
    let st = WbState {
        dirty_bytes: WB_DIRTY_BYTES.load(Ordering::Relaxed),
        dirty_blocks: WB_DIRTY_BLOCKS.load(Ordering::Relaxed),
        oldest_tick: WB_OLDEST_TICK.load(Ordering::Relaxed),
        last_flush_tick: 0,
        flushed_total: 0,
        flushes: 0,
    };
    let tick = crate::apic::TICKS.load(Ordering::Relaxed);
    if wb_due(&WB_CFG_DEFAULT, &st, tick) {
        wb_flush_engine();
    }
}
