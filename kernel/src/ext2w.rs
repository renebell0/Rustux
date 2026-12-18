//! ext2 write path + writeback.
//!
//! The reader in `ext2.rs` stays read-only and independent: it is the
//! verifier for this writer. Everything here goes through a small
//! writeback block cache — no metadata or data read bypasses it, so a
//! `sync()` makes the on-disk image exactly what the reader sees.
//!
//! Scope: plain ext2 only. `open()` refuses ext3 (journal —
//! `HAS_JOURNAL`), ext4 (extents / 64bit / `metadata_csum`), dirty
//! filesystems (`s_state != 1`) and inode sizes above 256 bytes.
//! Block maps cover direct + single-indirect blocks; double/triple
//! indirect is out of scope (files up to 12 + bs/4 blocks).
//!
//! Layout constants mirror `ext2.rs`; the on-disk offsets are pinned
//! by the boot self-test in `main.rs` and the host harness in
//! `tools/ext2w-hosttest/`.

use crate::ext2::{self, BlockIo, Super};

/// Largest block size we cache (log_block_size <= 2 -> 4096).
const MAX_BLOCK: usize = 4096;
/// Writeback cache slots. 8 x 4 KiB = 32 KiB of static storage.
const CACHE_SLOTS: usize = 8;

/// Writable byte device: `BlockIo` plus a byte-granular write.
pub trait BlockIoMut: BlockIo {
    /// Fill `buf` from `off` into the device. False if the range is
    /// not writable.
    fn write(&mut self, off: u64, buf: &[u8]) -> bool;
    /// Push the device's volatile write cache to stable storage —
    /// the fsync durability point, like `blkdev_issue_flush`.
    /// The default is a no-op success for RAM-backed devices.
    fn flush(&mut self) -> bool {
        true
    }
}

/// A filesystem held in memory — the test path (mutable twin of
/// `ext2::MemIo`).
pub struct MemIoMut<'a> {
    pub data: &'a mut [u8],
}

impl BlockIo for MemIoMut<'_> {
    fn len(&self) -> u64 {
        self.data.len() as u64
    }
    fn read(&self, off: u64, buf: &mut [u8]) -> bool {
        let Ok(start) = usize::try_from(off) else {
            return false;
        };
        let Some(end) = start.checked_add(buf.len()) else {
            return false;
        };
        match self.data.get(start..end) {
            Some(s) => {
                buf.copy_from_slice(s);
                true
            }
            None => false,
        }
    }
}

impl BlockIoMut for MemIoMut<'_> {
    fn write(&mut self, off: u64, buf: &[u8]) -> bool {
        let Ok(start) = usize::try_from(off) else {
            return false;
        };
        let Some(end) = start.checked_add(buf.len()) else {
            return false;
        };
        match self.data.get_mut(start..end) {
            Some(s) => {
                s.copy_from_slice(buf);
                true
            }
            None => false,
        }
    }
}

/// A real disk as a `BlockIoMut`: sector-granular writes bounced
/// through a 512-byte buffer, the mirror of `ext2::DiskIo::read`.
/// Not yet wired to any syscall — the VFS is still RAM-backed; this
/// is the transport the future `mount -o rw` path will use.
#[allow(dead_code)]
pub struct DiskIoMut {
    pub disk: usize,
}

impl BlockIo for DiskIoMut {
    fn len(&self) -> u64 {
        ext2::DiskIo { disk: self.disk }.len()
    }
    fn read(&self, off: u64, buf: &mut [u8]) -> bool {
        ext2::DiskIo { disk: self.disk }.read(off, buf)
    }
}

/// Sector-bounced byte write: the trait contract is
/// byte-granular, so a partial sector is read first and its
/// untouched bytes preserved (read-modify-write); only a full
/// aligned sector skips the read. `read_sector`/`write_sector`
/// move exactly one 512-byte sector at `lba`.
#[allow(dead_code)] // DiskIoMut transport not yet VFS-wired
fn bounce_write(
    total: u64,
    off: u64,
    buf: &[u8],
    mut read_sector: impl FnMut(u64, &mut [u8; 512]) -> bool,
    mut write_sector: impl FnMut(u64, &[u8; 512]) -> bool,
) -> bool {
    let Some(end) = off.checked_add(buf.len() as u64) else {
        return false;
    };
    if end > total {
        return false;
    }
    let mut done = 0usize;
    while done < buf.len() {
        let pos = off + done as u64;
        let lba = pos / 512;
        let insec = (pos % 512) as usize;
        let take = (512 - insec).min(buf.len() - done);
        let mut sec = [0u8; 512];
        if (insec != 0 || take != 512) && !read_sector(lba, &mut sec) {
            return false;
        }
        sec[insec..insec + take].copy_from_slice(&buf[done..done + take]);
        if !write_sector(lba, &sec) {
            return false;
        }
        done += take;
    }
    true
}

impl BlockIoMut for DiskIoMut {
    fn write(&mut self, off: u64, buf: &[u8]) -> bool {
        let total = self.len();
        let (tr, i) = ext2::transport(self.disk);
        let disk = self.disk;
        bounce_write(
            total,
            off,
            buf,
            |lba, sec| ext2::DiskIo { disk }.read(lba * 512, sec),
            |lba, sec| match tr {
                0 => crate::ata::write_d(lba as u32, 1, sec.as_ptr(), i),
                1 => crate::ahci::write_range(i, lba, 1, sec),
                2 => crate::virtio::write_range(i, lba, 1, sec),
                3 => crate::nvme::write_range(i, lba, 1, sec),
                _ => crate::virtio::scsi_write(i, lba, 1, sec),
            },
        )
    }

    /// Flush the transport's volatile write cache. The ATA arm
    /// mirrors `user::blk_flush`: a PIIX disk flushes through
    /// `ata`, anything else on major 8 through AHCI.
    fn flush(&mut self) -> bool {
        let (tr, i) = ext2::transport(self.disk);
        match tr {
            0 => {
                if crate::ata::sectors_d(i) > 0 {
                    crate::ata::flush_d(i)
                } else {
                    crate::ahci::flush(i)
                }
            }
            1 => crate::ahci::flush(i),
            2 => crate::virtio::blk_flush(i),
            3 => crate::nvme::flush(i),
            _ => crate::virtio::scsi_flush(i),
        }
    }
}

fn rd16(b: &[u8], off: usize) -> Option<u16> {
    let s = b.get(off..off + 2)?;
    Some(u16::from_le_bytes([s[0], s[1]]))
}

fn rd32(b: &[u8], off: usize) -> Option<u32> {
    let s = b.get(off..off + 4)?;
    Some(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

fn wr16(b: &mut [u8], off: usize, v: u16) -> bool {
    let Some(s) = b.get_mut(off..off + 2) else {
        return false;
    };
    s.copy_from_slice(&v.to_le_bytes());
    true
}

fn wr32(b: &mut [u8], off: usize, v: u32) -> bool {
    let Some(s) = b.get_mut(off..off + 4) else {
        return false;
    };
    s.copy_from_slice(&v.to_le_bytes());
    true
}

/// ext2 on-disk constants this writer needs (see `ext2.rs`).
const INCOMPAT_FILETYPE: u32 = 0x0002;
const COMPAT_HAS_JOURNAL: u32 = 0x0004;
const ROCOMPAT_METADATA_CSUM: u32 = 0x0400;
const EXT4_EXTENTS_FL: u32 = 0x0008_0000;
/// ext2 directory entry file types.
const FT_REG: u8 = 1;
const FT_DIR: u8 = 2;
/// Max inode size this writer buffers (mke2fs ext2 default is 128
/// or 256; larger inode sizes are refused at `open`).
const MAX_INODE_SIZE: usize = 256;

/// One cached block. `data` is only valid for the first `block_size`
/// bytes; the rest is scratch.
struct CacheEnt {
    blk: u64,
    dirty: bool,
    used: u64,
    data: [u8; MAX_BLOCK],
}

/// A writable ext2 filesystem: the parsed superblock plus a writeback
/// block cache over a mutable block device.
///
/// Durability model: every mutation lands in the cache (dirty);
/// nothing reaches the device until `sync()` or a dirty slot is
/// evicted. Callers that need persistence must call `sync()` — the
/// same contract as Linux's writeback + `sync(2)`.
pub struct Ext2Fs<I> {
    io: I,
    sb: Super,
    cache: [Option<CacheEnt>; CACHE_SLOTS],
    clock: u64,
    /// Unix seconds stamped into mtime/ctime/atime/wtime. 0 by
    /// default; the boot path sets it from the RTC, tests set a
    /// fixed value. The writer never reads a clock on its own.
    now: u32,
    /// True from the first mutation after `open` until `close()`.
    /// The on-disk superblock carries `s_state` with the VALID
    /// bit cleared for the whole mounted-rw lifetime (stamped
    /// eagerly by `open`, like Linux ext2 clearing EXT2_VALID_FS
    /// on a rw mount); `sync()` never restores it — more writes
    /// may follow a sync. Only the unmount (`close`) marks the
    /// fs clean again.
    fs_dirty: bool,
}

impl<I: BlockIoMut> Ext2Fs<I> {
    /// Open `io` for writing. Refuses anything that is not a clean,
    /// plain ext2 filesystem: journal (ext3), extents/64bit and other
    /// incompat bits, metadata checksums, a dirty/error state, and
    /// inode sizes above [`MAX_INODE_SIZE`].
    ///
    /// Crash-consistency mark (Linux ext2, `fs/ext2/super.c`:
    /// `ext2_sync_fs` clears EXT2_VALID_FS while mounted rw, and
    /// only the unmount/remount-ro restores `s_mount_state`): a
    /// successful open clears the VALID bit in `s_state` straight
    /// on the device before returning, so a crash while mounted
    /// leaves the fs flagged not-clean and the next `open`
    /// refuses it until e2fsck. Only [`close`](Ext2Fs::close) —
    /// the unmount — writes `s_state = 1` back; `sync()` does not
    /// (more writes may follow a sync). A mount that cannot write
    /// the mark fails.
    pub fn open(mut io: I) -> Option<Ext2Fs<I>> {
        let sb = ext2::parse_super(&io)?;
        if !ext2::validate(&sb, io.len()) || !sb.readable() {
            return None;
        }
        if sb.incompat & !INCOMPAT_FILETYPE != 0
            || sb.compat & COMPAT_HAS_JOURNAL != 0
            || sb.ro_compat & ROCOMPAT_METADATA_CSUM != 0
            || sb.inode_size as usize > MAX_INODE_SIZE
        {
            return None;
        }
        // s_state at sb+58 must be clean (1). A dirty fs needs
        // e2fsck, not a writer piling on top of it.
        let mut st = [0u8; 2];
        if !io.read(1024 + 58, &mut st) || u16::from_le_bytes(st) != 1 {
            return None;
        }
        // Eager not-clean mark (see the doc above): read the
        // superblock block, clear the VALID bit, write it back.
        let bs = sb.block_size() as usize;
        let sblk = 1024u64 / bs as u64;
        let soff = 1024usize % bs;
        let mut blkbuf = [0u8; MAX_BLOCK];
        if !io.read(sblk * bs as u64, &mut blkbuf[..bs]) {
            return None;
        }
        blkbuf[soff + 58..soff + 60].copy_from_slice(&0u16.to_le_bytes());
        if !io.write(sblk * bs as u64, &blkbuf[..bs]) {
            return None;
        }
        Some(Ext2Fs {
            io,
            sb,
            cache: core::array::from_fn(|_| None),
            clock: 0,
            now: 0,
            fs_dirty: false,
        })
    }

    /// Timestamp stamped into inodes and the superblock.
    pub fn set_time(&mut self, secs: u32) {
        self.now = secs;
    }

    /// Read back the superblock (accessor for the follow-up VFS rung).
    #[allow(dead_code)]
    pub fn superblock(&self) -> Super {
        self.sb
    }

    fn bs(&self) -> u64 {
        self.sb.block_size() as u64
    }

    // ---- writeback block cache ----

    /// Ensure block `blk` is cached; return its slot. On a miss the
    /// LRU slot is evicted, writing it back first if dirty — a failed
    /// writeback restores the victim and fails the lookup, so a dirty
    /// block is never silently dropped.
    fn slot_for(&mut self, blk: u64) -> Option<usize> {
        for (i, e) in self.cache.iter_mut().enumerate() {
            if let Some(ent) = e {
                if ent.blk == blk {
                    self.clock += 1;
                    ent.used = self.clock;
                    return Some(i);
                }
            }
        }
        // Miss: empty slot first, else the least-recently-used one.
        let mut victim = 0usize;
        let mut victim_used = u64::MAX;
        for (i, e) in self.cache.iter().enumerate() {
            match e {
                None => {
                    victim = i;
                    break;
                }
                Some(ent) if ent.used < victim_used => {
                    victim = i;
                    victim_used = ent.used;
                }
                _ => {}
            }
        }
        if let Some(ent) = self.cache[victim].take() {
            if ent.dirty {
                let bs = self.bs();
                let off = ent.blk.checked_mul(bs)?;
                if !self.io.write(off, &ent.data[..bs as usize]) {
                    self.cache[victim] = Some(ent);
                    return None;
                }
            }
        }
        let bs = self.bs() as usize;
        let mut data = [0u8; MAX_BLOCK];
        if !self.io.read(blk * bs as u64, &mut data[..bs]) {
            return None;
        }
        self.clock += 1;
        self.cache[victim] = Some(CacheEnt {
            blk,
            dirty: false,
            used: self.clock,
            data,
        });
        Some(victim)
    }

    /// Cached block contents (first `block_size` bytes), if the slot
    /// is occupied.
    fn blk(&self, slot: usize) -> Option<&[u8]> {
        let bs = self.sb.block_size() as usize;
        self.cache.get(slot)?.as_ref().map(|e| &e.data[..bs])
    }

    fn blk_mut(&mut self, slot: usize) -> Option<&mut [u8]> {
        let bs = self.sb.block_size() as usize;
        self.cache
            .get_mut(slot)?
            .as_mut()
            .map(|e| &mut e.data[..bs])
    }

    fn mark_dirty(&mut self, slot: usize) {
        if let Some(Some(ent)) = self.cache.get_mut(slot) {
            ent.dirty = true;
        }
        // First dirt since open: keep the cached superblock's
        // VALID bit cleared too, so a later sync of the cached
        // superblock (free counters, wtime) can never resurrect
        // the clean mark while mounted.
        if !self.fs_dirty {
            self.fs_dirty = true;
            self.patch_sb_state(0);
        }
    }

    /// Write `state` into the cached superblock's `s_state` (and
    /// mark that block dirty) without re-entering `mark_dirty`.
    fn patch_sb_state(&mut self, state: u16) {
        let (blk, off) = self.sb_loc();
        let Some(s) = self.slot_for(blk) else {
            return;
        };
        if let Some(b) = self.blk_mut(s) {
            wr16(b, off + 58, state);
        }
        if let Some(Some(ent)) = self.cache.get_mut(s) {
            ent.dirty = true;
        }
    }

    /// Flush every dirty cache entry to the device, then the
    /// device's volatile cache. False if any device write or the
    /// device flush failed (dirty entries stay dirty for a retry).
    /// The filesystem stays marked not-clean while mounted —
    /// only `close()` (the unmount) marks it clean, like Linux
    /// ext2: more writes may follow a sync, so a sync must never
    /// claim the fs is clean.
    pub fn sync(&mut self) -> bool {
        let mut ok = true;
        let mut wrote = false;
        for i in 0..CACHE_SLOTS {
            let Some(ent) = self.cache[i].take() else {
                continue;
            };
            if !ent.dirty {
                self.cache[i] = Some(ent);
                continue;
            }
            let bs = self.bs();
            let off = match ent.blk.checked_mul(bs) {
                Some(o) => o,
                None => {
                    self.cache[i] = Some(ent);
                    ok = false;
                    continue;
                }
            };
            if self.io.write(off, &ent.data[..bs as usize]) {
                wrote = true;
                let mut ent = ent;
                ent.dirty = false;
                self.cache[i] = Some(ent);
            } else {
                self.cache[i] = Some(ent);
                ok = false;
            }
        }
        if !ok {
            return false;
        }
        // The blocks are on the device but may still sit in its
        // volatile write cache — flush it whenever this sync
        // moved anything (or has a dirty fs to make durable).
        if (wrote || self.fs_dirty) && !self.io.flush() {
            return false;
        }
        true
    }

    /// (free blocks, free inodes) from the superblock plus the
    /// used-directory count of group 0, read through the cache
    /// (so it sees un-synced updates). Test/diagnostic aid.
    #[cfg(test)]
    pub fn free_counts(&mut self) -> Option<(u32, u32, u32)> {
        let (blk, off) = self.sb_loc();
        let s = self.slot_for(blk)?;
        let b = self.blk(s)?;
        let fb = rd32(b, off + 12)?;
        let fi = rd32(b, off + 16)?;
        let (_, _, ud) = self.group_free(0)?;
        Some((fb, fi, ud as u32))
    }

    /// Number of dirty cache entries (test/diagnostic aid).
    #[cfg(test)]
    pub fn dirty_count(&self) -> usize {
        self.cache
            .iter()
            .filter(|e| e.as_ref().is_some_and(|ent| ent.dirty))
            .count()
    }

    // ---- superblock / group descriptor updates (via the cache) ----

    /// Block holding byte 1024 (the superblock) and its offset inside
    /// that block: block 1 at 1 KiB, block 0 at 2/4 KiB.
    fn sb_loc(&self) -> (u64, usize) {
        let bs = self.bs();
        (1024 / bs, (1024 % bs) as usize)
    }

    /// Adjust the free block/inode counters in the superblock and
    /// stamp `s_wtime`. Deltas are checked: counts never go negative
    /// or wrap.
    fn patch_sb_free(&mut self, d_blocks: i64, d_inodes: i64) -> Option<()> {
        let (blk, off) = self.sb_loc();
        let s = self.slot_for(blk)?;
        let (fb, fi) = {
            let b = self.blk(s)?;
            (rd32(b, off + 12)?, rd32(b, off + 16)?)
        };
        let nfb = fb as i64 + d_blocks;
        let nfi = fi as i64 + d_inodes;
        if !(0..=u32::MAX as i64).contains(&nfb) || !(0..=u32::MAX as i64).contains(&nfi) {
            return None;
        }
        let now = self.now;
        {
            let b = self.blk_mut(s)?;
            wr32(b, off + 12, nfb as u32);
            wr32(b, off + 16, nfi as u32);
            wr32(b, off + 48, now);
        }
        self.mark_dirty(s);
        Some(())
    }

    /// Block/offset of group `g`'s descriptor inside the GDT.
    fn group_loc(&self, g: u32) -> Option<(u64, usize)> {
        let bs = self.bs();
        let byte_off = (self.sb.gdt_block() as u64)
            .checked_mul(bs)?
            .checked_add((g as u64).checked_mul(self.sb.desc_size as u64)?)?;
        Some((byte_off / bs, (byte_off % bs) as usize))
    }

    /// The group's bitmap/table blocks plus its free counts, read
    /// through the cache (never by raw I/O — the cached descriptor
    /// may be newer than the device).
    fn group_info(&mut self, g: u32) -> Option<ext2::Group> {
        if g >= self.sb.groups() {
            return None;
        }
        let (blk, off) = self.group_loc(g)?;
        let s = self.slot_for(blk)?;
        let b = self.blk(s)?;
        let lo = |o: usize| rd32(b, o).unwrap_or(0) as u64;
        Some(ext2::Group {
            block_bitmap: lo(off),
            inode_bitmap: lo(off + 4),
            inode_table: lo(off + 8),
        })
    }

    fn group_free(&mut self, g: u32) -> Option<(u16, u16, u16)> {
        if g >= self.sb.groups() {
            return None;
        }
        let (blk, off) = self.group_loc(g)?;
        let s = self.slot_for(blk)?;
        let b = self.blk(s)?;
        Some((rd16(b, off + 12)?, rd16(b, off + 14)?, rd16(b, off + 16)?))
    }

    /// Adjust a group's free block/inode counts and used-dir count.
    fn patch_group_free(
        &mut self,
        g: u32,
        d_blocks: i64,
        d_inodes: i64,
        d_dirs: i64,
    ) -> Option<()> {
        let (fb, fi, ud) = self.group_free(g)?;
        let nfb = fb as i64 + d_blocks;
        let nfi = fi as i64 + d_inodes;
        let nud = ud as i64 + d_dirs;
        if !(0..=u16::MAX as i64).contains(&nfb)
            || !(0..=u16::MAX as i64).contains(&nfi)
            || !(0..=u16::MAX as i64).contains(&nud)
        {
            return None;
        }
        let (blk, off) = self.group_loc(g)?;
        let s = self.slot_for(blk)?;
        {
            let b = self.blk_mut(s)?;
            wr16(b, off + 12, nfb as u16);
            wr16(b, off + 14, nfi as u16);
            wr16(b, off + 16, nud as u16);
        }
        self.mark_dirty(s);
        Some(())
    }

    // ---- bitmap allocation ----

    /// Allocate the first zero bit of the bitmap in block `bitmap_blk`
    /// (LSB-first, as on disk). Returns the bit index (< `nbits`).
    fn bitmap_alloc(&mut self, bitmap_blk: u64, nbits: u32) -> Option<u32> {
        let s = self.slot_for(bitmap_blk)?;
        let bs = self.bs() as usize;
        let nbytes = (nbits as usize).div_ceil(8).min(bs);
        let mut found = None;
        {
            let b = self.blk(s)?;
            for (byte, &v) in b.iter().enumerate().take(nbytes) {
                if v == 0xff {
                    continue;
                }
                for bit in 0..8u32 {
                    let idx = byte as u32 * 8 + bit;
                    if idx >= nbits {
                        break;
                    }
                    if v & (1u8 << bit) == 0 {
                        found = Some(idx);
                        break;
                    }
                }
                if found.is_some() {
                    break;
                }
            }
        }
        let idx = found?;
        {
            let b = self.blk_mut(s)?;
            let byte = (idx / 8) as usize;
            let bit = idx % 8;
            b[byte] |= 1u8 << bit;
        }
        self.mark_dirty(s);
        Some(idx)
    }

    fn bitmap_free(&mut self, bitmap_blk: u64, idx: u32) -> Option<()> {
        let s = self.slot_for(bitmap_blk)?;
        {
            let b = self.blk_mut(s)?;
            let byte = (idx / 8) as usize;
            let bit = idx % 8;
            let v = b.get_mut(byte)?;
            *v &= !(1u8 << bit);
        }
        self.mark_dirty(s);
        Some(())
    }

    /// Allocate one data block anywhere in the fs (first-fit across
    /// groups). Updates the bitmap and both free-block counters.
    pub fn alloc_block(&mut self) -> Option<u64> {
        let ng = self.sb.groups();
        let bpg = self.sb.blocks_per_group;
        for g in 0..ng {
            let (fb, _, _) = self.group_free(g)?;
            if fb == 0 {
                continue;
            }
            let grp = self.group_info(g)?;
            let idx = self.bitmap_alloc(grp.block_bitmap, bpg)?;
            let phys = self.sb.first_data_block as u64 + g as u64 * bpg as u64 + idx as u64;
            if phys >= self.sb.blocks as u64 {
                // Bitmap bit past the end of the fs (corrupt image):
                // roll the allocation back.
                self.bitmap_free(grp.block_bitmap, idx)?;
                return None;
            }
            self.patch_group_free(g, -1, 0, 0)?;
            self.patch_sb_free(-1, 0)?;
            return Some(phys);
        }
        None
    }

    /// Free a data block. Counters go back up; the block's old bytes
    /// are left until reuse (same as Linux — no scrub on free).
    pub fn free_block(&mut self, phys: u64) -> Option<()> {
        let first = self.sb.first_data_block as u64;
        let bpg = self.sb.blocks_per_group as u64;
        if phys < first || phys >= self.sb.blocks as u64 || bpg == 0 {
            return None;
        }
        let rel = phys - first;
        let g = (rel / bpg) as u32;
        let idx = (rel % bpg) as u32;
        let grp = self.group_info(g)?;
        self.bitmap_free(grp.block_bitmap, idx)?;
        self.patch_group_free(g, 1, 0, 0)?;
        self.patch_sb_free(1, 0)?;
        Some(())
    }

    /// Allocate one inode (first-fit). Returns the 1-based inode
    /// number; never a reserved inode below `s_first_ino`.
    pub fn alloc_inode(&mut self) -> Option<u32> {
        let ng = self.sb.groups();
        let ipg = self.sb.inodes_per_group;
        for g in 0..ng {
            let (_, fi, _) = self.group_free(g)?;
            if fi == 0 {
                continue;
            }
            let grp = self.group_info(g)?;
            let idx = self.bitmap_alloc(grp.inode_bitmap, ipg)?;
            let ino = g * ipg + idx + 1;
            if ino < self.sb.first_ino || ino > self.sb.inodes {
                self.bitmap_free(grp.inode_bitmap, idx)?;
                return None;
            }
            self.patch_group_free(g, 0, -1, 0)?;
            self.patch_sb_free(0, -1)?;
            return Some(ino);
        }
        None
    }

    /// Free an inode: zero its slot (with `dtime` stamped), clear
    /// the bitmap bit, restore both free-inode counters.
    pub fn free_inode(&mut self, ino: u32) -> Option<()> {
        let ipg = self.sb.inodes_per_group;
        if ino == 0 || ino > self.sb.inodes || ipg == 0 {
            return None;
        }
        let g = (ino - 1) / ipg;
        let idx = (ino - 1) % ipg;
        // Zero the slot first so a later e2fsck never sees stale
        // contents on a free inode; dtime records the deletion.
        let mut raw = [0u8; MAX_INODE_SIZE];
        wr32(&mut raw, 20, self.now); // i_dtime
        self.write_inode_raw(ino, &raw)?;
        let grp = self.group_info(g)?;
        self.bitmap_free(grp.inode_bitmap, idx)?;
        self.patch_group_free(g, 0, 1, 0)?;
        self.patch_sb_free(0, 1)?;
        Some(())
    }
}

impl<I: BlockIoMut> Ext2Fs<I> {
    // ---- inodes ----

    /// Block and byte offset of inode `ino`'s slot in the table.
    /// An inode never straddles a block: `inode_size` is a power of
    /// two no larger than the block size (enforced by parse_super).
    fn inode_loc(&mut self, ino: u32) -> Option<(u64, usize)> {
        let ipg = self.sb.inodes_per_group;
        if ino == 0 || ino > self.sb.inodes || ipg == 0 {
            return None;
        }
        let g = (ino - 1) / ipg;
        let idx = (ino - 1) % ipg;
        let grp = self.group_info(g)?;
        let bs = self.bs();
        let byte_off = grp
            .inode_table
            .checked_mul(bs)?
            .checked_add(idx as u64 * self.sb.inode_size as u64)?;
        Some((byte_off / bs, (byte_off % bs) as usize))
    }

    /// Raw inode bytes (up to `inode_size`, zero-padded to 256).
    pub fn read_inode_raw(&mut self, ino: u32) -> Option<[u8; MAX_INODE_SIZE]> {
        let (blk, off) = self.inode_loc(ino)?;
        let s = self.slot_for(blk)?;
        let b = self.blk(s)?;
        let isz = self.sb.inode_size as usize;
        if off + isz > b.len() {
            return None;
        }
        let mut raw = [0u8; MAX_INODE_SIZE];
        raw[..isz].copy_from_slice(&b[off..off + isz]);
        Some(raw)
    }

    /// Write raw inode bytes (`raw[..inode_size]`); the slot is
    /// marked dirty, so the write lands on `sync()`.
    pub fn write_inode_raw(&mut self, ino: u32, raw: &[u8]) -> Option<()> {
        let (blk, off) = self.inode_loc(ino)?;
        let isz = self.sb.inode_size as usize;
        if raw.len() < isz {
            return None;
        }
        let s = self.slot_for(blk)?;
        {
            let b = self.blk_mut(s)?;
            if off + isz > b.len() {
                return None;
            }
            b[off..off + isz].copy_from_slice(&raw[..isz]);
        }
        self.mark_dirty(s);
        Some(())
    }

    /// Parse the fields `block_map` needs out of a raw inode.
    fn parse_inode(raw: &[u8; MAX_INODE_SIZE]) -> Option<ext2::Inode> {
        let mode = rd16(raw, 0)?;
        let size = rd32(raw, 4)? as u64
            | if mode & 0xf000 == 0x8000 {
                (rd32(raw, 108)? as u64) << 32
            } else {
                0
            };
        let mut iblock = [0u8; 60];
        iblock.copy_from_slice(&raw[40..100]);
        Some(ext2::Inode {
            mode,
            flags: rd32(raw, 32)?,
            size,
            iblock,
        })
    }

    /// The reader's `Inode` for `ino`, through the cache (never raw
    /// I/O — a freshly written inode may only exist in the cache).
    pub fn read_inode(&mut self, ino: u32) -> Option<ext2::Inode> {
        let raw = self.read_inode_raw(ino)?;
        Self::parse_inode(&raw)
    }

    // ---- block map (direct + single indirect, through the cache) ----

    /// Logical -> physical block, 0 for a hole. `None` on a corrupt
    /// inode, an extents/inline inode, or a double-indirect range
    /// (out of scope for this rung).
    pub fn map_read(&mut self, ino: u32, lblock: u32) -> Option<u64> {
        let node = self.read_inode(ino)?;
        if node.flags & EXT4_EXTENTS_FL != 0 {
            return None;
        }
        let bs = self.sb.block_size();
        let per = bs / 4;
        let direct = |i: usize| -> Option<u64> { Some(rd32(&node.iblock, i * 4)? as u64) };
        if lblock < 12 {
            return direct(lblock as usize);
        }
        let l = lblock - 12;
        if l >= per {
            return None; // double indirect: not implemented
        }
        let ind = direct(12)?;
        if ind == 0 {
            return Some(0);
        }
        let s = self.slot_for(ind)?;
        let b = self.blk(s)?;
        let off = l as usize * 4;
        Some(rd32(b, off)? as u64)
    }

    /// Logical -> physical block, allocating the data block (and the
    /// single-indirect block, zeroed, if needed) on a hole. Updates
    /// `i_blocks` for every block allocated. `None` past the
    /// single-indirect range or on allocation failure.
    pub fn map_alloc(&mut self, ino: u32, lblock: u32) -> Option<u64> {
        let phys = self.map_read(ino, lblock)?;
        if phys != 0 {
            return Some(phys);
        }
        let bs = self.sb.block_size();
        let per = bs / 4;
        let mut raw = self.read_inode_raw(ino)?;
        let blocks512 = rd32(&raw, 28)? as u64;
        if lblock < 12 {
            let data = self.alloc_block()?;
            wr32(&mut raw, 40 + lblock as usize * 4, data as u32);
            wr32(&mut raw, 28, (blocks512 + bs as u64 / 512) as u32);
            self.write_inode_raw(ino, &raw)?;
            return Some(data);
        }
        let l = lblock - 12;
        if l >= per {
            return None; // double indirect: not implemented
        }
        let mut ind = rd32(&raw, 40 + 12 * 4)? as u64;
        let mut fresh_ind = false;
        if ind == 0 {
            ind = self.alloc_block()?;
            fresh_ind = true;
            // Zero the fresh indirect block through the cache.
            let s = self.slot_for(ind)?;
            {
                let b = self.blk_mut(s)?;
                b.fill(0);
            }
            self.mark_dirty(s);
            wr32(&mut raw, 40 + 12 * 4, ind as u32);
            wr32(&mut raw, 28, (blocks512 + bs as u64 / 512) as u32);
        }
        let Some(data) = self.alloc_block() else {
            if fresh_ind {
                let _ = self.free_block(ind);
            }
            return None;
        };
        let s = self.slot_for(ind)?;
        {
            let b = self.blk_mut(s)?;
            wr32(b, l as usize * 4, data as u32);
        }
        self.mark_dirty(s);
        let blocks512 = rd32(&raw, 28)? as u64;
        wr32(&mut raw, 28, (blocks512 + bs as u64 / 512) as u32);
        self.write_inode_raw(ino, &raw)?;
        Some(data)
    }

    /// Free every data block of `ino` plus its indirect block, and
    /// zero the map/size/`i_blocks` fields. The inode itself stays
    /// allocated — the caller frees it with `free_inode`.
    fn free_map(&mut self, ino: u32) -> Option<()> {
        let node = self.read_inode(ino)?;
        if node.flags & EXT4_EXTENTS_FL != 0 {
            return None;
        }
        let bs = self.sb.block_size();
        let per = bs / 4;
        let nblocks = node.size.div_ceil(bs as u64);
        let mut ind: u64 = 0;
        for lb in 0..nblocks {
            let phys = if lb < 12 {
                rd32(&node.iblock, lb as usize * 4)? as u64
            } else if lb - 12 < per as u64 {
                if ind == 0 {
                    ind = rd32(&node.iblock, 12 * 4)? as u64;
                    if ind == 0 {
                        continue;
                    }
                }
                let s = self.slot_for(ind)?;
                let b = self.blk(s)?;
                rd32(b, (lb - 12) as usize * 4)? as u64
            } else {
                // Double-indirect range: unreachable for files this
                // writer can create (map_alloc refuses them), but a
                // foreign file could carry one — refuse rather than
                // leak its blocks silently.
                return None;
            };
            if phys != 0 {
                self.free_block(phys)?;
            }
        }
        if ind != 0 {
            self.free_block(ind)?;
        }
        let mut raw = self.read_inode_raw(ino)?;
        raw[40..100].fill(0);
        wr32(&mut raw, 4, 0);
        wr32(&mut raw, 108, 0);
        wr32(&mut raw, 28, 0);
        self.write_inode_raw(ino, &raw)?;
        Some(())
    }

    // ---- directories (through the cache) ----

    /// Number of blocks a directory of `size` bytes spans.
    fn dir_blocks(&self, size: u64) -> u64 {
        size.div_ceil(self.bs())
    }

    /// Look up `name` in directory `dir_ino`. Same entry validation
    /// as the reader (`rec_len` aligned and in-block, no NUL or `/`
    /// in names).
    pub fn dir_lookup(&mut self, dir_ino: u32, name: &[u8]) -> Option<u32> {
        let node = self.read_inode(dir_ino)?;
        if !node.is_dir() || name.is_empty() || name.len() > 255 {
            return None;
        }
        let bs = self.sb.block_size() as usize;
        let nblocks = self.dir_blocks(node.size);
        for lb in 0..nblocks {
            let phys = self.map_read(dir_ino, lb as u32)?;
            if phys == 0 {
                continue;
            }
            let s = self.slot_for(phys)?;
            let b = self.blk(s)?;
            let mut off = 0usize;
            while off + 8 <= bs {
                let e_ino = rd32(b, off)?;
                let rec_len = rd16(b, off + 4)? as usize;
                let name_len = b[off + 6] as usize;
                if rec_len < 8 || rec_len & 3 != 0 || off + rec_len > bs {
                    break;
                }
                if e_ino != 0
                    && name_len > 0
                    && 8 + name_len <= rec_len
                    && &b[off + 8..off + 8 + name_len] == name
                {
                    return Some(e_ino);
                }
                off += rec_len;
            }
        }
        None
    }

    /// Insert (`name` -> `ino`) into directory `dir_ino`. Steals the
    /// slack of the last entry of a block when it fits; otherwise
    /// appends a fresh block to the directory. `ftype` is stored only
    /// when the fs carries `INCOMPAT_FILETYPE`.
    pub fn dir_insert(&mut self, dir_ino: u32, name: &[u8], ino: u32, ftype: u8) -> Option<()> {
        if name.is_empty()
            || name.len() > 255
            || name.contains(&0)
            || name.contains(&b'/')
            || ino == 0
        {
            return None;
        }
        let node = self.read_inode(dir_ino)?;
        if !node.is_dir() {
            return None;
        }
        let bs = self.sb.block_size() as usize;
        let need = (8 + name.len()).div_ceil(4) * 4;
        let store_ftype = self.sb.incompat & INCOMPAT_FILETYPE != 0;
        let nblocks = self.dir_blocks(node.size);
        for lb in 0..nblocks {
            let phys = self.map_read(dir_ino, lb as u32)?;
            if phys == 0 {
                continue;
            }
            let s = self.slot_for(phys)?;
            let mut off = 0usize;
            let mut placed = false;
            while off + 8 <= bs {
                let (e_ino, rec_len, name_len) = {
                    let b = self.blk(s)?;
                    (
                        rd32(b, off)?,
                        rd16(b, off + 4)? as usize,
                        b[off + 6] as usize,
                    )
                };
                if rec_len < 8 || rec_len & 3 != 0 || off + rec_len > bs {
                    break;
                }
                let actual = (8 + name_len).div_ceil(4) * 4;
                if actual > rec_len {
                    break; // corrupt entry: name overruns its record
                }
                // A deleted entry (ino 0) is all slack, and the new
                // entry takes its place; a live entry keeps its
                // actual length and the new entry takes the tail.
                let (at, at_len) = if e_ino == 0 {
                    (off, rec_len)
                } else {
                    (off + actual, rec_len - actual)
                };
                if at_len >= need {
                    {
                        let b = self.blk_mut(s)?;
                        if e_ino != 0 {
                            wr16(b, off + 4, actual as u16);
                        }
                        wr32(b, at, ino);
                        wr16(b, at + 4, at_len as u16);
                        b[at + 6] = name.len() as u8;
                        b[at + 7] = if store_ftype { ftype } else { 0 };
                        b[at + 8..at + 8 + name.len()].copy_from_slice(name);
                    }
                    self.mark_dirty(s);
                    placed = true;
                    break;
                }
                off += rec_len;
            }
            if placed {
                return Some(());
            }
        }
        // No slack anywhere: append a fresh block whose first (and
        // only) entry is the new one, spanning the whole block.
        let phys = self.map_alloc(dir_ino, nblocks as u32)?;
        let s = self.slot_for(phys)?;
        {
            let b = self.blk_mut(s)?;
            b.fill(0);
            wr32(b, 0, ino);
            wr16(b, 4, bs as u16);
            b[6] = name.len() as u8;
            b[7] = if store_ftype { ftype } else { 0 };
            b[8..8 + name.len()].copy_from_slice(name);
        }
        self.mark_dirty(s);
        let mut raw = self.read_inode_raw(dir_ino)?;
        let size = rd32(&raw, 4)? as u64 + bs as u64;
        wr32(&mut raw, 4, size as u32);
        wr32(&mut raw, 16, self.now); // mtime
        wr32(&mut raw, 12, self.now); // ctime
        self.write_inode_raw(dir_ino, &raw)?;
        Some(())
    }

    /// Remove `name` from directory `dir_ino`, returning the inode
    /// number it pointed at. The freed record merges into the
    /// previous entry; a first-in-block entry is zeroed in place
    /// (a deleted entry, which the reader and e2fsck both skip).
    /// Refuses `.` and `..`.
    pub fn dir_remove(&mut self, dir_ino: u32, name: &[u8]) -> Option<u32> {
        if name == b"." || name == b".." || name.is_empty() {
            return None;
        }
        let node = self.read_inode(dir_ino)?;
        if !node.is_dir() {
            return None;
        }
        let bs = self.sb.block_size() as usize;
        let nblocks = self.dir_blocks(node.size);
        for lb in 0..nblocks {
            let phys = self.map_read(dir_ino, lb as u32)?;
            if phys == 0 {
                continue;
            }
            let s = self.slot_for(phys)?;
            let mut off = 0usize;
            let mut prev: Option<usize> = None;
            while off + 8 <= bs {
                let (e_ino, rec_len, name_len) = {
                    let b = self.blk(s)?;
                    (
                        rd32(b, off)?,
                        rd16(b, off + 4)? as usize,
                        b[off + 6] as usize,
                    )
                };
                if rec_len < 8 || rec_len & 3 != 0 || off + rec_len > bs {
                    break;
                }
                if e_ino != 0 && name_len > 0 && 8 + name_len <= rec_len && {
                    let b = self.blk(s)?;
                    &b[off + 8..off + 8 + name_len] == name
                } {
                    match prev {
                        Some(p) => {
                            let prev_len = {
                                let b = self.blk(s)?;
                                rd16(b, p + 4)? as usize
                            };
                            let b = self.blk_mut(s)?;
                            wr16(b, p + 4, (prev_len + rec_len) as u16);
                        }
                        None => {
                            let b = self.blk_mut(s)?;
                            wr32(b, off, 0);
                        }
                    }
                    self.mark_dirty(s);
                    return Some(e_ino);
                }
                prev = Some(off);
                off += rec_len;
            }
        }
        None
    }
}

impl<I: BlockIoMut> Ext2Fs<I> {
    // ---- file operations ----

    /// Create a regular file `name` in directory `dir_ino` with
    /// permission bits `mode` (e.g. 0o644). Returns the new inode.
    /// `None` if the name exists, is invalid, or allocation fails.
    pub fn create_file(&mut self, dir_ino: u32, name: &[u8], mode: u16) -> Option<u32> {
        // Parent first: dir_lookup answers None both for "absent"
        // and for "error", so existence is only a plain is_some()
        // once the parent is known to be a directory.
        let parent = self.read_inode(dir_ino)?;
        if !parent.is_dir() {
            return None;
        }
        if self.dir_lookup(dir_ino, name).is_some() {
            return None;
        }
        let ino = self.alloc_inode()?;
        let mut raw = [0u8; MAX_INODE_SIZE];
        wr16(&mut raw, 0, 0x8000 | (mode & 0o7777));
        wr16(&mut raw, 26, 1); // i_links_count
        wr32(&mut raw, 8, self.now); // atime
        wr32(&mut raw, 12, self.now); // ctime
        wr32(&mut raw, 16, self.now); // mtime
        self.write_inode_raw(ino, &raw)?;
        if self.dir_insert(dir_ino, name, ino, FT_REG).is_none() {
            // Roll back: the directory could not take the entry.
            self.free_inode(ino)?;
            return None;
        }
        let mut praw = self.read_inode_raw(dir_ino)?;
        wr32(&mut praw, 16, self.now);
        wr32(&mut praw, 12, self.now);
        self.write_inode_raw(dir_ino, &praw)?;
        Some(ino)
    }

    /// Create a subdirectory `name` in `dir_ino`. Returns the new
    /// inode. The new dir gets `.`/`..`, `links = 2`, and the parent
    /// gains one link (its `..`); the group's used-dir count goes up.
    pub fn mkdir(&mut self, dir_ino: u32, name: &[u8], mode: u16) -> Option<u32> {
        let parent = self.read_inode(dir_ino)?;
        if !parent.is_dir() {
            return None;
        }
        if self.dir_lookup(dir_ino, name).is_some() {
            return None;
        }
        let ino = self.alloc_inode()?;
        let data = self.alloc_block()?;
        let bs = self.sb.block_size() as usize;
        let ftype = if self.sb.incompat & INCOMPAT_FILETYPE != 0 {
            FT_DIR
        } else {
            0
        };
        // Initialise the directory block: "." then ".." spanning the
        // rest of the block.
        let s = self.slot_for(data)?;
        {
            let b = self.blk_mut(s)?;
            b.fill(0);
            wr32(b, 0, ino);
            wr16(b, 4, 12);
            b[6] = 1;
            b[7] = ftype;
            b[8] = b'.';
            wr32(b, 12, dir_ino);
            wr16(b, 16, (bs - 12) as u16);
            b[18] = 2;
            b[19] = ftype;
            b[20] = b'.';
            b[21] = b'.';
        }
        self.mark_dirty(s);
        let mut raw = [0u8; MAX_INODE_SIZE];
        wr16(&mut raw, 0, 0x4000 | (mode & 0o7777));
        wr32(&mut raw, 4, bs as u32); // size
        wr32(&mut raw, 8, self.now);
        wr32(&mut raw, 12, self.now);
        wr32(&mut raw, 16, self.now);
        wr16(&mut raw, 26, 2); // links: . and parent's ..
        wr32(&mut raw, 28, (bs / 512) as u32); // i_blocks
        wr32(&mut raw, 40, data as u32); // i_block[0]
        self.write_inode_raw(ino, &raw)?;
        if self.dir_insert(dir_ino, name, ino, FT_DIR).is_none() {
            let _ = self.free_block(data);
            let _ = self.free_inode(ino);
            return None;
        }
        // Parent gains the ".." link; the new dir's own group gains
        // a directory (used_dirs counts inodes, not parents).
        let mut praw = self.read_inode_raw(dir_ino)?;
        let links = rd16(&praw, 26)?;
        wr16(&mut praw, 26, links.saturating_add(1));
        wr32(&mut praw, 16, self.now);
        wr32(&mut praw, 12, self.now);
        self.write_inode_raw(dir_ino, &praw)?;
        let g = (ino - 1) / self.sb.inodes_per_group;
        self.patch_group_free(g, 0, 0, 1)?;
        Some(ino)
    }

    /// Write `data` at byte `offset` of regular file `ino`,
    /// allocating blocks as needed (holes stay sparse). Returns the
    /// bytes written. Partial blocks are read-modify-written through
    /// the cache.
    pub fn write_file(&mut self, ino: u32, offset: u64, data: &[u8]) -> Option<usize> {
        let node = self.read_inode(ino)?;
        if node.is_dir() {
            return None;
        }
        if data.is_empty() {
            return Some(0);
        }
        let bs = self.bs();
        let mut done = 0usize;
        while done < data.len() {
            let pos = offset + done as u64;
            let lblock = (pos / bs) as u32;
            let within = (pos % bs) as usize;
            let take = ((bs as usize) - within).min(data.len() - done);
            let phys = self.map_alloc(ino, lblock)?;
            let s = self.slot_for(phys)?;
            {
                let b = self.blk_mut(s)?;
                b[within..within + take].copy_from_slice(&data[done..done + take]);
            }
            self.mark_dirty(s);
            done += take;
        }
        let end = offset + done as u64;
        if end > node.size {
            let mut raw = self.read_inode_raw(ino)?;
            wr32(&mut raw, 4, end as u32);
            if node.mode & 0xf000 == 0x8000 {
                wr32(&mut raw, 108, (end >> 32) as u32);
            }
            wr32(&mut raw, 16, self.now); // mtime
            wr32(&mut raw, 12, self.now); // ctime
            self.write_inode_raw(ino, &raw)?;
        }
        Some(done)
    }

    /// Read up to `out.len()` bytes of `ino` at `offset`, through
    /// the cache — so it sees un-synced writes. Holes read as zeros
    /// (Linux semantics), unlike the reader's stop-at-hole.
    pub fn read_file_cached(&mut self, ino: u32, offset: u64, out: &mut [u8]) -> Option<usize> {
        let node = self.read_inode(ino)?;
        if node.is_dir() || offset >= node.size {
            return Some(0);
        }
        let bs = self.bs();
        let want = node.size.saturating_sub(offset).min(out.len() as u64) as usize;
        let mut done = 0usize;
        while done < want {
            let pos = offset + done as u64;
            let lblock = (pos / bs) as u32;
            let within = (pos % bs) as usize;
            let take = ((bs as usize) - within).min(want - done);
            let phys = self.map_read(ino, lblock)?;
            if phys == 0 {
                out[done..done + take].fill(0);
            } else {
                let s = self.slot_for(phys)?;
                let b = self.blk(s)?;
                out[done..done + take].copy_from_slice(&b[within..within + take]);
            }
            done += take;
        }
        Some(done)
    }

    /// Unlink `name` from directory `dir_ino`. Refuses directories
    /// (use `rmdir`). When the last link goes away the data blocks,
    /// indirect block and inode are freed.
    pub fn unlink(&mut self, dir_ino: u32, name: &[u8]) -> Option<()> {
        let ino = self.dir_lookup(dir_ino, name)?;
        let node = self.read_inode(ino)?;
        if node.is_dir() {
            return None;
        }
        let mut raw = self.read_inode_raw(ino)?;
        let links = rd16(&raw, 26)?;
        if links > 1 {
            // No blocks are freed, so no map check is needed.
            self.dir_remove(dir_ino, name)?;
            wr16(&mut raw, 26, links - 1);
            wr32(&mut raw, 12, self.now);
            self.write_inode_raw(ino, &raw)?;
        } else {
            // Last link: the map must be fully freeable BEFORE the
            // entry goes — free_map bails at the first
            // double-indirect logical block even when nothing is
            // allocated there, so a late refusal would leave freed
            // blocks still referenced by the inode.
            if !Self::freeable(&self.sb, &node) {
                return None;
            }
            self.dir_remove(dir_ino, name)?;
            wr32(&mut raw, 20, self.now); // dtime
            self.write_inode_raw(ino, &raw)?;
            self.free_map(ino)?;
            self.free_inode(ino)?;
        }
        let mut praw = self.read_inode_raw(dir_ino)?;
        wr32(&mut praw, 16, self.now);
        wr32(&mut praw, 12, self.now);
        self.write_inode_raw(dir_ino, &praw)?;
        Some(())
    }

    /// True when `node`'s block map is within what this writer
    /// understands: no extents flag, no double/triple-indirect
    /// pointers. A foreign file can carry them; refusing beats
    /// freeing the wrong blocks (same contract as `free_map`).
    fn map_is_simple(node: &ext2::Inode) -> bool {
        if node.flags & EXT4_EXTENTS_FL != 0 {
            return false;
        }
        (rd32(&node.iblock, 13 * 4) == Some(0)) && (rd32(&node.iblock, 14 * 4) == Some(0))
    }

    /// True when `node` can be fully freed by this writer: a
    /// simple map (see `map_is_simple`) whose size fits the
    /// single-indirect capacity. `free_map` bails at the first
    /// double-indirect logical block even when nothing is
    /// allocated there, so callers must check first — a failed
    /// free after the directory entry is gone would leave freed
    /// blocks still referenced by the inode.
    fn freeable(sb: &Super, node: &ext2::Inode) -> bool {
        if !Self::map_is_simple(node) {
            return false;
        }
        let bs = sb.block_size() as u64;
        node.size <= (12 + bs / 4) * bs
    }

    /// True when directory `dir_ino` holds only `.` and `..`.
    /// A malformed entry fails the check (refuse rather than
    /// delete a directory whose contents we cannot see).
    fn dir_is_empty(&mut self, dir_ino: u32) -> Option<bool> {
        let node = self.read_inode(dir_ino)?;
        if !node.is_dir() || node.size == 0 || node.size % self.bs() != 0 {
            return None;
        }
        let bs = self.sb.block_size() as usize;
        let nblocks = self.dir_blocks(node.size);
        for lb in 0..nblocks {
            let phys = self.map_read(dir_ino, lb as u32)?;
            if phys == 0 {
                continue;
            }
            let s = self.slot_for(phys)?;
            let mut off = 0usize;
            while off + 8 <= bs {
                let (e_ino, rec_len, name_len) = {
                    let b = self.blk(s)?;
                    (
                        rd32(b, off)?,
                        rd16(b, off + 4)? as usize,
                        b[off + 6] as usize,
                    )
                };
                if rec_len < 8 || rec_len & 3 != 0 || off + rec_len > bs {
                    return None;
                }
                if e_ino != 0 && name_len > 0 && 8 + name_len <= rec_len && {
                    let b = self.blk(s)?;
                    let nm = &b[off + 8..off + 8 + name_len];
                    nm != b"." && nm != b".."
                } {
                    return Some(false);
                }
                off += rec_len;
            }
        }
        Some(true)
    }

    /// Remove the empty subdirectory `name` from `dir_ino`
    /// (Linux `rmdir(2)` on disk). Frees the directory's blocks
    /// and inode, drops the parent's `..` link and the group's
    /// used-directory count. Refuses non-directories, non-empty
    /// directories, `.`/`..`, and maps this writer cannot free.
    pub fn rmdir(&mut self, dir_ino: u32, name: &[u8]) -> Option<()> {
        if name == b"." || name == b".." || name.is_empty() {
            return None;
        }
        let ino = self.dir_lookup(dir_ino, name)?;
        let node = self.read_inode(ino)?;
        if !node.is_dir() || !Self::freeable(&self.sb, &node) {
            return None;
        }
        if !self.dir_is_empty(ino)? {
            return None; // ENOTEMPTY at the syscall layer
        }
        // The parent's link count and the group's used-directory
        // count must both be sane before anything is removed: the
        // parent drops by one (the child's `..` link) and the group
        // drops by one as well.
        let praw0 = self.read_inode_raw(dir_ino)?;
        let plinks = rd16(&praw0, 26)?;
        if plinks == 0 {
            return None;
        }
        let g = (ino - 1) / self.sb.inodes_per_group;
        let (_, _, used_dirs) = self.group_free(g)?;
        if used_dirs == 0 {
            return None;
        }
        self.dir_remove(dir_ino, name)?;
        // Free blocks, then the inode; restore the entry if either
        // step fails (same pattern as `unlink`'s dir case).
        let freed = self.free_map(ino).and_then(|()| self.free_inode(ino));
        if freed.is_none() {
            let _ = self.dir_insert(dir_ino, name, ino, FT_DIR);
            return None;
        }
        self.patch_group_free(g, 0, 0, -1)?;
        let mut praw = self.read_inode_raw(dir_ino)?;
        wr16(&mut praw, 26, plinks - 1);
        wr32(&mut praw, 16, self.now);
        wr32(&mut praw, 12, self.now);
        self.write_inode_raw(dir_ino, &praw)?;
        Some(())
    }

    /// Set regular file `ino` to `len` bytes (Linux `truncate(2)`
    /// on disk). Shrinking frees every data block at or past the
    /// new end — including the indirect block when it empties —
    /// and zeroes the tail of the last kept partial block.
    /// Growing only moves `i_size`: the new range is a hole and
    /// reads back as zeros (sparse, like `write_file` past EOF).
    /// Refuses directories, extents/double-indirect maps, and
    /// sizes past the single-indirect capacity (`EFBIG` upstream).
    pub fn truncate(&mut self, ino: u32, len: u64) -> Option<()> {
        let node = self.read_inode(ino)?;
        if !node.is_file() || !Self::map_is_simple(&node) {
            return None;
        }
        let bs = self.bs();
        let max = (12u64 + bs / 4).checked_mul(bs)?;
        if len > max {
            return None;
        }
        if len < node.size {
            // A shrink frees blocks, so the current size must fit
            // the single-indirect capacity too (see `freeable`).
            if node.size > max {
                return None;
            }
            self.truncate_shrink(ino, len)?;
        }
        let mut raw = self.read_inode_raw(ino)?;
        wr32(&mut raw, 4, len as u32);
        wr32(&mut raw, 108, (len >> 32) as u32);
        wr32(&mut raw, 16, self.now); // mtime
        wr32(&mut raw, 12, self.now); // ctime
        self.write_inode_raw(ino, &raw)?;
        Some(())
    }

    /// Shrink helper for `truncate`: free the data blocks at or
    /// past `len`, drop the indirect block when it empties, zero
    /// the tail of the last kept partial block, and debit
    /// `i_blocks`. The caller sets the new `i_size`.
    fn truncate_shrink(&mut self, ino: u32, len: u64) -> Option<()> {
        let node = self.read_inode(ino)?;
        let bs = self.bs();
        let nblocks = node.size.div_ceil(bs);
        let keep = len.div_ceil(bs);
        // 512 B sectors freed so far.
        let mut freed: u64 = 0;
        // Free the data blocks past the new end first, while every
        // map pointer is still in place for `map_read`.
        for lb in keep..nblocks {
            let phys = self.map_read(ino, lb as u32)?;
            if phys != 0 {
                self.free_block(phys)?;
                freed += bs / 512;
            }
        }
        // Indirect block: zero the freed entries, then drop the
        // block itself when nothing references it any more.
        let mut ind = rd32(&node.iblock, 12 * 4)? as u64;
        if ind != 0 {
            let s = self.slot_for(ind)?;
            {
                let b = self.blk_mut(s)?;
                let per = (bs / 4) as usize;
                let from = keep.saturating_sub(12) as usize;
                let upto = (nblocks.saturating_sub(12) as usize).min(per);
                for e in from..upto {
                    wr32(b, e * 4, 0);
                }
            }
            self.mark_dirty(s);
            let empty = {
                let b = self.blk(s)?;
                b.iter().all(|&x| x == 0)
            };
            if empty {
                self.free_block(ind)?;
                freed += bs / 512;
                ind = 0;
            }
        }
        // Rewrite the inode: clear the freed direct pointers (and
        // the indirect pointer when the block went away), debit
        // `i_blocks`, and zero the tail of the last kept block.
        let mut raw = self.read_inode_raw(ino)?;
        for lb in keep..nblocks.min(12) {
            wr32(&mut raw, 40 + lb as usize * 4, 0);
        }
        if ind == 0 {
            wr32(&mut raw, 40 + 12 * 4, 0);
        }
        let blocks512 = rd32(&raw, 28)? as u64;
        wr32(&mut raw, 28, blocks512.saturating_sub(freed) as u32);
        self.write_inode_raw(ino, &raw)?;
        if !len.is_multiple_of(bs) && keep > 0 {
            let phys = self.map_read(ino, (keep - 1) as u32)?;
            if phys != 0 {
                let s = self.slot_for(phys)?;
                {
                    let b = self.blk_mut(s)?;
                    let from = (len % bs) as usize;
                    b[from..].fill(0);
                }
                self.mark_dirty(s);
            }
        }
        Some(())
    }
    /// Unmount: final sync, then mark the filesystem clean
    /// (`s_state = 1`, `s_wtime` stamped) on disk. Takes `&mut`
    /// (not `self`) so a failed close keeps the fs usable — still
    /// dirty, still mounted. After a successful close the fs must
    /// not be used again (its on-disk state is clean but the
    /// in-memory cache may disagree). False if the final sync or
    /// the clean mark failed: the fs stays dirty and the next
    /// `open` refuses it until e2fsck.
    pub fn close(&mut self) -> bool {
        if !self.sync() {
            return false;
        }
        let (blk, off) = self.sb_loc();
        let bs = self.bs() as usize;
        let mut buf = [0u8; MAX_BLOCK];
        if !self.io.read(blk * self.bs(), &mut buf[..bs]) {
            return false;
        }
        wr16(&mut buf, off + 58, 1);
        wr32(&mut buf, off + 48, self.now);
        if !self.io.write(blk * self.bs(), &buf[..bs]) {
            return false;
        }
        // The clean mark itself must reach stable storage, or a
        // crash could resurrect the not-clean state (safe, but a
        // needless e2fsck) — flush before claiming unmounted.
        if !self.io.flush() {
            return false;
        }
        self.fs_dirty = false;
        true
    }


    /// (dirty blocks, dirty bytes) in the cache — the writeback
    /// policy's view of this fs. Public, not just tests: the kernel
    /// writeback layer accounts from it. Bytes are the cache
    /// footprint (dirty blocks x block size), not exact file bytes.
    pub fn dirty_stats(&self) -> (u64, u64) {
        let n = self
            .cache
            .iter()
            .filter(|e| e.as_ref().is_some_and(|ent| ent.dirty))
            .count() as u64;
        (n, n * self.bs())
    }

}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ext2::{MemIo, Super};

    /// A minimal hand-built ext2 image, 1 KiB blocks, 128 blocks,
    /// 128 inodes, 1 group: sb=1, gdt=2, block bitmap=3, inode
    /// bitmap=4, inode table=5..20, root dir=21. Root has "." and
    /// ".." only. Sized so the 70-file test fits (117 free inodes).
    fn mini_fs() -> Vec<u8> {
        let mut fs = vec![0u8; 128 * 1024];
        let sb = 1024;
        let w32 = |fs: &mut [u8], o: usize, v: u32| {
            fs[o..o + 4].copy_from_slice(&v.to_le_bytes());
        };
        let w16 = |fs: &mut [u8], o: usize, v: u16| {
            fs[o..o + 2].copy_from_slice(&v.to_le_bytes());
        };
        w32(&mut fs, sb, 128); // inodes
        w32(&mut fs, sb + 4, 128); // blocks
        w32(&mut fs, sb + 12, 106); // free blocks
        w32(&mut fs, sb + 16, 117); // free inodes (11 reserved)
        w32(&mut fs, sb + 20, 1); // first_data_block
        w32(&mut fs, sb + 24, 0); // log_bs
        w32(&mut fs, sb + 32, 128); // bpg
        w32(&mut fs, sb + 40, 128); // ipg
        w16(&mut fs, sb + 56, 0xef53); // magic
        w16(&mut fs, sb + 58, 1); // state clean
        w32(&mut fs, sb + 76, 1); // rev
        w32(&mut fs, sb + 84, 11); // first_ino
        w16(&mut fs, sb + 88, 128); // inode_size
        w32(&mut fs, sb + 96, 0x2); // incompat FILETYPE
                                    // group 0 descriptor at block 2
        let g = 2048;
        w32(&mut fs, g, 3); // block bitmap
        w32(&mut fs, g + 4, 4); // inode bitmap
        w32(&mut fs, g + 8, 5); // inode table
        w16(&mut fs, g + 12, 106); // free blocks
        w16(&mut fs, g + 14, 117); // free inodes (11 reserved)
        w16(&mut fs, g + 16, 1); // used dirs
                                 // block bitmap (block 3): bits 0..20 set (blocks 1..21 used)
        for i in 0..21u32 {
            fs[3 * 1024 + (i / 8) as usize] |= 1u8 << (i % 8);
        }
        // inode bitmap (block 4): bits 0..10 set (inodes 1..11
        // used — 1..10 are reserved, 11 is first_ino; the writer
        // must never hand out a reserved inode, so the fixture has
        // to mark them used exactly like mke2fs does.
        fs[4 * 1024] = 0xff;
        fs[4 * 1024 + 1] = 0x07;
        // root inode 2 at table block 5 + 128
        let i2 = 5 * 1024 + 128;
        w16(&mut fs, i2, 0x41ed);
        w32(&mut fs, i2 + 4, 1024); // size
        w16(&mut fs, i2 + 26, 2); // links
        w32(&mut fs, i2 + 28, 2); // i_blocks
        w32(&mut fs, i2 + 40, 21); // i_block[0]
                                   // root dir block 21: "." and ".."
        let d = 21 * 1024;
        w32(&mut fs, d, 2);
        w16(&mut fs, d + 4, 12);
        fs[d + 6] = 1;
        fs[d + 7] = 2;
        fs[d + 8] = b'.';
        w32(&mut fs, d + 12, 2);
        w16(&mut fs, d + 16, 1012);
        fs[d + 18] = 2;
        fs[d + 19] = 2;
        fs[d + 20] = b'.';
        fs[d + 21] = b'.';
        fs
    }

    fn open_mini(img: &mut [u8]) -> Ext2Fs<MemIoMut<'_>> {
        let mut fs = Ext2Fs::open(MemIoMut { data: img }).expect("mini fs opens for write");
        fs.set_time(1_700_000_000);
        fs
    }

    /// Verify through the independent read-only path after sync.
    fn read_back(img: &[u8], name: &[u8]) -> Option<Vec<u8>> {
        let mio = MemIo { data: img };
        let sb: Super = ext2::parse_super(&mio)?;
        let ino = ext2::lookup(&mio, &sb, 2, name)?;
        let node = ext2::inode(&mio, &sb, ino)?;
        let mut out = vec![0u8; node.size as usize];
        let n = ext2::read_file(&mio, &sb, ino, &mut out)?;
        out.truncate(n);
        Some(out)
    }

    #[test]
    fn open_gates() {
        let mut img = mini_fs();
        // Plain ext2 opens.
        assert!(open_mini(&mut img).sync());
        // Extents incompat -> refused.
        let mut bad = mini_fs();
        bad[1024 + 96..1024 + 100].copy_from_slice(&0x42u32.to_le_bytes());
        assert!(Ext2Fs::open(MemIoMut { data: &mut bad }).is_none());
        // Journal compat -> refused (ext3).
        let mut j = mini_fs();
        j[1024 + 92..1024 + 96].copy_from_slice(&0x4u32.to_le_bytes());
        assert!(Ext2Fs::open(MemIoMut { data: &mut j }).is_none());
        // Dirty state -> refused.
        let mut d = mini_fs();
        d[1024 + 58..1024 + 60].copy_from_slice(&2u16.to_le_bytes());
        assert!(Ext2Fs::open(MemIoMut { data: &mut d }).is_none());
    }

    fn sb_state(img: &[u8]) -> u16 {
        u16::from_le_bytes([img[1024 + 58], img[1024 + 59]])
    }

    #[test]
    fn state_transitions_not_clean_then_clean() {
        let mut img = mini_fs();
        // Open stamps not-clean eagerly, before any mutation:
        // a crash while mounted rw must not look clean.
        {
            let _fs = open_mini(&mut img);
            assert_eq!(sb_state(&img), 0);
        }
        // Dropped without close: still not-clean, fresh open
        // refuses until e2fsck (mark clean by hand here).
        assert!(Ext2Fs::open(MemIoMut { data: &mut img }).is_none());
        img[1024 + 58..1024 + 60].copy_from_slice(&1u16.to_le_bytes());
        // Write + sync, drop WITHOUT close: a sync never claims
        // the fs clean while mounted.
        {
            let mut fs = open_mini(&mut img);
            let ino = fs.create_file(2, b"s.txt", 0o644).expect("create");
            fs.write_file(ino, 0, b"state").expect("write");
            assert!(fs.sync());
            assert_eq!(sb_state(&img), 0);
        }
        assert!(Ext2Fs::open(MemIoMut { data: &mut img }).is_none());
        img[1024 + 58..1024 + 60].copy_from_slice(&1u16.to_le_bytes());
        // Close (unmount) marks clean and reopenable.
        {
            let mut fs = open_mini(&mut img);
            assert!(fs.close());
        }
        assert_eq!(sb_state(&img), 1);
        assert!(open_mini(&mut img).close());
        assert_eq!(sb_state(&img), 1);
    }

    /// MemIoMut wrapper counting device flushes, optionally
    /// failing them — the sync/close durability point.
    struct FlushIo<'a> {
        inner: MemIoMut<'a>,
        flushes: usize,
        fail_flush: bool,
    }
    impl BlockIo for FlushIo<'_> {
        fn len(&self) -> u64 {
            self.inner.len()
        }
        fn read(&self, off: u64, buf: &mut [u8]) -> bool {
            self.inner.read(off, buf)
        }
    }
    impl BlockIoMut for FlushIo<'_> {
        fn write(&mut self, off: u64, buf: &[u8]) -> bool {
            self.inner.write(off, buf)
        }
        fn flush(&mut self) -> bool {
            self.flushes += 1;
            !self.fail_flush
        }
    }

    #[test]
    fn sync_and_close_flush_device() {
        let mut img = mini_fs();
        let mut fs = Ext2Fs::open(FlushIo {
            inner: MemIoMut { data: &mut img },
            flushes: 0,
            fail_flush: false,
        })
        .expect("open");
        // Nothing dirty yet: sync moves nothing, no flush owed.
        assert!(fs.sync());
        assert_eq!(fs.io.flushes, 0);
        let ino = fs.create_file(2, b"f.txt", 0o644).expect("create");
        fs.write_file(ino, 0, b"flush").expect("write");
        assert!(fs.sync());
        assert_eq!(fs.io.flushes, 1);
        // A failing device flush fails sync (durability point),
        // and close must not claim clean on a failed flush.
        fs.write_file(ino, 0, b"FLUSH").expect("rewrite");
        fs.io.fail_flush = true;
        assert!(!fs.sync());
        assert!(!fs.close());
        fs.io.fail_flush = false;
        assert!(fs.close());
        assert!(fs.io.flushes >= 3);
    }

    #[test]
    fn bounce_write_preserves_untouched_sector_bytes() {
        // 4 sectors pre-filled with a pattern; partial head,
        // full middle, partial tail writes must keep every
        // untouched byte (the trait contract is byte-granular).
        let mut disk = [0xA5u8; 2048];
        let payload = [0x3Cu8; 1500];
        // Read closure serves from a snapshot; writes land in
        // `disk` (sectors are written once, in order, so the
        // snapshot is never stale for a sector being read).
        let snapshot = disk;
        let ok = bounce_write(
            disk.len() as u64,
            100,
            &payload,
            |lba, sec| {
                sec.copy_from_slice(&snapshot[lba as usize * 512..lba as usize * 512 + 512]);
                true
            },
            |lba, sec| {
                disk[lba as usize * 512..lba as usize * 512 + 512].copy_from_slice(sec);
                true
            },
        );
        assert!(ok);
        assert!(disk[..100].iter().all(|&b| b == 0xA5));
        assert!(disk[100..1600].iter().all(|&b| b == 0x3C));
        assert!(disk[1600..].iter().all(|&b| b == 0xA5));
        // Out-of-range and read-failure writes fail without
        // touching the disk.
        let before = disk;
        assert!(!bounce_write(
            disk.len() as u64,
            2000,
            &[1u8; 100],
            |_, _| true,
            |_, _| true,
        ));
        assert!(!bounce_write(
            disk.len() as u64,
            10,
            &[1u8; 10],
            |_, _| false,
            |_, _| true,
        ));
        assert_eq!(disk, before);
    }

    #[test]
    fn create_write_readback() {
        let mut img = mini_fs();
        let ino = {
            let mut fs = open_mini(&mut img);
            let ino = fs.create_file(2, b"hello.txt", 0o644).expect("create");
            let n = fs
                .write_file(ino, 0, b"hello rustux write\n")
                .expect("write");
            assert_eq!(n, 19);
            assert_eq!(fs.dirty_count() > 0, true);
            assert!(fs.sync());
            assert_eq!(fs.dirty_count(), 0);
            ino
        };
        assert!(ino >= 11);
        assert_eq!(
            read_back(&img, b"hello.txt").as_deref(),
            Some(b"hello rustux write\n".as_slice())
        );
        // Free counts moved exactly: 1 inode + 1 block consumed.
        let mio = MemIo { data: &img };
        let mut raw = [0u8; 4];
        mio.read(1024 + 12, &mut raw);
        assert_eq!(u32::from_le_bytes(raw), 105);
        mio.read(1024 + 16, &mut raw);
        assert_eq!(u32::from_le_bytes(raw), 116);
    }

    #[test]
    fn indirect_blocks_roundtrip() {
        let mut img = mini_fs();
        let data: Vec<u8> = (0..20_000u32).map(|i| (i % 251) as u8).collect();
        {
            let mut fs = open_mini(&mut img);
            let ino = fs.create_file(2, b"big.bin", 0o644).expect("create");
            let n = fs.write_file(ino, 0, &data).expect("write");
            assert_eq!(n, 20_000);
            assert!(fs.sync());
        }
        assert_eq!(
            read_back(&img, b"big.bin").as_deref(),
            Some(data.as_slice())
        );
    }

    #[test]
    fn mkdir_nested_and_many_files() {
        let mut img = mini_fs();
        {
            let mut fs = open_mini(&mut img);
            let sub = fs.mkdir(2, b"sub", 0o755).expect("mkdir");
            let ino = fs.create_file(sub, b"inner.txt", 0o644).expect("create");
            fs.write_file(ino, 0, b"inside").expect("write");
            // 70 files in root: 70 x 16 B > 1000 B of slack, so the
            // directory must grow a second block.
            for i in 0..70u32 {
                let s = format!("f{i:02}.txt");
                // Slice to the real length: the fixed buffer's
                // trailing NUL would (correctly) fail dir_insert.
                let f = fs.create_file(2, s.as_bytes(), 0o644).expect("create many");
                fs.write_file(f, 0, b"x").expect("write many");
            }
            assert!(fs.sync());
        }
        // Verify the nested file via the reader (path walk by hand:
        // root -> sub -> inner.txt).
        let mio = MemIo { data: &img };
        let sb = ext2::parse_super(&mio).unwrap();
        let sub = ext2::lookup(&mio, &sb, 2, b"sub").expect("sub lookup");
        let inner = ext2::lookup(&mio, &sb, sub, b"inner.txt").expect("inner lookup");
        let mut out = [0u8; 16];
        let n = ext2::read_file(&mio, &sb, inner, &mut out).unwrap();
        assert_eq!(&out[..n], b"inside");
        for i in 0..70u32 {
            let s = format!("f{i:02}.txt");
            assert!(ext2::lookup(&mio, &sb, 2, s.as_bytes()).is_some());
        }
    }

    #[test]
    fn overwrite_append_and_sparse() {
        let mut img = mini_fs();
        {
            let mut fs = open_mini(&mut img);
            let ino = fs.create_file(2, b"rw.bin", 0o644).expect("create");
            fs.write_file(ino, 0, b"aaaaaaaaaa").expect("write");
            fs.write_file(ino, 5, b"BB").expect("overwrite");
            fs.write_file(ino, 10, b"ccccc").expect("append");
            // Sparse write far past EOF: block 8, hole before it.
            fs.write_file(ino, 8192, b"TAIL").expect("sparse");
            let mut out = [0u8; 8196];
            let n = fs.read_file_cached(ino, 0, &mut out).expect("cached read");
            assert_eq!(n, 8196);
            assert_eq!(&out[..5], b"aaaaa");
            assert_eq!(&out[5..7], b"BB");
            assert_eq!(&out[7..10], b"aaa");
            assert_eq!(&out[10..15], b"ccccc");
            assert!(out[15..8192].iter().all(|&b| b == 0));
            assert_eq!(&out[8192..8196], b"TAIL");
            assert!(fs.sync());
        }
        assert_eq!(
            read_back(&img, b"rw.bin").as_deref().map(|b| &b[..15]),
            Some(b"aaaaaBBaaaccccc".as_slice())
        );
    }

    #[test]
    fn unlink_reuses_inode() {
        let mut img = mini_fs();
        let freed;
        {
            let mut fs = open_mini(&mut img);
            let ino = fs.create_file(2, b"gone.txt", 0o644).expect("create");
            fs.write_file(ino, 0, b"temporary data here")
                .expect("write");
            freed = ino;
            fs.unlink(2, b"gone.txt").expect("unlink");
            assert!(fs.dir_lookup(2, b"gone.txt").is_none());
            let ino2 = fs.create_file(2, b"back.txt", 0o644).expect("recreate");
            // First-fit allocation reuses the freed inode.
            assert_eq!(ino2, freed);
            fs.write_file(ino2, 0, b"second life").expect("write2");
            assert!(fs.sync());
        }
        assert_eq!(
            read_back(&img, b"back.txt").as_deref(),
            Some(b"second life".as_slice())
        );
    }

    /// Superblock free-block / free-inode counts + group used-dirs.
    fn free_counts(img: &[u8]) -> (u32, u32, u32) {
        let mio = MemIo { data: img };
        let mut raw = [0u8; 4];
        mio.read(1024 + 12, &mut raw);
        let fb = u32::from_le_bytes(raw);
        mio.read(1024 + 16, &mut raw);
        let fi = u32::from_le_bytes(raw);
        let mut raw2 = [0u8; 2];
        mio.read(2048 + 16, &mut raw2);
        let ud = u16::from_le_bytes(raw2) as u32;
        (fb, fi, ud)
    }

    fn root_links(img: &[u8]) -> u16 {
        let mio = MemIo { data: img };
        let mut raw = [0u8; 2];
        mio.read(5 * 1024 + 128 + 26, &mut raw);
        u16::from_le_bytes(raw)
    }

    #[test]
    fn rmdir_empty_nested_and_refusals() {
        let mut img = mini_fs();
        assert_eq!(free_counts(&img), (106, 117, 1));
        let sub;
        {
            let mut fs = open_mini(&mut img);
            sub = fs.mkdir(2, b"sub", 0o755).expect("mkdir");
            // Parent gains the ".." link; group gains a directory.
            assert_eq!(fs.free_counts(), Some((105, 116, 2)));
            let inner = fs.create_file(sub, b"inner.txt", 0o644).expect("create");
            fs.write_file(inner, 0, b"inside").expect("write");
            assert!(fs.rmdir(2, b"sub").is_none(), "non-empty refuses");
            assert!(fs.rmdir(2, b"inner.txt").is_none(), "file refuses");
            assert!(fs.rmdir(2, b".").is_none());
            assert!(fs.rmdir(2, b"..").is_none());
            assert!(fs.rmdir(2, b"nope").is_none());
            assert!(fs.rmdir(sub, b"inner.txt").is_none(), "file in sub refuses");
            fs.unlink(sub, b"inner.txt").expect("unlink inner");
            fs.rmdir(2, b"sub").expect("rmdir empty");
            assert!(fs.dir_lookup(2, b"sub").is_none());
            // Everything the mkdir consumed is back.
            assert_eq!(fs.free_counts(), Some((106, 117, 1)));
            // close, not sync: the reopen below needs the clean
            // mark (sync alone leaves s_state not-clean).
            assert!(fs.close());
        }
        assert_eq!(root_links(&img), 2);
        // First-fit reuses the freed directory inode.
        {
            let mut fs = open_mini(&mut img);
            let sub2 = fs.mkdir(2, b"sub2", 0o755).expect("mkdir again");
            assert_eq!(sub2, sub);
            assert!(fs.sync());
        }
        let mio = MemIo { data: &img };
        let sb = ext2::parse_super(&mio).unwrap();
        assert!(ext2::lookup(&mio, &sb, 2, b"sub").is_none());
        assert!(ext2::lookup(&mio, &sb, 2, b"sub2").is_some());
    }

    #[test]
    fn rmdir_frees_grown_dir_blocks() {
        let mut img = mini_fs();
        {
            let mut fs = open_mini(&mut img);
            let sub = fs.mkdir(2, b"big", 0o755).expect("mkdir");
            // 100 files: ~16 B each, far past one block of slack, so
            // the directory grows a second block.
            for i in 0..100u32 {
                let s = format!("g{i:02}.txt");
                let f = fs.create_file(sub, s.as_bytes(), 0o644).expect("create");
                fs.write_file(f, 0, b"x").expect("write");
            }
            assert_eq!(fs.free_counts().map(|c| c.0), Some(106 - 2 - 100));
            for i in 0..100u32 {
                let s = format!("g{i:02}.txt");
                fs.unlink(sub, s.as_bytes()).expect("unlink");
            }
            fs.rmdir(2, b"big").expect("rmdir grown dir");
            assert_eq!(fs.free_counts(), Some((106, 117, 1)));
            assert!(fs.sync());
        }
        let mio = MemIo { data: &img };
        let sb = ext2::parse_super(&mio).unwrap();
        assert!(ext2::lookup(&mio, &sb, 2, b"big").is_none());
    }

    #[test]
    fn truncate_shrink_frees_blocks() {
        let mut img = mini_fs();
        let data: Vec<u8> = (0..20_000u32).map(|i| (i % 251) as u8).collect();
        {
            let mut fs = open_mini(&mut img);
            let ino = fs.create_file(2, b"big.bin", 0o644).expect("create");
            fs.write_file(ino, 0, &data).expect("write");
            // 20 data blocks (12 direct + 8 indirect) + 1 indirect.
            assert_eq!(fs.free_counts().map(|c| c.0), Some(106 - 21));
            fs.truncate(ino, 5000).expect("shrink to 5 blocks");
            // 15 data blocks + the now-empty indirect block freed.
            assert_eq!(fs.free_counts().map(|c| c.0), Some(106 - 5));
            let mut out = [0u8; 5000];
            let n = fs.read_file_cached(ino, 0, &mut out).expect("read");
            assert_eq!(n, 5000);
            assert_eq!(&out[..], &data[..5000]);
            fs.truncate(ino, 0).expect("shrink to zero");
            assert_eq!(fs.free_counts().map(|c| c.0), Some(106));
            let n = fs.read_file_cached(ino, 0, &mut out).expect("read empty");
            assert_eq!(n, 0);
            assert!(fs.sync());
        }
        let mio = MemIo { data: &img };
        let sb = ext2::parse_super(&mio).unwrap();
        let ino = ext2::lookup(&mio, &sb, 2, b"big.bin").expect("still listed");
        let node = ext2::inode(&mio, &sb, ino).unwrap();
        assert_eq!(node.size, 0);
    }

    #[test]
    fn truncate_extend_sparse_and_tail_zero() {
        let mut img = mini_fs();
        {
            let mut fs = open_mini(&mut img);
            let ino = fs.create_file(2, b"rw.bin", 0o644).expect("create");
            fs.write_file(ino, 0, &vec![b'A'; 2500]).expect("write");
            assert_eq!(fs.free_counts().map(|c| c.0), Some(106 - 3));
            // Shrink past a block boundary: the tail of the last
            // kept block must read back as zeros once re-extended
            // (Linux zeroes it; stale bytes would leak otherwise).
            fs.truncate(ino, 1500).expect("shrink");
            assert_eq!(fs.free_counts().map(|c| c.0), Some(106 - 2));
            fs.truncate(ino, 2500).expect("re-extend");
            let mut out = [0u8; 2500];
            let n = fs.read_file_cached(ino, 0, &mut out).expect("read");
            assert_eq!(n, 2500);
            assert!(out[..1500].iter().all(|&b| b == b'A'));
            assert!(out[1500..].iter().all(|&b| b == 0));
            // Extending is free: no blocks allocated, holes are zeros.
            fs.truncate(ino, 9000).expect("extend sparse");
            assert_eq!(fs.free_counts().map(|c| c.0), Some(106 - 2));
            let mut out = [0u8; 9000];
            let n = fs.read_file_cached(ino, 0, &mut out).expect("read sparse");
            assert_eq!(n, 9000);
            assert!(out[2500..].iter().all(|&b| b == 0));
            fs.write_file(ino, 8192, b"TAIL").expect("write past hole");
            let n = fs.read_file_cached(ino, 0, &mut out).expect("read tail");
            assert_eq!(n, 9000);
            assert_eq!(&out[8192..8196], b"TAIL");
            assert!(fs.sync());
        }
        let mio = MemIo { data: &img };
        let sb = ext2::parse_super(&mio).unwrap();
        let ino = ext2::lookup(&mio, &sb, 2, b"rw.bin").expect("listed");
        assert_eq!(ext2::inode(&mio, &sb, ino).unwrap().size, 9000);
    }

    #[test]
    fn truncate_refusals() {
        let mut img = mini_fs();
        {
            let mut fs = open_mini(&mut img);
            let sub = fs.mkdir(2, b"sub", 0o755).expect("mkdir");
            assert!(fs.truncate(sub, 0).is_none(), "dir refuses");
            let ino = fs.create_file(2, b"f.bin", 0o644).expect("create");
            // Single-indirect capacity at 1 KiB blocks: 268 blocks.
            assert!(fs.truncate(ino, 274_432).is_some(), "max size ok");
            assert!(fs.truncate(ino, 274_433).is_none(), "past max is EFBIG");
            assert!(fs.truncate(ino, 274_432).is_some(), "same size ok");
            let node = fs.read_inode(ino).expect("read back");
            assert_eq!(node.size, 274_432);
            assert!(fs.sync());
        }
    }




}
