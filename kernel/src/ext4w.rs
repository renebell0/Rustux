//! ext4 write path: extent tree, write with extents, preallocation.
//!
//! The reader in `ext2.rs` stays read-only and independent: it is the
//! verifier for this writer. Everything here goes through a small
//! writeback block cache — no metadata or data read bypasses it, so a
//! `sync()` makes the on-disk image exactly what the reader sees.
//!
//! Scope: plain ext4 with extents, no journal. `open()` refuses
//! anything else: ext2 (no extents), journal (`HAS_JOURNAL` —
//! replay is rung 09's JBD2, writing on top of a live journal would
//! corrupt it), metadata checksums (every group/inode checksum would
//! go stale), bigalloc (cluster addressing), a dirty/error state,
//! and inode sizes above 256 bytes. 64bit filesystems are accepted:
//! free counts fit the low words on every image in scope (blocks <
//! 2^32, blocks/group < 65536) and the high words stay zero; the
//! bitmap/table pointers are read and written with their high
//! dwords. `dir_index` filesystems are refused by the fixture, not
//! by `open()`: this writer appends linear directory entries and
//! does not maintain the htree index, so a dx-indexed directory
//! would silently miss new entries on hashed lookup.
//!
//! What this implements, with Linux semantics:
//!   * extent-tree insert with merge/extend, leaf and interior
//!     splits, root growth (depth 0 -> 1 -> ... -> 5 max);
//!   * `write_file` allocating through the tree, merging physically
//!     contiguous runs into single extents (allocation prefers the
//!     block right after the previous extent);
//!   * `fallocate`: unwritten-extent preallocation (ee_len > 32768
//!     on disk), `FALLOC_FL_KEEP_SIZE`, `FALLOC_FL_PUNCH_HOLE`
//!     (block-aligned, frees the range);
//!   * `truncate` (shrink frees extents, grow is a sparse extend);
//!   * `create_file` / `mkdir` / `unlink` / `read_file_cached`,
//!     all through the extent tree; directories are extent-mapped.
//!
//! Layout constants mirror `ext2.rs`; the on-disk offsets are pinned
//! by the boot self-test in `main.rs` and the host harness in
//! `tools/ext4w-hosttest/`.

// The writer is not yet wired to mount/VFS (the VFS is still
// RAM-backed), so in the kernel-bin build most of its public API
// looks unused — the host harness tests and the boot self-test
// exercise it instead. Silence that until the mount wiring lands
// (precedent: `net.rs`'s module-level allow).
#![allow(dead_code)]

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

impl BlockIoMut for DiskIoMut {
    fn write(&mut self, off: u64, buf: &[u8]) -> bool {
        let total = self.len();
        let Some(end) = off.checked_add(buf.len() as u64) else {
            return false;
        };
        if end > total {
            return false;
        }
        let (tr, i) = ext2::transport(self.disk);
        let mut done = 0usize;
        let mut sec = [0u8; 512];
        while done < buf.len() {
            let pos = off + done as u64;
            let lba = pos / 512;
            let insec = (pos % 512) as usize;
            let take = (512 - insec).min(buf.len() - done);
            sec[insec..insec + take].copy_from_slice(&buf[done..done + take]);
            let ok = match tr {
                0 => crate::ata::write_d(lba as u32, 1, sec.as_ptr(), i),
                1 => crate::ahci::write_range(i, lba, 1, &sec),
                2 => crate::virtio::write_range(i, lba, 1, &sec),
                3 => crate::nvme::write_range(i, lba, 1, &sec),
                _ => crate::virtio::scsi_write(i, lba, 1, &sec),
            };
            if !ok {
                return false;
            }
            done += take;
        }
        true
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

/// ext4 on-disk constants this writer needs (see `ext2.rs`).
const INCOMPAT_FILETYPE: u32 = 0x0002;
const INCOMPAT_EXTENTS: u32 = 0x0040;
const COMPAT_HAS_JOURNAL: u32 = 0x0004;
const ROCOMPAT_METADATA_CSUM: u32 = 0x0400;
const ROCOMPAT_BIGALLOC: u32 = 0x0200;
const EXT4_EXTENTS_FL: u32 = 0x0008_0000;
const EXT4_INLINE_DATA_FL: u32 = 0x1000_0000;
const EXT4_ENCRYPT_FL: u32 = 0x0000_0800;
/// ext4 directory entry file types.
const FT_REG: u8 = 1;
const FT_DIR: u8 = 2;
/// Max inode size this writer buffers (mke2fs ext4 default is 256).
const MAX_INODE_SIZE: usize = 256;

/// ext4 extent-tree node magic.
const EXTENT_MAGIC: u16 = 0xf30a;
/// Tree depth cap — on-disk depth tops out at 5; one more is corrupt.
const MAX_EXT_DEPTH: u32 = 5;
/// Longest run one extent can describe (ee_len is u16; values above
/// this mark the extent unwritten).
const MAX_EXT_LEN: u32 = 32768;

/// `fallocate(2)` mode bits we implement.
pub const FALLOC_FL_KEEP_SIZE: u32 = 0x01;
pub const FALLOC_FL_PUNCH_HOLE: u32 = 0x02;

/// One cached block. `data` is only valid for the first `block_size`
/// bytes; the rest is scratch.
struct CacheEnt {
    blk: u64,
    dirty: bool,
    used: u64,
    data: [u8; MAX_BLOCK],
}

/// A writable ext4 filesystem: the parsed superblock plus a writeback
/// block cache over a mutable block device.
///
/// Durability model: every mutation lands in the cache (dirty);
/// nothing reaches the device until `sync()` or a dirty slot is
/// evicted. Callers that need persistence must call `sync()` — the
/// same contract as Linux's writeback + `sync(2)`.
pub struct Ext4Fs<I> {
    io: I,
    sb: Super,
    cache: [Option<CacheEnt>; CACHE_SLOTS],
    clock: u64,
    /// Unix seconds stamped into mtime/ctime/atime/wtime. 0 by
    /// default; the boot path sets it from the RTC, tests set a
    /// fixed value. The writer never reads a clock on its own.
    now: u32,
}

impl<I: BlockIoMut> Ext4Fs<I> {
    /// Open `io` for writing. Refuses anything that is not a clean,
    /// extent-based ext4 filesystem without a journal or metadata
    /// checksums: ext2 (no extents), journaled ext3/4, bigalloc,
    /// a dirty/error state, and inode sizes above
    /// [`MAX_INODE_SIZE`].
    pub fn open(io: I) -> Option<Ext4Fs<I>> {
        let sb = ext2::parse_super(&io)?;
        if !ext2::validate(&sb, io.len()) || !sb.readable() {
            return None;
        }
        if sb.incompat & INCOMPAT_EXTENTS == 0
            || sb.compat & COMPAT_HAS_JOURNAL != 0
            || sb.ro_compat & ROCOMPAT_METADATA_CSUM != 0
            || sb.ro_compat & ROCOMPAT_BIGALLOC != 0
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
        Some(Ext4Fs {
            io,
            sb,
            cache: core::array::from_fn(|_| None),
            clock: 0,
            now: 0,
        })
    }

    /// Timestamp stamped into inodes and the superblock.
    pub fn set_time(&mut self, secs: u32) {
        self.now = secs;
    }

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
    }

    /// Flush every dirty cache entry to the device. False if any
    /// device write failed (the entry stays dirty).
    pub fn sync(&mut self) -> bool {
        let mut ok = true;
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
                let mut ent = ent;
                ent.dirty = false;
                self.cache[i] = Some(ent);
            } else {
                self.cache[i] = Some(ent);
                ok = false;
            }
        }
        ok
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
    /// or wrap. The 64bit high words stay zero: counts in scope fit
    /// the low words.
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
    /// may be newer than the device). High dwords are honored on
    /// 64bit filesystems.
    fn group_info(&mut self, g: u32) -> Option<ext2::Group> {
        if g >= self.sb.groups() {
            return None;
        }
        let (blk, off) = self.group_loc(g)?;
        let s = self.slot_for(blk)?;
        let b = self.blk(s)?;
        let lo = |o: usize| rd32(b, o).unwrap_or(0) as u64;
        let hi = |o: usize| -> u64 {
            if self.sb.desc_size >= 64 {
                (rd32(b, o).unwrap_or(0) as u64) << 32
            } else {
                0
            }
        };
        Some(ext2::Group {
            block_bitmap: lo(off) | hi(off + 0x20),
            inode_bitmap: lo(off + 4) | hi(off + 0x24),
            inode_table: lo(off + 8) | hi(off + 0x28),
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
        self.bitmap_set(bitmap_blk, idx, true)?;
        Some(idx)
    }

    /// Set or clear one bitmap bit (through the cache).
    fn bitmap_set(&mut self, bitmap_blk: u64, idx: u32, set: bool) -> Option<()> {
        let s = self.slot_for(bitmap_blk)?;
        {
            let b = self.blk_mut(s)?;
            let byte = (idx / 8) as usize;
            let bit = idx % 8;
            let v = b.get_mut(byte)?;
            if set {
                *v |= 1u8 << bit;
            } else {
                *v &= !(1u8 << bit);
            }
        }
        self.mark_dirty(s);
        Some(())
    }

    fn bitmap_free(&mut self, bitmap_blk: u64, idx: u32) -> Option<()> {
        self.bitmap_set(bitmap_blk, idx, false)
    }

    /// Is bitmap bit `idx` set?
    fn bitmap_test(&mut self, bitmap_blk: u64, idx: u32) -> Option<bool> {
        let s = self.slot_for(bitmap_blk)?;
        let b = self.blk(s)?;
        let v = *b.get((idx / 8) as usize)?;
        Some(v & (1u8 << (idx % 8)) != 0)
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

    /// Allocate `goal` if it is free, else fall back to first-fit.
    /// The write path passes the block right after the previous
    /// extent so contiguous writes coalesce into one extent, the
    /// way Linux's allocator prefers the goal block.
    pub fn alloc_block_near(&mut self, goal: u64) -> Option<u64> {
        let first = self.sb.first_data_block as u64;
        let bpg = self.sb.blocks_per_group as u64;
        if goal >= first && goal < self.sb.blocks as u64 && bpg != 0 {
            let rel = goal - first;
            let g = (rel / bpg) as u32;
            let idx = (rel % bpg) as u32;
            if let Some((fb, _, _)) = self.group_free(g) {
                if fb != 0 {
                    if let Some(grp) = self.group_info(g) {
                        if let Some(false) = self.bitmap_test(grp.block_bitmap, idx) {
                            self.bitmap_set(grp.block_bitmap, idx, true)?;
                            self.patch_group_free(g, -1, 0, 0)?;
                            self.patch_sb_free(-1, 0)?;
                            return Some(goal);
                        }
                    }
                }
            }
        }
        self.alloc_block()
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
            if ino < self.sb.first_ino {
                // Reserved inode: roll back and keep scanning past
                // it (only the first group can hold reserved inodes).
                self.bitmap_free(grp.inode_bitmap, idx)?;
                continue;
            }
            self.patch_group_free(g, 0, -1, 0)?;
            self.patch_sb_free(0, -1)?;
            return Some(ino);
        }
        None
    }

    /// Free an inode (bitmap + counters). The caller zeroes the
    /// inode's fields first if it is being destroyed.
    pub fn free_inode(&mut self, ino: u32) -> Option<()> {
        if ino == 0 || ino > self.sb.inodes || self.sb.inodes_per_group == 0 {
            return None;
        }
        let g = (ino - 1) / self.sb.inodes_per_group;
        let idx = (ino - 1) % self.sb.inodes_per_group;
        let grp = self.group_info(g)?;
        self.bitmap_free(grp.inode_bitmap, idx)?;
        self.patch_group_free(g, 0, 1, 0)?;
        self.patch_sb_free(0, 1)?;
        // A dead inode must carry i_links_count 0: e2fsck treats
        // any inode with links > 0 as in use, so a freed inode
        // left at 1 (unlink's last link, or a create/mkdir
        // rollback that never linked it) shows up as unattached
        // + inode bitmap differences even though its bitmap bit
        // is clear. Enforced here so every free path is covered.
        let mut raw = self.read_inode_raw(ino)?;
        wr16(&mut raw, 26, 0);
        self.write_inode_raw(ino, &raw)?;
        Some(())
    }

    // ---- inodes (through the cache) ----

    fn inode_loc(&mut self, ino: u32) -> Option<(u64, usize)> {
        if ino == 0 || ino > self.sb.inodes || self.sb.inodes_per_group == 0 {
            return None;
        }
        let g = (ino - 1) / self.sb.inodes_per_group;
        let idx = (ino - 1) % self.sb.inodes_per_group;
        let grp = self.group_info(g)?;
        let off = grp
            .inode_table
            .checked_mul(self.bs())?
            .checked_add((idx as u64).checked_mul(self.sb.inode_size as u64)?)?;
        Some((off / self.bs(), (off % self.bs()) as usize))
    }

    pub fn read_inode_raw(&mut self, ino: u32) -> Option<[u8; MAX_INODE_SIZE]> {
        let (blk, off) = self.inode_loc(ino)?;
        let s = self.slot_for(blk)?;
        let b = self.blk(s)?;
        let mut raw = [0u8; MAX_INODE_SIZE];
        let n = (self.sb.inode_size as usize).min(MAX_INODE_SIZE);
        raw[..n].copy_from_slice(b.get(off..off + n)?);
        Some(raw)
    }

    pub fn write_inode_raw(&mut self, ino: u32, raw: &[u8]) -> Option<()> {
        let (blk, off) = self.inode_loc(ino)?;
        let s = self.slot_for(blk)?;
        let n = (self.sb.inode_size as usize).min(raw.len());
        {
            let b = self.blk_mut(s)?;
            b.get_mut(off..off + n)?.copy_from_slice(&raw[..n]);
        }
        self.mark_dirty(s);
        Some(())
    }

    fn parse_inode(raw: &[u8; MAX_INODE_SIZE]) -> Option<ext2::Inode> {
        let mode = rd16(raw, 0)?;
        let mut iblock = [0u8; 60];
        iblock.copy_from_slice(&raw[40..100]);
        let size = rd32(raw, 4)? as u64
            | if mode & 0xf000 == 0x8000 {
                (rd32(raw, 108)? as u64) << 32
            } else {
                0
            };
        Some(ext2::Inode {
            mode,
            flags: rd32(raw, 32)?,
            size,
            iblock,
        })
    }

    pub fn read_inode(&mut self, ino: u32) -> Option<ext2::Inode> {
        let raw = self.read_inode_raw(ino)?;
        Self::parse_inode(&raw)
    }

    /// Adjust an inode's `i_blocks` (512-byte units) by `delta`.
    /// Every block the tree owns — data or extent-tree node — is
    /// counted, like Linux.
    fn bump_blocks(&mut self, ino: u32, delta: i64) -> Option<()> {
        let mut raw = self.read_inode_raw(ino)?;
        let cur = rd32(&raw, 28)? as i64;
        let next = cur + delta;
        if !(0..=u32::MAX as i64).contains(&next) {
            return None;
        }
        wr32(&mut raw, 28, next as u32);
        self.write_inode_raw(ino, &raw)
    }
}

/// One extent: a run of `len` logical blocks starting at `blk`,
/// stored at physical block `phys`. `unwritten` extents are
/// preallocated: the blocks are reserved but read as zeros until
/// converted (on-disk ee_len is stored as `len + 32768`).
#[derive(Clone, Copy, PartialEq)]
struct ExtEnt {
    blk: u32,
    len: u32,
    unwritten: bool,
    phys: u64,
}

fn eh_entries(b: &[u8]) -> Option<u16> {
    rd16(b, 2)
}
fn eh_max(b: &[u8]) -> Option<u16> {
    rd16(b, 4)
}
fn eh_depth(b: &[u8]) -> Option<u32> {
    Some(rd16(b, 6)? as u32)
}

fn eh_set(b: &mut [u8], entries: u16, max: u16, depth: u16) {
    let _ = wr16(b, 0, EXTENT_MAGIC);
    let _ = wr16(b, 2, entries);
    let _ = wr16(b, 4, max);
    let _ = wr16(b, 6, depth);
    let _ = wr32(b, 8, 0);
}

/// Read extent `i` of node `b` (12 bytes at 12 + i*12).
fn ext_read(b: &[u8], i: usize) -> Option<ExtEnt> {
    let e = 12 + i.checked_mul(12)?;
    let blk = rd32(b, e)?;
    let raw_len = rd16(b, e + 4)? as u32;
    let (len, unwritten) = if raw_len > MAX_EXT_LEN {
        (raw_len - MAX_EXT_LEN, true)
    } else {
        (raw_len, false)
    };
    if len == 0 || len > MAX_EXT_LEN {
        return None;
    }
    let phys = rd32(b, e + 8)? as u64 | (rd16(b, e + 6)? as u64) << 32;
    Some(ExtEnt {
        blk,
        len,
        unwritten,
        phys,
    })
}

/// Longest run one extent may hold: 32768 blocks written, but
/// only 32767 unwritten — the unwritten encoding stores
/// `len + 32768` in a u16, so 32768 would wrap to 0 on disk.
fn ext_max_len(unwritten: bool) -> u32 {
    if unwritten {
        MAX_EXT_LEN - 1
    } else {
        MAX_EXT_LEN
    }
}

fn ext_write(b: &mut [u8], i: usize, e: &ExtEnt) -> Option<()> {
    let at = 12 + i.checked_mul(12)?;
    if e.len == 0 || e.len > ext_max_len(e.unwritten) {
        return None;
    }
    let raw_len = if e.unwritten {
        e.len + MAX_EXT_LEN
    } else {
        e.len
    };
    if !wr32(b, at, e.blk) {
        return None;
    }
    if !wr16(b, at + 4, raw_len as u16) {
        return None;
    }
    if !wr16(b, at + 6, (e.phys >> 32) as u16) {
        return None;
    }
    if !wr32(b, at + 8, e.phys as u32) {
        return None;
    }
    Some(())
}

/// Read index entry `i` of node `b`: (first logical block, leaf block).
fn idx_read(b: &[u8], i: usize) -> Option<(u32, u64)> {
    let e = 12 + i.checked_mul(12)?;
    let blk = rd32(b, e)?;
    let leaf = rd32(b, e + 4)? as u64 | (rd16(b, e + 8)? as u64) << 32;
    Some((blk, leaf))
}

fn idx_write(b: &mut [u8], i: usize, blk: u32, leaf: u64) -> Option<()> {
    let at = 12 + i.checked_mul(12)?;
    if !wr32(b, at, blk) {
        return None;
    }
    if !wr32(b, at + 4, leaf as u32) {
        return None;
    }
    if !wr16(b, at + 8, (leaf >> 32) as u16) {
        return None;
    }
    if !wr16(b, at + 10, 0) {
        return None;
    }
    Some(())
}

/// Where an extent-tree node lives: the inode's 60-byte iblock root,
/// or a whole filesystem block.
#[derive(Clone, Copy, PartialEq)]
enum NodeLoc {
    Root,
    Block(u64),
}

/// One step of the descent path: the node and the child index that
/// was followed out of it.
#[derive(Clone, Copy)]
struct PathEnt {
    loc: NodeLoc,
    idx: usize,
}

/// What `map_extent` found for one logical block.
pub struct ExtHit {
    /// Physical block (0 = hole or unwritten).
    pub phys: u64,
    /// First logical block of the covering extent.
    pub start: u32,
    /// Length of the covering extent in blocks.
    pub len: u32,
    /// True when the extent is preallocated (unwritten).
    pub unwritten: bool,
}

impl<I: BlockIoMut> Ext4Fs<I> {
    /// Valid length of a node buffer: 60 for the root, one block
    /// otherwise. Entries capacity is `(len - 12) / 12`.
    fn node_len(&self, loc: NodeLoc) -> usize {
        match loc {
            NodeLoc::Root => 60,
            NodeLoc::Block(_) => self.sb.block_size() as usize,
        }
    }

    fn node_cap(&self, loc: NodeLoc) -> usize {
        (self.node_len(loc) - 12) / 12
    }

    /// Copy a node's bytes into `buf`; returns the valid length.
    /// Validates the extent magic and the CVE-2022-48631 header
    /// invariants (entries <= max <= capacity, depth <= 5, interior
    /// nodes non-empty).
    fn read_node(&mut self, ino: u32, loc: NodeLoc, buf: &mut [u8; MAX_BLOCK]) -> Option<usize> {
        let len = self.node_len(loc);
        match loc {
            NodeLoc::Root => {
                let raw = self.read_inode_raw(ino)?;
                buf[..60].copy_from_slice(&raw[40..100]);
            }
            NodeLoc::Block(blk) => {
                let s = self.slot_for(blk)?;
                let b = self.blk(s)?;
                buf[..len].copy_from_slice(&b[..len]);
            }
        }
        if rd16(buf, 0)? != EXTENT_MAGIC {
            return None;
        }
        let entries = eh_entries(buf)? as usize;
        let max = eh_max(buf)? as usize;
        let depth = eh_depth(buf)?;
        if depth > MAX_EXT_DEPTH || max > (len - 12) / 12 || entries > max {
            return None;
        }
        if depth > 0 && entries == 0 {
            return None;
        }
        Some(len)
    }

    /// Store `buf[..len]` back to the node.
    fn write_node(&mut self, ino: u32, loc: NodeLoc, buf: &[u8; MAX_BLOCK]) -> Option<()> {
        match loc {
            NodeLoc::Root => {
                let mut raw = self.read_inode_raw(ino)?;
                raw[40..100].copy_from_slice(&buf[..60]);
                self.write_inode_raw(ino, &raw)
            }
            NodeLoc::Block(blk) => {
                let s = self.slot_for(blk)?;
                let len = self.node_len(loc);
                {
                    let b = self.blk_mut(s)?;
                    b[..len].copy_from_slice(&buf[..len]);
                }
                self.mark_dirty(s);
                Some(())
            }
        }
    }

    /// Descend from the root to the leaf covering `lblock`,
    /// recording the path. Returns the leaf location. `path`/`plen`
    /// hold the interior nodes above the leaf (empty when the root
    /// is the leaf).
    fn descend(
        &mut self,
        ino: u32,
        lblock: u32,
        path: &mut [PathEnt; 6],
        plen: &mut usize,
    ) -> Option<NodeLoc> {
        *plen = 0;
        let mut buf = [0u8; MAX_BLOCK];
        let mut loc = NodeLoc::Root;
        let mut expected: Option<u32> = None;
        loop {
            let len = self.read_node(ino, loc, &mut buf)?;
            let depth = eh_depth(&buf[..len])?;
            if let Some(exp) = expected {
                if depth != exp {
                    return None; // child depth must be parent - 1
                }
            }
            if depth == 0 {
                return Some(loc);
            }
            if *plen >= path.len() {
                return None;
            }
            let entries = eh_entries(&buf[..len])? as usize;
            // Follow the last index with ei_block <= lblock; a
            // lblock before the first index follows child 0.
            let mut idx = 0usize;
            for i in 0..entries {
                let (blk, _) = idx_read(&buf[..len], i)?;
                if blk <= lblock {
                    idx = i;
                } else {
                    break;
                }
            }
            let (_, leaf) = idx_read(&buf[..len], idx)?;
            if leaf == 0 {
                return None;
            }
            path[*plen] = PathEnt { loc, idx };
            *plen += 1;
            expected = Some(depth - 1);
            loc = NodeLoc::Block(leaf);
        }
    }

    /// The extent covering `lblock`, or the hole around it. Returns
    /// `None` only on a corrupt tree; a hole is `Some` with
    /// `phys == 0` and the neighbouring extent's bounds (len 0 when
    /// the tree is empty).
    pub fn map_extent(&mut self, ino: u32, lblock: u32) -> Option<ExtHit> {
        let node = self.read_inode(ino)?;
        if node.flags & EXT4_EXTENTS_FL == 0 {
            return None;
        }
        let mut path = [PathEnt {
            loc: NodeLoc::Root,
            idx: 0,
        }; 6];
        let mut plen = 0usize;
        let leaf = self.descend(ino, lblock, &mut path, &mut plen)?;
        let mut buf = [0u8; MAX_BLOCK];
        let len = self.read_node(ino, leaf, &mut buf)?;
        let entries = eh_entries(&buf[..len])? as usize;
        for i in 0..entries {
            let e = ext_read(&buf[..len], i)?;
            if lblock < e.blk {
                return Some(ExtHit {
                    phys: 0,
                    start: e.blk,
                    len: 0,
                    unwritten: false,
                });
            }
            if lblock < e.blk.saturating_add(e.len) {
                let phys = if e.unwritten {
                    0
                } else {
                    e.phys.checked_add((lblock - e.blk) as u64)?
                };
                return Some(ExtHit {
                    phys,
                    start: e.blk,
                    len: e.len,
                    unwritten: e.unwritten,
                });
            }
        }
        // No later extent in this leaf: the next one, if any,
        // lives in a later leaf — a hole's `start` must be
        // tree-wide, not leaf-local. (free_map's walk skipped to
        // u32::MAX and stopped early on multi-leaf files, leaking
        // every extent past the first leaf boundary.)
        let start = self.next_extent_start(ino, &path, plen).unwrap_or(u32::MAX);
        Some(ExtHit {
            phys: 0,
            start,
            len: 0,
            unwritten: false,
        })
    }

    /// First logical block of the next extent after the leaf
    /// reached by `path[..plen]`, or `None` when there is none.
    /// Walks up to the nearest ancestor with a following child,
    /// then descends following child 0 to the next leaf.
    fn next_extent_start(&mut self, ino: u32, path: &[PathEnt; 6], mut plen: usize) -> Option<u32> {
        let mut buf = [0u8; MAX_BLOCK];
        while plen > 0 {
            let parent = path[plen - 1];
            let len = self.read_node(ino, parent.loc, &mut buf)?;
            let entries = eh_entries(&buf[..len])? as usize;
            if parent.idx + 1 < entries {
                let (_, mut child) = idx_read(&buf[..len], parent.idx + 1)?;
                if child == 0 {
                    return None;
                }
                let mut buf2 = [0u8; MAX_BLOCK];
                for _ in 0..6 {
                    let len2 = self.read_node(ino, NodeLoc::Block(child), &mut buf2)?;
                    let depth = eh_depth(&buf2[..len2])?;
                    let n = eh_entries(&buf2[..len2])? as usize;
                    if n == 0 {
                        return None;
                    }
                    if depth == 0 {
                        return Some(ext_read(&buf2[..len2], 0)?.blk);
                    }
                    let (_, next) = idx_read(&buf2[..len2], 0)?;
                    if next == 0 {
                        return None;
                    }
                    child = next;
                }
                return None;
            }
            plen -= 1;
        }
        None
    }

    /// Logical -> physical block through the extent tree. 0 means a
    /// sparse hole or an unwritten (preallocated) extent.
    pub fn map_read(&mut self, ino: u32, lblock: u32) -> Option<u64> {
        self.map_extent(ino, lblock).map(|h| h.phys)
    }

    /// Tree depth of `ino`'s extent tree (0 = everything in the
    /// inode root). Diagnostic/test aid.
    pub fn tree_depth(&mut self, ino: u32) -> Option<u32> {
        let mut buf = [0u8; MAX_BLOCK];
        let len = self.read_node(ino, NodeLoc::Root, &mut buf)?;
        eh_depth(&buf[..len])
    }

    /// (extents, unwritten blocks) over the whole tree. Diagnostic
    /// aid: walks every leaf with an explicit stack, no recursion.
    pub fn extent_stats(&mut self, ino: u32) -> Option<(u32, u32)> {
        let mut stack: [(NodeLoc, usize); 6] = [(NodeLoc::Root, 0); 6];
        let mut sp = 1usize;
        let mut extents = 0u32;
        let mut unwritten = 0u32;
        let mut buf = [0u8; MAX_BLOCK];
        while sp > 0 {
            let (loc, idx) = stack[sp - 1];
            let len = self.read_node(ino, loc, &mut buf)?;
            let depth = eh_depth(&buf[..len])?;
            let entries = eh_entries(&buf[..len])? as usize;
            if depth == 0 {
                for i in 0..entries {
                    let e = ext_read(&buf[..len], i)?;
                    extents += 1;
                    if e.unwritten {
                        unwritten += e.len;
                    }
                }
                sp -= 1;
            } else if idx < entries {
                let (_, leaf) = idx_read(&buf[..len], idx)?;
                if leaf == 0 {
                    return None;
                }
                stack[sp - 1].1 += 1;
                if sp >= stack.len() {
                    return None;
                }
                stack[sp] = (NodeLoc::Block(leaf), 0);
                sp += 1;
            } else {
                sp -= 1;
            }
        }
        Some((extents, unwritten))
    }

    /// Insert one block into a leaf buffer that has room: merge with
    /// the previous extent, the next extent, or both when physically
    /// contiguous and of the same kind; else insert a fresh extent.
    /// Returns false when `lblock` is already covered (the caller
    /// must convert or skip instead of inserting).
    fn leaf_insert_one(
        buf: &mut [u8; MAX_BLOCK],
        len: usize,
        lb: u32,
        phys: u64,
        unwritten: bool,
    ) -> Option<bool> {
        let entries = eh_entries(&buf[..len])? as usize;
        let max = eh_max(&buf[..len])? as usize;
        // First index with blk > lb; prev is the candidate cover.
        let mut pos = entries;
        for i in 0..entries {
            let e = ext_read(&buf[..len], i)?;
            if e.blk > lb {
                pos = i;
                break;
            }
        }
        if pos > 0 {
            let prev = ext_read(&buf[..len], pos - 1)?;
            if lb < prev.blk.saturating_add(prev.len) {
                // Already covered: same block only counts when the
                // physical block matches; anything else is corrupt.
                if prev.unwritten == unwritten
                    && prev.phys.checked_add((lb - prev.blk) as u64)? == phys
                {
                    return Some(false);
                }
                return None;
            }
            // Merge with prev when contiguous, same kind, and the
            // extent is not already at the 32768 cap.
            if prev.unwritten == unwritten
                && prev.blk + prev.len == lb
                && prev.phys + prev.len as u64 == phys
                && prev.len < ext_max_len(unwritten)
            {
                let mut e = prev;
                e.len += 1;
                ext_write(buf, pos - 1, &e)?;
                // Merged into prev; try merging prev with next too.
                if pos < entries {
                    let next = ext_read(&buf[..len], pos)?;
                    if next.unwritten == unwritten
                        && e.blk + e.len == next.blk
                        && e.phys + e.len as u64 == next.phys
                        && e.len + next.len <= ext_max_len(unwritten)
                    {
                        e.len += next.len;
                        ext_write(buf, pos - 1, &e)?;
                        // Delete next: shift left.
                        for j in pos..entries - 1 {
                            let mv = ext_read(&buf[..len], j + 1)?;
                            ext_write(buf, j, &mv)?;
                        }
                        eh_set_count(buf, len, (entries - 1) as u16);
                    }
                }
                return Some(true);
            }
        }
        // Merge with next when this block starts it.
        if pos < entries {
            let next = ext_read(&buf[..len], pos)?;
            if next.unwritten == unwritten
                && next.blk == lb + 1
                && next.phys == phys + 1
                && next.len < ext_max_len(unwritten)
            {
                let mut e = next;
                e.blk = lb;
                e.phys = phys;
                e.len += 1;
                ext_write(buf, pos, &e)?;
                return Some(true);
            }
        }
        if entries >= max {
            return None; // caller splits the leaf and retries
        }
        // Shift right from pos and insert.
        for j in (pos..entries).rev() {
            let mv = ext_read(&buf[..len], j)?;
            ext_write(buf, j + 1, &mv)?;
        }
        ext_write(
            buf,
            pos,
            &ExtEnt {
                blk: lb,
                len: 1,
                unwritten,
                phys,
            },
        )?;
        eh_set_count(buf, len, (entries + 1) as u16);
        Some(true)
    }

    /// Split a full leaf in two: the upper half of its entries
    /// moves to a fresh block. When the leaf is the inode root, the
    /// root grows instead: the left half moves to a second fresh
    /// block and the root becomes a depth-1 index with two entries.
    /// Otherwise the new index entry propagates up the path.
    /// Current free-block count from the superblock (kept current
    /// by the allocator through the cache).
    fn free_blocks_count(&mut self) -> Option<u32> {
        let (blk, off) = self.sb_loc();
        let s = self.slot_for(blk)?;
        let b = self.blk(s)?;
        rd32(b, off + 12)
    }

    /// How many blocks a split cascade starting at `leaf` would
    /// allocate: 1 for the leaf split itself (+1 when the leaf is
    /// the root: the left half needs its own block), then one per
    /// full ancestor until the first non-full one; a full root
    /// costs one more for the grow. The caller checks this against
    /// the free count BEFORE mutating anything, so an ENOSPC split
    /// fails clean instead of stranding a half-split tree with
    /// orphaned blocks (the CVE-2026-31448 class: a failed insert
    /// leaving residual/orphaned extent state behind).
    fn split_needs(
        &mut self,
        ino: u32,
        path: &[PathEnt; 6],
        plen: usize,
        leaf: NodeLoc,
    ) -> Option<u32> {
        let mut needs = 1u32;
        if leaf == NodeLoc::Root {
            needs += 1;
        }
        let mut buf = [0u8; MAX_BLOCK];
        for level in (0..plen).rev() {
            let loc = path[level].loc;
            let len = self.read_node(ino, loc, &mut buf)?;
            let entries = eh_entries(&buf[..len])? as usize;
            let max = eh_max(&buf[..len])? as usize;
            if entries < max {
                return Some(needs);
            }
            needs += 1; // this ancestor splits (or the root grows)
            if loc == NodeLoc::Root {
                // A full root at max depth cannot grow: the insert
                // is impossible (a file this large is out of scope),
                // so fail before mutating anything.
                if eh_depth(&buf[..len])? >= MAX_EXT_DEPTH {
                    return None;
                }
                return Some(needs);
            }
        }
        Some(needs)
    }

    fn split_leaf_only(
        &mut self,
        ino: u32,
        path: &[PathEnt; 6],
        plen: usize,
        leaf: NodeLoc,
        buf: &mut [u8; MAX_BLOCK],
        len: usize,
    ) -> Option<()> {
        // Fail clean on ENOSPC before touching the tree.
        let needs = self.split_needs(ino, path, plen, leaf)?;
        if self.free_blocks_count()? < needs {
            return None;
        }
        let entries = eh_entries(&buf[..len])? as usize;
        let mid = entries / 2;
        let new_blk = self.alloc_block()?;
        let mut nbuf = [0u8; MAX_BLOCK];
        let nlen = self.node_len(NodeLoc::Block(new_blk));
        let ncap = (nlen - 12) / 12;
        eh_set(&mut nbuf, 0, ncap as u16, 0);
        for (j, i) in (mid..entries).enumerate() {
            let e = ext_read(&buf[..len], i)?;
            ext_write(&mut nbuf, j, &e)?;
        }
        eh_set(&mut nbuf, (entries - mid) as u16, ncap as u16, 0);
        eh_set_count(buf, len, mid as u16);
        let right_key = ext_read(&nbuf[..nlen], 0)?.blk;
        if leaf == NodeLoc::Root {
            // Grow the root: left half to a fresh block, root
            // becomes a depth-1 index with two entries.
            let left_blk = self.alloc_block()?;
            let mut lbuf = [0u8; MAX_BLOCK];
            lbuf[..len].copy_from_slice(&buf[..len]);
            let llen = self.node_len(NodeLoc::Block(left_blk));
            let lcap = (llen - 12) / 12;
            eh_set(&mut lbuf, mid as u16, lcap as u16, 0);
            self.write_node(ino, NodeLoc::Block(left_blk), &lbuf)?;
            self.write_node(ino, NodeLoc::Block(new_blk), &nbuf)?;
            self.bump_blocks(ino, 2 * self.bs() as i64 / 512)?;
            let left_key = ext_read(&lbuf[..llen], 0)?.blk;
            let mut rbuf = [0u8; MAX_BLOCK];
            eh_set(&mut rbuf, 2, 4, 1);
            idx_write(&mut rbuf, 0, left_key, left_blk)?;
            idx_write(&mut rbuf, 1, right_key, new_blk)?;
            self.write_node(ino, NodeLoc::Root, &rbuf)?;
            return Some(());
        }
        self.write_node(ino, leaf, buf)?;
        self.write_node(ino, NodeLoc::Block(new_blk), &nbuf)?;
        self.bump_blocks(ino, self.bs() as i64 / 512)?;
        self.insert_index_up(ino, path, plen, right_key, new_blk)
    }

    /// Insert the pending index entry `(key, blk)` into the parent
    /// chain from `path[..plen]`, splitting interior nodes as needed
    /// and growing the root when it fills. The parent at
    /// `path[plen-1]` may be the root (when a non-root leaf splits
    /// under it): a full root is never split in place — the loop
    /// drops to the plen==0 arm, which grows a new level instead
    /// (splitting it here would leave a same-depth interior node
    /// as a child of the root). Root-leaf splits grow the root
    /// inside `split_leaf_only` and never reach this function.
    fn insert_index_up(
        &mut self,
        ino: u32,
        path: &[PathEnt; 6],
        mut plen: usize,
        mut key: u32,
        mut blk: u64,
    ) -> Option<()> {
        loop {
            if plen == 0 {
                // Insert into the root.
                let mut buf = [0u8; MAX_BLOCK];
                let len = self.read_node(ino, NodeLoc::Root, &mut buf)?;
                let entries = eh_entries(&buf[..len])? as usize;
                let max = eh_max(&buf[..len])? as usize;
                if entries < max {
                    let mut pos = entries;
                    for i in 0..entries {
                        let (b, _) = idx_read(&buf[..len], i)?;
                        if b > key {
                            pos = i;
                            break;
                        }
                    }
                    for j in (pos..entries).rev() {
                        let mv = idx_read(&buf[..len], j)?;
                        idx_write(&mut buf, j + 1, mv.0, mv.1)?;
                    }
                    idx_write(&mut buf, pos, key, blk)?;
                    eh_set_count(&mut buf, len, (entries + 1) as u16);
                    self.write_node(ino, NodeLoc::Root, &buf)?;
                    return Some(());
                }
                // Root full: move its entries to a fresh block, root
                // becomes depth+1 with a single index, then insert
                // the pending entry into the fresh block (it has
                // room: it holds <= 4 entries of >= 84 capacity).
                let depth = eh_depth(&buf[..len])?;
                let new_blk = self.alloc_block()?;
                let mut nbuf = [0u8; MAX_BLOCK];
                let nlen = self.node_len(NodeLoc::Block(new_blk));
                let ncap = (nlen - 12) / 12;
                nbuf[..len].copy_from_slice(&buf[..len]);
                eh_set(&mut nbuf, entries as u16, ncap as u16, depth as u16);
                self.write_node(ino, NodeLoc::Block(new_blk), &nbuf)?;
                let first_key = idx_read(&buf[..len], 0)?.0;
                let mut rbuf = [0u8; MAX_BLOCK];
                eh_set(&mut rbuf, 1, 4, (depth + 1) as u16);
                idx_write(&mut rbuf, 0, first_key, new_blk)?;
                self.write_node(ino, NodeLoc::Root, &rbuf)?;
                self.bump_blocks(ino, self.bs() as i64 / 512)?;
                // Insert pending into the fresh block.
                let mut buf2 = [0u8; MAX_BLOCK];
                let len2 = self.read_node(ino, NodeLoc::Block(new_blk), &mut buf2)?;
                let entries2 = eh_entries(&buf2[..len2])? as usize;
                let mut pos = entries2;
                for i in 0..entries2 {
                    let (b, _) = idx_read(&buf2[..len2], i)?;
                    if b > key {
                        pos = i;
                        break;
                    }
                }
                for j in (pos..entries2).rev() {
                    let mv = idx_read(&buf2[..len2], j)?;
                    idx_write(&mut buf2, j + 1, mv.0, mv.1)?;
                }
                idx_write(&mut buf2, pos, key, blk)?;
                eh_set_count(&mut buf2, len2, (entries2 + 1) as u16);
                self.write_node(ino, NodeLoc::Block(new_blk), &buf2)?;
                return Some(());
            }
            // Insert into the parent at path[plen-1], right after the
            // child we came from.
            let parent = path[plen - 1];
            let mut buf = [0u8; MAX_BLOCK];
            let len = self.read_node(ino, parent.loc, &mut buf)?;
            let entries = eh_entries(&buf[..len])? as usize;
            let max = eh_max(&buf[..len])? as usize;
            let pos = parent.idx + 1;
            if entries < max {
                for j in (pos..entries).rev() {
                    let mv = idx_read(&buf[..len], j)?;
                    idx_write(&mut buf, j + 1, mv.0, mv.1)?;
                }
                idx_write(&mut buf, pos, key, blk)?;
                eh_set_count(&mut buf, len, (entries + 1) as u16);
                self.write_node(ino, parent.loc, &buf)?;
                return Some(());
            }
            if parent.loc == NodeLoc::Root {
                // A full root never splits in place: dropping to
                // the plen==0 arm grows a new level instead.
                // Splitting it here would leave a same-depth
                // interior node as a child of the root — an invalid
                // tree (caught by the host-side model fuzz).
                plen -= 1;
                continue;
            }
            // Parent full: split it. The pending entry goes into
            // whichever half owns its key; the separator (first key
            // of the right half) propagates upward.
            let mid = entries / 2;
            let depth = eh_depth(&buf[..len])?;
            let new_blk = self.alloc_block()?;
            let mut nbuf = [0u8; MAX_BLOCK];
            let nlen = self.node_len(NodeLoc::Block(new_blk));
            let ncap = (nlen - 12) / 12;
            eh_set(&mut nbuf, 0, ncap as u16, depth as u16);
            for (j, i) in (mid..entries).enumerate() {
                let mv = idx_read(&buf[..len], i)?;
                idx_write(&mut nbuf, j, mv.0, mv.1)?;
            }
            eh_set(&mut nbuf, (entries - mid) as u16, ncap as u16, depth as u16);
            eh_set_count(&mut buf, len, mid as u16);
            // Insert pending into the owning half.
            if pos < mid {
                for j in (pos..mid).rev() {
                    let mv = idx_read(&buf[..len], j)?;
                    idx_write(&mut buf, j + 1, mv.0, mv.1)?;
                }
                idx_write(&mut buf, pos, key, blk)?;
                eh_set_count(&mut buf, len, (mid + 1) as u16);
            } else {
                let p2 = pos - mid;
                let nentries = entries - mid;
                for j in (p2..nentries).rev() {
                    let mv = idx_read(&nbuf[..nlen], j)?;
                    idx_write(&mut nbuf, j + 1, mv.0, mv.1)?;
                }
                idx_write(&mut nbuf, p2, key, blk)?;
                eh_set_count(&mut nbuf, nlen, (nentries + 1) as u16);
            }
            self.write_node(ino, parent.loc, &buf)?;
            self.write_node(ino, NodeLoc::Block(new_blk), &nbuf)?;
            self.bump_blocks(ino, self.bs() as i64 / 512)?;
            key = idx_read(&nbuf[..nlen], 0)?.0;
            blk = new_blk;
            plen -= 1;
        }
    }

    /// Insert one block `(lb, phys, unwritten)` into the tree,
    /// merging with neighbours when contiguous. The caller must
    /// have checked that `lb` is not already mapped.
    pub fn extent_insert(&mut self, ino: u32, lb: u32, phys: u64, unwritten: bool) -> Option<()> {
        let node = self.read_inode(ino)?;
        if node.flags & EXT4_EXTENTS_FL == 0 {
            return None;
        }
        for _ in 0..3 {
            let mut path = [PathEnt {
                loc: NodeLoc::Root,
                idx: 0,
            }; 6];
            let mut plen = 0usize;
            let leaf = self.descend(ino, lb, &mut path, &mut plen)?;
            let mut buf = [0u8; MAX_BLOCK];
            let len = self.read_node(ino, leaf, &mut buf)?;
            let entries = eh_entries(&buf[..len])? as usize;
            let max = eh_max(&buf[..len])? as usize;
            if entries < max {
                Self::leaf_insert_one(&mut buf, len, lb, phys, unwritten)?;
                self.write_node(ino, leaf, &buf)?;
                // A backwards merge can lower the leaf's first
                // key: refresh the parent index chain.
                self.fixup_indexes(ino, lb)?;
                return Some(());
            }
            self.split_leaf_only(ino, &path, plen, leaf, &mut buf, len)?;
        }
        None
    }

    /// Convert the unwritten extent covering `lblock` into a written
    /// one for exactly that block, splitting the extent when the
    /// block sits in the middle. Returns the physical block.
    pub fn extent_convert(&mut self, ino: u32, lblock: u32) -> Option<u64> {
        for _ in 0..3 {
            let hit = self.map_extent(ino, lblock)?;
            if !hit.unwritten {
                return Some(hit.phys);
            }
            let mut path = [PathEnt {
                loc: NodeLoc::Root,
                idx: 0,
            }; 6];
            let mut plen = 0usize;
            let leaf = self.descend(ino, lblock, &mut path, &mut plen)?;
            let mut buf = [0u8; MAX_BLOCK];
            let len = self.read_node(ino, leaf, &mut buf)?;
            let entries = eh_entries(&buf[..len])? as usize;
            let max = eh_max(&buf[..len])? as usize;
            // Locate the covering extent.
            let mut pos = None;
            for i in 0..entries {
                let e = ext_read(&buf[..len], i)?;
                if lblock >= e.blk && lblock < e.blk + e.len {
                    pos = Some(i);
                    break;
                }
            }
            let i = pos?;
            let e = ext_read(&buf[..len], i)?;
            if e.len == 1 {
                let mut w = e;
                w.unwritten = false;
                ext_write(&mut buf, i, &w)?;
                self.write_node(ino, leaf, &buf)?;
                // Merge with written neighbours when contiguous.
                self.merge_around(ino, lblock)?;
                self.fixup_indexes(ino, lblock)?;
                return Some(e.phys);
            }
            // Splitting needs up to 2 extra slots.
            let extra = if lblock == e.blk || lblock == e.blk + e.len - 1 {
                1
            } else {
                2
            };
            if entries + extra > max {
                // Split the leaf first, then retry the conversion in
                // the owning half.
                self.split_leaf_only(ino, &path, plen, leaf, &mut buf, len)?;
                continue;
            }
            let phys = e.phys + (lblock - e.blk) as u64;
            if lblock == e.blk {
                // [lb,1] written, rest unwritten after it.
                for j in (i + 1..entries).rev() {
                    let mv = ext_read(&buf[..len], j)?;
                    ext_write(&mut buf, j + 1, &mv)?;
                }
                ext_write(
                    &mut buf,
                    i,
                    &ExtEnt {
                        blk: lblock,
                        len: 1,
                        unwritten: false,
                        phys,
                    },
                )?;
                ext_write(
                    &mut buf,
                    i + 1,
                    &ExtEnt {
                        blk: lblock + 1,
                        len: e.len - 1,
                        unwritten: true,
                        phys: phys + 1,
                    },
                )?;
                eh_set_count(&mut buf, len, (entries + 1) as u16);
            } else if lblock == e.blk + e.len - 1 {
                // Rest unwritten, [lb,1] written after it.
                for j in (i + 1..entries).rev() {
                    let mv = ext_read(&buf[..len], j)?;
                    ext_write(&mut buf, j + 1, &mv)?;
                }
                ext_write(
                    &mut buf,
                    i,
                    &ExtEnt {
                        blk: e.blk,
                        len: e.len - 1,
                        unwritten: true,
                        phys: e.phys,
                    },
                )?;
                ext_write(
                    &mut buf,
                    i + 1,
                    &ExtEnt {
                        blk: lblock,
                        len: 1,
                        unwritten: false,
                        phys,
                    },
                )?;
                eh_set_count(&mut buf, len, (entries + 1) as u16);
            } else {
                // Middle: [before] unwritten, [lb,1] written,
                // [after] unwritten.
                for j in (i + 1..entries).rev() {
                    let mv = ext_read(&buf[..len], j)?;
                    ext_write(&mut buf, j + 2, &mv)?;
                }
                ext_write(
                    &mut buf,
                    i,
                    &ExtEnt {
                        blk: e.blk,
                        len: lblock - e.blk,
                        unwritten: true,
                        phys: e.phys,
                    },
                )?;
                ext_write(
                    &mut buf,
                    i + 1,
                    &ExtEnt {
                        blk: lblock,
                        len: 1,
                        unwritten: false,
                        phys,
                    },
                )?;
                ext_write(
                    &mut buf,
                    i + 2,
                    &ExtEnt {
                        blk: lblock + 1,
                        len: e.blk + e.len - (lblock + 1),
                        unwritten: true,
                        phys: phys + 1,
                    },
                )?;
                eh_set_count(&mut buf, len, (entries + 2) as u16);
            }
            self.write_node(ino, leaf, &buf)?;
            self.merge_around(ino, lblock)?;
            self.fixup_indexes(ino, lblock)?;
            return Some(phys);
        }
        None
    }

    /// After a conversion, merge the written extent covering `lb`
    /// with written neighbours when physically contiguous.
    fn merge_around(&mut self, ino: u32, lb: u32) -> Option<()> {
        let mut path = [PathEnt {
            loc: NodeLoc::Root,
            idx: 0,
        }; 6];
        let mut plen = 0usize;
        let leaf = self.descend(ino, lb, &mut path, &mut plen)?;
        let mut buf = [0u8; MAX_BLOCK];
        let len = self.read_node(ino, leaf, &mut buf)?;
        let entries = eh_entries(&buf[..len])? as usize;
        let mut pos = None;
        for i in 0..entries {
            let e = ext_read(&buf[..len], i)?;
            if lb >= e.blk && lb < e.blk + e.len {
                pos = Some(i);
                break;
            }
        }
        let i = pos?;
        let mut cur = ext_read(&buf[..len], i)?;
        if cur.unwritten {
            return Some(());
        }
        let mut entries = entries;
        // Merge with next.
        if i + 1 < entries {
            let next = ext_read(&buf[..len], i + 1)?;
            if !next.unwritten
                && cur.blk + cur.len == next.blk
                && cur.phys + cur.len as u64 == next.phys
                && cur.len + next.len <= MAX_EXT_LEN
            {
                cur.len += next.len;
                ext_write(&mut buf, i, &cur)?;
                for j in i + 1..entries - 1 {
                    let mv = ext_read(&buf[..len], j + 1)?;
                    ext_write(&mut buf, j, &mv)?;
                }
                entries -= 1;
                eh_set_count(&mut buf, len, entries as u16);
            }
        }
        // Merge with prev.
        if i > 0 {
            let prev = ext_read(&buf[..len], i - 1)?;
            if !prev.unwritten
                && prev.blk + prev.len == cur.blk
                && prev.phys + prev.len as u64 == cur.phys
                && prev.len + cur.len <= MAX_EXT_LEN
            {
                let mut m = prev;
                m.len += cur.len;
                ext_write(&mut buf, i - 1, &m)?;
                for j in i..entries - 1 {
                    let mv = ext_read(&buf[..len], j + 1)?;
                    ext_write(&mut buf, j, &mv)?;
                }
                eh_set_count(&mut buf, len, (entries - 1) as u16);
            }
        }
        self.write_node(ino, leaf, &buf)
    }

    /// First logical block of the subtree rooted at `loc`
    /// (leftmost leaf's first extent), or `None` when the subtree
    /// holds no extents.
    fn subtree_first(&mut self, ino: u32, mut loc: NodeLoc) -> Option<u32> {
        let mut buf = [0u8; MAX_BLOCK];
        for _ in 0..6 {
            let len = self.read_node(ino, loc, &mut buf)?;
            let depth = eh_depth(&buf[..len])?;
            let entries = eh_entries(&buf[..len])? as usize;
            if entries == 0 {
                return None;
            }
            if depth == 0 {
                return Some(ext_read(&buf[..len], 0)?.blk);
            }
            let (_, child) = idx_read(&buf[..len], 0)?;
            if child == 0 {
                return None;
            }
            loc = NodeLoc::Block(child);
        }
        None
    }

    /// Fix stale index keys above `loc`: the parent entry for a
    /// subtree must equal the subtree's first logical block
    /// (Linux's `ext4_ext_correct_indexes` — the function behind
    /// CVE-2026-31449, whose upstream bug was an unvalidated index
    /// position; every index used here comes from a validated
    /// descent path, and `idx_read` bounds-checks it). Walks up
    /// while the subtree is its parent's first child; stops at the
    /// first non-zero child index or when the key already matches.
    /// Callers invoke this after any mutation that can move a
    /// leaf's first extent: insert merging backwards into it,
    /// conversion splits, removal shrinking/deleting it, and prune
    /// dropping a parent's first entry. A stale key is not benign:
    /// a key that is too large makes `descend` follow the wrong
    /// sibling and report a mapped block as a hole.
    fn correct_indexes(
        &mut self,
        ino: u32,
        path: &[PathEnt; 6],
        plen: usize,
        loc: NodeLoc,
    ) -> Option<()> {
        // An empty subtree (e.g. the file's last extent was just
        // removed) has no key left to correct: success, not a
        // failure. (A corrupt zero child pointer also yields
        // None here; ignoring it only skips a key update on a
        // tree whose next descent will fail anyway.)
        let Some(first) = self.subtree_first(ino, loc) else {
            return Some(());
        };
        let mut level = plen;
        while level > 0 {
            let parent = path[level - 1];
            let mut buf = [0u8; MAX_BLOCK];
            let len = self.read_node(ino, parent.loc, &mut buf)?;
            let (key, leaf) = idx_read(&buf[..len], parent.idx)?;
            if key == first {
                return Some(());
            }
            idx_write(&mut buf, parent.idx, first, leaf)?;
            self.write_node(ino, parent.loc, &buf)?;
            if parent.idx != 0 {
                return Some(());
            }
            level -= 1;
        }
        Some(())
    }

    /// Fresh-descend `lblock` and correct the index keys above its
    /// leaf. Convenience wrapper for the post-mutation call sites.
    fn fixup_indexes(&mut self, ino: u32, lblock: u32) -> Option<()> {
        let mut path = [PathEnt {
            loc: NodeLoc::Root,
            idx: 0,
        }; 6];
        let mut plen = 0usize;
        let leaf = self.descend(ino, lblock, &mut path, &mut plen)?;
        self.correct_indexes(ino, &path, plen, leaf)
    }
}

/// Set only the eh_entries field of a node buffer.
fn eh_set_count(buf: &mut [u8; MAX_BLOCK], _len: usize, entries: u16) {
    let _ = wr16(buf, 2, entries);
}

impl<I: BlockIoMut> Ext4Fs<I> {
    // ---- extent removal ----

    /// Remove one logical block from the tree, freeing its physical
    /// block. Shrinks the covering extent, splits it when the block
    /// sits in the middle, or deletes it when it was the only block.
    /// A leaf emptied by the removal is pruned (its block freed and
    /// its index entry removed, collapsing upward as needed).
    pub fn extent_remove_one(&mut self, ino: u32, lb: u32) -> Option<()> {
        for _ in 0..3 {
            let hit = self.map_extent(ino, lb)?;
            if hit.phys == 0 && !hit.unwritten {
                return Some(()); // already a hole
            }
            // The physical block of an unwritten extent is reserved
            // too: map_extent reports phys 0 for unwritten, so
            // recover it from the covering extent directly.
            let mut path = [PathEnt {
                loc: NodeLoc::Root,
                idx: 0,
            }; 6];
            let mut plen = 0usize;
            let leaf = self.descend(ino, lb, &mut path, &mut plen)?;
            let mut buf = [0u8; MAX_BLOCK];
            let len = self.read_node(ino, leaf, &mut buf)?;
            let entries = eh_entries(&buf[..len])? as usize;
            let max = eh_max(&buf[..len])? as usize;
            let mut pos = None;
            for i in 0..entries {
                let e = ext_read(&buf[..len], i)?;
                if lb >= e.blk && lb < e.blk + e.len {
                    pos = Some(i);
                    break;
                }
            }
            let i = pos?;
            let e = ext_read(&buf[..len], i)?;
            let phys = e.phys + (lb - e.blk) as u64;
            self.free_block(phys)?;
            self.bump_blocks(ino, -(self.bs() as i64 / 512))?;
            if e.len == 1 {
                for j in i..entries - 1 {
                    let mv = ext_read(&buf[..len], j + 1)?;
                    ext_write(&mut buf, j, &mv)?;
                }
                eh_set_count(&mut buf, len, (entries - 1) as u16);
                self.write_node(ino, leaf, &buf)?;
                if entries - 1 == 0 {
                    self.prune_empty(ino, &path, plen, leaf)?;
                }
                // Deleting the leaf's first extent moves its key.
                self.fixup_indexes(ino, lb)?;
                return Some(());
            }
            if lb == e.blk {
                let mut n = e;
                n.blk += 1;
                n.phys += 1;
                n.len -= 1;
                ext_write(&mut buf, i, &n)?;
                self.write_node(ino, leaf, &buf)?;
                // Shrinking the leaf's first extent moves its key.
                self.fixup_indexes(ino, lb)?;
                return Some(());
            }
            if lb == e.blk + e.len - 1 {
                let mut n = e;
                n.len -= 1;
                ext_write(&mut buf, i, &n)?;
                self.write_node(ino, leaf, &buf)?;
                return Some(());
            }
            // Middle: needs one extra slot to split in two.
            if entries + 1 > max {
                self.split_leaf_only(ino, &path, plen, leaf, &mut buf, len)?;
                continue;
            }
            for j in (i + 1..entries).rev() {
                let mv = ext_read(&buf[..len], j)?;
                ext_write(&mut buf, j + 1, &mv)?;
            }
            ext_write(
                &mut buf,
                i,
                &ExtEnt {
                    blk: e.blk,
                    len: lb - e.blk,
                    unwritten: e.unwritten,
                    phys: e.phys,
                },
            )?;
            ext_write(
                &mut buf,
                i + 1,
                &ExtEnt {
                    blk: lb + 1,
                    len: e.blk + e.len - (lb + 1),
                    unwritten: e.unwritten,
                    phys: phys + 1,
                },
            )?;
            eh_set_count(&mut buf, len, (entries + 1) as u16);
            self.write_node(ino, leaf, &buf)?;
            return Some(());
        }
        None
    }

    /// A leaf (or interior node) just emptied: free its block and
    /// remove its index entry from the parent, collapsing upward
    /// while parents empty out. An emptied root becomes a depth-0
    /// empty header.
    fn prune_empty(
        &mut self,
        ino: u32,
        path: &[PathEnt; 6],
        mut plen: usize,
        mut loc: NodeLoc,
    ) -> Option<()> {
        loop {
            match loc {
                NodeLoc::Root => {
                    let mut buf = [0u8; MAX_BLOCK];
                    eh_set(&mut buf, 0, 4, 0);
                    self.write_node(ino, NodeLoc::Root, &buf)?;
                    return Some(());
                }
                NodeLoc::Block(blk) => {
                    self.free_block(blk)?;
                    self.bump_blocks(ino, -(self.bs() as i64 / 512))?;
                }
            }
            if plen == 0 {
                return Some(());
            }
            let parent = path[plen - 1];
            let mut buf = [0u8; MAX_BLOCK];
            let len = self.read_node(ino, parent.loc, &mut buf)?;
            let entries = eh_entries(&buf[..len])? as usize;
            if parent.idx >= entries {
                return None;
            }
            for j in parent.idx..entries - 1 {
                let mv = idx_read(&buf[..len], j + 1)?;
                idx_write(&mut buf, j, mv.0, mv.1)?;
            }
            eh_set_count(&mut buf, len, (entries - 1) as u16);
            self.write_node(ino, parent.loc, &buf)?;
            if entries - 1 != 0 {
                if parent.idx == 0 {
                    // The parent's first child changed: refresh
                    // the index keys above the parent.
                    self.correct_indexes(ino, path, plen - 1, parent.loc)?;
                }
                return Some(());
            }
            // Parent emptied too: collapse it as well.
            loc = parent.loc;
            plen -= 1;
        }
    }

    /// Free every data block of `ino` plus its extent-tree blocks,
    /// and zero the map/size/`i_blocks` fields. The inode itself
    /// stays allocated — the caller frees it with `free_inode`.
    fn free_map(&mut self, ino: u32) -> Option<()> {
        let node = self.read_inode(ino)?;
        if node.flags & EXT4_EXTENTS_FL == 0 {
            return None;
        }
        // Free data blocks first (the tree must stay intact while
        // the map is walked). Walk extent by extent, not by size:
        // KEEP_SIZE preallocation past EOF must be freed too.
        // Unwritten extents are freed like written ones.
        let mut lb = 0u64;
        loop {
            // Find the next mapped extent at or after lb, freeing
            // its whole run at once.
            let hit = self.map_extent(ino, lb as u32)?;
            if hit.phys == 0 && !hit.unwritten {
                // Hole: skip to the next extent's start.
                if hit.start == u32::MAX {
                    break;
                }
                lb = hit.start as u64;
                continue;
            }
            // Re-read the covering extent to get its physical base.
            let mut path = [PathEnt {
                loc: NodeLoc::Root,
                idx: 0,
            }; 6];
            let mut plen = 0usize;
            let leaf = self.descend(ino, lb as u32, &mut path, &mut plen)?;
            let mut buf = [0u8; MAX_BLOCK];
            let len = self.read_node(ino, leaf, &mut buf)?;
            let entries = eh_entries(&buf[..len])? as usize;
            let mut done = false;
            for i in 0..entries {
                let e = ext_read(&buf[..len], i)?;
                if (lb as u32) < e.blk + e.len && (lb as u32) >= e.blk {
                    for k in 0..e.len {
                        self.free_block(e.phys + k as u64)?;
                    }
                    lb = (e.blk + e.len) as u64;
                    done = true;
                    break;
                }
            }
            if !done {
                break;
            }
        }
        // Free the tree blocks themselves with an explicit DFS
        // stack (no recursion): children before parents.
        let mut stack: [(NodeLoc, usize); 6] = [(NodeLoc::Root, 0); 6];
        let mut sp = 1usize;
        let mut buf = [0u8; MAX_BLOCK];
        while sp > 0 {
            let (loc, idx) = stack[sp - 1];
            let len = self.read_node(ino, loc, &mut buf)?;
            let depth = eh_depth(&buf[..len])?;
            let entries = eh_entries(&buf[..len])? as usize;
            if depth == 0 {
                if let NodeLoc::Block(b) = loc {
                    self.free_block(b)?;
                }
                sp -= 1;
            } else if idx < entries {
                let (_, leaf) = idx_read(&buf[..len], idx)?;
                if leaf == 0 {
                    return None;
                }
                stack[sp - 1].1 += 1;
                if sp >= stack.len() {
                    return None;
                }
                stack[sp] = (NodeLoc::Block(leaf), 0);
                sp += 1;
            } else {
                if let NodeLoc::Block(b) = loc {
                    self.free_block(b)?;
                }
                sp -= 1;
            }
        }
        let mut raw = self.read_inode_raw(ino)?;
        raw[40..100].fill(0);
        // Fresh empty extent header, so a reused inode is valid.
        wr16(&mut raw, 40, EXTENT_MAGIC);
        wr16(&mut raw, 42, 0);
        wr16(&mut raw, 44, 4);
        wr16(&mut raw, 46, 0);
        wr32(&mut raw, 4, 0);
        wr32(&mut raw, 108, 0);
        wr32(&mut raw, 28, 0);
        self.write_inode_raw(ino, &raw)?;
        Some(())
    }

    /// Logical -> physical block, allocating the data block on a
    /// hole. An unwritten (preallocated) block is converted to
    /// written. The allocation goal is the block right after the
    /// previous extent, so sequential writes coalesce into single
    /// extents. Updates `i_blocks` for every block allocated.
    /// `None` past the extent-tree depth cap or on allocation
    /// failure.
    pub fn map_alloc(&mut self, ino: u32, lblock: u32) -> Option<u64> {
        let hit = self.map_extent(ino, lblock)?;
        if hit.phys != 0 {
            return Some(hit.phys);
        }
        if hit.unwritten {
            return self.extent_convert(ino, lblock);
        }
        // Goal: right after the previous logical block's physical
        // block, so a sequential write extends the previous extent.
        let mut goal = 0u64;
        if lblock > 0 {
            if let Some(prev) = self.map_extent(ino, lblock - 1) {
                if prev.phys != 0 {
                    goal = prev.phys + 1;
                } else if prev.unwritten {
                    // Previous block is preallocated: its physical
                    // block is the goal even though it reads as a
                    // hole until converted.
                    let mut path = [PathEnt {
                        loc: NodeLoc::Root,
                        idx: 0,
                    }; 6];
                    let mut plen = 0usize;
                    if let Some(leaf) = self.descend(ino, lblock - 1, &mut path, &mut plen) {
                        let mut buf = [0u8; MAX_BLOCK];
                        if let Some(len) = self.read_node(ino, leaf, &mut buf) {
                            if let Some(entries) = eh_entries(&buf[..len]) {
                                for i in 0..entries as usize {
                                    if let Some(e) = ext_read(&buf[..len], i) {
                                        if lblock > e.blk && lblock - 1 < e.blk + e.len {
                                            goal = e.phys + (lblock - e.blk) as u64;
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
        let data = if goal != 0 {
            self.alloc_block_near(goal)?
        } else {
            self.alloc_block()?
        };
        if self.extent_insert(ino, lblock, data, false).is_none() {
            // The insert failed (ENOSPC in a split, or a corrupt
            // tree): hand the block back instead of stranding an
            // allocated-but-unreferenced block e2fsck would flag.
            let _ = self.free_block(data);
            return None;
        }
        self.bump_blocks(ino, self.bs() as i64 / 512)?;
        Some(data)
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

impl<I: BlockIoMut> Ext4Fs<I> {
    // ---- file operations ----

    /// A fresh inode raw image for a new file or directory: mode,
    /// one link, timestamps, and an empty extent-tree root with the
    /// EXTENTS flag. `i_blocks` starts at 0; the caller bumps it
    /// when blocks are allocated.
    fn fresh_inode(&self, mode: u16) -> [u8; MAX_INODE_SIZE] {
        let mut raw = [0u8; MAX_INODE_SIZE];
        wr16(&mut raw, 0, mode);
        wr16(&mut raw, 26, 1); // i_links_count
        wr32(&mut raw, 8, self.now); // atime
        wr32(&mut raw, 12, self.now); // ctime
        wr32(&mut raw, 16, self.now); // mtime
        wr32(&mut raw, 32, EXT4_EXTENTS_FL); // i_flags
                                             // Empty extent root: magic, 0 entries, max 4, depth 0.
        wr16(&mut raw, 40, EXTENT_MAGIC);
        wr16(&mut raw, 42, 0);
        wr16(&mut raw, 44, 4);
        wr16(&mut raw, 46, 0);
        raw
    }

    /// Create a regular file `name` in directory `dir_ino` with
    /// permission bits `mode` (e.g. 0o644). Returns the new inode.
    /// `None` if the name exists, is invalid, or allocation fails.
    pub fn create_file(&mut self, dir_ino: u32, name: &[u8], mode: u16) -> Option<u32> {
        let parent = self.read_inode(dir_ino)?;
        if !parent.is_dir() {
            return None;
        }
        if self.dir_lookup(dir_ino, name).is_some() {
            return None;
        }
        let ino = self.alloc_inode()?;
        let raw = self.fresh_inode(0x8000 | (mode & 0o7777));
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
        let mut raw = self.fresh_inode(0x4000 | (mode & 0o7777));
        wr32(&mut raw, 4, bs as u32); // size
        wr16(&mut raw, 26, 2); // links: . and parent's ..
        wr32(&mut raw, 28, (bs / 512) as u32); // i_blocks
                                               // Single extent [0, 1, data] in the root.
        wr16(&mut raw, 42, 1);
        wr32(&mut raw, 52, 0);
        wr16(&mut raw, 56, 1);
        wr16(&mut raw, 58, (data >> 32) as u16);
        wr32(&mut raw, 60, data as u32);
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
        // A write always stamps mtime/ctime, even when it only
        // overwrites inside the file and the size does not move.
        let mut raw = self.read_inode_raw(ino)?;
        if end > node.size {
            wr32(&mut raw, 4, end as u32);
            if node.mode & 0xf000 == 0x8000 {
                wr32(&mut raw, 108, (end >> 32) as u32);
            }
        }
        wr32(&mut raw, 16, self.now); // mtime
        wr32(&mut raw, 12, self.now); // ctime
        self.write_inode_raw(ino, &raw)?;
        Some(done)
    }

    /// Read up to `out.len()` bytes of `ino` at `offset`, through
    /// the cache — so it sees un-synced writes. Holes and unwritten
    /// (preallocated) extents read as zeros (Linux semantics).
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
    /// (no `rmdir` in this rung). When the last link goes away the
    /// data blocks, extent-tree blocks and inode are freed.
    pub fn unlink(&mut self, dir_ino: u32, name: &[u8]) -> Option<()> {
        let ino = self.dir_remove(dir_ino, name)?;
        let node = self.read_inode(ino)?;
        if node.is_dir() {
            // Cannot happen through dir_remove alone (a caller could
            // still point at a dir): restore the entry and refuse.
            self.dir_insert(dir_ino, name, ino, FT_DIR)?;
            return None;
        }
        let mut raw = self.read_inode_raw(ino)?;
        let links = rd16(&raw, 26)?;
        if links > 1 {
            wr16(&mut raw, 26, links - 1);
            wr32(&mut raw, 12, self.now);
            self.write_inode_raw(ino, &raw)?;
        } else {
            // Last link: the link count must go to 0 with dtime.
            // Leaving i_links_count at 1 makes e2fsck treat the
            // freed inode as in use (unattached inode + inode
            // bitmap differences), even though its bitmap bit is
            // clear — Linux drops i_nlink to 0 on the last unlink.
            wr32(&mut raw, 20, self.now); // dtime
            wr16(&mut raw, 26, 0); // i_links_count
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

    /// Preallocate (or punch) `len` bytes at `offset` of regular
    /// file `ino`, `fallocate(2)` semantics:
    ///   * mode 0: allocate unwritten extents covering the range;
    ///     the file size grows to cover the range.
    ///   * `FALLOC_FL_KEEP_SIZE`: allocate but do not grow the size.
    ///   * `FALLOC_FL_PUNCH_HOLE | FALLOC_FL_KEEP_SIZE`: free the
    ///     blocks in the range (offset and len must be block
    ///     aligned); the size does not change.
    ///
    /// Any other mode bit, a punch without `KEEP_SIZE`, or a
    /// non-aligned punch range is `None` (EINVAL in Linux terms).
    /// Already-mapped blocks are left alone.
    pub fn fallocate(&mut self, ino: u32, offset: u64, len: u64, mode: u32) -> Option<()> {
        if mode & !(FALLOC_FL_KEEP_SIZE | FALLOC_FL_PUNCH_HOLE) != 0 {
            return None;
        }
        let node = self.read_inode(ino)?;
        if node.is_dir() || node.flags & EXT4_EXTENTS_FL == 0 {
            return None;
        }
        if len == 0 {
            return Some(());
        }
        let bs = self.bs();
        let end = offset.checked_add(len)?;
        let punch = mode & FALLOC_FL_PUNCH_HOLE != 0;
        if punch {
            if mode & FALLOC_FL_KEEP_SIZE == 0 {
                return None;
            }
            if !offset.is_multiple_of(bs) || !len.is_multiple_of(bs) {
                return None;
            }
            let first = (offset / bs) as u32;
            let last = (end / bs) as u32;
            for lb in first..last {
                self.extent_remove_one(ino, lb)?;
            }
        } else {
            let first = (offset / bs) as u32;
            let last = end.div_ceil(bs) as u32;
            // Goal-chasing allocation: keep a running goal so a
            // fresh run allocates contiguously and merges into one
            // unwritten extent.
            let mut goal = 0u64;
            for lb in first..last {
                let hit = self.map_extent(ino, lb)?;
                if hit.phys != 0 || hit.unwritten {
                    if hit.unwritten {
                        // Continue the run after this extent.
                        goal = 0;
                    }
                    continue;
                }
                let data = if goal != 0 {
                    self.alloc_block_near(goal)?
                } else {
                    self.alloc_block()?
                };
                goal = data + 1;
                if self.extent_insert(ino, lb, data, true).is_none() {
                    let _ = self.free_block(data);
                    return None;
                }
                self.bump_blocks(ino, bs as i64 / 512)?;
            }
            if mode & FALLOC_FL_KEEP_SIZE == 0 && end > node.size {
                let mut raw = self.read_inode_raw(ino)?;
                wr32(&mut raw, 4, end as u32);
                if node.mode & 0xf000 == 0x8000 {
                    wr32(&mut raw, 108, (end >> 32) as u32);
                }
                wr32(&mut raw, 16, self.now);
                wr32(&mut raw, 12, self.now);
                self.write_inode_raw(ino, &raw)?;
                return Some(());
            }
        }
        let mut raw = self.read_inode_raw(ino)?;
        wr32(&mut raw, 16, self.now);
        wr32(&mut raw, 12, self.now);
        self.write_inode_raw(ino, &raw)?;
        Some(())
    }

    /// Resize regular file `ino` to `new_size` bytes. Growing is a
    /// sparse extend (no blocks allocated); shrinking frees every
    /// extent past the new end and zeroes the partial tail block.
    pub fn truncate(&mut self, ino: u32, new_size: u64) -> Option<()> {
        let node = self.read_inode(ino)?;
        if node.is_dir() || node.flags & EXT4_EXTENTS_FL == 0 {
            return None;
        }
        let bs = self.bs();
        if new_size >= node.size {
            if new_size == node.size {
                return Some(());
            }
            let mut raw = self.read_inode_raw(ino)?;
            wr32(&mut raw, 4, new_size as u32);
            if node.mode & 0xf000 == 0x8000 {
                wr32(&mut raw, 108, (new_size >> 32) as u32);
            }
            wr32(&mut raw, 16, self.now);
            wr32(&mut raw, 12, self.now);
            self.write_inode_raw(ino, &raw)?;
            return Some(());
        }
        let first = new_size.div_ceil(bs) as u32;
        let last = node.size.div_ceil(bs) as u32;
        // Zero the partial tail of the last kept block.
        let rem = (new_size % bs) as usize;
        if rem != 0 && first > 0 {
            if let Some(phys) = self.map_read(ino, first - 1) {
                if phys != 0 {
                    let s = self.slot_for(phys)?;
                    {
                        let b = self.blk_mut(s)?;
                        b[rem..].fill(0);
                    }
                    self.mark_dirty(s);
                }
            }
        }
        let mut lb = last;
        while lb > first {
            lb -= 1;
            self.extent_remove_one(ino, lb)?;
        }
        let mut raw = self.read_inode_raw(ino)?;
        wr32(&mut raw, 4, new_size as u32);
        if node.mode & 0xf000 == 0x8000 {
            wr32(&mut raw, 108, (new_size >> 32) as u32);
        }
        wr32(&mut raw, 16, self.now);
        wr32(&mut raw, 12, self.now);
        self.write_inode_raw(ino, &raw)?;
        Some(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ext2::MemIo;

    /// A minimal hand-built ext4 image, 1 KiB blocks, 128 blocks,
    /// 128 inodes, 1 group: sb=1, gdt=2, block bitmap=3, inode
    /// bitmap=4, inode table=5..20, root dir=21. Root has "." and
    /// ".." only, extent-mapped. No journal, no metadata_csum,
    /// inode size 128. Sized so the 70-file test fits (117 free
    /// inodes, 107 free blocks).
    fn mini_fs() -> Vec<u8> {
        let mut img = vec![0u8; 128 * 1024];
        let w32 = |img: &mut [u8], o: usize, v: u32| {
            img[o..o + 4].copy_from_slice(&v.to_le_bytes());
        };
        let w16 = |img: &mut [u8], o: usize, v: u16| {
            img[o..o + 2].copy_from_slice(&v.to_le_bytes());
        };
        let sb = 1024;
        w32(&mut img, sb, 128); // s_inodes_count
        w32(&mut img, sb + 4, 128); // s_blocks_count
        w32(&mut img, sb + 12, 107); // s_free_blocks_count
        w32(&mut img, sb + 16, 117); // s_free_inodes_count
        w32(&mut img, sb + 20, 1); // s_first_data_block
        w32(&mut img, sb + 24, 0); // s_log_block_size (1 KiB)
        w32(&mut img, sb + 32, 128); // s_blocks_per_group
        w32(&mut img, sb + 40, 128); // s_inodes_per_group
        w16(&mut img, sb + 56, 0xef53); // s_magic
        w16(&mut img, sb + 58, 1); // s_state clean
        w32(&mut img, sb + 76, 1); // s_rev_level
        w32(&mut img, sb + 84, 11); // s_first_ino
        w16(&mut img, sb + 88, 128); // s_inode_size
        w32(&mut img, sb + 92, 0); // s_feature_compat
        w32(&mut img, sb + 96, 0x42); // s_feature_incompat FILETYPE|EXTENTS
        w32(&mut img, sb + 100, 0); // s_feature_ro_compat
                                    // Group descriptor at block 2.
        let g = 2048;
        w32(&mut img, g, 3); // bg_block_bitmap
        w32(&mut img, g + 4, 4); // bg_inode_bitmap
        w32(&mut img, g + 8, 5); // bg_inode_table
        w16(&mut img, g + 12, 107); // bg_free_blocks_count
        w16(&mut img, g + 14, 117); // bg_free_inodes_count
        w16(&mut img, g + 16, 1); // bg_used_dirs_count
                                  // Block bitmap: blocks 1..21 used (bits 0..20).
        for b in 1..=21u32 {
            let idx = (b - 1) as usize;
            img[3 * 1024 + idx / 8] |= 1u8 << (idx % 8);
        }
        // Inode bitmap: inodes 1..11 used (bits 0..10).
        for ino in 1..=11u32 {
            let idx = (ino - 1) as usize;
            img[4 * 1024 + idx / 8] |= 1u8 << (idx % 8);
        }
        // Root inode (ino 2) at table block 5 + 128 bytes.
        let i2 = 5 * 1024 + 128;
        w16(&mut img, i2, 0x41ed); // mode dir 0755
        w32(&mut img, i2 + 4, 1024); // size
        w16(&mut img, i2 + 26, 2); // links
        w32(&mut img, i2 + 28, 2); // i_blocks (1 block)
        w32(&mut img, i2 + 32, EXT4_EXTENTS_FL); // i_flags
                                                 // Extent root: magic, 1 entry, max 4, depth 0; extent
                                                 // [0, 1, 21].
        w16(&mut img, i2 + 40, EXTENT_MAGIC);
        w16(&mut img, i2 + 42, 1);
        w16(&mut img, i2 + 44, 4);
        w16(&mut img, i2 + 46, 0);
        w32(&mut img, i2 + 52, 0); // ee_block
        w16(&mut img, i2 + 56, 1); // ee_len
        w16(&mut img, i2 + 58, 0); // ee_start_hi
        w32(&mut img, i2 + 60, 21); // ee_start_lo
                                    // Root directory block 21: "." and "..".
        let d = 21 * 1024;
        w32(&mut img, d, 2);
        w16(&mut img, d + 4, 12);
        img[d + 6] = 1;
        img[d + 7] = 2;
        img[d + 8] = b'.';
        w32(&mut img, d + 12, 2);
        w16(&mut img, d + 16, 1012);
        img[d + 18] = 2;
        img[d + 19] = 2;
        img[d + 20] = b'.';
        img[d + 21] = b'.';
        img
    }

    fn open_mini(img: &mut [u8]) -> Ext4Fs<MemIoMut<'_>> {
        let fs = Ext4Fs::open(MemIoMut { data: img }).expect("open mini ext4");
        fs
    }

    fn read_back(img: &[u8], name: &[u8]) -> Option<Vec<u8>> {
        let mio = MemIo { data: img };
        let sb = ext2::parse_super(&mio)?;
        let ino = ext2::lookup(&mio, &sb, 2, name)?;
        let node = ext2::inode(&mio, &sb, ino)?;
        let mut out = vec![0u8; node.size as usize];
        let n = ext2::read_file(&mio, &sb, ino, &mut out)?;
        out.truncate(n);
        Some(out)
    }

    fn free_counts(img: &[u8]) -> (u32, u32) {
        let mio = MemIo { data: img };
        let sb = ext2::parse_super(&mio).expect("parse");
        let mut fb = [0u8; 4];
        let mut fi = [0u8; 4];
        mio.read(1024 + 12, &mut fb);
        mio.read(1024 + 16, &mut fi);
        let _ = sb;
        (u32::from_le_bytes(fb), u32::from_le_bytes(fi))
    }

    #[test]
    fn open_gates() {
        // Plain ext4 opens.
        let mut img = mini_fs();
        assert!(Ext4Fs::open(MemIoMut { data: &mut img }).is_some());
        // No extents -> refused.
        let mut img = mini_fs();
        img[1024 + 96..1024 + 100].copy_from_slice(&0x2u32.to_le_bytes());
        assert!(Ext4Fs::open(MemIoMut { data: &mut img }).is_none());
        // Journal -> refused.
        let mut img = mini_fs();
        img[1024 + 92..1024 + 96].copy_from_slice(&0x4u32.to_le_bytes());
        assert!(Ext4Fs::open(MemIoMut { data: &mut img }).is_none());
        // Metadata checksums -> refused.
        let mut img = mini_fs();
        img[1024 + 100..1024 + 104].copy_from_slice(&0x400u32.to_le_bytes());
        assert!(Ext4Fs::open(MemIoMut { data: &mut img }).is_none());
        // Dirty state -> refused.
        let mut img = mini_fs();
        img[1024 + 58..1024 + 60].copy_from_slice(&2u16.to_le_bytes());
        assert!(Ext4Fs::open(MemIoMut { data: &mut img }).is_none());
        // Inode size 512 -> refused.
        let mut img = mini_fs();
        img[1024 + 88..1024 + 90].copy_from_slice(&512u16.to_le_bytes());
        assert!(Ext4Fs::open(MemIoMut { data: &mut img }).is_none());
    }

    #[test]
    fn create_write_readback() {
        let mut img = mini_fs();
        let mut fs = open_mini(&mut img);
        fs.set_time(1_700_000_000);
        let ino = fs.create_file(2, b"w.txt", 0o644).expect("create");
        assert!(ino >= 11);
        let n = fs.write_file(ino, 0, b"rustux writes ext4").expect("write");
        assert_eq!(n, 18);
        assert!(fs.sync(), "sync");
        // One extent, depth 0, written.
        let (extents, unwritten) = fs.extent_stats(ino).expect("stats");
        assert_eq!((extents, unwritten), (1, 0));
        assert_eq!(fs.tree_depth(ino), Some(0));
        drop(fs);
        assert_eq!(read_back(&img, b"w.txt").unwrap(), b"rustux writes ext4");
    }

    #[test]
    fn sequential_write_merges_one_extent() {
        let mut img = mini_fs();
        let mut fs = open_mini(&mut img);
        let ino = fs.create_file(2, b"seq.bin", 0o644).expect("create");
        let data: Vec<u8> = (0..5000u32).map(|i| (i % 251) as u8).collect();
        fs.write_file(ino, 0, &data).expect("write 5k");
        let (extents, unwritten) = fs.extent_stats(ino).expect("stats");
        assert_eq!((extents, unwritten), (1, 0), "5 blocks merge into 1 extent");
        assert!(fs.sync());
        drop(fs);
        assert_eq!(read_back(&img, b"seq.bin").unwrap(), data);
    }

    #[test]
    fn fragmented_write_grows_depth() {
        let mut img = mini_fs();
        let mut fs = open_mini(&mut img);
        // Fragment the allocator: fill every other block with a
        // one-block file, so the next file's blocks can never be
        // contiguous.
        for i in 0..20u32 {
            let name = format!("f{i:02}");
            let ino = fs
                .create_file(2, name.as_bytes(), 0o644)
                .expect("frag create");
            fs.write_file(ino, 0, b"x").expect("frag write");
        }
        // Free every second fragment file: holes interleaved with
        // used blocks.
        for i in (0..20u32).step_by(2) {
            let name = format!("f{i:02}");
            fs.unlink(2, name.as_bytes()).expect("frag unlink");
        }
        let ino = fs.create_file(2, b"frag.bin", 0o644).expect("create");
        // Write 8 consecutive logical blocks: the physical blocks
        // cannot be contiguous (the surviving fragment files sit
        // between the free ones), so no merge happens — 8 extents,
        // more than the root's 4 -> the tree must grow to depth 1.
        for lb in 0..8u32 {
            let off = lb as u64 * 1024;
            fs.write_file(ino, off, &[lb as u8; 1024])
                .expect("scattered write");
        }
        assert_eq!(fs.tree_depth(ino), Some(1), "root grew to depth 1");
        let (extents, unwritten) = fs.extent_stats(ino).expect("stats");
        assert_eq!(extents, 8);
        assert_eq!(unwritten, 0);
        assert!(fs.sync());
        drop(fs);
        // Read back through the independent reader (depth-1 walk).
        let mio = MemIo { data: &img };
        let sb = ext2::parse_super(&mio).expect("parse");
        let got = ext2::lookup(&mio, &sb, 2, b"frag.bin").expect("lookup");
        let node = ext2::inode(&mio, &sb, got).expect("inode");
        assert_eq!(node.size, 8 * 1024);
        for lb in 0..8u32 {
            let phys = ext2::block_map(&mio, &sb, &node, lb).expect("map");
            assert_ne!(phys, 0, "lb {lb} mapped");
            let mut byte = [0u8; 1];
            assert!(mio.read(phys * 1024, &mut byte));
            assert_eq!(byte[0], lb as u8);
        }
    }

    /// Walk the extent tree and check every index entry's key
    /// equals the first logical block of the subtree it points to
    /// (the invariant `ext4_ext_correct_indexes` maintains). A
    /// stale key is invisible to the writer — its `descend` follows
    /// child 0 below the first key — but the read-only driver
    /// returns `None` there, so a mapped block reads as a hole.
    fn index_keys_ok(fs: &mut Ext4Fs<MemIoMut<'_>>, ino: u32) -> bool {
        fn first_of(fs: &mut Ext4Fs<MemIoMut<'_>>, ino: u32, loc: NodeLoc) -> Option<u32> {
            let mut buf = [0u8; MAX_BLOCK];
            let len = fs.read_node(ino, loc, &mut buf)?;
            let depth = eh_depth(&buf[..len])?;
            let entries = eh_entries(&buf[..len])? as usize;
            if entries == 0 {
                return None;
            }
            if depth == 0 {
                return Some(ext_read(&buf[..len], 0)?.blk);
            }
            let (_, child) = idx_read(&buf[..len], 0)?;
            first_of(fs, ino, NodeLoc::Block(child))
        }
        fn check(fs: &mut Ext4Fs<MemIoMut<'_>>, ino: u32, loc: NodeLoc) -> bool {
            let mut buf = [0u8; MAX_BLOCK];
            let len = match fs.read_node(ino, loc, &mut buf) {
                Some(l) => l,
                None => return false,
            };
            let depth = match eh_depth(&buf[..len]) {
                Some(d) => d,
                None => return false,
            };
            let entries = match eh_entries(&buf[..len]) {
                Some(e) => e as usize,
                None => return false,
            };
            if depth == 0 {
                return true;
            }
            for i in 0..entries {
                let (key, child) = match idx_read(&buf[..len], i) {
                    Some(v) => v,
                    None => return false,
                };
                if child == 0 {
                    return false;
                }
                match first_of(fs, ino, NodeLoc::Block(child)) {
                    Some(first) if first == key => {}
                    _ => return false,
                }
                if !check(fs, ino, NodeLoc::Block(child)) {
                    return false;
                }
            }
            true
        }
        check(fs, ino, NodeLoc::Root)
    }

    #[test]
    fn index_keys_stay_correct_after_first_extent_ops() {
        let mut img = mini_fs();
        let mut fs = open_mini(&mut img);
        // Fragment the allocator as in fragmented_write_grows_depth.
        for i in 0..20u32 {
            let name = format!("f{i:02}");
            let ino = fs
                .create_file(2, name.as_bytes(), 0o644)
                .expect("frag create");
            fs.write_file(ino, 0, b"x").expect("frag write");
        }
        for i in (0..20u32).step_by(2) {
            let name = format!("f{i:02}");
            fs.unlink(2, name.as_bytes()).expect("frag unlink");
        }
        let ino = fs.create_file(2, b"frag.bin", 0o644).expect("create");
        // Sparse start: 8 scattered blocks at lb 5..12, so the
        // tree grows to depth 1 with first-leaf key 5.
        for lb in 5..13u32 {
            let off = lb as u64 * 1024;
            fs.write_file(ino, off, &[lb as u8; 1024])
                .expect("scattered write");
        }
        assert_eq!(fs.tree_depth(ino), Some(1));
        assert!(index_keys_ok(&mut fs, ino), "keys ok after build");
        let phys7 = fs.map_read(ino, 7).expect("map lb 7");
        // (a) Remove the first leaf's extents: it empties and is
        // pruned, so the second leaf becomes the first (key 7).
        fs.extent_remove_one(ino, 5).expect("remove lb 5");
        fs.extent_remove_one(ino, 6).expect("remove lb 6");
        assert!(
            index_keys_ok(&mut fs, ino),
            "keys ok after pruning first leaf"
        );
        assert_eq!(fs.map_read(ino, 7), Some(phys7));
        // (b) Re-insert lb 6 one block before lb 7's block: it
        // merges backwards into lb 7's extent, lowering the
        // first leaf's first key from 7 to 6. Without
        // correct_indexes the parent key stays 7 and the
        // independent reader reports lb 6 as unmapped.
        fs.extent_insert(ino, 6, phys7 - 1, false)
            .expect("re-insert lb 6");
        assert!(
            index_keys_ok(&mut fs, ino),
            "keys ok after backward merge into a leaf's first extent"
        );
        assert_eq!(fs.map_read(ino, 6), Some(phys7 - 1));
        assert!(fs.sync());
        drop(fs);
        // The independent reader must map lb 6 too.
        let mio = MemIo { data: &img };
        let sb = ext2::parse_super(&mio).expect("parse");
        let got = ext2::lookup(&mio, &sb, 2, b"frag.bin").expect("lookup");
        let node = ext2::inode(&mio, &sb, got).expect("inode");
        assert_eq!(
            ext2::block_map(&mio, &sb, &node, 6).expect("reader maps lb 6"),
            phys7 - 1
        );
        assert_eq!(
            ext2::block_map(&mio, &sb, &node, 7).expect("reader maps lb 7"),
            phys7
        );
    }

    #[test]
    fn remove_last_extent_succeeds() {
        // Regression: fixup_indexes must treat an emptied tree
        // as success (no key left to correct) — otherwise
        // removing the file's last extent fails the operation.
        let mut img = mini_fs();
        let mut fs = open_mini(&mut img);
        let ino = fs.create_file(2, b"one.bin", 0o644).expect("create");
        fs.write_file(ino, 0, b"x").expect("write");
        fs.extent_remove_one(ino, 0).expect("remove only extent");
        let (extents, _) = fs.extent_stats(ino).expect("stats");
        assert_eq!(extents, 0);
        assert_eq!(fs.tree_depth(ino), Some(0));
        // Truncate-to-0 over a multi-block file takes the same path.
        let ino2 = fs.create_file(2, b"two.bin", 0o644).expect("create2");
        fs.write_file(ino2, 0, b"abcdefgh").expect("write2");
        fs.truncate(ino2, 0).expect("truncate to 0");
        assert_eq!(fs.read_inode(ino2).expect("inode2").size, 0);
        assert!(fs.sync());
    }

    #[test]
    fn fallocate_unwritten_then_write() {
        let mut img = mini_fs();
        let mut fs = open_mini(&mut img);
        let ino = fs.create_file(2, b"pre.bin", 0o644).expect("create");
        fs.fallocate(ino, 0, 8192, 0).expect("fallocate 8k");
        let (extents, unwritten) = fs.extent_stats(ino).expect("stats");
        assert_eq!((extents, unwritten), (1, 8), "one unwritten extent of 8");
        // Preallocated space reads as zeros, size grew.
        let mut out = [0u8; 8192];
        let n = fs.read_file_cached(ino, 0, &mut out).expect("read zeros");
        assert_eq!(n, 8192);
        assert!(out.iter().all(|&b| b == 0));
        // Writing converts the extents in place: same physical
        // blocks, now written.
        let phys_before = fs.map_read(ino, 0).expect("map");
        assert_eq!(phys_before, 0, "unwritten reads as hole");
        fs.write_file(ino, 0, b"converted").expect("write converts");
        let phys_after = fs.map_read(ino, 0).expect("map after");
        assert_ne!(phys_after, 0);
        let (extents, unwritten) = fs.extent_stats(ino).expect("stats after");
        assert_eq!(
            (extents, unwritten),
            (2, 7),
            "first block split off written"
        );
        assert!(fs.sync());
        drop(fs);
        let back = read_back(&img, b"pre.bin").unwrap();
        assert_eq!(&back[..9], b"converted");
        assert!(back[9..].iter().all(|&b| b == 0));
    }

    #[test]
    fn fallocate_keep_size_and_punch_hole() {
        let mut img = mini_fs();
        let (fb0, _) = free_counts(&img);
        let mut fs = open_mini(&mut img);
        let ino = fs.create_file(2, b"hole.bin", 0o644).expect("create");
        let data: Vec<u8> = (0..8192u32).map(|i| (i % 251) as u8).collect();
        fs.write_file(ino, 0, &data).expect("write 8k");
        // KEEP_SIZE preallocation past EOF does not grow the file.
        fs.fallocate(ino, 8192, 4096, FALLOC_FL_KEEP_SIZE)
            .expect("fallocate keep-size");
        let node = fs.read_inode(ino).expect("inode");
        assert_eq!(node.size, 8192);
        let (extents, unwritten) = fs.extent_stats(ino).expect("stats");
        assert_eq!(unwritten, 4, "4 preallocated blocks past EOF");
        assert_eq!(extents, 2);
        // Punch the middle 2 blocks: they read as zeros, and the
        // blocks return to the free pool.
        fs.fallocate(ino, 2048, 2048, FALLOC_FL_PUNCH_HOLE | FALLOC_FL_KEEP_SIZE)
            .expect("punch");
        let mut out = [0u8; 8192];
        let n = fs.read_file_cached(ino, 0, &mut out).expect("read punched");
        assert_eq!(n, 8192);
        assert!(out[2048..4096].iter().all(|&b| b == 0));
        assert_eq!(&out[..2048], &data[..2048]);
        assert_eq!(&out[4096..], &data[4096..]);
        let (extents, _) = fs.extent_stats(ino).expect("stats after punch");
        assert_eq!(extents, 3, "hole splits the extent in two + prealloc");
        assert!(fs.sync());
        drop(fs);
        let (fb1, _) = free_counts(&img);
        assert_eq!(
            fb1,
            fb0 - 10,
            "8 written - 2 punched + 4 prealloc = 10 net blocks"
        );
    }

    #[test]
    fn truncate_shrinks_and_grows() {
        let mut img = mini_fs();
        let mut fs = open_mini(&mut img);
        let ino = fs.create_file(2, b"tr.bin", 0o644).expect("create");
        let data: Vec<u8> = (0..8192u32).map(|i| (i % 251) as u8).collect();
        fs.write_file(ino, 0, &data).expect("write 8k");
        fs.truncate(ino, 3000).expect("truncate down");
        let node = fs.read_inode(ino).expect("inode");
        assert_eq!(node.size, 3000);
        let mut out = [0u8; 3000];
        let n = fs.read_file_cached(ino, 0, &mut out).expect("read");
        assert_eq!(n, 3000);
        assert_eq!(&out[..], &data[..3000]);
        // Only 3 blocks remain mapped (3000 bytes span 3 blocks).
        let (extents, _) = fs.extent_stats(ino).expect("stats");
        assert_eq!(extents, 1);
        // Sparse grow: size moves, no blocks allocated.
        fs.truncate(ino, 9000).expect("truncate up");
        let node = fs.read_inode(ino).expect("inode");
        assert_eq!(node.size, 9000);
        let mut out = [0u8; 9000];
        let n = fs.read_file_cached(ino, 0, &mut out).expect("read grown");
        assert_eq!(n, 9000);
        assert!(out[3000..].iter().all(|&b| b == 0));
        assert!(fs.sync());
        drop(fs);
        // The read-only reader stops at the first hole, so verify
        // the grown file via inode size + block_map, not read_back.
        let mio = MemIo { data: &img };
        let sb = ext2::parse_super(&mio).expect("parse");
        let ino = ext2::lookup(&mio, &sb, 2, b"tr.bin").expect("lookup");
        let node = ext2::inode(&mio, &sb, ino).expect("inode");
        assert_eq!(node.size, 9000);
        let mut out = [0u8; 3000];
        let n = ext2::read_file(&mio, &sb, ino, &mut out).expect("read kept part");
        assert_eq!(n, 3000);
        assert_eq!(&out[..], &data[..3000]);
        for lb in 3..9u32 {
            assert_eq!(ext2::block_map(&mio, &sb, &node, lb), Some(0));
        }
    }

    #[test]
    fn mkdir_nested_and_many_files() {
        let mut img = mini_fs();
        let mut fs = open_mini(&mut img);
        let sub = fs.mkdir(2, b"sub", 0o755).expect("mkdir");
        let inner = fs
            .create_file(sub, b"inner.txt", 0o644)
            .expect("create inner");
        fs.write_file(inner, 0, b"inside").expect("write inner");
        for i in 0..70u32 {
            let name = format!("n{i:02}.txt");
            let ino = fs
                .create_file(2, name.as_bytes(), 0o644)
                .expect("many create");
            fs.write_file(ino, 0, b"n").expect("many write");
        }
        assert!(fs.sync());
        drop(fs);
        assert_eq!(read_back(&img, b"n69.txt").unwrap(), b"n");
        let mio = MemIo { data: &img };
        let sb = ext2::parse_super(&mio).expect("parse");
        let sub_ino = ext2::lookup(&mio, &sb, 2, b"sub").expect("lookup sub");
        let inner_ino = ext2::lookup(&mio, &sb, sub_ino, b"inner.txt").expect("lookup inner");
        let mut out = [0u8; 8];
        let n = ext2::read_file(&mio, &sb, inner_ino, &mut out).expect("read inner");
        assert_eq!(&out[..n], b"inside");
    }

    #[test]
    fn overwrite_append_and_sparse() {
        let mut img = mini_fs();
        let mut fs = open_mini(&mut img);
        let ino = fs.create_file(2, b"sp.bin", 0o644).expect("create");
        fs.write_file(ino, 0, b"hello").expect("write");
        fs.write_file(ino, 5, b" world").expect("append");
        // Sparse jump: logical block 4 stays a hole.
        fs.write_file(ino, 4096, b"far").expect("sparse write");
        let node = fs.read_inode(ino).expect("inode");
        assert_eq!(node.size, 4099);
        let mut out = [0u8; 4099];
        let n = fs.read_file_cached(ino, 0, &mut out).expect("read");
        assert_eq!(n, 4099);
        assert_eq!(&out[..11], b"hello world");
        assert!(out[11..4096].iter().all(|&b| b == 0));
        assert_eq!(&out[4096..4099], b"far");
        let (extents, _) = fs.extent_stats(ino).expect("stats");
        assert_eq!(extents, 2, "hole splits the file into 2 extents");
        assert!(fs.sync());
        drop(fs);
        // The read-only reader stops at the first hole: verify via
        // inode size + block_map + a direct read of the far block.
        let mio = MemIo { data: &img };
        let sb = ext2::parse_super(&mio).expect("parse");
        let ino = ext2::lookup(&mio, &sb, 2, b"sp.bin").expect("lookup");
        let node = ext2::inode(&mio, &sb, ino).expect("inode");
        assert_eq!(node.size, 4099);
        let mut out = [0u8; 11];
        let n = ext2::read_file(&mio, &sb, ino, &mut out).expect("read head");
        assert_eq!(n, 11);
        assert_eq!(&out[..], b"hello world");
        assert_eq!(ext2::block_map(&mio, &sb, &node, 1), Some(0));
        let phys = ext2::block_map(&mio, &sb, &node, 4).expect("map far");
        assert_ne!(phys, 0);
        let mut far = [0u8; 3];
        assert!(mio.read(phys * 1024, &mut far));
        assert_eq!(&far, b"far");
    }

    #[test]
    fn unlink_reuses_inode_and_blocks() {
        let mut img = mini_fs();
        let (fb0, fi0) = free_counts(&img);
        let mut fs = open_mini(&mut img);
        let ino = fs.create_file(2, b"gone.txt", 0o644).expect("create");
        let data: Vec<u8> = (0..5000u32).map(|i| (i % 251) as u8).collect();
        fs.write_file(ino, 0, &data).expect("write");
        fs.unlink(2, b"gone.txt").expect("unlink");
        assert!(fs.dir_lookup(2, b"gone.txt").is_none());
        assert!(fs.sync());
        drop(fs);
        let (fb1, fi1) = free_counts(&img);
        assert_eq!((fb1, fi1), (fb0, fi0), "unlink returns all blocks + inode");
        // The inode number is reusable.
        let mut fs = open_mini(&mut img);
        let ino2 = fs.create_file(2, b"again.txt", 0o644).expect("recreate");
        assert_eq!(ino2, ino);
    }

    #[test]
    fn unlink_frees_tree_blocks() {
        let mut img = mini_fs();
        let (fb0, _) = free_counts(&img);
        let mut fs = open_mini(&mut img);
        // Fragment, then build a depth-1 file, then unlink it: the
        // leaf block must come back too.
        for i in 0..20u32 {
            let name = format!("g{i:02}");
            let ino = fs
                .create_file(2, name.as_bytes(), 0o644)
                .expect("frag create");
            fs.write_file(ino, 0, b"x").expect("frag write");
        }
        for i in (0..20u32).step_by(2) {
            let name = format!("g{i:02}");
            fs.unlink(2, name.as_bytes()).expect("frag unlink");
        }
        let ino = fs.create_file(2, b"deep.bin", 0o644).expect("create");
        for lb in 0..8u32 {
            fs.write_file(ino, lb as u64 * 4096, &[lb as u8; 1024])
                .expect("scattered");
        }
        assert_eq!(fs.tree_depth(ino), Some(1));
        assert!(fs.sync(), "flush before measuring");
        // free_counts(&img) cannot borrow img while fs holds it:
        // the cached counter agrees with disk after sync.
        let fb_mid = fs.free_blocks_count().expect("free mid");
        fs.unlink(2, b"deep.bin").expect("unlink deep");
        assert!(fs.sync());
        drop(fs);
        let (fb1, _) = free_counts(&img);
        // The deep file held 8 data blocks + 2 leaf blocks (8
        // extents overflow the 4-entry root, so the split leaves
        // two leaves); all return.
        assert_eq!(fb1, fb_mid + 10, "data + leaf blocks freed");
        assert!(fb1 < fb0, "fragment files still hold blocks");
    }
}
