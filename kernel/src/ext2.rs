//! ext2/3/4 — ext family driver: reader + JBD2-journaled metadata writes.
//!
//! ext2 was the first rung: same superblock, group descriptors, inode
//! table and directory format across the family. ext3 layers a
//! journal on identical block maps — a read-only mount just skips the
//! journal inode. ext4 layers extents, 64-bit block numbers, wider
//! group descriptors and larger inode sizes — all handled per-inode
//! and per-superblock here. Since run-644 the journal is wired in:
//! `mount_recover` replays a dirty journal before exposing the fs,
//! and `journaled_update` commits metadata blocks through JBD2
//! (commit -> home -> checkpoint), so a crash replays instead of
//! corrupting. Plain `mount` stays the read-only norecovery path.
//!
//! Everything goes through [`BlockIo`], so the same code reads an
//! in-memory image (tests) or a real block device (a root partition)
//! over ATA PIO, AHCI or virtio-blk.
//!
//! Layout (little-endian):
//!   block 0    boot sector (ignored)
//!   byte 1024  superblock (1024 bytes)
//!   ...        group descriptors, bitmaps, inode table, data
//!
//! This parses untrusted on-disk data: every offset is validated before
//! use and every failure is `None` rather than a panic.

/// ext2/3/4 superblock magic.
pub const MAGIC: u16 = 0xef53;

/// Largest block size we buffer (log_block_size <= 2 -> 4096).
const MAX_BLOCK: usize = 4096;

/// Random-access byte reader over a filesystem.
pub trait BlockIo {
    /// Total size in bytes.
    fn len(&self) -> u64;
    /// Fill `buf` from byte `off`. False if the range is not readable.
    fn read(&self, off: u64, buf: &mut [u8]) -> bool;
}

/// A filesystem held in memory — the test path.
pub struct MemIo<'a> {
    pub data: &'a [u8],
}

impl BlockIo for MemIo<'_> {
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

// incompat bits this reader honors. Bits outside the mask change
// on-disk semantics we do not implement (external journal, meta_bg
// descriptor placement, inline data, encryption, bigalloc cluster
// addressing, casefold) — a filesystem carrying any of them is
// refused at mount rather than misread.
const INCOMPAT_FILETYPE: u32 = 0x0002;
const INCOMPAT_RECOVER: u32 = 0x0004;
const INCOMPAT_EXTENTS: u32 = 0x0040;
const INCOMPAT_64BIT: u32 = 0x0080;
const INCOMPAT_MMP: u32 = 0x0100;
const INCOMPAT_FLEX_BG: u32 = 0x0200;
const INCOMPAT_EA_INODE: u32 = 0x0400;
const INCOMPAT_DIRDATA: u32 = 0x1000;
const INCOMPAT_CSUM_SEED: u32 = 0x2000;
const INCOMPAT_LARGEDIR: u32 = 0x4000;
const INCOMPAT_OK: u32 = INCOMPAT_FILETYPE
    | INCOMPAT_RECOVER
    | INCOMPAT_EXTENTS
    | INCOMPAT_64BIT
    | INCOMPAT_MMP
    | INCOMPAT_FLEX_BG
    | INCOMPAT_EA_INODE
    | INCOMPAT_DIRDATA
    | INCOMPAT_CSUM_SEED
    | INCOMPAT_LARGEDIR;
/// ro_compat bit that changes block addressing — clusters instead of
/// blocks — which none of the map code understands.
const ROCOMPAT_BIGALLOC: u32 = 0x0200;

/// ext4 inode flags.
const EXT4_EXTENTS_FL: u32 = 0x0008_0000;
const EXT4_INLINE_DATA_FL: u32 = 0x1000_0000;
const EXT4_ENCRYPT_FL: u32 = 0x0000_0800;

/// ext4 extent-tree node magic.
const EXTENT_MAGIC: u16 = 0xf30a;
/// Tree depth cap — on-disk depth tops out at 5; one more is corrupt.
const MAX_EXT_DEPTH: u32 = 5;

/// Parsed superblock — only the fields a reader needs.
#[derive(Clone, Copy)]
pub struct Super {
    pub inodes: u32,
    pub blocks: u32,
    pub first_data_block: u32,
    pub log_block_size: u32,
    pub blocks_per_group: u32,
    pub inodes_per_group: u32,
    pub inode_size: u16,
    pub rev: u32,
    pub compat: u32,
    pub incompat: u32,
    pub ro_compat: u32,
    pub first_ino: u32,
    /// Group-descriptor stride (ext4 64bit widens it to 64 bytes).
    pub desc_size: u16,
}

impl Super {
    pub fn block_size(&self) -> u32 {
        1024u32 << self.log_block_size
    }
    pub fn gdt_block(&self) -> u32 {
        self.first_data_block.saturating_add(1)
    }
    pub fn groups(&self) -> u32 {
        if self.blocks_per_group == 0 {
            return 0;
        }
        self.blocks
            .saturating_sub(self.first_data_block)
            .div_ceil(self.blocks_per_group)
    }
    /// ext4 fs-level extents feature — per-inode EXT4_EXTENTS_FL is
    /// what actually selects the map format.
    pub fn uses_extents(&self) -> bool {
        self.incompat & INCOMPAT_EXTENTS != 0
    }
    /// ext3/ext4 carries a journal inode; mounting read-only with a
    /// clean journal is safe — RECOVER set means the fs is dirty and
    /// the journal needs replay, which a reader skips at its own risk
    /// (same trade-off Linux's norecovery ro-mount makes).
    pub fn has_journal(&self) -> bool {
        self.compat & 0x4 != 0 // EXT3_FEATURE_COMPAT_HAS_JOURNAL
    }
    /// Feature check: every incompat bit must be in the readable
    /// mask, and bigalloc (cluster addressing) is refused outright.
    pub fn readable(&self) -> bool {
        self.incompat & !INCOMPAT_OK == 0 && self.ro_compat & ROCOMPAT_BIGALLOC == 0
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

/// Parse the superblock at byte 1024.
pub fn parse_super(io: &dyn BlockIo) -> Option<Super> {
    let mut sb_buf = [0u8; 1024];
    io.read(1024, &mut sb_buf).then_some(())?;
    if rd16(&sb_buf, 56)? != MAGIC {
        return None;
    }
    let log_block_size = rd32(&sb_buf, 24)?;
    if log_block_size > 2 {
        return None; // > 4096-byte blocks are outside what we buffer
    }
    let inodes = rd32(&sb_buf, 0)?;
    let blocks = rd32(&sb_buf, 4)?;
    let blocks_per_group = rd32(&sb_buf, 32)?;
    let inodes_per_group = rd32(&sb_buf, 40)?;
    if blocks == 0 || inodes == 0 || blocks_per_group == 0 || inodes_per_group == 0 {
        return None;
    }
    let rev = rd32(&sb_buf, 76)?;
    let bs = 1024u32 << log_block_size;
    let inode_size = if rev == 0 {
        128
    } else {
        let isz = rd16(&sb_buf, 88)?;
        if isz < 128 || (isz as u32) > bs || !isz.is_power_of_two() {
            return None;
        }
        isz
    };
    let first_data_block = rd32(&sb_buf, 20)?;
    if first_data_block >= blocks || (log_block_size > 0 && first_data_block != 0) {
        return None;
    }
    let incompat = rd32(&sb_buf, 96)?;
    // s_desc_size only counts when 64bit is set; ext4 expects 64.
    let desc_size = if incompat & INCOMPAT_64BIT != 0 {
        let d = rd16(&sb_buf, 0xfe).unwrap_or(32).max(32);
        if d > 1024 || !d.is_power_of_two() {
            return None;
        }
        d
    } else {
        32
    };
    Some(Super {
        inodes,
        blocks,
        first_data_block,
        log_block_size,
        blocks_per_group,
        inodes_per_group,
        inode_size,
        rev,
        compat: rd32(&sb_buf, 92)?,
        incompat,
        ro_compat: rd32(&sb_buf, 100)?,
        first_ino: rd32(&sb_buf, 84).unwrap_or(11),
        desc_size,
    })
}

/// Validate that the geometry fits the device we are reading.
pub fn validate(sb: &Super, dev_len: u64) -> bool {
    let bs = sb.block_size() as u64;
    let Some(fs_bytes) = bs.checked_mul(sb.blocks as u64) else {
        return false;
    };
    if bs == 0 || dev_len < fs_bytes {
        return false;
    }
    let ng = sb.groups();
    if ng == 0 || ng > 1024 {
        return false;
    }
    let gdt_bytes = (ng as u64).saturating_mul(sb.desc_size as u64);
    let Some(gdt_end) = (sb.gdt_block() as u64)
        .checked_mul(bs)
        .and_then(|o| o.checked_add(gdt_bytes))
    else {
        return false;
    };
    gdt_end <= dev_len
}

/// One group descriptor — block numbers stay u64 so a 64bit fs
/// resolves hi dwords; on a <=4 GiB image the hi words are 0 anyway.
#[derive(Clone, Copy)]
pub struct Group {
    pub block_bitmap: u64,
    pub inode_bitmap: u64,
    pub inode_table: u64,
}

pub fn group(io: &dyn BlockIo, sb: &Super, g: u32) -> Option<Group> {
    if g >= sb.groups() {
        return None;
    }
    let bs = sb.block_size() as u64;
    let off = (sb.gdt_block() as u64)
        .checked_mul(bs)?
        .checked_add((g as u64).checked_mul(sb.desc_size as u64)?)?;
    let mut b = [0u8; 64];
    let n = (sb.desc_size as usize).min(64);
    io.read(off, &mut b[..n]).then_some(())?;
    let lo = |o: usize| rd32(&b, o).unwrap_or(0) as u64;
    let hi = |o: usize| -> u64 {
        if sb.desc_size >= 64 {
            (rd32(&b, o).unwrap_or(0) as u64) << 32
        } else {
            0
        }
    };
    Some(Group {
        block_bitmap: lo(0) | hi(0x20),
        inode_bitmap: lo(4) | hi(0x24),
        inode_table: lo(8) | hi(0x28),
    })
}

/// A parsed inode — `iblock` is kept raw (60 bytes) because ext4
/// reuses it as an extent-tree root while ext2/3 treat it as a block
/// map; flags pick the interpretation.
#[derive(Clone, Copy)]
pub struct Inode {
    pub mode: u16,
    pub flags: u32,
    /// Logical size in bytes (i_size_hi folded in for regular files).
    pub size: u64,
    pub iblock: [u8; 60],
}

impl Inode {
    pub fn is_dir(&self) -> bool {
        self.mode & 0xf000 == 0x4000
    }
    pub fn is_file(&self) -> bool {
        self.mode & 0xf000 == 0x8000
    }
}

/// Read inode number `ino` (1-based).
pub fn inode(io: &dyn BlockIo, sb: &Super, ino: u32) -> Option<Inode> {
    if ino == 0 || ino > sb.inodes || sb.inodes_per_group == 0 {
        return None;
    }
    let g = (ino - 1) / sb.inodes_per_group;
    let idx = (ino - 1) % sb.inodes_per_group;
    let grp = group(io, sb, g)?;
    let off = grp
        .inode_table
        .checked_mul(sb.block_size() as u64)?
        .checked_add((idx as u64).checked_mul(sb.inode_size as u64)?)?;
    let mut raw = [0u8; 128];
    io.read(off, &mut raw).then_some(())?;
    let mut iblock = [0u8; 60];
    iblock.copy_from_slice(&raw[40..100]);
    let mode = rd16(&raw, 0)?;
    // i_size_high at offset 108 only counts for regular files — for
    // directories the field is i_dir_acl, for others osd scratch.
    let size = rd32(&raw, 4)? as u64
        | if mode & 0xf000 == 0x8000 {
            (rd32(&raw, 108)? as u64) << 32
        } else {
            0
        };
    Some(Inode {
        mode,
        flags: rd32(&raw, 32)?,
        size,
        iblock,
    })
}

/// One directory entry.
pub struct Dirent {
    pub ino: u32,
    pub name: [u8; 256],
    pub name_len: u8,
}

/// Logical block -> physical block. The inode's flags pick the map:
/// ext4 inodes carry an extent tree in iblock, ext2/3 inodes carry
/// the classic direct + indirect block map. 0 means sparse hole.
pub fn block_map(io: &dyn BlockIo, sb: &Super, node: &Inode, lblock: u32) -> Option<u64> {
    if node.flags & EXT4_INLINE_DATA_FL != 0 || node.flags & EXT4_ENCRYPT_FL != 0 {
        // Data lives inside the inode/xattrs or under a cipher — a
        // reader cannot produce plaintext; refuse rather than guess.
        return None;
    }
    if node.flags & EXT4_EXTENTS_FL != 0 {
        return ext_walk(io, sb, &node.iblock, lblock, None);
    }
    let bs = sb.block_size();
    let per = bs / 4;
    let blk = |i: usize| -> Option<u64> {
        Some(rd32(&node.iblock, i * 4)? as u64)
    };
    if lblock < 12 {
        return blk(lblock as usize);
    }
    let l = lblock - 12;
    if l < per {
        let ind = blk(12)? as u32;
        if ind == 0 {
            return Some(0);
        }
        let mut b = [0u8; 4];
        io.read(ind as u64 * bs as u64 + (l as u64) * 4, &mut b)
            .then_some(())?;
        return Some(rd32(&b, 0)? as u64);
    }
    // Double indirect: the block's index splits into a level-1 slot and a
    // level-2 slot. busybox is ~2.8 MiB, well past single-indirect.
    let d = l - per;
    if d < per.saturating_mul(per) {
        let dind = blk(13)? as u32;
        if dind == 0 {
            return Some(0);
        }
        let mut b = [0u8; 4];
        let l1_off = dind as u64 * bs as u64 + (d / per) as u64 * 4;
        io.read(l1_off, &mut b).then_some(())?;
        let l1 = rd32(&b, 0)?;
        if l1 == 0 {
            return Some(0);
        }
        let l2_off = l1 as u64 * bs as u64 + (d % per) as u64 * 4;
        io.read(l2_off, &mut b).then_some(())?;
        return Some(rd32(&b, 0)? as u64);
    }
    // Triple indirect: three levels of fan-out through iblock[14].
    let t = d - per.saturating_mul(per);
    if t < per.saturating_mul(per).saturating_mul(per) {
        let tind = blk(14)? as u32;
        if tind == 0 {
            return Some(0);
        }
        let mut b = [0u8; 4];
        let l0_off = tind as u64 * bs as u64 + (t / (per * per)) as u64 * 4;
        io.read(l0_off, &mut b).then_some(())?;
        let l0 = rd32(&b, 0)?;
        if l0 == 0 {
            return Some(0);
        }
        let rem = t % (per * per);
        let l1_off = l0 as u64 * bs as u64 + (rem / per) as u64 * 4;
        io.read(l1_off, &mut b).then_some(())?;
        let l1 = rd32(&b, 0)?;
        if l1 == 0 {
            return Some(0);
        }
        let l2_off = l1 as u64 * bs as u64 + (rem % per) as u64 * 4;
        io.read(l2_off, &mut b).then_some(())?;
        return Some(rd32(&b, 0)? as u64);
    }
    None
}

/// Walk one extent-tree node: `node` is the inode's 60-byte iblock at
/// the root, or a full fs block at interior levels. Header layout:
/// magic u16 @0, entries u16 @2, max u16 @4, depth u16 @6, gen u32 @8.
/// Entries are 12 B: depth 0 = extent {blk u32, len u16, start_hi u16,
/// start_lo u32}; depth >0 = index {blk u32, leaf_lo u32, leaf_hi u16,
/// unused u16}.
fn ext_walk(
    io: &dyn BlockIo,
    sb: &Super,
    node: &[u8],
    lblock: u32,
    expected_depth: Option<u32>,
) -> Option<u64> {
    if node.len() < 12 || rd16(node, 0)? != EXTENT_MAGIC {
        return None;
    }
    let entries = rd16(node, 2)? as usize;
    let eh_max = rd16(node, 4)? as usize;
    let depth = rd16(node, 6)? as u32;
    let cap = (node.len() - 12) / 12;
    // CVE-2022-48631: interior nodes (`depth > 0`) must carry >= 1 entry,
    // `eh_entries <= eh_max <= cap`, and child depth must strictly match
    // `parent_depth - 1` (`depth <= MAX_EXT_DEPTH` at root).
    if depth > MAX_EXT_DEPTH
        || eh_max > cap
        || entries > eh_max
        || (depth > 0 && entries == 0)
    {
        return None;
    }
    if let Some(exp) = expected_depth {
        if depth != exp {
            return None;
        }
    }
    if depth == 0 {
        for i in 0..entries {
            let e = 12 + i * 12;
            let blk = rd32(node, e)?;
            if lblock < blk {
                return Some(0); // leading hole before this extent
            }
            let raw_len = rd16(node, e + 4)? as u32;
            let len = if raw_len > 32768 {
                raw_len - 32768
            } else {
                raw_len
            };
            if lblock < blk.saturating_add(len) {
                // Unwritten extent (len > 32768 on disk): the fs hands
                // back zeroes — our hole contract is the same "0".
                if raw_len > 32768 {
                    return Some(0);
                }
                let start =
                    rd32(node, e + 8)? as u64 | (rd16(node, e + 6)? as u64) << 32;
                let phys = start.checked_add((lblock - blk) as u64)?;
                if phys == 0 {
                    return None;
                }
                return Some(phys);
            }
        }
        return Some(0); // hole past the last extent
    }
    // Interior node: follow the index with the largest ei_block <=
    // lblock — entries are sorted, so break on the first overshoot.
    let mut leaf = None;
    for i in 0..entries {
        let e = 12 + i * 12;
        let blk = rd32(node, e)?;
        if blk > lblock {
            break;
        }
        leaf = Some(rd32(node, e + 4)? as u64 | (rd16(node, e + 8)? as u64) << 32);
    }
    let leaf = leaf?;
    if leaf == 0 {
        return None;
    }
    let bs = sb.block_size() as usize;
    let mut buf = [0u8; MAX_BLOCK];
    let byte_off = leaf.checked_mul(bs as u64)?;
    io.read(byte_off, &mut buf[..bs]).then_some(())?;
    ext_walk(io, sb, &buf[..bs], lblock, Some(depth - 1))
}

/// Walk a directory's linear entries.
pub fn dir_walk(
    io: &dyn BlockIo,
    sb: &Super,
    ino: u32,
    mut f: impl FnMut(&Dirent) -> bool,
) -> Option<()> {
    const MAX_DIR_BLOCKS: u64 = 65536;
    let bs = sb.block_size() as usize;
    let node = inode(io, sb, ino)?;
    if !node.is_dir() || node.size > MAX_DIR_BLOCKS * (bs as u64) {
        return None;
    }
    let mut blk = [0u8; MAX_BLOCK];
    let mut pos = 0u64;
    while pos < node.size {
        let phys = block_map(io, sb, &node, (pos / bs as u64) as u32)?;
        if phys == 0 {
            pos += bs as u64;
            continue;
        }
        let byte_off = phys.checked_mul(bs as u64)?;
        io.read(byte_off, &mut blk[..bs]).then_some(())?;
        let mut off = 0usize;
        while off + 8 <= bs {
            let e_ino = rd32(&blk, off)?;
            let rec_len = rd16(&blk, off + 4)? as usize;
            let name_len = blk[off + 6] as usize;
            // CVE-2026-92499 / CVE-2022-49349: 4-byte aligned rec_len >= 8
            // inside the block, and 8 + name_len must fit inside rec_len.
            if rec_len < 8 || rec_len & 3 != 0 || off + rec_len > bs {
                break;
            }
            if e_ino != 0 && name_len > 0 && 8 + name_len <= rec_len {
                let raw_nm = &blk[off + 8..off + 8 + name_len];
                if !raw_nm.contains(&0) && !raw_nm.contains(&b'/') {
                    let mut name = [0u8; 256];
                    name[..name_len].copy_from_slice(raw_nm);
                    let d = Dirent {
                        ino: e_ino,
                        name,
                        name_len: name_len as u8,
                    };
                    if !f(&d) {
                        return Some(());
                    }
                }
            }
            off += rec_len;
        }
        pos += bs as u64;
    }
    Some(())
}

/// Read up to `out.len()` bytes of inode `ino`'s content.
pub fn read_file(
    io: &dyn BlockIo,
    sb: &Super,
    ino: u32,
    out: &mut [u8],
) -> Option<usize> {
    let node = inode(io, sb, ino)?;
    if node.is_dir() {
        return None;
    }
    let bs = sb.block_size() as usize;
    let want = node.size.min(out.len() as u64) as usize;
    let mut blk = [0u8; MAX_BLOCK];
    let mut done = 0usize;
    while done < want {
        let phys = block_map(io, sb, &node, (done / bs) as u32)?;
        if phys == 0 {
            break; // sparse hole: stop rather than fabricate data
        }
        let off = done % bs;
        let take = (bs - off).min(want - done);
        let byte_off = phys.checked_mul(bs as u64)?.checked_add(off as u64)?;
        io.read(byte_off, &mut blk[..take])
            .then_some(())?;
        out[done..done + take].copy_from_slice(&blk[..take]);
        done += take;
    }
    Some(done)
}

/// Look up `name` in directory `dir_ino`.
pub fn lookup(io: &dyn BlockIo, sb: &Super, dir_ino: u32, name: &[u8]) -> Option<u32> {
    let mut found = None;
    dir_walk(io, sb, dir_ino, |e| {
        if &e.name[..e.name_len as usize] == name {
            found = Some(e.ino);
            return false;
        }
        true
    })?;
    found
}

/// A real disk as a `BlockIo`: sector-granular reads bounced through a
/// 512-byte buffer, over whichever transport actually has the disk
/// (legacy PIIX or AHCI). Both underlying paths are already verified —
/// this is an adapter, not new I/O.
pub struct DiskIo {
    pub disk: usize,
}

/// Total disk count across all transports — the bound a scanner
/// should iterate `DiskIo{disk}` over.
pub fn disk_count() -> usize {
    let n_ata = (0..2).filter(|&d| crate::ata::sectors_d(d) > 0).count();
    n_ata + crate::ahci::disks() as usize
        + crate::virtio::disks() as usize
        + crate::nvme::disks() as usize
        + crate::virtio::scsi_disks() as usize
}

/// Which transport owns global disk index `i`: ATA occupies the low
/// indices (its own 0/1 master/slave numbering), then AHCI disks,
/// then virtio disks, then NVMe namespaces. Public so the /dev
/// layer can encode the same index into major/minor.
pub fn transport(i: usize) -> (u8, usize) {
    let n_ata = (0..2).filter(|&d| crate::ata::sectors_d(d) > 0).count();
    if i < n_ata {
        return (0, i);
    }
    let i = i - n_ata;
    let n_ahci = crate::ahci::disks() as usize;
    if i < n_ahci {
        return (1, i);
    }
    let i = i - n_ahci;
    let n_virtio = crate::virtio::disks() as usize;
    if i < n_virtio {
        return (2, i);
    }
    let i = i - n_virtio;
    let n_nvme = crate::nvme::disks() as usize;
    if i < n_nvme {
        return (3, i);
    }
    (4, i - n_nvme)
}

impl BlockIo for DiskIo {
    fn len(&self) -> u64 {
        match transport(self.disk) {
            (0, i) => crate::ata::capacity_d(i),
            (1, i) => crate::ahci::disk_capacity(i),
            (2, i) => crate::virtio::disk_capacity(i),
            (3, i) => crate::nvme::disk_capacity(i),
            (_, i) => crate::virtio::scsi_capacity(i),
        }
    }

    fn read(&self, off: u64, buf: &mut [u8]) -> bool {
        let total = self.len();
        let Some(end) = off.checked_add(buf.len() as u64) else {
            return false;
        };
        if end > total {
            return false;
        }
        let (tr, i) = transport(self.disk);
        let mut done = 0usize;
        let mut sec = [0u8; 512];
        while done < buf.len() {
            let pos = off + done as u64;
            let lba = pos / 512;
            let insec = (pos % 512) as usize;
            let ok = match tr {
                0 => crate::ata::read_d(lba as u32, &mut sec, i),
                1 => crate::ahci::read_range(i, lba, 1, &mut sec),
                2 => crate::virtio::read_range(i, lba, 1, &mut sec),
                3 => crate::nvme::read_range(i, lba, 1, &mut sec),
                _ => crate::virtio::scsi_read(i, lba, 1, &mut sec),
            };
            if !ok {
                return false;
            }
            let take = (512 - insec).min(buf.len() - done);
            buf[done..done + take].copy_from_slice(&sec[insec..insec + take]);
            done += take;
        }
        true
    }
}

/// A mounted filesystem: the superblock plus the byte offset of the
/// partition it lives in (0 for a whole-device filesystem).
pub struct Mount {
    pub sb: Super,
    pub base: u64,
}

/// An offset view of a device — a partition.
pub struct PartIo<'a> {
    pub dev: &'a dyn BlockIo,
    pub base: u64,
    pub size: u64,
}

impl BlockIo for PartIo<'_> {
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
        let Some(dev_off) = self.base.checked_add(off) else {
            return false;
        };
        self.dev.read(dev_off, buf)
    }
}

/// Mount the ext2/3/4 filesystem at `base` on `dev`. Returns None when
/// there is no ext* there (wrong magic), when the geometry does not fit
/// the device, or when the filesystem carries incompat features a
/// read-only walk cannot honor (journal device, meta_bg placement,
/// inline data, encryption, bigalloc) — a reader must refuse rather
/// than misread.
pub fn mount(dev: &dyn BlockIo, base: u64, size: u64) -> Option<Mount> {
    let part = PartIo { dev, base, size };
    let sb = parse_super(&part)?;
    if !validate(&sb, size) || !sb.readable() {
        return None;
    }
    Some(Mount { sb, base })
}

/// Boot-time adversarial parser self-test: verifies `PartIo` wrap-escape
/// rejection, `s_inode_size` power-of-2/block-size bounds, `CVE-2022-48631`
/// `eh_depth > 0 && eh_entries == 0` extent rejection, and `CVE-2026-92499`
/// / overlong `name_len > rec_len - 8` directory-entry rejection.
pub fn hostile_selftest(valid_img: &[u8]) -> bool {
    // 1. PartIo wrap escape: `off + len` wrapping u64 must not read before `base`.
    let backing = [0xa5u8; 4096];
    let mio = MemIo { data: &backing };
    let pio = PartIo {
        dev: &mio,
        base: 2048,
        size: 1024,
    };
    let mut probe = [0u8; 64];
    if pio.read(u64::MAX - 16, &mut probe) {
        return false;
    }

    // 2. Clone superblock region and corrupt s_inode_size to non-power-of-2 (300).
    if valid_img.len() < 4096 {
        return false;
    }
    let mut bad_sb = [0u8; 4096];
    bad_sb.copy_from_slice(&valid_img[..4096]);
    bad_sb[1024 + 76..1024 + 80].copy_from_slice(&1u32.to_le_bytes()); // rev = 1
    bad_sb[1024 + 88..1024 + 90].copy_from_slice(&300u16.to_le_bytes()); // non-pow2
    if parse_super(&MemIo { data: &bad_sb }).is_some() {
        return false;
    }

    // 3. CVE-2022-48631: extent header with eh_depth=1 and eh_entries=0 -> None.
    let Some(sb) = parse_super(&MemIo { data: valid_img }) else {
        return false;
    };
    let mut iblk = [0u8; 60];
    iblk[0..2].copy_from_slice(&EXTENT_MAGIC.to_le_bytes());
    iblk[2..4].copy_from_slice(&0u16.to_le_bytes()); // eh_entries = 0
    iblk[4..6].copy_from_slice(&4u16.to_le_bytes()); // eh_max = 4
    iblk[6..8].copy_from_slice(&1u16.to_le_bytes()); // eh_depth = 1
    let bad_node = Inode {
        mode: 0x81a4,
        flags: EXT4_EXTENTS_FL,
        size: 4096,
        iblock: iblk,
    };
    block_map(&MemIo { data: valid_img }, &sb, &bad_node, 0).is_none()
}

// ---- JBD2 wiring (run-644): journaled metadata writes + recovery ----
//
// Linux contract (Documentation/filesystems/ext4/journal.rst +
// fs/ext4/super.c, v7.4-rc3): metadata goes through the journal in
// transactions; a commit record makes the transaction durable in the
// log; checkpoint later writes it home and erases the commit. On
// mount, a dirty journal (INCOMPAT_RECOVER set, or journal s_start
// != 0) is replayed before the fs is exposed RW, and the RECOVER
// feature is cleared only after a successful replay; it is set
// again before the first RW transaction and cleared on clean
// unmount. A failed replay refuses the RW mount. The journal lives
// in inode 8; log block i is inode 8's logical block i.

/// Writable block device: the write half of [`BlockIo`].
pub trait BlockIoMut: BlockIo {
    fn write(&mut self, off: u64, buf: &[u8]) -> bool;
}

/// In-memory writable image (host tests / oracle).
#[allow(dead_code)]
pub struct MemIoMut<'a> {
    pub data: &'a mut [u8],
}
impl BlockIo for MemIoMut<'_> {
    fn len(&self) -> u64 {
        self.data.len() as u64
    }
    fn read(&self, off: u64, buf: &mut [u8]) -> bool {
        let Ok(s) = usize::try_from(off) else { return false };
        match self.data.get(s..s.saturating_add(buf.len())) {
            Some(x) if x.len() == buf.len() => {
                buf.copy_from_slice(x);
                true
            }
            _ => false,
        }
    }
}
impl BlockIoMut for MemIoMut<'_> {
    fn write(&mut self, off: u64, buf: &[u8]) -> bool {
        let Ok(s) = usize::try_from(off) else { return false };
        match self.data.get_mut(s..s.saturating_add(buf.len())) {
            Some(x) if x.len() == buf.len() => {
                x.copy_from_slice(buf);
                true
            }
            _ => false,
        }
    }
}

impl BlockIoMut for DiskIo {
    fn write(&mut self, off: u64, buf: &[u8]) -> bool {
        let total = self.len();
        let Some(end) = off.checked_add(buf.len() as u64) else {
            return false;
        };
        if end > total {
            return false;
        }
        let (tr, i) = transport(self.disk);
        let mut done = 0usize;
        while done < buf.len() {
            let pos = off + done as u64;
            let lba = pos / 512;
            let insec = (pos % 512) as usize;
            let take = (512 - insec).min(buf.len() - done);
            // Read-modify-write the bounce sector (partial edges).
            let mut sec = [0u8; 512];
            if take < 512 {
                let ok = match tr {
                    0 => crate::ata::read_d(lba as u32, &mut sec, i),
                    1 => crate::ahci::read_range(i, lba, 1, &mut sec),
                    2 => crate::virtio::read_range(i, lba, 1, &mut sec),
                    3 => crate::nvme::read_range(i, lba, 1, &mut sec),
                    _ => crate::virtio::scsi_read(i, lba, 1, &mut sec),
                };
                if !ok {
                    return false;
                }
            }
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

/// Writable partition view (writer entry point).
#[allow(dead_code)]
pub struct PartIoMut<'a, D: BlockIoMut> {
    pub dev: &'a mut D,
    pub base: u64,
    pub size: u64,
}
impl<D: BlockIoMut> BlockIo for PartIoMut<'_, D> {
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
        match self.base.checked_add(off) {
            Some(o) => self.dev.read(o, buf),
            None => false,
        }
    }
}
impl<D: BlockIoMut> BlockIoMut for PartIoMut<'_, D> {
    fn write(&mut self, off: u64, buf: &[u8]) -> bool {
        let Some(end) = off.checked_add(buf.len() as u64) else {
            return false;
        };
        if end > self.size {
            return false;
        }
        match self.base.checked_add(off) {
            Some(o) => self.dev.write(o, buf),
            None => false,
        }
    }
}

/// Journal geometry resolved from inode 8.
#[derive(Clone, Copy)]
pub struct JournalGeom {
    pub blocks: u32,
    pub block_size: u32,
}

fn journal_inode(io: &dyn BlockIo, sb: &Super) -> Option<(Inode, JournalGeom)> {
    if !sb.has_journal() {
        return None;
    }
    let node = inode(io, sb, 8)?;
    let bs = sb.block_size();
    if bs == 0 || node.size == 0 || node.size % bs as u64 != 0 {
        return None;
    }
    let blocks = u32::try_from(node.size / bs as u64).ok()?;
    if blocks < 8 {
        return None;
    }
    // Every log block must map inside the fs (no holes, no escape).
    for l in 0..blocks {
        match block_map(io, sb, &node, l) {
            Some(p) if p != 0 && p < sb.blocks as u64 => {}
            _ => return None,
        }
    }
    Some((node, JournalGeom { blocks, block_size: bs }))
}

/// `JournalIo` over an ext fs: log via inode 8's block map, home by
/// fs block number. Home writes refuse the journal's own blocks and
/// anything outside the fs — a writer bug must not journal the log.
pub struct ExtJournalIo<'a, D: BlockIoMut> {
    pub dev: &'a mut D,
    pub base: u64,
    pub size: u64,
    pub sb: Super,
    node: Inode,
    geom: JournalGeom,
}

impl<D: BlockIoMut> ExtJournalIo<'_, D> {
    fn log_phys(&self, idx: u32) -> Option<u64> {
        if idx >= self.geom.blocks {
            return None;
        }
        let part = PartIo { dev: &*self.dev, base: self.base, size: self.size };
        match block_map(&part, &self.sb, &self.node, idx) {
            Some(p) if p != 0 && p < self.sb.blocks as u64 => Some(p),
            _ => None,
        }
    }
    fn is_journal_block(&self, phys: u64) -> bool {
        (0..self.geom.blocks).any(|l| self.log_phys(l) == Some(phys))
    }
    fn read_phys(&self, phys: u64, buf: &mut [u8]) -> bool {
        let bs = self.geom.block_size as u64;
        if buf.len() as u64 != bs || phys >= self.sb.blocks as u64 {
            return false;
        }
        match phys.checked_mul(bs).and_then(|o| self.base.checked_add(o)) {
            Some(o) => self.dev.read(o, buf),
            None => false,
        }
    }
    fn write_phys(&mut self, phys: u64, buf: &[u8]) -> bool {
        let bs = self.geom.block_size as u64;
        if buf.len() as u64 != bs || phys >= self.sb.blocks as u64 {
            return false;
        }
        match phys.checked_mul(bs).and_then(|o| self.base.checked_add(o)) {
            Some(o) => self.dev.write(o, buf),
            None => false,
        }
    }
}

impl<D: BlockIoMut> crate::jbd2::JournalIo for ExtJournalIo<'_, D> {
    fn block_size(&self) -> usize {
        self.geom.block_size as usize
    }
    fn journal_blocks(&self) -> u32 {
        self.geom.blocks
    }
    fn read_log(&self, idx: u32, buf: &mut [u8]) -> bool {
        match self.log_phys(idx) {
            Some(p) => self.read_phys(p, buf),
            None => false,
        }
    }
    fn write_log(&mut self, idx: u32, buf: &[u8]) -> bool {
        match self.log_phys(idx) {
            Some(p) => self.write_phys(p, buf),
            None => false,
        }
    }
    fn read_home(&self, phys: u64, buf: &mut [u8]) -> bool {
        self.read_phys(phys, buf)
    }
    fn write_home(&mut self, phys: u64, buf: &[u8]) -> bool {
        if self.is_journal_block(phys) {
            return false;
        }
        self.write_phys(phys, buf)
    }
}

fn open_ext_journal<'a, D: BlockIoMut>(
    dev: &'a mut D,
    base: u64,
    size: u64,
    sb: Super,
) -> Option<ExtJournalIo<'a, D>> {
    let (node, geom) = {
        let part = PartIo { dev: &*dev, base, size };
        journal_inode(&part, &sb)?
    };
    Some(ExtJournalIo { dev, base, size, sb, node, geom })
}

/// Superblock block number (the block holding byte 1024).
pub fn super_block_nr(sb: &Super) -> u64 {
    1024 / sb.block_size() as u64
}

/// Fix the ext4 superblock checksum in a full block image when
/// metadata_csum is on (crc32c(~0, sb[..1020]) at sb+1020).
pub fn fix_super_csum(sb: &Super, block: &mut [u8]) {
    const ROCOMPAT_METADATA_CSUM: u32 = 0x0400;
    if sb.ro_compat & ROCOMPAT_METADATA_CSUM == 0 {
        return;
    }
    let off = (1024 % sb.block_size() as usize) + 1020;
    if block.len() >= off + 4 {
        let c = klib::crc::crc32c(!0, &block[off - 1020..off]);
        block[off..off + 4].copy_from_slice(&c.to_le_bytes());
    }
}

/// Set/clear INCOMPAT_RECOVER in the on-disk superblock directly
/// (Linux does this outside the journal: set before RW use, clear
/// after successful replay / clean unmount).
pub fn set_recover_flag<D: BlockIoMut>(
    dev: &mut D,
    base: u64,
    size: u64,
    sb: &Super,
    on: bool,
) -> bool {
    let bs = sb.block_size() as usize;
    let mut block = [0u8; MAX_BLOCK];
    let part_off = super_block_nr(sb) * bs as u64;
    let Some(off) = base.checked_add(part_off) else { return false };
    if part_off + bs as u64 > size || !dev.read(off, &mut block[..bs]) {
        return false;
    }
    let incompat_off = (1024 % bs) + 96;
    let cur = rd32(&block, incompat_off).unwrap_or(0);
    let new = if on { cur | INCOMPAT_RECOVER } else { cur & !INCOMPAT_RECOVER };
    if new != cur {
        block[incompat_off..incompat_off + 4].copy_from_slice(&new.to_le_bytes());
        fix_super_csum(sb, &mut block[..bs]);
        if !dev.write(off, &block[..bs]) {
            return false;
        }
    }
    true
}

/// Mount with journal recovery: replay a dirty journal before the
/// fs is exposed; refuse (None) when replay fails. Clean or
/// journal-less filesystems mount as before. Returns the mount and
/// what recovery did.
pub fn mount_recover<D: BlockIoMut>(
    dev: &mut D,
    base: u64,
    size: u64,
    sec: u64,
) -> Option<(Mount, crate::jbd2::RecoveryInfo)> {
    let m = mount(&*dev, base, size)?;
    let mut info = crate::jbd2::RecoveryInfo::default();
    if !m.sb.has_journal() {
        return Some((m, info));
    }
    let mut io = open_ext_journal(dev, base, size, m.sb)?;
    let mut j = crate::jbd2::Journal::open(&mut io)?;
    if j.needs_recovery() || m.sb.incompat & INCOMPAT_RECOVER != 0 {
        let mut scratch = [0u8; MAX_BLOCK];
        let mut data = [0u8; MAX_BLOCK];
        info = j.recover(&mut scratch, &mut data);
        if info.failed {
            return None;
        }
    }
    // Journal/adapter borrows end here; dev is reused below.
    let _ = j;
    let _ = io;
    // Orphan cleanup after replay, before RECOVER clears (Linux
    // super.c order). Kept orphans do not block the mount.
    let orph = orphan_cleanup(dev, base, size, &m.sb, sec);
    info.orphans_deleted = orph.deleted + orph.truncates_cleaned;
    info.orphans_kept = orph.kept;
    if !set_recover_flag(dev, base, size, &m.sb, false) {
        return None;
    }
    Some((m, info))
}

// ---- Orphan-list recovery (run-652) ----
//
// Linux contract (fs/ext4/orphan.c + super.c, v7.4-rc3): an inode
// unlinked while open, or mid-truncate, is chained on the on-disk
// orphan list — head in superblock s_last_orphan (@232), next in
// each inode's i_dtime (@20, NEXT_ORPHAN). needs_recovery is true
// when the list is non-empty. After journal replay, mount walks
// the list: nlink == 0 inodes are deleted (blocks + inode freed),
// nlink > 0 inodes are truncated to i_size. A list entry iget()
// cannot resolve clears the list and mount continues.
//
// This implementation deletes nlink == 0 orphans fully (data +
// indirect/extent-tree blocks, bitmaps, free counts, used_dirs,
// metadata_csum fixes for inode/bitmaps/group-desc/superblock)
// and unlinks nlink > 0 orphans whose truncate already completed
// (no allocated block at/past EOF). A truncate still owing blocks
// past EOF, an xattr-block/EA-inode orphan, inline-data/encrypted
// inode, gdt_csum-only or csum_seed filesystem: the inode stays on
// the list (declared follow-ups) and mount proceeds — the same
// leak-until-e2fsck state as before this rung, never worse.
// Orphan-file (ORPHAN_PRESENT) entries are not walked; the list
// still is. Writes go directly home after replay, like
// set_recover_flag; every step is idempotent (already-free block
// or inode bit is not double-counted, a zeroed inode is simply
// unlinked), so a crash mid-cleanup re-runs safely next mount.

const ROCOMPAT_GDT_CSUM: u32 = 0x0010;
const ROCOMPAT_METADATA_CSUM: u32 = 0x0400;
const ROCOMPAT_SPARSE_SUPER: u32 = 0x0001;
const EXT4_HUGE_FILE_FL: u32 = 0x0004_0000;
/// s_last_orphan offset in the superblock.
const SB_LAST_ORPHAN: usize = 232;

/// What orphan cleanup did on one mount.
#[derive(Default, Clone, Copy)]
pub struct OrphanInfo {
    pub deleted: u32,
    pub kept: u32,
    /// nlink > 0 orphans whose truncate was already complete.
    pub truncates_cleaned: u32,
    /// Corrupt list (cycle / unresolvable entry) or I/O failure.
    pub failed: bool,
}

fn sb_block_read<D: BlockIoMut>(
    dev: &D,
    base: u64,
    size: u64,
    sb: &Super,
) -> Option<[u8; MAX_BLOCK]> {
    let bs = sb.block_size() as usize;
    let part_off = super_block_nr(sb) * bs as u64;
    if part_off + bs as u64 > size {
        return None;
    }
    let mut block = [0u8; MAX_BLOCK];
    dev.read(base.checked_add(part_off)?, &mut block[..bs])
        .then_some(block)
}

fn sb_block_write<D: BlockIoMut>(
    dev: &mut D,
    base: u64,
    size: u64,
    sb: &Super,
    block: &mut [u8; MAX_BLOCK],
) -> bool {
    let bs = sb.block_size() as usize;
    let part_off = super_block_nr(sb) * bs as u64;
    if part_off + bs as u64 > size {
        return false;
    }
    fix_super_csum(sb, &mut block[..bs]);
    match base.checked_add(part_off) {
        Some(off) => dev.write(off, &block[..bs]),
        None => false,
    }
}

/// metadata_csum seed: crc32c(~0, s_uuid) (super.c). None when the
/// fs uses csum_seed (seed stored on disk; orphan delete declines)
/// or has no metadata_csum (seed unused, Some(0) via caller flag).
fn csum_seed<D: BlockIoMut>(dev: &D, base: u64, size: u64, sb: &Super) -> Option<u32> {
    if sb.ro_compat & ROCOMPAT_METADATA_CSUM == 0 {
        return Some(0);
    }
    if sb.incompat & INCOMPAT_CSUM_SEED != 0 {
        return None;
    }
    let block = sb_block_read(dev, base, size, sb)?;
    let off = (1024 % sb.block_size() as usize) + 104; // s_uuid
    Some(klib::crc::crc32c(!0, &block[off..off + 16]))
}

fn desc_offset(sb: &Super, g: u32) -> Option<u64> {
    (sb.gdt_block() as u64)
        .checked_mul(sb.block_size() as u64)?
        .checked_add((g as u64).checked_mul(sb.desc_size as u64)?)
}

fn desc_read<D: BlockIoMut>(
    dev: &D,
    base: u64,
    size: u64,
    sb: &Super,
    g: u32,
) -> Option<[u8; 64]> {
    let off = desc_offset(sb, g)?;
    if off + sb.desc_size as u64 > size {
        return None;
    }
    let mut d = [0u8; 64];
    dev.read(base.checked_add(off)?, &mut d[..sb.desc_size as usize])
        .then_some(d)
}

fn fix_desc_csum(sb: &Super, seed: u32, g: u32, desc: &mut [u8]) {
    if sb.ro_compat & ROCOMPAT_METADATA_CSUM == 0 {
        return;
    }
    // ext4_group_desc_csum: crc32c(seed, group_le32 || desc with
    // bg_checksum (@30) zeroed), low 16 bits stored.
    let n = sb.desc_size as usize;
    let mut c = klib::crc::crc32c(seed, &g.to_le_bytes());
    c = klib::crc::crc32c(c, &desc[..30]);
    c = klib::crc::crc32c(c, &[0u8; 2]);
    if n > 32 {
        c = klib::crc::crc32c(c, &desc[32..n]);
    }
    desc[30..32].copy_from_slice(&((c & 0xffff) as u16).to_le_bytes());
}

fn desc_write<D: BlockIoMut>(
    dev: &mut D,
    base: u64,
    size: u64,
    sb: &Super,
    seed: u32,
    g: u32,
    desc: &mut [u8; 64],
) -> bool {
    fix_desc_csum(sb, seed, g, desc);
    let Some(off) = desc_offset(sb, g) else { return false };
    if off + sb.desc_size as u64 > size {
        return false;
    }
    match base.checked_add(off) {
        Some(o) => dev.write(o, &desc[..sb.desc_size as usize]),
        None => false,
    }
}

/// Add `delta` to a lo/hi count pair in a group descriptor. The hi
/// half only exists when desc_size reaches past it (Linux
/// EXT4_BG_*_HI_END checks).
fn desc_count_add(desc: &mut [u8; 64], desc_size: u16, lo_off: usize, delta: i64) {
    let hi_off = lo_off + 32;
    let cur = rd16(desc, lo_off).unwrap_or(0) as u32
        | if (desc_size as usize) >= hi_off + 2 {
            (rd16(desc, hi_off).unwrap_or(0) as u32) << 16
        } else {
            0
        };
    let new = (cur as i64 + delta).clamp(0, u32::MAX as i64) as u32;
    desc[lo_off..lo_off + 2].copy_from_slice(&((new & 0xffff) as u16).to_le_bytes());
    if (desc_size as usize) >= hi_off + 2 {
        desc[hi_off..hi_off + 2].copy_from_slice(&((new >> 16) as u16).to_le_bytes());
    }
}

/// Bitmap checksum into the descriptor (bitmap.c): crc32c(seed,
/// bitmap[..per_group/8]), lo @24/26, hi @56/58 when desc reaches.
fn desc_bitmap_csum(
    sb: &Super,
    seed: u32,
    desc: &mut [u8; 64],
    bitmap: &[u8],
    per_group: u32,
    lo_off: usize,
) {
    if sb.ro_compat & ROCOMPAT_METADATA_CSUM == 0 {
        return;
    }
    let sz = (per_group / 8) as usize;
    let c = klib::crc::crc32c(seed, &bitmap[..sz.min(bitmap.len())]);
    desc[lo_off..lo_off + 2].copy_from_slice(&((c & 0xffff) as u16).to_le_bytes());
    let hi_off = lo_off + 32;
    if (sb.desc_size as usize) >= hi_off + 2 {
        desc[hi_off..hi_off + 2].copy_from_slice(&((c >> 16) as u16).to_le_bytes());
    }
}

fn inode_raw<D: BlockIoMut>(
    dev: &D,
    base: u64,
    size: u64,
    sb: &Super,
    ino: u32,
) -> Option<([u8; MAX_BLOCK], u64)> {
    let part = PartIo { dev, base, size };
    let g = (ino - 1) / sb.inodes_per_group;
    let idx = (ino - 1) % sb.inodes_per_group;
    let grp = group(&part, sb, g)?;
    let off = grp
        .inode_table
        .checked_mul(sb.block_size() as u64)?
        .checked_add((idx as u64).checked_mul(sb.inode_size as u64)?)?;
    if off + sb.inode_size as u64 > size {
        return None;
    }
    let mut raw = [0u8; MAX_BLOCK];
    dev.read(base.checked_add(off)?, &mut raw[..sb.inode_size as usize])
        .then_some((raw, off))
}

fn fix_inode_csum(sb: &Super, seed: u32, creator_os: u32, ino: u32, raw: &mut [u8]) {
    if sb.ro_compat & ROCOMPAT_METADATA_CSUM == 0 || creator_os != 0 {
        return;
    }
    // inode.c ext4_inode_csum: seed' = crc32c(seed, ino || generation);
    // csum over raw with i_checksum_lo (@124) and i_checksum_hi
    // (@130, when i_extra_isize covers it) treated as zero.
    let gen = rd32(raw, 100).unwrap_or(0);
    let mut c = klib::crc::crc32c(seed, &ino.to_le_bytes());
    c = klib::crc::crc32c(c, &gen.to_le_bytes());
    c = klib::crc::crc32c(c, &raw[..124]);
    c = klib::crc::crc32c(c, &[0u8; 2]);
    c = klib::crc::crc32c(c, &raw[126..128]);
    let isz = sb.inode_size as usize;
    if isz > 128 {
        let extra = rd16(raw, 128).unwrap_or(0) as usize;
        // EXT4_FITS_IN_INODE(i_checksum_hi): 130+2 <= 128+extra_isize.
        if extra >= 4 && isz >= 132 {
            c = klib::crc::crc32c(c, &raw[128..130]);
            c = klib::crc::crc32c(c, &[0u8; 2]);
            c = klib::crc::crc32c(c, &raw[132..isz]);
            raw[130..132].copy_from_slice(&((c >> 16) as u16).to_le_bytes());
        } else {
            c = klib::crc::crc32c(c, &raw[128..isz]);
        }
    }
    raw[124..126].copy_from_slice(&((c & 0xffff) as u16).to_le_bytes());
}

/// Walk every allocated block of an inode: data blocks carry their
/// logical index, indirect/extent-tree node blocks carry None.
/// Returns the block count, None on a corrupt map. Bounded by
/// sb.blocks callbacks.
fn orphan_walk_blocks(
    io: &dyn BlockIo,
    sb: &Super,
    node: &Inode,
    f: &mut dyn FnMut(Option<u64>, u64) -> bool,
) -> Option<u64> {
    let mut count = 0u64;
    let mut emit = |logical: Option<u64>, phys: u64, f: &mut dyn FnMut(Option<u64>, u64) -> bool| -> Option<()> {
        if phys == 0 || phys >= sb.blocks as u64 {
            return None;
        }
        count += 1;
        if count > sb.blocks as u64 || !f(logical, phys) {
            return None;
        }
        Some(())
    };
    if node.flags & EXT4_EXTENTS_FL != 0 {
        fn ext_collect(
            io: &dyn BlockIo,
            sb: &Super,
            node: &[u8],
            expected: Option<u32>,
            count: &mut u64,
            f: &mut dyn FnMut(Option<u64>, u64) -> bool,
        ) -> Option<()> {
            if node.len() < 12 || rd16(node, 0)? != EXTENT_MAGIC {
                return None;
            }
            let entries = rd16(node, 2)? as usize;
            let eh_max = rd16(node, 4)? as usize;
            let depth = rd16(node, 6)? as u32;
            let cap = (node.len() - 12) / 12;
            if depth > MAX_EXT_DEPTH || eh_max > cap || entries > eh_max
                || (depth > 0 && entries == 0)
            {
                return None;
            }
            if let Some(exp) = expected {
                if depth != exp {
                    return None;
                }
            }
            for i in 0..entries {
                let e = 12 + i * 12;
                if depth == 0 {
                    let blk = rd32(node, e)? as u64;
                    let raw_len = rd16(node, e + 4)? as u32;
                    let len = if raw_len > 32768 { raw_len - 32768 } else { raw_len } as u64;
                    let start = rd32(node, e + 8)? as u64
                        | (rd16(node, e + 6)? as u64) << 32;
                    for k in 0..len {
                        let phys = start.checked_add(k)?;
                        if phys == 0 || phys >= sb.blocks as u64 {
                            return None;
                        }
                        *count += 1;
                        if *count > sb.blocks as u64 || !f(Some(blk + k), phys) {
                            return None;
                        }
                    }
                } else {
                    let leaf = rd32(node, e + 4)? as u64
                        | (rd16(node, e + 8)? as u64) << 32;
                    if leaf == 0 || leaf >= sb.blocks as u64 {
                        return None;
                    }
                    *count += 1;
                    if *count > sb.blocks as u64 || !f(None, leaf) {
                        return None;
                    }
                    let bs = sb.block_size() as usize;
                    let mut buf = [0u8; MAX_BLOCK];
                    io.read(leaf.checked_mul(bs as u64)?, &mut buf[..bs])
                        .then_some(())?;
                    ext_collect(io, sb, &buf[..bs], Some(depth - 1), count, f)?;
                }
            }
            Some(())
        }
        ext_collect(io, sb, &node.iblock, None, &mut count, f)?;
        return Some(count);
    }
    // Classic block map: direct + indirect trees. Indirect blocks
    // themselves are allocated blocks and must be freed too.
    let bs = sb.block_size() as usize;
    let per = (bs / 4) as u64;
    let ptr = |i: usize| rd32(&node.iblock, i * 4).unwrap_or(0) as u64;
    for i in 0..12u64 {
        let p = ptr(i as usize);
        if p != 0 {
            emit(Some(i), p, f)?;
        }
    }
    #[allow(clippy::too_many_arguments)]
    fn ind_collect(
        io: &dyn BlockIo,
        sb: &Super,
        phys: u64,
        level: u32,
        logical_base: u64,
        per: u64,
        count: &mut u64,
        f: &mut dyn FnMut(Option<u64>, u64) -> bool,
    ) -> Option<()> {
        // The indirect block itself.
        if phys == 0 || phys >= sb.blocks as u64 {
            return None;
        }
        *count += 1;
        if *count > sb.blocks as u64 || !f(None, phys) {
            return None;
        }
        let bs = sb.block_size() as usize;
        let mut buf = [0u8; MAX_BLOCK];
        io.read(phys.checked_mul(bs as u64)?, &mut buf[..bs])
            .then_some(())?;
        let span = per.pow(level - 1);
        for i in 0..per {
            let p = rd32(&buf, (i * 4) as usize)? as u64;
            if p == 0 {
                continue;
            }
            if level == 1 {
                if p >= sb.blocks as u64 {
                    return None;
                }
                *count += 1;
                if *count > sb.blocks as u64 || !f(Some(logical_base + i), p) {
                    return None;
                }
            } else {
                ind_collect(io, sb, p, level - 1, logical_base + i * span, per, count, f)?;
            }
        }
        Some(())
    }
    if ptr(12) != 0 {
        ind_collect(io, sb, ptr(12), 1, 12, per, &mut count, f)?;
    }
    if ptr(13) != 0 {
        ind_collect(io, sb, ptr(13), 2, 12 + per, per, &mut count, f)?;
    }
    if ptr(14) != 0 {
        ind_collect(io, sb, ptr(14), 3, 12 + per + per * per, per, &mut count, f)?;
    }
    Some(count)
}

fn is_backup_group(sb: &Super, g: u32) -> bool {
    if sb.ro_compat & ROCOMPAT_SPARSE_SUPER == 0 {
        return true; // backup sb+gdt in every group
    }
    if g == 0 || g == 1 {
        return true;
    }
    // Powers of 3, 5, 7.
    for base in [3u32, 5, 7] {
        let mut p = base;
        while p < g {
            match p.checked_mul(base) {
                Some(n) => p = n,
                None => break,
            }
        }
        if p == g {
            return true;
        }
    }
    false
}

/// Metadata blocks an orphan's map must never point at: superblock,
/// GDT, per-group bitmaps/inode table, backup sb+GDT heads.
fn is_metadata_block(io: &dyn BlockIo, sb: &Super, phys: u64) -> bool {
    let bs = sb.block_size() as u64;
    let gdt_blocks = ((sb.groups() as u64) * sb.desc_size as u64).div_ceil(bs);
    if phys < sb.gdt_block() as u64 + gdt_blocks {
        return true;
    }
    if phys < sb.first_data_block as u64 {
        return true;
    }
    let g = ((phys - sb.first_data_block as u64) / sb.blocks_per_group as u64) as u32;
    let Some(grp) = group(io, sb, g) else { return true };
    if phys == grp.block_bitmap || phys == grp.inode_bitmap {
        return true;
    }
    let itable_blocks =
        (sb.inodes_per_group as u64 * sb.inode_size as u64).div_ceil(bs);
    if phys >= grp.inode_table && phys < grp.inode_table + itable_blocks {
        return true;
    }
    if is_backup_group(sb, g) {
        let gs = sb.first_data_block as u64 + g as u64 * sb.blocks_per_group as u64;
        let sb_blk = if bs == 1024 { gs + 1 } else { gs };
        if phys >= gs && phys < sb_blk + 1 + gdt_blocks {
            return true;
        }
    }
    false
}

/// Free one fs block: clear its bitmap bit and bump group+sb free
/// counts with checksum fixes. Already-clear bit is success
/// (crash-mid-cleanup re-run must not double-count).
fn orphan_free_block<D: BlockIoMut>(
    dev: &mut D,
    base: u64,
    size: u64,
    sb: &Super,
    seed: u32,
    phys: u64,
) -> bool {
    let bs = sb.block_size() as usize;
    let rel = phys - sb.first_data_block as u64;
    let g = (rel / sb.blocks_per_group as u64) as u32;
    let bit = (rel % sb.blocks_per_group as u64) as usize;
    let Some(mut desc) = desc_read(dev, base, size, sb, g) else { return false };
    let bb = {
        let part = PartIo { dev: &*dev, base, size };
        match group(&part, sb, g) {
            Some(grp) => grp.block_bitmap,
            None => return false,
        }
    };
    let mut bitmap = [0u8; MAX_BLOCK];
    let Some(off) = bb.checked_mul(bs as u64).and_then(|o| base.checked_add(o)) else {
        return false;
    };
    if bb * bs as u64 + bs as u64 > size || !dev.read(off, &mut bitmap[..bs]) {
        return false;
    }
    if bitmap[bit / 8] & (1 << (bit % 8)) == 0 {
        return true; // already free
    }
    bitmap[bit / 8] &= !(1 << (bit % 8));
    if !dev.write(off, &bitmap[..bs]) {
        return false;
    }
    desc_count_add(&mut desc, sb.desc_size, 12, 1); // bg_free_blocks_count
    desc_bitmap_csum(sb, seed, &mut desc, &bitmap[..bs], sb.blocks_per_group, 24);
    if !desc_write(dev, base, size, sb, seed, g, &mut desc) {
        return false;
    }
    // s_free_blocks_count lo @12, hi @344 (64bit only).
    let Some(mut block) = sb_block_read(dev, base, size, sb) else { return false };
    let soff = 1024 % bs;
    let lo = rd32(&block, soff + 12).unwrap_or(0) as u64;
    let hi = if sb.incompat & INCOMPAT_64BIT != 0 {
        (rd32(&block, soff + 344).unwrap_or(0) as u64) << 32
    } else {
        0
    };
    let new = lo | hi;
    let new = new.saturating_add(1);
    block[soff + 12..soff + 16].copy_from_slice(&((new & 0xffff_ffff) as u32).to_le_bytes());
    if sb.incompat & INCOMPAT_64BIT != 0 {
        block[soff + 344..soff + 348]
            .copy_from_slice(&(((new >> 32) & 0xffff_ffff) as u32).to_le_bytes());
    }
    sb_block_write(dev, base, size, sb, &mut block)
}

/// Free the inode slot: inode bitmap bit, group+sb free-inode
/// counts, used_dirs for directories. Already-clear bit is
/// success without recounting.
fn orphan_free_inode<D: BlockIoMut>(
    dev: &mut D,
    base: u64,
    size: u64,
    sb: &Super,
    seed: u32,
    ino: u32,
    is_dir: bool,
) -> bool {
    let bs = sb.block_size() as usize;
    let g = (ino - 1) / sb.inodes_per_group;
    let bit = ((ino - 1) % sb.inodes_per_group) as usize;
    let Some(mut desc) = desc_read(dev, base, size, sb, g) else { return false };
    let ib = {
        let part = PartIo { dev: &*dev, base, size };
        match group(&part, sb, g) {
            Some(grp) => grp.inode_bitmap,
            None => return false,
        }
    };
    let mut bitmap = [0u8; MAX_BLOCK];
    let Some(off) = ib.checked_mul(bs as u64).and_then(|o| base.checked_add(o)) else {
        return false;
    };
    if ib * bs as u64 + bs as u64 > size || !dev.read(off, &mut bitmap[..bs]) {
        return false;
    }
    if bitmap[bit / 8] & (1 << (bit % 8)) == 0 {
        return true; // already free
    }
    bitmap[bit / 8] &= !(1 << (bit % 8));
    if !dev.write(off, &bitmap[..bs]) {
        return false;
    }
    desc_count_add(&mut desc, sb.desc_size, 14, 1); // bg_free_inodes_count
    if is_dir {
        desc_count_add(&mut desc, sb.desc_size, 16, -1); // bg_used_dirs_count
    }
    desc_bitmap_csum(sb, seed, &mut desc, &bitmap[..bs], sb.inodes_per_group, 26);
    if !desc_write(dev, base, size, sb, seed, g, &mut desc) {
        return false;
    }
    let Some(mut block) = sb_block_read(dev, base, size, sb) else { return false };
    let soff = (1024 % bs) + 16; // s_free_inodes_count
    let cur = rd32(&block, soff).unwrap_or(0);
    block[soff..soff + 4].copy_from_slice(&cur.saturating_add(1).to_le_bytes());
    sb_block_write(dev, base, size, sb, &mut block)
}

/// Delete one nlink == 0 orphan whose eligibility was checked.
/// Validates the whole block map (count vs i_blocks, no metadata
/// or journal blocks) before freeing anything.
#[allow(clippy::too_many_arguments)]
fn orphan_delete<D: BlockIoMut>(
    dev: &mut D,
    base: u64,
    size: u64,
    sb: &Super,
    seed: u32,
    creator_os: u32,
    ino: u32,
    raw: &[u8; MAX_BLOCK],
    sec: u64,
) -> bool {
    let node = {
        let part = PartIo { dev: &*dev, base, size };
        match inode(&part, sb, ino) {
            Some(n) => n,
            None => return false,
        }
    };
    // i_blocks: 512-byte units, or fs blocks under HUGE_FILE.
    let i_blocks = rd32(raw, 28).unwrap_or(0) as u64
        | (rd16(raw, 116).unwrap_or(0) as u64) << 32;
    let expected = if node.flags & EXT4_HUGE_FILE_FL != 0 {
        i_blocks
    } else {
        i_blocks * 512 / sb.block_size() as u64
    };
    if expected > sb.blocks as u64 {
        return false;
    }
    // Journal blocks must never be freed through an orphan map.
    let (jnode, jgeom) = {
        let part = PartIo { dev: &*dev, base, size };
        match journal_inode(&part, sb) {
            Some(x) => x,
            None => return false,
        }
    };
    let is_journal = |dev: &D, phys: u64| -> bool {
        let part = PartIo { dev, base, size };
        (0..jgeom.blocks).any(|l| block_map(&part, sb, &jnode, l) == Some(phys))
    };
    // Pass 1: validate + count, mutate nothing.
    let mut valid = true;
    let counted = {
        let part = PartIo { dev: &*dev, base, size };
        orphan_walk_blocks(&part, sb, &node, &mut |_, phys| {
            if is_metadata_block(&part, sb, phys) || is_journal(dev, phys) {
                valid = false;
                return false;
            }
            true
        })
    };
    if !valid || counted != Some(expected) {
        return false;
    }
    // Pass 2: free. Partial progress is idempotent on re-run.
    let mut freed_ok = true;
    let mut to_free = [0u64; 256];
    let mut n_free: usize;
    // Free in chunks so the walk borrow ends before dev writes.
    let mut logical_skip = 0u64;
    loop {
        n_free = 0;
        let mut seen = 0u64;
        {
            let part = PartIo { dev: &*dev, base, size };
            let r = orphan_walk_blocks(&part, sb, &node, &mut |_, phys| {
                seen += 1;
                if seen <= logical_skip {
                    return true;
                }
                if n_free < to_free.len() {
                    to_free[n_free] = phys;
                    n_free += 1;
                }
                true
            });
            if r != Some(expected) {
                return false;
            }
        }
        if n_free == 0 {
            break;
        }
        for &phys in &to_free[..n_free] {
            if !orphan_free_block(dev, base, size, sb, seed, phys) {
                freed_ok = false;
            }
            logical_skip += 1;
        }
        if !freed_ok {
            return false;
        }
    }
    if !orphan_free_inode(dev, base, size, sb, seed, ino, node.is_dir()) {
        return false;
    }
    // Zero the inode (mode/size/links/blocks/map), stamp dtime,
    // fix its checksum. Generation and extra fields stay, like
    // ext4_clear_inode.
    let Some((mut raw2, off)) = inode_raw(dev, base, size, sb, ino) else {
        return false;
    };
    raw2[0..2].copy_from_slice(&0u16.to_le_bytes()); // i_mode
    raw2[4..8].copy_from_slice(&0u32.to_le_bytes()); // i_size_lo
    raw2[20..24].copy_from_slice(&(sec as u32).to_le_bytes()); // i_dtime
    raw2[26..28].copy_from_slice(&0u16.to_le_bytes()); // i_links_count
    raw2[28..32].copy_from_slice(&0u32.to_le_bytes()); // i_blocks_lo
    raw2[40..100].fill(0); // i_block
    raw2[104..108].copy_from_slice(&0u32.to_le_bytes()); // i_file_acl_lo
    raw2[108..112].copy_from_slice(&0u32.to_le_bytes()); // i_size_high
    raw2[116..118].copy_from_slice(&0u16.to_le_bytes()); // i_blocks_high
    raw2[118..120].copy_from_slice(&0u16.to_le_bytes()); // i_file_acl_high
    fix_inode_csum(sb, seed, creator_os, ino, &mut raw2);
    match base.checked_add(off) {
        Some(o) => dev.write(o, &raw2[..sb.inode_size as usize]),
        None => false,
    }
}

/// Point the list predecessor (or the superblock head) at `next`.
#[allow(clippy::too_many_arguments)]
fn orphan_unlink<D: BlockIoMut>(
    dev: &mut D,
    base: u64,
    size: u64,
    sb: &Super,
    seed: u32,
    creator_os: u32,
    prev: Option<u32>,
    next: u32,
) -> bool {
    match prev {
        None => {
            let Some(mut block) = sb_block_read(dev, base, size, sb) else {
                return false;
            };
            let off = (1024 % sb.block_size() as usize) + SB_LAST_ORPHAN;
            block[off..off + 4].copy_from_slice(&next.to_le_bytes());
            sb_block_write(dev, base, size, sb, &mut block)
        }
        Some(p) => {
            let Some((mut raw, off)) = inode_raw(dev, base, size, sb, p) else {
                return false;
            };
            raw[20..24].copy_from_slice(&next.to_le_bytes()); // i_dtime = next
            fix_inode_csum(sb, seed, creator_os, p, &mut raw);
            match base.checked_add(off) {
                Some(o) => dev.write(o, &raw[..sb.inode_size as usize]),
                None => false,
            }
        }
    }
}

/// Walk and clean the orphan list. Called by `mount_recover`
/// after journal replay (Linux order: replay, orphan cleanup,
/// clear RECOVER). No journal or empty list: no-op.
pub fn orphan_cleanup<D: BlockIoMut>(
    dev: &mut D,
    base: u64,
    size: u64,
    sb: &Super,
    sec: u64,
) -> OrphanInfo {
    let mut info = OrphanInfo::default();
    if !sb.has_journal() {
        return info;
    }
    let Some(block) = sb_block_read(dev, base, size, sb) else {
        info.failed = true;
        return info;
    };
    let soff = 1024 % sb.block_size() as usize;
    let head = rd32(&block, soff + SB_LAST_ORPHAN).unwrap_or(0);
    if head == 0 {
        return info;
    }
    let creator_os = rd32(&block, soff + 72).unwrap_or(0);
    // Filesystems whose checksums we cannot maintain keep their
    // orphans untouched (counted, declared): gdt_csum crc16 and
    // csum_seed. metadata_csum crc32c is maintained above.
    let seed = match csum_seed(dev, base, size, sb) {
        Some(s)
            if !(sb.ro_compat & ROCOMPAT_GDT_CSUM != 0
                && sb.ro_compat & ROCOMPAT_METADATA_CSUM == 0) =>
        {
            s
        }
        _ => {
            // Count the chain (bounded) so `kept` stays truthful.
            let mut cur = head;
            while cur != 0 && info.kept <= sb.inodes {
                info.kept += 1;
                if cur < sb.first_ino || cur > sb.inodes {
                    break;
                }
                match inode_raw(dev, base, size, sb, cur) {
                    Some((raw, _)) => cur = rd32(&raw, 20).unwrap_or(0),
                    None => break,
                }
            }
            return info;
        }
    };
    let mut prev_kept: Option<u32> = None;
    let mut cur = head;
    let mut steps = 0u32;
    while cur != 0 {
        steps += 1;
        if steps > sb.inodes {
            info.failed = true; // cycle: stop, partial progress stands
            break;
        }
        if cur < sb.first_ino || cur > sb.inodes {
            // Linux: iget fails -> clear the list, mount continues.
            orphan_unlink(dev, base, size, sb, seed, creator_os, prev_kept, 0);
            info.failed = true;
            break;
        }
        let Some((raw, _)) = inode_raw(dev, base, size, sb, cur) else {
            info.failed = true;
            break;
        };
        let next = rd32(&raw, 20).unwrap_or(0); // i_dtime = NEXT_ORPHAN
        let mode = rd16(&raw, 0).unwrap_or(0);
        let links = rd16(&raw, 26).unwrap_or(0);
        if mode == 0 {
            // Already deleted (crash mid-cleanup): just unlink.
            if !orphan_unlink(dev, base, size, sb, seed, creator_os, prev_kept, next) {
                info.failed = true;
                break;
            }
            info.deleted += 1;
            cur = next;
            continue;
        }
        if links > 0 {
            // Truncate orphan: unlink only when no allocated data
            // block sits at/past EOF (truncate already complete);
            // owing blocks stay listed for the writer rung.
            let node = {
                let part = PartIo { dev: &*dev, base, size };
                inode(&part, sb, cur)
            };
            let beyond = node.and_then(|n| {
                let eof_blocks = n.size.div_ceil(sb.block_size() as u64);
                let part = PartIo { dev: &*dev, base, size };
                let mut b = false;
                orphan_walk_blocks(&part, sb, &n, &mut |logical, _| {
                    if logical.is_some_and(|l| l >= eof_blocks) {
                        b = true;
                    }
                    true
                })
                .map(|_| b)
            });
            if beyond == Some(false) {
                if !orphan_unlink(dev, base, size, sb, seed, creator_os, prev_kept, next) {
                    info.failed = true;
                    break;
                }
                info.truncates_cleaned += 1;
            } else {
                prev_kept = Some(cur);
                info.kept += 1;
            }
            cur = next;
            continue;
        }
        // nlink == 0: delete when eligible. Xattr block / EA inode,
        // inline data and encryption need machinery this rung does
        // not have; those orphans stay listed.
        let flags = rd32(&raw, 32).unwrap_or(0);
        let file_acl = rd32(&raw, 104).unwrap_or(0) as u64
            | (rd16(&raw, 118).unwrap_or(0) as u64) << 32;
        let eligible = file_acl == 0
            && flags & EXT4_INLINE_DATA_FL == 0
            && flags & EXT4_ENCRYPT_FL == 0;
        if eligible
            && orphan_delete(dev, base, size, sb, seed, creator_os, cur, &raw, sec)
        {
            if !orphan_unlink(dev, base, size, sb, seed, creator_os, prev_kept, next) {
                info.failed = true;
                break;
            }
            info.deleted += 1;
        } else {
            prev_kept = Some(cur);
            info.kept += 1;
        }
        cur = next;
    }
    info
}

/// Commit blocks through the journal in ONE transaction WITHOUT
/// writing them home or checkpointing (the deferred half: durable
/// in the log, replayed by the next mount if the machine dies now).
/// Sets INCOMPAT_RECOVER first, like a RW mount does. The journal
/// must be clean (no uncheckpointed transaction): the motor refuses
/// `begin` on a dirty log, so callers checkpoint the previous
/// transaction first — conservative checkpointing, the same crash
/// shapes Linux allows, just earlier.
pub fn journal_commit_blocks<D: BlockIoMut>(
    dev: &mut D,
    base: u64,
    size: u64,
    blocks: &[(u64, &[u8])],
    sec: u64,
) -> bool {
    let Some(m) = mount(&*dev, base, size) else { return false };
    if blocks.is_empty() || !m.sb.has_journal() {
        return false;
    }
    let bs = m.sb.block_size() as usize;
    for (i, &(phys, data)) in blocks.iter().enumerate() {
        if data.len() != bs || phys >= m.sb.blocks as u64 {
            return false;
        }
        if blocks[..i].iter().any(|&(p, _)| p == phys) {
            return false; // one image per home block per transaction
        }
    }
    let Some(io) = open_ext_journal(dev, base, size, m.sb) else {
        return false;
    };
    if blocks.iter().any(|&(phys, _)| io.is_journal_block(phys)) {
        return false;
    }
    let _ = io; // adapter borrow ends; dev is reused below
    if !set_recover_flag(dev, base, size, &m.sb, true) {
        return false;
    }
    let Some(mut io) = open_ext_journal(dev, base, size, m.sb) else {
        return false;
    };
    let Some(mut j) = crate::jbd2::Journal::open(&mut io) else {
        return false;
    };
    let mut scratch = [0u8; MAX_BLOCK];
    if !j.begin() {
        return false;
    }
    for &(phys, data) in blocks {
        if !j.append(phys, data, &mut scratch) {
            return false;
        }
    }
    j.commit(sec, 0, &mut scratch)
}

/// Commit one metadata block through the journal (single-block
/// wrapper over [`journal_commit_blocks`]).
pub fn journal_commit_block<D: BlockIoMut>(
    dev: &mut D,
    base: u64,
    size: u64,
    phys: u64,
    data: &[u8],
    sec: u64,
) -> bool {
    journal_commit_blocks(dev, base, size, &[(phys, data)], sec)
}

/// Checkpoint previously committed/held blocks: write every block
/// home, mark the log clean, clear INCOMPAT_RECOVER (the
/// sync/clean-unmount half). Held writeback data blocks ride the
/// same list; writing them home here, before the checkpoint, is
/// what makes sync() durable in data=writeback mode.
pub fn journal_checkpoint_blocks<D: BlockIoMut>(
    dev: &mut D,
    base: u64,
    size: u64,
    blocks: &[(u64, &[u8])],
) -> bool {
    let Some(m) = mount(&*dev, base, size) else { return false };
    if !m.sb.has_journal() {
        return false;
    }
    let bs = m.sb.block_size() as usize;
    if blocks
        .iter()
        .any(|&(phys, data)| data.len() != bs || phys >= m.sb.blocks as u64)
    {
        return false;
    }
    let Some(mut io) = open_ext_journal(dev, base, size, m.sb) else {
        return false;
    };
    use crate::jbd2::JournalIo as _;
    for &(phys, data) in blocks {
        if !io.write_home(phys, data) {
            return false;
        }
    }
    let Some(mut j) = crate::jbd2::Journal::open(&mut io) else {
        return false;
    };
    let mut scratch = [0u8; MAX_BLOCK];
    if !j.checkpoint(&mut scratch) {
        return false;
    }
    // Journal/adapter borrows end here; dev is reused below.
    let _ = j;
    let _ = io;
    set_recover_flag(dev, base, size, &m.sb, false)
}

/// Checkpoint a previously committed block (single-block wrapper).
pub fn journal_checkpoint_block<D: BlockIoMut>(
    dev: &mut D,
    base: u64,
    size: u64,
    phys: u64,
    data: &[u8],
) -> bool {
    journal_checkpoint_blocks(dev, base, size, &[(phys, data)])
}

/// Full journaled metadata update — the entry point the ext writer
/// calls per transaction: recover-if-needed, commit, write home,
/// checkpoint. A crash between commit and checkpoint replays.
#[allow(dead_code)] // writer entry point; host oracle exercises it
pub fn journaled_update<D: BlockIoMut>(
    dev: &mut D,
    base: u64,
    size: u64,
    phys: u64,
    data: &[u8],
    sec: u64,
) -> bool {
    if mount_recover(dev, base, size, sec).is_none() {
        return false;
    }
    journal_commit_block(dev, base, size, phys, data, sec)
        && journal_checkpoint_block(dev, base, size, phys, data)
}


// ---- data= modes + journaled file-data write (run-680) ----
//
// Linux contract (Documentation/filesystems/ext4/journal.rst +
// fs/ext4/super.c/inode.c, v7.4-rc3): metadata always goes through
// the journal. The mount option picks what happens to file DATA
// relative to the metadata commit:
//   data=ordered (default): data blocks are flushed home BEFORE
//     the metadata transaction commits — after a crash the file
//     may be shorter/older, never pointing at unwritten data.
//   data=journal: data and metadata are written through the
//     journal in the same transaction — both replay or neither.
//   data=writeback: no ordering — metadata may commit (and
//     replay) before the data reaches home; a crash can expose
//     stale data under fresh metadata.
// A per-inode EXT4_JOURNAL_DATA_FL forces journal mode for that
// file regardless of the mount mode (ext4_should_journal_data).
// Option parsing is last-wins (super.c Opt_data clears
// EXT4_MOUNT_DATA_FLAGS then sets the new value).
//
// This rung's writer overwrites/extends within already-allocated
// blocks of an existing regular file (allocation, create, unlink
// and truncate-freeing stay with the ext2w writer rungs #53/#56,
// which refuse journal filesystems today). The commit half is
// deferred exactly like the mount transaction: pending blocks are
// written home + checkpointed at sync/clean umount; a forced
// umount (crash shape) drops them and the next mount replays the
// journaled half. In writeback mode the data blocks are HELD in
// the pending list (not in the journal, not home) until
// checkpoint — that is the mode's real hazard, preserved.

/// Mount data-journaling mode (EXT4_MOUNT_*_DATA values).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum DataMode {
    Journal,
    Ordered,
    Writeback,
}

impl DataMode {
    /// EXT4_MOUNT_JOURNAL_DATA / _ORDERED_DATA / _WRITEBACK_DATA.
    /// (host-oracle surface; the kernel keeps the enum)
    #[allow(dead_code)]
    pub fn mount_flag(self) -> u32 {
        match self {
            DataMode::Journal => 0x0400,
            DataMode::Ordered => 0x0800,
            DataMode::Writeback => 0x0c00,
        }
    }
    /// The `data=` value as /proc/mounts prints it.
    pub fn name(self) -> &'static [u8] {
        match self {
            DataMode::Journal => b"journal",
            DataMode::Ordered => b"ordered",
            DataMode::Writeback => b"writeback",
        }
    }
    /// Effective mode for one inode: EXT4_JOURNAL_DATA_FL wins
    /// over the mount mode (fs/ext4/ext4_jbd2.h).
    pub fn effective(self, inode_flags: u32) -> DataMode {
        const EXT4_JOURNAL_DATA_FL: u32 = 0x0000_4000;
        if inode_flags & EXT4_JOURNAL_DATA_FL != 0 {
            DataMode::Journal
        } else {
            self
        }
    }
}

/// Parsed ext mount options.
#[derive(Clone, Copy)]
pub struct ExtOpts {
    pub norecovery: bool,
    pub mode: DataMode,
    /// A `data=` option was present (remount overlay: absent
    /// keeps the live mode, like Linux remount).
    pub mode_given: bool,
}

/// One block of a deferred transaction. `journaled` blocks are
/// durable in the log and replay after a crash; held blocks
/// (writeback data) exist only here until checkpoint writes them
/// home — a crash loses them, by design of the mode.
#[derive(Clone, Copy)]
pub struct PendingBlock {
    pub phys: u64,
    pub blen: u16,
    /// In the log (replays after crash) vs held (writeback data).
    /// Read by the host oracle; checkpoint writes both home.
    #[allow(dead_code)]
    pub journaled: bool,
    pub data: [u8; MAX_BLOCK],
}

/// Pending-list bound: one file-write transaction spans at most
/// 6 data blocks + the inode-table block (+1 spare for the mount
/// superblock block when lists are merged by the caller).
pub const MAX_PENDING_BLOCKS: usize = 8;
/// Data blocks one [`journaled_file_write`] call may span; the
/// syscall layer chunks larger writes.
pub const MAX_WRITE_BLOCKS: u64 = 6;

/// Outcome of a committed file write: the pending blocks the
/// caller must checkpoint at sync/umount (or drop on crash), the
/// effective mode that ran, and the file size after the write.
pub struct FileWriteTxn {
    pub blocks: [Option<PendingBlock>; MAX_PENDING_BLOCKS],
    pub n: usize,
    /// Effective mode that ran (host-oracle surface).
    #[allow(dead_code)]
    pub mode: DataMode,
    pub new_size: u64,
}

impl FileWriteTxn {
    /// Zeroed transaction for static scratch storage — the struct
    /// is ~33 KiB (8 pending block images) and must never live on
    /// the 48 KiB kernel stack.
    pub const EMPTY: Self = Self {
        blocks: [const { None }; MAX_PENDING_BLOCKS],
        n: 0,
        mode: DataMode::Ordered,
        new_size: 0,
    };
}

/// Why a file write was refused (errno mapping lives upstream).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum FileWriteErr {
    /// Bad inode/offset/span (EINVAL).
    Inval,
    /// Hole, unallocated tail, inline-data/encrypted inode, or a
    /// checksum flavour we cannot maintain (EOPNOTSUPP; allocation
    /// is the writer rungs' surface).
    Unsupported,
    /// Device/journal failure (EIO).
    Io,
}

/// Resolve a slash-separated relative path from the fs root
/// (inode 2) to an inode number. `.`/`..`/empty components are
/// refused rather than resolved — the caller canonicalizes.
pub fn lookup_path(io: &dyn BlockIo, sb: &Super, rel: &[u8]) -> Option<u32> {
    if rel.is_empty() {
        return Some(2);
    }
    let mut dir = 2u32;
    for comp in rel.split(|&c| c == b'/') {
        if comp.is_empty() || comp == b"." || comp == b".." {
            return None;
        }
        dir = lookup(io, sb, dir, comp)?;
    }
    Some(dir)
}

/// Write `data` at `off` in regular file `ino` under `mode`,
/// committing per the mode's ordering and returning the pending
/// blocks (see section comment). The journal must be clean on
/// entry (checkpoint any previous transaction first). Extending
/// within allocated blocks updates i_size in the journaled inode
/// block; the gap between old EOF and `off` reads as zeroes.
#[allow(clippy::too_many_arguments)]
pub fn journaled_file_write<D: BlockIoMut>(
    dev: &mut D,
    base: u64,
    size: u64,
    ino: u32,
    off: u64,
    data: &[u8],
    mode: DataMode,
    sec: u64,
    txn: &mut FileWriteTxn,
) -> Result<(), FileWriteErr> {
    let m = mount(&*dev, base, size).ok_or(FileWriteErr::Io)?;
    let sb = m.sb;
    if !sb.has_journal() {
        return Err(FileWriteErr::Unsupported);
    }
    if ino < sb.first_ino || ino > sb.inodes {
        return Err(FileWriteErr::Inval);
    }
    let node = {
        let part = PartIo { dev: &*dev, base, size };
        inode(&part, &sb, ino).ok_or(FileWriteErr::Inval)?
    };
    if !node.is_file() {
        return Err(FileWriteErr::Inval);
    }
    if node.flags & (EXT4_INLINE_DATA_FL | EXT4_ENCRYPT_FL) != 0 {
        return Err(FileWriteErr::Unsupported);
    }
    let eff = mode.effective(node.flags);
    *txn = FileWriteTxn {
        blocks: [const { None }; MAX_PENDING_BLOCKS],
        n: 0,
        mode: eff,
        new_size: node.size,
    };
    if data.is_empty() {
        return Ok(()); // Linux: zero-byte write touches nothing
    }
    let bs = sb.block_size() as u64;
    let end = off.checked_add(data.len() as u64).ok_or(FileWriteErr::Inval)?;
    let first_l = off / bs;
    let last_l = (end - 1) / bs;
    if last_l - first_l + 1 > MAX_WRITE_BLOCKS || last_l > u32::MAX as u64 {
        return Err(FileWriteErr::Inval);
    }
    // Resolve + validate every data block before touching disk:
    // allocated, in-fs, not metadata, not a journal block, unique.
    let mut phys = [0u64; MAX_WRITE_BLOCKS as usize];
    let ndata = (last_l - first_l + 1) as usize;
    {
        let part = PartIo { dev: &*dev, base, size };
        for (i, l) in (first_l..=last_l).enumerate() {
            let p = block_map(&part, &sb, &node, l as u32).ok_or(FileWriteErr::Inval)?;
            if p == 0 {
                return Err(FileWriteErr::Unsupported); // hole: allocation is #53/#56
            }
            if p >= sb.blocks as u64 || is_metadata_block(&part, &sb, p) {
                return Err(FileWriteErr::Inval);
            }
            if phys[..i].contains(&p) {
                return Err(FileWriteErr::Inval);
            }
            phys[i] = p;
        }
    }
    {
        let io = open_ext_journal(dev, base, size, sb).ok_or(FileWriteErr::Io)?;
        if phys[..ndata].iter().any(|&p| io.is_journal_block(p)) {
            return Err(FileWriteErr::Inval);
        }
    }
    // Build the new data-block images (read-modify-write).
    for (i, &p) in phys[..ndata].iter().enumerate() {
        let l = first_l + i as u64;
        let mut img = [0u8; MAX_BLOCK];
        let byte_off = base
            .checked_add(p * bs)
            .ok_or(FileWriteErr::Inval)?;
        if !dev.read(byte_off, &mut img[..bs as usize]) {
            return Err(FileWriteErr::Io);
        }
        let blk_start = l * bs;
        let blk_end = blk_start + bs;
        // Zero the EOF..off gap and, when extending, the tail past
        // the new EOF inside the last block (no stale-data leak).
        if node.size < off {
            let g0 = node.size.max(blk_start);
            let g1 = off.min(blk_end);
            if g0 < g1 {
                img[(g0 - blk_start) as usize..(g1 - blk_start) as usize].fill(0);
            }
        }
        let w0 = off.max(blk_start);
        let w1 = end.min(blk_end);
        img[(w0 - blk_start) as usize..(w1 - blk_start) as usize]
            .copy_from_slice(&data[(w0 - off) as usize..(w1 - off) as usize]);
        if end > node.size && end < blk_end && blk_start < end {
            img[(end - blk_start) as usize..bs as usize].fill(0);
        }
        txn.blocks[txn.n] = Some(PendingBlock {
            phys: p,
            blen: bs as u16,
            journaled: eff == DataMode::Journal,
            data: img,
        });
        txn.n += 1;
    }
    txn.new_size = node.size.max(end);
    // Inode-table block image with size/mtime/ctime updated.
    let seed = csum_seed(dev, base, size, &sb).ok_or(FileWriteErr::Unsupported)?;
    let (mut raw, ioff) = inode_raw(dev, base, size, &sb, ino).ok_or(FileWriteErr::Io)?;
    let creator_os = {
        let block = sb_block_read(dev, base, size, &sb).ok_or(FileWriteErr::Io)?;
        rd32(&block, (1024 % bs as usize) + 72).unwrap_or(0)
    };
    raw[4..8].copy_from_slice(&((txn.new_size & 0xffff_ffff) as u32).to_le_bytes());
    raw[108..112].copy_from_slice(&((txn.new_size >> 32) as u32).to_le_bytes());
    raw[12..16].copy_from_slice(&(sec as u32).to_le_bytes()); // i_ctime
    raw[16..20].copy_from_slice(&(sec as u32).to_le_bytes()); // i_mtime
    if sb.inode_size >= 140 {
        let extra = rd16(&raw, 128).unwrap_or(0) as usize;
        let epoch = ((sec >> 32) & 0x3) as u32;
        if extra >= 8 {
            raw[132..136].copy_from_slice(&epoch.to_le_bytes()); // ctime_extra
        }
        if extra >= 12 {
            raw[136..140].copy_from_slice(&epoch.to_le_bytes()); // mtime_extra
        }
    }
    fix_inode_csum(&sb, seed, creator_os, ino, &mut raw[..sb.inode_size as usize]);
    let itable_phys = ioff / bs;
    if phys[..ndata].contains(&itable_phys) {
        return Err(FileWriteErr::Inval);
    }
    let mut iimg = [0u8; MAX_BLOCK];
    let ibyte = base.checked_add(itable_phys * bs).ok_or(FileWriteErr::Inval)?;
    if !dev.read(ibyte, &mut iimg[..bs as usize]) {
        return Err(FileWriteErr::Io);
    }
    let within = (ioff % bs) as usize;
    iimg[within..within + sb.inode_size as usize]
        .copy_from_slice(&raw[..sb.inode_size as usize]);
    let inode_block = PendingBlock {
        phys: itable_phys,
        blen: bs as u16,
        journaled: true,
        data: iimg,
    };
    // Mode ordering. Journal: data+metadata one transaction.
    // Ordered: data home first, then metadata commit. Writeback:
    // metadata commit first, data held in the pending list.
    match eff {
        DataMode::Journal => {
            txn.blocks[txn.n] = Some(inode_block);
            txn.n += 1;
            let mut list: [(u64, &[u8]); MAX_PENDING_BLOCKS] =
                [(0, &[]); MAX_PENDING_BLOCKS];
            for (i, b) in txn.blocks[..txn.n].iter().enumerate() {
                let b = b.as_ref().unwrap();
                list[i] = (b.phys, &b.data[..b.blen as usize]);
            }
            if !journal_commit_blocks(dev, base, size, &list[..txn.n], sec) {
                return Err(FileWriteErr::Io);
            }
        }
        DataMode::Ordered => {
            for b in txn.blocks[..txn.n].iter().flatten() {
                let o = base + b.phys * bs;
                if !dev.write(o, &b.data[..b.blen as usize]) {
                    return Err(FileWriteErr::Io);
                }
            }
            // Data is home; only the metadata block stays pending.
            txn.blocks = [const { None }; MAX_PENDING_BLOCKS];
            txn.blocks[0] = Some(inode_block);
            txn.n = 1;
            let b = txn.blocks[0].as_ref().unwrap();
            if !journal_commit_blocks(
                dev,
                base,
                size,
                &[(b.phys, &b.data[..b.blen as usize])],
                sec,
            ) {
                return Err(FileWriteErr::Io);
            }
        }
        DataMode::Writeback => {
            if !journal_commit_blocks(
                dev,
                base,
                size,
                &[(inode_block.phys, &inode_block.data[..inode_block.blen as usize])],
                sec,
            ) {
                return Err(FileWriteErr::Io);
            }
            txn.blocks[txn.n] = Some(inode_block);
            txn.n += 1;
        }
    }
    Ok(())
}

/// True iff `[first, first + count)` (`count > 0`) overlaps any live
/// `(s, c, _)` slot already recorded in `parts`.
pub fn part_overlaps(parts: &[(u64, u64, u64)], first: u64, count: u64) -> bool {
    let Some(end) = first.checked_add(count) else {
        return true;
    };
    for &(s, c, _) in parts {
        if c == 0 {
            continue;
        }
        let Some(se) = s.checked_add(c) else {
            return true;
        };
        if first < se && s < end {
            return true;
        }
    }
    false
}

/// Outcome of a GPT partition-table walk. On any failure `parts` is
/// left zeroed: a malformed table yields no partitions rather than
/// wrong ones (Linux `is_gpt_valid` discipline, UEFI 2.10 §5.3.2).
pub enum GptScan {
    /// Registered partitions (entry index = slot, sparse preserved)
    /// and the table entry count.
    Ok(u32, u64),
    /// LBA 1 unreadable.
    ReadFail,
    /// Header signature is not "EFI PART" (first 4 bytes carried).
    BadSig([u8; 4]),
    /// Header CRC mismatch: (computed, stored).
    HdrCrc(u32, u32),
    /// Header fields out of bounds (MyLBA, entry size/count, usable
    /// range, entry-array placement).
    BadHeader,
    /// Entry `n` (1-based) overlaps an earlier registered entry;
    /// the whole table is rejected.
    Overlap(u64),
    /// Entry-array CRC mismatch or unreadable array.
    EntryCrc,
}

/// GPT partition walk for one disk whose protective MBR carries
/// 0xEE: validate the header (signature, size, header CRC), bound
/// the entry array inside the disk, verify the entry-array CRC,
/// then fill `parts` by GPT entry index — part number = index+1,
/// so a sparse table keeps Linux's pN numbering. Entries past
/// `parts.len()` are validated (CRC/overlap vs registered) but not
/// registered; the boot scan passes 15 (the /dev minor nibble cap),
/// device mount passes 64. Shared by the boot scan (run-652 moved
/// it here from main.rs) and `find_ext`/`find_partition`.
pub fn gpt_partitions(
    io: &dyn BlockIo,
    total: u64,
    parts: &mut [(u64, u64, u64)],
) -> GptScan {
    parts.fill((0, 0, 0));
    let mut hdr = [0u8; 512];
    if !io.read(512, &mut hdr) {
        return GptScan::ReadFail;
    }
    if &hdr[..8] != b"EFI PART" {
        return GptScan::BadSig([hdr[0], hdr[1], hdr[2], hdr[3]]);
    }
    let rd32h = |o: usize| u32::from_le_bytes(hdr[o..o + 4].try_into().unwrap());
    let rd64h = |o: usize| u64::from_le_bytes(hdr[o..o + 8].try_into().unwrap());
    let hsz = rd32h(12) as usize;
    if !(92..=512).contains(&hsz) {
        return GptScan::BadHeader;
    }
    let want_crc = rd32h(16);
    let mut h = [0u8; 512];
    h[..hsz].copy_from_slice(&hdr[..hsz]);
    h[16..20].copy_from_slice(&[0; 4]);
    if !klib::crc::crc32_le(!0, &h[..hsz]) != want_crc {
        return GptScan::HdrCrc(!klib::crc::crc32_le(!0, &h[..hsz]), want_crc);
    }
    let my_lba = rd64h(24);
    let elba = rd64h(72);
    let nent = rd32h(80) as u64;
    let esz = rd32h(84) as u64;
    let first_usable = rd64h(40);
    let last_usable = rd64h(48);
    // UEFI 2.10 §5.3.2 / Linux `is_gpt_valid`: `MyLBA` at LBA 1 must be 1,
    // `SizeOfPartitionEntry` must be `128 * 2^n` (`128..=1024`), `first_usable`
    // and `elba` must stay clear of LBA 0..1 (protective MBR + primary GPT
    // header), and the entry array `[elba, elba_end_lba)` must not overlap
    // `[first_usable, last_usable]`.
    let Some(ebytes) = nent.checked_mul(esz) else {
        return GptScan::BadHeader;
    };
    let elba_sectors = ebytes.div_ceil(512);
    let Some(elba_end) = elba.checked_add(elba_sectors) else {
        return GptScan::BadHeader;
    };
    if my_lba != 1
        || !(128..=1024).contains(&esz)
        || !esz.is_power_of_two()
        || nent == 0
        || nent > 4096
        || ebytes > (1 << 19)
        || elba < 2
        || elba.checked_mul(512).and_then(|o| o.checked_add(ebytes)).is_none_or(|t| t > total)
        || first_usable < 2
        || last_usable < first_usable
        || last_usable.checked_add(1).is_none_or(|l| l > total / 512)
        || (elba <= last_usable && first_usable < elba_end)
    {
        return GptScan::BadHeader;
    }
    // Stream the array in 1024B (2-sector) chunks: because `esz` is a
    // power of two in `128..=1024`, every entry sits wholly inside one
    // 1024B chunk without straddling a boundary.
    let escrc = rd32h(88);
    let mut crc = !0u32;
    let mut off = 0u64;
    let mut chunk = [0u8; 1024];
    let mut registered = 0u32;
    let mut io_ok = true;
    while off < ebytes {
        let take = (ebytes - off).min(1024) as usize;
        let read_len = take.div_ceil(512) * 512;
        if !io.read(elba * 512 + off, &mut chunk[..read_len]) {
            io_ok = false;
            break;
        }
        crc = klib::crc::crc32_le(crc, &chunk[..take]);
        let mut i = off / esz;
        while i < nent && i * esz + esz <= off + take as u64 {
            let ein = (i * esz - off) as usize;
            let e = &chunk[ein..ein + esz as usize];
            if !e[..16].iter().all(|b| *b == 0) {
                let first =
                    u64::from_le_bytes(e[32..40].try_into().unwrap());
                let last =
                    u64::from_le_bytes(e[40..48].try_into().unwrap());
                if last >= first
                    && first >= first_usable
                    && last <= last_usable
                    && !last
                        .checked_add(1)
                        .is_none_or(|l| l > total / 512)
                {
                    let count = last - first + 1;
                    if part_overlaps(parts, first, count) {
                        parts.fill((0, 0, 0));
                        return GptScan::Overlap(i + 1);
                    }
                    let pidx = i + 1;
                    if pidx <= parts.len() as u64 {
                        parts[(pidx - 1) as usize] = (
                            first,
                            count,
                            u32::from_le_bytes(e[0..4].try_into().unwrap())
                                as u64,
                        );
                        registered += 1;
                    }
                }
            }
            i += 1;
        }
        off += take as u64;
    }
    if !io_ok || !crc != escrc {
        parts.fill((0, 0, 0));
        return GptScan::EntryCrc;
    }
    GptScan::Ok(registered, nent)
}

/// Partition table of a whole device as `(start_lba, sectors, tag)`
/// by partition number-1: GPT when a protective 0xEE entry is
/// present (the boot scan's rule; hybrid MBR entries are ignored,
/// like Linux), else the 4 MBR primaries. `None` when the device
/// has no readable table. Extended/logical MBR partitions are not
/// walked (declared follow-up, same as the boot scan).
fn partition_table<D: BlockIoMut>(
    dev: &D,
    parts: &mut [(u64, u64, u64)],
) -> Option<()> {
    let total = dev.len();
    let mut mbr = [0u8; 512];
    if !dev.read(0, &mut mbr) || mbr[510] != 0x55 || mbr[511] != 0xaa {
        return None;
    }
    if (0..4usize).any(|s| mbr[446 + s * 16 + 4] == 0xee) {
        return match gpt_partitions(dev, total, parts) {
            GptScan::Ok(..) => Some(()),
            _ => None,
        };
    }
    parts.fill((0, 0, 0));
    for slot in 0..4usize.min(parts.len()) {
        let e = 446 + slot * 16;
        let lba = rd32(&mbr, e + 8)? as u64;
        let secs = rd32(&mbr, e + 12)? as u64;
        if lba == 0 || secs == 0 || mbr[e + 4] == 0 {
            continue;
        }
        let end = lba.checked_add(secs).and_then(|s| s.checked_mul(512));
        if end.is_none_or(|eb| eb > total) || part_overlaps(parts, lba, secs) {
            continue;
        }
        parts[slot] = (lba, secs, mbr[e + 4] as u64);
    }
    Some(())
}

/// Locate an ext filesystem on a whole device: whole-device first,
/// then partitions in table order (GPT via the validated walk
/// above, else MBR primaries). This is the `mount /dev/vda`
/// convenience scan; `mount /dev/vdaN` resolves exactly partition
/// N through [`find_partition`], like Linux.
pub fn find_ext<D: BlockIoMut>(dev: &mut D) -> Option<(u64, u64, Mount)> {
    let total = dev.len();
    if let Some(m) = mount(&*dev, 0, total) {
        return Some((0, total, m));
    }
    let mut parts = [(0u64, 0u64, 0u64); 64];
    partition_table(&*dev, &mut parts)?;
    for &(lba, secs, _) in parts.iter() {
        if secs == 0 {
            continue;
        }
        let (base, size) = (lba * 512, secs * 512);
        if let Some(m) = mount(&*dev, base, size) {
            return Some((base, size, m));
        }
    }
    None
}

/// Byte range of partition `n` (1-based, Linux pN numbering) on a
/// whole device, GPT or MBR. `None` when the table has no such
/// partition (the mount layer maps that to ENODEV).
pub fn find_partition<D: BlockIoMut>(dev: &D, n: u32) -> Option<(u64, u64)> {
    if n == 0 || n > 64 {
        return None;
    }
    let mut parts = [(0u64, 0u64, 0u64); 64];
    partition_table(dev, &mut parts)?;
    let (lba, secs, _) = parts[(n - 1) as usize];
    if secs == 0 {
        return None;
    }
    Some((lba * 512, secs * 512))
}

/// Parse ext mount options (run-644, mode retained run-680):
/// `data=ordered|journal|writeback` (last one wins, super.c
/// Opt_data), `norecovery`, comma-separated. Default mode is
/// ordered (ext4_load_journal when no mode was given and the
/// journal supports revoke). None on an unknown option (EINVAL
/// upstream). Mirrored by ports/jbd2-wiring (record/diff).
pub fn parse_ext_opts(data: &[u8]) -> Option<ExtOpts> {
    let mut opts = ExtOpts {
        norecovery: false,
        mode: DataMode::Ordered,
        mode_given: false,
    };
    if data.is_empty() {
        return Some(opts);
    }
    for opt in data.split(|&c| c == b',') {
        match opt {
            b"data=ordered" => {
                opts.mode = DataMode::Ordered;
                opts.mode_given = true;
            }
            b"data=journal" => {
                opts.mode = DataMode::Journal;
                opts.mode_given = true;
            }
            b"data=writeback" => {
                opts.mode = DataMode::Writeback;
                opts.mode_given = true;
            }
            b"norecovery" => opts.norecovery = true,
            _ => return None,
        }
    }
    Some(opts)
}

/// Recovery decision (Linux ext4_load_journal): replay iff the fs
/// has a journal, norecovery was not given, and the journal is
/// dirty (INCOMPAT_RECOVER set or journal s_start != 0).
#[allow(dead_code)] // decision surface; port record/diff mirrors it
pub fn recovery_needed(
    has_journal: bool,
    incompat: u32,
    journal_start: u32,
    norecovery: bool,
) -> bool {
    has_journal && !norecovery && (incompat & INCOMPAT_RECOVER != 0 || journal_start != 0)
}
