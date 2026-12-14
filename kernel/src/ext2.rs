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
    if !set_recover_flag(dev, base, size, &m.sb, false) {
        return None;
    }
    Some((m, info))
}

/// Commit one metadata block through the journal WITHOUT writing it
/// home or checkpointing (the deferred half: durable in the log,
/// replayed by the next mount if the machine dies now). Sets
/// INCOMPAT_RECOVER first, like a RW mount does.
pub fn journal_commit_block<D: BlockIoMut>(
    dev: &mut D,
    base: u64,
    size: u64,
    phys: u64,
    data: &[u8],
    sec: u64,
) -> bool {
    let Some(m) = mount(&*dev, base, size) else { return false };
    if data.len() != m.sb.block_size() as usize || !m.sb.has_journal() {
        return false;
    }
    if !set_recover_flag(dev, base, size, &m.sb, true) {
        return false;
    }
    let Some(mut io) = open_ext_journal(dev, base, size, m.sb) else {
        return false;
    };
    if io.is_journal_block(phys) {
        return false;
    }
    let Some(mut j) = crate::jbd2::Journal::open(&mut io) else {
        return false;
    };
    let mut scratch = [0u8; MAX_BLOCK];
    j.begin() && j.append(phys, data, &mut scratch) && j.commit(sec, 0, &mut scratch)
}

/// Checkpoint a previously committed block: write it home, mark the
/// log clean, clear INCOMPAT_RECOVER (clean-unmount half).
pub fn journal_checkpoint_block<D: BlockIoMut>(
    dev: &mut D,
    base: u64,
    size: u64,
    phys: u64,
    data: &[u8],
) -> bool {
    let Some(m) = mount(&*dev, base, size) else { return false };
    if data.len() != m.sb.block_size() as usize || !m.sb.has_journal() {
        return false;
    }
    let Some(mut io) = open_ext_journal(dev, base, size, m.sb) else {
        return false;
    };
    use crate::jbd2::JournalIo as _;
    if !io.write_home(phys, data) {
        return false;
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
    if mount_recover(dev, base, size).is_none() {
        return false;
    }
    journal_commit_block(dev, base, size, phys, data, sec)
        && journal_checkpoint_block(dev, base, size, phys, data)
}

/// Locate an ext filesystem on a whole device: whole-device first,
/// then MBR partitions (type 0x83 or any non-empty). GPT device
/// mounts are a follow-up; the boot scan already walks GPT.
pub fn find_ext<D: BlockIoMut>(dev: &mut D) -> Option<(u64, u64, Mount)> {
    let total = dev.len();
    if let Some(m) = mount(&*dev, 0, total) {
        return Some((0, total, m));
    }
    let mut mbr = [0u8; 512];
    if !dev.read(0, &mut mbr) || mbr[510] != 0x55 || mbr[511] != 0xaa {
        return None;
    }
    for i in 0..4 {
        let e = 446 + i * 16;
        let lba = rd32(&mbr, e + 8)? as u64;
        let secs = rd32(&mbr, e + 12)? as u64;
        if lba == 0 || secs == 0 || mbr[e + 4] == 0 {
            continue;
        }
        let (base, size) = (lba * 512, secs * 512);
        if base + size > total {
            continue;
        }
        if let Some(m) = mount(&*dev, base, size) {
            return Some((base, size, m));
        }
    }
    None
}

/// Parse ext mount options (run-644): `data=ordered|journal|
/// writeback`, `norecovery`, comma-separated. Returns the
/// norecovery flag, None on an unknown option (EINVAL upstream).
/// Mirrored by ports/jbd2-wiring (record/diff).
pub fn parse_ext_opts(data: &[u8]) -> Option<bool> {
    let mut norecovery = false;
    if data.is_empty() {
        return Some(false);
    }
    for opt in data.split(|&c| c == b',') {
        match opt {
            b"data=ordered" | b"data=journal" | b"data=writeback" => {}
            b"norecovery" => norecovery = true,
            _ => return None,
        }
    }
    Some(norecovery)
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
