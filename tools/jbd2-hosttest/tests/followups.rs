//! run-652 follow-ups: GPT-partition mount + orphan-list recovery.
//! Real mke2fs images (kernel/src/ext{3,4}_test.img); the orphan
//! pre-state is crafted the way a crash leaves it: debugfs removes
//! the directory entry, links_count drops to 0, s_last_orphan heads
//! the list, i_dtime chains it. e2fsck -fn is the independent
//! judge of the post-cleanup filesystem.
use jbd2_hosttest::ext2::*;
use std::process::Command;
use std::sync::atomic::{AtomicU32, Ordering};

/// Unique temp suffix: parallel tests in one process share the pid,
/// so pid+name alone races (one test unlinks another's image).
static TEMP_SEQ: AtomicU32 = AtomicU32::new(0);
fn temp_seq() -> u32 {
    TEMP_SEQ.fetch_add(1, Ordering::Relaxed)
}

fn img(name: &str) -> Vec<u8> {
    std::fs::read(format!("{}/../../kernel/src/{name}", env!("CARGO_MANIFEST_DIR"))).unwrap()
}

fn sb_of(data: &[u8]) -> Super {
    parse_super(&MemIo { data }).unwrap()
}

/// Byte offset of inode `ino` in the image.
fn inode_off(data: &[u8], sb: &Super, ino: u32) -> usize {
    let io = MemIo { data };
    let g = (ino - 1) / sb.inodes_per_group;
    let idx = (ino - 1) % sb.inodes_per_group;
    let grp = group(&io, sb, g).unwrap();
    (grp.inode_table * sb.block_size() as u64 + idx as u64 * sb.inode_size as u64) as usize
}

fn rd32(d: &[u8], o: usize) -> u32 {
    u32::from_le_bytes(d[o..o + 4].try_into().unwrap())
}
fn wr32(d: &mut [u8], o: usize, v: u32) {
    d[o..o + 4].copy_from_slice(&v.to_le_bytes());
}
fn wr16(d: &mut [u8], o: usize, v: u16) {
    d[o..o + 2].copy_from_slice(&v.to_le_bytes());
}

/// s_last_orphan (@1024+232) with superblock checksum fixed.
fn set_last_orphan(data: &mut [u8], sb: &Super, ino: u32) {
    let bs = sb.block_size() as usize;
    let nr = super_block_nr(sb) as usize;
    let block = &mut data[nr * bs..(nr + 1) * bs];
    let off = (1024 % bs) + 232;
    block[off..off + 4].copy_from_slice(&ino.to_le_bytes());
    fix_super_csum(sb, block);
}
fn last_orphan(data: &[u8], _sb: &Super) -> u32 {
    rd32(data, 1024 + 232)
}
fn free_counts(data: &[u8]) -> (u32, u32) {
    (rd32(data, 1024 + 12), rd32(data, 1024 + 16))
}

/// Remove a root directory entry with debugfs (keeps dir checksums
/// valid, unlike a raw edit), on a temp copy; returns image bytes.
fn debugfs_unlink(mut data: Vec<u8>, name: &str) -> Vec<u8> {
    let path = std::env::temp_dir().join(format!("jbd2-orphan-{}-{}-{name}.img", std::process::id(), temp_seq()));
    std::fs::write(&path, &data).unwrap();
    let out = Command::new("/usr/sbin/debugfs")
        .args(["-w", "-R", &format!("unlink /{name}"), path.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(out.status.success(), "debugfs unlink {name}: {}", String::from_utf8_lossy(&out.stderr));
    data = std::fs::read(&path).unwrap();
    let _ = std::fs::remove_file(&path);
    data
}

fn e2fsck_clean(data: &[u8], what: &str) {
    let path = std::env::temp_dir().join(format!("jbd2-fsck-{}-{}-{what}.img", std::process::id(), temp_seq()));
    std::fs::write(&path, data).unwrap();
    let out = Command::new("/usr/sbin/e2fsck")
        .args(["-fn", path.to_str().unwrap()])
        .output()
        .unwrap();
    let _ = std::fs::remove_file(&path);
    assert_eq!(
        out.status.code(),
        Some(0),
        "{what}: e2fsck not clean:\n{}",
        String::from_utf8_lossy(&out.stdout)
    );
}

/// Craft a one-inode orphan list: unlink dir entry, links=0,
/// i_dtime=next, s_last_orphan=ino.
fn craft_orphan(data: Vec<u8>, name: &str, ino: u32, next: u32) -> Vec<u8> {
    let mut data = debugfs_unlink(data, name);
    let sb = sb_of(&data);
    let off = inode_off(&data, &sb, ino);
    wr16(&mut data, off + 26, 0); // i_links_count
    wr32(&mut data, off + 20, next); // i_dtime = NEXT_ORPHAN
    set_last_orphan(&mut data, &sb, ino);
    data
}

#[test]
fn orphan_delete_ext4_extents_and_ext3_blockmap() {
    // ext4: big.bin ino 12, sparse extent tree (32 data + 1 tree
    // block = 33 fs blocks), metadata_csum + 64bit + flex_bg.
    // ext3: hi.txt ino 12, classic block map, no metadata_csum.
    for (file, name, ino, expect_blocks) in [
        ("ext4_test.img", "big.bin", 12u32, 33u32),
        ("ext3_test.img", "hi.txt", 12, 1),
    ] {
        let mut data = craft_orphan(img(file), name, ino, 0);
        let sb = sb_of(&data);
        let (fb0, fi0) = free_counts(&data);
        let size = data.len() as u64;
        let info = {
            let mut io = MemIoMut { data: &mut data };
            let (_, info) = mount_recover(&mut io, 0, size, 1_700_000_000).unwrap();
            info
        };
        assert_eq!(info.orphans_deleted, 1, "{file} deleted");
        assert_eq!(info.orphans_kept, 0, "{file} kept");
        assert_eq!(last_orphan(&data, &sb), 0, "{file} list cleared");
        let off = inode_off(&data, &sb, ino);
        assert_eq!(&data[off..off + 2], &[0, 0], "{file} inode mode zeroed");
        let (fb1, fi1) = free_counts(&data);
        assert_eq!(fb1 - fb0, expect_blocks, "{file} free blocks");
        assert_eq!(fi1 - fi0, 1, "{file} free inodes");
        e2fsck_clean(&data, file);
        // Second mount: nothing left to clean, counts stable.
        let info = {
            let mut io = MemIoMut { data: &mut data };
            mount_recover(&mut io, 0, size, 1_700_000_001).unwrap().1
        };
        assert_eq!(info.orphans_deleted, 0);
        assert_eq!(free_counts(&data), (fb1, fi1));
    }
}

#[test]
fn orphan_chain_two_inodes() {
    // head 12 (big.bin) -> 13 (hi.txt) -> 0, both unlinked.
    let data = debugfs_unlink(img("ext4_test.img"), "big.bin");
    let mut data = debugfs_unlink(data, "hi.txt");
    let sb = sb_of(&data);
    for (ino, next) in [(12u32, 13u32), (13, 0)] {
        let off = inode_off(&data, &sb, ino);
        wr16(&mut data, off + 26, 0);
        wr32(&mut data, off + 20, next);
    }
    set_last_orphan(&mut data, &sb, 12);
    let (fb0, fi0) = free_counts(&data);
    let size = data.len() as u64;
    let info = {
        let mut io = MemIoMut { data: &mut data };
        mount_recover(&mut io, 0, size, 1_700_000_000).unwrap().1
    };
    assert_eq!(info.orphans_deleted, 2);
    assert_eq!(info.orphans_kept, 0);
    assert_eq!(last_orphan(&data, &sb), 0);
    let (fb1, fi1) = free_counts(&data);
    assert_eq!(fb1 - fb0, 34); // 33 + 1
    assert_eq!(fi1 - fi0, 2);
    e2fsck_clean(&data, "chain");
}

#[test]
fn orphan_truncate_kept_then_cleaned() {
    // nlink > 0 orphan owing blocks past EOF: kept on the list,
    // inode untouched (writer rung truncates). Once size covers
    // the allocated blocks again, the entry is just unlinked.
    let mut data = img("ext4_test.img");
    let sb = sb_of(&data);
    let off = inode_off(&data, &sb, 13); // hi.txt, 11 bytes, 1 block
    wr32(&mut data, off + 4, 0); // i_size_lo = 0, block still allocated
    wr32(&mut data, off + 20, 0);
    set_last_orphan(&mut data, &sb, 13);
    let size = data.len() as u64;
    let info = {
        let mut io = MemIoMut { data: &mut data };
        mount_recover(&mut io, 0, size, 1_700_000_000).unwrap().1
    };
    assert_eq!(info.orphans_kept, 1);
    assert_eq!(info.orphans_deleted, 0);
    assert_eq!(last_orphan(&data, &sb), 13, "still listed");
    // Truncate completes (size restored): next mount unlinks it.
    wr32(&mut data, off + 4, 11);
    let info = {
        let mut io = MemIoMut { data: &mut data };
        mount_recover(&mut io, 0, size, 1_700_000_001).unwrap().1
    };
    assert_eq!(info.orphans_deleted, 1, "truncate-cleaned counts as deleted");
    assert_eq!(info.orphans_kept, 0);
    assert_eq!(last_orphan(&data, &sb), 0);
    let io = MemIo { data: &data };
    let node = inode(&io, &sb, 13).unwrap();
    assert_eq!(node.size, 11, "file intact");
}

#[test]
fn orphan_corrupt_head_clears_list() {
    let mut data = img("ext4_test.img");
    let sb = sb_of(&data);
    set_last_orphan(&mut data, &sb, 99999);
    let size = data.len() as u64;
    let info = {
        let mut io = MemIoMut { data: &mut data };
        mount_recover(&mut io, 0, size, 1_700_000_000).unwrap().1
    };
    assert_eq!(info.orphans_deleted, 0);
    assert_eq!(last_orphan(&data, &sb), 0, "Linux clears unresolvable list");
    e2fsck_clean(&data, "corrupt-head");
}

/// Build a GPT disk: protective MBR, header LBA1, 128 entries at
/// LBA2, p1 = 512 KiB of zeroes (not ext), p2 = the ext4 image.
fn gpt_disk(fs: &[u8]) -> Vec<u8> {
    let p1_first = 34u64;
    let p1_last = 1057u64;
    let p2_first = 2048u64;
    let p2_sectors = (fs.len() / 512) as u64;
    let total_sectors = p2_first + p2_sectors + 34; // backup GPT tail
    let mut disk = vec![0u8; (total_sectors * 512) as usize];
    // Protective MBR.
    disk[446 + 4] = 0xee;
    wr32(&mut disk, 446 + 8, 1);
    wr32(&mut disk, 446 + 12, (total_sectors - 1).min(0xffff_ffff) as u32);
    disk[510] = 0x55;
    disk[511] = 0xaa;
    // Entries.
    let entries_off = 2 * 512;
    let entry = |disk: &mut [u8], idx: usize, first: u64, last: u64| {
        let e = entries_off + idx * 128;
        disk[e] = 0xaf; // nonzero type GUID
        disk[e + 32..e + 40].copy_from_slice(&first.to_le_bytes());
        disk[e + 40..e + 48].copy_from_slice(&last.to_le_bytes());
    };
    entry(&mut disk, 0, p1_first, p1_last);
    entry(&mut disk, 1, p2_first, p2_first + p2_sectors - 1);
    let ecrc = !klib_crc(&disk[entries_off..entries_off + 128 * 128]);
    // Header.
    let h = 512;
    disk[h..h + 8].copy_from_slice(b"EFI PART");
    wr32(&mut disk, h + 8, 0x0001_0000);
    wr32(&mut disk, h + 12, 92);
    disk[h + 24..h + 32].copy_from_slice(&1u64.to_le_bytes()); // MyLBA
    disk[h + 32..h + 40].copy_from_slice(&(total_sectors - 1).to_le_bytes());
    disk[h + 40..h + 48].copy_from_slice(&34u64.to_le_bytes()); // first usable
    disk[h + 48..h + 56].copy_from_slice(&(total_sectors - 34).to_le_bytes());
    disk[h + 72..h + 80].copy_from_slice(&2u64.to_le_bytes()); // entries LBA
    wr32(&mut disk, h + 80, 128);
    wr32(&mut disk, h + 84, 128);
    wr32(&mut disk, h + 88, ecrc);
    let hcrc = !klib_crc(&disk[h..h + 92]);
    wr32(&mut disk, h + 16, hcrc);
    disk[(p2_first * 512) as usize..(p2_first * 512) as usize + fs.len()].copy_from_slice(fs);
    disk
}

// GPT CRC is plain IEEE crc32; the kernel exposes it as
// klib::crc::crc32_le with the !0 seed/final-xor convention.
fn klib_crc(data: &[u8]) -> u32 {
    // jbd2-hosttest links the real klib (see src/lib.rs).
    jbd2_hosttest::klib_crc32_le(data)
}

#[test]
fn gpt_partition_mount_and_scan() {
    let fs = img("ext4_test.img");
    let mut disk = gpt_disk(&fs);
    let total = disk.len() as u64;
    // find_partition: exact pN ranges, p3 absent.
    {
        let io = MemIoMut { data: &mut disk };
        assert_eq!(find_partition(&io, 1), Some((34 * 512, (1057 - 34 + 1) * 512)));
        assert_eq!(find_partition(&io, 2), Some((2048 * 512, fs.len() as u64)));
        assert_eq!(find_partition(&io, 3), None);
        assert_eq!(find_partition(&io, 0), None);
    }
    // Whole-device scan skips the non-ext p1, lands on p2.
    {
        let mut io = MemIoMut { data: &mut disk };
        let (base, size, m) = find_ext(&mut io).expect("find_ext on GPT disk");
        assert_eq!(base, 2048 * 512);
        assert_eq!(size, fs.len() as u64);
        assert!(m.sb.has_journal());
        assert!(total > base);
    }
    // Recovery through the GPT partition: commit a mount-count
    // transaction, crash, remount replays it.
    let (base, size) = (2048 * 512u64, fs.len() as u64);
    let sb = sb_of(&fs);
    let bs = sb.block_size() as usize;
    let nr = super_block_nr(&sb);
    let mut block = disk[(base as usize + nr as usize * bs)..(base as usize + (nr as usize + 1) * bs)].to_vec();
    let off = (1024 % bs) + 52;
    let n0 = u16::from_le_bytes([block[off], block[off + 1]]);
    block[off..off + 2].copy_from_slice(&(n0 + 1).to_le_bytes());
    fix_super_csum(&sb, &mut block);
    {
        let mut io = MemIoMut { data: &mut disk };
        assert!(journal_commit_block(&mut io, base, size, nr, &block, 1_700_000_000));
    }
    {
        let mut io = MemIoMut { data: &mut disk };
        let (_, info) = mount_recover(&mut io, base, size, 1_700_000_001).unwrap();
        assert_eq!(info.replayed_txns, 1);
    }
    let home = &disk[(base as usize + nr as usize * bs)..];
    assert_eq!(u16::from_le_bytes([home[off], home[off + 1]]), n0 + 1);
}

#[test]
fn gpt_corrupt_table_refused() {
    let fs = img("ext4_test.img");
    // Entry-array CRC broken: no partition is trusted.
    let mut disk = gpt_disk(&fs);
    disk[2 * 512 + 200] ^= 0xff;
    {
        let mut io = MemIoMut { data: &mut disk };
        assert!(find_ext(&mut io).is_none());
        assert_eq!(find_partition(&io, 2), None);
    }
    // Overlapping entries (p2 moved inside p1, CRCs restamped by
    // rebuilding with a patched entry): whole table rejected.
    let mut disk = gpt_disk(&fs);
    let e = 2 * 512 + 128;
    disk[e + 32..e + 40].copy_from_slice(&100u64.to_le_bytes());
    disk[e + 40..e + 48].copy_from_slice(&200u64.to_le_bytes());
    let ecrc = !klib_crc(&disk[2 * 512..2 * 512 + 128 * 128]);
    wr32(&mut disk, 512 + 88, ecrc);
    wr32(&mut disk, 512 + 16, 0);
    let hcrc = !klib_crc(&disk[512..512 + 92]);
    wr32(&mut disk, 512 + 16, hcrc);
    let mut io = MemIoMut { data: &mut disk };
    assert!(find_ext(&mut io).is_none());
}
