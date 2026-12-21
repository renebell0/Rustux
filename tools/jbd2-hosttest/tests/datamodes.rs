//! run-680 data= modes: journaled file-data write ordering.
//! Real mke2fs images; crash = commit without checkpoint, then
//! mount_recover replays. The three modes must leave three
//! different crash shapes (journal.rst): journal = neither data
//! nor metadata home; ordered = data home, metadata in log;
//! writeback = metadata in log, data nowhere (held, lost).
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

fn hi_ino(data: &[u8], sb: &Super) -> u32 {
    lookup_path(&MemIo { data }, sb, b"hi.txt").unwrap()
}

fn file_bytes(data: &[u8], sb: &Super, ino: u32) -> Vec<u8> {
    let io = MemIo { data };
    let node = inode(&io, sb, ino).unwrap();
    let mut out = vec![0u8; node.size as usize];
    let n = read_file(&io, sb, ino, &mut out).unwrap();
    out.truncate(n);
    out
}

fn home_block(data: &[u8], sb: &Super, ino: u32, lblock: u32) -> Vec<u8> {
    let io = MemIo { data };
    let node = inode(&io, sb, ino).unwrap();
    let phys = block_map(&io, sb, &node, lblock).unwrap();
    let bs = sb.block_size() as usize;
    data[phys as usize * bs..(phys as usize + 1) * bs].to_vec()
}

fn e2fsck_clean(data: &[u8], what: &str) {
    let path = std::env::temp_dir().join(format!("jbd2-dm-{}-{}-{what}.img", std::process::id(), temp_seq()));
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

const PAT: &[u8] = b"run-680-data-mode-pattern!!"; // 27 bytes, extends hi.txt 11 -> 27

fn write_hi(data: &mut [u8], mode: DataMode) -> Box<FileWriteTxn> {
    let sb = sb_of(data);
    let ino = hi_ino(data, &sb);
    let size = data.len() as u64;
    let mut io = MemIoMut { data };
    let mut txn = Box::new(FileWriteTxn::EMPTY);
    journaled_file_write(&mut io, 0, size, ino, 0, PAT, mode, 1_700_000_000, &mut txn)
        .unwrap_or_else(|e| panic!("write {mode:?}: {e:?}"));
    txn
}

#[test]
fn parse_opts_default_last_wins_and_bad() {
    let o = parse_ext_opts(b"").unwrap();
    assert_eq!(o.mode, DataMode::Ordered);
    assert!(!o.mode_given && !o.norecovery);
    let o = parse_ext_opts(b"data=journal,data=writeback").unwrap();
    assert_eq!(o.mode, DataMode::Writeback, "last data= wins (super.c)");
    assert!(o.mode_given);
    let o = parse_ext_opts(b"norecovery,data=journal").unwrap();
    assert_eq!(o.mode, DataMode::Journal);
    assert!(o.norecovery);
    assert!(parse_ext_opts(b"data=foo").is_none());
    assert!(parse_ext_opts(b"data=ordered,").is_none());
    assert_eq!(DataMode::Journal.mount_flag(), 0x0400);
    assert_eq!(DataMode::Ordered.mount_flag(), 0x0800);
    assert_eq!(DataMode::Writeback.mount_flag(), 0x0c00);
}

#[test]
fn crash_shapes_differ_by_mode() {
    for name in ["ext3_test.img", "ext4_test.img"] {
        for mode in [DataMode::Journal, DataMode::Ordered, DataMode::Writeback] {
            let mut data = img(name);
            let sb = sb_of(&data);
            let ino = hi_ino(&data, &sb);
            let orig = file_bytes(&data, &sb, ino);
            assert_eq!(orig.len(), 11, "{name} hi.txt fixture");
            let txn = write_hi(&mut data, mode);
            assert_eq!(txn.mode, mode);
            assert_eq!(txn.new_size, PAT.len() as u64);
            // Crash shape before any checkpoint/replay.
            let home = home_block(&data, &sb, ino, 0);
            let home_size = inode(&MemIo { data: &data }, &sb, ino).unwrap().size;
            assert_eq!(home_size, 11, "{name} {mode:?}: inode metadata not home yet");
            match mode {
                DataMode::Ordered => assert_eq!(&home[..PAT.len()], PAT, "{name} ordered: data home first"),
                _ => assert_eq!(&home[..11], &orig[..], "{name} {mode:?}: data not home"),
            }
            // Pending classification: journal = all journaled;
            // ordered = only metadata pending; writeback = data held.
            let held = txn.blocks[..txn.n].iter().flatten().filter(|b| !b.journaled).count();
            match mode {
                DataMode::Journal => assert_eq!(held, 0),
                DataMode::Ordered => assert_eq!(txn.n, 1),
                DataMode::Writeback => assert_eq!(held, 1, "writeback data held, not journaled"),
            }
            drop(txn); // crash: pending list dies with the machine
            // Remount: replay applies the journaled half exactly once.
            let size = data.len() as u64;
            {
                let mut io = MemIoMut { data: &mut data };
                let (_, info) = mount_recover(&mut io, 0, size, 1_700_000_100).unwrap();
                assert_eq!(info.replayed_txns, 1, "{name} {mode:?} replay");
                assert!(!info.failed && !info.torn);
            }
            let after = file_bytes(&data, &sb, ino);
            assert_eq!(after.len(), PAT.len(), "{name} {mode:?}: size replayed");
            match mode {
                DataMode::Writeback => {
                    assert_eq!(&after[..11], &orig[..], "{name} writeback: stale data under fresh size");
                }
                _ => assert_eq!(&after[..], PAT, "{name} {mode:?}: data durable"),
            }
            e2fsck_clean(&data, &format!("{name}-{mode:?}-replay"));
        }
    }
}

#[test]
fn checkpoint_makes_every_mode_durable() {
    for mode in [DataMode::Journal, DataMode::Ordered, DataMode::Writeback] {
        let mut data = img("ext4_test.img");
        let sb = sb_of(&data);
        let ino = hi_ino(&data, &sb);
        let txn = write_hi(&mut data, mode);
        let owned: Vec<(u64, Vec<u8>)> = txn.blocks[..txn.n]
            .iter()
            .flatten()
            .map(|b| (b.phys, b.data[..b.blen as usize].to_vec()))
            .collect();
        let list: Vec<(u64, &[u8])> = owned.iter().map(|(p, d)| (*p, &d[..])).collect();
        let size = data.len() as u64;
        {
            let mut io = MemIoMut { data: &mut data };
            assert!(journal_checkpoint_blocks(&mut io, 0, size, &list), "{mode:?} checkpoint");
        }
        assert_eq!(&file_bytes(&data, &sb, ino)[..], PAT, "{mode:?} home after checkpoint");
        assert_eq!(sb_of(&data).incompat & 0x4, 0, "{mode:?} RECOVER clear");
        // Clean journal: next mount replays nothing.
        let mut io = MemIoMut { data: &mut data };
        let (_, info) = mount_recover(&mut io, 0, size, 1_700_000_200).unwrap();
        assert_eq!(info.replayed_txns, 0);
        drop(io);
        e2fsck_clean(&data, &format!("ckpt-{mode:?}"));
    }
}

#[test]
fn per_inode_journal_flag_forces_journal_mode() {
    // ext3 fixture has no metadata_csum, so the raw flag edit is
    // checksum-safe. EXT4_JOURNAL_DATA_FL @ inode flags (+32).
    let mut data = img("ext3_test.img");
    let sb = sb_of(&data);
    let ino = hi_ino(&data, &sb);
    let io = MemIo { data: &data };
    let g = (ino - 1) / sb.inodes_per_group;
    let idx = (ino - 1) % sb.inodes_per_group;
    let grp = group(&io, &sb, g).unwrap();
    let ioff = (grp.inode_table * sb.block_size() as u64
        + idx as u64 * sb.inode_size as u64) as usize;
    let flags = u32::from_le_bytes(data[ioff + 32..ioff + 36].try_into().unwrap());
    data[ioff + 32..ioff + 36].copy_from_slice(&(flags | 0x4000).to_le_bytes());
    let txn = write_hi(&mut data, DataMode::Writeback);
    assert_eq!(txn.mode, DataMode::Journal, "inode flag wins over mount mode");
    let home = home_block(&data, &sb, ino, 0);
    assert_ne!(&home[..PAT.len()], PAT, "journal mode: data not home before checkpoint");
}

#[test]
fn refusals_are_typed() {
    let mut data = img("ext4_test.img");
    let sb = sb_of(&data);
    let ino = hi_ino(&data, &sb);
    let size = data.len() as u64;
    let mut io = MemIoMut { data: &mut data };
    let mut txn = Box::new(FileWriteTxn::EMPTY);
    // Directory and system inodes are not file-data targets.
    assert_eq!(
        journaled_file_write(&mut io, 0, size, 2, 0, b"x", DataMode::Ordered, 1, &mut txn).err(),
        Some(FileWriteErr::Inval)
    );
    assert_eq!(
        journaled_file_write(&mut io, 0, size, 8, 0, b"x", DataMode::Ordered, 1, &mut txn).err(),
        Some(FileWriteErr::Inval)
    );
    // Beyond the allocated block: hole/allocation is Unsupported,
    // never a silent direct write.
    assert_eq!(
        journaled_file_write(&mut io, 0, size, ino, 1 << 20, b"x", DataMode::Ordered, 1, &mut txn).err(),
        Some(FileWriteErr::Unsupported)
    );
    // Span wider than one transaction: caller chunks.
    let big = vec![7u8; 64 * 1024];
    assert_eq!(
        journaled_file_write(&mut io, 0, size, ino, 0, &big, DataMode::Journal, 1, &mut txn).err(),
        Some(FileWriteErr::Inval)
    );
    // Zero-byte write is a no-op success.
    journaled_file_write(&mut io, 0, size, ino, 0, b"", DataMode::Ordered, 1, &mut txn).unwrap();
    assert_eq!(txn.n, 0);
    assert_eq!(txn.new_size, 11);
}
