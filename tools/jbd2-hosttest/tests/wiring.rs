//! run-644 wiring: JBD2 connected to the ext mount/write path.
//! Real mke2fs images; crash = commit without checkpoint/home.
use jbd2_hosttest::ext2::*;

fn img(name: &str) -> Vec<u8> {
    std::fs::read(format!("{}/../../kernel/src/{name}", env!("CARGO_MANIFEST_DIR"))).unwrap()
}
fn sb_block(data: &[u8]) -> (Super, u64, Vec<u8>) {
    let io = MemIo { data };
    let sb = parse_super(&io).unwrap();
    let bs = sb.block_size() as usize;
    let nr = super_block_nr(&sb);
    (sb, nr, data[nr as usize * bs..(nr as usize + 1) * bs].to_vec())
}
fn mnt_count(block: &[u8], sb: &Super) -> u16 {
    let off = (1024 % sb.block_size() as usize) + 52;
    u16::from_le_bytes([block[off], block[off + 1]])
}

#[test]
fn crash_after_commit_replays_on_mount() {
    for name in ["ext3_test.img", "ext4_test.img"] {
        let mut data = img(name);
        let size = data.len() as u64;
        let (sb, nr, mut block) = sb_block(&data);
        assert!(sb.has_journal(), "{name} has journal");
        let n0 = mnt_count(&block, &sb);
        // Metadata update: mount count +1, journaled, then "crash"
        // (no home write, no checkpoint).
        let off = (1024 % sb.block_size() as usize) + 52;
        block[off..off + 2].copy_from_slice(&(n0 + 1).to_le_bytes());
        // RECOVER rides in the journaled block too.
        let ioff = (1024 % sb.block_size() as usize) + 96;
        let inc = u32::from_le_bytes(block[ioff..ioff + 4].try_into().unwrap()) | 0x4;
        block[ioff..ioff + 4].copy_from_slice(&inc.to_le_bytes());
        fix_super_csum(&sb, &mut block);
        {
            let mut io = MemIoMut { data: &mut data };
            assert!(journal_commit_block(&mut io, 0, size, nr, &block, 1_700_000_000), "{name} commit");
        }
        // Home still old, RECOVER set on disk.
        let (sb2, _, home) = sb_block(&data);
        assert_eq!(mnt_count(&home, &sb2), n0, "{name} home stale after crash");
        assert_ne!(sb2.incompat & 0x4, 0, "{name} RECOVER set");
        // Remount: recovery replays exactly the committed txn.
        {
            let mut io = MemIoMut { data: &mut data };
            let (m, info) = mount_recover(&mut io, 0, size, 1_700_000_000).expect("mount_recover");
            assert_eq!(info.replayed_txns, 1, "{name} replayed");
            assert!(!info.failed && !info.torn);
            assert_eq!(m.sb.incompat & 0x4, 0x4, "pre-recovery sb had RECOVER");
        }
        let (sb3, _, home) = sb_block(&data);
        assert_eq!(mnt_count(&home, &sb3), n0 + 1, "{name} replay applied");
        assert_eq!(sb3.incompat & 0x4, 0, "{name} RECOVER cleared");
        // Second mount: clean, nothing to replay, count stable.
        {
            let mut io = MemIoMut { data: &mut data };
            let (_, info) = mount_recover(&mut io, 0, size, 1_700_000_000).unwrap();
            assert_eq!(info.replayed_txns, 0);
        }
        let (sb4, _, home) = sb_block(&data);
        assert_eq!(mnt_count(&home, &sb4), n0 + 1);
    }
}

#[test]
fn journaled_update_full_cycle_and_journal_block_refused() {
    let mut data = img("ext3_test.img");
    let size = data.len() as u64;
    let (sb, nr, mut block) = sb_block(&data);
    let n0 = mnt_count(&block, &sb);
    let off = (1024 % sb.block_size() as usize) + 52;
    block[off..off + 2].copy_from_slice(&(n0 + 1).to_le_bytes());
    fix_super_csum(&sb, &mut block);
    let mut io = MemIoMut { data: &mut data };
    assert!(journaled_update(&mut io, 0, size, nr, &block, 1_700_000_000));
    drop(io);
    let (sb2, _, home) = sb_block(&data);
    assert_eq!(mnt_count(&home, &sb2), n0 + 1);
    assert_eq!(sb2.incompat & 0x4, 0, "clean after checkpoint");
    // Writing a journal block through the journal is refused:
    // inode 8 logical 0 is the journal superblock's home.
    let io = MemIo { data: &data };
    let node = inode(&io, &sb2, 8).unwrap();
    let jphys = block_map(&io, &sb2, &node, 0).unwrap();
    let bs = sb2.block_size() as usize;
    let mut io = MemIoMut { data: &mut data };
    assert!(!journal_commit_block(&mut io, 0, size, jphys, &vec![0u8; bs], 1));
}
