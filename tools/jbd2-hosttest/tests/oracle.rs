//! Oracle test: the journal writer's output must satisfy Linux itself.
//!
//! Drives the writer over real `mke2fs -t ext3` images, leaves the
//! journal dirty (committed, no checkpoint — the crash), then checks
//! with Linux's own `debugfs logdump` (independent journal parser)
//! and `e2fsck -fy` (independent journal replay: the home block must
//! come back with the pattern this motor wrote).
//!
//! Two variants: the plain `mke2fs` journal (no checksums, legacy
//! 8-byte tags) and the same journal patched to CSUM_V3 + REVOKE +
//! 64BIT (the patch is just the superblock: the transactions under
//! test are all written by this motor, so `e2fsck` validating their
//! tag/descriptor/commit checksums is a real diff of the v3 format).
//! `mke2fs` alone cannot produce a checksummed journal (even
//! ext4+metadata_csum leaves "Journal features: (none)"; the kernel
//! sets the bits at mount time), hence the patch.

use jbd2_hosttest::ext2::{self, BlockIo, MemIo};
use jbd2_hosttest::jbd2::{
    self, Journal, MemJournal, INCOMPAT_64BIT, INCOMPAT_CSUM_V3, INCOMPAT_REVOKE,
};
use std::process::Command;

const FIXTURE: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../kernel/src/ext3_test.img"
);

fn run(cmd: &str, args: &[&str]) -> (bool, String) {
    let (code, s) = run_code(cmd, args);
    (code == Some(0), s)
}

/// Exit code explícito: `e2fsck -fy` puede salir 1 (errores
/// corregidos) y eso también es éxito.
fn run_code(cmd: &str, args: &[&str]) -> (Option<i32>, String) {
    let out = Command::new(cmd)
        .args(args)
        .output()
        .unwrap_or_else(|e| panic!("cannot run {cmd}: {e}"));
    let mut s = String::from_utf8_lossy(&out.stdout).into_owned();
    s.push_str(&String::from_utf8_lossy(&out.stderr));
    (out.status.code(), s)
}

fn tmp(name: &str) -> std::path::PathBuf {
    std::env::temp_dir().join(format!("jbd2-{name}-{}", std::process::id()))
}

/// First journal block (phys) + journal length, via the ext2 reader.
fn journal_location(img: &[u8]) -> (u64, u32) {
    let mio = MemIo { data: img };
    let sb = ext2::parse_super(&mio).expect("parse ext2 superblock");
    let node = ext2::inode(&mio, &sb, 8).expect("journal inode 8");
    assert!(node.size >= 1024, "journal inode size {}", node.size);
    let first = ext2::block_map(&mio, &sb, &node, 0).expect("journal block 0");
    let mut buf = [0u8; 1024];
    assert!(mio.read(first * 1024, &mut buf));
    let jsb = jbd2::parse_superblock(&buf).expect("parse journal superblock");
    (first, jsb.maxlen)
}

/// A free data block past the metadata/journal area, via the block
/// bitmap of group 0.
fn free_block(img: &[u8]) -> u64 {
    let mio = MemIo { data: img };
    let sb = ext2::parse_super(&mio).expect("parse ext2 superblock");
    let grp = ext2::group(&mio, &sb, 0).expect("group 0");
    let bs = sb.block_size() as usize;
    let mut bitmap = vec![0u8; bs];
    assert!(mio.read(grp.block_bitmap * bs as u64, &mut bitmap));
    for blk in 4096..sb.blocks {
        let byte = bitmap[(blk / 8) as usize];
        if byte & (1u8 << (blk % 8)) == 0 {
            return blk as u64;
        }
    }
    panic!("no free block found");
}

/// Writes two transactions into the image's journal and leaves it
/// dirty (crash: committed, no checkpoint). Returns the home blocks
/// and whether the first one was revoked in txn 2 (only valid on a
/// journal with the REVOKE feature: a plain `mke2fs` journal has no
/// revoke bit, so the plain variant rewrites without revoking).
fn write_transactions(img: &mut [u8], patch_v3: bool) -> (u64, u64, bool) {
    let (jstart, jlen) = journal_location(img);
    if patch_v3 {
        // Parchear solo el superblock del journal a v3.
        let mut buf = [0u8; 1024];
        let mio = MemIo { data: img };
        assert!(mio.read(jstart * 1024, &mut buf));
        let mut jsb = jbd2::parse_superblock(&buf).expect("parse journal sb");
        jsb.feature_incompat = INCOMPAT_REVOKE | INCOMPAT_CSUM_V3 | INCOMPAT_64BIT;
        jsb.checksum_type = jbd2::CRC32C_CHKSUM;
        let mut out = [0u8; 1024];
        jbd2::write_superblock(&jsb, &mut out);
        img[(jstart * 1024) as usize..(jstart * 1024 + 1024) as usize].copy_from_slice(&out);
    }
    let home = free_block(img);
    let mut mj = MemJournal {
        data: img,
        jstart: jstart as u32,
        jlen,
        block_size: 1024,
    };
    let mut sc = [0u8; 1024];
    let mut j = Journal::open(&mut mj).expect("open journal");
    assert!(!j.needs_recovery(), "fresh mke2fs journal must be clean");
    // Txn 1: dos bloques con patrones distintos.
    assert!(j.begin());
    assert!(j.append(home, &[0xA1u8; 1024], &mut sc));
    assert!(j.append(home + 1, &[0xA2u8; 1024], &mut sc));
    assert!(j.commit(1_700_000_000, 123, &mut sc));
    // Txn 2: revoca el primer bloque (solo con REVOKE) y reescribe
    // el segundo.
    assert!(j.begin());
    if patch_v3 {
        assert!(j.revoke(home));
    }
    assert!(j.append(home + 1, &[0xA3u8; 1024], &mut sc));
    assert!(j.commit(1_700_000_001, 0, &mut sc));
    // Sin checkpoint: el corte simulado.
    (home, home + 1, patch_v3)
}

fn home_is(img: &[u8], phys: u64, byte: u8) -> bool {
    let off = phys as usize * 1024;
    img[off..off + 1024].iter().all(|&b| b == byte)
}

fn linux_oracle(path: &std::path::Path, patch_v3: bool) {
    let mut img = std::fs::read(path).expect("read image");
    let (home, home2, revoked) = write_transactions(&mut img, patch_v3);
    assert!(!home_is(&img, home, 0xA1), "home untouched before replay");
    std::fs::write(path, &img).expect("write dirty image");

    // debugfs logdump: el parser independiente de e2fsprogs debe
    // listar las transacciones sin errores de checksum/formato.
    let (ok, out) = run(
        "/usr/sbin/debugfs",
        &["-R", "logdump", path.to_str().unwrap()],
    );
    assert!(ok, "debugfs logdump failed: {out}");
    assert!(
        out.contains("Transaction") || out.contains("transaction"),
        "logdump must list transactions, got:\n{out}"
    );

    // e2fsck -fy: replay del journal por Linux. Sale 0 (sin errores)
    // o 1 (errores corregidos); lo que no puede hacer es fallar.
    let (code, out) = run_code("/usr/sbin/e2fsck", &["-fy", path.to_str().unwrap()]);
    assert!(
        code == Some(0) || code == Some(1),
        "e2fsck -fy failed (exit {code:?}): {out}"
    );
    let img = std::fs::read(path).expect("read replayed image");
    // Con revoke (v3), el primer bloque NO debe aparecer (la txn 2
    // lo revocó); sin revoke (plain), la txn 1 sí se reaplica.
    if revoked {
        assert!(
            !home_is(&img, home, 0xA1),
            "revoked block must not be replayed"
        );
    } else {
        assert!(home_is(&img, home, 0xA1), "plain journal must replay txn 1");
    }
    // El segundo bloque lleva el valor reescrito por la txn 2.
    assert!(
        home_is(&img, home2, 0xA3),
        "e2fsck must have replayed the rewritten block"
    );
    // Y después del replay el fs queda limpio.
    let (ok, out) = run("/usr/sbin/e2fsck", &["-fn", path.to_str().unwrap()]);
    assert!(ok, "e2fsck -fn after replay failed: {out}");
}

#[test]
fn real_ext3_journal_superblock() {
    let img = std::fs::read(FIXTURE).expect("fixture image");
    let mio = MemIo { data: &img };
    let sb = ext2::parse_super(&mio).expect("parse ext2 superblock");
    // La UUID del fs (offset 104 del superblock ext2) es la del journal.
    let fs_uuid = &img[1024 + 104..1024 + 120];
    let (jstart, jlen) = journal_location(&img);
    assert_eq!(jlen, 1024);
    let mut buf = [0u8; 1024];
    assert!(mio.read(jstart * 1024, &mut buf));
    let jsb = jbd2::parse_superblock(&buf).expect("parse journal superblock");
    assert_eq!(jsb.version, jbd2::SUPERBLOCK_V2);
    assert_eq!(jsb.block_size, 1024);
    assert_eq!(jsb.maxlen, 1024);
    assert_eq!(jsb.first, 1);
    assert_eq!(jsb.sequence, 1, "dumpe2fs: Journal sequence 0x1");
    assert_eq!(jsb.start, 0, "dumpe2fs: Journal start 0");
    assert_eq!(jsb.feature_incompat, 0, "dumpe2fs: Journal features (none)");
    assert_eq!(jsb.uuid, fs_uuid);
    assert_eq!(jsb.nr_users, 1);
    assert!(jsb.supported());
    let _ = sb;
}

#[test]
fn linux_replays_plain_journal() {
    let path = tmp("plain.img");
    let (ok, out) = run(
        "/usr/sbin/mke2fs",
        // -b 1024: el harness asume bloques de 1024 B en todo
        // (journal_location, MemJournal, scratch); sin él mke2fs
        // crea 4096 B y parse_superblock rechaza el journal
        // (block_size 4096 > buf 1024).
        &["-t", "ext3", "-b", "1024", "-F", path.to_str().unwrap(), "8192"],
    );
    assert!(ok, "mke2fs failed: {out}");
    linux_oracle(&path, false);
    let _ = std::fs::remove_file(&path);
}

#[test]
fn linux_replays_v3_journal() {
    let path = tmp("v3.img");
    let (ok, out) = run(
        "/usr/sbin/mke2fs",
        // -b 1024: ver linux_replays_plain_journal.
        &["-t", "ext3", "-b", "1024", "-F", path.to_str().unwrap(), "8192"],
    );
    assert!(ok, "mke2fs failed: {out}");
    linux_oracle(&path, true);
    let _ = std::fs::remove_file(&path);
}
