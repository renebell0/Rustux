//! Oracle test: the writer's output must satisfy Linux itself.
//!
//! Drives the writer over the committed `mke2fs -t ext4` fixture
//! (no journal, no metadata_csum, no dir_index — the writer's
//! documented scope), writes the mutated image to a temp file, then
//! checks it with `e2fsck -fn` (must exit 0 — no errors) and reads
//! the files back with `debugfs`. This is the record -> port -> diff
//! gate while `~/linux-ref` does not exist: the recorded behaviour
//! is "what Linux's own fsck accepts", the port is `ext4w.rs`.

use ext4w_hosttest::ext2::{self, MemIo};
use ext4w_hosttest::ext4w::{Ext4Fs, MemIoMut, FALLOC_FL_KEEP_SIZE, FALLOC_FL_PUNCH_HOLE};
use std::io::Write;
use std::process::Command;

const FIXTURE: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/fixtures/ext4-1m.img");

fn run(cmd: &str, args: &[&str]) -> (bool, String) {
    let out = Command::new(cmd)
        .args(args)
        .output()
        .unwrap_or_else(|e| panic!("cannot run {cmd}: {e}"));
    let mut s = String::from_utf8_lossy(&out.stdout).into_owned();
    s.push_str(&String::from_utf8_lossy(&out.stderr));
    (out.status.success(), s)
}

#[test]
fn linux_oracle_accepts_written_image() {
    let mut img = std::fs::read(FIXTURE).expect("fixture image");
    let orig_len = img.len();
    // Exercise the writer: small file, big file, nested dir + file,
    // a fragmented depth-1 file, fallocate + punch + truncate, and
    // an unlink (frees blocks + inode + tree blocks).
    let big_len;
    {
        let mut fs = Ext4Fs::open(MemIoMut { data: &mut img }).expect("open fixture");
        fs.set_time(1_700_000_000);
        let hello = fs
            .create_file(2, b"hello.txt", 0o644)
            .expect("create hello");
        fs.write_file(hello, 0, b"hello rustux write\n")
            .expect("write hello");
        let big: Vec<u8> = (0..20_000u32).map(|i| (i % 251) as u8).collect();
        big_len = big.len();
        let big_ino = fs.create_file(2, b"big.bin", 0o644).expect("create big");
        fs.write_file(big_ino, 0, &big).expect("write big");
        // Fragmented file: interleave with filler files, free every
        // second one, then write scattered blocks so the extent
        // tree grows past the root (depth 1 on disk).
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
        let frag = fs.create_file(2, b"frag.bin", 0o644).expect("create frag");
        for lb in 0..8u32 {
            fs.write_file(frag, lb as u64 * 4096, &[lb as u8; 1024])
                .expect("frag scattered write");
        }
        assert_eq!(fs.tree_depth(frag), Some(1), "frag tree is depth 1");
        // Preallocation: fallocate 8 KiB, convert 3 bytes by writing,
        // punch a 2 KiB hole, truncate back.
        let pre = fs.create_file(2, b"pre.bin", 0o644).expect("create pre");
        fs.fallocate(pre, 0, 8192, 0).expect("fallocate");
        fs.write_file(pre, 0, b"pre").expect("convert");
        fs.fallocate(pre, 4096, 2048, FALLOC_FL_PUNCH_HOLE | FALLOC_FL_KEEP_SIZE)
            .expect("punch");
        fs.truncate(pre, 4096).expect("truncate");
        let sub = fs.mkdir(2, b"sub", 0o755).expect("mkdir sub");
        let inner = fs
            .create_file(sub, b"inner.txt", 0o644)
            .expect("create inner");
        fs.write_file(inner, 0, b"inside").expect("write inner");
        let gone = fs.create_file(2, b"gone.txt", 0o644).expect("create gone");
        fs.write_file(gone, 0, b"temporary").expect("write gone");
        fs.unlink(2, b"gone.txt").expect("unlink gone");
        assert!(fs.sync(), "sync flushes");
    }
    assert_eq!(img.len(), orig_len, "image size unchanged");

    // The independent Rust reader agrees, before Linux looks at it.
    {
        let mio = MemIo { data: &img };
        let sb = ext2::parse_super(&mio).expect("reader parses written image");
        let ino = ext2::lookup(&mio, &sb, 2, b"hello.txt").expect("reader finds hello");
        let mut out = [0u8; 32];
        let n = ext2::read_file(&mio, &sb, ino, &mut out).expect("reader reads hello");
        assert_eq!(&out[..n], b"hello rustux write\n");
        assert!(ext2::lookup(&mio, &sb, 2, b"gone.txt").is_none());
        let big_ino = ext2::lookup(&mio, &sb, 2, b"big.bin").expect("reader finds big");
        let node = ext2::inode(&mio, &sb, big_ino).expect("big inode");
        assert_eq!(node.size, big_len as u64);
        // big.bin cannot be one contiguous extent: the fixture's
        // 256-block inode table sits between block 65 (its first
        // block) and block 323 (the next free one), so the writer
        // correctly lands lb 0 before the table and lb 1..19 after
        // it — exactly two runs. Assert the two runs plus a
        // byte-exact readback instead of contiguity.
        let mut runs = 0u32;
        let mut prev: Option<u64> = None;
        for lb in 0..(big_len as u64).div_ceil(1024) as u32 {
            let phys = ext2::block_map(&mio, &sb, &node, lb).expect("map big");
            assert_ne!(phys, 0);
            match prev {
                Some(p) if phys == p + 1 => {}
                _ => runs += 1,
            }
            prev = Some(phys);
        }
        assert_eq!(runs, 2, "big.bin is two extents around the inode table");
        let big: Vec<u8> = (0..20_000u32).map(|i| (i % 251) as u8).collect();
        let mut back = vec![0u8; big_len];
        let n = ext2::read_file(&mio, &sb, big_ino, &mut back).expect("read big");
        assert_eq!(n, big_len);
        assert_eq!(&back[..], &big[..]);
    }

    // Write the mutated image out and let Linux judge it.
    let path = std::env::temp_dir().join("ext4w-oracle.img");
    {
        let mut f = std::fs::File::create(&path).expect("temp image");
        f.write_all(&img).expect("write temp image");
    }
    let path_s = path.to_str().unwrap();
    let (ok, out) = run("e2fsck", &["-fn", path_s]);
    assert!(ok, "e2fsck -fn must pass on the written image:\n{out}");
    let (ok, out) = run("debugfs", &["-R", "cat /hello.txt", path_s]);
    assert!(
        ok && out.contains("hello rustux write"),
        "debugfs cat:\n{out}"
    );
    let (ok, out) = run("debugfs", &["-R", "stat /frag.bin", path_s]);
    assert!(
        ok && out.contains("EXTENTS"),
        "debugfs stat frag.bin must show extent flags:\n{out}"
    );
    let (ok, out) = run("debugfs", &["-R", "ls -l /", path_s]);
    assert!(
        ok && out.contains("hello.txt") && out.contains("frag.bin") && !out.contains("gone.txt"),
        "debugfs ls:\n{out}"
    );
}
