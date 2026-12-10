//! Oracle test: the writer's output must satisfy Linux itself.
//!
//! Drives the writer over the committed `mke2fs -t ext2` fixture,
//! writes the mutated image to a temp file, then checks it with
//! `e2fsck -fn` (must exit 0 — no errors) and reads the files back
//! with `debugfs`. This is the record -> port -> diff gate while
//! `rust-anything` is unavailable: the recorded behaviour is
//! "what Linux's own fsck accepts", the port is `ext2w.rs`.

use ext2w_hosttest::ext2::{self, MemIo};
use ext2w_hosttest::ext2w::{Ext2Fs, MemIoMut};
use std::io::Write;
use std::process::Command;

const FIXTURE: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/fixtures/ext2-1m.img");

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
    // Exercise the writer: small file, indirect-spanning file,
    // nested dir + file, and an unlink (frees blocks + inode).
    {
        let mut fs = Ext2Fs::open(MemIoMut { data: &mut img }).expect("open fixture");
        fs.set_time(1_700_000_000);
        let hello = fs
            .create_file(2, b"hello.txt", 0o644)
            .expect("create hello");
        fs.write_file(hello, 0, b"hello rustux write\n")
            .expect("write hello");
        let big: Vec<u8> = (0..20_000u32).map(|i| (i % 251) as u8).collect();
        let big_ino = fs.create_file(2, b"big.bin", 0o644).expect("create big");
        fs.write_file(big_ino, 0, &big).expect("write big");
        let sub = fs.mkdir(2, b"sub", 0o755).expect("mkdir sub");
        let inner = fs
            .create_file(sub, b"inner.txt", 0o644)
            .expect("create inner");
        fs.write_file(inner, 0, b"inside").expect("write inner");
        let gone = fs.create_file(2, b"gone.txt", 0o644).expect("create gone");
        fs.write_file(gone, 0, b"temporary").expect("write gone");
        fs.unlink(2, b"gone.txt").expect("unlink gone");
        // close() (unmount) final-syncs and marks the fs clean:
        // e2fsck below must see s_state == 1, not the mounted-rw 2.
        assert!(fs.close(), "close final-syncs and cleans");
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
    }

    // Write the mutated image out and let Linux judge it.
    let path = std::env::temp_dir().join("ext2w-oracle.img");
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
    let (ok, out) = run("debugfs", &["-R", "stat /big.bin", path_s]);
    assert!(
        ok && out.contains("Size: 20000"),
        "debugfs stat big.bin:\n{out}"
    );
    let (ok, out) = run("debugfs", &["-R", "cat /sub/inner.txt", path_s]);
    assert!(ok && out.contains("inside"), "debugfs cat inner:\n{out}");
    let (ok, out) = run("debugfs", &["-R", "ls -l /", path_s]);
    assert!(
        ok && !out.contains("gone.txt"),
        "gone.txt must be gone:\n{out}"
    );
    std::fs::remove_file(&path).ok();
}
