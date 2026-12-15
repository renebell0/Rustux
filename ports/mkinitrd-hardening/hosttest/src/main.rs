//! Host harness for kernel/src/cpio.rs: reads newc cpio archives
//! from argv and prints one machine-parseable line per file with the
//! strict validate() verdict, the forgiving walk, and three find()
//! probes. `cargo test` in this crate also runs cpio.rs's own unit
//! tests (the #[cfg(test)] module rides along with the include).
//!
//! The crate exists because the kernel is #![no_std] under UEFI and
//! cannot `cargo test` directly; including the file here (core-only,
//! plus klib::crc for the 070702 check) runs the exact same code on
//! the host. The reference side of the diff lives in ref_parse.py,
//! written from the newc format spec, not from cpio.rs.

#[path = "../../../../kernel/src/cpio.rs"]
pub mod cpio;

use std::io::Read;

fn find_len(img: &[u8], want: &[u8]) -> String {
    match cpio::find(img, want) {
        Some(d) => format!("Some({})", d.len()),
        None => "None".to_string(),
    }
}

fn main() {
    let mut code = 0;
    for path in std::env::args().skip(1) {
        let mut f = match std::fs::File::open(&path) {
            Ok(f) => f,
            Err(e) => {
                println!("{} ERR open {}", path, e);
                code = 1;
                continue;
            }
        };
        let mut img = Vec::new();
        if f.read_to_end(&mut img).is_err() {
            println!("{} ERR read", path);
            code = 1;
            continue;
        }
        let val = match cpio::validate(&img) {
            Ok(n) => format!("ok:{}", n),
            Err(e) => format!("err:{:?}", e),
        };
        let walk: Vec<String> = cpio::entries(&img)
            .map(|(n, d)| format!("{}:{}", String::from_utf8_lossy(n), d.len()))
            .collect();
        println!(
            "{} validate={} walk_n={} walk={} find_init={} find_other={} find_zz={}",
            path,
            val,
            walk.len(),
            walk.join(","),
            find_len(&img, b"init"),
            find_len(&img, b"other"),
            find_len(&img, b"zz-last"),
        );
    }
    std::process::exit(code);
}
