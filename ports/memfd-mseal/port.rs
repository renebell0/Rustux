//! port.rs — the Rustux side of the memfd/mseal decision port.
//!
//! A standalone mirror of the decision logic in kernel/src/user.rs
//! (sys_mseal, the secretmem gates, sys_madvise's seal rule,
//! fd_memfd_create, F_ADD_SEALS, memfd_exec_seal_blocks). Reads
//! cases.txt (inputs only) and prints "<id> <result>" per row, in
//! exactly oracle.c's format. diff.py requires byte-identical output.
//!
//! errno names: 0 = success; EINVAL/ENOMEM/EPERM/ESPIPE/EOPNOTSUPP
//! as the kernel returns them (negative u64s in the syscall layer).

use std::env;
use std::fs;
use std::process::exit;

const EINVAL: &str = "EINVAL";
const ENOMEM: &str = "ENOMEM";
const EPERM: &str = "EPERM";
const ESPIPE: &str = "ESPIPE";
const EOPNOTSUPP: &str = "EOPNOTSUPP";

/// sys_mseal's validation, as written in user.rs: flags must be 0,
/// addr page-aligned, len 0 is a no-op, addr+len overflow EINVALs,
/// anything outside the user window or uncommitted ENOMEMs.
fn mseal(
    flags: i64,
    aligned: bool,
    len0: bool,
    overflow: bool,
    inwin: bool,
    endinwin: bool,
    committed: bool,
) -> &'static str {
    if flags != 0 {
        return EINVAL;
    }
    if !aligned {
        return EINVAL;
    }
    if len0 {
        return "0";
    }
    if overflow {
        return EINVAL;
    }
    if !inwin || !endinwin {
        return ENOMEM;
    }
    if !committed {
        return ENOMEM;
    }
    "0"
}

/// The secretmem op gates, as written across user.rs (fd_read,
/// fd_write, fd_pread, fd_pwrite, fd_lseek, fd_ftruncate,
/// sys_fallocate, sys_readahead, sys_sendfile, splice, copy_file_range,
/// the seals fcntls, sys_mmap).
fn secret(op: &str) -> &'static str {
    match op {
        // No read_iter/write_iter upstream.
        "read" | "write" | "read0" | "write0" => EINVAL,
        // No llseek upstream.
        "pread" | "pwrite" | "lseek" => ESPIPE,
        "ftruncate_grow" => "0",
        // secretmem only ever grows.
        "ftruncate_same" | "ftruncate_shrink" => EINVAL,
        // No fallocate op upstream.
        "fallocate" => EOPNOTSUPP,
        // No read path for these movers.
        "readahead" | "sendfile" | "splice_in" | "splice_out" | "copy_in" | "copy_out"
        | "get_seals" | "add_seals" => EINVAL,
        // mmap: only MAP_SHARED upstream; Rustux answers ENODEV
        // for shared file maps (no writeback); PROT_EXEC EPERMs.
        "mmap_priv_r" => EINVAL,
        "mmap_priv_rx" => EPERM,
        "mmap_shared_r" => "ENODEV",
        "mmap_shared_rx" => EPERM,
        _ => "???",
    }
}

fn is_discard(advice: i64) -> bool {
    matches!(advice, 4 | 8 | 9 | 10 | 18)
}

/// sys_madvise's seal rule, as written in user.rs via
/// range_sealed_nowrite: discard advice EPERMs only on a sealed
/// range entry without RNG_W.
fn madvise(advice: i64, sealed: bool, writable: bool) -> &'static str {
    if is_discard(advice) && sealed && !writable {
        return EPERM;
    }
    "0"
}

const F_SEAL_SEAL: u64 = 0x01;
const F_SEAL_SHRINK: u64 = 0x02;
const F_SEAL_GROW: u64 = 0x04;
const F_SEAL_WRITE: u64 = 0x08;
const F_SEAL_FUTURE_WRITE: u64 = 0x10;
const F_SEAL_EXEC: u64 = 0x20;

/// fd_memfd_create's flag gate + birth seals + birth mode, as
/// written in user.rs (NOEXEC_SEAL births mode 0666, plain 0777).
fn mfd_create(flags: u64) -> (String, u64, u64) {
    const MFD_CLOEXEC: u64 = 1;
    const MFD_ALLOW_SEALING: u64 = 2;
    const MFD_NOEXEC_SEAL: u64 = 8;
    const MFD_EXEC: u64 = 16;
    if flags & !(MFD_CLOEXEC | MFD_ALLOW_SEALING | MFD_NOEXEC_SEAL | MFD_EXEC) != 0
        || flags & (MFD_EXEC | MFD_NOEXEC_SEAL) == (MFD_EXEC | MFD_NOEXEC_SEAL)
    {
        return (EINVAL.to_string(), 0, 0);
    }
    let mut seals: u64 = 0;
    if flags & MFD_ALLOW_SEALING == 0 && flags & MFD_NOEXEC_SEAL == 0 {
        seals = F_SEAL_SEAL;
    }
    if flags & MFD_NOEXEC_SEAL != 0 {
        seals |= F_SEAL_EXEC;
    }
    let mode = if flags & MFD_NOEXEC_SEAL != 0 {
        0o666
    } else {
        0o777
    };
    ("0".to_string(), seals, mode)
}

/// memfd_exec_seal_blocks, as written in user.rs
/// (memfd_check_seals_mode, CVE-2026-99579): any exec-bit change
/// while the EXEC seal stands is EPERM.
fn exec_seal_chmod(seals: u64, old_mode: u64, new_mode: u64) -> &'static str {
    if seals & F_SEAL_EXEC != 0 && ((old_mode ^ new_mode) & 0o111) != 0 {
        EPERM
    } else {
        "0"
    }
}

/// F_ADD_SEALS, as written in user.rs (memfd only; EXEC implies the
/// other four seals — CVE-2026-63952's order).
fn add_seals(cur: u64, arg: u64) -> (String, u64) {
    if arg
        & !(F_SEAL_SEAL
            | F_SEAL_SHRINK
            | F_SEAL_GROW
            | F_SEAL_WRITE
            | F_SEAL_FUTURE_WRITE
            | F_SEAL_EXEC)
        != 0
    {
        return (EINVAL.to_string(), cur);
    }
    if cur & F_SEAL_SEAL != 0 {
        return (EPERM.to_string(), cur);
    }
    let mut add = arg;
    if add & F_SEAL_EXEC != 0 {
        add |= F_SEAL_SHRINK | F_SEAL_GROW | F_SEAL_WRITE | F_SEAL_FUTURE_WRITE;
    }
    ("0".to_string(), cur | add)
}

fn main() {
    let args: Vec<String> = env::args().collect();
    if args.len() != 2 {
        eprintln!("usage: port cases.txt");
        exit(2);
    }
    let text = fs::read_to_string(&args[1]).unwrap_or_else(|_| exit(2));
    for line in text.lines() {
        let mut it = line.split_whitespace();
        let (Some(id), Some(kind)) = (it.next(), it.next()) else {
            continue;
        };
        let rest: Vec<&str> = it.collect();
        match kind {
            "mseal" => {
                let v: Vec<i64> = rest.iter().map(|s| s.parse().unwrap_or(0)).collect();
                println!(
                    "{} {}",
                    id,
                    mseal(
                        v[0],
                        v[1] != 0,
                        v[2] != 0,
                        v[3] != 0,
                        v[4] != 0,
                        v[5] != 0,
                        v[6] != 0
                    )
                );
            }
            "secret" => {
                println!("{} {}", id, secret(rest[0]));
            }
            "madvise" => {
                let v: Vec<i64> = rest.iter().map(|s| s.parse().unwrap_or(0)).collect();
                println!("{} {}", id, madvise(v[0], v[1] != 0, v[2] != 0));
            }
            "mfdcreate" => {
                let fl: u64 = rest[0].parse().unwrap_or(0);
                let (e, s, m) = mfd_create(fl);
                println!("{} {}:0x{:02x}:0{:03o}", id, e, s, m);
            }
            "addseals" => {
                let cur: u64 = rest[0].parse().unwrap_or(0);
                let arg: u64 = rest[1].parse().unwrap_or(0);
                let (e, s) = add_seals(cur, arg);
                println!("{} {}:0x{:02x}", id, e, s);
            }
            "chmod" => {
                let v: Vec<u64> = rest.iter().map(|s| s.parse().unwrap_or(0)).collect();
                println!("{} {}", id, exec_seal_chmod(v[0], v[1], v[2]));
            }
            _ => {}
        }
    }
}
