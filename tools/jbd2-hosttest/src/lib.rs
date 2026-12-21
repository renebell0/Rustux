//! Host harness for the ext3 journal rung.
//!
//! The kernel file is compiled verbatim (via `#[path]`) so the tests
//! exercise the exact code that ships in the kernel, not a copy.
//! `klib` is the real dependency (same as the kernel crate), so
//! `klib::crc::crc32c` resolves identically. The block transports
//! the ext2 reader references (`ata`, `ahci`, `virtio`, `nvme`) are
//! stubbed below: they are never called on the host path
//! (`MemIo`/`MemJournal` only), but the modules must exist for
//! `crate::ata::...` to resolve.
//!
//! Run: `cargo test` in this directory. The integration test in
//! `tests/oracle.rs` additionally shells out to Linux's own
//! `mke2fs`/`e2fsck`/`debugfs` (e2fsprogs — already a project build
//! dependency, the Makefile calls `mke2fs`).

#![allow(dead_code)]

#[path = "../../../kernel/src/jbd2.rs"]
pub mod jbd2;

#[path = "../../../kernel/src/ext2.rs"]
pub mod ext2;

pub mod ata {
    pub fn sectors_d(_d: usize) -> u32 {
        0
    }
    pub fn capacity_d(_d: usize) -> u64 {
        0
    }
    pub fn read_d(_lba: u32, _buf: &mut [u8; 512], _d: usize) -> bool {
        false
    }
    pub fn write_d(_lba: u32, _count: u32, _buf: *const u8, _d: usize) -> bool {
        false
    }
}

pub mod ahci {
    pub fn disks() -> u32 {
        0
    }
    pub fn disk_capacity(_i: usize) -> u64 {
        0
    }
    pub fn read_range(_i: usize, _lba: u64, _count: usize, _buf: &mut [u8]) -> bool {
        false
    }
    pub fn write_range(_i: usize, _lba: u64, _count: usize, _buf: &[u8]) -> bool {
        false
    }
}

pub mod virtio {
    pub fn disks() -> u32 {
        0
    }
    pub fn disk_capacity(_i: usize) -> u64 {
        0
    }
    pub fn read_range(_i: usize, _lba: u64, _count: usize, _buf: &mut [u8]) -> bool {
        false
    }
    pub fn write_range(_i: usize, _lba: u64, _count: usize, _buf: &[u8]) -> bool {
        false
    }
    pub fn scsi_disks() -> u32 {
        0
    }
    pub fn scsi_capacity(_i: usize) -> u64 {
        0
    }
    pub fn scsi_read(_i: usize, _lba: u64, _count: usize, _buf: &mut [u8]) -> bool {
        false
    }
    pub fn scsi_write(_i: usize, _lba: u64, _count: usize, _buf: &[u8]) -> bool {
        false
    }
}

pub mod nvme {
    pub fn disks() -> u32 {
        0
    }
    pub fn disk_capacity(_i: usize) -> u64 {
        0
    }
    pub fn read_range(_i: usize, _lba: u64, _count: usize, _buf: &mut [u8]) -> bool {
        false
    }
    pub fn write_range(_i: usize, _lba: u64, _count: usize, _buf: &[u8]) -> bool {
        false
    }
}

/// IEEE crc32 (GPT) via the real klib, !0 seed convention:
/// stored CRC = !klib_crc32_le(data).
pub fn klib_crc32_le(data: &[u8]) -> u32 {
    klib::crc::crc32_le(!0, data)
}
