//! The Rust port of `ref_nvme.c`: the pure NVMe arithmetic from
//! `kernel/src/nvme.rs`, as safe Rust. Every function mirrors its C
//! twin line-for-line, including the quirks (the DSM loop overshoots
//! the last chunk; the doorbell is a ring index, not a counter) and
//! the domain notes in the C file. Unsigned wrapping is explicit
//! (`wrapping_*`) so the port matches C's u64 arithmetic on every
//! input, including out-of-domain ones.

#![forbid(unsafe_code)]

const DBL_BASE: u64 = 0x1000;
const DSM_MAX_RANGES: u64 = 128;
const DSM_RANGE_SECTORS: u64 = 1024;
const WZ_MAX_BLOCKS: u64 = 65536;
const PORT_NSEC_MAX: u64 = 1 << 24;

/// Doorbell offset for qid's submission tail (cq=0) or completion
/// head (cq=1): DBL + (2*qid + cq) * (4 << dstrd).
pub fn nvme_dbl(qid: u64, cq: u64, dstrd: u64) -> u64 {
    DBL_BASE.wrapping_add(
        (2u64.wrapping_mul(qid).wrapping_add(cq)).wrapping_mul(4u64.wrapping_shl(dstrd as u32)),
    )
}

/// Doorbell ring value for a tail/head counter: the index, not the
/// counter — QEMU rejects writes >= qsize as malformed. Size 0 is
/// outside the kernel's domain (queues are 16/32 entries); both
/// sides return 0 instead of dividing by zero.
pub fn nvme_dbl_val(tail: u64, size: u64) -> u64 {
    if size == 0 {
        return 0;
    }
    tail % size
}

/// DSM ranges in one command for `nsec` sectors with `done` already
/// covered: (remaining / 1024) clamped to [1, 128].
pub fn nvme_dsm_ranges(nsec: u64, done: u64) -> u64 {
    let mut r = nsec.wrapping_sub(done) / DSM_RANGE_SECTORS;
    if r < 1 {
        r = 1;
    }
    if r > DSM_MAX_RANGES {
        r = DSM_MAX_RANGES;
    }
    r
}

/// DSM (TRIM) commands needed for `nsec` sectors. Mirrors the
/// kernel loop exactly, overshoot included: a 1500-sector trim
/// takes 2 commands, not ceil(1500/131072) = 1.
pub fn nvme_dsm_cmds(nsec: u64) -> u64 {
    if nsec > PORT_NSEC_MAX {
        return 0;
    }
    let mut done = 0u64;
    let mut cmds = 0u64;
    while done < nsec {
        done += nvme_dsm_ranges(nsec, done) * DSM_RANGE_SECTORS;
        cmds += 1;
    }
    cmds
}

/// Write Zeroes commands needed for `nsec` sectors (65536 blocks
/// per command: cdw12 carries nlb-1 in 16 bits).
pub fn nvme_wz_cmds(nsec: u64) -> u64 {
    if nsec > PORT_NSEC_MAX {
        return 0;
    }
    let mut done = 0u64;
    let mut cmds = 0u64;
    while done < nsec {
        let mut n = nsec - done;
        if n > WZ_MAX_BLOCKS {
            n = WZ_MAX_BLOCKS;
        }
        done += n;
        cmds += 1;
    }
    cmds
}

/// Read/write commands needed for `count` sectors (BATCH = 8: one
/// page of staging, PRP1 only, per command).
pub fn nvme_rw_cmds(count: u64) -> u64 {
    count.wrapping_add(7) / 8
}

/// Decode a completion DW3 into one packed word:
/// cid (bits 0..15) | phase (bit 16) | status field (bits 32..42).
/// The status field is SC+SCT with the phase bit excluded:
/// sf = (dw3 >> 17) & 0x7ff.
pub fn nvme_cq_decode(dw3: u64) -> u64 {
    let d = dw3 & 0xffff_ffff;
    let cid = d & 0xffff;
    let phase = (d >> 16) & 1;
    let sf = (d >> 17) & 0x7ff;
    cid | (phase << 16) | (sf << 32)
}

/// LBA data size from an Identify-Namespace LBAF ldsf byte:
/// 1 << min(ldsf, 15). Only 512 is bound by the driver.
pub fn nvme_lbads(ldsf: u64) -> u64 {
    let s = if ldsf < 15 { ldsf } else { 15 };
    1u64 << s
}

/// Classify an ioctl request number: 0 unknown, 1 ADMIN_CMD,
/// 2 IO_CMD, 3 RESET, 4 SUBSYS_RESET, 5 RESCAN, 6 ID. Both the
/// Linux-encoded numbers and the legacy Rustux spellings classify.
pub fn nvme_ioctl_kind(req: u64) -> u64 {
    match req {
        0x41B5 | 0xC0484E41 => 1,
        0x41B7 | 0xC0484E43 => 2,
        0x4E44 => 3,
        0x4E45 => 4,
        0x4E46 => 5,
        0x4E40 => 6,
        _ => 0,
    }
}
