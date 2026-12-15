//! Rust port of the io_uring sync-engine dispatch table (wrappers.c).
//!
//! Pure transliteration: same support bitmap, same per-op field rules,
//! same errno numbers. Anything that needs the fd layer or user
//! memory (the fd-layer outcomes, -EFAULT on bad pointers) is out of
//! scope here by design — see wrappers.c's header and urtest.c.

pub const EINVAL: i32 = -22;
pub const ENOENT: i32 = -2;
pub const ETIME: i32 = -62;
pub const ECANCELED: i32 = -125;
pub const E2BIG: i32 = -7;
pub const EOPNOTSUPP: i32 = -95;

/// Supported-op bitmap, index == opcode: 63 of 0..=62 (run-656).
pub const SUP: [u8; 63] = [
    1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,
    1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,
];

/// 1 if the sync engine implements `op`, 0 otherwise.
pub fn uring_op_supported(op: i32) -> i32 {
    if !(0..=62).contains(&op) {
        return 0;
    }
    SUP[op as usize] as i32
}

/// Timespec validation shared by TIMEOUT and LINK_TIMEOUT (mirrors
/// `uring_timeout_check`): NULL timespec with count 0 is EINVAL, an
/// out-of-range sec/nsec is EINVAL; returns 0 when the op may run.
fn timeout_check(ts_null: i32, ts_sec: i64, ts_nsec: i64, count: u32) -> i32 {
    if ts_null != 0 {
        return if count == 0 { EINVAL } else { 0 };
    }
    if ts_sec < 0 || ts_nsec < 0 || ts_nsec >= 1_000_000_000 {
        EINVAL
    } else {
        0
    }
}

/// Classify one SQE's fields the way `uring_run`'s arms do, without
/// the fd layer: 0 = fields OK (the op would proceed), -EINVAL for
/// invalid fields, -ENOENT/-ECANCELED/-ETIME for the pure timeout
/// outcomes. Unsupported ops answer -EINVAL like the kernel default arm.
#[allow(clippy::too_many_arguments)]
pub fn uring_op_classify(
    op: i32,
    fd: i32,
    off: i64,
    addr: u64,
    len: u32,
    rwf: u32,
    ioprio: u32,
    bufidx: u32,
    fidx: u32,
    a3: u64,
    ts_null: i32,
    ts_sec: i64,
    ts_nsec: i64,
    posted: u32,
) -> i32 {
    match op {
        0 => {
            if rwf & !0x3f != 0 {
                EINVAL
            } else {
                0
            }
        }
        1 | 2 | 3 | 6 | 9 | 10 | 22 | 23 => 0,
        46 => {
            if off >> 32 != 0 || rwf & !3 != 0 || rwf == 3 {
                EINVAL
            } else if rwf & 2 != 0 {
                EOPNOTSUPP
            } else if off & 0xffff_ffff == 5 && (ioprio != 0 || len != 0 || rwf != 0) {
                EINVAL
            } else {
                0
            }
        }
        49 => {
            if addr != 0 || len != 0 || rwf != 0 || fidx != 0 || a3 != 0 {
                EINVAL
            } else {
                0
            }
        }
        58 => {
            if off != 0 || addr != 0 || a3 != 0 || rwf != 0 || ioprio & !3 != 0 || ioprio & 2 == 0 {
                EINVAL
            } else {
                0
            }
        }
        4 | 5 => 0,
        60 | 61 => {
            if len > 1024 {
                EINVAL
            } else {
                0
            }
        }
        20 => {
            if rwf != 0 || fidx != 0 || len == 0 {
                EINVAL
            } else {
                0
            }
        }
        31 => {
            if rwf != 0 || fidx != 0 || len == 0 {
                EINVAL
            } else if fd <= 0 || fd > 32 || !(0..=65535).contains(&off) {
                E2BIG
            } else if off + fd as i64 > 65536 {
                EINVAL
            } else {
                0
            }
        }
        32 => {
            if rwf != 0 || addr != 0 || len != 0 || off != 0 || fidx != 0 || fd <= 0 || fd > 32 {
                EINVAL
            } else {
                0
            }
        }
        40 => {
            if bufidx != 0 || rwf & !3 != 0 || addr > 1 {
                EINVAL
            } else if addr == 0 && (a3 != 0 || rwf & 1 != 0 || (rwf & 2 == 0 && fidx != 0)) {
                EINVAL
            } else if addr == 1 && len != 0 {
                EINVAL
            } else {
                0
            }
        }
        47 => {
            if ioprio & !0x3d != 0 {
                EINVAL
            } else {
                0
            }
        }
        48 => {
            if ioprio & !0x3d != 0 || off != 0 || fidx != 0 {
                EINVAL
            } else {
                0
            }
        }
        50 => {
            if addr != 0 || bufidx != 0 || a3 != 0 || rwf != 0 {
                EINVAL
            } else if fidx & !0xe100_000f != 0 || fidx & 0xe == 0 {
                EINVAL
            } else if len > 3 || ((len == 1 || len == 2) && fd <= 0) {
                EINVAL
            } else {
                0
            }
        }
        51 | 52 => {
            if len != 0 || rwf != 0 || bufidx != 0 || fidx != 0 {
                EINVAL
            } else if fd & !0x87 != 0 || fd & 3 != 2 || off < 0 {
                EINVAL
            } else if op == 51 && a3 == 0 {
                EINVAL
            } else {
                0
            }
        }
        53 => {
            if fd != 0
                || bufidx != 0
                || fidx != 0
                || off != 0
                || rwf != 0
                || a3 != 0
                || len == 0
                || len > 8
            {
                EINVAL
            } else {
                0
            }
        }
        54 => {
            if off != 0
                || addr != 0
                || len != 0
                || bufidx != 0
                || fidx != 0
                || a3 != 0
                || rwf & !1 != 0
            {
                EINVAL
            } else {
                0
            }
        }
        59 => {
            if off != 0 || rwf != 0 || bufidx != 0 || fidx != 0 || len == 0 || len > 16 {
                EINVAL
            } else {
                0
            }
        }
        7 | 14 => ENOENT,
        8 => {
            if addr != 0 || bufidx != 0 || fidx != 0 || rwf & !7 != 0 {
                EINVAL
            } else {
                0
            }
        }
        11 => {
            let e = timeout_check(ts_null, ts_sec, ts_nsec, len);
            if e != 0 {
                e
            } else if len > 0 && posted >= len {
                0
            } else {
                ETIME
            }
        }
        12 => {
            if rwf & !1 != 0 {
                EINVAL
            } else {
                ENOENT
            }
        }
        13 => {
            if len != 0 || bufidx != 0 || fidx != 0 {
                EINVAL
            } else {
                0
            }
        }
        15 => {
            let e = timeout_check(ts_null, ts_sec, ts_nsec, len);
            if e != 0 {
                e
            } else {
                ECANCELED
            }
        }
        16 => {
            if len != 0 || rwf != 0 || bufidx != 0 || fidx != 0 {
                EINVAL
            } else {
                0
            }
        }
        17 => {
            if bufidx != 0 || rwf != 0 || fidx != 0 {
                EINVAL
            } else {
                0
            }
        }
        18 => {
            if bufidx != 0 || fidx != 0 {
                EINVAL
            } else {
                0
            }
        }
        19 => {
            if off != 0 || addr != 0 || len != 0 || rwf != 0 || bufidx != 0 || fidx != 0 {
                EINVAL
            } else {
                0
            }
        }
        21 => {
            if bufidx != 0 || fidx != 0 {
                EINVAL
            } else {
                0
            }
        }
        24 => {
            if off < 0 || bufidx != 0 || fidx != 0 || rwf > 5 {
                EINVAL
            } else {
                0
            }
        }
        25 => {
            if bufidx != 0 || fidx != 0 || addr & 4095 != 0 || rwf > 23 {
                EINVAL
            } else {
                0
            }
        }
        26 => {
            if ioprio & !5 != 0
                || (ioprio & 4 == 0 && bufidx != 0)
                || (len as i32) < 0
                || fidx >> 16 != 0
            {
                EINVAL
            } else {
                0
            }
        }
        27 => {
            if ioprio & !5 != 0
                || off != 0
                || (ioprio & 4 == 0 && bufidx != 0)
                || fidx != 0
                || (len as i32) < 0
            {
                EINVAL
            } else {
                0
            }
        }
        28 => {
            if bufidx != 0 || fidx != 0 || len < 24 || len > 4096 {
                EINVAL
            } else {
                0
            }
        }
        29 => {
            if bufidx != 0 || fidx != 0 || len < 1 || len > 3 {
                EINVAL
            } else {
                0
            }
        }
        30 => {
            if bufidx != 0 || off != -1 || addr != u64::MAX || rwf & !0xf != 0 {
                EINVAL
            } else {
                0
            }
        }
        33 => {
            if bufidx != 0 || off != 0 || addr != 0 || rwf & !0xf != 0 {
                EINVAL
            } else {
                0
            }
        }
        34 => {
            if off != 0 || addr != 0 || rwf != 0 || bufidx != 0 || fidx != 0 {
                EINVAL
            } else {
                0
            }
        }
        35 => {
            if bufidx != 0 || fidx != 0 || rwf & !7 != 0 {
                EINVAL
            } else {
                0
            }
        }
        36 => {
            if bufidx != 0 || fidx != 0 || rwf & !0x200 != 0 {
                EINVAL
            } else {
                0
            }
        }
        37 => {
            if bufidx != 0 || fidx != 0 || off != 0 {
                EINVAL
            } else {
                0
            }
        }
        38 => {
            if bufidx != 0 || fidx != 0 {
                EINVAL
            } else {
                0
            }
        }
        39 => {
            if bufidx != 0 || fidx != 0 {
                EINVAL
            } else {
                0
            }
        }
        41 => {
            if bufidx != 0 || fidx != 0 {
                EINVAL
            } else {
                0
            }
        }
        42 => {
            if bufidx != 0 || fidx != 0 {
                EINVAL
            } else {
                0
            }
        }
        43 => {
            if rwf != 0 || bufidx != 0 || fidx != 0 {
                EINVAL
            } else {
                0
            }
        }
        44 => {
            if rwf != 0 || bufidx != 0 || fidx != 0 {
                EINVAL
            } else {
                0
            }
        }
        45 => {
            if addr != 0 || rwf != 0 || bufidx != 0 || fidx != 0 {
                EINVAL
            } else {
                0
            }
        }
        55 => {
            if addr != 0 || len != 0 || rwf != 0 || bufidx != 0 || fidx != 0 || off < 0 {
                EINVAL
            } else {
                0
            }
        }
        56 => {
            if len != 0 || rwf != 0 || bufidx != 0 || fidx != 0 {
                EINVAL
            } else {
                0
            }
        }
        57 => {
            if addr != 0 || off != 0 || rwf != 0 || bufidx != 0 || fidx != 0 {
                EINVAL
            } else {
                0
            }
        }
        62 => {
            if fd != 0 || off != 0 || a3 != 0 || fidx != 0 {
                EINVAL
            } else {
                0
            }
        }
        _ => EINVAL,
    }
}
