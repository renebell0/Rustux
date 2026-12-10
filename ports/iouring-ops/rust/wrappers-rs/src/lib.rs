#![allow(clippy::all)]
mod port;

#[no_mangle]
pub extern "C" fn uring_op_supported(op: i32) -> i32 {
    port::uring_op_supported(op)
}

#[no_mangle]
#[allow(clippy::too_many_arguments)]
pub extern "C" fn uring_op_classify(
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
    port::uring_op_classify(
        op, fd, off, addr, len, rwf, ioprio, bufidx, fidx, a3, ts_null, ts_sec, ts_nsec, posted,
    )
}
