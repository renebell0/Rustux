//! C ABI for `ref_nvme.c`: drop-in replacements with the original names and signatures, generated
//! by rust-anything from `rust-anything.json`. All of the crate's `unsafe` code lives in this file.

pub mod port;

/// `uint64_t nvme_dbl(uint64_t qid, uint64_t cq, uint64_t dstrd)` (`ref_nvme.c:27`).
#[cfg(not(feature = "shadow"))]
// SAFETY: exported under the C name it replaces: link it instead of the original object.
#[unsafe(no_mangle)]
pub extern "C" fn nvme_dbl(qid: u64, cq: u64, dstrd: u64) -> u64 {
    port::nvme_dbl(qid, cq, dstrd)
}

/// `nvme_dbl` as `rust_anything_nvme_dbl`, for shadow builds beside the original.
// SAFETY: a name no C code defines.
#[unsafe(no_mangle)]
pub extern "C" fn rust_anything_nvme_dbl(qid: u64, cq: u64, dstrd: u64) -> u64 {
    port::nvme_dbl(qid, cq, dstrd)
}

/// `uint64_t nvme_dbl_val(uint64_t tail, uint64_t size)` (`ref_nvme.c:35`).
#[cfg(not(feature = "shadow"))]
// SAFETY: exported under the C name it replaces: link it instead of the original object.
#[unsafe(no_mangle)]
pub extern "C" fn nvme_dbl_val(tail: u64, size: u64) -> u64 {
    port::nvme_dbl_val(tail, size)
}

/// `nvme_dbl_val` as `rust_anything_nvme_dbl_val`, for shadow builds beside the original.
// SAFETY: a name no C code defines.
#[unsafe(no_mangle)]
pub extern "C" fn rust_anything_nvme_dbl_val(tail: u64, size: u64) -> u64 {
    port::nvme_dbl_val(tail, size)
}

/// `uint64_t nvme_dsm_ranges(uint64_t nsec, uint64_t done)` (`ref_nvme.c:44`).
#[cfg(not(feature = "shadow"))]
// SAFETY: exported under the C name it replaces: link it instead of the original object.
#[unsafe(no_mangle)]
pub extern "C" fn nvme_dsm_ranges(nsec: u64, done: u64) -> u64 {
    port::nvme_dsm_ranges(nsec, done)
}

/// `nvme_dsm_ranges` as `rust_anything_nvme_dsm_ranges`, for shadow builds beside the original.
// SAFETY: a name no C code defines.
#[unsafe(no_mangle)]
pub extern "C" fn rust_anything_nvme_dsm_ranges(nsec: u64, done: u64) -> u64 {
    port::nvme_dsm_ranges(nsec, done)
}

/// `uint64_t nvme_dsm_cmds(uint64_t nsec)` (`ref_nvme.c:58`).
#[cfg(not(feature = "shadow"))]
// SAFETY: exported under the C name it replaces: link it instead of the original object.
#[unsafe(no_mangle)]
pub extern "C" fn nvme_dsm_cmds(nsec: u64) -> u64 {
    port::nvme_dsm_cmds(nsec)
}

/// `nvme_dsm_cmds` as `rust_anything_nvme_dsm_cmds`, for shadow builds beside the original.
// SAFETY: a name no C code defines.
#[unsafe(no_mangle)]
pub extern "C" fn rust_anything_nvme_dsm_cmds(nsec: u64) -> u64 {
    port::nvme_dsm_cmds(nsec)
}

/// `uint64_t nvme_wz_cmds(uint64_t nsec)` (`ref_nvme.c:72`).
#[cfg(not(feature = "shadow"))]
// SAFETY: exported under the C name it replaces: link it instead of the original object.
#[unsafe(no_mangle)]
pub extern "C" fn nvme_wz_cmds(nsec: u64) -> u64 {
    port::nvme_wz_cmds(nsec)
}

/// `nvme_wz_cmds` as `rust_anything_nvme_wz_cmds`, for shadow builds beside the original.
// SAFETY: a name no C code defines.
#[unsafe(no_mangle)]
pub extern "C" fn rust_anything_nvme_wz_cmds(nsec: u64) -> u64 {
    port::nvme_wz_cmds(nsec)
}

/// `uint64_t nvme_rw_cmds(uint64_t count)` (`ref_nvme.c:90`).
#[cfg(not(feature = "shadow"))]
// SAFETY: exported under the C name it replaces: link it instead of the original object.
#[unsafe(no_mangle)]
pub extern "C" fn nvme_rw_cmds(count: u64) -> u64 {
    port::nvme_rw_cmds(count)
}

/// `nvme_rw_cmds` as `rust_anything_nvme_rw_cmds`, for shadow builds beside the original.
// SAFETY: a name no C code defines.
#[unsafe(no_mangle)]
pub extern "C" fn rust_anything_nvme_rw_cmds(count: u64) -> u64 {
    port::nvme_rw_cmds(count)
}

/// `uint64_t nvme_cq_decode(uint64_t dw3)` (`ref_nvme.c:98`).
#[cfg(not(feature = "shadow"))]
// SAFETY: exported under the C name it replaces: link it instead of the original object.
#[unsafe(no_mangle)]
pub extern "C" fn nvme_cq_decode(dw3: u64) -> u64 {
    port::nvme_cq_decode(dw3)
}

/// `nvme_cq_decode` as `rust_anything_nvme_cq_decode`, for shadow builds beside the original.
// SAFETY: a name no C code defines.
#[unsafe(no_mangle)]
pub extern "C" fn rust_anything_nvme_cq_decode(dw3: u64) -> u64 {
    port::nvme_cq_decode(dw3)
}

/// `uint64_t nvme_lbads(uint64_t ldsf)` (`ref_nvme.c:108`).
#[cfg(not(feature = "shadow"))]
// SAFETY: exported under the C name it replaces: link it instead of the original object.
#[unsafe(no_mangle)]
pub extern "C" fn nvme_lbads(ldsf: u64) -> u64 {
    port::nvme_lbads(ldsf)
}

/// `nvme_lbads` as `rust_anything_nvme_lbads`, for shadow builds beside the original.
// SAFETY: a name no C code defines.
#[unsafe(no_mangle)]
pub extern "C" fn rust_anything_nvme_lbads(ldsf: u64) -> u64 {
    port::nvme_lbads(ldsf)
}

/// `uint64_t nvme_ioctl_kind(uint64_t req)` (`ref_nvme.c:116`).
#[cfg(not(feature = "shadow"))]
// SAFETY: exported under the C name it replaces: link it instead of the original object.
#[unsafe(no_mangle)]
pub extern "C" fn nvme_ioctl_kind(req: u64) -> u64 {
    port::nvme_ioctl_kind(req)
}

/// `nvme_ioctl_kind` as `rust_anything_nvme_ioctl_kind`, for shadow builds beside the original.
// SAFETY: a name no C code defines.
#[unsafe(no_mangle)]
pub extern "C" fn rust_anything_nvme_ioctl_kind(req: u64) -> u64 {
    port::nvme_ioctl_kind(req)
}
