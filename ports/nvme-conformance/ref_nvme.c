// ref_nvme.c — C reference for the pure NVMe arithmetic in
// kernel/src/nvme.rs (run-586, rung 90). Every function mirrors one
// kernel formula line-for-line, including its quirks (the DSM loop
// overshoots the last chunk; the doorbell is a ring index, not a
// counter). The rust-anything port in rust/wrappers-rs must match
// these on every recorded case.
//
// Domain notes (shared with the Rust port):
// - dstrd is the probe-clamped doorbell stride, 0..15 in the kernel.
//   The formula itself is total on u64 (wrapping x86 semantics).
// - nvme_dsm_cmds / nvme_wz_cmds take nsec <= 2^24 (8 GiB of 512B
//   sectors). The kernel bounds nsec by the disk size before it
//   ever loops, so a larger nsec issues 0 commands there too; both
//   sides return 0 past the domain instead of spinning.

#include <stdint.h>

#define DBL_BASE 0x1000ULL
#define DSM_MAX_RANGES 128ULL
#define DSM_RANGE_SECTORS 1024ULL
#define WZ_MAX_BLOCKS 65536ULL
#define DSM_CMD_MAX_SECTORS (DSM_MAX_RANGES * DSM_RANGE_SECTORS)
#define PORT_NSEC_MAX (1ULL << 24)

/// Doorbell offset for qid's submission tail (cq=0) or completion
/// head (cq=1): DBL + (2*qid + cq) * (4 << dstrd).
uint64_t nvme_dbl(uint64_t qid, uint64_t cq, uint64_t dstrd) {
    return DBL_BASE + (2 * qid + cq) * (4ULL << dstrd);
}

/// Doorbell ring value for a tail/head counter: the index, not the
/// counter — QEMU rejects writes >= qsize as malformed. Size 0 is
/// outside the kernel's domain (queues are 16/32 entries); both
/// sides return 0 instead of dividing by zero.
uint64_t nvme_dbl_val(uint64_t tail, uint64_t size) {
    if (size == 0) {
        return 0;
    }
    return tail % size;
}

/// DSM ranges in one command for `nsec` sectors with `done` already
/// covered: (remaining / 1024) clamped to [1, 128].
uint64_t nvme_dsm_ranges(uint64_t nsec, uint64_t done) {
    uint64_t r = (nsec - done) / DSM_RANGE_SECTORS;
    if (r < 1) {
        r = 1;
    }
    if (r > DSM_MAX_RANGES) {
        r = DSM_MAX_RANGES;
    }
    return r;
}

/// DSM (TRIM) commands needed for `nsec` sectors. Mirrors the
/// kernel loop exactly, overshoot included: a 1500-sector trim
/// takes 2 commands, not ceil(1500/131072) = 1.
uint64_t nvme_dsm_cmds(uint64_t nsec) {
    if (nsec > PORT_NSEC_MAX) {
        return 0;
    }
    uint64_t done = 0, cmds = 0;
    while (done < nsec) {
        done += nvme_dsm_ranges(nsec, done) * DSM_RANGE_SECTORS;
        cmds++;
    }
    return cmds;
}

/// Write Zeroes commands needed for `nsec` sectors (65536 blocks
/// per command: cdw12 carries nlb-1 in 16 bits).
uint64_t nvme_wz_cmds(uint64_t nsec) {
    if (nsec > PORT_NSEC_MAX) {
        return 0;
    }
    uint64_t done = 0, cmds = 0;
    while (done < nsec) {
        uint64_t n = nsec - done;
        if (n > WZ_MAX_BLOCKS) {
            n = WZ_MAX_BLOCKS;
        }
        done += n;
        cmds++;
    }
    return cmds;
}

/// Read/write commands needed for `count` sectors (BATCH = 8: one
/// page of staging, PRP1 only, per command).
uint64_t nvme_rw_cmds(uint64_t count) {
    return (count + 7) / 8;
}

/// Decode a completion DW3 into one packed word:
/// cid (bits 0..15) | phase (bit 16) | status field (bits 32..42).
/// The status field is SC+SCT with the phase bit excluded:
/// sf = (dw3 >> 17) & 0x7ff.
uint64_t nvme_cq_decode(uint64_t dw3) {
    uint64_t d = dw3 & 0xffffffffULL;
    uint64_t cid = d & 0xffffULL;
    uint64_t phase = (d >> 16) & 1ULL;
    uint64_t sf = (d >> 17) & 0x7ffULL;
    return cid | (phase << 16) | (sf << 32);
}

/// LBA data size from an Identify-Namespace LBAF ldsf byte:
/// 1 << min(ldsf, 15). Only 512 is bound by the driver.
uint64_t nvme_lbads(uint64_t ldsf) {
    uint64_t s = ldsf < 15 ? ldsf : 15;
    return 1ULL << s;
}

/// Classify an ioctl request number: 0 unknown, 1 ADMIN_CMD,
/// 2 IO_CMD, 3 RESET, 4 SUBSYS_RESET, 5 RESCAN, 6 ID. Both the
/// Linux-encoded numbers and the legacy Rustux spellings classify.
uint64_t nvme_ioctl_kind(uint64_t req) {
    switch (req) {
    case 0x41B5ULL:
    case 0xC0484E41ULL:
        return 1;
    case 0x41B7ULL:
    case 0xC0484E43ULL:
        return 2;
    case 0x4E44ULL:
        return 3;
    case 0x4E45ULL:
        return 4;
    case 0x4E46ULL:
        return 5;
    case 0x4E40ULL:
        return 6;
    default:
        return 0;
    }
}

#ifdef NVME_REF_MAIN
#include <stdio.h>
static int fails = 0;
static void check(int ok, const char *what) {
    printf("ref_nvme: %-28s %s\n", what, ok ? "ok" : "FAIL");
    if (!ok) {
        fails++;
    }
}
int main(void) {
    check(nvme_dbl(0, 0, 0) == 0x1000, "dbl admin sq dstrd0");
    check(nvme_dbl(0, 1, 0) == 0x1004, "dbl admin cq dstrd0");
    check(nvme_dbl(1, 0, 0) == 0x1008, "dbl io sq dstrd0");
    check(nvme_dbl(1, 1, 4) == 0x1000 + 3 * 64, "dbl io cq dstrd4");
    check(nvme_dbl_val(32, 32) == 0, "dbl val wraps to 0");
    check(nvme_dbl_val(33, 32) == 1, "dbl val wraps to 1");
    check(nvme_dbl_val(5, 0) == 0, "dbl val size 0");
    check(nvme_dsm_ranges(1500, 0) == 1, "dsm ranges 1500/0");
    check(nvme_dsm_ranges(1500, 1024) == 1, "dsm ranges 1500/1024");
    check(nvme_dsm_ranges(200000, 0) == 128, "dsm ranges clamp 128");
    check(nvme_dsm_cmds(0) == 0, "dsm cmds 0");
    check(nvme_dsm_cmds(1024) == 1, "dsm cmds 1024");
    check(nvme_dsm_cmds(1500) == 2, "dsm cmds 1500 overshoot");
    check(nvme_dsm_cmds(131072) == 1, "dsm cmds 131072");
    check(nvme_dsm_cmds(131073) == 2, "dsm cmds 131073");
    check(nvme_wz_cmds(0) == 0, "wz cmds 0");
    check(nvme_wz_cmds(65536) == 1, "wz cmds 65536");
    check(nvme_wz_cmds(65537) == 2, "wz cmds 65537");
    check(nvme_rw_cmds(0) == 0, "rw cmds 0");
    check(nvme_rw_cmds(8) == 1, "rw cmds 8");
    check(nvme_rw_cmds(9) == 2, "rw cmds 9");
    check(nvme_cq_decode(0x00010000) == (1ULL << 16),
          "cq decode phase only");
    check(nvme_cq_decode(0x0000002a) == 0x2a, "cq decode cid only");
    check(nvme_cq_decode(0x00020000 | 0x5) == (1ULL << 32) | 5,
          "cq decode sf=1 cid=5");
    check(nvme_lbads(9) == 512, "lbads 2^9");
    check(nvme_lbads(0) == 1, "lbads 2^0");
    check(nvme_lbads(15) == 32768, "lbads clamp 15");
    check(nvme_lbads(255) == 32768, "lbads clamp 255");
    check(nvme_ioctl_kind(0xC0484E41) == 1, "ioctl linux admin");
    check(nvme_ioctl_kind(0x41B5) == 1, "ioctl legacy admin");
    check(nvme_ioctl_kind(0xC0484E43) == 2, "ioctl linux io");
    check(nvme_ioctl_kind(0x41B7) == 2, "ioctl legacy io");
    check(nvme_ioctl_kind(0x4E44) == 3, "ioctl reset");
    check(nvme_ioctl_kind(0x4E45) == 4, "ioctl subsys reset");
    check(nvme_ioctl_kind(0x4E46) == 5, "ioctl rescan");
    check(nvme_ioctl_kind(0x4E40) == 6, "ioctl id");
    check(nvme_ioctl_kind(0xC0484E42) == 0, "ioctl near-miss 0x42");
    check(nvme_ioctl_kind(0x2285) == 0, "ioctl sg_io unknown");
    printf("ref_nvme: %d failures\n", fails);
    return fails;
}
#endif
