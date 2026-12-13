// e1000_ref.c — datasheet-derived reference for the e1000 conformance
// port (run-585). The "original" here is not a C file from upstream
// (~/linux-ref does not exist on this machine) but the Intel 82574
// GbE Controller Family Datasheet rev 3.3 (Feb 2013) itself: every
// constant below is a bit number from its register tables, and every
// function is the pure register/descriptor math the kernel's
// e1000.rs helpers (rctl_val, tctl_val, tipg_val, ivar_val,
// rx_desc_ok, msix_msg, tx_cmd) must reproduce bit-for-bit.
// The Rust port lives in rust/e1000_ref-rs/src/port.rs; `record`
// captures these functions' outputs and `diff` replays them against
// the port. Boundary cases ride in extra-cases.jsonl.
#include <stdint.h>

// RCTL (sec 10.2.5.1): EN bit 1, UPE bit 3, MPE bit 4, BAM bit 15,
// SECRC bit 26 (strip Ethernet CRC — FCS not DMA'd, not counted).
int64_t e1000_rctl(void) {
    return (1 << 1) | (1 << 3) | (1 << 4) | (1 << 15) | (1 << 26);
}

// TCTL (sec 10.2.6.1): EN bit 1, PSP bit 3, CT 0x10<<4, COLD 0x40<<12.
int64_t e1000_tctl(void) {
    return (1 << 1) | (1 << 3) | (0x10 << 4) | (0x40 << 12);
}

// TIPG (sec 10.2.6.2): IPGT 10, IPGR1 8<<10, IPGR2 6<<20.
int64_t e1000_tipg(void) {
    return 10 | (8 << 10) | (6 << 20);
}

// Legacy TX descriptor command: EOP 0x01, IFCS 0x02, RS 0x08.
int64_t e1000_tx_cmd(void) {
    return 0x01 | 0x02 | 0x08;
}

// IVAR (sec 10.2.4.9): entry 0 = RxQ0 vector (bits 2:0, bit 3
// valid), entry 4 = Other vector (bits 18:16, bit 19 valid).
// Vectors are 3-bit (0..=4 in MSI-X mode); wider inputs are masked.
int64_t e1000_ivar(int64_t rx_vec, int64_t other_vec) {
    return (rx_vec & 7) | 0x8 | ((other_vec & 7) << 16) | (1 << 19);
}

// MSI-X message address low (PCI spec): 0xFEE00000 | dest<<12;
// dest is the 8-bit LAPIC ID.
int64_t e1000_msix_addr_lo(int64_t dest) {
    return (int64_t)(0xFEE00000u | ((uint32_t)(dest & 0xFF) << 12));
}

// MSI-X message data: the 8-bit IDT vector.
int64_t e1000_msix_data(int64_t vec) {
    return vec & 0xFF;
}

// Device-written RX descriptor validation (CVE-2009-1385 class):
// complete (EOP, sta bit 1), >= 14 bytes, fits the 2048-byte buffer.
int64_t e1000_rx_ok(int64_t sta, int64_t len) {
    return ((sta & 0x02) != 0 && len >= 14 && len <= 2048) ? 1 : 0;
}

// Next TX/RX ring tail: (tail+1) % n; -1 outside the valid domain.
int64_t e1000_ring_next(int64_t tail, int64_t n) {
    if (n <= 0 || tail < 0 || tail >= n) return -1;
    return (tail + 1) % n;
}
