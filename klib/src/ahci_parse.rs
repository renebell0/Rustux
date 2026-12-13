//! AHCI/SATA pure model — the spec-shaped half of `kernel/src/ahci.rs`.
//!
//! Everything here is pure arithmetic over register/IDENTIFY bytes, so
//! it lives in klib (no MMIO, no allocator) and is proven against an
//! independent C reference in `ports/ahci/` (record/diff/gate).
//!
//! Sources: Serial ATA AHCI 1.3.1 §3.1.1 (CAP), §3.1.2 (GHC),
//! §3.1.11 (BOHC), §3.3.8 (PxCMD), §4.2.2/§4.2.3 (command list/table),
//! §10.3 (port bring-up); ATA8-ACS IDENTIFY DEVICE words 60-61
//! (LBA28), 83 bit 10 (LBA48 supported), 100-103 (LBA48 count).
//! Bit positions cross-checked against Linux `drivers/ata/ahci.c`
//! (`HOST_CAP_*`, `HOST_CTL`/`HOST_RESET`, `PORT_CMD_SPIN_UP`).

/// Decoded HBA Capabilities register (AHCI 1.3.1 §3.1.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CapInfo {
    /// Number of ports (CAP bits 4:0, plus one).
    pub n_ports: u32,
    /// Number of command slots (CAP bits 12:8, plus one).
    pub n_cmd_slots: u32,
    /// Staggered spin-up (bit 27): ports start spun down, the
    /// driver must set PxCMD.SUD before the link comes up.
    pub sss: bool,
    /// 64-bit DMA addressing (bit 31).
    pub s64a: bool,
    /// Native Command Queuing (bit 30).
    pub ncq: bool,
    /// Command List Override (bit 24).
    pub clo: bool,
    /// Port Multiplier support (bit 17).
    pub pmp: bool,
    /// BIOS/OS handoff supported, CAP2 bit 0 (AHCI 1.3.1 §3.1.10).
    pub boh: bool,
}

/// Decode CAP (and CAP2's BOH bit) into [`CapInfo`].
pub fn cap_decode(cap: u32, cap2: u32) -> CapInfo {
    CapInfo {
        n_ports: (cap & 0x1f) + 1,
        n_cmd_slots: ((cap >> 8) & 0x1f) + 1,
        sss: cap & (1 << 27) != 0,
        s64a: cap & (1 << 31) != 0,
        ncq: cap & (1 << 30) != 0,
        clo: cap & (1 << 24) != 0,
        pmp: cap & (1 << 17) != 0,
        boh: cap2 & 1 != 0,
    }
}

/// Sector count from a 512-byte IDENTIFY DEVICE page, or `None`
/// when the device reports no addressable sectors.
///
/// ATA8-ACS: word 83 bit 10 says LBA48 is supported; words 100-103
/// then hold the 48-bit count. Without LBA48 the 28-bit count in
/// words 60-61 applies. A zero count in both is no disk (Linux
/// `ata_id_n_sectors` follows the same order).
pub fn parse_identify(ident: &[u8; 512]) -> Option<u64> {
    let w = |i: usize| u16::from_le_bytes([ident[i * 2], ident[i * 2 + 1]]) as u64;
    let lba48_supported = w(83) & (1 << 10) != 0;
    if lba48_supported {
        let lba48 = w(100) | (w(101) << 16) | (w(102) << 32) | (w(103) << 48);
        if lba48 != 0 {
            return Some(lba48);
        }
    }
    let lba28 = w(60) | (w(61) << 16);
    if lba28 != 0 {
        Some(lba28)
    } else {
        None
    }
}

/// PRDT byte-count field for a data transfer of `count_sectors`
/// sectors: `(bytes - 1)` masked to the 22-bit DBC field (AHCI
/// §4.2.3.3). `count_sectors == 0` is a non-data command: no PRDT.
/// Wrapping arithmetic matches the C reference's `uint32_t`.
pub fn prdt_dbc(count_sectors: u32) -> u32 {
    if count_sectors == 0 {
        0
    } else {
        count_sectors.wrapping_mul(512).wrapping_sub(1) & 0x3f_ffff
    }
}

/// Register Host-to-Device FIS for one ATA command (AHCI §4.2.2,
/// SATA FIS type 0x27): C=1, LBA48 fields, LBA mode bit, 16-bit
/// sector count. Byte-identical to the FIS `ahci::issue` builds.
pub fn fis_reg_h2d(cmd: u8, lba: u64, count: u16) -> [u8; 20] {
    let mut f = [0u8; 20];
    f[0] = 0x27; // FIS_TYPE_REG_H2D
    f[1] = 0x80; // C = 1 (command)
    f[2] = cmd;
    f[4] = (lba & 0xff) as u8;
    f[5] = ((lba >> 8) & 0xff) as u8;
    f[6] = ((lba >> 16) & 0xff) as u8;
    f[7] = 0x40; // LBA mode
    f[8] = ((lba >> 24) & 0xff) as u8;
    f[9] = ((lba >> 32) & 0xff) as u8;
    f[10] = ((lba >> 40) & 0xff) as u8;
    f[12] = (count & 0xff) as u8;
    f[13] = ((count >> 8) & 0xff) as u8;
    f
}

/// ATA model string (IDENTIFY words 27-46): each word is stored
/// big-endian on the wire, so the two bytes swap (ATA8-ACS §7.16).
/// Returned raw, including trailing spaces — callers trim.
pub fn model_string(ident: &[u8; 512]) -> [u8; 40] {
    let mut out = [0u8; 40];
    for i in 0..20 {
        let w = 27 + i;
        out[i * 2] = ident[w * 2 + 1];
        out[i * 2 + 1] = ident[w * 2];
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ident_with(words: &[(usize, u16)]) -> [u8; 512] {
        let mut b = [0u8; 512];
        for &(i, v) in words {
            b[i * 2] = (v & 0xff) as u8;
            b[i * 2 + 1] = ((v >> 8) & 0xff) as u8;
        }
        b
    }

    #[test]
    fn cap_decode_fields() {
        // NP=5 (6 ports), NCS=31 (32 slots), SSS+S64A+NCQ+CLO set.
        let cap = 5 | (31 << 8) | (1 << 27) | (1 << 30) | (1 << 31) | (1 << 24);
        let c = cap_decode(cap, 1);
        assert_eq!(c.n_ports, 6);
        assert_eq!(c.n_cmd_slots, 32);
        assert!(c.sss && c.s64a && c.ncq && c.clo && c.boh);
        assert!(!c.pmp);
        let c0 = cap_decode(0, 0);
        assert_eq!((c0.n_ports, c0.n_cmd_slots), (1, 1));
        assert!(!c0.sss && !c0.s64a && !c0.ncq && !c0.clo && !c0.boh);
    }

    #[test]
    fn identify_lba48_preferred() {
        let b = ident_with(&[
            (83, 1 << 10),
            (60, 0x1234),
            (61, 0x5678),
            (100, 0x9abc),
            (101, 0xdef0),
            (102, 0x1111),
            (103, 0x2222),
        ]);
        assert_eq!(parse_identify(&b), Some(0x2222_1111_def0_9abc));
    }

    #[test]
    fn identify_lba48_flag_clear_uses_lba28() {
        // LBA48 words present but the support bit clear: Linux
        // ignores them (words 100-103 are reserved then).
        let b = ident_with(&[(60, 0xffff), (61, 0x0fff), (100, 0x9abc), (103, 0x2222)]);
        assert_eq!(parse_identify(&b), Some(0x0fff_ffff));
    }

    #[test]
    fn identify_lba48_zero_falls_back_to_lba28() {
        let b = ident_with(&[(83, 1 << 10), (60, 0x1000), (61, 0)]);
        assert_eq!(parse_identify(&b), Some(0x1000));
    }

    #[test]
    fn identify_zero_is_none() {
        let b = ident_with(&[(83, 1 << 10)]);
        assert_eq!(parse_identify(&b), None);
        assert_eq!(parse_identify(&[0u8; 512]), None);
    }

    #[test]
    fn identify_over_2tb() {
        // 2^32 sectors = 2 TiB: the old u32 DISK_SECTORS truncated
        // this to 0. The u64 parse keeps it.
        let b = ident_with(&[(83, 1 << 10), (100, 0), (101, 0), (102, 1), (103, 0)]);
        assert_eq!(parse_identify(&b), Some(1 << 32));
    }

    #[test]
    fn prdt_dbc_edges() {
        assert_eq!(prdt_dbc(0), 0);
        assert_eq!(prdt_dbc(1), 511);
        assert_eq!(prdt_dbc(8), 4095);
        // 65536 sectors would wrap the 22-bit field; the driver
        // never issues it (BATCH=8), the mask still bounds it.
        assert_eq!(prdt_dbc(65536), 0x3f_ffff);
    }

    #[test]
    fn fis_layout() {
        let f = fis_reg_h2d(0x25, 0x112233445566, 8);
        assert_eq!(f[0], 0x27);
        assert_eq!(f[1], 0x80);
        assert_eq!(f[2], 0x25);
        assert_eq!(f[3], 0);
        assert_eq!(&f[4..8], &[0x66, 0x55, 0x44, 0x40]);
        assert_eq!(&f[8..11], &[0x33, 0x22, 0x11]);
        assert_eq!(f[11], 0);
        assert_eq!(&f[12..14], &[8, 0]);
        assert_eq!(&f[14..20], &[0; 6]);
    }

    #[test]
    fn model_byteswap() {
        // Wire order is swapped per word (Linux ata_id_string):
        // bytes 'B','A' in the buffer read back as "AB".
        let mut b = [0u8; 512];
        b[27 * 2] = b'B';
        b[27 * 2 + 1] = b'A';
        b[28 * 2] = b'D';
        b[28 * 2 + 1] = b'C';
        let m = model_string(&b);
        assert_eq!(&m[0..4], b"ABCD");
        assert_eq!(&m[4..40], &[0u8; 36]);
    }
}
