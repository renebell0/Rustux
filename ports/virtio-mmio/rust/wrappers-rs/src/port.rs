//! Differential Rust port of the virtio-mmio device-side model:
//! core/mmio_model.inc (virtio spec 1.x section 4.2, see SPEC.md).
//!
//! Model notes:
//! - All addresses inside the model are ring-memory offsets (u64),
//!   never host pointers, so digests are pointer-free.
//! - C `uint32_t`/`uint64_t` arithmetic is wrapping; every place the
//!   C side can wrap uses wrapping_* here (config offsets are the
//!   one guarded case: the C side compares in u64-safe form, mirrored
//!   with a checked bound, see read/write).
//! - The queue processor mirrors the C walk exactly: a bad descriptor
//!   poisons the request but the walk continues so the status byte
//!   still gets written; the device never stalls the queue.

pub const MMIO_MAGIC: u32 = 0x7472_6976;
pub const MMIO_VERSION: u32 = 2;
pub const MMIO_VENDOR: u32 = 0x1af4;
pub const MMIO_DEV_BLK: u32 = 2;

pub const MMIO_R_MAGIC: u32 = 0x000;
pub const MMIO_R_VERSION: u32 = 0x004;
pub const MMIO_R_DEVID: u32 = 0x008;
pub const MMIO_R_VENDOR: u32 = 0x00c;
pub const MMIO_R_DFEAT: u32 = 0x010;
pub const MMIO_R_DFEATSEL: u32 = 0x014;
pub const MMIO_R_GFEAT: u32 = 0x020;
pub const MMIO_R_GFEATSEL: u32 = 0x024;
pub const MMIO_R_QSEL: u32 = 0x030;
pub const MMIO_R_QNUMMAX: u32 = 0x034;
pub const MMIO_R_QNUM: u32 = 0x038;
pub const MMIO_R_QREADY: u32 = 0x044;
pub const MMIO_R_QNOTIFY: u32 = 0x050;
pub const MMIO_R_IRQST: u32 = 0x060;
pub const MMIO_R_IRQACK: u32 = 0x064;
pub const MMIO_R_STATUS: u32 = 0x070;
pub const MMIO_R_QDESCLO: u32 = 0x080;
pub const MMIO_R_QDESCHI: u32 = 0x084;
pub const MMIO_R_QDRVLO: u32 = 0x090;
pub const MMIO_R_QDRVHI: u32 = 0x094;
pub const MMIO_R_QDEVLO: u32 = 0x0a0;
pub const MMIO_R_QDEVHI: u32 = 0x0a4;
pub const MMIO_R_CFGGEN: u32 = 0x0fc;
pub const MMIO_R_CFG: u32 = 0x100;

pub const MMIO_S_ACK: u32 = 1;
pub const MMIO_S_DRV: u32 = 2;
pub const MMIO_S_DRVOK: u32 = 4;
pub const MMIO_S_FEATOK: u32 = 8;
pub const MMIO_S_FAILED: u32 = 0x80;

pub const MMIO_IRQ_USED: u32 = 1;
pub const MMIO_IRQ_CFG: u32 = 2;

pub const MMIO_F_BLK_FLUSH: u32 = 1 << 9;
pub const MMIO_F_BLK_DISCARD: u32 = 1 << 13;
pub const MMIO_F_VERSION_1: u32 = 1; // page 1 bit 0 = feature 32

pub const MMIO_BLK_T_IN: u32 = 0;
pub const MMIO_BLK_T_OUT: u32 = 1;
pub const MMIO_BLK_T_FLUSH: u32 = 4;
pub const MMIO_BLK_S_OK: u32 = 0;
pub const MMIO_BLK_S_IOERR: u32 = 1;

pub const MMIO_MAX_Q: usize = 4;
pub const MMIO_RINGMEM: usize = 65536;
pub const MMIO_BACK_SECTORS: u32 = 256;
pub const MMIO_SECTOR: usize = 512;
pub const MMIO_CFG_BYTES: usize = 256;

pub fn rd32_le(p: &[u8]) -> u32 {
    u32::from_le_bytes([p[0], p[1], p[2], p[3]])
}

pub fn wr32_le(p: &mut [u8], v: u32) {
    p[0..4].copy_from_slice(&v.to_le_bytes());
}

pub struct Model {
    pub version: u32,
    pub device_id: u32,
    pub vendor_id: u32,
    pub offered_lo: u32,
    pub offered_hi: u32,
    pub nqueues: u32,
    pub qmax: u32,
    pub magic: u32,
    pub cfg_churn: u32,
    pub dfeat_sel: u32,
    pub gfeat_sel: u32,
    pub qsel: u32,
    pub accepted_lo: u32,
    pub accepted_hi: u32,
    pub qnum: [u32; MMIO_MAX_Q],
    pub qready: [u32; MMIO_MAX_Q],
    pub qdesc: [u64; MMIO_MAX_Q],
    pub qdrv: [u64; MMIO_MAX_Q],
    pub qdev: [u64; MMIO_MAX_Q],
    pub status: u32,
    pub irq_status: u32,
    pub cfg_gen: u32,
    pub cfg: [u32; MMIO_CFG_BYTES / 4],
    pub avail_seen: [u16; MMIO_MAX_Q],
    pub used_seen: [u16; MMIO_MAX_Q],
    pub back: Vec<u8>,
    pub ringmem: Vec<u8>,
}

impl Model {
    pub fn new(
        version: u32,
        device_id: u32,
        offered_lo: u32,
        offered_hi: u32,
        nqueues: u32,
        qmax: u32,
    ) -> Model {
        let mut m = Model {
            version,
            device_id,
            vendor_id: MMIO_VENDOR,
            offered_lo,
            offered_hi,
            nqueues: nqueues.min(MMIO_MAX_Q as u32),
            qmax,
            magic: MMIO_MAGIC,
            cfg_churn: 0,
            dfeat_sel: 0,
            gfeat_sel: 0,
            qsel: 0,
            accepted_lo: 0,
            accepted_hi: 0,
            qnum: [0; MMIO_MAX_Q],
            qready: [0; MMIO_MAX_Q],
            qdesc: [0; MMIO_MAX_Q],
            qdrv: [0; MMIO_MAX_Q],
            qdev: [0; MMIO_MAX_Q],
            status: 0,
            irq_status: 0,
            cfg_gen: 1,
            cfg: [0; MMIO_CFG_BYTES / 4],
            avail_seen: [0; MMIO_MAX_Q],
            used_seen: [0; MMIO_MAX_Q],
            back: vec![0; MMIO_BACK_SECTORS as usize * MMIO_SECTOR],
            ringmem: vec![0; MMIO_RINGMEM],
        };
        m.cfg[0] = MMIO_BACK_SECTORS;
        m.cfg[1] = 0;
        m.cfg[2] = 128; // size_max
        m.cfg[3] = 1; // seg_max
        m.cfg[5] = 512; // blk_size
        for i in 0..MMIO_BACK_SECTORS as usize {
            let s = &mut m.back[i * MMIO_SECTOR..(i + 1) * MMIO_SECTOR];
            s[0..5].copy_from_slice(b"VMMIO");
            s[5] = (i & 0xff) as u8;
            s[6] = ((i >> 8) & 0xff) as u8;
            for b in &mut s[7..MMIO_SECTOR] {
                *b = (i & 0xff) as u8;
            }
        }
        m
    }

    fn qvalid(&self, q: u32) -> bool {
        q < self.nqueues
    }

    fn qnum_ok(&self, q: u32) -> bool {
        let n = self.qnum[q as usize];
        n >= 1 && n <= self.qmax && (n & (n - 1)) == 0
    }

    pub fn step(&mut self, q: u32) {
        if !self.qvalid(q) || self.qready[q as usize] == 0 {
            return;
        }
        let qn = self.qnum[q as usize];
        let desc_base = self.qdesc[q as usize];
        let drv_base = self.qdrv[q as usize];
        let dev_base = self.qdev[q as usize];
        if desc_base + 16u64 * qn as u64 > MMIO_RINGMEM as u64
            || drv_base + 4u64 + 2u64 * qn as u64 + 2 > MMIO_RINGMEM as u64
            || dev_base + 4u64 + 8u64 * qn as u64 > MMIO_RINGMEM as u64
        {
            return;
        }
        let mut used_idx = self.used_seen[q as usize];
        let mut done = 0u32;
        let avail_idx = (self.ringmem[(drv_base + 2) as usize] as u16)
            | ((self.ringmem[(drv_base + 3) as usize] as u16) << 8);
        while avail_idx != self.avail_seen[q as usize] {
            let slot = (self.avail_seen[q as usize] % qn as u16) as usize;
            let head = (self.ringmem[(drv_base + 4 + 2 * slot as u64) as usize] as u16)
                | ((self.ringmem[(drv_base + 5 + 2 * slot as u64) as usize] as u16) << 8);
            self.avail_seen[q as usize] = self.avail_seen[q as usize].wrapping_add(1);
            let mut ok = true;
            let mut status_addr = 0u64;
            let mut data_len = 0u32;
            let mut typ = 0u32;
            let mut sector = 0u64;
            let mut ndesc = 0u32;
            if head as u32 >= qn {
                ok = false;
            } else {
                let mut cur = head;
                loop {
                    if ndesc >= 4 || cur as u32 >= qn {
                        ok = false;
                        break;
                    }
                    let d = (desc_base + 16u64 * cur as u64) as usize;
                    let da = rd32_le(&self.ringmem[d..]) as u64
                        | ((rd32_le(&self.ringmem[d + 4..]) as u64) << 32);
                    let dl = rd32_le(&self.ringmem[d + 8..]);
                    let fl = (self.ringmem[d + 12] as u16) | ((self.ringmem[d + 13] as u16) << 8);
                    let nx = (self.ringmem[d + 14] as u16) | ((self.ringmem[d + 15] as u16) << 8);
                    ndesc += 1;
                    if ndesc == 1 {
                        if dl < 16 || da + 16 > MMIO_RINGMEM as u64 {
                            ok = false;
                        } else {
                            typ = rd32_le(&self.ringmem[da as usize..]);
                            sector = rd32_le(&self.ringmem[da as usize + 8..]) as u64
                                | ((rd32_le(&self.ringmem[da as usize + 12..]) as u64) << 32);
                        }
                    } else if fl & 1 == 0 {
                        if dl < 1 || da + 1 > MMIO_RINGMEM as u64 {
                            ok = false;
                        } else {
                            status_addr = da;
                        }
                    } else if ok {
                        if da + dl as u64 > MMIO_RINGMEM as u64 {
                            ok = false;
                        } else if typ == MMIO_BLK_T_IN || typ == MMIO_BLK_T_OUT {
                            let off = sector * MMIO_SECTOR as u64;
                            data_len = dl;
                            if off + dl as u64 > self.back.len() as u64 {
                                ok = false;
                            } else if typ == MMIO_BLK_T_OUT {
                                let src = da as usize;
                                let dst = off as usize;
                                let buf = self.ringmem[src..src + dl as usize].to_vec();
                                self.back[dst..dst + dl as usize].copy_from_slice(&buf);
                            } else {
                                let src = off as usize;
                                let dst = da as usize;
                                let buf = self.back[src..src + dl as usize].to_vec();
                                self.ringmem[dst..dst + dl as usize].copy_from_slice(&buf);
                            }
                        }
                    }
                    if fl & 1 == 0 {
                        break;
                    }
                    cur = nx;
                }
                if ok && ndesc < 2 {
                    ok = false;
                }
                if ok && typ == MMIO_BLK_T_FLUSH && ndesc != 2 {
                    ok = false;
                }
                if ok && (typ == MMIO_BLK_T_IN || typ == MMIO_BLK_T_OUT) && ndesc != 3 {
                    ok = false;
                }
                if ok && typ != MMIO_BLK_T_IN && typ != MMIO_BLK_T_OUT && typ != MMIO_BLK_T_FLUSH {
                    ok = false;
                }
                if status_addr != 0 {
                    self.ringmem[status_addr as usize] = if ok {
                        MMIO_BLK_S_OK as u8
                    } else {
                        MMIO_BLK_S_IOERR as u8
                    };
                }
            }
            {
                let e = (dev_base + 4 + 8u64 * (used_idx % qn as u16) as u64) as usize;
                let ulen = if ok && typ == MMIO_BLK_T_IN {
                    data_len
                } else {
                    0
                };
                wr32_le(&mut self.ringmem[e..], head as u32);
                wr32_le(&mut self.ringmem[e + 4..], ulen);
            }
            used_idx = used_idx.wrapping_add(1);
            done += 1;
        }
        if done > 0 {
            self.used_seen[q as usize] = used_idx;
            self.ringmem[(dev_base + 2) as usize] = (used_idx & 0xff) as u8;
            self.ringmem[(dev_base + 3) as usize] = ((used_idx >> 8) & 0xff) as u8;
            self.irq_status |= MMIO_IRQ_USED;
        }
    }

    pub fn reset(&mut self) {
        self.status = 0;
        self.accepted_lo = 0;
        self.accepted_hi = 0;
        self.irq_status = 0;
        for q in 0..MMIO_MAX_Q {
            self.qready[q] = 0;
            self.avail_seen[q] = 0;
            self.used_seen[q] = 0;
        }
    }

    pub fn read(&mut self, off: u32) -> u32 {
        match off {
            MMIO_R_MAGIC => self.magic,
            MMIO_R_VERSION => self.version,
            MMIO_R_DEVID => self.device_id,
            MMIO_R_VENDOR => self.vendor_id,
            MMIO_R_DFEAT => match self.dfeat_sel {
                0 => self.offered_lo,
                1 => self.offered_hi,
                _ => 0,
            },
            MMIO_R_QNUMMAX => {
                if self.qvalid(self.qsel) {
                    self.qmax
                } else {
                    0
                }
            }
            MMIO_R_QREADY => {
                if self.qvalid(self.qsel) {
                    self.qready[self.qsel as usize]
                } else {
                    0
                }
            }
            MMIO_R_IRQST => self.irq_status,
            MMIO_R_STATUS => self.status,
            MMIO_R_CFGGEN => {
                if self.cfg_churn != 0 {
                    self.cfg_gen = self.cfg_gen.wrapping_add(1);
                }
                self.cfg_gen
            }
            _ => {
                if off >= MMIO_R_CFG && off <= MMIO_R_CFG + MMIO_CFG_BYTES as u32 - 4 {
                    self.cfg[((off - MMIO_R_CFG) / 4) as usize]
                } else {
                    0
                }
            }
        }
    }

    pub fn write(&mut self, off: u32, v: u32) {
        match off {
            MMIO_R_DFEATSEL => self.dfeat_sel = v,
            MMIO_R_GFEATSEL => self.gfeat_sel = v,
            MMIO_R_GFEAT => {
                if self.gfeat_sel == 0 {
                    self.accepted_lo = v;
                } else if self.gfeat_sel == 1 {
                    self.accepted_hi = v;
                }
            }
            MMIO_R_QSEL => self.qsel = v,
            MMIO_R_QNUM => {
                if self.qvalid(self.qsel) {
                    self.qnum[self.qsel as usize] = v;
                }
            }
            MMIO_R_QREADY => {
                if !self.qvalid(self.qsel) {
                    return;
                }
                let q = self.qsel;
                if v == 0 {
                    self.qready[q as usize] = 0;
                    return;
                }
                if self.qnum_ok(q)
                    && self.qdesc[q as usize] != 0
                    && self.qdrv[q as usize] != 0
                    && self.qdev[q as usize] != 0
                {
                    self.qready[q as usize] = 1;
                }
            }
            MMIO_R_QNOTIFY => {
                if self.qvalid(v) {
                    self.step(v);
                }
            }
            MMIO_R_IRQACK => self.irq_status &= !v,
            MMIO_R_STATUS => {
                if v == 0 {
                    self.reset();
                    return;
                }
                let mut v = v;
                if v & MMIO_S_FEATOK != 0
                    && ((self.accepted_lo & !self.offered_lo) != 0
                        || (self.accepted_hi & !self.offered_hi) != 0
                        || (self.accepted_hi & MMIO_F_VERSION_1) == 0)
                {
                    v &= !MMIO_S_FEATOK;
                }
                self.status = v;
            }
            MMIO_R_QDESCLO => {
                if self.qvalid(self.qsel) {
                    let q = self.qsel as usize;
                    self.qdesc[q] = (self.qdesc[q] & 0xffff_ffff_0000_0000) | v as u64;
                }
            }
            MMIO_R_QDESCHI => {
                if self.qvalid(self.qsel) {
                    let q = self.qsel as usize;
                    self.qdesc[q] = (self.qdesc[q] & 0xffff_ffff) | ((v as u64) << 32);
                }
            }
            MMIO_R_QDRVLO => {
                if self.qvalid(self.qsel) {
                    let q = self.qsel as usize;
                    self.qdrv[q] = (self.qdrv[q] & 0xffff_ffff_0000_0000) | v as u64;
                }
            }
            MMIO_R_QDRVHI => {
                if self.qvalid(self.qsel) {
                    let q = self.qsel as usize;
                    self.qdrv[q] = (self.qdrv[q] & 0xffff_ffff) | ((v as u64) << 32);
                }
            }
            MMIO_R_QDEVLO => {
                if self.qvalid(self.qsel) {
                    let q = self.qsel as usize;
                    self.qdev[q] = (self.qdev[q] & 0xffff_ffff_0000_0000) | v as u64;
                }
            }
            MMIO_R_QDEVHI => {
                if self.qvalid(self.qsel) {
                    let q = self.qsel as usize;
                    self.qdev[q] = (self.qdev[q] & 0xffff_ffff) | ((v as u64) << 32);
                }
            }
            _ => {
                if off >= MMIO_R_CFG && off <= MMIO_R_CFG + MMIO_CFG_BYTES as u32 - 4 {
                    let idx = ((off - MMIO_R_CFG) / 4) as usize;
                    if idx >= 2 {
                        self.cfg[idx] = v;
                        self.cfg_gen = self.cfg_gen.wrapping_add(1);
                        self.irq_status |= MMIO_IRQ_CFG;
                    }
                }
            }
        }
    }
}

/* ---- driver-side helpers ---- */

pub fn drv_probe(m: &mut Model) -> i32 {
    if m.read(MMIO_R_MAGIC) != MMIO_MAGIC {
        return 0;
    }
    if m.read(MMIO_R_VERSION) != MMIO_VERSION {
        return 0;
    }
    if m.read(MMIO_R_DEVID) == 0 {
        return 0;
    }
    1
}

pub fn drv_handshake(m: &mut Model, want_lo: u32, want_hi: u32) -> i32 {
    m.write(MMIO_R_STATUS, 0);
    m.write(MMIO_R_STATUS, MMIO_S_ACK);
    m.write(MMIO_R_STATUS, MMIO_S_ACK | MMIO_S_DRV);
    m.write(MMIO_R_DFEATSEL, 0);
    let off_lo = m.read(MMIO_R_DFEAT);
    m.write(MMIO_R_DFEATSEL, 1);
    let off_hi = m.read(MMIO_R_DFEAT);
    m.write(MMIO_R_GFEATSEL, 0);
    m.write(MMIO_R_GFEAT, off_lo & want_lo);
    m.write(MMIO_R_GFEATSEL, 1);
    m.write(MMIO_R_GFEAT, off_hi & want_hi);
    m.write(MMIO_R_STATUS, MMIO_S_ACK | MMIO_S_DRV | MMIO_S_FEATOK);
    if m.read(MMIO_R_STATUS) & MMIO_S_FEATOK != 0 {
        1
    } else {
        0
    }
}

pub fn drv_queue_setup(m: &mut Model, q: u32, qnum: u32, desc: u64, drv: u64, dev: u64) -> i32 {
    m.write(MMIO_R_QSEL, q);
    if m.read(MMIO_R_QNUMMAX) < qnum {
        return 0;
    }
    m.write(MMIO_R_QNUM, qnum);
    m.write(MMIO_R_QDESCLO, (desc & 0xffff_ffff) as u32);
    m.write(MMIO_R_QDESCHI, (desc >> 32) as u32);
    m.write(MMIO_R_QDRVLO, (drv & 0xffff_ffff) as u32);
    m.write(MMIO_R_QDRVHI, (drv >> 32) as u32);
    m.write(MMIO_R_QDEVLO, (dev & 0xffff_ffff) as u32);
    m.write(MMIO_R_QDEVHI, (dev >> 32) as u32);
    m.write(MMIO_R_QREADY, 1);
    m.write(MMIO_R_QSEL, q);
    if m.read(MMIO_R_QREADY) == 1 {
        1
    } else {
        0
    }
}

pub fn drv_cfg_read(m: &mut Model, off: u32, out: &mut u32) -> i32 {
    for _ in 0..3 {
        let g1 = m.read(MMIO_R_CFGGEN);
        let v = m.read(MMIO_R_CFG + off);
        let g2 = m.read(MMIO_R_CFGGEN);
        if g1 == g2 {
            *out = v;
            return 1;
        }
    }
    0
}

pub fn drv_blk_submit(
    m: &mut Model,
    typ: u32,
    sector: u64,
    data_off: u32,
    data_len: u32,
    hdr_off: u32,
    st_off: u32,
) -> i32 {
    let qn = m.qnum[0];
    let drv_base = m.qdrv[0];
    if m.qready[0] == 0 || qn == 0 {
        return -1;
    }
    let ndesc = if typ == MMIO_BLK_T_FLUSH { 2 } else { 3 };
    wr32_le(&mut m.ringmem[hdr_off as usize..], typ);
    wr32_le(&mut m.ringmem[hdr_off as usize + 4..], 0);
    wr32_le(
        &mut m.ringmem[hdr_off as usize + 8..],
        (sector & 0xffff_ffff) as u32,
    );
    wr32_le(
        &mut m.ringmem[hdr_off as usize + 12..],
        (sector >> 32) as u32,
    );
    let d0 = m.qdesc[0] as usize;
    wr32_le(&mut m.ringmem[d0..], hdr_off);
    wr32_le(&mut m.ringmem[d0 + 4..], 0);
    wr32_le(&mut m.ringmem[d0 + 8..], 16);
    m.ringmem[d0 + 12] = 1; // NEXT
    m.ringmem[d0 + 13] = 0;
    m.ringmem[d0 + 14] = 1;
    m.ringmem[d0 + 15] = 0;
    if ndesc == 3 {
        wr32_le(&mut m.ringmem[d0 + 16..], data_off);
        wr32_le(&mut m.ringmem[d0 + 20..], 0);
        wr32_le(&mut m.ringmem[d0 + 24..], data_len);
        m.ringmem[d0 + 28] = 1 | if typ == MMIO_BLK_T_IN { 2 } else { 0 };
        m.ringmem[d0 + 29] = 0;
        m.ringmem[d0 + 30] = 2;
        m.ringmem[d0 + 31] = 0;
    }
    {
        let s = if ndesc == 3 { 32 } else { 16 };
        wr32_le(&mut m.ringmem[d0 + s..], st_off);
        wr32_le(&mut m.ringmem[d0 + s + 4..], 0);
        wr32_le(&mut m.ringmem[d0 + s + 8..], 1);
        m.ringmem[d0 + s + 12] = 2; // WRITE
        m.ringmem[d0 + s + 13] = 0;
        m.ringmem[d0 + s + 14] = 0;
        m.ringmem[d0 + s + 15] = 0;
    }
    let mut avail_idx = (m.ringmem[drv_base as usize + 2] as u16)
        | ((m.ringmem[drv_base as usize + 3] as u16) << 8);
    let slot = (avail_idx % qn as u16) as usize;
    m.ringmem[drv_base as usize + 4 + 2 * slot] = 0;
    m.ringmem[drv_base as usize + 5 + 2 * slot] = 0;
    avail_idx = avail_idx.wrapping_add(1);
    m.ringmem[drv_base as usize + 2] = (avail_idx & 0xff) as u8;
    m.ringmem[drv_base as usize + 3] = ((avail_idx >> 8) & 0xff) as u8;
    std::sync::atomic::fence(std::sync::atomic::Ordering::SeqCst);
    m.ringmem[st_off as usize] = 0xff;
    m.write(MMIO_R_QNOTIFY, 0);
    m.ringmem[st_off as usize] as i32
}
