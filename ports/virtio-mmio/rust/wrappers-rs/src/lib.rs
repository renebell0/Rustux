pub mod port;

use port::*;
use std::cell::Cell;

/* Mirror of wrappers.c wrap_mmio. Ring addresses are offsets into
 * the model's flat ring memory, never host pointers. */

struct Rac {
    state: Cell<u64>,
}

impl Rac {
    fn xr(&self) -> u64 {
        let mut x = self.state.get();
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.state.set(x);
        x
    }
}

struct Mac {
    acc: Cell<u64>,
}

impl Mac {
    fn mix(&self, v: u64) {
        let mut acc = self.acc.get();
        acc ^= v
            .wrapping_add(0x9e3779b97f4a7c15)
            .wrapping_add(acc << 6)
            .wrapping_add(acc >> 2);
        acc = acc.rotate_left(7);
        acc ^= v.wrapping_mul(0xbf58476d1ce4e5b9);
        self.acc.set(acc);
    }
}

const R_DESC: u64 = 0x1000;
const R_DRV: u64 = 0x1800;
const R_DEV: u64 = 0x2000;
const R_HDR: u32 = 0x4000;
const R_DATA: u32 = 0x4100;
const R_ST: u32 = 0x4200;

struct Harness {
    rac: Rac,
    mac: Mac,
    m: Model,
}

impl Harness {
    fn new(seed: u64) -> Harness {
        Harness {
            rac: Rac {
                state: Cell::new(seed),
            },
            mac: Mac {
                acc: Cell::new(0x243f6a8885a308d3),
            },
            m: Model::new(2, MMIO_DEV_BLK, 0, 0, 1, 128),
        }
    }

    fn xr(&self) -> u64 {
        self.rac.xr()
    }

    fn mix_words(&self, p: &[u8]) {
        for chunk in p.as_chunks::<4>().0 {
            self.mac.mix(rd32_le(chunk) as u64);
        }
    }

    fn bringup(&mut self) -> i32 {
        if drv_probe(&mut self.m) == 0 {
            return 0;
        }
        if drv_handshake(&mut self.m, MMIO_F_BLK_FLUSH, MMIO_F_VERSION_1) == 0 {
            return 0;
        }
        if drv_queue_setup(&mut self.m, 0, 128, R_DESC, R_DRV, R_DEV) == 0 {
            return 0;
        }
        self.m.write(
            MMIO_R_STATUS,
            MMIO_S_ACK | MMIO_S_DRV | MMIO_S_FEATOK | MMIO_S_DRVOK,
        );
        1
    }

    fn digest_state(&mut self) {
        self.mac.mix(self.m.read(MMIO_R_MAGIC) as u64);
        self.mac.mix(self.m.read(MMIO_R_VERSION) as u64);
        self.mac.mix(self.m.read(MMIO_R_DEVID) as u64);
        self.mac.mix(self.m.read(MMIO_R_VENDOR) as u64);
        self.m.write(MMIO_R_DFEATSEL, 0);
        self.mac.mix(self.m.read(MMIO_R_DFEAT) as u64);
        self.m.write(MMIO_R_DFEATSEL, 1);
        self.mac.mix(self.m.read(MMIO_R_DFEAT) as u64);
        self.m.write(MMIO_R_DFEATSEL, 2);
        self.mac.mix(self.m.read(MMIO_R_DFEAT) as u64);
        self.m.write(MMIO_R_QSEL, 0);
        self.mac.mix(self.m.read(MMIO_R_QNUMMAX) as u64);
        self.mac.mix(self.m.read(MMIO_R_QREADY) as u64);
        self.mac.mix(self.m.read(MMIO_R_IRQST) as u64);
        self.mac.mix(self.m.read(MMIO_R_STATUS) as u64);
        self.mac.mix(self.m.read(MMIO_R_CFGGEN) as u64);
        for i in 0..8u32 {
            self.mac.mix(self.m.read(MMIO_R_CFG + 4 * i) as u64);
        }
        self.mac.mix(self.m.accepted_lo as u64);
        self.mac.mix(self.m.accepted_hi as u64);
        self.mac.mix(self.m.qnum[0] as u64);
        self.mac.mix(self.m.qdesc[0]);
        self.mac.mix(self.m.qdrv[0]);
        self.mac.mix(self.m.qdev[0]);
        self.mac.mix(self.m.qnum[1] as u64);
        self.mac.mix(self.m.qdesc[1]);
        self.mac.mix(self.m.qdrv[1]);
        self.mac.mix(self.m.qdev[1]);
        self.mac.mix(self.m.avail_seen[0] as u64);
        self.mac.mix(self.m.used_seen[0] as u64);
        let ring = self.m.ringmem[0x1000..0x2000].to_vec();
        self.mix_words(&ring);
        let back = self.m.back[0..8 * MMIO_SECTOR].to_vec();
        self.mix_words(&back);
    }
}

#[no_mangle]
pub extern "C" fn wrap_mmio(sel: i64, spare: i64) -> u64 {
    let sc = (sel as u64) % 16;
    let mut rng = (spare as u64) ^ 0x9e3779b97f4a7c15;
    if rng == 0 {
        rng = 0x123456789abcdef;
    }
    let mut h = Harness::new(rng);
    h.mac.mix(sel as u64);
    h.mac.mix(spare as u64);

    match sc {
        0 => {
            h.m = Model::new(
                2,
                MMIO_DEV_BLK,
                MMIO_F_BLK_FLUSH | MMIO_F_BLK_DISCARD,
                MMIO_F_VERSION_1,
                1,
                128,
            );
            h.mac.mix(drv_probe(&mut h.m) as u64);
        }
        1 => {
            h.m = Model::new(
                2,
                MMIO_DEV_BLK,
                MMIO_F_BLK_FLUSH | MMIO_F_BLK_DISCARD,
                MMIO_F_VERSION_1,
                1,
                128,
            );
            h.mac
                .mix(drv_handshake(&mut h.m, MMIO_F_BLK_FLUSH, MMIO_F_VERSION_1) as u64);
            h.mac.mix(h.m.accepted_lo as u64);
            h.mac.mix(h.m.accepted_hi as u64);
        }
        2 => {
            h.m = Model::new(2, MMIO_DEV_BLK, MMIO_F_BLK_FLUSH, 0, 1, 128);
            h.mac
                .mix(drv_handshake(&mut h.m, MMIO_F_BLK_FLUSH, MMIO_F_VERSION_1) as u64);
            h.mac.mix((h.m.read(MMIO_R_STATUS) & MMIO_S_FEATOK) as u64);
            h.m = Model::new(2, MMIO_DEV_BLK, MMIO_F_BLK_FLUSH, MMIO_F_VERSION_1, 1, 128);
            h.m.write(MMIO_R_STATUS, 0);
            h.m.write(MMIO_R_STATUS, MMIO_S_ACK | MMIO_S_DRV);
            h.m.write(MMIO_R_GFEATSEL, 0);
            h.m.write(MMIO_R_GFEAT, MMIO_F_BLK_DISCARD);
            h.m.write(MMIO_R_GFEATSEL, 1);
            h.m.write(MMIO_R_GFEAT, MMIO_F_VERSION_1);
            h.m.write(MMIO_R_STATUS, MMIO_S_ACK | MMIO_S_DRV | MMIO_S_FEATOK);
            h.mac.mix((h.m.read(MMIO_R_STATUS) & MMIO_S_FEATOK) as u64);
        }
        3 => {
            h.m = Model::new(2, MMIO_DEV_BLK, MMIO_F_BLK_FLUSH, MMIO_F_VERSION_1, 1, 128);
            h.mac
                .mix(drv_handshake(&mut h.m, MMIO_F_BLK_FLUSH, MMIO_F_VERSION_1) as u64);
            h.mac
                .mix(drv_queue_setup(&mut h.m, 0, 128, R_DESC, R_DRV, R_DEV) as u64);
        }
        4 => {
            h.m = Model::new(2, MMIO_DEV_BLK, MMIO_F_BLK_FLUSH, MMIO_F_VERSION_1, 1, 128);
            h.mac
                .mix(drv_handshake(&mut h.m, MMIO_F_BLK_FLUSH, MMIO_F_VERSION_1) as u64);
            h.mac
                .mix(drv_queue_setup(&mut h.m, 0, 129, R_DESC, R_DRV, R_DEV) as u64);
            h.mac
                .mix(drv_queue_setup(&mut h.m, 0, 512, R_DESC, R_DRV, R_DEV) as u64);
            h.m.write(MMIO_R_QSEL, 7);
            h.mac.mix(h.m.read(MMIO_R_QNUMMAX) as u64);
            h.mac
                .mix(drv_queue_setup(&mut h.m, 7, 128, R_DESC, R_DRV, R_DEV) as u64);
        }
        5 => {
            h.m = Model::new(2, MMIO_DEV_BLK, MMIO_F_BLK_FLUSH, MMIO_F_VERSION_1, 1, 128);
            let r = h.bringup();
            h.mac.mix(r as u64);
            h.m.write(MMIO_R_STATUS, MMIO_S_FAILED);
            h.mac.mix(h.m.read(MMIO_R_STATUS) as u64);
            h.m.write(MMIO_R_STATUS, 0);
            h.mac.mix(h.m.read(MMIO_R_STATUS) as u64);
            h.m.write(MMIO_R_QSEL, 0);
            h.mac.mix(h.m.read(MMIO_R_QREADY) as u64);
            h.mac.mix(h.m.read(MMIO_R_IRQST) as u64);
        }
        6 => {
            h.m = Model::new(2, MMIO_DEV_BLK, MMIO_F_BLK_FLUSH, MMIO_F_VERSION_1, 1, 128);
            let r = h.bringup();
            h.mac.mix(r as u64);
            let n = 1 + (h.xr() % 8) as u32;
            for _ in 0..n {
                let sec = h.xr() % MMIO_BACK_SECTORS as u64;
                for b in h.m.ringmem[R_DATA as usize..R_DATA as usize + 512].iter_mut() {
                    *b = 0;
                }
                h.mac.mix(
                    drv_blk_submit(&mut h.m, MMIO_BLK_T_IN, sec, R_DATA, 512, R_HDR, R_ST) as u64,
                );
                let data = h.m.ringmem[R_DATA as usize..R_DATA as usize + 512].to_vec();
                h.mix_words(&data);
            }
        }
        7 => {
            h.m = Model::new(2, MMIO_DEV_BLK, MMIO_F_BLK_FLUSH, MMIO_F_VERSION_1, 1, 128);
            let r = h.bringup();
            h.mac.mix(r as u64);
            let sec = 10 + (h.xr() % 100);
            for i in 0..512usize {
                let r = h.xr();
                h.m.ringmem[R_DATA as usize + i] = (r & 0xff) as u8;
            }
            h.mac.mix(
                drv_blk_submit(&mut h.m, MMIO_BLK_T_OUT, sec, R_DATA, 512, R_HDR, R_ST) as u64,
            );
            for b in h.m.ringmem[R_DATA as usize..R_DATA as usize + 512].iter_mut() {
                *b = 0;
            }
            h.mac
                .mix(drv_blk_submit(&mut h.m, MMIO_BLK_T_IN, sec, R_DATA, 512, R_HDR, R_ST) as u64);
            let data = h.m.ringmem[R_DATA as usize..R_DATA as usize + 512].to_vec();
            h.mix_words(&data);
        }
        8 => {
            h.m = Model::new(2, MMIO_DEV_BLK, MMIO_F_BLK_FLUSH, MMIO_F_VERSION_1, 1, 128);
            let r = h.bringup();
            h.mac.mix(r as u64);
            h.mac
                .mix(drv_blk_submit(&mut h.m, MMIO_BLK_T_FLUSH, 0, 0, 0, R_HDR, R_ST) as u64);
            h.mac.mix(drv_blk_submit(
                &mut h.m,
                MMIO_BLK_T_IN,
                MMIO_BACK_SECTORS as u64 + 5,
                R_DATA,
                512,
                R_HDR,
                R_ST,
            ) as u64);
            h.mac
                .mix(drv_blk_submit(&mut h.m, MMIO_BLK_T_IN, 3, R_DATA, 512, R_HDR, R_ST) as u64);
            let data = h.m.ringmem[R_DATA as usize..R_DATA as usize + 512].to_vec();
            h.mix_words(&data);
        }
        9 => {
            h.m = Model::new(2, MMIO_DEV_BLK, MMIO_F_BLK_FLUSH, MMIO_F_VERSION_1, 1, 128);
            let r = h.bringup();
            h.mac.mix(r as u64);
            h.mac.mix(h.m.read(MMIO_R_IRQST) as u64);
            h.mac
                .mix(drv_blk_submit(&mut h.m, MMIO_BLK_T_IN, 0, R_DATA, 512, R_HDR, R_ST) as u64);
            h.mac.mix(h.m.read(MMIO_R_IRQST) as u64);
            h.m.write(MMIO_R_IRQACK, MMIO_IRQ_USED);
            h.mac.mix(h.m.read(MMIO_R_IRQST) as u64);
            h.m.write(MMIO_R_IRQACK, 0);
            h.mac.mix(h.m.read(MMIO_R_IRQST) as u64);
        }
        10 => {
            h.m = Model::new(2, MMIO_DEV_BLK, MMIO_F_BLK_FLUSH, MMIO_F_VERSION_1, 1, 128);
            let mut cap_lo = 0u32;
            let mut cap_hi = 0u32;
            let mut gen = 0u32;
            h.mac.mix(drv_cfg_read(&mut h.m, 0, &mut cap_lo) as u64);
            h.mac.mix(cap_lo as u64);
            h.mac.mix(drv_cfg_read(&mut h.m, 4, &mut cap_hi) as u64);
            h.mac.mix(cap_hi as u64);
            h.mac.mix(drv_cfg_read(&mut h.m, 20, &mut gen) as u64);
            h.mac.mix(gen as u64);
            gen = h.m.read(MMIO_R_CFGGEN);
            h.m.write(MMIO_R_CFG + 20, 4096);
            h.mac.mix((h.m.read(MMIO_R_CFGGEN) != gen) as u64);
            h.mac.mix((h.m.read(MMIO_R_IRQST) & MMIO_IRQ_CFG) as u64);
            h.m.write(MMIO_R_CFG, 7);
            h.mac.mix(drv_cfg_read(&mut h.m, 0, &mut cap_lo) as u64);
            h.mac.mix(cap_lo as u64);
        }
        11 => {
            h.m = Model::new(2, MMIO_DEV_BLK, MMIO_F_BLK_FLUSH, MMIO_F_VERSION_1, 1, 128);
            h.m.magic = 0xdeadbeef;
            h.mac.mix(drv_probe(&mut h.m) as u64);
            h.m = Model::new(1, MMIO_DEV_BLK, MMIO_F_BLK_FLUSH, MMIO_F_VERSION_1, 1, 128);
            h.mac.mix(drv_probe(&mut h.m) as u64);
            h.m = Model::new(3, MMIO_DEV_BLK, MMIO_F_BLK_FLUSH, MMIO_F_VERSION_1, 1, 128);
            h.mac.mix(drv_probe(&mut h.m) as u64);
            h.m = Model::new(2, 0, MMIO_F_BLK_FLUSH, MMIO_F_VERSION_1, 1, 128);
            h.mac.mix(drv_probe(&mut h.m) as u64);
        }
        12 => {
            h.m = Model::new(
                2,
                MMIO_DEV_BLK,
                MMIO_F_BLK_FLUSH | MMIO_F_BLK_DISCARD,
                MMIO_F_VERSION_1,
                1,
                128,
            );
            let n = 8 + (h.xr() % 24) as u32;
            for _ in 0..n {
                let off = ((h.xr() % 0x240) & !3) as u32;
                if h.xr() & 1 == 0 {
                    h.mac.mix(h.m.read(off) as u64);
                } else {
                    h.m.write(off, h.xr() as u32);
                }
            }
        }
        13 => {
            h.m = Model::new(2, MMIO_DEV_BLK, MMIO_F_BLK_FLUSH, MMIO_F_VERSION_1, 2, 128);
            h.mac
                .mix(drv_handshake(&mut h.m, MMIO_F_BLK_FLUSH, MMIO_F_VERSION_1) as u64);
            h.mac
                .mix(drv_queue_setup(&mut h.m, 0, 128, R_DESC, R_DRV, R_DEV) as u64);
            h.mac.mix(drv_queue_setup(
                &mut h.m,
                1,
                64,
                R_DESC + 0x8000,
                R_DRV + 0x8000,
                R_DEV + 0x8000,
            ) as u64);
            h.m.write(MMIO_R_QSEL, 1);
            h.mac.mix(h.m.read(MMIO_R_QNUMMAX) as u64);
            h.mac.mix(h.m.read(MMIO_R_QREADY) as u64);
        }
        14 => {
            h.m = Model::new(2, MMIO_DEV_BLK, MMIO_F_BLK_FLUSH, MMIO_F_VERSION_1, 1, 128);
            h.m.cfg_churn = 1;
            let mut v = 0u32;
            h.mac.mix(drv_cfg_read(&mut h.m, 0, &mut v) as u64);
            h.mac.mix(v as u64);
        }
        15 => {
            h.m = Model::new(2, MMIO_DEV_BLK, MMIO_F_BLK_FLUSH, MMIO_F_VERSION_1, 1, 128);
            h.mac
                .mix(drv_handshake(&mut h.m, MMIO_F_BLK_FLUSH, MMIO_F_VERSION_1) as u64);
            h.m.write(MMIO_R_QSEL, 0);
            h.m.write(MMIO_R_QNUM, 128);
            h.m.write(MMIO_R_QDESCLO, 0x1000);
            h.m.write(MMIO_R_QDESCHI, 0x1);
            h.mac.mix(h.m.qdesc[0] & 0xffff_ffff);
            h.mac.mix(h.m.qdesc[0] >> 32);
            h.m.write(MMIO_R_QDRVLO, 0x1800);
            h.m.write(MMIO_R_QDRVHI, 0x1);
            h.m.write(MMIO_R_QDEVLO, 0x2000);
            h.m.write(MMIO_R_QDEVHI, 0x1);
            h.m.write(MMIO_R_QREADY, 1);
            h.mac.mix(h.m.read(MMIO_R_QREADY) as u64);
        }
        _ => {}
    }
    h.digest_state();
    h.mac.acc.get()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn blk_model() -> Model {
        Model::new(2, MMIO_DEV_BLK, MMIO_F_BLK_FLUSH, MMIO_F_VERSION_1, 1, 128)
    }

    fn bringup(m: &mut Model) -> bool {
        if drv_probe(m) == 0 {
            return false;
        }
        if drv_handshake(m, MMIO_F_BLK_FLUSH, MMIO_F_VERSION_1) == 0 {
            return false;
        }
        if drv_queue_setup(m, 0, 128, R_DESC, R_DRV, R_DEV) == 0 {
            return false;
        }
        m.write(
            MMIO_R_STATUS,
            MMIO_S_ACK | MMIO_S_DRV | MMIO_S_FEATOK | MMIO_S_DRVOK,
        );
        true
    }

    #[test]
    fn probe_and_handshake() {
        let mut m = blk_model();
        assert_eq!(drv_probe(&mut m), 1);
        assert_eq!(m.read(MMIO_R_MAGIC), 0x74726976);
        assert_eq!(m.read(MMIO_R_VERSION), 2);
        assert_eq!(drv_handshake(&mut m, MMIO_F_BLK_FLUSH, MMIO_F_VERSION_1), 1);
        assert_ne!(m.read(MMIO_R_STATUS) & MMIO_S_FEATOK, 0);
        assert_eq!(m.accepted_lo, MMIO_F_BLK_FLUSH);
        assert_eq!(m.accepted_hi, MMIO_F_VERSION_1);
    }

    #[test]
    fn handshake_refused_without_version_1() {
        let mut m = Model::new(2, MMIO_DEV_BLK, MMIO_F_BLK_FLUSH, 0, 1, 128);
        assert_eq!(drv_handshake(&mut m, MMIO_F_BLK_FLUSH, MMIO_F_VERSION_1), 0);
        assert_eq!(m.read(MMIO_R_STATUS) & MMIO_S_FEATOK, 0);
    }

    #[test]
    fn queue_setup_valid_and_invalid() {
        let mut m = blk_model();
        assert_eq!(drv_handshake(&mut m, MMIO_F_BLK_FLUSH, MMIO_F_VERSION_1), 1);
        m.write(MMIO_R_QSEL, 0);
        assert_eq!(m.read(MMIO_R_QNUMMAX), 128);
        assert_eq!(drv_queue_setup(&mut m, 0, 128, R_DESC, R_DRV, R_DEV), 1);
        assert_eq!(drv_queue_setup(&mut m, 0, 129, R_DESC, R_DRV, R_DEV), 0);
        m.write(MMIO_R_QSEL, 5);
        assert_eq!(m.read(MMIO_R_QNUMMAX), 0);
    }

    #[test]
    fn blk_read_write_roundtrip() {
        let mut m = blk_model();
        assert!(bringup(&mut m));
        assert_eq!(
            drv_blk_submit(&mut m, MMIO_BLK_T_IN, 7, R_DATA, 512, R_HDR, R_ST),
            0
        );
        assert_eq!(&m.ringmem[R_DATA as usize..R_DATA as usize + 5], b"VMMIO");
        assert_eq!(m.ringmem[R_DATA as usize + 5], 7);
        for i in 0..512usize {
            m.ringmem[R_DATA as usize + i] = (i & 0xff) as u8;
        }
        assert_eq!(
            drv_blk_submit(&mut m, MMIO_BLK_T_OUT, 200, R_DATA, 512, R_HDR, R_ST),
            0
        );
        for b in m.ringmem[R_DATA as usize..R_DATA as usize + 512].iter_mut() {
            *b = 0;
        }
        assert_eq!(
            drv_blk_submit(&mut m, MMIO_BLK_T_IN, 200, R_DATA, 512, R_HDR, R_ST),
            0
        );
        assert_eq!(m.ringmem[R_DATA as usize + 100], 100);
        assert_eq!(m.ringmem[R_DATA as usize + 511], 255);
    }

    #[test]
    fn config_generation_and_churn() {
        let mut m = blk_model();
        let mut v = 0u32;
        assert_eq!(drv_cfg_read(&mut m, 0, &mut v), 1);
        assert_eq!(v, MMIO_BACK_SECTORS);
        let g = m.read(MMIO_R_CFGGEN);
        m.write(MMIO_R_CFG + 20, 4096);
        assert_eq!(m.read(MMIO_R_CFGGEN), g + 1);
        assert_ne!(m.read(MMIO_R_IRQST) & MMIO_IRQ_CFG, 0);
        m.cfg_churn = 1;
        assert_eq!(drv_cfg_read(&mut m, 0, &mut v), 0);
    }

    #[test]
    fn irq_set_and_ack() {
        let mut m = blk_model();
        assert!(bringup(&mut m));
        assert_eq!(m.read(MMIO_R_IRQST), 0);
        assert_eq!(
            drv_blk_submit(&mut m, MMIO_BLK_T_IN, 0, R_DATA, 512, R_HDR, R_ST),
            0
        );
        assert_ne!(m.read(MMIO_R_IRQST) & MMIO_IRQ_USED, 0);
        m.write(MMIO_R_IRQACK, MMIO_IRQ_USED);
        assert_eq!(m.read(MMIO_R_IRQST), 0);
    }

    #[test]
    fn reset_clears_ready_and_irq() {
        let mut m = blk_model();
        assert!(bringup(&mut m));
        m.write(MMIO_R_STATUS, 0);
        m.write(MMIO_R_QSEL, 0);
        assert_eq!(m.read(MMIO_R_QREADY), 0);
        assert_eq!(m.read(MMIO_R_IRQST), 0);
        assert!(bringup(&mut m));
    }
}
