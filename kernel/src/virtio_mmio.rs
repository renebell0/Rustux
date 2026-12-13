//! virtio-mmio — the virtio 1.x MMIO transport (spec section 4.2).
//!
//! The PCI transports (legacy I/O + modern cap-list) live in
//! virtio.rs; this module is the memory-mapped one: a 0x200-byte
//! register file per device (MagicValue 0x74726976, Version 2,
//! DeviceID/VendorID, paged feature negotiation, QueueSel/QueueNumMax/
//! QueueNum/QueueReady, split 64-bit ring addresses, QueueNotify,
//! InterruptStatus/InterruptACK, 32-bit Status, config space at 0x100
//! with a ConfigGeneration double-read).
//!
//! Discovery is ACPI: QEMU's microvm machine (and ARM virt) expose
//! virtio-mmio devices as DSDT devices with _HID "LNRO0005" and a
//! _CRS carrying a Memory32Fixed base and an Interrupt — decoded by
//! the amlparse extension. The q35 machine Rustux boots has no
//! virtio-bus, so `-device virtio-blk-device` is rejected there
//! (verified: "No 'virtio-bus' bus found"); on q35 the discovery
//! finds zero devices and the conformance proof is the in-kernel
//! spec model below.
//!
//! The model is a device-side implementation of the same register
//! file (mirroring ports/virtio-mmio, which is the differential
//! record/diff artifact): the driver talks to it through the same
//! `MmioBus` the real hardware uses, and the queue step runs inline
//! from the Vq notify hook. The model disk is bound as a real block
//! device (/dev/vdb when the PCI virtio-blk disk took vda) so the
//! userspace test drives the whole block stack.

use crate::{amlparse, kalloc, mm, virtio};
use core::sync::atomic::{AtomicBool, Ordering};

// ---- spec 4.2 register map (SPEC.md in ports/virtio-mmio) ----

const MAGIC: u32 = 0x7472_6976;
const VERSION: u32 = 2;
const VENDOR: u32 = 0x1af4;
const DEV_BLK: u32 = 2;

const R_MAGIC: u32 = 0x000;
const R_VERSION: u32 = 0x004;
const R_DEVID: u32 = 0x008;
const R_VENDOR: u32 = 0x00c;
const R_DFEAT: u32 = 0x010;
const R_DFEATSEL: u32 = 0x014;
const R_GFEAT: u32 = 0x020;
const R_GFEATSEL: u32 = 0x024;
const R_QSEL: u32 = 0x030;
const R_QNUMMAX: u32 = 0x034;
const R_QNUM: u32 = 0x038;
const R_QREADY: u32 = 0x044;
const R_QNOTIFY: u32 = 0x050;
const R_IRQST: u32 = 0x060;
const R_IRQACK: u32 = 0x064;
const R_STATUS: u32 = 0x070;
const R_QDESCLO: u32 = 0x080;
const R_QDESCHI: u32 = 0x084;
const R_QDRVLO: u32 = 0x090;
const R_QDRVHI: u32 = 0x094;
const R_QDEVLO: u32 = 0x0a0;
const R_QDEVHI: u32 = 0x0a4;
const R_CFGGEN: u32 = 0x0fc;
const R_CFG: u32 = 0x100;

const S_ACK: u32 = 1;
const S_DRV: u32 = 2;
const S_DRVOK: u32 = 4;
const S_FEATOK: u32 = 8;
const S_FAILED: u32 = 0x80;

const IRQ_USED: u32 = 1;
const IRQ_CFG: u32 = 2;

/// VIRTIO_F_VERSION_1 — feature bit 32 (page 1 bit 0).
const F_VERSION_1: u32 = 1;
/// VIRTIO_BLK_F_FLUSH — feature bit 9.
const F_BLK_FLUSH: u32 = 1 << 9;

const BLK_T_IN: u32 = 0;
const BLK_T_OUT: u32 = 1;
const BLK_T_FLUSH: u32 = 4;
const BLK_S_OK: u8 = 0;
const BLK_S_IOERR: u8 = 1;

const MAX_Q: usize = 4;
/// Model disk: 256 sectors x 512 B of RAM backing.
const MODEL_SECTORS: u64 = 256;
const MODEL_BACK_ORDER: usize = 5; // 32 pages = 128 KiB
const MODEL_REG_BYTES: u64 = 0x200;

/// A register file: real MMIO through the physmap, or the loopback
/// model. The driver below is written once against this enum.
pub enum MmioBus {
    Real(u64), // base VA — volatile 32-bit access
    Model,     // the static loopback model
}

impl MmioBus {
    pub fn rd32(&mut self, off: u32) -> u32 {
        match self {
            MmioBus::Real(base) => unsafe {
                (base.wrapping_add(off as u64) as *const u32).read_volatile()
            },
            MmioBus::Model => model_read(off),
        }
    }

    pub fn wr32(&mut self, off: u32, v: u32) {
        match self {
            MmioBus::Real(base) => unsafe {
                (base.wrapping_add(off as u64) as *mut u32).write_volatile(v)
            },
            MmioBus::Model => model_write(off, v),
        }
    }
}

// ---- device-side model (mirrors ports/virtio-mmio) ----

/// The loopback device. Ring/buffer addresses are guest phys (the
/// Vq ring block and the driver's staging blocks), translated with
/// pmap() at step time — the same shape a real device sees.
pub struct MmioModel {
    pub version: u32,
    pub device_id: u32,
    pub offered_lo: u32,
    pub offered_hi: u32,
    pub nqueues: u32,
    pub qmax: u32,
    pub magic: u32,
    pub cfg_churn: bool,
    pub dfeat_sel: u32,
    pub gfeat_sel: u32,
    pub qsel: u32,
    pub accepted_lo: u32,
    pub accepted_hi: u32,
    pub qnum: [u32; MAX_Q],
    pub qready: [u32; MAX_Q],
    pub qdesc: [u64; MAX_Q],
    pub qdrv: [u64; MAX_Q],
    pub qdev: [u64; MAX_Q],
    pub status: u32,
    pub irq_status: u32,
    pub cfg_gen: u32,
    pub cfg: [u32; 64],
    pub avail_seen: [u16; MAX_Q],
    pub used_seen: [u16; MAX_Q],
    /// Phys of the 4 KiB register page (raw notify/ISR VA target).
    pub regs_phys: u64,
    /// Phys of the 128 KiB backing store.
    pub back_phys: u64,
    /// Staging ranges the driver may name in descriptors: header +
    /// status live in `ctrl` (4 KiB), data in `data` (8 KiB = the
    /// BATCH=8 staging block). Anything else is a hostile address
    /// and completes with IOERR — never dereferenced.
    pub ctrl_phys: u64,
    pub data_phys: u64,
}

static mut MODEL: Option<MmioModel> = None;
static MODEL_BOUND: AtomicBool = AtomicBool::new(false);

fn model_mut() -> Option<&'static mut MmioModel> {
    // SAFETY: single-threaded boot for init; after that the model is
    // only touched under the BKL-serialized block path, same as the
    // PCI driver's single-outstanding-request discipline.
    unsafe { (*core::ptr::addr_of_mut!(MODEL)).as_mut() }
}

fn model_read(off: u32) -> u32 {
    let Some(m) = model_mut() else { return 0 };
    match off {
        R_MAGIC => m.magic,
        R_VERSION => m.version,
        R_DEVID => m.device_id,
        R_VENDOR => VENDOR,
        R_DFEAT => match m.dfeat_sel {
            0 => m.offered_lo,
            1 => m.offered_hi,
            _ => 0,
        },
        R_QNUMMAX => {
            if (m.qsel as usize) < m.nqueues as usize {
                m.qmax
            } else {
                0
            }
        }
        R_QREADY => {
            if (m.qsel as usize) < m.nqueues as usize {
                m.qready[m.qsel as usize]
            } else {
                0
            }
        }
        R_IRQST => m.irq_status,
        R_STATUS => m.status,
        R_CFGGEN => {
            if m.cfg_churn {
                m.cfg_gen = m.cfg_gen.wrapping_add(1);
            }
            m.cfg_gen
        }
        _ => {
            if off >= R_CFG && off <= R_CFG + 256 - 4 {
                m.cfg[((off - R_CFG) / 4) as usize]
            } else {
                0
            }
        }
    }
}

fn model_reset(m: &mut MmioModel) {
    m.status = 0;
    m.accepted_lo = 0;
    m.accepted_hi = 0;
    m.irq_status = 0;
    for q in 0..MAX_Q {
        m.qready[q] = 0;
        m.avail_seen[q] = 0;
        m.used_seen[q] = 0;
    }
}

fn model_qnum_ok(m: &MmioModel, q: usize) -> bool {
    let n = m.qnum[q];
    n >= 1 && n <= m.qmax && (n & (n - 1)) == 0
}

fn model_write(off: u32, v: u32) {
    let Some(m) = model_mut() else { return };
    match off {
        R_DFEATSEL => m.dfeat_sel = v,
        R_GFEATSEL => m.gfeat_sel = v,
        R_GFEAT => {
            if m.gfeat_sel == 0 {
                m.accepted_lo = v;
            } else if m.gfeat_sel == 1 {
                m.accepted_hi = v;
            }
        }
        R_QSEL => m.qsel = v,
        R_QNUM => {
            if (m.qsel as usize) < m.nqueues as usize {
                m.qnum[m.qsel as usize] = v;
            }
        }
        R_QREADY => {
            if (m.qsel as usize) >= m.nqueues as usize {
                return;
            }
            let q = m.qsel as usize;
            if v == 0 {
                m.qready[q] = 0;
                return;
            }
            if model_qnum_ok(m, q) && m.qdesc[q] != 0 && m.qdrv[q] != 0 && m.qdev[q] != 0 {
                m.qready[q] = 1;
            }
        }
        R_QNOTIFY => {
            if (v as usize) < m.nqueues as usize {
                model_step(v as usize);
            }
        }
        R_IRQACK => m.irq_status &= !v,
        R_STATUS => {
            if v == 0 {
                model_reset(m);
                return;
            }
            let mut v = v;
            if v & S_FEATOK != 0
                && ((m.accepted_lo & !m.offered_lo) != 0
                    || (m.accepted_hi & !m.offered_hi) != 0
                    || (m.accepted_hi & F_VERSION_1) == 0)
            {
                v &= !S_FEATOK;
            }
            m.status = v;
        }
        R_QDESCLO => {
            if (m.qsel as usize) < m.nqueues as usize {
                let q = m.qsel as usize;
                m.qdesc[q] = (m.qdesc[q] & 0xffff_ffff_0000_0000) | v as u64;
            }
        }
        R_QDESCHI => {
            if (m.qsel as usize) < m.nqueues as usize {
                let q = m.qsel as usize;
                m.qdesc[q] = (m.qdesc[q] & 0xffff_ffff) | ((v as u64) << 32);
            }
        }
        R_QDRVLO => {
            if (m.qsel as usize) < m.nqueues as usize {
                let q = m.qsel as usize;
                m.qdrv[q] = (m.qdrv[q] & 0xffff_ffff_0000_0000) | v as u64;
            }
        }
        R_QDRVHI => {
            if (m.qsel as usize) < m.nqueues as usize {
                let q = m.qsel as usize;
                m.qdrv[q] = (m.qdrv[q] & 0xffff_ffff) | ((v as u64) << 32);
            }
        }
        R_QDEVLO => {
            if (m.qsel as usize) < m.nqueues as usize {
                let q = m.qsel as usize;
                m.qdev[q] = (m.qdev[q] & 0xffff_ffff_0000_0000) | v as u64;
            }
        }
        R_QDEVHI => {
            if (m.qsel as usize) < m.nqueues as usize {
                let q = m.qsel as usize;
                m.qdev[q] = (m.qdev[q] & 0xffff_ffff) | ((v as u64) << 32);
            }
        }
        _ => {
            if off >= R_CFG && off <= R_CFG + 256 - 4 {
                let idx = ((off - R_CFG) / 4) as usize;
                if idx >= 2 {
                    // capacity (words 0..1) is read-only
                    m.cfg[idx] = v;
                    m.cfg_gen = m.cfg_gen.wrapping_add(1);
                    m.irq_status |= IRQ_CFG;
                }
            }
        }
    }
}

fn rd16(va: u64) -> u16 {
    // SAFETY: va is inside a validated ring block or staging page.
    unsafe { (va as *const u16).read_volatile() }
}

fn rd32(va: u64) -> u32 {
    // SAFETY: same.
    unsafe { (va as *const u32).read_volatile() }
}

fn rd64(va: u64) -> u64 {
    // SAFETY: same.
    unsafe { (va as *const u64).read_volatile() }
}

fn wr16(va: u64, v: u16) {
    // SAFETY: same.
    unsafe { (va as *mut u16).write_volatile(v) }
}

fn wr32(va: u64, v: u32) {
    // SAFETY: same.
    unsafe { (va as *mut u32).write_volatile(v) }
}

fn wr8(va: u64, v: u8) {
    // SAFETY: same.
    unsafe { (va as *mut u8).write_volatile(v) }
}

/// Process newly-available entries of queue `q` (blk backend).
/// Mirrors the port's step(): same chain walk, same IOERR-on-malformed
/// rule, same used-ring/IRQ update. Addresses are guest phys.
fn model_step(q: usize) {
    let Some(m) = model_mut() else { return };
    if q >= m.nqueues as usize || m.qready[q] == 0 {
        return;
    }
    let qn = m.qnum[q] as usize;
    let desc = m.qdesc[q];
    let drv = m.qdrv[q];
    let dev = m.qdev[q];
    let back = m.back_phys;
    let ctrl = m.ctrl_phys;
    let data = m.data_phys;
    // The driver lays the rings out as desc @ base, avail @ base +
    // 16*qnum, used @ base + used_off(qnum) — anything else is not
    // our queue block; refuse to step rather than chase wild phys.
    if qn == 0
        || drv != desc.wrapping_add(16 * qn as u64)
        || dev != desc.wrapping_add(virtio::used_off(qn) as u64)
        || desc
            .checked_add((virtio::used_off(qn) + 6 + 8 * qn) as u64)
            .is_none()
    {
        return;
    }
    let drv_va = mm::pmap(drv);
    let dev_va = mm::pmap(dev);
    let desc_va = mm::pmap(desc);
    let mut used_idx = m.used_seen[q];
    let mut done = 0u32;
    let avail_idx = rd16(drv_va + 2);
    while avail_idx != m.avail_seen[q] {
        let slot = (m.avail_seen[q] as usize) % qn;
        let head = rd16(drv_va + 4 + 2 * slot as u64);
        m.avail_seen[q] = m.avail_seen[q].wrapping_add(1);
        let mut ok = true;
        let mut status_addr = 0u64;
        let mut data_len = 0u32;
        let mut typ = 0u32;
        let mut sector = 0u64;
        let mut ndesc = 0u32;
        if (head as usize) >= qn {
            ok = false;
        } else {
            let mut cur = head;
            loop {
                if ndesc >= 4 || (cur as usize) >= qn {
                    ok = false;
                    break;
                }
                let d = desc_va + 16 * cur as u64;
                let da = rd64(d);
                let dl = rd32(d + 8);
                let fl = rd16(d + 12);
                let nx = rd16(d + 14);
                ndesc += 1;
                if ndesc == 1 {
                    // header: 16 bytes at the ctrl staging page.
                    if dl < 16 || da != ctrl {
                        ok = false;
                    } else {
                        typ = rd32(mm::pmap(da));
                        sector = rd64(mm::pmap(da) + 8);
                    }
                } else if fl & 1 == 0 {
                    // last desc: status byte at ctrl+16.
                    if dl < 1 || da != ctrl + 16 {
                        ok = false;
                    } else {
                        status_addr = da;
                    }
                } else if ok {
                    // data desc — only served while still healthy,
                    // and only inside the data staging block.
                    if da
                        .checked_add(dl as u64)
                        .is_none_or(|end| da < data || end > data + 8 * 512)
                    {
                        ok = false;
                    } else if typ == BLK_T_IN || typ == BLK_T_OUT {
                        let off = sector.checked_mul(512);
                        let Some(off) = off else {
                            ok = false;
                            if fl & 1 == 0 {
                                break;
                            }
                            cur = nx;
                            continue;
                        };
                        data_len = dl;
                        if off + dl as u64 > MODEL_SECTORS * 512 {
                            ok = false;
                        } else if typ == BLK_T_OUT {
                            // SAFETY: both ranges validated above.
                            unsafe {
                                core::ptr::copy_nonoverlapping(
                                    mm::pmap(da) as *const u8,
                                    (mm::pmap(back) + off) as *mut u8,
                                    dl as usize,
                                );
                            }
                        } else {
                            // SAFETY: both ranges validated above.
                            unsafe {
                                core::ptr::copy_nonoverlapping(
                                    (mm::pmap(back) + off) as *const u8,
                                    mm::pmap(da) as *mut u8,
                                    dl as usize,
                                );
                            }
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
            if ok && typ == BLK_T_FLUSH && ndesc != 2 {
                ok = false;
            }
            if ok && (typ == BLK_T_IN || typ == BLK_T_OUT) && ndesc != 3 {
                ok = false;
            }
            if ok && typ != BLK_T_IN && typ != BLK_T_OUT && typ != BLK_T_FLUSH {
                ok = false;
            }
            if status_addr != 0 {
                wr8(
                    mm::pmap(status_addr),
                    if ok { BLK_S_OK } else { BLK_S_IOERR },
                );
            }
        }
        {
            let e = dev_va + 4 + 8 * (used_idx as usize % qn) as u64;
            let ulen = if ok && typ == BLK_T_IN { data_len } else { 0 };
            wr32(e, head as u32);
            wr32(e + 4, ulen);
        }
        used_idx = used_idx.wrapping_add(1);
        done += 1;
    }
    if done > 0 {
        m.used_seen[q] = used_idx;
        wr16(dev_va + 2, used_idx);
        m.irq_status |= IRQ_USED;
    }
}

/// The Vq notify hook for the model disk: the raw notify write went
/// to the model's register page (harmless); the real step runs here.
fn model_notify_step() {
    model_step(0);
}

// ---- driver side (one implementation, both buses) ----

/// Probe: magic + version 2 + nonzero device id. None = refuse.
pub fn probe(bus: &mut MmioBus) -> Option<(u32, u32)> {
    if bus.rd32(R_MAGIC) != MAGIC {
        return None;
    }
    if bus.rd32(R_VERSION) != VERSION {
        return None;
    }
    let dev = bus.rd32(R_DEVID);
    if dev == 0 {
        return None;
    }
    Some((dev, bus.rd32(R_VENDOR)))
}

/// Full handshake: reset, ACK|DRIVER, negotiate `want` (masked by
/// offered), FEATURES_OK with readback.
pub fn handshake(bus: &mut MmioBus, want_lo: u32, want_hi: u32) -> bool {
    bus.wr32(R_STATUS, 0);
    bus.wr32(R_STATUS, S_ACK);
    bus.wr32(R_STATUS, S_ACK | S_DRV);
    bus.wr32(R_DFEATSEL, 0);
    let off_lo = bus.rd32(R_DFEAT);
    bus.wr32(R_DFEATSEL, 1);
    let off_hi = bus.rd32(R_DFEAT);
    bus.wr32(R_GFEATSEL, 0);
    bus.wr32(R_GFEAT, off_lo & want_lo);
    bus.wr32(R_GFEATSEL, 1);
    bus.wr32(R_GFEAT, off_hi & want_hi);
    bus.wr32(R_STATUS, S_ACK | S_DRV | S_FEATOK);
    bus.rd32(R_STATUS) & S_FEATOK != 0
}

/// Queue setup: select, size, 64-bit ring addresses, ready.
pub fn queue_setup(bus: &mut MmioBus, q: u32, qnum: u32, desc: u64, drv: u64, dev: u64) -> bool {
    bus.wr32(R_QSEL, q);
    if bus.rd32(R_QNUMMAX) < qnum {
        return false;
    }
    bus.wr32(R_QNUM, qnum);
    bus.wr32(R_QDESCLO, (desc & 0xffff_ffff) as u32);
    bus.wr32(R_QDESCHI, (desc >> 32) as u32);
    bus.wr32(R_QDRVLO, (drv & 0xffff_ffff) as u32);
    bus.wr32(R_QDRVHI, (drv >> 32) as u32);
    bus.wr32(R_QDEVLO, (dev & 0xffff_ffff) as u32);
    bus.wr32(R_QDEVHI, (dev >> 32) as u32);
    bus.wr32(R_QREADY, 1);
    bus.wr32(R_QSEL, q);
    bus.rd32(R_QREADY) == 1
}

/// Config read with the generation double-read; 3 retries.
pub fn cfg_read(bus: &mut MmioBus, off: u32) -> Option<u32> {
    for _ in 0..3 {
        let g1 = bus.rd32(R_CFGGEN);
        let v = bus.rd32(R_CFG + off);
        let g2 = bus.rd32(R_CFGGEN);
        if g1 == g2 {
            return Some(v);
        }
    }
    None
}

/// blk capacity (sectors) from config word 0..1.
pub fn blk_capacity(bus: &mut MmioBus) -> Option<u64> {
    let lo = cfg_read(bus, 0)? as u64;
    let hi = cfg_read(bus, 4)? as u64;
    Some(lo | (hi << 32))
}

// ---- model bring-up ----

/// Allocate and fill the loopback model (idempotent).
fn model_alloc() -> bool {
    if MODEL_BOUND.load(Ordering::Acquire) {
        return true;
    }
    let (Some(regs), Some(back)) = (
        kalloc::alloc_frames(0),
        kalloc::alloc_frames(MODEL_BACK_ORDER),
    ) else {
        return false;
    };
    // SAFETY: fresh frames, zeroed by the allocator contract the
    // other drivers rely on; the pattern below overwrites them.
    let mut m = MmioModel {
        version: VERSION,
        device_id: DEV_BLK,
        offered_lo: F_BLK_FLUSH,
        offered_hi: F_VERSION_1,
        nqueues: 1,
        qmax: 128,
        magic: MAGIC,
        cfg_churn: false,
        dfeat_sel: 0,
        gfeat_sel: 0,
        qsel: 0,
        accepted_lo: 0,
        accepted_hi: 0,
        qnum: [0; MAX_Q],
        qready: [0; MAX_Q],
        qdesc: [0; MAX_Q],
        qdrv: [0; MAX_Q],
        qdev: [0; MAX_Q],
        status: 0,
        irq_status: 0,
        cfg_gen: 1,
        cfg: [0; 64],
        avail_seen: [0; MAX_Q],
        used_seen: [0; MAX_Q],
        regs_phys: regs,
        back_phys: back,
        ctrl_phys: 0,
        data_phys: 0,
    };
    m.cfg[0] = MODEL_SECTORS as u32;
    m.cfg[1] = 0;
    m.cfg[2] = 128; // size_max
    m.cfg[3] = 1; // seg_max
    m.cfg[5] = 512; // blk_size
                    // Backing pattern: sector s starts with "VMMIO" + u16 s, then
                    // fill byte s&0xff — the userspace test verifies any sector.
    let back_va = mm::pmap(back);
    for s in 0..MODEL_SECTORS as usize {
        let p = back_va + (s * 512) as u64;
        // SAFETY: inside our own backing allocation.
        unsafe {
            core::ptr::copy_nonoverlapping(b"VMMIO".as_ptr(), p as *mut u8, 5);
            ((p + 5) as *mut u8).write_volatile((s & 0xff) as u8);
            ((p + 6) as *mut u8).write_volatile(((s >> 8) & 0xff) as u8);
            for k in 7..512usize {
                ((p + k as u64) as *mut u8).write_volatile((s & 0xff) as u8);
            }
        }
    }
    // SAFETY: init-time single-threaded; MODEL is written once.
    unsafe {
        *core::ptr::addr_of_mut!(MODEL) = Some(m);
    }
    MODEL_BOUND.store(true, Ordering::Release);
    true
}

/// Bind the loopback model as a real block device through the Vq
/// path (the same request()/poll_once() the PCI disks use). Returns
/// the disk index, or None.
fn bind_model_disk() -> Option<usize> {
    if !model_alloc() {
        return None;
    }
    let mut bus = MmioBus::Model;
    let (dev, _) = probe(&mut bus)?;
    if dev != DEV_BLK {
        return None;
    }
    if !handshake(&mut bus, F_BLK_FLUSH, F_VERSION_1) {
        return None;
    }
    let sectors = blk_capacity(&mut bus)?;
    if sectors != MODEL_SECTORS {
        return None;
    }
    let Some(ring) = virtio::Vq::alloc_ring(128) else {
        return None;
    };
    let desc = ring;
    let drv = ring + 16 * 128;
    let devp = ring + virtio::used_off(128) as u64;
    if !queue_setup(&mut bus, 0, 128, desc, drv, devp) {
        return None;
    }
    let (Some(ctrl), Some(data)) = (kalloc::alloc_frames(0), kalloc::alloc_frames(1)) else {
        return None;
    };
    // Publish the staging ranges the model step validates against.
    if let Some(m) = model_mut() {
        m.ctrl_phys = ctrl;
        m.data_phys = data;
    }
    let regs_va = mm::pmap(model_mut()?.regs_phys);
    let vq = virtio::Vq::new_mmio(
        ring,
        128,
        0,
        regs_va + R_QNOTIFY as u64,
        regs_va + R_IRQST as u64,
        Some(model_notify_step),
    );
    let idx = virtio::install_disk(vq, ctrl, data, sectors, true)?;
    // DRIVER_OK, then the datapath proof through the block layer.
    bus.wr32(R_STATUS, S_ACK | S_DRV | S_FEATOK | S_DRVOK);
    let mut sec = [0u8; 512];
    if !virtio::read_range(idx, 0, 1, &mut sec) {
        return None;
    }
    if &sec[..5] != b"VMMIO" || sec[5] != 0 {
        return None;
    }
    Some(idx)
}

// ---- conformance selftest (bus-level, no VDisk) ----

struct Ctx {
    pass: u32,
    fail: u32,
}

impl Ctx {
    fn check(&mut self, ok: bool, what: &str) {
        if ok {
            self.pass += 1;
        } else {
            self.fail += 1;
            crate::log::printk(format_args!("rustux: virtio-mmio: FAIL {what}"));
        }
    }
}

/// Build a minimal synthetic DSDT stream (no 36-byte header) with a
/// single LNRO0005 device whose _CRS points at `base`/`irq`, and run
/// the real AML walker over it. Proves the ACPI discovery path
/// end-to-end without needing a microvm machine.
fn synthetic_dsdt(base: u64, irq: u32, out: &mut [u8; 54]) -> usize {
    // Template: Memory32Fixed (0x86 len 9) + Interrupt (0x89 len 6)
    // + EndTag (0x79 00) = 23 bytes.
    let mut tpl = [0u8; 23];
    tpl[0] = 0x86;
    tpl[1] = 0x09;
    tpl[2] = 0x00;
    tpl[3] = 0x00; // flags: read/write
    tpl[4..8].copy_from_slice(&(base as u32).to_le_bytes());
    tpl[8..12].copy_from_slice(&0x200u32.to_le_bytes());
    tpl[12] = 0x89;
    tpl[13] = 0x06;
    tpl[14] = 0x00;
    tpl[15] = 0x03; // consumer, level, active-high
    tpl[16] = 0x01; // one IRQ
    tpl[17..21].copy_from_slice(&irq.to_le_bytes());
    tpl[21] = 0x79;
    tpl[22] = 0x00;
    // DeviceOp: 5B 82 <pkglen=52> "VR00" <body 47 bytes>.
    let mut o = 0usize;
    out[o] = 0x5b;
    out[o + 1] = 0x82;
    out[o + 2] = 52;
    out[o + 3..o + 7].copy_from_slice(b"VR00");
    o += 7;
    // NameOp _HID (string form, as QEMU emits it): 08 "_HID" 0D
    // "LNRO0005" 00 = 15 bytes.
    out[o] = 0x08;
    out[o + 1..o + 5].copy_from_slice(b"_HID");
    out[o + 5] = 0x0d;
    out[o + 6..o + 14].copy_from_slice(b"LNRO0005");
    out[o + 14] = 0x00;
    o += 15;
    // NameOp _CRS (BufferOp): 08 "_CRS" 11 <pkglen=26> 0A <23> <tpl>
    // = 32 bytes.
    out[o] = 0x08;
    out[o + 1..o + 5].copy_from_slice(b"_CRS");
    out[o + 5] = 0x11;
    out[o + 6] = 26;
    out[o + 7] = 0x0a;
    out[o + 8] = 23;
    out[o + 9..o + 32].copy_from_slice(&tpl);
    o += 32;
    o
}

/// Bus-level conformance battery against the loopback model.
/// Returns (passed, failed).
pub fn mmio_selftest() -> (u32, u32) {
    let mut c = Ctx { pass: 0, fail: 0 };
    if !model_alloc() {
        crate::log::printk(format_args!(
            "rustux: virtio-mmio: selftest model alloc FAILED"
        ));
        return (0, 1);
    }
    let mut bus = MmioBus::Model;
    // 1. probe: identity + refusals.
    c.check(probe(&mut bus).is_some(), "probe ok");
    c.check(bus.rd32(R_MAGIC) == MAGIC, "magic 0x74726976");
    c.check(bus.rd32(R_VERSION) == VERSION, "version 2");
    c.check(bus.rd32(R_DEVID) == DEV_BLK, "device id blk");
    c.check(bus.rd32(R_VENDOR) == VENDOR, "vendor 0x1af4");
    c.check(bus.rd32(0x054) == 0, "reserved reads 0");
    if let Some(m) = model_mut() {
        m.magic = 0xdeadbeef;
    }
    c.check(probe(&mut bus).is_none(), "bad magic refused");
    if let Some(m) = model_mut() {
        m.magic = MAGIC;
        m.version = 1;
    }
    c.check(probe(&mut bus).is_none(), "legacy version refused");
    if let Some(m) = model_mut() {
        m.version = VERSION;
    }
    // 2. feature pages + handshake.
    bus.wr32(R_DFEATSEL, 0);
    c.check(bus.rd32(R_DFEAT) == F_BLK_FLUSH, "features page 0");
    bus.wr32(R_DFEATSEL, 1);
    c.check(bus.rd32(R_DFEAT) == F_VERSION_1, "features page 1");
    bus.wr32(R_DFEATSEL, 2);
    c.check(bus.rd32(R_DFEAT) == 0, "features page 2 zero");
    c.check(
        handshake(&mut bus, F_BLK_FLUSH, F_VERSION_1),
        "handshake ok",
    );
    c.check(bus.rd32(R_STATUS) & S_FEATOK != 0, "FEATURES_OK readback");
    // no VERSION_1 offered -> refusal.
    if let Some(m) = model_mut() {
        m.offered_hi = 0;
    }
    c.check(
        !handshake(&mut bus, F_BLK_FLUSH, F_VERSION_1),
        "handshake refuses w/o VERSION_1",
    );
    if let Some(m) = model_mut() {
        m.offered_hi = F_VERSION_1;
    }
    // unmasked write of an unoffered feature -> FEATURES_OK dropped.
    bus.wr32(R_STATUS, 0);
    bus.wr32(R_STATUS, S_ACK | S_DRV);
    bus.wr32(R_GFEATSEL, 0);
    bus.wr32(R_GFEAT, 1 << 13); // DISCARD, not offered
    bus.wr32(R_GFEATSEL, 1);
    bus.wr32(R_GFEAT, F_VERSION_1);
    bus.wr32(R_STATUS, S_ACK | S_DRV | S_FEATOK);
    c.check(
        bus.rd32(R_STATUS) & S_FEATOK == 0,
        "unmasked feature drops FEATURES_OK",
    );
    // 3. queue setup: valid + invalid.
    c.check(
        handshake(&mut bus, F_BLK_FLUSH, F_VERSION_1),
        "re-handshake ok",
    );
    bus.wr32(R_QSEL, 0);
    c.check(bus.rd32(R_QNUMMAX) == 128, "QueueNumMax 128");
    c.check(
        queue_setup(&mut bus, 0, 128, 0x1000, 0x1800, 0x2000),
        "queue setup ok",
    );
    bus.wr32(R_QSEL, 0);
    c.check(bus.rd32(R_QREADY) == 1, "QueueReady readback");
    c.check(
        !queue_setup(&mut bus, 0, 129, 0x1000, 0x1800, 0x2000),
        "QueueNum 129 refused",
    );
    bus.wr32(R_QSEL, 5);
    c.check(bus.rd32(R_QNUMMAX) == 0, "nonexistent queue max 0");
    // 4. config: capacity + generation + read-only capacity.
    let cap = blk_capacity(&mut bus);
    c.check(cap == Some(MODEL_SECTORS), "config capacity 256");
    c.check(cfg_read(&mut bus, 20) == Some(512), "config blk_size 512");
    let g = bus.rd32(R_CFGGEN);
    bus.wr32(R_CFG + 20, 4096);
    c.check(
        bus.rd32(R_CFGGEN) == g.wrapping_add(1),
        "config write bumps gen",
    );
    c.check(bus.rd32(R_IRQST) & IRQ_CFG != 0, "config change IRQ bit");
    bus.wr32(R_IRQACK, IRQ_CFG);
    c.check(bus.rd32(R_IRQST) & IRQ_CFG == 0, "IRQ ack clears cfg bit");
    bus.wr32(R_CFG, 7);
    c.check(
        blk_capacity(&mut bus) == Some(MODEL_SECTORS),
        "capacity read-only",
    );
    // config churn makes the generation read fail.
    if let Some(m) = model_mut() {
        m.cfg_churn = true;
    }
    c.check(cfg_read(&mut bus, 0).is_none(), "churned config read fails");
    if let Some(m) = model_mut() {
        m.cfg_churn = false;
    }
    // 5. status FSM: reset clears everything, FAILED sticks.
    bus.wr32(R_STATUS, S_FAILED);
    c.check(bus.rd32(R_STATUS) & S_FAILED != 0, "FAILED sticks");
    bus.wr32(R_STATUS, 0);
    c.check(bus.rd32(R_STATUS) == 0, "reset clears status");
    bus.wr32(R_QSEL, 0);
    c.check(bus.rd32(R_QREADY) == 0, "reset clears QueueReady");
    c.check(bus.rd32(R_IRQST) == 0, "reset clears IRQ");
    // 6. 64-bit ring address split round-trip.
    bus.wr32(R_QSEL, 0);
    bus.wr32(R_QNUM, 128);
    bus.wr32(R_QDESCLO, 0x89ab_cdef);
    bus.wr32(R_QDESCHI, 0x1234_5678);
    c.check(
        model_mut().map_or(false, |m| m.qdesc[0] == 0x1234_5678_89ab_cdef),
        "QueueDesc low/high split",
    );
    // 7. ACPI discovery through a synthetic DSDT.
    let regs = model_mut().map_or(0, |m| m.regs_phys);
    let mut blob = [0u8; 54];
    let n = synthetic_dsdt(regs, 22, &mut blob);
    c.check(n == 54, "synthetic DSDT length");
    match amlparse::parse_aml_hb(&blob[..n]) {
        Ok((inv, _, mmio)) => {
            c.check(inv.devices == 1, "synthetic DSDT 1 device");
            c.check(mmio.n_windows == 1, "synthetic DSDT 1 mmio window");
            if mmio.n_windows == 1 {
                let w = mmio.windows[0];
                c.check(w.base == regs, "synthetic window base");
                c.check(w.len == 0x200, "synthetic window len");
                c.check(w.irq == 22, "synthetic window irq");
            }
        }
        Err(()) => {
            c.check(false, "synthetic DSDT parses");
        }
    }
    crate::log::printk(format_args!(
        "rustux: virtio-mmio: selftest {} passed, {} failed",
        c.pass, c.fail
    ));
    (c.pass, c.fail)
}

// ---- init ----

/// Bring up one real MMIO blk device at `base` (phys). The window
/// must already be validated as MMIO (not RAM) by the caller.
fn real_blk_init(base: u64, irq: u32) -> bool {
    if base == 0 || base.checked_add(MODEL_REG_BYTES).is_none() {
        return false;
    }
    // Unaligned bases mark two pages; only a total failure refuses.
    if mm::mark_physmap_uc(base, MODEL_REG_BYTES) == 0 {
        crate::log::printk(format_args!(
            "rustux: virtio-mmio: UC mark failed at {base:#x}"
        ));
        return false;
    }
    let base_va = mm::pmap(base);
    let mut bus = MmioBus::Real(base_va);
    let Some((dev, _)) = probe(&mut bus) else {
        return false;
    };
    if dev != DEV_BLK {
        crate::log::printk(format_args!(
            "rustux: virtio-mmio: device {dev} at {base:#x} is not blk — skipped"
        ));
        return false;
    }
    if !handshake(&mut bus, F_BLK_FLUSH, F_VERSION_1) {
        return false;
    }
    let Some(sectors) = blk_capacity(&mut bus) else {
        return false;
    };
    if sectors == 0 {
        return false;
    }
    let Some(ring) = virtio::Vq::alloc_ring(128) else {
        return false;
    };
    let desc = ring;
    let drv = ring + 16 * 128;
    let devp = ring + virtio::used_off(128) as u64;
    if !queue_setup(&mut bus, 0, 128, desc, drv, devp) {
        return false;
    }
    let (Some(ctrl), Some(data)) = (kalloc::alloc_frames(0), kalloc::alloc_frames(1)) else {
        return false;
    };
    let vq = virtio::Vq::new_mmio(
        ring,
        128,
        0,
        base_va + R_QNOTIFY as u64,
        base_va + R_IRQST as u64,
        None,
    );
    let Some(idx) = virtio::install_disk(vq, ctrl, data, sectors, true) else {
        return false;
    };
    bus.wr32(R_STATUS, S_ACK | S_DRV | S_FEATOK | S_DRVOK);
    crate::log::printk(format_args!(
        "rustux: virtio-mmio: blk {base:#x} irq {irq} disk {idx} {sectors} sectors"
    ));
    true
}

/// Init: bus-level selftest, loopback model disk, then any real
/// ACPI-discovered devices. Returns (real disks bound, model ok).
pub fn mmio_init(
    windows: &amlparse::VirtioMmioCrs,
    bar_is_mmio: &dyn Fn(u64, u64) -> bool,
) -> (u32, bool) {
    let (pass, fail) = mmio_selftest();
    if fail > 0 {
        crate::log::printk(format_args!(
            "rustux: virtio-mmio: selftest {pass}/{fail} FAILED — model disk skipped"
        ));
        return (0, false);
    }
    let mut real = 0u32;
    for w in &windows.windows[..windows.n_windows] {
        if !bar_is_mmio(w.base, w.len) {
            crate::log::printk(format_args!(
                "rustux: virtio-mmio: window {:#x} overlaps RAM — skipped",
                w.base
            ));
            continue;
        }
        if real_blk_init(w.base, w.irq) {
            real += 1;
        }
    }
    match bind_model_disk() {
        Some(idx) => {
            crate::log::printk(format_args!(
                "rustux: virtio-mmio: model blk disk {idx} (loopback, 256 sectors)"
            ));
            (real, true)
        }
        None => {
            crate::log::printk(format_args!("rustux: virtio-mmio: model disk bind FAILED"));
            (real, false)
        }
    }
}
