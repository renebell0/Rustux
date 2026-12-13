//! ahci — AHCI (SATA) host controller: port scan, IDENTIFY, DMA I/O.
//!
//! q35 and real machines expose disks through AHCI, not the legacy
//! PIIX ports ata.rs drives (`if=ide` lands on AHCI there, which is
//! why ata reports sda=0MiB on q35). This module finds the controller,
//! brings up its ports and identifies each attached ATA disk so the
//! installer can offer real SATA hardware.
//!
//! MMIO goes through mm::pmap: the physmap mirrors 0..4 GiB, which
//! covers the ABAR (the e1000 driver does the same).

use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};

use crate::kalloc;
use crate::mm;
use crate::pci;

// HBA registers.
const CAP: u64 = 0x00;
const GHC: u64 = 0x04;
const IS: u64 = 0x08;
const PI: u64 = 0x0c;
const CAP2: u64 = 0x24;
const BOHC: u64 = 0x28;
const PORT_BASE: u64 = 0x100;
const PORT_STRIDE: u64 = 0x80;

const CAP_SCLO: u32 = 1 << 24;
const CAP_S64A: u32 = 1 << 31;
const CAP2_BOH: u32 = 1 << 0;
const GHC_HR: u32 = 1 << 0;
const GHC_IE: u32 = 1 << 1;
const GHC_AE: u32 = 1 << 31;
/// BOHC (AHCI §3.1.11): bit 0 BIOS Owned Semaphore, bit 1 OS Owned
/// Semaphore, bit 4 BIOS Busy.
const BOHC_BOS: u32 = 1 << 0;
const BOHC_OOS: u32 = 1 << 1;

// Port registers.
const PXCLB: u64 = 0x00;
const PXFB: u64 = 0x08;
const PXIS: u64 = 0x10;
const PXIE: u64 = 0x14;
const PXCMD: u64 = 0x18;
const PXTFD: u64 = 0x20;
const PXSIG: u64 = 0x24;
const PXSSTS: u64 = 0x28;
const PXSCTL: u64 = 0x2c;
const PXSERR: u64 = 0x30;
const PXCI: u64 = 0x38;

const SIG_ATA: u32 = 0x0000_0101;
/// ATAPI device signature — QEMU's media=cdrom lands on a SATA
/// port with this sig, not the legacy 0x170 channel on q35.
const SIG_ATAPI: u32 = 0xeb14_0101;
/// The SATA port the CD-ROM sat on at scan time (u32::MAX = none).
static ATAPI_PORT: AtomicU32 = AtomicU32::new(u32::MAX);
/// Scratch for the ATAPI path — same shape as PortMem (4KiB buf
/// covers TOC replies and cooked 2KiB sector reads).
static mut ATAPI_MEM: Option<PortMem> = None;
const CMD_ST: u32 = 1 << 0;
/// PxCMD.SUD — Spin-Up Device (AHCI §3.3.8): with CAP.SSS the port
/// holds the device spun down until the driver sets this.
const CMD_SUD: u32 = 1 << 1;
const CMD_CLO: u32 = 1 << 3;
const CMD_FRE: u32 = 1 << 4;
const CMD_FR: u32 = 1 << 14;
const CMD_CR: u32 = 1 << 15;
const TFD_ERR: u32 = 1 << 0;
const TFD_DRQ: u32 = 1 << 3;
const TFD_BSY: u32 = 1 << 7;
/// Fatal PxIS error mask: TFES (bit 30, taskfile error) + HBFS
/// (bit 29, host bus fatal) + HBDS (bit 28, host bus data) + IFS
/// (bit 27, interface fatal). Errored commands never clear PxCI,
/// so polling this mask detects failures immediately.
const IS_TFES: u32 = 1 << 30;
const IS_ERR: u32 = IS_TFES | (1 << 29) | (1 << 28) | (1 << 27);

// Command Header DW0 option bits (bits 15:0; bits 31:16 are PRDTL).
const CH_ATAPI: u32 = 1 << 5;
const CH_WRITE: u32 = 1 << 6;
const CH_PREFETCH: u32 = 1 << 7;

/// ATA commands we issue.
const ATA_IDENTIFY: u8 = 0xec;
const ATA_IDENTIFY_PACKET: u8 = 0xa1;
/// FLUSH CACHE EXT — non-data command, commits the write cache.
const ATA_FLUSH_EXT: u8 = 0xea;
const ATA_READ_DMA_EXT: u8 = 0x25;
const ATA_WRITE_DMA_EXT: u8 = 0x35;

/// Up to 8 disks is plenty for an installer's target picker.
pub const MAX_DISKS: usize = 8;

static ABAR: AtomicU64 = AtomicU64::new(0);
static NDISKS: AtomicU32 = AtomicU32::new(0);
/// Port number backing each discovered disk (index -> HBA port).
static DISK_PORT: [AtomicU32; MAX_DISKS] = [
    AtomicU32::new(0),
    AtomicU32::new(0),
    AtomicU32::new(0),
    AtomicU32::new(0),
    AtomicU32::new(0),
    AtomicU32::new(0),
    AtomicU32::new(0),
    AtomicU32::new(0),
];
/// LBA48 sector count per discovered disk (u64: the old u32
/// truncated every disk over 2 TiB to 0 sectors — ATA8-ACS counts
/// run to 2^48).
static DISK_SECTORS: [AtomicU64; MAX_DISKS] = [
    AtomicU64::new(0),
    AtomicU64::new(0),
    AtomicU64::new(0),
    AtomicU64::new(0),
    AtomicU64::new(0),
    AtomicU64::new(0),
    AtomicU64::new(0),
    AtomicU64::new(0),
];

/// The 512-byte IDENTIFY DEVICE page per disk, kept for the
/// HDIO_GET_IDENTITY ioctl (Linux `hdio_get_identity`). Written
/// once at init, read-only after — same discipline as MEM.
static mut IDENTIFY: [[u8; 512]; MAX_DISKS] = [[0; 512]; MAX_DISKS];

fn r32(off: u64) -> u32 {
    let base = ABAR.load(Ordering::Relaxed);
    // SAFETY: ABAR is an MMIO window confirmed by the caller's
    // is_mmio probe; pmap maps it through the physmap mirror.
    unsafe { ((mm::pmap(base) as usize + off as usize) as *const u32).read_volatile() }
}

fn w32(off: u64, v: u32) {
    let base = ABAR.load(Ordering::Relaxed);
    // SAFETY: as above.
    unsafe { ((mm::pmap(base) as usize + off as usize) as *mut u32).write_volatile(v) }
}

fn port_reg(p: usize, off: u64) -> u64 {
    PORT_BASE + (p as u64) * PORT_STRIDE + off
}

/// Find an AHCI controller: PCI class 0x01 (storage), subclass 0x06
/// (SATA), programming interface 0x01 (AHCI).
fn find_controller() -> Option<(u8, u8, u8)> {
    for bus in 0u16..=255 {
        for dev in 0u8..32 {
            for f in 0u8..8 {
                let id = pci::read32(bus as u8, dev, f, 0);
                if id & 0xffff == 0xffff {
                    continue;
                }
                let class = pci::read32(bus as u8, dev, f, 0x08);
                let cls = (class >> 24) & 0xff;
                let sub = (class >> 16) & 0xff;
                let pi = (class >> 8) & 0xff;
                if cls == 0x01 && sub == 0x06 && pi == 0x01 {
                    return Some((bus as u8, dev, f));
                }
            }
        }
    }
    None
}

/// One port's scratch memory: command list (1 KiB), FIS (256 B) and
/// one command table (256 B) plus a 4 KiB data buffer. All frames come
/// from the physical allocator, so the HBA can DMA into them.
struct PortMem {
    cl: u64,  // command list phys
    fis: u64, // FIS phys
    ct: u64,  // command table phys
    buf: u64, // 4 KiB data buffer phys
}

fn alloc_dma_frame(s64a: bool) -> Option<u64> {
    let p = kalloc::alloc_frame()?;
    if !s64a && (p >> 32) != 0 {
        kalloc::free_frame(p);
        return None;
    }
    Some(p)
}

impl PortMem {
    fn alloc(s64a: bool) -> Option<Self> {
        let cl = alloc_dma_frame(s64a)?;
        let Some(fis) = alloc_dma_frame(s64a) else {
            kalloc::free_frame(cl);
            return None;
        };
        let Some(ct) = alloc_dma_frame(s64a) else {
            kalloc::free_frame(fis);
            kalloc::free_frame(cl);
            return None;
        };
        let Some(buf) = alloc_dma_frame(s64a) else {
            kalloc::free_frame(ct);
            kalloc::free_frame(fis);
            kalloc::free_frame(cl);
            return None;
        };
        Some(Self { cl, fis, ct, buf })
    }

    fn free(self) {
        kalloc::free_frame(self.buf);
        kalloc::free_frame(self.ct);
        kalloc::free_frame(self.fis);
        kalloc::free_frame(self.cl);
    }
}

/// Cached scratch per disk. Populated at init so no runtime I/O
/// leaks frames or shifts the post-boot frame-leak baseline.
static mut MEM: [Option<PortMem>; MAX_DISKS] = [
    None, None, None, None, None, None, None, None,
];

fn mem_for(i: usize) -> Option<&'static PortMem> {
    if ABAR.load(Ordering::Relaxed) == 0 {
        return None;
    }
    // SAFETY: single-threaded init/syscall context, like the rest of
    // the driver's statics.
    unsafe {
        let slot = &mut *core::ptr::addr_of_mut!(MEM);
        if slot[i].is_none() {
            let s64a = r32(CAP) & CAP_S64A != 0;
            slot[i] = PortMem::alloc(s64a);
        }
        slot[i].as_ref()
    }
}

fn phys_ptr(p: u64) -> *mut u8 {
    mm::pmap(p) as *mut u8
}

fn zero(p: u64, n: usize) {
    // SAFETY: p is a frame we own and the engine is stopped.
    unsafe { core::ptr::write_bytes(phys_ptr(p), 0, n) }
}

fn port_clear_err(p: usize) {
    w32(port_reg(p, PXSERR), 0xffff_ffff);
    w32(port_reg(p, PXIS), 0xffff_ffff);
}

/// Bring one port's DMA engines to an idle stop (AHCI §10.3.1).
fn port_stop(p: usize) -> bool {
    let cmd = port_reg(p, PXCMD);
    // Spec §10.3.1 order: clear ST and drain CR first, then clear
    // FRE and drain FR — stopping the FIS engine mid-post can
    // otherwise drop a received FIS.
    w32(cmd, r32(cmd) & !CMD_ST);
    for _ in 0..100_000u32 {
        if r32(cmd) & CMD_CR == 0 {
            break;
        }
        core::hint::spin_loop();
    }
    if r32(cmd) & CMD_CR != 0 {
        return false;
    }
    w32(cmd, r32(cmd) & !CMD_FRE);
    for _ in 0..100_000u32 {
        if r32(cmd) & CMD_FR == 0 {
            return true;
        }
        core::hint::spin_loop();
    }
    false
}

/// Park a port and sever any stale firmware/probed base addresses so
/// reclaimed frames can never receive stray HBA DMA. Returns whether
/// the engine cleanly stopped (callers must NOT free DMA frames when
/// false).
fn port_detach(p: usize) -> bool {
    w32(port_reg(p, PXIE), 0);
    let stopped = port_stop(p);
    port_clear_err(p);
    if stopped {
        w32(port_reg(p, PXCLB), 0);
        w32(port_reg(p, PXCLB) + 4, 0);
        w32(port_reg(p, PXFB), 0);
        w32(port_reg(p, PXFB) + 4, 0);
    }
    stopped
}

/// AHCI §3.3.7 / §6.2.2.1 Command List Override: clear stuck BSY|DRQ
/// in PxTFD prior to setting PxCMD.ST when the HBA supports CAP.SCLO.
fn port_clo(p: usize) {
    if r32(CAP) & CAP_SCLO == 0 {
        return;
    }
    let cmd = port_reg(p, PXCMD);
    w32(cmd, r32(cmd) | CMD_CLO);
    for _ in 0..100_000u32 {
        if r32(cmd) & CMD_CLO == 0 {
            return;
        }
        core::hint::spin_loop();
    }
    w32(cmd, r32(cmd) & !CMD_CLO);
}

/// HBA reset (AHCI §10.4.3, Linux `ahci_reset_controller`): set
/// GHC.HR and wait for it to self-clear, clearing any stale
/// firmware state before the driver programs the ports.
/// Best-effort: on timeout the caller continues with the old
/// park-the-ports path, so a wedged controller degrades to the
/// previous behavior instead of losing every disk.
fn hba_reset() -> bool {
    w32(GHC, r32(GHC) | GHC_HR);
    for _ in 0..1_000_000u32 {
        if r32(GHC) & GHC_HR == 0 {
            return true;
        }
        core::hint::spin_loop();
    }
    crate::log::printk(format_args!("rustux: ahci: HBA reset timeout, continuing"));
    false
}

/// BIOS/OS handoff (AHCI §3.1.11, Linux `ahci_bios_handoff`): when
/// CAP2 reports BIOS ownership support and the BIOS semaphore is
/// set, request ownership (OOS) and wait for BOS to clear. No-op
/// when the HBA reports no BIOS ownership (QEMU) or no support.
fn bios_handoff() {
    if r32(CAP2) & CAP2_BOH == 0 {
        return;
    }
    if r32(BOHC) & BOHC_BOS == 0 {
        return;
    }
    w32(BOHC, r32(BOHC) | BOHC_OOS);
    for _ in 0..5_000_000u32 {
        if r32(BOHC) & BOHC_BOS == 0 {
            return;
        }
        core::hint::spin_loop();
    }
    crate::log::printk(format_args!(
        "rustux: ahci: BIOS handoff timeout, continuing"
    ));
}

/// COMRESET error recovery (libata `sata_link_hardreset`): stop the
/// engine, clear SError, assert PxSCTL.DET=1 (COMRESET), release
/// it, and wait for the link (PxSSTS DET=3). Returns whether the
/// link came back. One retry per failed command is enough — a
/// second failure is real hardware trouble, not a stale FIS.
fn port_comreset(p: usize) -> bool {
    let _ = port_stop(p);
    port_clear_err(p);
    let sctl = port_reg(p, PXSCTL);
    w32(sctl, (r32(sctl) & !0xf) | 1);
    for _ in 0..10_000u32 {
        core::hint::spin_loop();
    }
    w32(sctl, r32(sctl) & !0xf);
    for _ in 0..2_000_000u32 {
        if r32(port_reg(p, PXSSTS)) & 0xf == 3 {
            return true;
        }
        core::hint::spin_loop();
    }
    false
}

/// Program base registers on an already-stopped port, start FRE/ST
/// (recovering stuck BSY|DRQ via CLO if needed), ring slot 0, and
/// poll to completion. Stops the engine before returning on any error
/// or timeout so no aborted transfer remains live against `m`.
fn run_slot0(p: usize, m: &PortMem) -> bool {
    let cmd_r = port_reg(p, PXCMD);
    let tfd_r = port_reg(p, PXTFD);
    let ci_r = port_reg(p, PXCI);
    let is_r = port_reg(p, PXIS);

    w32(port_reg(p, PXCLB), m.cl as u32);
    w32(port_reg(p, PXCLB) + 4, (m.cl >> 32) as u32);
    w32(port_reg(p, PXFB), m.fis as u32);
    w32(port_reg(p, PXFB) + 4, (m.fis >> 32) as u32);
    port_clear_err(p);

    // Enable FIS RX first while ST is still 0 so CLO (if needed)
    // runs in the spec-mandated ST==0 state.
    w32(cmd_r, r32(cmd_r) | CMD_FRE);
    if r32(tfd_r) & (TFD_BSY | TFD_DRQ) != 0 {
        port_clo(p);
    }
    let mut ready = false;
    for _ in 0..100_000u32 {
        if r32(tfd_r) & (TFD_BSY | TFD_DRQ) == 0 {
            ready = true;
            break;
        }
        core::hint::spin_loop();
    }
    if !ready {
        let _ = port_stop(p);
        port_clear_err(p);
        return false;
    }

    port_clear_err(p);
    w32(cmd_r, r32(cmd_r) | CMD_FRE | CMD_ST);
    w32(ci_r, 1);

    // Wait for slot 0 to retire (PxCI bit 0 clear). Errored commands
    // never clear PxCI, so watch PxIS fatal error bits in parallel.
    for _ in 0..2_000_000u32 {
        if r32(is_r) & IS_ERR != 0 {
            let _ = port_stop(p);
            port_clear_err(p);
            return false;
        }
        if r32(ci_r) & 1 == 0 {
            if r32(tfd_r) & TFD_ERR != 0 {
                let _ = port_stop(p);
                port_clear_err(p);
                return false;
            }
            return true;
        }
        core::hint::spin_loop();
    }
    let _ = port_stop(p);
    port_clear_err(p);
    false
}

/// Issue one ATA command and wait for it to finish. `count == 0`
/// selects a non-data command (PRDTL=0); `write` selects the DMA
/// direction when `count > 0`. One COMRESET + retry on failure:
/// a command the device never completed is safe to re-issue with
/// the same LBA/data (reads, writes and flush are idempotent).
fn issue(p: usize, m: &PortMem, cmd: u8, lba: u64, count: u16, write: bool) -> bool {
    if issue_once(p, m, cmd, lba, count, write) {
        return true;
    }
    if port_comreset(p) {
        return issue_once(p, m, cmd, lba, count, write);
    }
    false
}

fn issue_once(p: usize, m: &PortMem, cmd: u8, lba: u64, count: u16, write: bool) -> bool {
    // Stop the engine BEFORE touching the command structures — while
    // ST/FRE are set the HBA owns the command list and receive-FIS
    // buffer (D2H FIS writes into m.fis land asynchronously).
    if !port_stop(p) {
        return false;
    }
    zero(m.cl, 1024);
    zero(m.fis, 256);
    zero(m.ct, 256);
    if count > 0 && !write {
        zero(m.buf, (count as usize) * 512);
    }

    // Register H2D FIS, built by the proven klib constructor
    // (ports/ahci records it byte-identical to the reference).
    // SAFETY: m.fis is our frame.
    unsafe {
        let f = phys_ptr(m.fis);
        let fis = klib::ahci_parse::fis_reg_h2d(cmd, lba, count);
        core::ptr::copy_nonoverlapping(fis.as_ptr(), f, 20);
    }

    // Command list entry 0: CFL=5 dwords, W (bit 6) for host->device,
    // P (bit 7 — NOT bit 31, which is PRDTL[15] and previously turned
    // PRDTL=1 into 0x8001 = 32,769 SG entries, reading 512 KiB past
    // m.ct and tripping QEMU's ide_dma_cb prep_size assert whenever
    // m.ct sat within 512 KiB of top-of-RAM).
    // SAFETY: m.cl is our frame.
    unsafe {
        let cl = phys_ptr(m.cl) as *mut u32;
        let w_bit = if write { CH_WRITE } else { 0 };
        let (prdtl, p_bit) = if count == 0 {
            (0, 0)
        } else {
            (1 << 16, CH_PREFETCH)
        };
        cl.write_volatile(5 | w_bit | p_bit | prdtl);
        cl.add(1).write_volatile(0);
        cl.add(2).write_volatile(m.ct as u32);
        cl.add(3).write_volatile((m.ct >> 32) as u32);
    }

    // Command table: 64-byte CFIS, 16-byte ACMD, then the PRDT at 0x80.
    // SAFETY: m.ct is our frame; the FIS copy is 20 bytes of a 64-byte slot.
    unsafe {
        let ct = phys_ptr(m.ct);
        core::ptr::copy_nonoverlapping(phys_ptr(m.fis), ct, 20);
        if count > 0 {
            let prdt = ct.add(0x80) as *mut u32;
            prdt.write_volatile(m.buf as u32);
            prdt.add(1).write_volatile((m.buf >> 32) as u32);
            prdt.add(2).write_volatile(0);
            prdt.add(3)
                .write_volatile(klib::ahci_parse::prdt_dbc(count as u32));
        }
    }

    run_slot0(p, m)
}

/// IDENTIFY a port's disk using caller-supplied DMA scratch and return
/// its sector count (u64 — see DISK_SECTORS). The count comes from
/// `klib::ahci_parse::parse_identify`: LBA48 words 100-103 when word
/// 83 bit 10 says LBA48 is supported, else the LBA28 words 60-61.
fn identify(p: usize, m: &PortMem) -> Option<u64> {
    identify_cmd(p, m, ATA_IDENTIFY)
}

/// Same as `identify`, but with an explicit command byte: ATAPI
/// devices answer IDENTIFY PACKET DEVICE (0xA1, ATA8-ACS §7.7) and
/// abort plain IDENTIFY (0xEC). Success alone classifies the port —
/// the packet page itself is not parsed here.
fn identify_cmd(p: usize, m: &PortMem, cmd: u8) -> Option<u64> {
    if !issue(p, m, cmd, 0, 1, false) {
        return None;
    }
    // SAFETY: m.buf is our frame, filled by the HBA.
    let b = unsafe { core::slice::from_raw_parts(phys_ptr(m.buf), 512) };
    let mut page = [0u8; 512];
    page.copy_from_slice(b);
    klib::ahci_parse::parse_identify(&page)
}

/// Classify a port whose PxSIG is unreadable (0xffffffff after an
/// HBA reset): IDENTIFY answers on ATA; on ATAPI it aborts and the
/// error D2H FIS carries the 0x14/0xEB taskfile signature in its LBA
/// mid/high bytes (FIS bytes 5,6 — libata `ata_dev_classify`,
/// libata-core.c:1072). Returns SIG_ATA, SIG_ATAPI, or 0xffffffff
/// when neither answers. The probe scratch is freed (after a
/// detach, like the other failure paths); the caller's store path
/// allocates its own and re-runs IDENTIFY, which is idempotent.
/// If the error FIS carries no signature (QEMU completes the abort
/// without a D2H FIS, or run_slot0 returns on TFES before the FIS
/// DMA lands — IS_ERR includes TFES), fall back to IDENTIFY PACKET
/// DEVICE (0xA1, ATA8-ACS §7.7): it succeeds on ATAPI and aborts on
/// ATA, so success alone classifies the port.
fn probe_class(p: usize, s64a: bool) -> u32 {
    let Some(m) = PortMem::alloc(s64a) else {
        return 0xffff_ffff;
    };
    let r = if identify(p, &m).is_some() {
        SIG_ATA
    } else {
        // SAFETY: m.fis is our frame; a failed command leaves the
        // error D2H FIS there (zeroed when no FIS arrived at all).
        let (lbam, lbah) = unsafe {
            let f = phys_ptr(m.fis);
            (*f.add(5), *f.add(6))
        };
        // TEMPORARY diagnostic for gate 7: what did the aborted
        // IDENTIFY actually leave in the FIS buffer?
        let (b0, b1, b2, b3, b4, b5, b6, b7) = unsafe {
            let f = phys_ptr(m.fis);
            (
                *f,
                *f.add(1),
                *f.add(2),
                *f.add(3),
                *f.add(4),
                *f.add(5),
                *f.add(6),
                *f.add(7),
            )
        };
        crate::log::printk(format_args!(
            "rustux: ahci: DBG port {} probe fis={:02x} {:02x} {:02x} {:02x} {:02x} {:02x} {:02x} {:02x} tfd={:#x}",
            p, b0, b1, b2, b3, b4, b5, b6, b7,
            r32(port_reg(p, PXTFD))
        ));
        if lbam == 0x14 && lbah == 0xeb {
            SIG_ATAPI
        } else if identify_cmd(p, &m, ATA_IDENTIFY_PACKET).is_some() {
            SIG_ATAPI
        } else {
            0xffff_ffff
        }
    };
    if port_detach(p) {
        m.free();
    }
    r
}

/// Probe the controller and fill the disk table. Returns the disk
/// count. `is_mmio` must confirm the ABAR is device memory.
pub fn init(is_mmio: impl Fn(u64, u64) -> bool) -> u32 {
    let Some((bus, dev, fun)) = find_controller() else {
        return 0;
    };
    pci::command_or(bus, dev, fun, pci::CMD_MEM_SPACE | pci::CMD_BUS_MASTER);
    let bar = pci::bar_raw(bus, dev, fun, 5);
    // AHCI §2.1.11: ABAR (BAR5) is a 32-bit memory BAR (bits 2:0 == 0).
    if bar & 0x7 != 0 {
        return 0;
    }
    let base = (bar & !0xf) as u64;
    if base == 0 || !is_mmio(base, 0x1100) {
        return 0;
    }
    ABAR.store(base, Ordering::Relaxed);
    // AHCI §10.4.3 + §3.1.11: reset the HBA out of any firmware
    // state, then take ownership from the BIOS if it holds it.
    // Both are best-effort (see the helpers) — QEMU needs neither.
    let _ = hba_reset();
    bios_handoff();
    // Enable AHCI mode with global interrupts masked (polled driver)
    // and clear any firmware-latched top-level IS bits.
    let ghc = r32(GHC);
    w32(GHC, (ghc | GHC_AE) & !GHC_IE);
    w32(IS, 0xffff_ffff);

    let cap = r32(CAP);
    let capi = klib::ahci_parse::cap_decode(cap, r32(CAP2));
    crate::log::printk(format_args!(
        "rustux: ahci: CAP {:#x} {} ports {} slots sss={} s64a={} ncq={}",
        cap, capi.n_ports, capi.n_cmd_slots, capi.sss, capi.s64a, capi.ncq
    ));
    let s64a = capi.s64a;
    let pi = r32(PI);
    crate::log::printk(format_args!("rustux: ahci: DBG PI={:#x}", pi));
    let mut n = 0usize;
    for p in 0..32usize {
        if pi & (1 << p) == 0 {
            continue;
        }
        // Always park firmware-started engines (OVMF leaves PxCLB/PxFB
        // pointing into BootServicesData RAM that our buddy reclaims).
        let detached = port_detach(p);
        crate::log::printk(format_args!(
            "rustux: ahci: DBG port {} detach={} ssts0={:#x}",
            p,
            detached,
            r32(port_reg(p, PXSSTS))
        ));
        if !detached {
            continue;
        }
        // Link-up: the HBA reset above drops every PHY link, and
        // QEMU does not re-establish them on its own — a passive
        // wait for DET==3 after the reset still sees 0 disks (gate
        // 2). The driver must drive COMRESET itself (PxSCTL.DET=1),
        // exactly like libata: `ahci_reset_controller` (libahci.c)
        // is followed by per-port `ahci_hardreset` →
        // `sata_link_hardreset`, which asserts COMRESET, releases
        // it, then debounces SStatus (`sata_link_debounce`,
        // libata-sata.c:235) before DET is trusted. A port whose
        // link is already up skips the COMRESET via a short poll.
        // SUD stays SSS-only and goes first so a spun-down device
        // can come up at all (AHCI §10.3.2).
        if capi.sss {
            let cmd = port_reg(p, PXCMD);
            w32(cmd, r32(cmd) | CMD_SUD);
        }
        let mut up = false;
        for _ in 0..200_000u32 {
            if r32(port_reg(p, PXSSTS)) & 0xf == 3 {
                up = true;
                break;
            }
            core::hint::spin_loop();
        }
        if !up {
            up = port_comreset(p);
        }
        if !up {
            continue;
        }
        let ssts = r32(port_reg(p, PXSSTS));
        // Signature wait: after a (COM)RESET the HBA only fills
        // PxSIG from the device's first D2H FIS; reading it while
        // DET is already 3 but the FIS hasn't landed returns
        // 0xffffffff and every port is skipped as unknown (gate 4b:
        // ssts=0x113, sig=0xffffffff on ports 0 and 2). Poll PxTFD
        // for BSY|DRQ clear — the D2H FIS sets TFD — then read SIG.
        // Bounded like run_slot0's readiness wait; a stuck device
        // just leaves SIG unread and the port skipped.
        let tfd_r = port_reg(p, PXTFD);
        for _ in 0..200_000u32 {
            if r32(tfd_r) & (TFD_BSY | TFD_DRQ) == 0 {
                break;
            }
            core::hint::spin_loop();
        }
        let mut sig = r32(port_reg(p, PXSIG));
        if ssts & 0xf != 3 {
            continue; // no device, or link not established
        }
        if sig != SIG_ATA && sig != SIG_ATAPI {
            // Unknown signature (0xffffffff after an HBA reset — the
            // HBA only fills PxSIG from the first D2H FIS, and the
            // TFD wait above doesn't guarantee it landed; gate 5
            // still read 0xffffffff). Resolve it by command probe
            // instead (libata ata_dev_classify, libata-core.c:1072:
            // taskfile LBA mid/high — 0x14/0xEB is ATAPI).
            sig = probe_class(p, s64a);
        }
        crate::log::printk(format_args!(
            "rustux: ahci: DBG port {} up ssts={:#x} sig={:#x}",
            p, ssts, sig
        ));
        if sig == SIG_ATAPI {
            // Allocate once during init so the frames sit inside the
            // boot leak-check baseline, only publishing ATAPI_PORT if
            // scratch allocation succeeded.
            let slot = unsafe { &mut *core::ptr::addr_of_mut!(ATAPI_MEM) };
            if slot.is_none() {
                if let Some(m) = PortMem::alloc(s64a) {
                    *slot = Some(m);
                    ATAPI_PORT.store(p as u32, Ordering::Relaxed);
                }
            }
            continue;
        }
        if sig != SIG_ATA || n >= MAX_DISKS {
            continue;
        }
        let Some(m) = PortMem::alloc(s64a) else {
            continue;
        };
        if let Some(secs) = identify(p, &m) {
            crate::log::printk(format_args!(
                "rustux: ahci: DBG port {} identify ok secs={}",
                p, secs
            ));
            // Reuse the IDENTIFY scratch as this disk's permanent MEM
            // slot instead of leaking 4 frames per probed port, and
            // keep the IDENTIFY page for HDIO_GET_IDENTITY — m.buf
            // still holds it here; later I/O overwrites it.
            unsafe {
                core::ptr::copy_nonoverlapping(
                    phys_ptr(m.buf),
                    (*core::ptr::addr_of_mut!(IDENTIFY))[n].as_mut_ptr(),
                    512,
                );
                (*core::ptr::addr_of_mut!(MEM))[n] = Some(m);
            };
            DISK_PORT[n].store(p as u32, Ordering::Relaxed);
            DISK_SECTORS[n].store(secs, Ordering::Relaxed);
            n += 1;
        } else {
            crate::log::printk(format_args!(
                "rustux: ahci: DBG port {} identify FAILED",
                p
            ));
            if port_detach(p) {
                m.free();
            }
        }
    }
    NDISKS.store(n as u32, Ordering::Relaxed);
    crate::log::printk(format_args!("rustux: ahci: {} disk(s) on {:#x}", n, base));
    if n > 0 {
        crate::log::printk(format_args!("rustux: ahci: disk0 flush {}", flush(0)));
    }
    n as u32
}

pub fn disks() -> u32 {
    NDISKS.load(Ordering::Relaxed)
}

pub fn disk_sectors(i: usize) -> u64 {
    if i >= MAX_DISKS {
        return 0;
    }
    DISK_SECTORS[i].load(Ordering::Relaxed)
}

pub fn disk_capacity(i: usize) -> u64 {
    disk_sectors(i).saturating_mul(512)
}

/// Copy disk `i`'s IDENTIFY DEVICE page into `out` — the payload
/// of HDIO_GET_IDENTITY. False when the disk is not an AHCI disk.
pub fn identify_data(i: usize, out: &mut [u8; 512]) -> bool {
    if i >= MAX_DISKS || disk_sectors(i) == 0 {
        return false;
    }
    // SAFETY: IDENTIFY is written once at init, read-only after.
    unsafe { out.copy_from_slice(&(*core::ptr::addr_of!(IDENTIFY))[i]) };
    true
}

/// Sectors per command: the data frame is 4 KiB, so 8 sectors fit
/// one PRDT entry. Batching is what makes an image install take
/// seconds instead of minutes (one polled command per sector would be
/// ~131k commands for a 67 MB image).
pub const BATCH: usize = 8;

/// Read `count` sectors (1..=BATCH) starting at `lba` into `buf`,
/// which must hold count*512 bytes.
pub fn read_range(i: usize, lba: u64, count: usize, buf: &mut [u8]) -> bool {
    let Some(bytes) = count.checked_mul(512) else {
        return false;
    };
    if i >= MAX_DISKS || count == 0 || count > BATCH || buf.len() < bytes {
        return false;
    }
    let secs = disk_sectors(i);
    if secs == 0 || lba.checked_add(count as u64).is_none_or(|end| end > secs) {
        return false;
    }
    let p = DISK_PORT[i].load(Ordering::Relaxed) as usize;
    let Some(m) = mem_for(i) else { return false };
    if !issue(p, m, ATA_READ_DMA_EXT, lba, count as u16, false) {
        return false;
    }
    // SAFETY: m.buf is our 4 KiB frame, filled by the HBA.
    unsafe {
        core::ptr::copy_nonoverlapping(phys_ptr(m.buf), buf.as_mut_ptr(), count * 512);
    }
    true
}

/// Write `count` sectors (1..=BATCH) from `buf`.
pub fn write_range(i: usize, lba: u64, count: usize, buf: &[u8]) -> bool {
    let Some(bytes) = count.checked_mul(512) else {
        return false;
    };
    if i >= MAX_DISKS || count == 0 || count > BATCH || buf.len() < bytes {
        return false;
    }
    let secs = disk_sectors(i);
    if secs == 0 || lba.checked_add(count as u64).is_none_or(|end| end > secs) {
        return false;
    }
    let p = DISK_PORT[i].load(Ordering::Relaxed) as usize;
    let Some(m) = mem_for(i) else { return false };
    // SAFETY: m.buf is our 4 KiB frame; buf holds count*512 bytes.
    unsafe {
        core::ptr::copy_nonoverlapping(buf.as_ptr(), phys_ptr(m.buf), count * 512);
    }
    issue(p, m, ATA_WRITE_DMA_EXT, lba, count as u16, true)
}

/// Read one 512-byte sector from disk `i`.
#[allow(dead_code)]
pub fn read_sector(i: usize, lba: u64, buf: &mut [u8; 512]) -> bool {
    read_range(i, lba, 1, buf)
}

/// FLUSH CACHE EXT — non-data command (`count = 0`, `PRDTL = 0`) that
/// commits the port's volatile write cache.
pub fn flush(i: usize) -> bool {
    if i >= MAX_DISKS || disk_sectors(i) == 0 {
        return false;
    }
    let p = DISK_PORT[i].load(Ordering::Relaxed) as usize;
    let Some(m) = mem_for(i) else { return false };
    issue(p, m, ATA_FLUSH_EXT, 0, 0, false)
}

/// Write one 512-byte sector to disk `i`.
#[allow(dead_code)]
pub fn write_sector(i: usize, lba: u64, buf: &[u8; 512]) -> bool {
    write_range(i, lba, 1, buf)
}

fn atapi_mem() -> Option<&'static PortMem> {
    // SAFETY: populated during the init port scan, read-only after.
    unsafe { (*core::ptr::addr_of!(ATAPI_MEM)).as_ref() }
}

/// Issue one ATAPI PACKET command (0xa0): the 12-byte CDB rides in
/// the command table's ACMD area, the byte-count limit sits in the
/// LBA mid/high FIS fields, and returned data DMAs into buf then
/// copies out to `din`. din.len() <= 4096 is enforced by callers.
/// Same one-COMRESET-plus-retry discipline as `issue`.
fn issue_packet(p: usize, m: &PortMem, cdb: &[u8; 12], din: &mut [u8]) -> bool {
    if issue_packet_once(p, m, cdb, din) {
        return true;
    }
    if port_comreset(p) {
        return issue_packet_once(p, m, cdb, din);
    }
    false
}

fn issue_packet_once(p: usize, m: &PortMem, cdb: &[u8; 12], din: &mut [u8]) -> bool {
    if din.len() > 4096 {
        return false;
    }
    // Same ordering rule as issue(): park the engine before the
    // command structures are rewritten.
    if !port_stop(p) {
        return false;
    }
    zero(m.cl, 1024);
    zero(m.fis, 256);
    zero(m.ct, 256);
    // AHCI §4.2.3.3 requires an even byte count (PRDT DBC bit 0 == 1);
    // m.buf is a full 4 KiB page so rounding <=4096 up by 1 stays
    // in-bounds, and zeroing prevents short replies (e.g. READ TOC)
    // from leaking stale bytes from prior reads.
    let dma_bytes = (din.len() + 1) & !1;
    if dma_bytes > 0 {
        zero(m.buf, dma_bytes);
    }

    // SAFETY: m.fis is our frame.
    unsafe {
        let f = phys_ptr(m.fis);
        *f = 0x27; // FIS_TYPE_REG_H2D
        *f.add(1) = 0x80; // C = 1
        *f.add(2) = 0xa0; // PACKET
        // f[3] features = 0 — PIO data phase, no DMA bit.
        let bc = dma_bytes.min(0xfffe);
        *f.add(5) = (bc & 0xff) as u8; // LBA mid — byte count lo
        *f.add(6) = ((bc >> 8) & 0xff) as u8; // LBA hi — count hi
    }

    // Command list entry 0: CFL=5, A (bit 5) for ATAPI, P (bit 7) and
    // PRDTL=1 only when the command has a data phase.
    // SAFETY: m.cl is our frame.
    unsafe {
        let cl = phys_ptr(m.cl) as *mut u32;
        let (prdtl, p_bit) = if dma_bytes == 0 {
            (0, 0)
        } else {
            (1 << 16, CH_PREFETCH)
        };
        cl.write_volatile(5 | CH_ATAPI | p_bit | prdtl);
        cl.add(1).write_volatile(0);
        cl.add(2).write_volatile(m.ct as u32);
        cl.add(3).write_volatile((m.ct >> 32) as u32);
    }

    // SAFETY: m.ct is our frame; CFIS is 20B, the 12B CDB sits in
    // the 16-byte ACMD area at 0x40, PRDT lives at 0x80.
    unsafe {
        let ct = phys_ptr(m.ct);
        core::ptr::copy_nonoverlapping(phys_ptr(m.fis), ct, 20);
        core::ptr::copy_nonoverlapping(cdb.as_ptr(), ct.add(0x40), 12);
        if dma_bytes > 0 {
            let prdt = ct.add(0x80) as *mut u32;
            prdt.write_volatile(m.buf as u32);
            prdt.add(1).write_volatile((m.buf >> 32) as u32);
            prdt.add(2).write_volatile(0);
            prdt.add(3).write_volatile((dma_bytes as u32 - 1) & 0x3f_ffff);
        }
    }

    if !run_slot0(p, m) {
        return false;
    }
    if !din.is_empty() {
        // SAFETY: the device DMA'd into our 4KiB buf; copy back
        // exactly what we advertised.
        unsafe {
            core::ptr::copy_nonoverlapping(phys_ptr(m.buf), din.as_mut_ptr(), din.len());
        }
    }
    true
}

/// ATAPI packet pass-through on the scanned CD-ROM port — the
/// transport for the CDROM* ioctl family. din may be empty for
/// no-data commands (PREVENT ALLOW).
pub fn atapi_cmd(cdb: &[u8; 12], din: &mut [u8]) -> bool {
    let p = ATAPI_PORT.load(Ordering::Relaxed);
    if p == u32::MAX || din.len() > 4096 {
        return false;
    }
    let Some(m) = atapi_mem() else {
        return false;
    };
    issue_packet(p as usize, m, cdb, din)
}
