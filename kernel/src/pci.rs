//! pci — PCI config-space enumeration via the legacy CF8/CFC I/O ports.
//!
//! Firmware (OVMF) has already assigned bus numbers and BARs, so a
//! read-only recursive walk discovers the whole topology: bus 0
//! depth-first, following PCI-to-PCI bridges' secondary bus numbers —
//! the same shape as Linux's early pci_direct_probe. Lines go into the
//! printk ring; the caller's next drain flushes them.

use crate::log::printk;
use crate::pio;

const CFG_ADDR: u16 = 0xcf8;
const CFG_DATA: u16 = 0xcfc;

fn cfg_addr(bus: u8, dev: u8, f: u8, off: u8) -> u32 {
    0x8000_0000 | (bus as u32) << 16 | (dev as u32) << 11 | (f as u32) << 8 | (off as u32 & 0xfc)
}

pub fn read32(bus: u8, dev: u8, f: u8, off: u8) -> u32 {
    // SAFETY: CF8/CFC is the architected config mechanism; a read of a
    // nonexistent function returns 0xffffffff, never faults.
    unsafe {
        pio::outl(CFG_ADDR, cfg_addr(bus, dev, f, off));
        pio::inl(CFG_DATA)
    }
}

pub fn write32(bus: u8, dev: u8, f: u8, off: u8, v: u32) {
    // SAFETY: CF8/CFC config write; callers pick architected offsets.
    unsafe {
        pio::outl(CFG_ADDR, cfg_addr(bus, dev, f, off));
        pio::outl(CFG_DATA, v);
    }
}

/// 16-bit config write — CF8/CFC only moves whole dwords, so this is
/// a read-modify-write of the aligned dword containing `off`.
pub fn write16(bus: u8, dev: u8, f: u8, off: u8, v: u16) {
    let shift = (off as u32 & 2) * 8;
    let w = read32(bus, dev, f, off);
    let w = (w & !(0xffff_u32 << shift)) | (v as u32) << shift;
    write32(bus, dev, f, off, w);
}

/// Locate a function by vendor/device ID. Returns (bus, dev, fn).
pub fn find(vendor: u16, device: u16) -> Option<(u8, u8, u8)> {
    for bus in 0..=255u8 {
        for dev in 0..32u8 {
            let mut f = 0u8;
            loop {
                let id = read32(bus, dev, f, 0);
                if id == vendor as u32 | (device as u32) << 16 {
                    return Some((bus, dev, f));
                }
                let v = id as u16;
                if v == 0xffff || v == 0 {
                    break;
                }
                let hdr = read8(bus, dev, f, 0x0e);
                if (f == 0 && hdr & 0x80 == 0) || f == 7 {
                    break;
                }
                f += 1;
            }
        }
    }
    None
}

/// Command-register bits the PCI spec defines.
pub const CMD_IO_SPACE: u16 = 1;
pub const CMD_MEM_SPACE: u16 = 1 << 1;
pub const CMD_BUS_MASTER: u16 = 1 << 2;

/// Read-modify-write OR of command-register bits.
pub fn command_or(bus: u8, dev: u8, f: u8, bits: u16) -> u16 {
    let v = read16(bus, dev, f, 0x04);
    let nv = v | bits;
    if nv != v {
        let w = read32(bus, dev, f, 0x04) & !(0xffff) | nv as u32;
        write32(bus, dev, f, 0x04, w);
    }
    nv
}

/// Raw BAR slot value (not decoded).
pub fn bar_raw(bus: u8, dev: u8, f: u8, slot: u8) -> u32 {
    read32(bus, dev, f, 0x10 + slot * 4)
}

/// Command bit 10: INTx emulation off (drivers using MSI set this).
pub const CMD_INTX_DISABLE: u16 = 1 << 10;

/// Walk the capability list (offset 0x34) for capability `id`.
/// Returns the capability's config offset.
pub fn find_cap(bus: u8, dev: u8, f: u8, id: u8) -> Option<u8> {
    // Status bit 4 = capability list present.
    if read16(bus, dev, f, 0x06) & (1 << 4) == 0 {
        return None;
    }
    let mut off = read8(bus, dev, f, 0x34) & !3;
    let mut hops = 0;
    while off >= 0x40 && hops < 48 {
        if read8(bus, dev, f, off) == id {
            return Some(off);
        }
        off = read8(bus, dev, f, off + 1) & !3;
        hops += 1;
    }
    None
}

/// MSI-X capability: table/PBA locations decoded and resolved to
/// physical addresses inside the BAR they live in.
pub struct MsixCap {
    /// Config offset of the capability.
    pub off: u8,
    /// Physical address of the MSI-X table (identity-mapped).
    pub table: usize,
    /// Number of table vectors (table size field + 1).
    pub nvec: u32,
}

/// MSI-X table/PBA geometry validator — pure arithmetic, shared by the
/// capability decoder and the nvdriver selftest matrix. The extents the
/// device advertises must fit inside the authoritatively sized BAR and
/// must not overlap each other; anything else fails closed BEFORE any
/// table write, because an out-of-BAR table would put vector writes
/// into unrelated physical memory.
pub fn validate_msix_layout(
    table_off: u64,
    nvec: u32,
    pba_off: u64,
    bar_size: u64,
) -> bool {
    if nvec == 0 || bar_size == 0 {
        return false;
    }
    let table_bytes = u64::from(nvec) * 16;
    let pba_bytes = u64::from(nvec).div_ceil(64) * 8;
    let Some(table_end) = table_off.checked_add(table_bytes) else {
        return false;
    };
    let Some(pba_end) = pba_off.checked_add(pba_bytes) else {
        return false;
    };
    if table_end > bar_size || pba_end > bar_size {
        return false;
    }
    if table_off < pba_end && pba_off < table_end {
        return false;
    }
    if table_off & 7 != 0 || pba_off & 7 != 0 {
        return false;
    }
    true
}
/// Locate and decode the MSI-X capability (id 0x11).
pub fn msix_cap(bus: u8, dev: u8, f: u8) -> Option<MsixCap> {
    let off = find_cap(bus, dev, f, 0x11)?;
    let ctrl = read16(bus, dev, f, off + 2);
    let nvec = (ctrl & 0x7ff) as u32 + 1;
    let tbl = read32(bus, dev, f, off + 4);
    let pba = read32(bus, dev, f, off + 8);
    let bir = (tbl & 7) as u8;
    if bir > 5 {
        return None;
    }
    // Geometry validation is not optional: without it a malformed device
    // can point the table outside its BAR and msix_set would write vector
    // dwords into unrelated physical memory. Split-BIR (PBA in a different
    // BAR than the table) is rejected rather than half-validated, and the
    // BAR is sized authoritatively — init-time transient probe, restored.
    if (pba & 7) as u8 != bir {
        return None;
    }
    let size = size_bar(bus, dev, f, bir)?;
    if !validate_msix_layout((tbl & !7) as u64, nvec, (pba & !7) as u64, size) {
        return None;
    }
    let bar = bar_raw(bus, dev, f, bir);
    if bar == 0 || bar == u32::MAX || bar & 1 != 0 {
        return None;
    }
    // A 64-bit BAR (type bits 0b100) holds its high dword in the
    // next BAR — dropping it pointed the table at low memory and
    // silently ate every entry write (seen on NVMe's BAR above 4G).
    let base = if bar & 6 == 4 && bir < 5 {
        ((read32(bus, dev, f, 0x10 + 4 * (bir + 1)) as u64) << 32
            | (bar & !0xf) as u64) as usize
    } else {
        (bar & !0xf) as usize
    };
    let table = base.checked_add((tbl & !7) as usize)?;
    Some(MsixCap { off, table, nvec })
}

/// One 16-byte MSI-X table entry: {addr_lo, addr_hi, data, ctrl}.
/// `vec` is the IDT vector the LAPIC delivers; `dest` its LAPIC ID.
/// `masked` keeps a vector quiet until software unmasks it.
pub unsafe fn msix_set(cap: &MsixCap, v: u32, vec: u8, dest: u8, masked: bool) {
    if v >= cap.nvec {
        return;
    }
    let Some(pa) = (cap.table as u64).checked_add((v as u64) * 16) else {
        return;
    };
    let e = crate::mm::pmap(pa) as *mut u32;
    // SAFETY: caller guarantees `table` is the MSI-X MMIO window.
    unsafe {
        e.write_volatile(0xfee0_0000 | (dest as u32) << 12);
        e.add(1).write_volatile(0);
        e.add(2).write_volatile(vec as u32);
        e.add(3).write_volatile(masked as u32);
    }
}

/// Flip the capability on: MSI-X enable (bit15), function mask off
/// (bit14), and silence INTx on the function. The message-control
/// field is 16-bit — write16 does the aligned dword RMW it needs.
pub fn msix_enable(bus: u8, dev: u8, f: u8, cap: &MsixCap) {
    let ctrl = read16(bus, dev, f, cap.off + 2);
    write16(bus, dev, f, cap.off + 2, (ctrl | 0x8000) & !0x4000);
    command_or(bus, dev, f, CMD_INTX_DISABLE);
}

pub fn read16(bus: u8, dev: u8, f: u8, off: u8) -> u16 {
    (read32(bus, dev, f, off) >> ((off as u32 & 2) * 8)) as u16
}

pub fn read8(bus: u8, dev: u8, f: u8, off: u8) -> u8 {
    (read32(bus, dev, f, off) >> ((off as u32 & 3) * 8)) as u8
}

/// Decode one BAR slot: (is_io, base, consumes_next_slot).
fn decode_bar(bus: u8, dev: u8, f: u8, off: u8, bar_max: u8) -> Option<(bool, u64, bool)> {
    let lo = read32(bus, dev, f, off);
    if lo == 0 || lo == u32::MAX {
        return None;
    }
    if lo & 1 != 0 {
        return Some((true, (lo & !3) as u64, false));
    }
    let ty = (lo >> 1) & 3;
    let mem64 = ty == 2;
    if (ty != 0 && !mem64) || (mem64 && off + 4 > bar_max) {
        return None;
    }
    let base = if mem64 {
        (lo & !0xf) as u64 | (read32(bus, dev, f, off + 4) as u64) << 32
    } else {
        (lo & !0xf) as u64
    };
    Some((false, base, mem64))
}

fn class_name(class: u8, sub: u8) -> &'static str {
    match (class, sub) {
        (0x00, 0x00) => "vga-compat",
        (0x01, 0x00) => "scsi",
        (0x01, 0x01) => "ide",
        (0x01, 0x06) => "sata/ahci",
        (0x02, _) => "network",
        (0x03, _) => "display",
        (0x04, _) => "multimedia",
        (0x06, 0x00) => "host bridge",
        (0x06, 0x01) => "isa bridge",
        (0x06, 0x04) => "pci-pci bridge",
        (0x06, 0x80) => "bridge",
        (0x0c, 0x03) => "usb",
        (0x0c, 0x05) => "smbus",
        _ => "device",
    }
}

/// Depth-first walk of one bus; follows bridges recursively.
fn scan_bus(bus: u8, depth: u8, seen: &mut [u64; 4]) -> u32 {
    if depth > 4 {
        return 0;
    }
    let bit = 1u64 << (bus & 63);
    let word = (bus >> 6) as usize;
    if seen[word] & bit != 0 {
        return 0;
    }
    seen[word] |= bit;
    let mut n = 0;
    for dev in 0..32u8 {
        let mut f = 0u8;
        loop {
            let id = read32(bus, dev, f, 0);
            let vendor = id as u16;
            if vendor == 0xffff || vendor == 0 {
                break;
            }
            n += 1;
            let device = (id >> 16) as u16;
            let class = read8(bus, dev, f, 0x0b);
            if vendor == 0x10de && class == 0x03 {
                let slot = (bus as u32) << 16 | (dev as u32) << 8 | f as u32;
                if NVGPU.load(core::sync::atomic::Ordering::Relaxed) == u32::MAX {
                    NVGPU.store(slot, core::sync::atomic::Ordering::Relaxed);
                }
            }
            let sub = read8(bus, dev, f, 0x0a);
            let progif = read8(bus, dev, f, 0x09);
            let hdr = read8(bus, dev, f, 0x0e);
            printk(format_args!(
                "rustux: pci: {bus:02x}:{dev:02x}.{f} [{vendor:04x}:{device:04x}] \
                 class {class:02x}{sub:02x}.{progif:02x} {}",
                class_name(class, sub)
            ));
            // Type-0 endpoints carry 6 BARs (0x10..=0x24); Type-1 bridges
            // carry only 2 (0x10..=0x14), and Type-2 CardBus has none.
            let bar_max = match hdr & 0x7f {
                0 => 0x24u8,
                1 => 0x14u8,
                _ => 0x0cu8,
            };
            let mut off = 0x10u8;
            let mut shown = 0;
            while off <= bar_max && shown < 2 {
                if let Some((is_io, base, mem64)) = decode_bar(bus, dev, f, off, bar_max) {
                    printk(format_args!(
                        "rustux: pci:   BAR{} {} @{base:#x}",
                        (off - 0x10) / 4,
                        if is_io { "io  " } else { "mmio" }
                    ));
                    shown += 1;
                    if mem64 {
                        off += 4;
                    }
                }
                off += 4;
            }
            // Header type 1: secondary bus number at 0x19.
            if hdr & 0x7f == 1 {
                let sec = read8(bus, dev, f, 0x19);
                if sec != 0 && sec != bus {
                    printk(format_args!("rustux: pci:   -> secondary bus {sec:02x}"));
                    n += scan_bus(sec, depth + 1, seen);
                }
            }
            // The multi-function bit lives in function 0's header type.
            if (f == 0 && hdr & 0x80 == 0) || f == 7 {
                break;
            }
            f += 1;
        }
    }
    n
}

/// First NVIDIA display function seen during scan. MMIO itself is
/// probed only after the caller can validate the BAR against the RAM map.
static NVGPU: core::sync::atomic::AtomicU32 =
    core::sync::atomic::AtomicU32::new(u32::MAX);

/// Pure BAR32 mask arithmetic proof used by the boot gate. The hardware
/// mask probe itself remains hardware-gated; these vectors pin the bit
/// math and rejection of I/O/64-bit/unimplemented forms.
pub fn bar32_size_selftest() -> bool {
    bar32_size(0xffff_0000) == Some(0x1_0000)
        && bar32_size(0xfff0_0000) == Some(0x10_0000)
        && bar32_size(0xffff_fff0) == Some(0x10)
        && bar32_size(0).is_none()
        && bar32_size(0xffff_0001).is_none()
        && bar32_size(0xffff_0002).is_none()
        && bar32_size(0xffff_0004).is_none()
        && bar32_size(0xffff_0006).is_none()
}

/// Validated NVIDIA BAR0 resource. The size is discovered with the
/// standard PCI mask probe during early boot, then the original BAR and
/// command register are restored before any driver use.
pub struct NvidiaBar0 {
    pub bus: u8,
    pub dev: u8,
    pub fun: u8,
    pub base: u64,
    pub size: u64,
}

/// Write only the low command half of config dword 0x04. CF8/CFC moves
/// whole dwords; zeroing the high/status half avoids writing back ones
/// that would clear RW1C status bits as a side effect.
fn write_command(bus: u8, dev: u8, f: u8, cmd: u16) {
    write32(bus, dev, f, 0x04, cmd as u32);
}

fn bar32_size(mask: u32) -> Option<u64> {
    if mask & 1 != 0 || (mask >> 1) & 3 != 0 {
        return None;
    }
    let bits = mask & !0xf;
    if bits == 0 {
        return None;
    }
    let size = (!bits).wrapping_add(1) as u64;
    if size == 0 || !size.is_power_of_two() {
        return None;
    }
    Some(size)
}

/// Size one 32-bit memory BAR using the standard all-ones mask probe.
/// Memory decode and bus mastering are disabled around the transient BAR
/// mutation, and both original values are restored before returning. A
/// malformed/hostile function that does not restore cleanly is rejected.
fn size_bar32(bus: u8, dev: u8, f: u8, off: u8) -> Option<u64> {
    let orig = read32(bus, dev, f, off);
    if orig == 0 || orig == u32::MAX || orig & 1 != 0 || (orig >> 1) & 3 != 0 {
        return None;
    }
    let cmd = read16(bus, dev, f, 0x04);
    let quiet = cmd & !(CMD_IO_SPACE | CMD_MEM_SPACE | CMD_BUS_MASTER);
    write_command(bus, dev, f, quiet);
    if read16(bus, dev, f, 0x04) != quiet {
        write_command(bus, dev, f, quiet);
        return None;
    }
    write32(bus, dev, f, off, u32::MAX);
    let mask = read32(bus, dev, f, off);
    write32(bus, dev, f, off, orig);
    if read32(bus, dev, f, off) != orig {
        write32(bus, dev, f, off, orig);
        write_command(bus, dev, f, quiet);
        return None;
    }
    write_command(bus, dev, f, cmd);
    if read16(bus, dev, f, 0x04) != cmd {
        write_command(bus, dev, f, quiet);
        return None;
    }
    let size = bar32_size(mask)?;
    let base = (orig & !0xf) as u64;
    if base & (size - 1) != 0 {
        return None;
    }
    Some(size)
}

/// Size one memory BAR (32- or 64-bit) with the standard all-ones mask
/// probe, same preservation discipline as size_bar32: memory decode and
/// bus mastering disabled around the transient mutation, original BAR
/// dword(s) and command register restored and verified before returning.
/// Init-time use only — never probe a BAR of a device in service.
fn size_bar(bus: u8, dev: u8, f: u8, bir: u8) -> Option<u64> {
    if bir > 5 {
        return None;
    }
    let off = 0x10 + 4 * bir;
    let orig = read32(bus, dev, f, off);
    if orig == 0 || orig == u32::MAX || orig & 1 != 0 {
        return None;
    }
    let is64 = (orig >> 1) & 3 == 2;
    if (orig >> 1) & 3 == 1 {
        return None; // reserved BAR type
    }
    if is64 && bir > 4 {
        return None; // a 64-bit BAR in slot 5 has no high dword
    }
    if !is64 {
        return size_bar32(bus, dev, f, off);
    }
    let off_hi = 0x10 + 4 * (bir + 1);
    let orig_hi = read32(bus, dev, f, off_hi);
    let cmd = read16(bus, dev, f, 0x04);
    let quiet = cmd & !(CMD_IO_SPACE | CMD_MEM_SPACE | CMD_BUS_MASTER);
    write_command(bus, dev, f, quiet);
    if read16(bus, dev, f, 0x04) != quiet {
        write_command(bus, dev, f, quiet);
        return None;
    }
    write32(bus, dev, f, off, u32::MAX);
    write32(bus, dev, f, off_hi, u32::MAX);
    let mask_lo = read32(bus, dev, f, off);
    let mask_hi = read32(bus, dev, f, off_hi);
    write32(bus, dev, f, off, orig);
    write32(bus, dev, f, off_hi, orig_hi);
    let restored = read32(bus, dev, f, off) == orig
        && read32(bus, dev, f, off_hi) == orig_hi;
    write_command(bus, dev, f, cmd);
    if !restored || read16(bus, dev, f, 0x04) != cmd {
        write_command(bus, dev, f, quiet);
        return None;
    }
    let bits = ((mask_hi as u64) << 32) | ((mask_lo & !0xf) as u64);
    if bits == 0 {
        return None;
    }
    let size = (!bits).wrapping_add(1);
    if size == 0 || !size.is_power_of_two() {
        return None;
    }
    let base = ((orig_hi as u64) << 32) | ((orig & !0xf) as u64);
    if base & (size - 1) != 0 {
        return None;
    }
    Some(size)
}
/// Resolve and validate the selected NVIDIA display function's BAR0.
/// `is_mmio` must certify that the full BAR overlaps no RAM-backed range;
/// unlike M1's fixed two-register probe, this validates the authoritative
/// sized aperture. The transient config writes are part of M2 resource
/// discovery and are restored before returning.
pub fn nvidia_bar0(is_mmio: impl Fn(u64, u64) -> bool, map_bytes: u64) -> Option<NvidiaBar0> {
    let slot = NVGPU.load(core::sync::atomic::Ordering::Relaxed);
    if slot == u32::MAX {
        return None;
    }
    let (bus, dev, fun) = ((slot >> 16) as u8, (slot >> 8) as u8, slot as u8);
    let (is_io, base, mem64) = decode_bar(bus, dev, fun, 0x10, 0x24)?;
    if is_io || mem64 || base == 0 || read16(bus, dev, fun, 0x04) & CMD_MEM_SPACE == 0 {
        return None;
    }
    let size = size_bar32(bus, dev, fun, 0x10)?;
    let end = base.checked_add(size)?;
    if end <= base || end > map_bytes || size < 0xa04 || !is_mmio(base, size) {
        return None;
    }
    Some(NvidiaBar0 {
        bus,
        dev,
        fun,
        base,
        size,
    })
}

/// Read-only NVIDIA chip probe for nvdriver M1/M2. BAR0 is sized and
/// validated as above, then PMC_BOOT_0/42 are read as idempotent
/// chip-identity registers. No device-memory writes are made.
pub fn nvidia_probe(is_mmio: impl Fn(u64, u64) -> bool, map_bytes: u64) -> bool {
    use nv_rs_core::gpu::chip_arch::BootId;
    let Some(bar0) = nvidia_bar0(is_mmio, map_bytes) else {
        return false;
    };
    let (bus, dev, f, base) = (bar0.bus, bar0.dev, bar0.fun, bar0.base);
    printk(format_args!(
        "rustux: nvdriver: {bus:02x}:{dev:02x}.{f} BAR0 @{base:#x} size {:#x}",
        bar0.size
    ));
    let lin = crate::mm::pmap(base);
    // SAFETY: the BAR range was validated as non-RAM MMIO and translated
    // through the kernel physmap. Both aligned u32 register reads are of
    // documented read-only PMC identity registers on a display function.
    let (boot0, boot42) = unsafe {
        (
            core::ptr::read_volatile(lin as *const u32),
            core::ptr::read_volatile((lin + 0xa00) as *const u32),
        )
    };
    let id = BootId::from_pmc_boot(boot0, boot42);
    match id.profile() {
        Some(p) => printk(format_args!(
            "rustux: nvdriver: {bus:02x}:{dev:02x}.{f} {:?} boot42={boot42:#x} impl={} gsp={} fw={}",
            p.family,
            id.implementation,
            p.gsp_supported,
            p.gsp_firmware.unwrap_or("none")
        )),
        None => printk(format_args!(
            "rustux: nvdriver: {bus:02x}:{dev:02x}.{f} unknown chip boot0={boot0:#x} boot42={boot42:#x}"
        )),
    }
    true
}

/// Enumerate every PCI function. Returns the count found.
pub fn scan() -> u32 {
    let mut seen = [0u64; 4];
    scan_bus(0, 0, &mut seen)
}
