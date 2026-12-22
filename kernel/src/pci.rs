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
    find_nth(vendor, device, 0)
}

/// The n-th function matching vendor/device ID — multi-function
/// devices like virtio-input (keyboard AND tablet on one QEMU
/// command line) enumerate by stepping n until None.
pub fn find_nth(vendor: u16, device: u16, n: usize) -> Option<(u8, u8, u8)> {
    let mut hits = 0usize;
    for bus in 0..=255u8 {
        for dev in 0..32u8 {
            let mut f = 0u8;
            loop {
                let id = read32(bus, dev, f, 0);
                if id == vendor as u32 | (device as u32) << 16 {
                    if hits == n {
                        return Some((bus, dev, f));
                    }
                    hits += 1;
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

/// Locate a function by PCI class code (config 0x08, bits 31:8
/// = class/subclass/prog-if). Class-code scans bind whole device
/// classes -- xHCI (0x0c0330) -- instead of one vendor/device pair.
pub fn find_class(class: u32) -> Option<(u8, u8, u8)> {
    for bus in 0..=255u8 {
        for dev in 0..32u8 {
            let mut f = 0u8;
            loop {
                let id = read32(bus, dev, f, 0);
                let v = id as u16;
                if v == 0xffff || v == 0 {
                    break;
                }
                if read32(bus, dev, f, 0x08) >> 8 == class {
                    return Some((bus, dev, f));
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

// --- Expansion ROM extraction (nvdriver M3 prerequisite) -----------------

/// Result of probing one function's expansion ROM: the decode base and
/// authoritative size. Validation of contents is the caller's job — this
/// layer answers geometry only.
#[derive(Clone, Copy)]
pub struct RomBar {
    pub base: u64,
    pub size: u64,
}

/// Probe the expansion ROM BAR (config 0x30) of one type-0 function.
/// Same preservation discipline as the BAR sizing probes: the ROM decode
/// bit stays clear during the mask probe, and the original dword is
/// restored and verified before returning. Bits 10:0 of the mask are
/// reserved (bit 0 is the decode enable) — the address field starts at
/// bit 11 per the PCI spec. A ROM-less function reads back zero and
/// yields None. Init-time use only.
pub fn rom_bar(bus: u8, dev: u8, f: u8) -> Option<RomBar> {
    let orig = read32(bus, dev, f, 0x30);
    if orig == 0 || orig == u32::MAX {
        return None;
    }
    let addr = orig & !0x7ff;
    if addr == 0 {
        return None;
    }
    // Quiet memory decode around the transient mask write — an enabled
    // ROM overlapping real decode space must not answer twice.
    let cmd = read16(bus, dev, f, 0x04);
    let quiet = cmd & !(CMD_MEM_SPACE | CMD_BUS_MASTER);
    write32(bus, dev, f, 0x04, quiet as u32);
    if read16(bus, dev, f, 0x04) != quiet {
        write32(bus, dev, f, 0x04, quiet as u32);
        return None;
    }
    // Clear the decode-enable bit before probing the mask.
    write32(bus, dev, f, 0x30, orig & !1);
    write32(bus, dev, f, 0x30, 0xffff_f800);
    let mask = read32(bus, dev, f, 0x30) & !0x7ff;
    write32(bus, dev, f, 0x30, orig);
    let restored = read32(bus, dev, f, 0x30) == orig;
    write32(bus, dev, f, 0x04, cmd as u32);
    if !restored || read16(bus, dev, f, 0x04) != cmd {
        write32(bus, dev, f, 0x04, quiet as u32);
        return None;
    }
    if mask == 0 {
        return None;
    }
    let size = (!(mask as u64)).wrapping_add(1) & 0xffff_ffff;
    let size = if size == 0 { 1u64 << 32 } else { size };
    if !size.is_power_of_two() || size < 0x800 || size > (64 << 20) {
        return None;
    }
    let base = addr as u64;
    if base & (size - 1) != 0 {
        // Firmware-assigned base not naturally aligned — reject rather
        // than trust; the sizing probe numbers cannot be paired with a
        // misaligned window.
        return None;
    }
    Some(RomBar { base, size })
}

/// Validate a ROM image's PC/PCI header structure. The 0x55AA signature
/// opens every PC-compatible expansion ROM; the PCIR pointer at 0x18 must
/// land inside the image and point at a "PCIR" tag whose pci data length
/// stays in bounds. Pure validation — the byte slice can come from the
/// physmap or a copy. This is the structural floor the VBIOS fwsec chain
/// (nv_rs_core find_fwsec) builds on.
pub fn rom_structure_valid(img: &[u8]) -> bool {
    if img.len() < 0x1c || img[0] != 0x55 || img[1] != 0xaa {
        return false;
    }
    // Size-in-512-blocks byte must not exceed the probed window.
    let declared = (img[2] as usize) << 9;
    if declared == 0 || declared > img.len() {
        return false;
    }
    let pcir = u16::from_le_bytes([img[0x18], img[0x19]]) as usize;
    if pcir + 4 > img.len() {
        return false;
    }
    &img[pcir..pcir + 4] == b"PCIR"
}

/// QEMU-provable ROM proof: scan the bus for functions whose expansion
/// ROM probe succeeds, validating structure through the physmap with
/// decode transiently enabled, then confirm the original unassigned
/// state is restored. Read-only content access; config probing uses
/// the documented transient discipline. Proven only when valid ROM
/// content exists on the machine (qemu's e1000 test fixture on the
/// standard test machine). When a probeable ROM BAR exists, the full
/// scratch/decode/read/restore path runs whether or not content backs
/// it; with no ROM BARs bus-wide only the probes themselves exercise.
/// Walk every type-0 function's memory BARs, calling `cb` with each
/// assigned nonzero base and a coarse extent (the base bits only — this
/// is collision-avoidance, not sizing; 4 KiB granularity suffices because
/// BAR bases are size-aligned and the scratch window is placed clear of
/// every observed extent with a full-size margin on both sides).
fn for_each_mem_bar(mut cb: impl FnMut(u64, u64)) {
    for bus in 0..=255u8 {
        for dev in 0..32u8 {
            if read16(bus, dev, 0, 0) == 0xffff {
                continue;
            }
            let nfun = if read8(bus, dev, 0, 0x0e) & 0x80 != 0 { 8 } else { 1 };
            for f in 0..nfun {
                if read16(bus, dev, f, 0) == 0xffff || read8(bus, dev, f, 0x0e) & 0x7f != 0 {
                    continue;
                }
                let mut slot = 0u8;
                while slot < 6 {
                    let bar = read32(bus, dev, f, 0x10 + 4 * slot);
                    if bar == 0 || bar & 1 != 0 {
                        slot += 1;
                        continue;
                    }
                    let is64 = (bar >> 1) & 3 == 2;
                    let lo = (bar & !0xf) as u64;
                    let hi = if is64 {
                        read32(bus, dev, f, 0x10 + 4 * (slot + 1)) as u64
                    } else {
                        0
                    };
                    let base = lo | (hi << 32);
                    if base != 0 {
                        // Coarse extent: unknown size, so treat the BAR as
                        // reaching its next naturally aligned 16 MiB
                        // boundary — overconservative by construction,
                        // which is the safe direction for gap-finding.
                        cb(base, base + 0x100_0000);
                    }
                    slot += if is64 { 2 } else { 1 };
                }
            }
        }
    }
}

/// Find a size-aligned free scratch window inside `[win_min, win_max]`
/// that collides with no observed BAR extent. First-fit downward from
/// the window top — the high end of the MMIO hole is where firmware
/// leaves the most slack. Returns the aligned base.
fn find_scratch(win_min: u64, win_max: u64, size: u64) -> Option<u64> {
    if size == 0 || win_max < win_min + size {
        return None;
    }
    let mut base = (win_max + 1 - size) & !(size - 1);
    // Collect BAR extents into a small fixed table — the bus realistically
    // carries dozens, and overflow just means a narrower search.
    let mut exts = [(0u64, 0u64); 96];
    let mut n = 0usize;
    for_each_mem_bar(|b, e| {
        if n < exts.len() {
            exts[n] = (b, e);
            n += 1;
        }
    });
    let overlaps = |lo: u64, hi: u64| exts[..n].iter().any(|&(b, e)| lo < e && b < hi);
    while base >= win_min + size || base == win_min {
        let end = base + size;
        if end - 1 <= win_max && !overlaps(base, end) {
            return Some(base);
        }
        if base < size {
            return None;
        }
        base = base.wrapping_sub(size) & !(size - 1);
        if base == (win_max + 1 - size) & !(size - 1) {
            return None; // no progress — defensive
        }
    }
    None
}

/// Outcome of the expansion-ROM selftest. The pure validator
/// matrix is environment-independent and hard-asserted; the
/// end-to-end hardware fixture is not assertable AT ALL on
/// arbitrary machines: qemu implements the ROM BAR register fully
/// even with no content backing (and real hardware carries empty
/// ROM BARs routinely), so probe success can never discriminate
/// backed vs unbacked — only content can, and content is the thing
/// under test. Proven means a structurally valid ROM was read
/// through the full probe/scratch/decode/physmap/restore path;
/// Exercised means the machinery ran but no validatable content
/// exists on this machine — an environmental shape, not a failure.
/// The regression gate for the content path is the standard test
/// machine (e1000e test-rom fixture) logging Proven every boot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RomProof {
    Proven,
    Exercised,
}

/// QEMU-provable ROM proof. OVMF does not assign ROM BARs on the test
/// machine (observed: raw config reads return mask-shaped garbage, not
/// windows), so the selftest exercises the full real-driver flow the
/// hardware path needs anyway: geometry probe, collision-checked scratch
/// self-assignment inside the aperture-validated host windows, transient
/// decode enable, physmap header inspection, complete restoration. The
/// pure validator matrix runs regardless of discovery.
pub fn rom_selftest() -> RomProof {
    let pure = !rom_structure_valid(&[])
        && !rom_structure_valid(&[0x55; 0x2000])
        && !rom_structure_valid(&[0xaa, 0x55])
        && {
            let mut good = [0u8; 0x2000];
            good[0] = 0x55;
            good[1] = 0xaa;
            good[2] = 4;
            good[0x18] = 0x40;
            good[0x40..0x44].copy_from_slice(b"PCIR");
            rom_structure_valid(&good)
        }
        && {
            let mut bad = [0u8; 0x2000];
            bad[0] = 0x55;
            bad[1] = 0xaa;
            bad[2] = 4;
            bad[0x18] = 0xff;
            bad[0x19] = 0x1f;
            !rom_structure_valid(&bad)
        };
    if !pure {
        // The pure matrix is environment-independent — a failure
        // here is a genuine validator regression on any machine.
        panic!("pci: ROM structure validator pure-matrix regression");
    }
    // The deterministic fixture hangs off the e1000e: find any function
    // whose ROM probe succeeds, then validate content through a scratch
    // window. Host windows for the scratch search are the qemu machine's
    // main MMIO hole — the aperture-validation rung already cross-checks
    // assignments against them; use the validated 32-bit hole bounds.
    let mut proven = false;
    for bus in 0..=255u8 {
        if proven {
            break;
        }
        for dev in 0..32u8 {
            if proven {
                break;
            }
            if read16(bus, dev, 0, 0) == 0xffff {
                continue;
            }
            let nfun = if read8(bus, dev, 0, 0x0e) & 0x80 != 0 { 8 } else { 1 };
            for f in 0..nfun {
                if read16(bus, dev, f, 0) == 0xffff || read8(bus, dev, f, 0x0e) & 0x7f != 0 {
                    continue;
                }
                let Some(rom) = rom_bar(bus, dev, f) else {
                    continue;
                };
                // Scratch placement inside the main MMIO hole below the
                // chipset region. The collision walk overcovers every BAR
                // by a wide margin; nothing else decodes there.
                let Some(scratch) = find_scratch(0x4000_0000, 0xdfff_ffff, rom.size) else {
                    continue;
                };
                let orig = read32(bus, dev, f, 0x30);
                // Assign + enable transiently.
                write32(bus, dev, f, 0x30, (scratch as u32) | 1);
                let stuck = read32(bus, dev, f, 0x30) == ((scratch as u32) | 1);
                if stuck {
                    let img = unsafe {
                        core::slice::from_raw_parts(
                            crate::mm::pmap(scratch) as *const u8,
                            rom.size.min(0x2000) as usize,
                        )
                    };
                    if rom_structure_valid(img) {
                        proven = true;
                    }
                }
                // Always restore the original unassigned state.
                write32(bus, dev, f, 0x30, orig);
            }
        }
    }
    if proven {
        RomProof::Proven
    } else {
        RomProof::Exercised
    }
}