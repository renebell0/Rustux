//! xHCI USB host controller — detection, command ring, event ring.
//!
//! The first step of the USB stack: without the host controller there
//! is no enumeration, no HID, no storage. This rung brings the
//! controller up far enough to run commands and read their
//! completions — the exact shape Linux's `drivers/usb/host/xhci.c`
//! needs before any device work can start.
//!
//! Register layout and TRB formats follow the xHCI specification
//! (rev 1.0/1.1/1.2 — the fields used here are stable across them),
//! cross-checked against the EDK2 `XhciReg.h` header and Linux
//! `drivers/usb/host/xhci.h` + `xhci-caps.h` + `xhci-ext-caps.h`
//! at `~/linux-ref` v7.4-rc3 — record/diff
//! `~/workspace/rustux-team/xhci-gate3-record-diff.log` pins every
//! constant and encoding against those headers, and the live proof
//! is QEMU's `qemu-xhci` model (PCI 1b36:000d, class 0x0c0330)
//! answering real commands.
//!
//! What this rung does, in spec order (xHCI 4.2):
//! 1. Find the function by PCI class code (not vendor/device — any
//!    xHCI controller answers), decode the 64-bit BAR0, validate it
//!    is device memory, enable MEM + bus-master.
//! 2. Read the capability registers (version, MaxSlots/MaxIntrs/
//!    MaxPorts, 64-bit addressing, context size, DBOFF, RTSOFF).
//! 3. Stop + reset the controller (RUN=0, wait HCHalted, HCRST=1,
//!    wait CNR=0), all with bounded spins — a dead device returns
//!    false instead of hanging the boot.
//! 4. Program CONFIG (MaxSlotsEn), DCBAAP (device-context array,
//!    plus a scratchpad array when the controller asks for one),
//!    CRCR (command ring + initial cycle state), and interrupter 0's
//!    ERST/ERDP (one 256-TRB event segment), then RUN + INTE.
//! 5. Prove the rings with real commands: a No-Op command, then
//!    Enable Slot (returns a slot id in the completion event) and
//!    Disable Slot to hand it straight back — the slot is never left
//!    allocated, so this rung owns no device state.
//!
//! Rings: one page each (256 TRBs, 16 B each). The command ring's
//! last slot is a Link TRB (type 6, TC=1) back to the ring base;
//! the producer cycle flips — and the link TRB's cycle bit toggles
//! with it, exactly like Linux's `inc_enq` — each time the enqueue
//! pointer wraps. The event ring is a plain single-segment ring;
//! the consumer cycle flips on wrap. This rung submits one command
//! at a time and waits for its completion event before submitting
//! the next, so the producer can never lap the consumer and the
//! wrap path is structural (exercised by the pure-logic selftest),
//! not load-bearing at boot.
//!
//! Interrupts: MSI-X vector 0 is wired to `apic::IRQ_XHCI` by
//! `irq_selftest` (same shape as the e1000/NVMe proofs); the handler
//! only counts deliveries — completions are always consumed by the
//! phase-bit event-ring poll, so a lost IRQ can delay nothing.
//!
//! Device trust: every device-written field is treated as hostile.
//! The completion event's command-TRB pointer is only ever checked
//! for equality against the TRB we posted — never dereferenced, never
//! used as an index. Slot ids from events are range-checked against
//! MaxSlotsEn before use. Capability fields that feed address math
//! (DBOFF, RTSOFF, CAPLENGTH) are bounded against the validated
//! MMIO window before any register access through them.

use crate::kalloc;
use crate::log::printk;
use crate::mm;
use crate::pci;
use core::sync::atomic::AtomicBool;
use core::sync::atomic::AtomicU32;
use core::sync::atomic::Ordering;

/// PCI class code for xHCI: class 0x0c (serial bus), subclass 0x03
/// (USB), prog-if 0x30 (xHCI). OSDev's xHCI page states all xHCI
/// controllers carry this triple.
const PCI_CLASS_XHCI: u32 = 0x000c_0330;

/// Capability registers (BAR0 + offset, spec 5.3). Dword 0 packs
/// CAPLENGTH (byte 0) and HCIVERSION (bytes 2-3).
const CAP_HCSPARAMS1: u64 = 0x04; // u32
const CAP_HCSPARAMS2: u64 = 0x08; // u32
const CAP_HCCPARAMS1: u64 = 0x10; // u32
const CAP_DBOFF: u64 = 0x14; // u32
const CAP_RTSOFF: u64 = 0x18; // u32

/// Operational registers (BAR0 + CAPLENGTH + offset, spec 5.4).
const OP_USBCMD: u64 = 0x00;
const OP_USBSTS: u64 = 0x04;
const OP_PAGESIZE: u64 = 0x08;
const OP_DNCTRL: u64 = 0x14;
const OP_CRCR: u64 = 0x18;
const OP_DCBAAP: u64 = 0x30;
const OP_CONFIG: u64 = 0x38;
const OP_PORTSC_BASE: u64 = 0x400;
const OP_PORTSC_STRIDE: u64 = 0x10;

/// USBCMD bits.
const USBCMD_RS: u32 = 1; // Run/Stop
const USBCMD_HCRST: u32 = 1 << 1; // Host Controller Reset
const USBCMD_INTE: u32 = 1 << 2; // Interrupter Enable
/// USBSTS bits.
const USBSTS_HCH: u32 = 1; // Host Controller Halted
const USBSTS_CNR: u32 = 1 << 11; // Controller Not Ready
/// CRCR bits (spec 5.4.1.2): RCS 0, CS 1, CA 2, CRR 3 (RO); the
/// pointer occupies bits 63:6. Reading CRCR returns 0 on real
/// hardware (OSDev) — we never read it, only write it once.
const CRCR_RCS: u64 = 1;
/// Runtime registers (BAR0 + RTSOFF + offset, spec 5.5).
/// Interrupter 0's set starts at +0x20, stride 0x20.
const RT_IMAN: u64 = 0x20; // u32: IP bit0 (RW1C), IE bit1
const RT_IMOD: u64 = 0x24; // u32
const RT_ERSTSZ: u64 = 0x28; // u32
const RT_ERSTBA: u64 = 0x30; // u64
const RT_ERDP: u64 = 0x38; // u64
const IMAN_IE: u32 = 1 << 1;
/// ERDP bits: dequeue pointer 63:4, EHB bit3, segment index 2:0.
const ERDP_EHB: u64 = 1 << 3;

/// TRB: 16 bytes — parameter u64, status u32, control u32.
const TRB_SIZE: u64 = 16;
/// TRBs per ring segment — one page of TRBs.
const RING_TRBS: u16 = 256;
/// Usable command slots: the last slot is the Link TRB.
const CMD_USABLE: u16 = RING_TRBS - 1;
/// Control-word layout: cycle bit0, TC bit1 (link), type 15:10,
/// slot id 31:24 (command TRBs that take one).
const TRB_CYCLE: u32 = 1;
const TRB_TC: u32 = 1 << 1;
const TRB_TYPE_SHIFT: u32 = 10;
/// TRB type IDs (spec 6.4.6 / Linux xhci.h).
const TRB_LINK: u32 = 6;
const TRB_ENABLE_SLOT: u32 = 9;
const TRB_DISABLE_SLOT: u32 = 10;
const TRB_CMD_NOOP: u32 = 23;
const TRB_CMD_COMPLETION: u32 = 33;
/// Completion codes (spec 6.4.5): 1 = Success.
const COMP_SUCCESS: u32 = 1;

/// Spin bound on register polls and completion waits — QEMU answers
/// in microseconds; the bound turns a dead device into a false
/// return instead of a hang (same SPIN as the NVMe driver).
const SPIN: u64 = 40_000_000;

/// MSI-X deliveries counted by the handler — count only, like NVMe.
static XHCI_IRQS: AtomicU32 = AtomicU32::new(0);
/// Set once `init` has brought a controller up. The `HC` static
/// itself stays `static mut` (NVMe's discipline); presence is
/// tracked separately so `present()` never takes a shared reference
/// to it (`static_mut_refs`).
static PRESENT: AtomicBool = AtomicBool::new(false);
/// Unexpected (non-completion) events seen while waiting for a
/// command — port-status-change events, stray completions for TRBs
/// we never posted. Counted, never trusted as the awaited event.
static STRAY_EVENTS: AtomicU32 = AtomicU32::new(0);

/// MSI-X delivery on interrupter 0. Nothing to ack — events are
/// phase-bit entries in the event ring, not a latched line.
pub fn on_irq() {
    XHCI_IRQS.fetch_add(1, Ordering::Relaxed);
}

/// Interrupts delivered so far (MSI-X proof counter).
pub fn irq_count() -> u32 {
    XHCI_IRQS.load(Ordering::Relaxed)
}

/// True once `init` has brought a controller up.
pub fn present() -> bool {
    PRESENT.load(Ordering::Relaxed)
}

// --- Pure TRB / ring / register helpers (shared by the live path
// --- and the selftest, so the selftest pins the real encoding) ---

/// Build a TRB control word: cycle bit + type + high control bits
/// (slot id lives in bits 31:24 for slot-addressed commands).
fn trb_ctl(cycle: u32, typ: u32, ctrl_hi: u32) -> u32 {
    cycle | (typ << TRB_TYPE_SHIFT) | ctrl_hi
}
/// The Link TRB's control word for the current producer cycle.
fn link_ctl(cycle: u32) -> u32 {
    trb_ctl(cycle, TRB_LINK, TRB_TC)
}
fn trb_type(ctl: u32) -> u32 {
    (ctl >> TRB_TYPE_SHIFT) & 0x3f
}
fn trb_cycle(ctl: u32) -> u32 {
    ctl & TRB_CYCLE
}
/// Slot id carried in a command TRB's control word (bits 31:24).
fn trb_slot(ctl: u32) -> u32 {
    ctl >> 24
}
/// Completion code of an event TRB's status dword (bits 31:24).
fn evt_code(status: u32) -> u32 {
    status >> 24
}
/// Event TRB type, from the control dword (bits 15:10).
fn evt_type(ctl: u32) -> u32 {
    trb_type(ctl)
}
/// Slot id of a command-completion event: the flags dword's top
/// byte (Linux `TRB_TO_SLOT_ID` on the event flags, EDK2's
/// `EVT_TRB_COMMAND_COMPLETION.SlotId` — NOT the status dword,
/// whose top byte is the completion code).
fn evt_slot(flags: u32) -> u32 {
    flags >> 24
}

/// Advance the producer enqueue index. Returns `(next_enq,
/// next_cycle, wrapped)` — on wrap the caller must toggle the Link
/// TRB's cycle bit (Linux `inc_enq`) before writing the next TRB.
fn ring_advance(enq: u16, cycle: u16) -> (u16, u16, bool) {
    if enq + 1 >= CMD_USABLE {
        (0, cycle ^ 1, true)
    } else {
        (enq + 1, cycle, false)
    }
}

/// ERDP value for a consumer dequeue index: pointer + EHB set, so
/// the write also tells the controller the handler finished with
/// the events up to here (clears the interrupt-pending state).
fn erdp_val(base: u64, deq: u16) -> u64 {
    (base + deq as u64 * TRB_SIZE) | ERDP_EHB
}

/// One ERST entry (16 B): segment base, segment size in TRBs,
/// reserved. Encoded as bytes so the selftest can check it without
/// hardware.
fn erst_entry(base: u64, size: u16) -> [u8; 16] {
    let mut e = [0u8; 16];
    e[0..8].copy_from_slice(&base.to_le_bytes());
    e[8..10].copy_from_slice(&size.to_le_bytes());
    e
}

/// Decoded capability registers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Caps {
    caplen: u64,
    version: u16,
    max_slots: u32,
    max_intrs: u32,
    max_ports: u32,
    /// Max scratchpad buffers (HCSPARAMS2 split field: Hi 25:21
    /// are the high 5 bits, Lo 31:27 the low 5; bit 26 is reserved).
    max_spb: u32,
    ac64: bool,
    csz64: bool,
    dboff: u64,
    rtsoff: u64,
}

/// Parse the 8 capability-register dwords at BAR0 (offsets 0x00..
/// 0x1c). Pure: the selftest feeds a synthetic image, the live path
/// feeds the real MMIO dwords read once here.
///
/// The reads MUST be 32-bit: QEMU's xhci answers 1-byte capability
/// reads with only the low byte of the aligned dword (and 0 at
/// unaligned offsets), so byte reads decode a phantom controller —
/// CAPLENGTH right, HCIVERSION 0, MaxPorts 0 (observed live on
/// qemu-xhci). The spec's capability registers are dword-addressed
/// except CAPLENGTH/HCIVERSION, so dwords are correct everywhere.
fn parse_caps(d: &[u32; 8]) -> Caps {
    let w = |o: u64| d[(o / 4) as usize];
    let sp1 = w(CAP_HCSPARAMS1);
    let sp2 = w(CAP_HCSPARAMS2);
    let hcc = w(CAP_HCCPARAMS1);
    Caps {
        caplen: (d[0] & 0xff) as u64,
        version: (d[0] >> 16) as u16,
        max_slots: sp1 & 0xff,
        max_intrs: (sp1 >> 8) & 0x7ff,
        max_ports: sp1 >> 24,
        max_spb: ((sp2 >> 21) & 0x1f) << 5 | ((sp2 >> 27) & 0x1f),
        ac64: hcc & 1 != 0,
        csz64: hcc & (1 << 2) != 0,
        // DBOFF keeps bits 31:2 (Linux DBOFF_MASK, GENMASK(31, 2),
        // xhci-caps.h) — NOT !0x1f: the doorbell array is dword-,
        // not 32-byte-, aligned. RTSOFF keeps bits 31:5 (Linux
        // RTSOFF_MASK, GENMASK(31, 5)).
        dboff: (w(CAP_DBOFF) & !0x3) as u64,
        rtsoff: (w(CAP_RTSOFF) & !0x1f) as u64,
    }
}

/// One event-ring entry as the controller wrote it.
#[derive(Clone, Copy)]
struct Evt {
    ptr: u64,
    status: u32,
    flags: u32,
}

/// The live controller: register bases plus both rings' DMA pages
/// and bookkeeping. Allocated once at boot, never freed (kernel
/// lifetime, like the NVMe queues), so the frame accounting stays
/// flat after the baseline.
struct Xhci {
    bar: u64,
    op: u64,
    db: u64,
    rt: u64,
    /// Command ring: phys base, enqueue index, producer cycle.
    cmd_base: u64,
    cmd_enq: u16,
    cmd_cycle: u16,
    /// Event ring: phys base, dequeue index, consumer cycle.
    evt_base: u64,
    evt_deq: u16,
    evt_cycle: u16,
    max_slots_en: u32,
}

static mut HC: Option<Xhci> = None;

/// MMIO helpers — same shape as the NVMe driver: BAR is a device
/// window confirmed by the caller's `is_mmio` probe, reached via
/// the physmap mirror.
fn r32(base: u64, off: u64) -> u32 {
    // SAFETY: as above.
    unsafe { ((mm::pmap(base) + off) as *const u32).read_volatile() }
}
fn w32(base: u64, off: u64, v: u32) {
    // SAFETY: as above.
    unsafe { ((mm::pmap(base) + off) as *mut u32).write_volatile(v) }
}
fn w64(base: u64, off: u64, v: u64) {
    // SAFETY: as above.
    unsafe { ((mm::pmap(base) + off) as *mut u64).write_volatile(v) }
}

/// Read the capability registers in one pass of 32-bit volatile
/// reads (see parse_caps for why byte reads are wrong here).
fn read_caps(bar: u64) -> [u32; 8] {
    let mut d = [0u32; 8];
    for (i, slot) in d.iter_mut().enumerate() {
        *slot = r32(bar, i as u64 * 4);
    }
    d
}

/// Write one 16-byte TRB into a DMA page we own.
fn trb_write(page: u64, idx: u16, param: u64, status: u32, ctl: u32) {
    let p = mm::pmap(page) + idx as u64 * TRB_SIZE;
    // SAFETY: idx < 256 within our own page; caller bounds it.
    unsafe {
        (p as *mut u64).write_volatile(param);
        (p as *mut u32).add(2).write_volatile(status);
        (p as *mut u32).add(3).write_volatile(ctl);
    }
}

/// Read one 16-byte TRB from a DMA page we own.
fn trb_read(page: u64, idx: u16) -> (u64, u32, u32) {
    let p = mm::pmap(page) + idx as u64 * TRB_SIZE;
    // SAFETY: idx < 256 within our own page; caller bounds it.
    unsafe {
        (
            (p as *const u64).read_volatile(),
            (p as *const u32).add(2).read_volatile(),
            (p as *const u32).add(3).read_volatile(),
        )
    }
}

/// Zero one fresh DMA page.
fn zero_page(phys: u64) {
    // SAFETY: fresh page we own for the driver's lifetime.
    unsafe {
        core::ptr::write_bytes(mm::pmap(phys) as *mut u8, 0, 4096);
    }
}

/// Allocate one zeroed DMA page, or None.
fn dma_page() -> Option<u64> {
    let p = kalloc::alloc_frames(0)?;
    zero_page(p);
    Some(p)
}

fn wait_halted(hc: &Xhci, want: bool) -> bool {
    for _ in 0..SPIN {
        let halted = r32(hc.bar, hc.op + OP_USBSTS) & USBSTS_HCH != 0;
        if halted == want {
            return true;
        }
        core::hint::spin_loop();
    }
    false
}

fn wait_cnr_clear(hc: &Xhci) -> bool {
    for _ in 0..SPIN {
        if r32(hc.bar, hc.op + OP_USBSTS) & USBSTS_CNR == 0 {
            return true;
        }
        core::hint::spin_loop();
    }
    false
}

impl Xhci {
    /// Poll the event ring for the next event. Returns None when the
    /// TRB at the dequeue pointer still carries the other cycle bit
    /// (no event yet). Consuming an event advances the dequeue
    /// pointer and writes ERDP with EHB set.
    fn evt_next(&mut self) -> Option<Evt> {
        let (ptr, status, flags) = trb_read(self.evt_base, self.evt_deq);
        if trb_cycle(flags) as u16 != self.evt_cycle {
            return None;
        }
        let ev = Evt { ptr, status, flags };
        self.evt_deq += 1;
        if self.evt_deq >= RING_TRBS {
            self.evt_deq = 0;
            self.evt_cycle ^= 1;
        }
        // Tell the controller we consumed up to the new pointer.
        w64(
            self.bar,
            self.rt + RT_ERDP,
            erdp_val(self.evt_base, self.evt_deq),
        );
        Some(ev)
    }

    /// Enqueue one command TRB, ring doorbell 0, and wait for the
    /// command-completion event naming that exact TRB. Returns
    /// `(completion_code, slot_id)` — the pointer match is the only
    /// trust the event gets; a foreign pointer is counted stray and
    /// polling continues.
    fn cmd_submit(&mut self, typ: u32, param: u64, status: u32, slot: u32) -> Option<(u32, u32)> {
        let idx = self.cmd_enq;
        let trb_phys = self.cmd_base + idx as u64 * TRB_SIZE;
        let ctl = trb_ctl(self.cmd_cycle as u32, typ, slot << 24);
        trb_write(self.cmd_base, idx, param, status, ctl);
        let (next_enq, next_cycle, wrapped) = ring_advance(self.cmd_enq, self.cmd_cycle);
        if wrapped {
            // Toggle the Link TRB's cycle bit (Linux `inc_enq`).
            let (_, _, lctl) = trb_read(self.cmd_base, RING_TRBS - 1);
            trb_write(
                self.cmd_base,
                RING_TRBS - 1,
                self.cmd_base,
                0,
                lctl ^ TRB_CYCLE,
            );
        }
        self.cmd_enq = next_enq;
        self.cmd_cycle = next_cycle;
        core::sync::atomic::fence(Ordering::SeqCst);
        // Doorbell 0, target 0 = run the command ring.
        w32(self.bar, self.db, 0);
        for _ in 0..SPIN {
            if let Some(ev) = self.evt_next() {
                if evt_type(ev.flags) == TRB_CMD_COMPLETION && ev.ptr == trb_phys {
                    return Some((evt_code(ev.status), evt_slot(ev.flags)));
                }
                STRAY_EVENTS.fetch_add(1, Ordering::Relaxed);
            }
            core::hint::spin_loop();
        }
        None
    }

    /// No-Op command (type 23): the cheapest ring proof — the
    /// controller must answer a completion event with code 1.
    fn noop(&mut self) -> bool {
        matches!(
            self.cmd_submit(TRB_CMD_NOOP, 0, 0, 0),
            Some((COMP_SUCCESS, _))
        )
    }

    /// Enable Slot (type 9): allocates a device slot; the slot id
    /// rides the completion event's flags top byte.
    fn enable_slot(&mut self) -> Option<u32> {
        match self.cmd_submit(TRB_ENABLE_SLOT, 0, 0, 0) {
            Some((COMP_SUCCESS, slot)) if slot != 0 && slot <= self.max_slots_en => Some(slot),
            _ => None,
        }
    }

    /// Disable Slot (type 10): frees the slot again. The slot id is
    /// ours (we just got it from Enable Slot), range-checked here
    /// anyway before it goes on the wire.
    fn disable_slot(&mut self, slot: u32) -> bool {
        if slot == 0 || slot > self.max_slots_en {
            return false;
        }
        matches!(
            self.cmd_submit(TRB_DISABLE_SLOT, 0, 0, slot),
            Some((COMP_SUCCESS, _))
        )
    }
}

/// Probe the bus for an xHCI function, reset it, program its rings
/// and run the command proof. Returns true only when the No-Op and
/// the Enable/Disable Slot round-trips all complete with code 1.
/// `is_mmio` confirms BAR0 is device memory, not RAM — same
/// contract as the NVMe/e1000 drivers.
pub fn init(is_mmio: impl Fn(u64, u64) -> bool) -> bool {
    let Some((bus, dev, f)) = pci::find_class(PCI_CLASS_XHCI) else {
        printk(format_args!("rustux: xhci: no xHCI function on the bus"));
        return false;
    };
    let bar = pci::bar_raw(bus, dev, f, 0);
    if bar & 1 != 0 || bar == 0 || bar == u32::MAX {
        printk(format_args!("rustux: xhci: bad bar {bar:#x}"));
        return false;
    }
    // 64-bit BAR (`bar & 6 == 4`): BAR1 carries the high dword.
    let hi = if bar & 6 == 4 {
        pci::bar_raw(bus, dev, f, 1) as u64
    } else {
        printk(format_args!("rustux: xhci: BAR0 is 32-bit, unsupported"));
        return false;
    };
    let base = ((bar & !0xf) as u64) | (hi << 32);
    if base == 0 || !is_mmio(base, 0x4000) {
        printk(format_args!("rustux: xhci: bar {base:#x} not mmio"));
        return false;
    }
    pci::command_or(bus, dev, f, pci::CMD_MEM_SPACE | pci::CMD_BUS_MASTER);

    let caps = parse_caps(&read_caps(base));
    // Sanity: the capability block must at least cover DBOFF/RTSOFF.
    if caps.caplen < 0x20 || caps.version < 0x0100 || caps.max_slots == 0 || caps.max_ports == 0 {
        printk(format_args!(
            "rustux: xhci: implausible caps caplen={} ver={:#x} slots={} ports={}",
            caps.caplen, caps.version, caps.max_slots, caps.max_ports
        ));
        return false;
    }
    if !caps.ac64 {
        printk(format_args!("rustux: xhci: no 64-bit addressing (AC64=0)"));
        return false;
    }
    // DBOFF/RTSOFF must stay inside the validated MMIO window.
    if caps.dboff >= 0x4000 || caps.rtsoff >= 0x4000 {
        printk(format_args!(
            "rustux: xhci: dboff={:#x} rtsoff={:#x} outside mmio window",
            caps.dboff, caps.rtsoff
        ));
        return false;
    }
    let op = caps.caplen;
    let db = caps.dboff;
    let rt = caps.rtsoff;
    if r32(base, op + OP_PAGESIZE) & 1 == 0 {
        printk(format_args!("rustux: xhci: 4 KiB pages unsupported"));
        return false;
    }

    let mut hc = Xhci {
        bar: base,
        op,
        db,
        rt,
        cmd_base: 0,
        cmd_enq: 0,
        cmd_cycle: 1,
        evt_base: 0,
        evt_deq: 0,
        evt_cycle: 1,
        max_slots_en: caps.max_slots.min(255),
    };

    // Stop, then reset. HCRST is self-clearing; CNR tells us the
    // reset actually finished.
    w32(base, op + OP_USBCMD, r32(base, op + OP_USBCMD) & !USBCMD_RS);
    if !wait_halted(&hc, true) {
        printk(format_args!("rustux: xhci: !halted before reset"));
        return false;
    }
    w32(base, op + OP_USBCMD, USBCMD_HCRST);
    if !wait_cnr_clear(&hc) || r32(base, op + OP_USBCMD) & USBCMD_HCRST != 0 {
        printk(format_args!("rustux: xhci: reset did not complete"));
        return false;
    }

    // Device-context array: 256 entries of 8 B, zeroed. Entry 0 is
    // the scratchpad array pointer when the controller wants
    // scratchpad buffers at all.
    let Some(dcbaap) = dma_page() else {
        printk(format_args!("rustux: xhci: no page for DCBAAP"));
        return false;
    };
    if caps.max_spb > 0 {
        if caps.max_spb > 32 {
            printk(format_args!(
                "rustux: xhci: {} scratchpad buffers, refusing",
                caps.max_spb
            ));
            return false;
        }
        let Some(spa) = dma_page() else {
            printk(format_args!("rustux: xhci: no page for scratchpad array"));
            return false;
        };
        for i in 0..caps.max_spb as u64 {
            let Some(buf) = dma_page() else {
                printk(format_args!("rustux: xhci: scratchpad alloc failed"));
                return false;
            };
            // SAFETY: `spa` is our own zeroed page; i < 32 < 512.
            unsafe {
                ((mm::pmap(spa) + i * 8) as *mut u64).write_volatile(buf);
            }
        }
        // SAFETY: `dcbaap` is our own zeroed page.
        unsafe {
            (mm::pmap(dcbaap) as *mut u64).write_volatile(spa);
        }
    }
    let Some(cmd_base) = dma_page() else {
        printk(format_args!("rustux: xhci: no page for command ring"));
        return false;
    };
    let Some(evt_base) = dma_page() else {
        printk(format_args!("rustux: xhci: no page for event ring"));
        return false;
    };
    let Some(erst) = dma_page() else {
        printk(format_args!("rustux: xhci: no page for ERST"));
        return false;
    };
    hc.cmd_base = cmd_base;
    hc.evt_base = evt_base;
    // Command ring's Link TRB: last slot, back to the ring base,
    // toggle-cycle, current producer cycle (1).
    trb_write(cmd_base, RING_TRBS - 1, cmd_base, 0, link_ctl(1));

    // Program the controller (spec 4.2): MaxSlotsEn, DCBAAP, CRCR
    // (pointer + RCS=1), then interrupter 0's event ring.
    w32(base, op + OP_CONFIG, hc.max_slots_en);
    w64(base, op + OP_DCBAAP, dcbaap);
    w64(base, op + OP_CRCR, cmd_base | CRCR_RCS);
    // SAFETY: `erst` is our own zeroed page; one 16-byte entry.
    unsafe {
        core::ptr::copy_nonoverlapping(
            erst_entry(evt_base, RING_TRBS).as_ptr(),
            mm::pmap(erst) as *mut u8,
            16,
        );
    }
    w32(base, rt + RT_ERSTSZ, 1);
    w64(base, rt + RT_ERSTBA, erst);
    w64(base, rt + RT_ERDP, evt_base);
    w32(base, rt + RT_IMOD, 0); // no interrupt moderation
    w32(base, rt + RT_IMAN, IMAN_IE);
    w32(base, op + OP_DNCTRL, 0);

    // Run + interrupter enable; the controller must leave halted.
    w32(base, op + OP_USBCMD, USBCMD_RS | USBCMD_INTE);
    if !wait_halted(&hc, false) {
        printk(format_args!("rustux: xhci: !running after RS"));
        return false;
    }

    // Root-hub port snapshot: detection proof — with no devices
    // attached every port reads CCS=0, which is itself the expected
    // value on QEMU's bare qemu-xhci.
    let mut ports_ccs = 0u32;
    for p in 0..caps.max_ports.min(16) {
        let sc = r32(base, op + OP_PORTSC_BASE + p as u64 * OP_PORTSC_STRIDE);
        if sc & 1 != 0 {
            ports_ccs += 1;
        }
        if p < 4 {
            printk(format_args!(
                "rustux: xhci: port {} PORTSC={:#010x} (ccs={} ped={} pp={} speed={})",
                p + 1,
                sc,
                sc & 1,
                (sc >> 1) & 1,
                (sc >> 9) & 1,
                (sc >> 10) & 0x7
            ));
        }
    }

    // Ring proof: No-Op, then Enable Slot + Disable Slot.
    let noop_ok = hc.noop();
    let slot = hc.enable_slot();
    let dis_ok = match slot {
        Some(s) => hc.disable_slot(s),
        None => false,
    };
    printk(format_args!(
        "rustux: xhci: {bus:02x}:{dev:02x}.{f} ver {:#x} slots {} ports {} intrs {} csz64={} spb={} noop={noop_ok} slot={} disable={dis_ok} stray={}",
        caps.version,
        caps.max_slots,
        caps.max_ports,
        caps.max_intrs,
        caps.csz64,
        caps.max_spb,
        slot.map(|s| s as i64).unwrap_or(-1),
        STRAY_EVENTS.load(Ordering::Relaxed),
    ));
    printk(format_args!(
        "rustux: xhci: ports with device: {ports_ccs}/{}",
        caps.max_ports
    ));
    if !noop_ok || slot.is_none() || !dis_ok {
        return false;
    }
    // SAFETY: init runs once, before tasks exist.
    unsafe {
        HC = Some(hc);
    }
    PRESENT.store(true, Ordering::Relaxed);
    true
}

/// MSI-X proof: arm vector 0 on IRQ_XHCI, mask the rest, then run
/// one No-Op command — its completion event must raise the vector.
/// Requires interrupts live (`sti`), same placement as the e1000/
/// NVMe proofs. Completions are still consumed by the event-ring
/// poll, so this only proves delivery, never gates on it.
pub fn irq_selftest() -> bool {
    // SAFETY: init ran once at boot; the IRQ path only counts.
    let Some(hc) = (unsafe { &mut *core::ptr::addr_of_mut!(HC) }).as_mut() else {
        return false;
    };
    // Re-derive the BDF from the stored BAR: the config-space
    // location is not kept, so find the function again by class.
    let Some((bus, dev, f)) = pci::find_class(PCI_CLASS_XHCI) else {
        return false;
    };
    let dest = crate::apic::lapic_id() as u8;
    let Some(cap) = pci::msix_cap(bus, dev, f) else {
        printk(format_args!("rustux: xhci: no MSI-X capability"));
        return false;
    };
    // SAFETY: `cap.table` is the device MSI-X BAR window the
    // capability decoded — inside our identity map.
    unsafe {
        pci::msix_set(&cap, 0, crate::apic::IRQ_XHCI as u8, dest, false);
        for v in 1..cap.nvec {
            pci::msix_set(&cap, v, 0, 0, true);
        }
    }
    pci::msix_enable(bus, dev, f, &cap);
    let before = irq_count();
    let ok = hc.noop();
    // The completion interrupt may land while we poll; give the
    // LAPIC a bounded window to deliver before judging.
    for _ in 0..1_000_000 {
        if irq_count() > before {
            break;
        }
        core::hint::spin_loop();
    }
    let got = irq_count() - before;
    printk(format_args!(
        "rustux: xhci: MSI-X on ({} vectors, table @{:#x}) -> vec {:#x} dest-lapic {dest} irqs={got} noop={ok}",
        cap.nvec,
        cap.table,
        crate::apic::IRQ_XHCI
    ));
    ok && got > 0
}

// --- Pure-logic selftest (no hardware): pins the TRB/ring/cap
// --- encodings the live path uses, so a layout slip fails at boot
// --- before any register is touched. Same convention as
// --- `pci::bar32_size_selftest`.

/// Selftest: TRB encode/decode, ring wrap + link toggle, event
/// parse, capability parse, ERST entry, ERDP value. All on stack
/// buffers; returns true only when every check holds.
pub fn selftest() -> bool {
    // 1. TRB control word: No-Op with cycle 1 decodes back.
    let ctl = trb_ctl(1, TRB_CMD_NOOP, 0);
    if trb_type(ctl) != TRB_CMD_NOOP || trb_cycle(ctl) != 1 {
        return false;
    }
    // Slot id rides bits 31:24 of the control word.
    let ctl = trb_ctl(0, TRB_DISABLE_SLOT, 5 << 24);
    if trb_slot(ctl) != 5 || trb_type(ctl) != TRB_DISABLE_SLOT {
        return false;
    }
    // Link TRB: type 6, TC set, cycle carried.
    let lctl = link_ctl(1);
    if trb_type(lctl) != TRB_LINK || lctl & TRB_TC == 0 || trb_cycle(lctl) != 1 {
        return false;
    }
    // 2. Ring wrap: 255 commands fill slots 0..254; the 255th
    // advance wraps to 0 with the cycle flipped and the link
    // toggled. Simulate the full 260-enqueue walk.
    let mut ring = [0u8; 4096];
    let mut enq: u16 = 0;
    let mut cycle: u16 = 1;
    let mut link_cycle: u32 = 1;
    for _ in 0..260 {
        if enq >= CMD_USABLE {
            return false; // a command must never land on the link slot
        }
        // Write the TRB into the scratch ring, cycle = current.
        let off = enq as usize * 16;
        ring[off + 12..off + 16]
            .copy_from_slice(&trb_ctl(cycle as u32, TRB_CMD_NOOP, 0).to_le_bytes());
        let (ne, nc, wrapped) = ring_advance(enq, cycle);
        if wrapped {
            link_cycle ^= 1;
            if nc == cycle || link_cycle == cycle as u32 {
                return false;
            }
        }
        enq = ne;
        cycle = nc;
    }
    // After 260 enqueues: 255 in pass 1 (cycle 1) + 5 in pass 2
    // (cycle 0); enq = 5, cycle = 0, link toggled once to 0.
    if enq != 5 || cycle != 0 || link_cycle != 0 {
        return false;
    }
    // Every written TRB decodes to type 23 with the right cycle
    // for its pass: slots 0..4 now hold pass-2 (cycle 0) TRBs,
    // slots 5..254 still hold pass-1 (cycle 1) TRBs.
    for i in 0..5u16 {
        let off = i as usize * 16 + 12;
        let c = u32::from_le_bytes([ring[off], ring[off + 1], ring[off + 2], ring[off + 3]]);
        if trb_type(c) != TRB_CMD_NOOP || trb_cycle(c) != 0 {
            return false;
        }
    }
    for i in 5..CMD_USABLE {
        let off = i as usize * 16 + 12;
        let c = u32::from_le_bytes([ring[off], ring[off + 1], ring[off + 2], ring[off + 3]]);
        if trb_type(c) != TRB_CMD_NOOP || trb_cycle(c) != 1 {
            return false;
        }
    }
    // 3. Command-completion event parse: code in the status top
    // byte, slot in the flags top byte, type in flags 15:10.
    let ev_status: u32 = COMP_SUCCESS << 24;
    let ev_flags: u32 = (TRB_CMD_COMPLETION << TRB_TYPE_SHIFT) | (5 << 24) | TRB_CYCLE;
    if evt_code(ev_status) != COMP_SUCCESS
        || evt_slot(ev_flags) != 5
        || evt_type(ev_flags) != TRB_CMD_COMPLETION
    {
        return false;
    }
    // A transfer event must not parse as a completion.
    let tev_flags: u32 = (32 << TRB_TYPE_SHIFT) | TRB_CYCLE;
    if evt_type(tev_flags) == TRB_CMD_COMPLETION {
        return false;
    }
    // 4. Capability parse on a synthetic QEMU-shaped image
    // (dwords, as the live path reads them): caplen 0x20, version
    // 1.2, 32 slots, 1 interrupter, 4 ports, AC64 set, 32-byte
    // contexts, dboff 0x1000, rtsoff 0x800.
    let mut img = [0u32; 8];
    img[0] = 0x0120_0020; // HCIVERSION 0x0120, CAPLENGTH 0x20
    img[1] = 32 | (1 << 8) | (4 << 24); // HCSPARAMS1
    img[4] = 1; // HCCPARAMS1: AC64
    img[5] = 0x1000; // DBOFF
    img[6] = 0x0800; // RTSOFF
    let caps = parse_caps(&img);
    if caps.caplen != 0x20
        || caps.version != 0x0120
        || caps.max_slots != 32
        || caps.max_intrs != 1
        || caps.max_ports != 4
        || !caps.ac64
        || caps.csz64
        || caps.dboff != 0x1000
        || caps.rtsoff != 0x800
        || caps.max_spb != 0
    {
        return false;
    }
    // Scratchpad split field: Hi=1 (bits 25:21), Lo=3 (bits 31:27)
    // decodes to (1<<5)|3 = 35.
    let mut img2 = [0u32; 8];
    img2[2] = (1u32 << 21) | (3u32 << 27); // HCSPARAMS2
    if parse_caps(&img2).max_spb != 35 {
        return false;
    }
    // 5. ERST entry: base + 256 TRBs, rest zero.
    let e = erst_entry(0x1_0000_0000, RING_TRBS);
    if u64::from_le_bytes(e[0..8].try_into().unwrap()) != 0x1_0000_0000
        || u16::from_le_bytes([e[8], e[9]]) != 256
        || e[10..16].iter().any(|&b| b != 0)
    {
        return false;
    }
    // 6. ERDP: pointer + EHB, segment index 0.
    if erdp_val(0x2_0000_0000, 7) != 0x2_0000_0000 + 7 * 16 + ERDP_EHB {
        return false;
    }
    true
}
