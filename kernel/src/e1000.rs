//! e1000 — Intel 82574L (PCIe GbE) driver skeleton.
//!
//! Two rungs: bind the function firmware discovered (enable memory
//! space + bus mastering, read the station MAC), then prove the DMA
//! datapath — reset, a legacy TX descriptor ring carved from one buddy
//! page, one broadcast frame, and the DD write-back bit the NIC sets
//! when it has DMA'd the buffer out of RAM. The kernel's identity map
//! makes virt == phys, which is exactly what the descriptor wants.

use crate::kalloc;
use crate::log::printk;
use crate::pci;
use core::sync::atomic::Ordering;

const VENDOR: u16 = 0x8086;
const DEVICE: u16 = 0x10d3; // 82574L, QEMU's e1000e model

// Register offsets within BAR0 (82574 spec).
const CTRL: usize = 0x0000;
const STATUS: usize = 0x0008;
const IMC: usize = 0x00d8; // write 1s mask all interrupt causes
const ICR: usize = 0x00c0; // read-to-clear cause register
const TCTL: usize = 0x0400;
const TIPG: usize = 0x0410;
const RAL0: usize = 0x5400;
const RAH0: usize = 0x5404;
const TDBAL: usize = 0x3800;
const TDBAH: usize = 0x3804;
const TDLEN: usize = 0x3808;
const TDH: usize = 0x3810;
const TDT: usize = 0x3818;
const IMS: usize = 0x00d0; // write 1s unmask causes
const IVAR: usize = 0x00e4; // cause -> MSI-X vector map
const RCTL: usize = 0x0100;
const RDBAL: usize = 0x2800;
const RDBAH: usize = 0x2804;
const RDLEN: usize = 0x2808;
const RDH: usize = 0x2810;
const RDT: usize = 0x2818;

const CTRL_SLU: u32 = 1 << 6; // set link up
const CTRL_RST: u32 = 1 << 26; // device reset (self-clearing)
const TCTL_EN: u32 = 1 << 1;
const TCTL_PSP: u32 = 1 << 3;
const TCTL_CT: u32 = 0x10 << 4; // collision threshold
const TCTL_COLD: u32 = 0x40 << 12; // full-duplex backoff distance
const TIPG_DEF: u32 = 10 | (8 << 10) | (6 << 20); // spec defaults

const N_TX: usize = 8; // descriptors in the ring (16 B each)
const TXD_EOP: u8 = 0x01;
const TXD_IFCS: u8 = 0x02;
const TXD_RS: u8 = 0x08;
const TXD_STA_DD: u8 = 0x01;

const N_RX: usize = 64; // deep enough to hold a full TCP window burst between tick drains
const RX_BUF: usize = 2048; // per-descriptor packet buffer
const RCTL_EN: u32 = 1 << 1;
const RCTL_UPE: u32 = 1 << 3; // unicast promiscuous
const RCTL_MPE: u32 = 1 << 4; // multicast promiscuous
const RCTL_BAM: u32 = 1 << 15; // broadcast accept
const RXD_STA_DD: u8 = 0x01;
const RXD_STA_EOP: u8 = 0x02;
const RCTL_SECRC: u32 = 1 << 26; // strip Ethernet CRC (datasheet §10.2.5.1)
const TXDCTL: usize = 0x3828; // transmit descriptor control
const TXDCTL_RSV22: u32 = 1 << 22; // datasheet §10.2.6.11: must be 1b

// ICR/IMS interrupt-cause bits we use (82574).
const ICR_RXDMT0: u32 = 1 << 4; // rx desc minimum threshold hit
const ICR_RXT0: u32 = 1 << 7; // rx timer expired
const ICR_RXQ0: u32 = 1 << 20; // rx queue 0 (the MSI-X-era cause)
const ICR_OTHER: u32 = 1 << 24; // link/status group

/// Device coordinates, saved at probe so late init can program MSI.
static BDF: core::sync::atomic::AtomicU32 =
    core::sync::atomic::AtomicU32::new(u32::MAX);
/// MSI interrupts delivered — read for the boot proof.
pub static IRQS: core::sync::atomic::AtomicU64 =
    core::sync::atomic::AtomicU64::new(0);
static MMIO: core::sync::atomic::AtomicUsize =
    core::sync::atomic::AtomicUsize::new(0);
/// Gateway MAC captured from the ARP reply (packed big-endian in the
/// low 48 bits) — the first entry of our ARP cache.
static GW_MAC: core::sync::atomic::AtomicU64 =
    core::sync::atomic::AtomicU64::new(0);
/// Gateway IPv4 captured with it (network byte order as u32).
static GW_IP: core::sync::atomic::AtomicU32 =
    core::sync::atomic::AtomicU32::new(0);
/// Our DHCP-leased IPv4 and netmask (network order as u32) — written
/// when the ACK lands in dhcp_selftest, read by the socket layer.
static OUR_IP: core::sync::atomic::AtomicU32 =
    core::sync::atomic::AtomicU32::new(0);
static OUR_MASK: core::sync::atomic::AtomicU32 =
    core::sync::atomic::AtomicU32::new(0);
/// Our MAC (packed be48) plus the live RX ring — programmed by
/// net_live once the selftests are done; rx_drain consumes it.
static OUR_MAC: core::sync::atomic::AtomicU64 =
    core::sync::atomic::AtomicU64::new(0);
static LIVE_BASE: core::sync::atomic::AtomicUsize =
    core::sync::atomic::AtomicUsize::new(0);
static LIVE_RING: core::sync::atomic::AtomicUsize =
    core::sync::atomic::AtomicUsize::new(0);
static LIVE_BUFS: core::sync::atomic::AtomicUsize =
    core::sync::atomic::AtomicUsize::new(0);

/// Legacy RX descriptor (16 bytes). The NIC writes len/sta back when a
/// frame lands in the buffer we posted.
#[repr(C)]
struct RxDesc {
    addr: u64,
    len: u16,
    cksum: u16,
    sta: u8,
    err: u8,
    special: u16,
}

/// Legacy TX descriptor (16 bytes), 8254x/82574 layout.
#[repr(C)]
struct TxDesc {
    addr: u64,
    len: u16,
    cso: u8,
    cmd: u8,
    sta: u8,
    _rsv: u8,
    special: u16,
}

#[inline]
unsafe fn rd(base: usize, off: usize) -> u32 {
    // SAFETY: base is a BAR phys address reachable via the physmap.
    unsafe { ((crate::mm::pmap(base as u64) as usize + off) as *const u32).read_volatile() }
}

#[inline]
unsafe fn wr(base: usize, off: usize, v: u32) {
    unsafe { ((crate::mm::pmap(base as u64) as usize + off) as *mut u32).write_volatile(v) }
}

/// Pure conformance helpers — the same formulas the port in
/// ports/e1000-conformance/ records against the datasheet-derived
/// C reference (run-585). Branch-free so the C reference, the Rust
/// port and this kernel agree bit-for-bit.
/// RCTL: EN + promiscuous unicast/multicast + broadcast accept +
/// SECRC — the FCS is stripped by hardware (§10.2.5.1), so the
/// descriptor length is the frame length, not frame+4.
pub fn rctl_val() -> u32 {
    RCTL_EN | RCTL_UPE | RCTL_MPE | RCTL_BAM | RCTL_SECRC
}
/// TCTL: enable + pad short packets + collision/backoff defaults.
pub fn tctl_val() -> u32 {
    TCTL_EN | TCTL_PSP | TCTL_CT | TCTL_COLD
}
/// TIPG: spec defaults (IPGT 10, IPGR1 8, IPGR2 6).
pub fn tipg_val() -> u32 {
    TIPG_DEF
}
/// IVAR (§10.2.4.9): entry 0 maps RxQ0 to `rx_vec` (bit 3 valid),
/// entry 4 maps Other to `other_vec` (bit 19 valid); vectors are
/// 3-bit (0..=4 in MSI-X mode).
pub fn ivar_val(rx_vec: u32, other_vec: u32) -> u32 {
    (rx_vec & 7) | 0x8 | ((other_vec & 7) << 16) | (1 << 19)
}
/// Device-written RX descriptor validation (CVE-2009-1385 class):
/// complete (EOP), minimally-sized, fits the posted buffer.
pub fn rx_desc_ok(sta: u8, len: u16) -> bool {
    sta & RXD_STA_EOP != 0 && len >= 14 && len as usize <= RX_BUF
}
/// MSI-X message (addr_lo, addr_hi, data) for a vector — PCI spec:
/// 0xFEE00000 | dest<<12, data = vector. The vector-control word
/// (masked) is written last by pci::msix_set, so a half-written
/// entry can never fire.
/// Pure helper kept for the port record (ports/e1000-conformance
/// reproduces it bit-for-bit); the kernel programs the table through
/// pci::msix_set, so this fn has no in-kernel caller by design.
#[allow(dead_code)]
pub fn msix_msg(dest: u8, vec: u8) -> (u32, u32, u32) {
    (0xfee0_0000 | (dest as u32) << 12, 0, vec as u32)
}
/// Legacy TX descriptor command: EOP + insert FCS + report status.
pub fn tx_cmd() -> u8 {
    TXD_EOP | TXD_IFCS | TXD_RS
}

/// Probe for the NIC. `is_mmio` must confirm the claimed BAR does not
/// overlap RAM before we touch it. On success returns (MMIO base, MAC).
pub fn probe(is_mmio: impl Fn(u64, u64) -> bool) -> Option<(usize, [u8; 6])> {
    let (bus, dev, f) = pci::find(VENDOR, DEVICE)?;
    BDF.store((bus as u32) << 8 | (dev as u32) << 3 | f as u32, Ordering::Relaxed);
    printk(format_args!(
        "rustux: e1000: found {VENDOR:04x}:{DEVICE:04x} at {bus:02x}:{dev:02x}.{f}"
    ));

    // Decode BAR0: must be a memory BAR outside conventional RAM —
    // this driver is about to *write* through it.
    let bar = pci::bar_raw(bus, dev, f, 0);
    if bar == 0 || bar == u32::MAX || bar & 1 != 0 {
        printk(format_args!("rustux: e1000: BAR0 {bar:#x} not a usable MMIO BAR"));
        return None;
    }
    let hi = if bar & 6 == 4 {
        pci::bar_raw(bus, dev, f, 1) as u64
    } else {
        0
    };
    let base = (((bar & !0xf) as u64) | (hi << 32)) as usize;
    if !is_mmio(base as u64, 0x2_0000) {
        // 82574 BAR0 is 128 KiB.
        printk(format_args!(
            "rustux: e1000: BAR0 {base:#x} overlaps RAM -- refusing to bind"
        ));
        return None;
    }

    let cmd = pci::command_or(bus, dev, f, pci::CMD_MEM_SPACE | pci::CMD_BUS_MASTER);
    if cmd & pci::CMD_MEM_SPACE == 0 {
        printk(format_args!(
            "rustux: e1000: memory space did not enable (cmd {cmd:#x})"
        ));
        return None;
    }

    // SAFETY: `base` is the firmware-assigned BAR, validated non-RAM
    // above and inside our identity map; reads are device registers.
    let (status, mac) = unsafe {
        let ral = rd(base, RAL0);
        let rah = rd(base, RAH0);
        let m = [
            ral as u8,
            (ral >> 8) as u8,
            (ral >> 16) as u8,
            (ral >> 24) as u8,
            rah as u8,
            (rah >> 8) as u8,
        ];
        (rd(base, STATUS), m)
    };
    printk(format_args!(
        "rustux: e1000: MMIO @{base:#x} status={status:#x} \
         mac {:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
        mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]
    ));
    if status & (1 << 1) != 0 {
        printk(format_args!("rustux: e1000: link UP"));
    }
    MMIO.store(base, Ordering::Relaxed);
    Some((base, mac))
}

/// Reset the NIC: CTRL.RST self-clears when the core comes back.
fn reset(base: usize) -> bool {
    // A reset drops the RX base programming too, so the next rx_init
    // must re-arm the base registers (see RX_ARMED).
    RX_ARMED.store(false, Ordering::Relaxed);
    // SAFETY: base is our bound MMIO window.
    unsafe {
        wr(base, CTRL, rd(base, CTRL) | CTRL_RST);
    }
    let mut i = 0u32;
    // SAFETY: bounded poll on the same window.
    while unsafe { rd(base, CTRL) } & CTRL_RST != 0 && i < 1_000_000 {
        i += 1;
    }
    i < 1_000_000
}

/// The TX ring's page — allocated once, reused every transmit.
/// tx_once reprograms the entire ring on each call, so a persistent
/// page is correct and closes the per-frame kmalloc leak.
static TX_PAGE: core::sync::atomic::AtomicUsize =
    core::sync::atomic::AtomicUsize::new(0);
/// RX base registers programmed — set by the first rx_init, cleared
/// by reset(): RDH/RDBAL/RDLEN may only be written after a reset and
/// before RCTL.EN (datasheet §10.2.5.8), so later rx_init calls must
/// not rewrite them while the receiver is enabled.
static RX_ARMED: core::sync::atomic::AtomicBool =
    core::sync::atomic::AtomicBool::new(false);

/// Transmit one frame through the legacy TX ring. `frame` is the raw
/// Ethernet frame. Returns true when the NIC reports DD (done).
pub fn tx_once(base: usize, frame: &[u8]) -> bool {
    // One page: [TxDesc x N_TX][packet buffer]. Buddy pages are
    // physically contiguous and identity-mapped, so addr == phys.
    // Single-CPU: the load-then-store race can't run concurrently.
    let mut page = TX_PAGE.load(Ordering::Relaxed) as *mut u8;
    if page.is_null() {
        // Allocate a raw 4KiB page (`alloc_frames(0)`) rather than `kmalloc(4096)`
        // (which shifts by `HDR = 16` to `0x...010`, violating Intel 82574L's
        // 128-byte `TDBAL` alignment and overrunning into a second page).
        let Some(pa) = kalloc::alloc_frames(0) else {
            printk(format_args!("rustux: e1000: tx page alloc failed"));
            return false;
        };
        page = crate::mm::pmap(pa) as *mut u8;
        TX_PAGE.store(page as usize, Ordering::Relaxed);
    }
    let ring = page as *mut TxDesc;
    // SAFETY: page names 4096 owned bytes; N_TX*16 fits the front half,
    // the packet lands at +2048 with headroom to 1518+ bytes.
    unsafe {
        core::ptr::write_bytes(ring, 0, N_TX);
    }
    let buf = unsafe { page.add(2048) };
    if frame.len() > 2048 {
        return false;
    }
    // SAFETY: buf names 2048 owned bytes in the same page.
    unsafe {
        core::ptr::copy_nonoverlapping(frame.as_ptr(), buf, frame.len());
    }

    // SAFETY: `base` is the bound MMIO window; offsets are the 82574
    // TX-block registers. Identity map => &*ring is also the DMA addr.
    // Interrupt masking is the CALLER's choice — masking here would
    // clobber an IMS unmask done before the transmit (MSI-X path).
    unsafe {
        let _ = rd(base, ICR); // drain pending causes
        // Datasheet §10.2.6.7: TDH may only be written after a reset
        // and before TCTL.EN — writing it with the transmitter
        // enabled can invalidate the on-chip descriptor buffers and
        // destabilise the hardware. Every frame used to reprogram
        // TDH=0 with EN already set from the previous frame; clear
        // EN first, program the base, then re-enable. No frame is
        // ever in flight here: the previous tx_once polled its
        // descriptor to DD before returning.
        wr(base, TCTL, rd(base, TCTL) & !TCTL_EN);
        let rphys = crate::mm::unpmap(ring as u64);
        wr(base, TDBAL, rphys as u32);
        wr(base, TDBAH, (rphys >> 32) as u32);
        wr(base, TDLEN, (N_TX * 16) as u32);
        wr(base, TDH, 0);
        wr(base, TDT, 0);
        wr(base, TIPG, tipg_val());
        wr(base, TXDCTL, TXDCTL_RSV22);
        wr(base, TCTL, tctl_val());
    }

    // Program descriptor 0; TDT = 1 rings the doorbell.
    // SAFETY: ring names N_TX owned descriptors in the page.
    unsafe {
        let d = &mut *ring;
        d.addr = crate::mm::unpmap(buf as u64);
        d.len = frame.len() as u16;
        d.cso = 0;
        d.cmd = tx_cmd();
        d.sta = 0;
        d.special = 0;
        core::sync::atomic::fence(core::sync::atomic::Ordering::SeqCst);
        wr(base, TDT, 1);
    }

    // Poll DD: the NIC DMAs the frame, transmits it, writes sta back.
    let mut i = 0u32;
    // SAFETY: bounded volatile read of our own descriptor.
    let done = loop {
        if unsafe { (*ring).sta } & TXD_STA_DD != 0 {
            break true;
        }
        i += 1;
        if i == 10_000_000 {
            break false;
        }
    };
    // Per-frame success logging is deliberately absent: a serial+fbcon
    // line per TX costs ~100ms of console scroll and would throttle
    // the whole stack to ~15kB/s. Failures are rare enough to log.
    if !done {
        // SAFETY: reads on our ring + registers.
        let (tdh, tdt) = unsafe { (rd(base, TDH), rd(base, TDT)) };
        printk(format_args!(
            "rustux: e1000: tx {}-byte frame TIMEOUT (TDH {tdh}/TDT {tdt})",
            frame.len()
        ));
    }
    if done {
        dev_tx(2, frame.len());
    }
    done
}

/// Full datapath self-test: reset, ring bring-up, one broadcast frame.
pub fn tx_selftest(base: usize, mac: [u8; 6]) -> bool {
    if !reset(base) {
        printk(format_args!("rustux: e1000: reset timed out"));
        return false;
    }
    // SAFETY: post-reset register write on the bound window — keep the
    // link forced up and mask interrupts for the polling proof.
    unsafe {
        wr(base, CTRL, rd(base, CTRL) | CTRL_SLU);
        wr(base, IMC, u32::MAX);
    }
    printk(format_args!("rustux: e1000: reset ok, IRQs masked (polling TX)"));

    // Broadcast frame, experimental ethertype 0x88b5, "rustux" payload.
    let mut frame = [0u8; 64];
    frame[..6].copy_from_slice(&[0xff; 6]);
    frame[6..12].copy_from_slice(&mac);
    frame[12] = 0x88;
    frame[13] = 0xb5;
    frame[14..20].copy_from_slice(b"rustux");
    tx_once(base, &frame[..60])
}

/// MSI interrupt handler — the device wrote to the LAPIC's message
/// window; reading ICR acknowledges the causes device-side.
pub fn on_irq() {
    let base = MMIO.load(Ordering::Relaxed);
    if base == 0 {
        return;
    }
    // SAFETY: base is the bound MMIO window; ICR is read-to-clear.
    let icr = unsafe { rd(base, ICR) };
    IRQS.fetch_add(1, Ordering::Relaxed);
    if icr & (ICR_RXDMT0 | ICR_RXT0 | ICR_RXQ0) != 0 {
        RX_IRQS.fetch_add(1, Ordering::Relaxed);
    }
}

/// RX-caused MSI count — the IRQ-side proof a packet triggered it.
pub static RX_IRQS: core::sync::atomic::AtomicU64 =
    core::sync::atomic::AtomicU64::new(0);
/// Stall-dump counters: frames drained, UDP demux attempts/drops,
/// socket-table hits/drops, and TX results — disambiguates "reply
/// never arrived" from "arrived but dropped" from "never sent".
pub static RX_FRAMES: core::sync::atomic::AtomicU64 =
    core::sync::atomic::AtomicU64::new(0);
pub static UDP_DEMUX: core::sync::atomic::AtomicU64 =
    core::sync::atomic::AtomicU64::new(0);
pub static UDP_CSUM_BAD: core::sync::atomic::AtomicU64 =
    core::sync::atomic::AtomicU64::new(0);
pub static UDP_TX_OK: core::sync::atomic::AtomicU64 =
    core::sync::atomic::AtomicU64::new(0);
pub static UDP_TX_FAIL: core::sync::atomic::AtomicU64 =
    core::sync::atomic::AtomicU64::new(0);
/// /proc/net/dev counters indexed by ifindex (1=lo, 2=eth0),
/// columns [rx_packets, rx_bytes, tx_packets, tx_bytes]. Counted at
/// the driver choke points: e1000/virtio rx drains, tx_once and
/// virtio::net_tx egress, the LO_Q producers, and lo_drain.
pub static DEV_STATS: [[core::sync::atomic::AtomicU64; 4]; 3] = [
    [
        core::sync::atomic::AtomicU64::new(0),
        core::sync::atomic::AtomicU64::new(0),
        core::sync::atomic::AtomicU64::new(0),
        core::sync::atomic::AtomicU64::new(0),
    ],
    [
        core::sync::atomic::AtomicU64::new(0),
        core::sync::atomic::AtomicU64::new(0),
        core::sync::atomic::AtomicU64::new(0),
        core::sync::atomic::AtomicU64::new(0),
    ],
    [
        core::sync::atomic::AtomicU64::new(0),
        core::sync::atomic::AtomicU64::new(0),
        core::sync::atomic::AtomicU64::new(0),
        core::sync::atomic::AtomicU64::new(0),
    ],
];

/// (rx_packets, rx_bytes, tx_packets, tx_bytes) for /proc/net/dev.
pub fn dev_stats(ifindex: u8) -> (u64, u64, u64, u64) {
    let i = (ifindex as usize).min(2);
    (
        DEV_STATS[i][0].load(Ordering::Relaxed),
        DEV_STATS[i][1].load(Ordering::Relaxed),
        DEV_STATS[i][2].load(Ordering::Relaxed),
        DEV_STATS[i][3].load(Ordering::Relaxed),
    )
}

/// Record one transmitted frame on `ifindex` — called by the tx
/// choke points (tx_once here, virtio::net_tx for the virtio NIC).
pub fn dev_tx(ifindex: u8, len: usize) {
    let i = (ifindex as usize).min(2);
    DEV_STATS[i][2].fetch_add(1, Ordering::Relaxed);
    DEV_STATS[i][3].fetch_add(len as u64, Ordering::Relaxed);
}

/// IpExt OutOctets for one egress Ethernet frame: the IPv4 total
/// length, eth header excluded. Called at the socket-path egress
/// points (tx_eth for the wire/tun, the tcp_tx/udp_tx loopback
/// enqueue) — boot selftests drive tx_once directly and are not
/// counted.
fn count_ip_tx(f: &[u8]) {
    if f.len() >= 18 && f[12] == 0x08 && f[13] == 0x00 {
        crate::user::IP_OUT_OCTETS
            .fetch_add(u16::from_be_bytes([f[16], f[17]]) as u64, Ordering::Relaxed);
    }
}

/// Interrupt-driven receive: enable MSI-X (per-vector message writes
/// to the LAPIC instead of an IOAPIC line), IVAR-map the RXQ0 cause to
/// table vector 0, unmask it in IMS, transmit the ARP request, then
/// wait for vector IRQ_NET to fire.
/// Requires interrupts already enabled (`sti`).
pub fn irq_selftest(base: usize, mac: [u8; 6]) -> bool {
    let bdf = BDF.load(Ordering::Relaxed);
    if bdf == u32::MAX {
        return false;
    }
    let (bus, dev, f) = (
        (bdf >> 8) as u8,
        ((bdf >> 3) & 0x1f) as u8,
        (bdf & 7) as u8,
    );
    let dest = crate::apic::lapic_id() as u8;
    let Some(cap) = pci::msix_cap(bus, dev, f) else {
        printk(format_args!("rustux: e1000: no MSI-X capability"));
        return false;
    };
    // Vector 0 carries the RX interrupt; the other four stay masked.
    // SAFETY: `cap.table` is the device MSI-X BAR window the
    // capability decoded — inside our identity map.
    unsafe {
        pci::msix_set(&cap, 0, crate::apic::IRQ_NET as u8, dest, false);
        for v in 1..cap.nvec {
            pci::msix_set(&cap, v, 0, 0, true);
        }
    }
    pci::msix_enable(bus, dev, f, &cap);
    printk(format_args!(
        "rustux: e1000: MSI-X on ({} vectors, table @{:#x}) -> vec {:#x} dest-lapic {dest}",
        cap.nvec,
        cap.table,
        crate::apic::IRQ_NET
    ));

    let Some((ring, bufs)) = rx_init(base) else {
        return false;
    };
    // IVAR maps causes to vectors (§10.2.4.9): RXQ0 -> entry 0 =
    // MSI-X vector 0 (valid bit set), Other -> entry 4 -> vector 0
    // (valid). Before this rung only entry 0 was mapped, so the
    // OTHER causes unmasked in IMS below could never raise an MSI.
    // Then unmask RXQ0 + OTHER in IMS.
    // SAFETY: bound window, architected registers.
    unsafe {
        wr(base, IVAR, ivar_val(0, 0));
        wr(base, IMS, ICR_RXQ0 | ICR_OTHER);
        let _ = rd(base, ICR); // clear stale causes
    }

    // Same ARP probe as the polling test — this time the reply raises
    // vector 0xf3 instead of being discovered by a DD poll.
    let mut fr = [0u8; 60];
    fr[..6].copy_from_slice(&[0xff; 6]);
    fr[6..12].copy_from_slice(&mac);
    fr[12] = 0x08;
    fr[13] = 0x06;
    fr[14..22].copy_from_slice(&[0, 1, 8, 0, 6, 4, 0, 1]);
    fr[22..28].copy_from_slice(&mac);
    fr[28..32].copy_from_slice(&[10, 0, 2, 15]);
    fr[38..42].copy_from_slice(&[10, 0, 2, 2]);
    let before = IRQS.load(Ordering::Relaxed);
    if !tx_once(base, &fr) {
        return false;
    }

    // Up to ~1.5s: hlt until the MSI (or any IRQ) wakes us.
    let t0 = crate::apic::TICKS.load(Ordering::Relaxed);
    let mut got_reply = false;
    while IRQS.load(Ordering::Relaxed) == before
        && crate::apic::TICKS.load(Ordering::Relaxed) - t0 < 150
    {
        // SAFETY: hlt wakes on any delivered IRQ; IF is set.
        unsafe { core::arch::asm!("hlt", options(nomem, nostack)) };
    }
    let delivered = IRQS.load(Ordering::Relaxed) - before;
    // The IRQ already fired — now just harvest the reply descriptor.
    for d in 0..N_RX {
        // SAFETY: NIC wrote sta/len; buffer is ours.
        let (sta, len) = unsafe { ((*ring.add(d)).sta, (*ring.add(d)).len) };
        if sta & RXD_STA_DD != 0 && len >= 42 {
            let p = unsafe { bufs.add(d * RX_BUF) };
            if unsafe { *p.add(12) } == 0x08 && unsafe { *p.add(13) } == 0x06 {
                got_reply = true;
            }
        }
    }
    printk(format_args!(
        "rustux: e1000: {} MSI IRQs on vec {:#x} ({} rx-caused), reply {}",
        delivered,
        crate::apic::IRQ_NET,
        RX_IRQS.load(Ordering::Relaxed),
        if got_reply { "received" } else { "missing" }
    ));
    delivered > 0 && got_reply
}

/// Bring up the RX ring: N_RX descriptors, each pointing at its own 2 KiB
/// buffer. Returns (ring, buffers) — both buddy pages, kept for the
/// device lifetime. Hardware receives into [RDH, RDT); reposting a
/// consumed descriptor d writes RDT=d so the just-freed slot becomes
/// past the last usable, the full/empty ambiguity keeps one free).
fn rx_init(base: usize) -> Option<(*mut RxDesc, *mut u8)> {
    static RX_RING_CACHE: core::sync::atomic::AtomicUsize =
        core::sync::atomic::AtomicUsize::new(0);
    static RX_BUFS_CACHE: core::sync::atomic::AtomicUsize =
        core::sync::atomic::AtomicUsize::new(0);
    let mut ring = RX_RING_CACHE.load(Ordering::Relaxed) as *mut RxDesc;
    let mut bufs = RX_BUFS_CACHE.load(Ordering::Relaxed) as *mut u8;
    if ring.is_null() || bufs.is_null() {
        // Use 4KiB-aligned `alloc_frames` DMA blocks (satisfying Intel 82574L's
        // 128-byte `RDBAL` hardware alignment) and reuse across boot selftests.
        let (Some(rpa), Some(bpa)) = (kalloc::alloc_frames(0), kalloc::alloc_frames(5)) else {
            printk(format_args!("rustux: e1000: rx ring/buf alloc failed"));
            return None;
        };
        ring = crate::mm::pmap(rpa) as *mut RxDesc;
        bufs = crate::mm::pmap(bpa) as *mut u8;
        RX_RING_CACHE.store(ring as usize, Ordering::Relaxed);
        RX_BUFS_CACHE.store(bufs as usize, Ordering::Relaxed);
    }
    // SAFETY: ring names a page (8*16 desc bytes fit); bufs names
    // N_RX*RX_BUF contiguous bytes — each descriptor gets its slice.
    unsafe {
        core::ptr::write_bytes(ring, 0, N_RX);
        for i in 0..N_RX {
            (*ring.add(i)).addr = crate::mm::unpmap(bufs.add(i * RX_BUF) as u64);
        }
        // Datasheet §10.2.5.8: RDH (like TDH) may only be written
        // after a reset and before RCTL.EN. rx_init runs once per
        // selftest, so only the first call programs the base
        // registers; later calls just re-zero the descriptors and
        // re-add them through RDT, the sanctioned path.
        if !RX_ARMED.swap(true, Ordering::Relaxed) {
            let rphys = crate::mm::unpmap(ring as u64);
            wr(base, RDBAL, rphys as u32);
            wr(base, RDBAH, (rphys >> 32) as u32);
            wr(base, RDLEN, (N_RX * 16) as u32);
            wr(base, RDH, 0);
            wr(base, RDT, 0);
            // Accept everything for the proof: promiscuous +
            // broadcast, CRC stripped (§10.2.5.1 SECRC: the FCS is
            // not DMA'd and not counted in the descriptor length).
            wr(base, RCTL, rctl_val());
        } else {
            wr(base, RDT, 0);
        }
        wr(base, RDT, (N_RX - 1) as u32);
    }
    Some((ring, bufs))
}

/// Repost a consumed RX descriptor: clear its DD status first, then
/// fence so the clear is visible to the device before the RDT
/// advance that hands the slot back — the RX mirror of the SeqCst
/// fence tx_once already puts before the TDT doorbell. Without the
/// fence the compiler could hoist the RDT write above the status
/// clear and the NIC could DMA into a descriptor still marked done.
fn rx_repost(base: usize, ring: *mut RxDesc, d: usize) {
    // SAFETY: ring names our N_RX descriptors; callers pass d < N_RX.
    unsafe {
        (*ring.add(d)).sta = 0;
        core::sync::atomic::fence(Ordering::SeqCst);
        wr(base, RDT, d as u32);
    }
}

/// Round-trip proof: broadcast an ARP who-has for QEMU's slirp gateway
/// (10.0.2.2), then poll the RX ring for the unicast reply. This is a
/// real frame leaving and a real frame arriving through our own rings.
pub fn arp_selftest(base: usize, mac: [u8; 6]) -> bool {
    let Some((ring, bufs)) = rx_init(base) else {
        return false;
    };
    printk(format_args!("rustux: e1000: rx ring up ({N_RX} descs x {RX_BUF}B)"));

    // Ethernet + ARP request, padded to the 60-byte TX minimum.
    let mut f = [0u8; 60];
    f[..6].copy_from_slice(&[0xff; 6]); // dst: broadcast
    f[6..12].copy_from_slice(&mac); // src: us
    f[12] = 0x08;
    f[13] = 0x06; // ethertype ARP
    f[14..22].copy_from_slice(&[0, 1, 8, 0, 6, 4, 0, 1]); // ht/pt/hl/pl/req
    f[22..28].copy_from_slice(&mac); // sender hw
    f[28..32].copy_from_slice(&[10, 0, 2, 15]); // sender proto (slirp guest)
    // target hw = zeros (that's the question), target proto:
    f[38..42].copy_from_slice(&[10, 0, 2, 2]); // slirp gateway
    if !tx_once(base, &f) {
        return false;
    }

    // Poll every posted descriptor for DD; report whatever arrives.
    let mut i = 0u32;
    loop {
        for d in 0..N_RX {
            // SAFETY: the NIC writes sta/len into our ring; the packet
            // lands in the buffer we posted for this descriptor.
            let (sta, len) = unsafe { ((*ring.add(d)).sta, (*ring.add(d)).len) };
            if sta & RXD_STA_DD == 0 {
                continue;
            }
            // Validate the device-written fields before touching the
            // buffer (CVE-2009-1385 class): len is untrusted — it must
            // describe a complete (EOP), minimally-sized frame that fits
            // the posted buffer. Anything else is reposted, not parsed.
            if !rx_desc_ok(sta, len) {
                printk(format_args!(
                    "rustux: e1000: rx {len}B sta{sta:#04x} invalid, dropping"
                ));
                rx_repost(base, ring, d);
                continue;
            }
            let p = unsafe { bufs.add(d * RX_BUF) };
            let et = unsafe { u16::from_be_bytes([*p.add(12), *p.add(13)]) };
            if et == 0x0806 && len >= 42 {
                // ARP reply: oper at eth+20, sender hw/proto at +22/+28.
                let (op, sha, spa) = unsafe {
                    (
                        u16::from_be_bytes([*p.add(20), *p.add(21)]),
                        core::slice::from_raw_parts(p.add(22), 6),
                        core::slice::from_raw_parts(p.add(28), 4),
                    )
                };
                // Cache the responder — ARP cache entry #1.
                GW_MAC.store(
                    u64::from_be_bytes([
                        0, 0, sha[0], sha[1], sha[2], sha[3], sha[4], sha[5],
                    ]),
                    Ordering::Relaxed,
                );
                GW_IP.store(
                    u32::from_be_bytes([spa[0], spa[1], spa[2], spa[3]]),
                    Ordering::Relaxed,
                );
                printk(format_args!(
                    "rustux: e1000: rx ARP op{op} from {}.{}.{}.{} \
                     mac {:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x} ({len}B desc{d})",
                    spa[0], spa[1], spa[2], spa[3],
                    sha[0], sha[1], sha[2], sha[3], sha[4], sha[5]
                ));
                return op == 2;
            }
            printk(format_args!(
                "rustux: e1000: rx {len}B frame et{et:#06x} desc{d} \
                 sta{sta:#04x}{}",
                if sta & RXD_STA_EOP != 0 { " eop" } else { "" }
            ));
            // Not our ARP — recycle the descriptor so more can arrive.
            // RDT=d: the consumed slot becomes the new one-descriptor
            // gap; all other posted buffers stay inside [RDH, RDT).
            // SAFETY: reposting a consumed descriptor.
            rx_repost(base, ring, d);
        }
        i += 1;
        if i == 20_000_000 {
            printk(format_args!("rustux: e1000: rx poll timed out"));
            return false;
        }
    }
}

/// IPv4/ICMP round-trip: ping the slirp gateway we learned via ARP.
/// First real protocol proof — the request is checksummed by us, and
/// every field of the reply is validated by net:: (length, version,
/// checksum, non-fragment, echo-reply type, id/seq match, source IP).
pub fn ping_selftest(base: usize, mac: [u8; 6]) -> bool {
    let gw = GW_MAC.load(Ordering::Relaxed);
    let gw_ip_raw = GW_IP.load(Ordering::Relaxed);
    if gw == 0 || gw_ip_raw == 0 {
        printk(format_args!("rustux: e1000: ping: no ARP cache entry"));
        return false;
    }
    let gw_mac: [u8; 6] = gw.to_be_bytes()[2..8].try_into().unwrap();
    let gw_ip: [u8; 4] = gw_ip_raw.to_be_bytes();
    let our_ip = [10, 0, 2, 15u8];
    let peer = crate::net::NetAddr { mac: gw_mac, ip: gw_ip };
    let us = crate::net::NetAddr { mac, ip: our_ip };

    let Some((ring, bufs)) = rx_init(base) else {
        return false;
    };

    const ID: u16 = 0x7278; // "rx"
    const SEQ: u16 = 1;
    let mut f = [0u8; 128];
    let flen = crate::net::build_echo_request(
        &mut f, &peer, &us, ID, SEQ, b"rustux ping",
    );
    if flen == 0 {
        return false;
    }
    // Pad to the 60-byte TX minimum; the pad isn't in IP total_len.
    if !tx_once(base, &f[..flen.max(60)]) {
        return false;
    }
    // The one echo request out — OutMsgs/OutEchos for the Icmp MIB.
    crate::user::ICMP_OUT_MSGS.fetch_add(1, Ordering::Relaxed);
    crate::user::ICMP_OUT_ECHOS.fetch_add(1, Ordering::Relaxed);

    let mut i = 0u32;
    loop {
        for d in 0..N_RX {
            // SAFETY: as in arp_selftest — NIC writes sta/len, buffer
            // is ours.
            let (sta, len) = unsafe { ((*ring.add(d)).sta, (*ring.add(d)).len) };
            if sta & RXD_STA_DD == 0 {
                continue;
            }
            if !rx_desc_ok(sta, len) {
                rx_repost(base, ring, d);
                continue;
            }
            let buf = unsafe {
                core::slice::from_raw_parts(bufs.add(d * RX_BUF), len as usize)
            };
            let et = u16::from_be_bytes([buf[12], buf[13]]);
            let mut done = false;
            if et == 0x0800 {
                if let Some(ip) = crate::net::parse_ipv4(&buf[14..]) {
                    if ip.proto == 1 && ip.src == gw_ip && ip.dst == our_ip {
                        if let Some(m) = icmp_counted(ip.payload) {
                            if m.ty == 0 && m.code == 0
                                && m.id == ID && m.seq == SEQ
                            {
                                printk(format_args!(
                                    "rustux: e1000: ping reply \
                                     {}.{}.{}.{} seq={} id={:#06x} \
                                     {}B icmp_rest={}B",
                                    ip.src[0], ip.src[1], ip.src[2],
                                    ip.src[3], m.seq, m.id, len,
                                    m.rest.len()
                                ));
                                return true;
                            }
                            printk(format_args!(
                                "rustux: e1000: rx icmp ty{} id{:#06x} \
                                 seq{} (not ours)",
                                m.ty, m.id, m.seq
                            ));
                        }
                    }
                }
                done = true;
            }
            if done || et != 0x0806 {
                printk(format_args!(
                    "rustux: e1000: rx {len}B frame et{et:#06x} desc{d} \
                     (ping wait)"
                ));
            }
            // Not our reply — repost and keep waiting.
            // SAFETY: reposting a consumed descriptor.
            rx_repost(base, ring, d);
        }
        i += 1;
        if i == 20_000_000 {
            printk(format_args!("rustux: e1000: ping timed out"));
            return false;
        }
    }
}

/// IPv8 two-node demo (draft-thain-ipv8, experimental).
/// Role is selected by our MAC's last byte: 0x01 = initiator,
/// 0x02 = responder; anything else skips (normal slirp boots).
/// The initiator broadcasts an IPv8 echo request (ARP8 does not
/// exist — its spec was never submitted); the responder learns the
/// sender's MAC from the received frame and unicasts the reply.
/// Addresses: A = RN 0.0.0.1 / 10.0.0.1, B = RN 0.0.0.2 / 10.0.0.2.
#[cfg(demo_net)]
pub fn ipv8_demo(base: usize, mac: [u8; 6], con: &mut crate::Console) {
    let role = mac[5];
    if role != 0x01 && role != 0x02 {
        return; // single-node boot: no peer configured
    }
    let us8 = crate::net::Addr8 {
        rn: u32::from_be_bytes([0, 0, 0, role]),
        local: [10, 0, 0, role],
    };
    let Some((ring, bufs)) = rx_init(base) else {
        return;
    };
    const ID: u16 = 0x8088;
    const SEQ: u16 = 1;

    if role == 0x01 {
        printk(format_args!("rustux: ipv8: initiator up, broadcast echo req"));
        let peer8 = crate::net::Addr8 {
            rn: 0x00000002,
            local: [10, 0, 0, 2],
        };
        let mut f = [0u8; 128];
        let flen = crate::net::build_ipv8_echo(
            &mut f, 8, [0xff; 6], mac, &peer8, &us8, ID, SEQ, b"rustux ipv8",
        );
        if flen == 0 {
            return;
        }
        let mut sent = false;
        let mut rounds = 0u32;
        let mut seen = 0u32;
        loop {
            for d in 0..N_RX {
                // SAFETY: same contract as arp_selftest.
                let (sta, len) =
                    unsafe { ((*ring.add(d)).sta, (*ring.add(d)).len) };
                if sta & RXD_STA_DD == 0 {
                    continue;
                }
                if !rx_desc_ok(sta, len) {
                    rx_repost(base, ring, d);
                    continue;
                }
                let buf = unsafe {
                    core::slice::from_raw_parts(
                        bufs.add(d * RX_BUF),
                        len as usize,
                    )
                };
                seen += 1;
                let et = u16::from_be_bytes([buf[12], buf[13]]);
                if et == crate::net::ET_IPV8 {
                    if let Some(ip) = crate::net::parse_ipv8(&buf[14..]) {
                        if ip.proto == 1
                            && ip.src_rn == peer8.rn
                            && ip.src == peer8.local
                            && ip.dst == us8.local
                            && ip.dst_rn == us8.rn
                        {
                            if let Some(m) =
                                crate::net::parse_icmp(ip.payload)
                            {
                                if m.ty == 0 && m.code == 0
                                    && m.id == ID && m.seq == SEQ
                                {
                                    printk(format_args!(
                                        "rustux: ipv8: echo reply \
                                         rn{:#x} {}.{}.{}.{} seq={} \
                                         ({len}B native 0x8080)",
                                        ip.src_rn, ip.src[0], ip.src[1],
                                        ip.src[2], ip.src[3], m.seq
                                    ));
                                    return;
                                }
                            }
                        }
                    }
                }
                // SAFETY: reposting a consumed descriptor.
                rx_repost(base, ring, d);
            }
            rounds += 1;
            if rounds.is_multiple_of(64_000_000) {
                crate::log::printk(format_args!(
                    "rustux: ipv8: ini hb r={rounds} seen={seen}"
                ));
                crate::log::drain(con);
            }
            if rounds == u32::MAX {
                printk(format_args!("rustux: ipv8: no reply (peer down?)"));
                return;
            }
            if !sent || rounds.is_multiple_of(4_000_000) {
                let _ = tx_once(base, &f[..flen.max(60)]);
                sent = true;
            }
        }
    }

    // Responder: bounded listen for an IPv8 echo request, then reply.
    printk(format_args!("rustux: ipv8: responder listening (indef)"));
    let mut i = 0u32;
    let mut seen = 0u32;
    loop {
        for d in 0..N_RX {
            // SAFETY: same contract as arp_selftest.
            let (sta, len) =
                unsafe { ((*ring.add(d)).sta, (*ring.add(d)).len) };
            if sta & RXD_STA_DD == 0 {
                continue;
            }
            if !rx_desc_ok(sta, len) {
                rx_repost(base, ring, d);
                continue;
            }
            let buf = unsafe {
                core::slice::from_raw_parts(bufs.add(d * RX_BUF), len as usize)
            };
            seen += 1;
            let et = u16::from_be_bytes([buf[12], buf[13]]);
            if et == crate::net::ET_IPV8 && buf.len() >= 14 + 28 {
                let dst_mac: [u8; 6] =
                    buf[6..12].try_into().unwrap(); // learned sender MAC
                if let Some(ip) = crate::net::parse_ipv8(&buf[14..]) {
                    if ip.proto == 1
                        && ip.dst == us8.local
                        && ip.dst_rn == us8.rn
                    {
                        if let Some(m) = crate::net::parse_icmp(ip.payload)
                        {
                            if m.ty == 8 {
                                let them = crate::net::Addr8 {
                                    rn: ip.src_rn,
                                    local: ip.src,
                                };
                                let mut r = [0u8; 128];
                                let rlen = crate::net::build_ipv8_echo(
                                    &mut r, 0, dst_mac, mac, &them, &us8,
                                    m.id, m.seq, b"rustux ipv8 reply",
                                );
                                if rlen != 0
                                    && tx_once(base, &r[..rlen.max(60)])
                                {
                                    printk(format_args!(
                                        "rustux: ipv8: echo req from \
                                         rn{:#x} {}.{}.{}.{} seq={} -> \
                                         replied",
                                        ip.src_rn, ip.src[0], ip.src[1],
                                        ip.src[2], ip.src[3], m.seq
                                    ));
                                    return;
                                }
                            }
                        }
                    }
                }
            }
            // SAFETY: reposting a consumed descriptor.
            rx_repost(base, ring, d);
        }
        i += 1;
        if i.is_multiple_of(64_000_000) {
            crate::log::printk(format_args!(
                "rustux: ipv8: resp hb iters={i} frames={seen}"
            ));
            crate::log::drain(con);
        }
        if i == u32::MAX {
            i = 0; // dedicated demo peer: listen indefinitely
        }
    }
}

/// IPv6 two-node demo: real NDP (NS -> NA -> SLLA/TLLA) then
/// ICMPv6 echo request/reply over link-local addresses.
/// Same MAC-last-byte role gate as ipv8_demo (:01 initiator,
/// :02 responder). Runs after ipv8_demo on the socket pair.
#[cfg(demo_net)]
pub fn ipv6_selftest(base: usize, mac: [u8; 6], con: &mut crate::Console) {
    let role = mac[5];
    if role != 0x01 && role != 0x02 {
        return;
    }
    let us = crate::net::ll_addr(mac);
    let mut peer_mac = mac;
    peer_mac[5] = if role == 0x01 { 0x02 } else { 0x01 };
    let peer = crate::net::ll_addr(peer_mac);
    let Some((ring, bufs)) = rx_init(base) else {
        return;
    };
    const ID: u16 = 0x8606;
    const SEQ: u16 = 7;

    let mut f = [0u8; 128];
    // Initiator state: phase 0 = NS pending, phase 1 = echo pending.
    let mut phase = 0u8;
    let mut learned_mac = [0u8; 6];
    let mut sent = false;
    let mut rounds = 0u32;
    let mut seen = 0u32;
    let mut dbg6 = 0u32;

    if role == 0x01 {
        printk(format_args!("rustux: ipv6: initiator up, resolving peer ll"));
    } else {
        printk(format_args!("rustux: ipv6: responder listening (indef)"));
    }
    let mut i = 0u32;
    loop {
        for d in 0..N_RX {
            // SAFETY: same contract as arp_selftest.
            let (sta, len) = unsafe { ((*ring.add(d)).sta, (*ring.add(d)).len) };
            if sta & RXD_STA_DD == 0 {
                continue;
            }
            if !rx_desc_ok(sta, len) {
                rx_repost(base, ring, d);
                continue;
            }
            let buf = unsafe {
                core::slice::from_raw_parts(bufs.add(d * RX_BUF), len as usize)
            };
            seen += 1;
            let et = u16::from_be_bytes([buf[12], buf[13]]);
            if et == crate::net::ET_IPV6 && buf.len() >= 54 {
                let src_mac: [u8; 6] = buf[6..12].try_into().unwrap();
                if dbg6 < 4 {
                    if let Some(ip) = crate::net::parse_ipv6(&buf[14..]) {
                        let c = crate::net::csum6(&ip.src, &ip.dst,
                            ip.payload.len() as u32, ip.next, ip.payload);
                        let fld = if ip.payload.len() >= 4 {
                            u16::from_be_bytes(
                                [ip.payload[2], ip.payload[3]])
                        } else { 0 };
                        let tw = if ip.payload.len() >= 22 {
                            u16::from_be_bytes(
                                [ip.payload[22], ip.payload[23]])
                        } else { 0 };
                        crate::log::printk(format_args!(
                            "rustux: ipv6: dbg nx={} hop={} pl={} ck={c:#x}                              fld={fld:#x} tgtlw={tw:#x} ty={} len={len}",
                            ip.next, ip.hop, ip.payload.len(),
                            if !ip.payload.is_empty() { ip.payload[0] } else { 0 }));
                        crate::log::drain(con);
                    } else {
                        crate::log::printk(format_args!(
                            "rustux: ipv6: dbg parse-fail len={len}"));
                        crate::log::drain(con);
                    }
                    dbg6 += 1;
                }
                if let Some(ip) = crate::net::parse_ipv6(&buf[14..]) {
                    if ip.next == crate::net::NH_ICMPV6
                        && crate::net::csum6_ok(crate::net::csum6(
                            &ip.src, &ip.dst,
                            ip.payload.len() as u32, ip.next, ip.payload,
                        ))
                    {
                        if let Some(m) = crate::net::parse_icmp6(ip.payload)
                        {
                            if role == 0x02 {
                                if m.ty == 135 && ip.hop == 255
                                    && m.rest.len() >= 20
                                    && m.rest[4..20] == us
                                    && ip.src != [0u8; 16]
                                {
                                    let them: [u8; 16] = ip.src;
                                    let n = crate::net::build_na(
                                        &mut f, src_mac, mac, &us, &them,
                                    );
                                    if n != 0 && tx_once(base, &f[..n.max(60)])
                                    {
                                        printk(format_args!(
                                            "rustux: ipv6: NS for us -> \
                                             sent NA (peer resolved us)"
                                        ));
                                    }
                                } else if m.ty == 128 && m.code == 0 && ip.dst == us {
                                    let id = u16::from_be_bytes(
                                        [m.rest[0], m.rest[1]]);
                                    let seq = u16::from_be_bytes(
                                        [m.rest[2], m.rest[3]]);
                                    let n = crate::net::build_echo6(
                                        &mut f, 129, src_mac, mac, &us,
                                        &ip.src, id, seq,
                                        b"rustux6 reply",
                                    );
                                    if n != 0 && tx_once(base, &f[..n.max(60)])
                                    {
                                        printk(format_args!(
                                            "rustux: ipv6: echo req \
                                             seq={seq} -> replied"
                                        ));
                                        return;
                                    }
                                }
                            } else if m.ty == 136 && ip.hop == 255
                                && phase == 0
                                && ip.src == peer
                                && ip.dst == us
                                && m.rest.len() >= 20
                                && m.rest[4..20] == peer
                            {
                                learned_mac = src_mac;
                                phase = 1;
                                sent = false;
                                printk(format_args!(
                                    "rustux: ipv6: NA received, \
                                     peer resolved"
                                ));
                            } else if m.ty == 129 && m.code == 0 && phase == 1
                                && ip.src == peer
                                && ip.dst == us
                                && m.rest.len() >= 4
                                && u16::from_be_bytes(
                                    [m.rest[0], m.rest[1]]) == ID
                                && u16::from_be_bytes(
                                    [m.rest[2], m.rest[3]]) == SEQ
                            {
                                printk(format_args!(
                                    "rustux: ipv6: echo reply seq={SEQ} \
                                     ({len}B native 0x86dd)"
                                ));
                                return;
                            }
                        }
                    }
                }
            }
            // SAFETY: reposting a consumed descriptor.
            rx_repost(base, ring, d);
        }
        i += 1;
        if role == 0x01 {
            rounds += 1;
            if rounds.is_multiple_of(64_000_000) {
                crate::log::printk(format_args!(
                    "rustux: ipv6: ini hb r={rounds} ph={phase} seen={seen}"
                ));
                crate::log::drain(con);
            }
            if rounds == u32::MAX {
                printk(format_args!("rustux: ipv6: no reply (peer down?)"));
                return;
            }
            if !sent || rounds.is_multiple_of(4_000_000) {
                let n = if phase == 0 {
                    crate::net::build_ns(&mut f, mac, &us, &peer)
                } else {
                    crate::net::build_echo6(
                        &mut f, 128, learned_mac, mac, &us, &peer,
                        ID, SEQ, b"rustux6",
                    )
                };
                if n != 0 {
                    let _ = tx_once(base, &f[..n.max(60)]);
                }
                sent = true;
            }
        } else {
            if i.is_multiple_of(64_000_000) {
                crate::log::printk(format_args!(
                    "rustux: ipv6: resp hb iters={i} frames={seen}"
                ));
                crate::log::drain(con);
            }
            if i == u32::MAX {
                i = 0;
            }
        }
    }
}

/// DHCP client proof (slirp only — skipped on the socket-demo MACs).
/// Broadcast DISCOVER -> OFFER -> REQUEST -> ACK; a real lease.
/// BOOTP fixed part is 236B + 4B magic cookie + TLV options.
/// The XID is drawn from the CSPRNG per run — a constant XID makes
/// reply-forging trivial on a hostile LAN.
const DHCP_COOKIE: [u8; 4] = [99, 130, 83, 99];

/// Build a DHCP DISCOVER (ty=1) or REQUEST (ty=3) payload.
/// `req_ip`/`srv` are Some only for REQUEST.
fn build_dhcp(
    p: &mut [u8],
    mac: [u8; 6],
    ty: u8,
    req_ip: Option<[u8; 4]>,
    srv: Option<[u8; 4]>,
    xid: u32,
) -> usize {
    if p.len() < 300 {
        return 0;
    }
    p[..240].fill(0);
    p[0] = 1; // op request
    p[1] = 1; // htype ethernet
    p[2] = 6; // hlen
    p[4..8].copy_from_slice(&xid.to_be_bytes());
    p[10..12].copy_from_slice(&0x8000u16.to_be_bytes()); // broadcast flag
    p[28..34].copy_from_slice(&mac); // chaddr
    p[236..240].copy_from_slice(&DHCP_COOKIE);
    let mut o = 240;
    p[o] = 53;
    p[o + 1] = 1;
    p[o + 2] = ty;
    o += 3;
    // parameter request list: subnet, router, lease, server-id
    p[o] = 55;
    p[o + 1] = 4;
    p[o + 2..o + 6].copy_from_slice(&[1, 3, 51, 54]);
    o += 6;
    if let Some(ip) = req_ip {
        p[o] = 50;
        p[o + 1] = 4;
        p[o + 2..o + 6].copy_from_slice(&ip);
        o += 6;
    }
    if let Some(s) = srv {
        p[o] = 54;
        p[o + 1] = 4;
        p[o + 2..o + 6].copy_from_slice(&s);
        o += 6;
    }
    p[o] = 255;
    o + 1
}

/// Parsed DHCP reply fields we care about.
struct Lease {
    ty: u8,
    ip: [u8; 4],
    srv: [u8; 4],
    router: [u8; 4],
    mask: [u8; 4],
    secs: u32,
}

/// Hostile-input DHCP parse: BOOTP reply, our xid, cookie present,
/// option walk fully bounded (tag 255 end, tag 0 pad, len-checked).
fn parse_dhcp(p: &[u8], xid: u32) -> Option<Lease> {
    if p.len() < 241 || p[0] != 2 {
        return None;
    }
    if p[4..8] != xid.to_be_bytes() || p[236..240] != DHCP_COOKIE {
        return None;
    }
    let mut l = Lease {
        ty: 0,
        ip: p[16..20].try_into().unwrap(),
        srv: [0; 4],
        router: [0; 4],
        mask: [0; 4],
        secs: 0,
    };
    let mut o = 240;
    while o < p.len() && p[o] != 255 {
        if p[o] == 0 {
            o += 1;
            continue;
        }
        if o + 2 > p.len() || o + 2 + p[o + 1] as usize > p.len() {
            break;
        }
        let (tag, n) = (p[o], p[o + 1] as usize);
        let v = &p[o + 2..o + 2 + n];
        match tag {
            53 if n >= 1 => l.ty = v[0],
            54 if n >= 4 => l.srv.copy_from_slice(&v[..4]),
            3 if n >= 4 => l.router.copy_from_slice(&v[..4]),
            51 if n >= 4 => {
                l.secs = u32::from_be_bytes(v[..4].try_into().unwrap())
            }
            1 if n >= 4 => l.mask.copy_from_slice(&v[..4]),
            _ => {}
        }
        o += 2 + n;
    }
    Some(l)
}

/// DISCOVER -> OFFER -> REQUEST -> ACK over slirp. Returns true on
/// a valid lease; the assigned address is logged.
pub fn dhcp_selftest(base: usize, mac: [u8; 6]) -> bool {
    if mac[5] == 0x01 || mac[5] == 0x02 {
        return false; // socket-demo MACs: no DHCP server exists there
    }
    let Some((ring, bufs)) = rx_init(base) else {
        return false;
    };
    let xid = crate::rand::next_u64() as u32;
    let mut p = [0u8; 300];
    let mut f = [0u8; 360];
    let mut phase = 0u8; // 0 = need OFFER, 1 = need ACK
    let mut offer = Lease {
        ty: 0,
        ip: [0; 4],
        srv: [0; 4],
        router: [0; 4],
        mask: [0; 4],
        secs: 0,
    };
    let mut rounds = 0u32;
    loop {
        for d in 0..N_RX {
            // SAFETY: same contract as arp_selftest.
            let (sta, len) =
                unsafe { ((*ring.add(d)).sta, (*ring.add(d)).len) };
            if sta & RXD_STA_DD == 0 {
                continue;
            }
            if !rx_desc_ok(sta, len) {
                rx_repost(base, ring, d);
                continue;
            }
            let buf = unsafe {
                core::slice::from_raw_parts(bufs.add(d * RX_BUF), len as usize)
            };
            if u16::from_be_bytes([buf[12], buf[13]]) == 0x0800 {
                if let Some(ip) = crate::net::parse_ipv4(&buf[14..]) {
                    if ip.proto == crate::net::NH_UDP {
                        if let Some(u) = crate::net::parse_udp(ip.payload) {
                            if u.dport == 68 && u.sport == 67
                                && (u.cksum_field == 0
                                    || crate::net::csum6_ok(
                                        crate::net::csum4(
                                            ip.src, ip.dst,
                                            crate::net::NH_UDP,
                                            &ip.payload
                                                [..8 + u.payload
                                                    .len()],
                                        )))
                            {
                                if let Some(l) = parse_dhcp(u.payload, xid) {
                                    if phase == 0 && l.ty == 2 {
                                        printk(format_args!(
                                            "rustux: dhcp: OFFER \
                                             {}.{}.{}.{} srv \
                                             {}.{}.{}.{}",
                                            l.ip[0], l.ip[1], l.ip[2],
                                            l.ip[3], l.srv[0], l.srv[1],
                                            l.srv[2], l.srv[3]
                                        ));
                                        offer = l;
                                        phase = 1;
                                        rounds = 0;
                                    } else if phase == 1 && l.ty == 5
                                        && l.ip == offer.ip
                                        && l.srv == offer.srv
                                    {
                                        printk(format_args!(
                                            "rustux: dhcp: ACK \
                                             {}.{}.{}.{} mask \
                                             {}.{}.{}.{} gw \
                                             {}.{}.{}.{} lease {}s",
                                            l.ip[0], l.ip[1], l.ip[2],
                                            l.ip[3], l.mask[0],
                                            l.mask[1], l.mask[2],
                                            l.mask[3], l.router[0],
                                            l.router[1], l.router[2],
                                            l.router[3], l.secs
                                        ));
                                        // Persist the lease — the
                                        // socket layer sources its
                                        // src-ip/mask from these.
                                        OUR_IP.store(
                                            u32::from_be_bytes(l.ip),
                                            Ordering::Relaxed,
                                        );
                                        OUR_MASK.store(
                                            u32::from_be_bytes(l.mask),
                                            Ordering::Relaxed,
                                        );
                                        return true;
                                    }
                                }
                            }
                        }
                    }
                }
            }
            // SAFETY: reposting a consumed descriptor.
            rx_repost(base, ring, d);
        }
        rounds += 1;
        if rounds % 4_000_000 == 1 {
            let n = if phase == 0 {
                build_dhcp(&mut p, mac, 1, None, None, xid)
            } else {
                build_dhcp(&mut p, mac, 3, Some(offer.ip), Some(offer.srv), xid)
            };
            let flen = crate::net::build_udp4(
                &mut f,
                [0xff; 6],
                mac,
                [0, 0, 0, 0],
                [255, 255, 255, 255],
                68,
                67,
                &p[..n],
            );
            if flen != 0 {
                let _ = tx_once(base, &f[..flen.max(60)]);
            }
        }
        if rounds == 60_000_000 {
            printk(format_args!("rustux: dhcp: timed out phase {phase}"));
            return false;
        }
    }
}

/// TCP over IPv4 proof (socket-demo MACs only, like ipv8/ipv6).
/// Role :01 = active opener, :02 = passive listener on port 7.
/// Full handshake + one data segment each way + FIN teardown; every
/// segment's checksum, seq and ack are validated before acting.
#[cfg(demo_net)]
pub fn tcp_selftest(base: usize, mac: [u8; 6], con: &mut crate::Console) {
    let role = mac[5];
    if role != 0x01 && role != 0x02 {
        return;
    }
    let us_ip: [u8; 4] = [10, 0, 0, role];
    let peer_ip: [u8; 4] = [10, 0, 0, if role == 0x01 { 2 } else { 1 }];
    const SRV_PORT: u16 = 7;
    let our_port: u16 = if role == 0x01 { 49152 } else { SRV_PORT };
    const MSG: &[u8] = b"rustux over tcp";
    // Linux secure_tcp_seq shape: SipHash of the 4-tuple + a
    // timestamp under the per-boot CSPRNG key — unpredictable to
    // an off-path observer, stable across connections.
    let t = unsafe { core::arch::x86_64::_rdtsc() } as u32;
    let mut isn = klib::hash::siphash_3u32(
        u32::from_be_bytes(us_ip) ^ u32::from_be_bytes(peer_ip),
        ((our_port as u32) << 16) | SRV_PORT as u32,
        t,
        crate::rand::isn_key(),
    ) as u32;
    let mut conns = 0u32; // initiator: connections completed
    let Some((ring, bufs)) = rx_init(base) else {
        return;
    };
    let mut f = [0u8; 160];

    let mut peer_mac = [0u8; 6];
    let mut snd_nxt = isn.wrapping_add(1); // after SYN
    let mut rcv_nxt = 0u32; // peer's expected seq once known
    let mut phase = 0u8;
    let mut rounds = 0u32;
    let mut seen = 0u32;
    let mut i = 0u32;

    printk(format_args!(
        "rustux: tcp: {} up (isn {isn:#x})",
        if role == 0x01 { "initiator" } else { "listener" }
    ));
    crate::log::drain(con);
    loop {
        for d in 0..N_RX {
            // SAFETY: same contract as arp_selftest.
            let (sta, len) =
                unsafe { ((*ring.add(d)).sta, (*ring.add(d)).len) };
            if sta & RXD_STA_DD == 0 {
                continue;
            }
            if !rx_desc_ok(sta, len) {
                rx_repost(base, ring, d);
                continue;
            }
            let buf = unsafe {
                core::slice::from_raw_parts(
                    bufs.add(d * RX_BUF),
                    len as usize,
                )
            };
            let et = u16::from_be_bytes([buf[12], buf[13]]);
            if et == 0x0800 && buf.len() >= 34 {
                seen += 1;
                let frm_mac: [u8; 6] = buf[6..12].try_into().unwrap();
                let to_us = buf[..6] == mac;
                if let Some(ip) = crate::net::parse_ipv4(&buf[14..]) {
                    if ip.proto == crate::net::NH_TCP
                        && crate::net::csum6_ok(crate::net::csum4(
                            ip.src,
                            ip.dst,
                            crate::net::NH_TCP,
                            ip.payload,
                        ))
                    {
                        if let Some(t) = crate::net::parse_tcp(ip.payload)
                        {
                            if t.flags & crate::net::TCP_RST != 0 {
                                printk(format_args!(
                                    "rustux: tcp: RST seq={:#x} -> abort",
                                    t.seq
                                ));
                                crate::log::drain(con);
                                return;
                            }
                            if role == 0x02 {
                                // listener: 0 wait SYN, 1 wait ACK,
                                // 2 wait data, 3 wait FIN, 4 last ACK
                                if phase == 0
                                    && t.dport == SRV_PORT
                                    && t.flags == crate::net::TCP_SYN
                                {
                                    // bounded option walk: EOL/NOP
                                    // skips, length-guarded TLVs,
                                    // unknown kinds ignored — no
                                    // wscale shifts (CVE-2026-31495).
                                    let mut mss = 0u16;
                                    let mut o = 0usize;
                                    while o < t.options.len() {
                                        match t.options[o] {
                                            0 => break,
                                            1 => o += 1,
                                            k => {
                                                if o + 2
                                                    > t.options.len()
                                                {
                                                    break;
                                                }
                                                let l = t.options
                                                    [o + 1]
                                                    as usize;
                                                if l < 2
                                                    || o + l
                                                        > t.options
                                                            .len()
                                                {
                                                    break;
                                                }
                                                if k == 2 && l == 4 {
                                                    mss = u16
                                                        ::from_be_bytes(
                                                        [
                                                            t.options
                                                                [o + 2],
                                                            t.options
                                                                [o + 3],
                                                        ],
                                                    );
                                                }
                                                o += l;
                                            }
                                        }
                                    }
                                    peer_mac = frm_mac;
                                    rcv_nxt = t.seq.wrapping_add(1);
                                    // fresh ISN per connection
                                    let t2 = unsafe {
                                        core::arch::x86_64::_rdtsc()
                                    } as u32;
                                    isn = klib::hash::siphash_3u32(
                                        u32::from_be_bytes(us_ip)
                                            ^ u32::from_be_bytes(
                                                ip.src,
                                            ),
                                        ((t.sport as u32) << 16)
                                            | SRV_PORT as u32,
                                        t2,
                                        crate::rand::isn_key(),
                                    ) as u32;
                                    snd_nxt = isn.wrapping_add(1);
                                    let n = crate::net::build_tcp4(
                                        &mut f, peer_mac, mac, us_ip,
                                        ip.src, SRV_PORT, t.sport, isn,
                                        rcv_nxt,
                                        crate::net::TCP_SYN
                                            | crate::net::TCP_ACK,
                                        &[2, 4, 5, 180], &[],
                                    );
                                    if n != 0 {
                                        let _ = tx_once(
                                            base, &f[..n.max(60)],
                                        );
                                        phase = 1;
                                        printk(format_args!(
                                            "rustux: tcp: SYN dport7 \
                                             mss={mss} -> SYN|ACK"
                                        ));
                                        crate::log::drain(con);
                                    }
                                } else if phase == 1
                                    && to_us && ip.src == peer_ip
                                    && frm_mac == peer_mac
                                    && t.flags == crate::net::TCP_ACK
                                    && t.seq == rcv_nxt
                                    && t.ack == snd_nxt
                                {
                                    phase = 2;
                                    printk(format_args!(
                                        "rustux: tcp: established"
                                    ));
                                    crate::log::drain(con);
                                } else if phase == 2
                                    && to_us && ip.src == peer_ip
                                    && frm_mac == peer_mac
                                    && t.flags
                                        & (crate::net::TCP_PSH
                                            | crate::net::TCP_ACK)
                                        == crate::net::TCP_PSH
                                            | crate::net::TCP_ACK
                                    && t.seq == rcv_nxt
                                    && t.ack == snd_nxt
                                {
                                    let n = crate::net::build_tcp4(
                                        &mut f, peer_mac, mac, us_ip,
                                        peer_ip, SRV_PORT, t.sport,
                                        snd_nxt,
                                        rcv_nxt.wrapping_add(
                                            t.payload.len() as u32,
                                        ),
                                        crate::net::TCP_PSH
                                            | crate::net::TCP_ACK,
                                        &[], t.payload,
                                    );
                                    rcv_nxt = rcv_nxt.wrapping_add(
                                        t.payload.len() as u32,
                                    );
                                    snd_nxt = snd_nxt.wrapping_add(
                                        t.payload.len() as u32,
                                    );
                                    if n != 0 {
                                        let _ = tx_once(
                                            base, &f[..n.max(60)],
                                        );
                                        phase = 3;
                                        printk(format_args!(
                                            "rustux: tcp: {}B data \
                                             -> echoed",
                                            t.payload.len()
                                        ));
                                        crate::log::drain(con);
                                    }
                                } else if phase == 3
                                    && to_us && ip.src == peer_ip
                                    && frm_mac == peer_mac
                                    && t.flags
                                        & (crate::net::TCP_FIN
                                            | crate::net::TCP_ACK)
                                        == crate::net::TCP_FIN
                                            | crate::net::TCP_ACK
                                    && t.seq == rcv_nxt
                                {
                                    let n = crate::net::build_tcp4(
                                        &mut f, peer_mac, mac, us_ip,
                                        peer_ip, SRV_PORT, t.sport,
                                        snd_nxt, rcv_nxt.wrapping_add(1),
                                        crate::net::TCP_FIN
                                            | crate::net::TCP_ACK,
                                        &[], &[],
                                    );
                                    rcv_nxt = rcv_nxt.wrapping_add(1);
                                    snd_nxt = snd_nxt.wrapping_add(1);
                                    if n != 0 {
                                        let _ = tx_once(
                                            base, &f[..n.max(60)],
                                        );
                                        phase = 4;
                                        printk(format_args!(
                                            "rustux: tcp: FIN -> FIN|ACK"
                                        ));
                                        crate::log::drain(con);
                                    }
                                } else if phase == 4
                                    && to_us && ip.src == peer_ip
                                    && frm_mac == peer_mac
                                    && t.flags == crate::net::TCP_ACK
                                    && t.seq == rcv_nxt
                                    && t.ack == snd_nxt
                                {
                                    printk(format_args!(
                                        "rustux: tcp: closed clean \
                                         -> re-listening"
                                    ));
                                    crate::log::drain(con);
                                    // persistent server: back to
                                    // LISTEN for the next SYN
                                    phase = 0;
                                    peer_mac = [0; 6];
                                }
                            } else {
                                // initiator: 0 wait SYN|ACK,
                                // 1 wait echo, 2 wait FIN|ACK
                                if phase == 0 && to_us
                                    && ip.src == peer_ip
                                    && ip.dst == us_ip
                                    && t.sport == SRV_PORT
                                    && t.dport == our_port
                                    && t.flags
                                        & (crate::net::TCP_SYN
                                            | crate::net::TCP_ACK)
                                        == crate::net::TCP_SYN
                                            | crate::net::TCP_ACK
                                    && t.ack == snd_nxt
                                    && t.wnd != 0
                                {
                                    peer_mac = frm_mac;
                                    rcv_nxt = t.seq.wrapping_add(1);
                                    let n = crate::net::build_tcp4(
                                        &mut f, peer_mac, mac, us_ip,
                                        peer_ip, our_port, SRV_PORT,
                                        snd_nxt, rcv_nxt,
                                        crate::net::TCP_ACK, &[], &[],
                                    );
                                    if n != 0 {
                                        let _ = tx_once(
                                            base, &f[..n.max(60)],
                                        );
                                    }
                                    printk(format_args!(
                                        "rustux: tcp: SYN|ACK -> \
                                         established"
                                    ));
                                    let n = crate::net::build_tcp4(
                                        &mut f, peer_mac, mac, us_ip,
                                        peer_ip, our_port, SRV_PORT,
                                        snd_nxt, rcv_nxt,
                                        crate::net::TCP_PSH
                                            | crate::net::TCP_ACK,
                                        &[], MSG,
                                    );
                                    if n != 0 {
                                        let _ = tx_once(
                                            base, &f[..n.max(60)],
                                        );
                                        snd_nxt = snd_nxt.wrapping_add(
                                            MSG.len() as u32,
                                        );
                                        phase = 1;
                                    }
                                } else if phase == 1
                                    && to_us && ip.src == peer_ip
                                    && frm_mac == peer_mac
                                    && t.sport == SRV_PORT
                                    && t.dport == our_port
                                    && t.flags
                                        & (crate::net::TCP_PSH
                                            | crate::net::TCP_ACK)
                                        == crate::net::TCP_PSH
                                            | crate::net::TCP_ACK
                                    && t.seq == rcv_nxt
                                    && t.ack == snd_nxt
                                    && t.payload == MSG
                                {
                                    rcv_nxt = rcv_nxt.wrapping_add(
                                        t.payload.len() as u32,
                                    );
                                    let n = crate::net::build_tcp4(
                                        &mut f, peer_mac, mac, us_ip,
                                        peer_ip, our_port, SRV_PORT,
                                        snd_nxt, rcv_nxt,
                                        crate::net::TCP_FIN
                                            | crate::net::TCP_ACK,
                                        &[], &[],
                                    );
                                    if n != 0 {
                                        let _ = tx_once(
                                            base, &f[..n.max(60)],
                                        );
                                        snd_nxt =
                                            snd_nxt.wrapping_add(1);
                                        phase = 2;
                                        printk(format_args!(
                                            "rustux: tcp: echo \
                                             verified -> FIN"
                                        ));
                                        crate::log::drain(con);
                                    }
                                } else if phase == 2
                                    && to_us && ip.src == peer_ip
                                    && frm_mac == peer_mac
                                    && t.flags
                                        & (crate::net::TCP_FIN
                                            | crate::net::TCP_ACK)
                                        == crate::net::TCP_FIN
                                            | crate::net::TCP_ACK
                                    && t.seq == rcv_nxt
                                    && t.ack == snd_nxt
                                {
                                    let n = crate::net::build_tcp4(
                                        &mut f, peer_mac, mac, us_ip,
                                        peer_ip, our_port, SRV_PORT,
                                        snd_nxt,
                                        rcv_nxt.wrapping_add(1),
                                        crate::net::TCP_ACK, &[], &[],
                                    );
                                    if n != 0 {
                                        let _ = tx_once(
                                            base, &f[..n.max(60)],
                                        );
                                    }
                                    conns += 1;
                                    if conns < 2 {
                                        // persistent-server proof:
                                        // open a second connection
                                        let t2 = unsafe {
                                            core::arch::x86_64::_rdtsc()
                                        } as u32;
                                        isn = klib::hash::siphash_3u32(
                                            u32::from_be_bytes(us_ip)
                                                ^ u32::from_be_bytes(
                                                    peer_ip,
                                                ),
                                            ((our_port as u32) << 16)
                                                | SRV_PORT as u32,
                                            t2,
                                            crate::rand::isn_key(),
                                        ) as u32;
                                        snd_nxt = isn.wrapping_add(1);
                                        rcv_nxt = 0;
                                        phase = 0;
                                        printk(format_args!(
                                            "rustux: tcp: conn \
                                             {conns} closed -> \
                                             reconnect (isn {isn:#x})"
                                        ));
                                        crate::log::drain(con);
                                    } else {
                                        printk(format_args!(
                                            "rustux: tcp: conn \
                                             {conns} closed clean \
                                             (persistent server \
                                             verified)"
                                        ));
                                        crate::log::drain(con);
                                        return;
                                    }
                                }
                            }
                        }
                    }
                }
            }
            // SAFETY: reposting a consumed descriptor.
            rx_repost(base, ring, d);
        }
        i = i.wrapping_add(1);
        if role == 0x01 {
            rounds += 1;
            if rounds.is_multiple_of(64_000_000) {
                crate::log::printk(format_args!(
                    "rustux: tcp: ini hb r={rounds} ph={phase} seen={seen}"
                ));
                crate::log::drain(con);
            }
            if rounds == u32::MAX {
                printk(format_args!("rustux: tcp: no peer (down?)"));
                crate::log::drain(con);
                return;
            }
            // retransmit the outstanding segment for this phase
            if rounds.is_multiple_of(4_000_000)
                || (phase == 0 && rounds == 1)
            {
                let n = match phase {
                    0 => crate::net::build_tcp4(
                        &mut f, [0xff; 6], mac, us_ip, peer_ip,
                        our_port, SRV_PORT, isn, 0, crate::net::TCP_SYN,
                        &[2, 4, 5, 180], &[],
                    ),
                    1 => crate::net::build_tcp4(
                        &mut f, peer_mac, mac, us_ip, peer_ip,
                        our_port, SRV_PORT,
                        snd_nxt.wrapping_sub(MSG.len() as u32), rcv_nxt,
                        crate::net::TCP_PSH | crate::net::TCP_ACK,
                        &[], MSG,
                    ),
                    2 => crate::net::build_tcp4(
                        &mut f, peer_mac, mac, us_ip, peer_ip,
                        our_port, SRV_PORT, snd_nxt.wrapping_sub(1),
                        rcv_nxt,
                        crate::net::TCP_FIN | crate::net::TCP_ACK,
                        &[], &[],
                    ),
                    _ => 0,
                };
                if n != 0 {
                    let _ = tx_once(base, &f[..n.max(60)]);
                }
            }
        } else {
            if i.is_multiple_of(64_000_000) {
                crate::log::printk(format_args!(
                    "rustux: tcp: lis hb iters={i} ph={phase} \
                     frames={seen}"
                ));
                crate::log::drain(con);
            }
            // retransmit our outstanding reply while awaiting progress
            if i.is_multiple_of(4_000_000) && peer_mac != [0; 6] {
                let n = match phase {
                    1 => crate::net::build_tcp4(
                        &mut f, peer_mac, mac, us_ip, peer_ip,
                        SRV_PORT, 49152, isn, rcv_nxt,
                        crate::net::TCP_SYN | crate::net::TCP_ACK,
                        &[2, 4, 5, 180], &[],
                    ),
                    3 => crate::net::build_tcp4(
                        &mut f, peer_mac, mac, us_ip, peer_ip,
                        SRV_PORT, 49152,
                        snd_nxt.wrapping_sub(MSG.len() as u32), rcv_nxt,
                        crate::net::TCP_PSH | crate::net::TCP_ACK,
                        &[], MSG,
                    ),
                    4 => crate::net::build_tcp4(
                        &mut f, peer_mac, mac, us_ip, peer_ip,
                        SRV_PORT, 49152, snd_nxt.wrapping_sub(1), rcv_nxt,
                        crate::net::TCP_FIN | crate::net::TCP_ACK,
                        &[], &[],
                    ),
                    _ => 0,
                };
                if n != 0 {
                    let _ = tx_once(base, &f[..n.max(60)]);
                }
            }
        }
    }
}

/// TCP over IPv6 proof (socket-demo MACs only, like tcp_selftest).
/// Role :01 = active opener, :02 = passive listener on port 7.
/// Link-local addresses (EUI-64 from the demo MACs); NDP first
/// (NS to the solicited-node multicast, NA learns the peer MAC),
/// then the full handshake + one data segment each way + FIN
/// teardown; every segment's checksum, seq and ack are validated
/// before acting. Same phase machine as tcp_selftest, over
/// net::build_tcp6 / parse_ipv6.
#[cfg(demo_net)]
pub fn tcp6_selftest(base: usize, mac: [u8; 6], con: &mut crate::Console) {
    let role = mac[5];
    if role != 0x01 && role != 0x02 {
        return;
    }
    let us = crate::net::ll_addr(mac);
    let peer = crate::net::ll_addr([
        mac[0],
        mac[1],
        mac[2],
        mac[3],
        mac[4],
        if role == 0x01 { 0x02 } else { 0x01 },
    ]);
    const SRV_PORT: u16 = 7;
    let our_port: u16 = if role == 0x01 { 49152 } else { SRV_PORT };
    const MSG: &[u8] = b"rustux over tcp6";
    // ISN via the shared user::tcp_isn6 helper (SipHash of the
    // folded 4-tuple + rdtsc under the per-boot key — the v6 shape
    // of tcp_selftest's construction; also the seam rung 01's
    // tcp6_rx_conn will use for child ISNs).
    let mut isn = crate::user::tcp_isn6(us, peer, our_port, SRV_PORT);
    let mut conns = 0u32; // initiator: connections completed
    let Some((ring, bufs)) = rx_init(base) else {
        return;
    };
    let mut f = [0u8; 160];

    let mut peer_mac = [0u8; 6];
    let mut snd_nxt = isn.wrapping_add(1); // after SYN
    let mut rcv_nxt = 0u32; // peer's expected seq once known
    let mut phase = 0u8; // listener: NDP wait is phase 0's prefix
    let mut ndp_done = role == 0x02; // listener answers NS; initiator resolves
    let mut rounds = 0u32;
    let mut seen = 0u32;
    let mut i = 0u32;

    printk(format_args!(
        "rustux: tcp6: {} up (isn {isn:#x})",
        if role == 0x01 {
            "initiator"
        } else {
            "listener"
        }
    ));
    crate::log::drain(con);
    loop {
        for d in 0..N_RX {
            // SAFETY: same contract as arp_selftest.
            let (sta, len) = unsafe { ((*ring.add(d)).sta, (*ring.add(d)).len) };
            if sta & RXD_STA_DD == 0 {
                continue;
            }
            if sta & RXD_STA_EOP == 0 || len < 14 || len as usize > RX_BUF {
                unsafe {
                    (*ring.add(d)).sta = 0;
                    wr(base, RDT, d as u32);
                }
                continue;
            }
            let buf = unsafe { core::slice::from_raw_parts(bufs.add(d * RX_BUF), len as usize) };
            let et = u16::from_be_bytes([buf[12], buf[13]]);
            if et == crate::net::ET_IPV6 && buf.len() >= 54 {
                seen += 1;
                let frm_mac: [u8; 6] = buf[6..12].try_into().unwrap();
                let to_us = buf[..6] == mac;
                if let Some(ip) = crate::net::parse_ipv6(&buf[14..]) {
                    if ip.next == crate::net::NH_ICMPV6
                        && crate::net::csum6_ok(crate::net::csum6(
                            &ip.src,
                            &ip.dst,
                            ip.payload.len() as u32,
                            ip.next,
                            ip.payload,
                        ))
                    {
                        if let Some(m) = crate::net::parse_icmp6(ip.payload) {
                            if role == 0x02
                                && m.ty == 135
                                && ip.hop == 255
                                && m.rest.len() >= 20
                                && m.rest[4..20] == us
                                && ip.src != [0u8; 16]
                            {
                                let n = crate::net::build_na(&mut f, frm_mac, mac, &us, &ip.src);
                                if n != 0 {
                                    let _ = tx_once(base, &f[..n.max(60)]);
                                }
                            } else if role == 0x01
                                && !ndp_done
                                && m.ty == 136
                                && ip.hop == 255
                                && ip.src == peer
                                && ip.dst == us
                                && m.rest.len() >= 20
                                && m.rest[4..20] == peer
                            {
                                peer_mac = frm_mac;
                                ndp_done = true;
                                printk(format_args!("rustux: tcp6: NA received, peer resolved"));
                                crate::log::drain(con);
                            }
                        }
                        // SAFETY: reposting a consumed descriptor.
                        unsafe {
                            (*ring.add(d)).sta = 0;
                            wr(base, RDT, d as u32);
                        }
                        continue;
                    }
                    if ip.next == crate::net::NH_TCP
                        && crate::net::csum6_ok(crate::net::csum6(
                            &ip.src,
                            &ip.dst,
                            ip.payload.len() as u32,
                            crate::net::NH_TCP,
                            ip.payload,
                        ))
                    {
                        if let Some(t) = crate::net::parse_tcp(ip.payload) {
                            if t.flags & crate::net::TCP_RST != 0 {
                                printk(format_args!("rustux: tcp6: RST seq={:#x} -> abort", t.seq));
                                crate::log::drain(con);
                                return;
                            }
                            if role == 0x02 {
                                // listener: 0 wait SYN, 1 wait ACK,
                                // 2 wait data, 3 wait FIN, 4 last ACK
                                if phase == 0
                                    && ip.dst == us
                                    && t.dport == SRV_PORT
                                    && t.flags == crate::net::TCP_SYN
                                {
                                    // Bounded option walk, same as
                                    // tcp_selftest (CVE-2026-31495).
                                    let mut mss = 0u16;
                                    let mut o = 0usize;
                                    while o < t.options.len() {
                                        match t.options[o] {
                                            0 => break,
                                            1 => o += 1,
                                            k => {
                                                if o + 2 > t.options.len() {
                                                    break;
                                                }
                                                let l = t.options[o + 1] as usize;
                                                if l < 2 || o + l > t.options.len() {
                                                    break;
                                                }
                                                if k == 2 && l == 4 {
                                                    mss = u16::from_be_bytes([
                                                        t.options[o + 2],
                                                        t.options[o + 3],
                                                    ]);
                                                }
                                                o += l;
                                            }
                                        }
                                    }
                                    peer_mac = frm_mac;
                                    rcv_nxt = t.seq.wrapping_add(1);
                                    // fresh ISN per connection
                                    isn = crate::user::tcp_isn6(us, ip.src, t.sport, SRV_PORT);
                                    snd_nxt = isn.wrapping_add(1);
                                    let n = crate::net::build_tcp6(
                                        &mut f,
                                        peer_mac,
                                        mac,
                                        &us,
                                        &ip.src,
                                        SRV_PORT,
                                        t.sport,
                                        isn,
                                        rcv_nxt,
                                        crate::net::TCP_SYN | crate::net::TCP_ACK,
                                        &[2, 4, 5, 180],
                                        &[],
                                    );
                                    if n != 0 {
                                        let _ = tx_once(base, &f[..n.max(60)]);
                                        phase = 1;
                                        printk(format_args!(
                                            "rustux: tcp6: SYN dport7 \
                                             mss={mss} -> SYN|ACK"
                                        ));
                                        crate::log::drain(con);
                                    }
                                } else if phase == 1
                                    && to_us
                                    && ip.src == peer
                                    && frm_mac == peer_mac
                                    && t.flags == crate::net::TCP_ACK
                                    && t.seq == rcv_nxt
                                    && t.ack == snd_nxt
                                {
                                    phase = 2;
                                    printk(format_args!("rustux: tcp6: established"));
                                    crate::log::drain(con);
                                } else if phase == 2
                                    && to_us
                                    && ip.src == peer
                                    && frm_mac == peer_mac
                                    && t.flags & (crate::net::TCP_PSH | crate::net::TCP_ACK)
                                        == crate::net::TCP_PSH | crate::net::TCP_ACK
                                    && t.seq == rcv_nxt
                                    && t.ack == snd_nxt
                                {
                                    let n = crate::net::build_tcp6(
                                        &mut f,
                                        peer_mac,
                                        mac,
                                        &us,
                                        &peer,
                                        SRV_PORT,
                                        t.sport,
                                        snd_nxt,
                                        rcv_nxt.wrapping_add(t.payload.len() as u32),
                                        crate::net::TCP_PSH | crate::net::TCP_ACK,
                                        &[],
                                        t.payload,
                                    );
                                    rcv_nxt = rcv_nxt.wrapping_add(t.payload.len() as u32);
                                    snd_nxt = snd_nxt.wrapping_add(t.payload.len() as u32);
                                    if n != 0 {
                                        let _ = tx_once(base, &f[..n.max(60)]);
                                        phase = 3;
                                        printk(format_args!(
                                            "rustux: tcp6: {}B data -> echoed",
                                            t.payload.len()
                                        ));
                                        crate::log::drain(con);
                                    }
                                } else if phase == 3
                                    && to_us
                                    && ip.src == peer
                                    && frm_mac == peer_mac
                                    && t.flags & (crate::net::TCP_FIN | crate::net::TCP_ACK)
                                        == crate::net::TCP_FIN | crate::net::TCP_ACK
                                    && t.seq == rcv_nxt
                                {
                                    let n = crate::net::build_tcp6(
                                        &mut f,
                                        peer_mac,
                                        mac,
                                        &us,
                                        &peer,
                                        SRV_PORT,
                                        t.sport,
                                        snd_nxt,
                                        rcv_nxt.wrapping_add(1),
                                        crate::net::TCP_FIN | crate::net::TCP_ACK,
                                        &[],
                                        &[],
                                    );
                                    rcv_nxt = rcv_nxt.wrapping_add(1);
                                    snd_nxt = snd_nxt.wrapping_add(1);
                                    if n != 0 {
                                        let _ = tx_once(base, &f[..n.max(60)]);
                                        phase = 4;
                                        printk(format_args!("rustux: tcp6: FIN -> FIN|ACK"));
                                        crate::log::drain(con);
                                    }
                                } else if phase == 4
                                    && to_us
                                    && ip.src == peer
                                    && frm_mac == peer_mac
                                    && t.flags == crate::net::TCP_ACK
                                    && t.seq == rcv_nxt
                                    && t.ack == snd_nxt
                                {
                                    printk(format_args!(
                                        "rustux: tcp6: closed clean -> re-listening"
                                    ));
                                    crate::log::drain(con);
                                    phase = 0;
                                    peer_mac = [0; 6];
                                }
                            } else {
                                // initiator: 0 wait SYN|ACK,
                                // 1 wait echo, 2 wait FIN|ACK
                                if phase == 0
                                    && ndp_done
                                    && to_us
                                    && ip.src == peer
                                    && ip.dst == us
                                    && t.sport == SRV_PORT
                                    && t.dport == our_port
                                    && t.flags & (crate::net::TCP_SYN | crate::net::TCP_ACK)
                                        == crate::net::TCP_SYN | crate::net::TCP_ACK
                                    && t.ack == snd_nxt
                                    && t.wnd != 0
                                {
                                    peer_mac = frm_mac;
                                    rcv_nxt = t.seq.wrapping_add(1);
                                    let n = crate::net::build_tcp6(
                                        &mut f,
                                        peer_mac,
                                        mac,
                                        &us,
                                        &peer,
                                        our_port,
                                        SRV_PORT,
                                        snd_nxt,
                                        rcv_nxt,
                                        crate::net::TCP_ACK,
                                        &[],
                                        &[],
                                    );
                                    if n != 0 {
                                        let _ = tx_once(base, &f[..n.max(60)]);
                                    }
                                    printk(format_args!("rustux: tcp6: SYN|ACK -> established"));
                                    let n = crate::net::build_tcp6(
                                        &mut f,
                                        peer_mac,
                                        mac,
                                        &us,
                                        &peer,
                                        our_port,
                                        SRV_PORT,
                                        snd_nxt,
                                        rcv_nxt,
                                        crate::net::TCP_PSH | crate::net::TCP_ACK,
                                        &[],
                                        MSG,
                                    );
                                    if n != 0 {
                                        let _ = tx_once(base, &f[..n.max(60)]);
                                        snd_nxt = snd_nxt.wrapping_add(MSG.len() as u32);
                                        phase = 1;
                                    }
                                } else if phase == 1
                                    && to_us
                                    && ip.src == peer
                                    && frm_mac == peer_mac
                                    && t.sport == SRV_PORT
                                    && t.dport == our_port
                                    && t.flags & (crate::net::TCP_PSH | crate::net::TCP_ACK)
                                        == crate::net::TCP_PSH | crate::net::TCP_ACK
                                    && t.seq == rcv_nxt
                                    && t.ack == snd_nxt
                                    && t.payload == MSG
                                {
                                    rcv_nxt = rcv_nxt.wrapping_add(t.payload.len() as u32);
                                    let n = crate::net::build_tcp6(
                                        &mut f,
                                        peer_mac,
                                        mac,
                                        &us,
                                        &peer,
                                        our_port,
                                        SRV_PORT,
                                        snd_nxt,
                                        rcv_nxt,
                                        crate::net::TCP_FIN | crate::net::TCP_ACK,
                                        &[],
                                        &[],
                                    );
                                    if n != 0 {
                                        let _ = tx_once(base, &f[..n.max(60)]);
                                        snd_nxt = snd_nxt.wrapping_add(1);
                                        phase = 2;
                                        printk(format_args!("rustux: tcp6: echo verified -> FIN"));
                                        crate::log::drain(con);
                                    }
                                } else if phase == 2
                                    && to_us
                                    && ip.src == peer
                                    && frm_mac == peer_mac
                                    && t.flags & (crate::net::TCP_FIN | crate::net::TCP_ACK)
                                        == crate::net::TCP_FIN | crate::net::TCP_ACK
                                    && t.seq == rcv_nxt
                                    && t.ack == snd_nxt
                                {
                                    let n = crate::net::build_tcp6(
                                        &mut f,
                                        peer_mac,
                                        mac,
                                        &us,
                                        &peer,
                                        our_port,
                                        SRV_PORT,
                                        snd_nxt,
                                        rcv_nxt.wrapping_add(1),
                                        crate::net::TCP_ACK,
                                        &[],
                                        &[],
                                    );
                                    if n != 0 {
                                        let _ = tx_once(base, &f[..n.max(60)]);
                                    }
                                    conns += 1;
                                    if conns < 2 {
                                        // persistent-server proof:
                                        // open a second connection
                                        isn = crate::user::tcp_isn6(us, peer, our_port, SRV_PORT);
                                        snd_nxt = isn.wrapping_add(1);
                                        rcv_nxt = 0;
                                        phase = 0;
                                        printk(format_args!(
                                            "rustux: tcp6: conn {conns} closed -> reconnect (isn {isn:#x})"
                                        ));
                                        crate::log::drain(con);
                                    } else {
                                        printk(format_args!(
                                            "rustux: tcp6: conn {conns} closed clean (persistent server verified)"
                                        ));
                                        crate::log::drain(con);
                                        return;
                                    }
                                }
                            }
                        }
                    }
                }
            }
            // SAFETY: reposting a consumed descriptor.
            unsafe {
                (*ring.add(d)).sta = 0;
                wr(base, RDT, d as u32);
            }
        }
        i = i.wrapping_add(1);
        if role == 0x01 {
            rounds += 1;
            if rounds.is_multiple_of(64_000_000) {
                crate::log::printk(format_args!(
                    "rustux: tcp6: ini hb r={rounds} ph={phase} seen={seen}"
                ));
                crate::log::drain(con);
            }
            if rounds == u32::MAX {
                printk(format_args!("rustux: tcp6: no peer (down?)"));
                crate::log::drain(con);
                return;
            }
            // NDP resolve, then retransmit the outstanding segment
            // for this phase.
            if rounds.is_multiple_of(4_000_000) || (phase == 0 && rounds == 1) {
                let n = if !ndp_done {
                    crate::net::build_ns(&mut f, mac, &us, &peer)
                } else {
                    match phase {
                        0 => crate::net::build_tcp6(
                            &mut f,
                            peer_mac,
                            mac,
                            &us,
                            &peer,
                            our_port,
                            SRV_PORT,
                            isn,
                            0,
                            crate::net::TCP_SYN,
                            &[2, 4, 5, 180],
                            &[],
                        ),
                        1 => crate::net::build_tcp6(
                            &mut f,
                            peer_mac,
                            mac,
                            &us,
                            &peer,
                            our_port,
                            SRV_PORT,
                            snd_nxt.wrapping_sub(MSG.len() as u32),
                            rcv_nxt,
                            crate::net::TCP_PSH | crate::net::TCP_ACK,
                            &[],
                            MSG,
                        ),
                        2 => crate::net::build_tcp6(
                            &mut f,
                            peer_mac,
                            mac,
                            &us,
                            &peer,
                            our_port,
                            SRV_PORT,
                            snd_nxt.wrapping_sub(1),
                            rcv_nxt,
                            crate::net::TCP_FIN | crate::net::TCP_ACK,
                            &[],
                            &[],
                        ),
                        _ => 0,
                    }
                };
                if n != 0 {
                    let _ = tx_once(base, &f[..n.max(60)]);
                }
            }
        } else {
            if i.is_multiple_of(64_000_000) {
                crate::log::printk(format_args!(
                    "rustux: tcp6: lis hb iters={i} ph={phase} frames={seen}"
                ));
                crate::log::drain(con);
            }
            // retransmit our outstanding reply while awaiting progress
            if i.is_multiple_of(4_000_000) && peer_mac != [0; 6] {
                let n = match phase {
                    1 => crate::net::build_tcp6(
                        &mut f,
                        peer_mac,
                        mac,
                        &us,
                        &peer,
                        SRV_PORT,
                        49152,
                        isn,
                        rcv_nxt,
                        crate::net::TCP_SYN | crate::net::TCP_ACK,
                        &[2, 4, 5, 180],
                        &[],
                    ),
                    3 => crate::net::build_tcp6(
                        &mut f,
                        peer_mac,
                        mac,
                        &us,
                        &peer,
                        SRV_PORT,
                        49152,
                        snd_nxt.wrapping_sub(MSG.len() as u32),
                        rcv_nxt,
                        crate::net::TCP_PSH | crate::net::TCP_ACK,
                        &[],
                        MSG,
                    ),
                    4 => crate::net::build_tcp6(
                        &mut f,
                        peer_mac,
                        mac,
                        &us,
                        &peer,
                        SRV_PORT,
                        49152,
                        snd_nxt.wrapping_sub(1),
                        rcv_nxt,
                        crate::net::TCP_FIN | crate::net::TCP_ACK,
                        &[],
                        &[],
                    ),
                    _ => 0,
                };
                if n != 0 {
                    let _ = tx_once(base, &f[..n.max(60)]);
                }
            }
        }
    }
}

// ---- live RX path: the socket layer's packet source ----------------

/// Bring up the persistent RX ring the socket layer drains. Must run
/// after the selftests — every rx_init reprograms RDBAL, so the last
/// one wins the device. Returns false when the ring can't allocate.
pub fn net_live(base: usize, mac: [u8; 6]) -> bool {
    let Some((ring, bufs)) = rx_init(base) else {
        return false;
    };
    OUR_MAC.store(
        u64::from_be_bytes([0, 0, mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]]),
        Ordering::Relaxed,
    );
    LIVE_BASE.store(base, Ordering::Relaxed);
    LIVE_RING.store(ring as usize, Ordering::Relaxed);
    LIVE_BUFS.store(bufs as usize, Ordering::Relaxed);
    true
}

/// The leased address — [0;4] until DHCP ACKs.
pub fn our_ip() -> [u8; 4] {
    OUR_IP.load(Ordering::Relaxed).to_be_bytes()
}

/// The leased netmask.
pub fn our_mask() -> [u8; 4] {
    OUR_MASK.load(Ordering::Relaxed).to_be_bytes()
}

/// Live socket path up: a NIC present (e1000 ring or virtio-net) and
/// an address seeded/leased.
pub fn net_up() -> bool {
    (LIVE_BASE.load(Ordering::Relaxed) != 0 || crate::virtio::net_up())
        && OUR_IP.load(Ordering::Relaxed) != 0
}

/// This NIC's link address — the packet-capture layer classifies
/// incoming frames against it (PACKET_HOST vs OTHERHOST).
pub fn our_mac() -> [u8; 6] {
    let m = OUR_MAC.load(Ordering::Relaxed).to_be_bytes();
    let mut out = [0u8; 6];
    out.copy_from_slice(&m[2..8]);
    out
}

/// Seed the socket-layer identity for a virtio-only boot — no e1000
/// ran DHCP, so the static slirp lease every user-net instance hands
/// out is programmed directly. No-op once any identity exists.
pub fn seed_virtio_identity(mac: [u8; 6]) {
    if OUR_IP.load(Ordering::Relaxed) != 0 || LIVE_BASE.load(Ordering::Relaxed) != 0 {
        return;
    }
    let mut m = [0u8; 8];
    m[2..8].copy_from_slice(&mac);
    OUR_MAC.store(u64::from_be_bytes(m), Ordering::Relaxed);
    OUR_IP.store(u32::from_be_bytes([10, 0, 2, 15]), Ordering::Relaxed);
    OUR_MASK.store(u32::from_be_bytes([255, 255, 255, 0]), Ordering::Relaxed);
    GW_IP.store(u32::from_be_bytes([10, 0, 2, 2]), Ordering::Relaxed);
}

/// The cached gateway MAC (None until the boot ARP reply).
pub fn gw_mac() -> Option<[u8; 6]> {
    let m = GW_MAC.load(Ordering::Relaxed);
    if m == 0 {
        None
    } else {
        Some(m.to_be_bytes()[2..8].try_into().unwrap())
    }
}

/// The cached gateway IPv4 ([0; 4] until DHCP seeds it) — the
/// /proc/net/arp row's address half; gw_mac() is the other half.
pub fn gw_ip() -> [u8; 4] {
    GW_IP.load(Ordering::Relaxed).to_be_bytes()
}

/// Is `dst` addressed to us: our address, limited broadcast, or the
/// subnet's directed broadcast.
fn for_us(dst: [u8; 4], our: [u8; 4], mask: [u8; 4]) -> bool {
    if dst == our || dst == [0xff; 4] {
        return true;
    }
    let mut host = true;
    let mut net = true;
    for i in 0..4 {
        if dst[i] | mask[i] != 0xff {
            host = false;
        }
        if dst[i] & mask[i] != our[i] & mask[i] {
            net = false;
        }
    }
    host && net
}

/// Handle one received descriptor on the live ring: ARP requests for
/// our address get a reply, ARP replies surface to the caller (for
/// arp_resolve), IPv4/UDP datagrams for us feed the socket demux.
/// The descriptor is always reposted. Returns the responder's
/// (ip, mac) when an ARP reply arrived.
fn drain_desc(d: usize) -> Option<([u8; 4], [u8; 6])> {
    let base = LIVE_BASE.load(Ordering::Relaxed);
    if base == 0 {
        return None;
    }
    let ring = LIVE_RING.load(Ordering::Relaxed) as *const RxDesc;
    let bufs = LIVE_BUFS.load(Ordering::Relaxed) as *const u8;
    // SAFETY: same contract as the selftest drains — the NIC writes
    // sta/len, the frame lands in the posted buffer.
    let (sta, len) = unsafe { ((*ring.add(d)).sta, (*ring.add(d)).len) };
    if sta & RXD_STA_DD == 0 {
        return None;
    }
    RX_FRAMES.fetch_add(1, Ordering::Relaxed);
    DEV_STATS[2][0].fetch_add(1, Ordering::Relaxed);
    DEV_STATS[2][1].fetch_add(len as u64, Ordering::Relaxed);
    let mut out = None;
    if rx_desc_ok(sta, len) {
        let p = unsafe { bufs.add(d * RX_BUF) };
        crate::user::pkt_tap(
            unsafe { core::slice::from_raw_parts(p, len as usize) },
            2,
            false,
        );
        let et = unsafe { u16::from_be_bytes([*p.add(12), *p.add(13)]) };
        if et == 0x0806 && len >= 42 {
            // SAFETY: bounds checked — the ARP body spans eth+14..42.
            let (op, sha, spa, tpa) = unsafe {
                (
                    u16::from_be_bytes([*p.add(20), *p.add(21)]),
                    core::slice::from_raw_parts(p.add(22), 6),
                    core::slice::from_raw_parts(p.add(28), 4),
                    core::slice::from_raw_parts(p.add(38), 4),
                )
            };
            let our = our_ip();
            let mac64 = OUR_MAC.load(Ordering::Relaxed);
            let mac = mac64.to_be_bytes();
            if op == 1 && tpa == our && our != [0; 4] {
                // Who-has us? Answer: swap sender/target, oper=2.
                let mut f = [0u8; 60];
                f[..6].copy_from_slice(sha);
                f[6..12].copy_from_slice(&mac[2..8]);
                f[12] = 0x08;
                f[13] = 0x06;
                f[14..22].copy_from_slice(&[0, 1, 8, 0, 6, 4, 0, 2]);
                f[22..28].copy_from_slice(&mac[2..8]);
                f[28..32].copy_from_slice(&our);
                f[32..38].copy_from_slice(sha);
                f[38..42].copy_from_slice(spa);
                let _ = tx_once(base, &f);
            } else if op == 2 {
                let mut m = [0u8; 6];
                m.copy_from_slice(sha);
                let mut ip = [0u8; 4];
                ip.copy_from_slice(spa);
                out = Some((ip, m));
            }
        } else if et == 0x0800 {
            let src_mac = unsafe {
                core::slice::from_raw_parts(p.add(6), 6)
            };
            let mut m = [0u8; 6];
            m.copy_from_slice(src_mac);
            let buf = unsafe {
                core::slice::from_raw_parts(p.add(14), len as usize - 14)
            };
            ip_demux(buf, m, 0);
        } else if et == crate::net::ET_IPV6 {
            let src_mac = unsafe {
                core::slice::from_raw_parts(p.add(6), 6)
            };
            let mut m = [0u8; 6];
            m.copy_from_slice(src_mac);
            let buf = unsafe {
                core::slice::from_raw_parts(p.add(14), len as usize - 14)
            };
            ip6_demux(buf, m, 0);
        }
    }
    // Repost: the consumed slot becomes the new one-descriptor gap.
    // SAFETY: reposting a consumed descriptor.
    rx_repost(base, ring as *mut RxDesc, d);
    out
}

/// NIC egress switch: e1000's live ring when programmed, the virtio
/// NIC otherwise. When egressing via virtio the frame's source MAC —
/// and the ARP body's sender hardware address — must be the virtio
/// NIC's, or slirp's replies go to a MAC the device filters out.
pub fn tx_eth(f: &mut [u8]) -> bool {
    // IpExt OutOctets before the tun shortcut: a tun-queued frame
    // is still a transmitted IP packet.
    count_ip_tx(f);
    // A configured /dev/net/tun iface owns the 10.200.i.0/24
    // subnets — IPv4 frames bound there queue to the tun fd
    // instead of the wire.
    if crate::user::tun_route(f) {
        return true;
    }
    let base = LIVE_BASE.load(Ordering::Relaxed);
    if base != 0 {
        crate::user::pkt_tap(f, 2, true);
        return tx_once(base, f);
    }
    if !crate::virtio::net_up() {
        return false;
    }
    if let Some(mac) = crate::virtio::net_mac() {
        f[6..12].copy_from_slice(&mac);
        if f.len() >= 28 && f[12] == 0x08 && f[13] == 0x06 {
            f[22..28].copy_from_slice(&mac);
        }
    }
    crate::user::pkt_tap(f, 2, true);
    crate::virtio::net_tx(f)
}

/// Whether any socket-capable NIC is present.
fn nic_live() -> bool {
    LIVE_BASE.load(Ordering::Relaxed) != 0 || crate::virtio::net_up()
}

/// Drain one virtio-RX frame: ARP requests for us get answered (the
/// reply egresses on the same NIC via tx_eth), ARP replies report
/// (spa,sha) for arp_resolve's spin, IPv4 feeds the shared demux.
fn virtio_rx_one() -> Option<([u8; 4], [u8; 6])> {
    let fr = unsafe { &mut *core::ptr::addr_of_mut!(VDRAIN_F) };
    let n = crate::virtio::net_rx(fr)?;
    DEV_STATS[2][0].fetch_add(1, Ordering::Relaxed);
    DEV_STATS[2][1].fetch_add(n as u64, Ordering::Relaxed);
    if n < 14 {
        return None;
    }
    crate::user::pkt_tap(&fr[..n], 2, false);
    let et = u16::from_be_bytes([fr[12], fr[13]]);
    if et == 0x0806 && n >= 42 {
        let op = u16::from_be_bytes([fr[20], fr[21]]);
        let mut sha = [0u8; 6];
        sha.copy_from_slice(&fr[22..28]);
        let mut spa = [0u8; 4];
        spa.copy_from_slice(&fr[28..32]);
        let our = our_ip();
        if op == 1 && fr[38..42] == our && our != [0; 4] {
            // Who-has us? Answer out the NIC the request arrived on —
            // in a dual-NIC boot tx_eth would pick e1000 and the
            // requester on this segment would never see it.
            if let Some(nmac) = crate::virtio::net_mac() {
                let mut f = [0u8; 60];
                f[..6].copy_from_slice(&sha);
                f[6..12].copy_from_slice(&nmac);
                f[12] = 0x08;
                f[13] = 0x06;
                f[14..22].copy_from_slice(&[0, 1, 8, 0, 6, 4, 0, 2]);
                f[22..28].copy_from_slice(&nmac);
                f[28..32].copy_from_slice(&our);
                f[32..38].copy_from_slice(&sha);
                f[38..42].copy_from_slice(&spa);
                let _ = crate::virtio::net_tx(&f);
            }
        } else if op == 2 {
            return Some((spa, sha));
        }
    } else if et == 0x0800 {
        let mut m = [0u8; 6];
        m.copy_from_slice(&fr[6..12]);
        ip_demux(&fr[14..n], m, 0);
    } else if et == crate::net::ET_IPV6 {
        let mut m = [0u8; 6];
        m.copy_from_slice(&fr[6..12]);
        ip6_demux(&fr[14..n], m, 0);
    }
    None
}

/// Drain every posted descriptor once — called from the timer tick
/// and before a socket recv blocks, so a datagram already in the
/// ring never waits for the next tick.
pub fn rx_drain() {
    if LIVE_BASE.load(Ordering::Relaxed) != 0 {
        for d in 0..N_RX {
            drain_desc(d);
        }
    }
    if crate::virtio::net_up() {
        // virtio_rx_one consumes a frame whenever one is posted and
        // reports Some only for ARP replies — drain until the used
        // ring is empty regardless of what each frame was.
        while crate::virtio::net_rx_pending() {
            virtio_rx_one();
        }
    }
    lo_drain();
}

/// Parse one received ICMP message and count it for the snmp Icmp
/// MIB — InMsgs plus the echo request/reply split; a parse failure
/// (short or bad checksum) counts as an input error instead. Used
/// by the live demux and the ping selftest; the IPv8 demo parses
/// ICMP without counting (not the IPv4 MIB).
fn icmp_counted(buf: &[u8]) -> Option<crate::net::Icmp<'_>> {
    match crate::net::parse_icmp(buf) {
        Some(m) => {
            crate::user::ICMP_IN_MSGS.fetch_add(1, Ordering::Relaxed);
            match m.ty {
                8 => {
                    crate::user::ICMP_IN_ECHOS.fetch_add(1, Ordering::Relaxed);
                }
                0 => {
                    crate::user::ICMP_IN_ECHOREPS.fetch_add(1, Ordering::Relaxed);
                }
                _ => {}
            }
            Some(m)
        }
        None => {
            crate::user::ICMP_IN_ERRORS.fetch_add(1, Ordering::Relaxed);
            None
        }
    }
}

/// IPv4 demux shared by the live ring and the loopback injector:
/// `pkt` is the IP packet (eth already stripped), `src_mac` the
/// sender's link address — replies and accepted children keep it
/// as their peer MAC.
/// `lons` is the netns the frame belongs to — 0 for wire ingress,
/// the sender's tag for loopback. Demux matches sockets in it only.
pub fn ip_demux(pkt: &[u8], src_mac: [u8; 6], lons: u8) {
    let Some(ip) = crate::net::parse_ipv4(pkt) else { return };
    // IpExt InOctets: the IPv4 total length of every valid datagram
    // received, loopback included (lo_drain feeds this demux too).
    crate::user::IP_IN_OCTETS.fetch_add(
        u16::from_be_bytes([pkt[2], pkt[3]]) as u64,
        Ordering::Relaxed,
    );
    let our = our_ip();
    if ip.proto == crate::net::NH_UDP
        && (for_us(ip.dst, our, our_mask()) || ip.dst[0] == 127)
    {
        if let Some(u) = crate::net::parse_udp(ip.payload) {
            UDP_DEMUX.fetch_add(1, Ordering::Relaxed);
            if u.cksum_field == 0
                || crate::net::csum6_ok(crate::net::csum4(
                    ip.src,
                    ip.dst,
                    crate::net::NH_UDP,
                    &ip.payload[..8 + u.payload.len()],
                ))
            {
                crate::user::udp_rx(ip.src, u.sport, u.dport, u.payload, lons);
            } else {
                UDP_CSUM_BAD.fetch_add(1, Ordering::Relaxed);
            }
        }
    } else if ip.proto == crate::net::NH_ICMP && ip.dst == our {
        // ICMP destination-unreachable (RFC 792): the error quotes
        // the original IPv4 header + 8 payload bytes. A connected
        // UDP socket that sent the quoted datagram gets the errno
        // latched (Linux udp_err) — without this, a dead slirp DNS
        // looks exactly like a broken RX path: the query times out
        // in poll and nothing ever says why (run-616: slirp answers
        // every DNS query with ICMP net-unreachable because the cell
        // sandbox refuses its unconnected-UDP forward with EPERM).
        // NOTE: the quoted header's total_len is NOT validated —
        // only 28 bytes are quoted, so parse_ipv4's total<=len
        // check would reject every real error. Fixed offsets only.
        if let Some(m) = crate::net::parse_icmp(ip.payload) {
            if m.ty == 3 && m.rest.len() >= 28 {
                let emb = m.rest;
                let ihl = (emb[0] & 0x0f) as usize * 4;
                if emb[0] >> 4 == 4
                    && ihl >= 20
                    && emb.len() >= ihl + 8
                    && emb[9] == crate::net::NH_UDP
                {
                    let mut esrc = [0u8; 4];
                    esrc.copy_from_slice(&emb[12..16]);
                    let mut edst = [0u8; 4];
                    edst.copy_from_slice(&emb[16..20]);
                    let esport =
                        u16::from_be_bytes([emb[ihl], emb[ihl + 1]]);
                    let edport =
                        u16::from_be_bytes([emb[ihl + 2], emb[ihl + 3]]);
                    if esrc == our {
                        // Linux udp_err code map (subset we can
                        // surface): 0 net, 1 host, 3 port, 4 frag.
                        let errno: u16 = match m.code {
                            0 => 101, // ENETUNREACH
                            1 => 113, // EHOSTUNREACH
                            3 => 111, // ECONNREFUSED
                            4 => 90,  // EMSGSIZE
                            _ => 113, // EHOSTUNREACH
                        };
                        crate::user::udp_icmp_err(esport, edst, edport, errno);
                    }
                }
            }
        }
    } else if ip.proto == crate::net::NH_TCP
        && (ip.dst == our || ip.dst[0] == 127)
    {
        // Unicast only — broadcast TCP is never a thing. Checksum
        // covers the whole segment before the parser sees it.
        if crate::net::csum6_ok(crate::net::csum4(
            ip.src,
            ip.dst,
            crate::net::NH_TCP,
            ip.payload,
        )) {
            if let Some(t) = crate::net::parse_tcp(ip.payload) {
                crate::user::tcp_rx(
                    ip.src, src_mac, t.sport, t.dport, t.seq, t.ack,
                    t.wnd, t.flags, t.payload, lons,
                );
            }
        } else {
            crate::user::TCP_CSUM_BAD.fetch_add(1, Ordering::Relaxed);
        }
    } else if ip.proto == 1 && (for_us(ip.dst, our, our_mask()) || ip.dst[0] == 127) {
        // ICMP for us: counted for /proc/net/snmp's Icmp section,
        // then dropped — there is no ICMP responder in the main
        // path (echo service lives only in the ping selftest).
        let _ = icmp_counted(ip.payload);
    }
}

/// Queued loopback frames (built eth+IP, dst self/127.x): drained
/// iteratively because nested demux->tx->demux recursion would
/// overflow the 8KiB syscall stacks — Linux's lo defers through
/// softirq the same way.
/// Queue entries carry the sender's netns slot — loopback is
/// per-namespace in Linux, and the tag is what demux matches on.
static mut LO_Q: [([u8; 1600], u16, u8); 4] = [([0; 1600], 0, 0); 4];
static mut LO_N: usize = 0;
static mut LO_DRAIN: bool = false;
/// Shared build/pop buffers — dead once the frame is queued or
/// demuxed; keeping 3.2KB off the task stack is what lets the
/// loopback chain live inside an 8-16KiB kstack.
static mut TX_F: [u8; 1600] = [0; 1600];
static mut DRAIN_F: [u8; 1600] = [0; 1600];
/// Virtio-RX staging for the ingress drain — same lifetime argument.
static mut VDRAIN_F: [u8; 1600] = [0; 1600];

/// Pop the oldest queued loopback frame into a caller buffer.
fn lo_pop(out: &mut [u8]) -> Option<(u16, u8)> {
    unsafe {
        let n = *core::ptr::addr_of!(LO_N);
        if n == 0 {
            return None;
        }
        let q = &mut *core::ptr::addr_of_mut!(LO_Q);
        let len = q[0].1;
        let tag = q[0].2;
        out[..1600].copy_from_slice(&q[0].0);
        for i in 1..n {
            q[i - 1] = q[i];
        }
        *core::ptr::addr_of_mut!(LO_N) = n - 1;
        Some((len, tag))
    }
}

/// Drain queued loopback frames through the normal IP demux —
/// reentrant calls (a demuxed frame whose handler transmits) just
/// enqueue and let the outermost drain finish.
fn lo_drain() {
    unsafe {
        if *core::ptr::addr_of!(LO_DRAIN) {
            return;
        }
        *core::ptr::addr_of_mut!(LO_DRAIN) = true;
    }
    let fr = unsafe { &mut *core::ptr::addr_of_mut!(DRAIN_F) };
    while let Some((l, tag)) = lo_pop(fr) {
        let l = l as usize;
        if l >= 14 {
            // NET-ns (slice 3): a frame queued while the
            // namespace's loopback was up must not deliver after
            // it went down (another cpu may have run RTM_NEWLINK
            // between queue and drain) — drop before tap/stats.
            if !crate::user::net_lo_up(tag) {
                continue;
            }
            crate::user::pkt_tap(&fr[..l], 1, false);
            DEV_STATS[1][0].fetch_add(1, Ordering::Relaxed);
            DEV_STATS[1][1].fetch_add(l as u64, Ordering::Relaxed);
            let mut m = [0u8; 6];
            m.copy_from_slice(&fr[6..12]);
            let et = u16::from_be_bytes([fr[12], fr[13]]);
            if et == crate::net::ET_IPV6 {
                ip6_demux(&fr[14..l], m, tag);
            } else {
                ip_demux(&fr[14..l], m, tag);
            }
        }
    }
    unsafe { *core::ptr::addr_of_mut!(LO_DRAIN) = false };
}

/// Transmit one TCP segment — or queue it for the loopback drain
/// when the destination is this host (our IP or 127/8).
#[allow(clippy::too_many_arguments)]
pub fn tcp_tx(
    dst_mac: [u8; 6],
    dst_ip: [u8; 4],
    sport: u16,
    dport: u16,
    seq: u32,
    ack: u32,
    flags: u8,
    payload: &[u8],
    wnd: u16,
    txns: u8,
) -> bool {
    if !nic_live() {
        return false;
    }
    let mac = OUR_MAC.load(Ordering::Relaxed).to_be_bytes();
    let mut m = [0u8; 6];
    m.copy_from_slice(&mac[2..8]);
    // Build into the shared frame buffer, not the task stack: the
    // buffer is dead the moment the frame is pushed/copied, and a
    // re-entrant call (a demuxed frame's handler transmitting) only
    // touches it after the outer caller is done with it.
    let f = unsafe { &mut *core::ptr::addr_of_mut!(TX_F) };
    let n = crate::net::build_tcp4(
        f, dst_mac, m, our_ip(), dst_ip, sport, dport, seq, ack,
        flags, &[], payload,
    );
    if n == 0 {
        return false;
    }
    // NET-ns (slice 3): loopback segments transmit only while
    // the sender namespace's loopback is UP — this is the shared
    // funnel for tcp_send, retransmits, FIN/RST and the
    // window-update ACKs, so a down lo stops all of them before
    // any counter or queueing. The wire path is unaffected.
    if (dst_ip == our_ip() || dst_ip[0] == 127) && !crate::user::net_lo_up(txns) {
        return false;
    }
    if wnd != 1460 {
        // build_tcp4 fixes the advertised window at 1460 — callers
        // with a real receive-buffer answer patch the field here and
        // re-seal the checksum it is covered by.
        let t = 14 + 20; // eth + ip
        f[t + 14..t + 16].copy_from_slice(&wnd.to_be_bytes());
        f[t + 16..t + 18].copy_from_slice(&[0, 0]);
        let ck = crate::net::csum4(
            our_ip(), dst_ip, crate::net::NH_TCP, &f[t..n],
        );
        f[t + 16..t + 18].copy_from_slice(&ck.to_be_bytes());
    }
    crate::user::TCP_OUT_SEGS.fetch_add(1, Ordering::Relaxed);
    if flags & crate::net::TCP_RST != 0 {
        crate::user::TCP_OUT_RSTS.fetch_add(1, Ordering::Relaxed);
    }
    let our = our_ip();
    if dst_ip == our || dst_ip[0] == 127 {
        let queued = unsafe {
            let q = &mut *core::ptr::addr_of_mut!(LO_Q);
            let len = *core::ptr::addr_of!(LO_N);
            if len < q.len() {
                q[len].0[..n].copy_from_slice(&f[..n]);
                q[len].1 = n as u16;
                q[len].2 = txns;
                *core::ptr::addr_of_mut!(LO_N) = len + 1;
                dev_tx(1, n);
                count_ip_tx(&f[..n]);
                true
            } else {
                false
            }
        };
        if !queued {
            // Loopback queue full — honest failure, NOT silent
            // loss: the TCP pump treats a false return as
            // unsent and rewinds its sequence frontier, where a
            // silent drop would only recover at full RTO
            // granularity. The queue fills exactly when a pump
            // burst runs nested inside the drain (LO_DRAIN
            // re-entry is guarded) — the burst resumes off the
            // ACK wakeups the already-queued frames generate.
            return false;
        }
        lo_drain();
        return true;
    }
    tx_eth(&mut f[..n.max(60)])
}

// ---- TCP over IPv6 (rung 12) ----
//
// Wire path only: frame building (net::build_tcp6), NDP-gated
// transmit, live-ring + loopback demux, closed-port RST. The socket
// state machine lives with rung 01 (TCPSOCKS6, loopback-only today):
// its tcp6_seg calls tcp_tx6 for non-loopback peers and its demux
// entry plugs into ip6_demux's TCP arm via user::tcp_rx6 (see the
// INTEGRATION seam there). This file never touches TCPSOCKS6.

/// Our link-local address, EUI-64 from the live NIC MAC.
pub fn our_ll() -> [u8; 16] {
    let mac64 = OUR_MAC.load(Ordering::Relaxed);
    let mac = mac64.to_be_bytes();
    let mut m = [0u8; 6];
    m.copy_from_slice(&mac[2..8]);
    crate::net::ll_addr(m)
}

/// Loopback ::1.
pub const IP6_LOOPBACK: [u8; 16] = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];

/// NDP neighbor cache: solicited-NA learnings only, 8 entries,
/// FIFO eviction at slot 0. No SEND, no state machine — the same
/// trust level as the ARP cache (an on-link spoofer can poison
/// either; see the rung audit).
static mut ND6: [Option<([u8; 16], [u8; 6])>; 8] = [const { None }; 8];

/// Neighbor-cache lookup for route_mac6 below — live since
/// run-590 (udp6_send_core is the first socket-path caller).
#[allow(dead_code)]
fn nd6_lookup(ip: [u8; 16]) -> Option<[u8; 6]> {
    let c = unsafe { &*core::ptr::addr_of!(ND6) };
    c.iter().flatten().find(|(a, _)| *a == ip).map(|(_, m)| *m)
}

fn nd6_learn(ip: [u8; 16], mac: [u8; 6]) {
    let c = unsafe { &mut *core::ptr::addr_of_mut!(ND6) };
    if let Some(slot) = c.iter_mut().flatten().find(|(a, _)| *a == ip) {
        slot.1 = mac;
        return;
    }
    if let Some(slot) = c.iter_mut().find(|s| s.is_none()) {
        *slot = Some((ip, mac));
        return;
    }
    c[0] = Some((ip, mac));
}

/// Route a destination IPv6 to a link-layer MAC: loopback/own
/// link-local are static answers, on-link fe80::/10 resolves via
/// NDP (NS + ring spin, like arp_resolve). Global addresses answer
/// None — no v6 gateway exists yet, so the socket layer reports
/// ENETUNREACH for them (rung 01's behavior, preserved).
/// First live caller: udp6_send_core (run-590); tcp6_connect will
/// call it for non-loopback peers (see tcp_rx6's comment).
pub fn route_mac6(dip: [u8; 16]) -> Option<[u8; 6]> {
    let mac64 = OUR_MAC.load(Ordering::Relaxed);
    let mac = mac64.to_be_bytes();
    let mut m = [0u8; 6];
    m.copy_from_slice(&mac[2..8]);
    if dip == IP6_LOOPBACK || dip == our_ll() {
        return Some(m);
    }
    // On-link: fe80::/10 only.
    if !(dip[0] == 0xfe && dip[1] & 0xc0 == 0x80) {
        return None;
    }
    if let Some(hit) = nd6_lookup(dip) {
        return Some(hit);
    }
    if !nic_live() {
        return None;
    }
    let us = our_ll();
    let mut f = [0u8; 86];
    let n = crate::net::build_ns(&mut f, m, &us, &dip);
    if n == 0 || !tx_eth(&mut f[..n.max(60)]) {
        return None;
    }
    for _ in 0..4_000_000u32 {
        for d in 0..N_RX {
            let _ = drain_desc(d);
            if let Some(hit) = nd6_lookup(dip) {
                return Some(hit);
            }
        }
        // The reply may land on the other NIC — drain it too.
        let _ = virtio_rx_one();
        if let Some(hit) = nd6_lookup(dip) {
            return Some(hit);
        }
        lo_drain();
        if let Some(hit) = nd6_lookup(dip) {
            return Some(hit);
        }
    }
    None
}

/// Transmit one TCP segment over IPv6 — or queue it for the
/// loopback drain when the destination is this host (::1 or our
/// link-local). Mirror of tcp_tx: shared TX_F build buffer, window
/// patch + checksum re-seal, loopback via LO_Q, else tx_eth.
/// Source address: ::1 for loopback peers, our link-local otherwise.
#[allow(clippy::too_many_arguments)]
pub fn tcp_tx6(
    dst_mac: [u8; 6],
    dst_ip: [u8; 16],
    sport: u16,
    dport: u16,
    seq: u32,
    ack: u32,
    flags: u8,
    payload: &[u8],
    wnd: u16,
    txns: u8,
) -> bool {
    if !nic_live() {
        return false;
    }
    let mac64 = OUR_MAC.load(Ordering::Relaxed);
    let mac = mac64.to_be_bytes();
    let mut m = [0u8; 6];
    m.copy_from_slice(&mac[2..8]);
    let src = if dst_ip == IP6_LOOPBACK {
        IP6_LOOPBACK
    } else {
        our_ll()
    };
    let f = unsafe { &mut *core::ptr::addr_of_mut!(TX_F) };
    let n = crate::net::build_tcp6(
        f,
        dst_mac,
        m,
        &src,
        &dst_ip,
        sport,
        dport,
        seq,
        ack,
        flags,
        &[],
        payload,
    );
    if n == 0 {
        return false;
    }
    if wnd != 1460 {
        // build_tcp6 fixes the advertised window at 1460 — same
        // patch-and-reseal discipline as tcp_tx.
        let t = 14 + 40; // eth + ip6
        f[t + 14..t + 16].copy_from_slice(&wnd.to_be_bytes());
        f[t + 16..t + 18].copy_from_slice(&[0, 0]);
        let mut ck = crate::net::csum6(
            &src,
            &dst_ip,
            (n - 14 - 40) as u32,
            crate::net::NH_TCP,
            &f[t..n],
        );
        // RFC 8200 s8.1: zero transmits as all-ones, like build_tcp6.
        if ck == 0 {
            ck = 0xffff;
        }
        f[t + 16..t + 18].copy_from_slice(&ck.to_be_bytes());
    }
    crate::user::TCP_OUT_SEGS.fetch_add(1, Ordering::Relaxed);
    if flags & crate::net::TCP_RST != 0 {
        crate::user::TCP_OUT_RSTS.fetch_add(1, Ordering::Relaxed);
    }
    if dst_ip == IP6_LOOPBACK || dst_ip == our_ll() {
        unsafe {
            let q = &mut *core::ptr::addr_of_mut!(LO_Q);
            let len = *core::ptr::addr_of!(LO_N);
            if len < q.len() {
                q[len].0[..n].copy_from_slice(&f[..n]);
                q[len].1 = n as u16;
                q[len].2 = txns;
                *core::ptr::addr_of_mut!(LO_N) = len + 1;
                dev_tx(1, n);
            }
        }
        lo_drain();
        return true;
    }
    tx_eth(&mut f[..n.max(60)])
}

/// Transmit one UDP datagram over IPv6 — the datagram twin of
/// tcp_tx6: shared TX_F build buffer, loopback via LO_Q when the
/// destination is this host (::1 or our link-local), else tx_eth.
/// `hops` overrides the builder's fixed hop limit of 64 (the IPv6
/// hop limit is outside the UDP pseudo-header, so patching the byte
/// needs no checksum re-seal). Multicast destinations take the
/// 33:33 MAC from the caller; local loopback of a multicast frame
/// is the socket layer's job (IPV6_MULTICAST_LOOP), not this fn's.
/// Returns false when the NIC is down or the frame cannot be built.
pub fn udp6_tx(
    dst_mac: [u8; 6],
    dst_ip: [u8; 16],
    sport: u16,
    dport: u16,
    payload: &[u8],
    hops: u8,
    txns: u8,
) -> bool {
    if !nic_live() {
        return false;
    }
    let mac64 = OUR_MAC.load(Ordering::Relaxed);
    let mac = mac64.to_be_bytes();
    let mut m = [0u8; 6];
    m.copy_from_slice(&mac[2..8]);
    let src = if dst_ip == IP6_LOOPBACK {
        IP6_LOOPBACK
    } else {
        our_ll()
    };
    let f = unsafe { &mut *core::ptr::addr_of_mut!(TX_F) };
    let n = crate::net::build_udp6(f, dst_mac, m, src, dst_ip, sport, dport, payload);
    if n == 0 {
        return false;
    }
    if hops != 64 {
        f[14 + 7] = hops;
    }
    UDP_TX_OK.fetch_add(1, Ordering::Relaxed);
    if dst_ip == IP6_LOOPBACK || dst_ip == our_ll() {
        unsafe {
            let q = &mut *core::ptr::addr_of_mut!(LO_Q);
            let len = *core::ptr::addr_of!(LO_N);
            if len < q.len() {
                q[len].0[..n].copy_from_slice(&f[..n]);
                q[len].1 = n as u16;
                q[len].2 = txns;
                *core::ptr::addr_of_mut!(LO_N) = len + 1;
                dev_tx(1, n);
            }
        }
        lo_drain();
        return true;
    }
    tx_eth(&mut f[..n.max(60)])
}

/// IPv6 demux shared by the live ring and the loopback injector:
/// `pkt` is the IPv6 packet (eth already stripped), `src_mac` the
/// sender's link address, `lons` the netns tag (0 wire, sender's
/// tag loopback). TCP arm first: unicast-to-us only, checksum
/// validated before the parser sees the segment. NDP arm second:
/// NS for us gets an NA (hop 255 enforced), well-formed NAs learn
/// the neighbor cache. ICMPv6 echo stays demo-only (ipv6_selftest)
/// — the live demux answers nothing else.
pub fn ip6_demux(pkt: &[u8], src_mac: [u8; 6], lons: u8) {
    let Some(ip) = crate::net::parse_ipv6(pkt) else {
        return;
    };
    let us = our_ll();
    // UDP arm: unicast-to-us only, plus link-local multicast
    // (ff02::/16) for joined groups — the demux hands the group
    // match to udp6_rx, which fans out to every joined socket.
    // The UDP checksum is MANDATORY in IPv6 (RFC 2460 §8.1): a
    // zero field is a drop, not "no checksum" as in v4. Parse
    // first, then validate over the datagram slice only (the UDP
    // length field, not the whole IP payload — trailing padding
    // past ulen is not covered by the checksum, the v4 arm's
    // discipline).
    if ip.next == crate::net::NH_UDP
        && (ip.dst == us || ip.dst == IP6_LOOPBACK || crate::net::is_ll_mcast6(&ip.dst))
    {
        if let Some(u) = crate::net::parse_udp(ip.payload) {
            if u.cksum_field != 0
                && crate::net::csum6_ok(crate::net::csum6(
                    &ip.src,
                    &ip.dst,
                    (u.payload.len() + 8) as u32,
                    crate::net::NH_UDP,
                    &ip.payload[..u.payload.len() + 8],
                ))
            {
                UDP_DEMUX.fetch_add(1, Ordering::Relaxed);
                crate::user::udp6_rx(ip.src, u.sport, ip.dst, u.dport, u.payload, lons, None);
            } else {
                UDP_CSUM_BAD.fetch_add(1, Ordering::Relaxed);
            }
        }
        return;
    }
    if ip.next == crate::net::NH_TCP && (ip.dst == us || ip.dst == IP6_LOOPBACK) {
        if crate::net::csum6_ok(crate::net::csum6(
            &ip.src,
            &ip.dst,
            ip.payload.len() as u32,
            crate::net::NH_TCP,
            ip.payload,
        )) {
            if let Some(t) = crate::net::parse_tcp(ip.payload) {
                crate::user::tcp_rx6(
                    ip.src, src_mac, t.sport, t.dport, t.seq, t.ack, t.flags, t.payload, lons,
                );
            }
        } else {
            crate::user::TCP_CSUM_BAD.fetch_add(1, Ordering::Relaxed);
        }
        return;
    }
    // NDP dst is NOT gated here: an NS arrives at the solicited-node
    // multicast (ff02::1:ffxx:xxxx), never at `us` — gating on
    // dst==us dropped every NS, so no live peer ever got an NA and
    // route_mac6 spun 4M rounds to None (the selftest never saw it:
    // it answers NS inline, bypassing this demux). The NS branch
    // below names us by target, which is the RFC 4861 condition;
    // the NA branch still requires unicast-to-us.
    if ip.next != crate::net::NH_ICMPV6 {
        return;
    }
    if !crate::net::csum6_ok(crate::net::csum6(
        &ip.src,
        &ip.dst,
        ip.payload.len() as u32,
        crate::net::NH_ICMPV6,
        ip.payload,
    )) {
        return;
    }
    let Some(m) = crate::net::parse_icmp6(ip.payload) else {
        return;
    };
    // RFC 4861: NDP messages with hop limit != 255 are not from a
    // neighbor — drop silently.
    if ip.hop != 255 {
        return;
    }
    if m.ty == 135 {
        // Neighbor Solicitation for us: target@rest[4..20], SLLA
        // option@rest[20..28] (type 1, len 1). Unspecified source
        // carries no SLLA to answer.
        if m.rest.len() >= 28
            && m.rest[4..20] == us
            && ip.src != [0u8; 16]
            && m.rest[20] == 1
            && m.rest[21] == 1
        {
            let mac64 = OUR_MAC.load(Ordering::Relaxed);
            let mac = mac64.to_be_bytes();
            let mut sm = [0u8; 6];
            sm.copy_from_slice(&mac[2..8]);
            let mut f = [0u8; 86];
            let n = crate::net::build_na(&mut f, src_mac, sm, &us, &ip.src);
            if n != 0 {
                let _ = tx_eth(&mut f[..n.max(60)]);
            }
        }
    } else if m.ty == 136 {
        // Neighbor Advertisement: target@rest[4..20] must name the
        // sender, TLLA option@rest[20..28] (type 2, len 1) carries
        // its MAC — learn it into the ND6 cache.
        if ip.dst == us
            && m.rest.len() >= 28
            && m.rest[4..20] == ip.src
            && m.rest[20] == 2
            && m.rest[21] == 1
        {
            let mut tm = [0u8; 6];
            tm.copy_from_slice(&m.rest[22..28]);
            nd6_learn(ip.src, tm);
        }
    }
}

/// Route a destination IPv4 to a link-layer MAC: self/loopback and
/// broadcast are static answers, on-link resolves via ARP, the rest
/// falls back to the cached gateway.
pub fn route_mac(dip: [u8; 4]) -> Option<[u8; 6]> {
    let our = our_ip();
    if dip == our || dip[0] == 127 {
        let m = OUR_MAC.load(Ordering::Relaxed).to_be_bytes();
        return Some(m[2..8].try_into().unwrap());
    }
    if dip == [0xff; 4] {
        return Some([0xff; 6]);
    }
    let mask = our_mask();
    if (0..4).all(|i| dip[i] & mask[i] == our[i] & mask[i]) {
        if let Some(m) = arp_resolve(dip) {
            return Some(m);
        }
    }
    // Off-link: the cached gateway MAC, else resolve it — a virtio-
    // seeded boot has GW_IP but no cached MAC until the first ARP.
    gw_mac().or_else(|| {
        let g = GW_IP.load(Ordering::Relaxed).to_be_bytes();
        (g != [0; 4]).then(|| arp_resolve(g)).flatten()
    })
}

/// Resolve an on-link IPv4 to a MAC: gateway is cached from boot;
/// otherwise broadcast a who-has and spin the live ring for the
/// reply (other traffic keeps demuxing during the spin).
pub fn arp_resolve(target: [u8; 4]) -> Option<[u8; 6]> {
    if !nic_live() {
        return None;
    }
    let gw = GW_IP.load(Ordering::Relaxed);
    if target == gw.to_be_bytes() {
        let m = GW_MAC.load(Ordering::Relaxed);
        if m != 0 {
            return Some(m.to_be_bytes()[2..8].try_into().unwrap());
        }
    }
    let our = our_ip();
    let mac64 = OUR_MAC.load(Ordering::Relaxed);
    let mac = mac64.to_be_bytes();
    let mut f = [0u8; 60];
    f[..6].copy_from_slice(&[0xff; 6]);
    f[6..12].copy_from_slice(&mac[2..8]);
    f[12] = 0x08;
    f[13] = 0x06;
    f[14..22].copy_from_slice(&[0, 1, 8, 0, 6, 4, 0, 1]);
    f[22..28].copy_from_slice(&mac[2..8]);
    f[28..32].copy_from_slice(&our);
    f[38..42].copy_from_slice(&target);
    if !tx_eth(&mut f) {
        return None;
    }
    for _ in 0..4_000_000u32 {
        for d in 0..N_RX {
            if let Some((spa, sha)) = drain_desc(d) {
                if spa == target {
                    if target == gw.to_be_bytes() {
                        GW_MAC.store(
                            u64::from_be_bytes([
                                0, 0, sha[0], sha[1], sha[2], sha[3], sha[4], sha[5],
                            ]),
                            Ordering::Relaxed,
                        );
                    }
                    return Some(sha);
                }
            }
        }
        // The reply may land on the other NIC — drain it too.
        if let Some((spa, sha)) = virtio_rx_one() {
            if spa == target {
                if target == gw.to_be_bytes() {
                    GW_MAC.store(
                        u64::from_be_bytes([
                            0, 0, sha[0], sha[1], sha[2], sha[3], sha[4], sha[5],
                        ]),
                        Ordering::Relaxed,
                    );
                }
                return Some(sha);
            }
        }
    }
    None
}

/// Transmit one UDP datagram through the live ring — checksums
/// computed by build_udp4, our leased address as the source.
pub fn udp_tx(dst_mac: [u8; 6], dst_ip: [u8; 4], sport: u16, dport: u16, payload: &[u8], txns: u8) -> bool {
    if !nic_live() {
        return false;
    }
    let mac = OUR_MAC.load(Ordering::Relaxed).to_be_bytes();
    let mut m = [0u8; 6];
    m.copy_from_slice(&mac[2..8]);
    let mut f = [0u8; 1600];
    let n = crate::net::build_udp4(&mut f, dst_mac, m, our_ip(), dst_ip, sport, dport, payload);
    // Loopback: queue for the deferred drain exactly like tcp_tx,
    // tagged with the sender's netns so demux stays per-namespace.
    // NET-ns (slice 3): only while that namespace's loopback is UP.
    let our = our_ip();
    if n != 0 && (dst_ip == our || dst_ip[0] == 127) {
        if !crate::user::net_lo_up(txns) {
            return false;
        }
        unsafe {
            let q = &mut *core::ptr::addr_of_mut!(LO_Q);
            let len = *core::ptr::addr_of!(LO_N);
            if len < q.len() {
                q[len].0[..n].copy_from_slice(&f[..n]);
                q[len].1 = n as u16;
                q[len].2 = txns;
                *core::ptr::addr_of_mut!(LO_N) = len + 1;
                dev_tx(1, n);
                count_ip_tx(&f[..n]);
            }
        }
        lo_drain();
        UDP_TX_OK.fetch_add(1, Ordering::Relaxed);
        return true;
    }
    let ok = n != 0 && tx_eth(&mut f[..n.max(60)]);
    if ok {
        UDP_TX_OK.fetch_add(1, Ordering::Relaxed);
    } else {
        UDP_TX_FAIL.fetch_add(1, Ordering::Relaxed);
    }
    ok
}
