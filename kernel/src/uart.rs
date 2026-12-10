//! 16550-compatible UART driver for the serial console.
//!
//! QEMU's `-serial stdio` and every PC's COM1 speak this register layout, so
//! this is the kernel's first real device driver: early output before any
//! console subsystem exists.
//!
//! Record (National Semiconductor PC16550D / Ralf Brown PORTS.B, verified
//! against the datasheet tables): eight registers at `base + 0..8`; the
//! divisor latch shares offsets 0/1 behind LCR.DLAB; IIR bit 0 is
//! pending-inverted, bits 2:1 encode the source (00 modem, 01 THRE,
//! 10 received-data, 11 line-status), bit 3 is the RX-timeout flag and
//! bits 7:6 read 1 while the FIFOs are enabled; FCR bit 0 enables the
//! 16-byte FIFOs with RX trigger levels 1/4/8/14 in bits 7:6; the baud
//! divisor is `1843200 / (baud * 16)` (115200 -> 1, 38400 -> 3,
//! 9600 -> 12). Linux's 8250 driver uses the same clock and formula.
//!
//! What this driver covers that the old polling stub did not: FIFO
//! enable + trigger, full IER/IIR interrupt decode, IRQ-driven RX into
//! a ring the tty pump drains (ISA IRQ4, vector 0xf8), divisor/baud
//! programming from termios, line parameters from `c_cflag`, modem
//! status/control (TIOCM*), LSR error accounting (overrun/parity/
//! framing/break), scratch register, and a loopback self-test that runs
//! against COM2 at boot so the console port is never disturbed.

use core::arch::asm;
use core::fmt::{self, Write};
use core::sync::atomic::{AtomicU64, AtomicU8, AtomicUsize, Ordering};

/// I/O base of the first serial port (ISA IRQ4).
pub const COM1: u16 = 0x3f8;
/// Second serial port (ISA IRQ3) — used by the boot loopback self-test.
pub const COM2: u16 = 0x2f8;

/// UART reference clock: 1.8432 MHz; baud = clock / (16 * divisor).
pub const UART_CLK: u32 = 1_843_200;
/// ISA IRQ line for COM1/COM3.
pub const COM1_IRQ: u32 = 4;
/// ISA IRQ line for COM2/COM4.
pub const COM2_IRQ: u32 = 3;

// 16550 register offsets from the I/O base.
const RBR_THR_DLL: u16 = 0; // data register (DLAB=0) / divisor low (DLAB=1)
const IER_DLM: u16 = 1; // interrupt enable (DLAB=0) / divisor high (DLAB=1)
const IIR_FCR: u16 = 2; // interrupt id (read) / FIFO control (write)
const LCR: u16 = 3; // line control
const MCR: u16 = 4; // modem control
const LSR: u16 = 5; // line status
const MSR: u16 = 6; // modem status
const SCR: u16 = 7; // scratch

// IER bits (THRE 0x02 and modem-status 0x08 stay off: TX is polled
// and modem changes need no IRQ — only RDA + RLS are ever armed).
pub const IER_RDA: u8 = 0x01; // received-data-available interrupt
pub const IER_RLS: u8 = 0x04; // receiver-line-status interrupt

// IIR bits (read-only). Bit 0 is pending-INVERTED: 0 = interrupt pending.
pub const IIR_NO_INT: u8 = 0x01;
pub const IIR_ID_MASK: u8 = 0x0e;
pub const IIR_ID_THRE: u8 = 0x02; // THRE — read IIR / write THR to clear
pub const IIR_ID_RDA: u8 = 0x04; // received data — read RBR to clear
pub const IIR_ID_RLS: u8 = 0x06; // receiver line status — read LSR to clear
                                 // IIR bit 3 is the RX-timeout flag, set with IIR_ID_RDA.
pub const IIR_FIFO_ENABLED: u8 = 0xc0; // bits 7:6 read 1 while FIFOs on

// FCR bits (write-only).
pub const FCR_ENABLE: u8 = 0x01;
pub const FCR_RX_RESET: u8 = 0x02;
pub const FCR_TX_RESET: u8 = 0x04;
// FCR trigger levels in bits 7:6 are 00=1, 01=4, 10=8, 11=14 bytes;
pub const FCR_TRIGGER_14: u8 = 0xc0;

// LCR bits.
pub const LCR_DLAB: u8 = 0x80; // divisor-latch access
pub const LCR_BREAK: u8 = 0x40; // break condition (TX held spacing)
pub const LCR_PARITY_NONE: u8 = 0x00;
pub const LCR_PARITY_ODD: u8 = 0x08;
pub const LCR_PARITY_EVEN: u8 = 0x18;
pub const LCR_PARITY_MARK: u8 = 0x28;
pub const LCR_PARITY_SPACE: u8 = 0x38;
pub const LCR_STOP2: u8 = 0x04; // 2 stop bits (1.5 with 5-bit words)
pub const LCR_WORD_MASK: u8 = 0x03; // word length bits: 0=5, 1=6, 2=7, 3=8

// MCR bits.
pub const MCR_DTR: u8 = 0x01;
pub const MCR_RTS: u8 = 0x02;
pub const MCR_OUT2: u8 = 0x08; // gates the IRQ line to the bus
pub const MCR_LOOP: u8 = 0x10; // internal loopback (TX -> RX, MCR -> MSR)

// LSR bits (read-only).
pub const LSR_DR: u8 = 0x01; // receiver data ready
pub const LSR_OE: u8 = 0x02; // overrun error
pub const LSR_PE: u8 = 0x04; // parity error
pub const LSR_FE: u8 = 0x08; // framing error
pub const LSR_BI: u8 = 0x10; // break interrupt
pub const LSR_THRE: u8 = 0x20; // transmitter holding register empty

// MSR bits (read-only; the low nibble holds the delta bits,
// cleared by the read itself).
pub const MSR_CTS: u8 = 0x10;
pub const MSR_DSR: u8 = 0x20;
pub const MSR_RI: u8 = 0x40;
pub const MSR_DCD: u8 = 0x80;

// Linux TIOCM_* modem bits (asm-generic ioctl.h).
pub const TIOCM_DTR: u32 = 0x002;
pub const TIOCM_RTS: u32 = 0x004;
pub const TIOCM_CTS: u32 = 0x020;
pub const TIOCM_CAR: u32 = 0x040; // DCD
pub const TIOCM_RNG: u32 = 0x080; // RI
pub const TIOCM_DSR: u32 = 0x100;

// Linux CBAUD mask over c_cflag (asm-generic termbits.h): low nibble
// B0..B38400, 0x1001..0x100f B57600..B4000000.
const CBAUD: u32 = 0x100f;
const CSIZE: u32 = 0x30;
const CSTOPB: u32 = 0x40;
const PARENB: u32 = 0x100;
const PARODD: u32 = 0x200;
const CMSPAR: u32 = 0x4000_0000;

/// SAFETY: `port`/`value` are raw x86 port I/O; callers must ensure the port
/// belongs to the device they mean to drive.
unsafe fn outb(port: u16, value: u8) {
    asm!("out dx, al", in("dx") port, in("al") value, options(nomem, nostack));
}

/// SAFETY: same contract as [`outb`].
unsafe fn inb(port: u16) -> u8 {
    let value: u8;
    asm!("in al, dx", out("al") value, in("dx") port, options(nomem, nostack));
    value
}

/// DLAB dance guard: while a divisor change holds LCR.DLAB, offset 0
/// reads the divisor latch instead of RBR. The poll/IRQ drains skip
/// the RBR read while this is set — the byte stays in the FIFO and the
/// pending IRQ re-fires once DLAB clears, so nothing is lost and no
/// divisor byte is ever mistaken for RX data.
static DLAB_HELD: AtomicU8 = AtomicU8::new(0);

/// LSR error counters — the only place the hardware's error bits are
/// observed, so a silent line fault stays visible in /proc/interrupts
///-adjacent reporting instead of vanishing like the old stub's.
static ERR_OVERRUN: AtomicU64 = AtomicU64::new(0);
static ERR_PARITY: AtomicU64 = AtomicU64::new(0);
static ERR_FRAMING: AtomicU64 = AtomicU64::new(0);
static ERR_BREAK: AtomicU64 = AtomicU64::new(0);
/// IRQ-driven RX bytes delivered to the ring, and bytes dropped when
/// the ring was full (the consumer is the 100 Hz tty pump).
static RX_IRQ_COUNT: AtomicU64 = AtomicU64::new(0);
static RX_DROPPED: AtomicU64 = AtomicU64::new(0);

/// IRQ RX ring — same shape as the kbd scancode ring: the IRQ handler
/// only moves bytes hardware FIFO -> ring, the tty pump decodes them
/// into the ldisc in process/tick context.
const RX_RING_SIZE: usize = 256;
static RX_RING: [AtomicU8; RX_RING_SIZE] = [const { AtomicU8::new(0) }; RX_RING_SIZE];
static RX_HEAD: AtomicUsize = AtomicUsize::new(0);
static RX_TAIL: AtomicUsize = AtomicUsize::new(0);

fn rx_ring_push(b: u8) {
    let head = RX_HEAD.load(Ordering::Relaxed);
    let next = (head + 1) % RX_RING_SIZE;
    if next == RX_TAIL.load(Ordering::Acquire) {
        RX_DROPPED.fetch_add(1, Ordering::Relaxed);
        return;
    }
    RX_RING[head].store(b, Ordering::Relaxed);
    RX_HEAD.store(next, Ordering::Release);
    RX_IRQ_COUNT.fetch_add(1, Ordering::Relaxed);
}

/// Pop one IRQ-delivered byte, or None. Called by the tty pump.
pub fn rx_ring_pop() -> Option<u8> {
    let tail = RX_TAIL.load(Ordering::Relaxed);
    if tail == RX_HEAD.load(Ordering::Acquire) {
        return None;
    }
    let b = RX_RING[tail].load(Ordering::Relaxed);
    RX_TAIL.store((tail + 1) % RX_RING_SIZE, Ordering::Release);
    Some(b)
}

/// COM2 self-test ring: bytes the shared 0xf8 handler drained from
/// COM2 while the loopback self-test has its RX IRQ armed. Never
/// fed to the ldisc — COM2 is not a console.
const COM2_RING_SIZE: usize = 16;
static COM2_RING: [AtomicU8; COM2_RING_SIZE] = [const { AtomicU8::new(0) }; COM2_RING_SIZE];
static COM2_HEAD: AtomicUsize = AtomicUsize::new(0);
static COM2_TAIL: AtomicUsize = AtomicUsize::new(0);
static COM2_IRQ_COUNT: AtomicU64 = AtomicU64::new(0);

fn com2_ring_push(b: u8) {
    let head = COM2_HEAD.load(Ordering::Relaxed);
    let next = (head + 1) % COM2_RING_SIZE;
    if next == COM2_TAIL.load(Ordering::Acquire) {
        return; // full: the self-test only ever expects one byte
    }
    COM2_RING[head].store(b, Ordering::Relaxed);
    COM2_HEAD.store(next, Ordering::Release);
    COM2_IRQ_COUNT.fetch_add(1, Ordering::Relaxed);
}

/// Pop one byte the IRQ handler drained from COM2, or None.
pub fn com2_irq_pop() -> Option<u8> {
    let tail = COM2_TAIL.load(Ordering::Relaxed);
    if tail == COM2_HEAD.load(Ordering::Acquire) {
        return None;
    }
    let b = COM2_RING[tail].load(Ordering::Relaxed);
    COM2_TAIL.store((tail + 1) % COM2_RING_SIZE, Ordering::Release);
    Some(b)
}

/// IRQ-delivered COM2 bytes since boot (the self-test's counter).
pub fn com2_irq_count() -> u64 {
    COM2_IRQ_COUNT.load(Ordering::Relaxed)
}

/// IRQ-delivered bytes still queued for the tty pump.
pub fn rx_ring_len() -> usize {
    RX_HEAD
        .load(Ordering::Relaxed)
        .wrapping_sub(RX_TAIL.load(Ordering::Relaxed))
        % RX_RING_SIZE
}

/// (overrun, parity, framing, break) counts since boot.
pub fn error_counts() -> (u64, u64, u64, u64) {
    (
        ERR_OVERRUN.load(Ordering::Relaxed),
        ERR_PARITY.load(Ordering::Relaxed),
        ERR_FRAMING.load(Ordering::Relaxed),
        ERR_BREAK.load(Ordering::Relaxed),
    )
}

/// (IRQ-delivered RX bytes, bytes dropped on a full ring).
pub fn rx_irq_stats() -> (u64, u64) {
    (
        RX_IRQ_COUNT.load(Ordering::Relaxed),
        RX_DROPPED.load(Ordering::Relaxed),
    )
}

fn note_line_errors(lsr: u8) {
    if lsr & LSR_OE != 0 {
        ERR_OVERRUN.fetch_add(1, Ordering::Relaxed);
    }
    if lsr & LSR_PE != 0 {
        ERR_PARITY.fetch_add(1, Ordering::Relaxed);
    }
    if lsr & LSR_FE != 0 {
        ERR_FRAMING.fetch_add(1, Ordering::Relaxed);
    }
    if lsr & LSR_BI != 0 {
        ERR_BREAK.fetch_add(1, Ordering::Relaxed);
    }
}

/// Baud rate for a Linux CBAUD code, or None for an unmapped code.
/// B0 (hangup) is Some(0): the caller drops DTR instead of touching
/// the divisor, matching Linux's `tty_termios_baud_rate` + hangup.
pub fn cflag_baud(cflag: u32) -> Option<u32> {
    Some(match cflag & CBAUD {
        0 => 0,
        1 => 50,
        2 => 75,
        3 => 110,
        4 => 134,
        5 => 150,
        6 => 200,
        7 => 300,
        8 => 600,
        9 => 1200,
        10 => 1800,
        11 => 2400,
        12 => 4800,
        13 => 9600,
        14 => 19200,
        15 => 38400,
        0x1001 => 57600,
        0x1002 => 115200,
        0x1003 => 230400,
        0x1004 => 460800,
        0x1005 => 500000,
        0x1006 => 576000,
        0x1007 => 921600,
        0x1008 => 1000000,
        0x1009 => 1152000,
        0x100a => 1500000,
        0x100b => 2000000,
        0x100c => 2500000,
        0x100d => 3000000,
        0x100e => 3500000,
        0x100f => 4000000,
        _ => return None,
    })
}

pub struct Uart16550 {
    base: u16,
}

/// Line parameters for [`Uart16550::set_line`].
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Parity {
    None,
    Odd,
    Even,
    Mark,
    Space,
}

impl Uart16550 {
    /// SAFETY: `base` must be the I/O base of a present UART (COM1..COM4).
    /// Constructing two drivers for the same port aliases it.
    pub const unsafe fn new(base: u16) -> Self {
        Self { base }
    }

    fn read(&self, reg: u16) -> u8 {
        unsafe { inb(self.base + reg) }
    }

    fn write(&self, reg: u16, value: u8) {
        unsafe { outb(self.base + reg, value) }
    }

    /// Presence probe: the scratch register is R/W on a 16450+ and
    /// reads back what was written. A missing port reads 0xff for
    /// every register, so a failed readback means "no UART here".
    pub fn probe(&self) -> bool {
        self.set_scratch(0x5a);
        if self.scratch() != 0x5a {
            return false;
        }
        self.set_scratch(0xa5);
        self.scratch() == 0xa5
    }

    /// 115200 8N1, FIFOs on (14-byte RX trigger), no interrupts: the
    /// firmware already enabled the port, we only pin the line
    /// parameters we rely on.
    pub fn init(&mut self) {
        unsafe {
            outb(self.base + IER_DLM, 0x00); // polling only, no IRQs
            outb(self.base + LCR, 0x80); // DLAB: divisor latch access
            outb(self.base + RBR_THR_DLL, 0x01); // divisor low  = 1 -> 115200 baud
            outb(self.base + IER_DLM, 0x00); // divisor high = 0
            outb(self.base + LCR, 0x03); // 8 data bits, no parity, 1 stop bit
                                         // FIFOs on, both reset, 14-byte RX trigger — the 16550's
                                         // whole point over the 16450; the old stub never enabled
                                         // them, so every byte arrived as a one-byte "FIFO".
            outb(
                self.base + IIR_FCR,
                FCR_ENABLE | FCR_RX_RESET | FCR_TX_RESET | FCR_TRIGGER_14,
            );
            // Reading LSR clears any stale error bits from firmware.
            let _ = inb(self.base + LSR);
            outb(self.base + MCR, 0x0b); // DTR + RTS asserted, OUT2 (needed for IRQ path later)
        }
    }

    /// Current divisor latch (DLAB dance, guarded — see DLAB_HELD).
    pub fn divisor(&self) -> u16 {
        let lcr = self.read(LCR);
        DLAB_HELD.store(1, Ordering::Release);
        self.write(LCR, lcr | LCR_DLAB);
        let lo = self.read(RBR_THR_DLL);
        let hi = self.read(IER_DLM);
        self.write(LCR, lcr);
        DLAB_HELD.store(0, Ordering::Release);
        (hi as u16) << 8 | lo as u16
    }

    /// Current baud from the divisor latch (0 if the latch is 0).
    pub fn baud(&self) -> u32 {
        match self.divisor() {
            0 => 0,
            d => UART_CLK / (16 * d as u32),
        }
    }

    /// Set the divisor latch directly. Returns the divisor programmed.
    pub fn set_divisor(&self, divisor: u16) -> u16 {
        let divisor = divisor.max(1);
        let lcr = self.read(LCR);
        DLAB_HELD.store(1, Ordering::Release);
        self.write(LCR, lcr | LCR_DLAB);
        self.write(RBR_THR_DLL, divisor as u8);
        self.write(IER_DLM, (divisor >> 8) as u8);
        self.write(LCR, lcr);
        DLAB_HELD.store(0, Ordering::Release);
        divisor
    }

    /// Set a baud rate; returns the divisor used, or None when the
    /// rate is 0 or unachievable (divisor would exceed 0xffff --
    /// below ~2 baud). Rates above the 115200 maximum clamp to
    /// divisor 1, the closest the 1.8432 MHz clock can do, like
    /// Linux's 8250 clamp. u64 math keeps it total: no input can
    /// wrap the arithmetic or trap on division by zero.
    pub fn set_baud(&self, baud: u32) -> Option<u16> {
        if baud == 0 {
            return None;
        }
        let divisor = (UART_CLK as u64 + 8 * baud as u64) / (16 * baud as u64);
        if divisor == 0 {
            return Some(self.set_divisor(1));
        }
        if divisor > 0xffff {
            return None;
        }
        Some(self.set_divisor(divisor as u16))
    }

    /// Program word length (5..8), parity and stop bits (1 or 2).
    /// Out-of-range values clamp to the nearest legal setting.
    pub fn set_line(&self, data_bits: u8, parity: Parity, stop_bits: u8) {
        let word = (data_bits.clamp(5, 8) - 5) & LCR_WORD_MASK;
        let par = match parity {
            Parity::None => LCR_PARITY_NONE,
            Parity::Odd => LCR_PARITY_ODD,
            Parity::Even => LCR_PARITY_EVEN,
            Parity::Mark => LCR_PARITY_MARK,
            Parity::Space => LCR_PARITY_SPACE,
        };
        let stop = if stop_bits >= 2 { LCR_STOP2 } else { 0 };
        // Preserve DLAB/break: line changes must not disturb either.
        let lcr = self.read(LCR) & (LCR_DLAB | LCR_BREAK);
        self.write(LCR, lcr | word | par | stop);
    }

    /// Apply a termios `c_cflag` to COM1: baud from CBAUD (B0 drops
    /// DTR = hangup, divisor untouched), line format from
    /// CSIZE/PARENB/PARODD/CMSPAR/CSTOPB. Unknown baud codes leave
    /// the divisor alone.
    pub fn apply_termios(cflag: u32) {
        let u = unsafe { Uart16550::new(COM1) };
        if let Some(baud) = cflag_baud(cflag) {
            if baud == 0 {
                // B0: hang up — drop DTR, keep the divisor.
                let mcr = u.modem_control() & !MCR_DTR;
                u.set_modem_control(mcr);
            } else {
                u.set_baud(baud);
            }
        }
        let data_bits = match cflag & CSIZE {
            0x00 => 5,
            0x10 => 6,
            0x20 => 7,
            _ => 8,
        };
        let parity = if cflag & PARENB == 0 {
            Parity::None
        } else if cflag & CMSPAR != 0 {
            if cflag & PARODD != 0 {
                Parity::Mark
            } else {
                Parity::Space
            }
        } else if cflag & PARODD != 0 {
            Parity::Odd
        } else {
            Parity::Even
        };
        u.set_line(data_bits, parity, if cflag & CSTOPB != 0 { 2 } else { 1 });
    }

    /// Enable the FIFOs with the given RX trigger level (one of the
    /// FCR_TRIGGER_* constants). Resets both FIFOs, like Linux's
    /// `serial8250_do_set_termios` FIFO setup.
    pub fn enable_fifo(&self, trigger: u8) {
        self.write(
            IIR_FCR,
            FCR_ENABLE | FCR_RX_RESET | FCR_TX_RESET | (trigger & 0xc0),
        );
    }

    /// Interrupt Identification Register — the pending-source decode.
    pub fn interrupt_id(&self) -> u8 {
        self.read(IIR_FCR)
    }

    /// Interrupt Enable Register (DLAB=0 view).
    pub fn interrupt_enable(&self) -> u8 {
        self.read(IER_DLM)
    }

    /// Set the Interrupt Enable Register mask (IER_* bits).
    pub fn set_interrupt_enable(&self, mask: u8) {
        self.write(IER_DLM, mask & 0x0f);
    }

    /// Arm received-data + line-status IRQs on this port. MCR.OUT2
    /// must already be set (init does it) or the IRQ never reaches
    /// the bus. THRE IRQs stay off — TX is polled.
    pub fn enable_rx_irq(&self) {
        self.set_interrupt_enable(IER_RDA | IER_RLS);
    }

    /// Line Status Register (read clears OE/PE/FE/BI).
    pub fn line_status(&self) -> u8 {
        self.read(LSR)
    }

    /// Modem Status Register (read clears the delta bits).
    pub fn modem_status(&self) -> u8 {
        self.read(MSR)
    }

    /// Modem Control Register (readable on the 16550).
    pub fn modem_control(&self) -> u8 {
        self.read(MCR)
    }

    /// Set the Modem Control Register (DTR/RTS/OUT1/OUT2/LOOP).
    pub fn set_modem_control(&self, value: u8) {
        self.write(MCR, value);
    }

    /// Scratch register (R/W, no serial function — presence probe).
    pub fn scratch(&self) -> u8 {
        self.read(SCR)
    }

    /// Set the scratch register.
    pub fn set_scratch(&self, value: u8) {
        self.write(SCR, value);
    }

    /// Hold TX in spacing (break condition) while `on`.
    pub fn set_break(&self, on: bool) {
        let lcr = self.read(LCR);
        self.write(
            LCR,
            if on {
                lcr | LCR_BREAK
            } else {
                lcr & !LCR_BREAK
            },
        );
    }

    /// Modem lines as Linux TIOCM_* bits: DTR/RTS from MCR, CTS/DSR/
    /// RI/DCD from MSR.
    pub fn tiocm_get(&self) -> u32 {
        let mcr = self.modem_control();
        let msr = self.modem_status();
        let mut bits = 0u32;
        if mcr & MCR_DTR != 0 {
            bits |= TIOCM_DTR;
        }
        if mcr & MCR_RTS != 0 {
            bits |= TIOCM_RTS;
        }
        if msr & MSR_CTS != 0 {
            bits |= TIOCM_CTS;
        }
        if msr & MSR_DCD != 0 {
            bits |= TIOCM_CAR;
        }
        if msr & MSR_RI != 0 {
            bits |= TIOCM_RNG;
        }
        if msr & MSR_DSR != 0 {
            bits |= TIOCM_DSR;
        }
        bits
    }

    /// Set/clear the DTR/RTS output lines from TIOCM_* bits
    /// (TIOCMSET/TIOCMBIS/TIOCMBIC share this helper).
    pub fn tiocm_set(&self, set_bits: u32, clear_bits: u32) {
        let mut mcr = self.modem_control();
        if set_bits & TIOCM_DTR != 0 {
            mcr |= MCR_DTR;
        }
        if clear_bits & TIOCM_DTR != 0 {
            mcr &= !MCR_DTR;
        }
        if set_bits & TIOCM_RTS != 0 {
            mcr |= MCR_RTS;
        }
        if clear_bits & TIOCM_RTS != 0 {
            mcr &= !MCR_RTS;
        }
        self.set_modem_control(mcr);
    }

    /// Linux `struct serial_struct` fields userspace reads through
    /// TIOCGSERIAL: (type, line, port, irq, xmit_fifo_size,
    /// baud_base, divisor). Type 4 = PORT_16550A.
    pub fn serial_info(&self) -> (u32, u32, u32, u32, u32, u32, u16) {
        let irq = if self.base == COM2 {
            COM2_IRQ
        } else {
            COM1_IRQ
        };
        (4, 0, self.base as u32, irq, 16, 115200, self.divisor())
    }

    /// One received byte if the FIFO has one — polled, no IRQs.
    /// Under `-serial stdio` host keystrokes land here, so this is
    /// the serial-console input path the tty ldisc drains per tick.
    /// LSR error bits are accounted, never silently swallowed.
    pub fn get_byte(&mut self) -> Option<u8> {
        if DLAB_HELD.load(Ordering::Acquire) != 0 {
            return None;
        }
        unsafe {
            let lsr = inb(self.base + LSR);
            note_line_errors(lsr);
            (lsr & LSR_DR != 0).then(|| inb(self.base + RBR_THR_DLL))
        }
    }

    fn put_byte(&mut self, byte: u8) {
        unsafe {
            let mut spins = 0u32;
            while inb(self.base + LSR) & LSR_THRE == 0 && spins < 100_000 {
                spins += 1;
            }
            outb(self.base + RBR_THR_DLL, byte);
        }
    }

    /// Write bytes, expanding `\n` to `\r\n` like the console's
    /// OPOST/ONLCR. Returns the byte count handed to the UART.
    pub fn write_bytes(&mut self, bytes: &[u8]) -> usize {
        for &b in bytes {
            if b == b'\n' {
                self.put_byte(b'\r');
            }
            self.put_byte(b);
        }
        bytes.len()
    }
}

impl Write for Uart16550 {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        self.write_bytes(s.as_bytes());
        Ok(())
    }
}

/// IRQ handler for the UART vector (0xf8): decode IIR and drain the
/// RX FIFO into the ring the tty pump feeds to the ldisc. Idempotent
/// drain — a deferred re-run loses no events. Bounded: at most 64
/// IIR decodes per IRQ so a stuck line can't livelock the CPU.
/// ISA IRQ3 (COM2) shares this vector: the handler probes COM2 too
/// and drains any self-test byte into the COM2 ring. COM2 only ever
/// asserts while the loopback self-test has its RX IRQ armed.
pub fn on_irq() {
    let u = unsafe { Uart16550::new(COM1) };
    for _ in 0..64 {
        let iir = u.interrupt_id();
        if iir & IIR_NO_INT != 0 {
            break;
        }
        match iir & IIR_ID_MASK {
            IIR_ID_RLS => {
                // Line status: reading LSR clears the source; any
                // bytes already in the FIFO still need draining.
                let lsr = u.line_status();
                note_line_errors(lsr);
                drain_rx_into(&u, rx_ring_push);
            }
            IIR_ID_RDA => drain_rx_into(&u, rx_ring_push),
            IIR_ID_THRE => {
                // TX-empty: we poll TX, nothing to do — reading IIR
                // already cleared it.
            }
            _ => {
                // Modem status: reading MSR clears the source.
                let _ = u.modem_status();
            }
        }
    }
    // COM2 probe: one IIR read when idle; a pending interrupt means
    // the self-test armed it — drain to the self-test ring and clear
    // the modem source so the line de-asserts.
    let u2 = unsafe { Uart16550::new(COM2) };
    if u2.interrupt_id() & IIR_NO_INT == 0 {
        drain_rx_into(&u2, com2_ring_push);
        let _ = u2.modem_status();
    }
}

/// Drain the RX FIFO through `push`. Skips the RBR read while a
/// divisor change holds DLAB (see DLAB_HELD) — the IRQ stays pending
/// and re-fires once DLAB clears.
fn drain_rx_into(u: &Uart16550, push: fn(u8)) {
    if DLAB_HELD.load(Ordering::Acquire) != 0 {
        return;
    }
    for _ in 0..16 {
        let lsr = u.line_status();
        note_line_errors(lsr);
        if lsr & LSR_DR == 0 {
            break;
        }
        // SAFETY: LSR_DR was set and DLAB is clear, so offset 0 is RBR.
        let b = unsafe { inb(u.base + RBR_THR_DLL) };
        push(b);
    }
}

/// Loopback self-test outcome for one port.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct LoopbackReport {
    pub present: bool,
    pub divisor_ok: bool,
    pub scratch_ok: bool,
    pub fifo_ok: bool,
    pub loopback_ok: bool,
    pub modem_loop_ok: bool,
    /// A looped-back byte arrived through the shared 0xf8 IRQ path
    /// (false when the IOAPIC route for IRQ3 is missing — the byte
    /// then sits in RBR and the poll phase already proved the FIFO).
    pub irq_ok: bool,
}

impl LoopbackReport {
    pub fn passed(&self) -> bool {
        self.present
            && self.divisor_ok
            && self.scratch_ok
            && self.fifo_ok
            && self.loopback_ok
            && self.modem_loop_ok
            && self.irq_ok
    }
}

/// Internal-loopback self-test of a UART that is NOT the console:
/// divisor-latch readback, scratch readback, FIFO enable (IIR bits
/// 7:6), one looped-back byte, and modem-loopback (DTR->DSR,
/// RTS->CTS). Every wait is bounded; a missing port fails the SCR
/// probe and returns `present: false` without touching anything else.
/// The port is left quiescent (IER 0, FIFOs off, MCR 0, 115200 8N1).
pub fn selftest(base: u16) -> LoopbackReport {
    let u = unsafe { Uart16550::new(base) };
    let mut rep = LoopbackReport {
        present: false,
        divisor_ok: false,
        scratch_ok: false,
        fifo_ok: false,
        loopback_ok: false,
        modem_loop_ok: false,
        irq_ok: false,
    };
    if !u.probe() {
        return rep;
    }
    rep.present = true;
    rep.scratch_ok = true; // probe() is two SCR readbacks already
                           // Divisor latch: program 12 (9600 baud), read it back both as
                           // the latch value and as the derived baud rate.
    u.set_divisor(12);
    rep.divisor_ok = u.divisor() == 12 && u.baud() == 9600;
    u.set_divisor(1);
    // FIFOs on: IIR bits 7:6 must read back 1.
    u.enable_fifo(FCR_TRIGGER_14);
    rep.fifo_ok = u.interrupt_id() & IIR_FIFO_ENABLED == IIR_FIFO_ENABLED;
    // Loopback: TX feeds RX internally, MCR outputs feed MSR inputs.
    // Drain any stale RX byte first so the readback is ours.
    u.set_interrupt_enable(0);
    u.set_modem_control(MCR_LOOP | MCR_DTR | MCR_RTS | MCR_OUT2);
    let _ = u.line_status();
    // Bounded: the FIFO holds at most 16 bytes; a DR bit that never
    // clears is broken hardware, not a reason to hang the boot.
    for _ in 0..16 {
        if u.line_status() & LSR_DR == 0 {
            break;
        }
        let _ = u.read(RBR_THR_DLL);
    }
    u.write(RBR_THR_DLL, 0x5a);
    let mut spins = 0u32;
    while u.line_status() & LSR_DR == 0 && spins < 100_000 {
        spins += 1;
    }
    if u.line_status() & LSR_DR != 0 {
        rep.loopback_ok = u.read(RBR_THR_DLL) == 0x5a;
    }
    let msr = u.modem_status();
    rep.modem_loop_ok = msr & (MSR_DSR | MSR_CTS) == (MSR_DSR | MSR_CTS);
    // IRQ delivery: arm received-data IRQs (MCR.OUT2 is already set
    // from the loopback phase) and loop one more byte back — the
    // shared 0xf8 handler must deliver it to the self-test ring.
    // The caller runs this self-test after the IOAPIC routes are
    // live; without the IRQ3 route the byte never arrives and
    // irq_ok stays false (poll already proved the FIFO above).
    // IF is on here (boot IRQs flow) and the BKL trylock in the IRQ
    // path succeeds on this cpu, so no deferred-work wait applies.
    let before = com2_irq_count();
    u.set_interrupt_enable(IER_RDA);
    // The IER readback must show exactly what was armed — a wrong
    // mask here would mean the IRQ never fires at all, so skip the
    // wait (but still fall through to the shared quiesce below).
    if u.interrupt_enable() & 0x0f == IER_RDA {
        u.write(RBR_THR_DLL, 0xa6);
        // Bounded wait for the IRQ round-trip: loopback RX is near
        // instant in QEMU, but a modeled char-time delay is ~90 us at
        // 115200 baud, so 2M spins is generous without ever hanging.
        let mut spins = 0u32;
        while com2_irq_count() == before && spins < 2_000_000 {
            spins += 1;
            core::hint::spin_loop();
        }
        if com2_irq_count() != before {
            rep.irq_ok = com2_irq_pop() == Some(0xa6);
        }
    }
    // Drain anything the IRQ path didn't take, so the quiesce below
    // leaves no stale byte behind.
    for _ in 0..16 {
        if u.line_status() & LSR_DR == 0 {
            break;
        }
        let _ = u.read(RBR_THR_DLL);
    }
    while com2_irq_pop().is_some() {}
    // Leave the port quiescent: IRQs off, FIFOs off, MCR clear,
    // divisor 1, 8N1 — the state init() would have left, minus OUT2.
    u.set_interrupt_enable(0);
    u.set_modem_control(0);
    u.write(IIR_FCR, 0);
    u.set_divisor(1);
    u.set_line(8, Parity::None, 1);
    u.set_scratch(0);
    rep
}
