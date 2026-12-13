//! kbd — i8042 PS/2 keyboard: IRQ1 -> scancode ring -> key events.
//!
//! The handler path stays tiny: check the output-buffer-full flag, read
//! the scancode byte, push it into a lock-free SPSC ring, EOI. All decode
//! (set-1 make/break codes, shift state, E0 prefix) happens consumer-side
//! in `poll`, so the IRQ handler is a few dozen instructions.
//!
//! Ring safety: single producer (the IRQ handler, which runs serialized
//! by the interrupt gate) and single consumer (`poll`). Byte writes are
//! Relaxed, head/tail indices Release/Acquire — the standard SPSC ring.

use crate::pio::{inb, outb};
use core::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};

const CMD: u16 = 0x64; // i8042 status(read)/command(write)
const DATA: u16 = 0x60; // i8042 data port
const STS_OBF: u8 = 0x01; // output buffer full — a byte waits at DATA
const STS_IBF: u8 = 0x02; // input buffer full — controller busy
const STS_AUX: u8 = 0x20; // output byte belongs to PS/2 AUX (mouse) port

/// IRQs seen on the keyboard vector.
pub static IRQS: AtomicU64 = AtomicU64::new(0);
/// Keys successfully decoded (consumer side).
pub static DECODED: AtomicU64 = AtomicU64::new(0);

const RING_SIZE: usize = 64;
static RING: [core::sync::atomic::AtomicU8; RING_SIZE] =
    [const { core::sync::atomic::AtomicU8::new(0) }; RING_SIZE];
static HEAD: AtomicUsize = AtomicUsize::new(0); // producer index
static TAIL: AtomicUsize = AtomicUsize::new(0); // consumer index
static SHIFT: AtomicBool = AtomicBool::new(false);
static E0: AtomicBool = AtomicBool::new(false);

/// Decoded-escape output queue: extended keys (arrows, F-keys, nav)
/// emit multi-byte xterm sequences that poll drains one byte at a
/// time before consuming the scancode ring. Consumer-side only.
const OUTQ_SIZE: usize = 24;
static mut OUTQ: [u8; OUTQ_SIZE] = [0; OUTQ_SIZE];
static mut OUTQ_LEN: usize = 0;

/// evdev record: (sec, usec, type, code, value), timestamped at push
/// from the tick clock (the same monotonic source as user::now, so a
/// record's stamp is its queue time, not its read time — Linux
/// stamps at input_event() time). Linux always terminates a key
/// packet with EV_SYN/SYN_REPORT, so the ring stores the SYN as its
/// own entry: a 24-byte read then returns exactly one record, and a
/// 48-byte read returns a whole key packet.
const EVR_SIZE: usize = 128;
const EV_SYN: u16 = 0;
const EV_KEY: u16 = 1;
const EV_MSC: u16 = 4;
const EV_LED: u16 = 0x11;
const SYN_REPORT: u16 = 0;
const KEY_MAX: usize = 0x2ff;
const LED_MAX: usize = 0x0f;
static mut EVR: [(u64, u64, u16, u16, i32); EVR_SIZE] = [(0, 0, 0, 0, 0); EVR_SIZE];
static mut EVR_LEN: usize = 0;

/// Live key state, EVIOCGKEY layout: bit `code` of a 768-bit mask
/// (KEY_MAX 0x2ff → 12 u64s, 96 bytes). Set on press/repeat, cleared
/// on release — the same state input_dev->key[] carries upstream.
static mut KEY_STATE: [u64; 12] = [0; 12];
/// Live LED state, EVIOCGLED layout: bit per LED_* (NUM 0, CAPS 1,
/// SCROLL 2, … up to LED_MAX 0x0f — hence u16, not u8: a u8 shift
/// by a code above 7 would panic in debug builds). Written by
/// EV_LED injection and by the virtio device.
static mut LED_STATE: u16 = 0;
/// Autorepeat delay/period (ms), EVIOCGREP/EVIOCSREP. Defaults are
/// upstream's (250, 33); the driver never repeats on its own — these
/// are reported state only, like atkbd's.
static mut REP: [u32; 2] = [250, 33];

/// Device capabilities, installed by the virtio-input probe from the
/// device's own config (EVBITS/KEYBITS/LEDBITS selects) when present,
/// else the PS/2 fallback below. EVIOCGBIT answers come from here,
/// never from a hardcoded table in the ioctl path.
static mut CAP_NAME: [u8; 64] = [0; 64];
static mut CAP_NAME_LEN: usize = 0;
static mut CAP_ID: (u16, u16, u16, u16) = (0x11, 1, 1, 1); // BUS_I8042, vendor 1, product 1, version 1
static mut CAP_EV: [u8; 4] = [0x03, 0, 0x12, 0]; // EV_SYN|EV_KEY, EV_LED, EV_REP
static mut CAP_LED: [u8; 2] = [0x07, 0]; // NUM|CAPS|SCROLL

/// PS/2 fallback keybits: every keycode the set-1/E0 decoder can
/// emit (1..=0x46 plain incl. Caps/Num/Scroll, 0x57..=0x58 F11/F12,
/// 0x60..=0x6f E0 keypad/nav, 125/126 meta). Computed, not tabled.
const fn default_keybits() -> [u8; 96] {
    let mut b = [0u8; 96];
    let mut i = 0usize;
    while i < 5 {
        let (lo, hi) = match i {
            0 => (1usize, 0x46usize),
            1 => (0x57usize, 0x58usize),
            2 => (96usize, 111usize),
            3 => (125usize, 125usize),
            _ => (126usize, 126usize),
        };
        let mut c = lo;
        while c <= hi {
            b[c / 8] |= 1u8 << (c % 8);
            c += 1;
        }
        i += 1;
    }
    b
}
static mut CAP_KEY: [u8; 96] = default_keybits();

/// Install device-reported capabilities (virtio-input config). A
/// short/empty bitmap keeps the PS/2 fallback for that bitmap.
pub fn ev_set_caps(name: &[u8], id: (u16, u16, u16, u16), ev: &[u8], key: &[u8], led: &[u8]) {
    unsafe {
        let n = name.len().min(63);
        // SAFETY: n <= 63 < 64, single-threaded boot-time init.
        core::ptr::copy_nonoverlapping(name.as_ptr(), core::ptr::addr_of_mut!(CAP_NAME).cast(), n);
        CAP_NAME_LEN = n;
        CAP_ID = id;
        if ev.len() >= 4 {
            core::ptr::copy_nonoverlapping(ev.as_ptr(), core::ptr::addr_of_mut!(CAP_EV).cast(), 4);
        }
        if key.len() >= 96 {
            core::ptr::copy_nonoverlapping(key.as_ptr(), core::ptr::addr_of_mut!(CAP_KEY).cast(), 96);
        }
        if led.len() >= 2 {
            core::ptr::copy_nonoverlapping(led.as_ptr(), core::ptr::addr_of_mut!(CAP_LED).cast(), 2);
        }
    }
}
pub fn ev_name() -> ([u8; 64], usize) {
    unsafe {
        if CAP_NAME_LEN == 0 {
            // No virtio device reported a name: the PS/2 fallback.
            let mut n = [0u8; 64];
            n[..20].copy_from_slice(b"Rustux PS/2 keyboard");
            return (n, 20);
        }
        (CAP_NAME, CAP_NAME_LEN)
    }
}
pub fn ev_id() -> (u16, u16, u16, u16) {
    unsafe { CAP_ID }
}
pub fn ev_evbits() -> [u8; 4] {
    unsafe { CAP_EV }
}
pub fn ev_keybits() -> [u8; 96] {
    unsafe { CAP_KEY }
}
pub fn ev_ledbits() -> [u8; 2] {
    unsafe { CAP_LED }
}
pub fn ev_led() -> u16 {
    unsafe { LED_STATE }
}
pub fn ev_rep() -> [u32; 2] {
    unsafe { REP }
}
pub fn ev_set_rep(delay: u32, period: u32) {
    unsafe {
        REP = [delay, period];
    }
}
pub fn ev_key_state() -> [u64; 12] {
    unsafe { KEY_STATE }
}

fn ev_stamp() -> (u64, u64) {
    let t = crate::apic::TICKS.load(Ordering::Relaxed);
    (t / 100, (t % 100) * 10_000)
}

fn ev_push_rec(ty: u16, code: u16, val: i32) {
    unsafe {
        if EVR_LEN < EVR_SIZE {
            let (sec, usec) = ev_stamp();
            EVR[EVR_LEN] = (sec, usec, ty, code, val);
            EVR_LEN += 1;
        }
    }
}

fn key_state_set(code: u16, val: i32) {
    let c = code as usize;
    if c > KEY_MAX {
        return;
    }
    unsafe {
        if val == 0 {
            KEY_STATE[c / 64] &= !(1u64 << (c % 64));
        } else {
            KEY_STATE[c / 64] |= 1u64 << (c % 64);
        }
    }
}

/// Push one PS/2 key event and its SYN_REPORT terminator (the
/// input-core input_sync() the PS/2 path has no device to supply).
/// Drops the whole pair when fewer than two slots are free, so a
/// reader never sees a KEY without its SYN.
fn ev_push(code: u16, val: u8) {
    unsafe {
        if EVR_LEN + 2 > EVR_SIZE {
            return;
        }
    }
    key_state_set(code, val as i32);
    ev_push_rec(EV_KEY, code, val as i32);
    ev_push_rec(EV_SYN, SYN_REPORT, 0);
}

/// External key events — the virtio-input driver feeds the same
/// ring the PS/2 decoder does (Linux merges every keyboard into
/// the evdev stream the same way). The device stream already
/// carries its own EV_SYN records (QEMU emits one per event), so
/// EV_KEY is queued bare here — the drain appends a trailing SYN
/// if a batch ends without one (input_sync-after-batch).
pub fn ev_push_ext(ty: u16, code: u16, val: i32) {
    match ty {
        EV_KEY => {
            if code as usize > KEY_MAX || !(0..=2).contains(&val) {
                return;
            }
            key_state_set(code, val);
            ev_push_rec(EV_KEY, code, val);
        }
        EV_SYN => {
            if code > 2 {
                return;
            }
            ev_push_rec(EV_SYN, code, 0);
        }
        EV_MSC => ev_push_rec(EV_MSC, code, val),
        EV_LED => {
            if code as usize > LED_MAX || !(0..=1).contains(&val) {
                return;
            }
            unsafe {
                if val != 0 {
                    LED_STATE |= 1u16 << code;
                } else {
                    LED_STATE &= !(1u16 << code);
                }
            }
            ev_push_rec(EV_LED, code, val);
        }
        _ => {} // EV_REL/EV_ABS and the rest: no such device here
    }
}

/// Set-1 scancode (+0x100 for E0) -> Linux input-event keycode, or
/// None when the decoder cannot emit that scancode. Mirrors the
/// tables poll() uses, so EVIOCGKEYCODE and the event stream agree.
pub fn ev_keycode(scancode: u32) -> Option<u16> {
    if scancode & 0x100 != 0 {
        return match (scancode & 0xff) as u8 {
            0x1c | 0x1d | 0x35 | 0x38 | 0x47 | 0x48 | 0x49 | 0x4b | 0x4d | 0x4f | 0x50 | 0x51
            | 0x52 | 0x53 | 0x5b | 0x5c => Some(ev_e0((scancode & 0xff) as u8)),
            _ => None,
        };
    }
    let c = scancode as u8;
    if (1..=0x46).contains(&c) || (0x57..=0x58).contains(&c) {
        Some(c as u16)
    } else {
        None
    }
}

/// Queued evdev records — the blocking read checks this before
/// sleeping so a key that arrives mid-check can't strand it.
/// Drains the virtio-input eventq first so callers see device
/// events without a separate pump hook.
pub fn ev_len() -> usize {
    crate::virtio::vinput_drain();
    unsafe { EVR_LEN }
}

/// Pointer evdev ring: (type, code, value) triples for
/// /dev/input/event1 — EV_ABS/EV_REL payloads are 32-bit, which
/// EVR's (keycode, u8) shape can't express. Head/tail ring (not the
/// shift-down array): pointer motion batches are dense and a memcpy
/// per pop would not scale. Same producer (vinput drain, consumer
/// context) / consumer (evdev read, syscall context) discipline as
/// EVR. Overflow drops the oldest events like Linux's evdev client
/// buffer (SYN_DROPPED territory — QEMU batches are small enough
/// that overflow is not expected in practice).
const PEV_SIZE: usize = 256;
static mut PEV: [(u16, u16, i32); PEV_SIZE] = [(0, 0, 0); PEV_SIZE];
static mut PEV_HEAD: usize = 0;
static mut PEV_TAIL: usize = 0;

/// Push one raw device record onto the pointer ring. Called from
/// vinput_drain for every virtio-tablet event type.
pub fn ptr_ev_push(ty: u16, code: u16, val: i32) {
    unsafe {
        let next = (*core::ptr::addr_of!(PEV_HEAD) + 1) % PEV_SIZE;
        if next == *core::ptr::addr_of!(PEV_TAIL) {
            // Full: drop the oldest like evdev buffer overrun.
            *core::ptr::addr_of_mut!(PEV_TAIL) =
                (*core::ptr::addr_of!(PEV_TAIL) + 1) % PEV_SIZE;
        }
        let h = *core::ptr::addr_of!(PEV_HEAD);
        (*core::ptr::addr_of_mut!(PEV))[h] = (ty, code, val);
        *core::ptr::addr_of_mut!(PEV_HEAD) = next;
    }
}

/// Queued pointer records — drains the virtio-input eventq first,
/// same contract as ev_len.
pub fn ptr_ev_len() -> usize {
    crate::virtio::vinput_drain();
    unsafe {
        (*core::ptr::addr_of!(PEV_HEAD) + PEV_SIZE - *core::ptr::addr_of!(PEV_TAIL)) % PEV_SIZE
    }
}

/// /dev/input/event1 read source — one (type, code, value) or None.
pub fn ptr_ev_pop() -> Option<(u16, u16, i32)> {
    unsafe {
        let t = *core::ptr::addr_of!(PEV_TAIL);
        if t == *core::ptr::addr_of!(PEV_HEAD) {
            return None;
        }
        let e = (*core::ptr::addr_of!(PEV))[t];
        *core::ptr::addr_of_mut!(PEV_TAIL) = (t + 1) % PEV_SIZE;
        Some(e)
    }
}

/// /dev/input/event0 read source — one stamped record or None.
pub fn ev_pop() -> Option<(u64, u64, u16, u16, i32)> {
    unsafe {
        if EVR_LEN == 0 {
            return None;
        }
        let e = EVR[0];
        core::ptr::copy(
            core::ptr::addr_of!(EVR)
                .cast::<(u64, u64, u16, u16, i32)>()
                .add(1),
            core::ptr::addr_of_mut!(EVR).cast::<(u64, u64, u16, u16, i32)>(),
            EVR_LEN - 1,
        );
        EVR_LEN -= 1;
        Some(e)
    }
}
/// E0 extended make code -> Linux input-event keycode.
fn ev_e0(code: u8) -> u16 {
    match code {
        0x1c => 96,  // KEY_KPENTER
        0x1d => 97,  // KEY_RIGHTCTRL
        0x35 => 98,  // KEY_KPSLASH
        0x38 => 100, // KEY_RIGHTALT
        0x47 => 102, // KEY_HOME
        0x48 => 103, // KEY_UP
        0x49 => 104, // KEY_PAGEUP
        0x4b => 105, // KEY_LEFT
        0x4d => 106, // KEY_RIGHT
        0x4f => 107, // KEY_END
        0x50 => 108, // KEY_DOWN
        0x51 => 109, // KEY_PAGEDOWN
        0x52 => 110, // KEY_INSERT
        0x53 => 111, // KEY_DELETE
        0x5b => 125, // KEY_LEFTMETA
        0x5c => 126, // KEY_RIGHTMETA
        _ => code as u16,
    }
}

/// IRQ handler — called from apic::irq_dispatch on the keyboard vector.
/// Reads OBF-guarded data so a spurious vector can't fabricate a key.
pub fn on_irq() {
    IRQS.fetch_add(1, Ordering::Relaxed);
    let irq = crate::pio::irq_save();
    // SAFETY: i8042 ports are fixed hardware addresses; irq_save
    // serializes `poll()`'s opportunistic call against `IRQ_KBD`.
    unsafe {
        let sts = inb(CMD);
        if sts & STS_OBF == 0 {
            crate::pio::irq_restore(irq);
            return;
        }
        let code = inb(DATA);
        if sts & STS_AUX != 0 {
            crate::pio::irq_restore(irq);
            return; // drain AUX/mouse packet byte without polluting kbd ring
        }
        let head = HEAD.load(Ordering::Relaxed);
        let next = (head + 1) % RING_SIZE;
        if next != TAIL.load(Ordering::Acquire) {
            RING[head].store(code, Ordering::Relaxed);
            HEAD.store(next, Ordering::Release);
        }
        crate::pio::irq_restore(irq);
    }
}

/// Wait for the input buffer to drain before writing to DATA; bounded so
/// a misbehaving/absent controller can't hang the boot.
fn ibf_clear() -> bool {
    for _ in 0..100_000u32 {
        // SAFETY: fixed port.
        if unsafe { inb(CMD) } & STS_IBF == 0 {
            return true;
        }
    }
    false
}

/// Wait for output data; bounded for the same reason.
fn obf_set() -> bool {
    for _ in 0..100_000u32 {
        if unsafe { inb(CMD) } & STS_OBF != 0 {
            return true;
        }
    }
    false
}

/// Send a byte to the keyboard itself and consume its ACK.
fn kbd_write(v: u8) -> bool {
    if !ibf_clear() {
        return false;
    }
    unsafe {
        outb(DATA, v);
    }
    // Keyboard replies 0xfa (ACK) for commands; bounded wait.
    if !obf_set() {
        return false;
    }
    unsafe { inb(DATA) == 0xfa }
}

/// Flush the output buffer, enable the keyboard IRQ bit in the controller
/// command byte, and tell the keyboard to scan. Returns false when the
/// controller doesn't answer — the boot proceeds keyboardless.
pub fn init() -> bool {
    unsafe {
        // Drain anything the firmware left in the output buffer.
        for _ in 0..64 {
            if inb(CMD) & STS_OBF == 0 {
                break;
            }
            let _ = inb(DATA);
        }
        // Command byte: set bit 0 (KBD port interrupt enable) and CLEAR
        // bit 4 — that's the keyboard-interface clock-disable flag; if
        // firmware left the port disabled, enabling its IRQ bit alone
        // produces nothing. Preserve the rest (translation/aux bits).
        outb(CMD, 0x20); // read command byte
        if !obf_set() {
            return false;
        }
        let cmd = (inb(DATA) | 0x01) & !0x10;
        outb(CMD, 0x60); // write command byte
        if !ibf_clear() {
            return false;
        }
        outb(DATA, cmd);
    }
    kbd_write(0xf4) // enable scanning; keyboard ACKs
}

/// Pop one decoded key, or None. Consumes raw scancodes from the ring:
/// break codes (bit 7) update shift state, E0-prefixed bytes are skipped
/// (extended keys unmapped for now), plain make codes map through the
/// set-1 tables.
pub fn poll() -> Option<char> {
    // IRQ1 is the normal path, but some firmware never asserts the ISA
    // IRQ1 line even though the i8042 is armed (command byte 0x67 read
    // back) and the IOAPIC GSI1 entry reads back correctly programmed
    // (vec 0xf2, unmasked, edge/active-high). Poll the controller here
    // as well — this runs at the 100 Hz tick, so a keypress is picked
    // up within 10 ms regardless. One status read when idle.
    // SAFETY: fixed i8042 ports; on_irq is OBF-guarded.
    if unsafe { inb(CMD) } & STS_OBF != 0 {
        on_irq();
    }
    // Drain queued escape-sequence bytes first (arrows/F-keys/nav).
    unsafe {
        let l = OUTQ_LEN;
        if l > 0 {
            let q = core::ptr::addr_of_mut!(OUTQ) as *mut u8;
            let b = *q;
            core::ptr::copy(q.add(1), q, l - 1);
            OUTQ_LEN = l - 1;
            return Some(b as char);
        }
    }
    loop {
        let tail = TAIL.load(Ordering::Relaxed);
        if tail == HEAD.load(Ordering::Acquire) {
            return None;
        }
        let code = RING[tail].load(Ordering::Relaxed);
        TAIL.store((tail + 1) % RING_SIZE, Ordering::Release);

        if code == 0xe0 {
            E0.store(true, Ordering::Relaxed);
            continue;
        }
        if E0.swap(false, Ordering::Relaxed) {
            // Extended code → evdev press/release AND, on make only,
            // the tty's xterm escape sequence (tty stays press-only).
            ev_push(ev_e0(code & 0x7f), (code & 0x80 == 0) as u8);
            if code & 0x80 == 0 {
                if let Some(seq) = e0_seq(code) {
                    // SAFETY: consumer-side static queue, single CPU.
                    unsafe {
                        let l = OUTQ_LEN;
                        let k = seq.len().min(OUTQ_SIZE - l);
                        core::ptr::copy_nonoverlapping(
                            seq.as_ptr(),
                            (core::ptr::addr_of_mut!(OUTQ) as *mut u8).add(l),
                            k,
                        );
                        OUTQ_LEN = l + k;
                        if k > 0 {
                            DECODED.fetch_add(1, Ordering::Relaxed);
                        }
                    }
                }
            }
            continue;
        }
        if code & 0x80 != 0 {
            // Break code — evdev gets the release; only shift release
            // matters for echoing.
            ev_push((code & 0x7f) as u16, 0);
            if code == 0xaa || code == 0xb6 {
                SHIFT.store(false, Ordering::Relaxed);
            }
            continue;
        }
        // Plain make code — Linux keycodes match set-1 values.
        ev_push(code as u16, 1);
        if code == 0x2a || code == 0x36 {
            SHIFT.store(true, Ordering::Relaxed);
            continue;
        }
        let c = if SHIFT.load(Ordering::Relaxed) {
            SHIFT_MAP.get(code as usize).copied().unwrap_or(0)
        } else {
            NORMAL_MAP.get(code as usize).copied().unwrap_or(0)
        };
        if c == 0 {
            // F1..F10 (0x3b..=0x44) → xterm \e[11~..\e[21~ sequences.
            if (0x3b..=0x44).contains(&code) {
                const F_SEQ: [&[u8]; 10] = [
                    b"\x1b[11~", b"\x1b[12~", b"\x1b[13~", b"\x1b[14~",
                    b"\x1b[15~", b"\x1b[17~", b"\x1b[18~", b"\x1b[19~",
                    b"\x1b[20~", b"\x1b[21~",
                ];
                let seq = F_SEQ[(code - 0x3b) as usize];
                // SAFETY: consumer-side static queue, single CPU.
                unsafe {
                    let l = OUTQ_LEN;
                    let k = seq.len().min(OUTQ_SIZE - l);
                    core::ptr::copy_nonoverlapping(
                        seq.as_ptr(),
                        (core::ptr::addr_of_mut!(OUTQ) as *mut u8).add(l),
                        k,
                    );
                    OUTQ_LEN = l + k;
                    if k > 0 {
                        DECODED.fetch_add(1, Ordering::Relaxed);
                    }
                }
            }
            continue;
        }
        DECODED.fetch_add(1, Ordering::Relaxed);
        return Some(c as char);
    }
}

/// Extended (E0) make code → xterm sequence. CSI forms unless the
/// console reports application-cursor mode (DECSET ?1), which wants
/// SS3 arrows. F-keys/nav always send their fixed sequences.
fn e0_seq(code: u8) -> Option<&'static [u8]> {
    let ss3 = crate::fbcon::app_cursor();
    Some(match code {
        0x48 => if ss3 { b"\x1bOA" } else { b"\x1b[A" },
        0x50 => if ss3 { b"\x1bOB" } else { b"\x1b[B" },
        0x4d => if ss3 { b"\x1bOC" } else { b"\x1b[C" },
        0x4b => if ss3 { b"\x1bOD" } else { b"\x1b[D" },
        0x47 => b"\x1b[H",      // Home
        0x4f => b"\x1b[F",      // End
        0x49 => b"\x1b[5~",     // PgUp
        0x51 => b"\x1b[6~",     // PgDn
        0x52 => b"\x1b[2~",     // Ins
        0x53 => b"\x1b[3~",     // Del
        _ => return None,
    })
}

// Set-1 make-code tables, indexed by scancode (unmapped slots are 0).
// Row order: numbers row, QWERTY row, home row, bottom row, space.
#[rustfmt::skip]
const NORMAL_MAP: [u8; 0x3a] = [
    0,    0x1b, b'1', b'2', b'3', b'4', b'5', b'6', // 0x00-0x07 (0x01 esc)
    b'7', b'8', b'9', b'0', b'-', b'=', 0x08, b'\t', // 0x08-0x0f (0x0e = backspace)
    b'q', b'w', b'e', b'r', b't', b'y', b'u', b'i', // 0x10-0x17
    b'o', b'p', b'[', b']', b'\n',0,    b'a', b's', // 0x18-0x1f (0x1c enter, 0x1d lctrl)
    b'd', b'f', b'g', b'h', b'j', b'k', b'l', b';', // 0x20-0x27
    b'\'',b'`', 0,    b'\\',b'z', b'x', b'c', b'v', // 0x28-0x2f (0x2a lshift)
    b'b', b'n', b'm', b',', b'.', b'/', 0,    b'*', // 0x30-0x37 (0x36 rshift)
    0,    b' ',                                     // 0x38 lalt, 0x39 space
];

#[rustfmt::skip]
const SHIFT_MAP: [u8; 0x3a] = [
    0,    0x1b, b'!', b'@', b'#', b'$', b'%', b'^',
    b'&', b'*', b'(', b')', b'_', b'+', 0x08, b'\t',
    b'Q', b'W', b'E', b'R', b'T', b'Y', b'U', b'I',
    b'O', b'P', b'{', b'}', b'\n',0,    b'A', b'S',
    b'D', b'F', b'G', b'H', b'J', b'K', b'L', b':',
    b'"', b'~', 0,    b'|', b'Z', b'X', b'C', b'V',
    b'B', b'N', b'M', b'<', b'>', b'?', 0,    b'*',
    0,    b' ',
];
