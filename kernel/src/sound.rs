//! ALSA sound core — the major-116 character-device surface.
//!
//! Cards register at boot from virtio-snd probe; everything user
//! space sees (the /dev/snd nodes' minors, the control ioctls, the
//! /proc/asound text) follows Linux's static scheme: minor =
//! card*32 + type (+ device), type 0 = control, 16/24 = PCM
//! playback/capture with 8 device slots each.
//!
//! This rung is the streaming engine: per-substream runtimes
//! (`klib::snd_pcm::Runtime`), the virtio SET_PARAMS/PREPARE/
//! START/STOP control handshake, TX/RX queue I/O with a kernel
//! ring buffer, and the full ALSA PCM ioctl family.

use core::sync::atomic::{AtomicBool, Ordering};

/// Linux's ALSA char major (sound/core.c SNDRV_MAJOR).
pub const MAJOR: u32 = 116;
pub const PLAYBACK: usize = 0;
pub const CAPTURE: usize = 1;

/// SNDRV_CTL_VERSION / SNDRV_PCM_VERSION — the protocol revisions
/// the ioctls report (asound.h SNDRV_PROTOCOL_VERSION(2,0,x)).
pub const CTL_VERSION: u32 = 0x0002_000a;
pub const PCM_VERSION: u32 = 0x0002_0012;

const MINOR_CTL: u64 = 0;
const MINOR_PCM_P: u64 = 16;
const MINOR_PCM_C: u64 = 24;
/// Static minors give each direction 8 PCM devices per card —
/// upstream's snd_minor_static scheme; nids >= 8 can't mint.
pub const MAX_PCM_DEV: u8 = 8;
pub const MAX_CARDS: usize = 4;
pub const MAX_PCMS: usize = 8;

/// One PCM device: up to one substream per direction. id/name are
/// the strings upstream's virtio-snd driver publishes
/// ("virtio-snd" / "VirtIO PCM <nid>").
#[derive(Clone, Copy)]
pub struct SndPcm {
    /// PCM device number — the stream's HDA function node id.
    pub device: u8,
    pub id: [u8; 16],
    pub name: [u8; 80],
    /// [playback, capture] — a direction exists when its stream did.
    pub streams: [bool; 2],
    /// virtio stream ids per direction — the ordinal in the
    /// device's stream table, NOT the nid.
    pub stream_id: [u32; 2],
    /// virtio_snd_pcm_info caps per direction.
    pub caps: [klib::snd_pcm::Caps; 2],
}

impl Default for SndPcm {
    fn default() -> Self {
        SndPcm {
            device: 0,
            id: [0; 16],
            name: [0; 80],
            streams: [false; 2],
            stream_id: [0; 2],
            caps: [klib::snd_pcm::Caps::default(); 2],
        }
    }
}

/// One sound card — the snd_card fields ctl CARD_INFO and the proc
/// files render, plus its PCM device table.
#[derive(Clone, Copy)]
pub struct SndCard {
    pub number: u8,
    /// snd_card id — derived from the driver shortname like
    /// snd_card_set_id (last word, alnum, <=15 chars).
    pub id: [u8; 16],
    pub driver: [u8; 16],
    pub shortname: [u8; 32],
    pub longname: [u8; 80],
    pub mixername: [u8; 80],
    pub components: [u8; 128],
    pub pcms: [SndPcm; MAX_PCMS],
    pub npcms: u8,
}

impl Default for SndCard {
    fn default() -> Self {
        SndCard {
            number: 0,
            id: [0; 16],
            driver: [0; 16],
            shortname: [0; 32],
            longname: [0; 80],
            mixername: [0; 80],
            components: [0; 128],
            pcms: [SndPcm::default(); MAX_PCMS],
            npcms: 0,
        }
    }
}

static mut CARDS: [Option<SndCard>; MAX_CARDS] = [None; MAX_CARDS];
/// Publication flags — a card's fields are written before its slot
/// flips used (Release), readers Acquire. Registration completes
/// during boot before any task exists, so this is belt-and-braces.
static USED: [AtomicBool; MAX_CARDS] = [
    AtomicBool::new(false),
    AtomicBool::new(false),
    AtomicBool::new(false),
    AtomicBool::new(false),
];

/// Live card count — dev_init mints /dev/snd only when > 0.
pub fn card_count() -> usize {
    USED.iter().filter(|u| u.load(Ordering::Acquire)).count()
}

/// Card `n` by number — numbers are slot indices, dense from 0.
pub fn card(n: usize) -> Option<&'static SndCard> {
    let c = unsafe { &*core::ptr::addr_of!(CARDS) };
    c.get(n)?.as_ref().filter(|_| {
        USED.get(n).is_some_and(|u| u.load(Ordering::Acquire))
    })
}

/// Register a fully-built card; returns its number or None when the
/// table is full. Called once per probed sound device at boot.
pub fn register_card(c: SndCard) -> Option<u8> {
    let slot = USED
        .iter()
        .position(|u| !u.load(Ordering::Acquire))?;
    // SAFETY: slot is unused; single-threaded boot probe.
    unsafe {
        (*core::ptr::addr_of_mut!(CARDS))[slot] = Some(c);
    }
    USED[slot].store(true, Ordering::Release);
    Some(slot as u8)
}

/// snd_card_set_id from the shortname: last word, alnum only,
/// <=15 chars (Linux caps card ids at 15 + NUL).
pub fn card_id(shortname: &[u8]) -> [u8; 16] {
    let mut out = [0u8; 16];
    let last = shortname
        .rsplit(|&c| c == b' ')
        .find(|w| !w.is_empty())
        .unwrap_or(b"Card");
    let mut n = 0usize;
    for &c in last {
        if n >= 15 {
            break;
        }
        if c.is_ascii_alphanumeric() {
            out[n] = c;
            n += 1;
        }
    }
    if n == 0 {
        out[..7].copy_from_slice(b"Default");
    }
    out
}

/// Fixed-field string copy — strscpy semantics: truncate, always
/// NUL-terminate (the byte after the last written char stays 0
/// because dst was zeroed).
pub fn cpy(dst: &mut [u8], src: &[u8]) {
    let n = src.len().min(dst.len() - 1);
    dst[..n].copy_from_slice(&src[..n]);
    dst[n..].fill(0);
}

/// Decode a major-116 minor: (card, kind, device). kind 0 =
/// control, 1 = PCM playback, 2 = PCM capture — the kind space is
/// NOT the PLAYBACK/CAPTURE stream indices (those are 0/1 and would
/// collide with ctl). PCM minors additionally require the device
/// and direction to have probed, like upstream's snd_minor lookup.
pub fn minor_decode(minor: u64) -> Option<(usize, u8, u8)> {
    let card_n = (minor / 32) as usize;
    let t = minor % 32;
    if card_n >= MAX_CARDS || card(card_n).is_none() {
        return None;
    }
    match t {
        MINOR_CTL => Some((card_n, 0, 0)),
        t if (MINOR_PCM_P..MINOR_PCM_P + MAX_PCM_DEV as u64).contains(&t) => {
            let d = (t - MINOR_PCM_P) as u8;
            let p = pcm(card_n, d)?;
            if !p.streams[PLAYBACK] {
                return None;
            }
            Some((card_n, 1, d))
        }
        t if (MINOR_PCM_C..MINOR_PCM_C + MAX_PCM_DEV as u64).contains(&t) => {
            let d = (t - MINOR_PCM_C) as u8;
            let p = pcm(card_n, d)?;
            if !p.streams[CAPTURE] {
                return None;
            }
            Some((card_n, 2, d))
        }
        _ => None,
    }
}

/// The PCM record for (card, device) — a direction exists only
/// when its stream probed.
pub fn pcm(card_n: usize, device: u8) -> Option<&'static SndPcm> {
    let c = card(card_n)?;
    c.pcms[..c.npcms as usize].iter().find(|p| p.device == device)
}

/// snd_pcm_next: the lowest PCM device number above `after`,
/// or -1 when none remains.
pub fn pcm_next(card_n: usize, after: i32) -> i32 {
    let Some(c) = card(card_n) else { return -1 };
    c.pcms[..c.npcms as usize]
        .iter()
        .map(|p| p.device as i32)
        .filter(|&d| d > after)
        .min()
        .unwrap_or(-1)
}

/// Pack struct snd_pcm_info (288 bytes) for a stream — the ctl
/// PCM_INFO payload. subdevices_count is 1 and avail counts
/// unopened substreams (0 while this substream is open).
pub fn pcm_info_bytes(
    c: &SndCard,
    p: &SndPcm,
    stream: usize,
    avail: u32,
) -> [u8; 288] {
    let mut b = [0u8; 288];
    b[0..4].copy_from_slice(&(p.device as u32).to_le_bytes());
    // subdevice @4 stays 0 — one substream per direction.
    b[8..12].copy_from_slice(&(stream as u32).to_le_bytes());
    b[12..16].copy_from_slice(&(c.number as u32).to_le_bytes());
    cpy(&mut b[16..80], &p.id);
    cpy(&mut b[80..160], &p.name);
    cpy(&mut b[160..192], b"subdevice #0");
    b[192..196].copy_from_slice(&0u32.to_le_bytes()); // dev_class
    b[196..200].copy_from_slice(&0u32.to_le_bytes()); // dev_subclass
    b[200..204].copy_from_slice(&1u32.to_le_bytes()); // subdevices_count
    b[204..208].copy_from_slice(&avail.to_le_bytes()); // subdevices_avail
    b
}

/// Pack struct snd_ctl_card_info (376 bytes) — the CTL CARD_INFO
/// payload. Field offsets follow upstream's pad/id/driver/name/
/// longname/reserved/mixername/components layout exactly.
pub fn ctl_card_info(c: &SndCard) -> [u8; 376] {
    let mut b = [0u8; 376];
    b[0..4].copy_from_slice(&(c.number as i32).to_le_bytes());
    // pad @4 stays 0 — upstream reserved it when 'type' went away.
    cpy(&mut b[8..24], &c.id);
    cpy(&mut b[24..40], &c.driver);
    cpy(&mut b[40..72], &c.shortname);
    cpy(&mut b[72..152], &c.longname);
    // reserved_ @152..168 stays 0 — was the mixer id.
    cpy(&mut b[168..248], &c.mixername);
    cpy(&mut b[248..376], &c.components);
    b
}

// -------------------------------------------------------------------
// PCM streaming engine — one open substream per (card, device, dir)
// -------------------------------------------------------------------

use klib::snd_pcm as sp;

/// One open substream: the pure runtime plus its kernel-side ring
/// and virtio staging. `submitted` counts frames handed to the TX
/// queue (playback); `rx_outstanding` is the bitmask of RX slots
/// currently posted to the device (capture).
#[derive(Clone)]
pub struct PcmRt {
    pub rt: sp::Runtime,
    pub ring: u64,
    pub ring_order: u32,
    pub tx_page: u64,
    pub tx_order: u32,
    pub rx_page: u64,
    pub rx_order: u32,
    pub rx_outstanding: u8,
    pub rx_used: u16,
    pub stream_id: u32,
    pub dev_configured: bool,
    pub submitted: u64,
}

impl PcmRt {
    fn new(stream: usize, stream_id: u32) -> PcmRt {
        PcmRt {
            rt: sp::Runtime::new(stream),
            ring: 0,
            ring_order: 0,
            tx_page: 0,
            tx_order: 0,
            rx_page: 0,
            rx_order: 0,
            rx_outstanding: 0,
            rx_used: 0,
            stream_id,
            dev_configured: false,
            submitted: 0,
        }
    }
}

/// 64 slots: MAX_CARDS(4) * MAX_PCMS(8) * 2 directions.
static mut PCM_RTS: [Option<PcmRt>; 64] = [const { None }; 64];

pub fn rt_slot(cn: usize, dev: u8, dir: usize) -> usize {
    (cn * MAX_PCMS + dev as usize) * 2 + dir
}

fn order_for(bytes: u32) -> u32 {
    let mut order = 0u32;
    while (4096u32 << order) < bytes {
        order += 1;
    }
    order
}

fn free_alloc(phys: u64, order: u32) {
    if phys != 0 {
        crate::kalloc::free_frames_order(phys, order as usize);
    }
}

/// Claim the (card, device, dir) substream at open() time — the
/// second opener gets EBUSY, like upstream's one-substream rule.
pub fn pcm_open(cn: usize, dev: u8, dir: usize) -> bool {
    let Some(p) = pcm(cn, dev) else { return false };
    if !p.streams[dir] {
        return false;
    }
    let slot = rt_slot(cn, dev, dir);
    let rts = unsafe { &mut *core::ptr::addr_of_mut!(PCM_RTS) };
    let Some(slot_rt) = rts.get_mut(slot) else { return false };
    if slot_rt.is_some() {
        return false;
    }
    *slot_rt = Some(PcmRt::new(dir, p.stream_id[dir]));
    true
}

/// Release the substream at last close: tell the device to release
/// the stream (only when SET_PARAMS succeeded) and free the ring
/// and staging pages.
pub fn pcm_close(cn: usize, dev: u8, dir: usize) {
    let rts = unsafe { &mut *core::ptr::addr_of_mut!(PCM_RTS) };
    let Some(rt) = rts
        .get_mut(rt_slot(cn, dev, dir))
        .and_then(|s| s.take())
    else {
        return;
    };
    if rt.dev_configured {
        crate::virtio::snd_pcm_cmd(crate::virtio::SND_R_PCM_RELEASE, rt.stream_id);
    }
    free_alloc(rt.ring, rt.ring_order);
    free_alloc(rt.tx_page, rt.tx_order);
    free_alloc(rt.rx_page, rt.rx_order);
}

/// Live substream, if the (card, device, dir) node is open.
pub fn pcm_rt(cn: usize, dev: u8, dir: usize) -> Option<&'static mut PcmRt> {
    let rts = unsafe { &mut *core::ptr::addr_of_mut!(PCM_RTS) };
    rts.get_mut(rt_slot(cn, dev, dir)).and_then(|s| s.as_mut())
}

/// Read-only view for proc rendering / poll.
pub fn pcm_rt_ref(cn: usize, dev: u8, dir: usize) -> Option<&'static PcmRt> {
    let rts = unsafe { &*core::ptr::addr_of!(PCM_RTS) };
    rts.get(rt_slot(cn, dev, dir)).and_then(|s| s.as_ref())
}

/// subdevices_avail for pcm_info / proc: 0 while open, 1 when free.
pub fn pcm_avail(cn: usize, dev: u8, dir: usize) -> u32 {
    if pcm_rt_ref(cn, dev, dir).is_some() { 0 } else { 1 }
}

fn ring_va(rt: &PcmRt) -> u64 {
    crate::mm::pmap(rt.ring)
}

/// Copy `data` into the ring at frame offset `at` (wrapping).
fn ring_copy_in(rt: &PcmRt, at_frames: u64, data: &[u8], frame_bytes: u32) {
    let Some(c) = rt.rt.chosen else { return };
    let buf_bytes = c.buffer_bytes as u64;
    if buf_bytes == 0 || data.is_empty() {
        return;
    }
    let mut off = (at_frames % c.buffer_size as u64) * frame_bytes as u64;
    let mut done = 0usize;
    while done < data.len() {
        let chunk = ((buf_bytes - off) as usize).min(data.len() - done);
        // SAFETY: ring owns buf_bytes; off+chunk stays inside it.
        unsafe {
            core::ptr::copy_nonoverlapping(
                data.as_ptr().add(done),
                (ring_va(rt) + off) as *mut u8,
                chunk,
            )
        };
        done += chunk;
        off = 0;
    }
}

/// Copy `out.len()` bytes out of the ring at frame offset `at`.
fn ring_copy_out(rt: &PcmRt, at_frames: u64, out: &mut [u8], frame_bytes: u32) {
    let Some(c) = rt.rt.chosen else { return };
    let buf_bytes = c.buffer_bytes as u64;
    if buf_bytes == 0 || out.is_empty() {
        return;
    }
    let mut off = (at_frames % c.buffer_size as u64) * frame_bytes as u64;
    let mut done = 0usize;
    while done < out.len() {
        let chunk = ((buf_bytes - off) as usize).min(out.len() - done);
        // SAFETY: ring owns buf_bytes; off+chunk stays inside it.
        unsafe {
            core::ptr::copy_nonoverlapping(
                (ring_va(rt) + off) as *const u8,
                out.as_mut_ptr().add(done),
                chunk,
            )
        };
        done += chunk;
        off = 0;
    }
}

/// Submit whole periods from the ring to the TX queue while the
/// stream runs. Returns false on the first device error (the
/// caller keeps what was already written).
fn tx_submit_pending(rt: &mut PcmRt) -> bool {
    let Some(c) = rt.rt.chosen else { return true };
    while rt.rt.state == sp::ST_RUNNING {
        let pending = rt.rt.appl.saturating_sub(rt.submitted);
        if pending < c.period_size as u64 {
            break;
        }
        // Stage one period: hdr (stream id) + frames + status.
        let stage = crate::mm::pmap(rt.tx_page);
        // SAFETY: TX staging owns period_bytes+24.
        unsafe {
            (stage as *mut u32).write_unaligned(rt.stream_id);
            ((stage + 16 + c.period_bytes as u64) as *mut u64).write_unaligned(0);
        }
        // Copy the period out of the ring into staging+16.
        let mut off = (rt.submitted % c.buffer_size as u64) * c.frame_bytes as u64;
        let mut done = 0u32;
        while done < c.period_bytes {
            let chunk =
                ((c.buffer_bytes as u64 - off) as u32).min(c.period_bytes - done) as usize;
            // SAFETY: ring + staging bounds checked by construction.
            unsafe {
                core::ptr::copy_nonoverlapping(
                    (ring_va(rt) + off) as *const u8,
                    (stage + 16 + done as u64) as *mut u8,
                    chunk,
                )
            };
            done += chunk as u32;
            off = 0;
        }
        match crate::virtio::snd_tx_submit(rt.stream_id, rt.tx_page, c.period_bytes) {
            Ok(_) => {
                rt.submitted += c.period_size as u64;
                rt.rt.hw_advance(c.period_size as u64);
            }
            Err(_) => {
                crate::log::printk(format_args!(
                    "rustux: snd: TX submit failed (stream {})",
                    rt.stream_id
                ));
                return false;
            }
        }
    }
    true
}

/// Drain completed RX slots into the ring (capture). A slot that
/// completed with a device error is discarded and re-posted.
fn rx_drain(rt: &mut PcmRt) {
    let Some(c) = rt.rt.chosen else { return };
    while crate::virtio::snd_rx_used_idx() != rt.rx_used {
        let (id, _) = crate::virtio::snd_rx_entry(rt.rx_used as usize);
        let slot = (id / 3) as usize;
        rt.rx_used = rt.rx_used.wrapping_add(1);
        if slot >= 2 {
            continue;
        }
        let st = crate::virtio::snd_rx_slot_status(rt.rx_page, slot, c.period_bytes);
        if st == crate::virtio::SND_S_OK && rt.rt.state == sp::ST_RUNNING {
            // Copy the period into the ring at the hw pointer.
            let mut off = (rt.rt.hw % c.buffer_size as u64) * c.frame_bytes as u64;
            let mut done = 0u32;
            while done < c.period_bytes {
                let chunk =
                    ((c.buffer_bytes as u64 - off) as u32).min(c.period_bytes - done) as usize;
                // SAFETY: ring + RX staging bounds checked by construction.
                unsafe {
                    core::ptr::copy_nonoverlapping(
                        (crate::mm::pmap(rt.rx_page) + slot as u64 * (c.period_bytes as u64 + 24)
                            + 16 + done as u64) as *const u8,
                        (ring_va(rt) + off) as *mut u8,
                        chunk,
                    )
                };
                done += chunk as u32;
                off = 0;
            }
            rt.rt.hw_advance(c.period_size as u64);
        }
        // Re-post the slot for the next period.
        crate::virtio::snd_rx_post(slot, rt.rx_page, c.period_bytes);
        rt.rx_outstanding |= 1u8 << slot;
    }
}

// -------------------------------------------------------------------
// PCM ioctls / read / write cores — each returns 0 or -errno.
// -------------------------------------------------------------------

/// HW_PARAMS: refine, allocate the ring + TX staging, then
/// SET_PARAMS on the device. On a device refusal the allocation
/// is rolled back and the runtime stays in its old state.
pub fn pcm_hw_params(cn: usize, dev: u8, dir: usize, b: &[u8; 608]) -> Result<[u8; 608], i32> {
    let Some(rt) = pcm_rt(cn, dev, dir) else { return Err(sp::EBADFD) };
    let Some(p) = pcm(cn, dev) else { return Err(sp::EBADFD) };
    let req = sp::HwReq::parse(b);
    let was_configured = rt.dev_configured;
    let c = rt.rt.hw_params(&p.caps[dir], &req)?;
    if was_configured {
        // Repeat HW_PARAMS without HW_FREE (legal in ALSA — the
        // core frees first): release the device stream and drop
        // the old ring/staging before allocating the new ones,
        // or the old pages leak (audit run-588).
        crate::virtio::snd_pcm_cmd(crate::virtio::SND_R_PCM_RELEASE, rt.stream_id);
        rt.dev_configured = false;
        free_alloc(rt.ring, rt.ring_order);
        free_alloc(rt.tx_page, rt.tx_order);
        free_alloc(rt.rx_page, rt.rx_order);
        rt.ring = 0;
        rt.tx_page = 0;
        rt.rx_page = 0;
        rt.submitted = 0;
        rt.rx_outstanding = 0;
    }
    // Allocate the ring + TX staging before talking to the device.
    let ring_order = order_for(c.buffer_bytes);
    let Some(ring) = crate::kalloc::alloc_frames(ring_order as usize) else {
        rt.rt.hw_free().ok();
        return Err(sp::ENOMEM);
    };
    let tx_order = order_for(c.period_bytes + 24);
    let Some(tx) = crate::kalloc::alloc_frames(tx_order as usize) else {
        crate::kalloc::free_frames_order(ring, ring_order as usize);
        rt.rt.hw_free().ok();
        return Err(sp::ENOMEM);
    };
    // Zero the ring: stale bytes must never reach the device.
    // SAFETY: freshly allocated frames, owned for buffer_bytes.
    unsafe {
        core::ptr::write_bytes(crate::mm::pmap(ring) as *mut u8, 0, c.buffer_bytes as usize)
    };
    rt.ring = ring;
    rt.ring_order = ring_order;
    rt.tx_page = tx;
    rt.tx_order = tx_order;
    rt.submitted = 0;
    if !crate::virtio::snd_set_params(rt.stream_id, &c) {
        free_alloc(rt.ring, rt.ring_order);
        free_alloc(rt.tx_page, rt.tx_order);
        rt.ring = 0;
        rt.tx_page = 0;
        rt.rt.hw_free().ok();
        return Err(sp::EINVAL);
    }
    rt.dev_configured = true;
    Ok(sp::hw_params_bytes(&c, req.rmask))
}

/// HW_FREE: RELEASE on the device, free the ring + staging.
pub fn pcm_hw_free(cn: usize, dev: u8, dir: usize) -> Result<(), i32> {
    let Some(rt) = pcm_rt(cn, dev, dir) else { return Err(sp::EBADFD) };
    rt.rt.hw_free()?;
    if rt.dev_configured {
        crate::virtio::snd_pcm_cmd(crate::virtio::SND_R_PCM_RELEASE, rt.stream_id);
        rt.dev_configured = false;
    }
    free_alloc(rt.ring, rt.ring_order);
    free_alloc(rt.tx_page, rt.tx_order);
    free_alloc(rt.rx_page, rt.rx_order);
    rt.ring = 0;
    rt.tx_page = 0;
    rt.rx_page = 0;
    rt.submitted = 0;
    rt.rx_outstanding = 0;
    Ok(())
}

pub fn pcm_sw_params(cn: usize, dev: u8, dir: usize, b: &[u8; 136]) -> Result<(), i32> {
    let Some(rt) = pcm_rt(cn, dev, dir) else { return Err(sp::EBADFD) };
    rt.rt.sw_params(b)
}

pub fn pcm_prepare(cn: usize, dev: u8, dir: usize) -> Result<(), i32> {
    let Some(rt) = pcm_rt(cn, dev, dir) else { return Err(sp::EBADFD) };
    if rt.rt.state != sp::ST_SETUP && rt.rt.state != sp::ST_XRUN && rt.rt.state != sp::ST_PAUSED {
        return Err(sp::EBADFD);
    }
    if rt.dev_configured
        && !crate::virtio::snd_pcm_cmd(crate::virtio::SND_R_PCM_PREPARE, rt.stream_id)
    {
        return Err(5); // EIO — the device refused PREPARE
    }
    rt.submitted = 0;
    rt.rt.prepare()
}

pub fn pcm_start(cn: usize, dev: u8, dir: usize) -> Result<(), i32> {
    let Some(rt) = pcm_rt(cn, dev, dir) else { return Err(sp::EBADFD) };
    if rt.rt.state != sp::ST_PREPARED {
        return Err(sp::EBADFD);
    }
    // Capture: post the RX buffers before START so the device has
    // somewhere to put the first period.
    if dir == sp::CAPTURE {
        let Some(c) = rt.rt.chosen else { return Err(sp::EBADFD) };
        if rt.rx_page == 0 {
            let order = order_for(2 * (c.period_bytes + 24));
            let Some(page) = crate::kalloc::alloc_frames(order as usize) else {
                return Err(sp::ENOMEM);
            };
            rt.rx_page = page;
            rt.rx_order = order;
        }
        for slot in 0..2 {
            if rt.rx_outstanding & (1u8 << slot) == 0 {
                crate::virtio::snd_rx_post(slot, rt.rx_page, c.period_bytes);
                rt.rx_outstanding |= 1u8 << slot;
            }
        }
        rt.rx_used = crate::virtio::snd_rx_used_idx();
    }
    if !crate::virtio::snd_pcm_cmd(crate::virtio::SND_R_PCM_START, rt.stream_id) {
        return Err(5); // EIO
    }
    let (sec, nsec) = crate::rtc::wall_now();
    rt.rt.start(sec, nsec as u32)
}

/// STOP / DROP: device STOP, then the model stop.
pub fn pcm_stop(cn: usize, dev: u8, dir: usize) -> Result<(), i32> {
    let Some(rt) = pcm_rt(cn, dev, dir) else { return Err(sp::EBADFD) };
    match rt.rt.state {
        sp::ST_RUNNING | sp::ST_PAUSED | sp::ST_DRAINING | sp::ST_PREPARED => {}
        _ => return Err(sp::EBADFD),
    }
    crate::virtio::snd_pcm_cmd(crate::virtio::SND_R_PCM_STOP, rt.stream_id);
    rt.submitted = rt.rt.appl;
    rt.rt.stop()
}

/// DRAIN (playback): push every pending period to the device, then
/// let the model drain — with the sync transport the drain
/// completes immediately once hw catches appl.
pub fn pcm_drain(cn: usize, dev: u8, dir: usize) -> Result<(), i32> {
    let Some(rt) = pcm_rt(cn, dev, dir) else { return Err(sp::EBADFD) };
    match rt.rt.state {
        sp::ST_RUNNING | sp::ST_PAUSED => {
            if dir == sp::PLAYBACK {
                // Drain from PAUSED needs RUNNING to submit; the
                // pause-release path covers it, so submit what a
                // RUNNING stream would, then drain.
                let was_paused = rt.rt.state == sp::ST_PAUSED;
                if was_paused {
                    rt.rt.state = sp::ST_RUNNING;
                }
                tx_submit_pending(rt);
                if was_paused {
                    rt.rt.state = sp::ST_PAUSED;
                }
            }
            rt.rt.drain()?;
            if rt.rt.appl == rt.rt.hw {
                rt.rt.state = sp::ST_SETUP;
            }
            Ok(())
        }
        sp::ST_PREPARED => rt.rt.drain(),
        _ => Err(sp::EBADFD),
    }
}

/// PAUSE: virtio has no pause request — upstream's driver maps
/// PAUSE_PUSH to STOP and PAUSE_RELEASE to START.
pub fn pcm_pause(cn: usize, dev: u8, dir: usize, push: bool) -> Result<(), i32> {
    let Some(rt) = pcm_rt(cn, dev, dir) else { return Err(sp::EBADFD) };
    if push {
        if rt.rt.state != sp::ST_RUNNING {
            return Err(sp::EBADFD);
        }
        crate::virtio::snd_pcm_cmd(crate::virtio::SND_R_PCM_STOP, rt.stream_id);
        rt.rt.pause(true)
    } else {
        if rt.rt.state != sp::ST_PAUSED {
            return Err(sp::EBADFD);
        }
        if !crate::virtio::snd_pcm_cmd(crate::virtio::SND_R_PCM_START, rt.stream_id) {
            return Err(5);
        }
        rt.rt.pause(false)
    }
}

pub fn pcm_xrun(cn: usize, dev: u8, dir: usize) -> Result<(), i32> {
    let Some(rt) = pcm_rt(cn, dev, dir) else { return Err(sp::EBADFD) };
    rt.rt.xrun()
}

pub fn pcm_reset(cn: usize, dev: u8, dir: usize) -> Result<(), i32> {
    let Some(rt) = pcm_rt(cn, dev, dir) else { return Err(sp::EBADFD) };
    if rt.rt.chosen.is_none() {
        return Err(sp::EBADFD);
    }
    match rt.rt.state {
        sp::ST_RUNNING | sp::ST_PAUSED | sp::ST_DRAINING => {
            crate::virtio::snd_pcm_cmd(crate::virtio::SND_R_PCM_STOP, rt.stream_id);
        }
        _ => {}
    }
    rt.submitted = 0;
    rt.rt.reset()
}

pub fn pcm_resume(cn: usize, dev: u8, dir: usize) -> Result<(), i32> {
    let Some(rt) = pcm_rt(cn, dev, dir) else { return Err(sp::EBADFD) };
    rt.rt.resume()
}

pub fn pcm_rewind(cn: usize, dev: u8, dir: usize, frames: u64) -> Result<u64, i32> {
    let Some(rt) = pcm_rt(cn, dev, dir) else { return Err(sp::EBADFD) };
    rt.rt.rewind(frames)
}

pub fn pcm_forward(cn: usize, dev: u8, dir: usize, frames: u64) -> Result<u64, i32> {
    let Some(rt) = pcm_rt(cn, dev, dir) else { return Err(sp::EBADFD) };
    rt.rt.forward(frames)
}

/// write(2) on a playback node: stage frames in the ring and push
/// whole periods to the device while RUNNING. Returns bytes written
/// or -errno.
pub fn pcm_write(cn: usize, dev: u8, dir: usize, data: &[u8]) -> i64 {
    const EINVAL_: i64 = -22;
    const EBADFD_: i64 = -77;
    let Some(rt) = pcm_rt(cn, dev, dir) else { return EBADFD_ };
    let Some(c) = rt.rt.chosen else { return EBADFD_ };
    if data.is_empty() {
        return 0;
    }
    if data.len() % c.frame_bytes as usize != 0 {
        return EINVAL_;
    }
    let want = (data.len() / c.frame_bytes as usize) as u64;
    let n = want.min(rt.rt.avail());
    if n == 0 {
        // Ring full: EAGAIN either way — a blocking writer that
        // loops (like alsa-lib's writei) makes progress on the
        // next call once the device consumed a period. A state
        // error reports its own errno instead.
        return match rt.rt.state {
            sp::ST_OPEN | sp::ST_SETUP => EBADFD_,
            sp::ST_XRUN | sp::ST_DRAINING => -32, // EPIPE
            _ => -11,                             // EAGAIN
        };
    }
    let bytes = (n * c.frame_bytes as u64) as usize;
    let at = rt.rt.appl;
    ring_copy_in(rt, at, &data[..bytes], c.frame_bytes);
    let (sec, nsec) = crate::rtc::wall_now();
    match rt.rt.write_frames(n, sec, nsec as u32) {
        Ok(took) => {
            let took = took as usize;
            if rt.rt.state == sp::ST_RUNNING {
                tx_submit_pending(rt);
            }
            (took * c.frame_bytes as usize) as i64
        }
        Err(e) => e as i64,
    }
}

/// read(2) on a capture node: drain completed RX slots, then copy
/// frames out of the ring. A blocking read with no data waits one
/// bounded device poll, then answers EAGAIN — there is no audio
/// IRQ to wake on, so an unbounded sleep would hang the task
/// forever when the backend never produces (audiodev none).
pub fn pcm_read(cn: usize, dev: u8, dir: usize, out: &mut [u8], nonblock: bool) -> i64 {
    const EINVAL_: i64 = -22;
    const EBADFD_: i64 = -77;
    const EAGAIN_: i64 = -11;
    let Some(rt) = pcm_rt(cn, dev, dir) else { return EBADFD_ };
    let Some(c) = rt.rt.chosen else { return EBADFD_ };
    if out.is_empty() {
        return 0;
    }
    if out.len() % c.frame_bytes as usize != 0 {
        return EINVAL_;
    }
    rx_drain(rt);
    if rt.rt.avail() == 0 {
        if rt.rt.state != sp::ST_RUNNING || nonblock {
            return match rt.rt.state {
                sp::ST_OPEN | sp::ST_SETUP => EBADFD_,
                sp::ST_XRUN | sp::ST_DRAINING => -32,
                _ => EAGAIN_,
            };
        }
        if crate::virtio::snd_rx_wait(rt.rx_used) {
            rx_drain(rt);
        }
        if rt.rt.avail() == 0 {
            return EAGAIN_;
        }
    }
    let want = (out.len() / c.frame_bytes as usize) as u64;
    let n = want.min(rt.rt.avail());
    let bytes = (n * c.frame_bytes as u64) as usize;
    let at = rt.rt.appl;
    ring_copy_out(rt, at, &mut out[..bytes], c.frame_bytes);
    match rt.rt.read_frames(n) {
        Ok(took) => (took * c.frame_bytes as u64) as i64,
        Err(e) => e as i64,
    }
}

/// STATUS / DELAY / poll helpers.
pub fn pcm_status(cn: usize, dev: u8, dir: usize) -> Option<[u8; 152]> {
    let rt = pcm_rt_ref(cn, dev, dir)?;
    if rt.rt.chosen.is_none() {
        return None;
    }
    let (sec, nsec) = crate::rtc::wall_now();
    Some(rt.rt.status_bytes(sec, nsec as u32))
}

/// SYNC_PTR: apply the mmap control (appl_ptr / avail_min) when
/// the flags ask, then pack the status+control back. The appl
/// residue reconstructs the absolute pointer against the boundary,
/// like upstream's snd_pcm_sync_ptr.
pub fn pcm_sync_ptr(
    cn: usize,
    dev: u8,
    dir: usize,
    flags: u32,
    appl_ptr: u64,
    avail_min: u32,
) -> Option<[u8; 136]> {
    let rt = pcm_rt(cn, dev, dir)?;
    if rt.rt.chosen.is_none() {
        return None;
    }
    if flags & 2 != 0 {
        // SNDRV_PCM_SYNC_PTR_APPL
        let boundary = rt.rt.sw().boundary.max(1);
        let base = rt.rt.appl / boundary * boundary;
        rt.rt.appl = base + (appl_ptr % boundary);
    }
    if flags & 4 != 0 {
        // SNDRV_PCM_SYNC_PTR_AVAIL_MIN
        if let Some(sw) = rt.rt.sw.as_mut() {
            sw.avail_min = avail_min;
        }
    }
    let (sec, nsec) = crate::rtc::wall_now();
    Some(rt.rt.sync_ptr_bytes(flags, sec, nsec as u32))
}

/// Frame size of the configured stream, for WRITEI/READI sizing.
pub fn pcm_frame_bytes(cn: usize, dev: u8, dir: usize) -> Option<u32> {
    let rt = pcm_rt_ref(cn, dev, dir)?;
    rt.rt.chosen.map(|c| c.frame_bytes)
}

pub fn pcm_delay(cn: usize, dev: u8, dir: usize) -> Option<i64> {
    let rt = pcm_rt_ref(cn, dev, dir)?;
    let _ = rt.rt.chosen?;
    Some(rt.rt.delay() as i64)
}

/// poll revents for a pcm node: POLLIN=1, POLLOUT=4, POLLERR=8.
/// Unconfigured nodes stay ioctl-ready (POLLOUT), as before.
pub fn pcm_poll(cn: usize, dev: u8, dir: usize) -> u16 {
    const POLLIN: u16 = 1;
    const POLLOUT: u16 = 4;
    const POLLERR: u16 = 8;
    let Some(rt) = pcm_rt_ref(cn, dev, dir) else { return POLLOUT };
    let Some(c) = rt.rt.chosen else { return POLLOUT };
    let _ = c;
    if rt.rt.state == sp::ST_XRUN {
        return POLLERR;
    }
    if dir == sp::PLAYBACK {
        if rt.rt.avail() >= rt.rt.sw().avail_min as u64 {
            POLLOUT
        } else {
            0
        }
    } else if rt.rt.avail() > 0 {
        POLLIN
    } else {
        0
    }
}

/// TSTAMP / TTSTAMP / USER_PVERSION setters — all need a
/// configured substream (EBADFD before HW_PARAMS, like upstream).
pub fn pcm_tstamp(cn: usize, dev: u8, dir: usize, v: u32) -> Result<(), i32> {
    let Some(rt) = pcm_rt(cn, dev, dir) else { return Err(sp::EBADFD) };
    if rt.rt.chosen.is_none() {
        return Err(sp::EBADFD);
    }
    rt.rt.tstamp_type = v;
    Ok(())
}

pub fn pcm_ttstamp(cn: usize, dev: u8, dir: usize, v: u32) -> Result<(), i32> {
    let Some(rt) = pcm_rt(cn, dev, dir) else { return Err(sp::EBADFD) };
    if rt.rt.chosen.is_none() {
        return Err(sp::EBADFD);
    }
    rt.rt.trigger_tstamp_type = v;
    Ok(())
}

pub fn pcm_user_pversion(cn: usize, dev: u8, dir: usize, v: u32) -> Result<(), i32> {
    let Some(rt) = pcm_rt(cn, dev, dir) else { return Err(sp::EBADFD) };
    if v > PCM_VERSION {
        return Err(sp::EINVAL);
    }
    rt.rt.user_pversion = v;
    Ok(())
}

/// HW_REFINE: refine the request against the device caps without
/// committing — the refined hw_params struct is written back.
/// Legal only in OPEN/SETUP, like upstream.
pub fn pcm_hw_refine(cn: usize, dev: u8, dir: usize, b: &[u8; 608]) -> Result<[u8; 608], i32> {
    let Some(rt) = pcm_rt(cn, dev, dir) else { return Err(sp::EBADFD) };
    let Some(p) = pcm(cn, dev) else { return Err(sp::EBADFD) };
    if rt.rt.state != sp::ST_OPEN && rt.rt.state != sp::ST_SETUP {
        return Err(sp::EBADFD);
    }
    let req = sp::HwReq::parse(b);
    let c = sp::refine(&p.caps[dir], &req)?;
    Ok(sp::hw_params_bytes(&c, req.rmask))
}

/// Applied sw_params packed back for the SW_PARAMS echo.
pub fn pcm_sw_bytes(cn: usize, dev: u8, dir: usize) -> Option<[u8; 136]> {
    let rt = pcm_rt_ref(cn, dev, dir)?;
    rt.rt.chosen?;
    Some(sp::sw_params_bytes(&rt.rt.sw()))
}
