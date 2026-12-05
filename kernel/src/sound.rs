//! ALSA sound core — the major-116 character-device surface.
//!
//! Cards register at boot from virtio-snd probe; everything user
//! space sees (the /dev/snd nodes' minors, the control ioctls, the
//! /proc/asound text) follows Linux's static scheme: minor =
//! card*32 + type (+ device), type 0 = control, 16/24 = PCM
//! playback/capture with 8 device slots each.
//!
//! This rung is the skeleton: card/PCM registration, ctl ioctls,
//! proc files, and node minting. The PCM streaming engine
//! (hw_params rules, ring buffer, triggers) lands separately.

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
}

impl Default for SndPcm {
    fn default() -> Self {
        SndPcm { device: 0, id: [0; 16], name: [0; 80], streams: [false; 2] }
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
/// unopened substreams; with no PCM open tracking yet every
/// substream reports available.
pub fn pcm_info_bytes(
    c: &SndCard,
    p: &SndPcm,
    stream: usize,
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
    b[204..208].copy_from_slice(&1u32.to_le_bytes()); // subdevices_avail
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
