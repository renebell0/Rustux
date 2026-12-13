//! ALSA PCM streaming model — the pure hw_params / sw_params /
//! state-machine logic behind virtio-snd `/dev/snd/pcm*`.
//!
//! No allocator, no `unsafe`, no device I/O: the kernel
//! (`kernel/src/sound.rs`) wraps this `Runtime` with the virtio
//! control/TX/RX transport, and `ports/virtio-snd` diffs this exact
//! logic against an independent C reference through rust-anything.
//!
//! Layout facts (verified against the host's `<sound/asound.h>`):
//! `snd_pcm_hw_params` is 608 bytes (flags@0, masks@4 as 3x32B,
//! intervals@260 as 12x12B, rmask@512, cmask@516, info@520,
//! msbits@524, rate_num@528, rate_den@532, fifo_size@536,
//! reserved[64]@544); `snd_pcm_sw_params` is 136 bytes
//! (tstamp_mode@0, period_step@4, sleep_min@8, avail_min@16,
//! xfer_align@24, start_threshold@32, stop_threshold@40,
//! silence_threshold@48, silence_size@56, boundary@64);
//! `snd_pcm_status` is 152 bytes (state@0, trigger_tstamp@8,
//! tstamp@24, appl_ptr@40, hw_ptr@48, delay@56, avail@64,
//! avail_max@72, overrange@80, suspended_state@84).
//! `snd_pcm_sync_ptr` is 136 bytes (flags@0, status@8 as a 56-byte
//! `snd_pcm_mmap_status`, control@72 as 16-byte
//! `snd_pcm_mmap_control`); `snd_xferi` is 24 bytes
//! (result@0, buf@8, frames@16).
//!
//! Virtio facts (OASIS virtio-snd, `include/uapi/linux/virtio_snd.h`
//! v2): queues are 0 control, 1 event, 2 tx, 3 rx; PCM control codes
//! are INFO 0x0100, SET_PARAMS 0x0101, PREPARE 0x0102, RELEASE
//! 0x0103, START 0x0104, STOP 0x0105; a `virtio_snd_pcm_info`
//! record is 32 bytes (hda_fn_nid@0, features@4, formats@8 u64,
//! rates@16 u64, direction@24, channels_min@25, channels_max@26);
//! `virtio_snd_pcm_set_params` is 24 bytes (hdr 8B, buffer_bytes,
//! period_bytes, features, channels/format/rate u8s); an I/O xfer
//! header is just the stream id (u32) and its status reply is
//! {status u32, latency_bytes u32}.

#![forbid(unsafe_code)]

// -------------------------------------------------------------------
// Errnos: Linux errno NUMBERS (positive). The model returns them
// positive, like the C reference's SND_E* codes; every boundary
// negates before returning to userspace — port.rs conv_unit /
// conv_frames, and the kernel's snd ioctl/write/read conversions
// in kernel/src/{sound,user}.rs. Returning one of these codes
// un-negated makes the ioctl "succeed" with value 22/77.
// -------------------------------------------------------------------
pub const EINVAL: i32 = 22;
pub const EAGAIN: i32 = 11;
pub const ENOMEM: i32 = 12;
pub const EBUSY: i32 = 16;
pub const ENOTTY: i32 = 25;
pub const EPIPE: i32 = 32;
pub const EBADFD: i32 = 77;

// -------------------------------------------------------------------
// ALSA PCM ioctl numbers ('A' = 0x41), encoded values verified
// against the host header's _IOR/_IOW/_IOWR expansions.
// -------------------------------------------------------------------
pub const IOCTL_HW_REFINE: u64 = 0xc260_4110;
pub const IOCTL_HW_PARAMS: u64 = 0xc260_4111;
pub const IOCTL_HW_FREE: u64 = 0x4112;
pub const IOCTL_SW_PARAMS: u64 = 0xc088_4113;
pub const IOCTL_STATUS: u64 = 0x8098_4120;
pub const IOCTL_DELAY: u64 = 0x8008_4121;
pub const IOCTL_HWSYNC: u64 = 0x4122;
pub const IOCTL_SYNC_PTR: u64 = 0xc088_4123;
pub const IOCTL_STATUS_EXT: u64 = 0x8098_4124;
pub const IOCTL_CHANNEL_INFO: u64 = 0x8120_4132;
pub const IOCTL_PREPARE: u64 = 0x4140;
pub const IOCTL_RESET: u64 = 0x4141;
pub const IOCTL_START: u64 = 0x4142;
pub const IOCTL_DROP: u64 = 0x4143;
pub const IOCTL_DRAIN: u64 = 0x4144;
pub const IOCTL_PAUSE: u64 = 0x4004_4145;
pub const IOCTL_REWIND: u64 = 0x4008_4146;
pub const IOCTL_RESUME: u64 = 0x4147;
pub const IOCTL_XRUN: u64 = 0x4148;
pub const IOCTL_FORWARD: u64 = 0x4008_4149;
pub const IOCTL_WRITEI: u64 = 0x4018_4150;
pub const IOCTL_READI: u64 = 0x8018_4151;

// -------------------------------------------------------------------
// Struct sizes / offsets
// -------------------------------------------------------------------
pub const HW_PARAMS_LEN: usize = 608;
pub const SW_PARAMS_LEN: usize = 136;
pub const STATUS_LEN: usize = 152;
pub const SYNC_PTR_LEN: usize = 136;
pub const XFERI_LEN: usize = 24;

/// PCM stream states (SNDRV_PCM_STATE_*).
pub const ST_OPEN: u8 = 0;
pub const ST_SETUP: u8 = 1;
pub const ST_PREPARED: u8 = 2;
pub const ST_RUNNING: u8 = 3;
pub const ST_XRUN: u8 = 4;
pub const ST_DRAINING: u8 = 5;
pub const ST_PAUSED: u8 = 6;
pub const ST_SUSPENDED: u8 = 7;
pub const ST_DISCONNECTED: u8 = 8;

/// Stream directions: the ALSA stream indices.
pub const PLAYBACK: usize = 0;
pub const CAPTURE: usize = 1;

// -------------------------------------------------------------------
// virtio-snd format / rate tables
// -------------------------------------------------------------------
/// virtio_snd_pcm_fmt values (VIRTIO_SND_PCM_FMT_*).
pub const VFMT_S8: u8 = 3;
pub const VFMT_U8: u8 = 4;
pub const VFMT_S16: u8 = 5;
pub const VFMT_U16: u8 = 6;
pub const VFMT_S18_3: u8 = 7;
pub const VFMT_U18_3: u8 = 8;
pub const VFMT_S20_3: u8 = 9;
pub const VFMT_U20_3: u8 = 10;
pub const VFMT_S24_3: u8 = 11;
pub const VFMT_U24_3: u8 = 12;
pub const VFMT_S20: u8 = 13;
pub const VFMT_U20: u8 = 14;
pub const VFMT_S24: u8 = 15;
pub const VFMT_U24: u8 = 16;
pub const VFMT_S32: u8 = 17;
pub const VFMT_U32: u8 = 18;
pub const VFMT_FLOAT: u8 = 19;
pub const VFMT_FLOAT64: u8 = 20;
pub const VFMT_DSD_U8: u8 = 21;
pub const VFMT_DSD_U16: u8 = 22;
pub const VFMT_DSD_U32: u8 = 23;
pub const VFMT_IEC958: u8 = 24;

/// virtio_snd_pcm_rate values index this table (Hz).
pub const RATES_HZ: [u32; 14] = [
    5512, 8000, 11025, 16000, 22050, 32000, 44100, 48000, 64000, 88200, 96000, 176400, 192000,
    384000,
];

/// One ALSA format: its id (SNDRV_PCM_FORMAT_*), the virtio format
/// it maps to, sample bits, and physical bytes per sample. Only
/// little-endian interleaved formats map — a big-endian request has
/// no virtio counterpart and refines to EINVAL, like upstream's
/// virtio driver (which only offers the device's LE set).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Fmt {
    pub alsa: u32,
    pub virtio: u8,
    pub bits: u32,
    pub phys: u32,
}

pub const FMTS: &[Fmt] = &[
    Fmt {
        alsa: 0,
        virtio: VFMT_S8,
        bits: 8,
        phys: 1,
    }, // S8
    Fmt {
        alsa: 1,
        virtio: VFMT_U8,
        bits: 8,
        phys: 1,
    }, // U8
    Fmt {
        alsa: 2,
        virtio: VFMT_S16,
        bits: 16,
        phys: 2,
    }, // S16_LE
    Fmt {
        alsa: 4,
        virtio: VFMT_U16,
        bits: 16,
        phys: 2,
    }, // U16_LE
    Fmt {
        alsa: 6,
        virtio: VFMT_S24,
        bits: 24,
        phys: 4,
    }, // S24_LE (24 in 32)
    Fmt {
        alsa: 8,
        virtio: VFMT_U24,
        bits: 24,
        phys: 4,
    }, // U24_LE
    Fmt {
        alsa: 10,
        virtio: VFMT_S32,
        bits: 32,
        phys: 4,
    }, // S32_LE
    Fmt {
        alsa: 12,
        virtio: VFMT_U32,
        bits: 32,
        phys: 4,
    }, // U32_LE
    Fmt {
        alsa: 14,
        virtio: VFMT_FLOAT,
        bits: 32,
        phys: 4,
    }, // FLOAT_LE
    Fmt {
        alsa: 16,
        virtio: VFMT_FLOAT64,
        bits: 64,
        phys: 8,
    }, // FLOAT64_LE
    Fmt {
        alsa: 25,
        virtio: VFMT_S20,
        bits: 20,
        phys: 4,
    }, // S20_LE
    Fmt {
        alsa: 27,
        virtio: VFMT_U20,
        bits: 20,
        phys: 4,
    }, // U20_LE
    Fmt {
        alsa: 32,
        virtio: VFMT_S24_3,
        bits: 24,
        phys: 3,
    }, // S24_3LE
    Fmt {
        alsa: 34,
        virtio: VFMT_U24_3,
        bits: 24,
        phys: 3,
    }, // U24_3LE
    Fmt {
        alsa: 36,
        virtio: VFMT_S20_3,
        bits: 20,
        phys: 3,
    }, // S20_3LE
    Fmt {
        alsa: 38,
        virtio: VFMT_U20_3,
        bits: 20,
        phys: 3,
    }, // U20_3LE
    Fmt {
        alsa: 40,
        virtio: VFMT_S18_3,
        bits: 18,
        phys: 3,
    }, // S18_3LE
    Fmt {
        alsa: 42,
        virtio: VFMT_U18_3,
        bits: 18,
        phys: 3,
    }, // U18_3LE
    Fmt {
        alsa: 48,
        virtio: VFMT_DSD_U8,
        bits: 8,
        phys: 1,
    }, // DSD_U8
    Fmt {
        alsa: 49,
        virtio: VFMT_DSD_U16,
        bits: 16,
        phys: 2,
    }, // DSD_U16_LE
    Fmt {
        alsa: 50,
        virtio: VFMT_DSD_U32,
        bits: 32,
        phys: 4,
    }, // DSD_U32_LE
    Fmt {
        alsa: 18,
        virtio: VFMT_IEC958,
        bits: 32,
        phys: 4,
    }, // IEC958_SUBFRAME_LE
];

/// Refine preference order when the request leaves several formats
/// open: the common LE workhorses first. The order is a documented
/// choice, not an upstream rule — tests only pin singleton picks.
const FMT_PREF: &[u32] = &[
    2, 10, 14, 16, 6, 4, 1, 0, 12, 32, 25, 8, 34, 36, 40, 27, 38, 42, 48, 49, 50, 18,
];

pub fn fmt_for_alsa(id: u32) -> Option<&'static Fmt> {
    FMTS.iter().find(|f| f.alsa == id)
}

/// Is ALSA format `id` in the device's virtio `formats` bitmask?
pub fn fmt_supported(formats: u64, id: u32) -> bool {
    match fmt_for_alsa(id) {
        Some(f) => formats & (1u64 << f.virtio) != 0,
        None => false,
    }
}

/// virtio rate index for `hz`, if the rate exists at all.
pub fn rate_idx_for(hz: u32) -> Option<usize> {
    RATES_HZ.iter().position(|&r| r == hz)
}

/// Is `hz` in the device's virtio `rates` bitmask?
pub fn rate_supported(rates: u64, hz: u32) -> bool {
    match rate_idx_for(hz) {
        Some(i) => rates & (1u64 << i) != 0,
        None => false,
    }
}

/// The device's capabilities for one stream, straight from its
/// 32-byte `virtio_snd_pcm_info` record.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub struct Caps {
    pub formats: u64,
    pub rates: u64,
    pub ch_min: u8,
    pub ch_max: u8,
}

impl Caps {
    /// Parse a `virtio_snd_pcm_info` record (32 bytes, LE).
    pub fn from_info(rec: &[u8]) -> Caps {
        if rec.len() < 32 {
            return Caps::default();
        }
        Caps {
            formats: u64::from_le_bytes(rec[8..16].try_into().unwrap()),
            rates: u64::from_le_bytes(rec[16..24].try_into().unwrap()),
            ch_min: rec[25],
            ch_max: rec[26],
        }
    }
}

/// Refine ceilings — the device-independent part of the hardware
/// descriptor (the virtio driver's hw.* plus our staging limits).
pub const PERIOD_MIN_FRAMES: u32 = 16;
pub const PERIOD_MAX_FRAMES: u32 = 16384;
pub const PERIOD_MAX_BYTES: u32 = 65280;
pub const PERIODS_MIN: u32 = 1;
pub const PERIODS_MAX: u32 = 1024;
pub const BUFFER_MAX_BYTES: u32 = 1024 * 1024;
pub const DEFAULT_PERIOD_FRAMES: u32 = 1024;
pub const DEFAULT_PERIODS: u32 = 4;
pub const DEFAULT_RATE_HZ: u32 = 48000;

// -------------------------------------------------------------------
// snd_pcm_hw_params parsing
// -------------------------------------------------------------------

/// One `snd_interval`: min/max plus the openmin/openmax/integer/
/// empty flag bits (bits 0..3 of the third u32).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Interval {
    pub min: u32,
    pub max: u32,
    pub openmin: bool,
    pub openmax: bool,
    pub integer: bool,
    pub empty: bool,
}

impl Interval {
    fn parse(b: &[u8]) -> Interval {
        let min = u32::from_le_bytes(b[0..4].try_into().unwrap());
        let max = u32::from_le_bytes(b[4..8].try_into().unwrap());
        let fl = u32::from_le_bytes(b[8..12].try_into().unwrap());
        Interval {
            min,
            max,
            openmin: fl & 1 != 0,
            openmax: fl & 2 != 0,
            integer: fl & 4 != 0,
            empty: fl & 8 != 0,
        }
    }

    /// Effective inclusive bounds: an open end excludes its value,
    /// an empty interval matches nothing, an unset interval
    /// (0..=u32::MAX, no flags) matches everything.
    fn lo(&self) -> u64 {
        if self.openmin {
            self.min as u64 + 1
        } else {
            self.min as u64
        }
    }
    fn hi(&self) -> u64 {
        if self.openmax {
            (self.max as u64).saturating_sub(1)
        } else {
            self.max as u64
        }
    }
    fn is_unset(&self) -> bool {
        self.min == 0 && self.max == u32::MAX && !self.openmin && !self.openmax && !self.empty
    }
}

/// The parsed `snd_pcm_hw_params` request. Mask indices: 0 access,
/// 1 format, 2 subformat. Interval indices (param - 8): 0
/// sample_bits, 1 frame_bits, 2 channels, 3 rate, 4 period_time,
/// 5 period_size, 6 period_bytes, 7 periods, 8 buffer_time,
/// 9 buffer_size, 10 buffer_bytes, 11 tick_time.
#[derive(Clone, Debug)]
pub struct HwReq {
    pub access_mask: [u32; 8],
    pub format_mask: [u32; 8],
    pub subformat_mask: [u32; 8],
    pub iv: [Interval; 12],
    pub rmask: u32,
}

fn rd32(b: &[u8], off: usize) -> u32 {
    u32::from_le_bytes(b[off..off + 4].try_into().unwrap())
}

impl HwReq {
    pub fn parse(b: &[u8; HW_PARAMS_LEN]) -> HwReq {
        let mut masks = [[0u32; 8]; 3];
        for (m, row) in masks.iter_mut().enumerate() {
            for (w, slot) in row.iter_mut().enumerate() {
                *slot = rd32(b, 4 + m * 32 + w * 4);
            }
        }
        let mut iv = [Interval {
            min: 0,
            max: 0,
            openmin: false,
            openmax: false,
            integer: false,
            empty: false,
        }; 12];
        for i in 0..12 {
            iv[i] = Interval::parse(&b[260 + i * 12..260 + (i + 1) * 12]);
        }
        HwReq {
            access_mask: masks[0],
            format_mask: masks[1],
            subformat_mask: masks[2],
            iv,
            rmask: rd32(b, 512),
        }
    }

    fn mask_set(&self, which: usize, bit: u32) -> bool {
        let m = match which {
            0 => &self.access_mask,
            1 => &self.format_mask,
            _ => &self.subformat_mask,
        };
        let (w, b) = ((bit / 32) as usize, bit % 32);
        w < 8 && m[w] & (1u32 << b) != 0
    }

    fn mask_any(&self, which: usize) -> bool {
        let m = match which {
            0 => &self.access_mask,
            1 => &self.format_mask,
            _ => &self.subformat_mask,
        };
        m.iter().any(|&w| w != 0)
    }
}

/// The refined hardware choice — one concrete value per parameter.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Chosen {
    pub format: u32,
    pub channels: u32,
    pub rate: u32,
    pub sample_bits: u32,
    pub frame_bits: u32,
    pub frame_bytes: u32,
    pub period_size: u32,
    pub period_bytes: u32,
    pub periods: u32,
    pub buffer_size: u32,
    pub buffer_bytes: u32,
    /// virtio format + rate enum values for SET_PARAMS.
    pub virtio_format: u8,
    pub virtio_rate: u8,
}

impl Chosen {
    pub fn buffer_frames(&self) -> u64 {
        self.buffer_size as u64
    }
}

/// Refine a hw_params request against the device caps, ALSA-style:
/// intersect every requested set with what the device offers and
/// pick one concrete value per parameter. `Err(EINVAL)` when any
/// requested set is empty after intersection or a cross-parameter
/// relation (period/buffer/periods/frame size) cannot hold.
///
/// Defaults when a parameter is unconstrained: format S16_LE (or
/// the preferred supported one), 48000 Hz (or the lowest supported
/// rate), channels = ch_min, period 1024 frames, 4 periods. Access
/// must be RW_INTERLEAVED (bit 3) — mmap access (bit 0) refines to
/// EINVAL: this kernel has no PCM mmap.
pub fn refine(caps: &Caps, req: &HwReq) -> Result<Chosen, i32> {
    // Access: unset means "any" -> RW_INTERLEAVED; a set that
    // excludes it (e.g. MMAP-only) cannot be honoured.
    if req.mask_any(0) && !req.mask_set(0, 3) {
        return Err(EINVAL);
    }
    // Format: intersect with the supported set; pick by preference.
    let mut format: Option<u32> = None;
    for &cand in FMT_PREF {
        if (!req.mask_any(1) || req.mask_set(1, cand)) && fmt_supported(caps.formats, cand) {
            format = Some(cand);
            break;
        }
    }
    let format = format.ok_or(EINVAL)?;
    let fmt = fmt_for_alsa(format).unwrap();
    // Subformat: STD (0) or unconstrained; anything else EINVAL.
    if req.mask_any(2) && !req.mask_set(2, 0) {
        return Err(EINVAL);
    }
    // Channels: interval intersected with [ch_min, ch_max].
    let ch_iv = &req.iv[2];
    if ch_iv.empty {
        return Err(EINVAL);
    }
    let ch_lo = ch_iv.lo().max(caps.ch_min as u64);
    let ch_hi = ch_iv.hi().min(caps.ch_max as u64);
    if ch_lo > ch_hi || ch_lo == 0 {
        return Err(EINVAL);
    }
    // An unconstrained interval (0..=MAX) picks ch_min; otherwise
    // the lowest requested channel count in range.
    let channels = if ch_iv.is_unset() {
        caps.ch_min as u32
    } else {
        ch_lo as u32
    };
    if channels == 0 || channels > caps.ch_max as u32 {
        return Err(EINVAL);
    }
    // Rate: interval intersected with the supported rates; pick the
    // lowest supported rate in the interval (ALSA's first-value
    // choice for intervals); unconstrained picks 48000 if
    // supported, else the lowest supported rate.
    let rate_iv = &req.iv[3];
    if rate_iv.empty {
        return Err(EINVAL);
    }
    let mut rate: Option<u32> = None;
    if rate_iv.is_unset() && rate_supported(caps.rates, DEFAULT_RATE_HZ) {
        rate = Some(DEFAULT_RATE_HZ);
    }
    if rate.is_none() {
        for &hz in RATES_HZ.iter() {
            if rate_supported(caps.rates, hz)
                && (hz as u64) >= rate_iv.lo()
                && (hz as u64) <= rate_iv.hi()
            {
                rate = Some(hz);
                break;
            }
        }
    }
    let rate = rate.ok_or(EINVAL)?;
    // sample_bits / frame_bits, when constrained, must agree with
    // the chosen format and channel count.
    let sb_iv = &req.iv[0];
    if !sb_iv.is_unset()
        && !sb_iv.empty
        && (sb_iv.lo() > fmt.bits as u64 || sb_iv.hi() < fmt.bits as u64)
    {
        return Err(EINVAL);
    }
    if sb_iv.empty {
        return Err(EINVAL);
    }
    let frame_bits = fmt.bits * channels;
    let fb_iv = &req.iv[1];
    if !fb_iv.is_unset()
        && !fb_iv.empty
        && (fb_iv.lo() > frame_bits as u64 || fb_iv.hi() < frame_bits as u64)
    {
        return Err(EINVAL);
    }
    if fb_iv.empty {
        return Err(EINVAL);
    }
    let frame_bytes = channels * fmt.phys;
    // Period / buffer / periods cross-constraints. Each of
    // period_size (frames), period_bytes, periods, buffer_size
    // (frames), buffer_bytes may be set or unset; the set ones
    // must agree through frame_bytes, and the result must fit the
    // ceilings. Time-based params (period_time/buffer_time/
    // tick_time) are advisory here: an interval that excludes the
    // chosen period/buffer time fails, an unset one is ignored.
    let ps_iv = &req.iv[5];
    let pb_iv = &req.iv[6];
    let pn_iv = &req.iv[7];
    let bs_iv = &req.iv[9];
    let bb_iv = &req.iv[10];
    for iv in [ps_iv, pb_iv, pn_iv, bs_iv, bb_iv] {
        if iv.empty {
            return Err(EINVAL);
        }
    }
    let mut period_size: Option<u32> = None;
    let mut periods: Option<u32> = None;
    let mut buffer_size: Option<u32> = None;
    if !ps_iv.is_unset() {
        let v = ps_iv.lo();
        if v > u32::MAX as u64 {
            return Err(EINVAL);
        }
        period_size = Some(v as u32);
    }
    if !pn_iv.is_unset() {
        let v = pn_iv.lo();
        if v > u32::MAX as u64 {
            return Err(EINVAL);
        }
        periods = Some(v as u32);
    }
    if !bs_iv.is_unset() {
        let v = bs_iv.lo();
        if v > u32::MAX as u64 {
            return Err(EINVAL);
        }
        buffer_size = Some(v as u32);
    }
    if !pb_iv.is_unset() {
        // period_bytes must be a whole number of frames.
        let b = pb_iv.lo();
        if !b.is_multiple_of(frame_bytes as u64) {
            return Err(EINVAL);
        }
        let f = (b / frame_bytes as u64) as u32;
        match period_size {
            Some(p) if p != f => return Err(EINVAL),
            _ => period_size = Some(f),
        }
    }
    if !bb_iv.is_unset() {
        let b = bb_iv.lo();
        if !b.is_multiple_of(frame_bytes as u64) {
            return Err(EINVAL);
        }
        let f = (b / frame_bytes as u64) as u32;
        match buffer_size {
            Some(s) if s != f => return Err(EINVAL),
            _ => buffer_size = Some(f),
        }
    }
    // Fill defaults, then cross-check all relations.
    let period_size = period_size.unwrap_or(DEFAULT_PERIOD_FRAMES);
    let periods = periods.unwrap_or(DEFAULT_PERIODS);
    let buffer_size = buffer_size.unwrap_or_else(|| period_size.saturating_mul(periods));
    if !(PERIOD_MIN_FRAMES..=PERIOD_MAX_FRAMES).contains(&period_size) {
        return Err(EINVAL);
    }
    if !(PERIODS_MIN..=PERIODS_MAX).contains(&periods) {
        return Err(EINVAL);
    }
    if buffer_size != period_size.saturating_mul(periods) {
        return Err(EINVAL);
    }
    let period_bytes = period_size.saturating_mul(frame_bytes);
    let buffer_bytes = buffer_size.saturating_mul(frame_bytes);
    if period_bytes > PERIOD_MAX_BYTES || buffer_bytes > BUFFER_MAX_BYTES {
        return Err(EINVAL);
    }
    // Time-based intervals must admit the chosen sizes: period
    // time in microseconds = period_size * 1e6 / rate.
    let period_us = period_size as u64 * 1_000_000 / rate as u64;
    let buffer_us = buffer_size as u64 * 1_000_000 / rate as u64;
    let pt_iv = &req.iv[4];
    if !pt_iv.is_unset() && !pt_iv.empty && !(pt_iv.lo()..=pt_iv.hi()).contains(&period_us) {
        return Err(EINVAL);
    }
    if pt_iv.empty {
        return Err(EINVAL);
    }
    let bt_iv = &req.iv[8];
    if !bt_iv.is_unset() && !bt_iv.empty && !(bt_iv.lo()..=bt_iv.hi()).contains(&buffer_us) {
        return Err(EINVAL);
    }
    if bt_iv.empty {
        return Err(EINVAL);
    }
    // tick_time is a driver hint (1000000/rate-ish); accept any
    // non-empty interval, reject an empty one.
    if req.iv[11].empty {
        return Err(EINVAL);
    }
    let virtio_rate = rate_idx_for(rate).unwrap_or(0) as u8;
    Ok(Chosen {
        format,
        channels,
        rate,
        sample_bits: fmt.bits,
        frame_bits,
        frame_bytes,
        period_size,
        period_bytes,
        periods,
        buffer_size,
        buffer_bytes,
        virtio_format: fmt.virtio,
        virtio_rate,
    })
}

/// Write a refined choice back into a 608-byte hw_params struct:
/// every mask/interval collapses to the chosen singleton, rmask
/// echoes the request's rmask, cmask marks every parameter the
/// refine constrained (the access/format/channels/rate/size sets),
/// info stays 0 (no MMAP), msbits is the sample width,
/// rate_num/rate_den the exact rate, fifo_size 0.
pub fn hw_params_bytes(c: &Chosen, rmask: u32) -> [u8; HW_PARAMS_LEN] {
    let mut b = [0u8; HW_PARAMS_LEN];
    let w32 = |b: &mut [u8; HW_PARAMS_LEN], off: usize, v: u32| {
        b[off..off + 4].copy_from_slice(&v.to_le_bytes());
    };
    // masks: access bit 3 (RW_INTERLEAVED) in word 0, format bit,
    // subformat 0.
    w32(&mut b, 4, 1u32 << 3);
    let fw = (c.format / 32) as usize;
    w32(&mut b, 4 + 32 + fw * 4, 1u32 << (c.format % 32));
    w32(&mut b, 4 + 64, 1);
    // intervals: singleton [v, v] for each constrained parameter.
    let set_iv = |b: &mut [u8; HW_PARAMS_LEN], idx: usize, v: u32| {
        let off = 260 + idx * 12;
        w32(b, off, v);
        w32(b, off + 4, v);
        w32(b, off + 8, 0);
    };
    set_iv(&mut b, 0, c.sample_bits);
    set_iv(&mut b, 1, c.frame_bits);
    set_iv(&mut b, 2, c.channels);
    set_iv(&mut b, 3, c.rate);
    set_iv(
        &mut b,
        4,
        (c.period_size as u64 * 1_000_000 / c.rate as u64) as u32,
    );
    set_iv(&mut b, 5, c.period_size);
    set_iv(&mut b, 6, c.period_bytes);
    set_iv(&mut b, 7, c.periods);
    set_iv(
        &mut b,
        8,
        (c.buffer_size as u64 * 1_000_000 / c.rate as u64) as u32,
    );
    set_iv(&mut b, 9, c.buffer_size);
    set_iv(&mut b, 10, c.buffer_bytes);
    set_iv(&mut b, 11, 0);
    w32(&mut b, 512, rmask);
    // cmask: every hw param bit (0..=19) except tick_time's
    // advisory slot — the refine pinned all of them.
    w32(&mut b, 516, 0x000f_ffff);
    w32(&mut b, 520, 0); // info
    w32(&mut b, 524, c.sample_bits); // msbits
    w32(&mut b, 528, c.rate); // rate_num
    w32(&mut b, 532, 1); // rate_den
    w32(&mut b, 536, 0); // fifo_size
    b
}

// -------------------------------------------------------------------
// snd_pcm_sw_params
// -------------------------------------------------------------------

/// The parsed `snd_pcm_sw_params` (136 bytes), with the kernel's
/// defaults applied where the caller left a field zero.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SwParams {
    pub tstamp_mode: u32,
    pub period_step: u32,
    pub sleep_min: u32,
    pub avail_min: u32,
    pub xfer_align: u32,
    pub start_threshold: u64,
    pub stop_threshold: u64,
    pub silence_threshold: u64,
    pub silence_size: u64,
    pub boundary: u64,
}

fn rd64(b: &[u8], off: usize) -> u64 {
    u64::from_le_bytes(b[off..off + 8].try_into().unwrap())
}

/// Parse + validate sw_params for a configured `chosen` stream.
/// Defaults (documented choices, matching the values alsa-lib
/// sends for a plain `snd_pcm_sw_params_current` flow): avail_min
/// = period_size, start_threshold = period_size (playback) / 1
/// (capture), stop_threshold = buffer_size, boundary =
/// buffer_size << 20 (a power-of-two multiple of buffer_size, as
/// upstream requires). tstamp_mode must be 0..=3 (NONE/GETTIMEOFDAY/
/// MONOTONIC/MONOTONIC_RAW); period_step and xfer_align must be
/// >= 1; thresholds must fit inside the boundary.
pub fn sw_parse(b: &[u8; SW_PARAMS_LEN], c: &Chosen, stream: usize) -> Result<SwParams, i32> {
    let tstamp_mode = rd32(b, 0);
    if tstamp_mode > 3 {
        return Err(EINVAL);
    }
    let period_step = rd32(b, 4);
    if period_step == 0 {
        return Err(EINVAL);
    }
    let sleep_min = rd32(b, 8);
    let avail_min = rd32(b, 16);
    let xfer_align = rd32(b, 24);
    if xfer_align == 0 {
        return Err(EINVAL);
    }
    let boundary = {
        let v = rd64(b, 64);
        if v == 0 {
            (c.buffer_size as u64) << 20
        } else if !v.is_multiple_of(c.buffer_size as u64)
            || !(v / c.buffer_size as u64).is_power_of_two()
        {
            return Err(EINVAL);
        } else {
            v
        }
    };
    let start_threshold = {
        let v = rd64(b, 32);
        if v == 0 {
            if stream == PLAYBACK {
                c.period_size as u64
            } else {
                1
            }
        } else {
            v
        }
    };
    let stop_threshold = {
        let v = rd64(b, 40);
        if v == 0 {
            c.buffer_size as u64
        } else {
            v
        }
    };
    let silence_threshold = rd64(b, 48);
    let silence_size = rd64(b, 56);
    if avail_min as u64 > c.buffer_size as u64
        || start_threshold > boundary
        || stop_threshold > boundary
        || start_threshold > stop_threshold && stop_threshold != boundary
        || silence_threshold > boundary
        || silence_size > boundary
    {
        return Err(EINVAL);
    }
    Ok(SwParams {
        tstamp_mode,
        period_step,
        sleep_min,
        avail_min: if avail_min == 0 {
            c.period_size
        } else {
            avail_min
        },
        xfer_align,
        start_threshold,
        stop_threshold,
        silence_threshold,
        silence_size,
        boundary,
    })
}

/// The sw_params a fresh substream starts with (before any
/// SW_PARAMS ioctl): the same defaults `sw_parse` applies.
pub fn sw_default(c: &Chosen, stream: usize) -> SwParams {
    SwParams {
        tstamp_mode: 0,
        period_step: 1,
        sleep_min: 0,
        avail_min: c.period_size,
        xfer_align: 1,
        start_threshold: if stream == PLAYBACK {
            c.period_size as u64
        } else {
            1
        },
        stop_threshold: c.buffer_size as u64,
        silence_threshold: 0,
        silence_size: 0,
        boundary: (c.buffer_size as u64) << 20,
    }
}

/// Write sw_params back out (STATUS_EXT / readback flows).
pub fn sw_params_bytes(s: &SwParams) -> [u8; SW_PARAMS_LEN] {
    let mut b = [0u8; SW_PARAMS_LEN];
    let w32 = |b: &mut [u8; SW_PARAMS_LEN], off: usize, v: u32| {
        b[off..off + 4].copy_from_slice(&v.to_le_bytes());
    };
    let w64 = |b: &mut [u8; SW_PARAMS_LEN], off: usize, v: u64| {
        b[off..off + 8].copy_from_slice(&v.to_le_bytes());
    };
    w32(&mut b, 0, s.tstamp_mode);
    w32(&mut b, 4, s.period_step);
    w32(&mut b, 8, s.sleep_min);
    w32(&mut b, 16, s.avail_min);
    w32(&mut b, 24, s.xfer_align);
    w64(&mut b, 32, s.start_threshold);
    w64(&mut b, 40, s.stop_threshold);
    w64(&mut b, 48, s.silence_threshold);
    w64(&mut b, 56, s.silence_size);
    w64(&mut b, 64, s.boundary);
    b
}

// -------------------------------------------------------------------
// Runtime: the per-substream state machine + ring accounting
// -------------------------------------------------------------------

/// One open PCM substream's runtime. `appl`/`hw` are monotonic
/// frame counters (never wrapped in-kernel; the status packer
/// reports them modulo `boundary`, like upstream). The ring itself
/// (buffer_bytes) lives in the kernel wrapper; this model only
/// tracks pointers and state.
#[derive(Clone, Debug)]
pub struct Runtime {
    pub stream: usize,
    pub state: u8,
    pub chosen: Option<Chosen>,
    pub sw: Option<SwParams>,
    pub appl: u64,
    pub hw: u64,
    pub avail_max: u64,
    pub tstamp_type: u32,
    pub trigger_tstamp_type: u32,
    pub user_pversion: u32,
    /// Trigger (START) wall time, for snd_pcm_status.
    pub trig_sec: u64,
    pub trig_nsec: u32,
}

impl Runtime {
    pub fn new(stream: usize) -> Runtime {
        Runtime {
            stream,
            state: ST_OPEN,
            chosen: None,
            sw: None,
            appl: 0,
            hw: 0,
            avail_max: 0,
            tstamp_type: 0,
            trigger_tstamp_type: 0,
            user_pversion: 0x0002_0012,
            trig_sec: 0,
            trig_nsec: 0,
        }
    }

    fn need_hw(&self) -> Result<&Chosen, i32> {
        self.chosen.as_ref().ok_or(EBADFD)
    }

    pub fn sw(&self) -> SwParams {
        match (&self.chosen, &self.sw) {
            (Some(_), Some(s)) => *s,
            (Some(c), None) => sw_default(c, self.stream),
            _ => SwParams {
                tstamp_mode: 0,
                period_step: 1,
                sleep_min: 0,
                avail_min: 0,
                xfer_align: 1,
                start_threshold: 0,
                stop_threshold: 0,
                silence_threshold: 0,
                silence_size: 0,
                boundary: 0,
            },
        }
    }

    /// HW_PARAMS / HW_REFINE target states: OPEN or SETUP.
    pub fn hw_params(&mut self, caps: &Caps, req: &HwReq) -> Result<Chosen, i32> {
        if self.state != ST_OPEN && self.state != ST_SETUP {
            return Err(EBADFD);
        }
        let c = refine(caps, req)?;
        self.chosen = Some(c);
        self.sw = Some(sw_default(&c, self.stream));
        self.appl = 0;
        self.hw = 0;
        self.avail_max = 0;
        self.state = ST_SETUP;
        Ok(c)
    }

    /// HW_FREE: OPEN/SETUP/PREPARED/XRUN -> OPEN, params dropped.
    pub fn hw_free(&mut self) -> Result<(), i32> {
        match self.state {
            ST_OPEN | ST_SETUP | ST_PREPARED | ST_XRUN => {
                self.chosen = None;
                self.sw = None;
                self.appl = 0;
                self.hw = 0;
                self.state = ST_OPEN;
                Ok(())
            }
            _ => Err(EBADFD),
        }
    }

    /// SW_PARAMS: any state with hw_params configured.
    pub fn sw_params(&mut self, b: &[u8; SW_PARAMS_LEN]) -> Result<(), i32> {
        let c = *self.need_hw()?;
        self.sw = Some(sw_parse(b, &c, self.stream)?);
        Ok(())
    }

    /// PREPARE: SETUP/XRUN/PAUSED -> PREPARED, pointers reset.
    pub fn prepare(&mut self) -> Result<(), i32> {
        match self.state {
            ST_SETUP | ST_XRUN | ST_PAUSED => {
                self.appl = 0;
                self.hw = 0;
                self.state = ST_PREPARED;
                Ok(())
            }
            _ => Err(EBADFD),
        }
    }

    /// START: PREPARED -> RUNNING. The caller passes the trigger
    /// wall time (sec, nsec).
    pub fn start(&mut self, sec: u64, nsec: u32) -> Result<(), i32> {
        if self.state != ST_PREPARED {
            return Err(EBADFD);
        }
        self.trig_sec = sec;
        self.trig_nsec = nsec;
        self.state = ST_RUNNING;
        Ok(())
    }

    /// STOP / DROP: RUNNING/PAUSED/DRAINING/PREPARED -> SETUP.
    pub fn stop(&mut self) -> Result<(), i32> {
        match self.state {
            ST_RUNNING | ST_PAUSED | ST_DRAINING | ST_PREPARED => {
                self.appl = 0;
                self.hw = 0;
                self.state = ST_SETUP;
                Ok(())
            }
            _ => Err(EBADFD),
        }
    }

    /// DRAIN: RUNNING/PAUSED -> DRAINING, PREPARED -> SETUP.
    pub fn drain(&mut self) -> Result<(), i32> {
        match self.state {
            ST_RUNNING | ST_PAUSED => {
                self.state = ST_DRAINING;
                Ok(())
            }
            ST_PREPARED => {
                self.state = ST_SETUP;
                Ok(())
            }
            _ => Err(EBADFD),
        }
    }

    /// Draining completes once the device consumed everything.
    pub fn drain_done(&self) -> bool {
        self.state == ST_DRAINING && self.appl == self.hw
    }

    /// PAUSE: push RUNNING -> PAUSED, release PAUSED -> RUNNING.
    pub fn pause(&mut self, push: bool) -> Result<(), i32> {
        if push {
            if self.state != ST_RUNNING {
                return Err(EBADFD);
            }
            self.state = ST_PAUSED;
        } else {
            if self.state != ST_PAUSED {
                return Err(EBADFD);
            }
            self.state = ST_RUNNING;
        }
        Ok(())
    }

    /// XRUN ioctl: XRUN -> SETUP (the recovery path).
    pub fn xrun(&mut self) -> Result<(), i32> {
        if self.state != ST_XRUN {
            return Err(EBADFD);
        }
        self.appl = 0;
        self.hw = 0;
        self.state = ST_SETUP;
        Ok(())
    }

    /// RESET: any configured state -> SETUP, pointers reset.
    pub fn reset(&mut self) -> Result<(), i32> {
        if self.chosen.is_none() {
            return Err(EBADFD);
        }
        self.appl = 0;
        self.hw = 0;
        self.state = ST_SETUP;
        Ok(())
    }

    /// RESUME: only from SUSPENDED; this model never suspends, so
    /// it always fails (documented: no PM model, like the ctl
    /// POWER_STATE D0 answer).
    pub fn resume(&mut self) -> Result<(), i32> {
        Err(EINVAL)
    }

    /// Frames available to read (capture) or write (playback).
    pub fn avail(&self) -> u64 {
        let Some(c) = self.chosen else { return 0 };
        let used = self.appl.saturating_sub(self.hw);
        if self.stream == PLAYBACK {
            (c.buffer_size as u64).saturating_sub(used)
        } else {
            used
        }
    }

    /// Frames of delay (queued but not yet consumed/produced).
    pub fn delay(&self) -> u64 {
        self.appl.saturating_sub(self.hw)
    }

    fn note_avail(&mut self) {
        let a = self.avail();
        if a > self.avail_max {
            self.avail_max = a;
        }
    }

    /// Userspace wrote `frames` (already staged in the ring by the
    /// caller): advance appl, clamp to the ring, and auto-start
    /// from PREPARED once start_threshold is reached — the
    /// aplay-style flow (the trigger time is stamped here from the
    /// caller's wall clock). Returns the frames accepted.
    /// Wrong-state: OPEN/SETUP -> EBADFD, XRUN/DRAINING -> EPIPE.
    pub fn write_frames(&mut self, frames: u64, sec: u64, nsec: u32) -> Result<u64, i32> {
        match self.state {
            ST_OPEN | ST_SETUP => return Err(EBADFD),
            ST_XRUN | ST_DRAINING => return Err(EPIPE),
            ST_PREPARED | ST_RUNNING | ST_PAUSED => {}
            _ => return Err(EBADFD),
        }
        let n = frames.min(self.avail());
        self.appl += n;
        self.note_avail();
        if self.state == ST_PREPARED && self.delay() >= self.sw().start_threshold {
            self.trig_sec = sec;
            self.trig_nsec = nsec;
            self.state = ST_RUNNING;
        }
        Ok(n)
    }

    /// Userspace read `frames` (already taken from the ring by the
    /// caller): advance appl. Wrong-state mirrors write_frames.
    pub fn read_frames(&mut self, frames: u64) -> Result<u64, i32> {
        match self.state {
            ST_OPEN | ST_SETUP => return Err(EBADFD),
            ST_XRUN | ST_DRAINING => return Err(EPIPE),
            ST_PREPARED | ST_RUNNING | ST_PAUSED => {}
            _ => return Err(EBADFD),
        }
        let n = frames.min(self.avail());
        self.appl += n;
        self.note_avail();
        Ok(n)
    }

    /// The device consumed (playback) or produced (capture) `n`
    /// frames: advance hw. Playback over-consumption and capture
    /// overrun both land in XRUN, like upstream's pointer update.
    pub fn hw_advance(&mut self, n: u64) {
        let Some(c) = self.chosen else { return };
        self.hw += n;
        if self.stream == PLAYBACK {
            if self.state == ST_RUNNING && self.hw > self.appl {
                self.state = ST_XRUN;
            }
        } else if self.hw.saturating_sub(self.appl) > c.buffer_size as u64
            && self.state == ST_RUNNING
        {
            self.state = ST_XRUN;
        }
        if self.state == ST_DRAINING && self.appl == self.hw {
            self.state = ST_SETUP;
        }
    }

    /// REWIND / FORWARD: move appl within the valid window and
    /// return the frames actually moved.
    pub fn rewind(&mut self, frames: u64) -> Result<u64, i32> {
        match self.state {
            ST_RUNNING | ST_PAUSED | ST_DRAINING | ST_PREPARED => {}
            _ => return Err(EBADFD),
        }
        let Some(c) = self.chosen else {
            return Err(EBADFD);
        };
        let back = if self.stream == PLAYBACK {
            self.appl.saturating_sub(self.hw)
        } else {
            self.appl
                .saturating_sub(self.hw.saturating_sub(c.buffer_size as u64))
        };
        let n = frames.min(back);
        self.appl -= n;
        Ok(n)
    }

    pub fn forward(&mut self, frames: u64) -> Result<u64, i32> {
        match self.state {
            ST_RUNNING | ST_PAUSED | ST_DRAINING | ST_PREPARED => {}
            _ => return Err(EBADFD),
        }
        let Some(c) = self.chosen else {
            return Err(EBADFD);
        };
        let fwd = if self.stream == PLAYBACK {
            (self.hw + c.buffer_size as u64).saturating_sub(self.appl)
        } else {
            self.hw.saturating_sub(self.appl)
        };
        let n = frames.min(fwd);
        self.appl += n;
        Ok(n)
    }

    /// Pack `snd_pcm_status` (152 bytes): state, trigger tstamp,
    /// current tstamp (caller-supplied wall time), appl/hw modulo
    /// the boundary, delay, avail, avail_max.
    pub fn status_bytes(&self, sec: u64, nsec: u32) -> [u8; STATUS_LEN] {
        let mut b = [0u8; STATUS_LEN];
        let w32 = |b: &mut [u8; STATUS_LEN], off: usize, v: u32| {
            b[off..off + 4].copy_from_slice(&v.to_le_bytes());
        };
        let w64 = |b: &mut [u8; STATUS_LEN], off: usize, v: u64| {
            b[off..off + 8].copy_from_slice(&v.to_le_bytes());
        };
        let wts = |b: &mut [u8; STATUS_LEN], off: usize, s: u64, ns: u32| {
            w64(b, off, s);
            w32(b, off + 8, ns);
            w32(b, off + 12, 0);
        };
        let sw = self.sw();
        let boundary = if sw.boundary == 0 { 1 } else { sw.boundary };
        w32(&mut b, 0, self.state as u32);
        wts(&mut b, 8, self.trig_sec, self.trig_nsec);
        wts(&mut b, 24, sec, nsec);
        w64(&mut b, 40, self.appl % boundary);
        w64(&mut b, 48, self.hw % boundary);
        w64(&mut b, 56, self.delay());
        w64(&mut b, 64, self.avail());
        w64(&mut b, 72, self.avail_max);
        w32(&mut b, 80, 0); // overrange
        w32(&mut b, 84, 0); // suspended_state
        b
    }

    /// Pack `snd_pcm_sync_ptr` (136 bytes): flags echo, mmap
    /// status (state/hw_ptr/tstamp), mmap control (appl/avail_min).
    pub fn sync_ptr_bytes(&self, flags: u32, sec: u64, nsec: u32) -> [u8; SYNC_PTR_LEN] {
        let mut b = [0u8; SYNC_PTR_LEN];
        let w32 = |b: &mut [u8; SYNC_PTR_LEN], off: usize, v: u32| {
            b[off..off + 4].copy_from_slice(&v.to_le_bytes());
        };
        let w64 = |b: &mut [u8; SYNC_PTR_LEN], off: usize, v: u64| {
            b[off..off + 8].copy_from_slice(&v.to_le_bytes());
        };
        let sw = self.sw();
        let boundary = if sw.boundary == 0 { 1 } else { sw.boundary };
        w32(&mut b, 0, flags);
        w32(&mut b, 8, self.state as u32);
        w64(&mut b, 16, self.hw % boundary);
        w64(&mut b, 24, sec);
        w32(&mut b, 32, nsec);
        w32(&mut b, 40, 0); // suspended_state
        w64(&mut b, 72, self.appl % boundary);
        w32(&mut b, 80, sw.avail_min);
        b
    }
}

/// ALSA format id -> virtio-snd format enum. Every entry of
/// FMTS is covered; anything else is not representable on the
/// wire and maps to S16 (the refine never emits it).
pub fn virtio_format(alsa_fmt: u32) -> u8 {
    match fmt_for_alsa(alsa_fmt) {
        Some(f) => f.virtio,
        None => 5, // S16
    }
}

/// Sample rate (Hz) -> virtio-snd rate enum. The refine only
/// picks rates the device advertised, so the fallback (48000)
/// is unreachable in practice.
pub fn virtio_rate(hz: u32) -> u8 {
    match hz {
        5512 => 0,
        8000 => 1,
        11025 => 2,
        16000 => 3,
        22050 => 4,
        32000 => 5,
        44100 => 6,
        48000 => 7,
        64000 => 8,
        88200 => 9,
        96000 => 10,
        176400 => 11,
        192000 => 12,
        384000 => 13,
        _ => 7,
    }
}

/// ALSA format id -> short name (for /proc/asound leaves).
pub fn fmt_name(id: u32) -> &'static str {
    match id {
        0 => "S8",
        1 => "U8",
        2 => "S16_LE",
        4 => "U16_LE",
        6 => "S24_LE",
        8 => "U24_LE",
        10 => "S32_LE",
        12 => "U32_LE",
        14 => "FLOAT_LE",
        16 => "FLOAT64_LE",
        18 => "IEC958_SUBFRAME_LE",
        25 => "S20_LE",
        27 => "U20_LE",
        32 => "S24_3LE",
        34 => "U24_3LE",
        36 => "S20_3LE",
        38 => "U20_3LE",
        40 => "S18_3LE",
        42 => "U18_3LE",
        48 => "DSD_U8",
        49 => "DSD_U16_LE",
        50 => "DSD_U32_LE",
        _ => "UNKNOWN",
    }
}

/// PCM state number -> upstream state name.
pub fn state_name(s: u8) -> &'static str {
    match s {
        ST_OPEN => "OPEN",
        ST_SETUP => "SETUP",
        ST_PREPARED => "PREPARED",
        ST_RUNNING => "RUNNING",
        ST_XRUN => "XRUN",
        ST_DRAINING => "DRAINING",
        ST_PAUSED => "PAUSED",
        ST_SUSPENDED => "SUSPENDED",
        ST_DISCONNECTED => "DISCONNECTED",
        _ => "UNKNOWN",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn caps_all() -> Caps {
        Caps {
            formats: u64::MAX,
            rates: u64::MAX,
            ch_min: 1,
            ch_max: 2,
        }
    }

    fn w32(b: &mut [u8; HW_PARAMS_LEN], off: usize, v: u32) {
        b[off..off + 4].copy_from_slice(&v.to_le_bytes());
    }

    fn set_mask(b: &mut [u8; HW_PARAMS_LEN], which: usize, bit: u32) {
        let off = 4 + which * 32 + (bit / 32) as usize * 4;
        let cur = u32::from_le_bytes(b[off..off + 4].try_into().unwrap());
        w32(b, off, cur | (1u32 << (bit % 32)));
    }

    fn set_iv(b: &mut [u8; HW_PARAMS_LEN], idx: usize, min: u32, max: u32) {
        let off = 260 + idx * 12;
        w32(b, off, min);
        w32(b, off + 4, max);
        w32(b, off + 8, 0);
    }

    fn unset_iv(b: &mut [u8; HW_PARAMS_LEN], idx: usize) {
        set_iv(b, idx, 0, u32::MAX);
    }

    /// A fully valid request: RW_INTERLEAVED, S16_LE, STD,
    /// channels [1,2], rate [8000,48000], period 1024f, 4 periods.
    fn req_valid() -> [u8; HW_PARAMS_LEN] {
        let mut b = [0u8; HW_PARAMS_LEN];
        set_mask(&mut b, 0, 3);
        set_mask(&mut b, 1, 2);
        set_mask(&mut b, 2, 0);
        for i in 0..12 {
            unset_iv(&mut b, i);
        }
        set_iv(&mut b, 2, 2, 2);
        set_iv(&mut b, 3, 48000, 48000);
        set_iv(&mut b, 5, 1024, 1024);
        set_iv(&mut b, 7, 4, 4);
        b
    }

    #[test]
    fn refine_defaults_and_singleton() {
        let b = req_valid();
        let c = refine(&caps_all(), &HwReq::parse(&b)).unwrap();
        assert_eq!(c.format, 2);
        assert_eq!(c.channels, 2);
        assert_eq!(c.rate, 48000);
        assert_eq!(c.period_size, 1024);
        assert_eq!(c.periods, 4);
        assert_eq!(c.buffer_size, 4096);
        assert_eq!(c.frame_bytes, 4);
        assert_eq!(c.period_bytes, 4096);
        assert_eq!(c.buffer_bytes, 16384);
        assert_eq!(c.virtio_format, VFMT_S16);
        assert_eq!(c.virtio_rate, 7);
        // Writeback round-trips through the parser.
        let out = hw_params_bytes(&c, 0);
        let c2 = refine(&caps_all(), &HwReq::parse(&out)).unwrap();
        assert_eq!(c, c2);
    }

    #[test]
    fn refine_unconstrained_picks_defaults() {
        let mut b = [0u8; HW_PARAMS_LEN];
        for i in 0..12 {
            unset_iv(&mut b, i);
        }
        let c = refine(&caps_all(), &HwReq::parse(&b)).unwrap();
        assert_eq!((c.format, c.rate, c.channels), (2, 48000, 1));
        assert_eq!((c.period_size, c.periods), (1024, 4));
    }

    #[test]
    fn refine_rejects() {
        // MMAP-only access.
        let mut b = req_valid();
        b[4..36].fill(0);
        set_mask(&mut b, 0, 0);
        assert_eq!(refine(&caps_all(), &HwReq::parse(&b)), Err(EINVAL));
        // Big-endian format has no virtio counterpart.
        let mut b = req_valid();
        b[36..68].fill(0);
        set_mask(&mut b, 1, 3);
        assert_eq!(refine(&caps_all(), &HwReq::parse(&b)), Err(EINVAL));
        // Rate outside the table.
        let mut b = req_valid();
        set_iv(&mut b, 3, 12345, 12345);
        assert_eq!(refine(&caps_all(), &HwReq::parse(&b)), Err(EINVAL));
        // Channels above ch_max.
        let mut b = req_valid();
        set_iv(&mut b, 3, 8000, 48000);
        set_iv(&mut b, 2, 3, 4);
        assert_eq!(refine(&caps_all(), &HwReq::parse(&b)), Err(EINVAL));
        // period_bytes not a whole number of frames (4097 % 4).
        let mut b = req_valid();
        set_iv(&mut b, 6, 4097, 4097);
        assert_eq!(refine(&caps_all(), &HwReq::parse(&b)), Err(EINVAL));
        // buffer_size contradicting period_size * periods.
        let mut b = req_valid();
        set_iv(&mut b, 9, 4095, 4095);
        assert_eq!(refine(&caps_all(), &HwReq::parse(&b)), Err(EINVAL));
        // Device without S16_LE at all.
        let caps = Caps {
            formats: 1u64 << VFMT_S32,
            rates: u64::MAX,
            ch_min: 1,
            ch_max: 2,
        };
        let b = req_valid();
        assert_eq!(refine(&caps, &HwReq::parse(&b)), Err(EINVAL));
    }

    #[test]
    fn refine_picks_lowest_rate_in_range_and_preferred_format() {
        // Rate interval [40000, 44100] -> 44100 (only supported in range).
        let mut b = req_valid();
        set_iv(&mut b, 3, 40000, 44100);
        let c = refine(&caps_all(), &HwReq::parse(&b)).unwrap();
        assert_eq!(c.rate, 44100);
        // Wide interval [8000, 48000] -> lowest supported, 8000.
        let mut b = req_valid();
        set_iv(&mut b, 3, 8000, 48000);
        let c = refine(&caps_all(), &HwReq::parse(&b)).unwrap();
        assert_eq!(c.rate, 8000);
        // Format set {S32_LE, S16_LE} -> S16_LE by preference.
        let mut b = req_valid();
        set_mask(&mut b, 1, 10);
        let c = refine(&caps_all(), &HwReq::parse(&b)).unwrap();
        assert_eq!(c.format, 2);
        // Mono request.
        let mut b = req_valid();
        set_iv(&mut b, 2, 1, 1);
        let c = refine(&caps_all(), &HwReq::parse(&b)).unwrap();
        assert_eq!((c.channels, c.frame_bytes), (1, 2));
        // A channel range refines to its lowest value.
        let mut b = req_valid();
        set_iv(&mut b, 2, 1, 2);
        let c = refine(&caps_all(), &HwReq::parse(&b)).unwrap();
        assert_eq!(c.channels, 1);
    }

    #[test]
    fn caps_from_info_offsets() {
        let mut rec = [0u8; 32];
        rec[0..4].copy_from_slice(&3u32.to_le_bytes());
        rec[8..16].copy_from_slice(&(1u64 << VFMT_S16).to_le_bytes());
        rec[16..24].copy_from_slice(&(1u64 << 7).to_le_bytes());
        rec[24] = 0;
        rec[25] = 1;
        rec[26] = 2;
        let c = Caps::from_info(&rec);
        assert_eq!(c.formats, 1u64 << VFMT_S16);
        assert!(rate_supported(c.rates, 48000));
        assert!(!rate_supported(c.rates, 44100));
        assert!(fmt_supported(c.formats, 2));
        assert!(!fmt_supported(c.formats, 10));
    }

    fn rt_setup() -> Runtime {
        let mut rt = Runtime::new(PLAYBACK);
        let b = req_valid();
        rt.hw_params(&caps_all(), &HwReq::parse(&b)).unwrap();
        rt
    }

    #[test]
    fn state_machine_playback() {
        let mut rt = Runtime::new(PLAYBACK);
        assert_eq!(rt.state, ST_OPEN);
        assert_eq!(rt.write_frames(1, 0, 0), Err(EBADFD));
        assert_eq!(rt.prepare(), Err(EBADFD));
        let b = req_valid();
        rt.hw_params(&caps_all(), &HwReq::parse(&b)).unwrap();
        assert_eq!(rt.state, ST_SETUP);
        assert_eq!(rt.start(0, 0), Err(EBADFD));
        rt.prepare().unwrap();
        assert_eq!(rt.state, ST_PREPARED);
        // Below start_threshold (1024): stays PREPARED.
        assert_eq!(rt.write_frames(512, 7, 8).unwrap(), 512);
        assert_eq!(rt.state, ST_PREPARED);
        assert_eq!(rt.avail(), 4096 - 512);
        assert_eq!(rt.delay(), 512);
        // Reaching the threshold auto-starts, trigger stamped.
        assert_eq!(rt.write_frames(512, 7, 8).unwrap(), 512);
        assert_eq!(rt.state, ST_RUNNING);
        assert_eq!((rt.trig_sec, rt.trig_nsec), (7, 8));
        // Ring full: further writes clamp to 0.
        assert_eq!(rt.write_frames(4096, 0, 0).unwrap(), 3072);
        assert_eq!(rt.write_frames(1, 0, 0).unwrap(), 0);
        // Device consumes a period; delay drops, avail returns.
        rt.hw_advance(1024);
        assert_eq!((rt.delay(), rt.avail()), (3072, 1024));
        // Pause / resume round trip.
        rt.pause(true).unwrap();
        assert_eq!(rt.state, ST_PAUSED);
        rt.pause(false).unwrap();
        assert_eq!(rt.state, ST_RUNNING);
        // Drain completes when hw catches appl.
        rt.drain().unwrap();
        assert_eq!(rt.state, ST_DRAINING);
        assert_eq!(rt.write_frames(1, 0, 0), Err(EPIPE));
        rt.hw_advance(3072);
        assert_eq!(rt.state, ST_SETUP);
        // RESET / HW_FREE ladder.
        assert_eq!(rt.prepare(), Ok(()));
        rt.reset().unwrap();
        assert_eq!(rt.state, ST_SETUP);
        rt.hw_free().unwrap();
        assert_eq!(rt.state, ST_OPEN);
        let c = rt.hw_params(&caps_all(), &HwReq::parse(&b)).unwrap();
        assert_eq!(c.format, 2);
        assert_eq!(rt.state, ST_SETUP);
    }

    #[test]
    fn xrun_recovery_and_rewind() {
        let mut rt = rt_setup();
        rt.prepare().unwrap();
        rt.write_frames(1024, 0, 0).unwrap();
        assert_eq!(rt.state, ST_RUNNING);
        // Over-consumption -> XRUN; XRUN ioctl recovers to SETUP.
        rt.hw_advance(2048);
        assert_eq!(rt.state, ST_XRUN);
        assert_eq!(rt.write_frames(1, 0, 0), Err(EPIPE));
        rt.xrun().unwrap();
        assert_eq!(rt.state, ST_SETUP);
        // Rewind / forward window.
        rt.prepare().unwrap();
        rt.write_frames(2048, 0, 0).unwrap();
        assert_eq!(rt.rewind(512).unwrap(), 512);
        assert_eq!(rt.delay(), 1536);
        assert_eq!(rt.forward(512).unwrap(), 512);
        assert_eq!(rt.delay(), 2048);
        assert_eq!(rt.rewind(99999).unwrap(), 2048);
    }

    #[test]
    fn capture_overrun_xrun() {
        let mut rt = Runtime::new(CAPTURE);
        let b = req_valid();
        rt.hw_params(&caps_all(), &HwReq::parse(&b)).unwrap();
        rt.prepare().unwrap();
        rt.start(0, 0).unwrap();
        // Device produces more than the ring holds -> overrun XRUN.
        rt.hw_advance(4097);
        assert_eq!(rt.state, ST_XRUN);
    }

    #[test]
    fn sw_params_validation() {
        let rt = rt_setup();
        let c = rt.chosen.unwrap();
        // alsa-lib's default sw_params: period_step 1, xfer_align 1.
        let mut b = [0u8; SW_PARAMS_LEN];
        b[4..8].copy_from_slice(&1u32.to_le_bytes());
        b[24..28].copy_from_slice(&1u32.to_le_bytes());
        let s = sw_parse(&b, &c, PLAYBACK).unwrap();
        assert_eq!(s.avail_min, 1024);
        assert_eq!(s.start_threshold, 1024);
        assert_eq!(s.stop_threshold, 4096);
        assert_eq!(s.boundary, 4096u64 << 20);
        // Bad tstamp mode.
        let mut b2 = b;
        b2[0..4].copy_from_slice(&9u32.to_le_bytes());
        assert_eq!(sw_parse(&b2, &c, PLAYBACK), Err(EINVAL));
        // Boundary not a power-of-two multiple of buffer_size.
        let mut b3 = b;
        b3[64..72].copy_from_slice(&(4096u64 * 3).to_le_bytes());
        assert_eq!(sw_parse(&b3, &c, PLAYBACK), Err(EINVAL));
        // avail_min past the buffer.
        let mut b4 = b;
        b4[16..20].copy_from_slice(&8192u32.to_le_bytes());
        assert_eq!(sw_parse(&b4, &c, PLAYBACK), Err(EINVAL));
        // Capture default start_threshold is 1.
        let s = sw_parse(&b, &c, CAPTURE).unwrap();
        assert_eq!(s.start_threshold, 1);
        // Round-trip through the writer.
        assert_eq!(sw_params_bytes(&s), {
            let mut exp = [0u8; SW_PARAMS_LEN];
            exp[4..8].copy_from_slice(&1u32.to_le_bytes());
            exp[16..20].copy_from_slice(&1024u32.to_le_bytes());
            exp[24..28].copy_from_slice(&1u32.to_le_bytes());
            exp[32..40].copy_from_slice(&1u64.to_le_bytes());
            exp[40..48].copy_from_slice(&4096u64.to_le_bytes());
            exp[64..72].copy_from_slice(&(4096u64 << 20).to_le_bytes());
            exp
        });
    }

    #[test]
    fn status_packing_offsets() {
        let mut rt = rt_setup();
        rt.prepare().unwrap();
        rt.write_frames(1024, 3, 4).unwrap();
        rt.hw_advance(24);
        let st = rt.status_bytes(100, 500);
        let r32 = |off: usize| u32::from_le_bytes(st[off..off + 4].try_into().unwrap());
        let r64 = |off: usize| u64::from_le_bytes(st[off..off + 8].try_into().unwrap());
        assert_eq!(r32(0), ST_RUNNING as u32);
        assert_eq!((r64(8), r32(16)), (3, 4)); // trigger tstamp
        assert_eq!((r64(24), r32(32)), (100, 500)); // tstamp
        assert_eq!(r64(40), 1024); // appl_ptr
        assert_eq!(r64(48), 24); // hw_ptr
        assert_eq!(r64(56), 1000); // delay
        assert_eq!(r64(64), 4096 - 1000); // avail
        assert_eq!(r64(72), 3072); // avail_max (avail right after the write)
                                   // sync_ptr mirrors state/hw/appl.
        let sp = rt.sync_ptr_bytes(1, 100, 500);
        assert_eq!(u32::from_le_bytes(sp[0..4].try_into().unwrap()), 1);
        assert_eq!(
            u32::from_le_bytes(sp[8..12].try_into().unwrap()),
            ST_RUNNING as u32
        );
        assert_eq!(u64::from_le_bytes(sp[16..24].try_into().unwrap()), 24);
        assert_eq!(u64::from_le_bytes(sp[72..80].try_into().unwrap()), 1024);
    }
}
