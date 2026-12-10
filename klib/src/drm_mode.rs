//! drm_mode — DRM/KMS modesetting model (drivers/gpu/drm/drm_modes.c,
//! include/uapi/drm/drm_mode.h, include/uapi/drm/drm.h).
//!
//! Pure, host-testable model of the Linux DRM modesetting ABI: the UAPI
//! structs (exact layouts, verified against /usr/include/drm/drm_mode.h
//! and drm.h on the build host), mode validation / refresh / equality,
//! and framebuffer-creation validation. The live driver state (one
//! CRTC, one encoder, one connector, one framebuffer bound to the GOP
//! scanout) lives in kernel/src/kms.rs.
//!
//! NOTE (no linux-ref): ~/linux-ref does not exist on this machine and
//! rust-anything is not installed yet, so this rung was written from
//! the UAPI headers and the DRM documentation, not from a recorded C
//! corpus — the record → diff → gate step is pending rust-anything +
//! ~/linux-ref (see issues/31-kms.md). The layout sizes and ioctl
//! numbers below are asserted by the tests in drm_mode_tests.inc.

/// DRM char major (drivers/gpu/drm/drm_drv.c: drm_dev_alloc).
pub const DRM_MAJOR: u32 = 226;

/// DRM ioctl numbers — _IOWR('d', nr, struct) encodings, verified
/// against /usr/include/drm/drm.h (DRM_IOCTL_*).
pub const DRM_IOCTL_VERSION: u64 = 0xC040_6400;
pub const DRM_IOCTL_GET_CAP: u64 = 0xC010_640C;
pub const DRM_IOCTL_MODE_GETRESOURCES: u64 = 0xC040_64A0;
pub const DRM_IOCTL_MODE_GETCRTC: u64 = 0xC068_64A1;
pub const DRM_IOCTL_MODE_SETCRTC: u64 = 0xC068_64A2;
pub const DRM_IOCTL_MODE_GETENCODER: u64 = 0xC014_64A6;
pub const DRM_IOCTL_MODE_GETCONNECTOR: u64 = 0xC050_64A7;
pub const DRM_IOCTL_MODE_GETFB: u64 = 0xC01C_64AD;
pub const DRM_IOCTL_MODE_ADDFB: u64 = 0xC01C_64AE;
pub const DRM_IOCTL_MODE_RMFB: u64 = 0xC004_64AF;
pub const DRM_IOCTL_MODE_CREATE_DUMB: u64 = 0xC020_64B2;
pub const DRM_IOCTL_MODE_MAP_DUMB: u64 = 0xC010_64B3;
pub const DRM_IOCTL_MODE_DESTROY_DUMB: u64 = 0xC004_64B4;
pub const DRM_IOCTL_MODE_ADDFB2: u64 = 0xC068_64B8;
pub const DRM_IOCTL_MODE_GETFB2: u64 = 0xC068_64CE;

/// DRM_MODE_CONNECTOR_* (uapi/drm/drm_mode.h).
pub const CONNECTOR_UNKNOWN: u32 = 0;
pub const CONNECTOR_VGA: u32 = 1;

/// DRM_MODE_ENCODER_* (uapi/drm/drm_mode.h).
pub const ENCODER_NONE: u32 = 0;
pub const ENCODER_DAC: u32 = 1;
pub const ENCODER_TMDS: u32 = 2;

/// enum drm_connector_status (include/drm/drm_connector.h — kernel-
/// internal enum, no UAPI #defines; values verified against upstream).
pub const STATUS_CONNECTED: u32 = 1;
pub const STATUS_DISCONNECTED: u32 = 2;
pub const STATUS_UNKNOWN: u32 = 3;

/// enum subpixel_order (uapi/drm/drm_mode.h values, libdrm order).
pub const SUBPIXEL_UNKNOWN: u32 = 0;
pub const SUBPIXEL_NONE: u32 = 5;

/// DRM_MODE_FLAG_* (uapi/drm/drm_mode.h).
pub const MODE_FLAG_PHSYNC: u32 = 1 << 0;
pub const MODE_FLAG_NHSYNC: u32 = 1 << 1;
pub const MODE_FLAG_PVSYNC: u32 = 1 << 2;
pub const MODE_FLAG_NVSYNC: u32 = 1 << 3;
pub const MODE_FLAG_INTERLACE: u32 = 1 << 4;
pub const MODE_FLAG_DBLSCAN: u32 = 1 << 5;

/// DRM_MODE_TYPE_* (uapi/drm/drm_mode.h).
pub const MODE_TYPE_BUILTIN: u32 = 1 << 0;
pub const MODE_TYPE_PREFERRED: u32 = 1 << 3;

/// DRM_CAP_* (uapi/drm/drm.h).
pub const CAP_DUMB_BUFFER: u64 = 0x1;
pub const CAP_DUMB_PREFERRED_DEPTH: u64 = 0x3;
pub const CAP_ADDFB2_MODIFIERS: u64 = 0x10;

/// DRM_FORMAT_* fourcc codes (uapi/drm/drm_fourcc.h, little-endian).
pub const FORMAT_XRGB8888: u32 = 0x3432_5258;
pub const FORMAT_XBGR8888: u32 = 0x3432_4258;

/// errno values used by the validation helpers (Linux numbers).
pub const EINVAL: i32 = -22;
pub const ENOMEM: i32 = -12;

/// drm_mode_modeinfo (uapi/drm/drm_mode.h) — 68 bytes.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ModeInfo {
    pub clock: u32,
    pub hdisplay: u16,
    pub hsync_start: u16,
    pub hsync_end: u16,
    pub htotal: u16,
    pub hskew: u16,
    pub vdisplay: u16,
    pub vsync_start: u16,
    pub vsync_end: u16,
    pub vtotal: u16,
    pub vscan: u16,
    pub vrefresh: u32,
    pub flags: u32,
    pub mode_type: u32,
    pub name: [u8; 32],
}

/// drm_mode_card_res (uapi/drm/drm_mode.h) — 64 bytes.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct CardRes {
    pub fb_id_ptr: u64,
    pub crtc_id_ptr: u64,
    pub connector_id_ptr: u64,
    pub encoder_id_ptr: u64,
    pub count_fbs: u32,
    pub count_crtcs: u32,
    pub count_connectors: u32,
    pub count_encoders: u32,
    pub min_width: u32,
    pub max_width: u32,
    pub min_height: u32,
    pub max_height: u32,
}

/// drm_mode_crtc (uapi/drm/drm_mode.h) — 104 bytes.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct Crtc {
    pub set_connectors_ptr: u64,
    pub count_connectors: u32,
    pub crtc_id: u32,
    pub fb_id: u32,
    pub x: u32,
    pub y: u32,
    pub gamma_size: u32,
    pub mode_valid: u32,
    pub mode: ModeInfo,
}

/// drm_mode_get_encoder (uapi/drm/drm_mode.h) — 20 bytes.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct GetEncoder {
    pub encoder_id: u32,
    pub encoder_type: u32,
    pub crtc_id: u32,
    pub possible_crtcs: u32,
    pub possible_clones: u32,
}

/// drm_mode_get_connector (uapi/drm/drm_mode.h) — 80 bytes.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct GetConnector {
    pub encoders_ptr: u64,
    pub modes_ptr: u64,
    pub props_ptr: u64,
    pub prop_values_ptr: u64,
    pub count_modes: u32,
    pub count_props: u32,
    pub count_encoders: u32,
    pub encoder_id: u32,
    pub connector_id: u32,
    pub connector_type: u32,
    pub connector_type_id: u32,
    pub connection: u32,
    pub mm_width: u32,
    pub mm_height: u32,
    pub subpixel: u32,
    pub pad: u32,
}

/// drm_mode_fb_cmd (uapi/drm/drm_mode.h) — 28 bytes.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct FbCmd {
    pub fb_id: u32,
    pub width: u32,
    pub height: u32,
    pub pitch: u32,
    pub bpp: u32,
    pub depth: u32,
    pub handle: u32,
}

/// drm_mode_fb_cmd2 (uapi/drm/drm_mode.h) — 104 bytes.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct FbCmd2 {
    pub fb_id: u32,
    pub width: u32,
    pub height: u32,
    pub pixel_format: u32,
    pub flags: u32,
    pub handles: [u32; 4],
    pub pitches: [u32; 4],
    pub offsets: [u32; 4],
    pub modifier: [u64; 4],
}

/// drm_mode_create_dumb (uapi/drm/drm_mode.h) — 32 bytes.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct CreateDumb {
    pub height: u32,
    pub width: u32,
    pub bpp: u32,
    pub flags: u32,
    pub handle: u32,
    pub pitch: u32,
    pub size: u64,
}

/// drm_mode_map_dumb (uapi/drm/drm_mode.h) — 16 bytes.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct MapDumb {
    pub handle: u32,
    pub pad: u32,
    pub offset: u64,
}

/// drm_mode_destroy_dumb (uapi/drm/drm_mode.h) — 4 bytes.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct DestroyDumb {
    pub handle: u32,
}

/// drm_version (uapi/drm/drm.h) — 64 bytes.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct Version {
    pub version_major: i32,
    pub version_minor: i32,
    pub version_patchlevel: i32,
    pub name_len: u64,
    pub name: u64,
    pub date_len: u64,
    pub date: u64,
    pub desc_len: u64,
    pub desc: u64,
}

/// drm_get_cap (uapi/drm/drm.h) — 16 bytes.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct GetCap {
    pub capability: u64,
    pub value: u64,
}

/// Vertical refresh in Hz, mirroring drm_mode_vrefresh()
/// (drivers/gpu/drm/drm_modes.c): clock*1000/(htotal*vtotal), with
/// the vscan multiplier, interlace doubling and dblscan halving, and
/// DIV_ROUND_CLOSEST rounding. 0 when the timings are degenerate.
pub fn mode_vrefresh(m: &ModeInfo) -> u32 {
    let den = (m.htotal as u64) * (m.vtotal as u64);
    if den == 0 {
        return 0;
    }
    let mut num = (m.clock as u64) * 1000;
    let mut den = den;
    if m.vscan > 1 {
        den *= m.vscan as u64;
    }
    if m.flags & MODE_FLAG_INTERLACE != 0 {
        num *= 2;
    }
    if m.flags & MODE_FLAG_DBLSCAN != 0 {
        den *= 2;
    }
    // DIV_ROUND_CLOSEST(num, den)
    let r = (num + den / 2) / den;
    if r > u32::MAX as u64 {
        u32::MAX
    } else {
        r as u32
    }
}

/// Mode validation — the geometry/clock rules drm_mode_validate()
/// enforces before a mode may drive a CRTC (timings must order
/// display < sync-start < sync-end < total on both axes, the pixel
/// clock must be nonzero, vscan >= 1, and INTERLACE/DBLSCAN are
/// mutually exclusive). Returns Ok(()) or -EINVAL.
pub fn mode_valid(m: &ModeInfo) -> Result<(), i32> {
    if m.clock == 0 {
        return Err(EINVAL);
    }
    if m.hdisplay == 0 || m.vdisplay == 0 {
        return Err(EINVAL);
    }
    if m.vscan == 0 {
        return Err(EINVAL);
    }
    if m.hsync_start <= m.hdisplay || m.hsync_end <= m.hsync_start || m.htotal <= m.hsync_end {
        return Err(EINVAL);
    }
    if m.vsync_start <= m.vdisplay || m.vsync_end <= m.vsync_start || m.vtotal <= m.vsync_end {
        return Err(EINVAL);
    }
    if m.hskew as u32 >= m.htotal as u32 {
        return Err(EINVAL);
    }
    if m.flags & MODE_FLAG_INTERLACE != 0 && m.flags & MODE_FLAG_DBLSCAN != 0 {
        return Err(EINVAL);
    }
    Ok(())
}

/// Mode equality, mirroring drm_mode_equal(): the timing fields,
/// clock and flags decide — name, type and the (derived) vrefresh
/// do not.
pub fn mode_equal(a: &ModeInfo, b: &ModeInfo) -> bool {
    a.clock == b.clock
        && a.hdisplay == b.hdisplay
        && a.hsync_start == b.hsync_start
        && a.hsync_end == b.hsync_end
        && a.htotal == b.htotal
        && a.hskew == b.hskew
        && a.vdisplay == b.vdisplay
        && a.vsync_start == b.vsync_start
        && a.vsync_end == b.vsync_end
        && a.vtotal == b.vtotal
        && a.vscan == b.vscan
        && a.flags == b.flags
}

/// Build the mode describing a GOP framebuffer of `width` x `height`.
///
/// The GOP firmware owns the real scanout timing and exposes only the
/// visible geometry, so the timings are synthetic but self-consistent:
/// horizontal blanking is width/4 rounded up to a multiple of 8 (sync
/// pulse in the middle of the blank), vertical blanking is
/// max(6, height/40) lines, and the pixel clock is chosen so the
/// refresh computes to exactly 60 Hz. The name is "WxH" and the mode
/// carries DRM_MODE_TYPE_PREFERRED. Returns None for a zero or
/// absurd geometry (checked arithmetic throughout).
pub fn mode_from_gop(width: u32, height: u32) -> Option<ModeInfo> {
    if width == 0 || height == 0 || width > 16384 || height > 16384 {
        return None;
    }
    let w = width as u64;
    let h = height as u64;
    // Horizontal blanking: 25% of the width, rounded up to a multiple
    // of 8, at least 64px. Sync pulse = blank/2 wide, starting at
    // blank/4 into the blank.
    let hblank = (w / 4).div_ceil(8).saturating_mul(8).max(64);
    let htotal = w.checked_add(hblank)?;
    let hsync_start = w.checked_add(hblank / 4)?;
    let hsync_end = w.checked_add(hblank * 3 / 4)?;
    // Vertical blanking: ~2.5% of the height, at least 6 lines.
    let vblank = (h / 40).max(6);
    let vtotal = h.checked_add(vblank)?;
    let vsync_start = h.checked_add(1)?;
    let vsync_end = h.checked_add(4)?;
    if vsync_end >= vtotal {
        return None;
    }
    // clock (kHz) so that vrefresh == 60: htotal*vtotal*60/1000.
    let clock = htotal
        .checked_mul(vtotal)?
        .checked_mul(60)?
        .checked_div(1000)?;
    if clock > u32::MAX as u64
        || htotal > u16::MAX as u64
        || hsync_start > u16::MAX as u64
        || hsync_end > u16::MAX as u64
        || vtotal > u16::MAX as u64
        || vsync_start > u16::MAX as u64
        || vsync_end > u16::MAX as u64
    {
        return None;
    }
    let mut name = [0u8; 32];
    let mut n = 0usize;
    for &d in [width, height].iter() {
        if n > 0 {
            name[n] = b'x';
            n += 1;
        }
        // Decimal digits, most-significant first, no alloc.
        let mut div = 1u32;
        while div <= d / 10 {
            div *= 10;
        }
        let mut rem = d;
        while div > 0 {
            name[n] = b'0' + (rem / div) as u8;
            n += 1;
            rem %= div;
            div /= 10;
        }
    }
    let mut m = ModeInfo {
        clock: clock as u32,
        hdisplay: width as u16,
        hsync_start: hsync_start as u16,
        hsync_end: hsync_end as u16,
        htotal: htotal as u16,
        hskew: 0,
        vdisplay: height as u16,
        vsync_start: vsync_start as u16,
        vsync_end: vsync_end as u16,
        vtotal: vtotal as u16,
        vscan: 1,
        vrefresh: 60,
        flags: MODE_FLAG_PHSYNC | MODE_FLAG_PVSYNC,
        mode_type: MODE_TYPE_PREFERRED,
        name,
    };
    // The stored vrefresh must agree with the computed one.
    m.vrefresh = mode_vrefresh(&m);
    Some(m)
}

/// Framebuffer-creation validation — the geometry rules
/// drm_mode_addfb() enforces before a framebuffer object is minted:
/// known (bpp, depth) pairs, a pitch that covers the row and is a
/// multiple of the pixel size, and a total size that fits `capacity`
/// bytes (checked arithmetic; overflow is -EINVAL, never a wrap).
/// Returns Ok(()) or -EINVAL.
pub fn fb_validate(
    width: u32,
    height: u32,
    pitch: u32,
    bpp: u32,
    depth: u32,
    capacity: usize,
) -> Result<(), i32> {
    if width == 0 || height == 0 || width > 16384 || height > 16384 {
        return Err(EINVAL);
    }
    let px = match (bpp, depth) {
        (32, 24) | (32, 32) | (24, 24) | (16, 16) | (8, 8) => (bpp / 8) as u64,
        _ => return Err(EINVAL),
    };
    let row = (width as u64).checked_mul(px).ok_or(EINVAL)?;
    if (pitch as u64) < row || !(pitch as u64).is_multiple_of(px) {
        return Err(EINVAL);
    }
    let total = (pitch as u64).checked_mul(height as u64).ok_or(EINVAL)?;
    if total > capacity as u64 {
        return Err(EINVAL);
    }
    Ok(())
}

/// Dumb-buffer geometry (drm_mode_create_dumb): 64-byte-aligned pitch
/// and a checked total size. None on overflow or a zero dimension.
/// The kernel answers CREATE_DUMB with -EOPNOTSUPP until a GEM
/// backend exists; this helper is the geometry that backend will use.
pub fn dumb_pitch_size(width: u32, height: u32, bpp: u32) -> Option<(u32, u64)> {
    if width == 0 || height == 0 || bpp == 0 || !bpp.is_multiple_of(8) {
        return None;
    }
    let row = (width as u64).checked_mul((bpp / 8) as u64)?;
    let pitch = row.checked_add(63)? & !63;
    if pitch > u32::MAX as u64 {
        return None;
    }
    let size = pitch.checked_mul(height as u64)?;
    Some((pitch as u32, size))
}

#[cfg(test)]
mod tests {
    include!("drm_mode_tests.inc");
}
