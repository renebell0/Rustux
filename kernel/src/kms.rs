//! kms — DRM/KMS modesetting for the GOP scanout (rung 31, child of 07).
//!
//! One CRTC, one encoder, one connector, one framebuffer — the object
//! model upstream's bochs-drm presents for QEMU's std VGA (1234:1111),
//! bound to the firmware GOP mode instead of VGA registers: the
//! connector is VGA, the encoder is DAC, the connector is connected
//! (the GOP display is always there). The GOP owns the real scanout
//! timing and exposes only the visible geometry, so the connector
//! exposes exactly the native mode (preferred) and setcrtc accepts
//! only that mode — anything else is -EINVAL. addfb accepts only the
//! exact scanout geometry: there is no GEM backend and no shadow
//! buffer in this rung, so dumb buffers and ADDFB2 answer
//! -EOPNOTSUPP. The UAPI is /dev/dri/card0 (major 226), wired in
//! user.rs sys_ioctl; the pure ABI model lives in klib::drm_mode.

use klib::drm_mode::*;

/// Object ids — stable across boots (no hotplug on this rung).
pub const CRTC_ID: u32 = 1;
pub const ENCODER_ID: u32 = 2;
pub const CONNECTOR_ID: u32 = 3;
/// The scanout framebuffer — the GOP memory itself, major 29's fb0.
pub const FB_ID: u32 = 1;

/// Driver identity reported by DRM_IOCTL_VERSION.
pub const DRIVER_NAME: &[u8] = b"rustux";
pub const DRIVER_DATE: &[u8] = b"20261209";
pub const DRIVER_DESC: &[u8] = b"Rustux KMS modesetting (GOP scanout)";
pub const DRIVER_MAJOR: i32 = 1;
pub const DRIVER_MINOR: i32 = 0;
pub const DRIVER_PATCH: i32 = 0;

const EINVAL: i32 = -22;
const EBUSY: i32 = -16;

struct State {
    ready: bool,
    width: u32,
    height: u32,
    stride: u32, // pixels per scanline
    mode: ModeInfo,
    /// 0 = CRTC disabled, FB_ID = scanning out the GOP framebuffer.
    fb_id: u32,
    /// False once userspace rmfb'd the scanout fb (while disabled);
    /// addfb re-mints it. setcrtc/getfb refuse a retired fb.
    fb_live: bool,
}

static mut KMS: State = State {
    ready: false,
    width: 0,
    height: 0,
    stride: 0,
    mode: ModeInfo {
        clock: 0,
        hdisplay: 0,
        hsync_start: 0,
        hsync_end: 0,
        htotal: 0,
        hskew: 0,
        vdisplay: 0,
        vsync_start: 0,
        vsync_end: 0,
        vtotal: 0,
        vscan: 0,
        vrefresh: 0,
        flags: 0,
        mode_type: 0,
        name: [0; 32],
    },
    fb_id: 0,
    fb_live: true,
};

fn state() -> &'static State {
    // SAFETY: single CPU; written once by init() before any task runs.
    unsafe { &*core::ptr::addr_of!(KMS) }
}

fn state_mut() -> &'static mut State {
    // SAFETY: single CPU; ioctls run one task at a time (syscall ctx
    // is non-preemptible) and init() runs before tasks exist.
    unsafe { &mut *core::ptr::addr_of_mut!(KMS) }
}

/// Probe the GOP framebuffer and build the native mode. Called once
/// from dev_init() before /dev/dri/card0 is minted; false means no
/// framebuffer console, so there is nothing to modeset.
pub fn init() -> bool {
    // The lane order (bgr) is not needed by the KMS model — the
    // scanout format is fixed XRGB/XBGR8888 either way — so it is
    // dropped here; fbcon still owns the channel notes.
    let Some((w, h, stride, _bgr)) = crate::log::fb_geometry() else {
        return false;
    };
    let Some(mode) = mode_from_gop(w, h) else {
        return false;
    };
    let s = state_mut();
    s.ready = true;
    s.width = w;
    s.height = h;
    s.stride = stride;
    s.mode = mode;
    s.fb_id = FB_ID;
    true
}

/// True once init() has bound the GOP scanout.
pub fn ready() -> bool {
    state().ready
}

/// True while the scanout framebuffer object exists (false after
/// rmfb retires it, until addfb re-mints it).
pub fn fb_live() -> bool {
    state().fb_live
}

/// DRM_IOCTL_GET_CAP — only the caps this rung can answer honestly.
/// DUMB_BUFFER is 0 (no GEM yet), DUMB_PREFERRED_DEPTH is 32 (the
/// scanout is XRGB/XBGR8888), ADDFB2_MODIFIERS is 0 (no modifiers).
/// Anything else is -EINVAL, like drm_get_cap on an unknown cap.
pub fn get_cap(capability: u64) -> Result<u64, i32> {
    match capability {
        CAP_DUMB_BUFFER => Ok(0),
        CAP_DUMB_PREFERRED_DEPTH => Ok(32),
        CAP_ADDFB2_MODIFIERS => Ok(0),
        _ => Err(EINVAL),
    }
}

/// DRM_IOCTL_MODE_GETRESOURCES — one fb, one CRTC, one connector,
/// one encoder; min 0x0, max the native geometry (the only size the
/// fixed scanout can ever show).
pub fn resources() -> CardRes {
    let s = state();
    CardRes {
        fb_id_ptr: 0,
        crtc_id_ptr: 0,
        connector_id_ptr: 0,
        encoder_id_ptr: 0,
        count_fbs: if s.fb_live { 1 } else { 0 },
        count_crtcs: 1,
        count_connectors: 1,
        count_encoders: 1,
        min_width: 0,
        max_width: s.width,
        min_height: 0,
        max_height: s.height,
    }
}

/// DRM_IOCTL_MODE_GETCRTC — the CRTC's current state.
pub fn get_crtc() -> Crtc {
    let s = state();
    let live = s.fb_id != 0 && s.fb_live;
    Crtc {
        set_connectors_ptr: 0,
        count_connectors: if live { 1 } else { 0 },
        crtc_id: CRTC_ID,
        fb_id: if live { FB_ID } else { 0 },
        x: 0,
        y: 0,
        gamma_size: 0,
        mode_valid: if live { 1 } else { 0 },
        mode: s.mode,
    }
}

/// DRM_IOCTL_MODE_SETCRTC — bind (or unbind) the CRTC.
///
/// fb_id == 0 disables the CRTC (mode and connectors ignored, like
/// upstream). Otherwise the request must name this CRTC, the scanout
/// fb, zero offsets (no panning on a fixed scanout), exactly our one
/// connector, and a mode equal to the native GOP mode — anything else
/// is -EINVAL. The hardware mode never changes: the GOP mode is
/// fixed, so a successful set is a state update, not a reprogram.
pub fn set_crtc(
    crtc_id: u32,
    fb_id: u32,
    x: u32,
    y: u32,
    mode: &ModeInfo,
    connectors: &[u32],
) -> i32 {
    if crtc_id != CRTC_ID {
        return EINVAL;
    }
    if fb_id == 0 {
        state_mut().fb_id = 0;
        return 0;
    }
    if fb_id != FB_ID {
        return EINVAL;
    }
    if !state().fb_live {
        return EINVAL;
    }
    if x != 0 || y != 0 {
        return EINVAL;
    }
    if connectors.len() != 1 || connectors[0] != CONNECTOR_ID {
        return EINVAL;
    }
    if mode_valid(mode).is_err() || !mode_equal(mode, &state().mode) {
        return EINVAL;
    }
    state_mut().fb_id = FB_ID;
    0
}

/// DRM_IOCTL_MODE_GETENCODER — the DAC encoder feeding the VGA
/// connector, bound to the one CRTC (possible_crtcs bit 0).
pub fn get_encoder() -> GetEncoder {
    GetEncoder {
        encoder_id: ENCODER_ID,
        encoder_type: ENCODER_DAC,
        crtc_id: CRTC_ID,
        possible_crtcs: 1,
        possible_clones: 0,
    }
}

/// DRM_IOCTL_MODE_GETCONNECTOR — the VGA connector: connected, no
/// EDID so no physical size, unknown subpixel, one mode (the native
/// one, preferred), one encoder.
pub fn get_connector() -> GetConnector {
    GetConnector {
        encoders_ptr: 0,
        modes_ptr: 0,
        props_ptr: 0,
        prop_values_ptr: 0,
        count_modes: 1,
        count_props: 0,
        count_encoders: 1,
        encoder_id: ENCODER_ID,
        connector_id: CONNECTOR_ID,
        connector_type: CONNECTOR_VGA,
        connector_type_id: 1,
        connection: STATUS_CONNECTED,
        mm_width: 0,
        mm_height: 0,
        subpixel: SUBPIXEL_UNKNOWN,
        pad: 0,
    }
}

/// The connector's single mode (the native GOP mode).
pub fn connector_mode() -> ModeInfo {
    state().mode
}

/// DRM_IOCTL_MODE_GETFB — the scanout framebuffer descriptor.
/// None once the fb has been rmfb'd (until addfb re-mints it).
pub fn get_fb() -> Option<FbCmd> {
    let s = state();
    if !s.fb_live {
        return None;
    }
    Some(FbCmd {
        fb_id: FB_ID,
        width: s.width,
        height: s.height,
        pitch: s.stride * 4,
        bpp: 32,
        depth: 24,
        handle: 0,
    })
}

/// DRM_IOCTL_MODE_ADDFB — validate the request, then accept only the
/// exact scanout geometry (there is no other backing store in this
/// rung). Returns FB_ID or -EINVAL.
pub fn addfb(width: u32, height: u32, pitch: u32, bpp: u32, depth: u32) -> i32 {
    let s = state();
    let cap = crate::log::fb_byte_len();
    if fb_validate(width, height, pitch, bpp, depth, cap).is_err() {
        return EINVAL;
    }
    if width != s.width || height != s.height || pitch != s.stride * 4 || bpp != 32 || depth != 24 {
        return EINVAL;
    }
    state_mut().fb_live = true;
    FB_ID as i32
}

/// DRM_IOCTL_MODE_RMFB — unknown ids are -EINVAL; the scanout fb is
/// -EBUSY while the CRTC is enabled on it. Removing it while the
/// CRTC is disabled retires the id (later setcrtc/getfb refuse it)
/// until addfb re-mints the scanout geometry.
pub fn rmfb(fb_id: u32) -> i32 {
    if fb_id != FB_ID || !state().fb_live {
        return EINVAL;
    }
    if state().fb_id == FB_ID {
        return EBUSY;
    }
    state_mut().fb_live = false;
    0
}
