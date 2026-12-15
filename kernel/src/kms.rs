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
//! exact scanout geometry (the GOP scanout itself).
//!
//! run-648 added GEM dumb buffers + ADDFB2 with per-device handles;
//! run-661 (NV-577-1) makes handles per-file and adds the upstream
//! master/auth model: the first primary opener is DRM master,
//! SETCRTC/AUTH_MAGIC are master-only (-EACCES otherwise),
//! GET_MAGIC/AUTH_MAGIC authenticate clients, SET/DROP_MASTER hand
//! mastership over, and /dev/dri/renderD128 is a render node (only
//! DRM_RENDER_ALLOW ioctls). The pure state machine is
//! klib::drm_auth; this file owns the live tables keyed by OFD
//! index (the struct file analogue — dup/fork share a description,
//! a fresh open is a fresh DRM file, exactly like upstream).
//! The UAPI is /dev/dri/card0 + renderD128 (major 226), wired in
//! user.rs sys_ioctl; pure ABI models live in klib::drm_mode,
//! klib::drm_gem and klib::drm_auth.

use klib::drm_auth::{self, MasterAuth, MAX_FILES};
use klib::drm_gem;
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
        CAP_DUMB_BUFFER => Ok(1),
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
        count_fbs: (if s.fb_live { 1 } else { 0 }) + fb2_live_count(),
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
    let live = s.fb_id != 0 && (s.fb_id != FB_ID || s.fb_live);
    Crtc {
        set_connectors_ptr: 0,
        count_connectors: if live { 1 } else { 0 },
        crtc_id: CRTC_ID,
        fb_id: if live { s.fb_id } else { 0 },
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
    if fb_id == FB_ID {
        if !state().fb_live {
            return EINVAL;
        }
    } else if fb2_get(fb_id).is_none() {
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
    state_mut().fb_id = fb_id;
    // Scanout flush: a dumb-backed fb pushes its pixels to the
    // virtio-gpu host resource (transfer + set_scanout + flush)
    // and blits to the GOP scanout when geometry matches, so a
    // SETCRTC is the page-flip this rung can honestly offer.
    if fb_id != FB_ID {
        flush_fb(fb_id);
    }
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

/// DRM_IOCTL_MODE_RMFB — unknown ids are -ENOENT (upstream
/// drm_framebuffer_lookup miss); the scanout fb is -EBUSY while
/// the CRTC is enabled on it. Removing it while the CRTC is
/// disabled retires the id (later setcrtc/getfb refuse it) until
/// addfb re-mints the scanout geometry.
pub fn rmfb(fb_id: u32) -> i32 {
    if fb_id != FB_ID {
        if fb2_get(fb_id).is_none() {
            return ENOENT;
        }
        if state().fb_id == fb_id {
            return EBUSY;
        }
        return fb2_remove(fb_id);
    }
    if !state().fb_live {
        return ENOENT;
    }
    if state().fb_id == FB_ID {
        return EBUSY;
    }
    state_mut().fb_live = false;
    0
}

// ---- DRM files: master/auth + per-file GEM handles (run-661) ----
//
// One klib::drm_auth::MasterAuth owns every file's master group,
// auth flag, magic and handle table; FILE_OFD maps each auth file
// to the OFD index that opened it (the struct file identity).
// user.rs registers on open (fd_open, card0/renderD128 arms) and
// releases at last close (ofd_release) — the drm_open_helper /
// drm_release pair. An unregistered OFD fails closed: permit()
// answers -EACCES and handle lookups miss, so a missed open path
// can never inherit another file's master or buffers.

static mut AUTH: MasterAuth = MasterAuth::new();
static mut FILE_OFD: [i32; MAX_FILES] = [-1; MAX_FILES];

fn auth() -> &'static mut MasterAuth {
    // SAFETY: syscall context is non-preemptible, one task at a time.
    unsafe { &mut *core::ptr::addr_of_mut!(AUTH) }
}
fn file_ofd() -> &'static mut [i32; MAX_FILES] {
    unsafe { &mut *core::ptr::addr_of_mut!(FILE_OFD) }
}

/// Auth-file index for an OFD, if it opened a DRM node.
fn file_idx(ofd: usize) -> Option<usize> {
    file_ofd()
        .iter()
        .position(|&o| o >= 0 && o as usize == ofd)
        .filter(|&i| auth().files[i].live)
}

/// Register a fresh DRM open. False = file table full (open fails
/// ENOMEM, like a drm_file_alloc failure upstream).
pub fn file_open(ofd: usize, render: bool, tgid: u64, uid: u32, capable: bool) -> bool {
    if file_idx(ofd).is_some() {
        return true; // already registered (defensive; open mints once)
    }
    match auth().open(render, tgid, uid, capable) {
        Some(idx) => {
            file_ofd()[idx] = ofd as i32;
            true
        }
        None => false,
    }
}

/// Last close of a DRM OFD: drop mastership if held, release every
/// GEM handle (frames die with the last handle/fb ref), and reap
/// framebuffers this file created (upstream transfers fb ownership
/// to the filp for reaping on close; a scanning fb is unbound
/// first so the CRTC never points at a dead fb).
pub fn file_close(ofd: usize) {
    let Some(idx) = file_idx(ofd) else { return };
    file_ofd()[idx] = -1;
    let held = auth().close(idx);
    for v in held {
        if v != 0 {
            gem_unref((v - 1) as usize);
        }
    }
    for slot in 0..MAX_FB2 {
        let f = fb2s()[slot];
        if f.live && f.owner == idx as i32 {
            let fb_id = FB2_BASE + slot as u32;
            if state().fb_id == fb_id {
                state_mut().fb_id = 0;
            }
            fb2_remove(fb_id);
        }
    }
}

/// drm_ioctl_permit for this OFD; unregistered fails closed.
pub fn permit(ofd: usize, flags: u32, capable: bool) -> Result<(), i32> {
    let Some(idx) = file_idx(ofd) else {
        return Err(drm_auth::EACCES);
    };
    let a = auth();
    drm_auth::permit(
        flags,
        a.files[idx].authenticated,
        a.is_current_master(idx),
        a.files[idx].render,
        capable,
    )
}

pub fn is_current_master(ofd: usize) -> bool {
    file_idx(ofd).is_some_and(|idx| auth().is_current_master(idx))
}

pub fn is_authenticated(ofd: usize) -> bool {
    file_idx(ofd).is_some_and(|idx| auth().files[idx].authenticated)
}

/// drm_file_update_pid on every DRM ioctl.
pub fn touch(ofd: usize, tgid: u64) {
    if let Some(idx) = file_idx(ofd) {
        auth().touch(idx, tgid);
    }
}

pub fn get_magic(ofd: usize) -> Result<u32, i32> {
    let idx = file_idx(ofd).ok_or(EINVAL)?;
    auth().get_magic(idx)
}

pub fn auth_magic(ofd: usize, magic: u32) -> Result<(), i32> {
    let idx = file_idx(ofd).ok_or(EINVAL)?;
    auth().auth_magic(idx, magic)
}

pub fn set_master(ofd: usize, tgid: u64, capable: bool) -> Result<(), i32> {
    let idx = file_idx(ofd).ok_or(EINVAL)?;
    auth().set_master(idx, tgid, capable)
}

pub fn drop_master(ofd: usize, tgid: u64, capable: bool) -> Result<(), i32> {
    let idx = file_idx(ofd).ok_or(EINVAL)?;
    auth().drop_master(idx, tgid, capable)
}

// ---- GEM dumb buffers + ADDFB2 framebuffers (run-648/661) ----
//
// Objects live in a bounded table (16 objects, 64MiB each by
// klib::drm_gem); handles are per-file (klib::drm_auth), so the
// same handle number in two files names different objects and a
// foreign handle simply does not exist in the caller's table.
// Backing is zeroed contiguous frames, freed when the last handle
// AND the last fb reference go away (upstream GEM refcounting).
// The fake mmap offset is gen<<40 | (slot+1)<<32: generation
// tagged so a stale offset from a destroyed object never aliases
// its slot's next tenant, and mmap additionally requires the
// caller to hold a handle to the object (drm_vma_node_is_allowed;
// guessing an offset is -EACCES, an unknown one -EINVAL). A live
// virtio-gpu resource is minted lazily on first scanout flush.

const MAX_GEM: usize = 16;
const MAX_FB2: usize = 8;
const FB2_BASE: u32 = 100;
const ENOMEM: i32 = -12;
const ENOENT: i32 = -2;

#[derive(Clone, Copy)]
struct GemObj {
    width: u32,
    height: u32,
    pitch: u32,
    size: u64,
    phys: u64, // 0 = free slot
    order: usize,
    handle_refs: u32,
    fb_refs: u32,
    resid: u32,
    gen: u32,
    /// Live mapped pages across all tasks (mmap/fork increment,
    /// unmap/teardown decrement): frames free only at zero, so a
    /// mapping outliving its handle never aliases the slot's next
    /// tenant, and nothing leaks once mappings are gone.
    map_refs: u32,
}
const GEM_EMPTY: GemObj = GemObj {
    width: 0, height: 0, pitch: 0, size: 0,
    phys: 0, order: 0, handle_refs: 0, fb_refs: 0, resid: 0, gen: 0,
    map_refs: 0,
};
static mut GEMS: [GemObj; MAX_GEM] = [GEM_EMPTY; MAX_GEM];

#[derive(Clone, Copy)]
struct Fb2Obj {
    live: bool,
    /// GEM object slot backing plane 0 (never a user handle).
    obj: u8,
    /// Auth-file index that created it (-1 = none); reaped on close.
    owner: i32,
    cmd: drm_gem::FbCmd2,
}
const FB2_EMPTY: Fb2Obj = Fb2Obj {
    live: false,
    obj: 0,
    owner: -1,
    cmd: drm_gem::FbCmd2 {
        fb_id: 0, width: 0, height: 0, pixel_format: 0, flags: 0,
        handles: [0; 4], pitches: [0; 4], offsets: [0; 4], modifier: [0; 4],
    },
};
static mut FB2S: [Fb2Obj; MAX_FB2] = [FB2_EMPTY; MAX_FB2];

fn gems() -> &'static mut [GemObj; MAX_GEM] {
    // SAFETY: ioctl context is non-preemptible, one task at a time.
    unsafe { &mut *core::ptr::addr_of_mut!(GEMS) }
}
fn fb2s() -> &'static mut [Fb2Obj; MAX_FB2] {
    unsafe { &mut *core::ptr::addr_of_mut!(FB2S) }
}

/// Drop one handle reference; free the frames at zero refs.
fn gem_unref(slot: usize) {
    let g = &mut gems()[slot];
    g.handle_refs = g.handle_refs.saturating_sub(1);
    gem_maybe_free(slot);
}

fn gem_maybe_free(slot: usize) {
    let g = gems()[slot];
    if g.phys != 0 && g.handle_refs == 0 && g.fb_refs == 0 && g.map_refs == 0 {
        if g.resid != 0 {
            crate::virtio::gpu_resource_destroy(g.resid);
        }
        crate::kalloc::free_frames_order(g.phys, g.order);
        // Keep gen so the next tenant's offset differs.
        gems()[slot] = GemObj { gen: g.gen, ..GEM_EMPTY };
    }
}

/// DRM_IOCTL_MODE_CREATE_DUMB — mints the object and a handle in
/// the caller's file.
pub fn create_dumb(ofd: usize, width: u32, height: u32, bpp: u32, flags: u32)
    -> Result<(u32, u32, u64), i32>
{
    let idx = file_idx(ofd).ok_or(EINVAL)?;
    let (pitch, size) = drm_gem::dumb_layout(width, height, bpp, flags)?;
    let slot = gems().iter().position(|g| g.phys == 0).ok_or(ENOMEM)?;
    let mut order = 0usize;
    while (4096u64 << order) < size {
        order += 1;
    }
    let phys = crate::kalloc::alloc_frames(order).ok_or(ENOMEM)?;
    let gen = (gems()[slot].gen + 1) & 0xff_ffff;
    gems()[slot] = GemObj {
        width, height, pitch, size, phys, order,
        handle_refs: 0, fb_refs: 0, resid: 0, map_refs: 0,
        gen: if gen == 0 { 1 } else { gen },
    };
    match auth().handle_create(idx, slot as u8) {
        Ok(handle) => {
            gems()[slot].handle_refs = 1;
            Ok((handle, pitch, size))
        }
        Err(e) => {
            gem_maybe_free(slot);
            Err(e)
        }
    }
}

/// Object slot for a handle in the caller's file.
fn lookup(ofd: usize, handle: u32) -> Option<usize> {
    let idx = file_idx(ofd)?;
    auth().handle_lookup(idx, handle).map(|o| o as usize)
}

/// DRM_IOCTL_MODE_MAP_DUMB — generation-tagged fake offset.
/// Unknown/foreign handle is -ENOENT (drm_gem_dumb_map_offset).
pub fn map_dumb(ofd: usize, handle: u32) -> Result<u64, i32> {
    let slot = lookup(ofd, handle).ok_or(ENOENT)?;
    let g = gems()[slot];
    Ok(((g.gen as u64) << 40) | (((slot + 1) as u64) << 32))
}

/// Resolve a fake mmap offset for sys_mmap: unknown/stale offset
/// -EINVAL, live object the caller holds no handle to -EACCES
/// (drm_gem_object_lookup_at_offset).
pub fn mmap_lookup(ofd: usize, offset: u64) -> Result<(u64, u64, usize), i32> {
    if offset & 0xffff_ffff != 0 {
        return Err(EINVAL);
    }
    let slot1 = (offset >> 32) & 0xff;
    let gen = (offset >> 40) as u32;
    if slot1 == 0 || slot1 as usize > MAX_GEM || gen == 0 {
        return Err(EINVAL);
    }
    let slot = (slot1 - 1) as usize;
    let g = gems()[slot];
    if g.phys == 0 || g.gen != gen {
        return Err(EINVAL);
    }
    let idx = file_idx(ofd).ok_or(drm_auth::EACCES)?;
    if !auth().handle_holds(idx, slot as u8) {
        return Err(drm_auth::EACCES);
    }
    Ok((g.phys, g.size, slot))
}

fn gem_slot_of(phys: u64) -> Option<usize> {
    gems().iter().position(|g| {
        g.phys != 0 && phys >= g.phys && phys < g.phys + (4096u64 << g.order)
    })
}

/// True if `phys` is a frame inside a live GEM object — user.rs
/// teardown/unmap must never free GEM-owned frames directly.
pub fn owns_phys(phys: u64) -> bool {
    gem_slot_of(phys).is_some()
}

/// Count `pages` new mappings of `slot` (sys_mmap, before the PTEs
/// land so a rollback unmap decrements symmetrically).
pub fn map_ref(slot: usize, pages: u32) {
    gems()[slot].map_refs += pages;
}

/// Fork aliasing a GEM leaf: count the child's mapping. True if
/// `phys` is GEM-owned (alias it, never deep-copy).
pub fn map_page_ref(phys: u64) -> bool {
    match gem_slot_of(phys) {
        Some(slot) => {
            gems()[slot].map_refs += 1;
            true
        }
        None => false,
    }
}

/// Unmap/teardown dropping one GEM leaf: decrement and free the
/// object at zero refs. True if `phys` was GEM-owned.
pub fn map_page_unref(phys: u64) -> bool {
    match gem_slot_of(phys) {
        Some(slot) => {
            let g = &mut gems()[slot];
            g.map_refs = g.map_refs.saturating_sub(1);
            gem_maybe_free(slot);
            true
        }
        None => false,
    }
}

/// DRM_IOCTL_MODE_DESTROY_DUMB / DRM_IOCTL_GEM_CLOSE — both are
/// drm_gem_handle_delete upstream: unknown/foreign is -EINVAL.
pub fn destroy_dumb(ofd: usize, handle: u32) -> i32 {
    let Some(idx) = file_idx(ofd) else { return EINVAL };
    match auth().handle_delete(idx, handle) {
        Ok(obj) => {
            gem_unref(obj as usize);
            0
        }
        Err(e) => e,
    }
}

/// DRM_IOCTL_MODE_ADDFB2 — returns the new fb_id. The handle must
/// exist in the caller's file (-ENOENT otherwise); the fb then
/// holds its own object reference, independent of the handle.
pub fn addfb2(ofd: usize, cmd: &drm_gem::FbCmd2) -> Result<u32, i32> {
    let slot = lookup(ofd, cmd.handles[0]).ok_or(ENOENT)?;
    let g = gems()[slot];
    drm_gem::fb2_validate(cmd, (g.width, g.height, g.pitch, g.size))?;
    let fslot = fb2s().iter().position(|f| !f.live).ok_or(ENOMEM)?;
    let id = FB2_BASE + fslot as u32;
    let mut stored = *cmd;
    stored.fb_id = id;
    stored.handles = [0; 4]; // handles are per-file; never stored
    fb2s()[fslot] = Fb2Obj {
        live: true,
        obj: slot as u8,
        owner: file_idx(ofd).map_or(-1, |i| i as i32),
        cmd: stored,
    };
    gems()[slot].fb_refs += 1;
    Ok(id)
}

fn fb2_get(fb_id: u32) -> Option<Fb2Obj> {
    if fb_id < FB2_BASE || fb_id as usize >= FB2_BASE as usize + MAX_FB2 {
        return None;
    }
    let f = fb2s()[(fb_id - FB2_BASE) as usize];
    f.live.then_some(f)
}

/// DRM_IOCTL_MODE_GETFB2 — unknown fb -ENOENT. The returned handle
/// is minted fresh in the caller's file, and only for the current
/// master or CAP_SYS_ADMIN; everyone else gets handle 0 with the
/// geometry (upstream's anti-leak rule, drm_framebuffer.c).
pub fn getfb2(ofd: usize, fb_id: u32, disclose: bool) -> Result<drm_gem::FbCmd2, i32> {
    let f = fb2_get(fb_id).ok_or(ENOENT)?;
    let mut out = f.cmd;
    out.handles = [0; 4];
    if disclose {
        let idx = file_idx(ofd).ok_or(EINVAL)?;
        let handle = auth().handle_create(idx, f.obj)?;
        gems()[f.obj as usize].handle_refs += 1;
        out.handles[0] = handle;
    }
    Ok(out)
}

/// DRM_IOCTL_MODE_GETFB on an fb2 (single-plane, so legacy GETFB
/// applies): same disclosure rule as GETFB2. None = not an fb2.
pub fn get_fb2_legacy(ofd: usize, fb_id: u32, disclose: bool)
    -> Option<Result<FbCmd, i32>>
{
    let f = fb2_get(fb_id)?;
    let mut handle = 0;
    if disclose {
        let idx = match file_idx(ofd) {
            Some(i) => i,
            None => return Some(Err(EINVAL)),
        };
        match auth().handle_create(idx, f.obj) {
            Ok(h) => {
                gems()[f.obj as usize].handle_refs += 1;
                handle = h;
            }
            Err(e) => return Some(Err(e)),
        }
    }
    Some(Ok(FbCmd {
        fb_id,
        width: f.cmd.width,
        height: f.cmd.height,
        pitch: f.cmd.pitches[0],
        bpp: 32,
        depth: 24,
        handle,
    }))
}

fn fb2_live_count() -> u32 {
    fb2s().iter().filter(|f| f.live).count() as u32
}

fn fb2_remove(fb_id: u32) -> i32 {
    let Some(f) = fb2_get(fb_id) else { return ENOENT };
    fb2s()[(fb_id - FB2_BASE) as usize] = FB2_EMPTY;
    let slot = f.obj as usize;
    gems()[slot].fb_refs = gems()[slot].fb_refs.saturating_sub(1);
    gem_maybe_free(slot);
    0
}

/// Push an fb2's pixels out: virtio-gpu resource (create+attach
/// once, then transfer+set_scanout+flush) when the device is
/// present, plus a GOP blit when geometry matches the scanout.
/// Best-effort by design — SETCRTC already succeeded on state;
/// a missing GPU is not an error (GOP-only machines).
fn flush_fb(fb_id: u32) {
    let Some(f) = fb2_get(fb_id) else { return };
    let cmd = f.cmd;
    let slot = f.obj as usize;
    let g = gems()[slot];
    if g.phys == 0 {
        return;
    }
    // GOP blit (exact geometry only; pitch may differ).
    let s = state();
    if cmd.width == s.width && cmd.height == s.height {
        let src_pitch = cmd.pitches[0] as usize;
        let row = cmd.width as usize * 4;
        for y in 0..cmd.height as usize {
            let src = crate::mm::pmap(g.phys)
                + cmd.offsets[0] as u64 + (y * src_pitch) as u64;
            // SAFETY: src row inside the GEM object (validated at
            // ADDFB2); fb_write bounds-checks the destination.
            let bytes = unsafe { core::slice::from_raw_parts(src as *const u8, row) };
            crate::log::fb_write(y * (s.stride as usize) * 4, bytes);
        }
    }
    // virtio-gpu host resource.
    if crate::virtio::gpu_present() {
        let fmt = drm_gem::format_to_virtio(cmd.pixel_format).unwrap_or(2);
        let mut resid = g.resid;
        if resid == 0 {
            resid = crate::virtio::gpu_resource_create(
                fmt, cmd.width, cmd.height, g.phys, g.size as u32,
            );
            if resid != 0 {
                gems()[slot].resid = resid;
            }
        }
        if resid != 0 {
            crate::virtio::gpu_scanout_flush(resid, cmd.width, cmd.height);
        }
    }
}

/// All live fb ids (scanout first, then fb2s) for GETRESOURCES.
pub fn fb_ids(out: &mut [u32; 9]) -> usize {
    let mut n = 0;
    if state().fb_live {
        out[n] = FB_ID;
        n += 1;
    }
    for (i, f) in fb2s().iter().enumerate() {
        if f.live {
            out[n] = FB2_BASE + i as u32;
            n += 1;
        }
    }
    n
}
