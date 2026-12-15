//! drm_gem — GEM dumb-buffer + virtio-gpu 2D model (run-648).
//!
//! Pure, host-testable model of the Linux DRM dumb-buffer ABI
//! (include/uapi/drm/drm_mode.h struct drm_mode_create_dumb /
//! map_dumb / destroy_dumb / fb_cmd2; drivers/gpu/drm/virtio/
//! virtgpu_gem.c virtio_gpu_mode_dumb_create: bpp must be 32,
//! pitch = width*4, size = ALIGN(pitch*height, PAGE_SIZE)) and of
//! the virtio-gpu 2D control protocol (include/uapi/linux/
//! virtio_gpu.h: ctrl_hdr, resource_create_2d, attach_backing,
//! set_scanout, transfer_to_host_2d, resource_flush, display
//! info; format translation from virtgpu_plane.c
//! virtio_gpu_translate_format). The live GEM table lives in
//! kernel/src/kms.rs; the device driver in kernel/src/virtio.rs.

pub const EINVAL: i32 = -22;
pub const ENOMEM: i32 = -12;
pub const ENOENT: i32 = -2;

/// Largest dumb buffer this rung mints (alloc failure is ENOMEM
/// upstream; a hard ceiling keeps a hostile CREATE_DUMB from
/// asking the buddy allocator for gigabytes).
pub const DUMB_MAX_SIZE: u64 = 64 * 1024 * 1024;

/// drm_mode_create_dumb (uapi/drm/drm_mode.h) — 32 bytes.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CreateDumb {
    pub height: u32,
    pub width: u32,
    pub bpp: u32,
    pub flags: u32,
    pub handle: u32,
    pub pitch: u32,
    pub size: u64,
}

/// drm_mode_map_dumb — 16 bytes. `offset` is the fake mmap offset.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct MapDumb {
    pub handle: u32,
    pub pad: u32,
    pub offset: u64,
}

/// drm_mode_destroy_dumb — 4 bytes.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DestroyDumb {
    pub handle: u32,
}

/// drm_mode_fb_cmd2 — 104 bytes.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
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

/// DRM_FORMAT_* fourccs this rung accepts on ADDFB2.
pub const FORMAT_XRGB8888: u32 = 0x3432_5258; // 'XR24'
pub const FORMAT_ARGB8888: u32 = 0x3432_5241; // 'AR24'
pub const FORMAT_XBGR8888: u32 = 0x3432_4258; // 'XB24'
pub const FORMAT_ABGR8888: u32 = 0x3432_4241; // 'AB24'

/// VIRTIO_GPU_FORMAT_* (uapi/linux/virtio_gpu.h).
pub const VGPU_FMT_B8G8R8A8: u32 = 1;
pub const VGPU_FMT_B8G8R8X8: u32 = 2;
pub const VGPU_FMT_X8B8G8R8: u32 = 68;
pub const VGPU_FMT_R8G8B8X8: u32 = 134;

/// virtio_gpu_translate_format (virtgpu_plane.c) for the formats
/// this rung scans out; None for anything else (ADDFB2 EINVAL).
pub fn format_to_virtio(fourcc: u32) -> Option<u32> {
    match fourcc {
        FORMAT_XRGB8888 => Some(VGPU_FMT_B8G8R8X8),
        FORMAT_ARGB8888 => Some(VGPU_FMT_B8G8R8A8),
        FORMAT_XBGR8888 => Some(VGPU_FMT_R8G8B8X8),
        FORMAT_ABGR8888 => Some(VGPU_FMT_X8B8G8R8),
        _ => None,
    }
}

/// virtio_gpu_mode_dumb_create geometry: bpp==32 only, flags must
/// be 0 (uapi), pitch = width*4, size page-aligned. Zero geometry
/// is EINVAL; overflow / over-ceiling is ENOMEM (the allocation
/// upstream would fail).
pub fn dumb_layout(width: u32, height: u32, bpp: u32, flags: u32) -> Result<(u32, u64), i32> {
    if bpp != 32 || flags != 0 || width == 0 || height == 0 {
        return Err(EINVAL);
    }
    let pitch = width.checked_mul(4).ok_or(ENOMEM)?;
    let raw = (pitch as u64)
        .checked_mul(height as u64)
        .ok_or(ENOMEM)?;
    let size = raw.checked_add(4095).map(|v| v & !4095).ok_or(ENOMEM)?;
    if size > DUMB_MAX_SIZE {
        return Err(ENOMEM);
    }
    Ok((pitch, size))
}

/// ADDFB2 validation against one dumb object: single plane,
/// known format, no modifier flags (CAP_ADDFB2_MODIFIERS=0),
/// pitch/offset inside the object, geometry fits the object.
/// `obj` = (width, height, pitch, size) of handles[0].
pub fn fb2_validate(cmd: &FbCmd2, obj: (u32, u32, u32, u64)) -> Result<(), i32> {
    if cmd.width == 0 || cmd.height == 0 || cmd.flags != 0 {
        return Err(EINVAL);
    }
    if format_to_virtio(cmd.pixel_format).is_none() {
        return Err(EINVAL);
    }
    if cmd.handles[0] == 0
        || cmd.handles[1..].iter().any(|&h| h != 0)
        || cmd.pitches[1..].iter().any(|&p| p != 0)
        || cmd.offsets[1..].iter().any(|&o| o != 0)
        || cmd.modifier.iter().any(|&m| m != 0)
    {
        return Err(EINVAL);
    }
    let (ow, oh, opitch, osize) = obj;
    if cmd.width > ow || cmd.height > oh {
        return Err(EINVAL);
    }
    // Pitch must cover one row and not exceed the object's pitch
    // (a larger pitch would walk off the backing); the last row
    // must land inside the object.
    if cmd.pitches[0] < cmd.width.saturating_mul(4) || cmd.pitches[0] > opitch {
        return Err(EINVAL);
    }
    let end = (cmd.offsets[0] as u64)
        .checked_add((cmd.pitches[0] as u64) * (cmd.height as u64 - 1))
        .and_then(|v| v.checked_add(cmd.width as u64 * 4))
        .ok_or(EINVAL)?;
    if end > osize {
        return Err(EINVAL);
    }
    Ok(())
}

// ---- virtio-gpu 2D control protocol (uapi/linux/virtio_gpu.h) ----

pub const VGPU_CMD_GET_DISPLAY_INFO: u32 = 0x0100;
pub const VGPU_CMD_RESOURCE_CREATE_2D: u32 = 0x0101;
pub const VGPU_CMD_RESOURCE_UNREF: u32 = 0x0102;
pub const VGPU_CMD_SET_SCANOUT: u32 = 0x0103;
pub const VGPU_CMD_RESOURCE_FLUSH: u32 = 0x0104;
pub const VGPU_CMD_TRANSFER_TO_HOST_2D: u32 = 0x0105;
pub const VGPU_CMD_RESOURCE_ATTACH_BACKING: u32 = 0x0106;
pub const VGPU_CMD_RESOURCE_DETACH_BACKING: u32 = 0x0107;
pub const VGPU_RESP_OK_NODATA: u32 = 0x1100;
pub const VGPU_RESP_OK_DISPLAY_INFO: u32 = 0x1101;
pub const VGPU_MAX_SCANOUTS: usize = 16;
/// sizeof(virtio_gpu_resp_display_info) = hdr 24 + 16 * 24.
pub const VGPU_DISPLAY_INFO_LEN: usize = 24 + VGPU_MAX_SCANOUTS * 24;

fn put32(buf: &mut [u8], off: usize, v: u32) {
    buf[off..off + 4].copy_from_slice(&v.to_le_bytes());
}
fn put64(buf: &mut [u8], off: usize, v: u64) {
    buf[off..off + 8].copy_from_slice(&v.to_le_bytes());
}
fn get32(buf: &[u8], off: usize) -> u32 {
    u32::from_le_bytes(buf[off..off + 4].try_into().unwrap())
}

/// Encode one control command into `buf` (zeroed by caller contract
/// here: the whole slice is cleared first). Returns the byte length
/// the device must read, or None if `buf` is too small / the
/// command is unknown. Layouts are the uapi structs verbatim:
/// ctrl_hdr{type,flags,fence_id,ctx_id,ring_idx,padding[3]} = 24B.
pub fn vgpu_encode(cmd: u32, a: u32, b: u32, c: u32, d: u32, buf: &mut [u8]) -> Option<usize> {
    // (total len) per command; fields a..d map per command:
    // GET_DISPLAY_INFO: -            CREATE_2D: resid,fmt,w,h
    // UNREF/DETACH: resid            SET_SCANOUT: scanout,resid,w,h (rect 0,0)
    // FLUSH: resid,w,h               TRANSFER: resid,w,h,offset_lo (rect 0,0)
    // ATTACH: resid,nr_entries (mem entries follow, caller appends)
    let len = match cmd {
        VGPU_CMD_GET_DISPLAY_INFO => 24,
        VGPU_CMD_RESOURCE_CREATE_2D => 40,
        VGPU_CMD_RESOURCE_UNREF | VGPU_CMD_RESOURCE_DETACH_BACKING => 32,
        VGPU_CMD_SET_SCANOUT | VGPU_CMD_RESOURCE_FLUSH => 48,
        VGPU_CMD_TRANSFER_TO_HOST_2D => 56,
        VGPU_CMD_RESOURCE_ATTACH_BACKING => 32,
        _ => return None,
    };
    if buf.len() < len {
        return None;
    }
    for x in &mut buf[..len] {
        *x = 0;
    }
    put32(buf, 0, cmd);
    match cmd {
        VGPU_CMD_GET_DISPLAY_INFO => {}
        VGPU_CMD_RESOURCE_CREATE_2D => {
            put32(buf, 24, a);
            put32(buf, 28, b);
            put32(buf, 32, c);
            put32(buf, 36, d);
        }
        VGPU_CMD_RESOURCE_UNREF | VGPU_CMD_RESOURCE_DETACH_BACKING => put32(buf, 24, a),
        VGPU_CMD_SET_SCANOUT => {
            // rect {x,y,w,h} @24, scanout_id @40, resource_id @44
            put32(buf, 32, c);
            put32(buf, 36, d);
            put32(buf, 40, a);
            put32(buf, 44, b);
        }
        VGPU_CMD_RESOURCE_FLUSH => {
            put32(buf, 32, b);
            put32(buf, 36, c);
            put32(buf, 40, a);
        }
        VGPU_CMD_TRANSFER_TO_HOST_2D => {
            put32(buf, 32, b);
            put32(buf, 36, c);
            put64(buf, 40, d as u64);
            put32(buf, 48, a);
        }
        VGPU_CMD_RESOURCE_ATTACH_BACKING => {
            put32(buf, 24, a);
            put32(buf, 28, b);
        }
        _ => unreachable!(),
    }
    Some(len)
}

/// One virtio_gpu_mem_entry {addr u64, length u32, padding u32}.
pub fn vgpu_mem_entry(addr: u64, length: u32, buf: &mut [u8]) -> Option<usize> {
    if buf.len() < 16 {
        return None;
    }
    put64(buf, 0, addr);
    put32(buf, 8, length);
    put32(buf, 12, 0);
    Some(16)
}

/// Parse a GET_DISPLAY_INFO response: returns (scanout0 w,h,enabled)
/// when the type is RESP_OK_DISPLAY_INFO and the buffer is whole.
pub fn vgpu_parse_display_info(buf: &[u8]) -> Option<(u32, u32, bool)> {
    if buf.len() < VGPU_DISPLAY_INFO_LEN || get32(buf, 0) != VGPU_RESP_OK_DISPLAY_INFO {
        return None;
    }
    // pmodes[0]: rect{x,y,w,h} @24, enabled @40, flags @44
    Some((get32(buf, 32), get32(buf, 36), get32(buf, 40) != 0))
}

/// Response type word of any control reply.
pub fn vgpu_resp_type(buf: &[u8]) -> Option<u32> {
    (buf.len() >= 24).then(|| get32(buf, 0))
}

#[cfg(test)]
mod tests {
    include!("drm_gem_tests.inc");
}
