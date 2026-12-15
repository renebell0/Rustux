use super::*;

#[test]
fn uapi_sizes() {
    assert_eq!(core::mem::size_of::<CreateDumb>(), 32);
    assert_eq!(core::mem::size_of::<MapDumb>(), 16);
    assert_eq!(core::mem::size_of::<DestroyDumb>(), 4);
    assert_eq!(core::mem::size_of::<FbCmd2>(), 104);
}

#[test]
fn dumb_geometry() {
    assert_eq!(dumb_layout(64, 64, 32, 0), Ok((256, 16384)));
    assert_eq!(dumb_layout(1, 1, 32, 0), Ok((4, 4096)));
    assert_eq!(dumb_layout(1920, 1080, 32, 0), Ok((7680, 7680 * 1080)));
    assert_eq!(dumb_layout(64, 64, 24, 0), Err(EINVAL));
    assert_eq!(dumb_layout(64, 64, 32, 1), Err(EINVAL));
    assert_eq!(dumb_layout(0, 64, 32, 0), Err(EINVAL));
    assert_eq!(dumb_layout(64, 0, 32, 0), Err(EINVAL));
    assert_eq!(dumb_layout(u32::MAX, u32::MAX, 32, 0), Err(ENOMEM));
    assert_eq!(dumb_layout(8192, 8192, 32, 0), Err(ENOMEM)); // 256MiB > cap
}

#[test]
fn format_map() {
    assert_eq!(format_to_virtio(FORMAT_XRGB8888), Some(2));
    assert_eq!(format_to_virtio(FORMAT_ARGB8888), Some(1));
    assert_eq!(format_to_virtio(FORMAT_XBGR8888), Some(134));
    assert_eq!(format_to_virtio(FORMAT_ABGR8888), Some(68));
    assert_eq!(format_to_virtio(0), None);
}

#[test]
fn fb2_checks() {
    let obj = (64, 64, 256, 16384);
    let mut cmd = FbCmd2 {
        width: 64,
        height: 64,
        pixel_format: FORMAT_XRGB8888,
        handles: [1, 0, 0, 0],
        pitches: [256, 0, 0, 0],
        ..Default::default()
    };
    assert_eq!(fb2_validate(&cmd, obj), Ok(()));
    cmd.pitches[0] = 128;
    assert_eq!(fb2_validate(&cmd, obj), Err(EINVAL));
    cmd.pitches[0] = 512;
    assert_eq!(fb2_validate(&cmd, obj), Err(EINVAL));
    cmd.pitches[0] = 256;
    cmd.width = 65;
    assert_eq!(fb2_validate(&cmd, obj), Err(EINVAL));
    cmd.width = 64;
    cmd.flags = 2; // DRM_MODE_FB_MODIFIERS unsupported
    assert_eq!(fb2_validate(&cmd, obj), Err(EINVAL));
    cmd.flags = 0;
    cmd.offsets[0] = 4096;
    assert_eq!(fb2_validate(&cmd, obj), Err(EINVAL));
    cmd.offsets[0] = 0;
    cmd.handles[1] = 2;
    assert_eq!(fb2_validate(&cmd, obj), Err(EINVAL));
}

#[test]
fn vgpu_wire() {
    let mut buf = [0xffu8; 64];
    assert_eq!(vgpu_encode(VGPU_CMD_GET_DISPLAY_INFO, 0, 0, 0, 0, &mut buf), Some(24));
    assert_eq!(get32(&buf, 0), 0x0100);
    assert_eq!(vgpu_encode(VGPU_CMD_RESOURCE_CREATE_2D, 7, 2, 64, 32, &mut buf), Some(40));
    assert_eq!((get32(&buf, 24), get32(&buf, 28), get32(&buf, 32), get32(&buf, 36)), (7, 2, 64, 32));
    assert_eq!(vgpu_encode(VGPU_CMD_SET_SCANOUT, 0, 7, 64, 32, &mut buf), Some(48));
    assert_eq!((get32(&buf, 32), get32(&buf, 40), get32(&buf, 44)), (64, 0, 7));
    assert_eq!(vgpu_encode(VGPU_CMD_TRANSFER_TO_HOST_2D, 7, 64, 32, 0, &mut buf), Some(56));
    assert_eq!(get32(&buf, 48), 7);
    assert_eq!(vgpu_encode(0x9999, 0, 0, 0, 0, &mut buf), None);
    assert_eq!(vgpu_encode(VGPU_CMD_GET_DISPLAY_INFO, 0, 0, 0, 0, &mut buf[..8]), None);
    let mut e = [0u8; 16];
    assert_eq!(vgpu_mem_entry(0x1000, 4096, &mut e), Some(16));
    assert_eq!(get32(&e, 8), 4096);
    let mut resp = [0u8; VGPU_DISPLAY_INFO_LEN];
    put32(&mut resp, 0, VGPU_RESP_OK_DISPLAY_INFO);
    put32(&mut resp, 32, 1280);
    put32(&mut resp, 36, 800);
    put32(&mut resp, 40, 1);
    assert_eq!(vgpu_parse_display_info(&resp), Some((1280, 800, true)));
    put32(&mut resp, 0, VGPU_RESP_OK_NODATA);
    assert_eq!(vgpu_parse_display_info(&resp), None);
}
