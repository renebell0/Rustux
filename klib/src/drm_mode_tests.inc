use super::*;
use core::mem::size_of;

#[test]
fn struct_sizes_match_uapi() {
    // Layouts verified against /usr/include/drm/drm_mode.h + drm.h.
    assert_eq!(size_of::<ModeInfo>(), 68);
    assert_eq!(size_of::<CardRes>(), 64);
    assert_eq!(size_of::<Crtc>(), 104);
    assert_eq!(size_of::<GetEncoder>(), 20);
    assert_eq!(size_of::<GetConnector>(), 80);
    assert_eq!(size_of::<FbCmd>(), 28);
    assert_eq!(size_of::<FbCmd2>(), 104);
    assert_eq!(size_of::<CreateDumb>(), 32);
    assert_eq!(size_of::<MapDumb>(), 16);
    assert_eq!(size_of::<DestroyDumb>(), 4);
    assert_eq!(size_of::<Version>(), 64);
    assert_eq!(size_of::<GetCap>(), 16);
}

#[test]
fn ioctl_numbers_match_iowr_encoding() {
    // _IOWR('d', nr, size): dir=3<<30 | size<<16 | 'd'<<8 | nr.
    assert_eq!(DRM_IOCTL_VERSION, 0xC040_6400);
    assert_eq!(DRM_IOCTL_GET_CAP, 0xC010_640C);
    assert_eq!(DRM_IOCTL_MODE_GETRESOURCES, 0xC040_64A0);
    assert_eq!(DRM_IOCTL_MODE_GETCRTC, 0xC068_64A1);
    assert_eq!(DRM_IOCTL_MODE_SETCRTC, 0xC068_64A2);
    assert_eq!(DRM_IOCTL_MODE_GETENCODER, 0xC014_64A6);
    assert_eq!(DRM_IOCTL_MODE_GETCONNECTOR, 0xC050_64A7);
    assert_eq!(DRM_IOCTL_MODE_GETFB, 0xC01C_64AD);
    assert_eq!(DRM_IOCTL_MODE_ADDFB, 0xC01C_64AE);
    assert_eq!(DRM_IOCTL_MODE_RMFB, 0xC004_64AF);
    assert_eq!(DRM_IOCTL_MODE_CREATE_DUMB, 0xC020_64B2);
    assert_eq!(DRM_IOCTL_MODE_MAP_DUMB, 0xC010_64B3);
    assert_eq!(DRM_IOCTL_MODE_DESTROY_DUMB, 0xC004_64B4);
    assert_eq!(DRM_IOCTL_MODE_ADDFB2, 0xC068_64B8);
    assert_eq!(DRM_IOCTL_MODE_GETFB2, 0xC068_64CE);
}

fn dmt_1080p60() -> ModeInfo {
    // VESA DMT 1920x1080@60: clock 148500 kHz.
    ModeInfo {
        clock: 148500,
        hdisplay: 1920,
        hsync_start: 2008,
        hsync_end: 2052,
        htotal: 2200,
        hskew: 0,
        vdisplay: 1080,
        vsync_start: 1084,
        vsync_end: 1089,
        vtotal: 1125,
        vscan: 1,
        vrefresh: 60,
        flags: MODE_FLAG_PHSYNC | MODE_FLAG_PVSYNC,
        mode_type: MODE_TYPE_PREFERRED,
        name: [0; 32],
    }
}

fn dmt_xga60() -> ModeInfo {
    // VESA DMT 1024x768@60: clock 65000 kHz.
    ModeInfo {
        clock: 65000,
        hdisplay: 1024,
        hsync_start: 1048,
        hsync_end: 1184,
        htotal: 1344,
        hskew: 0,
        vdisplay: 768,
        vsync_start: 771,
        vsync_end: 777,
        vtotal: 806,
        vscan: 1,
        vrefresh: 60,
        flags: MODE_FLAG_PHSYNC | MODE_FLAG_PVSYNC,
        mode_type: MODE_TYPE_PREFERRED,
        name: [0; 32],
    }
}

#[test]
fn vrefresh_known_dmt_modes() {
    assert_eq!(mode_vrefresh(&dmt_1080p60()), 60);
    assert_eq!(mode_vrefresh(&dmt_xga60()), 60);
    let zero = ModeInfo::default();
    assert_eq!(mode_vrefresh(&zero), 0);
}

#[test]
fn vrefresh_vscan_and_interlace() {
    let mut m = dmt_1080p60();
    m.vscan = 2;
    assert_eq!(mode_vrefresh(&m), 30);
    let mut m = dmt_1080p60();
    m.flags |= MODE_FLAG_INTERLACE;
    assert_eq!(mode_vrefresh(&m), 120);
    let mut m = dmt_1080p60();
    m.flags |= MODE_FLAG_DBLSCAN;
    assert_eq!(mode_vrefresh(&m), 30);
}

#[test]
fn mode_valid_accepts_dmt() {
    assert_eq!(mode_valid(&dmt_1080p60()), Ok(()));
    assert_eq!(mode_valid(&dmt_xga60()), Ok(()));
}

#[test]
fn mode_valid_rejects_bad_geometry() {
    let mut m = dmt_1080p60();
    m.clock = 0;
    assert_eq!(mode_valid(&m), Err(EINVAL));
    let mut m = dmt_1080p60();
    m.hdisplay = 0;
    assert_eq!(mode_valid(&m), Err(EINVAL));
    let mut m = dmt_1080p60();
    m.vdisplay = 0;
    assert_eq!(mode_valid(&m), Err(EINVAL));
    let mut m = dmt_1080p60();
    m.vscan = 0;
    assert_eq!(mode_valid(&m), Err(EINVAL));
    // Sync start must sit past the display.
    let mut m = dmt_1080p60();
    m.hsync_start = m.hdisplay;
    assert_eq!(mode_valid(&m), Err(EINVAL));
    // Sync end must sit past sync start.
    let mut m = dmt_1080p60();
    m.hsync_end = m.hsync_start;
    assert_eq!(mode_valid(&m), Err(EINVAL));
    // Total must sit past sync end, both axes.
    let mut m = dmt_1080p60();
    m.htotal = m.hsync_end;
    assert_eq!(mode_valid(&m), Err(EINVAL));
    let mut m = dmt_1080p60();
    m.vtotal = m.vsync_end;
    assert_eq!(mode_valid(&m), Err(EINVAL));
    // Skew must stay inside the line.
    let mut m = dmt_1080p60();
    m.hskew = m.htotal;
    assert_eq!(mode_valid(&m), Err(EINVAL));
    // INTERLACE + DBLSCAN together are nonsense.
    let mut m = dmt_1080p60();
    m.flags |= MODE_FLAG_INTERLACE | MODE_FLAG_DBLSCAN;
    assert_eq!(mode_valid(&m), Err(EINVAL));
}

#[test]
fn mode_equal_ignores_name_type_vrefresh() {
    let mut a = dmt_1080p60();
    let mut b = dmt_1080p60();
    a.name[0] = b'X';
    a.mode_type = MODE_TYPE_BUILTIN;
    a.vrefresh = 59;
    b.vrefresh = 60;
    assert!(mode_equal(&a, &b));
    b.clock += 1;
    assert!(!mode_equal(&a, &b));
    let mut b = dmt_1080p60();
    b.flags = MODE_FLAG_NHSYNC | MODE_FLAG_NVSYNC;
    assert!(!mode_equal(&a, &b));
    let mut b = dmt_1080p60();
    b.vscan = 2;
    assert!(!mode_equal(&a, &b));
}

#[test]
fn mode_from_gop_common_resolutions() {
    for (w, h) in [
        (640u32, 480u32),
        (800, 600),
        (1024, 768),
        (1280, 800),
        (1280, 1024),
        (1920, 1080),
    ] {
        let m = mode_from_gop(w, h).expect("gop mode");
        assert_eq!(mode_valid(&m), Ok(()));
        assert_eq!(m.hdisplay as u32, w);
        assert_eq!(m.vdisplay as u32, h);
        assert_eq!(mode_vrefresh(&m), 60);
        assert_eq!(m.vrefresh, 60);
        assert_eq!(m.mode_type, MODE_TYPE_PREFERRED);
        assert_eq!(m.vscan, 1);
        // Name is "WxH", NUL-terminated inside the 32-byte field.
        let mut want = [0u8; 32];
        let s = format_w_h(w, h, &mut want);
        assert_eq!(&m.name[..s], &want[..s]);
        assert_eq!(m.name[s], 0);
    }
}

fn format_w_h(w: u32, h: u32, buf: &mut [u8; 32]) -> usize {
    let mut n = 0usize;
    for (i, d) in [w, h].iter().enumerate() {
        if i > 0 {
            buf[n] = b'x';
            n += 1;
        }
        let mut div = 1u32;
        while div <= *d / 10 {
            div *= 10;
        }
        let mut rem = *d;
        while div > 0 {
            buf[n] = b'0' + (rem / div) as u8;
            n += 1;
            rem %= div;
            div /= 10;
        }
    }
    n
}

#[test]
fn mode_from_gop_rejects_degenerate() {
    assert!(mode_from_gop(0, 600).is_none());
    assert!(mode_from_gop(800, 0).is_none());
    assert!(mode_from_gop(16385, 600).is_none());
    assert!(mode_from_gop(800, 16385).is_none());
}

#[test]
fn fb_validate_scanout_geometry() {
    // A 1024x768x32 scanout: 4096-byte pitch, 3 MiB capacity.
    let cap = 1024usize * 768 * 4;
    assert_eq!(fb_validate(1024, 768, 4096, 32, 24, cap), Ok(()));
    assert_eq!(fb_validate(1024, 768, 4096, 32, 32, cap), Ok(()));
    assert_eq!(fb_validate(1024, 768, 2048, 16, 16, cap), Ok(()));
    // Pitch below the row.
    assert_eq!(fb_validate(1024, 768, 4092, 32, 24, cap), Err(EINVAL));
    // Pitch not a multiple of the pixel size.
    assert_eq!(fb_validate(1024, 768, 4098, 32, 24, cap), Err(EINVAL));
    // Unknown bpp/depth pair.
    assert_eq!(fb_validate(1024, 768, 4096, 16, 24, cap), Err(EINVAL));
    assert_eq!(fb_validate(1024, 768, 4096, 24, 32, cap), Err(EINVAL));
    // Zero / oversize geometry.
    assert_eq!(fb_validate(0, 768, 4096, 32, 24, cap), Err(EINVAL));
    assert_eq!(fb_validate(1024, 0, 4096, 32, 24, cap), Err(EINVAL));
    // Pitch not a multiple of the pixel size.
    assert_eq!(
        fb_validate(16384, 16384, u32::MAX, 32, 24, usize::MAX),
        Err(EINVAL)
    );
    // Total one byte past the capacity fails.
    assert_eq!(fb_validate(1024, 768, 4096, 32, 24, cap - 1), Err(EINVAL));
}

#[test]
fn dumb_pitch_size_geometry() {
    assert_eq!(dumb_pitch_size(640, 480, 32), Some((2560, 640 * 480 * 4)));
    // 100px * 4B = 400B rows round up to a 64-byte pitch.
    assert_eq!(dumb_pitch_size(100, 10, 32), Some((448, 4480)));
    assert_eq!(dumb_pitch_size(0, 480, 32), None);
    assert_eq!(dumb_pitch_size(640, 0, 32), None);
    assert_eq!(dumb_pitch_size(640, 480, 0), None);
    assert_eq!(dumb_pitch_size(640, 480, 12), None);
    assert_eq!(dumb_pitch_size(u32::MAX, u32::MAX, 32), None);
}
