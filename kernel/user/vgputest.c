// vgputest — GEM dumb buffers + ADDFB2 scanout proof (run-648):
// CREATE/MAP/DESTROY_DUMB, MAP_SHARED aliasing of the object
// frames, ADDFB2/GETFB2/RMFB, SETCRTC on a dumb-backed fb (the
// flush path: virtio-gpu transfer/set_scanout/flush + GOP blit),
// errno ladder. Real UAPI headers; check() convention.
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <fcntl.h>
#include <unistd.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <drm/drm.h>
#include <drm/drm_mode.h>
#include <drm/drm_fourcc.h>

static int fails;
#define check(c, msg) do { \
    if (c) printf("vgputest: %-44s ok\n", msg); \
    else { printf("vgputest: %-44s FAIL\n", msg); fails++; } \
} while (0)

int main(void) {
    int fd = open("/dev/dri/card0", O_RDWR);
    check(fd >= 0, "open /dev/dri/card0");
    if (fd < 0) return 1;

    struct drm_get_cap cap;
    cap.capability = DRM_CAP_DUMB_BUFFER; cap.value = 0;
    check(ioctl(fd, DRM_IOCTL_GET_CAP, &cap) == 0 && cap.value == 1,
          "GET_CAP DUMB_BUFFER 1");

    // Native mode via GETCONNECTOR (for SETCRTC).
    struct drm_mode_get_connector conn;
    struct drm_mode_modeinfo modes[1];
    unsigned encs[1];
    memset(&conn, 0, sizeof conn);
    conn.connector_id = 3;
    conn.modes_ptr = (unsigned long)modes;
    conn.count_modes = 1;
    conn.encoders_ptr = (unsigned long)encs;
    conn.count_encoders = 1;
    check(ioctl(fd, DRM_IOCTL_MODE_GETCONNECTOR, &conn) == 0 &&
          modes[0].hdisplay > 0, "GETCONNECTOR native mode");
    unsigned W = modes[0].hdisplay, H = modes[0].vdisplay;

    // ---- CREATE_DUMB ladder --------------------------------------
    struct drm_mode_create_dumb dumb;
    memset(&dumb, 0, sizeof dumb);
    dumb.width = W; dumb.height = H; dumb.bpp = 32;
    check(ioctl(fd, DRM_IOCTL_MODE_CREATE_DUMB, &dumb) == 0 &&
          dumb.handle != 0 && dumb.pitch == W * 4 &&
          dumb.size >= (unsigned long long)dumb.pitch * H &&
          (dumb.size & 4095) == 0, "CREATE_DUMB native size");
    unsigned handle = dumb.handle;
    unsigned long long size = dumb.size;

    struct drm_mode_create_dumb bad;
    memset(&bad, 0, sizeof bad);
    bad.width = 64; bad.height = 64; bad.bpp = 24;
    errno = 0;
    check(ioctl(fd, DRM_IOCTL_MODE_CREATE_DUMB, &bad) == -1 &&
          errno == EINVAL, "CREATE_DUMB bpp24 EINVAL");
    memset(&bad, 0, sizeof bad);
    bad.width = 0; bad.height = 64; bad.bpp = 32;
    errno = 0;
    check(ioctl(fd, DRM_IOCTL_MODE_CREATE_DUMB, &bad) == -1 &&
          errno == EINVAL, "CREATE_DUMB width0 EINVAL");
    memset(&bad, 0, sizeof bad);
    bad.width = 64; bad.height = 64; bad.bpp = 32; bad.flags = 1;
    errno = 0;
    check(ioctl(fd, DRM_IOCTL_MODE_CREATE_DUMB, &bad) == -1 &&
          errno == EINVAL, "CREATE_DUMB flags EINVAL");

    // ---- MAP_DUMB + mmap aliasing --------------------------------
    struct drm_mode_map_dumb map;
    memset(&map, 0, sizeof map);
    map.handle = handle;
    check(ioctl(fd, DRM_IOCTL_MODE_MAP_DUMB, &map) == 0 &&
          map.offset != 0 && (map.offset & 4095) == 0,
          "MAP_DUMB fake offset");
    memset(&map, 0, sizeof map);
    map.handle = 9999;
    errno = 0;
    check(ioctl(fd, DRM_IOCTL_MODE_MAP_DUMB, &map) == -1 &&
          errno == ENOENT, "MAP_DUMB bad handle ENOENT");
    map.handle = handle;
    ioctl(fd, DRM_IOCTL_MODE_MAP_DUMB, &map);

    unsigned *px = mmap(NULL, size, PROT_READ | PROT_WRITE,
                        MAP_SHARED, fd, (off_t)map.offset);
    check(px != MAP_FAILED, "mmap MAP_SHARED dumb");
    if (px == MAP_FAILED) return 1;
    check(px[0] == 0, "dumb buffer zeroed");
    for (unsigned i = 0; i < W * H; i++) px[i] = 0x00204060u;
    px[0] = 0x00aabbccu;
    // Second mapping aliases the same frames.
    unsigned *px2 = mmap(NULL, 4096, PROT_READ, MAP_SHARED, fd,
                         (off_t)map.offset);
    check(px2 != MAP_FAILED && px2[0] == 0x00aabbccu,
          "second mmap aliases frames");
    if (px2 != MAP_FAILED) munmap(px2, 4096);
    errno = 0;
    void *over = mmap(NULL, size + 4096, PROT_READ, MAP_SHARED, fd,
                      (off_t)map.offset);
    check(over == MAP_FAILED && errno == EINVAL,
          "mmap past object EINVAL");
    errno = 0;
    void *execm = mmap(NULL, 4096, PROT_READ | PROT_EXEC,
                       MAP_SHARED, fd, (off_t)map.offset);
    check(execm == MAP_FAILED && errno == EACCES,
          "mmap PROT_EXEC EACCES");

    // ---- ADDFB2 / GETFB2 ------------------------------------------
    struct drm_mode_fb_cmd2 fb2;
    memset(&fb2, 0, sizeof fb2);
    fb2.width = W; fb2.height = H;
    fb2.pixel_format = DRM_FORMAT_XRGB8888;
    fb2.handles[0] = handle;
    fb2.pitches[0] = W * 4;
    check(ioctl(fd, DRM_IOCTL_MODE_ADDFB2, &fb2) == 0 && fb2.fb_id != 0,
          "ADDFB2 XRGB8888 ok");
    unsigned fb_id = fb2.fb_id;

    struct drm_mode_fb_cmd2 got;
    memset(&got, 0, sizeof got);
    got.fb_id = fb_id;
    check(ioctl(fd, DRM_IOCTL_MODE_GETFB2, &got) == 0 &&
          got.width == W && got.height == H &&
          got.pixel_format == DRM_FORMAT_XRGB8888 &&
          got.handles[0] == handle && got.pitches[0] == W * 4,
          "GETFB2 round-trip");
    memset(&got, 0, sizeof got);
    got.fb_id = 424242;
    errno = 0;
    check(ioctl(fd, DRM_IOCTL_MODE_GETFB2, &got) == -1 &&
          errno == EINVAL, "GETFB2 unknown EINVAL");

    struct drm_mode_fb_cmd2 badfb;
    memset(&badfb, 0, sizeof badfb);
    badfb.width = W; badfb.height = H;
    badfb.pixel_format = 0xdeadbeef;
    badfb.handles[0] = handle;
    badfb.pitches[0] = W * 4;
    errno = 0;
    check(ioctl(fd, DRM_IOCTL_MODE_ADDFB2, &badfb) == -1 &&
          errno == EINVAL, "ADDFB2 bad format EINVAL");
    badfb.pixel_format = DRM_FORMAT_XRGB8888;
    badfb.pitches[0] = 16;
    errno = 0;
    check(ioctl(fd, DRM_IOCTL_MODE_ADDFB2, &badfb) == -1 &&
          errno == EINVAL, "ADDFB2 short pitch EINVAL");
    badfb.pitches[0] = W * 4;
    badfb.handles[0] = 9999;
    errno = 0;
    check(ioctl(fd, DRM_IOCTL_MODE_ADDFB2, &badfb) == -1 &&
          errno == ENOENT, "ADDFB2 bad handle ENOENT");

    // GETRESOURCES counts the fb2.
    struct drm_mode_card_res res;
    unsigned fbids[8];
    memset(&res, 0, sizeof res);
    res.fb_id_ptr = (unsigned long)fbids;
    res.count_fbs = 8;
    check(ioctl(fd, DRM_IOCTL_MODE_GETRESOURCES, &res) == 0 &&
          res.count_fbs >= 2, "GETRESOURCES counts fb2");
    int seen = 0;
    for (unsigned i = 0; i < res.count_fbs && i < 8; i++)
        if (fbids[i] == fb_id) seen = 1;
    check(seen, "GETRESOURCES lists fb2 id");

    // ---- SETCRTC on the dumb fb (flush path) ----------------------
    struct drm_mode_crtc set;
    unsigned sc[1] = {3};
    memset(&set, 0, sizeof set);
    set.crtc_id = 1; set.fb_id = fb_id;
    set.set_connectors_ptr = (unsigned long)sc;
    set.count_connectors = 1;
    set.mode = modes[0];
    check(ioctl(fd, DRM_IOCTL_MODE_SETCRTC, &set) == 0,
          "SETCRTC dumb fb ok (flush)");
    // RMFB while scanning out is EBUSY.
    unsigned rmid = fb_id;
    errno = 0;
    check(ioctl(fd, DRM_IOCTL_MODE_RMFB, &rmid) == -1 &&
          errno == EBUSY, "RMFB scanning fb EBUSY");
    // Back to the GOP scanout fb, then RMFB succeeds.
    memset(&set, 0, sizeof set);
    set.crtc_id = 1; set.fb_id = 1;
    set.set_connectors_ptr = (unsigned long)sc;
    set.count_connectors = 1;
    set.mode = modes[0];
    check(ioctl(fd, DRM_IOCTL_MODE_SETCRTC, &set) == 0,
          "SETCRTC back to GOP fb");
    rmid = fb_id;
    check(ioctl(fd, DRM_IOCTL_MODE_RMFB, &rmid) == 0, "RMFB fb2 ok");

    // ---- DESTROY_DUMB ---------------------------------------------
    munmap(px, size);
    struct drm_mode_destroy_dumb destroy;
    memset(&destroy, 0, sizeof destroy);
    destroy.handle = handle;
    check(ioctl(fd, DRM_IOCTL_MODE_DESTROY_DUMB, &destroy) == 0,
          "DESTROY_DUMB ok");
    errno = 0;
    check(ioctl(fd, DRM_IOCTL_MODE_DESTROY_DUMB, &destroy) == -1 &&
          errno == ENOENT, "DESTROY_DUMB twice ENOENT");

    close(fd);
    printf("vgputest: %d failures\n", fails);
    return fails;
}
