// kmstest — DRM/KMS modesetting ABI proof for /dev/dri/card0 (rung 31):
// version/caps, resources, connector/encoder/crtc, addfb/getfb/rmfb,
// setcrtc accept/reject ladder, GEM dumb smoke, ENOTTY on fb0.
// Uses the real UAPI headers (<drm/drm.h>, <drm/drm_mode.h>) so the
// ioctl numbers and struct layouts are checked against the system
// headers, not local copies. check() convention; exit = failures.
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <fcntl.h>
#include <unistd.h>
#include <sys/ioctl.h>
#include <drm/drm.h>
#include <drm/drm_mode.h>

// enum drm_connector_status (include/drm/drm_connector.h) has no UAPI
// #defines — the values are connected=1, disconnected=2, unknown=3.
#define DRM_MODE_CONNECTED 1

static int fails;
#define check(c, msg) do { \
    if (c) printf("kmstest: %-44s ok\n", msg); \
    else { printf("kmstest: %-44s FAIL\n", msg); fails++; } \
} while (0)

static int get_fb0_xy(int *w, int *h) {
    // fb_var_screeninfo is 160 bytes, all-u32: xres@0, yres@4.
    // FBIOGET_VSCREENINFO = 0x4600.
    int fd = open("/dev/fb0", O_RDONLY);
    if (fd < 0) return -1;
    unsigned char buf[160];
    memset(buf, 0, sizeof buf);
    int r = ioctl(fd, 0x4600, buf);
    close(fd);
    if (r != 0) return -1;
    unsigned x, y;
    memcpy(&x, buf + 0, 4);
    memcpy(&y, buf + 4, 4);
    *w = (int)x;
    *h = (int)y;
    return 0;
}


// The boot suite spawns every test ELF concurrently, but card0 has
// one DRM master: serialize the card0 tests (kmstest/vgputest, any
// instance) with an O_EXCL lockfile so mastership is deterministic.
#include <signal.h>
static int drm_lock_fd = -1;
static void drm_test_lock(void) {
    for (;;) {
        int lfd = open("/tmp/drm-card0-test.lock",
                       O_CREAT | O_EXCL | O_WRONLY, 0644);
        if (lfd >= 0) {
            char buf[16];
            int n = snprintf(buf, sizeof buf, "%d", (int)getpid());
            if (write(lfd, buf, n) < 0) {}
            drm_lock_fd = lfd;
            return;
        }
        int rfd = open("/tmp/drm-card0-test.lock", O_RDONLY);
        if (rfd >= 0) {
            char buf[16] = {0};
            ssize_t n = read(rfd, buf, sizeof buf - 1);
            close(rfd);
            int pid = n > 0 ? atoi(buf) : 0;
            if (pid > 0 && kill(pid, 0) == -1 && errno == ESRCH)
                unlink("/tmp/drm-card0-test.lock");
        }
        usleep(10000);
    }
}
static void drm_test_unlock(void) {
    if (drm_lock_fd >= 0) close(drm_lock_fd);
    unlink("/tmp/drm-card0-test.lock");
}

int main(void) {
    int w = 0, h = 0;
    check(get_fb0_xy(&w, &h) == 0 && w > 0 && h > 0, "fb0 geometry readable");
    if (w <= 0 || h <= 0) return 1;

    drm_test_lock();
    int fd = open("/dev/dri/card0", O_RDWR);
    check(fd >= 0, "open /dev/dri/card0");
    if (fd < 0) { drm_test_unlock(); return 1; }

    // ---- DRM_IOCTL_VERSION -----------------------------------------
    struct drm_version ver;
    memset(&ver, 0, sizeof ver);
    char name[64] = {0}, date[64] = {0}, desc[128] = {0};
    ver.name_len = sizeof name; ver.name = name;
    ver.date_len = sizeof date; ver.date = date;
    ver.desc_len = sizeof desc; ver.desc = desc;
    check(ioctl(fd, DRM_IOCTL_VERSION, &ver) == 0, "VERSION ioctl");
    check(ver.version_major == 1 && ver.version_minor == 0,
          "VERSION 1.0");
    check(strcmp(name, "rustux") == 0, "VERSION name rustux");

    // ---- DRM_IOCTL_GET_CAP ------------------------------------------
    struct drm_get_cap cap;
    cap.capability = DRM_CAP_DUMB_BUFFER; cap.value = 99;
    check(ioctl(fd, DRM_IOCTL_GET_CAP, &cap) == 0 && cap.value == 1,
          "GET_CAP DUMB_BUFFER 1");
    cap.capability = DRM_CAP_DUMB_PREFERRED_DEPTH; cap.value = 0;
    check(ioctl(fd, DRM_IOCTL_GET_CAP, &cap) == 0 && cap.value == 32,
          "GET_CAP DUMB_PREFERRED_DEPTH 32");
    cap.capability = 0x9999; cap.value = 0;
    errno = 0;
    check(ioctl(fd, DRM_IOCTL_GET_CAP, &cap) == -1 && errno == EINVAL,
          "GET_CAP unknown EINVAL");

    // ---- DRM_IOCTL_MODE_GETRESOURCES ---------------------------------
    struct drm_mode_card_res res;
    memset(&res, 0, sizeof res);
    unsigned fbs[4] = {0}, crtcs[4] = {0}, conns[4] = {0}, encs[4] = {0};
    res.fb_id_ptr = (unsigned long)fbs;
    res.crtc_id_ptr = (unsigned long)crtcs;
    res.connector_id_ptr = (unsigned long)conns;
    res.encoder_id_ptr = (unsigned long)encs;
    res.count_fbs = 4; res.count_crtcs = 4;
    res.count_connectors = 4; res.count_encoders = 4;
    check(ioctl(fd, DRM_IOCTL_MODE_GETRESOURCES, &res) == 0,
          "GETRESOURCES ioctl");
    check(res.count_fbs == 1 && res.count_crtcs == 1 &&
          res.count_connectors == 1 && res.count_encoders == 1,
          "GETRESOURCES counts 1/1/1/1");
    check(fbs[0] == 1 && crtcs[0] == 1 && conns[0] == 3 && encs[0] == 2,
          "GETRESOURCES ids fb1 crtc1 conn3 enc2");
    check(res.min_width == 0 && res.min_height == 0 &&
          (int)res.max_width == w && (int)res.max_height == h,
          "GETRESOURCES min 0 max native");

    // ---- DRM_IOCTL_MODE_GETCONNECTOR ---------------------------------
    struct drm_mode_get_connector conn;
    memset(&conn, 0, sizeof conn);
    struct drm_mode_modeinfo modes[4];
    memset(modes, 0, sizeof modes);
    unsigned cencs[4] = {0};
    conn.connector_id = 3;
    conn.modes_ptr = (unsigned long)modes;
    conn.count_modes = 4;
    conn.encoders_ptr = (unsigned long)cencs;
    conn.count_encoders = 4;
    check(ioctl(fd, DRM_IOCTL_MODE_GETCONNECTOR, &conn) == 0,
          "GETCONNECTOR ioctl");
    check(conn.connector_type == DRM_MODE_CONNECTOR_VGA,
          "GETCONNECTOR type VGA");
    check(conn.connection == DRM_MODE_CONNECTED,
          "GETCONNECTOR connected");
    check(conn.count_modes == 1 && conn.count_encoders == 1 &&
          conn.count_props == 0, "GETCONNECTOR counts 1/1/0");
    check(cencs[0] == 2, "GETCONNECTOR encoder id 2");
    check(modes[0].hdisplay == (unsigned)w &&
          modes[0].vdisplay == (unsigned)h,
          "connector mode is native geometry");
    check(modes[0].vrefresh == 60, "connector mode 60Hz");
    check((modes[0].type & DRM_MODE_TYPE_PREFERRED) != 0,
          "connector mode preferred");
    char wantname[32];
    snprintf(wantname, sizeof wantname, "%dx%d", w, h);
    check(strncmp(modes[0].name, wantname, strlen(wantname)) == 0,
          "connector mode name WxH");
    // Wrong connector id.
    struct drm_mode_get_connector badconn;
    memset(&badconn, 0, sizeof badconn);
    badconn.connector_id = 99;
    errno = 0;
    check(ioctl(fd, DRM_IOCTL_MODE_GETCONNECTOR, &badconn) == -1 &&
          errno == EINVAL, "GETCONNECTOR id 99 EINVAL");

    // ---- DRM_IOCTL_MODE_GETENCODER ------------------------------------
    struct drm_mode_get_encoder enc;
    memset(&enc, 0, sizeof enc);
    enc.encoder_id = 2;
    check(ioctl(fd, DRM_IOCTL_MODE_GETENCODER, &enc) == 0,
          "GETENCODER ioctl");
    check(enc.encoder_type == DRM_MODE_ENCODER_DAC, "GETENCODER type DAC");
    check(enc.crtc_id == 1 && enc.possible_crtcs == 1,
          "GETENCODER crtc 1 possible 1");
    memset(&enc, 0, sizeof enc);
    enc.encoder_id = 99;
    errno = 0;
    check(ioctl(fd, DRM_IOCTL_MODE_GETENCODER, &enc) == -1 &&
          errno == EINVAL, "GETENCODER id 99 EINVAL");

    // ---- DRM_IOCTL_MODE_GETCRTC ---------------------------------------
    struct drm_mode_crtc crtc;
    memset(&crtc, 0, sizeof crtc);
    unsigned cc[4] = {0};
    crtc.crtc_id = 1;
    crtc.set_connectors_ptr = (unsigned long)cc;
    crtc.count_connectors = 4;
    check(ioctl(fd, DRM_IOCTL_MODE_GETCRTC, &crtc) == 0, "GETCRTC ioctl");
    check(crtc.fb_id == 1 && crtc.x == 0 && crtc.y == 0 &&
          crtc.mode_valid == 1, "GETCRTC fb1 xy0 valid");
    check(crtc.mode.hdisplay == (unsigned)w &&
          crtc.mode.vdisplay == (unsigned)h, "GETCRTC mode native");
    check(cc[0] == 3, "GETCRTC connector id 3");
    memset(&crtc, 0, sizeof crtc);
    crtc.crtc_id = 99;
    errno = 0;
    check(ioctl(fd, DRM_IOCTL_MODE_GETCRTC, &crtc) == -1 &&
          errno == EINVAL, "GETCRTC id 99 EINVAL");

    // ---- DRM_IOCTL_MODE_GETFB / ADDFB ---------------------------------
    struct drm_mode_fb_cmd fb;
    memset(&fb, 0, sizeof fb);
    fb.fb_id = 1;
    check(ioctl(fd, DRM_IOCTL_MODE_GETFB, &fb) == 0, "GETFB ioctl");
    check(fb.width == (unsigned)w && fb.height == (unsigned)h,
          "GETFB geometry native");
    check(fb.bpp == 32 && fb.depth == 24 && fb.pitch == (unsigned)w * 4,
          "GETFB bpp32 depth24 pitch w*4");
    memset(&fb, 0, sizeof fb);
    fb.fb_id = 99;
    errno = 0;
    check(ioctl(fd, DRM_IOCTL_MODE_GETFB, &fb) == -1 && errno == ENOENT,
          "GETFB id 99 ENOENT");

    struct drm_mode_fb_cmd add;
    memset(&add, 0, sizeof add);
    add.width = (unsigned)w; add.height = (unsigned)h;
    add.pitch = (unsigned)w * 4; add.bpp = 32; add.depth = 24;
    check(ioctl(fd, DRM_IOCTL_MODE_ADDFB, &add) == 0 && add.fb_id == 1,
          "ADDFB native -> fb 1");
    memset(&add, 0, sizeof add);
    add.width = 640; add.height = 480;
    add.pitch = 640 * 4; add.bpp = 32; add.depth = 24;
    errno = 0;
    check(ioctl(fd, DRM_IOCTL_MODE_ADDFB, &add) == -1 && errno == EINVAL,
          "ADDFB 640x480 EINVAL");
    memset(&add, 0, sizeof add);
    add.width = (unsigned)w; add.height = (unsigned)h;
    add.pitch = (unsigned)w * 2; add.bpp = 16; add.depth = 16;
    errno = 0;
    check(ioctl(fd, DRM_IOCTL_MODE_ADDFB, &add) == -1 && errno == EINVAL,
          "ADDFB bpp16 EINVAL");
    memset(&add, 0, sizeof add);
    add.width = (unsigned)w; add.height = (unsigned)h;
    add.pitch = (unsigned)w * 4 - 4; add.bpp = 32; add.depth = 24;
    errno = 0;
    check(ioctl(fd, DRM_IOCTL_MODE_ADDFB, &add) == -1 && errno == EINVAL,
          "ADDFB short pitch EINVAL");

    // ---- DRM_IOCTL_MODE_SETCRTC ---------------------------------------
    struct drm_mode_crtc set;
    memset(&set, 0, sizeof set);
    unsigned sc[1] = {3};
    set.crtc_id = 1;
    set.fb_id = 1;
    set.x = 0; set.y = 0;
    set.set_connectors_ptr = (unsigned long)sc;
    set.count_connectors = 1;
    set.mode = modes[0];
    set.mode_valid = 1;
    check(ioctl(fd, DRM_IOCTL_MODE_SETCRTC, &set) == 0,
          "SETCRTC native mode ok");
    memset(&crtc, 0, sizeof crtc);
    crtc.crtc_id = 1;
    check(ioctl(fd, DRM_IOCTL_MODE_GETCRTC, &crtc) == 0 &&
          crtc.fb_id == 1 && crtc.mode_valid == 1,
          "GETCRTC still fb1 valid after set");

    // Wrong mode: same timings but a 640-wide display — valid
    // geometry, not the native mode.
    struct drm_mode_modeinfo wrong = modes[0];
    wrong.hdisplay = 640;
    memset(&set, 0, sizeof set);
    set.crtc_id = 1; set.fb_id = 1;
    set.set_connectors_ptr = (unsigned long)sc;
    set.count_connectors = 1;
    set.mode = wrong;
    errno = 0;
    check(ioctl(fd, DRM_IOCTL_MODE_SETCRTC, &set) == -1 &&
          errno == EINVAL, "SETCRTC wrong mode EINVAL");
    // Wrong fb / crtc / offset.
    memset(&set, 0, sizeof set);
    set.crtc_id = 1; set.fb_id = 99;
    set.set_connectors_ptr = (unsigned long)sc;
    set.count_connectors = 1;
    set.mode = modes[0];
    errno = 0;
    check(ioctl(fd, DRM_IOCTL_MODE_SETCRTC, &set) == -1 &&
          errno == EINVAL, "SETCRTC fb 99 EINVAL");
    memset(&set, 0, sizeof set);
    set.crtc_id = 99; set.fb_id = 1;
    set.set_connectors_ptr = (unsigned long)sc;
    set.count_connectors = 1;
    set.mode = modes[0];
    errno = 0;
    check(ioctl(fd, DRM_IOCTL_MODE_SETCRTC, &set) == -1 &&
          errno == EINVAL, "SETCRTC crtc 99 EINVAL");
    memset(&set, 0, sizeof set);
    set.crtc_id = 1; set.fb_id = 1; set.x = 10;
    set.set_connectors_ptr = (unsigned long)sc;
    set.count_connectors = 1;
    set.mode = modes[0];
    errno = 0;
    check(ioctl(fd, DRM_IOCTL_MODE_SETCRTC, &set) == -1 &&
          errno == EINVAL, "SETCRTC x=10 EINVAL");
    // Wrong connector list.
    unsigned badc[1] = {99};
    memset(&set, 0, sizeof set);
    set.crtc_id = 1; set.fb_id = 1;
    set.set_connectors_ptr = (unsigned long)badc;
    set.count_connectors = 1;
    set.mode = modes[0];
    errno = 0;
    check(ioctl(fd, DRM_IOCTL_MODE_SETCRTC, &set) == -1 &&
          errno == EINVAL, "SETCRTC conn 99 EINVAL");

    // ---- RMFB ladder ---------------------------------------------------
    unsigned rmid = 99;
    errno = 0;
    check(ioctl(fd, DRM_IOCTL_MODE_RMFB, &rmid) == -1 && errno == ENOENT,
          "RMFB 99 ENOENT");
    rmid = 1;
    errno = 0;
    check(ioctl(fd, DRM_IOCTL_MODE_RMFB, &rmid) == -1 && errno == EBUSY,
          "RMFB 1 while enabled EBUSY");
    // Disable the CRTC, then the fb can go; the id is retired until
    // addfb re-mints it.
    memset(&set, 0, sizeof set);
    set.crtc_id = 1; set.fb_id = 0;
    check(ioctl(fd, DRM_IOCTL_MODE_SETCRTC, &set) == 0,
          "SETCRTC disable ok");
    memset(&crtc, 0, sizeof crtc);
    crtc.crtc_id = 1;
    check(ioctl(fd, DRM_IOCTL_MODE_GETCRTC, &crtc) == 0 &&
          crtc.fb_id == 0 && crtc.mode_valid == 0,
          "GETCRTC disabled fb0 invalid");
    rmid = 1;
    check(ioctl(fd, DRM_IOCTL_MODE_RMFB, &rmid) == 0, "RMFB 1 disabled ok");
    memset(&fb, 0, sizeof fb);
    fb.fb_id = 1;
    errno = 0;
    check(ioctl(fd, DRM_IOCTL_MODE_GETFB, &fb) == -1 && errno == ENOENT,
          "GETFB retired fb ENOENT");
    memset(&set, 0, sizeof set);
    set.crtc_id = 1; set.fb_id = 1;
    set.set_connectors_ptr = (unsigned long)sc;
    set.count_connectors = 1;
    set.mode = modes[0];
    errno = 0;
    check(ioctl(fd, DRM_IOCTL_MODE_SETCRTC, &set) == -1 &&
          errno == EINVAL, "SETCRTC retired fb EINVAL");
    memset(&add, 0, sizeof add);
    add.width = (unsigned)w; add.height = (unsigned)h;
    add.pitch = (unsigned)w * 4; add.bpp = 32; add.depth = 24;
    check(ioctl(fd, DRM_IOCTL_MODE_ADDFB, &add) == 0 && add.fb_id == 1,
          "ADDFB re-mints retired fb");
    memset(&set, 0, sizeof set);
    set.crtc_id = 1; set.fb_id = 1;
    set.set_connectors_ptr = (unsigned long)sc;
    set.count_connectors = 1;
    set.mode = modes[0];
    check(ioctl(fd, DRM_IOCTL_MODE_SETCRTC, &set) == 0,
          "SETCRTC re-enable ok");

    // ---- GEM dumb (run-648; full matrix in vgputest) -------------------
    struct drm_mode_create_dumb dumb;
    memset(&dumb, 0, sizeof dumb);
    dumb.width = 64; dumb.height = 64; dumb.bpp = 32;
    check(ioctl(fd, DRM_IOCTL_MODE_CREATE_DUMB, &dumb) == 0 &&
          dumb.handle != 0 && dumb.pitch == 256 && dumb.size == 16384,
          "CREATE_DUMB 64x64 ok");
    struct drm_mode_destroy_dumb destroy;
    memset(&destroy, 0, sizeof destroy);
    destroy.handle = dumb.handle;
    check(ioctl(fd, DRM_IOCTL_MODE_DESTROY_DUMB, &destroy) == 0,
          "DESTROY_DUMB ok");

    // ---- DRM ioctl on the wrong device ----------------------------------
    int fbfd = open("/dev/fb0", O_RDWR);
    check(fbfd >= 0, "open /dev/fb0 rw");
    if (fbfd >= 0) {
        memset(&res, 0, sizeof res);
        errno = 0;
        check(ioctl(fbfd, DRM_IOCTL_MODE_GETRESOURCES, &res) == -1 &&
              errno == ENOTTY, "DRM ioctl on fb0 ENOTTY");
        close(fbfd);
    }

    close(fd);
    printf("kmstest: %d failures\n", fails);
    drm_test_unlock();
    return fails;
}
