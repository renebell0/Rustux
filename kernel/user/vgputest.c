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
#include <sys/wait.h>
#include <drm/drm.h>
#include <drm/drm_mode.h>
#include <drm/drm_fourcc.h>

static int fails;
#define check(c, msg) do { \
    if (c) printf("vgputest: %-44s ok\n", msg); \
    else { printf("vgputest: %-44s FAIL\n", msg); fails++; } \
} while (0)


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
    drm_test_lock();
    int fd = open("/dev/dri/card0", O_RDWR);
    check(fd >= 0, "open /dev/dri/card0");
    if (fd < 0) { drm_test_unlock(); return 1; }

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
    if (px == MAP_FAILED) { drm_test_unlock(); return 1; }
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
          got.handles[0] != 0 && got.handles[0] != handle &&
          got.pitches[0] == W * 4,
          "GETFB2 fresh handle (master)");
    // The fresh handle is a real per-file handle: GEM_CLOSE it.
    struct drm_gem_close gclose;
    memset(&gclose, 0, sizeof gclose);
    gclose.handle = got.handles[0];
    check(ioctl(fd, DRM_IOCTL_GEM_CLOSE, &gclose) == 0,
          "GEM_CLOSE fresh handle ok");
    errno = 0;
    check(ioctl(fd, DRM_IOCTL_GEM_CLOSE, &gclose) == -1 &&
          errno == EINVAL, "GEM_CLOSE twice EINVAL");
    memset(&got, 0, sizeof got);
    got.fb_id = 424242;
    errno = 0;
    check(ioctl(fd, DRM_IOCTL_MODE_GETFB2, &got) == -1 &&
          errno == ENOENT, "GETFB2 unknown ENOENT");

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
          errno == EINVAL, "DESTROY_DUMB twice EINVAL");

    // ---- Per-file handles + master/auth (run-661, NV-577-1) -------
    // fd is DRM master (first opener); fd2 is a plain client.
    int fd2 = open("/dev/dri/card0", O_RDWR);
    check(fd2 >= 0, "open card0 client fd2");
    errno = 0;
    check(open("/dev/dri/card0", O_RDWR | O_EXCL) == -1 &&
          errno == EBUSY, "open O_EXCL EBUSY");

    struct drm_mode_create_dumb da, db, dc;
    memset(&da, 0, sizeof da); da.width = 64; da.height = 64; da.bpp = 32;
    memset(&db, 0, sizeof db); db.width = 64; db.height = 64; db.bpp = 32;
    memset(&dc, 0, sizeof dc); dc.width = 64; dc.height = 64; dc.bpp = 32;
    check(ioctl(fd, DRM_IOCTL_MODE_CREATE_DUMB, &da) == 0, "dumb A on master");
    check(ioctl(fd, DRM_IOCTL_MODE_CREATE_DUMB, &db) == 0, "dumb B on master");
    check(ioctl(fd2, DRM_IOCTL_MODE_CREATE_DUMB, &dc) == 0, "dumb C on client");
    // B's handle number does not exist in fd2's table (fd2 holds
    // only C): foreign destroy/map/addfb2 must all miss.
    struct drm_mode_destroy_dumb dx;
    memset(&dx, 0, sizeof dx); dx.handle = db.handle;
    errno = 0;
    check(ioctl(fd2, DRM_IOCTL_MODE_DESTROY_DUMB, &dx) == -1 &&
          errno == EINVAL, "foreign DESTROY_DUMB EINVAL");
    struct drm_mode_map_dumb mx;
    memset(&mx, 0, sizeof mx); mx.handle = db.handle;
    errno = 0;
    check(ioctl(fd2, DRM_IOCTL_MODE_MAP_DUMB, &mx) == -1 &&
          errno == ENOENT, "foreign MAP_DUMB ENOENT");
    memset(&mx, 0, sizeof mx); mx.handle = db.handle;
    check(ioctl(fd, DRM_IOCTL_MODE_MAP_DUMB, &mx) == 0,
          "owner MAP_DUMB still ok");
    errno = 0;
    void *foreign = mmap(NULL, 4096, PROT_READ, MAP_SHARED, fd2,
                         (off_t)mx.offset);
    check(foreign == MAP_FAILED && errno == EACCES,
          "foreign mmap offset EACCES");
    void *own = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_SHARED,
                     fd, (off_t)mx.offset);
    check(own != MAP_FAILED, "owner mmap offset ok");
    if (own != MAP_FAILED) munmap(own, 4096);
    struct drm_mode_fb_cmd2 fbx;
    memset(&fbx, 0, sizeof fbx);
    fbx.width = 64; fbx.height = 64;
    fbx.pixel_format = DRM_FORMAT_XRGB8888;
    fbx.handles[0] = db.handle; fbx.pitches[0] = 256;
    errno = 0;
    check(ioctl(fd2, DRM_IOCTL_MODE_ADDFB2, &fbx) == -1 &&
          errno == ENOENT, "foreign ADDFB2 ENOENT");
    check(ioctl(fd, DRM_IOCTL_MODE_ADDFB2, &fbx) == 0 && fbx.fb_id != 0,
          "owner ADDFB2 ok");
    unsigned fb2_id = fbx.fb_id;

    // Master-only ioctls refuse the client.
    memset(&set, 0, sizeof set);
    set.crtc_id = 1; set.fb_id = 1;
    set.set_connectors_ptr = (unsigned long)sc;
    set.count_connectors = 1;
    set.mode = modes[0];
    errno = 0;
    check(ioctl(fd2, DRM_IOCTL_MODE_SETCRTC, &set) == -1 &&
          errno == EACCES, "client SETCRTC EACCES");
    struct drm_auth auth;
    memset(&auth, 0, sizeof auth);
    check(ioctl(fd2, DRM_IOCTL_GET_MAGIC, &auth) == 0 && auth.magic != 0,
          "client GET_MAGIC ok");
    unsigned magic = auth.magic;
    memset(&auth, 0, sizeof auth);
    check(ioctl(fd2, DRM_IOCTL_GET_MAGIC, &auth) == 0 &&
          auth.magic == magic, "GET_MAGIC stable");
    auth.magic = magic;
    errno = 0;
    check(ioctl(fd2, DRM_IOCTL_AUTH_MAGIC, &auth) == -1 &&
          errno == EACCES, "client AUTH_MAGIC EACCES");
    auth.magic = 999999;
    errno = 0;
    check(ioctl(fd, DRM_IOCTL_AUTH_MAGIC, &auth) == -1 &&
          errno == EINVAL, "master AUTH_MAGIC wrong EINVAL");
    auth.magic = magic;
    check(ioctl(fd, DRM_IOCTL_AUTH_MAGIC, &auth) == 0,
          "master AUTH_MAGIC ok");
    errno = 0;
    check(ioctl(fd, DRM_IOCTL_AUTH_MAGIC, &auth) == -1 &&
          errno == EINVAL, "AUTH_MAGIC one-shot EINVAL");
    struct drm_client cli;
    memset(&cli, 0, sizeof cli);
    check(ioctl(fd2, DRM_IOCTL_GET_CLIENT, &cli) == 0 && cli.auth == 1,
          "GET_CLIENT auth=1");
    memset(&cli, 0, sizeof cli); cli.idx = 1;
    errno = 0;
    check(ioctl(fd2, DRM_IOCTL_GET_CLIENT, &cli) == -1 &&
          errno == EINVAL, "GET_CLIENT idx1 EINVAL");

    // GETFB2 disclosure: root client gets a fresh handle (capable
    // bypass); a non-root non-master child gets handle 0, and
    // SET/DROP_MASTER refuse it with EACCES.
    memset(&got, 0, sizeof got); got.fb_id = fb2_id;
    check(ioctl(fd2, DRM_IOCTL_MODE_GETFB2, &got) == 0 &&
          got.handles[0] != 0, "GETFB2 root client handle");
    memset(&gclose, 0, sizeof gclose); gclose.handle = got.handles[0];
    check(ioctl(fd2, DRM_IOCTL_GEM_CLOSE, &gclose) == 0,
          "GEM_CLOSE disclosed handle");
    pid_t pid = fork();
    if (pid == 0) {
        int bad = 0;
        if (setuid(1000) != 0) _exit(9);
        struct drm_mode_fb_cmd2 g2;
        memset(&g2, 0, sizeof g2); g2.fb_id = fb2_id;
        if (ioctl(fd2, DRM_IOCTL_MODE_GETFB2, &g2) != 0 ||
            g2.handles[0] != 0) bad++;
        errno = 0;
        if (ioctl(fd2, DRM_IOCTL_SET_MASTER, 0) != -1 ||
            errno != EACCES) bad++;
        errno = 0;
        if (ioctl(fd2, DRM_IOCTL_DROP_MASTER, 0) != -1 ||
            errno != EACCES) bad++;
        _exit(bad ? 1 : 0);
    }
    int status = 0;
    check(pid > 0 && waitpid(pid, &status, 0) == pid &&
          WIFEXITED(status) && WEXITSTATUS(status) == 0,
          "non-root client: no handle, no master");

    // SET/DROP_MASTER handover (root): EBUSY while master current,
    // EINVAL dropping as non-master, then a full round trip.
    errno = 0;
    check(ioctl(fd2, DRM_IOCTL_SET_MASTER, 0) == -1 && errno == EBUSY,
          "SET_MASTER while master EBUSY");
    errno = 0;
    check(ioctl(fd2, DRM_IOCTL_DROP_MASTER, 0) == -1 && errno == EINVAL,
          "DROP_MASTER non-master EINVAL");
    check(ioctl(fd, DRM_IOCTL_DROP_MASTER, 0) == 0, "master DROP_MASTER ok");
    errno = 0;
    check(ioctl(fd, DRM_IOCTL_MODE_SETCRTC, &set) == -1 &&
          errno == EACCES, "dropped master SETCRTC EACCES");
    check(ioctl(fd2, DRM_IOCTL_SET_MASTER, 0) == 0, "client SET_MASTER ok");
    memset(&set, 0, sizeof set);
    set.crtc_id = 1; set.fb_id = 0;
    check(ioctl(fd2, DRM_IOCTL_MODE_SETCRTC, &set) == 0,
          "new master SETCRTC disable ok");
    check(ioctl(fd2, DRM_IOCTL_DROP_MASTER, 0) == 0, "client DROP_MASTER ok");
    check(ioctl(fd, DRM_IOCTL_SET_MASTER, 0) == 0, "old master re-raise ok");
    memset(&set, 0, sizeof set);
    set.crtc_id = 1; set.fb_id = 1;
    set.set_connectors_ptr = (unsigned long)sc;
    set.count_connectors = 1;
    set.mode = modes[0];
    check(ioctl(fd, DRM_IOCTL_MODE_SETCRTC, &set) == 0,
          "re-raised master SETCRTC ok");
    rmid = fb2_id;
    check(ioctl(fd, DRM_IOCTL_MODE_RMFB, &rmid) == 0, "RMFB auth fb2 ok");
    memset(&dx, 0, sizeof dx); dx.handle = da.handle;
    check(ioctl(fd, DRM_IOCTL_MODE_DESTROY_DUMB, &dx) == 0, "destroy A");
    memset(&dx, 0, sizeof dx); dx.handle = db.handle;
    check(ioctl(fd, DRM_IOCTL_MODE_DESTROY_DUMB, &dx) == 0, "destroy B");
    memset(&dx, 0, sizeof dx); dx.handle = dc.handle;
    check(ioctl(fd2, DRM_IOCTL_MODE_DESTROY_DUMB, &dx) == 0, "destroy C");

    // Render node: RENDER_ALLOW ioctls only.
    int rfd = open("/dev/dri/renderD128", O_RDWR);
    check(rfd >= 0, "open renderD128");
    if (rfd >= 0) {
        struct drm_version ver;
        char name[16];
        memset(&ver, 0, sizeof ver);
        ver.name_len = sizeof name; ver.name = name;
        check(ioctl(rfd, DRM_IOCTL_VERSION, &ver) == 0 &&
              ver.version_major == 1, "render VERSION ok");
        cap.capability = DRM_CAP_DUMB_BUFFER; cap.value = 0;
        check(ioctl(rfd, DRM_IOCTL_GET_CAP, &cap) == 0 && cap.value == 1,
              "render GET_CAP ok");
        memset(&res, 0, sizeof res);
        errno = 0;
        check(ioctl(rfd, DRM_IOCTL_MODE_GETRESOURCES, &res) == -1 &&
              errno == EACCES, "render GETRESOURCES EACCES");
        memset(&da, 0, sizeof da);
        da.width = 64; da.height = 64; da.bpp = 32;
        errno = 0;
        check(ioctl(rfd, DRM_IOCTL_MODE_CREATE_DUMB, &da) == -1 &&
              errno == EACCES, "render CREATE_DUMB EACCES");
        memset(&auth, 0, sizeof auth);
        errno = 0;
        check(ioctl(rfd, DRM_IOCTL_GET_MAGIC, &auth) == -1 &&
              errno == EACCES, "render GET_MAGIC EACCES");
        memset(&gclose, 0, sizeof gclose); gclose.handle = 1;
        errno = 0;
        check(ioctl(rfd, DRM_IOCTL_GEM_CLOSE, &gclose) == -1 &&
              errno == EINVAL, "render GEM_CLOSE unknown EINVAL");
        close(rfd);
    }

    // Close reaps owned fbs; master close hands over cleanly.
    int fd4 = open("/dev/dri/card0", O_RDWR);
    check(fd4 >= 0, "open card0 fd4");
    memset(&da, 0, sizeof da); da.width = 64; da.height = 64; da.bpp = 32;
    check(ioctl(fd4, DRM_IOCTL_MODE_CREATE_DUMB, &da) == 0, "dumb on fd4");
    memset(&fbx, 0, sizeof fbx);
    fbx.width = 64; fbx.height = 64;
    fbx.pixel_format = DRM_FORMAT_XRGB8888;
    fbx.handles[0] = da.handle; fbx.pitches[0] = 256;
    check(ioctl(fd4, DRM_IOCTL_MODE_ADDFB2, &fbx) == 0, "fb2 on fd4");
    unsigned reap_id = fbx.fb_id;
    close(fd4);
    memset(&got, 0, sizeof got); got.fb_id = reap_id;
    errno = 0;
    check(ioctl(fd, DRM_IOCTL_MODE_GETFB2, &got) == -1 &&
          errno == ENOENT, "close reaps owned fb2");

    close(fd);
    errno = 0;
    check(ioctl(fd2, DRM_IOCTL_MODE_SETCRTC, &set) == -1 &&
          errno == EACCES, "no master after close SETCRTC EACCES");
    check(ioctl(fd2, DRM_IOCTL_SET_MASTER, 0) == 0,
          "SET_MASTER after master close ok");
    check(ioctl(fd2, DRM_IOCTL_MODE_SETCRTC, &set) == 0,
          "handover master SETCRTC ok");
    close(fd2);
    printf("vgputest: %d failures\n", fails);
    drm_test_unlock();
    return fails;
}
