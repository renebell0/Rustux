// evtest — evdev conformance proof: /dev/input/event0 (char 13:64).
// Pure ioctl + write-injection coverage, no live keys needed, so it
// runs the same headless: EVIOCGVERSION/ID/NAME/REP/KEYCODE, the
// EVIOCGBIT family, EVIOCGKEY/LED/SW/PROP, EVIOCGABS/EVIOCSFF/
// EVIOCGMTSLOTS/EVIOCSCLOCKID errors, EVIOCGRAB incl. EBUSY across
// a fork and stale-grab reclaim, write() injection with SYN framing,
// per-event timestamps, and FIONREAD byte counts. The kbdfeed shift
// taps still run, so injection checks drain first and retry.
// Same check() convention as vintest — exit status is failures.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/input.h>
#include <linux/input-event-codes.h>
#include <poll.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

static int fails;

static void say(const char *s) {
    if (write(1, s, strlen(s)) < 0) { /* ignore */ }
}

static void check(int ok, const char *what) {
    char buf[96];
    snprintf(buf, sizeof(buf), "evtest: %-34s %s\n",
             what, ok ? "ok" : "FAIL");
    say(buf);
    if (!ok) fails++;
}

static int bit_is_set(const unsigned char *b, int code) {
    return (b[code / 8] >> (code % 8)) & 1;
}

/* Drain every queued record on a nonblocking fd. */
static void drain(int fd) {
    char buf[24 * 32];
    for (;;) {
        ssize_t n = read(fd, buf, sizeof(buf));
        if (n <= 0) break;
    }
}

static int fionread(int fd) {
    int n = -1;
    if (ioctl(fd, FIONREAD, &n) != 0) return -1;
    return n;
}

static void write_rec(int fd, unsigned short ty, unsigned short code, int val) {
    struct input_event ev;
    memset(&ev, 0, sizeof(ev));
    ev.type = ty;
    ev.code = code;
    ev.value = val;
    if (write(fd, &ev, sizeof(ev)) != (ssize_t)sizeof(ev)) fails++;
}

int main(void) {
    struct stat st;
    int fd, fd2, fd3, ver;
    struct input_id id;
    char name[64];
    unsigned char bits[96];
    unsigned int rep[2], kc[2];
    int rc, i;

    fd = open("/dev/input/event0", O_RDONLY);
    check(fd >= 0, "open event0 ro");
    fd2 = open("/dev/input/event0", O_RDWR);
    check(fd2 >= 0, "open event0 rdwr");
    fd3 = open("/dev/input/event0", O_RDONLY | O_NONBLOCK);
    check(fd3 >= 0, "open event0 nonblock");
    if (fd < 0 || fd2 < 0 || fd3 < 0) {
        printf("evtest: %d failures, done\n", fails);
        return fails;
    }
    check(fstat(fd, &st) == 0 && S_ISCHR(st.st_mode) &&
          major(st.st_rdev) == 13 && minor(st.st_rdev) == 64,
          "rdev 13:64");

    /* Identity ioctls. */
    check(ioctl(fd, EVIOCGVERSION, &ver) == 0 && ver == 0x010000,
          "EVIOCGVERSION 1.0.0");
    check(ioctl(fd, EVIOCGID, &id) == 0 &&
          (id.bustype == BUS_VIRTUAL || id.bustype == BUS_I8042),
          "EVIOCGID bustype");
    if (id.bustype == BUS_VIRTUAL)
        check(id.vendor == 0x1af4 && id.product == 0x1052 && id.version == 1,
              "EVIOCGID virtio 1af4:1052 v1");
    else
        check(id.vendor == 1 && id.product == 1 && id.version == 1,
              "EVIOCGID ps2 1:1 v1");
    memset(name, 0, sizeof(name));
    rc = ioctl(fd, EVIOCGNAME(sizeof(name)), name);
    check(rc > 0 && rc == (int)strlen(name) && name[rc] == '\0',
          "EVIOCGNAME strlen+NUL");

    /* Capability bitmaps. */
    memset(bits, 0, sizeof(bits));
    check(ioctl(fd, EVIOCGBIT(0, 4), bits) == 4 &&
          (bits[0] & 0x03) == 0x03, "EVIOCGBIT EV_SYN has SYN+KEY");
    memset(bits, 0, sizeof(bits));
    check(ioctl(fd, EVIOCGBIT(EV_KEY, 96), bits) == 96 &&
          bit_is_set(bits, KEY_A) && !bit_is_set(bits, 0),
          "EVIOCGBIT KEY has KEY_A");
    memset(bits, 0, sizeof(bits));
    check(ioctl(fd, EVIOCGBIT(EV_LED, 2), bits) == 2 && bits[0] == 0x07,
          "EVIOCGBIT LED NUM|CAPS|SCROLL");
    memset(bits, 0, sizeof(bits));
    check(ioctl(fd, EVIOCGBIT(EV_REL, 4), bits) == 4 &&
          bits[0] == 0 && bits[1] == 0 && bits[2] == 0 && bits[3] == 0,
          "EVIOCGBIT REL all zero");
    /* ev 0x20 lands on EVIOCGABS(0) nr space; either way EINVAL. */
    check(ioctl(fd, EVIOCGBIT(0x20, 4), bits) == -1 && errno == EINVAL,
          "EVIOCGBIT ev>EV_MAX EINVAL");
    memset(bits, 0, sizeof(bits));
    check(ioctl(fd, EVIOCGSW(2), bits) == 2 && bits[0] == 0 && bits[1] == 0,
          "EVIOCGSW zeros");
    memset(bits, 0, sizeof(bits));
    check(ioctl(fd, EVIOCGPROP(8), bits) == 8 && bits[0] == 0,
          "EVIOCGPROP zeros");

    /* Repeat, keycode map, no-ABS/no-FF errors, clock id. */
    check(ioctl(fd, EVIOCGREP, rep) == 0 && rep[0] == 250 && rep[1] == 33,
          "EVIOCGREP 250/33");
    rep[0] = 100; rep[1] = 50;
    check(ioctl(fd, EVIOCSREP, rep) == 0 &&
          ioctl(fd, EVIOCGREP, rep) == 0 && rep[0] == 100 && rep[1] == 50,
          "EVIOCSREP roundtrip");
    rep[0] = 250; rep[1] = 33;
    check(ioctl(fd, EVIOCSREP, rep) == 0, "EVIOCSREP restore");
    kc[0] = 30; kc[1] = 0;
    check(ioctl(fd, EVIOCGKEYCODE, kc) == 0 && kc[1] == KEY_A,
          "EVIOCGKEYCODE 30->KEY_A");
    kc[0] = 0x148; kc[1] = 0;
    check(ioctl(fd, EVIOCGKEYCODE, kc) == 0 && kc[1] == KEY_UP,
          "EVIOCGKEYCODE E0-UP->KEY_UP");
    kc[0] = 0x7f; kc[1] = 0;
    check(ioctl(fd, EVIOCGKEYCODE, kc) == -1 && errno == EINVAL,
          "EVIOCGKEYCODE unmapped EINVAL");
    kc[0] = 30; kc[1] = 30;
    check(ioctl(fd, EVIOCSKEYCODE, kc) == -1 && errno == EINVAL,
          "EVIOCSKEYCODE immutable EINVAL");
    check(ioctl(fd, EVIOCGABS(0)) == -1 && errno == EINVAL,
          "EVIOCGABS no-abs EINVAL");
    check(ioctl(fd, EVIOCSFF) == -1 && errno == ENOSYS,
          "EVIOCSFF no-ff ENOSYS");
    check(ioctl(fd, EVIOCGEFFECTS) == -1 && errno == ENOSYS,
          "EVIOCGEFFECTS no-ff ENOSYS");
    check(ioctl(fd, EVIOCGMTSLOTS(8), bits) == -1 && errno == EINVAL,
          "EVIOCGMTSLOTS EINVAL");
    {
        int clk = 1;
        check(ioctl(fd, EVIOCSCLOCKID, &clk) == 0,
              "EVIOCSCLOCKID monotonic ok");
        clk = 0;
        check(ioctl(fd, EVIOCSCLOCKID, &clk) == -1 && errno == EINVAL,
              "EVIOCSCLOCKID realtime EINVAL");
    }

    /* Grab: cross-process EBUSY + non-owner ungrab EINVAL + stale
       reclaim after the grabber dies without releasing. */
    {
        int g = 1;
        pid_t pid;
        int status;
        check(ioctl(fd, EVIOCGRAB, &g) == 0, "EVIOCGRAB self ok");
        g = 2;
        check(ioctl(fd, EVIOCGRAB, &g) == -1 && errno == EINVAL,
              "EVIOCGRAB bad arg EINVAL");
        pid = fork();
        if (pid == 0) {
            int cfd = open("/dev/input/event0", O_RDONLY);
            int cg = 1, bad = 0;
            if (cfd < 0) _exit(3);
            if (!(ioctl(cfd, EVIOCGRAB, &cg) == -1 && errno == EBUSY)) bad = 1;
            cg = 0;
            if (!(ioctl(cfd, EVIOCGRAB, &cg) == -1 && errno == EINVAL)) bad = 1;
            _exit(bad);
        }
        check(pid > 0, "grab fork");
        if (pid > 0) {
            check(waitpid(pid, &status, 0) == pid &&
                  WIFEXITED(status) && WEXITSTATUS(status) == 0,
                  "EVIOCGRAB other EBUSY+ungrab EINVAL");
        }
        g = 0;
        check(ioctl(fd, EVIOCGRAB, &g) == 0, "EVIOCGRAB release");
        /* Stale grab: child grabs and dies; parent must grab ok. */
        pid = fork();
        if (pid == 0) {
            int cfd = open("/dev/input/event0", O_RDONLY);
            int cg = 1;
            if (cfd < 0) _exit(3);
            if (ioctl(cfd, EVIOCGRAB, &cg) != 0) _exit(4);
            _exit(0); /* dies holding the grab */
        }
        check(pid > 0, "stale-grab fork");
        if (pid > 0) {
            check(waitpid(pid, &status, 0) == pid &&
                  WIFEXITED(status) && WEXITSTATUS(status) == 0,
                  "stale-grab child held+exited");
        }
        g = 1;
        check(ioctl(fd, EVIOCGRAB, &g) == 0, "stale grab reclaimed");
        g = 0;
        check(ioctl(fd, EVIOCGRAB, &g) == 0, "stale grab released");
    }

    /* Write injection: KEY_A press + SYN, read back, key state,
       LED state, bad writes. Feeder taps may interleave, so drain
       first and retry the FIONREAD exact check. */
    {
        struct input_event ev[2];
        int ok = 0;
        for (i = 0; i < 3 && !ok; i++) {
            drain(fd3);
            memset(ev, 0, sizeof(ev));
            ev[0].type = EV_KEY; ev[0].code = KEY_A; ev[0].value = 1;
            ev[1].type = EV_SYN; ev[1].code = 0; ev[1].value = 0;
            if (write(fd2, ev, sizeof(ev)) != (ssize_t)sizeof(ev)) break;
            if (fionread(fd3) != 48) continue;
            memset(ev, 0, sizeof(ev));
            if (read(fd3, ev, sizeof(ev)) != (ssize_t)sizeof(ev)) continue;
            if (ev[0].type != EV_KEY || ev[0].code != KEY_A ||
                ev[0].value != 1 || ev[1].type != EV_SYN ||
                ev[1].code != 0 || ev[1].value != 0) continue;
            if (ev[0].time.tv_usec < 0 || ev[0].time.tv_usec >= 1000000) continue;
            ok = 1;
        }
        check(ok, "inject KEY_A press+SYN readback");
        memset(bits, 0, sizeof(bits));
        check(ioctl(fd, EVIOCGKEY(96), bits) == 96 && bit_is_set(bits, KEY_A),
              "EVIOCGKEY KEY_A held");
        /* Release, then LED on/off through the same path. */
        drain(fd3);
        write_rec(fd2, EV_KEY, KEY_A, 0);
        write_rec(fd2, EV_SYN, 0, 0);
        drain(fd3);
        memset(bits, 0, sizeof(bits));
        check(ioctl(fd, EVIOCGKEY(96), bits) == 96 && !bit_is_set(bits, KEY_A),
              "EVIOCGKEY KEY_A released");
        write_rec(fd2, EV_LED, LED_CAPSL, 1);
        write_rec(fd2, EV_SYN, 0, 0);
        memset(bits, 0, sizeof(bits));
        check(ioctl(fd, EVIOCGLED(2), bits) == 2 && bit_is_set(bits, LED_CAPSL),
              "EVIOCGLED CAPS on");
        write_rec(fd2, EV_LED, LED_CAPSL, 0);
        write_rec(fd2, EV_SYN, 0, 0);
        memset(bits, 0, sizeof(bits));
        check(ioctl(fd, EVIOCGLED(2), bits) == 2 && !bit_is_set(bits, LED_CAPSL),
              "EVIOCGLED CAPS off");
        /* LED 8 lives in the high byte: the state is 16 bits, not 8. */
        write_rec(fd2, EV_LED, 8, 1);
        write_rec(fd2, EV_SYN, 0, 0);
        memset(bits, 0, sizeof(bits));
        check(ioctl(fd, EVIOCGLED(2), bits) == 2 && bits[1] == 0x01,
              "EVIOCGLED LED8 high byte");
        write_rec(fd2, EV_LED, 8, 0);
        write_rec(fd2, EV_SYN, 0, 0);
        drain(fd3);
        /* Bad writes: short buffer, bad value, bad type. */
        check(write(fd2, ev, 8) == -1 && errno == EINVAL,
              "inject short write EINVAL");
        memset(ev, 0, sizeof(ev));
        ev[0].type = EV_KEY; ev[0].code = KEY_A; ev[0].value = 3;
        check(write(fd2, ev, sizeof(ev[0])) == -1 && errno == EINVAL,
              "inject KEY value 3 EINVAL");
        ev[0].type = EV_REL; ev[0].code = 0; ev[0].value = 1;
        check(write(fd2, ev, sizeof(ev[0])) == -1 && errno == EINVAL,
              "inject EV_REL EINVAL");
        drain(fd3);
        check(fionread(fd3) == 0, "FIONREAD 0 after drain");
        check(read(fd3, ev, sizeof(ev[0])) == -1 && errno == EAGAIN,
              "nonblock empty read EAGAIN");
    }

    close(fd);
    close(fd2);
    close(fd3);
    printf("evtest: %d failures, done\n", fails);
    return fails;
}
