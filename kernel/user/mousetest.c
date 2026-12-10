// mousetest — compiled virtio-tablet ABI proof: /dev/input/event1
// (char 13:65) carrying typed input_event records drained from the
// tablet's eventq (QEMU virtio-tablet-pci fed by QMP
// input-send-event frames from tools/ptrfeed.py — absolute moves
// plus left-button clicks every 300ms). Checks the records a
// compositor depends on: EV_ABS ABS_X/ABS_Y scaled to framebuffer
// pixels, EV_KEY BTN_LEFT press/release, and EV_SYN SYN_REPORT
// batch boundaries. Same check() convention as iotest — exit
// status is the failure count.
#define _GNU_SOURCE
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>
#include <poll.h>
#include <stdint.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>

#define EV_SYN      0
#define EV_KEY      1
#define EV_ABS      3
#define SYN_REPORT  0
#define ABS_X       0
#define ABS_Y       1
#define BTN_LEFT    0x110

static int fails;

static void say(const char *s) {
    if (write(1, s, strlen(s)) < 0) { /* ignore */ }
}

static void check(int ok, const char *what) {
    char buf[80];
    int n = snprintf(buf, sizeof(buf), "mousetest: %-28s %s\n",
                     what, ok ? "ok" : "FAIL");
    say(buf);
    if (!ok) fails++;
}

int main(void) {
    struct stat st;
    struct pollfd pfd;
    char buf[24 * 16], tiny[8], name[64];
    int fd, n, i;
    int saw_x = 0, saw_y = 0, bad_abs = 0;
    int saw_press = 0, saw_release = 0, saw_syn = 0;

    fd = open("/dev/input/event1", O_RDONLY);
    check(fd >= 0, "open event1");
    if (fd < 0) {
        printf("mousetest: %d failures, done\n", fails);
        return fails;
    }
    check(fstat(fd, &st) == 0, "fstat event1");
    check(S_ISCHR(st.st_mode), "mode is S_IFCHR");
    check(major(st.st_rdev) == 13 && minor(st.st_rdev) == 65,
          "rdev 13:65");

    memset(name, 0, sizeof(name));
    check(ioctl(fd, 0x80004506 + (sizeof(name) << 16), name) >= 0,
          "EVIOCGNAME");

    // Sub-record read is EINVAL on a real evdev node.
    check(read(fd, tiny, sizeof(tiny)) == -1 && errno == EINVAL,
          "short read EINVAL");

    // ptrfeed injects moves+clicks from host t=0; QEMU drops frames
    // sent before the guest posts eventq buffers, later ones land.
    // Poll a wide window, then read the queued records.
    memset(&pfd, 0, sizeof(pfd));
    pfd.fd = fd;
    pfd.events = POLLIN;
    check(poll(&pfd, 1, 8000) == 1 && (pfd.revents & POLLIN),
          "poll POLLIN on event1");

    memset(buf, 0, sizeof(buf));
    n = read(fd, buf, sizeof(buf));
    check(n > 0 && n % 24 == 0, "read whole input_event records");
    for (i = 0; i + 24 <= n; i += 24) {
        uint16_t ty, code;
        int32_t val;
        memcpy(&ty, buf + i + 16, 2);
        memcpy(&code, buf + i + 18, 2);
        memcpy(&val, buf + i + 20, 4);
        if (ty == EV_ABS && code == ABS_X) {
            saw_x = 1;
            // Scaled to framebuffer pixels — any plausible screen
            // size fits under 8192; raw 0..32767 values must never
            // leak through.
            if (val < 0 || val >= 8192) bad_abs = 1;
        }
        if (ty == EV_ABS && code == ABS_Y) {
            saw_y = 1;
            if (val < 0 || val >= 8192) bad_abs = 1;
        }
        if (ty == EV_KEY && code == BTN_LEFT && val == 1)
            saw_press = 1;
        if (ty == EV_KEY && code == BTN_LEFT && val == 0)
            saw_release = 1;
        if (ty == EV_SYN && code == SYN_REPORT)
            saw_syn = 1;
    }
    check(saw_x, "EV_ABS ABS_X");
    check(saw_y, "EV_ABS ABS_Y");
    check(!bad_abs, "ABS values pixel-scaled");
    check(saw_press, "BTN_LEFT press");
    check(saw_release, "BTN_LEFT release");
    check(saw_syn, "SYN_REPORT boundaries");

    close(fd);
    printf("mousetest: %d failures, done\n", fails);
    return fails;
}
