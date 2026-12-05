// sndtest — ALSA (major 116) compiled proof: /dev/snd node minting,
// the control ioctls (PVERSION/CARD_INFO/ELEM_LIST/PCM_NEXT_DEVICE/
// PCM_INFO/SUBSCRIBE_EVENTS/POWER*), the pcm-node ioctls this rung
// answers (PVERSION/INFO) plus the unopened-substream EBADFD
// contract, /proc/asound enumeration, and the negative paths
// (ENXIO on absent cards, ENOTTY on foreign ioctls). Exit = fails.
#define _GNU_SOURCE
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <sys/syscall.h>
#include <fcntl.h>
#include <dirent.h>
#include <sound/asound.h>

static int fails;

static void say(const char *s) {
    if (write(1, s, strlen(s)) < 0) { /* ignore */ }
}

static void check(int ok, const char *what) {
    char buf[96];
    int n = snprintf(buf, sizeof(buf), "sndtest: %-30s %s\n",
                     what, ok ? "ok" : "FAIL");
    if (n > 0) {
        (void)!write(1, buf, (size_t)n);
    }
    if (!ok) fails++;
}

static int xioctl(int fd, unsigned long req, void *arg) {
    return ioctl(fd, req, arg);
}

// ctl ioctl numbers — asound.h spells them via _IOR/_IOWR; spell
// the encoded values too so a header drift can't silently skew us.
#define CTL_PVERSION      0x80045500UL
#define CTL_CARD_INFO     0x81785501UL
#define CTL_ELEM_LIST     0xc0505510UL
#define CTL_SUB_EVENTS    0xc0045516UL
#define CTL_POWER         0xc00455d0UL
#define CTL_POWER_STATE   0x800455d1UL
#define CTL_PCM_NEXT      0x80045530UL
#define CTL_PCM_INFO      0xc1205531UL
#define CTL_HWDEP_NEXT    0xc0045520UL
#define CTL_RAWMIDI_NEXT  0xc0045540UL
#define CTL_UMP_NEXT      0xc0045543UL
#define CTL_ELEM_INFO     0xc1105511UL
#define PCM_PVERSION      0x80044100UL
#define PCM_INFO          0x81204101UL
#define PCM_START         0x4142UL
#define PCM_HW_PARAMS     0xc2604111UL

static char *read_all(const char *path, char *buf, size_t cap) {
    int fd = open(path, O_RDONLY);
    if (fd < 0) return NULL;
    ssize_t n = read(fd, buf, cap - 1);
    close(fd);
    if (n < 0) return NULL;
    buf[n] = 0;
    return buf;
}

int main(void) {
    say("sndtest: alsa major-116 checks\n");
    struct stat st;

    // ---- /dev/snd node minting -------------------------------------
    int ctl = open("/dev/snd/controlC0", O_RDWR | O_NONBLOCK);
    check(ctl >= 0, "open controlC0");
    if (ctl >= 0) {
        check(fstat(ctl, &st) == 0 && S_ISCHR(st.st_mode)
              && major(st.st_rdev) == 116 && minor(st.st_rdev) == 0,
              "controlC0 rdev 116:0");

        int v = 0;
        check(xioctl(ctl, CTL_PVERSION, &v) == 0 && v == 0x2000a,
              "ctl PVERSION 2.0.10");

        struct snd_ctl_card_info ci;
        memset(&ci, 0, sizeof(ci));
        check(xioctl(ctl, CTL_CARD_INFO, &ci) == 0
              && ci.card == 0
              && strcmp((char *)ci.id, "SoundCard") == 0
              && strcmp((char *)ci.driver, "virtio-snd") == 0
              && strstr((char *)ci.name, "VirtIO SoundCard") != NULL
              && strstr((char *)ci.longname, "virtio") != NULL,
              "CARD_INFO fields");

        // Empty mixer: ELEM_LIST reports zero used/count.
        struct snd_ctl_elem_list el;
        memset(&el, 0xaa, sizeof(el));
        el.offset = 0;
        el.space = 0;
        check(xioctl(ctl, CTL_ELEM_LIST, &el) == 0
              && el.used == 0 && el.count == 0,
              "ELEM_LIST empty mixer");
        struct snd_ctl_elem_info ei;
        memset(&ei, 0, sizeof(ei));
        ei.id.numid = 0;
        check(xioctl(ctl, CTL_ELEM_INFO, &ei) == -1 && errno == ENOENT,
              "ELEM_INFO ENOENT");

        check(xioctl(ctl, CTL_POWER_STATE, &v) == 0 && v == 0,
              "POWER_STATE D0");
        check(xioctl(ctl, CTL_POWER, &v) == -1 && errno == ENOPROTOOPT,
              "POWER ENOPROTOOPT");
        check(xioctl(ctl, CTL_HWDEP_NEXT, &v) == 0 && v == -1,
              "HWDEP_NEXT -1");
        check(xioctl(ctl, CTL_RAWMIDI_NEXT, &v) == -1 && errno == ENOTTY,
              "RAWMIDI_NEXT ENOTTY");
        check(xioctl(ctl, CTL_UMP_NEXT, &v) == -1 && errno == ENOTTY,
              "UMP_NEXT ENOTTY");

        // PCM device enumeration through the ctl multiplexer.
        int dev = -1, ndev = 0;
        int pb_dev = -1, cap_dev = -1;
        int seen_pb = 0, seen_cap = 0;
        for (int i = 0; i < 16; i++) {
            // dev is in/out: the ioctl reads "after" and writes next.
            if (xioctl(ctl, CTL_PCM_NEXT, &dev) != 0) break;
            if (dev < 0) break;
            ndev++;
            struct snd_pcm_info pi;
            memset(&pi, 0, sizeof(pi));
            pi.device = (unsigned)dev;
            pi.stream = 0; // playback
            if (xioctl(ctl, CTL_PCM_INFO, &pi) == 0
                && pi.card == 0 && (int)pi.device == dev
                && pi.stream == 0
                && strcmp((char *)pi.id, "virtio-snd") == 0) {
                seen_pb++;
                if (pb_dev < 0) pb_dev = dev;
            }
            memset(&pi, 0, sizeof(pi));
            pi.device = (unsigned)dev;
            pi.stream = 1; // capture
            if (xioctl(ctl, CTL_PCM_INFO, &pi) == 0
                && pi.stream == 1) {
                seen_cap++;
                if (cap_dev < 0) cap_dev = dev;
            }
        }
        check(ndev >= 1, "PCM_NEXT_DEVICE enumerates");
        check(seen_pb >= 1, "PCM_INFO playback stream");
        check(seen_cap >= 1, "PCM_INFO capture stream");

        // Event subscription + the read gate: v>0 arms, v<0 reads
        // the armed state back, v==0 disarms.
        int sub = 1;
        check(xioctl(ctl, CTL_SUB_EVENTS, &sub) == 0,
              "SUBSCRIBE_EVENTS arm");
        sub = -1;
        check(xioctl(ctl, CTL_SUB_EVENTS, &sub) == 0 && sub == 1,
              "SUBSCRIBE_EVENTS readback");
        char eb[80];
        errno = 0;
        check(read(ctl, eb, sizeof(eb)) == -1 && errno == EAGAIN,
              "ctl read nonblock EAGAIN");
        sub = 0;
        check(xioctl(ctl, CTL_SUB_EVENTS, &sub) == 0,
              "SUBSCRIBE_EVENTS disarm");
        errno = 0;
        check(read(ctl, eb, sizeof(eb)) == -1 && errno == EBADF,
              "ctl read unsubscribed EBADF");

        // 'A'-family requests on the ctl fd -> ENOTTY.
        int pv = 0;
        check(xioctl(ctl, PCM_PVERSION, &pv) == -1 && errno == ENOTTY,
              "pcm ioctl on ctl ENOTTY");
        close(ctl);

        // ---- pcm node ------------------------------------------------
        if (pb_dev >= 0 && pb_dev < 10) {
            char path[64];
            snprintf(path, sizeof(path), "/dev/snd/pcmC0D%dp", pb_dev);
            int pcm = open(path, O_RDWR | O_NONBLOCK);
            check(pcm >= 0, "open pcm playback node");
            if (pcm >= 0) {
                check(fstat(pcm, &st) == 0
                      && major(st.st_rdev) == 116
                      && minor(st.st_rdev) == 16 + pb_dev,
                      "pcm node rdev 116:16+d");
                pv = 0;
                check(xioctl(pcm, PCM_PVERSION, &pv) == 0
                      && pv == 0x20012, "pcm PVERSION 2.0.18");
                struct snd_pcm_info pi;
                memset(&pi, 0, sizeof(pi));
                check(xioctl(pcm, PCM_INFO, &pi) == 0
                      && pi.card == 0
                      && (int)pi.device == pb_dev
                      && pi.stream == 0,
                      "pcm INFO playback");
                // Unopened substream: every stream ioctl is EBADFD.
                check(xioctl(pcm, PCM_START, NULL) == -1
                      && errno == EBADFD, "START unopened EBADFD");
                check(xioctl(pcm, PCM_HW_PARAMS, NULL) == -1
                      && errno == EBADFD, "HW_PARAMS unopened EBADFD");
                errno = 0;
                check(write(pcm, "x", 1) == -1 && errno == EINVAL,
                      "pcm write EINVAL");
                errno = 0;
                check(read(pcm, eb, sizeof(eb)) == -1 && errno == EINVAL,
                      "pcm read EINVAL");
                // 'U' requests on the pcm fd -> ENOTTY.
                check(xioctl(pcm, CTL_PVERSION, &v) == -1
                      && errno == ENOTTY, "ctl ioctl on pcm ENOTTY");
                close(pcm);
            }
            snprintf(path, sizeof(path), "/dev/snd/pcmC0D%dc", cap_dev);
            // A capture node exists only if that device has capture;
            // if open fails ENOENT that's a valid shape — check only
            // when it does open.
            int pcmc = open(path, O_RDWR | O_NONBLOCK);
            if (pcmc >= 0) {
                struct snd_pcm_info pi;
                memset(&pi, 0, sizeof(pi));
                check(xioctl(pcmc, PCM_INFO, &pi) == 0
                      && pi.stream == 1, "pcm INFO capture");
                close(pcmc);
            }
        }

        // ---- negatives ------------------------------------------------
        check(open("/dev/snd/controlC1", O_RDWR) == -1 && errno == ENOENT,
              "unminted controlC1 ENOENT");
        check(open("/dev/snd/pcmC0D9p", O_RDWR) == -1 && errno == ENOENT,
              "unminted pcm node ENOENT");
        // A hand-mknod'd node on a dead minor must ENXIO at open —
        // upstream's snd_minor lookup, not a silent accept.
        unlink("/sndc1");
        if (syscall(SYS_mknodat, AT_FDCWD, "/sndc1",
                    S_IFCHR | 0600, makedev(116, 32)) == 0) {
            check(open("/sndc1", O_RDWR) == -1 && errno == ENXIO,
                  "crafted card1 node ENXIO");
            unlink("/sndc1");
        } else {
            check(0, "mknod crafted node");
        }
    } else {
        check(0, "open controlC0");
        fails += 20; // every ctl check above is meaningless without it
    }

    // ---- /proc/asound ----------------------------------------------
    static char buf[8192];
    check(read_all("/proc/asound/version", buf, sizeof(buf)) != NULL
          && strstr(buf, "Advanced Linux Sound Architecture") != NULL,
          "proc version banner");
    check(read_all("/proc/asound/cards", buf, sizeof(buf)) != NULL
          && strstr(buf, "VirtIO SoundCard") != NULL
          && strstr(buf, "virtio-snd") != NULL,
          "proc cards");
    check(read_all("/proc/asound/pcm", buf, sizeof(buf)) != NULL
          && strstr(buf, "playback 1") != NULL,
          "proc pcm streams");
    check(read_all("/proc/asound/devices", buf, sizeof(buf)) != NULL
          && strstr(buf, "control") != NULL
          && strstr(buf, "digital audio") != NULL,
          "proc devices");
    check(read_all("/proc/asound/card0/id", buf, sizeof(buf)) != NULL
          && strcmp(buf, "SoundCard\n") == 0,
          "proc card0/id");
    // Find a live pcmXp dir for the substream info leaf.
    DIR *d = opendir("/proc/asound/card0");
    int saw_info = 0;
    if (d) {
        struct dirent *de;
        while ((de = readdir(d))) {
            if (strncmp(de->d_name, "pcm", 3) != 0) continue;
            char p[320], l[256];
            snprintf(p, sizeof(p), "/proc/asound/card0/%s/sub0/info",
                     de->d_name);
            if (read_all(p, l, sizeof(l)) != NULL
                && strstr(l, "stream: PLAYBACK") != NULL
                && strstr(l, "subdevices_avail: 1") != NULL) {
                saw_info = 1;
            }
        }
        closedir(d);
    }
    check(saw_info, "proc sub0/info PLAYBACK");

    say(fails ? "sndtest: FAILURES\n" : "sndtest: all checks passed\n");
    return fails;
}
