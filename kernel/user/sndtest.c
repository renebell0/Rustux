// sndtest — ALSA (major 116) compiled proof: /dev/snd node minting,
// the control ioctls (PVERSION/CARD_INFO/ELEM_LIST/PCM_NEXT_DEVICE/
// PCM_INFO/SUBSCRIBE_EVENTS/POWER*), the pcm-node ioctls (PVERSION/
// INFO plus the full streaming family: HW_REFINE/HW_PARAMS/HW_FREE/
// SW_PARAMS/PREPARE/START/DROP/DRAIN/PAUSE/STATUS/DELAY/WRITEI,
// double-open EBUSY, subdevices_avail while open, live proc leaves,
// and the capture EAGAIN-or-data read), /proc/asound enumeration,
// and the negative paths (ENXIO on absent cards, ENOTTY on foreign
// ioctls). Exit = fails.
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

// A "broad" hw_params request: every interval unset (0..=UINT_MAX),
// like alsa-lib's snd_pcm_hw_params_any(). A zeroed struct is NOT
// broad — (0,0) intervals match nothing and refine to EINVAL.
static void hp_any(struct snd_pcm_hw_params *hp) {
    memset(hp, 0, sizeof(*hp));
    for (int i = 0; i < 12; i++) {
        hp->intervals[i].min = 0;
        hp->intervals[i].max = 0xffffffffu;
    }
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
#define PCM_TSTAMP        0x40044102UL
#define PCM_HW_REFINE     0xc2604110UL
#define PCM_HW_PARAMS     0xc2604111UL
#define PCM_HW_FREE       0x4112UL
#define PCM_SW_PARAMS     0xc0884113UL
#define PCM_STATUS        0x80984120UL
#define PCM_DELAY         0x80084121UL
#define PCM_PREPARE       0x4140UL
#define PCM_START         0x4142UL
#define PCM_DROP          0x4143UL
#define PCM_DRAIN         0x4144UL
#define PCM_PAUSE         0x40044145UL
#define PCM_WRITEI        0x40184150UL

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
        // NOTE: ctl stays open — the PCM_INFO subdevices_avail
        // checks below (while open / after close) need it.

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
                // Unopened substream: stream ioctls that need a
                // configured stream are EBADFD; a NULL hw_params
                // pointer faults first (EFAULT), like upstream's
                // copy_from_user.
                check(xioctl(pcm, PCM_START, NULL) == -1
                      && errno == EBADFD, "START unopened EBADFD");
                check(xioctl(pcm, PCM_HW_PARAMS, NULL) == -1
                      && errno == EFAULT, "HW_PARAMS NULL EFAULT");
                check(xioctl(pcm, PCM_STATUS, NULL) == -1
                      && errno == EBADFD, "STATUS unopened EBADFD");
                errno = 0;
                check(write(pcm, "x", 1) == -1 && errno == EBADFD,
                      "pcm write unconfigured EBADFD");
                errno = 0;
                check(read(pcm, eb, sizeof(eb)) == -1 && errno == EINVAL,
                      "pcm read EINVAL");
                // 'U' requests on the pcm fd -> ENOTTY.
                check(xioctl(pcm, CTL_PVERSION, &v) == -1
                      && errno == ENOTTY, "ctl ioctl on pcm ENOTTY");

                // ---- streaming engine: refine/params, triggers,
                // write path, STATUS, proc leaves -------------------
                // A second open of the same substream is EBUSY.
                int pcm2 = open(path, O_RDWR | O_NONBLOCK);
                check(pcm2 == -1 && errno == EBUSY, "double open EBUSY");
                if (pcm2 >= 0) close(pcm2);

                struct snd_pcm_hw_params hp;
                hp_any(&hp);
                hp.masks[0].bits[0] |= (1u << 3); // RW_INTERLEAVED
                hp.masks[1].bits[0] |= (1u << 2); // S16_LE
                hp.masks[2].bits[0] |= (1u << 0); // STD
                check(xioctl(pcm, PCM_HW_REFINE, &hp) == 0,
                      "HW_REFINE broad");
                unsigned ch = hp.intervals[2].min;    // CHANNELS
                unsigned rate = hp.intervals[3].min;  // RATE
                unsigned psize = hp.intervals[5].min; // PERIOD_SIZE
                unsigned bsize = hp.intervals[9].min; // BUFFER_SIZE
                check(ch >= 1 && ch <= 2 && rate >= 8000
                      && psize >= 16 && bsize >= psize,
                      "HW_REFINE sane values");
                // Invalid refinements stay EINVAL and change nothing.
                struct snd_pcm_hw_params bad;
                hp_any(&bad);
                bad.masks[0].bits[0] |= (1u << 3);
                bad.masks[1].bits[0] |= (1u << 3); // S16_BE, no LE peer
                bad.masks[2].bits[0] |= (1u << 0);
                check(xioctl(pcm, PCM_HW_PARAMS, &bad) == -1
                      && errno == EINVAL, "HW_PARAMS S16_BE EINVAL");
                hp_any(&bad);
                bad.masks[0].bits[0] |= (1u << 3);
                bad.masks[1].bits[0] |= (1u << 2);
                bad.masks[2].bits[0] |= (1u << 0);
                bad.intervals[3].min = bad.intervals[3].max = 12345;
                check(xioctl(pcm, PCM_HW_PARAMS, &bad) == -1
                      && errno == EINVAL, "HW_PARAMS rate EINVAL");
                hp_any(&bad);
                bad.masks[0].bits[0] |= (1u << 3);
                bad.masks[1].bits[0] |= (1u << 2);
                bad.masks[2].bits[0] |= (1u << 0);
                bad.intervals[2].min = bad.intervals[2].max = 99;
                check(xioctl(pcm, PCM_HW_PARAMS, &bad) == -1
                      && errno == EINVAL, "HW_PARAMS ch 99 EINVAL");

                check(xioctl(pcm, PCM_HW_PARAMS, &hp) == 0,
                      "HW_PARAMS refined");
                // Repeat HW_PARAMS without HW_FREE (legal in ALSA —
                // the core frees first): must succeed and must not
                // leak the old ring (audit run-588).
                check(xioctl(pcm, PCM_HW_PARAMS, &hp) == 0,
                      "HW_PARAMS repeat no leak");
                // While open, the ctl PCM_INFO reports 0 available.
                memset(&pi, 0, sizeof(pi));
                pi.device = (unsigned)pb_dev;
                pi.stream = 0;
                check(xioctl(ctl, CTL_PCM_INFO, &pi) == 0
                      && pi.subdevices_avail == 0,
                      "PCM_INFO avail 0 while open");

                struct snd_pcm_sw_params sp;
                memset(&sp, 0, sizeof(sp));
                sp.period_step = 1;
                sp.xfer_align = 1;
                check(xioctl(pcm, PCM_SW_PARAMS, &sp) == 0,
                      "SW_PARAMS defaults");
                check(xioctl(pcm, PCM_PREPARE, NULL) == 0, "PREPARE");
                struct snd_pcm_status pst;
                memset(&pst, 0, sizeof(pst));
                check(xioctl(pcm, PCM_STATUS, &pst) == 0
                      && pst.state == 2, "STATUS PREPARED");
                int dly = -1;
                check(xioctl(pcm, PCM_DELAY, &dly) == 0 && dly == 0,
                      "DELAY 0 prepared");

                // One period through write(2): auto-starts (the
                // threshold is one period). The delay is 0 when TX
                // completes, one period when the backend stalls —
                // either is a live RUNNING stream.
                unsigned fbytes = ch * 2;
                unsigned pbytes = psize * fbytes;
                static char tone[65536];
                memset(tone, 0, sizeof(tone));
                ssize_t w = write(pcm, tone, pbytes);
                check(w == (ssize_t)pbytes, "write one period");
                memset(&pst, 0, sizeof(pst));
                check(xioctl(pcm, PCM_STATUS, &pst) == 0
                      && pst.state == 3
                      && pst.delay <= (snd_pcm_sframes_t)psize
                      && pst.avail >= (snd_pcm_uframes_t)(bsize - psize),
                      "STATUS RUNNING after write");
                check(xioctl(pcm, PCM_DELAY, &dly) == 0
                      && dly <= (int)psize, "DELAY after write");

                // WRITEI moves another period the same way.
                struct snd_xferi xi;
                memset(&xi, 0, sizeof(xi));
                xi.buf = (void *)tone;
                xi.frames = psize;
                check(xioctl(pcm, PCM_WRITEI, &xi) == 0
                      && xi.result == (snd_pcm_sframes_t)psize,
                      "WRITEI one period");

                // PAUSE push/release round-trips through STOP/START.
                int pz = 1;
                check(xioctl(pcm, PCM_PAUSE, &pz) == 0, "PAUSE push");
                memset(&pst, 0, sizeof(pst));
                check(xioctl(pcm, PCM_STATUS, &pst) == 0
                      && pst.state == 6, "STATUS PAUSED");
                pz = 0;
                check(xioctl(pcm, PCM_PAUSE, &pz) == 0, "PAUSE release");
                memset(&pst, 0, sizeof(pst));
                check(xioctl(pcm, PCM_STATUS, &pst) == 0
                      && pst.state == 3, "STATUS RUNNING resumed");

                // Proc leaves render live engine text while running.
                {
                    static char pbuf[1024];
                    char pp[320];
                    snprintf(pp, sizeof(pp),
                             "/proc/asound/card0/pcm%dp/sub0/status", pb_dev);
                    check(read_all(pp, pbuf, sizeof(pbuf)) != NULL
                          && strstr(pbuf, "state: RUNNING") != NULL,
                          "proc status RUNNING");
                    snprintf(pp, sizeof(pp),
                             "/proc/asound/card0/pcm%dp/sub0/hw_params", pb_dev);
                    check(read_all(pp, pbuf, sizeof(pbuf)) != NULL
                          && strstr(pbuf, "format: S16_LE") != NULL,
                          "proc hw_params S16_LE");
                }

                // DROP lands back in SETUP; START re-arms.
                check(xioctl(pcm, PCM_DROP, NULL) == 0, "DROP");
                memset(&pst, 0, sizeof(pst));
                check(xioctl(pcm, PCM_STATUS, &pst) == 0
                      && pst.state == 1, "STATUS SETUP after DROP");
                check(xioctl(pcm, PCM_PREPARE, NULL) == 0, "PREPARE 2");
                check(xioctl(pcm, PCM_START, NULL) == 0, "START");
                memset(&pst, 0, sizeof(pst));
                check(xioctl(pcm, PCM_STATUS, &pst) == 0
                      && pst.state == 3, "STATUS RUNNING started");
                // DRAIN completes at once: PREPARE reset the
                // pointers, so there is nothing left to play.
                check(xioctl(pcm, PCM_DRAIN, NULL) == 0, "DRAIN");
                memset(&pst, 0, sizeof(pst));
                check(xioctl(pcm, PCM_STATUS, &pst) == 0
                      && pst.state == 1, "STATUS SETUP after DRAIN");
                check(xioctl(pcm, PCM_HW_FREE, NULL) == 0, "HW_FREE");
                check(xioctl(pcm, PCM_STATUS, NULL) == -1
                      && errno == EBADFD, "STATUS freed EBADFD");
                check(xioctl(pcm, PCM_START, NULL) == -1
                      && errno == EBADFD, "START freed EBADFD");

                close(pcm);
                // The substream is available again after close.
                memset(&pi, 0, sizeof(pi));
                pi.device = (unsigned)pb_dev;
                pi.stream = 0;
                check(xioctl(ctl, CTL_PCM_INFO, &pi) == 0
                      && pi.subdevices_avail == 1,
                      "PCM_INFO avail 1 after close");
                close(ctl);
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
                // Capture engine: params + prepare + start, then a
                // nonblocking read takes EAGAIN (audiodev none never
                // fills RX) or real frames — both are live.
                struct snd_pcm_hw_params hpc;
                hp_any(&hpc);
                hpc.masks[0].bits[0] |= (1u << 3);
                hpc.masks[1].bits[0] |= (1u << 2);
                hpc.masks[2].bits[0] |= (1u << 0);
                if (xioctl(pcmc, PCM_HW_PARAMS, &hpc) == 0) {
                    check(1, "capture HW_PARAMS");
                    struct snd_pcm_sw_params spc;
                    memset(&spc, 0, sizeof(spc));
                    spc.period_step = 1;
                    spc.xfer_align = 1;
                    check(xioctl(pcmc, PCM_SW_PARAMS, &spc) == 0,
                          "capture SW_PARAMS");
                    check(xioctl(pcmc, PCM_PREPARE, NULL) == 0,
                          "capture PREPARE");
                    check(xioctl(pcmc, PCM_START, NULL) == 0,
                          "capture START");
                    errno = 0;
                    static char cap[65536];
                    ssize_t r = read(pcmc, cap, sizeof(cap));
                    check((r == -1 && errno == EAGAIN) || r > 0,
                          "capture read EAGAIN-or-data");
                    errno = 0;
                    check(write(pcmc, "x", 1) == -1 && errno == EINVAL,
                          "capture write EINVAL");
                } else {
                    check(0, "capture HW_PARAMS");
                }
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
