/* selftest for the C reference in wrappers.c: fixed refine + runtime expectations, run
 * before the differential record so a broken reference fails
 * here, not as a mysterious diff mismatch. Exit = failures.
 */
#include <stdio.h>
#include <string.h>
#include <stdint.h>

#include "wrappers.c"

static int fails;

static void check(int ok, const char *what) {
    printf("snd-ref: %-32s %s\n", what, ok ? "ok" : "FAIL");
    if (!ok) fails++;
}

static void req_broad(uint8_t b[608]) {
    memset(b, 0, 608);
    for (int i = 0; i < 12; i++) {
        uint32_t mx = 0xffffffffu;
        memcpy(b + 260 + i * 12 + 4, &mx, 4);
    }
    uint32_t v = 1u << 3;
    memcpy(b + 4, &v, 4); /* access RW_INTERLEAVED */
    v = 1u << 2;
    memcpy(b + 36, &v, 4); /* format S16_LE */
    v = 1u;
    memcpy(b + 68, &v, 4); /* subformat STD */
}

int main(void) {
    snd_caps all = { ~0ULL, ~0ULL, 1, 2 };
    uint8_t b[608];
    snd_hwreq req;
    snd_chosen c;

    req_broad(b);
    snd_hwreq_parse(&req, b);
    check(snd_refine(&all, &req, &c) == 0, "broad refine ok");
    check(c.format == 2 && c.channels == 1 && c.rate == 48000,
          "broad picks S16/1ch/48k");
    check(c.period_size == 1024 && c.periods == 4
          && c.buffer_size == 4096, "broad 1024x4");
    check(c.frame_bytes == 2 && c.period_bytes == 2048
          && c.buffer_bytes == 8192, "broad byte sizes");
    check(c.virtio_format == 5 && c.virtio_rate == 7,
          "broad virtio S16/48k");

    /* S16_BE only -> EINVAL. */
    req_broad(b);
    uint32_t v = 0;
    memcpy(b + 36, &v, 4);
    v = 1u << 3;
    memcpy(b + 36, &v, 4);
    snd_hwreq_parse(&req, b);
    check(snd_refine(&all, &req, &c) == -SND_EINVAL, "S16_BE EINVAL");

    /* Rate 12345 -> EINVAL. */
    req_broad(b);
    v = 12345;
    memcpy(b + 260 + 3 * 12, &v, 4);
    memcpy(b + 260 + 3 * 12 + 4, &v, 4);
    snd_hwreq_parse(&req, b);
    check(snd_refine(&all, &req, &c) == -SND_EINVAL, "rate 12345 EINVAL");

    /* Runtime: prepare/start/write auto-start/drain. */
    snd_runtime rt;
    snd_rt_init(&rt, SND_PLAYBACK);
    req_broad(b);
    snd_hwreq_parse(&req, b);
    check(snd_rt_hw_params(&rt, &all, &req) == 0, "rt hw_params");
    check(snd_rt_start(&rt, 0, 0) == -SND_EBADFD, "start before prepare");
    check(snd_rt_prepare(&rt) == 0, "rt prepare");
    check(snd_rt_write_frames(&rt, 512, 1700000000ULL, 0) == 512,
          "write 512 no autostart");
    check(rt.state == SND_ST_PREPARED, "still PREPARED under threshold");
    check(snd_rt_write_frames(&rt, 512, 1700000000ULL, 0) == 512,
          "write 512 reaches threshold");
    check(rt.state == SND_ST_RUNNING, "auto-started RUNNING");
    snd_rt_hw_advance(&rt, 1024);
    check(snd_rt_delay(&rt) == 0, "delay 0 after consume");
    check(snd_rt_avail(&rt) == 4096, "avail full buffer");
    check(snd_rt_drain(&rt) == 0 && rt.state == SND_ST_DRAINING,
          "drain -> DRAINING");
    check(snd_rt_drain_done(&rt), "drain done at appl==hw");
    snd_rt_hw_advance(&rt, 0);
    check(rt.state == SND_ST_SETUP, "drain completes to SETUP");

    /* XRUN on playback over-consumption, recovery via xrun ioctl. */
    check(snd_rt_prepare(&rt) == 0, "prepare 2");
    check(snd_rt_start(&rt, 1700000000ULL, 0) == 0, "start 2");
    snd_rt_hw_advance(&rt, 1);
    check(rt.state == SND_ST_XRUN, "over-consume -> XRUN");
    check(snd_rt_write_frames(&rt, 1, 1700000000ULL, 0) == -SND_EPIPE,
          "write in XRUN EPIPE");
    check(snd_rt_xrun(&rt) == 0 && rt.state == SND_ST_SETUP,
          "xrun ioctl recovers");

    printf(fails ? "snd-ref: FAILURES\n" : "snd-ref: all checks passed\n");
    return fails;
}
