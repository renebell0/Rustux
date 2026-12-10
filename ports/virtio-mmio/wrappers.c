/*
 * virtio-mmio differential harness.
 * Verbatim core: core/mmio_model.inc (virtio spec 1.x section 4.2
 * device-side model + driver helpers, written from SPEC.md).
 *
 * wrap_mmio(sel, spare): sel picks one of 16 scenarios (sel mod 16),
 * spare seeds the in-scenario PRNG. The digest mixes observable
 * device state only — register readbacks, config words, ring memory,
 * backing sectors, return codes — never host pointers.
 */
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <stdlib.h>

#include "core/mmio_model.inc"

static uint64_t rng;
static uint64_t acc;

static uint64_t xr(void)
{
    uint64_t x = rng;
    x ^= x << 13;
    x ^= x >> 7;
    x ^= x << 17;
    rng = x;
    return x;
}

static void mix(uint64_t v)
{
    acc ^= v + 0x9e3779b97f4a7c15ULL + (acc << 6) + (acc >> 2);
    acc = (acc << 7) | (acc >> 57);
    acc ^= v * 0xbf58476d1ce4e5b9ULL;
}

static void mix_words(const uint8_t *p, size_t nbytes)
{
    size_t i;
    for (i = 0; i + 4 <= nbytes; i += 4)
        mix(mmio_rd32_le(p + i));
}

/* Ring layout inside ringmem (offsets, not pointers). */
#define R_DESC  0x1000u
#define R_DRV   0x1800u
#define R_DEV   0x2000u
#define R_HDR   0x4000u
#define R_DATA  0x4100u
#define R_ST    0x4200u

static mmio_model m;

/* Standard blk bring-up: probe + handshake (VERSION_1 + FLUSH) +
   queue 0 at qnum 128. Returns 1 when the device is driving. */
static int bringup(void)
{
    if (!drv_probe(&m))
        return 0;
    if (!drv_handshake(&m, MMIO_F_BLK_FLUSH, MMIO_F_VERSION_1))
        return 0;
    if (!drv_queue_setup(&m, 0, 128, R_DESC, R_DRV, R_DEV))
        return 0;
    mmio_write(&m, MMIO_R_STATUS,
               MMIO_S_ACK | MMIO_S_DRV | MMIO_S_FEATOK | MMIO_S_DRVOK);
    return 1;
}

static void digest_state(void)
{
    uint32_t i;
    mix(mmio_read(&m, MMIO_R_MAGIC));
    mix(mmio_read(&m, MMIO_R_VERSION));
    mix(mmio_read(&m, MMIO_R_DEVID));
    mix(mmio_read(&m, MMIO_R_VENDOR));
    mmio_write(&m, MMIO_R_DFEATSEL, 0);
    mix(mmio_read(&m, MMIO_R_DFEAT));
    mmio_write(&m, MMIO_R_DFEATSEL, 1);
    mix(mmio_read(&m, MMIO_R_DFEAT));
    mmio_write(&m, MMIO_R_DFEATSEL, 2);
    mix(mmio_read(&m, MMIO_R_DFEAT));
    mmio_write(&m, MMIO_R_QSEL, 0);
    mix(mmio_read(&m, MMIO_R_QNUMMAX));
    mix(mmio_read(&m, MMIO_R_QREADY));
    mix(mmio_read(&m, MMIO_R_IRQST));
    mix(mmio_read(&m, MMIO_R_STATUS));
    mix(mmio_read(&m, MMIO_R_CFGGEN));
    for (i = 0; i < 8; i++)
        mix(mmio_read(&m, MMIO_R_CFG + 4 * i));
    mix(m.accepted_lo);
    mix(m.accepted_hi);
    mix(m.qnum[0]);
    mix(m.qdesc[0]);
    mix(m.qdrv[0]);
    mix(m.qdev[0]);
    mix(m.qnum[1]);
    mix(m.qdesc[1]);
    mix(m.qdrv[1]);
    mix(m.qdev[1]);
    mix(m.avail_seen[0]);
    mix(m.used_seen[0]);
    mix_words(&m.ringmem[R_DESC], 0x2000 - R_DESC);
    mix_words(&m.back[0], 8 * MMIO_SECTOR);
}

uint64_t wrap_mmio(int64_t sel, int64_t spare)
{
    uint32_t sc = (uint32_t)((uint64_t)sel % 16);
    uint32_t i, n;
    rng = (uint64_t)spare ^ 0x9e3779b97f4a7c15ULL;
    if (rng == 0)
        rng = 0x123456789abcdefULL;
    acc = 0x243f6a8885a308d3ULL;
    mix((uint64_t)sel);
    mix((uint64_t)spare);

    switch (sc) {
    case 0: /* probe: identity registers only */
        mmio_init(&m, 2, MMIO_DEV_BLK, MMIO_F_BLK_FLUSH | MMIO_F_BLK_DISCARD,
                  MMIO_F_VERSION_1, 1, 128);
        mix(drv_probe(&m));
        break;
    case 1: /* feature negotiation: accept VERSION_1 + FLUSH */
        mmio_init(&m, 2, MMIO_DEV_BLK, MMIO_F_BLK_FLUSH | MMIO_F_BLK_DISCARD,
                  MMIO_F_VERSION_1, 1, 128);
        mix(drv_handshake(&m, MMIO_F_BLK_FLUSH, MMIO_F_VERSION_1));
        mix(m.accepted_lo);
        mix(m.accepted_hi);
        break;
    case 2: /* feature refusal: no VERSION_1 offered; unmasked write */
        mmio_init(&m, 2, MMIO_DEV_BLK, MMIO_F_BLK_FLUSH,
                  0, 1, 128);
        mix(drv_handshake(&m, MMIO_F_BLK_FLUSH, MMIO_F_VERSION_1));
        mix(mmio_read(&m, MMIO_R_STATUS) & MMIO_S_FEATOK);
        /* unmasked: the driver writes a feature the device never
           offered — the device must drop FEATURES_OK. */
        mmio_init(&m, 2, MMIO_DEV_BLK, MMIO_F_BLK_FLUSH,
                  MMIO_F_VERSION_1, 1, 128);
        mmio_write(&m, MMIO_R_STATUS, 0);
        mmio_write(&m, MMIO_R_STATUS, MMIO_S_ACK | MMIO_S_DRV);
        mmio_write(&m, MMIO_R_GFEATSEL, 0);
        mmio_write(&m, MMIO_R_GFEAT, MMIO_F_BLK_DISCARD); /* not offered */
        mmio_write(&m, MMIO_R_GFEATSEL, 1);
        mmio_write(&m, MMIO_R_GFEAT, MMIO_F_VERSION_1);
        mmio_write(&m, MMIO_R_STATUS,
                   MMIO_S_ACK | MMIO_S_DRV | MMIO_S_FEATOK);
        mix(mmio_read(&m, MMIO_R_STATUS) & MMIO_S_FEATOK);
        break;
    case 3: /* queue setup, valid */
        mmio_init(&m, 2, MMIO_DEV_BLK, MMIO_F_BLK_FLUSH,
                  MMIO_F_VERSION_1, 1, 128);
        mix(drv_handshake(&m, MMIO_F_BLK_FLUSH, MMIO_F_VERSION_1));
        mix(drv_queue_setup(&m, 0, 128, R_DESC, R_DRV, R_DEV));
        break;
    case 4: /* queue setup, invalid sizes / selectors */
        mmio_init(&m, 2, MMIO_DEV_BLK, MMIO_F_BLK_FLUSH,
                  MMIO_F_VERSION_1, 1, 128);
        mix(drv_handshake(&m, MMIO_F_BLK_FLUSH, MMIO_F_VERSION_1));
        mix(drv_queue_setup(&m, 0, 129, R_DESC, R_DRV, R_DEV)); /* not pow2 */
        mix(drv_queue_setup(&m, 0, 512, R_DESC, R_DRV, R_DEV)); /* > max */
        mmio_write(&m, MMIO_R_QSEL, 7);
        mix(mmio_read(&m, MMIO_R_QNUMMAX)); /* nonexistent queue -> 0 */
        mix(drv_queue_setup(&m, 7, 128, R_DESC, R_DRV, R_DEV));
        break;
    case 5: /* status FSM: reset clears everything, FAILED sticks */
        mmio_init(&m, 2, MMIO_DEV_BLK, MMIO_F_BLK_FLUSH,
                  MMIO_F_VERSION_1, 1, 128);
        mix(bringup());
        mmio_write(&m, MMIO_R_STATUS, MMIO_S_FAILED);
        mix(mmio_read(&m, MMIO_R_STATUS));
        mmio_write(&m, MMIO_R_STATUS, 0);
        mix(mmio_read(&m, MMIO_R_STATUS));
        mmio_write(&m, MMIO_R_QSEL, 0);
        mix(mmio_read(&m, MMIO_R_QREADY));
        mix(mmio_read(&m, MMIO_R_IRQST));
        break;
    case 6: /* blk read of the pattern sectors */
        mmio_init(&m, 2, MMIO_DEV_BLK, MMIO_F_BLK_FLUSH,
                  MMIO_F_VERSION_1, 1, 128);
        mix(bringup());
        n = 1 + (uint32_t)(xr() % 8);
        for (i = 0; i < n; i++) {
            uint32_t sec = (uint32_t)(xr() % MMIO_BACK_SECTORS);
            memset(&m.ringmem[R_DATA], 0, 512);
            mix(drv_blk_submit(&m, MMIO_BLK_T_IN, sec, R_DATA, 512,
                               R_HDR, R_ST));
            mix_words(&m.ringmem[R_DATA], 512);
        }
        break;
    case 7: /* blk write + readback */
        mmio_init(&m, 2, MMIO_DEV_BLK, MMIO_F_BLK_FLUSH,
                  MMIO_F_VERSION_1, 1, 128);
        mix(bringup());
        {
            uint32_t sec = 10 + (uint32_t)(xr() % 100);
            for (i = 0; i < 512; i++)
                m.ringmem[R_DATA + i] = (uint8_t)(xr() & 0xff);
            mix(drv_blk_submit(&m, MMIO_BLK_T_OUT, sec, R_DATA, 512,
                               R_HDR, R_ST));
            memset(&m.ringmem[R_DATA], 0, 512);
            mix(drv_blk_submit(&m, MMIO_BLK_T_IN, sec, R_DATA, 512,
                               R_HDR, R_ST));
            mix_words(&m.ringmem[R_DATA], 512);
        }
        break;
    case 8: /* blk flush + out-of-range read (IOERR, queue survives) */
        mmio_init(&m, 2, MMIO_DEV_BLK, MMIO_F_BLK_FLUSH,
                  MMIO_F_VERSION_1, 1, 128);
        mix(bringup());
        mix(drv_blk_submit(&m, MMIO_BLK_T_FLUSH, 0, 0, 0, R_HDR, R_ST));
        mix(drv_blk_submit(&m, MMIO_BLK_T_IN, MMIO_BACK_SECTORS + 5,
                           R_DATA, 512, R_HDR, R_ST));
        /* queue still alive after the error: a good read completes */
        mix(drv_blk_submit(&m, MMIO_BLK_T_IN, 3, R_DATA, 512, R_HDR, R_ST));
        mix_words(&m.ringmem[R_DATA], 512);
        break;
    case 9: /* interrupt status + ack */
        mmio_init(&m, 2, MMIO_DEV_BLK, MMIO_F_BLK_FLUSH,
                  MMIO_F_VERSION_1, 1, 128);
        mix(bringup());
        mix(mmio_read(&m, MMIO_R_IRQST));
        mix(drv_blk_submit(&m, MMIO_BLK_T_IN, 0, R_DATA, 512, R_HDR, R_ST));
        mix(mmio_read(&m, MMIO_R_IRQST));
        mmio_write(&m, MMIO_R_IRQACK, MMIO_IRQ_USED);
        mix(mmio_read(&m, MMIO_R_IRQST));
        mmio_write(&m, MMIO_R_IRQACK, 0);
        mix(mmio_read(&m, MMIO_R_IRQST));
        break;
    case 10: /* config space: capacity + gen double-read + write bumps gen */
        mmio_init(&m, 2, MMIO_DEV_BLK, MMIO_F_BLK_FLUSH,
                  MMIO_F_VERSION_1, 1, 128);
        {
            uint32_t cap_lo = 0, cap_hi = 0, gen = 0;
            mix(drv_cfg_read(&m, 0, &cap_lo));
            mix(cap_lo);
            mix(drv_cfg_read(&m, 4, &cap_hi));
            mix(cap_hi);
            mix(drv_cfg_read(&m, 20, &gen)); /* blk_size */
            mix(gen);
            gen = mmio_read(&m, MMIO_R_CFGGEN);
            mmio_write(&m, MMIO_R_CFG + 20, 4096); /* blk_size write */
            mix(mmio_read(&m, MMIO_R_CFGGEN) != gen);
            mix(mmio_read(&m, MMIO_R_IRQST) & MMIO_IRQ_CFG);
            /* capacity is read-only: the write must not land */
            mmio_write(&m, MMIO_R_CFG + 0, 7);
            mix(drv_cfg_read(&m, 0, &cap_lo));
            mix(cap_lo);
        }
        break;
    case 11: /* probe refusals: bad magic, legacy version, version 3 */
        mmio_init(&m, 2, MMIO_DEV_BLK, MMIO_F_BLK_FLUSH,
                  MMIO_F_VERSION_1, 1, 128);
        m.magic = 0xdeadbeef;
        mix(drv_probe(&m));
        mmio_init(&m, 1, MMIO_DEV_BLK, MMIO_F_BLK_FLUSH,
                  MMIO_F_VERSION_1, 1, 128);
        mix(drv_probe(&m));
        mmio_init(&m, 3, MMIO_DEV_BLK, MMIO_F_BLK_FLUSH,
                  MMIO_F_VERSION_1, 1, 128);
        mix(drv_probe(&m));
        mmio_init(&m, 2, 0, MMIO_F_BLK_FLUSH,
                  MMIO_F_VERSION_1, 1, 128);
        mix(drv_probe(&m));
        break;
    case 12: /* register torture: random 32-bit accesses, reserved included */
        mmio_init(&m, 2, MMIO_DEV_BLK, MMIO_F_BLK_FLUSH | MMIO_F_BLK_DISCARD,
                  MMIO_F_VERSION_1, 1, 128);
        n = 8 + (uint32_t)(xr() % 24);
        for (i = 0; i < n; i++) {
            uint32_t off = (uint32_t)(xr() % 0x240);
            off &= ~3u;
            if ((xr() & 1) == 0)
                mix(mmio_read(&m, off));
            else
                mmio_write(&m, off, (uint32_t)xr());
        }
        break;
    case 13: /* multi-queue: two queues, both ready, independent rings */
        mmio_init(&m, 2, MMIO_DEV_BLK, MMIO_F_BLK_FLUSH,
                  MMIO_F_VERSION_1, 2, 128);
        mix(drv_handshake(&m, MMIO_F_BLK_FLUSH, MMIO_F_VERSION_1));
        mix(drv_queue_setup(&m, 0, 128, R_DESC, R_DRV, R_DEV));
        mix(drv_queue_setup(&m, 1, 64, R_DESC + 0x8000, R_DRV + 0x8000,
                            R_DEV + 0x8000));
        mmio_write(&m, MMIO_R_QSEL, 1);
        mix(mmio_read(&m, MMIO_R_QNUMMAX));
        mix(mmio_read(&m, MMIO_R_QREADY));
        break;
    case 14: /* config churn: generation never settles -> cfg read fails */
        mmio_init(&m, 2, MMIO_DEV_BLK, MMIO_F_BLK_FLUSH,
                  MMIO_F_VERSION_1, 1, 128);
        m.cfg_churn = 1;
        {
            uint32_t v = 0;
            mix(drv_cfg_read(&m, 0, &v));
            mix(v);
        }
        break;
    case 15: /* 64-bit ring addresses: high halves round-trip */
        mmio_init(&m, 2, MMIO_DEV_BLK, MMIO_F_BLK_FLUSH,
                  MMIO_F_VERSION_1, 1, 128);
        mix(drv_handshake(&m, MMIO_F_BLK_FLUSH, MMIO_F_VERSION_1));
        mmio_write(&m, MMIO_R_QSEL, 0);
        mmio_write(&m, MMIO_R_QNUM, 128);
        mmio_write(&m, MMIO_R_QDESCLO, 0x1000);
        mmio_write(&m, MMIO_R_QDESCHI, 0x1);
        mix((uint32_t)(m.qdesc[0] & 0xffffffffu));
        mix((uint32_t)(m.qdesc[0] >> 32));
        /* ready accepts any nonzero address pair; the step()
           bounds check is what refuses out-of-ringmem addresses
           at notify time. */
        mmio_write(&m, MMIO_R_QDRVLO, 0x1800);
        mmio_write(&m, MMIO_R_QDRVHI, 0x1);
        mmio_write(&m, MMIO_R_QDEVLO, 0x2000);
        mmio_write(&m, MMIO_R_QDEVHI, 0x1);
        mmio_write(&m, MMIO_R_QREADY, 1);
        mix(mmio_read(&m, MMIO_R_QREADY));
        break;
    }
    digest_state();
    return acc;
}
