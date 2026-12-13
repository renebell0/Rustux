/* Invariant selftest for virtio-mmio — hand-built model states must
   behave exactly per SPEC.md, independent of digest parity. */
#include <stdio.h>
#include <string.h>
#include <stdint.h>
#include <stdlib.h>
#include "wrappers.c"

static int fails = 0;
#define CHK(c) do{ if(!(c)){ printf("FAIL %d: %s\n", __LINE__, #c); fails++; } }while(0)

int main(void)
{
    uint32_t v;
    int r;

    /* 1. identity: magic / version / device / vendor */
    mmio_init(&m, 2, MMIO_DEV_BLK, MMIO_F_BLK_FLUSH, MMIO_F_VERSION_1,
              1, 128);
    CHK(drv_probe(&m) == 1);
    CHK(mmio_read(&m, MMIO_R_MAGIC) == 0x74726976u);
    CHK(mmio_read(&m, MMIO_R_VERSION) == 2);
    CHK(mmio_read(&m, MMIO_R_DEVID) == 2);
    CHK(mmio_read(&m, MMIO_R_VENDOR) == 0x1af4);
    /* reserved offsets read 0 */
    CHK(mmio_read(&m, 0x054) == 0);
    CHK(mmio_read(&m, 0x0a8) == 0);
    CHK(mmio_read(&m, 0x0fc - 4) == 0);

    /* 2. feature pages: sel 0 -> page 0, sel 1 -> page 1, sel 2 -> 0 */
    mmio_write(&m, MMIO_R_DFEATSEL, 0);
    CHK(mmio_read(&m, MMIO_R_DFEAT) == MMIO_F_BLK_FLUSH);
    mmio_write(&m, MMIO_R_DFEATSEL, 1);
    CHK(mmio_read(&m, MMIO_R_DFEAT) == MMIO_F_VERSION_1);
    mmio_write(&m, MMIO_R_DFEATSEL, 2);
    CHK(mmio_read(&m, MMIO_R_DFEAT) == 0);

    /* 3. handshake ok; FEATURES_OK readback */
    CHK(drv_handshake(&m, MMIO_F_BLK_FLUSH, MMIO_F_VERSION_1) == 1);
    CHK((mmio_read(&m, MMIO_R_STATUS) & MMIO_S_FEATOK) != 0);
    CHK(m.accepted_lo == MMIO_F_BLK_FLUSH);
    CHK(m.accepted_hi == MMIO_F_VERSION_1);

    /* 4. handshake fails without VERSION_1 offered */
    mmio_init(&m, 2, MMIO_DEV_BLK, MMIO_F_BLK_FLUSH, 0, 1, 128);
    CHK(drv_handshake(&m, MMIO_F_BLK_FLUSH, MMIO_F_VERSION_1) == 0);
    CHK((mmio_read(&m, MMIO_R_STATUS) & MMIO_S_FEATOK) == 0);

    /* 5. queue setup: max, valid ready, invalid stays 0 */
    mmio_init(&m, 2, MMIO_DEV_BLK, MMIO_F_BLK_FLUSH, MMIO_F_VERSION_1,
              1, 128);
    CHK(drv_handshake(&m, MMIO_F_BLK_FLUSH, MMIO_F_VERSION_1) == 1);
    mmio_write(&m, MMIO_R_QSEL, 0);
    CHK(mmio_read(&m, MMIO_R_QNUMMAX) == 128);
    CHK(drv_queue_setup(&m, 0, 128, R_DESC, R_DRV, R_DEV) == 1);
    mmio_write(&m, MMIO_R_QSEL, 0);
    CHK(mmio_read(&m, MMIO_R_QREADY) == 1);
    CHK(drv_queue_setup(&m, 0, 129, R_DESC, R_DRV, R_DEV) == 0);
    mmio_write(&m, MMIO_R_QSEL, 0);
    mmio_write(&m, MMIO_R_QREADY, 0);
    mmio_write(&m, MMIO_R_QNUM, 129);
    mmio_write(&m, MMIO_R_QREADY, 1);
    CHK(mmio_read(&m, MMIO_R_QREADY) == 0); /* 129 not a power of two */
    mmio_write(&m, MMIO_R_QSEL, 5);
    CHK(mmio_read(&m, MMIO_R_QNUMMAX) == 0);

    /* 6. config: capacity + generation double-read */
    CHK(drv_cfg_read(&m, 0, &v) == 1 && v == MMIO_BACK_SECTORS);
    CHK(drv_cfg_read(&m, 20, &v) == 1 && v == 512);
    v = mmio_read(&m, MMIO_R_CFGGEN);
    mmio_write(&m, MMIO_R_CFG + 20, 4096);
    CHK(mmio_read(&m, MMIO_R_CFGGEN) == v + 1);
    CHK((mmio_read(&m, MMIO_R_IRQST) & MMIO_IRQ_CFG) != 0);
    mmio_write(&m, MMIO_R_IRQACK, MMIO_IRQ_CFG);
    CHK((mmio_read(&m, MMIO_R_IRQST) & MMIO_IRQ_CFG) == 0);
    mmio_write(&m, MMIO_R_CFG + 0, 7); /* capacity is read-only */
    CHK(drv_cfg_read(&m, 0, &v) == 1 && v == MMIO_BACK_SECTORS);

    /* 7. blk read: sector pattern + used-ring completion + IRQ */
    mmio_init(&m, 2, MMIO_DEV_BLK, MMIO_F_BLK_FLUSH, MMIO_F_VERSION_1,
              1, 128);
    CHK(bringup() == 1);
    memset(&m.ringmem[R_DATA], 0, 512);
    r = drv_blk_submit(&m, MMIO_BLK_T_IN, 7, R_DATA, 512, R_HDR, R_ST);
    CHK(r == 0);
    CHK(memcmp(&m.ringmem[R_DATA], "VMMIO", 5) == 0);
    CHK(m.ringmem[R_DATA + 5] == 7);
    CHK(m.ringmem[R_DATA + 100] == 7);
    CHK((mmio_read(&m, MMIO_R_IRQST) & MMIO_IRQ_USED) != 0);
    CHK(m.used_seen[0] == 1);

    /* 8. blk write + readback */
    for (v = 0; v < 512; v++)
        m.ringmem[R_DATA + v] = (uint8_t)(v & 0xff);
    r = drv_blk_submit(&m, MMIO_BLK_T_OUT, 200, R_DATA, 512, R_HDR, R_ST);
    CHK(r == 0);
    memset(&m.ringmem[R_DATA], 0, 512);
    r = drv_blk_submit(&m, MMIO_BLK_T_IN, 200, R_DATA, 512, R_HDR, R_ST);
    CHK(r == 0);
    CHK(m.ringmem[R_DATA + 100] == 100);
    CHK(m.ringmem[R_DATA + 511] == 255);

    /* 9. flush + out-of-range read errors but the queue survives */
    r = drv_blk_submit(&m, MMIO_BLK_T_FLUSH, 0, 0, 0, R_HDR, R_ST);
    CHK(r == 0);
    r = drv_blk_submit(&m, MMIO_BLK_T_IN, MMIO_BACK_SECTORS + 1,
                        R_DATA, 512, R_HDR, R_ST);
    CHK(r == 1);
    r = drv_blk_submit(&m, MMIO_BLK_T_IN, 3, R_DATA, 512, R_HDR, R_ST);
    CHK(r == 0);
    CHK(m.ringmem[R_DATA + 5] == 3);

    /* 10. reset clears ready/features/irq; re-bringup works */
    mmio_write(&m, MMIO_R_STATUS, 0);
    mmio_write(&m, MMIO_R_QSEL, 0);
    CHK(mmio_read(&m, MMIO_R_QREADY) == 0);
    CHK(mmio_read(&m, MMIO_R_IRQST) == 0);
    CHK(bringup() == 1);
    memset(&m.ringmem[R_DATA], 0, 512);
    r = drv_blk_submit(&m, MMIO_BLK_T_IN, 0, R_DATA, 512, R_HDR, R_ST);
    CHK(r == 0);

    /* 11. probe refusals */
    mmio_init(&m, 1, MMIO_DEV_BLK, MMIO_F_BLK_FLUSH, MMIO_F_VERSION_1,
              1, 128);
    CHK(drv_probe(&m) == 0); /* legacy version refused */
    mmio_init(&m, 2, MMIO_DEV_BLK, MMIO_F_BLK_FLUSH, MMIO_F_VERSION_1,
              1, 128);
    m.magic = 0;
    CHK(drv_probe(&m) == 0);

    /* 12. config churn makes the generation read fail */
    mmio_init(&m, 2, MMIO_DEV_BLK, MMIO_F_BLK_FLUSH, MMIO_F_VERSION_1,
              1, 128);
    m.cfg_churn = 1;
    CHK(drv_cfg_read(&m, 0, &v) == 0);

    /* 13. 64-bit address split round-trips through low/high */
    mmio_init(&m, 2, MMIO_DEV_BLK, MMIO_F_BLK_FLUSH, MMIO_F_VERSION_1,
              1, 128);
    mmio_write(&m, MMIO_R_QSEL, 0);
    mmio_write(&m, MMIO_R_QDESCLO, 0x89abcdefu);
    mmio_write(&m, MMIO_R_QDESCHI, 0x12345678u);
    CHK(m.qdesc[0] == 0x1234567889abcdefULL);

    if (fails == 0)
        printf("selftest: all invariant groups PASS\n");
    else
        printf("selftest: %d FAILURES\n", fails);
    return fails != 0;
}
