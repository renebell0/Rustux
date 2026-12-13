/*
 * mmio_model — virtio-mmio device-side reference model, written from
 * virtio spec 1.x section 4.2 (see ../SPEC.md). No Linux source was
 * used. The model is the "device": a register file plus a split
 * virtqueue block backend over a flat ring memory, processing queues
 * synchronously on QueueNotify writes.
 *
 * All addresses inside the model are ring-memory offsets (u64), never
 * host pointers, so digests are pointer-free and reproducible.
 */
#ifndef MMIO_MODEL_INC
#define MMIO_MODEL_INC

#include <stdint.h>
#include <string.h>

/* ---- spec constants (SPEC.md register table) ---- */
#define MMIO_MAGIC      0x74726976u
#define MMIO_VERSION    2u
#define MMIO_VENDOR     0x1af4u
#define MMIO_DEV_BLK    2u

#define MMIO_R_MAGIC    0x000u
#define MMIO_R_VERSION  0x004u
#define MMIO_R_DEVID    0x008u
#define MMIO_R_VENDOR   0x00cu
#define MMIO_R_DFEAT    0x010u
#define MMIO_R_DFEATSEL 0x014u
#define MMIO_R_GFEAT    0x020u
#define MMIO_R_GFEATSEL 0x024u
#define MMIO_R_QSEL     0x030u
#define MMIO_R_QNUMMAX  0x034u
#define MMIO_R_QNUM     0x038u
#define MMIO_R_QREADY   0x044u
#define MMIO_R_QNOTIFY  0x050u
#define MMIO_R_IRQST    0x060u
#define MMIO_R_IRQACK   0x064u
#define MMIO_R_STATUS   0x070u
#define MMIO_R_QDESCLO  0x080u
#define MMIO_R_QDESCHI  0x084u
#define MMIO_R_QDRVLO   0x090u
#define MMIO_R_QDRVHI   0x094u
#define MMIO_R_QDEVLO   0x0a0u
#define MMIO_R_QDEVHI   0x0a4u
#define MMIO_R_CFGGEN   0x0fcu
#define MMIO_R_CFG      0x100u

#define MMIO_S_ACK      1u
#define MMIO_S_DRV      2u
#define MMIO_S_DRVOK    4u
#define MMIO_S_FEATOK   8u
#define MMIO_S_FAILED   0x80u

#define MMIO_IRQ_USED   1u
#define MMIO_IRQ_CFG    2u

#define MMIO_F_BLK_SIZE_MAX 1u
#define MMIO_F_BLK_FLUSH    (1u << 9)
#define MMIO_F_BLK_DISCARD  (1u << 13)
#define MMIO_F_VERSION_1    1u /* page 1 bit 0 = feature 32 */

#define MMIO_BLK_T_IN    0u
#define MMIO_BLK_T_OUT   1u
#define MMIO_BLK_T_FLUSH 4u
#define MMIO_BLK_S_OK    0u
#define MMIO_BLK_S_IOERR 1u

#define MMIO_MAX_Q        4
#define MMIO_RINGMEM      65536u
#define MMIO_BACK_SECTORS 256u
#define MMIO_SECTOR       512u
#define MMIO_CFG_BYTES    256u

typedef struct {
    uint32_t version;      /* init param: 2 modern, 1 legacy, other */
    uint32_t device_id;
    uint32_t vendor_id;
    uint32_t offered_lo;   /* device features page 0 */
    uint32_t offered_hi;   /* device features page 1 */
    uint32_t nqueues;
    uint32_t qmax;         /* max queue size (power of two) */
    uint32_t magic;        /* init param: MMIO_MAGIC, or corrupt */
    uint32_t cfg_churn;    /* test hook: gen bumps on every gen read */
    /* live state */
    uint32_t dfeat_sel, gfeat_sel, qsel;
    uint32_t accepted_lo, accepted_hi;
    uint32_t qnum[MMIO_MAX_Q];
    uint32_t qready[MMIO_MAX_Q];
    uint64_t qdesc[MMIO_MAX_Q], qdrv[MMIO_MAX_Q], qdev[MMIO_MAX_Q];
    uint32_t status;
    uint32_t irq_status;
    uint32_t cfg_gen;
    uint32_t cfg[MMIO_CFG_BYTES / 4];
    uint16_t avail_seen[MMIO_MAX_Q];
    uint16_t used_seen[MMIO_MAX_Q];
    uint8_t  back[MMIO_BACK_SECTORS * MMIO_SECTOR];
    uint8_t  ringmem[MMIO_RINGMEM];
} mmio_model;

static void mmio_init(mmio_model *m, uint32_t version, uint32_t device_id,
                      uint32_t offered_lo, uint32_t offered_hi,
                      uint32_t nqueues, uint32_t qmax)
{
    uint32_t i;
    memset(m, 0, sizeof(*m));
    m->version = version;
    m->device_id = device_id;
    m->vendor_id = MMIO_VENDOR;
    m->offered_lo = offered_lo;
    m->offered_hi = offered_hi;
    m->nqueues = nqueues < MMIO_MAX_Q ? nqueues : MMIO_MAX_Q;
    m->qmax = qmax;
    m->magic = MMIO_MAGIC;
    m->cfg_gen = 1;
    /* blk config: capacity (sectors) at +0 */
    m->cfg[0] = MMIO_BACK_SECTORS;
    m->cfg[1] = 0;
    /* size_max @+8, seg_max @+12, geometry @+16, blk_size @+20 */
    m->cfg[2] = 128;   /* size_max: 128 sectors */
    m->cfg[3] = 1;     /* seg_max */
    m->cfg[5] = 512;   /* blk_size */
    /* backing pattern: sector s starts with "VMMIO" + u64 s, then
       fill byte s&0xff — the driver test can verify any sector. */
    for (i = 0; i < MMIO_BACK_SECTORS; i++) {
        uint8_t *s = &m->back[i * MMIO_SECTOR];
        uint32_t k;
        memcpy(s, "VMMIO", 5);
        s[5] = (uint8_t)(i & 0xff);
        s[6] = (uint8_t)((i >> 8) & 0xff);
        for (k = 7; k < MMIO_SECTOR; k++)
            s[k] = (uint8_t)(i & 0xff);
    }
}

static uint32_t mmio_rd32_le(const uint8_t *p)
{
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static void mmio_wr32_le(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)(v & 0xff);
    p[1] = (uint8_t)((v >> 8) & 0xff);
    p[2] = (uint8_t)((v >> 16) & 0xff);
    p[3] = (uint8_t)((v >> 24) & 0xff);
}

static int mmio_qvalid(const mmio_model *m, uint32_t q)
{
    return q < m->nqueues;
}

static int mmio_qnum_ok(const mmio_model *m, uint32_t q)
{
    uint32_t n = m->qnum[q];
    return n >= 1 && n <= m->qmax && (n & (n - 1)) == 0;
}

/* Process newly-available entries of queue q (blk backend). */
static void mmio_step(mmio_model *m, uint32_t q)
{
    uint64_t desc_base, drv_base, dev_base;
    uint32_t qn, done = 0;
    uint16_t avail_idx, used_idx;

    if (!mmio_qvalid(m, q) || !m->qready[q])
        return;
    qn = m->qnum[q];
    desc_base = m->qdesc[q];
    drv_base = m->qdrv[q];
    dev_base = m->qdev[q];
    if (desc_base + 16ull * qn > MMIO_RINGMEM ||
        drv_base + 4ull + 2ull * qn + 2 > MMIO_RINGMEM ||
        dev_base + 4ull + 8ull * qn > MMIO_RINGMEM)
        return;
    avail_idx = (uint16_t)(m->ringmem[drv_base + 2] |
                           ((uint16_t)m->ringmem[drv_base + 3] << 8));
    used_idx = m->used_seen[q];
    while (avail_idx != m->avail_seen[q]) {
        uint16_t head;
        uint32_t ndesc = 0, ok = 1, status = MMIO_BLK_S_OK;
        uint32_t data_len = 0, type = 0;
        uint64_t sector = 0, status_addr = 0;
        uint16_t cur;
        /* avail ring entry */
        head = (uint16_t)(m->ringmem[drv_base + 4 + 2 * (m->avail_seen[q] % qn)] |
             ((uint16_t)m->ringmem[drv_base + 5 + 2 * (m->avail_seen[q] % qn)] << 8));
        m->avail_seen[q]++;
        if (head >= qn) {
            ok = 0;
        } else {
            cur = head;
            /* Walk the chain: header, [data], status. A bad
               descriptor poisons the request (ok=0) but the walk
               continues so the status byte still gets written —
               the device never stalls the queue on a bad chain. */
            while (1) {
                uint64_t da;
                uint32_t dl;
                uint16_t fl, nx;
                if (ndesc >= 4 || cur >= qn) { ok = 0; break; }
                da = mmio_rd32_le(&m->ringmem[desc_base + 16ull * cur]) |
                     ((uint64_t)mmio_rd32_le(&m->ringmem[desc_base + 16ull * cur + 4]) << 32);
                dl = mmio_rd32_le(&m->ringmem[desc_base + 16ull * cur + 8]);
                fl = (uint16_t)(m->ringmem[desc_base + 16ull * cur + 12] |
                     ((uint16_t)m->ringmem[desc_base + 16ull * cur + 13] << 8));
                nx = (uint16_t)(m->ringmem[desc_base + 16ull * cur + 14] |
                     ((uint16_t)m->ringmem[desc_base + 16ull * cur + 15] << 8));
                ndesc++;
                if (ndesc == 1) {
                    /* header: 16 bytes */
                    if (dl < 16 || da + 16 > MMIO_RINGMEM) { ok = 0; }
                    else {
                        type = mmio_rd32_le(&m->ringmem[da]);
                        sector = mmio_rd32_le(&m->ringmem[da + 8]) |
                                 ((uint64_t)mmio_rd32_le(&m->ringmem[da + 12]) << 32);
                    }
                } else if ((fl & 1) == 0) {
                    /* last desc: status byte */
                    if (dl < 1 || da + 1 > MMIO_RINGMEM) { ok = 0; }
                    else status_addr = da;
                } else if (ok) {
                    /* data desc — only served while still healthy */
                    if (da + dl > MMIO_RINGMEM) { ok = 0; }
                    else if (type == MMIO_BLK_T_IN || type == MMIO_BLK_T_OUT) {
                        uint64_t off = sector * MMIO_SECTOR;
                        data_len = dl;
                        if (off + dl > sizeof(m->back)) { ok = 0; }
                        else if (type == MMIO_BLK_T_OUT)
                            memcpy(&m->back[off], &m->ringmem[da], dl);
                        else
                            memcpy(&m->ringmem[da], &m->back[off], dl);
                    }
                }
                if ((fl & 1) == 0)
                    break;
                cur = nx;
            }
            if (ok && ndesc < 2)
                ok = 0; /* header + status at minimum */
            if (ok && type == MMIO_BLK_T_FLUSH && ndesc != 2)
                ok = 0;
            if (ok && (type == MMIO_BLK_T_IN || type == MMIO_BLK_T_OUT) && ndesc != 3)
                ok = 0;
            if (ok && type != MMIO_BLK_T_IN && type != MMIO_BLK_T_OUT &&
                type != MMIO_BLK_T_FLUSH)
                ok = 0;
            if (ok && status_addr != 0)
                m->ringmem[status_addr] = (uint8_t)MMIO_BLK_S_OK;
            else if (status_addr != 0)
                m->ringmem[status_addr] = (uint8_t)MMIO_BLK_S_IOERR;
            (void)status;
        }
        /* used entry */
        {
            uint64_t e = dev_base + 4 + 8ull * (used_idx % qn);
            uint32_t ulen = (ok && type == MMIO_BLK_T_IN) ? data_len : 0;
            mmio_wr32_le(&m->ringmem[e], head);
            mmio_wr32_le(&m->ringmem[e + 4], ulen);
        }
        used_idx++;
        done++;
    }
    if (done) {
        m->used_seen[q] = used_idx;
        m->ringmem[dev_base + 2] = (uint8_t)(used_idx & 0xff);
        m->ringmem[dev_base + 3] = (uint8_t)((used_idx >> 8) & 0xff);
        m->irq_status |= MMIO_IRQ_USED;
    }
}

/* Device reset: Status=0 semantics (SPEC.md). */
static void mmio_reset(mmio_model *m)
{
    uint32_t q;
    m->status = 0;
    m->accepted_lo = 0;
    m->accepted_hi = 0;
    m->irq_status = 0;
    for (q = 0; q < MMIO_MAX_Q; q++) {
        m->qready[q] = 0;
        m->avail_seen[q] = 0;
        m->used_seen[q] = 0;
    }
}

static uint32_t mmio_read(mmio_model *m, uint32_t off)
{
    switch (off) {
    case MMIO_R_MAGIC:    return m->magic;
    case MMIO_R_VERSION:  return m->version;
    case MMIO_R_DEVID:    return m->device_id;
    case MMIO_R_VENDOR:   return m->vendor_id;
    case MMIO_R_DFEAT:
        return m->dfeat_sel == 0 ? m->offered_lo :
               m->dfeat_sel == 1 ? m->offered_hi : 0;
    case MMIO_R_QNUMMAX:
        return mmio_qvalid(m, m->qsel) ? m->qmax : 0;
    case MMIO_R_QREADY:
        return mmio_qvalid(m, m->qsel) ? m->qready[m->qsel] : 0;
    case MMIO_R_IRQST:    return m->irq_status;
    case MMIO_R_STATUS:   return m->status;
    case MMIO_R_CFGGEN:
        if (m->cfg_churn)
            m->cfg_gen++;
        return m->cfg_gen;
    default:
        /* off+4 in u64 math: a caller-supplied off near 2^32 would
           wrap a u32 addition and index cfg[] out of bounds. */
        if (off >= MMIO_R_CFG && off <= MMIO_R_CFG + MMIO_CFG_BYTES - 4)
            return m->cfg[(off - MMIO_R_CFG) / 4];
        return 0;
    }
}

static void mmio_write(mmio_model *m, uint32_t off, uint32_t v)
{
    uint32_t q;
    switch (off) {
    case MMIO_R_DFEATSEL: m->dfeat_sel = v; return;
    case MMIO_R_GFEATSEL: m->gfeat_sel = v; return;
    case MMIO_R_GFEAT:
        if (m->gfeat_sel == 0) m->accepted_lo = v;
        else if (m->gfeat_sel == 1) m->accepted_hi = v;
        return;
    case MMIO_R_QSEL: m->qsel = v; return;
    case MMIO_R_QNUM:
        if (mmio_qvalid(m, m->qsel)) m->qnum[m->qsel] = v;
        return;
    case MMIO_R_QREADY:
        if (!mmio_qvalid(m, m->qsel)) return;
        q = m->qsel;
        if (v == 0) { m->qready[q] = 0; return; }
        if (mmio_qnum_ok(m, q) && m->qdesc[q] != 0 &&
            m->qdrv[q] != 0 && m->qdev[q] != 0)
            m->qready[q] = 1;
        return;
    case MMIO_R_QNOTIFY:
        if (mmio_qvalid(m, v))
            mmio_step(m, v);
        return;
    case MMIO_R_IRQACK: m->irq_status &= ~v; return;
    case MMIO_R_STATUS:
        if (v == 0) { mmio_reset(m); return; }
        if (v & MMIO_S_FEATOK) {
            /* device keeps FEATURES_OK only for an offered subset
               that includes VERSION_1 */
            if ((m->accepted_lo & ~m->offered_lo) ||
                (m->accepted_hi & ~m->offered_hi) ||
                !(m->accepted_hi & MMIO_F_VERSION_1))
                v &= ~MMIO_S_FEATOK;
        }
        m->status = v;
        return;
    case MMIO_R_QDESCLO:
        if (mmio_qvalid(m, m->qsel))
            m->qdesc[m->qsel] = (m->qdesc[m->qsel] & 0xffffffff00000000ull) | v;
        return;
    case MMIO_R_QDESCHI:
        if (mmio_qvalid(m, m->qsel))
            m->qdesc[m->qsel] = (m->qdesc[m->qsel] & 0xffffffffull) |
                                ((uint64_t)v << 32);
        return;
    case MMIO_R_QDRVLO:
        if (mmio_qvalid(m, m->qsel))
            m->qdrv[m->qsel] = (m->qdrv[m->qsel] & 0xffffffff00000000ull) | v;
        return;
    case MMIO_R_QDRVHI:
        if (mmio_qvalid(m, m->qsel))
            m->qdrv[m->qsel] = (m->qdrv[m->qsel] & 0xffffffffull) |
                               ((uint64_t)v << 32);
        return;
    case MMIO_R_QDEVLO:
        if (mmio_qvalid(m, m->qsel))
            m->qdev[m->qsel] = (m->qdev[m->qsel] & 0xffffffff00000000ull) | v;
        return;
    case MMIO_R_QDEVHI:
        if (mmio_qvalid(m, m->qsel))
            m->qdev[m->qsel] = (m->qdev[m->qsel] & 0xffffffffull) |
                               ((uint64_t)v << 32);
        return;
    default:
        if (off >= MMIO_R_CFG && off <= MMIO_R_CFG + MMIO_CFG_BYTES - 4) {
            uint32_t idx = (off - MMIO_R_CFG) / 4;
            if (idx >= 2) { /* capacity (words 0..1) is read-only */
                m->cfg[idx] = v;
                m->cfg_gen++;
                m->irq_status |= MMIO_IRQ_CFG;
            }
        }
        return;
    }
}

/* ---- driver-side helpers (ported to Rust and to the kernel) ---- */

/* Probe: magic + version 2 + nonzero device id. 0 = refuse. */
static int drv_probe(mmio_model *m)
{
    if (mmio_read(m, MMIO_R_MAGIC) != MMIO_MAGIC) return 0;
    if (mmio_read(m, MMIO_R_VERSION) != MMIO_VERSION) return 0;
    if (mmio_read(m, MMIO_R_DEVID) == 0) return 0;
    return 1;
}

/* Full handshake: reset, ACK|DRIVER, negotiate want (masked by
   offered), FEATURES_OK with readback. Returns 1 on success. */
static int drv_handshake(mmio_model *m, uint32_t want_lo, uint32_t want_hi)
{
    uint32_t off_lo, off_hi;
    mmio_write(m, MMIO_R_STATUS, 0);
    mmio_write(m, MMIO_R_STATUS, MMIO_S_ACK);
    mmio_write(m, MMIO_R_STATUS, MMIO_S_ACK | MMIO_S_DRV);
    mmio_write(m, MMIO_R_DFEATSEL, 0);
    off_lo = mmio_read(m, MMIO_R_DFEAT);
    mmio_write(m, MMIO_R_DFEATSEL, 1);
    off_hi = mmio_read(m, MMIO_R_DFEAT);
    mmio_write(m, MMIO_R_GFEATSEL, 0);
    mmio_write(m, MMIO_R_GFEAT, off_lo & want_lo);
    mmio_write(m, MMIO_R_GFEATSEL, 1);
    mmio_write(m, MMIO_R_GFEAT, off_hi & want_hi);
    mmio_write(m, MMIO_R_STATUS,
               MMIO_S_ACK | MMIO_S_DRV | MMIO_S_FEATOK);
    return (mmio_read(m, MMIO_R_STATUS) & MMIO_S_FEATOK) != 0;
}

/* Queue setup: select, size, 64-bit ring addresses, ready. */
static int drv_queue_setup(mmio_model *m, uint32_t q, uint32_t qnum,
                           uint64_t desc, uint64_t drv, uint64_t dev)
{
    mmio_write(m, MMIO_R_QSEL, q);
    if (mmio_read(m, MMIO_R_QNUMMAX) < qnum) return 0;
    mmio_write(m, MMIO_R_QNUM, qnum);
    mmio_write(m, MMIO_R_QDESCLO, (uint32_t)(desc & 0xffffffffu));
    mmio_write(m, MMIO_R_QDESCHI, (uint32_t)(desc >> 32));
    mmio_write(m, MMIO_R_QDRVLO, (uint32_t)(drv & 0xffffffffu));
    mmio_write(m, MMIO_R_QDRVHI, (uint32_t)(drv >> 32));
    mmio_write(m, MMIO_R_QDEVLO, (uint32_t)(dev & 0xffffffffu));
    mmio_write(m, MMIO_R_QDEVHI, (uint32_t)(dev >> 32));
    mmio_write(m, MMIO_R_QREADY, 1);
    mmio_write(m, MMIO_R_QSEL, q);
    return mmio_read(m, MMIO_R_QREADY) == 1;
}

/* Config read with the generation double-read; 3 retries. */
static int drv_cfg_read(mmio_model *m, uint32_t off, uint32_t *out)
{
    int i;
    for (i = 0; i < 3; i++) {
        uint32_t g1 = mmio_read(m, MMIO_R_CFGGEN);
        uint32_t v = mmio_read(m, MMIO_R_CFG + off);
        uint32_t g2 = mmio_read(m, MMIO_R_CFGGEN);
        if (g1 == g2) { *out = v; return 1; }
    }
    return 0;
}

/*
 * Submit one blk request through queue 0 and wait for its used
 * entry. hdr/data/status are ringmem offsets of the caller-owned
 * staging buffers. The model processes the queue on the notify
 * write, so completion is synchronous here. Returns the status
 * byte (0 ok, 1 ioerr) or -1 when the queue was never set up.
 */
static int drv_blk_submit(mmio_model *m, uint32_t type, uint64_t sector,
                          uint32_t data_off, uint32_t data_len,
                          uint32_t hdr_off, uint32_t st_off)
{
    uint32_t qn = m->qnum[0];
    uint64_t drv_base, dev_base;
    uint16_t avail_idx, used_before;
    uint32_t ndesc = (type == MMIO_BLK_T_FLUSH) ? 2 : 3;
    if (!m->qready[0] || qn == 0) return -1;
    drv_base = m->qdrv[0];
    dev_base = m->qdev[0];
    /* header desc */
    mmio_wr32_le(&m->ringmem[hdr_off], type);
    mmio_wr32_le(&m->ringmem[hdr_off + 4], 0);
    mmio_wr32_le(&m->ringmem[hdr_off + 8], (uint32_t)(sector & 0xffffffffu));
    mmio_wr32_le(&m->ringmem[hdr_off + 12], (uint32_t)(sector >> 32));
    /* descriptor chain at desc[0..2] */
    mmio_wr32_le(&m->ringmem[m->qdesc[0] + 0], hdr_off);
    mmio_wr32_le(&m->ringmem[m->qdesc[0] + 4], 0);
    mmio_wr32_le(&m->ringmem[m->qdesc[0] + 8], 16);
    m->ringmem[m->qdesc[0] + 12] = 1; /* NEXT */
    m->ringmem[m->qdesc[0] + 13] = 0;
    m->ringmem[m->qdesc[0] + 14] = 1;
    m->ringmem[m->qdesc[0] + 15] = 0;
    if (ndesc == 3) {
        mmio_wr32_le(&m->ringmem[m->qdesc[0] + 16], data_off);
        mmio_wr32_le(&m->ringmem[m->qdesc[0] + 20], 0);
        mmio_wr32_le(&m->ringmem[m->qdesc[0] + 24], data_len);
        m->ringmem[m->qdesc[0] + 28] =
            (uint8_t)(1 | (type == MMIO_BLK_T_IN ? 2 : 0)); /* NEXT|WRITE? */
        m->ringmem[m->qdesc[0] + 29] = 0;
        m->ringmem[m->qdesc[0] + 30] = 2;
        m->ringmem[m->qdesc[0] + 31] = 0;
    }
    {
        uint32_t s = ndesc == 3 ? 32 : 16;
        mmio_wr32_le(&m->ringmem[m->qdesc[0] + s], st_off);
        mmio_wr32_le(&m->ringmem[m->qdesc[0] + s + 4], 0);
        mmio_wr32_le(&m->ringmem[m->qdesc[0] + s + 8], 1);
        m->ringmem[m->qdesc[0] + s + 12] = 2; /* WRITE */
        m->ringmem[m->qdesc[0] + s + 13] = 0;
        m->ringmem[m->qdesc[0] + s + 14] = 0;
        m->ringmem[m->qdesc[0] + s + 15] = 0;
    }
    avail_idx = (uint16_t)(m->ringmem[drv_base + 2] |
                  ((uint16_t)m->ringmem[drv_base + 3] << 8));
    used_before = m->used_seen[0];
    /* push head 0 */
    m->ringmem[drv_base + 4 + 2 * (avail_idx % qn)] = 0;
    m->ringmem[drv_base + 5 + 2 * (avail_idx % qn)] = 0;
    avail_idx++;
    m->ringmem[drv_base + 2] = (uint8_t)(avail_idx & 0xff);
    m->ringmem[drv_base + 3] = (uint8_t)((avail_idx >> 8) & 0xff);
    /* fence order matches the kernel driver's SeqCst fence */
    __atomic_thread_fence(__ATOMIC_SEQ_CST);
    m->ringmem[st_off] = 0xff; /* poison: device must overwrite */
    mmio_write(m, MMIO_R_QNOTIFY, 0);
    (void)dev_base;
    (void)used_before;
    return (int)m->ringmem[st_off];
}

#endif /* MMIO_MODEL_INC */
