/* ahci_model.c — independent C reference for the AHCI/SATA pure
 * model (ports/ahci). See ahci_model.h for the spec citations.
 * Written from the spec text; the Rust port in rust/wrappers-rs
 * must match it on every recorded case. */
#include "ahci_model.h"

static void ahci_cap_decode(uint32_t cap, uint32_t cap2, ahci_cap_t *out)
{
    out->n_ports = (cap & 0x1f) + 1;
    out->n_cmd_slots = ((cap >> 8) & 0x1f) + 1;
    out->sss = (cap & (1u << 27)) != 0;
    out->s64a = (cap & (1u << 31)) != 0;
    out->ncq = (cap & (1u << 30)) != 0;
    out->clo = (cap & (1u << 24)) != 0;
    out->pmp = (cap & (1u << 17)) != 0;
    out->boh = (cap2 & 1u) != 0;
}

static uint16_t rd_word(const uint8_t ident[512], int i)
{
    return (uint16_t)(ident[i * 2] | (ident[i * 2 + 1] << 8));
}

static int ahci_identify_sectors(const uint8_t ident[512], uint64_t *sectors)
{
    uint64_t lba48, lba28;
    if ((rd_word(ident, 83) & (1u << 10)) != 0) {
        lba48 = (uint64_t)rd_word(ident, 100)
              | ((uint64_t)rd_word(ident, 101) << 16)
              | ((uint64_t)rd_word(ident, 102) << 32)
              | ((uint64_t)rd_word(ident, 103) << 48);
        if (lba48 != 0) {
            *sectors = lba48;
            return 1;
        }
    }
    lba28 = (uint64_t)rd_word(ident, 60)
          | ((uint64_t)rd_word(ident, 61) << 16);
    if (lba28 != 0) {
        *sectors = lba28;
        return 1;
    }
    return 0;
}

static uint32_t ahci_prdt_dbc(uint32_t count_sectors)
{
    if (count_sectors == 0)
        return 0;
    return (count_sectors * 512 - 1) & 0x3fffff;
}

static void ahci_fis_reg_h2d(uint8_t cmd, uint64_t lba, uint16_t count, uint8_t fis[20])
{
    int i;
    for (i = 0; i < 20; i++)
        fis[i] = 0;
    fis[0] = 0x27; /* FIS_TYPE_REG_H2D */
    fis[1] = 0x80; /* C = 1 (command) */
    fis[2] = cmd;
    fis[4] = (uint8_t)(lba & 0xff);
    fis[5] = (uint8_t)((lba >> 8) & 0xff);
    fis[6] = (uint8_t)((lba >> 16) & 0xff);
    fis[7] = 0x40; /* LBA mode */
    fis[8] = (uint8_t)((lba >> 24) & 0xff);
    fis[9] = (uint8_t)((lba >> 32) & 0xff);
    fis[10] = (uint8_t)((lba >> 40) & 0xff);
    fis[12] = (uint8_t)(count & 0xff);
    fis[13] = (uint8_t)((count >> 8) & 0xff);
}

static void ahci_model_string(const uint8_t ident[512], uint8_t model[40])
{
    int i, w;
    for (i = 0; i < 20; i++) {
        w = 27 + i;
        model[i * 2] = ident[w * 2 + 1];
        model[i * 2 + 1] = ident[w * 2];
    }
}
