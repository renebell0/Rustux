/* ahci_model.h — independent C reference for the AHCI/SATA pure
 * model (ports/ahci). Written from the Serial ATA AHCI 1.3.1
 * specification and ATA8-ACS, not copied from the Rust port:
 * CAP §3.1.1, CAP2/BOHC §3.1.10-11, command table §4.2.3,
 * Register H2D FIS §4.2.2, IDENTIFY DEVICE words 60-61 / 83 /
 * 100-103. Bit positions cross-checked against Linux
 * drivers/ata/ahci.c (HOST_CAP_*). */
#ifndef AHCI_MODEL_H
#define AHCI_MODEL_H

#include <stdint.h>

/* Decoded CAP (AHCI 1.3.1 §3.1.1) + CAP2 BOH bit (§3.1.10). */
typedef struct {
    uint32_t n_ports;     /* CAP[4:0] + 1 */
    uint32_t n_cmd_slots; /* CAP[12:8] + 1 */
    int sss, s64a, ncq, clo, pmp, boh;
} ahci_cap_t;

static void ahci_cap_decode(uint32_t cap, uint32_t cap2, ahci_cap_t *out);

/* IDENTIFY DEVICE page -> sector count. Returns 1 and stores the
 * count, or 0 when the device reports no sectors. ATA8-ACS:
 * word 83 bit 10 gates LBA48 (words 100-103); otherwise words
 * 60-61 (LBA28). */
static int ahci_identify_sectors(const uint8_t ident[512], uint64_t *sectors);

/* PRDT byte-count field for `count_sectors` sectors (AHCI §4.2.3.3). */
static uint32_t ahci_prdt_dbc(uint32_t count_sectors);

/* Register Host-to-Device FIS (20 bytes) for one ATA command. */
static void ahci_fis_reg_h2d(uint8_t cmd, uint64_t lba, uint16_t count, uint8_t fis[20]);

/* ATA model string (IDENTIFY words 27-46), byte-swapped per word. */
static void ahci_model_string(const uint8_t ident[512], uint8_t model[40]);

#endif
