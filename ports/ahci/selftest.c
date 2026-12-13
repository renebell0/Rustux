/* selftest.c — hand-computed vectors for the AHCI model reference.
 * Every value below is derived by hand from the spec text, not
 * from the Rust port: if the reference and the port agree on a
 * wrong vector, this still catches it. */
#include <stdio.h>
#include <string.h>
#include <stdint.h>
#include "ahci_model.c"

static int fails = 0;

static void check(int ok, const char *what)
{
    printf("ahci-selftest: %-28s %s\n", what, ok ? "ok" : "FAIL");
    if (!ok)
        fails++;
}

static void put_word(uint8_t ident[512], int i, uint16_t v)
{
    ident[i * 2] = (uint8_t)(v & 0xff);
    ident[i * 2 + 1] = (uint8_t)(v >> 8);
}

int main(void)
{
    ahci_cap_t c;
    uint8_t ident[512];
    uint8_t fis[20];
    uint8_t model[40];
    uint64_t sectors = 0;
    int ok;

    /* CAP: NP=5 (6 ports), NCS=31 (32 slots), SSS+S64A+NCQ+CLO. */
    ahci_cap_decode(5 | (31u << 8) | (1u << 27) | (1u << 30)
                        | (1u << 31) | (1u << 24),
                    1, &c);
    check(c.n_ports == 6 && c.n_cmd_slots == 32, "cap ports/slots");
    check(c.sss && c.s64a && c.ncq && c.clo && c.boh, "cap flags set");
    check(!c.pmp, "cap pmp clear");
    ahci_cap_decode(0, 0, &c);
    check(c.n_ports == 1 && c.n_cmd_slots == 1, "cap zero minimums");
    check(!c.sss && !c.s64a && !c.ncq && !c.clo && !c.boh,
          "cap zero flags clear");

    /* IDENTIFY: LBA48 preferred over LBA28. */
    memset(ident, 0, sizeof(ident));
    put_word(ident, 83, 1u << 10);
    put_word(ident, 60, 0x1234);
    put_word(ident, 61, 0x5678);
    put_word(ident, 100, 0x9abc);
    put_word(ident, 101, 0xdef0);
    put_word(ident, 102, 0x1111);
    put_word(ident, 103, 0x2222);
    ok = ahci_identify_sectors(ident, &sectors);
    check(ok && sectors == 0x22221111def09abcULL, "identify lba48");

    /* LBA48 bit clear: words 100-103 are reserved, LBA28 wins. */
    memset(ident, 0, sizeof(ident));
    put_word(ident, 60, 0xffff);
    put_word(ident, 61, 0x0fff);
    put_word(ident, 100, 0x9abc);
    put_word(ident, 103, 0x2222);
    ok = ahci_identify_sectors(ident, &sectors);
    check(ok && sectors == 0x0fffffffULL, "identify lba28");

    /* LBA48 zero falls back to LBA28; both zero is no disk. */
    memset(ident, 0, sizeof(ident));
    put_word(ident, 83, 1u << 10);
    put_word(ident, 60, 0x1000);
    ok = ahci_identify_sectors(ident, &sectors);
    check(ok && sectors == 0x1000, "identify lba48-zero fallback");
    memset(ident, 0, sizeof(ident));
    put_word(ident, 83, 1u << 10);
    check(!ahci_identify_sectors(ident, &sectors), "identify zero none");

    /* 2^32 sectors: the old u32 disk table truncated this to 0. */
    memset(ident, 0, sizeof(ident));
    put_word(ident, 83, 1u << 10);
    put_word(ident, 102, 1);
    ok = ahci_identify_sectors(ident, &sectors);
    check(ok && sectors == (1ULL << 32), "identify over 2tb");

    /* PRDT byte counts. */
    check(ahci_prdt_dbc(0) == 0, "prdt 0");
    check(ahci_prdt_dbc(1) == 511, "prdt 1 sector");
    check(ahci_prdt_dbc(8) == 4095, "prdt 8 sectors");
    check(ahci_prdt_dbc(65536) == 0x3fffff, "prdt wrap bounded");

    /* Register H2D FIS, READ DMA EXT at a 48-bit LBA. */
    ahci_fis_reg_h2d(0x25, 0x112233445566ULL, 8, fis);
    check(fis[0] == 0x27 && fis[1] == 0x80 && fis[2] == 0x25
              && fis[3] == 0 && fis[4] == 0x66 && fis[5] == 0x55
              && fis[6] == 0x44 && fis[7] == 0x40 && fis[8] == 0x33
              && fis[9] == 0x22 && fis[10] == 0x11 && fis[11] == 0
              && fis[12] == 8 && fis[13] == 0 && fis[14] == 0,
          "fis reg-h2d layout");

    /* Model string: wire order swaps each word (ata_id_string). */
    memset(ident, 0, sizeof(ident));
    ident[27 * 2] = 'B';
    ident[27 * 2 + 1] = 'A';
    ident[28 * 2] = 'D';
    ident[28 * 2 + 1] = 'C';
    ahci_model_string(ident, model);
    check(memcmp(model, "ABCD", 4) == 0, "model byteswap");

    printf("ahci-selftest: %d failure%s\n", fails, fails == 1 ? "" : "s");
    return fails;
}
