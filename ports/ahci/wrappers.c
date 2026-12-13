/* Digest harness for the AHCI/SATA port: a deterministic
 * PRNG-driven case sequence (CAP decode / IDENTIFY parse / PRDT
 * byte count / Register-H2D FIS / ATA model string) over the C
 * reference in ahci_model.c. The Rust port
 * (rust/wrappers-rs/src/lib.rs + port.rs) replays the identical
 * sequence; `rust-anything diff` compares digests. The case
 * generator deliberately forces the spec edges: LBA48 on/off,
 * LBA48-zero fallback, >2 TiB counts, PRDT 0/65536-sector wrap,
 * full-range random CAP registers. */
#include <stdint.h>
#include <stddef.h>
#include "ahci_model.c"

static uint64_t xs;
static uint64_t fnv;

static uint64_t xnext(void)
{
    xs ^= xs << 13;
    xs ^= xs >> 7;
    xs ^= xs << 17;
    return xs;
}

static void fold_u64(uint64_t v)
{
    int i;
    for (i = 0; i < 8; i++) {
        fnv ^= (v >> (i * 8)) & 0xff;
        fnv *= 1099511628211ULL;
    }
}

static void fold_byte(uint8_t b)
{
    fnv ^= b;
    fnv *= 1099511628211ULL;
}

static void fold_bool(int b)
{
    fold_u64(b ? 1 : 0);
}

static uint64_t run_scenario(uint64_t seed, int n)
{
    int i;
    xs = seed ^ 0x9E3779B97F4A7C15ULL;
    if (xs == 0)
        xs = 0x853c49e6748fea9bULL;
    fnv = 14695981039346656037ULL;
    for (i = 0; i < n; i++) {
        uint64_t op = xnext() % 5;
        if (op == 0) {
            uint32_t cap = (uint32_t)xnext();
            uint32_t cap2 = (uint32_t)xnext();
            ahci_cap_t c;
            ahci_cap_decode(cap, cap2, &c);
            fold_u64(c.n_ports);
            fold_u64(c.n_cmd_slots);
            fold_bool(c.sss);
            fold_bool(c.s64a);
            fold_bool(c.ncq);
            fold_bool(c.clo);
            fold_bool(c.pmp);
            fold_bool(c.boh);
        } else if (op == 1) {
            uint8_t ident[512];
            uint16_t w83 = (uint16_t)xnext();
            uint64_t r = xnext() % 3;
            uint16_t ws[6];
            uint64_t sectors = 0;
            int ok, j, k;
            int idx[6] = { 60, 61, 100, 101, 102, 103 };
            for (j = 0; j < 512; j++)
                ident[j] = 0;
            if (r == 0)
                w83 |= (uint16_t)(1u << 10);
            else if (r == 1)
                w83 &= (uint16_t)~(1u << 10);
            ident[83 * 2] = (uint8_t)(w83 & 0xff);
            ident[83 * 2 + 1] = (uint8_t)(w83 >> 8);
            for (k = 0; k < 6; k++)
                ws[k] = (uint16_t)xnext();
            for (k = 0; k < 6; k++) {
                ident[idx[k] * 2] = (uint8_t)(ws[k] & 0xff);
                ident[idx[k] * 2 + 1] = (uint8_t)(ws[k] >> 8);
            }
            ok = ahci_identify_sectors(ident, &sectors);
            fold_bool(ok);
            fold_u64(ok ? sectors : 0);
        } else if (op == 2) {
            uint64_t count = xnext() % 9;
            if (xnext() % 8 == 0)
                count = 65536;
            fold_u64(ahci_prdt_dbc((uint32_t)count));
        } else if (op == 3) {
            uint8_t cmd = (uint8_t)xnext();
            uint64_t lba = xnext();
            uint16_t count = (uint16_t)xnext();
            uint8_t fis[20];
            int j;
            ahci_fis_reg_h2d(cmd, lba, count, fis);
            for (j = 0; j < 20; j++)
                fold_byte(fis[j]);
        } else {
            uint8_t ident[512];
            uint8_t model[40];
            int j, k;
            for (j = 0; j < 512; j++)
                ident[j] = 0;
            for (k = 0; k < 20; k++) {
                uint16_t w = (uint16_t)xnext();
                ident[(27 + k) * 2] = (uint8_t)(w & 0xff);
                ident[(27 + k) * 2 + 1] = (uint8_t)(w >> 8);
            }
            ahci_model_string(ident, model);
            for (j = 0; j < 40; j++)
                fold_byte(model[j]);
        }
    }
    return fnv;
}

uint64_t wrap_ahci_seq(int64_t seed, int64_t ncases_i, int64_t seed2)
{
    int n = (int)ncases_i;
    uint64_t a, b;
    if (n < 1)
        n = 30;
    if (n > 1000)
        n = 1000;
    a = run_scenario((uint64_t)seed, n);
    b = run_scenario((uint64_t)seed2, n);
    return a ^ (b * 0x9E3779B97F4A7C15ULL);
}
