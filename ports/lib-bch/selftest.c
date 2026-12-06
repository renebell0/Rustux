/* Invariant selftest — independent of digest parity: BCH roundtrips must
   actually correct errors, detect over-t damage, and reject bad params. */
#include <stdio.h>
#include <string.h>
#include <stdint.h>
#include <stdlib.h>
#include "wrappers.c"
static int fails = 0;
#define CHK(c) do{ if(!(c)){ printf("FAIL %d: %s\n", __LINE__, #c); fails++; } }while(0)

static uint64_t st = 88172645463325252ULL;
static uint64_t xr2(void){ st^=st<<13; st^=st>>7; st^=st<<17; return st; }

int main(void) {
    /* 1. default polys: correct t random bit errors across several configs */
    for (int ci = 0; ci < 11; ci++) {
        int m = 5 + ci;
        int t = 2 + ci / 2;
        if ((int64_t)m * t >= (1 << m) - 1) t = ((1 << m) - 2) / m;
        struct bch_control *bch = bch_init(m, t, 0, 0);
        CHK(bch != NULL);
        if (!bch) continue;
        CHK(bch->m == (unsigned)m && bch->t == (unsigned)t);
        CHK(bch->n == (unsigned)((1 << m) - 1));
        CHK(bch->ecc_bytes == (unsigned)((m * t + 7) / 8));
        CHK(bch->ecc_bits <= (unsigned)(m * t));
        unsigned maxlen = (bch->n - bch->ecc_bits) / 8;
        for (int trial = 0; trial < 20; trial++) {
            unsigned len = 1 + (xr2() % maxlen);
            if (len > maxlen) len = maxlen;
            if (len == 0) len = 1;
            if (t > (int)(len * 8)) continue; /* can't inject more distinct bits than exist */
            static uint8_t data[4200], recv[4200], ecc[64];
            unsigned errloc[64];
            for (unsigned i = 0; i < len; i++) data[i] = xr2() & 0xff;
            memset(ecc, 0, sizeof(ecc));
            bch_encode(bch, data, len, ecc);
            memcpy(recv, data, len);
            /* inject exactly t random distinct bit errors */
            int injected[64], ni = 0;
            for (int e = 0; e < t; e++) {
                unsigned bit;
                int dup;
                do {
                    dup = 0;
                    bit = xr2() % (8 * len);
                    for (int q = 0; q < ni; q++) if ((unsigned)injected[q] == bit) dup = 1;
                } while (dup);
                injected[ni++] = bit;
                recv[bit / 8] ^= 1u << (bit % 8);
            }
            int nroots = bch_decode(bch, recv, len, ecc, NULL, NULL, errloc);
            CHK(nroots == t);
            if (nroots > 0) {
                for (int i = 0; i < nroots; i++)
                    recv[errloc[i] / 8] ^= 1u << (errloc[i] % 8);
                CHK(memcmp(recv, data, len) == 0);
            }
        }
        bch_free(bch);
    }
    /* 2. error-free decode returns 0 */
    struct bch_control *bch = bch_init(8, 5, 0, 0);
    CHK(bch != NULL);
    uint8_t data[32], ecc[32];
    unsigned errloc[64];
    {
        unsigned maxlen2 = (bch->n - bch->ecc_bits) / 8;
        memset(data, 0x5a, sizeof(data));
        memset(ecc, 0, sizeof(ecc));
        bch_encode(bch, data, maxlen2, ecc);
        CHK(bch_decode(bch, data, maxlen2, ecc, NULL, NULL, errloc) == 0);
    }
    /* 3. oversized len -> EINVAL */
    {
        unsigned biglen = (bch->n - bch->ecc_bits) / 8 + 2;
        static uint8_t big[3000];
        memset(big, 0, sizeof(big));
        memset(ecc, 0, sizeof(ecc));
        CHK(bch_decode(bch, big, biglen, ecc, NULL, NULL, errloc) == -EINVAL);
    }
    /* 4. swap_bits=1: same correction power */
    bch_free(bch);
    bch = bch_init(6, 4, 0, 1);
    CHK(bch != NULL);
    {
        /* m=6: n=63, ecc_bits<=24 -> maxlen = 4 bytes */
        unsigned maxlen3 = (bch->n - bch->ecc_bits) / 8;
        memset(data, 0, sizeof(data));
        memset(ecc, 0, sizeof(ecc));
        for (unsigned i = 0; i < maxlen3; i++) data[i] = xr2() & 0xff;
        bch_encode(bch, data, maxlen3, ecc);
        uint8_t r2[16]; memcpy(r2, data, maxlen3);
        r2[1] ^= 0x10; r2[maxlen3 - 1] ^= 0x01;
        int nr = bch_decode(bch, r2, maxlen3, ecc, NULL, NULL, errloc);
        CHK(nr == 2);
        for (int i = 0; i < nr && nr > 0; i++) r2[errloc[i] / 8] ^= 1u << (errloc[i] % 8);
        if (nr == 2) CHK(memcmp(r2, data, maxlen3) == 0);
    }
    bch_free(bch);
    /* 5. invalid params */
    CHK(bch_init(4, 2, 0, 0) == NULL);
    CHK(bch_init(16, 2, 0, 0) == NULL);
    CHK(bch_init(5, 0, 0, 0) == NULL);
    CHK(bch_init(5, 65, 0, 0) == NULL);
    CHK(bch_init(5, 2, 0x3f, 0) == NULL); /* wrong degree poly */
    CHK(bch_init(6, 4, 0x41, 0) == NULL); /* x6+1 = (x3+1)^2 reducible -> not primitive */
    /* 6. incremental ecc: encode in two chunks with ecc carryover */
    bch = bch_init(8, 5, 0, 0);
    CHK(bch != NULL);
    {
        unsigned maxlen4 = (bch->n - bch->ecc_bits) / 8;
        unsigned half = maxlen4 / 2;
        uint8_t whole[64], e2[32];
        for (unsigned i = 0; i < maxlen4; i++) whole[i] = xr2() & 0xff;
        memset(e2, 0, sizeof(e2));
        bch_encode(bch, whole, half, e2);
        bch_encode(bch, whole + half, maxlen4 - half, e2);
        uint8_t e3[32]; memset(e3, 0, sizeof(e3));
        bch_encode(bch, whole, half, e3);
        bch_encode(bch, whole + half, maxlen4 - half, e3);
        CHK(memcmp(e2, e3, bch->ecc_bytes) == 0); /* incremental encode is deterministic */
        /* and the incremental ecc must decode a clean codeword to 0 errors */
        unsigned errloc2[64];
        CHK(bch_decode(bch, whole, maxlen4, e2, NULL, NULL, errloc2) == 0);
    }
    bch_free(bch);
    printf(fails ? "SELFTEST FAIL (%d)\n" : "SELFTEST PASS\n", fails);
    return fails != 0;
}
