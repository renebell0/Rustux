/* Invariant selftest — independent of digest parity */
#include <assert.h>
#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include <stdio.h>
#include "smallutils_core.c"

static int icmp(const void *k, const void *p){
    int64_t d = (int64_t)*(const int*)k - (int64_t)*(const int*)p;
    return d < 0 ? -1 : d > 0 ? 1 : 0;
}
static int fails = 0;
#define CHK(c) do{ if(!(c)){ printf("FAIL %d: %s\n", __LINE__, #c); fails++; } }while(0)

int main(void){
    b64_init_rev();
    /* 1. bsearch: finds every element, returns NULL correctly, correct index */
    for (int n = 0; n <= 64; n++) {
        int a[64];
        for (int i = 0; i < n; i++) a[i] = i * 3;
        for (int i = 0; i < n; i++) {
            int k = i * 3;
            const int *r = bsearch_core(&k, a, n, sizeof(int), icmp);
            CHK(r && *r == k && r - a == i);
        }
        for (int k = 1; k < n * 3; k += 3)
            CHK(bsearch_core(&k, a, n, sizeof(int), icmp) == NULL);
        int lo = -1, hi = n * 3;
        CHK(bsearch_core(&lo, a, n, sizeof(int), icmp) == NULL);
        CHK(bsearch_core(&hi, a, n, sizeof(int), icmp) == NULL);
    }
    /* 2. bcd round-trip on valid domain */
    for (int v = 0; v < 100; v++)
        CHK(bcd2bin_core(bin2bcd_core(v)) == (unsigned)v);
    /* 3. bitrev: involution + known values + table vs bit math */
    for (int i = 0; i < 256; i++) {
        CHK(bitrev8_core(bitrev8_core((uint8_t)i)) == i);
        uint8_t m = 0; for (int b = 0; b < 8; b++) if (i & (1 << b)) m |= 1 << (7 - b);
        CHK(bitrev8_core((uint8_t)i) == m);
    }
    for (uint32_t i = 0; i < 100000; i += 977) {
        CHK(bitrev16_core(bitrev16_core((uint16_t)i)) == (uint16_t)i);
        CHK(bitrev32_core(bitrev32_core(i)) == i);
    }
    CHK(bitrev8_core(0x01) == 0x80 && bitrev8_core(0x80) == 0x01);
    CHK(bitrev16_core(0x1234) == 0x2c48);
    CHK(bitrev32_core(0x89abcdef) == 0xf7b3d591);
    /* 4. base64: round-trip all variants/padding for all lengths 0..64 */
    char enc[512]; uint8_t dec[256], src[64];
    for (int i = 0; i < 64; i++) src[i] = (uint8_t)(i * 41 + 7);
    for (int var = 0; var < 3; var++)
        for (int pad = 0; pad < 2; pad++)
            for (int len = 0; len <= 64; len++) {
                int el = base64_encode_core(src, len, enc, pad, var);
                int dl = base64_decode_core(enc, el, dec, pad, var);
                CHK(dl == len && (len == 0 || !memcmp(dec, src, len)));
            }
    /* 5. base64 semantic anchors: RFC vectors + rejection classes */
    int dl = base64_encode_core((const uint8_t*)"hello", 5, enc, 1, B64_STD);
    CHK(dl == 8 && !memcmp(enc, "aGVsbG8=", 8));
    dl = base64_encode_core((const uint8_t*)"hello", 5, enc, 0, B64_STD);
    CHK(dl == 7 && !memcmp(enc, "aGVsbG8", 7));
    dl = base64_encode_core((const uint8_t*)"\xff\xef", 2, enc, 0, B64_URLSAFE);
    CHK(dl == 3 && !memcmp(enc, "_-8", 3));
    CHK(base64_decode_core("aGVsbG8=", 8, dec, 1, B64_STD) == 5);
    CHK(base64_decode_core("aGVsbG8=", 8, dec, 0, B64_STD) == -1); /* '=' w/o padding flag */
    CHK(base64_decode_core("!", 1, dec, 0, B64_STD) == -1);
    CHK(base64_decode_core("A", 1, dec, 0, B64_STD) == -1);
    CHK(base64_decode_core("AS", 2, dec, 0, B64_STD) == -1); /* nonzero low bits */
    CHK(base64_decode_core("AQ", 2, dec, 0, B64_STD) == 1 && dec[0] == 0x01);
    CHK(base64_decode_core("AB-A", 4, dec, 0, B64_STD) == -1);   /* '-' invalid in STD */
    CHK(base64_decode_core("AB-A", 4, dec, 0, B64_URLSAFE) == 3);
    CHK(base64_decode_core("AB,A", 4, dec, 0, B64_IMAP) == 3);   /* ',' valid in IMAP */
    printf(fails ? "selftest: %d FAIL\n" : "selftest: PASS\n", fails);
    return fails;
}
