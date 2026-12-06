/* Invariant selftest — independent of digest parity.
   Oracle: the internet checksum is byte-order agnostic — do_csum over a
   byte stream equals bswap16(fold(BE-word sum with zero-pad-high)). */
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include "checksum_core.c"
static int fails = 0;
#define CHK(c) do{ if(!(c)){ printf("FAIL %d: %s\n", __LINE__, #c); fails++; } }while(0)

static uint16_t bswap16(uint16_t v){ return (v << 8) | (v >> 8); }

/* reference: fold of big-endian 16-bit words, zero-pad-high, no complement */
static uint16_t ref_fold_be(const unsigned char *p, int len){
    uint32_t sum = 0;
    for (int i = 0; i < len; i += 2) {
        uint16_t w = (uint16_t)(p[i] << 8);
        if (i + 1 < len) w |= p[i+1];
        sum += w;
        sum = (sum & 0xffff) + (sum >> 16);
    }
    while (sum >> 16) sum = (sum & 0xffff) + (sum >> 16);
    return (uint16_t)sum;
}

int main(void){
    static unsigned char buf[512];
    uint32_t rng = 0x12345678;
    #define XR() (rng ^= rng<<13, rng ^= rng>>17, rng ^= rng<<5, rng)
    for (int i = 0; i < 512; i++) buf[i] = (unsigned char)XR();

    /* 1. oracle: do_csum == bswap16(ref_fold_be) for all offsets/lens */
    for (int off = 0; off < 8; off++)
        for (int len = 0; len <= 64; len++) {
            unsigned got = do_csum(buf + off, len);
            unsigned want = bswap16(ref_fold_be(buf + off, len));
            if (got != want) { printf("FAIL oracle off=%d len=%d got=%04x want=%04x\n", off, len, got, want); fails++; }
        }
    /* 2. len <= 0 -> 0 */
    CHK(do_csum(buf, 0) == 0);
    CHK(do_csum(buf, -5) == 0);
    /* 3. csum_partial(x,l,0) == do_csum(x,l) */
    for (int len = 0; len <= 40; len++)
        CHK(csum_partial(buf + 2, len, 0) == do_csum(buf + 2, len));
    /* 4. chain associativity — upstream contract: even lengths except the
       last fragment (an odd middle piece misaligns the BE-word stream) */
    for (int l1 = 2; l1 <= 20; l1 += 2)
        for (int l2 = 0; l2 <= 20; l2 += 2) {
            uint32_t chained = csum_partial(buf + 30 + l1, l2, csum_partial(buf + 30, l1, 0x1234));
            uint32_t direct = csum_partial(buf + 30, l1 + l2, 0x1234);
            /* csum_partial returns an UNFOLDED 32-bit sum; equality holds after
               the final 16-bit fold (what csum_tcpudp_magic does) */
            uint16_t cf = csum_from32to16(chained);
            uint16_t df = csum_from32to16(direct);
            if (cf != df) { printf("FAIL chain l1=%d l2=%d %04x != %04x\n", l1, l2, cf, df); fails++; }
        }
    /* 5. classic IPv4 header: ip_fast_csum == 0xB861 */
    static const unsigned char hdr[20] = {
        0x45,0x00,0x00,0x73, 0x00,0x00,0x40,0x00, 0x40,0x11,0x00,0x00,
        0xc0,0xa8,0x00,0x01, 0xc0,0xa8,0x00,0xc7 };
    CHK(ip_fast_csum(hdr, 5) == 0x61B8);   /* host-order rendering of wire 0xB861 */
    /* unaligned header at odd offset: same stream -> same checksum */
    static unsigned char hbuf[32]; memset(hbuf, 0xAA, sizeof hbuf);
    memcpy(hbuf + 3, hdr, 20);
    CHK(ip_fast_csum(hbuf + 3, 5) == 0x61B8);
    /* 6. ip_compute_csum == ~do_csum truncated */
    CHK(ip_compute_csum(hdr, 20) == ip_fast_csum(hdr, 5));
    /* 7. csum_tcpudp_nofold known vector: 0xC0A80001 + 0xC0A800C7 + (17+115)<<8 */
    CHK(csum_tcpudp_nofold(0xC0A80001, 0xC0A800C7, 115, 17, 0) == 0x815084C9);
    /* 8. nofold + payload csum == direct whole-packet fold (pseudo-header trick) */
    {
        unsigned payload_len = 20;
        uint32_t ph = csum_tcpudp_nofold(0xC0A80001, 0xC0A800C7, payload_len, 17, 0);
        uint32_t chained = csum_partial(buf + 100, payload_len, ph);
        /* direct: BE fold of pseudo-header words + payload words */
        uint32_t direct = (uint32_t)bswap16(ref_fold_be(buf + 100, payload_len)) + ph;
        direct = (direct & 0xffff) + (direct >> 16);
        direct = (direct & 0xffff) + (direct >> 16);
        uint16_t cf = csum_from32to16(chained);
        CHK(cf == (uint16_t)direct);
        /* final checksum: ~folded == what the NIC sends */
        uint16_t final_ck = (uint16_t)~cf;
        uint16_t want = (uint16_t)~(uint16_t)direct;
        CHK(final_ck == want);
    }
    /* 9. csum_from32to16 completes multi-carry folds */
    CHK(csum_from32to16(0xFFFF) == 0xFFFF);
    CHK(csum_from32to16(0x0000FFFF) == 0xFFFF);   /* carry fold: 0xffff + 1 -> wraps to 0xffff? 0x0000FFFF: (sum>>16)|(sum<<16)=0xFFFF0000|0xFFFF0000... */
    /* 10. odd-start alignment: first byte is the HIGH byte of its word */
    {
        unsigned char two[2] = {0x01, 0x02};
        CHK(do_csum(two, 2) == 0x0201);          /* bswap16(BE word 0x0102) */
        CHK(do_csum(two + 1, 1) == 0x0200 >> 8); /* odd start: 0x02 alone -> high pos -> 0x02 after fold */
    }
    printf(fails ? "SELFTEST FAIL (%d)\n" : "SELFTEST PASS\n", fails);
    return fails != 0;
}
