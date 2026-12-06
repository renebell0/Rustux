/* Bundled extraction: lib/bsearch.c + lib/base64.c + lib/bcd.c +
 * lib/bitrev.c+asm-generic __bitrev. All pure algorithms. */
#ifndef SMALLUTILS_CORE_C
#define SMALLUTILS_CORE_C
#include <stdint.h>
#include <stddef.h>

/* ---- bsearch (verbatim: include/linux/bsearch.h __inline_bsearch) ---- */
typedef int (*bs_cmp_t)(const void *key, const void *pivot);
static const void *bsearch_core(const void *key, const void *base,
                                size_t num, size_t size, bs_cmp_t cmp) {
    const char *pivot;
    const char *b = (const char *)base;
    int result;
    while (num > 0) {
        pivot = b + (num >> 1) * size;
        result = cmp(key, pivot);
        if (result == 0)
            return (const void *)pivot;
        if (result > 0) {
            b = pivot + size;
            num--;
        }
        num >>= 1;
    }
    return NULL;
}

/* ---- bcd (verbatim) ---- */
static unsigned bcd2bin_core(unsigned char val) {
    return (val & 0x0f) + (val >> 4) * 10;
}
static unsigned char bin2bcd_core(unsigned val) {
    const unsigned int t = (val * 103) >> 10;
    return (unsigned char)((t << 4) | (val - t * 10));
}

/* ---- bitrev (verbatim generic path: table + 8/16/32 compositions) ---- */
static const uint8_t byte_rev_table[256] = {
0x00, 0x80, 0x40, 0xc0, 0x20, 0xa0, 0x60, 0xe0, 0x10, 0x90, 0x50, 0xd0, 0x30, 0xb0, 0x70, 0xf0,
0x08, 0x88, 0x48, 0xc8, 0x28, 0xa8, 0x68, 0xe8, 0x18, 0x98, 0x58, 0xd8, 0x38, 0xb8, 0x78, 0xf8,
0x04, 0x84, 0x44, 0xc4, 0x24, 0xa4, 0x64, 0xe4, 0x14, 0x94, 0x54, 0xd4, 0x34, 0xb4, 0x74, 0xf4,
0x0c, 0x8c, 0x4c, 0xcc, 0x2c, 0xac, 0x6c, 0xec, 0x1c, 0x9c, 0x5c, 0xdc, 0x3c, 0xbc, 0x7c, 0xfc,
0x02, 0x82, 0x42, 0xc2, 0x22, 0xa2, 0x62, 0xe2, 0x12, 0x92, 0x52, 0xd2, 0x32, 0xb2, 0x72, 0xf2,
0x0a, 0x8a, 0x4a, 0xca, 0x2a, 0xaa, 0x6a, 0xea, 0x1a, 0x9a, 0x5a, 0xda, 0x3a, 0xba, 0x7a, 0xfa,
0x06, 0x86, 0x46, 0xc6, 0x26, 0xa6, 0x66, 0xe6, 0x16, 0x96, 0x56, 0xd6, 0x36, 0xb6, 0x76, 0xf6,
0x0e, 0x8e, 0x4e, 0xce, 0x2e, 0xae, 0x6e, 0xee, 0x1e, 0x9e, 0x5e, 0xde, 0x3e, 0xbe, 0x7e, 0xfe,
0x01, 0x81, 0x41, 0xc1, 0x21, 0xa1, 0x61, 0xe1, 0x11, 0x91, 0x51, 0xd1, 0x31, 0xb1, 0x71, 0xf1,
0x09, 0x89, 0x49, 0xc9, 0x29, 0xa9, 0x69, 0xe9, 0x19, 0x99, 0x59, 0xd9, 0x39, 0xb9, 0x79, 0xf9,
0x05, 0x85, 0x45, 0xc5, 0x25, 0xa5, 0x65, 0xe5, 0x15, 0x95, 0x55, 0xd5, 0x35, 0xb5, 0x75, 0xf5,
0x0d, 0x8d, 0x4d, 0xcd, 0x2d, 0xad, 0x6d, 0xed, 0x1d, 0x9d, 0x5d, 0xdd, 0x3d, 0xbd, 0x7d, 0xfd,
0x03, 0x83, 0x43, 0xc3, 0x23, 0xa3, 0x63, 0xe3, 0x13, 0x93, 0x53, 0xd3, 0x33, 0xb3, 0x73, 0xf3,
0x0b, 0x8b, 0x4b, 0xcb, 0x2b, 0xab, 0x6b, 0xeb, 0x1b, 0x9b, 0x5b, 0xdb, 0x3b, 0xbb, 0x7b, 0xfb,
0x07, 0x87, 0x47, 0xc7, 0x27, 0xa7, 0x67, 0xe7, 0x17, 0x97, 0x57, 0xd7, 0x37, 0xb7, 0x77, 0xf7,
0x0f, 0x8f, 0x4f, 0xcf, 0x2f, 0xaf, 0x6f, 0xef, 0x1f, 0x9f, 0x5f, 0xdf, 0x3f, 0xbf, 0x7f, 0xff,
};
static uint8_t bitrev8_core(uint8_t byte) { return byte_rev_table[byte]; }
static uint16_t bitrev16_core(uint16_t x) {
    return (uint16_t)((bitrev8_core(x & 0xff) << 8) | bitrev8_core(x >> 8));
}
static uint32_t bitrev32_core(uint32_t x) {
    return ((uint32_t)bitrev16_core(x & 0xffff) << 16) | bitrev16_core(x >> 16);
}

/* ---- base64 (verbatim, all three variants) ---- */
#define B64_STD 0
#define B64_URLSAFE 1
#define B64_IMAP 2

static const char *const b64_tables[3] = {
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/",
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_",
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+,",
};

/* reverse maps built at init instead of macro-generated — same content:
 * 'A'-'Z'->0-25, 'a'-'z'->26-51, '0'-'9'->52-61, ch62->62, ch63->63, else -1 */
static int8_t b64_rev_maps[3][256];
static int b64_rev_init_done = 0;
static void b64_init_rev(void) {
    if (b64_rev_init_done) return;
    static const char ch62[3] = {'+', '-', '+'};
    static const char ch63[3] = {'/', '_', ','};
    for (int v = 0; v < 3; v++)
        for (int i = 0; i < 256; i++) {
            int8_t m = -1;
            if (i >= 'A' && i <= 'Z') m = (int8_t)(i - 'A');
            else if (i >= 'a' && i <= 'z') m = (int8_t)(i - 'a' + 26);
            else if (i >= '0' && i <= '9') m = (int8_t)(i - '0' + 52);
            else if (i == ch62[v]) m = 62;
            else if (i == ch63[v]) m = 63;
            b64_rev_maps[v][i] = m;
        }
    b64_rev_init_done = 1;
}

/* verbatim shape: base64_encode */
static int base64_encode_core(const uint8_t *src, int srclen, char *dst,
                              int padding, int variant) {
    uint32_t ac = 0;
    int outlen = 0;
    const char *base64_table = b64_tables[variant];

    while (srclen >= 3) {
        ac = (uint32_t)src[0] << 16 | (uint32_t)src[1] << 8 | src[2];
        dst[outlen++] = base64_table[ac >> 18];
        dst[outlen++] = base64_table[(ac >> 12) & 0x3f];
        dst[outlen++] = base64_table[(ac >> 6) & 0x3f];
        dst[outlen++] = base64_table[ac & 0x3f];
        src += 3;
        srclen -= 3;
    }

    switch (srclen) {
    case 2:
        ac = (uint32_t)src[0] << 16 | (uint32_t)src[1] << 8;
        dst[outlen++] = base64_table[ac >> 18];
        dst[outlen++] = base64_table[(ac >> 12) & 0x3f];
        dst[outlen++] = base64_table[(ac >> 6) & 0x3f];
        if (padding)
            dst[outlen++] = '=';
        break;
    case 1:
        ac = (uint32_t)src[0] << 16;
        dst[outlen++] = base64_table[ac >> 18];
        dst[outlen++] = base64_table[(ac >> 12) & 0x3f];
        if (padding) {
            dst[outlen++] = '=';
            dst[outlen++] = '=';
        }
        break;
    }
    return outlen;
}

/* verbatim shape: base64_decode — sign-bit error detection + the
 * bit-mask validity checks (unused low bits must be zero) */
static int base64_decode_core(const char *src, int srclen, uint8_t *dst,
                              int padding, int variant) {
    int outlen = 0;
    int8_t input[4];
    int32_t val;
    const uint8_t *s = (const uint8_t *)src;
    const int8_t *rev = b64_rev_maps[variant];

    while (srclen >= 4) {
        input[0] = rev[s[0]];
        input[1] = rev[s[1]];
        input[2] = rev[s[2]];
        input[3] = rev[s[3]];

        val = (int32_t)input[0] << 18 | (int32_t)input[1] << 12 |
              (int32_t)input[2] << 6 | (int32_t)input[3];

        if (val < 0) {
            if (!padding || srclen != 4 || s[3] != '=')
                return -1;
            padding = 0;
            srclen = s[2] == '=' ? 2 : 3;
            break;
        }

        dst[outlen++] = (uint8_t)(val >> 16);
        dst[outlen++] = (uint8_t)(val >> 8);
        dst[outlen++] = (uint8_t)val;

        s += 4;
        srclen -= 4;
    }

    if (!srclen)
        return outlen;
    if (padding || srclen == 1)
        return -1;

    val = ((int32_t)rev[s[0]] << 12) | ((int32_t)rev[s[1]] << 6);

    if (srclen == 2) {
        if (val & (int32_t)0x800003ff)
            return -1;
        dst[outlen++] = (uint8_t)(val >> 10);
    } else {
        val |= rev[s[2]];
        if (val & (int32_t)0x80000003)
            return -1;
        dst[outlen++] = (uint8_t)(val >> 10);
        dst[outlen++] = (uint8_t)(val >> 2);
    }
    return outlen;
}
#endif
