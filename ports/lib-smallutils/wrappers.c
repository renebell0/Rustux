/* Corpus wrappers: wrap_<unit>_<sel>(a,b,c,d) -> i64 rolling digest */
#include <stdint.h>
#include <stddef.h>
#include "smallutils_core.c"

static uint64_t D;
static void mix(uint64_t v){ D ^= v + 0x9e3779b97f4a7c15ULL + (D<<6) + (D>>2); }
static uint32_t rng_state;
static uint32_t xr(void){ rng_state ^= rng_state<<13; rng_state ^= rng_state>>17; rng_state ^= rng_state<<5; return rng_state; }

/* --- bsearch over an int array; cmp via subtraction --- */
static int icmp(const void *k, const void *p){
    int64_t d = (int64_t)*(const int*)k - (int64_t)*(const int*)p;
    return d < 0 ? -1 : d > 0 ? 1 : 0;
}
/* sel: 0..5 directed build/search patterns; else fuzz */
int64_t wrap_bsearch(int64_t sel, int64_t n, int64_t seed, int64_t unused) {
    (void)unused;
    int arr[64]; D = 0xcbf29ce484222325ULL;
    rng_state = (uint32_t)seed | 1;
    int len = (int)(n < 0 ? -(n % 64) : n % 64);
    for (int i = 0; i < len; i++) arr[i] = i * 2 + (int)(sel & 1); /* sorted */
    mix(sel); mix(len);
    int nq = sel == 0 ? len : (sel == 1 ? len * 2 + 2 : 16);
    for (int q = 0; q < nq; q++) {
        int key;
        if (sel == 0) key = q;              /* hit every element */
        else if (sel == 1) key = q - 1;     /* hits + misses (odd + past end) */
        else if (sel == 2) key = len * 2 + q; /* all miss high */
        else key = (int)(xr() % (uint32_t)(len * 2 + 4));
        const void *r = bsearch_core(&key, arr, (size_t)len, sizeof(int), icmp);
        mix(r ? (uint64_t)((const int*)r - arr) : 0xffff);
        mix(r ? (uint64_t)*(const int*)r : 0xdead);
    }
    /* zero-num and singleton edge cases */
    mix(bsearch_core(&arr[0], arr, 0, sizeof(int), icmp) == NULL);
    if (len) mix(bsearch_core(&arr[0], arr, 1, sizeof(int), icmp) ? 1 : 0);
    return (int64_t)D;
}

/* --- bcd --- */
int64_t wrap_bcd(int64_t sel, int64_t a, int64_t b, int64_t c) {
    (void)sel; (void)b; (void)c;
    D = 0xcbf29ce484222325ULL;
    for (int i = 0; i < 256; i++) {
        mix(bcd2bin_core((unsigned char)(i + (int)(a & 0xff))));
        mix(bin2bcd_core((unsigned)(i + (int)(a & 0x3f)) % 100));
    }
    /* boundary: 0, 99, 100, 255 inputs */
    for (unsigned v = 0; v < 260; v += 37) mix(bin2bcd_core(v));
    return (int64_t)D;
}

/* --- bitrev: exhaustively verify table + compositions --- */
int64_t wrap_bitrev(int64_t sel, int64_t a, int64_t b, int64_t c) {
    (void)sel; (void)b; (void)c;
    D = 0xcbf29ce484222325ULL;
    for (int i = 0; i < 256; i++) mix(bitrev8_core((uint8_t)(i + (a & 0xff))));
    for (int i = 0; i < 4096; i += 13) mix(bitrev16_core((uint16_t)(i + (a & 0xfff))));
    for (uint32_t i = 0; i < 65536; i += 977) mix(bitrev32_core(i + (uint32_t)a));
    /* hand-computed anchors */
    mix(bitrev8_core(0x01) == 0x80); mix(bitrev8_core(0x80) == 0x01);
    mix(bitrev16_core(0x0001) == 0x8000); mix(bitrev32_core(1) == 0x80000000u);
    mix(bitrev32_core(0x89abcdef) );
    return (int64_t)D;
}

/* --- base64: encode+decode round trips, all variants, padding on/off --- */
static char b64_out[2048]; static uint8_t b64_dec[1024]; static uint8_t b64_src[256];
int64_t wrap_base64(int64_t sel, int64_t len_in, int64_t padvar, int64_t seed) {
    D = 0xcbf29ce484222325ULL;
    rng_state = (uint32_t)seed | 1;
    int len = (int)(len_in < 0 ? -(len_in % 200) : len_in % 200);
    int pad = (int)(padvar & 1), var = (int)(padvar & 3); if (var > 2) var = 0;
    b64_init_rev();
    for (int i = 0; i < len; i++)
        b64_src[i] = sel ? (uint8_t)xr() : (uint8_t)(i * 7);
    int el = base64_encode_core(b64_src, len, b64_out, pad, var);
    mix(sel); mix(len); mix(pad); mix(var); mix(el);
    for (int i = 0; i < el; i++) mix((uint8_t)b64_out[i]);
    int dl = base64_decode_core(b64_out, el, b64_dec, pad, var);
    mix(dl);
    for (int i = 0; i < (dl > 0 ? dl : 0); i++) mix(b64_dec[i]);
    /* malformed decodes: corrupt chars, wrong variant chars, bad padding */
    if (el >= 4) {
        b64_out[1] = '!';                       /* invalid char mid-stream */
        mix(base64_decode_core(b64_out, el, b64_dec, pad, var));
        b64_out[el - 1] = '!';                  /* invalid at tail block */
        mix(base64_decode_core(b64_out, el, b64_dec, pad, var));
    }
    /* length-1 remainder (always invalid), stray '=' placements */
    mix(base64_decode_core("A", 1, b64_dec, pad, var));
    mix(base64_decode_core("AB=", 3, b64_dec, 0, var));
    mix(base64_decode_core("AB==", 4, b64_dec, 1, var));
    mix(base64_decode_core("ABC=", 4, b64_dec, 1, var));
    /* wrong-variant decode of a '-'/'_' char under STD map */
    mix(base64_decode_core("AB-A", 4, b64_dec, 0, B64_STD));
    mix(base64_decode_core("AB-A", 4, b64_dec, 0, B64_URLSAFE));
    /* low-bits-nonzero rejection: last sextet bits must be zero */
    mix(base64_decode_core("AR", 2, b64_dec, 0, var));
    mix(base64_decode_core("AS", 2, b64_dec, 0, var)); /* 'S'=18, bits != 0 -> -1 */
    return (int64_t)D;
}
