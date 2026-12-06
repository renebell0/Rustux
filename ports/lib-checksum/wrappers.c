#include <stdint.h>
#include "checksum_core.c"
static uint64_t D;
static void mix(uint64_t v){ D ^= v + 0x9e3779b97f4a7c15ULL + (D<<6) + (D>>2); }
static uint32_t R;
static uint32_t xr(void){ R ^= R<<13; R ^= R>>17; R ^= R<<5; return R; }

static unsigned char buf[512];

/* sel: 0=directed do_csum alignment ladder, 1=csum_partial chains,
   2=ip_fast_csum/ip_compute_csum on pseudo-headers, 3=csum_tcpudp_nofold,
   4=fuzz all; n=iterations; seed=prng; spare=buf-fill pattern */
int64_t wrap_checksum(int64_t sel, int64_t n, int64_t seed, int64_t spare) {
    D = 0xcbf29ce484222325ULL; R = (uint32_t)seed | 1;
    int ncase = (int)(n < 0 ? -(n % 16) : n % 16);
    mix(sel); mix(ncase);
    for (int i = 0; i < ncase; i++) {
        switch (sel) {
        case 0: { /* directed: every alignment/length combo 0..17 */
            for (int off = 0; off < 8; off++) {
                for (int len = 0; len <= 17; len++) {
                    for (int k = 0; k < len + off + 4 && k < 512; k++)
                        buf[k] = (unsigned char)(xr());
                    mix(do_csum(buf + off, len));
                }
            }
            break; }
        case 1: { /* csum_partial chains: fold sums over segments */
            for (int k = 0; k < 512; k++) buf[k] = (unsigned char)(xr());
            uint32_t acc = (uint32_t)spare;
            for (int off = 0; off < 480; off += 1 + xr() % 64) {
                int len = 1 + xr() % 64;
                if (off + len > 512) break;
                acc = csum_partial(buf + off, len, acc);
                mix(acc);
            }
            break; }
        case 2: { /* ip_fast_csum + ip_compute_csum on header-like buffers */
            for (int k = 0; k < 64; k++) buf[k] = (unsigned char)(k < 4 ? 0x45 : xr());
            for (unsigned ihl = 0; ihl <= 15; ihl++)
                mix(ip_fast_csum(buf, ihl));
            for (int len = -2; len <= 40; len++)
                mix(ip_compute_csum(buf, len));
            break; }
        case 3: { /* csum_tcpudp_nofold: pseudo-header arithmetic */
            for (int k = 0; k < 8; k++) mix(csum_tcpudp_nofold(
                xr(), xr(), xr(), (unsigned char)(xr()), xr()));
            break; }
        default: { /* fuzz all */
            for (int k = 0; k < 512; k++)
                buf[k] = (unsigned char)((spare == 0) ? xr() : (spare + k));
            int off = (int)(xr() % 8);
            int len = (int)(xr() % 200) - 4;
            if (off + len > 512) len = 512 - off;
            mix(do_csum(buf + off, len));
            mix(csum_partial(buf + off, len > 0 ? len : 0, xr()));
            mix(ip_fast_csum(buf, xr() % 16));
            mix(ip_compute_csum(buf, len));
            mix(csum_tcpudp_nofold(xr(), xr(), xr(), (unsigned char)(xr()), xr()));
            break; }
        }
    }
    return (int64_t)D;
}
