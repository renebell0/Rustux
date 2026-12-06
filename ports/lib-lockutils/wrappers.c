#include <stdint.h>
#include <string.h>
#include "lockutils_core.c"
static uint64_t D;
static void mix(uint64_t v){ D ^= v + 0x9e3779b97f4a7c15ULL + (D<<6) + (D>>2); }
static uint32_t R;
static uint32_t xr(void){ R ^= R<<13; R ^= R>>17; R ^= R<<5; return R; }

/* sel: 0=dec_and_lock,1=irqsave+raw variants,2=bucket_locks sizing,
   3=fuzz interleaved; n=cases; seed=prng; spare=alloc fail pct for sel>=2 */
int64_t wrap_lockutils(int64_t sel, int64_t n, int64_t seed, int64_t spare) {
    D = 0xcbf29ce484222325ULL; R = (uint32_t)seed | 1; XR = &R;
    alloc_fail_pct = (int)spare;
    static spinlock_t arena[1024];
    locks_arr = arena; locks_cap = 1024;
    int ncase = (int)(n < 0 ? -(n % 32) : n % 32);
    mix(sel); mix(ncase);
    for (int i = 0; i < ncase; i++) {
        switch (sel) {
        case 0: { /* dec_and_lock from boundary counts */
            static const int32_t starts[] = {0,1,2,3,-1,-2,7,INT32_MIN,100,-100};
            atomic_t a = starts[i % 10];
            spinlock_t l = 0;
            int r = atomic_dec_and_lock(&a, &l);
            mix((uint32_t)r); mix((uint32_t)a); mix(l);
            /* second call on the same counter when not locked */
            if (!r) { r = atomic_dec_and_lock(&a, &l); mix((uint32_t)r); mix((uint32_t)a); mix(l); }
            break; }
        case 1: { /* irqsave + raw variants, same boundary walk */
            atomic_t a = (int32_t)(xr() % 5) - 1;
            spinlock_t l = 0; unsigned long f = 0;
            int r = _atomic_dec_and_lock_irqsave(&a, &l, &f);
            mix((uint32_t)r); mix((uint32_t)a); mix((uint32_t)f); mix(l);
            atomic_t b = (int32_t)(xr() % 3);
            r = atomic_dec_and_raw_lock(&b, &l);
            mix((uint32_t)r); mix((uint32_t)b); mix(l);
            atomic_t c = (int32_t)(xr() % 3);
            r = _atomic_dec_and_raw_lock_irqsave(&c, &l, &f);
            mix((uint32_t)r); mix((uint32_t)c); mix(l);
            break; }
        case 2: { /* bucket_locks sizing grid */
            set_nr_pcpus(1 + xr() % 128);
            spinlock_t *locks = NULL; unsigned int mask = 0;
            size_t max_size = (size_t)(xr() % 512);
            unsigned int mult = xr() % 4;
            int r = __alloc_bucket_spinlocks(&locks, &mask, max_size, mult);
            mix((uint32_t)r); mix(mask);
            if (!r) {
                unsigned int size = mask + 1;
                mix(size);
                for (unsigned int j = 0; j < size && j < 1024; j++) mix(locks[j]);
            }
            break; }
        default: { /* fuzz: interleave counter ops and bucket allocs */
            atomic_t a = (int32_t)(xr() % 20) - 5;
            spinlock_t l = 0; unsigned long f = 0;
            int k = (int)(xr() % 8) + 1;
            for (int j = 0; j < k; j++) {
                int r;
                switch (xr() % 4) {
                case 0: r = atomic_dec_and_lock(&a, &l); break;
                case 1: r = _atomic_dec_and_lock_irqsave(&a, &l, &f); break;
                case 2: r = atomic_dec_and_raw_lock(&a, &l); break;
                default: r = _atomic_dec_and_raw_lock_irqsave(&a, &l, &f); break;
                }
                mix((uint32_t)r); mix((uint32_t)a); mix(l);
            }
            set_nr_pcpus(1 + xr() % 96);
            spinlock_t *locks = NULL; unsigned int mask = 0;
            int r = __alloc_bucket_spinlocks(&locks, &mask, xr() % 256, xr() % 3);
            mix((uint32_t)r); mix(mask);
            break; }
        }
    }
    return (int64_t)D;
}
