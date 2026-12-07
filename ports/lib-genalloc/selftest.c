/* Invariant selftest for lib-genalloc — hand-built pools must alloc/free/
   query exactly per upstream semantics, independent of digest parity. */
#include <stdio.h>
#include <string.h>
#include <stdint.h>
#include <stdlib.h>
#include <malloc.h>
#include "wrappers.c"

static int fails = 0;
#define CHK(c) do{ if(!(c)){ printf("FAIL %d: %s\n", __LINE__, #c); fails++; } }while(0)

#define VIRT 0x100000UL

int main(void) {
    /* 1. basic first-fit alloc/free on order-0 pool */
    {
        struct gen_pool *p = gen_pool_create(0, -1);
        CHK(p != NULL);
        size_t csz = 1024;
        void *buf = memalign(64, csz);
        CHK(buf != NULL);
        CHK(gen_pool_add(p, (unsigned long)buf, csz, -1) == 0);
        unsigned long a1 = gen_pool_alloc(p, 100);
        CHK(a1 == (unsigned long)buf);
        CHK(gen_pool_avail(p) == csz - 100);
        unsigned long a2 = gen_pool_alloc(p, 100);
        CHK(a2 == (unsigned long)buf + 100);
        gen_pool_free(p, a1, 100);
        CHK(gen_pool_avail(p) == csz - 100);
        unsigned long a3 = gen_pool_alloc(p, 100);
        CHK(a3 == (unsigned long)buf); /* first-fit reuses lowest hole */
        /* outstanding: a2(100@100), a3(100@0) -> free all, destroy */
        gen_pool_free(p, a2, 100);
        gen_pool_free(p, a3, 100);
        CHK(gen_pool_avail(p) == csz);
        gen_pool_destroy(p);
        free(buf);
    }
    /* 2. order=4 (16B units): charging rounds up to unit */
    {
        struct gen_pool *p = gen_pool_create(4, -1);
        void *buf = memalign(64, 256);
        gen_pool_add(p, (unsigned long)buf, 256, -1);
        unsigned long a = gen_pool_alloc(p, 20);
        CHK(a == (unsigned long)buf);
        CHK(gen_pool_avail(p) == 256 - 32); /* 20 -> 2 units = 32 */
        gen_pool_free(p, a, 20);
        CHK(gen_pool_avail(p) == 256);
        gen_pool_destroy(p);
        free(buf);
    }
    /* 3. alloc 0 and oversized fail; virt_to_phys/has_addr */
    {
        struct gen_pool *p = gen_pool_create(0, -1);
        void *buf = memalign(64, 512);
        phys_addr_t phys = 0xdead0000;
        CHK(gen_pool_add_owner(p, (unsigned long)buf, phys, 512, -1,
                               (void *)0x5150) == 0);
        CHK(gen_pool_alloc(p, 0) == 0);
        CHK(gen_pool_alloc(p, 4096) == 0);
        unsigned long a = gen_pool_alloc(p, 64);
        CHK(a == (unsigned long)buf);
        CHK(gen_pool_virt_to_phys(p, a) == phys);
        CHK(gen_pool_virt_to_phys(p, a + 63) == phys + 63);
        CHK(gen_pool_virt_to_phys(p, (unsigned long)buf + 512) == (phys_addr_t)-1);
        CHK(gen_pool_has_addr(p, a, 64));
        CHK(!gen_pool_has_addr(p, a, 513)); /* a+512 > chunk end -> false */
        CHK(gen_pool_has_addr(p, a + 400, 100)); /* 400+99=499 <= 511 -> inside */
        CHK(!gen_pool_has_addr(p, a + 400, 200)); /* 599 > 511 -> false */
        /* owner retrieval */
        void *owner = NULL;
        gen_pool_free_owner(p, a, 64, &owner);
        CHK(owner == (void *)0x5150);
        gen_pool_destroy(p);
        free(buf);
    }
    /* 4. best_fit picks smallest sufficient hole; first_fit lowest */
    {
        struct gen_pool *p = gen_pool_create(0, -1);
        void *buf = memalign(64, 1024);
        gen_pool_add(p, (unsigned long)buf, 1024, -1);
        /* carve holes: alloc 100@0, 500@100, 100@600 leaves holes
           [700..1023]=324 and we want a 200 alloc -> best_fit takes 324-hole
           at 700? first_fit also 700 (only hole). Make two holes instead. */
        unsigned long a1 = gen_pool_alloc(p, 100);   /* @0 */
        unsigned long a2 = gen_pool_alloc(p, 500);   /* @100 */
        unsigned long a3 = gen_pool_alloc(p, 324);   /* @600..923 */
        /* holes: [924..1023]=100 */
        gen_pool_free(p, a2, 500);                    /* hole @100..599 =500 */
        /* now holes: 500@100 and 100@924. alloc 50 -> best_fit picks 100@924,
           first_fit picks 100@100 */
        unsigned long b1 = gen_pool_alloc_algo(p, 50, gen_pool_best_fit, NULL);
        CHK(b1 == (unsigned long)buf + 924);
        unsigned long b2 = gen_pool_alloc_algo(p, 50, gen_pool_first_fit, NULL);
        CHK(b2 == (unsigned long)buf + 100);
        /* cleanup */
        gen_pool_free(p, a1, 100); gen_pool_free(p, b2, 50);
        gen_pool_free(p, a3, 324); gen_pool_free(p, b1, 50);
        gen_pool_destroy(p);
        free(buf);
    }
    /* 5. first_fit_align: 64B alignment on order-0 pool */
    {
        struct gen_pool *p = gen_pool_create(0, -1);
        void *buf = memalign(64, 512);
        gen_pool_add(p, (unsigned long)buf, 512, -1);
        /* occupy first 8 bytes so aligned alloc must skip to 64 */
        unsigned long pre = gen_pool_alloc(p, 8);
        CHK(pre == (unsigned long)buf);
        struct genpool_data_align da = { .align = 64 };
        unsigned long a = gen_pool_alloc_algo(p, 16, gen_pool_first_fit_align, &da);
        CHK(a != 0);
        CHK(a % 64 == 0 || ((a - (unsigned long)buf) % 64 == 0));
        /* offset within chunk must be multiple of 64 given buf 64-aligned */
        CHK(((a - (unsigned long)buf) % 64) == 0);
        gen_pool_free(p, pre, 8);
        gen_pool_free(p, a, 16);
        gen_pool_destroy(p);
        free(buf);
    }
    /* 6. fixed_alloc reserves at offset; dma_alloc + zalloc zero memory */
    {
        struct gen_pool *p = gen_pool_create(0, -1);
        void *buf = memalign(64, 1024);
        memset(buf, 0xAA, 1024);
        gen_pool_add(p, (unsigned long)buf, 1024, -1);
        struct genpool_data_fixed df = { .offset = 256 };
        unsigned long a = gen_pool_alloc_algo(p, 32, gen_pool_fixed_alloc, &df);
        CHK(a == (unsigned long)buf + 256);
        /* second fixed alloc same offset must fail (bits taken) */
        unsigned long a2 = gen_pool_alloc_algo(p, 32, gen_pool_fixed_alloc, &df);
        CHK(a2 == 0);
        /* dma_zalloc returns phys via dma out-param and zeroes memory */
        dma_addr_t dma = 0;
        unsigned long z = (unsigned long)gen_pool_dma_zalloc(p, 16, &dma);
        CHK(z != 0);
        CHK(((unsigned char *)z)[0] == 0 && ((unsigned char *)z)[15] == 0);
        /* the pre-0xAA region at z was memset */
        gen_pool_free(p, a, 32);
        gen_pool_free(p, z, 16);
        /* misaligned fixed offset -> WARN + fail */
        struct gen_pool *p2 = gen_pool_create(4, -1); /* 16B units */
        void *buf2 = memalign(64, 256);
        gen_pool_add(p2, (unsigned long)buf2, 256, -1);
        struct genpool_data_fixed df2 = { .offset = 8 }; /* not mult of 16 */
        unsigned long f = gen_pool_alloc_algo(p2, 16, gen_pool_fixed_alloc, &df2);
        CHK(f == 0);
        gen_pool_destroy(p2);
        free(buf2);
        gen_pool_destroy(p);
        free(buf);
    }
    /* 7. multi-chunk pool: alloc picks first chunk with room; virt_to_phys
       across chunks; has_addr spanning rejected */
    {
        struct gen_pool *p = gen_pool_create(0, -1);
        void *b1 = memalign(64, 128);
        void *b2 = memalign(64, 128);
        gen_pool_add_owner(p, (unsigned long)b1, 0x1000, 128, -1, (void *)1);
        gen_pool_add_owner(p, (unsigned long)b2, 0x2000, 128, -1, (void *)2);
        /* list order: b2 chunk is head (prepended) -> alloc lands in b2 first */
        unsigned long a = gen_pool_alloc(p, 64);
        CHK(a == (unsigned long)b2);
        CHK(gen_pool_virt_to_phys(p, a) == 0x2000);
        unsigned long b = gen_pool_alloc(p, 64);
        CHK(b == (unsigned long)b2 + 64);
        /* b2 full (128); next alloc -> b1 */
        unsigned long c = gen_pool_alloc(p, 64);
        CHK(c == (unsigned long)b1);
        CHK(gen_pool_virt_to_phys(p, c) == 0x1000);
        /* has_addr must not span chunks */
        CHK(!gen_pool_has_addr(p, (unsigned long)b2 + 64, 128));
        CHK(gen_pool_has_addr(p, (unsigned long)b1, 128));
        /* for_each_chunk sees 2 chunks, newest first */
        chunk_count_sum = 0; chunk_avail_sum = 0;
        gen_pool_for_each_chunk(p, chunk_cb, NULL);
        CHK(chunk_count_sum == 2);
        /* avail: b2 0 left, b1 64 left */
        CHK(gen_pool_avail(p) == 64);
        CHK(gen_pool_size(p) == 256);
        gen_pool_free(p, a, 64); gen_pool_free(p, b, 64);
        gen_pool_free(p, c, 64);
        gen_pool_destroy(p);
        free(b1); free(b2);
    }
    /* 8. set_algo NULL resets to first_fit; order_align algo */
    {
        struct gen_pool *p = gen_pool_create(0, -1);
        void *buf = memalign(64, 512);
        gen_pool_add(p, (unsigned long)buf, 512, -1);
        gen_pool_set_algo(p, gen_pool_best_fit, NULL);
        CHK(p->algo == gen_pool_best_fit);
        gen_pool_set_algo(p, NULL, NULL);
        CHK(p->algo == gen_pool_first_fit);
        unsigned long a = gen_pool_alloc(p, 100);
        CHK(a == (unsigned long)buf);
        /* first_fit_order_align: nr=100 -> align to 128 boundary */
        struct gen_pool *p2 = gen_pool_create(0, -1);
        void *buf2 = memalign(64, 1024);
        gen_pool_add(p2, (unsigned long)buf2, 1024, -1);
        unsigned long pre = gen_pool_alloc(p2, 10); /* @0..9 */
        unsigned long oa = gen_pool_alloc_algo(p2, 100, gen_pool_first_fit_order_align, NULL);
        /* roundup_pow2(100)=128 -> next 128-aligned free bit after hole @10.. */
        CHK(oa != 0);
        CHK(((oa - (unsigned long)buf2) % 128) == 0);
        gen_pool_free(p2, pre, 10);
        gen_pool_free(p2, oa, 100);
        gen_pool_destroy(p2);
        free(buf2);
        gen_pool_free(p, a, 100);
        gen_pool_destroy(p);
        free(buf);
    }
    /* 9. dma_alloc_algo explicit + dma_alloc_align path */
    {
        struct gen_pool *p = gen_pool_create(0, -1);
        void *buf = memalign(64, 512);
        gen_pool_add(p, (unsigned long)buf, 512, -1);
        dma_addr_t dma = 0;
        void *v = gen_pool_dma_alloc_align(p, 32, &dma, 64);
        CHK(v != NULL);
        CHK((((unsigned long)v - (unsigned long)buf) % 64) == 0);
        /* dma = phys + offset; phys was -1 (gen_pool_add) -> dma = -1+off */
        CHK(dma == (dma_addr_t)-1 + ((unsigned long)v - (unsigned long)buf));
        gen_pool_free(p, (unsigned long)v, 32);
        gen_pool_destroy(p);
        free(buf);
    }
    if (fails == 0)
        printf("SELFTEST PASS\n");
    else
        printf("SELFTEST FAIL %d\n", fails);
    return fails;
}
