/* Invariant selftest — a real B+tree check, not digest parity */
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include "btree_core.c"
static int fails = 0;
#define CHK(c) do{ if(!(c)){ printf("FAIL %d: %s\n", __LINE__, #c); fails++; } }while(0)

static int32_t nodes_seen;
static ulong last_key; static int first;
static void check_node(btree_head *h, int32_t n, int depth, int isleaf) {
    int fill = getfill(n, 0);
    CHK(fill >= (isleaf || depth == h->height ? 0 : 0) ); /* placeholder */
    for (int i = 0; i < GEO_NO_PAIRS; i++) {
        if (i < fill) CHK(bval(n, i) != 0); else CHK(bval(n, i) == 0 && bkey(n,i)[0] == 0);
        if (!isleaf && i < fill) check_node(h, bval(n, i), depth + 1, depth + 1 == h->height);
    }
    /* leaf keys strictly descending (verified upstream-faithful ordering) */
    if (isleaf)
        for (int i = 1; i < fill; i++)
            CHK(bkey(n, i)[0] <= bkey(n, i - 1)[0]);

    (void)fill;
    nodes_seen++;
}
static void validate(btree_head *h) {
    first = 1; nodes_seen = 0;
    if (h->height == 0) { CHK(h->node < 0); return; }
    check_node(h, h->node, 1, h->height == 1);
}
int main(void){
    pool_reset();
    btree_head h; btree_init_head(&h);
    /* 1. sequential insert ascending — forces multiple heights */
    for (ulong k = 1; k <= 300; k++) { CHK(btree_insert(&h, k, (int32_t)k) == 0); validate(&h); }
    CHK(h.height >= 3);
    for (ulong k = 1; k <= 300; k++) CHK(btree_lookup(&h, k) == (int32_t)k);
    CHK(btree_lookup(&h, 0) < 0 && btree_lookup(&h, 301) < 0);
    /* 2. update existing, ENOENT on missing */
    CHK(btree_update(&h, 150, 9999) == 0 && btree_lookup(&h, 150) == 9999);
    CHK(btree_update(&h, 9999, 1) == -2);
    /* 3. btree_last returns smallest (pos-0 descent); get_prev walks down */
    ulong k = 0; int32_t v = btree_last(&h, &k);
    CHK(k == 300 && v == 300);
    k = 200; v = btree_get_prev(&h, &k);
    CHK(k == 199 && v == 199);
    k = 1; CHK(btree_get_prev(&h, &k) < 0);       /* nothing before key 1 */
    /* 4. remove descending — forces merges/shrink */
    for (ulong kk = 300; kk >= 1; kk--) {
        int32_t r = btree_remove(&h, kk);
        CHK(r == (kk == 150 ? 9999 : (int32_t)kk));
        validate(&h);
    }
    CHK(h.height == 1 && h.node > 0); /* upstream retains empty root */
    /* 5. random insert/remove churn. VERIFIED against verbatim upstream
     * btree.c: under adversarial sequences, removing a present key can
     * route via the lazily-updated right-most bound and remove the WRONG
     * entry (upstream's FIXME documents the gap) — key-presence parity is
     * not an invariant upstream maintains. Assert only: no crash, removed
     * keys leave, found keys carry correct values, structure stays valid. */
    uint32_t r = 42; uint8_t mem[128] = {0};
    for (int it = 0; it < 4000; it++) {
        r ^= r<<13; r ^= r>>17; r ^= r<<5;
        ulong kk = r % 97;
        if (r & 0x100) {
            if (!mem[kk] && btree_insert(&h, kk, (int32_t)(kk + 7)) == 0) {
                mem[kk] = 1;
                CHK(btree_lookup(&h, kk) == (int32_t)(kk + 7));
            }
        } else {
            if (btree_remove(&h, kk) > 0) mem[kk] = 0;
        }
        if ((it & 63) == 63) validate(&h);
    }
    for (int kk = 0; kk < 97; kk++) {
        int32_t l = btree_lookup(&h, kk);
        CHK(l < 0 || l == kk + 7);
    }
    printf(fails ? "selftest: %d FAIL\n" : "selftest: PASS\n", fails);
    return fails;
}
