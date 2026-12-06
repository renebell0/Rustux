#include <stdint.h>
/* Extraction: lib/btree.c, geo32 geometry (keylen=1, no_pairs=8, no_longs=8;
 * node = 16 longs: 8 keys then 8 vals). mempool/gfp distilled: node pool,
 * alloc always succeeds (returns idx or -1 when pool exhausted = -ENOMEM). */
#ifndef BTREE_CORE_C
#define BTREE_CORE_C
#include <stdint.h>
#include <stdbool.h>
#include <string.h>

#define GEO_KEYLEN   1
#define GEO_NO_PAIRS 8
#define GEO_NO_LONGS 8
#define NODE_LONGS   (GEO_NO_LONGS + GEO_NO_PAIRS)   /* 16 */
#define MAX_NODES    512
#define MAX_KEYLEN   1

typedef uint64_t ulong;

typedef struct {
    int32_t node;       /* node index, 0 = NULL (val-0 sentinel) */
    int     height;
} btree_head;

/* ---- node pool (mempool distillation) ---- */
static ulong pool[MAX_NODES][NODE_LONGS];
static int   pool_free[MAX_NODES];
static int   pool_top;
static int   alloc_fails;   /* inject ENOMEM when set */

static int32_t node_alloc(void) {
    if (alloc_fails || pool_top == 0) return 0;
    int32_t n = pool_free[--pool_top];
    memset(pool[n], 0, sizeof(pool[n]));
    return n;
}
static void node_free(int32_t n) { if (n > 0) pool_free[pool_top++] = n; }

static void pool_reset(void) {
    pool_top = 0;
    /* index 0 reserved: val 0 is the NULL sentinel in upstream — a real
     * child pointer to node 0 would read as "empty slot" */
    for (int i = MAX_NODES - 1; i >= 1; i--) pool_free[pool_top++] = i;
}

/* ---- verbatim helpers ---- */
static int longcmp(const ulong *l1, const ulong *l2, int n) {
    for (int i = 0; i < n; i++) {
        if (l1[i] < l2[i]) return -1;
        if (l1[i] > l2[i]) return 1;
    }
    return 0;
}
static void dec_key(ulong *key) {
    for (int i = GEO_KEYLEN - 1; i >= 0; i--) {
        ulong val = key[i];
        key[i] = val - 1;
        if (val) break;
    }
}
static ulong *bkey(int32_t node, int n) { return &pool[node][n * GEO_KEYLEN]; }
static int32_t bval(int32_t node, int n) { return (int32_t)pool[node][GEO_NO_LONGS + n]; }
static void setkey(int32_t node, int n, ulong *key) {
    for (int i = 0; i < GEO_KEYLEN; i++) bkey(node, n)[i] = key[i];
}
static void setval(int32_t node, int n, int32_t val) {
    pool[node][GEO_NO_LONGS + n] = (ulong)val;
}
static void clearpair(int32_t node, int n) {
    for (int i = 0; i < GEO_KEYLEN; i++) bkey(node, n)[i] = 0;
    pool[node][GEO_NO_LONGS + n] = 0;
}
static void btree_init_head(btree_head *h) { h->node = 0; h->height = 0; }

/* vals: model void* as small positive int (val 0 = NULL) */
static int keycmp(int32_t node, int pos, ulong *key) {
    return longcmp(bkey(node, pos), key, GEO_KEYLEN);
}
static int keyzero(ulong *key) {
    for (int i = 0; i < GEO_KEYLEN; i++) if (key[i]) return 0;
    return 1;
}
static int getpos(int32_t node, ulong *key) {
    int i;
    for (i = 0; i < GEO_NO_PAIRS; i++)
        if (keycmp(node, i, key) <= 0) break;
    return i;
}
static int getfill(int32_t node, int start) {
    int i;
    for (i = start; i < GEO_NO_PAIRS; i++)
        if (!bval(node, i)) break;
    return i;
}
static int32_t find_level(btree_head *h, ulong *key, int level) {
    int32_t node = h->node;
    int i, height;
    for (height = h->height; height > level; height--) {
        for (i = 0; i < GEO_NO_PAIRS; i++)
            if (keycmp(node, i, key) <= 0) break;
        if ((i == GEO_NO_PAIRS) || !bval(node, i)) {
            /* right-most key is too large, update it */
            i--;
            setkey(node, i, key);
        }
        node = bval(node, i);
    }
    return node;
}
static int btree_grow(btree_head *h) {
    int32_t node = node_alloc();
    int fill;
    if (!node) return -12;
    if (h->node != 0) {
        fill = getfill(h->node, 0);
        setkey(node, 0, bkey(h->node, fill - 1));
        setval(node, 0, h->node);
    }
    h->node = node;
    h->height++;
    return 0;
}
static void btree_shrink(btree_head *h) {
    int32_t node;
    int fill;
    if (h->height <= 1) return;
    node = h->node;
    fill = getfill(node, 0);
    h->node = bval(node, 0);
    h->height--;
    node_free(node);
}
static int btree_insert_level(btree_head *h, ulong *key, int32_t val, int level) {
    int32_t node;
    int i, pos, fill, err;
    if (h->height < level) {
        err = btree_grow(h);
        if (err) return err;
    }
retry:
    node = find_level(h, key, level);
    pos = getpos(node, key);
    fill = getfill(node, pos);
    if (fill == GEO_NO_PAIRS) {
        /* need to split node */
        int32_t new = node_alloc();
        if (!new) return -12;
        err = btree_insert_level(h, bkey(node, fill / 2 - 1), new, level + 1);
        if (err) { node_free(new); return err; }
        for (i = 0; i < fill / 2; i++) {
            setkey(new, i, bkey(node, i));
            setval(new, i, bval(node, i));
            setkey(node, i, bkey(node, i + fill / 2));
            setval(node, i, bval(node, i + fill / 2));
            clearpair(node, i + fill / 2);
        }
        if (fill & 1) {
            setkey(node, i, bkey(node, fill - 1));
            setval(node, i, bval(node, fill - 1));
            clearpair(node, fill - 1);
        }
        goto retry;
    }
    /* shift and insert */
    for (i = fill; i > pos; i--) {
        setkey(node, i, bkey(node, i - 1));
        setval(node, i, bval(node, i - 1));
    }
    setkey(node, pos, key);
    setval(node, pos, val);
    return 0;
}
static int btree_insert(btree_head *h, ulong key, int32_t val) {
    ulong k[MAX_KEYLEN]; k[0] = key;
    return btree_insert_level(h, k, val, 1);
}
static int32_t btree_lookup_node(btree_head *h, ulong *key) {
    int i, height = h->height;
    int32_t node = h->node;
    if (height == 0) return 0;
    for ( ; height > 1; height--) {
        for (i = 0; i < GEO_NO_PAIRS; i++)
            if (keycmp(node, i, key) <= 0) break;
        if (i == GEO_NO_PAIRS) return 0;
        node = bval(node, i);
        if (!node) return 0;
    }
    return node;
}
static int32_t btree_lookup(btree_head *h, ulong key) {
    int i;
    ulong k[MAX_KEYLEN]; k[0] = key;
    int32_t node = btree_lookup_node(h, k);
    if (!node) return -1;
    for (i = 0; i < GEO_NO_PAIRS; i++)
        if (keycmp(node, i, k) == 0)
            return bval(node, i);
    return -1;
}
static int btree_update(btree_head *h, ulong key, int32_t val) {
    int i;
    ulong k[MAX_KEYLEN]; k[0] = key;
    int32_t node = btree_lookup_node(h, k);
    if (!node) return -2;             /* -ENOENT */
    for (i = 0; i < GEO_NO_PAIRS; i++)
        if (keycmp(node, i, k) == 0) {
            setval(node, i, val);
            return 0;
        }
    return -2;
}
static int32_t btree_last(btree_head *h, ulong *key) {
    int height = h->height;
    int32_t node = h->node;
    if (height == 0) return -1;
    for ( ; height > 1; height--)
        node = bval(node, 0);
    for (int i = 0; i < GEO_KEYLEN; i++) key[i] = bkey(node, 0)[i];
    return bval(node, 0);
}
static int32_t btree_remove_level(btree_head *h, ulong *key, int level);
static void merge_nodes(btree_head *h, int level,
                        int32_t left, int lfill, int32_t right, int rfill,
                        int32_t parent, int lpos) {
    int i;
    for (i = 0; i < rfill; i++) {
        setkey(left, lfill + i, bkey(right, i));
        setval(left, lfill + i, bval(right, i));
    }
    setval(parent, lpos, right);
    setval(parent, lpos + 1, left);
    btree_remove_level(h, bkey(parent, lpos), level + 1);
    node_free(right);
}
static void rebalance(btree_head *h, ulong *key, int level,
                      int32_t child, int fill) {
    int32_t parent, left = -1, right = -1;
    int i, no_left, no_right;
    if (fill == 0) {
        /* empty node — remove it entirely */
        btree_remove_level(h, key, level + 1);
        node_free(child);
        return;
    }
    parent = find_level(h, key, level + 1);
    i = getpos(parent, key);
    if (i > 0) {
        left = bval(parent, i - 1);
        no_left = getfill(left, 0);
        if (fill + no_left <= GEO_NO_PAIRS) {
            merge_nodes(h, level, left, no_left, child, fill, parent, i - 1);
            return;
        }
    }
    if (i + 1 < getfill(parent, i)) {
        right = bval(parent, i + 1);
        no_right = getfill(right, 0);
        if (fill + no_right <= GEO_NO_PAIRS) {
            merge_nodes(h, level, child, fill, right, no_right, parent, i);
            return;
        }
    }
    /* no stealing — "no two neighboring nodes can be merged" invariant */
}
static int32_t btree_remove_level(btree_head *h, ulong *key, int level) {
    int32_t node;
    int i, pos, fill;
    int32_t ret;
    if (level > h->height) {
        h->height = 0;
        h->node = 0;
        return -1;
    }
    node = find_level(h, key, level);
    pos = getpos(node, key);
    fill = getfill(node, pos);
    if ((level == 1) && (keycmp(node, pos, key) != 0))
        return -1;
    ret = bval(node, pos);
    for (i = pos; i < fill - 1; i++) {
        setkey(node, i, bkey(node, i + 1));
        setval(node, i, bval(node, i + 1));
    }
    clearpair(node, fill - 1);
    if (fill - 1 < GEO_NO_PAIRS / 2) {
        if (level < h->height)
            rebalance(h, key, level, node, fill - 1);
        else if (fill - 1 == 1)
            btree_shrink(h);
    }
    return ret;
}
static int32_t btree_remove(btree_head *h, ulong key) {
    ulong k[MAX_KEYLEN]; k[0] = key;
    if (h->height == 0) return -1;
    return btree_remove_level(h, k, 1);
}
static int32_t btree_get_prev(btree_head *h, ulong *key_io) {
    int i, height;
    int32_t node, oldnode;
    ulong *retry_key_p = NULL, retry_key[MAX_KEYLEN], key[MAX_KEYLEN];
    if (keyzero(key_io)) return -1;
    if (h->height == 0) return -1;
    for (i = 0; i < GEO_KEYLEN; i++) key[i] = key_io[i];
retry:
    dec_key(key);
    node = h->node;
    for (height = h->height; height > 1; height--) {
        for (i = 0; i < GEO_NO_PAIRS; i++)
            if (keycmp(node, i, key) <= 0) break;
        if (i == GEO_NO_PAIRS) goto miss;
        oldnode = node;
        node = bval(node, i);
        if (!node) goto miss;
        retry_key_p = bkey(oldnode, i);
        retry_key[0] = retry_key_p[0];
    }
    if (!node) goto miss;
    for (i = 0; i < GEO_NO_PAIRS; i++) {
        if (keycmp(node, i, key) <= 0) {
            if (bval(node, i)) {
                for (int j = 0; j < GEO_KEYLEN; j++) key_io[j] = bkey(node, i)[j];
                return bval(node, i);
            } else goto miss;
        }
    }
miss:
    if (retry_key_p) {
        key[0] = retry_key[0];
        retry_key_p = NULL;
        goto retry;
    }
    return -1;
}
#endif

static uint64_t D;
static void mix(uint64_t v){ D ^= v + 0x9e3779b97f4a7c15ULL + (D<<6) + (D>>2); }
static uint32_t R;
static uint32_t xr(void){ R ^= R<<13; R ^= R>>17; R ^= R<<5; return R; }

static void dump_tree(btree_head *h) {
    mix((uint32_t)h->height); mix((uint32_t)(h->node + 2));
    if (h->node < 0) return;
    /* DFS: mix all node contents — shape + keys + vals */
    int32_t stack[64]; int sp = 0;
    stack[sp++] = h->node; int lvl = h->height;
    /* iterative per-level walk: leaf vals are data, inner vals are nodes */
    for (int l = lvl; l >= 1 && sp; l--) {
        int cnt = sp; int32_t next[64]; int nsp = 0;
        for (int s = 0; s < cnt; s++) {
            int32_t n = stack[s];
            mix(0x9000 + (uint32_t)n);
            for (int i = 0; i < NODE_LONGS; i++) mix(pool[n][i]);
            if (l > 1)
                for (int i = 0; i < GEO_NO_PAIRS; i++)
                    if (bval(n, i) > 0) next[nsp++] = bval(n, i);
        }
        for (int s = 0; s < nsp; s++) stack[s] = next[s];
        sp = nsp;
    }
}
/* ops: 0=insert 1=lookup 2=update 3=remove 4=last 5=get_prev */
int64_t wrap_btree(int64_t sel, int64_t n, int64_t seed, int64_t failpct) {
    static btree_head h;
    D = 0xcbf29ce484222325ULL; R = (uint32_t)seed | 1;
    pool_reset(); btree_init_head(&h); alloc_fails = 0;
    int nn = (int)(n < 0 ? -(n % 200) : n % 200);
    ulong nextval = 1;
    static uint8_t present[66000]; memset(present, 0, sizeof(present));
    mix(sel); mix(nn); mix((uint64_t)failpct);
    for (int i = 0; i < nn; i++) {
        int op = (int)(xr() % 6);
        ulong key;
        switch (sel) {
        case 0: key = (ulong)(xr() % 200); break;          /* dense low keys */
        case 1: key = (ulong)(i * 3); break;               /* ascending */
        case 2: key = (ulong)(1000 - i); break;            /* descending */
        case 3: key = (ulong)(xr() % 64) + 0xffff0000UL; break; /* sparse high */
        default: key = (ulong)(xr() % 4096); break;
        }
        alloc_fails = (failpct > 0 && (int)(xr() % 100) < (int)failpct) ? 1 : 0;
        switch (op) {
        case 0: { int32_t v = (int32_t)(nextval++);
            if (key < 66000 && present[key]) { mix(0xb0b0); break; }  /* callers never dup-insert (BUG_ON) */
            int32_t r = btree_insert(&h, key, v);
            if (r == 0 && key < 66000) present[key] = 1;
            mix((uint32_t)r); mix(key); mix((uint32_t)v); break; }
        case 1: mix((uint32_t)(btree_lookup(&h, key) + 2)); mix(key); break;
        case 2: { int32_t v = (int32_t)(nextval++);
            mix((uint32_t)btree_update(&h, key, v)); mix(key); break; }
        case 3: mix((uint32_t)(btree_remove(&h, key) + 2)); mix(key); break;
        case 4: { ulong k = 0; mix((uint32_t)(btree_last(&h, &k) + 2)); mix(k); break; }
        case 5: { ulong k = key + (ulong)(xr() % 17); mix((uint32_t)(btree_get_prev(&h, &k) + 2)); mix(k); break; }
        }
        if ((i & 15) == 15) dump_tree(&h);
    }
    dump_tree(&h);
    return (int64_t)D;
}
