/* lib-nlattr harness — drives the pure nlattr validation/parse core
 * deterministically. Mirrored exactly in rust/wrappers-rs/src/lib.rs. */
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <stdlib.h>
#include "shim/linux/kernel.h"
#include "shim/linux/errno.h"
#include "shim/linux/netlink.h"
#include "core/nlattr.inc"

static uint64_t rng_state;
static uint64_t xr(void) {
    rng_state ^= rng_state << 13; rng_state ^= rng_state >> 7; rng_state ^= rng_state << 17;
    return rng_state;
}
static uint64_t acc = 0xcbf29ce484222325ULL;
static void mix(uint64_t v) { acc ^= v + 0x9e3779b97f4a7c15ULL; acc *= 0x100000001b3ULL; acc = (acc << 27) | (acc >> 37); }
static int64_t smod(int64_t v, int64_t m) { return ((v % m) + m) % m; }

#define BUFMAX 8192
/* stream length cap: keeps every validated attr's fixed-width payload
 * reads (<= off+8) and memcpy-bounded reads inside nbuf[] — nested attrs
 * included since they live inside a top-level attr's payload. */
#define SLENMAX (BUFMAX - 16)
static unsigned char nbuf[BUFMAX];   /* attribute stream buffer (full array, like C static) */
static unsigned char tbuf[512];      /* strscpy/memcpy dst */
static unsigned char cmpbuf[512];    /* memcmp/strcmp data */
static struct nlattr *tb[64];
static struct netlink_ext_ack ex;

/* ---------- policy pools ---------- */
/* nested level-2 policy: a few entries reused by NESTED parents */
static const struct nla_policy pol_nested_leaf[] = {
    [0] = { .type = NLA_U32 },
    [1] = { .type = NLA_STRING, .len = 8 },
    [2] = { .type = NLA_FLAG },
    [3] = { .type = NLA_U16, .validation_type = NLA_VALIDATE_RANGE,
            .len = 0, .min = 10, .max = 5000 },
};
static const struct netlink_range_validation range_small = { .min = 5, .max = 1000 };
static const struct netlink_range_validation_signed range_sneg = { .min = -500, .max = 500 };
static const struct nla_policy pol_pool[] = {
    [0]  = { .type = NLA_UNSPEC },
    [1]  = { .type = NLA_U8 },
    [2]  = { .type = NLA_U16 },
    [3]  = { .type = NLA_U32 },
    [4]  = { .type = NLA_U64 },
    [5]  = { .type = NLA_STRING, .len = 16 },
    [6]  = { .type = NLA_FLAG },
    [7]  = { .type = NLA_MSECS },
    [8]  = { .type = NLA_NESTED, .len = 3, .nested_policy = pol_nested_leaf },
    [9]  = { .type = NLA_NESTED_ARRAY, .len = 3, .nested_policy = pol_nested_leaf },
    [10] = { .type = NLA_NUL_STRING, .len = 12 },
    [11] = { .type = NLA_BINARY, .len = 24 },
    [12] = { .type = NLA_S8 },
    [13] = { .type = NLA_S16 },
    [14] = { .type = NLA_S32 },
    [15] = { .type = NLA_S64 },
    [16] = { .type = NLA_BITFIELD32, .bitfield32_valid = 0x00ff00ff },
    [17] = { .type = NLA_REJECT, .reject_message = "rejected-by-policy" },
    [18] = { .type = NLA_BE16 },
    [19] = { .type = NLA_BE32 },
    [20] = { .type = NLA_SINT },
    [21] = { .type = NLA_UINT },
    /* validation_type variants */
    [22] = { .type = NLA_U32, .validation_type = NLA_VALIDATE_RANGE, .min = 100, .max = 60000 },
    [23] = { .type = NLA_U64, .validation_type = NLA_VALIDATE_RANGE_PTR, .range = &range_small },
    [24] = { .type = NLA_U16, .validation_type = NLA_VALIDATE_MIN, .min = 7 },
    [25] = { .type = NLA_U8,  .validation_type = NLA_VALIDATE_MAX, .max = 200 },
    [26] = { .type = NLA_U32, .validation_type = NLA_VALIDATE_MASK, .mask = 0x0f0f },
    [27] = { .type = NLA_S32, .validation_type = NLA_VALIDATE_RANGE, .min = -1000, .max = 1000 },
    [28] = { .type = NLA_S64, .validation_type = NLA_VALIDATE_RANGE_PTR, .range_signed = &range_sneg },
    [29] = { .type = NLA_BINARY, .validation_type = NLA_VALIDATE_RANGE, .min = 4, .max = 40 },
    [30] = { .type = NLA_U32, .validation_type = NLA_VALIDATE_RANGE_WARN_TOO_LONG },
    [31] = { .type = NLA_U8, .len = 4 },
    [32] = { .type = NLA_NESTED },           /* no nested_policy */
    [33] = { .type = NLA_NESTED_ARRAY },      /* no nested_policy */
    [34] = { .type = NLA_U16, .len = 100 },   /* len>payload reject path */
    [35] = { .type = NLA_STRING },            /* no len: any nonempty */
    [36] = { .strict_start_type = 8 },        /* policy[0] strict-start marker */
    [37] = { .type = NLA_U32, .validation_type = NLA_VALIDATE_FUNCTION },
};
#define POLN (int)(sizeof(pol_pool)/sizeof(pol_pool[0]))
/* pool entries whose union first-u16 aliases a pointer -> strict_start_type
 * would read ASLR'd pointer bits. These may not sit at policy[0]. */
static int pol0_ptrish(int i) {
    switch (i) {
    case 8: case 9: case 17: case 23: case 28: case 37: return 1;
    default: return 0;
    }
}
static int safe_shift(int shift, int span) {
    while (pol0_ptrish(shift)) shift = (shift + 1) % span;
    return shift;
}

/* build a random attribute stream into nbuf; returns byte length.
 * kinds of corruption applied per attr via xr. */
static int gen_stream(unsigned maxattrs, int corrupt_pct) {
    int len = 0;
    unsigned n = 1 + (unsigned)(xr() % maxattrs);
    for (unsigned i = 0; i < n; i++) {
        if (len + 8 > SLENMAX) break;
        struct nlattr *a = (struct nlattr *)(nbuf + len);
        unsigned type = 1 + (unsigned)(xr() % 24);
        unsigned paylen = (unsigned)(xr() % 40);
        unsigned roll = (unsigned)(xr() % 100);
        if (roll < (unsigned)corrupt_pct) {
            /* corrupt: bogus nla_len (too small/large/misaligned) */
            unsigned bad = (unsigned)(xr() % 4);
            if (bad == 0) a->nla_len = 0;
            else if (bad == 1) a->nla_len = 1 + (unsigned)(xr() % 3); /* < hdrlen */
            else if (bad == 2) a->nla_len = (unsigned)(xr() % 65536);
            else a->nla_len = NLA_HDRLEN + paylen + (unsigned)(xr() % 3); /* odd tail */
        } else {
            a->nla_len = NLA_HDRLEN + paylen;
        }
        a->nla_type = type;
        if ((xr() & 7) == 0) a->nla_type |= NLA_F_NESTED;
        if ((xr() & 15) == 0) a->nla_type |= NLA_F_NET_BYTEORDER;
        /* payload: deterministic pattern */
        for (unsigned j = 0; j < paylen && len + NLA_HDRLEN + j < SLENMAX; j++)
            nbuf[len + NLA_HDRLEN + j] = (unsigned char)(xr() & 0xff);
        /* embedded NUL sometimes for string tests */
        if (paylen > 2 && (xr() & 3) == 0) {
            unsigned ni = len + NLA_HDRLEN + (unsigned)(xr() % paylen);
            if (ni < SLENMAX) nbuf[ni] = 0;
        }
        unsigned tot = NLA_ALIGN(a->nla_len);
        if (len + tot > SLENMAX) tot = SLENMAX - len;
        /* zero padding */
        for (unsigned j = a->nla_len; j < tot && len + j < SLENMAX; j++)
            nbuf[len + j] = 0;
        len += tot;
    }
    return len;
}

/* fill tbuf/cmpbuf deterministically */
static void fill_cmp(unsigned n) {
    for (unsigned i = 0; i < n; i++) cmpbuf[i] = (unsigned char)(xr() & 0xff);
}

/* mix extack identity: msg string hash + bad_attr offset + policy type */
static void mix_extack(void) {
    mix(ex._msg ? 1 : 0);
    if (ex._msg) {
        uint64_t h = 0; const char *p = ex._msg;
        while (*p) { h = h * 131 + (unsigned char)*p; p++; }
        mix(h);
    }
    mix(ex.bad_attr ? (uint64_t)((char *)ex.bad_attr - (char *)nbuf) : 0xdeadULL);
    mix(ex.policy ? (uint64_t)ex.policy->type | ((uint64_t)ex.policy->validation_type << 8) : 0xbeefULL);
    memset(&ex, 0, sizeof(ex));
}

/* mix tb[] contents: for each slot, attr offset+len+type or -1 */
static void mix_tb(int maxtype) {
    for (int i = 0; i <= maxtype && i < 64; i++) {
        if (tb[i] == NULL) { mix(0x11111111ULL); continue; }
        mix((uint64_t)((char *)tb[i] - (char *)nbuf));
        mix(tb[i]->nla_len); mix(tb[i]->nla_type);
    }
}

static uint32_t validate_flags_pool[] = {
    NL_VALIDATE_LIBERAL, NL_VALIDATE_TRAILING, NL_VALIDATE_MAXTYPE,
    NL_VALIDATE_UNSPEC, NL_VALIDATE_STRICT_ATTRS, NL_VALIDATE_NESTED,
    NL_VALIDATE_DEPRECATED_STRICT, NL_VALIDATE_STRICT,
    NL_VALIDATE_TRAILING | NL_VALIDATE_UNSPEC,
    NL_VALIDATE_MAXTYPE | NL_VALIDATE_STRICT_ATTRS,
};

int64_t wrap_nlattr(int64_t sel, int64_t a, int64_t b, int64_t c) {
    rng_state = 0x9e3779b97f4a7c15ULL ^ (uint64_t)sel * 0xbf58476d1ce4e5b9ULL
              ^ (uint64_t)a * 0x94d049bb133111ebULL ^ (uint64_t)b ^ ((uint64_t)c << 32);
    acc = 0xcbf29ce484222325ULL;
    int s = (int)(sel % 14);
    if (s < 0) s += 14;

    switch (s) {
    case 0: case 1: case 2: { /* __nla_validate sweeps */
        for (int it = 0; it < 40; it++) {
            int slen = gen_stream(8, (int)(xr() % 40));
            int maxtype = (int)(xr() % 40);
            const struct nla_policy *pol = NULL;
            int poln = 0;
            if ((xr() & 1) && maxtype + 1 <= POLN) {
                poln = maxtype + 1;
                /* sometimes use a shifted window of the pool */
                int shift = safe_shift((int)(xr() % (POLN - poln + 1)), POLN - poln + 1);
                pol = pol_pool + shift;
                /* mix which shift was used via first-entry identity */
                mix((uint64_t)shift);
            } else {
                mix(0x5555);
            }
            unsigned vf = validate_flags_pool[xr() % 10];
            int ret = __nla_validate((struct nlattr *)nbuf, slen, maxtype, pol, vf, &ex);
            mix((uint64_t)(int64_t)ret); mix((uint64_t)slen); mix((uint64_t)maxtype);
            mix(vf); mix_extack();
        }
        break;
    }
    case 3: case 4: { /* __nla_parse + tb digest */
        for (int it = 0; it < 30; it++) {
            int slen = gen_stream(8, (int)(xr() % 30));
            int maxtype = (int)(xr() % 36);
            const struct nla_policy *pol = pol_pool;
            int shift = safe_shift((int)(xr() % (POLN - maxtype)), POLN - maxtype);
            if (maxtype + 1 <= POLN) pol = pol_pool + shift;
            memset(tb, 0, sizeof(tb));
            unsigned vf = validate_flags_pool[xr() % 10];
            int ret = __nla_parse(tb, maxtype, (struct nlattr *)nbuf, slen, pol, vf, &ex);
            mix((uint64_t)(int64_t)ret); mix((uint64_t)maxtype); mix_extack();
            mix_tb(maxtype < 63 ? maxtype : 63);
        }
        break;
    }
    case 5: { /* nla_find sweeps */
        for (int it = 0; it < 60; it++) {
            int slen = gen_stream(10, 20);
            int want = 1 + (int)(xr() % 30);
            struct nlattr *f = nla_find((struct nlattr *)nbuf, slen, want);
            mix(f ? (uint64_t)((char *)f - (char *)nbuf) : 0x9999ULL);
            if (f) { mix(f->nla_len); mix(f->nla_type); }
        }
        break;
    }
    case 6: { /* nla_strscpy / nla_strdup / memcpy / memcmp / strcmp */
        for (int it = 0; it < 50; it++) {
            int slen = gen_stream(6, 10);
            /* pick a plausible string attr: scan for one with payload */
            struct nlattr *a = NULL;
            int rem = slen;
            nla_for_each_attr(a, (struct nlattr *)nbuf, slen, rem) {
                if (nla_len(a) > 0 && (xr() & 1)) break;
            }
            if (a == NULL || !nla_ok(a, rem)) { mix(0x4242); continue; }
            memset(tbuf, 0xAA, sizeof(tbuf));
            size_t ds = 1 + (size_t)(xr() % 300);
            ssize_t r1 = nla_strscpy((char *)tbuf, a, ds);
            mix((uint64_t)r1); mix(tbuf[0]); mix(tbuf[ds-1]);
            char *dup = nla_strdup(a, GFP_KERNEL);
            mix(dup ? (uint64_t)strlen(dup) : 0xdeadbeefULL);
            if (dup) { uint64_t h=0; for (char *p=dup; *p; p++) h=h*131+(unsigned char)*p; mix(h); kfree(dup); }
            int cnt = (int)(xr() % 200);
            memset(tbuf, 0, sizeof(tbuf));
            int r2 = nla_memcpy(tbuf, a, cnt);
            mix((uint64_t)r2); mix(tbuf[0]); mix(tbuf[cnt>0?cnt-1:0]);
            fill_cmp((unsigned)(xr() % 200) + 1);
            int r3 = nla_memcmp(a, cmpbuf, (size_t)(xr() % 200));
            mix((uint64_t)(int64_t)r3);
            /* nla_strcmp needs a NUL-terminated str; build one */
            char strbuf[64];
            unsigned sl = (unsigned)(xr() % 40);
            for (unsigned i = 0; i < sl; i++) strbuf[i] = (char)(32 + (xr() % 95));
            strbuf[sl] = 0;
            int r4 = nla_strcmp(a, strbuf);
            mix((uint64_t)(int64_t)r4);
        }
        break;
    }
    case 7: { /* nla_policy_len */
        for (int it = 0; it < 40; it++) {
            int off = (int)(xr() % (POLN - 20));
            int n = 1 + (int)(xr() % 20);
            if (off + n > POLN) { off = 0; n = POLN; }
            int r = nla_policy_len(pol_pool + off, n);
            mix((uint64_t)(int64_t)r);
            mix((uint64_t)off); mix((uint64_t)n);
        }
        break;
    }
    case 8: { /* nla_get_range_* direct */
        for (int it = 0; it < 60; it++) {
            int pi = (int)(xr() % POLN);
            const struct nla_policy *pt = pol_pool + pi;
            int slen = gen_stream(4, 15);
            struct nlattr *a = (struct nlattr *)nbuf;
            /* ensure at least a header */
            if (slen < (int)NLA_HDRLEN) { a->nla_len = NLA_HDRLEN; a->nla_type = pi; slen = NLA_HDRLEN; }
            struct netlink_range_validation ru; memset(&ru, 0, sizeof(ru));
            struct netlink_range_validation_signed rs; memset(&rs, 0, sizeof(rs));
            nla_get_range_unsigned(pt, &ru);
            nla_get_range_signed(pt, &rs);
            mix(ru.min); mix(ru.max); mix((uint64_t)rs.min); mix((uint64_t)rs.max);
        }
        break;
    }
    case 9: { /* nested recursion depth */
        for (int it = 0; it < 25; it++) {
            int slen = gen_stream(4, 5);
            /* force attr type into nested policies 8/9 window */
            unsigned vf = NL_VALIDATE_STRICT | NL_VALIDATE_NESTED;
            const struct nla_policy *pol = pol_pool;
            int ret = __nla_validate((struct nlattr *)nbuf, slen, 35, pol, vf, &ex);
            mix((uint64_t)(int64_t)ret); mix_extack();
        }
        break;
    }
    case 10: { /* NLA_F_NESTED flag games + NESTED check */
        for (int it = 0; it < 40; it++) {
            int slen = gen_stream(6, 25);
            /* flip nested flag bits randomly post-generation */
            int rem = slen;
            struct nlattr *p = (struct nlattr *)nbuf;
            while (nla_ok(p, rem)) {
                if (xr() & 1) p->nla_type ^= NLA_F_NESTED;
                int t = NLA_ALIGN(p->nla_len);
                rem -= t; p = (struct nlattr *)((char *)p + t);
            }
            unsigned vf = NL_VALIDATE_NESTED | (unsigned)(xr() % 8);
            int ret = __nla_validate((struct nlattr *)nbuf, slen, 35, pol_pool, vf, &ex);
            mix((uint64_t)(int64_t)ret); mix(vf); mix_extack();
        }
        break;
    }
    case 11: { /* strict_start_type policy[0] variants */
        for (int it = 0; it < 40; it++) {
            int slen = gen_stream(6, 20);
            int sst = (int)(xr() % 20);
            struct nla_policy p0[POLN];
            memcpy(p0, pol_pool, sizeof(p0));
            p0[0].strict_start_type = (u16)sst;
            p0[0].type = 0; p0[0].validation_type = 0; p0[0].len = 0;
            unsigned vf = NL_VALIDATE_STRICT_ATTRS | NL_VALIDATE_UNSPEC | (unsigned)(xr() % 4);
            int ret = __nla_validate((struct nlattr *)nbuf, slen, 35, p0, vf, &ex);
            mix((uint64_t)(int64_t)ret); mix((uint64_t)sst); mix(vf); mix_extack();
        }
        break;
    }
    case 12: { /* maxtype edge: 0, negative-ish, huge */
        int slen = gen_stream(8, 30);
        int mts[] = {0, 1, 5, 19, 21, 22, 35, 63, 64, 127};
        for (unsigned i = 0; i < sizeof(mts)/sizeof(mts[0]); i++) {
            memset(tb, 0, sizeof(tb));
            int mt = mts[i];
            unsigned vf = validate_flags_pool[xr() % 10];
            int ret = __nla_parse(tb, mt < 64 ? mt : 63, (struct nlattr *)nbuf, slen,
                                  pol_pool, vf, &ex);
            mix((uint64_t)(int64_t)ret); mix((uint64_t)mt); mix_extack();
            mix_tb(mt < 63 ? mt : 63);
        }
        break;
    }
    case 13: { /* len==0 / empty stream / tiny streams */
        for (int it = 0; it < 60; it++) {
            int slen;
            int mode = (int)(xr() % 5);
            if (mode == 0) slen = 0;
            else if (mode == 1) slen = 1 + (int)(xr() % 4);
            else if (mode == 2) { slen = gen_stream(2, 50); }
            else if (mode == 3) { /* hand-built minimal attrs */
                slen = 0;
                int n = 1 + (int)(xr() % 3);
                for (int j = 0; j < n && slen + 8 <= SLENMAX; j++) {
                    struct nlattr *a = (struct nlattr *)(nbuf + slen);
                    a->nla_len = NLA_HDRLEN + (unsigned)(xr() % 8);
                    a->nla_type = 1 + (unsigned)(xr() % 30);
                    memset(nbuf + slen + NLA_HDRLEN, (int)(xr()&0xff), a->nla_len - NLA_HDRLEN);
                    unsigned tot = NLA_ALIGN(a->nla_len);
                    memset(nbuf + slen + a->nla_len, 0, tot - a->nla_len);
                    slen += tot;
                }
            } else { slen = gen_stream(12, 60); }
            unsigned vf = validate_flags_pool[xr() % 10];
            int mt = (int)(xr() % 36);
            int ret = __nla_validate((struct nlattr *)nbuf, slen, mt, pol_pool, vf, &ex);
            mix((uint64_t)(int64_t)ret); mix((uint64_t)slen); mix((uint64_t)mt);
            mix(vf); mix_extack();
        }
        break;
    }
    }
    return (int64_t)acc;
}
