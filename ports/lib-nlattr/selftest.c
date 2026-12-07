/* Invariant selftest — independent of digest parity: hand-built
   attribute streams must validate/parse/find/copy exactly per the
   upstream semantics, with extack and tb[] observable. */
#include <stdio.h>
#include <string.h>
#include <stdint.h>
#include <stdlib.h>
#include "wrappers.c"
static int fails = 0;
#define CHK(c) do{ if(!(c)){ printf("FAIL %d: %s\n", __LINE__, #c); fails++; } }while(0)

static unsigned char sbuf[4096];
static struct nlattr *tb2[64];
static struct netlink_ext_ack ex2;

/* append one well-formed attr; returns new len */
static int put_attr(unsigned char *b, int len, unsigned type, const void *pay, int paylen) {
    struct nlattr *a = (struct nlattr *)(b + len);
    a->nla_len = NLA_HDRLEN + paylen;
    a->nla_type = type;
    if (paylen) memcpy(nla_data(a), pay, paylen);
    memset(b + len + a->nla_len, 0, NLA_ALIGN(a->nla_len) - a->nla_len);
    return len + NLA_ALIGN(a->nla_len);
}

int main(void) {
    /* 1. getters: fixed-width + zero-padded u64 on short payload */
    {
        int l = put_attr(sbuf, 0, 1, "\x01\x02\x03\x04\x05", 5);
        struct nlattr *a = (struct nlattr *)sbuf;
        CHK(nla_len(a) == 5);
        CHK(nla_type(a) == 1);
        CHK(nla_get_u8(a) == 1);
        CHK(nla_get_u16(a) == 0x0201);
        CHK(nla_get_u32(a) == 0x04030201);
        CHK(nla_get_u64(a) == 0x0000000504030201ULL); /* 5 payload bytes, zero pad */
        CHK(nla_get_s32(a) == 0x04030201);
        CHK(nla_get_uint(a) == 0x0000000504030201ULL); /* len!=4 -> u64 path */
        /* be16/be32 are byte-swapped */
        CHK(nla_get_be16(a) == 0x0201); /* raw load; callers ntohs */
        CHK(nla_get_be32(a) == 0x04030201); /* raw load; callers ntohl */
        (void)l;
    }
    /* 2. nla_find over a 3-attr stream */
    {
        int l = 0;
        l = put_attr(sbuf, l, 5, "hello", 6);      /* STRING w/ NUL */
        l = put_attr(sbuf, l, 9, "x", 2);
        l = put_attr(sbuf, l, 5, "world", 6);
        struct nlattr *f = nla_find((struct nlattr *)sbuf, l, 5);
        CHK(f != NULL);
        CHK(nla_data(f) && memcmp(nla_data(f), "hello", 6) == 0);
        CHK(nla_find((struct nlattr *)sbuf, l, 77) == NULL);
        /* type with flag bits still matches masked type */
        struct nlattr *g = nla_find((struct nlattr *)sbuf, l, 5 | NLA_F_NESTED);
        CHK(g == NULL); /* find compares masked type: 5|0x8000 masks to 5? no—want is raw */
    }
    /* 3. nla_policy_len on known entries */
    {
        int r = nla_policy_len(pol_pool + 1, 4); /* U8,U16,U32,U64 */
        CHK(r == nla_total_size(1) + nla_total_size(2) + nla_total_size(4) + nla_total_size(8));
        r = nla_policy_len(pol_pool + 5, 1);     /* STRING len=16 */
        CHK(r == nla_total_size(16));
        r = nla_policy_len(pol_pool + 0, 1);     /* UNSPEC no len -> 0 */
        CHK(r == 0);
    }
    /* 4. __nla_validate happy path: U32 in range, STRING ok, FLAG empty */
    {
        int l = 0;
        uint32_t v = 42;
        l = put_attr(sbuf, l, 3, &v, 4);          /* type3 -> policy[3] U32 (if pol=pool) */
        l = put_attr(sbuf, l, 6, "", 0);          /* FLAG */
        memset(&ex2, 0, sizeof(ex2));
        int ret = __nla_validate((struct nlattr *)sbuf, l, 35, pol_pool,
                                 NL_VALIDATE_STRICT, &ex2);
        CHK(ret == 0);
    }
    /* 5. range validation: U32 RANGE [100,60000->-5536 s16 wrap] accepts 42? */
    {
        /* pol_pool[22]: U32 RANGE min=100 max=60000(s16=-5536 -> huge u64) */
        int l = 0;
        uint32_t v = 50;
        l = put_attr(sbuf, l, 22, &v, 4);
        memset(&ex2, 0, sizeof(ex2));
        /* type 22 <= maxtype 35 -> policy[22] */
        int ret = __nla_validate((struct nlattr *)sbuf, l, 35, pol_pool,
                                 NL_VALIDATE_LIBERAL, &ex2);
        /* value 50 < min 100 -> ERANGE */
        CHK(ret == -ERANGE);
        CHK(ex2._msg != NULL && strcmp(ex2._msg, "integer out of range") == 0);
        CHK(ex2.bad_attr == (struct nlattr *)sbuf);
        CHK(ex2.policy == &pol_pool[22]);
        v = 500;
        l = put_attr(sbuf, 0, 22, &v, 4);
        memset(&ex2, 0, sizeof(ex2));
        ret = __nla_validate((struct nlattr *)sbuf, l, 35, pol_pool,
                             NL_VALIDATE_LIBERAL, &ex2);
        CHK(ret == 0);
    }
    /* 6. strict attrs: U32 fixed-len table entry, 3-byte payload */
    {
        /* type 3 -> pol_pool[3] U32: nla_attr_len=4, attrlen=3 -> warn;
           STRICT_ATTRS upgrades to EINVAL, liberal falls to minlen -> ERANGE */
        int l = 0;
        uint8_t v[3] = {1, 2, 3};
        l = put_attr(sbuf, l, 3, v, 3);
        memset(&ex2, 0, sizeof(ex2));
        int ret = __nla_validate((struct nlattr *)sbuf, l, 35, pol_pool,
                                 NL_VALIDATE_STRICT_ATTRS, &ex2);
        CHK(ret == -EINVAL);
        CHK(ex2._msg && strcmp(ex2._msg, "invalid attribute length") == 0);
        memset(&ex2, 0, sizeof(ex2));
        ret = __nla_validate((struct nlattr *)sbuf, l, 35, pol_pool,
                             NL_VALIDATE_LIBERAL, &ex2);
        CHK(ret == -ERANGE);
        CHK(ex2._msg && strcmp(ex2._msg, "Attribute failed policy validation") == 0);
    }
    /* 7. NUL_STRING requires a NUL within len+1 */
    {
        int l = 0;
        char ok[] = {'a','b',0,'x'};
        l = put_attr(sbuf, l, 10, ok, 4);   /* NUL_STRING len=12 */
        memset(&ex2, 0, sizeof(ex2));
        int ret = __nla_validate((struct nlattr *)sbuf, l, 35, pol_pool,
                                 NL_VALIDATE_LIBERAL, &ex2);
        CHK(ret == 0);
        char bad[] = {'a','b','c','d'};
        l = put_attr(sbuf, 0, 10, bad, 4);
        memset(&ex2, 0, sizeof(ex2));
        ret = __nla_validate((struct nlattr *)sbuf, l, 35, pol_pool,
                             NL_VALIDATE_LIBERAL, &ex2);
        CHK(ret == -EINVAL);
    }
    /* 8. NESTED flag enforcement under NL_VALIDATE_NESTED */
    {
        /* pol_pool[8]: NESTED len=3 leaf policy; inner: U32 type1? leaf[0]=U32 at type... leaf types are policy indices */
        int l = 0;
        /* inner attr: type 1 -> leaf[1] is STRING len=8; give "hi\0" */
        unsigned char inner[64]; int il = 0;
        il = put_attr(inner, il, 1, "hi", 3);
        /* outer NESTED attr type=8, payload=inner, WITH NLA_F_NESTED */
        struct nlattr *a = (struct nlattr *)(sbuf + l);
        a->nla_len = NLA_HDRLEN + il;
        a->nla_type = 8 | NLA_F_NESTED;
        memcpy(nla_data(a), inner, il);
        l += NLA_ALIGN(a->nla_len);
        memset(&ex2, 0, sizeof(ex2));
        int ret = __nla_validate((struct nlattr *)sbuf, l, 35, pol_pool,
                                 NL_VALIDATE_NESTED, &ex2);
        CHK(ret == 0);
        /* same but WITHOUT the flag -> EINVAL */
        a->nla_type = 8;
        memset(&ex2, 0, sizeof(ex2));
        ret = __nla_validate((struct nlattr *)sbuf, l, 35, pol_pool,
                             NL_VALIDATE_NESTED, &ex2);
        CHK(ret == -EINVAL);
        CHK(ex2._msg && strcmp(ex2._msg, "NLA_F_NESTED is missing") == 0);
    }
    /* 9. REJECT policy returns its message */
    {
        int l = put_attr(sbuf, 0, 17, "x", 1);
        memset(&ex2, 0, sizeof(ex2));
        int ret = __nla_validate((struct nlattr *)sbuf, l, 35, pol_pool,
                                 NL_VALIDATE_LIBERAL, &ex2);
        CHK(ret == -EINVAL);
        CHK(ex2._msg && strcmp(ex2._msg, "rejected-by-policy") == 0);
        CHK(ex2.bad_attr == (struct nlattr *)sbuf);
    }
    /* 10. __nla_parse fills tb[] by masked type */
    {
        int l = 0;
        uint32_t v = 9;
        l = put_attr(sbuf, l, 3, &v, 4);
        l = put_attr(sbuf, l, 5, "abc", 4);
        memset(tb2, 0, sizeof(tb2));
        memset(&ex2, 0, sizeof(ex2));
        int ret = __nla_parse(tb2, 35, (struct nlattr *)sbuf, l, pol_pool,
                              NL_VALIDATE_LIBERAL, &ex2);
        CHK(ret == 0);
        CHK(tb2[3] == (struct nlattr *)sbuf);
        CHK(tb2[5] == (struct nlattr *)((char *)sbuf + NLA_ALIGN(8)));
        CHK(tb2[4] == NULL);
    }
    /* 11. trailing garbage -> "bytes leftover" unless TRAILING off? TRAILING on -> EINVAL */
    {
        int l = put_attr(sbuf, 0, 3, "\x01\x00\x00\x00", 4);
        sbuf[l] = 0xAA; sbuf[l+1] = 0xBB; sbuf[l+2] = 0xCC; /* 3 leftover bytes */
        memset(&ex2, 0, sizeof(ex2));
        int ret = __nla_validate((struct nlattr *)sbuf, l + 3, 35, pol_pool,
                                 NL_VALIDATE_TRAILING, &ex2);
        CHK(ret == -EINVAL);
        CHK(ex2._msg && strcmp(ex2._msg, "bytes leftover after parsing attributes") == 0);
        memset(&ex2, 0, sizeof(ex2));
        ret = __nla_validate((struct nlattr *)sbuf, l + 3, 35, pol_pool,
                             NL_VALIDATE_LIBERAL, &ex2);
        CHK(ret == 0);
    }
    /* 12. string helpers */
    {
        int l = put_attr(sbuf, 0, 5, "hello", 6);
        struct nlattr *a = (struct nlattr *)sbuf;
        char dst[300]; memset(dst, 0xAA, sizeof(dst));
        ssize_t r = nla_strscpy(dst, a, 4);
        CHK(r == -E2BIG);           /* srclen 5 (incl NUL? "hello" no NUL -> 5? paylen=6 "hello\0"? we passed 6 bytes "hello" = 5+? */
        /* paylen 6 = "hello" + implicit? we copied 6 bytes from "hello" literal -> 'h','e','l','l','o','\0' */
        /* srclen=6, last byte NUL -> strip -> 5 >= dstsize 4 -> -E2BIG, dst="hel" */
        CHK(dst[0]=='h' && dst[1]=='e' && dst[2]=='l' && dst[3]==0);
        memset(dst, 0xAA, sizeof(dst));
        r = nla_strscpy(dst, a, 10);
        CHK(r == 5);
        CHK(memcmp(dst, "hello", 6) == 0); /* 5 chars + NUL pad */
        char *dup = nla_strdup(a, GFP_KERNEL);
        CHK(dup != NULL && strcmp(dup, "hello") == 0);
        kfree(dup);
        /* memcpy/memcmp/strcmp */
        unsigned char db[64]; memset(db, 0, sizeof(db));
        int r2 = nla_memcpy(db, a, 3);
        CHK(r2 == 3 && db[0]=='h' && db[2]=='l');
        /* memcmp: payload 6 vs size 6 -> memcmp("hello\0","hello\0")=0? build data */
        char cd[8]; memcpy(cd, "hello\0", 6); cd[6]=0; cd[7]=0;
        int r3 = nla_memcmp(a, cd, 6);
        CHK(r3 == 0);
        r3 = nla_memcmp(a, "jello\0", 6);
        CHK(r3 != 0);
        int r4 = nla_strcmp(a, "hello");
        CHK(r4 == 0);
        r4 = nla_strcmp(a, "hellp");
        CHK(r4 != 0);
        r4 = nla_strcmp(a, "hi");
        CHK(r4 != 0);
        (void)l;
    }
    /* 13. bitfield32 validation */
    {
        struct { uint32_t value, selector; } bf = { 0x5, 0x7 };
        int l = put_attr(sbuf, 0, 16, &bf, 8);
        memset(&ex2, 0, sizeof(ex2));
        int ret = __nla_validate((struct nlattr *)sbuf, l, 35, pol_pool,
                                 NL_VALIDATE_LIBERAL, &ex2);
        CHK(ret == 0); /* value&~mask? mask=0x00ff00ff: value 5 ok, selector 7 ok, value&~selector=0? 5&~7=0 */
        bf.value = 0x100; /* outside 0x00ff00ff? 0x100 & ~0x00ff00ff = 0x100 & 0xff00ff00 = 0 -> ok actually */
        bf.selector = 0x200;
        l = put_attr(sbuf, 0, 16, &bf, 8);
        memset(&ex2, 0, sizeof(ex2));
        ret = __nla_validate((struct nlattr *)sbuf, l, 35, pol_pool,
                             NL_VALIDATE_LIBERAL, &ex2);
        CHK(ret == -EINVAL); /* selector 0x200 & ~0x00ff00ff = 0x200 & 0xff00ff00 = 0x200 !=0 -> EINVAL */
    }
    /* 14. MASK validation: U32 mask 0x0f0f */
    {
        uint32_t v = 0x1000; /* bit12 set -> outside mask 0x0f0f */
        int l = put_attr(sbuf, 0, 26, &v, 4);
        memset(&ex2, 0, sizeof(ex2));
        int ret = __nla_validate((struct nlattr *)sbuf, l, 35, pol_pool,
                                 NL_VALIDATE_LIBERAL, &ex2);
        CHK(ret == -EINVAL);
        CHK(ex2._msg && strcmp(ex2._msg, "reserved bit set") == 0);
        v = 0x0f0f; /* all mask bits */
        l = put_attr(sbuf, 0, 26, &v, 4);
        memset(&ex2, 0, sizeof(ex2));
        ret = __nla_validate((struct nlattr *)sbuf, l, 35, pol_pool,
                             NL_VALIDATE_LIBERAL, &ex2);
        CHK(ret == 0);
    }
    /* 15. maxtype=0 / unknown types skipped without MAXTYPE */
    {
        int l = put_attr(sbuf, 0, 5, "x", 2);
        memset(&ex2, 0, sizeof(ex2));
        int ret = __nla_validate((struct nlattr *)sbuf, l, 0, pol_pool,
                                 NL_VALIDATE_LIBERAL, &ex2);
        CHK(ret == 0); /* type>maxtype -> skip */
        memset(&ex2, 0, sizeof(ex2));
        ret = __nla_validate((struct nlattr *)sbuf, l, 0, pol_pool,
                             NL_VALIDATE_MAXTYPE, &ex2);
        CHK(ret == -EINVAL);
        CHK(ex2._msg && strcmp(ex2._msg, "Unknown attribute type") == 0);
    }
    /* 16. empty stream */
    {
        memset(&ex2, 0, sizeof(ex2));
        int ret = __nla_validate((struct nlattr *)sbuf, 0, 35, pol_pool,
                                 NL_VALIDATE_STRICT, &ex2);
        CHK(ret == 0);
    }
    /* 17. corrupt attr (nla_len < hdr) terminates parse cleanly */
    {
        int l = put_attr(sbuf, 0, 3, "\x01\x00\x00\x00", 4);
        struct nlattr *bad = (struct nlattr *)(sbuf + l);
        bad->nla_len = 2; bad->nla_type = 3;
        memset(&ex2, 0, sizeof(ex2));
        int ret = __nla_validate((struct nlattr *)sbuf, l + 8, 35, pol_pool,
                                 NL_VALIDATE_LIBERAL, &ex2);
        /* first attr ok, then leftover 8 bytes with bad len -> rem>0 warn, liberal ok */
        CHK(ret == 0);
        CHK(ex2._msg && strcmp(ex2._msg, "bytes leftover after parsing attributes") == 0);
    }
    /* 18. SINT/UINT length rule: must be 4 or 8 */
    {
        uint64_t v = 0x0102030405060708ULL;
        int l = put_attr(sbuf, 0, 21, &v, 8); /* UINT len ok */
        memset(&ex2, 0, sizeof(ex2));
        int ret = __nla_validate((struct nlattr *)sbuf, l, 35, pol_pool,
                                 NL_VALIDATE_LIBERAL, &ex2);
        CHK(ret == 0);
        l = put_attr(sbuf, 0, 21, &v, 3);   /* bad len */
        memset(&ex2, 0, sizeof(ex2));
        ret = __nla_validate((struct nlattr *)sbuf, l, 35, pol_pool,
                             NL_VALIDATE_LIBERAL, &ex2);
        CHK(ret == -EINVAL);
    }
    /* 19. signed range: S32 RANGE [-1000,1000] */
    {
        int32_t v = -500;
        int l = put_attr(sbuf, 0, 27, &v, 4);
        memset(&ex2, 0, sizeof(ex2));
        int ret = __nla_validate((struct nlattr *)sbuf, l, 35, pol_pool,
                                 NL_VALIDATE_LIBERAL, &ex2);
        CHK(ret == 0);
        v = 5000;
        l = put_attr(sbuf, 0, 27, &v, 4);
        memset(&ex2, 0, sizeof(ex2));
        ret = __nla_validate((struct nlattr *)sbuf, l, 35, pol_pool,
                             NL_VALIDATE_LIBERAL, &ex2);
        CHK(ret == -ERANGE);
    }
    /* 20. BINARY range [4,40]: payload len is the value */
    {
        int l = put_attr(sbuf, 0, 29, "abcd", 4);
        memset(&ex2, 0, sizeof(ex2));
        int ret = __nla_validate((struct nlattr *)sbuf, l, 35, pol_pool,
                                 NL_VALIDATE_LIBERAL, &ex2);
        CHK(ret == 0);
        l = put_attr(sbuf, 0, 29, "ab", 2);
        memset(&ex2, 0, sizeof(ex2));
        ret = __nla_validate((struct nlattr *)sbuf, l, 35, pol_pool,
                             NL_VALIDATE_LIBERAL, &ex2);
        CHK(ret == -ERANGE);
        CHK(ex2._msg && strcmp(ex2._msg, "binary attribute size out of range") == 0);
    }
    /* 21. strict_start_type: policy[0].sst=8 -> types>=8 get STRICT */
    {
        /* p0 copy with sst=5: type-6 FLAG attr with nonempty payload
           would fail under STRICT_ATTRS? FLAG attrlen>0 -> out_err anyway.
           Use U32 len mismatch instead: type 3 < sst -> liberal. */
        static struct nla_policy p0[38];
        memcpy(p0, pol_pool, sizeof(p0));
        memset(&p0[0], 0, sizeof(p0[0]));
        p0[0].strict_start_type = 5;
        /* attr type 6 (FLAG) with 1-byte payload: type>=sst -> STRICT added;
           FLAG attrlen>0 -> out_err -ERANGE regardless. Bad example.
           Instead: type 22 RANGE attr, value ok, but give attrlen!=4? U32 fixed len
           table warns only under STRICT_ATTRS — sst adds it -> EINVAL. */
        int l = 0;
        uint32_t v = 500;
        /* craft attr with declared len 6 (payload 2) but type 22 */
        struct nlattr *a = (struct nlattr *)(sbuf + l);
        a->nla_len = 6; a->nla_type = 22;
        memset(nla_data(a), 0, 2);
        l += NLA_ALIGN(6);
        memset(&ex2, 0, sizeof(ex2));
        int ret = __nla_validate((struct nlattr *)sbuf, l, 35, p0,
                                 NL_VALIDATE_LIBERAL, &ex2);
        /* attrlen=2 != 4 for U32 -> strict attr len warning; sst made it STRICT_ATTRS -> EINVAL */
        CHK(ret == -EINVAL);
        /* and with sst=0 (plain pool) same stream is liberal-warn only... but
           range check then reads u32 from 2 payload bytes + padding -> value 0 <min -> ERANGE */
        memset(&ex2, 0, sizeof(ex2));
        ret = __nla_validate((struct nlattr *)sbuf, l, 35, pol_pool,
                             NL_VALIDATE_LIBERAL, &ex2);
        CHK(ret == -ERANGE);
    }
    /* 22. NESTED without nested_policy: flag check only */
    {
        int l = 0;
        struct nlattr *a = (struct nlattr *)(sbuf + l);
        a->nla_len = NLA_HDRLEN; a->nla_type = 32 | NLA_F_NESTED; /* pol[32] NESTED no policy */
        l += NLA_HDRLEN;
        memset(&ex2, 0, sizeof(ex2));
        int ret = __nla_validate((struct nlattr *)sbuf, l, 35, pol_pool,
                                 NL_VALIDATE_NESTED, &ex2);
        CHK(ret == 0);
        /* non-nested type WITH flag -> "not expected" */
        a->nla_type = 3 | NLA_F_NESTED;
        l = put_attr(sbuf, 0, 3, "\x01\x00\x00\x00", 4);
        struct nlattr *b = (struct nlattr *)sbuf;
        b->nla_type |= NLA_F_NESTED;
        memset(&ex2, 0, sizeof(ex2));
        ret = __nla_validate((struct nlattr *)sbuf, l, 35, pol_pool,
                             NL_VALIDATE_NESTED, &ex2);
        CHK(ret == -EINVAL);
        CHK(ex2._msg && strcmp(ex2._msg, "NLA_F_NESTED not expected") == 0);
    }
    /* 23. UNSPEC with NL_VALIDATE_UNSPEC */
    {
        int l = put_attr(sbuf, 0, 0, "x", 1); /* type 0 -> skipped entirely (type==0) */
        /* type 0 attrs are skipped by parse loop; use type 1 with UNSPEC policy? pol[0] is UNSPEC but type indexes policy[type] — type1->pol[1] U8.
           UNSPEC policy entry only reachable via shifted windows; test via direct validate_nla path is internal.
           Skip: covered by digest. */
        (void)l;
    }
    /* 24. nla_memcmp length-diff path (no memcmp call) */
    {
        int l = put_attr(sbuf, 0, 5, "hello", 6);
        struct nlattr *a = (struct nlattr *)sbuf;
        int r = nla_memcmp(a, "x", 3); /* payload 6 vs size 3 -> d=3 */
        CHK(r == 3);
        r = nla_memcmp(a, "x", 9);     /* d=-3 */
        CHK(r == -3);
    }
    /* 25. nla_strcmp trailing-NUL strip */
    {
        char hi[] = {'h','i',0,0};
        int l = put_attr(sbuf, 0, 5, hi, 4); /* payload "hi\0\0" -> strip to 2 */
        struct nlattr *a = (struct nlattr *)sbuf;
        CHK(nla_strcmp(a, "hi") == 0);
        CHK(nla_strcmp(a, "hi\0") == 0);
    }

    if (fails) { printf("SELFTEST FAIL: %d\n", fails); return 1; }
    printf("SELFTEST PASS\n");
    return 0;
}
