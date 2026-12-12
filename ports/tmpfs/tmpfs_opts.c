/* tmpfs/ramfs mount-option parser + accounting — C reference.
 * See tmpfs_opts.h for the host-recorded rules. */
#include "tmpfs_opts.h"

#include <string.h>

static uint64_t tmpfs_pct_blocks(uint64_t totalram_pages, uint64_t pct)
{
    unsigned __int128 v = (unsigned __int128)totalram_pages * pct;
    v = (v + 99) / 100;
    if (v > (unsigned __int128)UINT64_MAX)
        return UINT64_MAX;
    return (uint64_t)v;
}

static int digit_val(char c, int base)
{
    if (c >= '0' && c <= '9') {
        int d = c - '0';
        return d < base ? d : -1;
    }
    if (base == 16) {
        if (c >= 'a' && c <= 'f')
            return c - 'a' + 10;
        if (c >= 'A' && c <= 'F')
            return c - 'A' + 10;
    }
    return -1;
}

/* Base-0 number scan, mirroring simple_strtoull(..., 0) + the
 * caller's trailing-junk check: "0x"+hex digits -> hex, leading
 * "0" + octal digits -> octal, else decimal. Stops at the first
 * char that is not a digit of the detected base ("08" consumes
 * just "0" and leaves "8" as trailing junk). Returns the number
 * of chars consumed, or -1 when no digit was consumed at all
 * ("0x" with no hex digits). Saturates on overflow. */
static int scan_base0(const char *s, uint64_t *out)
{
    uint64_t v = 0;
    int base = 10;
    int ndig = 0;
    const char *p = s;
    if (p[0] == '0' && (p[1] == 'x' || p[1] == 'X')) {
        base = 16;
        p += 2;
    } else if (p[0] == '0') {
        base = 8;
        p += 1;
        /* The leading zero itself is a digit even with no followers
         * ("0", "0K"): count it, then consume octal followers. */
        v = 0;
        ndig = 1;
    }
    for (; *p; p++) {
        int d = digit_val(*p, base);
        if (d < 0)
            break;
        if (v > (UINT64_MAX - (uint64_t)d) / (uint64_t)base)
            v = UINT64_MAX;
        else
            v = v * (uint64_t)base + (uint64_t)d;
        ndig++;
    }
    if (ndig == 0)
        return -1;
    *out = v;
    return (int)(p - s);
}

/* Strict base-N parse of a whole token: at least one digit, no
 * sign/space/junk, overflow -> error. */
static int parse_uint_base(const char *s, int base, uint64_t *out)
{
    uint64_t v = 0;
    int ndig = 0;
    if (!s || !*s)
        return -TMPFS_EINVAL;
    for (; *s; s++) {
        int d = digit_val(*s, base);
        if (d < 0)
            return -TMPFS_EINVAL;
        if (v > (UINT64_MAX - (uint64_t)d) / (uint64_t)base)
            return -TMPFS_EINVAL;
        v = v * (uint64_t)base + (uint64_t)d;
        ndig++;
    }
    if (ndig == 0)
        return -TMPFS_EINVAL;
    *out = v;
    return 0;
}

static int tmpfs_parse_u64_base0(const char *s, uint64_t *out)
{
    int n;
    if (!s || !*s)
        return -TMPFS_EINVAL;
    n = scan_base0(s, out);
    if (n < 0 || s[n] != '\0')
        return -TMPFS_EINVAL;
    return 0;
}

/* memparse: base-0 number (see scan_base0) + optional single
 * suffix [kKmMgGtTpPeE] (1024^n, saturating); no suffix = bytes.
 * Rejects empty, sign, space, '.', double suffix, trailing junk,
 * and invalid digits for the detected base ("08M" fails: after
 * the octal "0", '8' is neither a digit nor a suffix). */
static int tmpfs_memparse(const char *s, uint64_t *out_bytes)
{
    uint64_t v = 0;
    int n;
    const char *p;
    if (!s || !*s)
        return -TMPFS_EINVAL;
    n = scan_base0(s, &v);
    if (n < 0)
        return -TMPFS_EINVAL;
    p = s + n;
    if (*p == '\0') {
        *out_bytes = v;
        return 0;
    }
    /* Exactly one suffix char, then end of token. */
    if (p[1] != '\0')
        return -TMPFS_EINVAL;
    int shift;
    switch (*p) {
    case 'k': case 'K': shift = 10; break;
    case 'm': case 'M': shift = 20; break;
    case 'g': case 'G': shift = 30; break;
    case 't': case 'T': shift = 40; break;
    case 'p': case 'P': shift = 50; break;
    case 'e': case 'E': shift = 60; break;
    default: return -TMPFS_EINVAL;
    }
    if (v > (UINT64_MAX >> shift))
        v = UINT64_MAX;
    else
        v <<= shift;
    *out_bytes = v;
    return 0;
}

/* mpol= value check (opaque policy, NUMA-less target): the forms
 * the host accepts. list = comma-separated single decimal nodes. */
static int mpol_ok(const char *s)
{
    static const char *const modes[] = { "bind:", "interleave:", "prefer:" };
    size_t i;
    if (!strcmp(s, "default") || !strcmp(s, "local"))
        return 1;
    for (i = 0; i < sizeof(modes) / sizeof(modes[0]); i++) {
        size_t ml = strlen(modes[i]);
        const char *p;
        if (strncmp(s, modes[i], ml) != 0)
            continue;
        p = s + ml;
        if (!*p)
            return 0;
        /* comma-separated decimal node ids, no ranges/spaces. */
        for (;;) {
            if (*p < '0' || *p > '9')
                return 0;
            while (*p >= '0' && *p <= '9')
                p++;
            if (*p == '\0')
                return 1;
            if (*p != ',')
                return 0;
            p++;
            if (!*p)
                return 0;
        }
    }
    return 0;
}

static int tmpfs_parse_opts(const char *data, uint64_t totalram_pages,
                     int is_ramfs, TmpfsOpts *out)
{
    TmpfsOpts o;
    const char *p;
    int seen_mpol = 0;

    o.max_blocks = totalram_pages / 2;
    o.max_inodes = totalram_pages / 2;
    /* tmpfs root defaults to 01777; ramfs root to 0755 (host). */
    o.mode = is_ramfs ? 0755 : 01777;
    o.uid = 0;
    o.gid = 0;
    o.has_uid = 0;
    o.has_gid = 0;
    o.is_ramfs = is_ramfs ? 1 : 0;
    if (is_ramfs) {
        o.max_blocks = UINT64_MAX;
        o.max_inodes = UINT64_MAX;
    }
    if (!data || !*data) {
        if (out)
            *out = o;
        return 0;
    }
    p = data;
    for (;;) {
        const char *comma = strchr(p, ',');
        size_t tlen = comma ? (size_t)(comma - p) : strlen(p);
        const char *eq;
        size_t klen;
        char key[16];
        const char *val;
        size_t vlen;
        /* Empty segments are skipped (trailing comma is legal). */
        if (tlen == 0) {
            if (!comma)
                break;
            p = comma + 1;
            continue;
        }
        eq = memchr(p, '=', tlen);
        /* ramfs ignores bare keys and unknown keys alike; tmpfs
         * rejects a token with no '='. */
        if (!eq) {
            if (is_ramfs) {
                if (!comma)
                    break;
                p = comma + 1;
                continue;
            }
            return -TMPFS_EINVAL;
        }
        klen = (size_t)(eq - p);
        val = eq + 1;
        vlen = tlen - klen - 1;
        if (klen >= sizeof(key))
            return -TMPFS_EINVAL;
        memcpy(key, p, klen);
        key[klen] = '\0';
        /* Value token, NUL-terminated copy for the parsers.
         * 256 bytes: mount(2) data itself is capped at 256 in the
         * syscall layer, so longer values cannot arrive. */
        {
            char vbuf[256];
            uint64_t v;
            if (vlen >= sizeof(vbuf))
                return -TMPFS_EINVAL;
            memcpy(vbuf, val, vlen);
            vbuf[vlen] = '\0';
            if (is_ramfs) {
                /* ramfs parses mode/uid/gid strictly and ignores
                 * every other key (even with a garbage value). */
                if (!strcmp(key, "mode")) {
                    if (parse_uint_base(vbuf, 8, &v) != 0)
                        return -TMPFS_EINVAL;
                    o.mode = (uint32_t)(v & 07777);
                } else if (!strcmp(key, "uid")) {
                    if (tmpfs_parse_u64_base0(vbuf, &v) != 0)
                        return -TMPFS_EINVAL;
                    if (v > 0xFFFFFFFFull)
                        return -TMPFS_EINVAL;
                    o.uid = (uint32_t)v;
                    o.has_uid = 1;
                } else if (!strcmp(key, "gid")) {
                    if (tmpfs_parse_u64_base0(vbuf, &v) != 0)
                        return -TMPFS_EINVAL;
                    if (v > 0xFFFFFFFFull)
                        return -TMPFS_EINVAL;
                    o.gid = (uint32_t)v;
                    o.has_gid = 1;
                }
            } else if (!strcmp(key, "size")) {
                size_t vl = strlen(vbuf);
                if (vl > 0 && vbuf[vl - 1] == '%') {
                    /* Percent of totalram_pages, rounded up. */
                    char pctbuf[256];
                    uint64_t pct;
                    if (vl - 1 >= sizeof(pctbuf))
                        return -TMPFS_EINVAL;
                    memcpy(pctbuf, vbuf, vl - 1);
                    pctbuf[vl - 1] = '\0';
                    if (parse_uint_base(pctbuf, 10, &pct) != 0)
                        return -TMPFS_EINVAL;
                    o.max_blocks = tmpfs_pct_blocks(totalram_pages, pct);
                } else {
                    uint64_t bytes;
                    if (tmpfs_memparse(vbuf, &bytes) != 0)
                        return -TMPFS_EINVAL;
                    o.max_blocks = tmpfs_bytes_to_blocks(bytes);
                }
            } else if (!strcmp(key, "nr_blocks")) {
                if (tmpfs_parse_u64_base0(vbuf, &v) != 0)
                    return -TMPFS_EINVAL;
                if (v > (uint64_t)INT64_MAX)
                    return -TMPFS_EINVAL;
                o.max_blocks = v;
            } else if (!strcmp(key, "nr_inodes")) {
                if (tmpfs_parse_u64_base0(vbuf, &v) != 0)
                    return -TMPFS_EINVAL;
                if (v > (UINT64_MAX >> 10))
                    return -TMPFS_EINVAL;
                o.max_inodes = v;
            } else if (!strcmp(key, "mode")) {
                if (parse_uint_base(vbuf, 8, &v) != 0)
                    return -TMPFS_EINVAL;
                o.mode = (uint32_t)(v & 07777);
            } else if (!strcmp(key, "uid")) {
                if (tmpfs_parse_u64_base0(vbuf, &v) != 0)
                    return -TMPFS_EINVAL;
                if (v > 0xFFFFFFFFull)
                    return -TMPFS_EINVAL;
                o.uid = (uint32_t)v;
                o.has_uid = 1;
            } else if (!strcmp(key, "gid")) {
                if (tmpfs_parse_u64_base0(vbuf, &v) != 0)
                    return -TMPFS_EINVAL;
                if (v > 0xFFFFFFFFull)
                    return -TMPFS_EINVAL;
                o.gid = (uint32_t)v;
                o.has_gid = 1;
            } else if (!strcmp(key, "mpol")) {
                if (seen_mpol || !mpol_ok(vbuf))
                    return -TMPFS_EINVAL;
                seen_mpol = 1;
            } else {
                return -TMPFS_EINVAL;
            }
        }
        if (!comma)
            break;
        p = comma + 1;
    }
    if (out)
        *out = o;
    return 0;
}

static uint64_t tmpfs_used_blocks(const uint64_t *lens, size_t n)
{
    uint64_t sum = 0;
    size_t i;
    for (i = 0; i < n; i++) {
        uint64_t pages = (lens[i] + 4095) / 4096;
        if (sum > UINT64_MAX - pages)
            return UINT64_MAX;
        sum += pages;
    }
    return sum;
}

static uint64_t tmpfs_write_cap(uint64_t used_blocks, uint64_t max_blocks,
                         uint64_t file_len, uint64_t pos, uint64_t wlen)
{
    uint64_t cur_pages, free_pages, max_end, end;
    if (wlen == 0)
        return 0;
    if (max_blocks == UINT64_MAX)
        return wlen;
    cur_pages = (file_len + 4095) / 4096;
    if (file_len == 0)
        cur_pages = 0;
    free_pages = used_blocks >= max_blocks ? 0 : max_blocks - used_blocks;
    /* Largest end whose page count fits: current pages + free ones.
     * Overwriting inside the file is free, so the end may always
     * reach file_len. Saturate the byte multiplication. */
    if (cur_pages + free_pages > (UINT64_MAX / 4096))
        max_end = UINT64_MAX;
    else
        max_end = (cur_pages + free_pages) * 4096;
    if (max_end < file_len)
        max_end = file_len;
    end = pos + wlen;
    if (end > max_end)
        end = max_end;
    if (end <= pos)
        return 0;
    return end - pos;
}

static int tmpfs_can_create(uint64_t used_inodes, uint64_t max_inodes)
{
    if (max_inodes == UINT64_MAX)
        return 0;
    return used_inodes < max_inodes ? 0 : -TMPFS_ENOSPC;
}

static void tmpfs_statfs(const TmpfsOpts *o, uint64_t used_blocks,
                  uint64_t used_inodes, uint64_t *blocks, uint64_t *bfree,
                  uint64_t *files, uint64_t *ffree)
{
    if (o->is_ramfs) {
        *blocks = 0;
        *bfree = 0;
        *files = 0;
        *ffree = 0;
        return;
    }
    *blocks = o->max_blocks;
    *bfree = used_blocks >= o->max_blocks ? 0 : o->max_blocks - used_blocks;
    *files = o->max_inodes;
    *ffree = used_inodes >= o->max_inodes ? 0 : o->max_inodes - used_inodes;
}
