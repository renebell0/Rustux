// uidmap.c — independent C reference for Rustux rung U1 (run-608)
// user-namespace id-map logic: parse/validate uid_map+gid_map text,
// single-extent write permission, inner<->outer id translation.
//
// Rules recorded on host Linux 7.0.0-56-generic (2026-12-10, see
// userns-oracle.c + ~/workspace/rustux-team/user-namespaces-oracle.log):
//  parse: lines "first lower count" (decimal u32s, spaces/tabs); empty
//    input, blank lines, trailing junk, 4th number, count 0, u32
//    overflow of any field or of first+count / lower+count -> EINVAL;
//    overlap in EITHER the first- or lower-space -> EINVAL; unsorted
//    extents are FINE; no trailing newline is FINE.
//  write permission (single write only; 2nd write -> EPERM):
//    unprivileged writer: exactly one extent, count 1, lower == the
//      writer's own euid/egid; gid_map additionally needs setgroups
//      == "deny" first (else EPERM).
//    privileged writer (CAP_SETUID/CAP_SETGID in the parent ns):
//      every extent's lower-range must be contained in the parent
//      map (else EPERM); the setgroups-deny gate does NOT apply.
//    self-write of one's own map -> EPERM (enforced at the proc
//      layer, not here; see the kernel).
//  translation: unmapped id -> -1 (the kernel renders overflow 65534).
//  Rustux bound (documented divergence, host allows >=64 extents
//  within a page): at most 8 extents per map; more -> EINVAL.
//
// The `wrap_*` functions are the rust-anything record/diff surface:
// scalar in, scalar out, deterministic. wrap_parse_digest drives a
// seeded text generator (same PRNG both sides) so `record` covers
// the parser; the other three pin the arithmetic/permission matrix.
#include <stdint.h>
#include <stddef.h>

#define U1_EPERM (-1)
#define U1_EINVAL (-22)
#define U1_MAX_EXTENTS 8
#define U1_OVERFLOW ((int64_t)-1)

typedef struct { uint32_t first, lower, count; } extent_t;

// ---- deterministic PRNG (xorshift64star), shared with the Rust port ----
static uint64_t xs64(uint64_t *s) {
    uint64_t x = *s;
    x ^= x >> 12; x ^= x << 25; x ^= x >> 27;
    *s = x;
    return x * 2685821657736338717ULL;
}

// ---- parser: returns 0 or -EINVAL; fills ext[] + *n on success ----
static int parse_map(const char *text, size_t len, extent_t *ext, int *n) {
    *n = 0;
    if (len == 0) return U1_EINVAL;
    size_t pos = 0;
    while (pos < len) {
        // one line: up to the next '\n' (or end of input)
        size_t eol = pos;
        while (eol < len && text[eol] != '\n') eol++;
        size_t ls = pos, le = eol; // line span [ls, le)
        // skip leading spaces/tabs
        while (ls < le && (text[ls] == ' ' || text[ls] == '\t')) ls++;
        if (ls == le) return U1_EINVAL; // blank line
        uint32_t v[3];
        for (int f = 0; f < 3; f++) {
            if (ls >= le || text[ls] < '0' || text[ls] > '9') return U1_EINVAL;
            uint64_t acc = 0;
            while (ls < le && text[ls] >= '0' && text[ls] <= '9') {
                acc = acc * 10 + (uint64_t)(text[ls] - '0');
                if (acc > 0xffffffffULL) return U1_EINVAL;
                ls++;
            }
            v[f] = (uint32_t)acc;
            if (f < 2) {
                if (ls >= le || (text[ls] != ' ' && text[ls] != '\t')) return U1_EINVAL;
                while (ls < le && (text[ls] == ' ' || text[ls] == '\t')) ls++;
            }
        }
        while (ls < le && (text[ls] == ' ' || text[ls] == '\t')) ls++;
        if (ls != le) return U1_EINVAL; // trailing junk / 4th number
        if (v[2] == 0) return U1_EINVAL;
        if ((uint64_t)v[0] + v[2] > 0x100000000ULL) return U1_EINVAL;
        if ((uint64_t)v[1] + v[2] > 0x100000000ULL) return U1_EINVAL;
        if (*n >= U1_MAX_EXTENTS) return U1_EINVAL;
        // overlap in either space against earlier extents
        for (int i = 0; i < *n; i++) {
            uint64_t f0 = ext[i].first, f1 = (uint64_t)ext[i].first + ext[i].count;
            uint64_t l0 = ext[i].lower, l1 = (uint64_t)ext[i].lower + ext[i].count;
            uint64_t nf0 = v[0], nf1 = (uint64_t)v[0] + v[2];
            uint64_t nl0 = v[1], nl1 = (uint64_t)v[1] + v[2];
            if (nf0 < f1 && f0 < nf1) return U1_EINVAL;
            if (nl0 < l1 && l0 < nl1) return U1_EINVAL;
        }
        ext[*n].first = v[0]; ext[*n].lower = v[1]; ext[*n].count = v[2];
        (*n)++;
        pos = (eol < len) ? eol + 1 : len;
    }
    if (*n == 0) return U1_EINVAL;
    return 0;
}

static int64_t map_one(int64_t id, const extent_t *ext, int n, int forward) {
    for (int i = 0; i < n; i++) {
        uint32_t a = forward ? ext[i].first : ext[i].lower;
        uint32_t b = forward ? ext[i].lower : ext[i].first;
        if ((uint64_t)id >= a && (uint64_t)id < (uint64_t)a + ext[i].count)
            return (int64_t)(b + (uint32_t)(id - (int64_t)a));
    }
    return U1_OVERFLOW;
}

// range [lo, lo+count) contained in the union of parent extents?
static int range_covered(uint32_t lo, uint32_t count, const extent_t *p, int pn) {
    uint64_t end = (uint64_t)lo + count;
    uint64_t cur = lo;
    while (cur < end) {
        int adv = 0;
        for (int i = 0; i < pn; i++) {
            uint64_t s = p[i].lower, e = (uint64_t)p[i].lower + p[i].count;
            if (cur >= s && cur < e) { cur = e; adv = 1; break; }
        }
        if (!adv) return 0;
    }
    return 1;
}

// write permission for an already-parsed map. privileged = writer
// has CAP_SETUID/CAP_SETGID in the parent ns; own_id = writer's
// euid (uid_map) or egid (gid_map) in the parent ns.
static int write_ok(const extent_t *ext, int n, const extent_t *par, int pn,
                    int privileged, int is_gid, int setgroups_deny, uint32_t own_id) {
    if (is_gid && !setgroups_deny && !privileged) return U1_EPERM;
    if (!privileged) {
        if (n != 1 || ext[0].count != 1 || ext[0].lower != own_id) return U1_EPERM;
        return 0;
    }
    for (int i = 0; i < n; i++)
        if (!range_covered(ext[i].lower, ext[i].count, par, pn)) return U1_EPERM;
    return 0;
}

// ---- FNV-1a digest over the structured result ----
static uint64_t fnv_mix(uint64_t h, const void *p, size_t n) {
    const unsigned char *b = (const unsigned char *)p;
    for (size_t i = 0; i < n; i++) { h ^= b[i]; h *= 1099511628211ULL; }
    return h;
}

// ---- seeded text generator (must match the Rust port exactly) ----
static const uint64_t POOL[] = { 0, 1, 2, 3, 5, 10, 65533, 65534, 65535,
    65536, 0x7fffffffULL, 0x80000000ULL, 0xfffffffeULL, 0xffffffffULL,
    0x100000000ULL /* forces a u32-overflow parse failure */ };
#define POOL_N (sizeof(POOL) / sizeof(POOL[0]))

static size_t gen_text(char *buf, size_t cap, uint64_t seed, int64_t mode) {
    uint64_t r = seed | 1;
    size_t n = 0;
    if (mode == 0) {
        int lines = 1 + (int)(xs64(&r) % 3);
        for (int l = 0; l < lines; l++) {
            for (int f = 0; f < 3; f++) {
                uint64_t v = POOL[xs64(&r) % POOL_N];
                char num[24]; int m = 0;
                if (v == 0) num[m++] = '0';
                else { char rev[24]; int k = 0; while (v) { rev[k++] = (char)('0' + v % 10); v /= 10; } while (k) num[m++] = rev[--k]; }
                num[m] = 0;
                for (int i = 0; i < m && n < cap; i++) buf[n++] = num[i];
                if (f < 2 && n < cap) buf[n++] = ' ';
            }
            if (l + 1 < lines || (xs64(&r) & 1)) { if (n < cap) buf[n++] = '\n'; }
        }
    } else if (mode == 1) {
        size_t want = 1 + (size_t)(xs64(&r) % 64);
        for (size_t i = 0; i < want && n < cap; i++) buf[n++] = (char)xs64(&r);
    } else {
        static const char *tpl[] = {
            "", "0 0 0", "0 0 1 xyz", "0 0 1\n\n", "4294967295 0 1",
            "0 0 4294967296", "-1 0 1", "  0   0   1  ", "0\t0\t1\n", "0 0 1",
            "0 0 1\n1 1 1\n0 0 1\n", "10 10 1\n0 0 1\n", "0 5 2\n2 5 2\n",
            "0 0 1\n1 1 1\n2 2 1\n3 3 1\n4 4 1\n5 5 1\n6 6 1\n7 7 1\n8 8 1\n",
            "0 65534 1\n", "0 0 1\n1 1 1\n",
        };
        const char *t = tpl[xs64(&r) % (sizeof(tpl) / sizeof(tpl[0]))];
        while (*t && n < cap) buf[n++] = *t++;
    }
    return n;
}

// ---- record/diff surface (all int64_t in/out) ----

int64_t wrap_parse_digest(uint64_t seed, int64_t len, int64_t mode) {
    (void)len;
    char text[512];
    int64_t m = mode % 3; if (m < 0) m += 3;
    size_t n = gen_text(text, sizeof text, seed, (int)m);
    extent_t ext[U1_MAX_EXTENTS]; int ne = 0;
    int st = parse_map(text, n, ext, &ne);
    // parent map: single extent derived from the seed; own id likewise.
    uint64_t r = (seed ^ 0x9e3779b97f4a7c15ULL) | 1;
    extent_t par[1] = { { 0, (uint32_t)(POOL[xs64(&r) % POOL_N] & 0xffffffffULL),
                          (uint32_t)(1 + xs64(&r) % 70000) } };
    uint32_t own = (uint32_t)(POOL[xs64(&r) % POOL_N] & 0xffffffffULL);
    int privileged = (int)(xs64(&r) & 1);
    int is_gid = (int)(xs64(&r) & 1);
    int deny = (int)(xs64(&r) & 1);
    int wst = (st == 0)
        ? write_ok(ext, ne, par, 1, privileged, is_gid, deny, own)
        : st;
    static const int64_t probes[] = { 0, 1, 2, 65534, 65535, 0xffffffffLL };
    uint64_t h = 14695981039346656037ULL;
    h = fnv_mix(h, &st, sizeof st);
    h = fnv_mix(h, &wst, sizeof wst);
    h = fnv_mix(h, &ne, sizeof ne);
    for (int i = 0; i < ne; i++) h = fnv_mix(h, &ext[i], sizeof ext[i]);
    for (size_t i = 0; i < sizeof(probes) / sizeof(probes[0]); i++) {
        int64_t fwd = (st == 0) ? map_one(probes[i], ext, ne, 1) : U1_OVERFLOW;
        int64_t rev = (st == 0) ? map_one(probes[i], ext, ne, 0) : U1_OVERFLOW;
        h = fnv_mix(h, &fwd, sizeof fwd);
        h = fnv_mix(h, &rev, sizeof rev);
    }
    h = fnv_mix(h, &par[0], sizeof par[0]);
    h = fnv_mix(h, &own, sizeof own);
    return (int64_t)h;
}

int64_t wrap_map_id(uint64_t id, uint64_t first, uint64_t lower, uint64_t count) {
    extent_t e = { (uint32_t)(first % 70000), (uint32_t)(lower % 70000),
                   (uint32_t)(count % 5) };
    return map_one((int64_t)(id % 70000), &e, 1, 1);
}

int64_t wrap_unmap_id(uint64_t id, uint64_t first, uint64_t lower, uint64_t count) {
    extent_t e = { (uint32_t)(first % 70000), (uint32_t)(lower % 70000),
                   (uint32_t)(count % 5) };
    return map_one((int64_t)(id % 70000), &e, 1, 0);
}

// Single-extent write permission. Inputs are shaped into the
// interesting region (same shaping in the Rust port).
int64_t wrap_write_ok(uint64_t first, uint64_t lower, uint64_t count,
                      uint64_t plower, uint64_t pcount, int64_t privileged,
                      int64_t already_written, int64_t is_gid,
                      int64_t setgroups_deny, uint64_t own_id) {
    if (already_written) return U1_EPERM;
    extent_t e = { (uint32_t)(first % 70000), (uint32_t)(lower % 70000),
                   (uint32_t)(count % 5) };
    extent_t p = { 0, (uint32_t)(plower % 70000),
                   (uint32_t)(1 + (pcount % 70000)) };
    if (e.count == 0) return U1_EINVAL;
    if ((uint64_t)e.first + e.count > 0x100000000ULL) return U1_EINVAL;
    if ((uint64_t)e.lower + e.count > 0x100000000ULL) return U1_EINVAL;
    return write_ok(&e, 1, &p, 1, privileged != 0, is_gid != 0,
                    setgroups_deny != 0, (uint32_t)(own_id % 70000));
}
