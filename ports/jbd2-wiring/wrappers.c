/* C reference for the run-644 pure decision surface, from
 * linux-ref v7.4-rc3 fs/ext4/super.c (ext4_load_journal /
 * needs_recovery) + Documentation/filesystems/ext4/journal.rst:
 * parse data=/norecovery options; replay iff journal present,
 * not norecovery, and dirty (INCOMPAT_RECOVER 0x4 or s_start!=0).
 * Digest harness: PRNG op sequence, FNV fold — the Rust port
 * replays identically; rust-anything diff compares digests. */
#include <stdint.h>
#include <stddef.h>
#include <string.h>

static int parse_ext_opts(const char *data, int *norecovery)
{
    *norecovery = 0;
    if (!data[0]) return 1;
    const char *p = data;
    for (;;) {
        const char *comma = strchr(p, ',');
        size_t n = comma ? (size_t)(comma - p) : strlen(p);
        if ((n == 12 && !strncmp(p, "data=ordered", n)) ||
            (n == 12 && !strncmp(p, "data=journal", n)) ||
            (n == 14 && !strncmp(p, "data=writeback", n))) {
        } else if (n == 10 && !strncmp(p, "norecovery", n)) {
            *norecovery = 1;
        } else {
            return 0;
        }
        if (!comma) return 1;
        p = comma + 1;
    }
}

static int recovery_needed(int has_journal, uint32_t incompat,
                           uint32_t journal_start, int norecovery)
{
    return has_journal && !norecovery &&
           ((incompat & 0x4u) || journal_start != 0);
}

static const char *corpus[] = {
    "", "data=ordered", "data=journal", "data=writeback",
    "norecovery", "data=ordered,norecovery", "norecovery,data=journal",
    "data=ordered,", ",data=ordered", "data=foo", "norecoveryy",
    "data=ordered,data=journal", "barrier=1", "data=",
    "norecovery,norecovery", "data=writeback,norecovery,",
};
#define NCORPUS (sizeof(corpus) / sizeof(corpus[0]))

static uint64_t xs, fnv;
static uint64_t xnext(void)
{
    xs ^= xs << 13; xs ^= xs >> 7; xs ^= xs << 17;
    return xs;
}
static void fold(uint64_t v)
{
    for (int i = 0; i < 8; i++) {
        fnv ^= (v >> (i * 8)) & 0xff;
        fnv *= 1099511628211ULL;
    }
}

uint64_t wrap_jbd2_seq(int64_t seed, int64_t nops_i, int64_t seed2)
{
    xs = (uint64_t)seed * 2654435761ULL + (uint64_t)seed2 + 1;
    fnv = 1469598103934665603ULL;
    int nops = nops_i < 0 ? 0 : (nops_i > 100000 ? 100000 : (int)nops_i);
    for (int i = 0; i < nops; i++) {
        uint64_t r = xnext();
        const char *opt = corpus[r % NCORPUS];
        int norec = -1;
        int ok = parse_ext_opts(opt, &norec);
        int has_j = (r >> 8) & 1;
        uint32_t incompat = (uint32_t)(r >> 16) & 0xff;
        uint32_t start = ((r >> 24) & 3) ? (uint32_t)(r >> 32) : 0;
        fold((uint64_t)ok);
        fold((uint64_t)(norec + 1));
        fold((uint64_t)recovery_needed(has_j, incompat, start, norec == 1));
    }
    return fnv;
}
