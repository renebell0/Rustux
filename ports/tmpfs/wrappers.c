/* Digest harness for the tmpfs/ramfs port: a deterministic
 * PRNG-driven op sequence (parse opts / create / write / truncate /
 * unlink / mkdir / statfs) over the C reference in tmpfs_opts.c.
 * The Rust port (rust/wrappers-rs/src/lib.rs + port.rs) replays
 * the identical sequence; `rust-anything diff` compares digests.
 * Option-string corpus = the host-recorded cases
 * (ports/tmpfs/host-record.txt) plus generated edge strings. */
#include <stdint.h>
#include <stddef.h>
#include "tmpfs_opts.c"

static uint64_t xs;
static uint64_t fnv;

static uint64_t xnext(void)
{
    xs ^= xs << 13;
    xs ^= xs >> 7;
    xs ^= xs << 17;
    return xs;
}

static void fold(uint64_t v)
{
    int i;
    for (i = 0; i < 8; i++) {
        fnv ^= (v >> (i * 8)) & 0xff;
        fnv *= 1099511628211ULL;
    }
}

#define TOTALRAM_PAGES 2047461ULL /* host MemTotal 8189844 KiB */
#define NFILES 8

static const char *kOpts[] = {
    "",
    "size=1M",
    "size=1024k",
    "size=1048576",
    "size=1g",
    "size=1%",
    "size=50%",
    "size=0",
    "size=1x",
    "size=",
    "size=-1M",
    "size=1M ",
    "size= 1M",
    "size=1MM",
    "size=1.5M",
    "size=+1M",
    "size=010M",
    "size=4097",
    "size=4096",
    "size=1K",
    "size=0K",
    "size=08",
    "size=09",
    "size=00M",
    "size=0x",
    "size=0x10",
    "size=0x10M",
    "size=010",
    "size=08M",
    "size=0b10M",
    "size=18446744073709551615",
    "size=18446744073709551616",
    "size=1T",
    "size=1P",
    "size=1E",
    "nr_inodes=7",
    "nr_inodes=0",
    "nr_inodes=010",
    "nr_inodes=0x10",
    "nr_inodes=100",
    "nr_inodes=08",
    "nr_inodes=0x",
    "nr_inodes=18014398509481983",
    "nr_inodes=18014398509481984",
    "nr_inodes=18446744073709551615",
    "nr_blocks=256",
    "nr_blocks=256,size=2M",
    "size=2M,nr_blocks=256",
    "nr_blocks=0x100",
    "nr_blocks=9223372036854775807",
    "nr_blocks=9223372036854775808",
    "nr_blocks=18446744073709551614",
    "mode=0700",
    "mode=777",
    "mode=07777",
    "mode=010000",
    "mode=077777",
    "mode=888",
    "mode=abc",
    "mode=0x1ff",
    "mode=08",
    "uid=0,gid=0",
    "uid=0,uid=0",
    "uid=0x0",
    "uid=4294967296",
    "uid=-1",
    "uid=abc",
    "unknown=1",
    "huge=1",
    "nosuid",
    "size=1M,mode=0700,nr_inodes=10",
    "size=1M,size=2M",
    "size=1M,",
    "mpol=bind:0",
    "mpol=interleave:0",
    "mpol=prefer:0",
    "mpol=default",
    "mpol=local",
    "mpol=preferred:0",
    "mpol=preferred",
    "mpol=bind:",
    "mpol=",
    "mpol=bind:0,mpol=bind:1",
    "mpol=bind:0-1",
    "size=1M,mpol=bind:0",
    "size=64K,nr_inodes=4",
    "nr_inodes=4,size=8192",
    "size=8192",
    "mode=0700,size=1M",
    "gid=0",
    "gid=4294967295",
    "size=100%",
    "size=200%",
    "size=3%",
};
#define NCORPUS (sizeof(kOpts) / sizeof(kOpts[0]))

static TmpfsOpts cur;
static uint64_t flen[NFILES];
static int alive[NFILES];
static int isdir[NFILES];

static uint64_t used_inodes(void)
{
    uint64_t n = 1; /* the mount root */
    int i;
    for (i = 0; i < NFILES; i++)
        if (alive[i])
            n++;
    return n;
}

static uint64_t used_blocks(void)
{
    uint64_t lens[NFILES];
    int i;
    for (i = 0; i < NFILES; i++)
        lens[i] = alive[i] && !isdir[i] ? flen[i] : 0;
    return tmpfs_used_blocks(lens, NFILES);
}

static void dump_state(void)
{
    uint64_t b, bf, f, ff;
    int i;
    fold(cur.max_blocks);
    fold(cur.max_inodes);
    fold(cur.mode);
    fold(cur.uid);
    fold(cur.gid);
    fold((uint64_t)cur.is_ramfs);
    for (i = 0; i < NFILES; i++) {
        fold((uint64_t)(alive[i] ? 1 : 0));
        fold((uint64_t)(isdir[i] ? 1 : 0));
        fold(flen[i]);
    }
    fold(used_blocks());
    fold(used_inodes());
    tmpfs_statfs(&cur, used_blocks(), used_inodes(), &b, &bf, &f, &ff);
    fold(b);
    fold(bf);
    fold(f);
    fold(ff);
}

static void reset_world(void)
{
    int i;
    tmpfs_parse_opts("", TOTALRAM_PAGES, 0, &cur);
    for (i = 0; i < NFILES; i++) {
        flen[i] = 0;
        alive[i] = 0;
        isdir[i] = 0;
    }
}

static uint64_t run_scenario(uint64_t seed, int nops)
{
    int k;
    xs = seed ? seed : 0x9E3779B97F4A7C15ULL;
    fnv = 1469598103934665603ULL;
    reset_world();

    for (k = 0; k < nops; k++) {
        uint64_t r = xnext();
        int op = (int)(r % 7);
        int slot = (int)((r >> 8) % NFILES);

        switch (op) {
        case 0: { /* (re)mount: parse a corpus option string */
            uint64_t r2 = xnext();
            const char *s = kOpts[r2 % NCORPUS];
            int ramfs = (int)((r2 >> 16) % 5) == 0;
            TmpfsOpts o;
            int rc = tmpfs_parse_opts(s, TOTALRAM_PAGES, ramfs, &o);
            fold((uint64_t)(rc + 100));
            if (rc == 0)
                cur = o;
            break;
        }
        case 1: /* create a file */
            if (!alive[slot]) {
                int rc = tmpfs_can_create(used_inodes(), cur.max_inodes);
                fold((uint64_t)(rc + 100));
                if (rc == 0) {
                    alive[slot] = 1;
                    isdir[slot] = 0;
                    flen[slot] = 0;
                }
            }
            break;
        case 2: { /* write into a live file */
            uint64_t pos, wlen, cap;
            if (!alive[slot] || isdir[slot])
                break;
            pos = xnext() % 20000;
            wlen = 1 + xnext() % 20000;
            cap = tmpfs_write_cap(used_blocks(), cur.max_blocks,
                                  flen[slot], pos, wlen);
            fold(cap);
            if (pos + cap > flen[slot])
                flen[slot] = pos + cap;
            break;
        }
        case 3: { /* truncate a live file (eager model) */
            uint64_t nl, need = 0;
            if (!alive[slot] || isdir[slot])
                break;
            nl = xnext() % 40000;
            if (nl > flen[slot]) {
                uint64_t curp = (flen[slot] + 4095) / 4096;
                uint64_t newp = (nl + 4095) / 4096;
                if (flen[slot] == 0)
                    curp = 0;
                need = newp - curp;
                if (cur.max_blocks != UINT64_MAX &&
                    used_blocks() + need > cur.max_blocks) {
                    fold((uint64_t)(-28 + 100));
                    break;
                }
            }
            flen[slot] = nl;
            fold(nl);
            break;
        }
        case 4: /* unlink */
            if (alive[slot]) {
                alive[slot] = 0;
                isdir[slot] = 0;
                flen[slot] = 0;
                fold(0xB000 + (uint64_t)slot);
            }
            break;
        case 5: /* mkdir */
            if (!alive[slot]) {
                int rc = tmpfs_can_create(used_inodes(), cur.max_inodes);
                fold((uint64_t)(rc + 100));
                if (rc == 0) {
                    alive[slot] = 1;
                    isdir[slot] = 1;
                    flen[slot] = 0;
                }
            }
            break;
        default: /* statfs snapshot */
            fold(0xF00D);
            break;
        }
        dump_state();
    }
    return fnv;
}

uint64_t wrap_tmpfs_seq(int64_t seed, int64_t nops_i, int64_t seed2)
{
    uint64_t a = run_scenario((uint64_t)seed, (int)(nops_i & 0xff) + 30);
    uint64_t b = run_scenario((uint64_t)seed2, (int)((nops_i >> 8) & 0xff) + 30);
    return a ^ (b * 0x9E3779B97F4A7C15ULL);
}
