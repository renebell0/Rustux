/* C reference for the run-644/652 pure decision surface, from
 * linux-ref v7.4-rc3 fs/ext4/super.c (ext4_load_journal /
 * needs_recovery) + Documentation/filesystems/ext4/journal.rst:
 * parse data=/norecovery options; replay iff journal present,
 * not norecovery, and dirty (INCOMPAT_RECOVER 0x4 or s_start!=0).
 * Digest harness: PRNG op sequence, FNV fold — the Rust port
 * replays identically; rust-anything diff compares digests. */
#include <stdint.h>
#include <stddef.h>
#include <string.h>

/* run-680: mode retained, last data= wins (super.c Opt_data
 * clears EXT4_MOUNT_DATA_FLAGS then sets); default ordered.
 * Mode values are the EXT4_MOUNT_*_DATA flags. */
static int parse_ext_opts(const char *data, int *norecovery,
                          uint32_t *mode, int *mode_given)
{
    *norecovery = 0;
    *mode = 0x0800; /* EXT4_MOUNT_ORDERED_DATA */
    *mode_given = 0;
    if (!data[0]) return 1;
    const char *p = data;
    for (;;) {
        const char *comma = strchr(p, ',');
        size_t n = comma ? (size_t)(comma - p) : strlen(p);
        if (n == 12 && !strncmp(p, "data=ordered", n)) {
            *mode = 0x0800; *mode_given = 1;
        } else if (n == 12 && !strncmp(p, "data=journal", n)) {
            *mode = 0x0400; *mode_given = 1;
        } else if (n == 14 && !strncmp(p, "data=writeback", n)) {
            *mode = 0x0c00; *mode_given = 1;
        } else if (n == 10 && !strncmp(p, "norecovery", n)) {
            *norecovery = 1;
        } else {
            return 0;
        }
        if (!comma) return 1;
        p = comma + 1;
    }
}

/* Effective mode: EXT4_JOURNAL_DATA_FL (0x4000) on the inode
 * forces journal mode (ext4_should_journal_data). */
static uint32_t effective_mode(uint32_t mode, uint32_t inode_flags)
{
    return (inode_flags & 0x4000u) ? 0x0400u : mode;
}

/* Where file data sits relative to the metadata commit
 * (journal.rst): 0 = in the journal with the metadata,
 * 1 = home before the commit (ordered), 2 = held until
 * checkpoint, lost on crash (writeback). */
static int data_disposition(uint32_t eff_mode)
{
    if (eff_mode == 0x0400) return 0;
    if (eff_mode == 0x0800) return 1;
    return 2;
}

static int recovery_needed(int has_journal, uint32_t incompat,
                           uint32_t journal_start, int norecovery)
{
    return has_journal && !norecovery &&
           ((incompat & 0x4u) || journal_start != 0);
}

/* run-652 decisions. Orphan action (fs/ext4/orphan.c):
 * 0 clear list (iget fails), 1 delete, 2 keep listed, 3 unlink
 * (already deleted, or truncate already complete). */
static int orphan_action(uint32_t ino, uint32_t first_ino, uint32_t inodes,
                         uint32_t mode, uint32_t links, int beyond_eof,
                         int eligible)
{
    if (ino < first_ino || ino > inodes) return 0;
    if (mode == 0) return 3;
    if (links > 0) return beyond_eof ? 2 : 3;
    return eligible ? 1 : 2;
}

/* GPT entry acceptance (UEFI 2.10 / is_gpt_valid bounds as the
 * kernel collector applies them) + overlap vs a registered slot. */
static int gpt_entry_ok(uint64_t first, uint64_t last, uint64_t fu,
                        uint64_t lu, uint64_t total_sectors)
{
    return last >= first && first >= fu && last <= lu &&
           last < total_sectors;
}
static int part_overlap(uint64_t s, uint64_t c, uint64_t first, uint64_t count)
{
    if (c == 0) return 0;
    return first < s + c && s < first + count;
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
        uint32_t mode = 0;
        int mode_given = -1;
        int ok = parse_ext_opts(opt, &norec, &mode, &mode_given);
        int has_j = (r >> 8) & 1;
        uint32_t incompat = (uint32_t)(r >> 16) & 0xff;
        uint32_t start = ((r >> 24) & 3) ? (uint32_t)(r >> 32) : 0;
        fold((uint64_t)ok);
        fold((uint64_t)(norec + 1));
        fold((uint64_t)mode);
        fold((uint64_t)(mode_given + 1));
        fold((uint64_t)effective_mode(mode, (uint32_t)(r >> 36)));
        fold((uint64_t)data_disposition(effective_mode(mode, (uint32_t)(r >> 36))));
        fold((uint64_t)recovery_needed(has_j, incompat, start, norec == 1));
        uint32_t ino = (uint32_t)(r >> 40) % 2100;
        fold((uint64_t)orphan_action(ino, 11, 2048,
             ((r >> 12) & 3) ? 0x81a4 : 0, (uint32_t)((r >> 20) & 3),
             (r >> 28) & 1, (r >> 30) & 1));
        uint64_t first = (r >> 8) % 5000, last = first + ((r >> 24) % 2000) - 500;
        fold((uint64_t)gpt_entry_ok(first, last, 34, 8000, 8192));
        fold((uint64_t)part_overlap((r >> 16) % 4000, (r >> 32) % 2000,
                                    first, (r >> 48) % 2000));
    }
    return fnv;
}
