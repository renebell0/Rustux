/* tmpfs/ramfs mount-option parser + accounting — C reference.
 *
 * Behaviour recorded against real Linux (host kernel, user+mount
 * namespace, MemTotal 8189844 KiB = 2047461 pages) in
 * ports/tmpfs/host-record.txt. No linux-ref tree is available in
 * this environment (see ports/tmpfs/README.md); the reference is
 * written from the host observations + tmpfs(5), and selftest.c
 * re-verifies it against live mounts on every run.
 *
 * Observed rules (host):
 *  - tmpfs defaults: blocks = files = totalram_pages/2 (floor);
 *    the mount root itself consumes 1 inode (fresh ffree = files-1).
 *  - size=<memparse>: base-0 number (0x hex, leading 0 octal, else
 *    decimal) + one suffix k/K/m/M/g/G/t/T/p/P/e/E (1024-based,
 *    saturating on overflow); no suffix = bytes; blocks =
 *    DIV_ROUND_UP(bytes, 4096) with u64 wraparound, so size=2^64-1
 *    wraps to 0 blocks. "%" suffix = percent of totalram_pages,
 *    rounded UP: blocks = ceil(pages*pct/100). Leading/trailing
 *    space, '+', '.', double suffix, empty value -> EINVAL.
 *    size=0 is legal (0 blocks). "08"/"09" fail (the octal "0"
 *    leaves "8"/"9" as trailing junk); "0K" is legal (0).
 *  - nr_blocks=<base-0 u64>: last of size/nr_blocks wins; valid
 *    iff value <= LONG_MAX (2^63-1); u64max-1/u64max -> EINVAL.
 *  - nr_inodes=<base-0 u64>: valid iff value <= 2^54-1
 *    (ULONG_MAX>>10); larger -> EINVAL. nr_inodes=0 is legal.
 *  - mode=<octal digits>: applied as mode & 07777 (010000 -> 0,
 *    077777 -> 07777); non-octal/empty -> EINVAL. Default 01777.
 *  - uid=/gid=<base-0 u32>: duplicates last-wins. (Host also
 *    requires the id to be mapped in the caller's user namespace;
 *    Rustux has no such mapping, so the port checks the parse only.)
 *  - mpol=<policy>: accepted: bind:<list>, interleave:<list>,
 *    prefer:<list>, default, local; list = comma-separated single
 *    decimal node ids (ranges rejected on the 1-node host).
 *    "preferred*" rejected; empty/missing list rejected; a second
 *    mpol= rejected. Stored opaquely (Rustux has no NUMA).
 *  - unknown key -> EINVAL; empty segments skipped (trailing comma
 *    OK); duplicates of size/nr_blocks/nr_inodes/mode/uid/gid
 *    last-wins.
 *  - ramfs: default root mode 0755 (tmpfs: 01777); mode=/uid=/gid=
 *    are parsed strictly (bad values -> EINVAL) and applied, but
 *    size/nr_blocks/nr_inodes/mpol/unknown keys are ignored
 *    entirely (even with garbage values); statfs blocks=0 files=0
 *    ffree=0 with no limits.
 *  - size limit counts ALLOCATED pages: used = sum ceil(len/4096)
 *    over live names; nr_inodes counts NAMES (every dentry incl.
 *    hardlink aliases, dirs, symlinks, fifos) + the mount root.
 *  - write: partial write up to the remaining pages, then ENOSPC
 *    on the next write. fallocate past the limit -> ENOSPC.
 *    truncate growth past the limit succeeds on Linux (lazy pages);
 *    Rustux buffers are eager, so the port's truncate enforces the
 *    limit (documented divergence, safe direction).
 */
#ifndef TMPFS_OPTS_H
#define TMPFS_OPTS_H

#include <stdint.h>
#include <stddef.h>

#define TMPFS_EINVAL 22
#define TMPFS_ENOSPC 28

typedef struct {
    uint64_t max_blocks; /* u64 max = unlimited (ramfs) */
    uint64_t max_inodes; /* u64 max = unlimited (ramfs) */
    uint32_t mode;       /* root mode, already & 07777 */
    uint32_t uid;
    uint32_t gid;
    int has_uid;
    int has_gid;
    int is_ramfs;
} TmpfsOpts;

/* Parse `data` (NULL/"" = defaults) for tmpfs (is_ramfs=0) or ramfs
 * (is_ramfs=1). Returns 0 or -TMPFS_EINVAL. totalram_pages is the
 * machine's page count (host: 2047461). */
static int tmpfs_parse_opts(const char *data, uint64_t totalram_pages,
                     int is_ramfs, TmpfsOpts *out);

/* Wrapping DIV_ROUND_UP(bytes, 4096): (bytes+4095)>>12 in u64, so
 * U64_MAX wraps to 0 — the host-observed quirk. */
static inline uint64_t tmpfs_bytes_to_blocks(uint64_t bytes)
{
    return (uint64_t)(bytes + (uint64_t)4095) >> 12;
}

/* ceil(totalram_pages * pct / 100), saturating. */
static uint64_t tmpfs_pct_blocks(uint64_t totalram_pages, uint64_t pct);

/* Base-0 u64: "0x.." hex, leading "0" octal, else decimal. No sign,
 * no spaces, no trailing garbage; overflow -> error. */
static int tmpfs_parse_u64_base0(const char *s, uint64_t *out);

/* memparse: decimal digits + optional single suffix
 * [kKmMgGtTpPeE] (1024^n, saturating); no suffix = bytes.
 * Rejects empty, sign, space, '.', double suffix, trailing junk. */
static int tmpfs_memparse(const char *s, uint64_t *out_bytes);

/* Sum of ceil(len/4096) over the live names, saturating. */
static uint64_t tmpfs_used_blocks(const uint64_t *lens, size_t n);

/* Bytes of a write at `pos` of length `wlen` into a file of length
 * `file_len` that the size limit admits (0..wlen). 0 with wlen > 0
 * means the caller must answer ENOSPC. */
static uint64_t tmpfs_write_cap(uint64_t used_blocks, uint64_t max_blocks,
                         uint64_t file_len, uint64_t pos, uint64_t wlen);

/* 0 if one more name fits under the inode limit, -ENOSPC else. */
static int tmpfs_can_create(uint64_t used_inodes, uint64_t max_inodes);

/* statfs view: blocks/bfree/files/ffree for the mount. ramfs
 * reports all zeros. `used_inodes` includes the mount root. */
static void tmpfs_statfs(const TmpfsOpts *o, uint64_t used_blocks,
                  uint64_t used_inodes, uint64_t *blocks, uint64_t *bfree,
                  uint64_t *files, uint64_t *ffree);

#endif
