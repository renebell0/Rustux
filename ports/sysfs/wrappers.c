/* Digest harness for the sysfs_fmt port: a deterministic PRNG-driven
 * op sequence over the C reference in sysfs_fmt.c. The Rust port
 * (rust/wrappers-rs/src/lib.rs + port.rs) replays the identical
 * sequence; `rust-anything diff` compares digests. The op corpus
 * mixes boundary values (0, 1, 0xffff, u64::MAX, 512-sector
 * capacities) with generated ones, and exercises the -1 truncation
 * path by shrinking the scratch buffer on every 7th op. */
#include <stdint.h>
#include <stddef.h>
#include "sysfs_fmt.c"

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

static void fold_bytes(const char *b, int n)
{
    int i;
    if (n < 0) {
        fold(0xffffffffffffffffULL);
        return;
    }
    fold((uint64_t)n);
    for (i = 0; i < n; i++) {
        fnv ^= (unsigned char)b[i];
        fnv *= 1099511628211ULL;
    }
}

/* One digest over nops formatter calls. Exported for rust-anything.
 * The op count is bounded to 30..285 (tmpfs pattern): the record
 * generator feeds extreme boundary seeds (i32::MIN, i64::MAX, ...),
 * and an unbounded count would loop billions of times and time out
 * the record — 107 of 223 cases did exactly that before the bound. */
uint64_t wrap_sysfs_seq(int64_t seed, int64_t nops_i, int64_t seed2)
{
    char out[64];
    uint64_t nops = (uint64_t)((nops_i & 0xff) + 30);
    uint64_t i;
    xs = (uint64_t)seed * 0x9e3779b97f4a7c15ULL + (uint64_t)seed2 + 0x12345;
    fnv = 1469598103934665603ULL;
    for (i = 0; i < nops; i++) {
        unsigned op = (unsigned)(xnext() % 10);
        /* Every 7th op uses a 3-byte scratch to force the -1 path. */
        size_t cap = (i % 7 == 6) ? 3 : sizeof(out);
        uint64_t v = xnext();
        int n = -2;
        switch (op) {
        case 0: /* decimal: boundaries + generated */
            if ((i % 5) == 0)
                v = 0;
            else if ((i % 5) == 1)
                v = 1;
            else if ((i % 5) == 2)
                v = 0xffffffffffffffffULL;
            else if ((i % 5) == 3)
                v = 512;
            n = sys_fmt_u64(out, cap, v);
            break;
        case 1: /* hex: vendor-sized + generated */
            if ((i % 4) == 0)
                v = 0x8086;
            else if ((i % 4) == 1)
                v = 0x100e;
            else if ((i % 4) == 2)
                v = 0;
            n = sys_fmt_hex(out, cap, v);
            break;
        case 2: /* fixed-width hex: 2/4/6 */
            n = sys_fmt_hexw(out, cap, v & 0xffffff, 2 + 2 * (unsigned)(xnext() % 3));
            break;
        case 3: { /* MAC */
            unsigned char mac[6];
            int k;
            for (k = 0; k < 6; k++)
                mac[k] = (unsigned char)(xnext() & 0xff);
            if ((i % 3) == 0) {
                mac[0] = 0x52;
                mac[1] = 0x54;
                mac[2] = 0x00;
                mac[3] = 0x12;
                mac[4] = 0x34;
                mac[5] = 0x56;
            } else if ((i % 3) == 1) {
                mac[0] = mac[1] = mac[2] = mac[3] = mac[4] = mac[5] = 0;
            }
            n = sys_fmt_mac(out, cap, mac);
            break;
        }
        case 4: { /* BDF — draws hoisted: C arg order is unspecified */
            unsigned b = (unsigned)(xnext() % 256);
            unsigned d = (unsigned)(xnext() % 32);
            unsigned f = (unsigned)(xnext() % 8);
            n = sys_fmt_bdf(out, cap, b, d, f);
            break;
        }
        case 5: { /* major:minor — draws hoisted, same reason */
            unsigned mj = (unsigned)(xnext() % 300);
            unsigned mn = (unsigned)(xnext() % 256);
            n = sys_fmt_devnum(out, cap, mj, mn);
            break;
        }
        case 6: /* CPU range */
            n = sys_fmt_cpu_range(out, cap, 1 + (unsigned)(xnext() % 8));
            break;
        case 7: /* sd name */
            n = sys_fmt_sdname(out, cap, (unsigned)(xnext() % 26));
            break;
        case 8: /* nvme name */
            n = sys_fmt_nvme(out, cap, (unsigned)(xnext() % 4));
            break;
        default: /* loop name */
            n = sys_fmt_loop(out, cap, (unsigned)(xnext() % 8));
            break;
        }
        fold_bytes(out, n);
    }
    return fnv;
}
