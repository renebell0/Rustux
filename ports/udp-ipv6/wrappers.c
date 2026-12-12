/* wrappers.c — digest harness for the udp6_wire port (run-590).
 * A deterministic PRNG-driven op sequence over the C reference in
 * udp6_wire.c. The Rust port (rust/wrappers-rs/src/port.rs) replays
 * the identical sequence; `rust-anything diff` compares digests.
 * Ops mix frame building (byte-exactness), parsing + checksum
 * validation, route classification, the membership match matrix,
 * and the address helpers. The op count is bounded to 30..285
 * (the sysfs/tmpfs pattern): the record generator feeds extreme
 * boundary seeds, and an unbounded count would loop billions of
 * times and time out the record. */
#include <stdint.h>
#include <string.h>
#include "udp6_wire.h"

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

static void fold_bytes(const uint8_t *b, size_t n)
{
    size_t i;
    fold((uint64_t)n);
    for (i = 0; i < n; i++) {
        fnv ^= b[i];
        fnv *= 1099511628211ULL;
    }
}

/* Address pool shared with the Rust port (same order). */
static const uint8_t POOL[8][16] = {
    { 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1 }, /* ::1 */
    { 0 },                                              /* :: */
    { 0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1 },
    { 0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 9 },
    { 0xff, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1 },
    { 0xff, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2 },
    { 0xff, 0x05, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1 },
    { 0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1 },
};

static const uint16_t PORTS[6] = { 41001, 41002, 5000, 9, 53, 0 };
static const uint8_t MAC[6] = { 0x52, 0x54, 0x00, 0x12, 0x34, 0x56 };

/* One digest over nops wire ops. Exported for rust-anything. */
uint64_t wrap_udp6_seq(int64_t seed, int64_t nops_i, int64_t seed2)
{
    uint8_t frame[1600];
    uint8_t pay[64];
    uint64_t nops = (uint64_t)((nops_i & 0xff) + 30);
    uint64_t i;
    size_t flen = 0;
    int have_frame = 0;
    xs = (uint64_t)seed * 0x9e3779b97f4a7c15ULL + (uint64_t)seed2 + 0x12345;
    fnv = 1469598103934665603ULL;
    for (i = 0; i < nops; i++) {
        unsigned op = (unsigned)(xnext() % 6);
        switch (op) {
        case 0: { /* build a frame, fold its bytes */
            const uint8_t *src = POOL[xnext() % 8];
            const uint8_t *dst = POOL[xnext() % 8];
            uint16_t sport = PORTS[xnext() % 6];
            uint16_t dport = PORTS[xnext() % 6];
            size_t plen = (size_t)(xnext() % 49);
            size_t j;
            uint8_t dm[6];
            if (u6_is_mcast(dst))
                u6_mcast_mac(dst, dm);
            else
                memcpy(dm, MAC, 6);
            for (j = 0; j < plen; j++)
                pay[j] = (uint8_t)(xnext() & 0xff);
            flen = u6_build_udp6(frame, sizeof frame, dm, MAC,
                                 src, dst, sport, dport, pay, plen);
            have_frame = flen != 0;
            fold((uint64_t)flen);
            if (have_frame)
                fold_bytes(frame, flen);
            break;
        }
        case 1: { /* parse the last frame, validate its checksum */
            u6_udp_t u;
            if (!have_frame || flen < 54) {
                fold(0xffffffffffffffffULL);
                break;
            }
            if (u6_parse_udp(frame + 54, flen - 54, &u) != 0) {
                fold(0xeeeeeeeeeeeeeeeeULL);
                break;
            }
            fold(u.sport);
            fold(u.dport);
            fold(u.ulen);
            fold(u.cksum);
            fold(u.paylen);
            /* The IPv6 src/dst sit at fixed frame offsets. */
            fold(u6_csum6_ok(u6_csum6(frame + 22, frame + 38,
                                      u.ulen, 17, frame + 54, u.ulen)));
            break;
        }
        case 2: { /* route class + multicast MAC of a random addr */
            const uint8_t *dst = POOL[xnext() % 8];
            uint8_t ll[16], mm[6];
            u6_ll_addr(MAC, ll);
            fold((uint64_t)u6_route_class(dst, ll));
            fold(u6_is_mcast(dst));
            fold(u6_is_ll_mcast(dst));
            u6_mcast_mac(dst, mm);
            fold_bytes(mm, 6);
            break;
        }
        case 3: { /* membership match over a random 3-socket table */
            u6_sock_t socks[3];
            const uint8_t *src = POOL[xnext() % 8];
            const uint8_t *dst = POOL[xnext() % 8];
            uint16_t sport = PORTS[xnext() % 6];
            uint16_t dport = PORTS[xnext() % 6];
            uint8_t ns = (uint8_t)(xnext() & 1);
            int s;
            memset(socks, 0, sizeof socks);
            for (s = 0; s < 3; s++) {
                int g, ng = (int)(xnext() % 3);
                socks[s].port = PORTS[xnext() % 6];
                memcpy(socks[s].addr, POOL[xnext() % 8], 16);
                for (g = 0; g < ng; g++)
                    memcpy(socks[s].mcast[g], POOL[4 + (xnext() % 2)], 16);
                socks[s].nmcast = ng;
                socks[s].peer_set = (int)(xnext() & 1);
                socks[s].peer_port = PORTS[xnext() % 6];
                memcpy(socks[s].peer, POOL[xnext() % 8], 16);
                socks[s].ns = (uint8_t)(xnext() & 1);
            }
            fold(u6_match(socks, 3, src, sport, dst, dport, ns));
            break;
        }
        case 4: { /* checksum of a random message */
            const uint8_t *src = POOL[xnext() % 8];
            const uint8_t *dst = POOL[xnext() % 8];
            size_t mlen = (size_t)(xnext() % 65);
            size_t j;
            for (j = 0; j < mlen; j++)
                pay[j] = (uint8_t)(xnext() & 0xff);
            fold(u6_csum6(src, dst, (uint32_t)mlen, 17, pay, mlen));
            fold(u6_csum6_ok(u6_csum6(src, dst, (uint32_t)mlen, 17,
                                      pay, mlen)));
            break;
        }
        default: { /* address helpers from a random MAC */
            uint8_t m[6], ll[16], sn[16];
            int j;
            for (j = 0; j < 6; j++)
                m[j] = (uint8_t)(xnext() & 0xff);
            u6_ll_addr(m, ll);
            fold_bytes(ll, 16);
            u6_solicited_node(ll, sn);
            fold_bytes(sn, 16);
            break;
        }
        }
    }
    return fnv;
}
