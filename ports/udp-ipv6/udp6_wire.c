/* udp6_wire.c — independent C reference for the UDP-over-IPv6 wire
 * layer (run-590). See udp6_wire.h for the provenance note. */
#include "udp6_wire.h"

#include <string.h>

uint16_t u6_csum16(const uint8_t *buf, size_t len)
{
    uint32_t sum = 0;
    size_t i;
    for (i = 0; i + 1 < len; i += 2)
        sum += ((uint32_t)buf[i] << 8) | buf[i + 1];
    if (i < len)
        sum += (uint32_t)buf[i] << 8;
    while (sum >> 16)
        sum = (sum & 0xffff) + (sum >> 16);
    return (uint16_t)~sum;
}

int u6_csum6_ok(uint16_t c)
{
    return c == 0 || c == 0xffff;
}

uint16_t u6_csum6(const uint8_t src[16], const uint8_t dst[16],
                  uint32_t plen, uint8_t next,
                  const uint8_t *msg, size_t mlen)
{
    /* Pseudo-header: src(16) + dst(16) + plen(4) + zero(3) + next(1).
     * Summed in pieces to avoid a scratch buffer; u6_csum16 folds
     * each piece with its own complement, which is NOT the same as
     * summing the concatenation — so build one small tail and sum
     * the three parts with a shared accumulator instead. */
    uint32_t sum = 0;
    uint8_t tail[8];
    size_t i;
    for (i = 0; i + 1 < 16; i += 2)
        sum += ((uint32_t)src[i] << 8) | src[i + 1];
    for (i = 0; i + 1 < 16; i += 2)
        sum += ((uint32_t)dst[i] << 8) | dst[i + 1];
    tail[0] = (uint8_t)(plen >> 24);
    tail[1] = (uint8_t)(plen >> 16);
    tail[2] = (uint8_t)(plen >> 8);
    tail[3] = (uint8_t)plen;
    tail[4] = 0;
    tail[5] = 0;
    tail[6] = 0;
    tail[7] = next;
    for (i = 0; i + 1 < 8; i += 2)
        sum += ((uint32_t)tail[i] << 8) | tail[i + 1];
    for (i = 0; i + 1 < mlen; i += 2)
        sum += ((uint32_t)msg[i] << 8) | msg[i + 1];
    if (i < mlen)
        sum += (uint32_t)msg[i] << 8;
    while (sum >> 16)
        sum = (sum & 0xffff) + (sum >> 16);
    return (uint16_t)~sum;
}

int u6_is_mcast(const uint8_t a[16])
{
    return a[0] == 0xff;
}

int u6_is_ll_mcast(const uint8_t a[16])
{
    return a[0] == 0xff && a[1] == 0x02;
}

void u6_mcast_mac(const uint8_t addr[16], uint8_t mac[6])
{
    mac[0] = 0x33;
    mac[1] = 0x33;
    mac[2] = addr[12];
    mac[3] = addr[13];
    mac[4] = addr[14];
    mac[5] = addr[15];
}

void u6_solicited_node(const uint8_t target[16], uint8_t out[16])
{
    memset(out, 0, 16);
    out[0] = 0xff;
    out[1] = 0x02;
    out[11] = 0x01;
    out[12] = 0xff;
    out[13] = target[13];
    out[14] = target[14];
    out[15] = target[15];
}

void u6_ll_addr(const uint8_t mac[6], uint8_t out[16])
{
    memset(out, 0, 16);
    out[0] = 0xfe;
    out[1] = 0x80;
    out[8] = (uint8_t)(mac[0] ^ 0x02);
    out[9] = mac[1];
    out[10] = mac[2];
    out[11] = 0xff;
    out[12] = 0xfe;
    out[13] = mac[3];
    out[14] = mac[4];
    out[15] = mac[5];
}

size_t u6_build_udp6(uint8_t *f, size_t flen,
                     const uint8_t dmac[6], const uint8_t smac[6],
                     const uint8_t src[16], const uint8_t dst[16],
                     uint16_t sport, uint16_t dport,
                     const uint8_t *pay, size_t plen)
{
    size_t ulen, total, u;
    uint16_t ck;
    if (plen > 0xffff - 8)
        return 0;
    ulen = plen + 8;
    if (ulen > 0xffff - 40)
        return 0;
    total = ulen + 40;
    if (flen < 14 + total)
        return 0;
    memcpy(f, dmac, 6);
    memcpy(f + 6, smac, 6);
    f[12] = 0x86;
    f[13] = 0xdd;
    f[14] = 0x60; /* version 6, tc 0, flow 0 */
    f[15] = 0;
    f[16] = 0;
    f[17] = 0;
    f[18] = (uint8_t)(ulen >> 8);
    f[19] = (uint8_t)ulen;
    f[20] = 17; /* NH_UDP */
    f[21] = 64; /* hop limit */
    memcpy(f + 22, src, 16);
    memcpy(f + 38, dst, 16);
    u = 54;
    f[u] = (uint8_t)(sport >> 8);
    f[u + 1] = (uint8_t)sport;
    f[u + 2] = (uint8_t)(dport >> 8);
    f[u + 3] = (uint8_t)dport;
    f[u + 4] = (uint8_t)(ulen >> 8);
    f[u + 5] = (uint8_t)ulen;
    f[u + 6] = 0;
    f[u + 7] = 0;
    if (plen)
        memcpy(f + u + 8, pay, plen);
    ck = u6_csum6(src, dst, (uint32_t)ulen, 17, f + u, ulen);
    if (ck == 0)
        ck = 0xffff;
    f[u + 6] = (uint8_t)(ck >> 8);
    f[u + 7] = (uint8_t)ck;
    return 14 + total;
}

int u6_parse_udp(const uint8_t *buf, size_t len, u6_udp_t *out)
{
    size_t ulen;
    if (len < 8)
        return -1;
    ulen = ((size_t)buf[4] << 8) | buf[5];
    if (ulen < 8 || ulen > len)
        return -1;
    out->sport = (uint16_t)((buf[0] << 8) | buf[1]);
    out->dport = (uint16_t)((buf[2] << 8) | buf[3]);
    out->ulen = (uint16_t)ulen;
    out->cksum = (uint16_t)((buf[6] << 8) | buf[7]);
    out->payload = buf + 8;
    out->paylen = ulen - 8;
    return 0;
}

static int u6_is_loopback(const uint8_t a[16])
{
    static const uint8_t loopback[16] = {
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1
    };
    return memcmp(a, loopback, 16) == 0;
}

int u6_route_class(const uint8_t dst[16], const uint8_t self_ll[16])
{
    if (u6_is_loopback(dst))
        return U6_ROUTE_LOOPBACK;
    if (memcmp(dst, self_ll, 16) == 0)
        return U6_ROUTE_SELF_LL;
    if (u6_is_ll_mcast(dst))
        return U6_ROUTE_MCAST_LL;
    if (dst[0] == 0xfe && (dst[1] & 0xc0) == 0x80)
        return U6_ROUTE_ONLINK;
    return U6_ROUTE_NOROUTE;
}

uint32_t u6_match(const u6_sock_t *socks, int n,
                  const uint8_t src[16], uint16_t sport,
                  const uint8_t dst[16], uint16_t dport, uint8_t ns)
{
    static const uint8_t any6[16] = { 0 };
    uint32_t mask = 0;
    int mcast = u6_is_mcast(dst);
    int i, j;
    if (n < 0 || n > 8)
        return 0;
    for (i = 0; i < n; i++) {
        const u6_sock_t *k = &socks[i];
        if (k->ns != ns || k->port != dport)
            continue;
        if (mcast) {
            int joined = 0;
            for (j = 0; j < k->nmcast && j < 4; j++)
                if (memcmp(k->mcast[j], dst, 16) == 0)
                    joined = 1;
            if (!joined && memcmp(k->addr, dst, 16) != 0)
                continue;
        } else if (memcmp(k->addr, any6, 16) != 0
                   && memcmp(k->addr, dst, 16) != 0) {
            continue;
        }
        if (k->peer_set
            && (k->peer_port != sport || memcmp(k->peer, src, 16) != 0))
            continue;
        mask |= 1u << i;
        if (!mcast)
            break;
    }
    return mask;
}
