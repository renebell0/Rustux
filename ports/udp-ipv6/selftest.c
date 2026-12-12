/* selftest.c — host selftest for the udp6_wire.c reference (run-590).
 * Golden frame bytes come from ref_check.py (the independent Python
 * oracle); everything else is structural (lengths, round-trips,
 * route classes, match matrix). Exit 0 = pass, else failure count. */
#include <stdio.h>
#include <string.h>
#include "udp6_wire.h"

static int fails;

#define CHECK(c, what) do { \
    if (!(c)) { printf("FAIL: %s\n", what); fails++; } \
} while (0)

static int hex2bin(const char *hex, uint8_t *out, size_t n)
{
    size_t i;
    if (strlen(hex) != n * 2)
        return -1;
    for (i = 0; i < n; i++) {
        unsigned v;
        if (sscanf(hex + 2 * i, "%2x", &v) != 1)
            return -1;
        out[i] = (uint8_t)v;
    }
    return 0;
}

int main(void)
{
    static const uint8_t mac[6] = { 0x52, 0x54, 0x00, 0x12, 0x34, 0x56 };
    static const uint8_t loopback[16] = {
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1
    };
    static const uint8_t allnodes[16] = {
        0xff, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1
    };
    static const uint8_t sitemc[16] = {
        0xff, 0x05, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1
    };
    static const uint8_t global[16] = {
        0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1
    };
    uint8_t f[1600], gold[256], ll[16], sn[16], mm[6];
    u6_udp_t u;
    size_t n;
    uint16_t ck;
    int i;

    /* EUI-64 link-local + solicited-node + multicast MAC. */
    u6_ll_addr(mac, ll);
    CHECK(hex2bin("fe80000000000000505400fffe123456", gold, 16) == 0
          && memcmp(ll, gold, 16) == 0, "ll_addr EUI-64");
    u6_solicited_node(ll, sn);
    CHECK(hex2bin("ff0200000000000000000001ff123456", gold, 16) == 0
          && memcmp(sn, gold, 16) == 0, "solicited_node ll");
    u6_mcast_mac(allnodes, mm);
    CHECK(memcmp(mm, "\x33\x33\x00\x00\x00\x01", 6) == 0,
          "mcast_mac ff02::1");
    CHECK(u6_is_mcast(allnodes) && u6_is_ll_mcast(allnodes),
          "predicates ff02::1");
    CHECK(u6_is_mcast(sitemc) && !u6_is_ll_mcast(sitemc),
          "predicates ff05::1");
    CHECK(!u6_is_mcast(loopback) && !u6_is_ll_mcast(loopback),
          "predicates ::1");

    /* Golden frame 1 (::1 -> ::1, 41001/41002, "ping6") — byte-exact
     * against the Python oracle. */
    n = u6_build_udp6(f, sizeof f, mac, mac, loopback, loopback,
                      41001, 41002, (const uint8_t *)"ping6", 5);
    CHECK(n == 67, "frame1 length 67");
    CHECK(hex2bin("52540012345652540012345686dd60000000000d1140"
                  "00000000000000000000000000000001000000000000"
                  "00000000000000000001a029a02a000daaad70696e6736",
                  gold, 67) == 0 && memcmp(f, gold, 67) == 0,
          "frame1 bytes");
    CHECK(u6_parse_udp(f + 54, n - 54, &u) == 0
          && u.sport == 41001 && u.dport == 41002 && u.paylen == 5
          && memcmp(u.payload, "ping6", 5) == 0, "frame1 parse");
    CHECK(u.cksum != 0, "frame1 cksum nonzero");
    CHECK(u6_csum6_ok(u6_csum6(loopback, loopback, u.ulen, 17,
                               f + 54, u.ulen)), "frame1 cksum validates");

    /* Golden frame 2 (fe80::1 -> ff02::1, 5000/41001, "mcast1"). */
    {
        uint8_t s2[16] = {
            0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1
        };
        n = u6_build_udp6(f, sizeof f, mm, mac, s2, allnodes,
                          5000, 41001, (const uint8_t *)"mcast1", 6);
        CHECK(n == 68, "frame2 length 68");
        CHECK(hex2bin("33330000000152540012345686dd60000000000e11"
                      "40fe800000000000000000000000000001ff020000"
                      "0000000000000000000000011388a029000e0b936d"
                      "6361737431",
                      gold, 68) == 0 && memcmp(f, gold, 68) == 0,
              "frame2 bytes");
        CHECK(u6_parse_udp(f + 54, n - 54, &u) == 0
              && u.sport == 5000 && u.dport == 41001
              && u.paylen == 6, "frame2 parse");
        CHECK(u6_csum6_ok(u6_csum6(s2, allnodes, u.ulen, 17,
                                   f + 54, u.ulen)),
              "frame2 cksum validates");
    }

    /* Zero-checksum mapping: payload bf84 makes the computed sum 0,
     * so the transmitted field must be 0xffff (found by brute force
     * in the oracle). A corrupted payload must fail validation. */
    {
        static const uint8_t pay[2] = { 0xbf, 0x84 };
        n = u6_build_udp6(f, sizeof f, mac, mac, loopback, loopback,
                          41001, 41002, pay, 2);
        CHECK(n == 64, "zero-cksum frame length");
        CHECK(u6_parse_udp(f + 54, n - 54, &u) == 0
              && u.cksum == 0xffff, "zero cksum stored as 0xffff");
        CHECK(u6_csum6_ok(u6_csum6(loopback, loopback, u.ulen, 17,
                                   f + 54, u.ulen)),
              "zero-cksum frame validates");
        f[54 + 8] ^= 0x01; /* corrupt one payload byte */
        CHECK(!u6_csum6_ok(u6_csum6(loopback, loopback, u.ulen, 17,
                                    f + 54, u.ulen)),
              "corrupt payload fails cksum");
    }

    /* Builder bounds: oversize payload and short buffer -> 0. */
    CHECK(u6_build_udp6(f, sizeof f, mac, mac, loopback, loopback,
                        1, 2, (const uint8_t *)"x", 0xffff) == 0,
          "oversize payload rejected");
    CHECK(u6_build_udp6(f, 60, mac, mac, loopback, loopback,
                        1, 2, (const uint8_t *)"hello", 5) == 0,
          "short buffer rejected");
    /* Parser bounds. */
    CHECK(u6_parse_udp((const uint8_t *)"\x00\x01\x02", 3, &u) == -1,
          "parse short rejected");
    {
        /* ulen field 9 but only 8 bytes present. */
        static const uint8_t short_udp[8] = {
            0x10, 0x00, 0x20, 0x00, 0x00, 0x09, 0x00, 0x00
        };
        CHECK(u6_parse_udp(short_udp, 8, &u) == -1,
              "parse truncated ulen rejected");
    }

    /* Route classes. */
    {
        uint8_t onlink[16] = {
            0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x7
        };
        CHECK(u6_route_class(loopback, ll) == U6_ROUTE_LOOPBACK,
              "route ::1");
        CHECK(u6_route_class(ll, ll) == U6_ROUTE_SELF_LL, "route self ll");
        CHECK(u6_route_class(allnodes, ll) == U6_ROUTE_MCAST_LL,
              "route ff02::1");
        CHECK(u6_route_class(onlink, ll) == U6_ROUTE_ONLINK,
              "route fe80::7");
        CHECK(u6_route_class(global, ll) == U6_ROUTE_NOROUTE,
              "route global");
        CHECK(u6_route_class(sitemc, ll) == U6_ROUTE_NOROUTE,
              "route ff05::1");
    }

    /* Match matrix: unicast first-match, multicast fan-out, peer
     * filter, namespace filter, bound-group-address reception. */
    {
        u6_sock_t socks[3];
        uint8_t src[16] = {
            0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 9
        };
        memset(socks, 0, sizeof socks);
        socks[0].port = 41001;
        socks[0].ns = 0;
        memcpy(socks[0].mcast[0], allnodes, 16);
        socks[0].nmcast = 1;
        socks[1].port = 41001;
        socks[1].ns = 0;
        memcpy(socks[1].mcast[0], allnodes, 16);
        socks[1].nmcast = 1;
        socks[2].port = 41001;
        socks[2].ns = 1; /* other netns */
        memcpy(socks[2].mcast[0], allnodes, 16);
        socks[2].nmcast = 1;
        CHECK(u6_match(socks, 3, src, 5000, allnodes, 41001, 0) == 0x3,
              "match mcast fan-out 0x3");
        CHECK(u6_match(socks, 3, src, 5000, loopback, 41001, 0) == 0x1,
              "match unicast first only");
        CHECK(u6_match(socks, 3, src, 5000, allnodes, 41002, 0) == 0x0,
              "match wrong port none");
        CHECK(u6_match(socks, 3, src, 5000, allnodes, 41001, 1) == 0x4,
              "match ns filter");
        /* Peer filter: socket 0 connected to a different peer. */
        socks[0].peer_set = 1;
        socks[0].peer_port = 6000;
        memset(socks[0].peer, 0, 16);
        CHECK(u6_match(socks, 3, src, 5000, allnodes, 41001, 0) == 0x2,
              "match peer filter drops 0");
        socks[0].peer_port = 5000;
        memcpy(socks[0].peer, src, 16);
        CHECK(u6_match(socks, 3, src, 5000, allnodes, 41001, 0) == 0x3,
              "match peer filter passes 0");
        socks[0].peer_set = 0;
        /* Bound to the group address itself also receives. */
        memset(socks[1].mcast, 0, sizeof socks[1].mcast);
        socks[1].nmcast = 0;
        memcpy(socks[1].addr, allnodes, 16);
        CHECK(u6_match(socks, 3, src, 5000, allnodes, 41001, 0) == 0x3,
              "match bound-group-addr receives");
    }
    (void)ck;
    (void)i;
    if (fails == 0)
        printf("udp6 selftest: PASS\n");
    else
        printf("udp6 selftest: %d FAILURES\n", fails);
    return fails;
}
