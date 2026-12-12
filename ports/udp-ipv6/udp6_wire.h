/* udp6_wire.h — independent C reference for the UDP-over-IPv6 wire
 * layer (run-590). Written from RFC 8200 (IPv6 header), RFC 2460
 * §8.1 (UDP checksum mandatory in IPv6), RFC 4291 §2.7 (multicast
 * scopes) and RFC 4861 (solicited-node), NOT copied from
 * the kernel's net module: this is the second implementation
 * the Rust port (rust/wrappers-rs) and the kernel builder are diffed
 * against (see ref_check.py, the Python oracle). */
#ifndef UDP6_WIRE_H
#define UDP6_WIRE_H

#include <stddef.h>
#include <stdint.h>

/* RFC 1071 one's-complement sum, complemented. A buffer whose
 * checksum field is already correct folds to 0 (0xffff is the
 * negative-zero twin). */
uint16_t u6_csum16(const uint8_t *buf, size_t len);

/* True when a folded checksum residual is valid (0 or 0xffff). */
int u6_csum6_ok(uint16_t c);

/* Pseudo-header checksum over src/dst/plen/next + msg. */
uint16_t u6_csum6(const uint8_t src[16], const uint8_t dst[16],
                  uint32_t plen, uint8_t next,
                  const uint8_t *msg, size_t mlen);

/* Multicast predicates (RFC 4291 §2.7). */
int u6_is_mcast(const uint8_t a[16]);
int u6_is_ll_mcast(const uint8_t a[16]);

/* Ethernet multicast MAC 33:33:xx:xx:xx:xx (low 32 bits). */
void u6_mcast_mac(const uint8_t addr[16], uint8_t mac[6]);

/* Solicited-node multicast ff02::1:ff00::/104 for a target. */
void u6_solicited_node(const uint8_t target[16], uint8_t out[16]);

/* EUI-64 link-local from a MAC (RFC 4291 app. A). */
void u6_ll_addr(const uint8_t mac[6], uint8_t out[16]);

/* Ethernet + IPv6 + UDP datagram into f (flen bytes). Fixed 40-byte
 * IPv6 header, hop limit 64, no extension headers. The UDP checksum
 * is mandatory: a computed zero is transmitted as 0xffff (0 means
 * "no checksum", forbidden in IPv6). Returns the frame length, or
 * 0 when the payload/frame does not fit (u16 length overflow or
 * flen too small). */
size_t u6_build_udp6(uint8_t *f, size_t flen,
                     const uint8_t dmac[6], const uint8_t smac[6],
                     const uint8_t src[16], const uint8_t dst[16],
                     uint16_t sport, uint16_t dport,
                     const uint8_t *pay, size_t plen);

/* Parsed UDP datagram (payload bounded by the UDP length field). */
typedef struct {
    uint16_t sport, dport, ulen, cksum;
    const uint8_t *payload;
    size_t paylen;
} u6_udp_t;

/* 0 = ok, -1 = short/truncated/inconsistent length. Checksum is NOT
 * verified here — callers validate via u6_csum6 + u6_csum6_ok. */
int u6_parse_udp(const uint8_t *buf, size_t len, u6_udp_t *out);

/* Destination classification for the send path (mirrors the
 * the kernel send-path routing, same order). */
#define U6_ROUTE_LOOPBACK 0 /* ::1 — frame path, LO_Q */
#define U6_ROUTE_SELF_LL 1  /* our link-local — frame path, LO_Q */
#define U6_ROUTE_MCAST_LL 2 /* ff02::/16 — 33:33 MAC + local loop */
#define U6_ROUTE_ONLINK 3   /* fe80::/10 unicast — NDP resolve */
#define U6_ROUTE_NOROUTE 4  /* global / wider multicast — ENETUNREACH */
int u6_route_class(const uint8_t dst[16], const uint8_t self_ll[16]);

/* One socket row for the RX match (mirrors Udp6Sock's demux keys). */
typedef struct {
    uint16_t port;
    uint8_t addr[16];       /* :: = any */
    uint8_t mcast[4][16];   /* joined groups */
    int nmcast;             /* 0..4 */
    int peer_set;           /* connect()ed */
    uint16_t peer_port;
    uint8_t peer[16];
    uint8_t ns;
} u6_sock_t;

/* RX demux match: bitmask of socket indices (n <= 8) that take a
 * copy of a datagram from src:sport to dst:dport in namespace ns.
 * Unicast matches the FIRST socket only; multicast fans out to
 * every joined member (or socket bound to the group address).
 * A connect()ed socket only accepts its peer. */
uint32_t u6_match(const u6_sock_t *socks, int n,
                  const uint8_t src[16], uint16_t sport,
                  const uint8_t dst[16], uint16_t dport, uint8_t ns);

#endif /* UDP6_WIRE_H */
