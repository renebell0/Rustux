// udp6test — UDP over IPv6 wire path + link-local multicast (run-590).
// Static-PIE C test, check() convention, exit = failure count.
// Covers, against the rung-01 loopback suite (inet6test.S):
//   - ::1 send/recv through the real frame path (build_udp6 + LO_Q +
//     ip6_demux + mandatory-checksum validation), not the shortcut;
//   - unicast to our own link-local address, learned via
//     connect()+getsockname() source selection (no other userspace
//     path exposes the EUI-64 address yet);
//   - IPV6_ADD/DROP_MEMBERSHIP + MULTICAST_IF/HOPS/LOOP get/set,
//     error values, and fan-out to every joined socket on the port
//     (SO_REUSEADDR shared bind), including MULTICAST_LOOP off;
//   - ENETUNREACH for global unicast and non-link-local multicast.
// Deliberately NOT covered here: send to an unresolved on-link
// fe80:: peer — route_mac6 spins its NDP rounds (up to ~4M ring
// drains) and the suite must not wait on a peer that never answers.
// Every recv carries SO_RCVTIMEO so a regression fails the check
// instead of hanging the suite.
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/types.h>
#include <unistd.h>

static int fails;

static void say(const char *s)
{
    if (write(1, s, strlen(s)) < 0) { /* ignore */ }
}

static void check(int ok, const char *what)
{
    char buf[96];
    snprintf(buf, sizeof(buf), "udp6test: %-34s %s\n",
             what, ok ? "ok" : "FAIL");
    say(buf);
    if (!ok) fails++;
}

static void mk6(struct sockaddr_in6 *a, const unsigned char *ip, int port)
{
    memset(a, 0, sizeof *a);
    a->sin6_family = AF_INET6;
    a->sin6_port = htons(port);
    memcpy(&a->sin6_addr, ip, 16);
}

static const unsigned char IP6_LOOPBACK[16] = {
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1
};
static const unsigned char IP6_ALLNODES[16] = {
    0xff, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1
};
static const unsigned char IP6_GLOBAL[16] = {
    0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1
};
static const unsigned char IP6_SITE_MC[16] = {
    0xff, 0x05, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1
};

static int set_timeout(int fd, long usec)
{
    struct timeval tv = { usec / 1000000, usec % 1000000 };
    return setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
}

int main(void)
{
    struct sockaddr_in6 a, b, peer;
    socklen_t alen;
    char rbuf[64];
    int one = 1, zero = 0, v;
    socklen_t vlen;
    struct ipv6_mreq mr;

    int A = socket(AF_INET6, SOCK_DGRAM, 0);
    check(A >= 0, "socket A");
    int B = socket(AF_INET6, SOCK_DGRAM, 0);
    check(B >= 0, "socket B");
    int S = socket(AF_INET6, SOCK_DGRAM, 0);
    check(S >= 0, "socket S sender");
    if (A < 0 || B < 0 || S < 0) return fails ? fails : 1;

    /* Receivers share port 41001 via SO_REUSEADDR — the multicast
       pattern. Without it the second bind must fail (checked below
       on a fresh socket). */
    check(setsockopt(A, SOL_SOCKET, SO_REUSEADDR, &one, 4) == 0,
          "A reuseaddr");
    check(setsockopt(B, SOL_SOCKET, SO_REUSEADDR, &one, 4) == 0,
          "B reuseaddr");
    mk6(&a, (const unsigned char[16]){0}, 41001);
    check(bind(A, (struct sockaddr *)&a, sizeof a) == 0, "bind A ::41001");
    check(bind(B, (struct sockaddr *)&a, sizeof a) == 0,
          "bind B ::41001 reuse");
    int D = socket(AF_INET6, SOCK_DGRAM, 0);
    check(D >= 0, "socket D");
    if (D >= 0) {
        check(bind(D, (struct sockaddr *)&a, sizeof a) == -1
              && errno == EADDRINUSE, "bind D no-reuse EADDRINUSE");
        close(D);
    }
    check(set_timeout(A, 2000000) == 0, "A rcvtimeo 2s");
    check(set_timeout(B, 2000000) == 0, "B rcvtimeo 2s");

    /* --- ::1 loopback through the frame path --- */
    mk6(&a, IP6_LOOPBACK, 41001);
    check(sendto(S, "ping6", 5, 0, (struct sockaddr *)&a, sizeof a) == 5,
          "sendto ::1");
    alen = sizeof peer;
    memset(&peer, 0, sizeof peer);
    ssize_t n = recvfrom(A, rbuf, sizeof rbuf, 0,
                         (struct sockaddr *)&peer, &alen);
    check(n == 5 && memcmp(rbuf, "ping6", 5) == 0, "recv ::1 payload");
    check(peer.sin6_family == AF_INET6
          && memcmp(&peer.sin6_addr, IP6_LOOPBACK, 16) == 0
          && peer.sin6_port != 0, "recv ::1 src sockaddr");
    /* Sender auto-bound: getsockname reports a nonzero port. */
    alen = sizeof b;
    memset(&b, 0, sizeof b);
    check(getsockname(S, (struct sockaddr *)&b, &alen) == 0
          && b.sin6_port != 0, "sender auto-bound");

    /* --- learn our link-local via connect()+getsockname --- */
    int C = socket(AF_INET6, SOCK_DGRAM, 0);
    check(C >= 0, "socket C");
    unsigned char ll[16] = {0};
    if (C >= 0) {
        mk6(&a, IP6_ALLNODES, 9);
        check(connect(C, (struct sockaddr *)&a, sizeof a) == 0,
              "connect C ff02::1");
        alen = sizeof b;
        memset(&b, 0, sizeof b);
        check(getsockname(C, (struct sockaddr *)&b, &alen) == 0,
              "getsockname C");
        memcpy(ll, &b.sin6_addr, 16);
        check(ll[0] == 0xfe && (ll[1] & 0xc0) == 0x80,
              "getsockname C is link-local");
        /* Unicast to our own link-local: NDP static answer +
           frame path (LO_Q -> ip6_demux -> udp6_rx). */
        mk6(&a, ll, 41001);
        check(sendto(S, "ll-wire", 7, 0, (struct sockaddr *)&a,
                     sizeof a) == 7, "sendto own ll");
        alen = sizeof peer;
        memset(&peer, 0, sizeof peer);
        n = recvfrom(A, rbuf, sizeof rbuf, 0,
                     (struct sockaddr *)&peer, &alen);
        check(n == 7 && memcmp(rbuf, "ll-wire", 7) == 0,
              "recv own-ll payload");
        check(memcmp(&peer.sin6_addr, ll, 16) == 0,
              "recv own-ll src addr");
        close(C);
    }

    /* --- multicast option get/set defaults and errors --- */
    vlen = sizeof v;
    check(getsockopt(A, IPPROTO_IPV6, IPV6_MULTICAST_LOOP, &v, &vlen) == 0
          && v == 1, "mcast loop default 1");
    check(getsockopt(A, IPPROTO_IPV6, IPV6_MULTICAST_HOPS, &v, &vlen) == 0
          && v == 1, "mcast hops default 1");
    check(getsockopt(A, IPPROTO_IPV6, IPV6_MULTICAST_IF, &v, &vlen) == 0
          && v == 0, "mcast if default 0");
    v = 5;
    check(setsockopt(A, IPPROTO_IPV6, IPV6_MULTICAST_HOPS, &v, 4) == 0,
          "mcast hops set 5");
    check(getsockopt(A, IPPROTO_IPV6, IPV6_MULTICAST_HOPS, &v, &vlen) == 0
          && v == 5, "mcast hops get 5");
    v = -1;
    check(setsockopt(A, IPPROTO_IPV6, IPV6_MULTICAST_HOPS, &v, 4) == 0,
          "mcast hops set -1");
    check(getsockopt(A, IPPROTO_IPV6, IPV6_MULTICAST_HOPS, &v, &vlen) == 0
          && v == -1, "mcast hops get -1");
    v = 256;
    check(setsockopt(A, IPPROTO_IPV6, IPV6_MULTICAST_HOPS, &v, 4) == -1
          && errno == EINVAL, "mcast hops 256 EINVAL");
    v = 1;
    check(setsockopt(A, IPPROTO_IPV6, IPV6_MULTICAST_HOPS, &v, 4) == 0,
          "mcast hops restore 1");
    check(getsockopt(A, IPPROTO_IPV6, IPV6_ADD_MEMBERSHIP, &v, &vlen) == -1
          && errno == ENOPROTOOPT, "mcast add get ENOPROTOOPT");

    memset(&mr, 0, sizeof mr);
    memcpy(&mr.ipv6mr_multiaddr, IP6_ALLNODES, 16);
    mr.ipv6mr_interface = 0;
    check(setsockopt(A, IPPROTO_IPV6, IPV6_ADD_MEMBERSHIP, &mr,
                     sizeof mr) == 0, "A join ff02::1");
    check(setsockopt(A, IPPROTO_IPV6, IPV6_ADD_MEMBERSHIP, &mr,
                     sizeof mr) == -1 && errno == EADDRINUSE,
          "A rejoin EADDRINUSE");
    memcpy(&mr.ipv6mr_multiaddr, IP6_LOOPBACK, 16);
    check(setsockopt(A, IPPROTO_IPV6, IPV6_ADD_MEMBERSHIP, &mr,
                     sizeof mr) == -1 && errno == EINVAL,
          "join unicast EINVAL");
    memcpy(&mr.ipv6mr_multiaddr, IP6_ALLNODES, 16);
    check(setsockopt(A, IPPROTO_IPV6, IPV6_ADD_MEMBERSHIP, &mr,
                     19) == -1 && errno == EINVAL,
          "join short optlen EINVAL");
    check(setsockopt(B, IPPROTO_IPV6, IPV6_ADD_MEMBERSHIP, &mr,
                     sizeof mr) == 0, "B join ff02::1");

    /* --- multicast fan-out: one send, both members receive --- */
    mk6(&a, IP6_ALLNODES, 41001);
    check(sendto(S, "mcast1", 6, 0, (struct sockaddr *)&a, sizeof a) == 6,
          "sendto ff02::1");
    alen = sizeof peer;
    n = recvfrom(A, rbuf, sizeof rbuf, 0, (struct sockaddr *)&peer, &alen);
    check(n == 6 && memcmp(rbuf, "mcast1", 6) == 0, "A recv mcast1");
    check(memcmp(&peer.sin6_addr, ll, 16) == 0, "mcast1 src is our ll");
    alen = sizeof peer;
    n = recvfrom(B, rbuf, sizeof rbuf, 0, (struct sockaddr *)&peer, &alen);
    check(n == 6 && memcmp(rbuf, "mcast1", 6) == 0, "B recv mcast1 fan-out");

    /* --- MULTICAST_LOOP off: a member sender gets no self-copy ---
       L binds the group port too (reuse), joins, and sends with
       loop off: A and B receive, L must not. With loop back on, L
       does receive its own copy. */
    int L = socket(AF_INET6, SOCK_DGRAM, 0);
    check(L >= 0, "socket L");
    if (L >= 0) {
        check(setsockopt(L, SOL_SOCKET, SO_REUSEADDR, &one, 4) == 0,
              "L reuseaddr");
        mk6(&a, (const unsigned char[16]){0}, 41001);
        check(bind(L, (struct sockaddr *)&a, sizeof a) == 0,
              "bind L ::41001 reuse");
        check(set_timeout(L, 300000) == 0, "L rcvtimeo 300ms");
        check(setsockopt(L, IPPROTO_IPV6, IPV6_ADD_MEMBERSHIP, &mr,
                         sizeof mr) == 0, "L join ff02::1");
        check(setsockopt(L, IPPROTO_IPV6, IPV6_MULTICAST_LOOP, &zero,
                         4) == 0, "L loop off");
        mk6(&a, IP6_ALLNODES, 41001);
        check(sendto(L, "mcast2", 6, 0, (struct sockaddr *)&a,
                     sizeof a) == 6, "sendto ff02::1 loop-off");
        alen = sizeof peer;
        n = recvfrom(A, rbuf, sizeof rbuf, 0, (struct sockaddr *)&peer,
                     &alen);
        check(n == 6 && memcmp(rbuf, "mcast2", 6) == 0, "A recv mcast2");
        alen = sizeof peer;
        n = recvfrom(B, rbuf, sizeof rbuf, 0, (struct sockaddr *)&peer,
                     &alen);
        check(n == 6 && memcmp(rbuf, "mcast2", 6) == 0, "B recv mcast2");
        alen = sizeof peer;
        n = recvfrom(L, rbuf, sizeof rbuf, 0, (struct sockaddr *)&peer,
                     &alen);
        check(n == -1 && errno == EAGAIN, "L no self-copy loop-off");
        check(setsockopt(L, IPPROTO_IPV6, IPV6_MULTICAST_LOOP, &one,
                         4) == 0, "L loop on");
        check(sendto(L, "mcast2b", 7, 0, (struct sockaddr *)&a,
                     sizeof a) == 7, "sendto ff02::1 loop-on");
        alen = sizeof peer;
        n = recvfrom(L, rbuf, sizeof rbuf, 0, (struct sockaddr *)&peer,
                     &alen);
        check(n == 7 && memcmp(rbuf, "mcast2b", 7) == 0,
              "L self-copy loop-on");
        alen = sizeof peer;
        n = recvfrom(A, rbuf, sizeof rbuf, 0, (struct sockaddr *)&peer,
                     &alen);
        check(n == 7 && memcmp(rbuf, "mcast2b", 7) == 0,
              "A recv mcast2b");
        alen = sizeof peer;
        n = recvfrom(B, rbuf, sizeof rbuf, 0, (struct sockaddr *)&peer,
                     &alen);
        check(n == 7 && memcmp(rbuf, "mcast2b", 7) == 0,
              "B recv mcast2b");
        close(L);
    }

    /* --- DROP_MEMBERSHIP: B leaves, A still receives --- */
    check(setsockopt(B, IPPROTO_IPV6, IPV6_DROP_MEMBERSHIP, &mr,
                     sizeof mr) == 0, "B leave ff02::1");
    check(setsockopt(B, IPPROTO_IPV6, IPV6_DROP_MEMBERSHIP, &mr,
                     sizeof mr) == -1 && errno == EADDRNOTAVAIL,
          "B re-leave EADDRNOTAVAIL");
    check(sendto(S, "mcast3", 6, 0, (struct sockaddr *)&a, sizeof a) == 6,
          "sendto ff02::1 after leave");
    alen = sizeof peer;
    n = recvfrom(A, rbuf, sizeof rbuf, 0, (struct sockaddr *)&peer, &alen);
    check(n == 6 && memcmp(rbuf, "mcast3", 6) == 0, "A recv mcast3");
    check(set_timeout(B, 300000) == 0, "B rcvtimeo 300ms");
    alen = sizeof peer;
    n = recvfrom(B, rbuf, sizeof rbuf, 0, (struct sockaddr *)&peer, &alen);
    check(n == -1 && errno == EAGAIN, "B no copy after leave");

    /* --- no-route errors --- */
    mk6(&a, IP6_GLOBAL, 41001);
    check(sendto(S, "x", 1, 0, (struct sockaddr *)&a, sizeof a) == -1
          && errno == ENETUNREACH, "sendto global ENETUNREACH");
    mk6(&a, IP6_SITE_MC, 41001);
    check(sendto(S, "x", 1, 0, (struct sockaddr *)&a, sizeof a) == -1
          && errno == ENETUNREACH, "sendto ff05::1 ENETUNREACH");

    close(A);
    close(B);
    close(S);
    say("udp6test: done\n");
    return fails;
}
