// record.c — record host-Linux AF_INET6 behavior for the Rustux
// AF_INET6 rung (record -> port -> diff -> gate). Each line printed
// is one JSON object: {"case": "...", "got": <int or string>}.
//
// Build: gcc -O2 -Wall -o record record.c
// Run:   ./record   (no network needed; loopback only, except the
//        ENETUNREACH probe which needs no route to 2001:db8::/32)
#define _GNU_SOURCE
#include <stdio.h>
#include <string.h>
#include <errno.h>
#include <unistd.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <poll.h>

static void jstr(const char *k, const char *v) { printf("{\"case\":\"%s\",\"got\":\"%s\"}\n", k, v); }
static void jint(const char *k, long v) { printf("{\"case\":\"%s\",\"got\":%ld}\n", k, v); }
// errno as a negative number, the way the kernel returns it in rax.
static void jerr(const char *k, int e) { printf("{\"case\":\"%s\",\"got\":%d}\n", k, -e); }

static void sa6(struct sockaddr_in6 *s, const char *addr, int port) {
    memset(s, 0, sizeof(*s));
    s->sin6_family = AF_INET6;
    s->sin6_port = htons(port);
    inet_pton(AF_INET6, addr, &s->sin6_addr);
}

int main(void) {
    setvbuf(stdout, NULL, _IOLBF, 0);
    alarm(20); // any unexpected block aborts the run, lines stay flushed
    int fd, fd2, lfd, cfd, afd;
    struct sockaddr_in6 sa, peer;
    socklen_t sl;
    char buf[64];
    int one = 1, v;

    // 1-6: socket() creation matrix
    fd = socket(AF_INET6, SOCK_DGRAM, 0);
    jint("socket_dgram", fd >= 0 ? 0 : -errno);
    if (fd >= 0) close(fd);
    fd = socket(AF_INET6, SOCK_STREAM, 0);
    jint("socket_stream", fd >= 0 ? 0 : -errno);
    if (fd >= 0) close(fd);
    fd = socket(AF_INET6, SOCK_SEQPACKET, 0);
    jint("socket_seqpacket", fd >= 0 ? 0 : -errno);
    if (fd >= 0) close(fd);
    fd = socket(AF_INET6, SOCK_DGRAM, IPPROTO_TCP);
    jint("socket_dgram_tcp_proto", fd >= 0 ? 0 : -errno);
    if (fd >= 0) close(fd);
    fd = socket(AF_INET6, SOCK_STREAM, IPPROTO_UDP);
    jint("socket_stream_udp_proto", fd >= 0 ? 0 : -errno);
    if (fd >= 0) close(fd);
    fd = socket(AF_INET6, SOCK_RAW, 0);
    jint("socket_raw", fd >= 0 ? 0 : -errno);
    if (fd >= 0) close(fd);

    // 7: bind UDP6 :: :40001
    fd = socket(AF_INET6, SOCK_DGRAM, 0);
    sa6(&sa, "::", 40001);
    jint("bind_udp_any", bind(fd, (void *)&sa, sizeof(sa)) == 0 ? 0 : -errno);
    // getsockname on the bound socket
    sl = sizeof(sa); memset(&sa, 0, sizeof(sa));
    if (getsockname(fd, (void *)&sa, &sl) == 0) {
        char ab[64]; inet_ntop(AF_INET6, &sa.sin6_addr, ab, sizeof(ab));
        printf("{\"case\":\"getsockname_udp_bound\",\"got\":\"fam=%d port=%d addr=%s len=%d\"}\n",
               sa.sin6_family, ntohs(sa.sin6_port), ab, (int)sl);
    } else jerr("getsockname_udp_bound", errno);

    // 8: second bind, same port -> EADDRINUSE
    fd2 = socket(AF_INET6, SOCK_DGRAM, 0);
    sa6(&sa, "::", 40001);
    jint("bind_udp_conflict", bind(fd2, (void *)&sa, sizeof(sa)) == 0 ? 0 : -errno);
    close(fd2);

    // 9: bind ::1
    fd2 = socket(AF_INET6, SOCK_DGRAM, 0);
    sa6(&sa, "::1", 40002);
    jint("bind_udp_loopback", bind(fd2, (void *)&sa, sizeof(sa)) == 0 ? 0 : -errno);
    close(fd2);

    // 10: bind a non-local address -> EADDRNOTAVAIL
    fd2 = socket(AF_INET6, SOCK_DGRAM, 0);
    sa6(&sa, "2001:db8::1", 40003);
    jint("bind_udp_foreign", bind(fd2, (void *)&sa, sizeof(sa)) == 0 ? 0 : -errno);
    close(fd2);

    // 11: bind with a short addrlen -> EINVAL
    fd2 = socket(AF_INET6, SOCK_DGRAM, 0);
    sa6(&sa, "::", 40004);
    jint("bind_short_len", bind(fd2, (void *)&sa, 16) == 0 ? 0 : -errno);
    close(fd2);

    // 12: bind with AF_INET family in the sockaddr -> EAFNOSUPPORT
    fd2 = socket(AF_INET6, SOCK_DGRAM, 0);
    sa6(&sa, "::", 40005); sa.sin6_family = AF_INET;
    jint("bind_wrong_family", bind(fd2, (void *)&sa, sizeof(sa)) == 0 ? 0 : -errno);
    close(fd2);

    // 13: TCP6 listen on :: :0 (ephemeral — avoids TIME_WAIT rebind
    // collisions between record runs); the assigned port is read back.
    int tcp_port = 0;
    lfd = socket(AF_INET6, SOCK_STREAM, 0);
    sa6(&sa, "::", 0);
    jint("bind_tcp_any", bind(lfd, (void *)&sa, sizeof(sa)) == 0 ? 0 : -errno);
    jint("listen_tcp6", listen(lfd, 4) == 0 ? 0 : -errno);
    sl = sizeof(sa); memset(&sa, 0, sizeof(sa));
    if (getsockname(lfd, (void *)&sa, &sl) == 0) {
        tcp_port = ntohs(sa.sin6_port);
        char ab[64]; inet_ntop(AF_INET6, &sa.sin6_addr, ab, sizeof(ab));
        printf("{\"case\":\"getsockname_tcp_listen\",\"got\":\"fam=%d port=%d addr=%s len=%d\"}\n",
               sa.sin6_family, ntohs(sa.sin6_port), ab, (int)sl);
    } else jerr("getsockname_tcp_listen", errno);

    // 14: accept on an empty listener, nonblocking -> EAGAIN
    {
        int flags_lfd = lfd;
        (void)flags_lfd;
        int nb = socket(AF_INET6, SOCK_STREAM | SOCK_NONBLOCK, 0);
        sa6(&sa, "::", 40007);
        bind(nb, (void *)&sa, sizeof(sa));
        listen(nb, 4);
        sl = sizeof(peer);
        jint("accept_empty_nonblock", accept(nb, (void *)&peer, &sl) >= 0 ? 0 : -errno);
        close(nb);
    }

    // 15: TCP6 loopback connect + accept + getpeername (poll-guarded
    // accept: a failed connect must not wedge the recorder).
    cfd = socket(AF_INET6, SOCK_STREAM, 0);
    sa6(&sa, "::1", tcp_port);
    jint("connect_tcp6_loopback", connect(cfd, (void *)&sa, sizeof(sa)) == 0 ? 0 : -errno);
    sl = sizeof(peer); memset(&peer, 0, sizeof(peer));
    afd = -1;
    {
        struct pollfd pfd = { .fd = lfd, .events = POLLIN };
        if (poll(&pfd, 1, 2000) > 0)
            afd = accept(lfd, (void *)&peer, &sl);
        else
            errno = EAGAIN;
    }
    jint("accept_tcp6", afd >= 0 ? 0 : -errno);
    if (afd >= 0) {
        char ab[64]; inet_ntop(AF_INET6, &peer.sin6_addr, ab, sizeof(ab));
        printf("{\"case\":\"accept_peer\",\"got\":\"fam=%d port=%d addr=%s len=%d\"}\n",
               peer.sin6_family, ntohs(peer.sin6_port), ab, (int)sl);
        // getpeername on the accepted socket
        sl = sizeof(peer); memset(&peer, 0, sizeof(peer));
        if (getpeername(afd, (void *)&peer, &sl) == 0) {
            inet_ntop(AF_INET6, &peer.sin6_addr, ab, sizeof(ab));
            printf("{\"case\":\"getpeername_accepted\",\"got\":\"fam=%d port=%d addr=%s len=%d\"}\n",
                   peer.sin6_family, ntohs(peer.sin6_port), ab, (int)sl);
        } else jerr("getpeername_accepted", errno);
        // 16: send/recv over the loopback pair
        const char *msg = "ping6";
        jint("tcp6_send", (int)send(cfd, msg, 5, 0));
        ssize_t n = recv(afd, buf, sizeof(buf), 0);
        if (n >= 0) { buf[n] = 0; jstr("tcp6_recv", buf); }
        else jerr("tcp6_recv", errno);
        jint("tcp6_send_back", (int)send(afd, "pong6", 5, 0));
        n = recv(cfd, buf, sizeof(buf), 0);
        if (n >= 0) { buf[n] = 0; jstr("tcp6_recv_back", buf); }
        else jerr("tcp6_recv_back", errno);
        close(afd);
    }
    close(cfd);
    close(lfd);

    // 17: UDP6 loopback sendto/recvfrom (fd is still bound :: :40001).
    // NOTE: this host's sandbox blocks UDP sendto with EPERM (v4 too);
    // the case records that errno and skips the recv instead of hanging.
    {
        struct sockaddr_in6 dst; sa6(&dst, "::1", 40001);
        errno = 0;
        ssize_t sr = sendto(fd, "hello", 5, 0, (void *)&dst, sizeof(dst));
        jint("udp6_sendto_loopback", sr >= 0 ? (long)sr : -errno);
        if (sr >= 0) {
            struct sockaddr_in6 src; socklen_t sl2 = sizeof(src);
            ssize_t n = recvfrom(fd, buf, sizeof(buf), 0, (void *)&src, &sl2);
            if (n >= 0) {
                buf[n] = 0;
                char ab[64]; inet_ntop(AF_INET6, &src.sin6_addr, ab, sizeof(ab));
                printf("{\"case\":\"udp6_recvfrom\",\"got\":\"data=%s fam=%d port=%d addr=%s len=%d\"}\n",
                       buf, src.sin6_family, ntohs(src.sin6_port), ab, (int)sl2);
            } else jerr("udp6_recvfrom", errno);
        }
    }
    // 18: UDP6 connect + send/recv
    {
        int u = socket(AF_INET6, SOCK_DGRAM, 0);
        sa6(&sa, "::1", 40001);
        jint("udp6_connect_loopback", connect(u, (void *)&sa, sizeof(sa)) == 0 ? 0 : -errno);
        errno = 0;
        ssize_t sr = send(u, "world", 5, 0);
        jint("udp6_send_connected", sr >= 0 ? (long)sr : -errno);
        if (sr >= 0) {
            struct sockaddr_in6 src; socklen_t sl2 = sizeof(src);
            ssize_t n = recvfrom(fd, buf, sizeof(buf), 0, (void *)&src, &sl2);
            if (n >= 0) { buf[n] = 0; jstr("udp6_recv_connected", buf); }
            else jerr("udp6_recv_connected", errno);
        }
        // getpeername on the connected UDP socket
        sl = sizeof(peer); memset(&peer, 0, sizeof(peer));
        if (getpeername(u, (void *)&peer, &sl) == 0) {
            char ab[64]; inet_ntop(AF_INET6, &peer.sin6_addr, ab, sizeof(ab));
            printf("{\"case\":\"getpeername_udp6\",\"got\":\"fam=%d port=%d addr=%s len=%d\"}\n",
                   peer.sin6_family, ntohs(peer.sin6_port), ab, (int)sl);
        } else jerr("getpeername_udp6", errno);
        close(u);
    }
    // 19: UDP6 connect to an unroutable address -> ENETUNREACH
    {
        int u = socket(AF_INET6, SOCK_DGRAM, 0);
        sa6(&sa, "2001:db8::1", 40001);
        jint("udp6_connect_unroutable", connect(u, (void *)&sa, sizeof(sa)) == 0 ? 0 : -errno);
        close(u);
    }
    // 20: IPV6_V6ONLY default + set
    {
        int s = socket(AF_INET6, SOCK_STREAM, 0);
        socklen_t ol = sizeof(v);
        getsockopt(s, IPPROTO_IPV6, IPV6_V6ONLY, &v, &ol);
        jint("v6only_default", v);
        v = 1;
        setsockopt(s, IPPROTO_IPV6, IPV6_V6ONLY, &v, sizeof(v));
        ol = sizeof(v); v = -1;
        getsockopt(s, IPPROTO_IPV6, IPV6_V6ONLY, &v, &ol);
        jint("v6only_after_set_1", v);
        v = 0;
        setsockopt(s, IPPROTO_IPV6, IPV6_V6ONLY, &v, sizeof(v));
        ol = sizeof(v); v = -1;
        getsockopt(s, IPPROTO_IPV6, IPV6_V6ONLY, &v, &ol);
        jint("v6only_after_set_0", v);
        close(s);
    }
    // 21: getsockname on an unbound socket
    {
        int s = socket(AF_INET6, SOCK_DGRAM, 0);
        sl = sizeof(sa); memset(&sa, 0, sizeof(sa));
        if (getsockname(s, (void *)&sa, &sl) == 0) {
            char ab[64]; inet_ntop(AF_INET6, &sa.sin6_addr, ab, sizeof(ab));
            printf("{\"case\":\"getsockname_unbound\",\"got\":\"fam=%d port=%d addr=%s len=%d\"}\n",
                   sa.sin6_family, ntohs(sa.sin6_port), ab, (int)sl);
        } else jerr("getsockname_unbound", errno);
        // 22: getpeername on an unconnected UDP socket -> ENOTCONN
        sl = sizeof(peer);
        jint("getpeername_unconnected", getpeername(s, (void *)&peer, &sl) == 0 ? 0 : -errno);
        close(s);
    }
    // 23: shutdown(SHUT_WR) on UDP6 then send -> EPIPE
    {
        int s = socket(AF_INET6, SOCK_DGRAM, 0);
        sa6(&sa, "::1", 40001);
        connect(s, (void *)&sa, sizeof(sa));
        shutdown(s, SHUT_WR);
        jint("udp6_send_after_shut_wr", (int)send(s, "x", 1, 0) >= 0 ? 0 : -errno);
        close(s);
    }
    // 24: bind port 0 -> ephemeral
    {
        int s = socket(AF_INET6, SOCK_DGRAM, 0);
        sa6(&sa, "::", 0);
        jint("bind_port0", bind(s, (void *)&sa, sizeof(sa)) == 0 ? 0 : -errno);
        sl = sizeof(sa); memset(&sa, 0, sizeof(sa));
        if (getsockname(s, (void *)&sa, &sl) == 0)
            jint("bind_port0_ephemeral", ntohs(sa.sin6_port));
        else jerr("bind_port0_ephemeral", errno);
        close(s);
    }
    // 25: dual-stack probe — v6 listener on :: (ephemeral) with
    // V6ONLY=0, v4 connect to 127.0.0.1
    {
        int ls = socket(AF_INET6, SOCK_STREAM, 0);
        v = 0;
        setsockopt(ls, IPPROTO_IPV6, IPV6_V6ONLY, &v, sizeof(v));
        sa6(&sa, "::", 0);
        bind(ls, (void *)&sa, sizeof(sa));
        listen(ls, 4);
        sl = sizeof(sa); memset(&sa, 0, sizeof(sa));
        getsockname(ls, (void *)&sa, &sl);
        int ds_port = ntohs(sa.sin6_port);
        int c4 = socket(AF_INET, SOCK_STREAM, 0);
        struct sockaddr_in sa4; memset(&sa4, 0, sizeof(sa4));
        sa4.sin_family = AF_INET; sa4.sin_port = htons(ds_port);
        inet_pton(AF_INET, "127.0.0.1", &sa4.sin_addr);
        jint("dualstack_v4_connect", connect(c4, (void *)&sa4, sizeof(sa4)) == 0 ? 0 : -errno);
        sl = sizeof(peer); memset(&peer, 0, sizeof(peer));
        struct pollfd pfd = { .fd = ls, .events = POLLIN };
        afd = -1;
        if (poll(&pfd, 1, 2000) > 0)
            afd = accept(ls, (void *)&peer, &sl);
        else
            errno = EAGAIN;
        if (afd >= 0) {
            char ab[64]; inet_ntop(AF_INET6, &peer.sin6_addr, ab, sizeof(ab));
            printf("{\"case\":\"dualstack_accept_peer\",\"got\":\"fam=%d port=%d addr=%s len=%d\"}\n",
                   peer.sin6_family, ntohs(peer.sin6_port), ab, (int)sl);
            close(afd);
        } else jerr("dualstack_accept_peer", errno);
        close(c4); close(ls);
    }
    close(fd);
    (void)one;
    return 0;
}
