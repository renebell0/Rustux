// nettest — QEMU slirp end-to-end proof: DNS resolution through the
// built-in 10.0.2.3 resolver, then a real TCP connect + HTTP GET to
// the resolved address. Boots with no NIC report "skip" cleanly so
// the plain `make run` suite stays hermetic; `make run-net` attaches
// -netdev user + e1000e and exercises the full wire path.
// Exit status = failure count (0 also when skipped).
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <poll.h>
#include <sched.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/epoll.h>
#include <sys/wait.h>
#include <unistd.h>
#include <linux/netlink.h>
#include <linux/if_packet.h>
#include <linux/if_ether.h>

static int fails;

/* Shared-close stranding probe (run-365): a thread parked in
   recv/accept/connect on a fd whose table entry dies through
   the shared CLONE_FILES table must resolve EBADF — never
   strand, never meet a reused slot. */
static volatile int sfd, sop, sdone, sarm, srevents;
static volatile long sres;
static struct sockaddr_in saddr;
static int strand_thr(void *p) {
    (void)p;
    long r;
    sarm = 1; /* at the syscall boundary — parent may act */
    if (sop == 4) {
        r = connect(sfd, (struct sockaddr *)&saddr, sizeof(saddr));
    } else if (sop == 5) {
        r = accept(sfd, NULL, NULL);
    } else if (sop == 11) {
        struct epoll_event ev;
        r = epoll_wait(sfd, &ev, 1, -1);
    } else if (sop == 10) {
        struct pollfd p = { sfd, POLLIN, 0 };
        r = poll(&p, 1, -1);
        srevents = p.revents;
    } else if (sop == 9) {
        char one;
        struct iovec iov = { &one, 1 };
        struct msghdr mh = { 0 };
        mh.msg_iov = &iov;
        mh.msg_iovlen = 1;
        r = recvmsg(sfd, &mh, 0);
    } else if (sop >= 6) {
        char one;
        r = recvfrom(sfd, &one, 1, 0, NULL, NULL);
    } else {
        char one;
        r = recv(sfd, &one, 1, 0);
    }
    sres = r < 0 ? errno : r;
    sdone = 1;
    return 0;
}

static void say(const char *s) {
    if (write(1, s, strlen(s)) < 0) { /* ignore */ }
}

static void check(int ok, const char *what) {
    char buf[96];
    snprintf(buf, sizeof(buf), "nettest: %-34s %s\n",
             what, ok ? "ok" : "FAIL");
    say(buf);
    if (!ok) fails++;
}

/* Encode "a.b.c" labels into a DNS qname. Returns length or -1. */
static int put_qname(uint8_t *out, const char *name) {
    int n = 0;
    const char *p = name;
    while (*p) {
        const char *dot = strchr(p, '.');
        int len = dot ? (int)(dot - p) : (int)strlen(p);
        if (len == 0 || len > 63 || n + len + 2 > 250) return -1;
        out[n++] = (uint8_t)len;
        memcpy(out + n, p, len);
        n += len;
        if (!dot) break;
        p = dot + 1;
    }
    out[n++] = 0;
    return n;
}

/* Skip a DNS name (labels or compression pointer). */
static int skip_name(const uint8_t *p, int len, int at) {
    while (at < len) {
        int c = p[at];
        if (c == 0) return at + 1;
        if ((c & 0xc0) == 0xc0) return at + 2;
        at += c + 1;
    }
    return -1;
}

static int wait_fd(int fd, short events, int ms) {
    struct pollfd p = { .fd = fd, .events = events };
    return poll(&p, 1, ms);
}

int main(void) {
    say("nettest: slirp end-to-end\n");

    /* DNS query for deb.debian.org -> slirp's resolver 10.0.2.3. */
    const char *qname = "deb.debian.org";
    uint8_t q[256];
    memset(q, 0, sizeof(q));
    q[2] = 0x01; /* RD */
    q[5] = 0x01; /* QDCOUNT=1 */
    int ql = put_qname(q + 12, qname);
    check(ql > 0, "dns query encode");
    q[12 + ql + 1] = 0x01; /* QTYPE=A */
    q[12 + ql + 3] = 0x01; /* QCLASS=IN */
    int qlen = 12 + ql + 4;

    int u = socket(AF_INET, SOCK_DGRAM, 0);
    check(u >= 0, "udp socket");
    struct sockaddr_in dns = {
        .sin_family = AF_INET,
        .sin_port = htons(53),
        .sin_addr.s_addr = htonl(0x0a000203), /* 10.0.2.3 */
    };
    ssize_t s = sendto(u, q, qlen, 0,
                       (struct sockaddr *)&dns, sizeof(dns));
    if (s < 0 && errno == EHOSTUNREACH) {
        say("nettest: no nic — skip (run-net attaches e1000e)\n");
        return 0;
    }
    check(s == qlen, "dns query sendto");

    uint8_t r[512];
    check(wait_fd(u, POLLIN, 5000) > 0, "dns reply poll");
    ssize_t rl = recvfrom(u, r, sizeof(r), 0, NULL, NULL);
    check(rl > 12, "dns reply recvfrom");
    if (rl <= 12) { say("nettest: done\n"); return fails; }

    int an = (r[6] << 8) | r[7];
    check((r[3] & 0x0f) == 0 && an > 0, "dns rcode=0 ancount>0");

    /* Walk answers for the first A record. */
    uint32_t ip = 0;
    int at = 12 + ql + 4;
    for (int i = 0; i < an && at > 0 && at < rl; i++) {
        at = skip_name(r, (int)rl, at);
        if (at < 0 || at + 10 > rl) break;
        int type = (r[at] << 8) | r[at + 1];
        int rdlen = (r[at + 8] << 8) | r[at + 9];
        at += 10;
        if (type == 1 && rdlen == 4 && at + 4 <= rl) {
            memcpy(&ip, r + at, 4);
            break;
        }
        at += rdlen;
    }
    check(ip != 0, "dns A record");
    char ipb[64];
    struct in_addr ia = { .s_addr = ip };
    snprintf(ipb, sizeof(ipb), "nettest: %s -> %s\n", qname, inet_ntoa(ia));
    say(ipb);

    /* TCP connect to the resolved address on :80 + HTTP GET. */
    int c = socket(AF_INET, SOCK_STREAM, 0);
    check(c >= 0, "tcp socket");
    struct sockaddr_in dst = {
        .sin_family = AF_INET,
        .sin_port = htons(80),
        .sin_addr.s_addr = ip,
    };
    int cr = connect(c, (struct sockaddr *)&dst, sizeof(dst));
    check(cr == 0, "tcp connect :80");

    char req[160];
    int reql = snprintf(req, sizeof(req),
                        "GET / HTTP/1.0\r\nHost: %s\r\n\r\n", qname);
    check(send(c, req, reql, 0) == reql, "http GET send");

    char resp[1024];
    int got = 0, total = 0;
    while (total < (int)sizeof(resp) - 1) {
        if (wait_fd(c, POLLIN, 5000) <= 0) break;
        ssize_t n = recv(c, resp + total, sizeof(resp) - 1 - total, 0);
        if (n <= 0) break;
        total += (int)n;
    }
    resp[total] = 0;
    got = total;
    check(got > 0, "http reply recv");
    check(got > 4 && memcmp(resp, "HTTP/", 5) == 0, "http status line");
    char lb[80];
    char *eol = strchr(resp, '\r');
    if (eol) *eol = 0;
    snprintf(lb, sizeof(lb), "nettest: %.60s\n", resp);
    say(lb);

    /* --- TCP wait-key sweep (run-365): a parked waiter whose
       sock dies under a shared CLONE_FILES table resolves
       EBADF instead of stranding or meeting a reused slot. */
    static char sstk[7][8192] __attribute__((aligned(16)));
    /* parked connect on a blackholed SYN: the close sweeps
       the TcpConn waiter with EBADF (ECONNREFUSED accepted —
       slirp may RST the SYN before the close lands). */
    int bc = socket(AF_INET, SOCK_STREAM, 0);
    check(bc >= 0, "strand conn sock");
    saddr.sin_family = AF_INET;
    saddr.sin_port = htons(9);
    saddr.sin_addr.s_addr = htonl(0x0affff01); /* 10.255.255.1 */
    sfd = bc; sop = 4; sres = -7; sdone = 0; sarm = 0;
    int tc = clone(strand_thr, sstk[0] + 8192,
                   CLONE_FILES | CLONE_VM | SIGCHLD, 0);
    check(tc > 0, "strand conn clone");
    if (tc > 0) {
        for (int i = 0; i < 400 && !sarm; i++) usleep(5000);
        usleep(20000);
        check(close(bc) == 0, "strand conn close");
        for (int i = 0; i < 400 && !sdone; i++) usleep(5000);
        check(sdone == 1 && (sres == EBADF || sres == ECONNREFUSED),
              "parked connect EBADF");
    }
    /* parked accept on a loopback listener: Listen close is
       A::Free — the sweep resolves the waiter the same way. */
    int ls = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in la = {
        .sin_family = AF_INET,
        .sin_port = htons(4321),
        .sin_addr.s_addr = htonl(0x7f000001),
    };
    check(ls >= 0 &&
          bind(ls, (struct sockaddr *)&la, sizeof(la)) == 0 &&
          listen(ls, 4) == 0,
          "strand accept listener");
    sfd = ls; sop = 5; sres = -7; sdone = 0; sarm = 0;
    tc = clone(strand_thr, sstk[1] + 8192,
               CLONE_FILES | CLONE_VM | SIGCHLD, 0);
    check(tc > 0, "strand accept clone");
    if (tc > 0) {
        for (int i = 0; i < 400 && !sarm; i++) usleep(5000);
        usleep(20000);
        check(close(ls) == 0, "strand accept close");
        for (int i = 0; i < 400 && !sdone; i++) usleep(5000);
        check(sdone == 1 && (sres == EBADF || sres == EOPNOTSUPP),
              "parked accept EBADF");
    }
    /* parked recv on an established loopback conn: the close
       orphans the sock — the waiter resolves when the FIN
       teardown frees the slot (EBADF/reset/EOF all prove
       no-strand). */
    int ls2 = socket(AF_INET, SOCK_STREAM, 0);
    la.sin_port = htons(4322);
    check(ls2 >= 0 &&
          bind(ls2, (struct sockaddr *)&la, sizeof(la)) == 0 &&
          listen(ls2, 4) == 0,
          "strand recv listener");
    int cc = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in d2 = {
        .sin_family = AF_INET,
        .sin_port = htons(4322),
        .sin_addr.s_addr = htonl(0x7f000001),
    };
    check(cc >= 0 &&
          connect(cc, (struct sockaddr *)&d2, sizeof(d2)) == 0,
          "strand recv connect");
    int as = accept(ls2, NULL, NULL);
    check(as >= 0, "strand recv accept");
    sfd = cc; sop = 1; sres = -7; sdone = 0; sarm = 0;
    tc = clone(strand_thr, sstk[2] + 8192,
               CLONE_FILES | CLONE_VM | SIGCHLD, 0);
    check(tc > 0, "strand recv clone");
    if (tc > 0) {
        for (int i = 0; i < 400 && !sarm; i++) usleep(5000);
        usleep(20000);
        close(cc);          /* orphan the conn under the park */
        close(as);          /* peer death drives the teardown */
        for (int i = 0; i < 600 && !sdone; i++) usleep(5000);
        check(sdone == 1 &&
              (sres == EBADF || sres == ECONNRESET || sres == 0),
              "parked recv resolves");
    }
    close(ls2);

    /* --- run-366: the same shared-close sweep for the
       datagram-family waiters — UdpRecv/PktRecv/NlRecv/NlRecvM
       keyed raw slot indices freed outright by ofd_release.
       Every case resolves EBADF — a dead fd recvfrom can't
       produce anything else. */
    int us = socket(AF_INET, SOCK_DGRAM, 0);
    check(us >= 0, "strand udp sock");
    sfd = us; sop = 6; sres = -7; sdone = 0; sarm = 0;
    tc = clone(strand_thr, sstk[3] + 8192,
               CLONE_FILES | CLONE_VM | SIGCHLD, 0);
    check(tc > 0, "strand udp clone");
    if (tc > 0) {
        for (int i = 0; i < 400 && !sarm; i++) usleep(5000);
        usleep(20000);
        check(close(us) == 0, "strand udp close");
        for (int i = 0; i < 400 && !sdone; i++) usleep(5000);
        check(sdone == 1 && sres == EBADF, "parked udp EBADF");
    }
    /* bogus ethertype: nothing on the wire can match, so the
       park is guaranteed (ETH_P_ALL would flake on transit
       traffic — audit-caught). */
    int ps = socket(AF_PACKET, SOCK_RAW, htons(0x88b5));
    check(ps >= 0, "strand pkt sock");
    if (ps >= 0) {
        sfd = ps; sop = 7; sres = -7; sdone = 0; sarm = 0;
        tc = clone(strand_thr, sstk[4] + 8192,
                   CLONE_FILES | CLONE_VM | SIGCHLD, 0);
        check(tc > 0, "strand pkt clone");
        if (tc > 0) {
            for (int i = 0; i < 400 && !sarm; i++) usleep(5000);
            usleep(20000);
            check(close(ps) == 0, "strand pkt close");
            for (int i = 0; i < 400 && !sdone; i++) usleep(5000);
            check(sdone == 1 && sres == EBADF,
                  "parked pkt EBADF");
        }
    }
    int ns = socket(AF_NETLINK, SOCK_RAW, 0);
    check(ns >= 0, "strand nl sock");
    sfd = ns; sop = 8; sres = -7; sdone = 0; sarm = 0;
    tc = clone(strand_thr, sstk[5] + 8192,
               CLONE_FILES | CLONE_VM | SIGCHLD, 0);
    check(tc > 0, "strand nl clone");
    if (tc > 0) {
        for (int i = 0; i < 400 && !sarm; i++) usleep(5000);
        usleep(20000);
        check(close(ns) == 0, "strand nl close");
        for (int i = 0; i < 400 && !sdone; i++) usleep(5000);
        check(sdone == 1 && sres == EBADF, "parked nl EBADF");
    }
    int nm = socket(AF_NETLINK, SOCK_RAW, 0);
    check(nm >= 0, "strand nlm sock");
    sfd = nm; sop = 9; sres = -7; sdone = 0; sarm = 0;
    tc = clone(strand_thr, sstk[6] + 8192,
               CLONE_FILES | CLONE_VM | SIGCHLD, 0);
    check(tc > 0, "strand nlm clone");
    if (tc > 0) {
        for (int i = 0; i < 400 && !sarm; i++) usleep(5000);
        usleep(20000);
        check(close(nm) == 0, "strand nlm close");
        for (int i = 0; i < 400 && !sdone; i++) usleep(5000);
        check(sdone == 1 && sres == EBADF, "parked nlm EBADF");
    }
    /* the same close must wake a poll(-1) parked on the fd —
       the re-scan sees POLLNVAL (ofd_release's wake_pollers). */
    int ps2 = socket(AF_INET, SOCK_DGRAM, 0);
    check(ps2 >= 0, "strand poll sock");
    sfd = ps2; sop = 10; sres = -7; srevents = 0; sdone = 0; sarm = 0;
    tc = clone(strand_thr, sstk[3] + 8192,
               CLONE_FILES | CLONE_VM | SIGCHLD, 0);
    check(tc > 0, "strand poll clone");
    if (tc > 0) {
        for (int i = 0; i < 400 && !sarm; i++) usleep(5000);
        usleep(20000);
        check(close(ps2) == 0, "strand poll close");
        for (int i = 0; i < 400 && !sdone; i++) usleep(5000);
        check(sdone == 1 && sres == 1 && (srevents & POLLNVAL),
              "parked poll POLLNVAL");
    }
    /* and an epoll_wait(-1) parked on the instance fd itself —
       the dead instance can't rescan, so ofd_release sweeps it
       EBADF (critic F-1). */
    int ep = epoll_create1(0);
    check(ep >= 0, "strand epoll fd");
    sfd = ep; sop = 11; sres = -7; sdone = 0; sarm = 0;
    tc = clone(strand_thr, sstk[4] + 8192,
               CLONE_FILES | CLONE_VM | SIGCHLD, 0);
    check(tc > 0, "strand epoll clone");
    if (tc > 0) {
        for (int i = 0; i < 400 && !sarm; i++) usleep(5000);
        usleep(20000);
        check(close(ep) == 0, "strand epoll close");
        for (int i = 0; i < 400 && !sdone; i++) usleep(5000);
        check(sdone == 1 && sres == EBADF, "parked epoll EBADF");
    }

    close(c);
    close(u);
    snprintf(lb, sizeof(lb), "nettest: %d failures, done\n", fails);
    say(lb);
    return fails;
}
