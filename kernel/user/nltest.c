// nltest — compiled AF_NETLINK/NETLINK_ROUTE ABI proof:
// socket/bind sockaddr_nl, RTM_GETLINK/GETADDR/GETROUTE dumps
// parsed for lo+eth0/127.0.0.1+10.0.2.15/default route, the
// NLMSG_ERROR path, plus the real-binary check: busybox `ip`
// (iplink/ipaddr/iproute) over the socket.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <poll.h>
#include <signal.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/ioctl.h>
#include <sys/wait.h>
#include <linux/netlink.h>
#include <linux/rtnetlink.h>

static int fails;
static volatile int io_hits;
static void onio(int s) { (void)s; io_hits++; }

static void say(const char *s) {
    if (write(1, s, strlen(s)) < 0) { /* ignore */ }
}

static void check(int ok, const char *what) {
    char buf[80];
    int n = snprintf(buf, sizeof(buf), "nltest: %-32s %s\n",
                     what, ok ? "ok" : "FAIL");
    say(buf);
    if (!ok) fails++;
}

/* Walk a dump blob: for each nlmsghdr invoke cb(ty, payload). */
static void nl_walk(const char *b, int n,
                    void (*cb)(int ty, const char *p, int len, void *a),
                    void *a) {
    int off = 0;
    while (off + (int)sizeof(struct nlmsghdr) <= n) {
        const struct nlmsghdr *h = (const struct nlmsghdr *)(b + off);
        if (h->nlmsg_len < sizeof(*h) || off + h->nlmsg_len > n)
            break;
        cb(h->nlmsg_type, (const char *)h + sizeof(*h),
           h->nlmsg_len - sizeof(*h), a);
        off += NLMSG_ALIGN(h->nlmsg_len);
    }
}

struct links { int n, lo, eth; };
static void link_cb(int ty, const char *p, int len, void *a) {
    struct links *L = a;
    if (ty != RTM_NEWLINK || len < (int)sizeof(struct ifinfomsg))
        return;
    L->n++;
    const struct ifinfomsg *i = (const struct ifinfomsg *)p;
    int off = sizeof(*i);
    while (off + 4 <= len) {
        const struct rtattr *r = (const struct rtattr *)(p + off);
        if (r->rta_type == IFLA_IFNAME) {
            const char *nm = (const char *)r + 4;
            if (!strcmp(nm, "lo")) L->lo = i->ifi_index;
            if (!strcmp(nm, "eth0")) L->eth = i->ifi_index;
        }
        off += RTA_ALIGN(r->rta_len);
    }
}

struct addrs { int n, lo, eth; };
static void addr_cb(int ty, const char *p, int len, void *a) {
    struct addrs *A = a;
    if (ty != RTM_NEWADDR || len < (int)sizeof(struct ifaddrmsg))
        return;
    A->n++;
    const struct ifaddrmsg *i = (const struct ifaddrmsg *)p;
    int off = sizeof(*i);
    while (off + 4 <= len) {
        const struct rtattr *r = (const struct rtattr *)(p + off);
        if (r->rta_type == IFA_LOCAL) {
            const unsigned char *ip = (const unsigned char *)r + 4;
            if (ip[0] == 127 && ip[1] == 0 && ip[2] == 0 && ip[3] == 1
                && i->ifa_index == 1) A->lo = 1;
            if (ip[0] == 10 && ip[1] == 0 && ip[2] == 2 && ip[3] == 15
                && i->ifa_index == 2) A->eth = 1;
        }
        off += RTA_ALIGN(r->rta_len);
    }
}

struct routes { int n, gw, oif; };
static void route_cb(int ty, const char *p, int len, void *a) {
    struct routes *R = a;
    if (ty != RTM_NEWROUTE || len < (int)sizeof(struct rtmsg))
        return;
    R->n++;
    const struct rtmsg *m = (const struct rtmsg *)p;
    int off = sizeof(*m);
    while (off + 4 <= len) {
        const struct rtattr *r = (const struct rtattr *)(p + off);
        if (r->rta_type == RTA_GATEWAY) {
            const unsigned char *g = (const unsigned char *)r + 4;
            if (g[0] == 10 && g[1] == 0 && g[2] == 2 && g[3] == 2)
                R->gw = 1;
        }
        if (r->rta_type == RTA_OIF && m->rtm_dst_len == 0) {
            unsigned o; memcpy(&o, (const char *)r + 4, 4);
            if (o == 2) R->oif = 1;
        }
        off += RTA_ALIGN(r->rta_len);
    }
}

struct done { int seen, err; };
static void done_cb(int ty, const char *p, int len, void *a) {
    struct done *D = a;
    (void)p; (void)len;
    if (ty == NLMSG_DONE) D->seen = 1;
    if (ty == NLMSG_ERROR && len >= 4)
        memcpy(&D->err, p, 4);
}

/* One request round-trip: sendmsg the nlmsghdr, recvmsg the blob. */
static int nl_req(int fd, int type, int flags, int seq,
                  void *extra, int elen, char *out, int cap) {
    char req[64];
    memset(req, 0, sizeof(req));
    struct nlmsghdr *h = (struct nlmsghdr *)req;
    h->nlmsg_len = sizeof(*h) + elen;
    h->nlmsg_type = type;
    h->nlmsg_flags = flags;
    h->nlmsg_seq = seq;
    if (extra) memcpy(req + sizeof(*h), extra, elen);
    struct iovec io = { req, h->nlmsg_len };
    struct msghdr mh;
    memset(&mh, 0, sizeof(mh));
    mh.msg_iov = &io; mh.msg_iovlen = 1;
    if (sendmsg(fd, &mh, 0) < 0) return -errno;
    memset(&mh, 0, sizeof(mh));
    struct sockaddr_nl from;
    char buf[4096];
    io.iov_base = buf; io.iov_len = sizeof(buf);
    mh.msg_iov = &io; mh.msg_iovlen = 1;
    mh.msg_name = &from; mh.msg_namelen = sizeof(from);
    int n = recvmsg(fd, &mh, 0);
    if (n < 0) return -errno;
    if (from.nl_family != AF_NETLINK || from.nl_pid != 0)
        return -1000;
    memcpy(out, buf, n < cap ? n : cap);
    return n;
}

/* Run busybox with the given argv; capture stdout into buf. */
static int bb_run(char *const argv[], char *buf, size_t cap,
                  int *exit_code) {
    int p[2];
    if (pipe(p) < 0) goto fail;
    pid_t pid = fork();
    if (pid < 0) { close(p[0]); close(p[1]); goto fail; }
    if (pid == 0) {
        dup2(p[1], 1); dup2(p[1], 2);
        close(p[0]); close(p[1]);
        execve("/busybox", argv, NULL);
        _exit(127);
    }
    close(p[1]);
    size_t n = 0;
    ssize_t r;
    while (n < cap - 1 &&
           (r = read(p[0], buf + n, cap - 1 - n)) > 0)
        n += (size_t)r;
    buf[n] = 0;
    close(p[0]);
    int st = 0;
    waitpid(pid, &st, 0);
    if (exit_code) *exit_code = WIFEXITED(st) ? WEXITSTATUS(st) : -1;
    return (int)n;
fail:
    buf[0] = 0;
    if (exit_code) *exit_code = -1;
    return -1;
}

int main(void) {
    char blob[4096];
    int n;

    check(socket(AF_NETLINK, SOCK_STREAM, 0) < 0 &&
          errno == ESOCKTNOSUPPORT, "nl stream refused");
    check(socket(AF_NETLINK, SOCK_RAW, 9) < 0 &&
          errno == EPROTONOSUPPORT, "nl proto 9 refused");
    int fd = socket(AF_NETLINK, SOCK_RAW, 0);
    check(fd >= 0, "nl sock raw");

    struct sockaddr_nl sa;
    memset(&sa, 0, sizeof(sa));
    sa.nl_family = AF_NETLINK;
    check(bind(fd, (struct sockaddr *)&sa, sizeof(sa)) == 0,
          "bind pid=auto");
    socklen_t sl = sizeof(sa);
    check(getsockname(fd, (struct sockaddr *)&sa, &sl) == 0 &&
          sa.nl_family == AF_NETLINK && sa.nl_pid == getpid(),
          "getsockname pid");
    int fd2 = socket(AF_NETLINK, SOCK_DGRAM, 0);
    check(fd2 >= 0, "nl sock dgram");
    sa.nl_pid = getpid();
    check(bind(fd2, (struct sockaddr *)&sa, sizeof(sa)) < 0 &&
          errno == EADDRINUSE, "pid collision EADDRINUSE");
    close(fd2);

    /* /proc/net/netlink — the bound fd's row carries its portid
       (this pid) and the groups bitmap; header is upstream's. */
    {
        int nfd = open("/proc/net/netlink", O_RDONLY);
        check(nfd >= 0, "open /proc/net/netlink");
        if (nfd >= 0) {
            static char nb[2048];
            long nn = read(nfd, nb, sizeof(nb) - 1);
            nb[nn > 0 ? nn : 0] = 0;
            char pd[16];
            snprintf(pd, sizeof(pd), "%d", getpid());
            check(nn > 0 && strstr(nb, "sk Eth Pid") != NULL &&
                  strstr(nb, pd) != NULL &&
                  strstr(nb, "00000000") != NULL,
                  "netlink row portid+groups");
            close(nfd);
        }
    }

    // RTM_GETLINK dump: ifinfomsg tail, NLM_F_DUMP.
    struct ifinfomsg ii;
    memset(&ii, 0, sizeof(ii));
    n = nl_req(fd, RTM_GETLINK, NLM_F_REQUEST | NLM_F_DUMP, 1,
               &ii, sizeof(ii), blob, sizeof(blob));
    check(n > 0, "getlink reply");
    struct links L = {0, 0, 0};
    nl_walk(blob, n > 0 ? n : 0, link_cb, &L);
    check(L.n == 2 && L.lo == 1 && L.eth == 2, "links lo+eth0");
    struct done D = {0, 0};
    nl_walk(blob, n > 0 ? n : 0, done_cb, &D);
    check(D.seen, "getlink DONE");

    // RTM_GETADDR.
    struct ifaddrmsg ia;
    memset(&ia, 0, sizeof(ia));
    n = nl_req(fd, RTM_GETADDR, NLM_F_REQUEST | NLM_F_DUMP, 2,
               &ia, sizeof(ia), blob, sizeof(blob));
    check(n > 0, "getaddr reply");
    struct addrs A = {0, 0, 0};
    nl_walk(blob, n > 0 ? n : 0, addr_cb, &A);
    check(A.n == 2 && A.lo && A.eth, "addrs 127/10.0.2.15");

    // RTM_GETROUTE.
    struct rtmsg rm;
    memset(&rm, 0, sizeof(rm));
    n = nl_req(fd, RTM_GETROUTE, NLM_F_REQUEST | NLM_F_DUMP, 3,
               &rm, sizeof(rm), blob, sizeof(blob));
    check(n > 0, "getroute reply");
    struct routes R = {0, 0, 0};
    nl_walk(blob, n > 0 ? n : 0, route_cb, &R);
    check(R.n == 3 && R.gw && R.oif, "routes gw+oif");

    // Unknown request type -> NLMSG_ERROR(-EOPNOTSUPP).
    n = nl_req(fd, 0x7777, NLM_F_REQUEST, 4, NULL, 0,
               blob, sizeof(blob));
    struct done E = {0, 0};
    nl_walk(blob, n > 0 ? n : 0, done_cb, &E);
    check(E.err == -EOPNOTSUPP, "unknown -> EOPNOTSUPP");

    // ---------- run-522: NLM_F_DUMP split, single-get, ack paths --
    // Non-dump RTM_GETLINK with ifi_index -> ONE RTM_NEWLINK reply
    // (flags 0, no MULTI, no DONE) — upstream rtnl_getlink.
    {
        struct ifinfomsg g;
        memset(&g, 0, sizeof g);
        g.ifi_index = 1;
        n = nl_req(fd, RTM_GETLINK, NLM_F_REQUEST, 10, &g, sizeof g,
                   blob, sizeof(blob));
        int nl = 0, nd = 0, nmulti = 0, nerr = -999;
        for (int o = 0; o + 16 <= (n > 0 ? n : 0); ) {
            struct nlmsghdr *h = (struct nlmsghdr *)(blob + o);
            if (h->nlmsg_len < 16 || o + h->nlmsg_len > n) break;
            if (h->nlmsg_type == RTM_NEWLINK) {
                nl++;
                if (h->nlmsg_flags & NLM_F_MULTI) nmulti = 1;
            }
            if (h->nlmsg_type == NLMSG_DONE) nd = 1;
            if (h->nlmsg_type == NLMSG_ERROR)
                memcpy(&nerr, (char *)h + 16, 4);
            o += NLMSG_ALIGN(h->nlmsg_len);
        }
        check(nl == 1 && !nd && !nmulti && nerr == -999,
              "getlink single: one NEWLINK, no MULTI/DONE");
        // ifi_index=2 -> eth0; bogus index -> ENODEV; zero index with
        // no attrs -> EINVAL.
        g.ifi_index = 2;
        n = nl_req(fd, RTM_GETLINK, NLM_F_REQUEST, 11, &g, sizeof g,
                   blob, sizeof(blob));
        check(n > 0 && ((struct nlmsghdr *)blob)->nlmsg_type
              == RTM_NEWLINK, "getlink single eth0");
        g.ifi_index = 99;
        n = nl_req(fd, RTM_GETLINK, NLM_F_REQUEST, 12, &g, sizeof g,
                   blob, sizeof(blob));
        struct done E2 = {0, 0};
        nl_walk(blob, n > 0 ? n : 0, done_cb, &E2);
        check(E2.err == -ENODEV, "getlink bad index -> ENODEV");
        memset(&g, 0, sizeof g);
        n = nl_req(fd, RTM_GETLINK, NLM_F_REQUEST, 13, &g, sizeof g,
                   blob, sizeof(blob));
        struct done E3 = {0, 0};
        nl_walk(blob, n > 0 ? n : 0, done_cb, &E3);
        check(E3.err == -EINVAL, "getlink no index/name -> EINVAL");
        // IFLA_IFNAME attr path: ifinfomsg + rtattr{len,type=3,"eth0\0"}.
        char nmreq[64];
        memset(nmreq, 0, sizeof nmreq);
        struct rtattr *ra = (struct rtattr *)(nmreq + 16);
        ra->rta_len = 4 + 5; /* "eth0\0" */
        ra->rta_type = 3; /* IFLA_IFNAME */
        memcpy((char *)ra + 4, "eth0", 5);
        n = nl_req(fd, RTM_GETLINK, NLM_F_REQUEST, 14, nmreq,
                   16 + RTA_ALIGN(ra->rta_len), blob, sizeof(blob));
        check(n > 0 && ((struct nlmsghdr *)blob)->nlmsg_type
              == RTM_NEWLINK, "getlink ifname eth0");
        // Non-dump GETADDR has no doit upstream -> EOPNOTSUPP.
        struct ifaddrmsg ia2;
        memset(&ia2, 0, sizeof ia2);
        n = nl_req(fd, RTM_GETADDR, NLM_F_REQUEST, 15, &ia2,
                   sizeof ia2, blob, sizeof(blob));
        struct done E4 = {0, 0};
        nl_walk(blob, n > 0 ? n : 0, done_cb, &E4);
        check(E4.err == -EOPNOTSUPP, "getaddr non-dump -> EOPNOTSUPP");
        // Unmodelled GET table dump -> DONE-only (empty upstream
        // table for us): RTM_GETNEIGH.
        n = nl_req(fd, RTM_GETNEIGH, NLM_F_REQUEST | NLM_F_DUMP, 16,
                   &g, 4, blob, sizeof(blob));
        check(n > 0 && ((struct nlmsghdr *)blob)->nlmsg_type
              == NLMSG_DONE, "getneigh dump -> DONE only");
        // Dump + NLM_F_ACK: the ACK{0} precedes the member stream.
        n = nl_req(fd, RTM_GETLINK, NLM_F_REQUEST | NLM_F_DUMP
                   | NLM_F_ACK, 17, &g, sizeof g, blob, sizeof(blob));
        check(n > 0 && ((struct nlmsghdr *)blob)->nlmsg_type
              == NLMSG_ERROR, "dump+ACK: ACK first");
        if (n > 0 && ((struct nlmsghdr *)blob)->nlmsg_type
            == NLMSG_ERROR) {
            int e0; memcpy(&e0, (char *)blob + 16, 4);
            check(e0 == 0, "dump+ACK err==0");
        }
        // run-610: RTM_NEWLINK is now a real doit (per-netns
        // loopback set-flags); a zeroed ifinfomsg with no device
        // selector is EINVAL, like the single-GETLINK case above.
        // A non-root uid still gets EPERM from the doit gate.
        n = nl_req(fd, RTM_NEWLINK, NLM_F_REQUEST, 18, &g, sizeof g,
                   blob, sizeof(blob));
        struct done E5 = {0, 0};
        nl_walk(blob, n > 0 ? n : 0, done_cb, &E5);
        check(E5.err == -EINVAL || E5.err == -EPERM,
              "newlink no selector -> EINVAL/EPERM");
        // run-610: positive doit — lo up by index in the root ns
        // is a no-op ACK{0} (root lo is already up).
        {
            struct ifinfomsg up;
            memset(&up, 0, sizeof up);
            up.ifi_index = 1;
            up.ifi_flags = 1; /* IFF_UP */
            up.ifi_change = 1;
            n = nl_req(fd, RTM_NEWLINK, NLM_F_REQUEST | NLM_F_ACK, 20,
                       &up, sizeof up, blob, sizeof(blob));
            struct done E7 = {0, 0};
            nl_walk(blob, n > 0 ? n : 0, done_cb, &E7);
            check(E7.err == 0, "newlink lo up -> ACK{0}");
        }
        // ty > RTM_MAX -> EOPNOTSUPP even with empty payload.
        n = nl_req(fd, 200, NLM_F_REQUEST, 19, NULL, 0,
                   blob, sizeof(blob));
        struct done E6 = {0, 0};
        nl_walk(blob, n > 0 ? n : 0, done_cb, &E6);
        check(E6.err == -EOPNOTSUPP, "ty>RTM_MAX -> EOPNOTSUPP");
    }

    // Silent-consumption paths: send-only + poll (a blocking
    // nl_req would hang). non-REQUEST, ty<16, empty payload.
    {
        // Drain any straggler gram first so poll/recv below measure
        // only what these probes produce.
        fcntl(fd, F_SETFL, O_NONBLOCK);
        while (recv(fd, blob, sizeof(blob), 0) > 0) {}
        fcntl(fd, F_SETFL, 0);
        char sq[64];
        struct pollfd pfd;
        memset(&pfd, 0, sizeof pfd);
        pfd.fd = fd; pfd.events = POLLIN;
        // non-REQUEST GETLINK dump -> consumed silently.
        memset(sq, 0, sizeof sq);
        struct nlmsghdr *h = (struct nlmsghdr *)sq;
        h->nlmsg_len = 16 + 16; h->nlmsg_type = RTM_GETLINK;
        h->nlmsg_flags = NLM_F_DUMP; h->nlmsg_seq = 30;
        struct iovec io = { sq, h->nlmsg_len };
        struct msghdr mh; memset(&mh, 0, sizeof mh);
        mh.msg_iov = &io; mh.msg_iovlen = 1;
        check(sendmsg(fd, &mh, 0) > 0, "send non-REQUEST");
        check(poll(&pfd, 1, 300) == 0, "non-REQUEST silent");
        // ty < NLMSG_MIN_TYPE with REQUEST -> silent too.
        h->nlmsg_len = 16; h->nlmsg_type = 5;
        h->nlmsg_flags = NLM_F_REQUEST; h->nlmsg_seq = 31;
        io.iov_len = 16;
        check(sendmsg(fd, &mh, 0) > 0, "send ty<16");
        check(poll(&pfd, 1, 300) == 0, "ty<16 silent");
        // empty payload (rtgenmsg <1B) non-dump GETLINK -> silent.
        h->nlmsg_len = 16; h->nlmsg_type = RTM_GETLINK;
        h->nlmsg_flags = NLM_F_REQUEST; h->nlmsg_seq = 32;
        check(sendmsg(fd, &mh, 0) > 0, "send empty payload");
        check(poll(&pfd, 1, 300) == 0, "empty payload silent");
        // same + NLM_F_ACK -> ACK{0} reply.
        h->nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK; h->nlmsg_seq = 33;
        check(sendmsg(fd, &mh, 0) > 0, "send empty+ACK");
        n = recv(fd, blob, sizeof(blob), 0);
        check(n > 0 && ((struct nlmsghdr *)blob)->nlmsg_type
              == NLMSG_ERROR, "empty+ACK -> ACK{0}");
    }

    // Nonblock recv on the drained queue -> EAGAIN.
    fcntl(fd, F_SETFL, O_NONBLOCK);
    check(recv(fd, blob, sizeof(blob), 0) < 0 && errno == EAGAIN,
          "drained EAGAIN");

    // SO_RCVTIMEO: a blocking recv on the drained queue answers
    // EAGAIN at the deadline, not a permanent park.
    fcntl(fd, F_SETFL, 0);
    struct timeval ntv = {0, 50000}; /* 50ms */
    check(setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &ntv,
                     sizeof(ntv)) == 0,
          "SO_RCVTIMEO set");
    errno = 0;
    check(recv(fd, blob, sizeof(blob), 0) < 0 && errno == EAGAIN,
          "SO_RCVTIMEO recv -> EAGAIN");
    // Short optlen EINVALs like Linux sock_set_timeout.
    check(setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &ntv, 8) < 0 &&
          errno == EINVAL, "SO_RCVTIMEO optlen 8 EINVAL");

    // poll + FIONREAD after a fresh request.
    memset(&ii, 0, sizeof(ii));
    n = nl_req(fd, RTM_GETLINK, NLM_F_REQUEST | NLM_F_DUMP, 5,
               &ii, sizeof(ii), blob, sizeof(blob));
    int fd3 = socket(AF_NETLINK, SOCK_DGRAM, 0);
    memset(&sa, 0, sizeof(sa));
    sa.nl_family = AF_NETLINK;
    bind(fd3, (struct sockaddr *)&sa, sizeof(sa));
    struct { struct nlmsghdr h; struct ifinfomsg i; } q;
    memset(&q, 0, sizeof(q));
    q.h.nlmsg_len = sizeof(q);
    q.h.nlmsg_type = RTM_GETLINK;
    q.h.nlmsg_flags = NLM_F_REQUEST | NLM_F_DUMP;
    q.h.nlmsg_seq = 9;
    check(send(fd3, &q, sizeof(q), 0) == (ssize_t)sizeof(q),
          "send(2) request");
    struct pollfd pfd = { fd3, POLLIN, 0 };
    check(poll(&pfd, 1, 500) == 1 && (pfd.revents & POLLIN),
          "poll POLLIN");
    int av = 0;
    check(ioctl(fd3, FIONREAD, &av) == 0 && av > 0, "FIONREAD");
    n = recv(fd3, blob, sizeof(blob), 0);
    check(n > 0, "recv() reply");
    close(fd3);

    // Real-binary proof: busybox ip parses the socket.
    char out[4096];
    int ec = -1;
    char *a_link[] = { "busybox", "ip", "link", NULL };
    n = bb_run(a_link, out, sizeof(out), &ec);
    check(n > 0 && ec == 0 && strstr(out, "eth0") &&
          strstr(out, "lo"), "busybox ip link");
    char *a_addr[] = { "busybox", "ip", "addr", NULL };
    n = bb_run(a_addr, out, sizeof(out), &ec);
    check(n > 0 && ec == 0 && strstr(out, "10.0.2.15") &&
          strstr(out, "127.0.0.1"), "busybox ip addr");
    char *a_route[] = { "busybox", "ip", "route", NULL };
    n = bb_run(a_route, out, sizeof(out), &ec);
    check(n > 0 && ec == 0 && strstr(out, "10.0.2.2"),
          "busybox ip route");

    /* wakeq proof: netlink replies are generated inside the
       SENDER's sendmsg — a sibling task parked in poll() on the
       shared socket must still wake when the reply queues, and
       the armed O_ASYNC owner gets SIGIO. Both run under the
       deferred drain (sendmsg holds the sender's Task borrow). */
    {
        int nls = socket(AF_NETLINK, SOCK_DGRAM, 0);
        struct sockaddr_nl nsa;
        memset(&nsa, 0, sizeof(nsa));
        nsa.nl_family = AF_NETLINK;
        nsa.nl_pid = 424242; /* pid 0 would collide: it means "my pid" */
        check(nls >= 0 &&
              bind(nls, (struct sockaddr *)&nsa, sizeof(nsa)) == 0,
              "nl wakeq socket+bind");
        signal(SIGUSR2, onio);
        io_hits = 0;
        check(fcntl(nls, F_SETOWN, getpid()) == 0, "nl sigio setown");
        check(fcntl(nls, F_SETSIG, SIGUSR2) == 0, "nl sigio setsig");
        check(fcntl(nls, F_SETFL, fcntl(nls, F_GETFL) | O_ASYNC) >= 0 &&
              (fcntl(nls, F_GETFL) & O_ASYNC) != 0,
              "nl O_ASYNC arms");
        int rp2[2];
        check(pipe(rp2) == 0, "nl sync pipe");
        pid_t k4 = fork();
        if (k4 == 0) {
            close(rp2[1]);
            char r;
            if (read(rp2[0], &r, 1) != 1) _exit(9);
            struct pollfd np = { nls, POLLIN, 0 };
            if (poll(&np, 1, 3000) == 1 && (np.revents & POLLIN)) {
                char tb[512];
                (void)recv(nls, tb, sizeof(tb), 0);
                _exit(0);
            }
            _exit(1);
        }
        close(rp2[0]);
        char g = 'g';
        if (write(rp2[1], &g, 1) != 1) _exit(8);
        close(rp2[1]);
        struct { struct nlmsghdr h; struct ifinfomsg i; } qr;
        memset(&qr, 0, sizeof(qr));
        qr.h.nlmsg_len = sizeof(qr);
        qr.h.nlmsg_type = RTM_GETLINK;
        qr.h.nlmsg_flags = NLM_F_REQUEST | NLM_F_DUMP;
        qr.h.nlmsg_seq = 77;
        usleep(150000); /* let the child park in poll */
        check(send(nls, &qr, sizeof(qr), 0) == (ssize_t)sizeof(qr),
              "nl wakeq request sent");
        int st3 = 0;
        pid_t wr4;
        do { wr4 = waitpid(k4, &st3, 0); } while (wr4 < 0 && errno == EINTR);
        check(wr4 == k4 && WIFEXITED(st3) && WEXITSTATUS(st3) == 0,
              "nl poll woke on reply");
        usleep(50000);
        check(io_hits == 1, "nl SIGIO delivered");
        close(nls);
    }

    close(fd);
    char fin[64];
    int m = snprintf(fin, sizeof(fin),
                     "nltest: %d failure(s)\n", fails);
    say(fin);
    return fails;
}
