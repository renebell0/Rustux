// netnstest — NET namespaces slices 1-3:
//   slice 1: port-bind independence across namespaces + networkless
//     isolation inside (no veth yet).
//   slice 2: per-namespace loopback (UDP + TCP over 127/8 in-ns).
//   slice 3: the loopback is a real per-namespace DEVICE: it starts
//     DOWN in a fresh netns (loopback traffic ENETUNREACH, no
//     routes, /proc/net/route 0 bytes — host-Linux oracle,
//     run-610 record) and comes up only via RTM_NEWLINK on the
//     namespace's own rtnetlink endpoint; dumps and /proc/net
//     render only the caller's namespace; ephemeral ports allocate
//     per-namespace.
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>
#include <sys/wait.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <sys/un.h>
#include <fcntl.h>
#include <net/if.h>
#include <linux/netlink.h>
#include <linux/rtnetlink.h>
#ifndef AF_PACKET
#define AF_PACKET 17
#endif
#ifndef AF_NETLINK
#define AF_NETLINK 16
#endif

static int fails = 0;
#define check(c) do { if (!(c)) { \
    printf("netnstest: FAIL %s:%d %s\n", __FILE__, __LINE__, #c); fails++; \
} } while (0)

#define CLONE_NEWNET 0x40000000
static int xunshare(int f) { return syscall(272, f); }

static int socket_retry(int type);

static int bind_udp(int port) {
    int fd = socket_retry(SOCK_DGRAM);
    if (fd < 0) return -1;
    struct sockaddr_in a;
    memset(&a, 0, sizeof(a));
    a.sin_family = AF_INET;
    a.sin_port = htons(port);
    a.sin_addr.s_addr = htonl(INADDR_ANY);
    if (bind(fd, (struct sockaddr *)&a, sizeof(a)) < 0) {
        close(fd);
        return -errno;
    }
    return fd;
}

/* The fixed AF_INET tables can be transiently full while the other
   networking proofs overlap at boot; ENFILE is a resource retry,
   not a semantic failure (same harness pattern as dual6test). */
static int socket_retry(int type) {
    for (int attempt = 0; attempt < 200; attempt++) {
        errno = 0;
        int fd = socket(AF_INET, type, 0);
        if (fd >= 0) return fd;
        if (errno != ENFILE) return -1;
        usleep(50000);
    }
    return -1;
}

static int bind_tcp(int port) {
    int fd = socket_retry(SOCK_STREAM);
    if (fd < 0) return -1;
    struct sockaddr_in a;
    memset(&a, 0, sizeof(a));
    a.sin_family = AF_INET;
    a.sin_port = htons(port);
    a.sin_addr.s_addr = htonl(INADDR_ANY);
    if (bind(fd, (struct sockaddr *)&a, sizeof(a)) < 0) {
        close(fd);
        return -errno;
    }
    return fd;
}

/* Bound local port of a socket, or -1. */
static int sock_port(int fd) {
    struct sockaddr_in a;
    socklen_t n = sizeof(a);
    if (getsockname(fd, (struct sockaddr *)&a, &n) < 0) return -1;
    return ntohs(a.sin_port);
}

/* Read a whole (small) file; returns byte count or -1. */
static int read_file(const char *path, char *buf, int cap) {
    int fd = open(path, O_RDONLY);
    if (fd < 0) return -1;
    int n = 0, r;
    while (n < cap && (r = read(fd, buf + n, cap - n)) > 0) n += r;
    close(fd);
    return n;
}

static int contains(const char *buf, int n, const char *sub) {
    int sl = strlen(sub);
    if (sl == 0 || n < sl) return 0;
    for (int i = 0; i + sl <= n; i++)
        if (!memcmp(buf + i, sub, sl)) return 1;
    return 0;
}

/* Count '\n'-terminated lines in buf[0..n]. */
static int count_lines(const char *buf, int n) {
    int c = 0;
    for (int i = 0; i < n; i++) if (buf[i] == '\n') c++;
    return c;
}

/* ---------- rtnetlink helpers (same wire shape as nltest.c) ---------- */

static int nl_open(void) {
    int fd = socket(AF_NETLINK, SOCK_RAW, 0);
    if (fd < 0) return -1;
    struct sockaddr_nl sa;
    memset(&sa, 0, sizeof(sa));
    sa.nl_family = AF_NETLINK;
    if (bind(fd, (struct sockaddr *)&sa, sizeof(sa)) < 0) {
        close(fd);
        return -1;
    }
    return fd;
}

/* One request round-trip; returns reply bytes or -errno. */
static int nl_req(int fd, int type, int flags, int seq,
                  void *extra, int elen, char *out, int cap) {
    char req[128];
    memset(req, 0, sizeof(req));
    struct nlmsghdr *h = (struct nlmsghdr *)req;
    h->nlmsg_len = sizeof(*h) + elen;
    h->nlmsg_type = type;
    h->nlmsg_flags = flags;
    h->nlmsg_seq = seq;
    if (extra) memcpy(req + sizeof(*h), extra, elen);
    if (send(fd, req, h->nlmsg_len, 0) < 0) return -errno;
    int n = recv(fd, out, cap, 0);
    if (n < 0) return -errno;
    return n;
}

/* Walk a dump blob; cb gets (type, payload, paylen). */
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

struct linkinfo { int n, lo_flags, lo_oper; };
static void link_cb(int ty, const char *p, int len, void *a) {
    struct linkinfo *L = a;
    if (ty != RTM_NEWLINK || len < (int)sizeof(struct ifinfomsg))
        return;
    L->n++;
    const struct ifinfomsg *i = (const struct ifinfomsg *)p;
    int off = sizeof(*i);
    int is_lo = 0;
    while (off + 4 <= len) {
        const struct rtattr *r = (const struct rtattr *)(p + off);
        if (r->rta_len < 4 || off + r->rta_len > len) break;
        if (r->rta_type == IFLA_IFNAME &&
            !strcmp((const char *)r + 4, "lo")) is_lo = 1;
        if (r->rta_type == IFLA_OPERSTATE && is_lo)
            L->lo_oper = *((const unsigned char *)r + 4);
        off += RTA_ALIGN(r->rta_len);
    }
    if (is_lo) L->lo_flags = i->ifi_flags;
}

struct countinfo { int n, done; };
static void count_cb(int ty, const char *p, int len, void *a) {
    struct countinfo *C = a;
    (void)p; (void)len;
    if (ty == NLMSG_DONE) C->done = 1;
    else C->n++;
}

/* RTM_NEWLINK set-flags on ifindex `index` (0 = resolve by name):
 * returns the NLMSG_ERROR err (0 = ACK) or -errno / -1000. */
static int nl_setlink(int fd, int seq, int index, const char *name, int up) {
    char extra[64];
    memset(extra, 0, sizeof(extra));
    struct ifinfomsg *i = (struct ifinfomsg *)extra;
    i->ifi_family = AF_UNSPEC;
    i->ifi_index = index;
    i->ifi_flags = up ? IFF_UP : 0;
    i->ifi_change = IFF_UP;
    int elen = sizeof(*i);
    if (name) {
        struct rtattr *r = (struct rtattr *)(extra + elen);
        int nl = strlen(name) + 1;
        r->rta_len = 4 + nl;
        r->rta_type = IFLA_IFNAME;
        memcpy((char *)r + 4, name, nl);
        elen += RTA_ALIGN(r->rta_len);
    }
    char out[1024];
    int n = nl_req(fd, RTM_NEWLINK, NLM_F_REQUEST | NLM_F_ACK, seq,
                   extra, elen, out, sizeof(out));
    if (n < 0) return n;
    int err = -1000;
    int off = 0;
    while (off + (int)sizeof(struct nlmsghdr) <= n) {
        const struct nlmsghdr *h = (const struct nlmsghdr *)(out + off);
        if (h->nlmsg_len < sizeof(*h) || off + h->nlmsg_len > n) break;
        if (h->nlmsg_type == NLMSG_ERROR &&
            h->nlmsg_len >= sizeof(*h) + 4)
            memcpy(&err, out + off + sizeof(*h), 4);
        off += NLMSG_ALIGN(h->nlmsg_len);
    }
    return err;
}

int main(void) {
    setvbuf(stdout, NULL, _IONBF, 0);
    // root-ns baseline: bind 45678, a second bind must conflict
    int root1 = bind_udp(45678);
    check(root1 >= 0);
    int root2 = bind_udp(45678);
    check(root2 == -EADDRINUSE);
    printf("netnstest: root-ns bind conflict intact\n");

    // rtgenmsg payload byte for dump requests (see above).
    char gen = 0;
    // root-ns abstract unix service the container must not see
    int rserv = socket(AF_UNIX, SOCK_DGRAM, 0);
    check(rserv >= 0);
    {
        struct sockaddr_un ra;
        memset(&ra, 0, sizeof(ra));
        ra.sun_family = AF_UNIX;
        ra.sun_path[0] = '\0';
        memcpy(ra.sun_path + 1, "nnabs", 5);
        check(bind(rserv, (struct sockaddr *)&ra, sizeof(sa_family_t) + 1 + 5) == 0);
    }

    // Slice 11 setup (root side): hold the first ephemeral port of
    // each family explicitly, so the child's auto-bind can prove
    // per-namespace allocation deterministically; and auto-bind one
    // socket per family so the child can prove an ephemeral port
    // held in root does not block the same port in its namespace.
    // The hold fds are kept (not just the booleans) and closed once
    // the child is done: the old code leaked both fds into every
    // forked child, eating slots of the 16-fd table (MAX_FDS).
    int hold_udp_fd = bind_udp(49152);
    int hold_tcp_fd = bind_tcp(49152);
    int hold_udp = hold_udp_fd >= 0;
    int hold_tcp = hold_tcp_fd >= 0;
    int root_eph_u = bind_udp(0);
    check(root_eph_u >= 0);
    int p_udp = root_eph_u >= 0 ? sock_port(root_eph_u) : -1;
    int root_eph_t = bind_tcp(0);
    check(root_eph_t >= 0);
    int p_tcp = root_eph_t >= 0 ? sock_port(root_eph_t) : -1;
    printf("netnstest: root ephemeral udp=%d tcp=%d hold_udp=%d hold_tcp=%d\n",
           p_udp, p_tcp, hold_udp, hold_tcp);

    int pfd[2];
    check(pipe(pfd) == 0);
    int pfd2[2];
    check(pipe(pfd2) == 0);
    // Parent -> child: the two root ephemeral ports + hold flags.
    {
        unsigned short msg[4];
        msg[0] = (unsigned short)p_udp;
        msg[1] = (unsigned short)p_tcp;
        msg[2] = (unsigned short)hold_udp;
        msg[3] = (unsigned short)hold_tcp;
        check(write(pfd2[1], msg, sizeof(msg)) == (ssize_t)sizeof(msg));
    }
    pid_t launcher = fork();
    if (launcher == 0) {
        close(pfd[0]);
        close(pfd2[1]);
        check(xunshare(CLONE_NEWNET) == 0);
        pid_t c = fork();
        if (c == 0) {
            close(pfd2[1]);
            // Read the parent's ephemeral ports.
            unsigned short msg[4];
            int got = 0;
            while (got < (int)sizeof(msg)) {
                int r = read(pfd2[0], (char *)msg + got, sizeof(msg) - got);
                if (r <= 0) break;
                got += r;
            }
            check(got == (int)sizeof(msg));
            close(pfd2[0]);
            // Drop every fd inherited from the parent that this
            // child never uses (root1, rserv, the root hold and
            // ephemeral sockets). The table holds only 16 fds
            // (MAX_FDS): with ~7 inherited live plus the sockets
            // this child opens, socket() died EMFILE at §7
            // (uconn, the 17th fd). Keep stdio and pfd[1] — pfd[1]
            // is the pipe this child signals completion on.
            for (int i = 3; i < 16; i++)
                if (i != pfd[1]) close(i);
            int par_eph_u = msg[0], par_eph_t = msg[1];
            int par_hold_u = msg[2], par_hold_t = msg[3];

            // 1. port independence: same port binds fine here
            // (kept open until exit: §10 counts it among the 3
            // live in-ns UDP sockets).
            int mine = bind_udp(45678);
            check(mine >= 0);
            printf("netnstest: in-ns bind of root-used port succeeds\n");

            // 2. and a second one inside still conflicts
            int mine2 = bind_udp(45678);
            check(mine2 == -EADDRINUSE);

            // 3. egress isolation: connect fails ENETUNREACH
            int tc = socket(AF_INET, SOCK_STREAM, 0);
            check(tc >= 0);
            struct sockaddr_in d;
            memset(&d, 0, sizeof(d));
            d.sin_family = AF_INET;
            d.sin_port = htons(80);
            inet_aton("10.0.2.2", &d.sin_addr);
            int r = connect(tc, (struct sockaddr *)&d, sizeof(d));
            check(r == -1 && errno == ENETUNREACH);
            close(tc);
            printf("netnstest: in-ns tcp connect ENETUNREACH\n");

            // 4. udp sendto also ENETUNREACH
            struct sockaddr_in u;
            memset(&u, 0, sizeof(u));
            u.sin_family = AF_INET;
            u.sin_port = htons(53);
            inet_aton("10.0.2.3", &u.sin_addr);
            char x = 'q';
            ssize_t sr = sendto(mine, &x, 1, 0, (struct sockaddr *)&u, sizeof(u));
            check(sr == -1 && errno == ENETUNREACH);
            printf("netnstest: in-ns udp sendto ENETUNREACH\n");

            // 5. confinements: packet/netlink/tun all refuse in-ns
            //    (slice 3 lifts the netlink one: NETLINK_ROUTE now
            //    exists per-netns, so it is tested in slice 8.)
            int ps = socket(AF_PACKET, SOCK_RAW, 0);
            check(ps == -1 && errno == EAFNOSUPPORT);
            int tun = open("/dev/net/tun", O_RDWR);
            check(tun == -1 && errno == EPERM);
            printf("netnstest: packet/tun confined\n");

            // 6. abstract unix names are ns-scoped: root's service
            // is invisible here FIRST, then rebinding the same bytes
            // succeeds (distinct per-ns), then connect resolves locally.
            struct sockaddr_un ua;
            memset(&ua, 0, sizeof(ua));
            ua.sun_family = AF_UNIX;
            ua.sun_path[0] = '\0';
            memcpy(ua.sun_path + 1, "nnabs", 5);
            int uc = socket(AF_UNIX, SOCK_DGRAM, 0);
            check(uc >= 0);
            int cr = connect(uc, (struct sockaddr *)&ua,
                             sizeof(sa_family_t) + 1 + 5);
            check(cr == -1); // root's service invisible from here
            printf("netnstest: root abstract service invisible in-ns\n");
            int ub = socket(AF_UNIX, SOCK_DGRAM, 0);
            check(ub >= 0);
            int ur = bind(ub, (struct sockaddr *)&ua,
                          sizeof(sa_family_t) + 1 + 5);
            check(ur == 0); // same bytes as root's — distinct per-ns
            printf("netnstest: abstract unix rebind succeeds in-ns\n");
            int uc2 = socket(AF_UNIX, SOCK_DGRAM, 0);
            check(uc2 >= 0);
            int cr2 = connect(uc2, (struct sockaddr *)&ua,
                              sizeof(sa_family_t) + 1 + 5);
            check(cr2 == 0); // now resolves to the in-ns binding
            printf("netnstest: in-ns abstract connect resolves locally\n");
            // §6 done; these unix sockets are never used again and
            // each one costs a slot of the 16-fd table.
            close(uc);
            close(ub);
            close(uc2);

            // 7. slice 3: the fresh namespace's loopback is DOWN.
            // UDP sendto/connect and TCP connect to 127.0.0.1 all
            // answer ENETUNREACH; the main route table is empty
            // (/proc/net/route is 0 bytes, GETROUTE dumps nothing);
            // GETLINK shows only lo, flags without IFF_UP,
            // operstate DOWN; GETADDR shows no address yet.
            int urx = socket(AF_INET, SOCK_DGRAM, 0);
            check(urx >= 0);
            struct sockaddr_in la;
            memset(&la, 0, sizeof(la));
            la.sin_family = AF_INET;
            la.sin_port = htons(45680);
            la.sin_addr.s_addr = htonl(INADDR_ANY);
            check(bind(urx, (struct sockaddr *)&la, sizeof(la)) == 0);
            int utx = socket(AF_INET, SOCK_DGRAM, 0);
            check(utx >= 0);
            struct sockaddr_in dst;
            memset(&dst, 0, sizeof(dst));
            dst.sin_family = AF_INET;
            dst.sin_port = htons(45680);
            inet_aton("127.0.0.1", &dst.sin_addr);
            char msgb = 'L';
            ssize_t ss0 = sendto(utx, &msgb, 1, 0, (struct sockaddr *)&dst, sizeof(dst));
            check(ss0 == -1 && errno == ENETUNREACH);
            int uconn = socket(AF_INET, SOCK_DGRAM, 0);
            check(uconn >= 0);
            int cr0 = connect(uconn, (struct sockaddr *)&dst, sizeof(dst));
            check(cr0 == -1 && errno == ENETUNREACH);
            close(uconn);
            int tc0 = socket(AF_INET, SOCK_STREAM, 0);
            check(tc0 >= 0);
            struct sockaddr_in td0;
            memset(&td0, 0, sizeof(td0));
            td0.sin_family = AF_INET;
            td0.sin_port = htons(45681);
            inet_aton("127.0.0.1", &td0.sin_addr);
            int cr00 = connect(tc0, (struct sockaddr *)&td0, sizeof(td0));
            check(cr00 == -1 && errno == ENETUNREACH);
            close(tc0);
            // IPv6 loopback follows the same device gate as IPv4:
            // ::1 UDP sends and TCP connects are ENETUNREACH while
            // this fresh namespace's lo is still DOWN.
            int u60 = socket(AF_INET6, SOCK_DGRAM, 0);
            check(u60 >= 0);
            struct sockaddr_in6 d6;
            memset(&d6, 0, sizeof(d6));
            d6.sin6_family = AF_INET6;
            d6.sin6_port = htons(45682);
            d6.sin6_addr = in6addr_loopback;
            errno = 0;
            ssize_t ss60 = u60 >= 0 ? sendto(u60, &msgb, 1, 0,
                                             (struct sockaddr *)&d6, sizeof(d6)) : -1;
            check(ss60 == -1 && errno == ENETUNREACH);
            if (u60 >= 0) close(u60);
            int t60 = socket(AF_INET6, SOCK_STREAM, 0);
            check(t60 >= 0);
            errno = 0;
            int cr60 = t60 >= 0 ? connect(t60, (struct sockaddr *)&d6, sizeof(d6)) : -1;
            check(cr60 == -1 && errno == ENETUNREACH);
            if (t60 >= 0) close(t60);
            char rb0[4096];
            int rn0 = read_file("/proc/net/route", rb0, sizeof(rb0));
            check(rn0 == 0);
            int nfd = nl_open();
            check(nfd >= 0);
            {
                char blob[4096];
                struct countinfo C;
                int n = nl_req(nfd, RTM_GETROUTE,
                               NLM_F_REQUEST | NLM_F_DUMP, 11,
                               &gen, 1, blob, sizeof(blob));
                check(n > 0);
                memset(&C, 0, sizeof(C));
                nl_walk(blob, n, count_cb, &C);
                check(C.n == 0 && C.done == 1);
                n = nl_req(nfd, RTM_GETLINK,
                           NLM_F_REQUEST | NLM_F_DUMP, 12,
                           &gen, 1, blob, sizeof(blob));
                check(n > 0);
                struct linkinfo L;
                memset(&L, 0, sizeof(L));
                nl_walk(blob, n, link_cb, &L);
                check(L.n == 1);
                check((L.lo_flags & IFF_UP) == 0);
                check(L.lo_oper == 2); // IF_OPER_DOWN
                n = nl_req(nfd, RTM_GETADDR,
                           NLM_F_REQUEST | NLM_F_DUMP, 13,
                           &gen, 1, blob, sizeof(blob));
                check(n > 0);
                memset(&C, 0, sizeof(C));
                nl_walk(blob, n, count_cb, &C);
                check(C.n == 0 && C.done == 1);
                // /proc/net/dev in-ns shows lo only, never eth0.
                char devb[4096];
                int dn = read_file("/proc/net/dev", devb, sizeof(devb));
                check(dn > 0 && contains(devb, dn, "lo:") &&
                      !contains(devb, dn, "eth0:"));
            }
            printf("netnstest: in-ns loopback starts DOWN\n");

            // 8. slice 3: RTM_NEWLINK brings the namespace's own
            // loopback up — by ifindex and by name — while foreign
            // devices stay unreachable.
            check(nl_setlink(nfd, 21, 1, NULL, 1) == 0);
            check(nl_setlink(nfd, 22, 2, NULL, 1) == -ENODEV);
            check(nl_setlink(nfd, 23, 99, NULL, 1) == -ENODEV);
            check(nl_setlink(nfd, 24, 0, "lo", 1) == 0);
            check(nl_setlink(nfd, 25, 0, "eth0", 1) == -ENODEV);
            printf("netnstest: RTM_NEWLINK lo up in-ns\n");

            // 11. slice 3 (before any in-ns traffic): ephemeral
            // ports allocate per-namespace. The parent holds
            // 49152 explicitly when it could, so the child's
            // first auto-bind must land exactly there; and the
            // parent's own ephemeral ports stay bindable here.
            int eph_u = bind_udp(0);
            check(eph_u >= 0);
            int q_u = eph_u >= 0 ? sock_port(eph_u) : -1;
            if (par_hold_u) check(q_u == 49152);
            else printf("netnstest: udp 49152 held elsewhere, skip strict\n");
            int eph_u2 = -1;
            if (par_eph_u > 0) {
                eph_u2 = bind_udp(par_eph_u);
                check(eph_u2 >= 0);
            }
            int eph_t = bind_tcp(0);
            check(eph_t >= 0);
            int q_t = eph_t >= 0 ? sock_port(eph_t) : -1;
            if (par_hold_t) check(q_t == 49152);
            else printf("netnstest: tcp 49152 held elsewhere, skip strict\n");
            int eph_t2 = -1;
            if (par_eph_t > 0) {
                eph_t2 = bind_tcp(par_eph_t);
                check(eph_t2 >= 0);
            }
            printf("netnstest: in-ns ephemeral udp=%d tcp=%d\n", q_u, q_t);
            if (eph_u >= 0) close(eph_u);
            if (eph_u2 >= 0) close(eph_u2);
            if (eph_t >= 0) close(eph_t);
            if (eph_t2 >= 0) close(eph_t2);

            // 9. slice 2 (now with lo up): per-ns loopback works.
            // UDP first: bind a receiver, send to 127.0.0.1, get
            // the datagram back.
            ssize_t ss = sendto(utx, &msgb, 1, 0, (struct sockaddr *)&dst, sizeof(dst));
            check(ss == 1); // loopback egress no longer ENETUNREACH
            char rb = 0;
            int gotd = 0;
            for (int t = 0; t < 2000 && !gotd; t++) {
                ssize_t r = recv(urx, &rb, 1, MSG_DONTWAIT);
                if (r == 1) gotd = 1;
            }
            check(gotd && rb == 'L');
            printf("netnstest: in-ns udp loopback works\n");

            // TCP loopback: listen+connect+accept+data in-ns.
            int tl = socket(AF_INET, SOCK_STREAM, 0);
            check(tl >= 0);
            struct sockaddr_in ta;
            memset(&ta, 0, sizeof(ta));
            ta.sin_family = AF_INET;
            ta.sin_port = htons(45681);
            ta.sin_addr.s_addr = htonl(INADDR_ANY);
            check(bind(tl, (struct sockaddr *)&ta, sizeof(ta)) == 0);
            check(listen(tl, 4) == 0);
            int tc2 = socket(AF_INET, SOCK_STREAM, 0);
            check(tc2 >= 0);
            struct sockaddr_in td;
            memset(&td, 0, sizeof(td));
            td.sin_family = AF_INET;
            td.sin_port = htons(45681);
            inet_aton("127.0.0.1", &td.sin_addr);
            int cr3 = connect(tc2, (struct sockaddr *)&td, sizeof(td));
            check(cr3 == 0); // loopback connect succeeds in-ns
            // loopback is synchronous here — the backlog is
            // populated by the time connect returns.
            int acc = -1;
            int fl = fcntl(tl, F_GETFL, 0);
            int nb = fl >= 0 && fcntl(tl, F_SETFL, fl | O_NONBLOCK) == 0;
            check(nb);
            if (nb) {
                for (int t = 0; t < 100 && acc < 0; t++) {
                    acc = accept(tl, 0, 0);
                    if (acc < 0) usleep(50000);
                }
                fcntl(tl, F_SETFL, fl);
            }
            check(acc >= 0);
            if (acc >= 0) {
                char w = 'T';
                check(write(tc2, &w, 1) == 1);
                char rb2 = 0;
                int got2 = 0;
                for (int t = 0; t < 2000 && !got2; t++) {
                    ssize_t r = recv(acc, &rb2, 1, MSG_DONTWAIT);
                    if (r == 1) got2 = 1;
                }
                check(got2 && rb2 == 'T');
            }
            printf("netnstest: in-ns tcp loopback works\n");

            // 10. slice 3: tables after lo up — route file has a
            // header but no route rows (main table stays empty,
            // host oracle), GETLINK shows lo UP/UNKNOWN, GETADDR
            // shows the loopback address, /proc/net/{udp,tcp}
            // list only this namespace's sockets, and sockstat
            // counts only this namespace.
            {
                char rb1[4096];
                int rn1 = read_file("/proc/net/route", rb1, sizeof(rb1));
                check(rn1 > 0 && contains(rb1, rn1, "Iface") &&
                      !contains(rb1, rn1, "\nlo\t"));
                char blob[4096];
                struct linkinfo L;
                int n = nl_req(nfd, RTM_GETLINK,
                               NLM_F_REQUEST | NLM_F_DUMP, 31,
                               &gen, 1, blob, sizeof(blob));
                check(n > 0);
                memset(&L, 0, sizeof(L));
                nl_walk(blob, n, link_cb, &L);
                check(L.n == 1);
                check((L.lo_flags & IFF_UP) != 0);
                check(L.lo_oper == 5); // IF_OPER_UNKNOWN
                struct countinfo C;
                n = nl_req(nfd, RTM_GETADDR,
                           NLM_F_REQUEST | NLM_F_DUMP, 32,
                           &gen, 1, blob, sizeof(blob));
                check(n > 0);
                memset(&C, 0, sizeof(C));
                nl_walk(blob, n, count_cb, &C);
                check(C.n == 1 && C.done == 1);
                n = nl_req(nfd, RTM_GETROUTE,
                           NLM_F_REQUEST | NLM_F_DUMP, 33,
                           &gen, 1, blob, sizeof(blob));
                check(n > 0);
                memset(&C, 0, sizeof(C));
                nl_walk(blob, n, count_cb, &C);
                check(C.n == 0 && C.done == 1);
                // /proc/net/udp: exactly the 3 live UDP sockets
                // of this namespace (mine, urx, utx).
                char ub[8192];
                int un = read_file("/proc/net/udp", ub, sizeof(ub));
                check(un > 0 && count_lines(ub, un) == 1 + 3);
                // /proc/net/tcp: exactly tl, tc2, acc.
                char tb[8192];
                int tn = read_file("/proc/net/tcp", tb, sizeof(tb));
                check(tn > 0 && count_lines(tb, tn) == 1 + 3);
                // /proc/net/netlink: exactly this endpoint.
                char nb[4096];
                int nn = read_file("/proc/net/netlink", nb, sizeof(nb));
                check(nn > 0 && count_lines(nb, nn) == 1 + 1);
                // sockstat: UDP/TCP inuse count this namespace only.
                char sb[4096];
                int sn = read_file("/proc/net/sockstat", sb, sizeof(sb));
                check(sn > 0);
                if (sn > 0) {
                    char *pu = strstr(sb, "UDP: inuse ");
                    char *pt = strstr(sb, "TCP: inuse ");
                    int iu = -1, it = -1;
                    if (pu) sscanf(pu, "UDP: inuse %d", &iu);
                    if (pt) sscanf(pt, "TCP: inuse %d", &it);
                    check(iu == 3);
                    check(it == 3);
                }
            }
            printf("netnstest: in-ns tables after lo up\n");

            // 12. slice 3: taking lo down again closes loopback.
            check(nl_setlink(nfd, 41, 1, NULL, 0) == 0);
            ssize_t ss2 = sendto(utx, &msgb, 1, 0, (struct sockaddr *)&dst, sizeof(dst));
            check(ss2 == -1 && errno == ENETUNREACH);
            int tc9 = socket(AF_INET, SOCK_STREAM, 0);
            check(tc9 >= 0);
            int cr9 = connect(tc9, (struct sockaddr *)&td, sizeof(td));
            check(cr9 == -1 && errno == ENETUNREACH);
            {
                char blob[4096];
                struct linkinfo L;
                int n = nl_req(nfd, RTM_GETLINK,
                               NLM_F_REQUEST | NLM_F_DUMP, 42,
                               &gen, 1, blob, sizeof(blob));
                check(n > 0);
                memset(&L, 0, sizeof(L));
                nl_walk(blob, n, link_cb, &L);
                check(L.n == 1);
                check((L.lo_flags & IFF_UP) == 0);
                check(L.lo_oper == 2);
            }
            printf("netnstest: in-ns loopback down again\n");

            close(nfd);
            char ok = 'K';
            if (write(pfd[1], &ok, 1) != 1) fails++;
            _exit(fails ? 1 : 0);
        }
        int st = 0;
        waitpid(c, &st, 0);
        _exit((WIFEXITED(st) && WEXITSTATUS(st) == 0) ? 0 : 1);
    }
    close(pfd[1]);
    close(pfd2[0]);
    close(pfd2[1]);
    char ok;
    check(read(pfd[0], &ok, 1) == 1);
    int st = 0;
    if (launcher > 0) check(waitpid(launcher, &st, 0) == launcher);
    check(WIFEXITED(st) && WEXITSTATUS(st) == 0);

    // The child has finished §11; release the root-side holds.
    if (hold_udp_fd >= 0) close(hold_udp_fd);
    if (hold_tcp_fd >= 0) close(hold_tcp_fd);

    // 5. outside unaffected: root still owns its bind, and a new
    // root-ns bind of a DIFFERENT port the container used is fine
    int root3 = bind_udp(45679);
    check(root3 >= 0);
    printf("netnstest: outside unaffected\n");

    // Root-side dump regression guard: root still sees both links,
    // both addresses and all three routes.
    {
        int fd = nl_open();
        check(fd >= 0);
        if (fd >= 0) {
            char blob[4096];
            struct linkinfo L;
            int n = nl_req(fd, RTM_GETLINK,
                           NLM_F_REQUEST | NLM_F_DUMP, 51,
                           &gen, 1, blob, sizeof(blob));
            check(n > 0);
            memset(&L, 0, sizeof(L));
            nl_walk(blob, n, link_cb, &L);
            check(L.n == 2);
            check((L.lo_flags & IFF_UP) != 0);
            struct countinfo C;
            n = nl_req(fd, RTM_GETADDR,
                       NLM_F_REQUEST | NLM_F_DUMP, 52,
                       &gen, 1, blob, sizeof(blob));
            check(n > 0);
            memset(&C, 0, sizeof(C));
            nl_walk(blob, n, count_cb, &C);
            check(C.n == 2 && C.done == 1);
            n = nl_req(fd, RTM_GETROUTE,
                       NLM_F_REQUEST | NLM_F_DUMP, 53,
                       &gen, 1, blob, sizeof(blob));
            check(n > 0);
            memset(&C, 0, sizeof(C));
            nl_walk(blob, n, count_cb, &C);
            check(C.n == 3 && C.done == 1);
            close(fd);
        }
    }

    if (fails == 0) printf("netnstest: 0 failures, done\n");
    else printf("netnstest: %d failures\n", fails);
    return fails;
}
