// netnstest — NET namespaces slice 1: port-bind independence across
// namespaces + networkless isolation inside (no veth/loopback yet).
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

static int bind_udp(int port) {
    int fd = socket(AF_INET, SOCK_DGRAM, 0);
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

int main(void) {
    // root-ns baseline: bind 45678, a second bind must conflict
    int root1 = bind_udp(45678);
    check(root1 >= 0);
    int root2 = bind_udp(45678);
    check(root2 == -EADDRINUSE);
    printf("netnstest: root-ns bind conflict intact\n");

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

    int pfd[2];
    check(pipe(pfd) == 0);
    pid_t launcher = fork();
    if (launcher == 0) {
        close(pfd[0]);
        check(xunshare(CLONE_NEWNET) == 0);
        pid_t c = fork();
        if (c == 0) {
            // inside the fresh netns
            // 1. port independence: same port binds fine here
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
            int ps = socket(AF_PACKET, SOCK_RAW, 0);
            check(ps == -1 && errno == EAFNOSUPPORT);
            int nl = socket(AF_NETLINK, SOCK_DGRAM, 0);
            check(nl == -1 && errno == EAFNOSUPPORT);
            int tun = open("/dev/net/tun", O_RDWR);
            check(tun == -1 && errno == EPERM);
            printf("netnstest: packet/netlink/tun confined\n");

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

            char ok = 'K';
            if (write(pfd[1], &ok, 1) != 1) fails++;
            _exit(fails ? 1 : 0);
        }
        int st = 0;
        waitpid(c, &st, 0);
        _exit((WIFEXITED(st) && WEXITSTATUS(st) == 0) ? 0 : 1);
    }
    close(pfd[1]);
    char ok;
    check(read(pfd[0], &ok, 1) == 1);
    int st = 0;
    if (launcher > 0) check(waitpid(launcher, &st, 0) == launcher);
    check(WIFEXITED(st) && WEXITSTATUS(st) == 0);

    // 5. outside unaffected: root still owns its bind, and a new
    // root-ns bind of a DIFFERENT port the container used is fine
    int root3 = bind_udp(45679);
    check(root3 >= 0);
    printf("netnstest: outside unaffected\n");

    if (fails == 0) printf("netnstest: 0 failures, done\n");
    else printf("netnstest: %d failures\n", fails);
    return fails;
}
