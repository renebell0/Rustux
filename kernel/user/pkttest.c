// pkttest — compiled AF_PACKET ABI proof:
// socket(AF_PACKET, SOCK_RAW/SOCK_DGRAM, htons(proto)), bind() with
// sockaddr_ll, recvfrom/read/poll delivery of captured frames, the
// cooked strip, sendto() raw transmit, and the gate set
// (ESOCKTNOSUPPORT/EAFNOSUPPORT/ENODEV/EINVAL/EAGAIN).
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <poll.h>
#include <signal.h>
#include <sys/socket.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <netinet/in.h>
#include <linux/if_packet.h>
#include <linux/if_ether.h>

static int fails;
static volatile int io_hits;
static void onio(int s) { (void)s; io_hits++; }

static void say(const char *s) {
    if (write(1, s, strlen(s)) < 0) { /* ignore */ }
}

static void check(int ok, const char *what) {
    char buf[80];
    int n = snprintf(buf, sizeof(buf), "pkttest: %-34s %s\n",
                     what, ok ? "ok" : "FAIL");
    say(buf);
    if (!ok) fails++;
}

// A UDP self-transmit so the TX tap has a frame to capture: send a
// datagram to the QEMU gateway (10.0.2.2) — it leaves via tx_eth.
static int tx_udp(void) {
    int u = socket(AF_INET, SOCK_DGRAM, 0);
    if (u < 0) return -1;
    struct sockaddr_in d;
    memset(&d, 0, sizeof(d));
    d.sin_family = AF_INET;
    d.sin_port = htons(9999);
    d.sin_addr.s_addr = htonl(0x0a000202); // 10.0.2.2 — QEMU's gw
    int r = sendto(u, "x", 1, 0,
                 (struct sockaddr *)&d, sizeof(d));
    close(u);
    return r;
}

int main(void) {
    unsigned char fr[1600];
    struct sockaddr_ll sll;
    struct pollfd pfd;
    ssize_t n;

    check(socket(AF_PACKET, SOCK_STREAM, htons(ETH_P_ALL)) < 0 &&
          errno == ESOCKTNOSUPPORT, "stream type refused");
    int bad = socket(99, SOCK_RAW, htons(ETH_P_ALL));
    check(bad < 0 && errno == EAFNOSUPPORT, "bad domain refused");

    int p = socket(AF_PACKET, SOCK_RAW, htons(ETH_P_ALL));
    check(p >= 0, "socket raw ETH_P_ALL");
    if (p < 0) return 1;

    struct stat st;
    check(fstat(p, &st) == 0 && S_ISSOCK(st.st_mode), "fstat is sock");

    // bind(): sockaddr_ll filter — proto ALL, ifindex 0 = any iface.
    memset(&sll, 0, sizeof(sll));
    sll.sll_family = AF_PACKET;
    sll.sll_protocol = htons(ETH_P_ALL);
    sll.sll_ifindex = 0;
    check(bind(p, (struct sockaddr *)&sll, sizeof(sll)) == 0,
          "bind ifindex 0");
    sll.sll_ifindex = 99;
    check(bind(p, (struct sockaddr *)&sll, sizeof(sll)) < 0 &&
          errno == ENODEV, "bind bad ifindex ENODEV");
    sll.sll_family = AF_INET;
    sll.sll_ifindex = 0;
    check(bind(p, (struct sockaddr *)&sll, sizeof(sll)) < 0 &&
          errno == EAFNOSUPPORT, "bind wrong family");

    socklen_t al = sizeof(sll);
    memset(&sll, 0, sizeof(sll));
    check(getsockname(p, (struct sockaddr *)&sll, &al) == 0 &&
          sll.sll_family == AF_PACKET &&
          sll.sll_protocol == htons(ETH_P_ALL),
          "getsockname sockaddr_ll");
    check(getpeername(p, (struct sockaddr *)&sll, &al) < 0 &&
          errno == ENOTCONN, "getpeername ENOTCONN");

    // Drain anything queued during boot, then prove the filter:
    // an IPv6-only socket must see nothing we generate.
    int v6 = socket(AF_PACKET, SOCK_RAW, htons(ETH_P_IPV6));
    check(v6 >= 0, "socket raw ETH_P_IPV6");
    fcntl(v6, F_SETFL, O_NONBLOCK);
    fcntl(p, F_SETFL, O_NONBLOCK);
    while (recvfrom(p, fr, sizeof(fr), 0, NULL, NULL) > 0) {}

    check(tx_udp() > 0, "udp tx for the tap");

    memset(&sll, 0, sizeof(sll));
    al = sizeof(sll);
    n = recvfrom(p, fr, sizeof(fr), 0,
                 (struct sockaddr *)&sll, &al);
    check(n >= 60, "tx frame captured");
    if (n >= 14) {
        check(fr[12] == 0x08 && fr[13] == 0x00, "ethertype IPv4");
        check(sll.sll_family == AF_PACKET &&
              sll.sll_protocol == htons(ETH_P_IP) &&
              sll.sll_pkttype == PACKET_OUTGOING &&
              sll.sll_ifindex == 2 &&
              sll.sll_halen == 6,
              "sockaddr_ll outgoing fields");
        check(memcmp(sll.sll_addr, fr + 6, 6) == 0,
              "sll_addr is frame src");
    }
    int len0 = 0;
    check(ioctl(p, FIONREAD, &len0) == 0 &&
          (len0 == 0 || len0 > 0), "FIONREAD answered");
    check(recvfrom(v6, fr, sizeof(fr), 0, NULL, NULL) < 0 &&
          errno == EAGAIN, "ipv6 filter sees nothing");

    /* /proc/net/packet — one row per live packet socket in this
       netns: p is SOCK_RAW ETH_P_ALL (type 3, proto 0003) and v6
       is ETH_P_IPV6 (proto 86dd); header is upstream's. */
    {
        int nfd = open("/proc/net/packet", O_RDONLY);
        check(nfd >= 0, "open /proc/net/packet");
        if (nfd >= 0) {
            static char pb[2048];
            long pn = read(nfd, pb, sizeof(pb) - 1);
            pb[pn > 0 ? pn : 0] = 0;
            check(pn > 0 && strstr(pb, "sk RefCnt Type Proto") != NULL &&
                  strstr(pb, "0003") != NULL &&
                  strstr(pb, "86dd") != NULL,
                  "packet rows proto+type");
            close(nfd);
        }
    }

    // poll() readability after a fresh TX.
    tx_udp();
    pfd.fd = p;
    pfd.events = POLLIN;
    check(poll(&pfd, 1, 0) == 1 && (pfd.revents & POLLIN),
          "poll POLLIN on capture");

    // read() form + cooked sibling strips the L2 header.
    n = read(p, fr, sizeof(fr));
    check(n >= 60, "read() captures");

    int ck = socket(AF_PACKET, SOCK_DGRAM, htons(ETH_P_IP));
    check(ck >= 0, "socket cooked");
    fcntl(ck, F_SETFL, O_NONBLOCK);
    while (recvfrom(ck, fr, sizeof(fr), 0, NULL, NULL) > 0) {}
    tx_udp();
    int got_udp = 0;
    for (int tries = 0; tries < 32; tries++) {
        memset(&sll, 0, sizeof(sll));
        n = recvfrom(ck, fr, sizeof(fr), 0,
                     (struct sockaddr *)&sll, NULL);
        if (n < 0) break;
        if (n >= 29 && fr[0] == 0x45 && fr[9] == 17) {
            got_udp = 1;
            break;
        }
    }
    check(got_udp, "cooked strips l2");

    // Drain any concurrent RX burst so p's finite ring has room for our TX tap.
    while (recvfrom(p, fr, sizeof(fr), 0, NULL, NULL) > 0) {}

    // sendto() raw: craft a full frame and transmit it.
    memset(fr, 0, 60);
    memset(fr, 0xff, 6);               // broadcast dst
    memcpy(fr + 6, "\x52\x54\x00\x12\x34\x56", 6);
    fr[12] = 0x08; fr[13] = 0x00;      // IPv4 proto
    n = sendto(p, fr, 60, 0, NULL, 0);
    check(n == 60, "sendto raw frame");
    check(sendto(p, fr, 10, 0, NULL, 0) < 0 && errno == EINVAL,
          "short frame EINVAL");

    // The outgoing sendto frame we just transmitted lands in our
    // own queue too — drain both and confirm at least one more
    // OUTGOING frame arrived.
    int seen = 0;
    for (;;) {
        al = sizeof(sll);
        memset(&sll, 0, sizeof(sll));
        n = recvfrom(p, fr, sizeof(fr), 0,
                     (struct sockaddr *)&sll, &al);
        if (n <= 0) break;
        if (sll.sll_pkttype == PACKET_OUTGOING) seen++;
    }
    check(seen >= 1, "outgoing frames queued");

    /* wakeq proof: a fork'd sender's TX frame lands while the
       parent is parked in poll(); the deferred drain wakes the
       poller AND fires SIGIO on the armed O_ASYNC owner (arrival
       sites run under TASKS borrows — Linux's sk_data_ready ->
       kill_fasync + wake_up, deferred <=1 tick). */
    signal(SIGUSR2, onio);
    io_hits = 0;
    check(fcntl(p, F_SETOWN, getpid()) == 0, "pkt sigio setown");
    check(fcntl(p, F_SETSIG, SIGUSR2) == 0, "pkt sigio setsig");
    check(fcntl(p, F_SETFL, fcntl(p, F_GETFL) | O_ASYNC) >= 0 &&
          (fcntl(p, F_GETFL) & O_ASYNC) != 0, "pkt O_ASYNC arms");
    {
        int sp2[2];
        check(pipe(sp2) == 0, "pkt sync pipe");
        pid_t k2 = fork();
        if (k2 == 0) {
            close(sp2[1]);
            char r;
            if (read(sp2[0], &r, 1) != 1) _exit(9);
            usleep(200000);
            /* tx loss under load is honest kernel behavior (arp spin
               window, tx ring full) — retry so the proof doesn't
               depend on a single transmission landing; exit 7 only
               if every attempt fails, keeping the drop visible */
            int txr = -1;
            for (int tr = 0; tr < 3 && txr <= 0; tr++) {
                txr = tx_udp();
                if (txr <= 0) usleep(100000);
            }
            /* stay alive until the parent's poll has returned —
               a child _exit would wake_pollers itself and mask a
               missing drain (audit fold). */
            if (read(sp2[0], &r, 1) != 1) _exit(9);
            /* exit 7 when the tx itself failed (arp/EHOSTUNREACH
               swallowed silently otherwise — the flake investigation) */
            _exit(txr > 0 ? 0 : 7);
        }
        close(sp2[0]);
        /* Drain p's ring NOW — after arming, before the poll. It is
           only PKT_QCAP=8 deep and ETH_P_ALL sees every suite frame:
           a ring already full makes each later arrival take pkt_tap's
           capture-loss path — dropped WITHOUT wakeq_note, so no drain,
           no SIGIO — while poll still returns POLLIN on the stale
           frames (the observed flake: poll ok + SIGIO miss). Linux
           drops full-ring frames identically, so the fix is a clean
           ring, not kernel noise. Post-arm placement means anything
           drained here already noted -> its deferred sigio_scan sees
           the armed owner. */
        while (recvfrom(p, fr, sizeof(fr), 0, NULL, NULL) > 0) {}
        char g = 'g';
        if (write(sp2[1], &g, 1) != 1) _exit(8);
        pfd.fd = p;
        pfd.events = POLLIN;
        pfd.revents = 0;
        int pr;
        do { pr = poll(&pfd, 1, 4000); } while (pr < 0 && errno == EINTR);
        check(pr == 1 && (pfd.revents & POLLIN),
              "pkt poll wakes on async arrival");
        /* the fasync kill is deferred <=1 tick AND wake latency under
           load is multi-tick (run-440 measured 40-80ms kernel holds) —
           a fixed 50ms margin is marginal. Bounded wait loop instead. */
        for (int w = 0; w < 100 && io_hits == 0; w++) usleep(20000);
        /* >= 1 not == 1: the ETH_P_ALL capture sees ALL system traffic —
           concurrent net tests (udp/tcp/wget run in this boot) legitimately
           fire additional SIGIOs in the armed window; exact-count fails. */
        check(io_hits >= 1, "pkt SIGIO delivered");
        char d = 'd';
        if (write(sp2[1], &d, 1) != 1) _exit(8);
        close(sp2[1]);
        int st2 = 0;
        pid_t wr;
        do { wr = waitpid(k2, &st2, 0); } while (wr < 0 && errno == EINTR);
        check(wr == k2 && WIFEXITED(st2) && WEXITSTATUS(st2) == 0,
              "pkt child exit");
        while (recvfrom(p, fr, sizeof(fr), 0, NULL, NULL) > 0) {}
    }

    close(p);
    close(ck);
    close(v6);

    char buf[48];
    int m = snprintf(buf, sizeof(buf), "pkttest: %d failures\n", fails);
    say(buf);
    return fails;
}
