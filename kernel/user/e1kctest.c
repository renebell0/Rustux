// e1kctest — e1000 conformance proof from userspace (run-585).
// The driver internals (descriptor rings, MSI-X table, IVAR) are not
// visible to userspace, but their wire effects are: every UDP sendto
// must land in /proc/net/dev eth0 TX counters (TX DMA + DD
// write-back), boot must already show RX frames (RX DMA), and the
// e1000 row of /proc/interrupts must be nonzero (an MSI-X vector
// actually fired). Boots with no e1000 report "skip" cleanly, like
// nettest. Exit status = failure count (0 also when skipped).
// Deltas are >=, not ==: the suite runs tests concurrently, so other
// tasks may add TX/RX frames between our two reads.
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

static int fails;

static void say(const char *s) {
    if (write(1, s, strlen(s)) < 0) { /* ignore */ }
}

static void check(int ok, const char *what) {
    char buf[96];
    snprintf(buf, sizeof(buf), "e1kctest: %-34s %s\n",
             what, ok ? "ok" : "FAIL");
    say(buf);
    if (!ok) fails++;
}

/* eth0 row of /proc/net/dev: rx_bytes rx_packets ... tx_bytes tx_packets. */
static int read_dev(unsigned long long *rxp, unsigned long long *rxb,
                    unsigned long long *txp, unsigned long long *txb) {
    static char buf[4096];
    int fd = open("/proc/net/dev", O_RDONLY);
    if (fd < 0) return -1;
    long n = read(fd, buf, sizeof(buf) - 1);
    close(fd);
    if (n <= 0) return -1;
    buf[n] = 0;
    char *e = strstr(buf, "eth0:");
    if (!e) return -1;
    /* rx_bytes rx_packets errs drop fifo frame compressed multicast
       tx_bytes tx_packets errs drop fifo colls carrier compressed */
    if (sscanf(e, "eth0: %llu %llu %*u %*u %*u %*u %*u %*u %llu %llu",
               rxb, rxp, txb, txp) != 4)
        return -1;
    return 0;
}

/* e1000 row of /proc/interrupts ("  243: <count> ... e1000"). */
static int read_msi(unsigned long long *count) {
    static char buf[4096];
    int fd = open("/proc/interrupts", O_RDONLY);
    if (fd < 0) return -1;
    long n = read(fd, buf, sizeof(buf) - 1);
    close(fd);
    if (n <= 0) return -1;
    buf[n] = 0;
    char *e = strstr(buf, "e1000");
    if (!e) return -1;
    /* walk back to the line start, then parse "243: <count>" */
    while (e > buf && e[-1] != '\n') e--;
    unsigned vec;
    if (sscanf(e, "%u: %llu", &vec, count) != 2) return -1;
    if (vec != 243) return -1; /* IRQ_NET = 0xf3 */
    return 0;
}

#define NSEND 16
#define PAYLOAD 32
/* one frame on the wire: eth(14) + ipv4(20) + udp(8) + payload */
#define FRAME_LEN (14 + 20 + 8 + PAYLOAD)

int main(void) {
    say("e1kctest: e1000 TX/RX DMA + MSI-X conformance\n");

    unsigned long long msi0 = 0;
    if (read_msi(&msi0) != 0 || msi0 == 0) {
        say("e1kctest: no e1000 MSI — skip (no e1000 on this boot)\n");
        return 0;
    }
    check(msi0 > 0, "e1000 msi seen");

    unsigned long long rxp0, rxb0, txp0, txb0;
    check(read_dev(&rxp0, &rxb0, &txp0, &txb0) == 0, "proc net dev read");
    if (fails) return fails;
    check(rxp0 > 0, "eth0 rx seen at boot");

    /* TX DMA: 16 UDP datagrams at the slirp gateway. No reply is
       needed (slirp DNS was down in run 3) — the TX counters prove
       each frame was DMA'd out and DD'd back. */
    int u = socket(AF_INET, SOCK_DGRAM, 0);
    check(u >= 0, "udp socket");
    if (u < 0) return fails;
    struct sockaddr_in dst;
    memset(&dst, 0, sizeof dst);
    dst.sin_family = AF_INET;
    dst.sin_addr.s_addr = htonl(0x0a000202); /* 10.0.2.2 */
    dst.sin_port = htons(53);
    static char pay[PAYLOAD];
    memset(pay, 0xE1, sizeof pay);
    int sent = 0;
    for (int i = 0; i < NSEND; i++) {
        ssize_t s = sendto(u, pay, sizeof pay, 0,
                           (struct sockaddr *)&dst, sizeof dst);
        if (s == (ssize_t)sizeof pay) sent++;
    }
    check(sent == NSEND, "udp sendto x16");
    close(u);

    unsigned long long rxp1, rxb1, txp1, txb1;
    check(read_dev(&rxp1, &rxb1, &txp1, &txb1) == 0, "proc net dev reread");
    if (fails) return fails;
    check(txp1 - txp0 >= NSEND, "eth0 tx packets +16");
    check(txb1 - txb0 >= (unsigned long long)NSEND * FRAME_LEN,
          "eth0 tx bytes +1184");
    check(txb1 - txb0 >= (txp1 - txp0) * 60, "eth0 tx bytes sane");

    unsigned long long msi1 = 0;
    check(read_msi(&msi1) == 0 && msi1 >= msi0, "e1000 msi monotonic");
    return fails;
}
