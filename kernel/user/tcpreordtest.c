// tcpreordtest — TCP out-of-order receive reassembly proof: drive the
// kernel's input path with hand-crafted tun-injected segments in
// shuffled order and verify the accepted socket delivers the byte-exact
// ordered stream with NO retransmission ever sent — completion is only
// possible when premature bytes survive in a reassembly queue (run-697);
// the pre-queue stack dropped them, so this test is the discriminator
// the wire could never provide in qemu's in-order user networking.
//
// Discipline: every read is bounded (suite-hang rule), injections
// retry-absorb honest tun push drops, and all sequence math is exact.
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <net/if.h>
#include <netinet/in.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

#ifndef IFF_TUN
#define IFF_TUN 0x0001
#endif
#ifndef IFF_NO_PI
#define IFF_NO_PI 0x1000
#endif
#ifndef TUNSETIFF
#define TUNSETIFF 0x400454ca
#endif

static int fails;
static void check(int ok, const char *what) {
    printf("  %-44s %s\n", what, ok ? "ok" : "FAIL");
    if (!ok) fails++;
}

static unsigned csum16(const unsigned char *b, int n, unsigned acc) {
    /* the accumulator must stay 32-bit until the fold — returning
       16 bits here truncates the carries and every checksum comes
       out wrong (the first validation boot's missing SYN-ACK:
       parse_ipv4 dropped every frame at the door) */
    for (int i = 0; i + 1 < n; i += 2)
        acc += (b[i] << 8) | b[i + 1];
    if (n & 1)
        acc += b[n - 1] << 8;
    return acc;
}
static unsigned short csum_fold(unsigned acc) {
    acc = (acc >> 16) + (acc & 0xffff);
    acc = (acc >> 16) + (acc & 0xffff);
    return (unsigned short)(~acc & 0xffff);
}

/* Build an IPv4+TCP segment with a correct checksum. flags/seq/ack in
   host order; payload copied verbatim. Returns total length. */
static int ip_tcp(unsigned char *p, const unsigned char src[4],
                  const unsigned char dst[4], unsigned short sport,
                  unsigned short dport, unsigned seq, unsigned ack,
                  unsigned char flags, const void *pay, int paylen) {
    int tot = 40 + paylen;
    memset(p, 0, tot);
    p[0] = 0x45;
    p[2] = tot >> 8; p[3] = tot & 0xff;
    p[8] = 64; p[9] = 6;
    memcpy(p + 12, src, 4);
    memcpy(p + 16, dst, 4);
    unsigned s = csum16(p, 20, 0);
    unsigned c = csum_fold(s);
    p[10] = c >> 8; p[11] = c & 0xff;
    unsigned char *t = p + 20;
    t[0] = sport >> 8; t[1] = sport & 0xff;
    t[2] = dport >> 8; t[3] = dport & 0xff;
    t[4] = seq >> 24; t[5] = seq >> 16; t[6] = seq >> 8; t[7] = seq;
    t[8] = ack >> 24; t[9] = ack >> 16; t[10] = ack >> 8; t[11] = ack;
    t[12] = 5 << 4;
    t[13] = flags;
    t[14] = 0xff; t[15] = 0xff; // large window — never the constraint
    memcpy(t + 20, pay, paylen);
    /* tcp checksum: pseudo-header + header + payload */
    unsigned acc = 0;
    acc += (src[0] << 8) | src[1];
    acc += (src[2] << 8) | src[3];
    acc += (dst[0] << 8) | dst[1];
    acc += (dst[2] << 8) | dst[3];
    acc += 6;
    acc += 20 + paylen;
    acc = csum16(t, 20 + paylen, acc);
    unsigned tc = csum_fold(acc);
    t[16] = tc >> 8; t[17] = tc & 0xff;
    return tot;
}

static ssize_t read_bounded(int fd, unsigned char *b, size_t l, int ms) {
    struct pollfd bp = { fd, POLLIN, 0 };
    int pr;
    do { pr = poll(&bp, 1, ms); } while (pr < 0 && errno == EINTR);
    if (pr != 1 || !(bp.revents & POLLIN)) return -2;
    return read(fd, b, l);
}

/* inject a segment, retrying honest tun push drops */
static int inject(int t0, unsigned char *pkt, int len) {
    for (int tr = 0; tr < 6; tr++) {
        if (write(t0, pkt, len) == len) return 0;
        usleep(30000);
    }
    return -1;
}

/* drain any outbound frames the kernel emitted (its ACKs) — content
   ignored here except when caller parses; bounded always */
static void drain_tun(int t0, unsigned char *b, int ms) {
    while (read_bounded(t0, b, 1600, ms) > 0) {
    }
}

#define PEERIP {10, 200, 3, 5} /* slot 3 subnet - pinned above */
#define HOSTIP {10, 0, 2, 15}
#define DPORT 8899
#define SPORT 4321
#define PEER_ISN 1000
/* in-suite the injection pacing stretches to ~15s under scheduling
   load (the drain pauses between writes get no timeslices) — every
   child/main bound must cover that spread honestly, while staying
   finite for the suite-hang discipline (run-697 telemetry proof:
   wide-B arrived 8.5s after segment A in-boot, kernel correct) */

int main(void) {
    setvbuf(stdout, NULL, _IONBF, 0);
    signal(SIGPIPE, SIG_IGN);
    printf("tcpreordtest: out-of-order receive reassembly\n");
    unsigned char buf[1600];

    int t0 = open("/dev/net/tun", O_RDWR);
    check(t0 >= 0, "open /dev/net/tun");
    struct ifreq ifr;
    memset(&ifr, 0, sizeof(ifr));
    /* pin tun3: tuntest hardcodes slots 0-2, so the pinned slot is
       collision-free no matter when either test opens - without the
       pin both tests race first-free allocation and cross-pollute
       (run-697's first validation boot wedged exactly so). */
    memcpy(ifr.ifr_name, "tun3", 5);
    ifr.ifr_flags = IFF_TUN | IFF_NO_PI;
    check(ioctl(t0, TUNSETIFF, &ifr) == 0, "TUNSETIFF tun3 no_pi");

    int li = socket(AF_INET, SOCK_STREAM, 0);
    check(li >= 0, "listener socket");
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_port = htons(DPORT);
    sa.sin_addr.s_addr = htonl(INADDR_ANY);
    check(bind(li, (struct sockaddr *)&sa, sizeof(sa)) == 0, "bind");
    check(listen(li, 4) == 0, "listen");

    /* child: accept + read the stream, verify byte-exact order */
    int sp[2];
    check(pipe(sp) == 0, "result pipe");
    pid_t kid = fork();
    if (kid == 0) {
        close(sp[0]);
        char stage = 'x';
        struct pollfd ap = { li, POLLIN, 0 };
        if (poll(&ap, 1, 25000) != 1) _exit(21); /* accept-poll timeout */
        int cs = accept(li, NULL, NULL);
        if (cs < 0) _exit(22);
        stage = 'A'; /* accepted — handshake completed */
        if (write(sp[1], &stage, 1) != 1) _exit(23);
        unsigned char got[512];
        int pos = 0;
        for (;;) {
            struct pollfd rp = { cs, POLLIN, 0 };
            int pr = poll(&rp, 1, 20000);
            if (pr != 1) {
                /* report the stall point: how much arrived, then die */
                stage = '0' + (pos / 64);
                if (stage > '4') stage = '4';
                if (write(sp[1], &stage, 1) != 1) _exit(24);
                _exit(25); /* read timeout — distinct from accept */
            }
            ssize_t n = read(cs, got + pos, sizeof(got) - pos);
            if (n < 0) _exit(26);
            if (n == 0) break; /* EOF after FIN */
            pos += n;
            stage = '0' + (pos / 64); /* progress: 1..4 per 64 bytes */
            if (stage > '4') stage = '4';
            if (write(sp[1], &stage, 1) != 1) _exit(27);
        }
        /* expected: 64xA 64xB 64xC 64xD in exact order */
        int good = pos == 256;
        for (int i = 0; i < pos && good; i++)
            if (got[i] != 'A' + i / 64) good = 0;
        char r = good ? 'G' : 'B';
        if (write(sp[1], &r, 1) != 1) _exit(14);
        _exit(good ? 0 : 15);
    }
    close(sp[1]);

    /* SYN from the peer */
    unsigned char src4[4] = PEERIP, dst4[4] = HOSTIP;
    int pl = ip_tcp(buf, src4, dst4, SPORT, DPORT, PEER_ISN, 0, 0x02, NULL, 0);
    check(inject(t0, buf, pl) == 0, "SYN injected");

    /* the kernel's SYN-ACK arrives on the tun — parse its isn */
    unsigned isn = 0;
    int gotsynack = 0;
    for (int tr = 0; tr < 10 && !gotsynack; tr++) {
        ssize_t n = read_bounded(t0, buf, sizeof(buf), 500);
        if (n < 40) continue;
        if ((buf[20 + 13] & 0x12) == 0x12) {
            isn = ((unsigned)buf[24] << 24) | ((unsigned)buf[25] << 16) |
                  ((unsigned)buf[26] << 8) | buf[27];
            gotsynack = 1;
        }
    }
    check(gotsynack, "SYN-ACK parsed, kernel isn learned");

    /* the reordered data plan: four 64-byte segments A,B,C,D filling
       seq 1001..1256, injected as A(edge), C(ahead), D(ahead deep),
       B(gap filler), post-fin X ahead-of-edge, then the fin riding
       a duplicate of D. No retransmission of
       anything — completion proves reassembly. */
    unsigned char pay[64];
    unsigned base = PEER_ISN + 1;
    unsigned ackn = isn + 1;
    int ok = gotsynack;

    /* the bare final handshake ACK — the kernel's SynRecv arm drops
       payload riding the completing segment (kernel follow-up), and
       real peers send it bare anyway */
    pl = ip_tcp(buf, src4, dst4, SPORT, DPORT, base, ackn, 0x10, NULL, 0);
    if (inject(t0, buf, pl) != 0) ok = 0;
    drain_tun(t0, buf, 60);

    /* A at edge */
    memset(pay, 'A', 64);
    pl = ip_tcp(buf, src4, dst4, SPORT, DPORT, base, ackn, 0x18, pay, 64);
    if (inject(t0, buf, pl) != 0) ok = 0;
    drain_tun(t0, buf, 60);

    /* C ahead of the edge */
    memset(pay, 'C', 64);
    pl = ip_tcp(buf, src4, dst4, SPORT, DPORT, base + 128, ackn, 0x18, pay, 64);
    if (inject(t0, buf, pl) != 0) ok = 0;
    drain_tun(t0, buf, 60);

    /* D ahead deeper still */
    memset(pay, 'D', 64);
    pl = ip_tcp(buf, src4, dst4, SPORT, DPORT, base + 192, ackn, 0x18, pay, 64);
    if (inject(t0, buf, pl) != 0) ok = 0;
    drain_tun(t0, buf, 60);

    /* the hole filler is a STRADDLING retransmit — seq base len 128
       (64xA then 64xB): its head duplicates the already-consumed A,
       its tail delivers the missing B. The edge trim must drop exactly
       the duplicate half, and the drain must then cascade C and D out
       of the queue in order without any retransmission. */
    unsigned char wide[128];
    memset(wide, 'A', 64);
    memset(wide + 64, 'B', 64);
    pl = ip_tcp(buf, src4, dst4, SPORT, DPORT, base, ackn, 0x18, wide, 128);
    if (inject(t0, buf, pl) != 0) ok = 0;
    drain_tun(t0, buf, 60);

    /* B again as a pure duplicate — behind the edge once drained */
    memset(pay, 'B', 64);

    /* duplicate of B — straddling/behind copy must not corrupt the
       stream */
    pl = ip_tcp(buf, src4, dst4, SPORT, DPORT, base + 64, ackn, 0x18, pay, 64);
    if (inject(t0, buf, pl) != 0) ok = 0;
    drain_tun(t0, buf, 60);

    /* post-FIN bytes sent BEFORE the fin — they sit one past the
       current edge, so they queue in the reassembly cells as
       ordinary ahead-of-edge data; the fin then consumes the
       sequence number just below them, making them post-FIN octets
       that Linux discards. Ordering them ahead of the fin is what
       makes the check deterministic: a kernel missing the post-FIN
       discard drains them into the stream contiguously at the next
       read (288 bytes, verdict FAIL) instead of after-EOF timing
       deciding whether anyone is still reading (run-698 audit CC-1). */
    memset(pay, 'X', 32);
    pl = ip_tcp(buf, src4, dst4, SPORT, DPORT, base + 257, ackn, 0x18, pay, 32);
    if (inject(t0, buf, pl) != 0) ok = 0;
    drain_tun(t0, buf, 60);

    /* FIN arrives riding a WHOLLY-DUPLICATE retransmit of D — the
       data bytes are all behind the edge, but the FIN consumes the
       one sequence number exactly at the edge (base+256). Linux
       tracks the FIN apart from its bytes: a stack that drops the
       FIN with the duplicate never delivers EOF (run-698). */
    memset(pay, 'D', 64);
    pl = ip_tcp(buf, src4, dst4, SPORT, DPORT, base + 192, ackn, 0x19, pay, 64);
    if (inject(t0, buf, pl) != 0) ok = 0;

    check(ok, "all segments injected in shuffled order");

    /* progress bytes then the verdict arrive through the pipe */
    char prog[16];
    int np = 0;
    for (;;) {
        char ch = 0;
        ssize_t r1 = read_bounded(sp[0], (unsigned char *)&ch, 1, 25000);
        if (r1 != 1) break;
        if (ch == 'G' || ch == 'B') { prog[np % 16] = ch; np++; break; }
        if (np < 15) prog[np++] = ch;
    }
    prog[np < 15 ? np : 15] = 0;
    printf("  child progress: %s\n", prog);
    char res = np > 0 ? prog[np - 1] : 0;
    ssize_t rn = np > 0 ? 1 : 0;
    close(sp[0]);
    int st = 0;
    int wp = 0;
    for (int tr = 0; tr < 100 && wp == 0; tr++) {
        wp = waitpid(kid, &st, WNOHANG);
        if (wp == 0) usleep(50000);
    }
    if (wp == 0) { /* child stuck - kill, never wedge the suite */
        kill(kid, SIGKILL);
        waitpid(kid, &st, 0);
        fails++;
    }
    check(rn == 1 && res == 'G' && WIFEXITED(st) && WEXITSTATUS(st) == 0,
          "byte-exact ordered stream with zero retransmission");

    printf("tcpreordtest: %d failures, done\n", fails);
    return fails;
}
